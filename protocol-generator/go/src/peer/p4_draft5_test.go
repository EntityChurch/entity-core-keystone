package peer

// PROPOSAL-POST-0.8.3.42-A DRAFT 5 (2026-12-02): what P4 counts, holds and drains.
//
//   K-02b-2 (§4.10(g)): (g) counts "through the transport message that carries the last
//     byte of the session's first `authenticate`, less the bytes of later frames that
//     message carries" — the message's own framing and tag included (ecs: the 16-byte
//     tag; tls13: the record's inner content type and tag). Row P4-c.
//   K-02b-3 (§4.2): until the `authenticate` is decided the responder holds no input past
//     that message — internal/session/input_through_test.go
//     TestP4HoldsNothingPastTheCarryingMessage (not observable on the wire).
//   K-02b-4 (§4.2): a refused `authenticate`'s drain "discards what it reads and holds
//     none of it, so §4.10(g) does not end it: it ends at the initiator's `CLOSE`, at the
//     transport's end, or at the drain deadline (§4.0)".
//
// PLANTS (each must redden a named test):
//   D1 count to the delivered byte again (DRAFT 3's InputThrough) → TestP4cMessageEndPastG
//   D2 drain under the (g) bound again (drop the Established() in drainAndClose)
//        → TestP4DrainIsNotEndedByG
//   D3 leave the (f) timer running through the drain (tio.decide never stops it; at
//      DRAFT 5 this was the stopAuthDeadline call in drainAndClose)
//        → TestP4DrainIsBoundedByTheDrainDeadline

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// writeCounter counts the bytes the initiator puts on the wire: the responder's input.
type writeCounter struct {
	net.Conn
	n atomic.Int64
}

func (w *writeCounter) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	w.n.Add(int64(n))
	return n, err
}

// p4cSession is rawSessionOn with the initiator's bytes counted and, on tls13, records of
// a fixed 16 KiB of plaintext (no dynamic record sizing), so the layout is computable.
func p4cSession(t *testing.T, ch, addr string) (*sessWire, *writeCounter) {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	wc := &writeCounter{Conn: raw}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	var sc session.Channel
	if ch == session.ChannelTLS13 {
		cfg := session.TLS13ClientConfig()
		cfg.DynamicRecordSizingDisabled = true
		sc, err = session.InitiateTLS13With(wc, -1, cfg)
	} else {
		sc, err = session.Initiate(wc, -1)
	}
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	sc.BeginFrame()
	if _, _, err := readFrameDeclared(sc); err != nil {
		t.Fatalf("first frame: %v", err)
	}
	_ = raw.SetDeadline(time.Time{})
	return &sessWire{Conn: raw, sc: sc}, wc
}

func ceilDiv(a, b int) int { return (a + b - 1) / b }

// p4cLayout is where a frame-stream write of f bytes (one WriteData call) puts its last
// byte and its carrying message's end, counted from the first byte of the session's input
// when x0 bytes have been sent before it.
func p4cLayout(ch string, x0 int64, f int) (last, end int64) {
	if ch == session.ChannelTLS13 {
		k := ceilDiv(f, session.MaxTLSBody)
		stream := f + 3*k                // len16 ‖ type per in-TLS message
		recs := ceilDiv(stream, 16384)   // header 5 ‖ … ‖ inner type 1 ‖ tag 16
		end = x0 + int64(stream+22*recs) // the last record's end
		return end - 17, end
	}
	k := ceilDiv(f, session.MaxBody)
	end = x0 + int64(f+19*k) // len16 ‖ type ‖ chunk ‖ tag per DATA message
	return end - 16, end
}

// p4cAuth is an honest framed `authenticate` padded so that its last byte lands at
// lastAt (or within a few bytes below it).
func p4cAuth(t *testing.T, w *sessWire, me Identity, ch string, x0, lastAt int64) ([]byte, int64, int64) {
	t.Helper()
	pad := 60000
	for i := 0; i < 8; i++ {
		fields := authFields(me)
		fields["pad"] = cbor.Bytes(bytes.Repeat([]byte{0x5a}, pad))
		auth := authEntity(fields)
		exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
		f := frameOf(t, Envelope{Root: exec, Included: proofIncludedOn(ch, me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)})
		framed := append(lenPrefix(f), f...)
		last, end := p4cLayout(ch, x0, len(framed))
		if last <= lastAt && last > lastAt-8 {
			return framed, last, end
		}
		pad += int(lastAt - last)
	}
	t.Fatalf("no pad puts the authenticate's last byte at %d", lastAt)
	return nil, 0, 0
}

// P4-c: an honest `authenticate`, nothing behind it, whose last byte lies within (g) and
// whose transport message ends past it → the transport ends with no byte (ecs, tls13;
// plain carries nothing after a body). Control: its message ending 64 bytes inside (g)
// → 200.
func TestP4cMessageEndPastG(t *testing.T) {
	for i, ch := range []string{session.ChannelECS, session.ChannelTLS13} {
		for _, row := range []struct {
			what   string
			lastAt int64
			ok     bool
		}{
			{"last byte at 65,534, message ending past (g)", PreEstablishmentBytes - 2, false},
			{"control: message ending 64 bytes inside (g)", PreEstablishmentBytes - 64 - 17, true},
		} {
			t.Run(ch+"/"+row.what, func(t *testing.T) {
				_, ln := sessPeerOn(t, ch, byte(0x70+i))
				me, _ := MakeIdentity(fixedSeed(byte(0x78 + i)))
				w, wc := p4cSession(t, ch, ln.Addr().String())
				defer w.Close()
				x0 := wc.n.Load()
				framed, last, end := p4cAuth(t, w, me, ch, x0, row.lastAt)
				if row.ok == (end > PreEstablishmentBytes) || last > PreEstablishmentBytes {
					t.Fatalf("layout: last byte %d, message end %d against (g) %d", last, end, PreEstablishmentBytes)
				}
				if _, err := w.Write(framed); err != nil {
					t.Fatal(err)
				}
				if got := wc.n.Load(); got != end {
					t.Fatalf("layout: %d bytes sent, predicted %d", got, end)
				}
				a, err := readFrameOn(t, w)
				if row.ok {
					if err != nil || a.status != 200 {
						t.Fatalf("message ending at %d, inside (g): %s (%v), want 200", end, a, err)
					}
					return
				}
				if err == nil || err == session.ErrPeerClosed {
					t.Fatalf("last byte at %d, message ending at %d past (g): %s (%v), want the transport ended with no byte", last, end, a, err)
				}
			})
		}
	}
}

// p4Refused is a framed `authenticate` the responder refuses (401: its proof's binding
// is not this session's).
func p4Refused(t *testing.T, ch string, me Identity) []byte {
	t.Helper()
	auth := authEntity(authFields(me))
	exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
	bad := frameOf(t, Envelope{Root: exec, Included: proofIncludedOn(ch, me, me.PeerID(), "initiator", randomBytes(32), auth.Hash)})
	return append(lenPrefix(bad), bad...)
}

// rawEnded reports whether the responder has ended the transport within d: a raw read
// that answers anything but a timeout. (Nothing more is owed after its CLOSE, except
// tls13's close_notify once both CLOSEs have crossed.)
func rawEnded(w *sessWire, d time.Duration) (bool, error) {
	_ = w.Conn.SetReadDeadline(time.Now().Add(d))
	var b [4096]byte
	for {
		_, err := w.Conn.Read(b[:])
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return false, nil
		}
		return true, err
	}
}

// K-02b-4: a refused `authenticate`, and behind it ~320 KiB of frames — past (g) and
// past (g) plus a transport message: the coded refusal, the CLOSE, and then the drain
// reads ALL of it and is still open; it ends at the initiator's CLOSE, cleanly.
func TestP4DrainIsNotEndedByG(t *testing.T) {
	for i, ch := range p4Bindings {
		t.Run(ch, func(t *testing.T) {
			p, ln := sessPeerOn(t, ch, byte(0x80+i))
			me, _ := MakeIdentity(fixedSeed(byte(0x88 + i)))
			w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
			defer w.Close()
			in := p4Refused(t, ch, me)
			for j := 0; j < 4; j++ {
				in = append(in, p4Big(t)...)
			}
			if len(in) <= 2*PreEstablishmentBytes+session.PipelineSlack {
				t.Fatal("the pipelined input does not outrun (g) by more than a transport message")
			}
			wrote := make(chan error, 1)
			go func() { _, err := w.Write(in); wrote <- err }()
			a, err := readFrameOn(t, w)
			if err != nil || a.status != 401 || a.rid != "auth" {
				t.Fatalf("refused authenticate: %s (%v), want 401 rid=auth", a, err)
			}
			if a, err := readFrameOn(t, w); err != session.ErrPeerClosed {
				t.Fatalf("after the refusal: %s (%v), want the CLOSE", a, err)
			}
			select {
			case err := <-wrote:
				if err != nil {
					t.Fatalf("the drain stopped reading: writing the pipelined input: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the drain stopped reading: the pipelined input was never consumed")
			}
			if ended, err := rawEnded(w, 300*time.Millisecond); ended {
				t.Fatalf("the drain ended the transport before the initiator's CLOSE (%v)", err)
			}
			if err := w.sc.SendClose(); err != nil {
				t.Fatal(err)
			}
			if ended, err := rawEnded(w, 5*time.Second); !ended || err != io.EOF {
				t.Fatalf("after the initiator's CLOSE: ended=%v (%v), want the transport ended cleanly", ended, err)
			}
		})
	}
}

// K-02b-4: the drain is bounded by the drain deadline (§4.0), not by §4.10(f)'s: with (f)
// at 300 ms and the drain deadline at 1.5 s, the drain is open at 800 ms and ended by 4 s.
func TestP4DrainIsBoundedByTheDrainDeadline(t *testing.T) {
	oldF, oldD := AuthenticateDeadline, drainDeadline
	AuthenticateDeadline, drainDeadline = 300*time.Millisecond, 1500*time.Millisecond
	defer func() { AuthenticateDeadline, drainDeadline = oldF, oldD }()
	for i, ch := range p4Bindings {
		t.Run(ch, func(t *testing.T) {
			p, ln := sessPeerOn(t, ch, byte(0x90+i))
			me, _ := MakeIdentity(fixedSeed(byte(0x98 + i)))
			w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
			defer w.Close()
			go w.Write(p4Refused(t, ch, me))
			a, err := readFrameOn(t, w)
			refused := time.Now()
			if err != nil || a.status != 401 {
				t.Fatalf("refused authenticate: %s (%v), want 401", a, err)
			}
			if a, err := readFrameOn(t, w); err != session.ErrPeerClosed {
				t.Fatalf("after the refusal: %s (%v), want the CLOSE", a, err)
			}
			time.Sleep(800*time.Millisecond - time.Since(refused))
			if ended, err := rawEnded(w, 100*time.Millisecond); ended {
				t.Fatalf("the drain ended at %v, past (f) and before the drain deadline (%v)", time.Since(refused), err)
			}
			if ended, _ := rawEnded(w, 4*time.Second); !ended {
				t.Fatalf("the drain still open at %v, past the drain deadline", time.Since(refused))
			}
		})
	}
}

// Obligation 5 (§4.2, DRAFT 5: "the responder answers one frame: the session's first
// `authenticate`"): after a refused `authenticate` — refused by the handler (401) or at
// the receive boundary (400 non_canonical_ecf) — an honest `authenticate` pipelined
// behind it in the same transport message is never answered: one coded frame, then the
// CLOSE. A pin over the rewritten drain (held before it), not a red-before test.
func TestP4OnlyTheFirstAuthenticateIsAnswered(t *testing.T) {
	for i, ch := range p4Bindings {
		for _, row := range []struct {
			what   string
			status uint64
			first  func(w *sessWire, me Identity) []byte
		}{
			{"refused by the handler", 401, func(w *sessWire, me Identity) []byte { return p4Refused(t, ch, me) }},
			{"refused at the receive boundary", 400, func(w *sessWire, me Identity) []byte {
				f := authFrame(t, w, me, "auth")
				f = append(append([]byte{0xbf}, f[1:]...), 0xff) // its envelope map made indefinite-length
				return append(lenPrefix(f), f...)
			}},
		} {
			t.Run(ch+"/"+row.what, func(t *testing.T) {
				p, ln := sessPeerOn(t, ch, byte(0xA0+i))
				me, _ := MakeIdentity(fixedSeed(byte(0xA8 + i)))
				w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
				defer w.Close()
				honest := authFrame(t, w, me, "auth2")
				go w.Write(append(row.first(w, me), append(lenPrefix(honest), honest...)...))
				a, err := readFrameOn(t, w)
				if err != nil || a.status != row.status || a.rid != "auth" && row.status == 401 {
					t.Fatalf("the first authenticate: %s (%v), want %d", a, err, row.status)
				}
				if a, err := readFrameOn(t, w); err != session.ErrPeerClosed {
					t.Fatalf("after the refusal: %s (%v), want the CLOSE and nothing answering the second authenticate", a, err)
				}
			})
		}
	}
}
