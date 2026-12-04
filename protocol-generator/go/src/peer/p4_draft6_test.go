package peer

// PROPOSAL-POST-0.8.3.42-A DRAFT 6 (2026-12-02): the unit a binding reads whole, the
// refusal closed CLOSE-first, the drain's closed list of ends, (f) met at the decision,
// and P7 (a CLOSE before the `authenticate` gets no byte).
//
//   K-02c-1/K-02c-2 (§4.10(g), §4.2): (g) counts through the `authenticate`'s last byte
//     and the protection that follows it in the unit its binding reads whole (ecs, plain:
//     the transport message; tls13: the TLS record), and NONE of the bytes that unit
//     carries after it — a later message's `len16 ‖ type`, a whole `CLOSE`, a later
//     frame's bytes. → TestD6CountGivesBackWhatTheUnitCarriesAfter
//   K-02c-3 (§4.2): the drain discards each transport message, assembles no frame, and
//     ends at the initiator's CLOSE, the transport's end, a message §4.0 ends a session
//     on, the drain deadline, or §4.10(e)'s eviction — and at nothing else.
//     → TestD6DrainEndsAtTheInitiatorsClose, TestD6DrainEndsAtAMessageThatEndsASession,
//       TestD6DrainEndsWhenEvicted (the deadline: TestP4DrainIsBoundedByTheDrainDeadline)
//   (f) (§4.10(f)): "time from accept to the responder's decision on the session's first
//     `authenticate`" — once decided, (f) ends nothing. → TestD6FIsMetAtTheDecision
//   P7-a (§4.2, §4.0 "no byte"): a CLOSE before the `authenticate` ends the session with
//     no transport message. → TestD6P7aCloseBeforeTheAuthenticateNoByte
//   K-02d-1 (keystone's reading of §4.2): the drain deadline runs from the decision — one
//     budget for the refusal's write, the CLOSE and the drain.
//     → TestD6DrainDeadlineRunsFromTheDecision
//
// PLANTS (each must redden a named test):
//   E1 count the unit's later bytes (ecs InputThrough = c.r.n; tls13 = c.lc.n)
//        → TestD6CountGivesBackWhatTheUnitCarriesAfter
//   E2 a drain that ignores CLOSE (read raw bytes to the deadline, go's own shape)
//        → TestD6DrainEndsAtTheInitiatorsClose
//   E3 the drain parses frames again (BeginFrame once per declared frame)
//        → TestD6DrainEndsAtTheInitiatorsClose (tls13: the CLOSE after a partial frame is
//          read as malformed, so no close_notify follows the CLOSEs)
//   E4 take the drain out of (e) (leaveUnauthenticated at the refusal)
//        → TestD6DrainEndsWhenEvicted
//   E5 the (f) timer judged against "established" again → TestD6FIsMetAtTheDecision
//   E6 answer a pre-authenticate CLOSE with CLOSE → TestD6P7aCloseBeforeTheAuthenticateNoByte

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// d6Session is rawSessionOn with the initiator's bytes counted and, on tls13, records of
// a fixed size (one Write of at most 16 KiB is one record), on every binding.
func d6Session(t *testing.T, ch, addr string) (*sessWire, *writeCounter) {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	wc := &writeCounter{Conn: raw}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	var sc session.Channel
	switch ch {
	case session.ChannelTLS13:
		cfg := session.TLS13ClientConfig()
		cfg.DynamicRecordSizingDisabled = true
		sc, err = session.InitiateTLS13With(wc, -1, cfg)
	case session.ChannelPlain:
		sc, err = session.InitiatePlain(wc, -1)
	default:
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

// d6Chunk is the frame-stream bytes each test message carries: small enough that the
// last one and 1,003 bytes after it still fit one 16 KiB tls13 record.
const d6Chunk = 13000

// d6AuthPadded is an honest framed `authenticate` carrying a pad of the given size.
func d6AuthPadded(t *testing.T, w *sessWire, me Identity, pad int) []byte {
	t.Helper()
	fields := authFields(me)
	fields["pad"] = cbor.Bytes(bytes.Repeat([]byte{0x5a}, pad))
	auth := authEntity(fields)
	exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
	f := frameOf(t, Envelope{Root: exec, Included: proofIncludedOn(w.sc.ChannelName(), me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)})
	return append(lenPrefix(f), f...)
}

// d6UnitEnd is where the last unit ends when the n framed bytes are written d6Chunk at a
// time, one unit each, and the last unit also carries tail bytes after them: ecs a DATA
// message (len16 ‖ type ‖ body ‖ tag), plain len16 ‖ type ‖ body, tls13 a record
// (header 5 ‖ len16 ‖ type ‖ body … ‖ inner type 1 ‖ tag 16).
func d6UnitEnd(ch string, x0 int64, n, tail int) int64 {
	k := ceilDiv(n, d6Chunk)
	per := map[string]int{session.ChannelECS: 19, session.ChannelPlain: 3, session.ChannelTLS13: 25}[ch]
	return x0 + int64(n+per*k+tail)
}

// d6WriteUnits writes framed d6Chunk bytes per unit; the last unit carries tail after the
// framed bytes — inside the same DATA body on ecs and plain (a later frame's bytes), as
// further in-TLS bytes in the same record on tls13 (a later message, or a CLOSE).
func d6WriteUnits(t *testing.T, w *sessWire, framed, tail []byte) {
	t.Helper()
	for len(framed) > 0 {
		c := framed
		if len(c) > d6Chunk {
			c = c[:d6Chunk]
		}
		framed = framed[len(c):]
		last := len(framed) == 0
		if tc, ok := w.sc.(*session.TLSConn); ok {
			m := append([]byte{byte((len(c) + 1) >> 8), byte(len(c) + 1), session.TypeData}, c...)
			if last {
				m = append(m, tail...)
			}
			if _, err := tc.TLS().Write(m); err != nil {
				t.Fatal(err)
			}
			continue
		}
		body := append([]byte(nil), c...)
		if last {
			body = append(body, tail...)
		}
		if err := w.sc.WriteData(body); err != nil {
			t.Fatal(err)
		}
	}
}

// K-02c-1/K-02c-2: an honest `authenticate` whose unit (ecs, plain: the transport
// message; tls13: the TLS record) also carries bytes after it — a later frame's bytes in
// the same body (ecs, plain), a later message's `len16 ‖ type` and body, or a whole CLOSE
// (tls13) — placed so that counting them would cross (g) and not counting them does not
// → the `authenticate` is answered 200. Held before DRAFT 6 (DRAFT 5 already gave them
// back); a pin, planted E1.
func TestD6CountGivesBackWhatTheUnitCarriesAfter(t *testing.T) {
	later := append([]byte{0x00, 0x00, 0x03, 0xe4}, bytes.Repeat([]byte{0xa0}, 996)...) // a 996-byte frame
	rows := []struct {
		ch, what string
		tail     []byte
	}{
		{session.ChannelECS, "a later frame's 1000 bytes in the same DATA body", later},
		{session.ChannelPlain, "a later frame's 1000 bytes in the same DATA body", later},
		{session.ChannelTLS13, "a later message's len16 ‖ type and 1000-byte body in the same record",
			append([]byte{0x03, 0xe9, session.TypeData}, later...)},
		{session.ChannelTLS13, "a whole CLOSE in the same record", []byte{0x00, 0x01, session.TypeClose}},
	}
	for i, row := range rows {
		t.Run(row.ch+"/"+row.what, func(t *testing.T) {
			_, ln := sessPeerOn(t, row.ch, byte(0x30+i))
			me, _ := MakeIdentity(fixedSeed(byte(0x38 + i)))
			w, wc := d6Session(t, row.ch, ln.Addr().String())
			defer w.Close()
			x0 := wc.n.Load()
			// the unit ends just past (g): by 2 bytes for a CLOSE (3 uncounted), by 500
			// for the rest (1000 or 1003 uncounted)
			target := int64(PreEstablishmentBytes) + int64(len(row.tail))/2 + 1
			pad := 60000
			var framed []byte
			var end int64
			for j := 0; j < 10; j++ {
				framed = d6AuthPadded(t, w, me, pad)
				if end = d6UnitEnd(row.ch, x0, len(framed), len(row.tail)); end == target {
					break
				}
				pad += int(target - end)
			}
			if end != target || end <= PreEstablishmentBytes || end-int64(len(row.tail)) > PreEstablishmentBytes {
				t.Fatalf("layout: unit end %d, %d bytes after the authenticate, (g) %d", end, len(row.tail), PreEstablishmentBytes)
			}
			d6WriteUnits(t, w, framed, row.tail)
			if got := wc.n.Load(); got != end {
				t.Fatalf("layout: %d bytes sent, predicted %d", got, end)
			}
			a, err := readFrameOn(t, w)
			if err != nil || a.status != 200 || a.rid != "auth" {
				t.Fatalf("unit ending at %d, %d of it after the authenticate (counted: %d, within (g)): %s (%v), want 200",
					end, len(row.tail), end-int64(len(row.tail)), a, err)
			}
		})
	}
}

// rawAfter reads the raw transport until it ends or d passes: the bytes that arrived,
// whether it ended, and how.
func rawAfter(w *sessWire, d time.Duration) (int, bool, error) {
	_ = w.Conn.SetReadDeadline(time.Now().Add(d))
	var b [4096]byte
	total := 0
	for {
		n, err := w.Conn.Read(b[:])
		total += n
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return total, false, nil
		}
		return total, true, err
	}
}

// d6Refuse puts a refused `authenticate` on the session and reads its 401 and the
// responder's CLOSE (§4.2, §4.0 Close (2): CLOSE first, then the drain).
func d6Refuse(t *testing.T, w *sessWire, me Identity) {
	t.Helper()
	if _, err := w.Write(p4Refused(t, w.sc.ChannelName(), me)); err != nil {
		t.Fatal(err)
	}
	a, err := readFrameOn(t, w)
	if err != nil || a.status != 401 || a.rid != "auth" {
		t.Fatalf("refused authenticate: %s (%v), want 401 rid=auth", a, err)
	}
	if a, err := readFrameOn(t, w); err != session.ErrPeerClosed {
		t.Fatalf("after the refusal: %s (%v), want the responder's CLOSE", a, err)
	}
}

// K-02c-3 (i): the drain ends AT the initiator's CLOSE, promptly — not at the drain
// deadline (here 20 s) — whatever it discarded first: whole frames, or a frame header
// declaring 1 MiB (past §4.10(a)) followed by bytes that decode as nothing and then the
// CLOSE (the drain assembles no frame, so neither the size nor the decode ends it, and
// the CLOSE is the initiator's CLOSE, not a malformed message). After the CLOSE nothing
// is a transport message; on tls13 the two CLOSEs having crossed, the binding's
// close_notify follows (§4.0 "no byte" excludes it), which shows the CLOSE was read AS
// the initiator's CLOSE. Before DRAFT 6 the partial-frame row ended at the same moment
// but by ErrFailed (a CLOSE mid-frame is malformed) — no close_notify: red on tls13.
func TestD6DrainEndsAtTheInitiatorsClose(t *testing.T) {
	old := drainDeadline
	drainDeadline = 20 * time.Second
	defer func() { drainDeadline = old }()
	whole := append(lenPrefix(bytes.Repeat([]byte{0xa1}, 3000)), bytes.Repeat([]byte{0xa1}, 3000)...)
	partial := append([]byte{0x00, 0x10, 0x00, 0x00}, bytes.Repeat([]byte{0xff}, 5000)...) // declares 1 MiB
	for i, ch := range p4Bindings {
		for _, row := range []struct {
			what string
			in   []byte
		}{
			{"whole frames, then CLOSE", append(append([]byte(nil), whole...), whole...)},
			{"a 1 MiB frame header and undecodable bytes, then CLOSE mid-frame", partial},
		} {
			t.Run(ch+"/"+row.what, func(t *testing.T) {
				p, ln := sessPeerOn(t, ch, byte(0x40+i))
				me, _ := MakeIdentity(fixedSeed(byte(0x48 + i)))
				w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
				defer w.Close()
				d6Refuse(t, w, me)
				if _, err := w.Write(row.in); err != nil {
					t.Fatal(err)
				}
				if _, ended, err := rawAfter(w, 300*time.Millisecond); ended {
					t.Fatalf("the drain ended before the initiator's CLOSE (%v)", err)
				}
				if err := w.sc.SendClose(); err != nil {
					t.Fatal(err)
				}
				sent := time.Now()
				n, ended, err := rawAfter(w, 3*time.Second)
				if !ended || err != io.EOF {
					t.Fatalf("after the initiator's CLOSE: ended=%v (%v) at %v, want the transport ended cleanly at once, not at the drain deadline",
						ended, err, time.Since(sent))
				}
				if ch == session.ChannelTLS13 && n == 0 {
					t.Fatal("tls13: no close_notify after both CLOSEs: the initiator's CLOSE was not read as its CLOSE")
				}
				if ch != session.ChannelTLS13 && n != 0 {
					t.Fatalf("%d bytes after the initiator's CLOSE, want none", n)
				}
			})
		}
	}
}

// K-02c-3 (iii): the drain ends at a message §4.0 ends a session on — one that fails the
// binding's protection (ecs: a forged tag), an unknown type (tls13, plain), a CLOSE with
// a body — promptly, with no further transport message.
func TestD6DrainEndsAtAMessageThatEndsASession(t *testing.T) {
	old := drainDeadline
	drainDeadline = 20 * time.Second
	defer func() { drainDeadline = old }()
	for i, row := range []struct {
		ch, what string
		raw      []byte // written under the binding (tls13: inside TLS; else on the socket)
	}{
		{session.ChannelECS, "a message failing its tag", append([]byte{0x00, 0x20}, bytes.Repeat([]byte{0x77}, 32)...)},
		{session.ChannelTLS13, "an unknown type", []byte{0x00, 0x01, 0x07}},
		{session.ChannelTLS13, "a CLOSE with a body", []byte{0x00, 0x02, session.TypeClose, 0x00}},
		{session.ChannelPlain, "an unknown type", []byte{0x00, 0x01, 0x07}},
		{session.ChannelPlain, "a CLOSE with a body", []byte{0x00, 0x02, session.TypeClose, 0x00}},
	} {
		t.Run(row.ch+"/"+row.what, func(t *testing.T) {
			p, ln := sessPeerOn(t, row.ch, byte(0x50+i))
			me, _ := MakeIdentity(fixedSeed(byte(0x58 + i)))
			w := rawSessionOn(t, row.ch, ln.Addr().String(), p.LocalPeer())
			defer w.Close()
			d6Refuse(t, w, me)
			var err error
			if tc, ok := w.sc.(*session.TLSConn); ok {
				_, err = tc.TLS().Write(row.raw)
			} else {
				_, err = w.Conn.Write(row.raw)
			}
			if err != nil {
				t.Fatal(err)
			}
			n, ended, err := rawAfter(w, 3*time.Second)
			if !ended {
				t.Fatal("the drain read a message §4.0 ends a session on and did not end")
			}
			if row.ch != session.ChannelTLS13 && n != 0 {
				t.Fatalf("%d bytes after it (%v), want none", n, err)
			}
		})
	}
}

// K-02c-3 (v): a draining refused session still counts toward §4.10(e), so when
// MaxUnauthenticatedSessions more arrive it is the oldest, and its drain ends with the
// transport. Held before DRAFT 6; a pin, planted E4.
func TestD6DrainEndsWhenEvicted(t *testing.T) {
	old := drainDeadline
	drainDeadline = 20 * time.Second
	defer func() { drainDeadline = old }()
	p, ln := sessPeerOn(t, session.ChannelECS, 0x60)
	me, _ := MakeIdentity(fixedSeed(0x68))
	w := rawSessionOn(t, session.ChannelECS, ln.Addr().String(), p.LocalPeer())
	defer w.Close()
	d6Refuse(t, w, me)
	if _, ended, err := rawAfter(w, 200*time.Millisecond); ended {
		t.Fatalf("the drain ended on its own (%v)", err)
	}
	var later []net.Conn
	defer func() {
		for _, c := range later {
			_ = c.Close()
		}
	}()
	for j := 0; j < MaxUnauthenticatedSessions; j++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		later = append(later, c)
	}
	if _, ended, _ := rawAfter(w, 3*time.Second); !ended {
		t.Fatalf("%d newer unauthenticated sessions: the draining one was not evicted", MaxUnauthenticatedSessions)
	}
}

// §4.10(f) as DRAFT 6 words it: "time from accept to the responder's decision on the
// session's first `authenticate`". A decision taken inside (f) whose answer is written
// after (f) would have expired — refused or accepted — is answered, and (f) ends
// nothing after it: the refusal and its CLOSE arrive and the drain stays open; the
// accepted session stays open. Red before: (f) closed any session not yet established.
func TestD6FIsMetAtTheDecision(t *testing.T) {
	oldF := AuthenticateDeadline
	AuthenticateDeadline = 300 * time.Millisecond
	afterAuthenticateDecided = func() { time.Sleep(600 * time.Millisecond) }
	defer func() { AuthenticateDeadline, afterAuthenticateDecided = oldF, nil }()
	for i, ch := range p4Bindings {
		for _, accepted := range []bool{false, true} {
			name := ch + "/refused"
			if accepted {
				name = ch + "/accepted"
			}
			t.Run(name, func(t *testing.T) {
				p, ln := sessPeerOn(t, ch, byte(0x70+i))
				me, _ := MakeIdentity(fixedSeed(byte(0x78 + i)))
				w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
				defer w.Close()
				if !accepted {
					d6Refuse(t, w, me)
				} else {
					f := authFrame(t, w, me, "auth")
					if _, err := w.Write(append(lenPrefix(f), f...)); err != nil {
						t.Fatal(err)
					}
					if a, err := readFrameOn(t, w); err != nil || a.status != 200 {
						t.Fatalf("accepted authenticate decided inside (f): %s (%v), want 200", a, err)
					}
				}
				if _, ended, err := rawAfter(w, 400*time.Millisecond); ended {
					t.Fatalf("the session ended after the decision, by (f) (%v)", err)
				}
			})
		}
	}
}

// P7-a (§4.2, §4.0 "no byte", DRAFT 6): before establishment, after the responder's first
// frame, a CLOSE and nothing else → the transport ends with no transport message: never
// a CLOSE in reply, no frame (and no close_notify on tls13: no CLOSE was sent). And a
// CLOSE the initiator sends before it has read the responder's first frame: that frame,
// then the same. Held before DRAFT 6; a pin, planted E6.
func TestD6P7aCloseBeforeTheAuthenticateNoByte(t *testing.T) {
	for i, ch := range p4Bindings {
		t.Run(ch+"/after the first frame", func(t *testing.T) {
			p, ln := sessPeerOn(t, ch, byte(0xB0+i))
			w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
			defer w.Close()
			if err := w.sc.SendClose(); err != nil {
				t.Fatal(err)
			}
			n, ended, err := rawAfter(w, 3*time.Second)
			if !ended || n != 0 {
				t.Fatalf("CLOSE before the authenticate: %d bytes, ended=%v (%v), want the transport ended with none", n, ended, err)
			}
		})
		t.Run(ch+"/sent before the first frame was read", func(t *testing.T) {
			_, ln := sessPeerOn(t, ch, byte(0xB8+i))
			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
			var sc session.Channel
			switch ch {
			case session.ChannelTLS13:
				sc, err = session.InitiateTLS13(raw, -1)
			case session.ChannelPlain:
				sc, err = session.InitiatePlain(raw, -1)
			default:
				sc, err = session.Initiate(raw, -1)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := sc.SendClose(); err != nil {
				t.Fatal(err)
			}
			sc.BeginFrame()
			if _, _, err := readFrameDeclared(sc); err != nil {
				t.Fatalf("the responder's first frame: %v", err)
			}
			sc.BeginFrame()
			if _, _, err := readFrameDeclared(sc); err == nil || err == session.ErrPeerClosed {
				t.Fatalf("after the first frame: %v, want the transport ended with no CLOSE and no frame", err)
			}
		})
	}
}

// Keystone's reading of PROPOSAL-POST-0.8.3.42-A DRAFT 6 §4.2 (K-02d-1, 2026-12-02): the
// declared drain deadline runs FROM THE DECISION on a refused first `authenticate` — one
// budget for writing the coded refusal, writing the responder's CLOSE and the drain — and
// is not restarted when the drain begins. With the drain deadline at 600 ms and the
// refusal's write held 400 ms past the decision (the test seam), an initiator that reads
// the refusal and the CLOSE and never sends its own: the refusal and the CLOSE arrive,
// and the transport ends by the deadline measured from the decision (here: under 850 ms
// of it), not 600 ms after the drain began (~1000 ms). Red before (the deadline was set
// at the drain's start).
func TestD6DrainDeadlineRunsFromTheDecision(t *testing.T) {
	oldD := drainDeadline
	drainDeadline = 600 * time.Millisecond
	decided := make(chan time.Time, 1)
	afterAuthenticateDecided = func() {
		decided <- time.Now()
		time.Sleep(400 * time.Millisecond)
	}
	defer func() { drainDeadline, afterAuthenticateDecided = oldD, nil }()
	for i, ch := range p4Bindings {
		t.Run(ch, func(t *testing.T) {
			p, ln := sessPeerOn(t, ch, byte(0xC0+i))
			me, _ := MakeIdentity(fixedSeed(byte(0xC8 + i)))
			w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
			defer w.Close()
			d6Refuse(t, w, me) // the coded refusal, then the CLOSE: both inside the budget
			var at time.Time
			select {
			case at = <-decided:
			default:
				t.Fatal("the decision seam never ran")
			}
			ended, err := rawEnded(w, 3*time.Second)
			end := time.Since(at)
			if !ended {
				t.Fatalf("the drain still open %v after the decision", end)
			}
			if end > 850*time.Millisecond {
				t.Fatalf("the transport ended %v after the decision (%v), want by the 600 ms drain deadline measured from the decision", end, err)
			}
		})
	}
}
