package peer

// PROPOSAL-POST-0.8.3.42-A DRAFT 3, P4 (§4.2, §4.10(g)): what is pipelined behind an
// `authenticate` is judged after it. (g) counts the session's input from its first byte,
// the binding's exchange included, up to the end of the first `authenticate` frame; what
// follows — the rest of the transport message carrying its tail included — is neither
// counted nor acted on until that `authenticate` is decided. Accepted: it is a frame on
// the established session. Refused: the coded refusal, then the drain and CLOSE.
//
// The defect these rows pin (wire probe, ecs): an `authenticate` and, in the SAME
// transport message, the start of an ~80 KiB frame taking the input past 64 KiB. The
// peer ended the transport without answering the `authenticate`: the bound was enforced
// on raw reads, so the message carrying the `authenticate`'s tail could not be read whole.
//
// PLANTS (each must redden a named test):
//   P1 enforce (g) on raw reads again (limit = preLimit after the exchange)
//        → TestP4PipelinedPastBoundAccepted, TestP4PipelinedPastBoundRefused
//   P2 drop the frame-end check in preEstablishment → TestP4AuthenticatePastBoundNoByte

import (
	"bytes"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

var p4Bindings = []string{session.ChannelECS, session.ChannelTLS13, session.ChannelPlain}

// p4Big is a framed EXECUTE of ~80 KiB that is not canonical ECF (its top-level map is
// indefinite-length): on an established session it is answered 400 non_canonical_ecf.
func p4Big(t *testing.T) []byte {
	t.Helper()
	params := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("pad", cbor.Bytes(bytes.Repeat([]byte{0x5a}, 80*1024)))))
	b := frameOf(t, NewEnvelope(MakeExecute("piped", "system/protocol/connect", "renew", params)))
	if b[0]&0xe0 != 0xa0 || b[0]&0x1f > 23 {
		t.Fatalf("envelope head %#x, want a small definite map", b[0])
	}
	b = append(append([]byte{0xbf}, b[1:]...), 0xff)
	return append(lenPrefix(b), b...)
}

// An accepted `authenticate` and, in its transport message, the start of a frame taking
// the input past (g): the `authenticate` is answered 200, and the pipelined frame is
// judged on the established session (400 non_canonical_ecf).
func TestP4PipelinedPastBoundAccepted(t *testing.T) {
	for i, ch := range p4Bindings {
		t.Run(ch, func(t *testing.T) {
			p, ln := sessPeerOn(t, ch, byte(0x40+i))
			me, _ := MakeIdentity(fixedSeed(byte(0x48 + i)))
			w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
			defer w.Close()
			auth := authFrame(t, w, me, "auth")
			big := p4Big(t)
			if len(auth)+4+len(big) <= PreEstablishmentBytes {
				t.Fatal("the pipelined frame does not take the input past (g)")
			}
			go w.Write(append(append(lenPrefix(auth), auth...), big...)) // one write: the authenticate's tail shares a DATA message with the big frame
			a, err := readFrameOn(t, w)
			if err != nil || a.status != 200 || a.rid != "auth" {
				t.Fatalf("authenticate pipelined ahead of a frame past (g): %s (%v), want 200 rid=auth", a, err)
			}
			a, err = readFrameOn(t, w)
			if err != nil || a.status != 400 || a.code != "non_canonical_ecf" {
				t.Fatalf("the pipelined frame on the established session: %s (%v), want 400 non_canonical_ecf", a, err)
			}
		})
	}
}

// A refused `authenticate`, same shape: the 401 arrives, then the CLOSE; nothing answers
// the pipelined bytes.
func TestP4PipelinedPastBoundRefused(t *testing.T) {
	for i, ch := range p4Bindings {
		t.Run(ch, func(t *testing.T) {
			p, ln := sessPeerOn(t, ch, byte(0x50+i))
			me, _ := MakeIdentity(fixedSeed(byte(0x58 + i)))
			w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
			defer w.Close()
			auth := authEntity(authFields(me))
			exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
			bad := frameOf(t, Envelope{Root: exec, Included: proofIncludedOn(ch, me, me.PeerID(), "initiator", randomBytes(32), auth.Hash)})
			go w.Write(append(append(lenPrefix(bad), bad...), p4Big(t)...))
			a, err := readFrameOn(t, w)
			if err != nil || a.status != 401 || a.rid != "auth" {
				t.Fatalf("refused authenticate pipelined ahead of a frame past (g): %s (%v), want 401 rid=auth", a, err)
			}
			if a, err := readFrameOn(t, w); err != session.ErrPeerClosed {
				t.Errorf("after the refusal: %s (%v), want the responder's CLOSE and nothing else", a, err)
			}
		})
	}
}

// Control: an `authenticate` whose OWN end lies past (g) ends the session with no byte —
// no response, no CLOSE — on every binding.
func TestP4AuthenticatePastBoundNoByte(t *testing.T) {
	for i, ch := range p4Bindings {
		t.Run(ch, func(t *testing.T) {
			p, ln := sessPeerOn(t, ch, byte(0x60+i))
			me, _ := MakeIdentity(fixedSeed(byte(0x68 + i)))
			w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
			defer w.Close()
			fields := authFields(me)
			fields["pad"] = cbor.Bytes(bytes.Repeat([]byte{0x5a}, PreEstablishmentBytes))
			auth := authEntity(fields)
			exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
			f := frameOf(t, Envelope{Root: exec, Included: proofIncludedOn(ch, me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)})
			go w.Write(append(lenPrefix(f), f...))
			if a, err := readFrameOn(t, w); err == nil || err == session.ErrPeerClosed {
				t.Fatalf("an authenticate ending past (g): %s (%v), want the session ended with no byte", a, err)
			}
		})
	}
}
