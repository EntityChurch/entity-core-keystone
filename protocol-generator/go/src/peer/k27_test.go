package peer

// K-27-1 (carried-request DRAFT 3 §3, §3a, F110/F114; entity-core-protocol 22bdf3b):
// structure before signature, and a refusal that names a request_id and no `request`.
//
// PLANTS (each must redden a named test):
//   UR1 drop the executeFieldsTyped refusal in readLoop     → TestUndecodedRootRefusedWithRequestIDOnly
//   UR2 drop the id-only arm in routeResponse               → TestCallerMatchesAnIDOnlyRefusal ("control")
//   UR3 id-only arm without the exactly-one test           → TestCallerMatchesAnIDOnlyRefusal ("two outstanding")

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// An unsigned EXECUTE whose operation is an integer: a valid entity that does not type
// as an EXECUTE. Structure is judged before the signature, so it is 400, not 401, and
// the refusal carries the request_id it could read, no `request`, signed (go's oracle
// row session_undecoded_root_refused_with_request_id).
func TestUndecodedRootRefusedWithRequestIDOnly(t *testing.T) {
	for _, ch := range threeChannels {
		p, ln := sessPeerOn(t, ch, 0x75)
		me, _ := MakeIdentity(fixedSeed(0x76))
		w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
		auth := authEntity(authFields(me))
		exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
		f := frameOf(t, Envelope{Root: exec, Included: proofIncludedOn(ch, me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)})
		_, _ = w.Write(append(lenPrefix(f), f...))
		if st, _ := readEnvOn(t, w).Root.Uint("status"); st != 200 {
			t.Fatalf("%s: authenticate %d", ch, st)
		}
		bad := mustEntity("system/protocol/execute", cbor.NewMap(
			cbor.Entry("request_id", cbor.Text("ur-1")),
			cbor.Entry("uri", cbor.Text("/"+p.LocalPeer()+"/system/tree")),
			cbor.Entry("operation", cbor.Uint(5))))
		f = frameOf(t, NewEnvelope(bad))
		_, _ = w.Write(append(lenPrefix(f), f...))
		env := readEnvOn(t, w)
		st, _ := env.Root.Uint("status")
		rid, _ := env.Root.Text("request_id")
		if st != 400 || rid != "ur-1" {
			t.Errorf("%s: answered %d with request_id %q, want 400 carrying ur-1", ch, st, rid)
		}
		if _, has := env.Root.Bytes("request"); has {
			t.Errorf("%s: the refusal names a request", ch)
		}
		sig, ok := findSignatureBy(env.Root.Hash, p.identity.IdentityHash(), env.Included)
		if !ok || !VerifySignature(sig, p.identity.PeerEntity()) {
			t.Errorf("%s: not signed by the responder", ch)
		}
		_ = w.Close()
	}
}

// idOnly is a refusal carrying req's request_id and no `request`, signed by signer.
func idOnly(req Envelope, status uint64, signer *Identity) []byte {
	id, _ := req.Root.Text("request_id")
	b, _ := FrameOfEnvelope((&transportIO{signer: signer}).sealResponse(NewEnvelope(MakeResponse(id, status, ErrorResult("invalid_request", ""))), nil))
	return b
}

// F114 at the caller: an id-only answer ends a wait only when it is a refusal, signed by
// the session's peer, and exactly one outstanding request carries its request_id.
func TestCallerMatchesAnIDOnlyRefusal(t *testing.T) {
	other, _ := MakeIdentity(fixedSeed(0x77))
	for _, row := range []struct {
		what   string
		answer func(req Envelope) []byte
		accept bool
	}{
		{"control: a signed id-only 400", func(r Envelope) []byte { return idOnly(r, 400, &rhRemote) }, true},
		{"an id-only 200", func(r Envelope) []byte { return idOnly(r, 200, &rhRemote) }, false},
		{"an id-only 400 signed by another key", func(r Envelope) []byte { return idOnly(r, 400, &other) }, false},
		{"an id-only 400, unsigned", func(r Envelope) []byte { return idOnly(r, 400, nil) }, false},
	} {
		tio, remote := rhPipe(t)
		go func() {
			payload, err := ReadFrame(remote)
			if err != nil {
				return
			}
			req, _ := EnvelopeOfFrame(payload)
			_ = WriteFrame(remote, row.answer(req))
		}()
		resp, ok, timedOut := tio.outboundWithin(rhRequest("rq-id"), 400*time.Millisecond)
		st, _ := resp.Root.Uint("status")
		if row.accept && (!ok || timedOut || st != 400) {
			t.Errorf("%s: not accepted (ok=%v timedOut=%v status=%d)", row.what, ok, timedOut, st)
		}
		if !row.accept && !timedOut {
			t.Errorf("%s: accepted, want discarded", row.what)
		}
	}

	// Two outstanding requests under one request_id (two authors may choose the same
	// one): the id-only refusal matches neither.
	tio, remote := rhPipe(t)
	go func() {
		var first Envelope
		for i := 0; i < 2; i++ {
			payload, err := ReadFrame(remote)
			if err != nil {
				return
			}
			first, _ = EnvelopeOfFrame(payload)
		}
		_ = WriteFrame(remote, idOnly(first, 400, &rhRemote))
	}()
	a := rhRequest("rq-dup")
	b := NewEnvelope(MakeExecute("rq-dup", "x", "other", EmptyParams()))
	if bytes.Equal(a.Root.Hash, b.Root.Hash) {
		t.Fatal("the two requests share a hash; the row does not test the exactly-one rule")
	}
	var wg sync.WaitGroup
	for _, req := range []Envelope{a, b} {
		wg.Add(1)
		go func(req Envelope) {
			defer wg.Done()
			if _, _, timedOut := tio.outboundWithin(req, 500*time.Millisecond); !timedOut {
				t.Errorf("two outstanding: an id-only refusal ended a wait")
			}
		}(req)
	}
	wg.Wait()
}
