package peer

// K-27-1, K-28-1 (carried-request DRAFT 4 §3, §3a, F110/F114/F117; entity-core-protocol
// 3793616): structure before signature; a root whose hash can be computed is named by
// that hash, recomputed; a root nobody can hash is named by its request_id alone.
//
// PLANTS (each must redden a named test):
//   UR1 drop the executeFieldsTyped refusal in readLoop     → TestRootNotAnExecuteNamedByItsHash
//   UR2 drop the id-only arm in routeResponse               → TestCallerMatchesAnIDOnlyRefusal ("control")
//   UR3 id-only arm without the exactly-one test           → TestCallerMatchesAnIDOnlyRefusal ("two outstanding")
//   UR4 name a refusal by nil (DRAFT 3), not refusedRootHash → TestRootNotAnExecuteNamedByItsHash, TestRefusedRootNamedByItsRecomputedHash
//   UR5 name it by the CARRIED content_hash                  → TestRefusedRootNamedByItsRecomputedHash
//   UR6 refusedRootHash hashes a typeless root as type ""    → TestUnhashableRootRefusedWithRequestID

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// authedRaw opens a raw session on ch to a fresh peer and completes authenticate.
func authedRaw(t *testing.T, ch string, seed byte) (*Peer, *sessWire) {
	t.Helper()
	p, ln := sessPeerOn(t, ch, seed)
	me, _ := MakeIdentity(fixedSeed(seed + 1))
	w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
	auth := authEntity(authFields(me))
	exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
	f := frameOf(t, Envelope{Root: exec, Included: proofIncludedOn(ch, me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)})
	_, _ = w.Write(append(lenPrefix(f), f...))
	if st, _ := readEnvOn(t, w).Root.Uint("status"); st != 200 {
		t.Fatalf("%s: authenticate %d", ch, st)
	}
	return p, w
}

// sendRaw writes an envelope {root, included: {}} whose root map is given verbatim.
func sendRaw(t *testing.T, w *sessWire, root cbor.Value) {
	t.Helper()
	f, err := cbor.Encode(cbor.NewMap(cbor.Entry("root", root), cbor.Entry("included", cbor.NewMap())))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(append(lenPrefix(f), f...))
}

// refusal reads one response and checks it is a signed 400 carrying wantID; it returns
// the `request` it names, or nil.
func refusal(t *testing.T, ch string, p *Peer, w *sessWire, wantID string) []byte {
	t.Helper()
	env := readEnvOn(t, w)
	st, _ := env.Root.Uint("status")
	rid, _ := env.Root.Text("request_id")
	if st != 400 || rid != wantID {
		t.Errorf("%s: answered %d with request_id %q, want 400 carrying %s", ch, st, rid, wantID)
	}
	sig, ok := findSignatureBy(env.Root.Hash, p.identity.IdentityHash(), env.Included)
	if !ok || !VerifySignature(sig, p.identity.PeerEntity()) {
		t.Errorf("%s: not signed by the responder", ch)
	}
	req, _ := env.Root.Bytes("request")
	return req
}

// An unsigned EXECUTE whose operation is an integer: a valid entity that does not type
// as an EXECUTE. Structure is judged before the signature, so it is 400, not 401, and
// under F117 the refusal names the root's hash and its request_id, signed (go's oracle
// row session_root_not_an_execute_named_by_its_hash).
func TestRootNotAnExecuteNamedByItsHash(t *testing.T) {
	for _, ch := range threeChannels {
		p, w := authedRaw(t, ch, 0x75)
		bad := mustEntity("system/protocol/execute", cbor.NewMap(
			cbor.Entry("request_id", cbor.Text("ur-1")),
			cbor.Entry("uri", cbor.Text("/"+p.LocalPeer()+"/system/tree")),
			cbor.Entry("operation", cbor.Uint(5))))
		f := frameOf(t, NewEnvelope(bad))
		_, _ = w.Write(append(lenPrefix(f), f...))
		if req := refusal(t, ch, p, w, "ur-1"); !bytes.Equal(req, bad.Hash) {
			t.Errorf("%s: the refusal names request %x, want the root's hash %x", ch, req, bad.Hash)
		}
		_ = w.Close()
	}
}

// F117: a root refused for its hash is named by the hash RECOMPUTED over {type, data},
// never by the content_hash it carried, which is why it was refused.
func TestRefusedRootNamedByItsRecomputedHash(t *testing.T) {
	for _, ch := range threeChannels {
		p, w := authedRaw(t, ch, 0x77)
		data := cbor.NewMap(
			cbor.Entry("request_id", cbor.Text("hm-1")),
			cbor.Entry("uri", cbor.Text("/"+p.LocalPeer()+"/system/tree")),
			cbor.Entry("operation", cbor.Text("get")))
		want := mustEntity("system/protocol/execute", data).Hash
		wrong := append([]byte{0x00}, bytes.Repeat([]byte{0xab}, 32)...)
		sendRaw(t, w, cbor.NewMap(
			cbor.Entry("type", cbor.Text("system/protocol/execute")),
			cbor.Entry("data", data),
			cbor.Entry("content_hash", cbor.Bytes(wrong))))
		if req := refusal(t, ch, p, w, "hm-1"); !bytes.Equal(req, want) {
			t.Errorf("%s: names request %x, want the recomputed hash %x", ch, req, want)
		}
		_ = w.Close()
	}
}

// F117's id-only arm, reached by py's construction: a root with `data` and no `type`
// has no hash anybody can compute, and its request_id still reads. Driven with no
// content_hash and with one that cannot bind (go's row
// session_unhashable_root_refused_with_request_id): a signed 400, the id, no `request`.
func TestUnhashableRootRefusedWithRequestID(t *testing.T) {
	for _, ch := range threeChannels {
		for _, carry := range []bool{false, true} {
			p, w := authedRaw(t, ch, 0x79)
			data := cbor.NewMap(
				cbor.Entry("request_id", cbor.Text("nt-1")),
				cbor.Entry("uri", cbor.Text("/"+p.LocalPeer()+"/system/tree")),
				cbor.Entry("operation", cbor.Text("get")))
			root := cbor.NewMap(cbor.Entry("data", data))
			if carry {
				root = cbor.NewMap(cbor.Entry("data", data),
					cbor.Entry("content_hash", cbor.Bytes(append([]byte{0x00}, bytes.Repeat([]byte{0xcd}, 32)...))))
			}
			sendRaw(t, w, root)
			if req := refusal(t, ch, p, w, "nt-1"); req != nil {
				t.Errorf("%s (content_hash carried: %v): names request %x; a root with no type has no hash", ch, carry, req)
			}
			_ = w.Close()
		}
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
