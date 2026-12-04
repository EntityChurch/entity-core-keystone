package peer

// Q-5 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — an invalid path before
// establishment is 400 invalid_path (the post-0.8.3.23 proposal's P-5; operator
// accepted 2026-10-03). A pre-establishment non-connect EXECUTE whose canonicalized
// path fails validate_absolute_path → 400 invalid_path, evaluated before
// authentication and before the foreign-namespace row. Established: SINCE
// post-0.8.3.24 rev 1 X-2 (2026-10-05) the address is read before verify_request there
// too, so an invalid path with a bad signature is 400 invalid_path (it was 401).
// DRIVEN OVER A SOCKET.
//
// BEFORE (2026-10-03, HEAD in a scratch copy): pre-establishment `/foo/system/tree` and
// the SHA-256-form first segment answered 401 authentication_failed — the keystone's
// former reading, which P-5 reverses.
//
// PLANTS (each must redden TestQ5InvalidPathPreEstablishment):
//   P5a the invalid-path test below the verdict on pre-est → row 1 goes 401
//   P5b (retired by X-2: the arm now applies in every state; X2p is its inverse)

import (
	"net"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func TestQ5InvalidPathPreEstablishment(t *testing.T) {
	responder, err := NewPeer(fixedSeed(0xB5))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	me, _ := MakeIdentity(fixedSeed(0xB6))
	other, _ := MakeIdentity(fixedSeed(0xB7))
	local := responder.LocalPeer()

	// ── pre-establishment: a raw connection that never handshakes; unsigned EXECUTEs.
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	preRows := []struct {
		what, uri string
		status    uint64
		code      string
	}{
		{"pre-est /foo/system/tree", "/foo/system/tree", 400, "invalid_path"},
		{"pre-est Ed25519 SHA-256-form first segment", "/" + sha256Form(responder.identity) + "/system/tree", 400, "invalid_path"},
		{"pre-est dot-relative", "./system/tree", 400, "invalid_path"},
		{"pre-est own namespace", "/" + local + "/system/tree", 401, "authentication_failed"},
		{"pre-est own namespace, relative", "system/tree", 401, "authentication_failed"},
		{"pre-est canonical foreign", "/" + other.PeerID() + "/system/tree", 400, "invalid_request"},
		{"pre-est no-declared-form foreign (go's fixture, P-3)", "/" + uasFixture + "/system/tree", 400, "invalid_request"},
	}
	for i, r := range preRows {
		rid := "q5-" + itoa(i)
		a := rxSend(t, raw, frameOf(t, NewEnvelope(MakeExecute(rid, r.uri, "get", EmptyParams()))))
		if !a.got || a.status != r.status || a.code != r.code || a.rid != rid {
			t.Errorf("%s (%s): %s, want %d %s rid=%s", r.what, r.uri, a, r.status, r.code, rid)
		}
	}

	// ── established.
	cc, err := Dial("127.0.0.1", ln.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	if err := cc.Handshake(me); err != nil {
		t.Fatal(err)
	}
	// A BAD SIGNATURE on an invalid path: the address answers first — 400 invalid_path (X-2).
	badSig := func(uri string) Envelope {
		exec := MakeExecute(cc.nextRequestID(), uri, "get", EmptyParams(),
			withAuthor(me.IdentityHash()), withCapability(cc.capability.Hash))
		good := me.SignEntity(exec)
		sigBytes, _ := good.Bytes("signature")
		forged := append([]byte(nil), sigBytes...)
		forged[0] ^= 0xff
		sig := mustEntity("system/signature", cbor.NewMap(
			cbor.Entry("target", cbor.Bytes(exec.Hash)),
			cbor.Entry("signer", cbor.Bytes(me.IdentityHash())),
			cbor.Entry("algorithm", cbor.Text("ed25519")),
			cbor.Entry("signature", cbor.Bytes(forged)),
		))
		r, ok := cc.send(NewEnvelope(exec, cc.capability, cc.granterPeer, me.PeerEntity(), cc.capSignature, sig))
		if !ok {
			t.Fatal("no response")
		}
		return r
	}
	for _, uri := range []string{"/foo/system/tree", "/" + sha256Form(responder.identity) + "/system/tree"} {
		if r := badSig(uri); ResponseStatus(r) != 400 || responseCode(r) != "invalid_path" {
			t.Errorf("established, bad signature, invalid path %s: %d %q, want 400 invalid_path (X-2)", uri, ResponseStatus(r), responseCode(r))
		}
		// valid signature, same invalid path → 400 invalid_path
		if r, ok := cc.Execute(me, uri, "get", EmptyParams()); !ok || ResponseStatus(r) != 400 || responseCode(r) != "invalid_path" {
			t.Errorf("established, valid, invalid path %s: %d %q, want 400 invalid_path", uri, ResponseStatus(r), responseCode(r))
		}
	}
	// Antecedent: the bad-signature construction is refused on a VALID path too (it
	// is the signature, not the path, that answers), and the good one dispatches.
	if r := badSig("/" + local + "/system/tree"); ResponseStatus(r) != 401 {
		t.Errorf("antecedent: bad signature on a valid path answered %d, want 401", ResponseStatus(r))
	}
	if r, ok := cc.Execute(me, "/"+local+"/system/tree", "get", EmptyParams()); !ok || ResponseStatus(r) == 400 || ResponseStatus(r) == 401 {
		t.Errorf("antecedent: a valid request on a valid path answered %d", ResponseStatus(r))
	}
}
