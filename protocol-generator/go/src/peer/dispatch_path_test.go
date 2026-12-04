package peer

// Cohort reconciliation (2026-10-02) of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23, R1 —
// §1.4 dispatch_path / §6.5: inbound wire dispatch runs the FULL
// validate_absolute_path on the canonicalized uri path, BEFORE the peer_id check and
// handler resolution; an error is 400 invalid_path. (It ran AFTER verify_request until
// post-0.8.3.24 rev 1 X-2, 2026-10-05: now before it, in every connection state.)
//
// BEFORE (driven): `/foo/system/tree` answered 404 handler_not_found — runChain
// consumed only NEVER_MATCH and the 0.8.3.21 form arm, so a first segment that is
// not a peer_id read as LOCAL and went on to handler resolution.
//
// PLANT D1 (runChain stops consuming validate_absolute_path past NEVER_MATCH and
// the form arm) → TestReconWireDispatchPathIsValidated.

import "testing"

func reconWirePeer(t *testing.T) (*Peer, Identity, *ClientConnection, func()) {
	t.Helper()
	responder, err := NewPeer(fixedSeed(0x85))
	if err != nil {
		t.Fatal(err)
	}
	initiator, _ := MakeIdentity(fixedSeed(0x86))
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := Dial("127.0.0.1", ln.Port(), responder.LocalPeer())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	if err := cc.Handshake(initiator); err != nil {
		cc.Close()
		ln.Close()
		t.Fatal(err)
	}
	return responder, initiator, cc, func() { cc.Close(); ln.Close() }
}

func TestReconWireDispatchPathIsValidated(t *testing.T) {
	responder, initiator, cc, done := reconWirePeer(t)
	defer done()
	other, _ := MakeIdentity(fixedSeed(0x87))
	for _, c := range []struct{ what, uri string }{
		{"first segment not a peer_id", "/foo/system/tree"},
		{"schemed, first segment not a peer_id", "entity://foo/system/tree"},
		{"dot-relative", "./system/tree"},
		{"46-char non-canonical first segment (the responder)", "/" + sha256Form(responder.identity) + "/system/tree"},
		{"46-char non-canonical first segment (another peer)", "/" + sha256Form(other) + "/system/tree"},
	} {
		r, ok := cc.Execute(initiator, c.uri, "get", EmptyParams())
		if !ok {
			t.Fatalf("%s: no response", c.what)
		}
		if s, code := ResponseStatus(r), responseCode(r); s != 400 || code != "invalid_path" {
			t.Errorf("%s (%s): %d %q, want 400 invalid_path", c.what, c.uri, s, code)
		}
	}
	// Antecedents: the canonical spelling dispatches, and a VALID foreign path keeps
	// its own refusal (the peer_id check, not invalid_path).
	if r, ok := cc.Execute(initiator, "/"+responder.LocalPeer()+"/system/tree", "get", EmptyParams()); !ok || ResponseStatus(r) == 400 {
		t.Errorf("antecedent: canonical uri answered %d", ResponseStatus(r))
	}
	if r, ok := cc.Execute(initiator, "/"+other.PeerID()+"/system/tree", "get", EmptyParams()); !ok ||
		ResponseStatus(r) != 400 || responseCode(r) != "invalid_request" {
		t.Errorf("antecedent: foreign canonical uri answered %d %q, want 400 invalid_request", ResponseStatus(r), responseCode(r))
	}
}

// An UNAUTHENTICATED (unsigned) request on an established connection with an invalid
// path: RE-POINTED by post-0.8.3.24 rev 1 X-2 (2026-10-05). The address is read before
// verify_request in every state, so it is 400 invalid_path; it was 401 ("validate_
// absolute_path runs after verify_request"). The path is a property of the frame —
// no authentication state makes it valid.
func TestReconWireUnauthenticatedInvalidPathIs400(t *testing.T) {
	_, _, cc, done := reconWirePeer(t)
	defer done()
	for _, uri := range []string{"/foo/system/tree", "./system/tree"} {
		exec := MakeExecute(cc.nextRequestID(), uri, "get", EmptyParams()) // no author, no signature
		r, ok := cc.send(NewEnvelope(exec))
		if !ok {
			t.Fatalf("%s: no response", uri)
		}
		if s, c := ResponseStatus(r), responseCode(r); s != 400 || c != "invalid_path" {
			t.Errorf("unauthenticated %s: %d %q, want 400 invalid_path", uri, s, c)
		}
	}
}
