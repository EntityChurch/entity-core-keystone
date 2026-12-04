package peer

// Q-8 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — the policy path's Base58 form
// is a peer-id (the post-0.8.3.23 proposal's P-8). `configure`'s `peer_pattern` is
// exactly one of §6.2's three forms: `default`, the hex form, a Base58 peer-id. A
// Base58 value that decodes and is not is_canonical_peer_id → 400
// unsupported_key_type; anything that is none of the three → 400 invalid_request;
// `invalid_peer_pattern` (defined in no spec) is never emitted. DRIVEN OVER THE WIRE
// (open-grants responder, so the caller's capability covers configure).
//
// BEFORE (2026-10-03, HEAD in a scratch copy): the Ed25519 SHA-256 form and go's
// 0x00-keyed fixture were STORED (200); `00abc*`, `a/b` and `""` answered 400
// invalid_peer_pattern.
//
// PLANTS (each must redden TestQ8PolicyPatternForms):
//   P8a accept a decoding non-canonical form → the SHA-256-form row goes 200
//   P8b the old code (invalid_peer_pattern)  → the three none-of-the-forms rows

import (
	"strings"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func TestQ8PolicyPatternForms(t *testing.T) {
	responder, err := NewPeer(fixedSeed(0xF8), WithOpenGrants())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	me, _ := MakeIdentity(fixedSeed(0xF9))
	x, _ := MakeIdentity(fixedSeed(0xFA))
	cc, err := Dial("127.0.0.1", ln.Port(), responder.LocalPeer())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	if err := cc.Handshake(me); err != nil {
		t.Fatal(err)
	}
	uri := "/" + responder.LocalPeer() + "/system/capability"
	for _, r := range []struct {
		what, pattern string
		status        uint64
		code          string
	}{
		{"canonical Ed25519", x.PeerID(), 200, ""},
		{"Ed25519 SHA-256 form", sha256Form(x), 400, "unsupported_key_type"},
		{"0x00-keyed decoding Base58 (go's fixture)", uasFixture, 400, "unsupported_key_type"},
		{"partial prefix 00abc*", "00abc*", 400, "invalid_request"},
		{"a slash a/b", "a/b", 400, "invalid_request"},
		{"the empty string", "", 400, "invalid_request"},
		{"Base58 that does not decode (one char)", "z", 400, "invalid_request"},
		{"default", "default", 200, ""},
		// RE-POINTED by post-0.8.3.24 rev 1 X-1 (2026-10-05): the hex form is `00` + 64
		// lowercase hex; "ab"×33 was STORED here as "a valid hex form".
		{"a valid hex form (00 + 64 hex)", "00" + strings.Repeat("ab", 32), 200, ""},
		{"66 lowercase hex not 00-prefixed", strings.Repeat("ab", 33), 400, "invalid_request"},
	} {
		params := mustEntity("system/capability/policy-entry", cbor.NewMap(
			cbor.Entry("peer_pattern", cbor.Text(r.pattern)), cbor.Entry("grants", valList())))
		resp, ok := cc.Execute(me, uri, "configure", params)
		if !ok {
			t.Fatalf("%s: no response", r.what)
		}
		s, c := ResponseStatus(resp), responseCode(resp)
		if s != r.status || c != r.code {
			t.Errorf("configure peer_pattern %s (%q): %d %q, want %d %q", r.what, r.pattern, s, c, r.status, r.code)
		}
		if c == "invalid_peer_pattern" {
			t.Errorf("configure peer_pattern %s: emitted invalid_peer_pattern (defined in no spec)", r.what)
		}
	}
}
