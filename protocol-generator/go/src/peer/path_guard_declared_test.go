package peer

// Q-3 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — §5.4's 0.8.3.21 guard reads
// the DECLARED form (the post-0.8.3.23 proposal's P-3): validate_absolute_path refuses
// a first segment that decodes (§7.4), whose key_type has a declared canonical form
// (§1.5's table at 0.8.3.23: 0x01–0x0A and 0xFE, Reserved codes included), and whose
// hash_type is not that form. A key_type with no declared form is left to is_peer_id.
// is_canonical_peer_id does NOT change (allocated = 0x01/0x02/0x03).
//
// BEFORE (the literal guard, `!isCanonicalPeerID`): rows (a), (d) and the 0xFE-canonical
// half of (e) answered 400 invalid_path.
//
// PLANTS (each must redden a named test):
//   Q3a the literal guard (!isCanonicalPeerID)  → (a), (d), (e-pass) in both tests
//   Q3b no guard                                → (b), (c), (e-refuse) in both tests
//   Q3c declared set = allocated only           → (c), (e-refuse) in both tests

import (
	"bytes"
	"crypto/sha256"
	"testing"

	entitycore "github.com/entity-core/entity-core-protocol-go"
)

// go's check-set fixture (universal_address_space.go uasFixturePeerID): key_type 0x00,
// hash_type 0x38. Never a peer-id; addressable as a path.
const uasFixture = "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z"

type q3Row struct {
	id      string
	what    string
	segment string
	valid   bool // passes validate_absolute_path
}

func q3Rows(t *testing.T, local Identity) []q3Row {
	t.Helper()
	d32 := bytes.Repeat([]byte{0x42}, 32)
	sha := func(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
	form := func(kt, ht uint64, dg []byte) string {
		return entitycore.PeerID{KeyType: kt, HashType: ht, Digest: dg}.Format()
	}
	rows := []q3Row{
		{"a", "go's fixture 0x00/0x38 (no declared form)", uasFixture, true},
		{"b", "Ed25519 SHA-256 form (declared 0x00)", sha256Form(local), false},
		{"c", "0x04 Reserved (declared 0x00) with hash_type 0x01", form(0x04, 0x01, sha(d32)), false},
		{"c'", "0x04 Reserved in its declared form 0x00 (addressable)", form(0x04, 0x00, d32), true},
		{"d", "0x0B (no declared form) with hash_type 0x01", form(0x0B, 0x01, sha(d32)), true},
		{"d'", "0x0B (no declared form) with hash_type 0x00", form(0x0B, 0x00, d32), true},
		{"d''", "0xFD (no declared form) with hash_type 0x7F", form(0xFD, 0x7F, d32), true},
		{"e-refuse", "0xFE (declared 0x01) with hash_type 0x00", form(0xFE, 0x00, bytes.Repeat([]byte{0xAA}, 64)), false},
		{"e-pass", "0xFE in its declared form 0x01", form(0xFE, 0x01, sha(bytes.Repeat([]byte{0xAA}, 64))), true},
		{"f", "canonical Ed25519 (control)", local.PeerID(), true},
	}
	for _, r := range rows {
		if len(r.segment) < 46 {
			t.Fatalf("(%s) fixture %q is %d chars: is_peer_id would refuse it before the guard", r.id, r.segment, len(r.segment))
		}
		if _, err := entitycore.ParsePeerID(r.segment); err != nil {
			t.Fatalf("(%s) fixture does not decode: %v", r.id, err)
		}
	}
	return rows
}

// TestQ3PathGuardReadsDeclaredForm — the predicate, at validate_absolute_path and at
// the resource-target guard (pathFlexOK) that shares it; is_canonical_peer_id is
// pinned unchanged beside it. PLANTS Q3a, Q3b, Q3c.
func TestQ3PathGuardReadsDeclaredForm(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x93))
	for _, r := range q3Rows(t, me) {
		path := "/" + r.segment + "/system/tree"
		if got := validAbsolutePath(path); got != r.valid {
			t.Errorf("(%s) %s: validate_absolute_path = %v, want %v", r.id, r.what, got, r.valid)
		}
		if got := pathFlexOK("/" + r.segment + "/app/x"); got != r.valid {
			t.Errorf("(%s) %s: resource target admitted = %v, want %v", r.id, r.what, got, r.valid)
		}
	}
	// is_canonical_peer_id is a different question: only the allocated codes'
	// canonical forms are peer-ids — and 0xFE IS allocated (Experimental), so its
	// declared form is one on every peer (post-0.8.3.24 proposal rev 1, X-5; it was
	// false here until 2026-10-05).
	for seg, want := range map[string]bool{
		me.PeerID(): true, sha256Form(me): false, uasFixture: false,
		entitycore.PeerID{KeyType: 0xFE, HashType: 0x01, Digest: bytes.Repeat([]byte{1}, 32)}.Format(): true,
	} {
		if got := isCanonicalPeerID(seg); got != want {
			t.Errorf("is_canonical_peer_id(%s) = %v, want %v", seg, got, want)
		}
	}
}

// TestQ3WireDispatchDeclaredForm — the same rows over the wire on an ESTABLISHED
// connection: a passing segment is a foreign namespace (400 invalid_request, the
// address gate), a refused one is 400 invalid_path. PLANTS Q3a, Q3b, Q3c.
func TestQ3WireDispatchDeclaredForm(t *testing.T) {
	responder, initiator, cc, done := reconWirePeer(t)
	defer done()
	for _, r := range q3Rows(t, responder.identity) {
		want := "invalid_path"
		if r.valid {
			want = "invalid_request" // foreign namespace
		}
		if r.id == "f" {
			want = "" // the responder's own namespace dispatches
		}
		resp, ok := cc.Execute(initiator, "/"+r.segment+"/system/tree", "get", EmptyParams())
		if !ok {
			t.Fatalf("(%s) no response", r.id)
		}
		s, c := ResponseStatus(resp), responseCode(resp)
		if want == "" {
			if s == 400 {
				t.Errorf("(%s) %s: %d %q, want it dispatched", r.id, r.what, s, c)
			}
			continue
		}
		if s != 400 || c != want {
			t.Errorf("(%s) %s: %d %q, want 400 %s", r.id, r.what, s, c, want)
		}
	}
}
