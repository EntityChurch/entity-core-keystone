package peer

// SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1 (2026-10-05) — core
// PROPOSAL-POST-0.8.3.24-THE-ADDRESS-IS-READ-BEFORE-THE-SIGNATURE-IN-EVERY-STATE-AND-AN-IDENTITY-KEY-IS-ALWAYS-THE-FLOOR,
// revision 1, built against 0.8.3.24. Build items X-1, X-5, X-6, X-7, X-4, X-10; verify
// rows X-2, X-3, X-9.
//
// WAS on go (before this change, same rows):
//   X1b "01"+64 hex STORED 200 (the hex test was "66 lowercase hex", no `00`).
//   X5a/X5c/X5d/X5f: a declared-form 0xFE id was not a peer-id (0xFE "unallocated
//   here"): X5c 400 unsupported_key_type at all three mints, X5d 403, X5f 400.
//   X6a/X6b/X6e 400 invalid_request (the step-4 decode checked the Ed25519 length).
//   X7b 400 invalid_request (is_peer_id's 46-char floor asked first); X7a 400
//   unsupported_key_type (98 hex with no `0` fell to the Base58 arm).
//   X4b: the initiator handshook (it asked only "decodes"). X4a was refused, but only
//   because the decode carried the Ed25519 length test X-6 removes: X-6 without X-4
//   would have OPENED X4a at the initiator (X4p measures exactly that).
//   X2c 401 authentication_failed (established: invalid_path ran after verify_request).
//   X10: dispatch-outbound with no seam, or a closed one, answered 503 no_outbound_seam.
//   Green before and after: X1a, X1c, X5b, X5e, X5g, X5h, X6c, X6d, X7c–X7f, X4a, X4c,
//   X2a, X2b, X3a (TestQ5InvalidPathPreEstablishment's "pre-est own namespace,
//   relative" row), every X-9 row.
//
// PLANTS (scratch copies; see the recipe's SITES ### go):
//   X1p  accept any 66-char lowercase hex                 → TestX1HexPeerPatternIsFloorWidth (X1b)
//   X5p1 drop 0xFE from the allocated set                  → X5a, X5c, X5d, X5f
//   X5p2 hello step 7 asks is_canonical_peer_id only       → TestX5HelloAndAuthenticateRefuseFE (X5e)
//   X6p  the Ed25519 length test back inside the decode    → X6a/X6b/X6e (X6c, X6d stay green)
//   X7p1 the decode test before the hex test               → TestX7ConfigureClassificationOrder (X7a)
//   X7p2 is_peer_id's floor ahead of step 4                → TestX7ConfigureClassificationOrder (X7b)
//   X4p  the initiator accepts any decoding peer_id         → TestX4InitiatorRefusesNonCanonicalPeerID (X4a)
//   X10p both no-seam arms back to no_outbound_seam         → TestX10GenericServiceUnavailable
//   X2p  the address gate after verify_request             → TestX2AddressBeforeVerifyEstablished (X2a, X2b, X2c)

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net"
	"strings"
	"testing"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/base58"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// feID is Base58(fe 01 ‖ 01 ‖ digest): a 0xFE (experimental-test) id; its declared
// form is SHA-256-form with a 32-byte digest (§1.5's table).
func feID(n int) string {
	d := sha256.Sum256(bytes.Repeat([]byte{0xAA}, 64))
	dig := bytes.Repeat(d[:], 2)[:n]
	return entitycore.PeerID{KeyType: 0xFE, HashType: 0x01, Digest: dig}.Format()
}

func configureAt(f *qrFix, pp string) (uint64, string) {
	f.t.Helper()
	params := mustEntity("system/capability/policy-entry", cbor.NewMap(
		cbor.Entry("peer_pattern", cbor.Text(pp)), cbor.Entry("grants", valList())))
	r, ok := f.ccX.Execute(f.x, f.uriCap, "configure", params)
	if !ok {
		f.t.Fatal("no response")
	}
	return ResponseStatus(r), responseCode(r)
}

func hexPattern(prefix string, n int) string {
	s := prefix
	for len(s) < n {
		s += "ab"
	}
	return s[:n]
}

// ── X-1 ─────────────────────────────────────────────────────────────────────

// TestX1HexPeerPatternIsFloorWidth — X1a/X1b/X1c. PLANT X1p.
func TestX1HexPeerPatternIsFloorWidth(t *testing.T) {
	f := newQR(t, 0xC3)
	defer f.close()
	if s, c := configureAt(f, hexPattern("00", 66)); s != 200 {
		t.Fatalf("X1a (control) \"00\"+64 hex: %d %q, want 200", s, c)
	}
	for _, r := range []struct{ what, pp string }{
		{"X1b \"01\"+64 hex (66 chars, not 00)", hexPattern("01", 66)},
		{"X1b \"ab\"+64 hex (66 chars, not 00)", hexPattern("ab", 66)},
		{"X1c \"00\"+96 hex (98 chars)", hexPattern("00", 98)},
		{"\"00\"+62 hex (64 chars)", hexPattern("00", 64)},
	} {
		if s, c := configureAt(f, r.pp); s != 400 || c != "invalid_request" {
			t.Errorf("%s: %d %q, want 400 invalid_request", r.what, s, c)
		}
	}
}

// ── X-5 ─────────────────────────────────────────────────────────────────────

// TestX5IsCanonicalPeerIDReadsTheTables — X5a, X5b (unit). PLANT X5p1.
func TestX5IsCanonicalPeerIDReadsTheTables(t *testing.T) {
	fe := feID(32)
	raw, err := base58.Decode(fe)
	if err != nil || !bytes.HasPrefix(raw, []byte{0xfe, 0x01, 0x01}) || len(raw) != 35 {
		t.Fatalf("fixture: %s is not fe 01 ‖ 01 ‖ 32 B (%x)", fe, raw)
	}
	for _, r := range []struct {
		what string
		id   string
		want bool
	}{
		{"X5a 0xFE declared form (SHA-256-form, 32 B)", fe, true},
		{"X5b 0xFE digest 31 B", feID(31), false},
		{"X5b 0xFE digest 33 B", feID(33), false},
		{"0xFE identity form (not its declared hash_type)", entitycore.PeerID{KeyType: 0xFE, HashType: 0x00, Digest: bytes.Repeat([]byte{0xAA}, 64)}.Format(), false},
		{"0xF0 (allocated, no declared form)", entitycore.PeerID{KeyType: 0xF0, HashType: 0x01, Digest: make([]byte, 32)}.Format(), false},
		{"0x04 Reserved in its declared form", entitycore.PeerID{KeyType: 0x04, HashType: 0x00, Digest: make([]byte, 32)}.Format(), false},
	} {
		if got := isCanonicalPeerID(r.id); got != r.want {
			t.Errorf("is_canonical_peer_id [%s] = %v, want %v", r.what, got, r.want)
		}
	}
	for _, k := range []uint64{0x01, 0x02, 0x03, 0xF0, 0xFD, 0xFE} {
		if !entitycore.Allocated(k) {
			t.Errorf("allocated(0x%02X) = false, want true (§1.5 seed table, not Reserved)", k)
		}
	}
	for _, k := range []uint64{0x00, 0x04, 0x0A, 0x0B, 0xEF, 0xFF} {
		if entitycore.Allocated(k) {
			t.Errorf("allocated(0x%02X) = true, want false (Reserved)", k)
		}
	}
}

// TestX5MintAcceptsDeclaredFormFE — X5c at configure/request/delegate, and X5h (0xF0,
// no declared form → 400 unsupported_key_type). PLANT X5p1 (X5c).
func TestX5MintAcceptsDeclaredFormFE(t *testing.T) {
	f := newQR(t, 0xC5)
	defer f.close()
	fe := feID(32)
	f0 := entitycore.PeerID{KeyType: 0xF0, HashType: 0x01, Digest: make([]byte, 32)}.Format()
	if raw, _ := base58.Decode(f0); !bytes.HasPrefix(raw, []byte{0xf0, 0x01, 0x01}) {
		t.Fatalf("fixture: %s is not f0 01 ‖ 01 ‖ 32 B", f0)
	}
	for _, op := range []string{"configure", "request", "delegate"} {
		pf := f.peerFor(op)
		if s, c := f.mint(op, ptr(valList(qrGrant(pf, nil)))); s != 200 {
			t.Fatalf("antecedent: %s with peers [%s]: %d %q", op, pf, s, c)
		}
		// At delegate the parent (the owner's handshake capability) does not cover FE in
		// `peers`, so an include naming FE is REAL excess: 403 scope_exceeds_authority —
		// the subset bound judged it as a peer-id, which is the X-5 point (it was 400
		// unsupported_key_type). configure/request (open-grants cap) store/mint it.
		g := qrGrant(pf, one("peers", ptr(scopeCbor([]string{pf, fe}, nil))))
		wantS, wantC := uint64(200), ""
		if op == "delegate" {
			wantS, wantC = 403, "scope_exceeds_authority"
		}
		if s, c := f.mint(op, ptr(valList(g))); s != wantS || (wantS != 200 && c != wantC) {
			t.Errorf("X5c %s: peers {include:[caller, FE]}: %d %q, want %d %s", op, s, c, wantS, wantC)
		}
		gx := qrGrant(pf, one("peers", ptr(scopeCbor([]string{pf}, []string{fe}))))
		if s, c := f.mint(op, ptr(valList(gx))); s != 200 {
			t.Errorf("X5c %s: peers {include:[caller], exclude:[FE]}: %d %q, want 200", op, s, c)
		}
		gh := qrGrant(pf, one("peers", ptr(scopeCbor([]string{pf, f0}, nil))))
		if s, c := f.mint(op, ptr(valList(gh))); s != 400 || c != "unsupported_key_type" {
			t.Errorf("X5h %s: peers [.., Base58(f0 01 ‖ 01 ‖ 32 B)]: %d %q, want 400 unsupported_key_type", op, s, c)
		}
	}
	// configure with the FE grant alone (no subset bound on a policy entry)
	if s, c := f.mint("configure", ptr(valList(qrGrant(fe, nil)))); s != 200 {
		t.Errorf("X5c configure: peers {include:[FE]}: %d %q, want 200", s, c)
	}
}

// TestX5ReceivedGrantExcludingFE — X5d: a received signed grant {include:[*],
// exclude:[FE]} is READABLE and admits a target that is not FE; the control with the
// evaluated peer excluded is refused. On this peer Dimension 4 at inbound dispatch is
// evaluated against the TARGET namespace's peer (§5.2 check_permission), which for a
// local dispatch is the responder: the control excludes that. PLANT X5p1.
func TestX5ReceivedGrantExcludingFE(t *testing.T) {
	f := newQR(t, 0xC7)
	defer f.close()
	fe := feID(32)
	tok, sig := f.rootCap(qrGrant("*", one("peers", ptr(scopeCbor([]string{"*"}, []string{fe})))))
	if s, c := f.dispatchUnder(tok, sig); s != 200 {
		t.Errorf("X5d peers {include:[*], exclude:[FE]}: %d %q, want 200", s, c)
	}
	ctl, ctlSig := f.rootCap(qrGrant("*", one("peers", ptr(scopeCbor([]string{"*"}, []string{f.responder.LocalPeer()})))))
	if s, c := f.dispatchUnder(ctl, ctlSig); s != 403 || c != "capability_denied" {
		t.Errorf("X5d control: peers {include:[*], exclude:[target]}: %d %q, want 403 capability_denied", s, c)
	}
	// In process, check_permission and the PD-2 gate alike.
	g := newRG(t)
	g.bothAllow(t, "X5d (exclude FE, target X)", g.x.PeerID(), []string{"*"}, []string{fe})
	g.bothDeny(t, "X5d control (exclude X, target X)", g.x.PeerID(), []string{"*"}, []string{g.x.PeerID()})
}

// TestX5HelloAndAuthenticateRefuseFE — X5e: this peer does not implement 0xFE, so a
// declared-form 0xFE peer_id is §4.7 step 7 at hello (and §4.6 step 0 at
// authenticate): 400 unsupported_key_type, although is_canonical_peer_id is true.
// PLANT X5p2.
func TestX5HelloAndAuthenticateRefuseFE(t *testing.T) {
	fe := feID(32)
	f := newRF(t)
	s, c := f.run("hello", f.helloWith(map[string]cbor.Value{"peer_id": cbor.Text(fe)}), nil)
	f.want("X5e hello.peer_id = FE", s, c, 400, "unsupported_key_type")
	if f.c.helloDone {
		t.Error("X5e: a refused hello was recorded as answered")
	}
	f2 := newRF(t)
	f2.hello()
	a, inc := f2.authWith(true, map[string]cbor.Value{"peer_id": cbor.Text(fe)})
	s, c = f2.run("authenticate", a, inc)
	f2.want("X5e authenticate.peer_id = FE (signed)", s, c, 400, "unsupported_key_type")
}

// TestX5PolicyPatternAndPathFE — X5f (configure stores FE) and X5g (FE as a first
// path segment is a valid path: on the wire a foreign namespace, 400 invalid_request,
// never invalid_path). PLANT X5p1 (X5f).
func TestX5PolicyPatternAndPathFE(t *testing.T) {
	fe := feID(32)
	f := newQR(t, 0xC9)
	defer f.close()
	if s, c := configureAt(f, fe); s != 200 {
		t.Errorf("X5f peer_pattern = FE: %d %q, want 200", s, c)
	}
	if !validAbsolutePath("/" + fe + "/system/tree") {
		t.Error("X5g validate_absolute_path(/FE/system/tree) = false, want true")
	}
	r, ok := f.ccX.Execute(f.x, "/"+fe+"/system/tree", "get", EmptyParams())
	if !ok {
		t.Fatal("no response")
	}
	if s, c := ResponseStatus(r), responseCode(r); s != 400 || c != "invalid_request" {
		t.Errorf("X5g EXECUTE /FE/system/tree: %d %q, want 400 invalid_request (foreign namespace)", s, c)
	}
}

// ── X-6 ─────────────────────────────────────────────────────────────────────

// TestX6WrongLengthPeerIDIsStepSeven — X6a–X6e. PLANT X6p (X6a, X6b, X6e red; X6c,
// X6d stay green).
func TestX6WrongLengthPeerIDIsStepSeven(t *testing.T) {
	f := newRF(t)
	long, short := wrongLen(t, f.me.PeerID(), +1), wrongLen(t, f.me.PeerID(), -1)
	truncated := base58.Encode([]byte{0x01, 0x80}) // key_type 0x01, hash_type varint truncated
	if _, err := entitycore.ParsePeerID(truncated); err == nil {
		t.Fatalf("fixture %q decodes", truncated)
	}
	for _, r := range []struct {
		what, pid string
		code      string
	}{
		{"X6a Base58(01 00 ‖ 33 B)", long, "unsupported_key_type"},
		{"X6b Base58(01 00 ‖ 31 B)", short, "unsupported_key_type"},
		{"X6c not Base58 (contains 0)", "0" + f.me.PeerID()[1:], "invalid_request"},
		{"X6d truncated varint (01 80)", truncated, "invalid_request"},
	} {
		g := newRF(t)
		s, c := g.run("hello", g.helloWith(map[string]cbor.Value{"peer_id": cbor.Text(r.pid)}), nil)
		g.want(r.what+" at hello", s, c, 400, r.code)
	}
	// X6e: authenticate carries a peer_id. Signed, so §4.6 step 3's place answers.
	f.hello()
	a, inc := f.authWith(true, map[string]cbor.Value{"peer_id": cbor.Text(long)})
	s, c := f.run("authenticate", a, inc)
	f.want("X6e authenticate.peer_id = Base58(01 00 ‖ 33 B), signed", s, c, 400, "unsupported_key_type")
}

// ── X-7 ─────────────────────────────────────────────────────────────────────

// TestX7ConfigureClassificationOrder — X7a–X7f. PLANTS X7p1 (X7a), X7p2 (X7b).
func TestX7ConfigureClassificationOrder(t *testing.T) {
	f := newQR(t, 0xCB)
	defer f.close()
	own := f.x.PeerID()
	x7a := strings.Repeat("ab", 49)
	if _, err := entitycore.ParsePeerID(x7a); err != nil {
		t.Fatalf("X7a fixture: %q does not decode as Base58 — it no longer measures the order", x7a)
	}
	x7b := wrongLen(t, own, -1)
	if len(x7b) != 44 {
		t.Fatalf("X7b fixture %q is %d chars, want 44", x7b, len(x7b))
	}
	x7f := sha256Form(f.x)
	for _, r := range []struct {
		what, pp string
		s        uint64
		code     string
	}{
		{"X7d own canonical id", own, 200, ""},
		{"X7d \"00\"+64 hex", hexPattern("00", 66), 200, ""},
		{"X7d default", "default", 200, ""},
		{"X7a \"ab\"×49 (98 lowercase hex, decodes as Base58)", x7a, 400, "invalid_request"},
		{"X7b Base58(01 00 ‖ 31 B) (44 chars)", x7b, 400, "unsupported_key_type"},
		{"X7c Base58(01 00 ‖ 33 B)", wrongLen(t, own, +1), 400, "unsupported_key_type"},
		{"X7e \"a/b\"", "a/b", 400, "invalid_request"},
		{"X7e \"\"", "", 400, "invalid_request"},
		{"X7e \"00abc*\"", "00abc*", 400, "invalid_request"},
		{"X7e \"*\"", "*", 400, "invalid_request"},
		{"X7f Base58(01 01 ‖ 32 B) (Ed25519 SHA-256-form)", x7f, 400, "unsupported_key_type"},
	} {
		s, c := configureAt(f, r.pp)
		if s != r.s || (r.s != 200 && c != r.code) {
			t.Errorf("%s: %d %q, want %d %s", r.what, s, c, r.s, r.code)
		}
	}
}

// ── X-4 ─────────────────────────────────────────────────────────────────────

// TestX4InitiatorRefusesNonCanonicalPeerID — X4a/X4b/X4c, through Q-4's relay (a real
// responder whose hello RESPONSE is re-minted with the peer_id replaced). PLANT X4p.
func TestX4InitiatorRefusesNonCanonicalPeerID(t *testing.T) {
	responder, err := NewPeer(fixedSeed(0x4C))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	me, _ := MakeIdentity(fixedSeed(0x4D))
	rid := responder.LocalPeer()
	for _, r := range []struct {
		what string
		edit func(cbor.Value) cbor.Value
		ok   bool
	}{
		{"X4c response peer_id canonical, re-minted (control)", replaced("peer_id", cbor.Text(rid)), true},
		{"X4a response peer_id Base58(01 00 ‖ 33 B)", replaced("peer_id", cbor.Text(wrongLen(t, rid, +1))), false},
		{"X4b response peer_id Ed25519 SHA-256-form", replaced("peer_id", cbor.Text(sha256Form(responder.identity))), false},
	} {
		port, after := helloRelay(t, ln.Addr().String(), r.edit)
		cc, err := Dial("127.0.0.1", port)
		if err != nil {
			t.Fatal(err)
		}
		herr := cc.Handshake(me)
		next := <-after
		cc.Close()
		switch {
		case r.ok && (herr != nil || next != "frame"):
			t.Errorf("%s: handshake err=%v, initiator next=%s; want success", r.what, herr, next)
		case !r.ok && herr == nil:
			t.Errorf("%s: the dial SUCCEEDED; want the handshake failed", r.what)
		case !r.ok && next != "closed":
			t.Errorf("%s: the initiator %s; want it closed with no frame", r.what, next)
		}
	}
}

// ── X-10 ────────────────────────────────────────────────────────────────────

// TestX10GenericServiceUnavailable — dispatch-outbound with no §6.11 seam on the
// connection is a generic 503: `service_unavailable` (§3.3 as amended); a seam that
// closed before the response is `connection_broken` (§6.12). The 503 recv_timeout row
// is TestRhExpirySurfacesAsRecvTimeout. PLANT X10p (both back to no_outbound_seam).
func TestX10GenericServiceUnavailable(t *testing.T) {
	p, err := NewPeer(make([]byte, 32), WithConformance())
	if err != nil {
		t.Fatal(err)
	}
	pattern := "/" + p.localPeer + "/system/validate/dispatch-outbound"
	own, ok := p.validateOwnGrant(pattern)
	if !ok {
		t.Fatal("precondition: dispatch-outbound grant does not validate")
	}
	exec := MakeExecute("x10", pattern, "dispatch", mustEntity("primitive/any", cbor.NewMap(
		cbor.Entry("target", cbor.Text("system/validate/echo")),
		cbor.Entry("operation", cbor.Text("echo")),
		cbor.Entry("value", cbor.NewMap(cbor.Entry("x", cbor.Uint(1)))),
	)))
	broken := &conn{outbound: func(Envelope) (Envelope, bool) { return Envelope{}, false }}
	for _, r := range []struct {
		what string
		c    *conn
		code string
	}{
		{"no §6.11 seam on the connection (generic)", &conn{}, "service_unavailable"},
		{"seam transport closed before the response (§6.12)", broken, "connection_broken"},
	} {
		out := dispatchOutboundHandler{p}.handleOp("dispatch",
			&dispatchCtx{exec: exec, conn: r.c, included: make(Included), pattern: pattern, ownGrant: own})
		code, _ := out.result.Text("code")
		if out.status != 503 || code != r.code {
			t.Errorf("dispatch-outbound, %s: %d %q, want 503 %s", r.what, out.status, code, r.code)
		}
	}
}

// ── X-2 (verify) ────────────────────────────────────────────────────────────

// TestX2AddressBeforeVerifyEstablished — X2a, X2b, X2c on an ESTABLISHED connection:
// the address is read before verify_request. PLANT X2p (X2a, X2b, X2c red).
func TestX2AddressBeforeVerifyEstablished(t *testing.T) {
	f := newQR(t, 0xCD)
	defer f.close()
	other, _ := MakeIdentity(fixedSeed(0xCF))
	cc, me := f.ccX, f.x
	send := func(uri string, cap Entity, extra []Entity, forge bool) (uint64, string) {
		exec := MakeExecute(cc.nextRequestID(), uri, "get", EmptyParams(),
			withAuthor(me.IdentityHash()), withCapability(cap.Hash))
		sig := me.SignEntity(exec)
		if forge {
			sb, _ := sig.Bytes("signature")
			bad := append([]byte(nil), sb...)
			bad[0] ^= 0xff
			sig = mustEntity("system/signature", cbor.NewMap(
				cbor.Entry("target", cbor.Bytes(exec.Hash)),
				cbor.Entry("signer", cbor.Bytes(me.IdentityHash())),
				cbor.Entry("algorithm", cbor.Text("ed25519")),
				cbor.Entry("signature", cbor.Bytes(bad)),
			))
		}
		inc := append([]Entity{cap, f.responder.identity.PeerEntity(), me.PeerEntity(), sig}, extra...)
		r, ok := cc.send(NewEnvelope(exec, inc...))
		if !ok {
			t.Fatal("no response")
		}
		return ResponseStatus(r), responseCode(r)
	}
	good, goodSig := f.rootCap(qrGrant("*", nil))
	// The unreadable grant sits in a DELEGATED link (x → x under the responder's root),
	// so it fails §5.6 attenuation INSIDE verify_request (403) — the order X-2 rules on.
	// (A root capability's unreadable grant is refused later, at check_permission, so
	// it would answer 400 under either order and measure nothing here.)
	unreadable := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(me.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(me.IdentityHash())),
		cbor.Entry("grants", valList(qrGrant("*", one("constraints", ptr(cbor.Uint(7)))))),
		cbor.Entry("created_at", cbor.Uint(nowMillis())),
		cbor.Entry("parent", cbor.Bytes(good.Hash)),
	))
	uSig := me.SignEntity(unreadable)
	uChain := []Entity{uSig, good, goodSig}
	local := "/" + f.responder.LocalPeer() + "/system/tree"
	foreign := "/" + other.PeerID() + "/system/tree"
	// antecedents: each defect alone is refused by verification on the own namespace
	if s, _ := send(local, good, []Entity{goodSig}, false); s != 200 {
		t.Fatalf("antecedent: a valid request answered %d", s)
	}
	if s, _ := send(local, good, []Entity{goodSig}, true); s != 401 {
		t.Fatalf("antecedent: bad signature, own namespace answered %d, want 401", s)
	}
	if s, c := send(local, unreadable, uChain, false); s != 403 {
		t.Fatalf("antecedent: unreadable delegated grant, own namespace answered %d %q, want 403", s, c)
	}
	for _, r := range []struct {
		what  string
		uri   string
		cap   Entity
		extra []Entity
		forge bool
		code  string
	}{
		{"X2a foreign namespace + bad signature", foreign, good, []Entity{goodSig}, true, "invalid_request"},
		{"X2b foreign namespace + unreadable delegated grant", foreign, unreadable, uChain, false, "invalid_request"},
		{"X2c /foo/system/tree + bad signature", "/foo/system/tree", good, []Entity{goodSig}, true, "invalid_path"},
		{"X2c SHA-256-form first segment + bad signature", "/" + sha256Form(f.responder.identity) + "/system/tree", good, []Entity{goodSig}, true, "invalid_path"},
	} {
		if s, c := send(r.uri, r.cap, r.extra, r.forge); s != 400 || c != r.code {
			t.Errorf("%s: %d %q, want 400 %s", r.what, s, c, r.code)
		}
	}
}

// ── X-9 (verify) ────────────────────────────────────────────────────────────

// TestX9WellFormednessCodes — X9a–X9d at the decoder and on the wire (each member as
// the MUST-ignore `xint` value of an otherwise valid hello). Rows shared with
// TestQ6WellFormednessLine are restated so X-9 stands as one table.
func TestX9WellFormednessCodes(t *testing.T) {
	rows := []struct {
		what   string
		member []byte
		nc     bool
	}{
		{"X9a stray break ff", []byte{0xff}, false},
		{"X9b AI 31 on major type 0 (1f)", []byte{0x1f}, false},
		{"X9b AI 31 on major type 1 (3f)", []byte{0x3f}, false},
		{"X9b AI 31 on major type 6 (df)", []byte{0xdf}, false},
		{"X9c f8 00", []byte{0xf8, 0x00}, false},
		{"X9d f8 20 (control: non_canonical_ecf)", []byte{0xf8, 0x20}, true},
	}
	for _, r := range rows {
		_, err := cbor.Decode(r.member)
		if err == nil {
			t.Errorf("%s: decoder ADMITTED", r.what)
			continue
		}
		if got := errors.Is(err, cbor.ErrNonCanonical); got != r.nc {
			t.Errorf("%s: decoder non-canonical class = %v (%v), want %v", r.what, got, err, r.nc)
		}
	}
	p, err := NewPeer(fixedSeed(0xE9))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := p.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	xint := append(enc(cbor.Text("xint")), 0x05)
	for i, r := range rows {
		rid := "x9-" + itoa(i)
		frame := splice(t, rxHello(t, rid), xint, append(enc(cbor.Text("xint")), r.member...))
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		a := rxSend(t, c, frame)
		c.Close()
		want := "invalid_request"
		if r.nc {
			want = "non_canonical_ecf"
		}
		if !a.got || a.status != 400 || a.code != want || (r.nc && a.rid != rid) {
			t.Errorf("%s on the wire: %s, want 400 %s", r.what, a, want)
		}
	}
}
