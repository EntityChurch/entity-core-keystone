package peer

// The connect handler on a session (core 0.8.3.26): §4.7's refusal order for
// `authenticate` — 2 operation, 3 state, 4 structure, 5 protocols, 6 hash_formats,
// 7 key types — then §4.6's steps 1 (session binding), 2 (proof of possession) and 3
// (identity binding), and `connect:renew` (§4.4). One single-failure input per step,
// one double failure per adjacent pair (the FIRST step answers). Driven in-process on
// a conn as the transport hands it over (on a session, with a binding h).
//
// PLANTS (each must redden a named test):
//   F1 unknown connect op back to 400 invalid_request      → TestRfUnknownOpIs501
//   F2 structure before state                              → TestRfStateBeforeStructure
//   F3 hash_formats before protocols (swap 5/6)            → TestRfProtocolsBeforeHashFormats
//   F4 key types before hash_formats (swap 6/7)            → TestRfHashFormatsBeforeKeyTypes
//   F5 protocols before structure (swap 4/5)               → TestRfStructureBeforeProtocols
//   F6 the proof's binding not compared with h             → TestRfSessionBinding
//   F7 key types after the proof (the pre-0.8.3.26 order)  → TestRfKeyTypesBeforeProof
//   F8 take the first valid of several proofs              → TestRfExactlyOneSessionProof

import (
	"testing"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

type rfFixture struct {
	t  *testing.T
	p  *Peer
	c  *conn
	me Identity
	// decl is the content hash of the last authenticate authWith built: what a proof
	// covers (K-2, SPIKE plain §1).
	decl []byte
}

func newRF(t *testing.T) *rfFixture {
	t.Helper()
	p, err := NewPeer(fixedSeed(0xA0))
	if err != nil {
		t.Fatal(err)
	}
	me, _ := MakeIdentity(fixedSeed(0xA1))
	return &rfFixture{t: t, p: p, c: newSessConn(), me: me}
}

// authWith is an authenticate for f.me with `set` overriding fields and `drop`
// removing them, and its included proof (role initiator, binding = the session's h)
// signed by f.me — or no signature when sign is false.
func (f *rfFixture) authWith(sign bool, set map[string]cbor.Value, drop ...string) (Entity, Included) {
	fields := authFields(f.me)
	for k, v := range set {
		fields[k] = v
	}
	auth := authEntity(fields, drop...)
	f.decl = auth.Hash
	inc := proofIncluded(f.me, f.me.PeerID(), "initiator", f.c.binding, f.decl)
	if !sign {
		for k, e := range inc {
			if e.Type == "system/signature" {
				delete(inc, k)
			}
		}
	}
	return auth, inc
}

func (f *rfFixture) run(op string, params Entity, inc Included) (uint64, string) {
	f.t.Helper()
	out := connectHandler{f.p}.handleOp(op, &dispatchCtx{exec: MakeExecute("rf", "system/protocol/connect", op, params), conn: f.c, included: inc})
	code := ""
	if out.status != 200 {
		code, _ = out.result.Text("code")
	}
	return out.status, code
}

func (f *rfFixture) want(what string, gotS uint64, gotC string, s uint64, c string) {
	f.t.Helper()
	if gotS != s || gotC != c {
		f.t.Errorf("%s: got %d %q, want %d %q", what, gotS, gotC, s, c)
	}
}

func (f *rfFixture) auth(set map[string]cbor.Value, drop ...string) (uint64, string) {
	f.t.Helper()
	a, inc := f.authWith(true, set, drop...)
	return f.run("authenticate", a, inc)
}

func (f *rfFixture) establish() {
	f.t.Helper()
	if s, c := f.auth(nil); s != 200 {
		f.t.Fatalf("antecedent authenticate refused: %d %q", s, c)
	}
}

var unallocatedKeyPeer = entitycore.PeerID{KeyType: 0x7f, HashType: entitycore.HashTypeIdentity, Digest: make([]byte, 32)}.Format()

// Step 2: an unimplemented connect operation is 501 — `hello` (no longer an
// operation: the hello is the responder's first frame), `ping`, anything.
func TestRfUnknownOpIs501(t *testing.T) {
	f := newRF(t)
	f.establish()
	for _, op := range []string{"frobnicate", "ping", "hello"} {
		s, c := f.run(op, EmptyParams(), nil)
		f.want(op+", established", s, c, 501, "unsupported_operation")
	}
}

// Step 4 for an absent operation name — not step 2.
func TestRfAbsentOperationIsStructure(t *testing.T) {
	f := newRF(t)
	f.establish()
	s, c := f.run("", EmptyParams(), nil)
	f.want("absent operation", s, c, 400, "invalid_request")
}

// Step 3: a second authenticate is 409, its parameters not evaluated (3+4).
func TestRfStateBeforeStructure(t *testing.T) {
	f := newRF(t)
	f.establish()
	s, c := f.auth(nil, "protocols")
	f.want("second authenticate, protocols absent", s, c, 409, "connection_already_established")
	s, c = f.auth(nil)
	f.want("second authenticate, well-formed", s, c, 409, "connection_already_established")
}

// Step 4 single failures: §3.8's declaration of `authenticate`.
func TestRfAuthenticateStructure(t *testing.T) {
	for name, tc := range map[string]struct {
		set  map[string]cbor.Value
		drop []string
	}{
		"protocols absent":       {nil, []string{"protocols"}},
		"protocols empty":        {map[string]cbor.Value{"protocols": strList()}, nil},
		"protocols not array":    {map[string]cbor.Value{"protocols": cbor.Text("entity-core/1.0")}, nil},
		"peer_id absent":         {nil, []string{"peer_id"}},
		"public_key absent":      {nil, []string{"public_key"}},
		"key_type absent":        {nil, []string{"key_type"}},
		"timestamp absent":       {nil, []string{"timestamp"}},
		"timestamp not uint":     {map[string]cbor.Value{"timestamp": cbor.Text("now")}, nil},
		"peer_id undecodable":    {map[string]cbor.Value{"peer_id": cbor.Text("0OIl")}, nil},
		"hash_formats not array": {map[string]cbor.Value{"hash_formats": cbor.Text("ecfv1-sha256")}, nil},
		"key_types not array":    {map[string]cbor.Value{"key_types": cbor.Uint(1)}, nil},
		"grant not a map":        {map[string]cbor.Value{"grant": cbor.Bytes([]byte{1})}, nil},
		"grant with no token":    {map[string]cbor.Value{"grant": cbor.NewMap()}, nil},
		"grant token not a hash": {map[string]cbor.Value{"grant": cbor.NewMap(cbor.Entry("token", cbor.Bytes([]byte{0, 1})))}, nil},
		// NTS §2.8: a named-type member is a bare record; an entity envelope wrapping one
		// has no `token` and is not of the declared type.
		"grant as an entity envelope": {map[string]cbor.Value{"grant": mustEntity("system/capability/grant",
			cbor.NewMap(cbor.Entry("token", cbor.Bytes(make([]byte, 33))))).ToCbor()}, nil},
	} {
		f := newRF(t)
		s, c := f.auth(tc.set, tc.drop...)
		f.want(name, s, c, 400, "invalid_request")
	}
	// The params entity must be an authenticate.
	f := newRF(t)
	_, inc := f.authWith(true, nil)
	s, c := f.run("authenticate", EmptyParams(), inc)
	f.want("params not an authenticate", s, c, 400, "invalid_request")
}

// The timestamp's VALUE is never refused (§4.6 Hardening): 0 and far-future are served.
func TestRfTimestampValueNeverRefused(t *testing.T) {
	for _, ts := range []uint64{0, 1 << 62} {
		f := newRF(t)
		s, c := f.auth(map[string]cbor.Value{"timestamp": cbor.Uint(ts)})
		f.want("timestamp "+itoa(int(ts>>32)), s, c, 200, "")
	}
}

// A peer_id that DECODES and names an unallocated key type is step 7, not 4.
func TestRfUnallocatedKeyTypeIsNotStructure(t *testing.T) {
	f := newRF(t)
	s, c := f.auth(map[string]cbor.Value{"peer_id": cbor.Text(unallocatedKeyPeer)})
	f.want("peer_id with unallocated key type", s, c, 400, "unsupported_key_type")
}

// Steps 5, 6, 7 single failures.
func TestRfNegotiationSingles(t *testing.T) {
	for name, tc := range map[string]struct {
		set  map[string]cbor.Value
		code string
	}{
		"protocols disjoint":      {map[string]cbor.Value{"protocols": strList("entity-core/9")}, "incompatible_protocol"},
		"hash_formats disjoint":   {map[string]cbor.Value{"hash_formats": strList("x")}, "incompatible_hash_format"},
		"key_types excludes ours": {map[string]cbor.Value{"key_types": strList("x")}, "unsupported_key_type"},
		"key_type unsupported":    {map[string]cbor.Value{"key_type": cbor.Text("x")}, "unsupported_key_type"},
		"public_key 31 bytes":     {map[string]cbor.Value{"public_key": cbor.Bytes(make([]byte, 31))}, "unsupported_key_type"},
	} {
		f := newRF(t)
		s, c := f.auth(tc.set)
		f.want(name, s, c, 400, tc.code)
	}
	// Absent optional declarations default to the floor (§4.5) and are served.
	f := newRF(t)
	s, c := f.auth(nil, "hash_formats", "key_types")
	f.want("hash_formats and key_types absent", s, c, 200, "")
}

// 4+5.
func TestRfStructureBeforeProtocols(t *testing.T) {
	f := newRF(t)
	s, c := f.auth(map[string]cbor.Value{"protocols": strList("entity-core/9")}, "timestamp")
	f.want("timestamp absent AND protocols disjoint", s, c, 400, "invalid_request")
}

// 5+6.
func TestRfProtocolsBeforeHashFormats(t *testing.T) {
	f := newRF(t)
	s, c := f.auth(map[string]cbor.Value{"protocols": strList("entity-core/9"), "hash_formats": strList("x")})
	f.want("protocols AND hash_formats disjoint", s, c, 400, "incompatible_protocol")
}

// 6+7, both arms of step 7.
func TestRfHashFormatsBeforeKeyTypes(t *testing.T) {
	f := newRF(t)
	s, c := f.auth(map[string]cbor.Value{"hash_formats": strList("x"), "key_types": strList("x")})
	f.want("hash_formats disjoint AND key_types excludes ours", s, c, 400, "incompatible_hash_format")
	g := newRF(t)
	s, c = g.auth(map[string]cbor.Value{"hash_formats": strList("x"), "peer_id": cbor.Text(unallocatedKeyPeer)})
	g.want("hash_formats disjoint AND peer_id key type unallocated", s, c, 400, "incompatible_hash_format")
}

// Step 7 precedes §4.6 step 1: an unsupported key type with no proof is 400, never 401
// (0.8.3.26 moved the one-form refusal ahead of the proof).
func TestRfKeyTypesBeforeProof(t *testing.T) {
	f := newRF(t)
	a, _ := f.authWith(true, map[string]cbor.Value{"peer_id": cbor.Text(sha256Form(f.me))})
	s, c := f.run("authenticate", a, Included{})
	f.want("SHA-256-form peer_id, no proof", s, c, 400, "unsupported_key_type")
	g := newRF(t)
	a, _ = g.authWith(true, map[string]cbor.Value{"key_types": strList("x")})
	s, c = g.run("authenticate", a, Included{})
	g.want("key_types excludes ours, no proof", s, c, 400, "unsupported_key_type")
}

// §4.6 step 1: the proof's role, peer_id and binding.
func TestRfSessionBinding(t *testing.T) {
	other, _ := MakeIdentity(fixedSeed(0xA2))
	for name, inc := range map[string]func(f *rfFixture) Included{
		"no proof":                func(f *rfFixture) Included { return Included{} },
		"role responder":          func(f *rfFixture) Included { return proofIncluded(f.me, f.me.PeerID(), "responder", f.c.binding, f.decl) },
		"binding of another h":    func(f *rfFixture) Included { return proofIncluded(f.me, f.me.PeerID(), "initiator", randomBytes(32), f.decl) },
		"proof names another key": func(f *rfFixture) Included { return proofIncluded(f.me, other.PeerID(), "initiator", f.c.binding, f.decl) },
	} {
		f := newRF(t)
		a, _ := f.authWith(true, nil)
		s, c := f.run("authenticate", a, inc(f))
		f.want(name, s, c, 401, "authentication_failed")
		if f.c.established {
			t.Errorf("%s: the session was established", name)
		}
	}
	// An in-process conn has no binding: a proof is valid only under its own session's keys.
	f := newRF(t)
	f.c = &conn{}
	a, _ := f.authWith(true, nil)
	s, c := f.run("authenticate", a, proofIncluded(f.me, f.me.PeerID(), "initiator", nil, f.decl))
	f.want("no session (no binding)", s, c, 401, "authentication_failed")
}

// §4.6 step 1 and §4.7 (0.8.3.26) speak of "the included proof": exactly one. An
// `authenticate` whose `included` carries two session-proofs — even when one of them is
// valid — is 401 authentication_failed and establishes nothing (fail closed); one valid
// proof alone establishes (the admit twin). Zero is TestRfSessionBinding's "no proof".
func TestRfExactlyOneSessionProof(t *testing.T) {
	for name, second := range map[string]func(f *rfFixture) Included{
		"a valid proof and one binding another h": func(f *rfFixture) Included {
			return proofIncluded(f.me, f.me.PeerID(), "initiator", randomBytes(32), f.decl)
		},
		"a valid proof and one with role responder": func(f *rfFixture) Included {
			return proofIncluded(f.me, f.me.PeerID(), "responder", f.c.binding, f.decl)
		},
	} {
		f := newRF(t)
		a, inc := f.authWith(true, nil)
		for _, e := range second(f) {
			inc.Add(e)
		}
		s, c := f.run("authenticate", a, inc)
		f.want(name, s, c, 401, "authentication_failed")
		if f.c.established {
			t.Errorf("%s: the session was established", name)
		}
	}
	f := newRF(t)
	a, inc := f.authWith(true, nil)
	s, c := f.run("authenticate", a, inc)
	f.want("exactly one valid proof", s, c, 200, "")
	if !f.c.established {
		t.Error("exactly one valid proof: the session was not established")
	}
}

// §4.6 step 2: absent and invalid signatures are one answer.
func TestRfProofOfPossession(t *testing.T) {
	other, _ := MakeIdentity(fixedSeed(0xA2))
	f := newRF(t)
	a, inc := f.authWith(false, nil)
	s, c := f.run("authenticate", a, inc)
	f.want("unsigned proof", s, c, 401, "authentication_failed")

	g := newRF(t)
	a, _ = g.authWith(true, nil)
	inc = proofIncluded(other, g.me.PeerID(), "initiator", g.c.binding, g.decl) // signed by another key
	s, c = g.run("authenticate", a, inc)
	g.want("proof signed by another key", s, c, 401, "authentication_failed")

	h := newRF(t)
	a, inc = h.authWith(true, nil)
	for k, e := range inc {
		if e.Type == "system/signature" {
			sb, _ := e.Bytes("signature")
			bad := append([]byte(nil), sb...)
			bad[0] ^= 1
			forged := mustEntity("system/signature", cbor.NewMap(
				cbor.Entry("target", mustMapField(e.Data, "target")),
				cbor.Entry("signer", mustMapField(e.Data, "signer")),
				cbor.Entry("algorithm", cbor.Text("ed25519")),
				cbor.Entry("signature", cbor.Bytes(bad))))
			delete(inc, k)
			inc.Add(forged)
		}
	}
	s, c = h.run("authenticate", a, inc)
	h.want("signature bytes altered", s, c, 401, "authentication_failed")
}

// §4.6 step 3: a peer_id for another key, proven by me, is identity_mismatch; and step
// 2 precedes it.
func TestRfIdentityBinding(t *testing.T) {
	other, _ := MakeIdentity(fixedSeed(0xA2))
	f := newRF(t)
	a, _ := f.authWith(true, map[string]cbor.Value{"peer_id": cbor.Text(other.PeerID())})
	s, c := f.run("authenticate", a, proofIncluded(f.me, other.PeerID(), "initiator", f.c.binding, f.decl))
	f.want("peer_id of another key", s, c, 401, "identity_mismatch")
	g := newRF(t)
	a, inc := g.authWith(false, map[string]cbor.Value{"peer_id": cbor.Text(other.PeerID())})
	for k, e := range inc {
		if e.Type == "system/protocol/connect/session-proof" {
			delete(inc, k)
		}
	}
	inc.Add(sessionProof(session.ChannelECS, "initiator", other.PeerID(), g.c.binding, g.decl))
	s, c = g.run("authenticate", a, inc)
	g.want("peer_id of another key AND unsigned", s, c, 401, "authentication_failed")
}

// Success: the grant, the session established, the authenticated remote stored, and an
// offered `grant` recorded.
func TestRfAuthenticateEstablishes(t *testing.T) {
	f := newRF(t)
	// The offered grant names a well-formed, NON-ZERO hash. BEFORE (2026-10-18): it named
	// 33 zero bytes, which §3.9 says is "never a valid content hash" — this test pinned
	// the defect DRAFT 2's zero-token row measures (now TestDraft2ZeroGrantToken).
	tok := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("k31", cbor.Uint(1))))
	grant := mustEntity("system/capability/grant", cbor.NewMap(cbor.Entry("token", cbor.Bytes(tok.Hash))))
	a, inc := f.authWith(true, map[string]cbor.Value{"grant": grant.Data})
	out := connectHandler{f.p}.handleOp("authenticate", &dispatchCtx{exec: MakeExecute("rf", "system/protocol/connect", "authenticate", a), conn: f.c, included: inc})
	if out.status != 200 || out.result.Type != "system/capability/grant" || len(out.included) != 3 {
		t.Fatalf("authenticate: %d %s (%d included)", out.status, out.result.Type, len(out.included))
	}
	if !f.c.established || f.c.remotePeerID != f.me.PeerID() || !bytesEqual(f.c.remotePeer.Hash, f.me.IdentityHash()) {
		t.Fatalf("established %v remote %q", f.c.established, f.c.remotePeerID)
	}
	if !bytesEqual(f.c.receivedGrant.Hash, grant.Hash) {
		t.Error("authenticate.grant was not recorded")
	}
}

// connect:renew (§4.4): on an established session, the grant the handshake would
// deliver now; counted against §4.10 (h) — 429 rate_limited past it.
func TestRfRenew(t *testing.T) {
	f := newRF(t)
	s, c := f.run("renew", EmptyParams(), nil)
	f.want("renew before establishment (in-process)", s, c, 401, "authentication_failed")
	f.establish()
	out := connectHandler{f.p}.handleOp("renew", &dispatchCtx{exec: MakeExecute("rf", "system/protocol/connect", "renew", EmptyParams()), conn: f.c})
	if out.status != 200 || out.result.Type != "system/capability/grant" {
		t.Fatalf("renew: %d %q", out.status, ocCode(out))
	}
	tokH, _ := out.result.Bytes("token")
	var tok Entity
	for _, e := range out.included {
		if bytesEqual(e.Hash, tokH) {
			tok = e
		}
	}
	if g, _ := tok.Bytes("grantee"); !bytesEqual(g, f.me.IdentityHash()) {
		t.Error("renew's token is not for the session's peer")
	}
	// Drain the (h) bucket: renew is then 429 rate_limited.
	for f.p.takeHandshake() {
	}
	s, c = f.run("renew", EmptyParams(), nil)
	f.want("renew past (h)", s, c, 429, "rate_limited")
}

func mustMapField(m cbor.Value, k string) cbor.Value {
	v, ok := MapField(m, k)
	if !ok {
		panic("missing " + k)
	}
	return v
}
