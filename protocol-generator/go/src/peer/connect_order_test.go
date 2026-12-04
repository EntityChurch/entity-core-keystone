package peer

// R-f′ of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — §4.7's total refusal order (0.8.3.5,
// total at 0.8.3.14) and §4.6 Hardening's nonce consumption. One single-failure
// input per step, one double failure per adjacent pair (the FIRST step answers),
// and the consumed-nonce sequence. Driven through the connect handler in-process.
// The candidate oracle asks only the two unknown-operation rows; the rest is here.
//
// PLANTS (each must redden a named test):
//   F1 unknown connect op back to 400 invalid_request      → TestRfUnknownOpIs501InEveryState
//   F2 hello: structure before state                       → TestRfStateBeforeStructure
//   F3 hello: hash_formats before protocols (swap 5/6)     → TestRfProtocolsBeforeHashFormats
//   F4 hello: key types before hash_formats (swap 6/7)     → TestRfHashFormatsBeforeKeyTypes
//   F5 hello: protocols before structure (swap 4/5)        → TestRfStructureBeforeProtocols
//   F6 a refused authenticate leaves the nonce live        → TestRfRefusedAuthenticateConsumesTheNonce
//   F7 authenticate: structure before state                → TestRfAuthenticateStateBeforeEverything

import (
	"testing"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

type rfFixture struct {
	t  *testing.T
	h  connectHandler
	c  *conn
	me Identity
}

func newRF(t *testing.T) *rfFixture {
	t.Helper()
	p, err := NewPeer(fixedSeed(0xA0))
	if err != nil {
		t.Fatal(err)
	}
	me, _ := MakeIdentity(fixedSeed(0xA1))
	return &rfFixture{t: t, h: connectHandler{p}, c: &conn{}, me: me}
}

// helloWith is a valid hello with `set` overriding fields and `drop` removing them.
func (f *rfFixture) helloWith(set map[string]cbor.Value, drop ...string) Entity {
	fields := map[string]cbor.Value{
		"peer_id":      cbor.Text(f.me.PeerID()),
		"nonce":        cbor.Bytes(randomBytes(32)),
		"protocols":    strList("entity-core/1.0"),
		"timestamp":    cbor.Uint(nowMillis()),
		"hash_formats": strList("ecfv1-sha256"),
		"key_types":    strList("ed25519"),
	}
	for k, v := range set {
		fields[k] = v
	}
	for _, k := range drop {
		delete(fields, k)
	}
	var es []cbor.Pair
	for k, v := range fields {
		es = append(es, cbor.Entry(k, v))
	}
	return mustEntity("system/protocol/connect/hello", cbor.NewMap(es...))
}

// authWith is a valid authenticate against the connection's live nonce, signed or
// not, with the same override/drop shape.
func (f *rfFixture) authWith(sign bool, set map[string]cbor.Value, drop ...string) (Entity, Included) {
	fields := map[string]cbor.Value{
		"peer_id":    cbor.Text(f.me.PeerID()),
		"public_key": cbor.Bytes(f.me.PublicKey()),
		"key_type":   cbor.Text("ed25519"),
		"nonce":      cbor.Bytes(f.c.issuedNonce),
	}
	for k, v := range set {
		fields[k] = v
	}
	for _, k := range drop {
		delete(fields, k)
	}
	var es []cbor.Pair
	for k, v := range fields {
		es = append(es, cbor.Entry(k, v))
	}
	auth := mustEntity("system/protocol/connect/authenticate", cbor.NewMap(es...))
	inc := make(Included)
	if sign {
		inc.Add(f.me.SignEntity(auth))
	}
	inc.Add(f.me.PeerEntity())
	return auth, inc
}

func (f *rfFixture) run(op string, params Entity, inc Included) (uint64, string) {
	f.t.Helper()
	out := f.h.handleOp(op, &dispatchCtx{exec: MakeExecute("rf", "system/protocol/connect", op, params), conn: f.c, included: inc})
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

func (f *rfFixture) hello() {
	f.t.Helper()
	if s, c := f.run("hello", f.helloWith(nil), nil); s != 200 {
		f.t.Fatalf("antecedent hello refused: %d %q", s, c)
	}
}

func (f *rfFixture) establish() {
	f.t.Helper()
	f.hello()
	a, inc := f.authWith(true, nil)
	if s, c := f.run("authenticate", a, inc); s != 200 {
		f.t.Fatalf("antecedent authenticate refused: %d %q", s, c)
	}
}

var unallocatedKeyPeer = entitycore.PeerID{KeyType: 0x7f, HashType: entitycore.HashTypeIdentity, Digest: make([]byte, 32)}.Format()

// Step 2, in every state, including a ping (no keepalive here; NETWORK 1.14).
func TestRfUnknownOpIs501InEveryState(t *testing.T) {
	f := newRF(t)
	s, c := f.run("frobnicate", f.helloWith(nil), nil)
	f.want("unknown op, fresh", s, c, 501, "unsupported_operation")
	f.hello()
	s, c = f.run("ping", f.helloWith(nil), nil)
	f.want("ping, half-open", s, c, 501, "unsupported_operation")
	g := newRF(t)
	g.establish()
	s, c = g.run("frobnicate", g.helloWith(nil), nil)
	g.want("unknown op, established", s, c, 501, "unsupported_operation")
}

// Step 4 for an absent operation name — not step 2.
func TestRfAbsentOperationIsStructure(t *testing.T) {
	f := newRF(t)
	s, c := f.run("", f.helloWith(nil), nil)
	f.want("absent operation", s, c, 400, "invalid_request")
}

// Step 3: both 409s, and parameters are not evaluated (3+4).
func TestRfStateBeforeStructure(t *testing.T) {
	f := newRF(t)
	f.hello()
	s, c := f.run("hello", f.helloWith(nil, "protocols"), nil)
	f.want("second hello on half-open, protocols absent", s, c, 409, "connection_sequence_error")
	g := newRF(t)
	g.establish()
	s, c = g.run("hello", g.helloWith(nil, "protocols"), nil)
	g.want("second hello on established, protocols absent", s, c, 409, "connection_already_established")
}

// Step 4 single failures.
func TestRfHelloStructure(t *testing.T) {
	for name, tc := range map[string]struct {
		set  map[string]cbor.Value
		drop []string
	}{
		"protocols absent":    {nil, []string{"protocols"}},
		"protocols empty":     {map[string]cbor.Value{"protocols": strList()}, nil},
		"protocols not array": {map[string]cbor.Value{"protocols": cbor.Text("entity-core/1.0")}, nil},
		"peer_id absent":      {nil, []string{"peer_id"}},
		"nonce absent":        {nil, []string{"nonce"}},
		"peer_id undecodable": {map[string]cbor.Value{"peer_id": cbor.Text("0OIl")}, nil},
	} {
		f := newRF(t)
		s, c := f.run("hello", f.helloWith(tc.set, tc.drop...), nil)
		f.want(name, s, c, 400, "invalid_request")
	}
}

// A peer_id that DECODES and names an unallocated key type is step 7, not 4.
func TestRfUnallocatedKeyTypeIsNotStructure(t *testing.T) {
	f := newRF(t)
	s, c := f.run("hello", f.helloWith(map[string]cbor.Value{"peer_id": cbor.Text(unallocatedKeyPeer)}), nil)
	f.want("peer_id with unallocated key type", s, c, 400, "unsupported_key_type")
}

// Steps 5, 6, 7 single failures.
func TestRfNegotiationSingles(t *testing.T) {
	f := newRF(t)
	s, c := f.run("hello", f.helloWith(map[string]cbor.Value{"protocols": strList("entity-core/9")}), nil)
	f.want("protocols disjoint", s, c, 400, "incompatible_protocol")
	f = newRF(t)
	s, c = f.run("hello", f.helloWith(map[string]cbor.Value{"hash_formats": strList("x")}), nil)
	f.want("hash_formats disjoint", s, c, 400, "incompatible_hash_format")
	f = newRF(t)
	s, c = f.run("hello", f.helloWith(map[string]cbor.Value{"key_types": strList("x")}), nil)
	f.want("key_types excludes ours", s, c, 400, "unsupported_key_type")
}

// 4+5.
func TestRfStructureBeforeProtocols(t *testing.T) {
	f := newRF(t)
	s, c := f.run("hello", f.helloWith(map[string]cbor.Value{"protocols": strList("entity-core/9")}, "peer_id"), nil)
	f.want("peer_id absent AND protocols disjoint", s, c, 400, "invalid_request")
}

// 5+6.
func TestRfProtocolsBeforeHashFormats(t *testing.T) {
	f := newRF(t)
	s, c := f.run("hello", f.helloWith(map[string]cbor.Value{
		"protocols": strList("entity-core/9"), "hash_formats": strList("x")}), nil)
	f.want("protocols AND hash_formats disjoint", s, c, 400, "incompatible_protocol")
}

// 6+7.
func TestRfHashFormatsBeforeKeyTypes(t *testing.T) {
	f := newRF(t)
	s, c := f.run("hello", f.helloWith(map[string]cbor.Value{
		"hash_formats": strList("x"), "key_types": strList("x")}), nil)
	f.want("hash_formats disjoint AND key_types excludes ours", s, c, 400, "incompatible_hash_format")
	// Step 7 has TWO arms; the peer_id key type is the other one. Added after a plant
	// moving only that arm ahead of hash_formats survived on haskell (and would on go).
	g := newRF(t)
	s, c = g.run("hello", g.helloWith(map[string]cbor.Value{
		"hash_formats": strList("x"), "peer_id": cbor.Text(unallocatedKeyPeer)}), nil)
	g.want("hash_formats disjoint AND peer_id key type unallocated", s, c, 400, "incompatible_hash_format")
}

// authenticate: state precedes step 4 and §4.6 step 0.
func TestRfAuthenticateStateBeforeEverything(t *testing.T) {
	f := newRF(t)
	a, inc := f.authWith(true, map[string]cbor.Value{"key_type": cbor.Text("x")}, "public_key")
	s, c := f.run("authenticate", a, inc)
	f.want("pre-hello authenticate, malformed and unsupported key type", s, c, 401, "invalid_nonce")
}

// authenticate step 4: an absent nonce AND a bad signature is 400, not 401.
func TestRfAuthenticateStructure(t *testing.T) {
	for _, field := range []string{"nonce", "peer_id", "public_key", "key_type"} {
		f := newRF(t)
		f.hello()
		a, inc := f.authWith(false, nil, field)
		s, c := f.run("authenticate", a, inc)
		f.want("authenticate "+field+" absent, unsigned", s, c, 400, "invalid_request")
	}
}

// §4.6 Hardening (0.8.3.14): a refused authenticate consumes the nonce. Refused at
// step 2, then the right nonce is invalid_nonce, then a hello is out of order.
func TestRfRefusedAuthenticateConsumesTheNonce(t *testing.T) {
	f := newRF(t)
	f.hello()
	a, inc := f.authWith(false, nil)
	s, c := f.run("authenticate", a, inc)
	f.want("unsigned authenticate", s, c, 401, "authentication_failed")
	a2, inc2 := f.authWith(true, map[string]cbor.Value{"nonce": mustMapField(a.Data, "nonce")})
	s, c = f.run("authenticate", a2, inc2)
	f.want("second authenticate, correct nonce", s, c, 401, "invalid_nonce")
	s, c = f.run("hello", f.helloWith(nil), nil)
	f.want("hello after the nonce was consumed", s, c, 409, "connection_sequence_error")
}

func mustMapField(m cbor.Value, k string) cbor.Value {
	v, ok := MapField(m, k)
	if !ok {
		panic("missing " + k)
	}
	return v
}
