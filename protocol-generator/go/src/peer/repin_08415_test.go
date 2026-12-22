package peer

// M1 re-pin 0.8.4.13 → 0.8.4.15 (core ENTITY-CORE-PROTOCOL 0.8.4.15, 9f2e95fd…). -I left
// the core (-O): its three rows were deleted from m1_08413_test.go. One row per new rule
// below; each names the plant that reddened it (a scratch edit restored after, never a
// checkout).
//
//   L1  -L §1.5/§5.2 step 2   TestL0815AuthorKeyTypeUnverifiable        plant: drop the author's verifiesKeyType test
//   L2  -L §5.2 step 3 / §5.5 TestL0815GranterKeyTypeUnverifiable       plant: drop the granter's verifiesKeyType test
//   L3  -L §5.5 multi-granter TestL0815MultiGranterSignerNotCounted     plant: verifySignatureOver ignores key_type
//   L4  -L §5.2 member types  TestL0815ParamsUnrunFormatAtMemberTypes   plant: drop paramsUnderUnrunFormat;
//                                                                       plant: test it before the member loop
//   L5  -L §4.11 pre-admission TestL0815PreAdmissionValueContentHash    plant: drop the included value's hash from the cause
//   O1  keystone, dispatch-outbound to a third peer (2026-12-10):
//                             TestO0815DispatchOutboundDialsTheNamedPeer plant: send over the inbound connection
//                             TestO0815DispatchOutboundRefusesAnImpostor plant: dial without naming the peer (discover)
//                             TestO0815DispatchOutboundNoProfileIs503    plant: fall back to the inbound connection
//                             TestO0815TransportProfileOrder             plant: sort by profile-id alone
//                             TestO0815OutboundCarriesNoResource         plant: send the §1.4 gate's resource
//   K3  K-09c-3 §4.2a          TestK09c3OutboundCarriesExpiresAtOnPlain  plant: drop the expires_at block in outboundDispatch

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// relabeled is id's system/peer with its key bytes unchanged and key_type kt: an identity
// this peer does not verify whose signatures are genuine Ed25519 over the key bytes.
func relabeled(id Identity, kt string) Entity {
	return mustEntity("system/peer", cbor.NewMap(
		cbor.Entry("public_key", cbor.Bytes(id.PublicKey())),
		cbor.Entry("key_type", cbor.Text(kt)),
	))
}

// signRelabeled is id's genuine Ed25519 signature over target, with `signer` the given identity.
func signRelabeled(id Identity, signer, target Entity) Entity {
	priv := id.priv
	if priv == nil {
		priv = ed25519.NewKeyFromSeed(id.seed)
	}
	return mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(target.Hash)),
		cbor.Entry("signer", cbor.Bytes(signer.Hash)),
		cbor.Entry("signature", cbor.Bytes(ed25519.Sign(priv, target.Hash))),
	))
}

func respStatusCode(env Envelope) (uint64, string) {
	st, _ := env.Root.Uint("status")
	res, _ := responseResult(env)
	code, _ := res.Text("code")
	return st, code
}

// ── L1 · an author whose key_type the peer does not verify ─────────────────

// §1.5 *Where this binds* / §5.2 step 2 (0.8.4.14 -L): 400 unsupported_key_type at the
// signature step, never 401 — a Reserved string, an unlisted one; before the author's
// deadline. Controls: an Ed25519 author whose signature does not verify is 401; an author
// with no key_type string at all keeps 401 (SPEC-AMBIGUITY-LOG A-GO-0815-1).
func TestL0815AuthorKeyTypeUnverifiable(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xA1))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := MakeIdentity(fixedSeed(0xA2))
	other, _ := MakeIdentity(fixedSeed(0xA3))
	req := func(author Entity, sig func(Entity) Entity) Envelope {
		exec := MakeExecute("l1", "system/tree", "get", EmptyParams(),
			withAuthor(author.Hash), withAudience(p.localPeer), withCapability(a.IdentityHash()))
		return NewEnvelope(exec, author, sig(exec))
	}
	for _, kt := range []string{"ed448", "secp256k1", "p-256", "x-unlisted"} {
		author := relabeled(a, kt)
		if v := verifyRequest(p.localPeer, p.store, req(author, func(e Entity) Entity { return signRelabeled(a, author, e) })); v != VerdictAuthorUnsupportedKeyType {
			t.Errorf("L1 author key_type %q: %v, want 400 unsupported_key_type", kt, v)
		}
	}
	if v := verifyRequest(p.localPeer, p.store, req(a.PeerEntity(), func(e Entity) Entity { return signRelabeled(other, a.PeerEntity(), e) })); v != VerdictAuthnFail {
		t.Errorf("L1 control: an Ed25519 author, signature not by it: %v, want 401", v)
	}
	noKT := mustEntity("system/peer", cbor.NewMap(cbor.Entry("public_key", cbor.Bytes(a.PublicKey()))))
	if v := verifyRequest(p.localPeer, p.store, req(noKT, func(e Entity) Entity { return signRelabeled(a, noKT, e) })); v != VerdictAuthnFail {
		t.Errorf("L1: an author with no key_type string: %v, want 401 (A-GO-0815-1)", v)
	}

	// The wire: 400 unsupported_key_type, ahead of an expired deadline (403 request_expired).
	f := newRD(t, WithOpenGrants())
	defer f.done()
	tok, chain := f.cc.Grant()
	author := relabeled(f.me, "ed448")
	exec := MakeExecute(newRequestID(), "/"+f.p.localPeer+"/system/tree", "get", EmptyParams(),
		withAuthor(author.Hash), withAudience(f.p.localPeer), withCapability(tok.Hash), withExpiresAt(1))
	resp, ok := f.cc.Send(NewEnvelope(exec, append([]Entity{tok, author, signRelabeled(f.me, author, exec)}, chain...)...))
	if !ok {
		t.Fatal("L1 wire: no response")
	}
	if st, code := respStatusCode(resp); st != 400 || code != "unsupported_key_type" {
		t.Errorf("L1 wire: an ed448 author, expired: %d %q, want 400 unsupported_key_type", st, code)
	}
}

// ── L2 · a single-sig granter whose key_type the peer does not verify ──────

// l2Chain is author A presenting leaf → root: root L → X (signed by L), leaf X → A,
// signed by X under key_type kt (genuine Ed25519 bytes). rootKT relabels L at the root.
func l2Chain(L, a, x Identity, kt, rootKT string) (leaf Entity, inc []Entity) {
	xe := x.PeerEntity()
	if kt != "ed25519" {
		xe = relabeled(x, kt)
	}
	le := L.PeerEntity()
	if rootKT != "ed25519" {
		le = relabeled(L, rootKT)
	}
	root := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(le.Hash)),
		cbor.Entry("grantee", cbor.Bytes(xe.Hash)),
		cbor.Entry("grants", valList(s7Grant(L.PeerID()))),
	))
	leaf = mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(xe.Hash)),
		cbor.Entry("grantee", cbor.Bytes(a.IdentityHash())),
		cbor.Entry("parent", cbor.Bytes(root.Hash)),
		cbor.Entry("grants", valList(s7Grant(L.PeerID()))),
	))
	return leaf, []Entity{leaf, root, le, xe, a.PeerEntity(), signRelabeled(L, le, root), signRelabeled(x, xe, leaf)}
}

// §1.5 / §5.2 step 3 item 4 / §5.5 (0.8.4.14 -L): 400 unsupported_key_type, at that link.
// Control: the same granter as Ed25519 is no refusal. The root is the exception (§1.5):
// root trust denies first, 403. On the wire the refusal is a chain-step one: after an
// expired deadline (403 request_expired), and 400 unsupported_key_type when it is live.
func TestL0815GranterKeyTypeUnverifiable(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xA5))
	if err != nil {
		t.Fatal(err)
	}
	L := p.identity
	a, _ := MakeIdentity(fixedSeed(0xA6))
	x, _ := MakeIdentity(fixedSeed(0xA7))
	present := func(leaf Entity, inc []Entity) Verdict {
		exec := MakeExecute("l2", "system/tree", "get", EmptyParams(),
			withAuthor(a.IdentityHash()), withAudience(p.localPeer), withCapability(leaf.Hash))
		return verifyRequest(p.localPeer, p.store, NewEnvelope(exec, append(inc, a.SignEntity(exec))...))
	}
	for _, kt := range []string{"ed448", "x-unlisted"} {
		if v := present(l2Chain(L, a, x, kt, "ed25519")); v != VerdictUnsupportedKeyType {
			t.Errorf("L2 granter key_type %q: %v, want 400 unsupported_key_type", kt, v)
		}
	}
	if v := present(l2Chain(L, a, x, "ed25519", "ed25519")); v == VerdictUnsupportedKeyType || v == VerdictAuthzDeny {
		t.Errorf("L2 control: an Ed25519 granter: %v, want no chain refusal", v)
	}
	if v := present(l2Chain(L, a, x, "ed25519", "ed448")); v != VerdictAuthzDeny {
		t.Errorf("L2: the ROOT's granter relabelled ed448: %v, want 403 capability_denied (root trust)", v)
	}

	f := newRD(t, WithOpenGrants())
	defer f.done()
	leaf, inc := l2Chain(f.p.identity, f.me, x, "ed448", "ed25519")
	for _, r := range []struct {
		expires uint64
		status  uint64
		code    string
	}{{1, 403, "request_expired"}, {nowMillis() + 60_000, 400, "unsupported_key_type"}} {
		exec := MakeExecute(newRequestID(), "/"+f.p.localPeer+"/system/tree", "get", EmptyParams(),
			withAuthor(f.me.IdentityHash()), withAudience(f.p.localPeer), withCapability(leaf.Hash), withExpiresAt(r.expires))
		resp, ok := f.cc.Send(NewEnvelope(exec, append(append([]Entity{}, inc...), f.me.SignEntity(exec))...))
		if !ok {
			t.Fatal("L2 wire: no response")
		}
		if st, code := respStatusCode(resp); st != r.status || code != r.code {
			t.Errorf("L2 wire, expires_at %d: %d %q, want %d %s", r.expires, st, code, r.status, r.code)
		}
	}
}

// ── L3 · a multi-granter signer the peer does not verify is not counted ────

// §1.5 / §5.5 (0.8.4.14 -L): "a signer whose key_type the peer does not verify is not
// counted, and nothing is refused for it." Root {signers [L, B, Y], threshold t}, L and B
// sign, Y is relabelled ed448 with a genuine Ed25519 signature: t = 2 admits (nothing
// refused for Y); t = 3 is 403 capability_denied (Y not counted), never 400.
func TestL0815MultiGranterSignerNotCounted(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xA9))
	if err != nil {
		t.Fatal(err)
	}
	L := p.identity
	b, _ := MakeIdentity(fixedSeed(0xAA))
	y, _ := MakeIdentity(fixedSeed(0xAB))
	a, _ := MakeIdentity(fixedSeed(0xAC))
	ye := relabeled(y, "ed448")
	for _, r := range []struct {
		threshold uint64
		want      Verdict
	}{{2, VerdictAllow}, {3, VerdictAuthzDeny}} {
		root := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.NewMap(
				cbor.Entry("signers", valList(cbor.Bytes(L.IdentityHash()), cbor.Bytes(b.IdentityHash()), cbor.Bytes(ye.Hash))),
				cbor.Entry("threshold", cbor.Uint(r.threshold)))),
			cbor.Entry("grantee", cbor.Bytes(a.IdentityHash())),
			cbor.Entry("grants", valList(s7Grant(L.PeerID()))),
		))
		inc := make(Included)
		for _, e := range []Entity{root, L.PeerEntity(), b.PeerEntity(), ye, a.PeerEntity(),
			L.SignEntity(root), b.SignEntity(root), signRelabeled(y, ye, root)} {
			inc.Add(e)
		}
		if got := fixtureVerifyChain(p.localPeer, p.store, root, inc); got != r.want {
			t.Errorf("L3 threshold %d with an ed448 signer: %v, want %v", r.threshold, got, r.want)
		}
	}
}

// ── L4 · params under a format the peer does not run, at member types ──────

// §5.2 *How deep member types goes* (0.8.4.14 -L): 400 unsupported_content_hash_format,
// never as a hash that does not bind; malformed wins — only once every member is typed.
// On the wire: an established request, and connect:renew (§4.7 step 1a).
func TestL0815ParamsUnrunFormatAtMemberTypes(t *testing.T) {
	params := func(h []byte) Entity { return Entity{Type: "primitive/any", Data: emptyMap(), Hash: h} }
	good := EmptyParams()
	unrun := append([]byte{0x02}, bytes.Repeat([]byte{0x5a}, 32)...)
	rows := []struct {
		what string
		exec Entity
		want string
	}{
		{"params under 0x02", MakeExecute("l4", "system/tree", "get", params(unrun)), "unsupported_content_hash_format"},
		{"params under 0x7f, 3 bytes", MakeExecute("l4", "system/tree", "get", params([]byte{0x7f, 1, 2})), "unsupported_content_hash_format"},
		{"malformed wins: unrun params and audience: 1", MakeExecute("l4", "system/tree", "get", params(unrun),
			withExtra([]cbor.Pair{cbor.Entry("audience", cbor.Uint(1))})), "invalid_request"},
		{"params h'02' (does not decode)", MakeExecute("l4", "system/tree", "get", params([]byte{0x02})), "invalid_request"},
		{"params 0x00 at the wrong width", MakeExecute("l4", "system/tree", "get", params(append([]byte{0x00}, bytes.Repeat([]byte{1}, 20)...))), "invalid_request"},
		{"params 0x00 that does not bind", MakeExecute("l4", "system/tree", "get", params(append([]byte{0x00}, bytes.Repeat([]byte{1}, 32)...))), "invalid_request"},
		{"control: params that binds", MakeExecute("l4", "system/tree", "get", good), ""},
	}
	for _, r := range rows {
		if got := executeMemberTypesCode(r.exec); got != r.want {
			t.Errorf("L4 %s: %q, want %q", r.what, got, r.want)
		}
	}

	f := newRD(t, WithOpenGrants())
	defer f.done()
	for _, r := range []struct {
		what string
		env  Envelope
	}{
		{"an established get", f.cc.BuildExecute(f.me, "/"+f.p.localPeer+"/system/tree", "get", params(unrun), ExecOptions{})},
		{"connect:renew", NewEnvelope(MakeExecute(newRequestID(), "system/protocol/connect", "renew", params(unrun)))},
	} {
		resp, ok := f.cc.Send(r.env)
		if !ok {
			t.Fatalf("L4 wire %s: no response", r.what)
		}
		if st, code := respStatusCode(resp); st != 400 || code != "unsupported_content_hash_format" {
			t.Errorf("L4 wire %s: %d %q, want 400 unsupported_content_hash_format", r.what, st, code)
		}
	}
}

// ── L5 · pre-admission: an included VALUE's content_hash ───────────────────

// §4.11's table and order (0.8.4.14 -L): the root's and every included value's
// content_hash, and every included key, under a format the responder does not run is 400
// unsupported_content_hash_format; hash format is judged before the root's binding. An
// included value under 0x02 beside a root whose hash does not bind is the format code,
// never hash_mismatch. Controls: a root under 0x02; an included key under 0x02; malformed
// wins (a root hash that does not decode beside an included key under 0x02).
func TestL0815PreAdmissionValueContentHash(t *testing.T) {
	unrun := append([]byte{0x02}, bytes.Repeat([]byte{0x5a}, 32)...)
	root := MakeExecute("l5", "system/tree", "get", EmptyParams())
	ent := mustEntity("test/x", cbor.NewMap(cbor.Entry("n", cbor.Uint(1))))
	withHash := func(e Entity, h []byte) cbor.Value {
		return cbor.NewMap(cbor.Entry("type", cbor.Text(e.Type)), cbor.Entry("data", e.Data), cbor.Entry("content_hash", cbor.Bytes(h)))
	}
	frame := func(rootC cbor.Value, key []byte, val cbor.Value) error {
		payload, err := cbor.Encode(cbor.NewMap(cbor.Entry("root", rootC),
			cbor.Pair{Key: cbor.Text("included"), Val: cbor.NewMap(cbor.Pair{Key: cbor.Bytes(key), Val: val})}))
		if err != nil {
			t.Fatal(err)
		}
		_, ferr := EnvelopeOfFrame(payload)
		return ferr
	}
	notBinding := append([]byte{0x00}, bytes.Repeat([]byte{0x11}, 32)...)
	for _, r := range []struct {
		what string
		err  error
		want string
	}{
		{"an included value under 0x02, the root not binding", frame(withHash(root, notBinding), ent.Hash, withHash(ent, unrun)), "unsupported_content_hash_format"},
		{"control: the root under 0x02", frame(withHash(root, unrun), ent.Hash, ent.ToCbor()), "unsupported_content_hash_format"},
		{"control: an included key under 0x02", frame(root.ToCbor(), unrun, ent.ToCbor()), "unsupported_content_hash_format"},
		{"malformed wins: root h'02', an included key under 0x02", frame(withHash(root, []byte{0x02}), unrun, ent.ToCbor()), "invalid_request"},
	} {
		if s, c := preAdmissionRefusal(r.err); s != 400 || c != r.want {
			t.Errorf("L5 %s: %d %q, want 400 %s", r.what, s, c, r.want)
		}
	}
}

// ── O1 · dispatch-outbound to a peer that is not the caller ────────────────

type o1Seam struct{ sent []Envelope }

func (s *o1Seam) conn(remote, channel string) *conn {
	reply := func(req Envelope) Envelope {
		s.sent = append(s.sent, req)
		id, _ := req.Root.Text("request_id")
		return NewEnvelope(MakeResponse(id, 200, mustEntity("primitive/any", emptyMap())))
	}
	return &conn{
		established: true, remotePeerID: remote, channel: channel,
		outbound: func(req Envelope) (Envelope, bool) { return reply(req), true },
		outboundWithin: func(req Envelope, _ time.Duration) (Envelope, bool, bool) {
			return reply(req), true, false
		},
	}
}

type o1Fix struct {
	t      *testing.T
	a      *Peer // the dispatcher
	own    Entity
	caller Identity
}

func newO1(t *testing.T) o1Fix {
	t.Helper()
	a, err := NewPeer(fixedSeed(0xC1), WithConformance())
	if err != nil {
		t.Fatal(err)
	}
	caller, _ := MakeIdentity(fixedSeed(0xC2))
	// The handler's own grant with `peers: *`, so Dimension 4 passes for any target and the
	// rows measure the dial, not authorization.
	own, _ := a.mintToken(a.identity.IdentityHash(), grantsCbor(grantSpec{
		handlers: []string{"system/validate/echo"}, operations: []string{"echo"},
		resources: []string{"system/handler/system/validate/echo"}, peers: []string{"*"}}), nil, nil)
	return o1Fix{t: t, a: a, own: own, caller: caller}
}

func (f o1Fix) call(via *conn, target string) outcome {
	pattern := "/" + f.a.localPeer + "/system/validate/dispatch-outbound"
	exec := MakeExecute("o1", pattern, "dispatch", mustEntity("primitive/any", cbor.NewMap(
		cbor.Entry("target", cbor.Text("entity://"+target+"/system/validate/echo")),
		cbor.Entry("operation", cbor.Text("echo")),
		cbor.Entry("value", cbor.NewMap(cbor.Entry("x", cbor.Uint(1)))),
	)))
	return dispatchOutboundHandler{f.a}.handleOp("dispatch", &dispatchCtx{
		exec: exec, conn: via, included: make(Included), pattern: pattern, ownGrant: f.own})
}

// profile binds a system/peer/transport/tcp profile for `of` in the dispatcher's tree.
func (f o1Fix) profile(of Identity, id, url string, extra ...cbor.Pair) {
	pairs := []cbor.Pair{
		cbor.Entry("peer_id", cbor.Text(of.PeerID())),
		cbor.Entry("transport_type", cbor.Text("tcp")),
		cbor.Entry("endpoint", cbor.NewMap(cbor.Entry("url", cbor.Text(url)))),
		cbor.Entry("supported_ops", valList(cbor.Text("EXECUTE"))),
		cbor.Entry("freshness", cbor.Text("live")),
		cbor.Entry("nonce_required", cbor.Bool(true)),
		cbor.Entry("cap_flow", cbor.Text("both")),
	}
	for _, e := range extra { // an extra key replaces a base one
		replaced := false
		for i := range pairs {
			if pairs[i].Key.Text == e.Key.Text {
				pairs[i], replaced = e, true
			}
		}
		if !replaced {
			pairs = append(pairs, e)
		}
	}
	f.a.store.Bind("/"+f.a.localPeer+"/system/peer/transport/"+hexOf(of.IdentityHash())+"/"+id,
		mustEntity("system/peer/transport/tcp", cbor.NewMap(pairs...)))
}

func listen(t *testing.T, seed byte) (*Peer, *Listener) {
	t.Helper()
	p, err := NewPeer(fixedSeed(seed), WithConformance())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := p.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	return p, ln
}

func tcpURL(ln *Listener) string { return "tcp://127.0.0.1:" + itoa(ln.Port()) }

// A target naming B (not the caller) is DIALED through B's profile, the first one that
// establishes, and answered 200 {status, result} from B; nothing is sent to the caller.
// The `primary` profile points at a closed port; the fallback reaches B.
func TestO0815DispatchOutboundDialsTheNamedPeer(t *testing.T) {
	f := newO1(t)
	b, lnB := listen(t, 0xC4)
	defer lnB.Close()
	_, dead := listen(t, 0xC5)
	deadURL := tcpURL(dead)
	dead.Close()
	f.profile(b.identity, "primary", deadURL)
	f.profile(b.identity, "fallback", tcpURL(lnB), cbor.Entry("priority", cbor.Uint(200)))
	var in o1Seam
	out := f.call(in.conn(f.caller.PeerID(), session.ChannelECS), b.localPeer)
	if out.status != 200 {
		t.Fatalf("O1: target B with a profile: %d %q, want 200", out.status, outCode(out))
	}
	if len(in.sent) != 0 {
		t.Errorf("O1: %d frame(s) sent to the caller, want none (B is not the caller)", len(in.sent))
	}
	inner, ok := out.result.Uint("status")
	if !ok || inner == 0 {
		t.Errorf("O1: the answer carries no status from B")
	}
	// The dialed session stays open after the response (lead, 2026-12-10): B can still serve
	// and renew down it, so B still holds its §3.13 session record.
	time.Sleep(100 * time.Millisecond)
	if rows := b.store.Listing("/" + b.localPeer + "/system/connection"); len(rows) == 0 {
		t.Errorf("O1: B holds no session record after the response, want the dialed session still open")
	}
	// Control: a target naming the caller rides the inbound connection, as before.
	if out := f.call(in.conn(f.caller.PeerID(), session.ChannelECS), f.caller.PeerID()); out.status != 200 || len(in.sent) != 1 {
		t.Errorf("O1 control: target the caller: %d (%d sent to it), want 200 over the inbound connection", out.status, len(in.sent))
	}
}

// A listener at B's profile address that answers as another peer C: §4.7's initiator check
// fails, the session ends with no byte, the dispatch is 503 service_unavailable, and C
// established nothing (no §3.13 session record), so it read no EXECUTE.
func TestO0815DispatchOutboundRefusesAnImpostor(t *testing.T) {
	f := newO1(t)
	b, _ := MakeIdentity(fixedSeed(0xC6))
	c, lnC := listen(t, 0xC7)
	defer lnC.Close()
	f.profile(b, "primary", tcpURL(lnC))
	var in o1Seam
	out := f.call(in.conn(f.caller.PeerID(), session.ChannelECS), b.PeerID())
	if out.status != 503 || outCode(out) != "service_unavailable" {
		t.Errorf("O1 impostor: %d %q, want 503 service_unavailable", out.status, outCode(out))
	}
	if len(in.sent) != 0 {
		t.Errorf("O1 impostor: %d frame(s) sent to the caller, want none", len(in.sent))
	}
	time.Sleep(50 * time.Millisecond)
	if rows := c.store.Listing("/" + c.localPeer + "/system/connection"); len(rows) != 0 {
		t.Errorf("O1 impostor: C holds %d session record(s), want none (no session established)", len(rows))
	}
}

// No profile for the named peer: 503 service_unavailable, nothing sent anywhere.
func TestO0815DispatchOutboundNoProfileIs503(t *testing.T) {
	f := newO1(t)
	b, _ := MakeIdentity(fixedSeed(0xC8))
	var in o1Seam
	out := f.call(in.conn(f.caller.PeerID(), session.ChannelECS), b.PeerID())
	if out.status != 503 || outCode(out) != "service_unavailable" || len(in.sent) != 0 {
		t.Errorf("O1 no profile: %d %q (%d sent), want 503 service_unavailable, none sent", out.status, outCode(out), len(in.sent))
	}
}

// EXTENSION-NETWORK §6.5.1a: (priority asc, profile-id lex), `primary` unset → 0, default
// 100; D5 a transport_type that is not the type suffix is rejected; §6.5.1's required
// fields; D4 a tcp:// url; a channel this peer does not speak.
func TestO0815TransportProfileOrder(t *testing.T) {
	f := newO1(t)
	b, _ := MakeIdentity(fixedSeed(0xC9))
	f.profile(b, "zeta", "tcp://127.0.0.1:1", cbor.Entry("priority", cbor.Uint(5)))
	f.profile(b, "alpha", "tcp://127.0.0.1:2", cbor.Entry("priority", cbor.Uint(5)))
	f.profile(b, "primary", "tcp://127.0.0.1:3")
	f.profile(b, "beta", "tcp://127.0.0.1:4") // default 100
	f.profile(b, "plainp", "tcp://127.0.0.1:5", cbor.Entry("priority", cbor.Uint(150)), cbor.Entry("channel", cbor.Text("plain")))
	f.profile(b, "a-mismatch", "tcp://127.0.0.1:6", cbor.Entry("priority", cbor.Uint(1)), cbor.Entry("transport_type", cbor.Text("websocket")))
	f.profile(b, "a-ws-url", "ws://127.0.0.1:7", cbor.Entry("priority", cbor.Uint(1)))
	f.profile(b, "a-quic", "tcp://127.0.0.1:8", cbor.Entry("priority", cbor.Uint(1)), cbor.Entry("channel", cbor.Text("quic")))
	// a profile missing a required field (cap_flow)
	f.a.store.Bind("/"+f.a.localPeer+"/system/peer/transport/"+hexOf(b.IdentityHash())+"/a-missing",
		mustEntity("system/peer/transport/tcp", cbor.NewMap(
			cbor.Entry("peer_id", cbor.Text(b.PeerID())), cbor.Entry("transport_type", cbor.Text("tcp")),
			cbor.Entry("endpoint", cbor.NewMap(cbor.Entry("url", cbor.Text("tcp://127.0.0.1:9")))),
			cbor.Entry("supported_ops", valList(cbor.Text("EXECUTE"))), cbor.Entry("freshness", cbor.Text("live")),
			cbor.Entry("nonce_required", cbor.Bool(true)), cbor.Entry("priority", cbor.Uint(0)))))
	got := f.a.transportProfilesOf(b.PeerID())
	want := []string{"primary", "alpha", "zeta", "beta", "plainp"}
	if len(got) != len(want) {
		t.Fatalf("O1 order: %d profiles %v, want %v", len(got), got, want)
	}
	for i := range want {
		if got[i].id != want[i] {
			t.Errorf("O1 order [%d]: %q, want %q (all: %v)", i, got[i].id, want[i], got)
		}
	}
	if got[4].channel != session.ChannelPlain || got[0].channel != session.ChannelECS {
		t.Errorf("O1: channels %q / %q, want plain / ecs (absent = ecs)", got[4].channel, got[0].channel)
	}
}

// ── K3 · K-09c-3: expires_at on a binding that is not secure ───────────────

// Core §4.2a: an authored request sent over a binding that is not secure carries
// `expires_at`. dispatch-outbound's reentry EXECUTE over `plain` carries it, in the
// future; over `ecs` and `tls13` it does not (the control).
func TestK09c3OutboundCarriesExpiresAtOnPlain(t *testing.T) {
	f := newO1(t)
	for _, r := range []struct {
		channel string
		want    bool
	}{{session.ChannelPlain, true}, {session.ChannelECS, false}, {session.ChannelTLS13, false}} {
		var in o1Seam
		out := f.call(in.conn(f.caller.PeerID(), r.channel), f.caller.PeerID())
		if out.status != 200 || len(in.sent) != 1 {
			t.Fatalf("K3 %s: %d %q (%d sent), want 200 and one frame", r.channel, out.status, outCode(out), len(in.sent))
		}
		exp, has := in.sent[0].Root.Uint("expires_at")
		if has != r.want {
			t.Errorf("K3 %s: expires_at present = %v, want %v", r.channel, has, r.want)
		}
		if has && exp <= nowMillis() {
			t.Errorf("K3 %s: expires_at %d is not in the future", r.channel, exp)
		}
	}
}

// The outbound EXECUTE carries no `resource`: `system/handler/{pattern}` is the §1.4 gate's
// Dimension 2 at this peer, not a data path the request accesses at the target (§3.2), and
// a target-minted credential scoped to the echo path itself must cover the request. Both
// roads: over the inbound connection and over a dialed session (a real peer B, which
// answers 200 to a credential it minted scoped to `/{B}/system/validate/echo`).
func TestO0815OutboundCarriesNoResource(t *testing.T) {
	f := newO1(t)
	var in o1Seam
	if out := f.call(in.conn(f.caller.PeerID(), session.ChannelECS), f.caller.PeerID()); out.status != 200 || len(in.sent) != 1 {
		t.Fatalf("O1 resource: reentry %d (%d sent), want 200 and one frame", out.status, len(in.sent))
	}
	if _, has := in.sent[0].Root.Field("resource"); has {
		t.Error("O1 resource: the reentry EXECUTE carries `resource`")
	}
	b, lnB := listen(t, 0xCA)
	defer lnB.Close()
	f.profile(b.identity, "primary", tcpURL(lnB))
	tok, sig := b.mintToken(f.a.identity.IdentityHash(), grantsCbor(grantSpec{
		handlers: []string{"system/validate/echo"}, operations: []string{"echo"},
		resources: []string{"/" + b.localPeer + "/system/validate/echo"}}), nil, nil)
	pattern := "/" + f.a.localPeer + "/system/validate/dispatch-outbound"
	exec := MakeExecute("o1r", pattern, "dispatch", mustEntity("primitive/any", cbor.NewMap(
		cbor.Entry("target", cbor.Text("entity://"+b.localPeer+"/system/validate/echo")),
		cbor.Entry("operation", cbor.Text("echo")),
		cbor.Entry("value", cbor.NewMap(cbor.Entry("x", cbor.Uint(1)))),
		cbor.Entry("reentry_capability", tok.ToCbor()),
		cbor.Entry("reentry_granters", valList(b.identity.PeerEntity().ToCbor())),
		cbor.Entry("reentry_cap_signatures", valList(sig.ToCbor())),
	)))
	out := dispatchOutboundHandler{f.a}.handleOp("dispatch", &dispatchCtx{
		exec: exec, conn: in.conn(f.caller.PeerID(), session.ChannelECS), included: make(Included), pattern: pattern, ownGrant: f.own})
	inner, _ := out.result.Uint("status")
	if out.status != 200 || inner != 200 {
		t.Errorf("O1 resource: B's credential scoped to its echo path: outer %d %q, inner %d, want 200 / 200", out.status, outCode(out), inner)
	}
}
