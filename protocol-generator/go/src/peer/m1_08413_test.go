package peer

// M1 re-pin 0.8.4.11 → 0.8.4.13 (core ENTITY-CORE-PROTOCOL 0.8.4.13, edb318f8…), one row
// per brief item. Each row names the plant that reddened it (a scratch copy of the green
// file restored after, never a checkout).
//
//   1  -K K1, §5.7      TestM1K1CaveatCarrierAdmittedChildDenied        plant: readability back on every link
//   2  -K K2, §5.2      TestM1K2StructuralPassPrecedesFormatPass        plant: M3 out of chainStructurallyValid
//   3  -J, §6.1/§6.2    TestM1JRegisterRecordsExpression,
//                       TestM1JDispatchRunsOnlyTheRecordedExpression    plant: drop the recorded-hash test in entityNativeDispatch
//   4  -I, §6.8/§6.12   TestM1IOpenConnectionOnly*                      plant: ignore the mark (ride ctx.conn)
//   5  §6.9a item 4     TestM1SeedIssuanceRecords                       plant: record the default entry at bootstrap
//   6  §5.2 member types TestM1MemberTypesRequiredMembers*              plant: drop executeRequiredMembers
//   7  §1.2/§6.2 revoke TestM1RevokeOtherZeroSpellings                 plant: isZeroHash back in revoke
//   8  §1.4/§5.4 mint   TestM1MintNeverMatchPatternInvalidPath          plant: drop the scan in mintBounded
//   9  §7.3 One encoding TestM1VarintOneEncodingAtThreeSites           plant: admit a tenth varint byte of 0x01

import (
	"bytes"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
	"github.com/entity-core/entity-core-protocol-go/internal/varint"
)

// ── 1 · -K K1: the carrier of a delegation caveat is not denied for it ─────────

// §5.7 (0.8.4.13): "an unknown key in a link's caveats denies every link delegated from
// it … The carrier itself is not denied for its own caveats." An unknown key, a non-map
// block and `no_delegation: 1` each: the carrier presented alone is admitted; the same
// carrier with a child delegated beneath it is 403 capability_denied (the control).
func TestM1K1CaveatCarrierAdmittedChildDenied(t *testing.T) {
	for what, cav := range map[string]*cbor.Value{
		"an unknown key":          kv(cbor.Entry("max_hops_by_region", cbor.Uint(1))),
		"a non-map block":         vp(cbor.Text("no_delegation")),
		"no_delegation: 1":        kv(cbor.Entry("no_delegation", cbor.Uint(1))),
		"max_delegation_ttl \"\"": kv(cbor.Entry("max_delegation_ttl", cbor.Text(""))),
	} {
		// The carrier is the root (L → X), presented alone.
		c, leaf := s13Chain(t, cav, nil)
		p := c.f.p
		if got := fixtureVerifyChain(p.localPeer, p.store, c.root, c.inc); got != VerdictAllow {
			t.Errorf("K1 %s: the carrier presented alone = %v, want admitted", what, got)
		}
		// Control: a child delegated from it is denied.
		if got := fixtureVerifyChain(p.localPeer, p.store, leaf, c.inc); got != VerdictAuthzDeny {
			t.Errorf("K1 %s: a child of the carrier = %v, want 403 capability_denied", what, got)
		}
		// The carrier as the presented LEAF, beneath a clean root: admitted.
		c2, leaf2 := s13Chain(t, nil, cav)
		if got := fixtureVerifyChain(c2.f.p.localPeer, c2.f.p.store, leaf2, c2.inc); got != VerdictAllow {
			t.Errorf("K1 %s: the carrier as the presented leaf = %v, want admitted", what, got)
		}
	}
}

// ── 2 · -K K2: the structural pass over every link precedes the format pass ────

// k2Request is an EXECUTE by author A presenting leaf → root, where root is a
// multi-granter {signers [L, B], threshold} and the leaf's single-sig granter is under
// 0x02 (a format this peer does not run).
func k2Request(t *testing.T, p *Peer, threshold uint64) Envelope {
	t.Helper()
	L := p.identity
	b, _ := MakeIdentity(fixedSeed(0xB2))
	a, _ := MakeIdentity(fixedSeed(0xB3))
	x, _ := MakeIdentity(fixedSeed(0xB4))
	root := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.NewMap(
			cbor.Entry("signers", valList(cbor.Bytes(L.IdentityHash()), cbor.Bytes(b.IdentityHash()))),
			cbor.Entry("threshold", cbor.Uint(threshold)))),
		cbor.Entry("grantee", cbor.Bytes(x.IdentityHash())),
		cbor.Entry("grants", valList(s7Grant(L.PeerID()))),
	))
	unrun := append([]byte{0x02}, bytes.Repeat([]byte{0x5a}, 32)...)
	leaf := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(unrun)),
		cbor.Entry("grantee", cbor.Bytes(a.IdentityHash())),
		cbor.Entry("parent", cbor.Bytes(root.Hash)),
		cbor.Entry("grants", valList(s7Grant(L.PeerID()))),
	))
	exec := MakeExecute("k2", "system/tree", "get", EmptyParams(),
		withAuthor(a.IdentityHash()), withAudience(p.localPeer), withCapability(leaf.Hash))
	return NewEnvelope(exec, a.PeerEntity(), a.SignEntity(exec), leaf, root,
		L.PeerEntity(), b.PeerEntity(), x.PeerEntity(), L.SignEntity(root), b.SignEntity(root))
}

// §5.2 *The order* (0.8.4.13): after the leaf's grantee tests, collection and the
// minted_under test, (1) the structural tests over every link (the type, M3, NEVER_MATCH)
// → 403 capability_denied; (2) the format of every address → 400
// unsupported_content_hash_format. CHAIN-PASS-1: a threshold-1 root (M3) above a leaf
// whose granter is under 0x02 is 403; control: the root made valid is the named 400.
func TestM1K2StructuralPassPrecedesFormatPass(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xB1))
	if err != nil {
		t.Fatal(err)
	}
	if got := verifyRequest(p.localPeer, p.store, k2Request(t, p, 1)); got != VerdictAuthzDeny {
		t.Errorf("K2: root threshold 1 (M3) and a leaf granter under 0x02 = %v, want 403 capability_denied", got)
	}
	if got := verifyRequest(p.localPeer, p.store, k2Request(t, p, 2)); got != VerdictUnsupportedFormat {
		t.Errorf("K2 control: the root valid, a leaf granter under 0x02 = %v, want 400 unsupported_content_hash_format", got)
	}
}

// ── 3 · -J: register records the expression; dispatch runs only it ─────────

func jLiteral(v uint64) Entity {
	return mustEntity("compute/literal", cbor.NewMap(cbor.Entry("value", cbor.Uint(v))))
}

// §6.2 process_registration (0.8.4.13): `expression: bound_hash(expression_path)`,
// absent when none is bound. §3.7: the handler block carries it.
func TestM1JRegisterRecordsExpression(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	abs := func(rel string) string { return "/" + f.p.localPeer + "/" + rel }
	body := jLiteral(7)
	f.p.store.Bind(abs("app/j1-body"), body)
	f.entityNative("j1", "app/j1-body")
	h, _ := f.p.store.GetAt(abs("app/j1"))
	if got, ok := h.Bytes("expression"); !ok || !bytesEqual(got, body.Hash) {
		t.Errorf("J register: handler.expression = %x (present %v), want the bound body's hash %x", got, ok, body.Hash)
	}
	f.entityNative("j2", "app/j2-unbound")
	h2, _ := f.p.store.GetAt(abs("app/j2"))
	if _, ok := h2.Field("expression"); ok {
		t.Error("J register: expression_path unbound at register, yet `expression` was recorded")
	}
}

// §6.1 entity-native dispatch step 2 (0.8.4.13): after the grant check, a binding whose
// hash differs from the recorded `expression`, or a binding where register recorded none,
// is 403 permission_denied WITHOUT invoking the evaluator (the substituted body here is a
// compute/literal with no `value`: evaluated, it would answer 400). An unbound
// expression_path stays 501. A re-register changes the body.
func TestM1JDispatchRunsOnlyTheRecordedExpression(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	abs := func(rel string) string { return "/" + f.p.localPeer + "/" + rel }
	unevaluable := mustEntity("compute/literal", cbor.NewMap(cbor.Entry("not_value", cbor.Uint(1))))

	f.p.store.Bind(abs("app/j3-body"), jLiteral(1))
	f.entityNative("j3", "app/j3-body")
	f.want("app/j3", "run", 200, "", "J control: the recorded expression runs")

	f.p.store.Bind(abs("app/j3-body"), unevaluable) // tree write, not register
	f.want("app/j3", "run", 403, "permission_denied", "J: a binding that is not the recorded expression")

	f.entityNative("j3", "app/j3-body") // register again: the body is changed by register
	f.want("app/j3", "run", 400, "unexpected_params", "J control: re-registered, the new body is evaluated")

	f.entityNative("j4", "app/j4-body") // nothing bound at register: none recorded
	f.want("app/j4", "run", 501, "unsupported_operation", "J control: an unbound expression_path is 501")
	f.p.store.Bind(abs("app/j4-body"), jLiteral(2))
	f.want("app/j4", "run", 403, "permission_denied", "J: a binding where register recorded none")

	// Step 1 precedes step 2: no grant and a substituted body is still permission_denied
	// (one code), and the grant check is what answers it.
	f.unbindGrant("app/j3")
	f.want("app/j3", "run", 403, "permission_denied", "J: no grant")
}

// ── 4 · -I: open_connection_only ──────────────────────────────────────────

type ocoSeam struct {
	sent  []Envelope
	fail  bool
	stale bool // outboundWithin expires (recv_timeout)
}

func (s *ocoSeam) conn(remote string) *conn {
	return &conn{
		established:  true,
		remotePeerID: remote,
		outbound: func(req Envelope) (Envelope, bool) {
			s.sent = append(s.sent, req)
			if s.fail {
				return Envelope{}, false
			}
			id, _ := req.Root.Text("request_id")
			return NewEnvelope(MakeResponse(id, 200, mustEntity("primitive/any", emptyMap()))), true
		},
		outboundWithin: func(req Envelope, _ time.Duration) (Envelope, bool, bool) {
			s.sent = append(s.sent, req)
			if s.stale {
				return Envelope{}, false, true
			}
			if s.fail {
				return Envelope{}, false, false
			}
			id, _ := req.Root.Text("request_id")
			return NewEnvelope(MakeResponse(id, 200, mustEntity("primitive/any", emptyMap()))), true, false
		},
	}
}

type ocoFix struct {
	t     *testing.T
	p     *Peer
	own   Entity
	r, tp Identity // the session's remote, and a third peer
}

func newOco(t *testing.T) ocoFix {
	t.Helper()
	p, err := NewPeer(fixedSeed(0xC1), WithConformance())
	if err != nil {
		t.Fatal(err)
	}
	r, _ := MakeIdentity(fixedSeed(0xC2))
	tp, _ := MakeIdentity(fixedSeed(0xC3))
	// The handler's own grant with `peers: *`, so Dimension 4 passes for any target and the
	// rows measure the session test, not authorization.
	own, _ := p.mintToken(p.identity.IdentityHash(), grantsCbor(grantSpec{
		handlers: []string{"system/validate/echo"}, operations: []string{"echo"},
		resources: []string{"system/handler/system/validate/echo"}, peers: []string{"*"}}), nil, nil)
	return ocoFix{t: t, p: p, own: own, r: r, tp: tp}
}

func (f ocoFix) call(via *conn, target string, inherited bool, extra ...cbor.Pair) outcome {
	pairs := append([]cbor.Pair{
		cbor.Entry("target", cbor.Text("entity://"+target+"/system/validate/echo")),
		cbor.Entry("operation", cbor.Text("echo")),
		cbor.Entry("value", cbor.NewMap(cbor.Entry("x", cbor.Uint(1)))),
	}, extra...)
	pattern := "/" + f.p.localPeer + "/system/validate/dispatch-outbound"
	exec := MakeExecute("oco", pattern, "dispatch", mustEntity("primitive/any", cbor.NewMap(pairs...)))
	return dispatchOutboundHandler{f.p}.handleOp("dispatch", &dispatchCtx{
		exec: exec, conn: via, included: make(Included), pattern: pattern, ownGrant: f.own,
		openConnectionOnly: inherited})
}

var ocoMark = cbor.Entry("open_connection_only", cbor.Bool(true))

func ocoCode(o outcome) string { c, _ := o.result.Text("code"); return c }

// §6.8 / §6.12 (0.8.4.12): under the mark, a target with no established session is 503
// no_open_connection, caller-side — no frame sent, no session begun. Control: unmarked,
// the same dispatch is sent (this peer answers on the inbound connection).
func TestM1IOpenConnectionOnlyNoSessionDialsNothing(t *testing.T) {
	f := newOco(t)
	var seam ocoSeam
	via := seam.conn(f.r.PeerID())
	out := f.call(via, f.tp.PeerID(), false, ocoMark)
	if out.status != 503 || ocoCode(out) != "no_open_connection" {
		t.Errorf("I: marked, no session with the target: %d %q, want 503 no_open_connection", out.status, ocoCode(out))
	}
	if len(seam.sent) != 0 {
		t.Errorf("I: marked, no session with the target: %d frame(s) sent, want none", len(seam.sent))
	}
	// An INHERITED mark (whoever started the dispatch on this peer), with params saying
	// false: the mark is not removed.
	out = f.call(via, f.tp.PeerID(), true, cbor.Entry("open_connection_only", cbor.Bool(false)))
	if out.status != 503 || ocoCode(out) != "no_open_connection" || len(seam.sent) != 0 {
		t.Errorf("I: an inherited mark, params false: %d %q (%d sent), want 503 no_open_connection, none sent", out.status, ocoCode(out), len(seam.sent))
	}
	// Control: unmarked, the dispatch is sent.
	if out := f.call(via, f.tp.PeerID(), false); out.status != 200 || len(seam.sent) != 1 {
		t.Errorf("I control: unmarked: %d (%d sent), want 200 and one frame", out.status, len(seam.sent))
	}
	// The mark's own type: not a boolean is the handler's params failing, 400.
	if out := f.call(via, f.tp.PeerID(), false, cbor.Entry("open_connection_only", cbor.Uint(1))); out.status != 400 || ocoCode(out) != "invalid_params" {
		t.Errorf("I: open_connection_only: 1: %d %q, want 400 invalid_params", out.status, ocoCode(out))
	}
}

// Under the mark a session already established with the target carries the dispatch, in
// either direction: the inbound session the request arrived on, a session the target
// opened to this peer, or one this peer dialed. The mark is never on the wire.
func TestM1IOpenConnectionOnlyOpenSessionCarries(t *testing.T) {
	f := newOco(t)
	var in ocoSeam
	via := in.conn(f.r.PeerID())
	out := f.call(via, f.r.PeerID(), false, ocoMark)
	if out.status != 200 || len(in.sent) != 1 {
		t.Fatalf("I: marked, the target is this session's remote: %d %q (%d sent), want 200 over it", out.status, ocoCode(out), len(in.sent))
	}
	sent := in.sent[0]
	if _, ok := sent.Root.Field("open_connection_only"); ok {
		t.Error("I: the outbound EXECUTE carries open_connection_only — it is never placed on the wire")
	}
	if pe, ok := sent.Root.SubEntity("params"); ok {
		if _, ok := pe.Field("open_connection_only"); ok {
			t.Error("I: the outbound params carry open_connection_only")
		}
	}
	for _, set := range []string{"accepted", "dialed"} {
		var other ocoSeam
		tio := &transportIO{c: other.conn(f.tp.PeerID()), ended: make(chan struct{})}
		on := f.p.trackLive
		if set == "dialed" {
			on = f.p.trackDialed
		}
		on(tio, true)
		before := len(in.sent)
		out := f.call(via, f.tp.PeerID(), false, ocoMark)
		if out.status != 200 || len(other.sent) != 1 || len(in.sent) != before {
			t.Errorf("I: marked, a session %s with the target: %d %q (target %d, inbound %d sent), want 200 over that session",
				set, out.status, ocoCode(out), len(other.sent), len(in.sent)-before)
		}
		close(tio.ended) // ended: no longer established
		if out := f.call(via, f.tp.PeerID(), false, ocoMark); out.status != 503 || ocoCode(out) != "no_open_connection" {
			t.Errorf("I: marked, the %s session ended: %d %q, want 503 no_open_connection", set, out.status, ocoCode(out))
		}
		on(tio, false)
	}
}

// A send over the session the mark rides that fails answers as any send does —
// connection_broken, or recv_timeout under a deadline — never no_open_connection, and the
// mark adds no resend.
func TestM1IOpenConnectionOnlyFailedSendAnswersTheTransportsCode(t *testing.T) {
	f := newOco(t)
	broken := ocoSeam{fail: true}
	out := f.call(broken.conn(f.r.PeerID()), f.r.PeerID(), false, ocoMark)
	if out.status != 503 || ocoCode(out) != "connection_broken" || len(broken.sent) != 1 {
		t.Errorf("I: marked, the send fails: %d %q (%d sent), want 503 connection_broken, sent once", out.status, ocoCode(out), len(broken.sent))
	}
	stale := ocoSeam{stale: true}
	out = f.call(stale.conn(f.r.PeerID()), f.r.PeerID(), false, ocoMark, cbor.Entry("deadline_ms", cbor.Uint(100)))
	if out.status != 503 || ocoCode(out) != "recv_timeout" || len(stale.sent) != 1 {
		t.Errorf("I: marked, the send times out: %d %q (%d sent), want 503 recv_timeout, sent once", out.status, ocoCode(out), len(stale.sent))
	}
}

// ── 5 · §6.9a item 4: the seed's issuance records ─────────────────────────

// §6.9a item 4 (0.8.4.13): "Each detached-signature entry is written with its issuance
// record (§5.1). A tree-as-trust-root entry is not a root that is presented, and has none;
// each token minted from it is recorded at its mint." This peer's seed: the self-owner
// entry (detached-signature) is recorded; `default` (a policy-entry, tree-as-trust-root)
// has none; a handshake token minted from it is recorded.
func TestM1SeedIssuanceRecords(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xD1))
	if err != nil {
		t.Fatal(err)
	}
	base := "/" + p.localPeer + "/system/capability/policy/"
	owner, ok := p.store.GetAt(base + hexOf(p.identity.IdentityHash()))
	if !ok || owner.Type != "system/capability/token" {
		t.Fatalf("precondition: the self-owner seed entry is not a token at its hex key")
	}
	if !holdsIssuanceRecord(p.localPeer, p.store, owner.Hash) {
		t.Error("§6.9a: the detached-signature self-owner entry has no issuance record")
	}
	def, ok := p.store.GetAt(base + "default")
	if !ok || def.Type != "system/capability/policy-entry" {
		t.Fatalf("precondition: default is not a policy-entry")
	}
	if holdsIssuanceRecord(p.localPeer, p.store, def.Hash) {
		t.Error("§6.9a: the tree-as-trust-root `default` entry has an issuance record — it is not a presented root")
	}
	remote, _ := MakeIdentity(fixedSeed(0xD2))
	tok, _, err := p.mintHandshakeToken(remote.PeerEntity(), remote.PeerID())
	if err != nil {
		t.Fatal(err)
	}
	if !holdsIssuanceRecord(p.localPeer, p.store, tok.Hash) {
		t.Error("§6.9a: a token minted from the tree-as-trust-root entry is not recorded at its mint")
	}
}

// ── 6 · §5.2 member types: an absent required member ──────────────────────

// §3.2 / §5.2 (SESSION-MEMBER-TYPES): `request_id`, `uri`, `operation` and `params` are not
// optional, and member types judges presence — each absent is 400 invalid_request, the
// order's first step.
func TestM1MemberTypesRequiredMembersPredicate(t *testing.T) {
	full := []cbor.Pair{
		cbor.Entry("request_id", cbor.Text("m6")), cbor.Entry("uri", cbor.Text("system/tree")),
		cbor.Entry("operation", cbor.Text("get")), cbor.Entry("params", EmptyParams().ToCbor()),
	}
	if !executeFieldsTyped(mustEntity("system/protocol/execute", cbor.NewMap(full...))) {
		t.Fatal("control: every required member present is refused")
	}
	for i, p := range full {
		rest := append(append([]cbor.Pair(nil), full[:i]...), full[i+1:]...)
		if executeFieldsTyped(mustEntity("system/protocol/execute", cbor.NewMap(rest...))) {
			t.Errorf("member types: no %s admitted, want 400 invalid_request", p.Key.Text)
		}
	}
}

// Over a session, re-signed: no uri, no operation, no params → 400 invalid_request
// (control: the same request with every member, 200). No request_id is played on a
// session pipe, since a caller cannot correlate it: 400 invalid_request carrying "".
func TestM1MemberTypesRequiredMembersOnTheSession(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	res := []cbor.Pair{cbor.Entry("resource", cbor.NewMap(cbor.Entry("targets", strList("system/handler/system/tree"))))}
	s, c := sendStatus(t, f, authoredEnv(f, tree, "get", EmptyParams().ToCbor(), res), "control")
	wantRow(t, "member types control", s, c, 200, "")
	for _, drop := range []string{"uri", "operation", "params"} {
		env := authoredEnv(f, tree, "get", EmptyParams().ToCbor(), res)
		var pairs []cbor.Pair
		for _, p := range env.Root.Data.Map {
			if p.Key.Text != drop {
				pairs = append(pairs, p)
			}
		}
		exec := mustEntity("system/protocol/execute", cbor.NewMap(pairs...))
		resigned := NewEnvelope(exec, f.me.PeerEntity(), f.me.SignEntity(exec), f.cc.capability, f.cc.granterPeer, f.cc.capSignature)
		s, c := sendStatus(t, f, resigned, "no "+drop)
		wantRow(t, "member types: no "+drop, s, c, 400, "invalid_request")
	}
	tio, remote := rhPipe(t)
	tio.signer = &rhRemote
	frames := framesWithin(remote)
	b, _ := FrameOfEnvelope(execWith(cbor.Entry("uri", cbor.Text("system/tree")),
		cbor.Entry("operation", cbor.Text("get")), cbor.Entry("params", EmptyParams().ToCbor())))
	_ = WriteFrame(remote, b)
	select {
	case fb := <-frames:
		e, _ := EnvelopeOfFrame(fb)
		if ResponseStatus(e) != 400 || responseCode(e) != "invalid_request" {
			t.Errorf("member types: no request_id: %d %q, want 400 invalid_request", ResponseStatus(e), responseCode(e))
		}
	case <-time.After(3 * time.Second):
		t.Error("member types: no request_id: no refusal (admitted past member types)")
	}
}

// ── 7 · revoke.token's other zero spellings ───────────────────────────────

// §1.2 ZERO_HASH: no other byte string is the zero hash; revoke-request.token that does
// not decode, or is the wrong width, fails the operation's input type: 400 invalid_params.
// ZERO_HASH itself is 400 invalid_params too (-C Am. 5 row 59). Control: a well-formed
// hash no token has → 200.
func TestM1RevokeOtherZeroSpellings(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xE1))
	if err != nil {
		t.Fatal(err)
	}
	revoke := func(tok []byte) outcome {
		return p.peerAct("revoke", mustEntity("system/capability/revoke-request",
			cbor.NewMap(cbor.Entry("token", cbor.Bytes(tok)))))
	}
	for what, tok := range map[string][]byte{
		"h''":                   {},
		"h'00'":                 {0x00},
		"0x00 ‖ 0x00×31 (32 B)": make([]byte, 32),
		"0x00 ‖ 0x00×33 (34 B)": make([]byte, 34),
	} {
		if out := revoke(tok); out.status != 400 || ocoCode(out) != "invalid_params" {
			t.Errorf("revoke token %s: %d %q, want 400 invalid_params", what, out.status, ocoCode(out))
		}
	}
	if out := revoke(make([]byte, 33)); out.status != 400 || ocoCode(out) != "invalid_params" {
		t.Errorf("revoke ZERO_HASH: %d %q, want 400 invalid_params (-C Am. 5 row 59)", out.status, ocoCode(out))
	}
	if out := revoke(append([]byte{0x00}, bytes.Repeat([]byte{0x3c}, 32)...)); out.status != 200 {
		t.Errorf("revoke control, a well-formed hash no token has: %d %q, want 200", out.status, ocoCode(out))
	}
}

// ── 8 · */x at mint ─────────────────────────────────────────────────────────

// §1.4 / §5.4 (CORE-EXCLUDE-UNMATCHABLE-1, second arm): a requested grant with `*/x` as
// its resources include, appended to its resources exclude, or as its handlers include
// (or exclude) is 400 invalid_path at `request` and `delegate`; control: `/*/x` appended
// to the exclude, 200. Over the wire, as TestQ2MintRefusesUnreadableGrant.
func TestM1MintNeverMatchPatternInvalidPath(t *testing.T) {
	responder, err := NewPeer(fixedSeed(0xE2), WithOpenGrants())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	other, _ := MakeIdentity(fixedSeed(0xE3))
	dial := func(id Identity) *ClientConnection {
		cc, err := Dial("127.0.0.1", ln.Port(), responder.LocalPeer())
		if err != nil {
			t.Fatal(err)
		}
		if err := cc.Handshake(id); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		return cc
	}
	ccOther, ccSelf := dial(other), dial(responder.identity)
	defer ccOther.Close()
	defer ccSelf.Close()
	uri := "/" + responder.LocalPeer() + "/system/capability"
	grant := func(peer string, handlers, resources cbor.Value) cbor.Value {
		return cbor.NewMap(
			cbor.Entry("handlers", handlers),
			cbor.Entry("operations", scopeCbor([]string{"get"}, nil)),
			cbor.Entry("resources", resources),
			cbor.Entry("peers", scopeCbor([]string{peer}, nil)))
	}
	send := func(op, peer string, g cbor.Value) (uint64, string) {
		var r Envelope
		var ok bool
		if op == "request" {
			r, ok = ccOther.Execute(other, uri, op, mustEntity("system/capability/request", cbor.NewMap(cbor.Entry("grants", valList(g)))))
		} else {
			r, ok = ccSelf.Execute(responder.identity, uri, op, mustEntity("system/capability/delegate-request", cbor.NewMap(
				cbor.Entry("parent", cbor.Bytes(ccSelf.capability.Hash)), cbor.Entry("grants", valList(g)))))
		}
		if !ok {
			t.Fatalf("%s: no response", op)
		}
		return ResponseStatus(r), responseCode(r)
	}
	tree := scopeCbor([]string{"system/tree"}, nil)
	for _, op := range []string{"request", "delegate"} {
		peer := other.PeerID()
		if op == "delegate" {
			peer = responder.LocalPeer()
		}
		for _, row := range []struct {
			what   string
			g      cbor.Value
			status uint64
			code   string
		}{
			{"control: the caller's own grant", grant(peer, tree, scopeCbor([]string{"app/*"}, nil)), 200, ""},
			{"*/x as the resources include", grant(peer, tree, scopeCbor([]string{"*/x"}, nil)), 400, "invalid_path"},
			{"*/x appended to the resources exclude", grant(peer, tree, scopeCbor([]string{"app/*"}, []string{"app/a", "*/x"})), 400, "invalid_path"},
			{"*/x as the handlers include", grant(peer, scopeCbor([]string{"*/x"}, nil), scopeCbor([]string{"app/*"}, nil)), 400, "invalid_path"},
			{"*/x as the handlers exclude", grant(peer, scopeCbor([]string{"system/tree"}, []string{"*/x"}), scopeCbor([]string{"app/*"}, nil)), 400, "invalid_path"},
			{"control: /*/x appended to the resources exclude", grant(peer, tree, scopeCbor([]string{"app/*"}, []string{"app/a", "/*/x"})), 200, ""},
		} {
			s, c := send(op, peer, row.g)
			wantRow(t, op+" / "+row.what, s, c, row.status, row.code)
		}
	}
}

// ── 9 · §7.3 One encoding, at three sites ────────────────────────────────────

func varintHash(code []byte, digest int) []byte {
	return append(append([]byte(nil), code...), bytes.Repeat([]byte{0x6b}, digest)...)
}

var (
	nineByte   = append(bytes.Repeat([]byte{0x80}, 8), 0x01) // minimal, 2^56: a format we do not run
	tenByte01  = append(bytes.Repeat([]byte{0x80}, 9), 0x01) // ten bytes: malformed (fits a uint64)
	tenByte02  = append(bytes.Repeat([]byte{0x80}, 9), 0x02) // ten bytes: malformed
	nonMinimal = []byte{0x80, 0x00}                          // not minimal: malformed
)

// §7.3 *One encoding* (0.8.4.13): "a varint of more than one byte whose final byte is 0x00,
// or of more than nine bytes, is malformed". The nine-byte minimal code is a format this
// peer does not run (400 unsupported_content_hash_format); the ten-byte and non-minimal
// ones are malformed — 400 invalid_request as an included key and as the `capability`, and
// 403 capability_denied at a carried `parent` (§5.2).
func TestM1VarintOneEncodingAtThreeSites(t *testing.T) {
	if _, _, err := varint.Decode(tenByte01); err == nil {
		t.Error("varint: a ten-byte varint decoded")
	}
	if v, n, err := varint.Decode(nineByte); err != nil || n != 9 || v != 1<<56 {
		t.Errorf("varint: the nine-byte minimal varint = %d, %d, %v; want 2^56, 9, nil", v, n, err)
	}
	type row struct {
		what     string
		h        []byte
		included string  // the code as an included key
		memberOK bool    // the capability member decodes (member types)
		parent   Verdict // as a carried link's parent
	}
	rows := []row{
		{"80×8 01 ‖ 32", varintHash(nineByte, 32), "unsupported_content_hash_format", true, VerdictUnsupportedFormat},
		{"80×9 01 ‖ 32", varintHash(tenByte01, 32), "invalid_request", false, VerdictAuthzDeny},
		{"80×9 02 ‖ 32", varintHash(tenByte02, 32), "invalid_request", false, VerdictAuthzDeny},
		{"80×9 02 ‖ 23 (33 bytes)", varintHash(tenByte02, 23), "invalid_request", false, VerdictAuthzDeny},
		{"80 00 ‖ 32", varintHash(nonMinimal, 32), "invalid_request", false, VerdictAuthzDeny},
	}
	root := MakeExecute("v9", "system/tree", "get", EmptyParams())
	good := mustEntity("test/x", cbor.NewMap(cbor.Entry("n", cbor.Uint(1))))
	p, err := NewPeer(fixedSeed(0xE4))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := MakeIdentity(fixedSeed(0xE5))
	for _, r := range rows {
		// (a) an included key, at the receive boundary.
		payload, err := cbor.Encode(cbor.NewMap(cbor.Entry("root", root.ToCbor()),
			cbor.Pair{Key: cbor.Text("included"), Val: cbor.NewMap(cbor.Pair{Key: cbor.Bytes(r.h), Val: good.ToCbor()})}))
		if err != nil {
			t.Fatal(err)
		}
		_, ferr := EnvelopeOfFrame(payload)
		if s, c := preAdmissionRefusal(ferr); s != 400 || c != r.included {
			t.Errorf("an included key %s: %d %q, want 400 %s", r.what, s, c, r.included)
		}
		// (b) the EXECUTE's capability: member types, then the chain step.
		exec := MakeExecute("v9", "system/tree", "get", EmptyParams(),
			withAuthor(a.IdentityHash()), withAudience(p.localPeer), withCapability(r.h))
		if got := executeFieldsTyped(exec); got != r.memberOK {
			t.Errorf("the capability %s: member types admits = %v, want %v (false is 400 invalid_request)", r.what, got, r.memberOK)
		}
		if r.memberOK {
			env := NewEnvelope(exec, a.PeerEntity(), a.SignEntity(exec))
			if v := verifyRequest(p.localPeer, p.store, env); v != VerdictUnsupportedFormat {
				t.Errorf("the capability %s: %v, want 400 unsupported_content_hash_format", r.what, v)
			}
		}
		// (c) a carried link's parent.
		leaf := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(a.IdentityHash())), cbor.Entry("grantee", cbor.Bytes(a.IdentityHash())),
			cbor.Entry("parent", cbor.Bytes(r.h))))
		if _, v := collectCarriedChain(leaf, make(Included)); v != r.parent {
			t.Errorf("a carried parent %s: %v, want %v", r.what, v, r.parent)
		}
	}
}
