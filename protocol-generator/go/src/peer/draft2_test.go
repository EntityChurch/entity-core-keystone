package peer

// Amendment DRAFT 2 (K-31-1): PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-
// CONTRADICTS-ITSELF, entity-core-protocol dev @ 2afb584 (sha256 3d213525…), built at the
// vendored 0.8.3.28 text. One test per ruling; each names its ruling id.
//
// PLANTS (each applied to the worktree with a backup, run, and restored; each must
// redden the named test):
//   P-F128  drop resourceTargetsAdmissible from runChain                → TestDraft2F128ResourceAdmissionFirst
//   P-F128v runChain answers the deferred validity verdict before the 404 → TestDraft2F128ValidityAfterHandlerResolution
//   P-D1    preEstablishment skips member types                         → TestDraft2D1AuthenticateMemberTypes
//   P-D2a   params not typed (paramsEntityTyped → true)                 → TestDraft2D2MemberTypesDepth
//   P-D2b   resource typed as a bare map again                          → TestDraft2D2MemberTypesDepth
//   P-D4    EnvelopeOfCbor binds each entry before shaping the next     → TestDraft2D4CauseMajor
//   P-D5    verifyRequest takes the first signature over the root       → TestDraft2D5AnyAuthorSignatureSuffices
//   P-D6r   connectStructure ignores author/capability                  → TestDraft2D6ConnectOperationIsBare
//   P-D6s   MakeExecute writes author/capability on a connect path      → TestDraft2D6SenderWritesNoAuthor
//   P-D7    the connect `once` refusal ahead of §4.7 step 2 (AL-2's)    → TestDraft2D7OnceOnConnect
//   P-D8    outboundWithin registers an empty request_id                → TestDraft2D8EmptyRequestID
//   P-D9    deliver_token typed at member types                         → TestDraft2D9OnlyCoreMembers
//   P-F135  isZeroHash dropped from the leaf-grantee check              → TestDraft2F135ZeroGranteeIs401
//   P-B     an absent grant admitted for every compiled handler         → TestDraft2PartBCompiledHandlerGrant
//   P-Z     isZeroHash dropped from authenticate's grant.token          → TestDraft2ZeroGrantToken

import (
	"bytes"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// authoredEnv is an authored EXECUTE on f's session written member by member: request_id,
// uri, operation, the given params VALUE, author, audience and the session capability,
// plus extra; signed by f.me and carrying the session chain. extraSigs are added to
// `included` beside the author's own signature.
func authoredEnv(f rdFixture, uri, op string, params cbor.Value, extra []cbor.Pair, extraSigs ...Entity) Envelope {
	pairs := []cbor.Pair{
		cbor.Entry("request_id", cbor.Text(newRequestID())),
		cbor.Entry("uri", cbor.Text(uri)),
		cbor.Entry("operation", cbor.Text(op)),
		cbor.Entry("params", params),
		cbor.Entry("author", cbor.Bytes(f.me.IdentityHash())),
		cbor.Entry("audience", cbor.Text(f.p.LocalPeer())),
		cbor.Entry("capability", cbor.Bytes(f.cc.capability.Hash)),
	}
	exec := mustEntity("system/protocol/execute", cbor.NewMap(append(pairs, extra...)...))
	inc := append([]Entity{f.me.PeerEntity(), f.me.SignEntity(exec), f.cc.capability, f.cc.granterPeer, f.cc.capSignature}, extraSigs...)
	return NewEnvelope(exec, inc...)
}

func sendStatus(t *testing.T, f rdFixture, env Envelope, what string) (uint64, string) {
	t.Helper()
	r, ok, timedOut := f.cc.SendWithin(env, 5*time.Second)
	if !ok || timedOut {
		t.Fatalf("%s: no response", what)
	}
	return ResponseStatus(r), responseCode(r)
}

func wantRow(t *testing.T, what string, s uint64, c string, ws uint64, wc string) {
	t.Helper()
	if s != ws || c != wc {
		t.Errorf("%s: %d %q, want %d %q", what, s, c, ws, wc)
	}
}

// ── F128 / CORE-TREE-PATH-FLEX-1 · resource admission first ─────────────────

// §5.2's order tail (DRAFT 2 Part C, F128): "→ resource admission (400 invalid_path) →
// handler resolution (404) → scope (403 capability_denied) → …". A `../` target is 400
// invalid_path whatever the caller holds and whether or not a handler exists.
func TestDraft2F128ResourceAdmissionFirst(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	none := "/" + f.p.LocalPeer() + "/nothing/here"
	for _, row := range []struct {
		what   string
		uri    string
		target string
		status uint64
		code   string
	}{
		{"control: a covered target", tree, "system/handler/system/tree", 200, ""},
		{"control: an uncovered admissible target (the caller lacks scope)", tree, "secret/x", 403, "capability_denied"},
		{"`../` target, the caller lacking scope", tree, "../system/tree", 400, "invalid_path"},
		{"`./` target", tree, "./x", 400, "invalid_path"},
		{"`*/` target", tree, "*/x", 400, "invalid_path"},
		{"control: no handler at the path", none, "system/handler/x", 404, "handler_not_found"},
		{"`../` target at a path with no handler", none, "../system/tree", 400, "invalid_path"},
	} {
		env := f.cc.BuildExecute(f.me, row.uri, "get", EmptyParams(),
			ExecOptions{Resource: ResourceTarget(row.target), HasResource: true})
		s, c := sendStatus(t, f, env, row.what)
		wantRow(t, "F128 "+row.what, s, c, row.status, row.code)
	}
}

// F128 (DRAFT 2 Part C), the validity half: in §5.2's order tail handler resolution (404)
// and scope (403 capability_denied) come BEFORE validity, so a capability that is expired
// or not yet valid, presented at a path with no handler, is 404 handler_not_found. At the
// real tree handler the same capability is still 403 capability_expired /
// capability_not_yet_valid. (Measured by tools/amend-probe row f128_expired_cap_no_handler.)
// BEFORE (2026-10-18): runChain answered the deferred validity verdict in place of the 404.
func TestDraft2F128ValidityAfterHandlerResolution(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	none := "/" + f.p.LocalPeer() + "/amend-probe/no-handler"
	now := nowMillis()
	hour := uint64(3_600_000)
	// A root token, expired 2 h ago; and one created 1 h ahead (not yet valid).
	expAt := now - 2*hour
	expTok, expSig := f.p.mintTokenAt(now-3*hour, f.me.IdentityHash(), grantsCbor(discoveryFloor()...), nil, &expAt)
	nyvTok, nyvSig := f.p.mintTokenAt(now+hour, f.me.IdentityHash(), grantsCbor(discoveryFloor()...), nil, nil)
	rootChain := func(sig Entity) []Entity { return []Entity{f.p.identity.PeerEntity(), sig} }
	// A delegated child of the session capability (granter: the caller), created 3 h ago
	// and expired 2 h ago — amend-probe's shape. Its grants are the session grant's with
	// every relative resource made absolute in the responder's namespace, since a child's
	// frame is its granter's (the caller's), not the responder's.
	grants, _ := f.cc.capability.Field("grants")
	absGrants := cbor.Value{Kind: cbor.KindArray}
	for _, g := range grants.Array {
		pairs := append([]cbor.Pair(nil), g.Map...)
		for i := range pairs {
			if pairs[i].Key.Text != "resources" || pairs[i].Val.Kind != cbor.KindMap {
				continue
			}
			rm := append([]cbor.Pair(nil), pairs[i].Val.Map...)
			for j := range rm {
				var out []cbor.Value
				for _, e := range rm[j].Val.Array {
					if e.Kind == cbor.KindText && !startsWith("/", e.Text) {
						e = cbor.Text("/" + f.p.LocalPeer() + "/" + e.Text)
					}
					out = append(out, e)
				}
				rm[j].Val = cbor.Value{Kind: cbor.KindArray, Array: out}
			}
			pairs[i].Val = cbor.NewMap(rm...)
		}
		absGrants.Array = append(absGrants.Array, cbor.NewMap(pairs...))
	}
	child := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(f.me.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(f.me.IdentityHash())),
		cbor.Entry("grants", absGrants),
		cbor.Entry("created_at", cbor.Uint(now-3*hour)),
		cbor.Entry("expires_at", cbor.Uint(expAt)),
		cbor.Entry("parent", cbor.Bytes(f.cc.capability.Hash)),
	))
	childChain := []Entity{f.cc.capability, f.cc.granterPeer, f.cc.capSignature, f.me.SignEntity(child)}
	for _, row := range []struct {
		what   string
		uri    string
		tok    Entity
		chain  []Entity
		status uint64
		code   string
	}{
		{"control: an expired root token at the tree handler", tree, expTok, rootChain(expSig), 403, "capability_expired"},
		{"an expired root token at a path with no handler", none, expTok, rootChain(expSig), 404, "handler_not_found"},
		{"control: an expired delegated child at the tree handler", tree, child, childChain, 403, "capability_expired"},
		{"an expired delegated child at a path with no handler", none, child, childChain, 404, "handler_not_found"},
		{"control: a not-yet-valid token at the tree handler", tree, nyvTok, rootChain(nyvSig), 403, "capability_not_yet_valid"},
		{"a not-yet-valid token at a path with no handler", none, nyvTok, rootChain(nyvSig), 404, "handler_not_found"},
	} {
		tok := row.tok
		env := f.cc.BuildExecute(f.me, row.uri, "get", EmptyParams(), ExecOptions{
			Resource: ResourceTarget("system/handler/system/tree"), HasResource: true,
			Capability: &tok, CapabilityChain: row.chain})
		s, c := sendStatus(t, f, env, row.what)
		wantRow(t, "F128 "+row.what, s, c, row.status, row.code)
	}
}

// ── D-1 · member types on a pre-establishment `authenticate` ────────────────

// rawAuthenticate is an authenticate EXECUTE for me on w's session, with extra EXECUTE
// members and a params VALUE override (nil: the valid authenticate).
func rawAuthenticate(t *testing.T, w *sessWire, me Identity, params *cbor.Value, extra ...cbor.Pair) []byte {
	t.Helper()
	auth := authEntity(authFields(me))
	pv := auth.ToCbor()
	if params != nil {
		pv = *params
	}
	exec := mustEntity("system/protocol/execute", cbor.NewMap(append([]cbor.Pair{
		cbor.Entry("request_id", cbor.Text("d1")),
		cbor.Entry("uri", cbor.Text("system/protocol/connect")),
		cbor.Entry("operation", cbor.Text("authenticate")),
		cbor.Entry("params", pv),
	}, extra...)...))
	inc := proofIncludedOn(w.sc.ChannelName(), me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)
	return frameOf(t, Envelope{Root: exec, Included: inc})
}

// D-1: "before establishment, a frame is an `authenticate` when its `uri` and `operation`
// say so; every other member is judged by member types, and an `authenticate` refused
// there is refused as §4.7 refuses an `authenticate`" (400 invalid_request, the session
// ends). A frame whose `uri` or `operation` is not text ends the session with no frame.
func TestDraft2D1AuthenticateMemberTypes(t *testing.T) {
	p, ln := sessPeer(t, 0x31)
	me, _ := MakeIdentity(fixedSeed(0x32))
	emptyMapV := emptyMap()
	for _, row := range []struct {
		what   string
		params *cbor.Value
		extra  []cbor.Pair
	}{
		{"audience: 1", nil, []cbor.Pair{cbor.Entry("audience", cbor.Uint(1))}},
		// 0.8.3.40: `once: 5` left this table (an unknown member, ignored — asserted to
		// establish below); `deliver_to: 5` keeps a second member-types row in its place.
		{"deliver_to: 5", nil, []cbor.Pair{cbor.Entry("deliver_to", cbor.Uint(5))}},
		{"params = {}", &emptyMapV, nil},
		{"resource: {targets: 5}", nil, []cbor.Pair{cbor.Entry("resource", cbor.NewMap(cbor.Entry("targets", cbor.Uint(5))))}},
	} {
		w := rawSession(t, ln.Addr().String(), p.LocalPeer())
		a := rxSend(t, w, rawAuthenticate(t, w, me, row.params, row.extra...))
		if !a.got || a.status != 400 || a.code != "invalid_request" || a.rid != "d1" {
			t.Errorf("D-1 pre-establishment authenticate, %s: %s, want 400 invalid_request rid=d1", row.what, a)
		}
		if a, err := readFrameOn(t, w); err != session.ErrPeerClosed {
			t.Errorf("D-1 %s: after the refusal %s (%v), want the responder's CLOSE (session refused)", row.what, a, err)
		}
		w.Close()
	}
	// 0.8.3.40 (`once` left the core): `once: 5` on a pre-establishment authenticate is
	// an unknown member, not a mistyped one, so the authenticate establishes (§2.10).
	// BEFORE (until 2026-12-01): a row of the refusal table above.
	{
		w := rawSession(t, ln.Addr().String(), p.LocalPeer())
		a := rxSend(t, w, rawAuthenticate(t, w, me, nil, cbor.Entry("once", cbor.Uint(5))))
		if !a.got || a.status != 200 || a.rid != "d1" {
			t.Errorf("D-1 pre-establishment authenticate, once: 5 (unknown since 0.8.3.40): %s, want 200 rid=d1", a)
		}
		w.Close()
	}
	// A `uri` or `operation` that is not text: not an authenticate — ended, no frame.
	for what, ex := range map[string][]cbor.Pair{
		"operation not text": {cbor.Entry("request_id", cbor.Text("x")), cbor.Entry("uri", cbor.Text("system/protocol/connect")), cbor.Entry("operation", cbor.Uint(1)), cbor.Entry("params", EmptyParams().ToCbor())},
		"uri not text":       {cbor.Entry("request_id", cbor.Text("x")), cbor.Entry("uri", cbor.Uint(1)), cbor.Entry("operation", cbor.Text("authenticate")), cbor.Entry("params", EmptyParams().ToCbor())},
	} {
		w := rawSession(t, ln.Addr().String(), p.LocalPeer())
		fr := frameOf(t, NewEnvelope(mustEntity("system/protocol/execute", cbor.NewMap(ex...))))
		if _, err := w.Write(append(lenPrefix(fr), fr...)); err != nil {
			t.Fatal(err)
		}
		if a, err := readFrameOn(t, w); err == nil {
			t.Errorf("D-1 %s: answered %s, want the session ended with no frame", what, a)
		}
		w.Close()
	}
	// Control: the valid authenticate establishes; a SECOND one with a mistyped audience
	// is member types' 400 on the established session (§4.7 step 1a, before step 3's 409).
	w := rawSession(t, ln.Addr().String(), p.LocalPeer())
	defer w.Close()
	if a := rxSend(t, w, rawAuthenticate(t, w, me, nil)); a.status != 200 {
		t.Fatalf("D-1 control: %s, want 200", a)
	}
	if a := rxSend(t, w, rawAuthenticate(t, w, me, nil, cbor.Entry("audience", cbor.Uint(1)))); a.status != 400 || a.code != "invalid_request" {
		t.Errorf("D-1 second authenticate, audience: 1: %s, want 400 invalid_request", a)
	}
	if a := rxSend(t, w, rawAuthenticate(t, w, me, nil)); a.status != 409 {
		t.Errorf("D-1 control, second well-typed authenticate: %s, want 409", a)
	}
}

// ── D-2 · how deep member types goes ────────────────────────────────────────

// D-2: member types judges every member of execute.data through every type its
// declaration names, and `params` is a core/entity whose content_hash binds it. It
// stops at params.data, and typing a path checks string-ness only.
func TestDraft2D2MemberTypesDepth(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	good := ResourceTarget("system/handler/system/tree")
	res := cbor.Entry("resource", good)
	falseHash := EmptyParams().ToCbor()
	ch, _ := MapField(falseHash, "content_hash")
	bad := append([]byte(nil), ch.Bytes...)
	bad[len(bad)-1] ^= 0x01
	falseHash = cbor.NewMap(cbor.Entry("type", cbor.Text("primitive/any")), cbor.Entry("data", emptyMap()), cbor.Entry("content_hash", cbor.Bytes(bad)))
	noHash := cbor.NewMap(cbor.Entry("type", cbor.Text("primitive/any")), cbor.Entry("data", emptyMap()))
	for _, row := range []struct {
		what   string
		uri    string
		params cbor.Value
		extra  []cbor.Pair
		status uint64
		code   string
	}{
		{"control: well-typed", tree, EmptyParams().ToCbor(), []cbor.Pair{res}, 200, ""},
		{"params = {}", tree, emptyMap(), []cbor.Pair{res}, 400, "invalid_request"},
		{"params with a false content hash", tree, falseHash, []cbor.Pair{res}, 400, "invalid_request"},
		{"params with no content hash", tree, noHash, []cbor.Pair{res}, 400, "invalid_request"},
		{"resource: {targets: 5}", tree, EmptyParams().ToCbor(), []cbor.Pair{cbor.Entry("resource", cbor.NewMap(cbor.Entry("targets", cbor.Uint(5))))}, 400, "invalid_request"},
		{"resource: {targets: [5]}", tree, EmptyParams().ToCbor(), []cbor.Pair{cbor.Entry("resource", cbor.NewMap(cbor.Entry("targets", valList(cbor.Uint(5)))))}, 400, "invalid_request"},
		{"resource with no targets", tree, EmptyParams().ToCbor(), []cbor.Pair{cbor.Entry("resource", cbor.NewMap(cbor.Entry("exclude", strList("x"))))}, 400, "invalid_request"},
		{"resource exclude: 1", tree, EmptyParams().ToCbor(), []cbor.Pair{cbor.Entry("resource", cbor.NewMap(cbor.Entry("targets", strList("system/handler/system/tree")), cbor.Entry("exclude", cbor.Uint(1))))}, 400, "invalid_request"},
		{"bounds: {ttl: \"x\"}", tree, EmptyParams().ToCbor(), []cbor.Pair{res, cbor.Entry("bounds", cbor.NewMap(cbor.Entry("ttl", cbor.Text("x"))))}, 400, "invalid_request"},
		{"bounds: {visited: [1]}", tree, EmptyParams().ToCbor(), []cbor.Pair{res, cbor.Entry("bounds", cbor.NewMap(cbor.Entry("visited", valList(cbor.Uint(1)))))}, 400, "invalid_request"},
		{"deliver_to: {uri: 1}", tree, EmptyParams().ToCbor(), []cbor.Pair{res, cbor.Entry("deliver_to", cbor.NewMap(cbor.Entry("uri", cbor.Uint(1))))}, 400, "invalid_request"},
		{"deliver_to with no uri", tree, EmptyParams().ToCbor(), []cbor.Pair{res, cbor.Entry("deliver_to", cbor.NewMap(cbor.Entry("operation", cbor.Text("x"))))}, 400, "invalid_request"},
		// It stops at params.data: an open member inside params' data is not judged.
		{"params.data carries anything", tree, mustEntity("primitive/any", cbor.NewMap(cbor.Entry("x", cbor.Bytes([]byte{1})))).ToCbor(), []cbor.Pair{res}, 200, ""},
		// String-ness only: an invalid path keeps its own arm (resource admission, F128).
		{"resource target `../x` is typed as a string, then admission answers", tree, EmptyParams().ToCbor(), []cbor.Pair{cbor.Entry("resource", ResourceTarget("../x"))}, 400, "invalid_path"},
	} {
		s, c := sendStatus(t, f, authoredEnv(f, row.uri, "get", row.params, row.extra), row.what)
		wantRow(t, "D-2 "+row.what, s, c, row.status, row.code)
	}
}

// ── D-4 · receive-boundary causes, cause-major ──────────────────────────────

// D-4: size → framing → depth → non-canonical ECF → closed wrapper → entity test over
// EVERY entity → hash format over every hash → root binding → included key bindings. A
// not-entity entry and a mis-keyed entry together are invalid_request however their
// keys sort (the encoding sorts `included` by key bytes).
func TestDraft2D4CauseMajor(t *testing.T) {
	root := MakeExecute("d4", "system/tree", "get", EmptyParams())
	good := mustEntity("test/x", cbor.NewMap(cbor.Entry("n", cbor.Uint(1))))
	notEntity := cbor.NewMap(cbor.Entry("type", cbor.Text("test/y")), cbor.Entry("data", emptyMap())) // no content_hash
	for _, lowFirst := range []bool{true, false} {
		misKey := append([]byte(nil), good.Hash...)
		misKey[len(misKey)-1] ^= 0xff
		neKey := append([]byte(nil), good.Hash...)
		if lowFirst { // the mis-keyed entry sorts FIRST
			misKey[1], neKey[1] = 0x00, 0xff
		} else {
			misKey[1], neKey[1] = 0xff, 0x00
		}
		env := cbor.NewMap(
			cbor.Entry("root", root.ToCbor()),
			cbor.Pair{Key: cbor.Text("included"), Val: cbor.NewMap(
				cbor.Pair{Key: cbor.Bytes(misKey), Val: good.ToCbor()},
				cbor.Pair{Key: cbor.Bytes(neKey), Val: notEntity},
			)},
		)
		payload, err := cbor.Encode(env)
		if err != nil {
			t.Fatal(err)
		}
		_, err = EnvelopeOfFrame(payload)
		if s, c := preAdmissionRefusal(err); s != 400 || c != "invalid_request" {
			t.Errorf("D-4 mis-keyed sorting first=%v + a not-entity entry: %d %q, want 400 invalid_request", lowFirst, s, c)
		}
	}
	// Each cause alone keeps its own code (the controls).
	for what, inc := range map[string]cbor.Pair{
		"mis-keyed alone":  {Key: cbor.Bytes(append(append([]byte(nil), good.Hash[:32]...), good.Hash[32]^0xff)), Val: good.ToCbor()},
		"not-entity alone": {Key: cbor.Bytes(good.Hash), Val: notEntity},
	} {
		payload, _ := cbor.Encode(cbor.NewMap(cbor.Entry("root", root.ToCbor()), cbor.Pair{Key: cbor.Text("included"), Val: cbor.NewMap(inc)}))
		_, err := EnvelopeOfFrame(payload)
		s, c := preAdmissionRefusal(err)
		want := "hash_mismatch"
		if what == "not-entity alone" {
			want = "invalid_request"
		}
		if s != 400 || c != want {
			t.Errorf("D-4 control, %s: %d %q, want 400 %q", what, s, c, want)
		}
	}
}

// ── D-5 · any author signature that verifies suffices ───────────────────────

// D-5: "any signature with target = root and signer = author that verifies suffices;
// other signatures over the root are ignored." Order-independent: an extra forged
// signature is added on every run, and Included is a Go map, so a first-match verifier
// is caught within a few iterations whichever way the map iterates.
func TestDraft2D5AnyAuthorSignatureSuffices(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	res := []cbor.Pair{cbor.Entry("resource", ResourceTarget("system/handler/system/tree"))}
	stranger, _ := MakeIdentity(fixedSeed(0x33))
	forged := func(target, signer []byte) Entity {
		b := bytes.Repeat([]byte{0x5a}, 64)
		b[0] = byte(len(signer))
		return mustEntity("system/signature", cbor.NewMap(
			cbor.Entry("target", cbor.Bytes(target)), cbor.Entry("signer", cbor.Bytes(signer)),
			cbor.Entry("algorithm", cbor.Text("ed25519")), cbor.Entry("signature", cbor.Bytes(b))))
	}
	for i := 0; i < 24; i++ {
		base := authoredEnv(f, tree, "get", EmptyParams().ToCbor(), res)
		withForged := authoredEnvRoot(f, base, forged(base.Root.Hash, f.me.IdentityHash()))
		s, c := sendStatus(t, f, withForged, "D-5 author-named forged signature")
		wantRow(t, "D-5 an extra author-named forged signature (iteration "+itoa(i)+")", s, c, 200, "")
		third := authoredEnvRoot(f, authoredEnv(f, tree, "get", EmptyParams().ToCbor(), res), stranger.PeerEntity())
		third.Included.Add(stranger.SignEntity(third.Root))
		s, c = sendStatus(t, f, third, "D-5 third-party signature")
		wantRow(t, "D-5 a valid third-party signature over the root (iteration "+itoa(i)+")", s, c, 200, "")
	}
	// Fail-closed: no verifying author signature → 401, whatever else is over the root.
	only := authoredEnv(f, tree, "get", EmptyParams().ToCbor(), res)
	for k, e := range only.Included {
		if e.Type == "system/signature" {
			if tg, _ := e.Bytes("target"); bytes.Equal(tg, only.Root.Hash) {
				delete(only.Included, k)
			}
		}
	}
	only.Included.Add(forged(only.Root.Hash, f.me.IdentityHash()))
	only.Included.Add(stranger.PeerEntity())
	only.Included.Add(stranger.SignEntity(only.Root))
	s, c := sendStatus(t, f, only, "D-5 no author signature")
	wantRow(t, "D-5 only a forged author signature and a stranger's", s, c, 401, "authentication_failed")
}

// authoredEnvRoot is env with extra entities added to `included`.
func authoredEnvRoot(f rdFixture, env Envelope, extra ...Entity) Envelope {
	out := Envelope{Root: env.Root, Included: make(Included)}
	for k, e := range env.Included {
		out.Included[k] = e
	}
	for _, e := range extra {
		out.Included.Add(e)
	}
	return out
}

// ── D-6 · a connect operation is bare ───────────────────────────────────────

// D-6 (receiver): a connect EXECUTE carrying `author` or `capability` → 400
// invalid_request at §4.7 step 4 — after step 2's 501 and step 3's 409.
func TestDraft2D6ConnectOperationIsBare(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	me := cbor.Bytes(f.me.IdentityHash())
	signed := func(op string, extra ...cbor.Pair) Envelope {
		env := connectWith(f.cc, op, extra...)
		env.Included = make(Included)
		env.Included.Add(f.me.PeerEntity())
		env.Included.Add(f.me.SignEntity(env.Root))
		return env
	}
	for _, row := range []struct {
		what   string
		env    Envelope
		status uint64
		code   string
	}{
		{"control: renew", connectWith(f.cc, "renew"), 200, ""},
		{"renew + author", connectWith(f.cc, "renew", cbor.Entry("author", me)), 400, "invalid_request"},
		{"renew + author/audience/expires_at/signature", signed("renew", cbor.Entry("author", me), cbor.Entry("audience", cbor.Text(f.p.LocalPeer())), cbor.Entry("expires_at", cbor.Uint(nowMillis()+60000))), 400, "invalid_request"},
		{"renew + capability", connectWith(f.cc, "renew", cbor.Entry("capability", cbor.Bytes(f.cc.capability.Hash))), 400, "invalid_request"},
		{"ping + author (step 2 first)", connectWith(f.cc, "ping", cbor.Entry("author", me)), 501, "unsupported_operation"},
	} {
		s, c := sendStatus(t, f, row.env, row.what)
		wantRow(t, "D-6 "+row.what, s, c, row.status, row.code)
	}
	// A second authenticate carrying author: step 3 (409) before step 4.
	r := newRF(t)
	r.establish()
	a, inc := r.authWith(true, nil)
	out := connectHandler{r.p}.handleOp("authenticate", &dispatchCtx{exec: execWith(
		cbor.Entry("request_id", cbor.Text("x")), cbor.Entry("uri", cbor.Text("system/protocol/connect")),
		cbor.Entry("operation", cbor.Text("authenticate")), cbor.Entry("params", a.ToCbor()),
		cbor.Entry("author", cbor.Bytes(r.me.IdentityHash()))).Root, conn: r.c, included: inc})
	wantRow(t, "D-6 second authenticate + author", out.status, ocCode(out), 409, "connection_already_established")
	// A first authenticate carrying author or capability: step 4, before negotiation.
	for what, k := range map[string]string{"author": "author", "capability": "capability"} {
		g := newRF(t)
		a, inc := g.authWith(true, nil)
		out := connectHandler{g.p}.handleOp("authenticate", &dispatchCtx{exec: execWith(
			cbor.Entry("request_id", cbor.Text("x")), cbor.Entry("uri", cbor.Text("system/protocol/connect")),
			cbor.Entry("operation", cbor.Text("authenticate")), cbor.Entry("params", a.ToCbor()),
			cbor.Entry(k, cbor.Bytes(g.me.IdentityHash()))).Root, conn: g.c, included: inc})
		wantRow(t, "D-6 first authenticate + "+what, out.status, ocCode(out), 400, "invalid_request")
		if g.c.established {
			t.Errorf("D-6 first authenticate + %s: the session was established", what)
		}
	}
}

// D-6 (sender, MUST): "a connect EXECUTE is SENT with no `author` and no `capability`" —
// checked on the GENERAL execute path (MakeExecute, BuildExecute, outboundDispatch), not
// only on Renew.
func TestDraft2D6SenderWritesNoAuthor(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	for _, uri := range []string{
		"system/protocol/connect",
		"/" + f.p.LocalPeer() + "/system/protocol/connect",
		"entity://" + f.p.LocalPeer() + "/system/protocol/connect",
	} {
		e := MakeExecute("s", uri, "renew", EmptyParams(),
			withAuthor(f.me.IdentityHash()), withAudience(f.p.LocalPeer()), withCapability(f.cc.capability.Hash))
		for _, k := range []string{"author", "capability", "audience"} {
			if _, ok := e.Field(k); ok {
				t.Errorf("D-6 sender: MakeExecute wrote %q on a connect path %s", k, uri)
			}
		}
		env := f.cc.BuildExecute(f.me, uri, "renew", EmptyParams(), ExecOptions{})
		if _, ok := env.Root.Field("author"); ok || len(env.Included) != 0 {
			t.Errorf("D-6 sender: BuildExecute authored a connect operation at %s (%d included)", uri, len(env.Included))
		}
		s, c := sendStatus(t, f, env, "D-6 sender renew")
		wantRow(t, "D-6 the general path's renew at "+uri, s, c, 200, "")
	}
	// Another peer's connect path is a connect path too (the sender's test names no peer).
	if !isConnectPath("/" + rhRemote.PeerID() + "/system/protocol/connect") {
		t.Error("D-6 sender: another peer's connect path is not recognized")
	}
	// Twin: an ordinary path keeps its author.
	if _, ok := MakeExecute("s", "system/tree", "get", EmptyParams(), withAuthor(f.me.IdentityHash())).Field("author"); !ok {
		t.Error("D-6 sender twin: a non-connect EXECUTE lost its author")
	}
	for _, uri := range []string{"system/protocol/connect/x", "/a/b/system/protocol/connect", "/system/protocol/connect"} {
		if isConnectPath(uri) {
			t.Errorf("D-6 sender twin: %q read as a connect path", uri)
		}
	}
	// outboundDispatch's connect arm writes a bare envelope.
	tio, remote := pipeOn(t, session.ChannelECS)
	frames := framesWithin(remote)
	c := &conn{outbound: tio.outbound, outboundWithin: tio.outboundWithin, remotePeerID: rhRemote.PeerID()}
	go f.p.outboundDispatch(c, "system/protocol/connect", "renew", EmptyParams(), f.cc.capability, []Entity{f.cc.granterPeer}, []Entity{f.cc.capSignature}, cbor.Value{}, 300*time.Millisecond)
	select {
	case b := <-frames:
		e, err := EnvelopeOfFrame(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := e.Root.Field("author"); ok || len(e.Included) != 0 {
			t.Errorf("D-6 sender: outboundDispatch authored a connect operation (%d included)", len(e.Included))
		}
	case <-time.After(3 * time.Second):
		t.Error("D-6 sender: outboundDispatch sent nothing")
	}
}

// ── D-7 · `once: true` on a connect operation ───────────────────────────────

// D-7 WITHDRAWN at 0.8.3.40 (`once` leaves the core), re-derived from §2.10: `once` of
// any value is an unknown member on a connect EXECUTE and is ignored. An unimplemented
// connect operation is still 501 and a second `authenticate` still 409 — for being what
// they are, not for `once` — and `renew` and a first `authenticate` carrying it are
// served. BEFORE (DRAFT 2 until 2026-12-01): `renew` + `once: true` 400 at §4.7 step 4,
// `once: 5` 400 at member types, a first `authenticate` + `once: true` 400 not established.
func TestDraft2D7OnceOnConnect(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	onceT := cbor.Entry("once", cbor.Bool(true))
	for _, row := range []struct {
		what   string
		env    Envelope
		status uint64
		code   string
	}{
		{"ping + once: true", connectWith(f.cc, "ping", onceT), 501, "unsupported_operation"},
		{"renew + once: true", connectWith(f.cc, "renew", onceT), 200, ""},
		{"renew + once: 5", connectWith(f.cc, "renew", cbor.Entry("once", cbor.Uint(5))), 200, ""},
		{"renew + once: false", connectWith(f.cc, "renew", cbor.Entry("once", cbor.Bool(false))), 200, ""},
	} {
		s, c := sendStatus(t, f, row.env, row.what)
		wantRow(t, "D-7 "+row.what, s, c, row.status, row.code)
	}
	// Second authenticate + once: true → 409 (step 3 before step 4).
	r := newRF(t)
	r.establish()
	a, inc := r.authWith(true, nil)
	out := connectHandler{r.p}.handleOp("authenticate", &dispatchCtx{exec: MakeExecute("x", "system/protocol/connect", "authenticate", a, withOnce()), conn: r.c, included: inc})
	wantRow(t, "D-7 second authenticate + once: true", out.status, ocCode(out), 409, "connection_already_established")
	// First authenticate + once: true → 200, established (`once` ignored).
	g := newRF(t)
	a, inc = g.authWith(true, nil)
	out = connectHandler{g.p}.handleOp("authenticate", &dispatchCtx{exec: MakeExecute("x", "system/protocol/connect", "authenticate", a, withOnce()), conn: g.c, included: inc})
	wantRow(t, "D-7 first authenticate + once: true", out.status, ocCode(out), 200, "")
	if !g.c.established {
		t.Error("D-7 first authenticate + once: true: the session was not established")
	}
}

// ── D-8 · a refusal that read no request_id; the sender never writes "" ────

// D-8: a refusal that read no request_id carries `request_id: ""` (receiver), and the
// peer never writes "" as a request_id (sender, by construction at the register point).
func TestDraft2D8EmptyRequestID(t *testing.T) {
	// Receiver: request_id: 7 and a mis-keyed entry → 400 hash_mismatch, request_id "".
	tio, remote := rhPipe(t)
	tio.signer = &rhRemote
	frames := framesWithin(remote)
	root := mustEntity("system/protocol/execute", cbor.NewMap(
		cbor.Entry("request_id", cbor.Uint(7)), cbor.Entry("uri", cbor.Text("system/tree")),
		cbor.Entry("operation", cbor.Text("get")), cbor.Entry("params", EmptyParams().ToCbor())))
	stray := mustEntity("test/x", cbor.NewMap(cbor.Entry("n", cbor.Uint(1))))
	k := append([]byte(nil), stray.Hash...)
	k[len(k)-1] ^= 0xff
	payload, _ := cbor.Encode(cbor.NewMap(cbor.Entry("root", root.ToCbor()),
		cbor.Pair{Key: cbor.Text("included"), Val: cbor.NewMap(cbor.Pair{Key: cbor.Bytes(k), Val: stray.ToCbor()})}))
	_ = WriteFrame(remote, payload)
	select {
	case b := <-frames:
		e, _ := EnvelopeOfFrame(b)
		rid, present := e.Root.Field("request_id")
		if ResponseStatus(e) != 400 || responseCode(e) != "hash_mismatch" || !present || rid.Kind != cbor.KindText || rid.Text != "" {
			t.Errorf("D-8 receiver: %d %q request_id=%v, want 400 hash_mismatch with request_id \"\"", ResponseStatus(e), responseCode(e), rid)
		}
	case <-time.After(3 * time.Second):
		t.Error("D-8 receiver: no refusal")
	}
	// Sender: an EXECUTE whose request_id is "" (or not text) is never sent.
	stio, sremote := pipeOn(t, session.ChannelECS)
	sframes := framesWithin(sremote)
	for what, env := range map[string]Envelope{
		"request_id \"\"":     NewEnvelope(MakeExecute("", "system/tree", "get", EmptyParams())),
		"request_id not text": execWith(cbor.Entry("request_id", cbor.Uint(7)), cbor.Entry("uri", cbor.Text("system/tree")), cbor.Entry("operation", cbor.Text("get")), cbor.Entry("params", EmptyParams().ToCbor())),
		"request_id absent":   execWith(cbor.Entry("uri", cbor.Text("system/tree")), cbor.Entry("operation", cbor.Text("get")), cbor.Entry("params", EmptyParams().ToCbor())),
	} {
		if _, ok, _ := stio.outboundWithin(env, 200*time.Millisecond); ok {
			t.Errorf("D-8 sender, %s: the send reported ok", what)
		}
		select {
		case <-sframes:
			t.Errorf("D-8 sender, %s: a frame reached the wire", what)
		case <-time.After(200 * time.Millisecond):
		}
	}
	// Twin: a non-empty request_id is written.
	go stio.outboundWithin(NewEnvelope(MakeExecute("d8-ok", "system/tree", "get", EmptyParams())), 300*time.Millisecond)
	select {
	case <-sframes:
	case <-time.After(3 * time.Second):
		t.Error("D-8 sender twin: a well-formed request was not written")
	}
}

// ── D-9 · core member types judges only §3.2's members ──────────────────────

// D-9: a member nothing in §3.2 defines, mistyped, on a request whose signature fails is
// 401, never a core 400. `deliver_token` IS §3.2's (since 0.8.4.11), so a mistyped one is
// 400 invalid_request at member types, signed or not (core -C Am. 9 row 66).
// BEFORE (until 2026-12-11): deliver_token: 5 was in the 401 set.
func TestDraft2D9OnlyCoreMembers(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	res := cbor.Entry("resource", ResourceTarget("system/handler/system/tree"))
	{
		extra := cbor.Entry("deliver_token", cbor.Uint(5))
		env := authoredEnv(f, tree, "get", EmptyParams().ToCbor(), []cbor.Pair{res, extra})
		for k, e := range env.Included {
			if e.Type == "system/signature" {
				if tg, _ := e.Bytes("target"); bytes.Equal(tg, env.Root.Hash) {
					delete(env.Included, k)
				}
			}
		}
		s, c := sendStatus(t, f, env, "deliver_token: 5")
		wantRow(t, "row 66 deliver_token: 5, signature failing", s, c, 400, "invalid_request")
		good := authoredEnv(f, tree, "get", EmptyParams().ToCbor(), []cbor.Pair{res, extra})
		s, c = sendStatus(t, f, good, "deliver_token: 5")
		wantRow(t, "row 66 deliver_token: 5, signed", s, c, 400, "invalid_request")
	}
	for what, extra := range map[string]cbor.Pair{
		"x_unknown: [true]": cbor.Entry("x_unknown", valList(cbor.Bool(true))),
		// EXTENSION-DURABILITY retired (2026-11-17): durability_request is an unknown member.
		"durability_request: 7": cbor.Entry("durability_request", cbor.Uint(7)),
	} {
		env := authoredEnv(f, tree, "get", EmptyParams().ToCbor(), []cbor.Pair{res, extra})
		for k, e := range env.Included {
			if e.Type == "system/signature" {
				if tg, _ := e.Bytes("target"); bytes.Equal(tg, env.Root.Hash) {
					delete(env.Included, k)
				}
			}
		}
		s, c := sendStatus(t, f, env, what)
		wantRow(t, "D-9 "+what+", signature failing", s, c, 401, "authentication_failed")
		good := authoredEnv(f, tree, "get", EmptyParams().ToCbor(), []cbor.Pair{res, extra})
		s, c = sendStatus(t, f, good, what)
		wantRow(t, "D-9 "+what+", signed (ignored)", s, c, 200, "")
	}
}

// ── F135 · zero-hash leaf grantee ───────────────────────────────────────────

// F135 (Part C): the zero value is "never a valid content hash" (§3.9), so it is not
// the well-formed grantee §5.2's 403 clause names: 401 unresolvable_grantee.
func TestDraft2F135ZeroGranteeIs401(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	zero := make([]byte, 33)
	tok, sig := f.p.mintToken(zero, grantsCbor(discoveryFloor()...), nil, nil)
	for _, row := range []struct {
		what   string
		tok    Entity
		sig    Entity
		status uint64
		code   string
	}{
		{"control: the session token", f.cc.capability, f.cc.capSignature, 200, ""},
		{"a token whose leaf grantee is the zero hash", tok, sig, 401, "unresolvable_grantee"},
	} {
		env := f.cc.BuildExecute(f.me, tree, "get", EmptyParams(), ExecOptions{
			Resource: ResourceTarget("system/handler/system/tree"), HasResource: true,
			Capability: &row.tok, CapabilityChain: []Entity{f.p.identity.PeerEntity(), row.sig}})
		s, c := sendStatus(t, f, env, row.what)
		wantRow(t, "F135 "+row.what, s, c, row.status, row.code)
	}
}

// ── Part B · a compiled handler with no grant ───────────────────────────────

// Part B (F142 item 2, F146): the grant scope is empty iff `requested_scope` and
// `internal_scope` are EACH absent or empty — not a truthiness expression; a compiled
// handler with any grant scope and an absent grant is 403 permission_denied; a present
// grant failing any check is 403 permission_denied.
func TestDraft2PartBCompiledHandlerGrant(t *testing.T) {
	scope := func() cbor.Value { return grantsCbor(discoveryFloor()[0]) }
	// A built-in carries ONE declared grant scope (ownGrants: requested_scope or
	// internal_scope). These rows used to model "internal non-empty" with a non-empty
	// max_scope argument, which conflated the serve bound with the grant scope; since
	// 2026-12-07 declaresNoScope takes no max_scope at all (TestA3MaxScopeConfersNoGrant).
	for _, row := range []struct {
		what   string
		grants cbor.Value
		empty  bool
	}{
		{"grant scope absent / []", valList(), true},
		{"grant scope non-empty", scope(), false},
	} {
		if got := declaresNoScope(row.grants); got != row.empty {
			t.Errorf("Part B grant scope empty? %s: %v, want %v", row.what, got, row.empty)
		}
	}
	f := newRD(t, WithOpenGrants())
	defer f.done()
	f.want("system/validate/echo", "echo", 200, "", "Part B: a no-scope compiled handler with no grant dispatches")
	f.unbindGrant(rdGranted)
	if _, code := f.p.validateOwnGrantCode("/" + f.p.localPeer + "/" + rdGranted); code != "permission_denied" {
		t.Errorf("Part B: a compiled handler with a grant scope and an absent grant answered %q, want permission_denied", code)
	}
	g := newRD(t)
	defer g.done()
	bogus, _ := g.p.mintToken(g.p.identity.IdentityHash(), valList(), nil, nil) // no signature bound
	g.p.store.Bind(grantPathFor(g.p.localPeer, rdGranted), bogus)
	if _, code := g.p.validateOwnGrantCode("/" + g.p.localPeer + "/" + rdGranted); code != "permission_denied" {
		t.Errorf("Part B: a present grant failing its signature check answered %q, want permission_denied", code)
	}
}

// ── Zero `authenticate` grant.token (§3.9) ──────────────────────────────────

// Re-derived at -41-A Z-h / Z-i (CSF-14, decided once Z1 gives the zero hash its bytes):
// `grant: {token: ZERO_HASH}` establishes — nothing at authenticate resolves `token`
// (§4.4), so a well-formed hash naming nothing confers nothing and is refused nowhere.
// `token: h”`, or a zero run that is not ZERO_HASH (0x00 ‖ 0x00×31: a wrong width), is
// not of its declared type: §4.7 step 4's 400 invalid_request.
// BEFORE (2026-10-18 until 2026-12-01): ZERO_HASH was 400 invalid_request, read off §3.9.
func TestDraft2ZeroGrantToken(t *testing.T) {
	f := newRF(t)
	s, c := f.auth(map[string]cbor.Value{"grant": cbor.NewMap(cbor.Entry("token", cbor.Bytes(make([]byte, 33))))})
	f.want("ZERO_HASH grant.token", s, c, 200, "")
	if !f.c.established {
		t.Error("ZERO_HASH grant.token: the session was not established")
	}
	for what, tok := range map[string][]byte{"h''": {}, "0x00 ‖ 0x00×31": make([]byte, 32)} {
		h := newRF(t)
		s, c := h.auth(map[string]cbor.Value{"grant": cbor.NewMap(cbor.Entry("token", cbor.Bytes(tok)))})
		h.want("grant.token "+what, s, c, 400, "invalid_request")
		if h.c.established {
			t.Errorf("grant.token %s: the session was established", what)
		}
	}
	g := newRF(t)
	tok := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("k31", cbor.Uint(2))))
	s, c = g.auth(map[string]cbor.Value{"grant": cbor.NewMap(cbor.Entry("token", cbor.Bytes(tok.Hash)))})
	g.want("control: a non-zero grant.token", s, c, 200, "")
}
