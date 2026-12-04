package peer

// Amendment DRAFT 3 (K-32-1): PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-
// CONTRADICTS-ITSELF, entity-core-protocol dev @ 31ee818 (sha256 a2c03690…), Part D's
// D-10…D-14, built at the vendored 0.8.3.28 text. One test per ruling; each names its id.
//
// PLANTS (each applied to the worktree with a backup, run, and restored; each must
// redden the named test):
//   P-D10  treeHandler.get's absent arm drops the root check        → TestDraft3D10AbsentResourceCheckedOnItsPrefix
//   P-D11a request_id typed isText again                            → TestDraft3D11StatedMinimumsAreMemberTypes
//   P-D11b resourceTargetTyped drops the non-empty test             → TestDraft3D11StatedMinimumsAreMemberTypes
//   P-D12  EnvelopeOfCbor answers the first failing hash            → TestDraft3D12MalformedHashWins
//   P-D13r connectStructure judges author/capability only           → TestDraft3D13ConnectCarriesNoAuthoringMember
//   P-D13s MakeExecute keeps expires_at on a connect path           → TestDraft3D13SenderWritesNoAuthoringMember
//   P-D14  resourceTargetsAdmissible reads targets only             → TestDraft3D14ExcludeAdmitted

import (
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// listingCount sends env and returns status, code and, on a 200 listing, its `count`.
func listingCount(t *testing.T, f rdFixture, env Envelope, what string) (uint64, string, uint64) {
	t.Helper()
	r, ok, timedOut := f.cc.SendWithin(env, 5*time.Second)
	if !ok || timedOut {
		t.Fatalf("%s: no response", what)
	}
	var n uint64
	if res, ok := ResponseResult(r); ok && res.Type == "system/tree/listing" {
		n, _ = res.Uint("count")
	}
	return ResponseStatus(r), responseCode(r), n
}

// ── D-10 (F151) · a `get` with no `resource` is checked on its prefix ───────

// D-10: "When `resource` is absent, the handler checks the subject the request ranges
// over, as dispatch would have checked it had it been named: for `get`, the listing's
// prefix, which for the empty target is the root. A denial is 403 capability_denied."
// Under a grant narrowed to subtrees (the §4.4 discovery floor: system/type/*,
// system/handler/*) the absent case and `targets: [""]` are both 403; under a catch-all
// grant both are 200 with the same listing (CORE-RESOURCE-TWO-EMPTIES-1 arm (a)).
func TestDraft3D10AbsentResourceCheckedOnItsPrefix(t *testing.T) {
	tree := func(f rdFixture) string { return "/" + f.p.LocalPeer() + "/system/tree" }
	get := func(f rdFixture, o ExecOptions) Envelope {
		return f.cc.BuildExecute(f.me, tree(f), "get", EmptyParams(), o)
	}
	// Narrowed: the session grant is the discovery floor.
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	for _, row := range []struct {
		what   string
		o      ExecOptions
		status uint64
		code   string
	}{
		{"narrowed, targets: [\"\"] (dispatch's check)", ExecOptions{Resource: ResourceTarget(""), HasResource: true}, 403, "capability_denied"},
		{"narrowed, no resource", ExecOptions{}, 403, "capability_denied"},
		{"control: narrowed, a covered listing (system/handler/)", ExecOptions{Resource: ResourceTarget("system/handler/"), HasResource: true}, 200, ""},
	} {
		s, c, _ := listingCount(t, f, get(f, row.o), row.what)
		wantRow(t, "D-10 "+row.what, s, c, row.status, row.code)
	}
	// Catch-all: absent == targets: [""], the same 200 and the same count.
	g := newRDOn(t, session.ChannelECS, WithOpenGrants())
	defer g.done()
	// The root lists at least `system` (the handler registrations), so the count
	// comparison is not 0 == 0.
	sa, ca, na := listingCount(t, g, get(g, ExecOptions{}), "catch-all, no resource")
	sn, cn, nn := listingCount(t, g, get(g, ExecOptions{Resource: ResourceTarget(""), HasResource: true}), "catch-all, targets [\"\"]")
	wantRow(t, "D-10 catch-all, no resource", sa, ca, 200, "")
	wantRow(t, "D-10 catch-all, targets: [\"\"]", sn, cn, 200, "")
	if na != nn || na == 0 {
		t.Errorf("D-10 catch-all: absent count %d, targets [\"\"] count %d — want equal and non-zero", na, nn)
	}
}

// ── D-11 (F152) · a stated minimum is member types ──────────────────────────

// D-11: `resource: {targets: []}` and `request_id: ""` are 400 invalid_request at member
// types, before signature and authority. `targets: [P], exclude: [P]` is well-typed and
// stays 400 path_required; `resource: {exclude: []}` (no targets) stays 400
// invalid_request (D-2, G-K32-2).
func TestDraft3D11StatedMinimumsAreMemberTypes(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	p := "system/handler/system/tree"
	res := func(pairs ...cbor.Pair) []cbor.Pair {
		return []cbor.Pair{cbor.Entry("resource", cbor.NewMap(pairs...))}
	}
	for _, row := range []struct {
		what   string
		extra  []cbor.Pair
		status uint64
		code   string
	}{
		{"control: targets [P]", res(cbor.Entry("targets", strList(p))), 200, ""},
		{"targets: []", res(cbor.Entry("targets", strList())), 400, "invalid_request"},
		{"targets: [], exclude: [P]", res(cbor.Entry("targets", strList()), cbor.Entry("exclude", strList(p))), 400, "invalid_request"},
		{"exclude: [] with no targets (G-K32-2)", res(cbor.Entry("exclude", strList())), 400, "invalid_request"},
		{"the two empties: targets [P], exclude [P]", res(cbor.Entry("targets", strList(p)), cbor.Entry("exclude", strList(p))), 400, "path_required"},
		{"control: targets [P], exclude: []", res(cbor.Entry("targets", strList(p)), cbor.Entry("exclude", strList())), 200, ""},
	} {
		s, c := sendStatus(t, f, authoredEnv(f, tree, "get", EmptyParams().ToCbor(), row.extra), row.what)
		wantRow(t, "D-11 "+row.what, s, c, row.status, row.code)
	}
	// `targets: []` under a FORGED signature: member types answers before the signature.
	env := authoredEnv(f, tree, "get", EmptyParams().ToCbor(), res(cbor.Entry("targets", strList())))
	for k, e := range env.Included {
		if e.Type == "system/signature" {
			if tg, _ := e.Bytes("target"); bytesEqual(tg, env.Root.Hash) {
				delete(env.Included, k)
			}
		}
	}
	s, c := sendStatus(t, f, env, "targets: [] unsigned")
	wantRow(t, "D-11 targets: [], signature missing", s, c, 400, "invalid_request")

	// request_id: "" — the sender never writes it (D-8), so it is played raw on a session
	// pipe: refused at member types (the read loop, before any dispatch) 400
	// invalid_request, carrying request_id "" (the empty string it read; D-8's value).
	for what, rid := range map[string]cbor.Value{"request_id \"\"": cbor.Text(""), "control: request_id 7 (mistyped)": cbor.Uint(7)} {
		tio, remote := rhPipe(t)
		tio.signer = &rhRemote
		frames := framesWithin(remote)
		b, _ := FrameOfEnvelope(execWith(
			cbor.Entry("request_id", rid), cbor.Entry("uri", cbor.Text("system/tree")),
			cbor.Entry("operation", cbor.Text("get")), cbor.Entry("params", EmptyParams().ToCbor())))
		_ = WriteFrame(remote, b)
		select {
		case fb := <-frames:
			e, _ := EnvelopeOfFrame(fb)
			got, present := e.Root.Field("request_id")
			if ResponseStatus(e) != 400 || responseCode(e) != "invalid_request" || !present || got.Kind != cbor.KindText || got.Text != "" {
				t.Errorf("D-11 %s: %d %q request_id=%v, want 400 invalid_request carrying request_id \"\"", what, ResponseStatus(e), responseCode(e), got)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("D-11 %s: no refusal (admitted past member types)", what)
		}
	}
	// The predicate itself: "" is not of request_id's type; any other text is.
	if executeMemberTypes["request_id"](cbor.Text("")) || !executeMemberTypes["request_id"](cbor.Text("r")) {
		t.Error("D-11 request_id predicate: want \"\" refused and \"r\" admitted")
	}
}

// ── D-12 (F154) · inside the hash-format cause, malformed wins ──────────────

// D-12: across ALL hashes of an envelope, 400 invalid_request if any hash does not
// decode or is a supported format at the wrong width; otherwise 400
// unsupported_content_hash_format — whichever sorts first, on every run.
func TestDraft3D12MalformedHashWins(t *testing.T) {
	root := MakeExecute("d12", "system/tree", "get", EmptyParams())
	good := mustEntity("test/x", cbor.NewMap(cbor.Entry("n", cbor.Uint(1))))
	unsupported := func(n int) []byte { // format 0x7f (unallocated), n digest bytes
		return append([]byte{0x7f}, make([]byte, n)...)
	}
	wrongWidth := append([]byte{0x00}, make([]byte, 31)...) // SHA-256 format, 31 bytes
	truncVarint := []byte{0x80}                             // does not decode
	frame := func(keys ...[]byte) []byte {
		var inc []cbor.Pair
		for _, k := range keys {
			inc = append(inc, cbor.Pair{Key: cbor.Bytes(k), Val: good.ToCbor()})
		}
		payload, err := cbor.Encode(cbor.NewMap(cbor.Entry("root", root.ToCbor()),
			cbor.Pair{Key: cbor.Text("included"), Val: cbor.NewMap(inc...)}))
		if err != nil {
			t.Fatal(err)
		}
		return payload
	}
	for _, row := range []struct {
		what string
		keys [][]byte
		want string
	}{
		// A shorter byte string sorts first under the encoding's key order.
		{"unsupported sorting first, wrong-width SHA-256 last", [][]byte{unsupported(4), wrongWidth}, "invalid_request"},
		{"wrong-width SHA-256 first, unsupported sorting last", [][]byte{wrongWidth, unsupported(40)}, "invalid_request"},
		{"undecodable first, unsupported last", [][]byte{truncVarint, unsupported(40)}, "invalid_request"},
		{"unsupported first, a non-minimal varint sorting last", [][]byte{unsupported(2), append([]byte{0x80, 0x80}, make([]byte, 40)...)}, "invalid_request"},
		{"control: unsupported alone", [][]byte{unsupported(32)}, "unsupported_content_hash_format"},
		{"control: two unsupported", [][]byte{unsupported(4), unsupported(40)}, "unsupported_content_hash_format"},
		{"control: wrong-width alone", [][]byte{wrongWidth}, "invalid_request"},
	} {
		for run := 0; run < 16; run++ {
			_, err := EnvelopeOfFrame(frame(row.keys...))
			if s, c := preAdmissionRefusal(err); s != 400 || c != row.want {
				t.Errorf("D-12 %s, run %d: %d %q, want 400 %q", row.what, run+1, s, c, row.want)
				break
			}
		}
	}
}

// ── D-13 (F155 a) · a connect EXECUTE carries none of the authoring members ─

// D-13 (receiver): `author`, `capability`, `audience` or `expires_at` on a connect
// EXECUTE → 400 invalid_request at §4.7 step 4 — after step 2's 501 and step 3's 409
// (G-K32-1: `once` + `author` + `expires_at` stays 501 / 409).
func TestDraft3D13ConnectCarriesNoAuthoringMember(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	aud := cbor.Entry("audience", cbor.Text(f.p.LocalPeer()))
	exp := cbor.Entry("expires_at", cbor.Uint(nowMillis()+60_000))
	me := cbor.Entry("author", cbor.Bytes(f.me.IdentityHash()))
	onceT := cbor.Entry("once", cbor.Bool(true))
	for _, row := range []struct {
		what   string
		env    Envelope
		status uint64
		code   string
	}{
		{"control: bare renew", connectWith(f.cc, "renew"), 200, ""},
		{"renew + audience alone", connectWith(f.cc, "renew", aud), 400, "invalid_request"},
		{"renew + expires_at alone", connectWith(f.cc, "renew", exp), 400, "invalid_request"},
		{"renew + audience + expires_at", connectWith(f.cc, "renew", aud, exp), 400, "invalid_request"},
		{"ping + audience (step 2 first)", connectWith(f.cc, "ping", aud), 501, "unsupported_operation"},
		{"ping + expires_at (step 2 first)", connectWith(f.cc, "ping", exp), 501, "unsupported_operation"},
		{"G-K32-1: ping + once + author + expires_at", connectWith(f.cc, "ping", me, exp, onceT), 501, "unsupported_operation"},
	} {
		s, c := sendStatus(t, f, row.env, row.what)
		wantRow(t, "D-13 "+row.what, s, c, row.status, row.code)
	}
	authExec := func(r *rfFixture, extra ...cbor.Pair) (*dispatchCtx, *rfFixture) {
		a, inc := r.authWith(true, nil)
		return &dispatchCtx{exec: execWith(append([]cbor.Pair{
			cbor.Entry("request_id", cbor.Text("x")), cbor.Entry("uri", cbor.Text("system/protocol/connect")),
			cbor.Entry("operation", cbor.Text("authenticate")), cbor.Entry("params", a.ToCbor())}, extra...)...).Root,
			conn: r.c, included: inc}, r
	}
	// A second authenticate: step 3 (409) before step 4, whatever the members hold.
	for what, extra := range map[string][]cbor.Pair{
		"audience":                            {aud},
		"expires_at":                          {exp},
		"G-K32-1: once + author + expires_at": {me, exp, onceT},
	} {
		r := newRF(t)
		r.establish()
		ctx, _ := authExec(r, extra...)
		out := connectHandler{r.p}.handleOp("authenticate", ctx)
		wantRow(t, "D-13 second authenticate + "+what, out.status, ocCode(out), 409, "connection_already_established")
	}
	// A first authenticate carrying audience or expires_at: step 4, not established.
	for what, extra := range map[string][]cbor.Pair{"audience": {aud}, "expires_at": {exp}} {
		g := newRF(t)
		ctx, _ := authExec(g, extra...)
		out := connectHandler{g.p}.handleOp("authenticate", ctx)
		wantRow(t, "D-13 first authenticate + "+what, out.status, ocCode(out), 400, "invalid_request")
		if g.c.established {
			t.Errorf("D-13 first authenticate + %s: the session was established", what)
		}
	}
	// Control: a first authenticate with none of them establishes.
	g := newRF(t)
	ctx, _ := authExec(g)
	if out := (connectHandler{g.p}).handleOp("authenticate", ctx); out.status != 200 || !g.c.established {
		t.Errorf("D-13 control first authenticate: %d %q established=%v, want 200 established", out.status, ocCode(out), g.c.established)
	}
}

// D-13 (sender, MUST): "a connect EXECUTE is SENT with none of `author`, `capability`,
// `audience` and `expires_at`" — on the GENERAL execute path, not only Renew.
func TestDraft3D13SenderWritesNoAuthoringMember(t *testing.T) {
	f := newRDOn(t, session.ChannelPlain) // not secure: BuildExecute stamps a default deadline
	defer f.done()
	four := []string{"author", "capability", "audience", "expires_at"}
	for _, uri := range []string{
		"system/protocol/connect",
		"/" + f.p.LocalPeer() + "/system/protocol/connect",
		"entity://" + f.p.LocalPeer() + "/system/protocol/connect",
	} {
		e := MakeExecute("s", uri, "renew", EmptyParams(),
			withAuthor(f.me.IdentityHash()), withAudience(f.p.LocalPeer()),
			withCapability(f.cc.capability.Hash), withExpiresAt(nowMillis()+60_000))
		for _, k := range four {
			if _, ok := e.Field(k); ok {
				t.Errorf("D-13 sender: MakeExecute wrote %q on a connect path %s", k, uri)
			}
		}
		for _, o := range []ExecOptions{{}, {ExpiresAt: nowMillis() + 60_000}} {
			env := f.cc.BuildExecute(f.me, uri, "renew", EmptyParams(), o)
			for _, k := range four {
				if _, ok := env.Root.Field(k); ok {
					t.Errorf("D-13 sender: BuildExecute (ExpiresAt=%d) wrote %q at %s", o.ExpiresAt, k, uri)
				}
			}
			s, c := sendStatus(t, f, env, "D-13 sender renew")
			wantRow(t, "D-13 the general path's renew at "+uri, s, c, 200, "")
		}
	}
	// Twin: an ordinary path keeps its deadline and its author.
	e := MakeExecute("s", "system/tree", "get", EmptyParams(), withAuthor(f.me.IdentityHash()), withExpiresAt(nowMillis()+60_000))
	for _, k := range []string{"author", "expires_at"} {
		if _, ok := e.Field(k); !ok {
			t.Errorf("D-13 sender twin: a non-connect EXECUTE lost %q", k)
		}
	}
	// outboundDispatch's connect arm writes none of the four.
	tio, remote := pipeOn(t, session.ChannelECS)
	frames := framesWithin(remote)
	c := &conn{outbound: tio.outbound, outboundWithin: tio.outboundWithin, remotePeerID: rhRemote.PeerID()}
	go f.p.outboundDispatch(c, "system/protocol/connect", "renew", EmptyParams(), f.cc.capability, []Entity{f.cc.granterPeer}, []Entity{f.cc.capSignature}, cbor.Value{}, 300*time.Millisecond)
	select {
	case b := <-frames:
		env, err := EnvelopeOfFrame(b)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range four {
			if _, ok := env.Root.Field(k); ok {
				t.Errorf("D-13 sender: outboundDispatch wrote %q on a connect operation", k)
			}
		}
	case <-time.After(3 * time.Second):
		t.Error("D-13 sender: outboundDispatch sent nothing")
	}
}

// ── D-14 (F155 b) · resource admission admits `exclude` too ─────────────────

// D-14: each entry of `targets` AND of `exclude` is canonicalized at admission; one
// yielding NEVER_MATCH is 400 invalid_path, before 404 and 403 — never path_required.
func TestDraft3D14ExcludeAdmitted(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.LocalPeer() + "/system/tree"
	none := "/" + f.p.LocalPeer() + "/nothing/here"
	p := "system/handler/system/tree"
	rt := func(target string, excl ...string) cbor.Value {
		return cbor.NewMap(cbor.Entry("targets", strList(target)), cbor.Entry("exclude", strList(excl...)))
	}
	for _, row := range []struct {
		what   string
		uri    string
		res    cbor.Value
		status uint64
		code   string
	}{
		{"control: in scope, an admissible exclude", tree, rt(p, "system/handler/x"), 200, ""},
		{"in scope, exclude ../system/tree", tree, rt(p, "../system/tree"), 400, "invalid_path"},
		{"in scope, exclude ./x", tree, rt(p, "./x"), 400, "invalid_path"},
		{"in scope, exclude */x", tree, rt(p, "*/x"), 400, "invalid_path"},
		{"in scope, an admissible exclude beside ../x", tree, rt(p, "system/handler/x", "../x"), 400, "invalid_path"},
		{"control: out of scope, an admissible exclude", tree, rt("secret/x", "secret/y"), 403, "capability_denied"},
		{"out of scope, exclude ../x", tree, rt("secret/x", "../x"), 400, "invalid_path"},
		{"control: no handler, an admissible exclude", none, rt(p, "system/handler/x"), 404, "handler_not_found"},
		{"no handler, exclude ../x", none, rt(p, "../x"), 400, "invalid_path"},
		{"the self-excluding target with ../ (never path_required)", tree, rt(p, p, "../x"), 400, "invalid_path"},
	} {
		env := f.cc.BuildExecute(f.me, row.uri, "get", EmptyParams(), ExecOptions{Resource: row.res, HasResource: true})
		s, c := sendStatus(t, f, env, row.what)
		wantRow(t, "D-14 "+row.what, s, c, row.status, row.code)
	}
	// The second layer stays: check_resource_scope treats an unmatchable exclude as
	// covering everything (§5.4) for a path that reaches it without admission.
	if !excludeIsUnmatchable(f.p.LocalPeer(), []string{"../x"}) {
		t.Error("D-14 second layer: an unmatchable exclude no longer reads as unmatchable")
	}
}
