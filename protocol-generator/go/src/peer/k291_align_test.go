package peer

// K-29-1 alignment (output/scratch/align-brief.md): one reading per point the M1
// builders split on, a row per reading. Each test names its AL-n; the plant that
// reddens a green-from-the-start row is named beside it.
//
// RED AT THE BASE (d78a2bf1), fixed here: AL-1's unresolvable-grantee row, AL-2, AL-3,
// AL-6's audience and deliver_token rows, AL-7. GREEN FROM THE START, each reddened by
// its plant (applied to the peer source, run, and restored, 2026-10-16):
//   AL1deep    chain_depth_exceeded judged before the deadline       → AL-1 "expired, chain over-deep"
//   AL4        routeResponse tries every pending call, any request_id → AL-4 "a different request_id …"
//   (AL5 retired with the legacy arm at the fold: fold_0827_test.go F8 holds its rule)
//   AL6closing the 503 session_closing step removed                  → AL-6 "closing session, mistyped operation"
//   AL6op      executeFieldsTyped not consulted in readLoop          → AL-6 "mistyped operation, uri failing …"

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// ── AL-1 · the deadline's place ─────────────────────────────────────────────

func TestAL1DeadlineBeforeTheChain(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	tree := "/" + f.p.localPeer + "/system/tree"
	target := ResourceTarget("system/handler/system/tree")
	now := nowMillis()
	past := now - 10*VALIDITY_SKEW_MS - 60000
	later := now + 60000
	granter := f.p.identity

	// A capability whose leaf grantee is the zero hash: 401 unresolvable_grantee.
	zero, _ := MakeEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(granter.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(make([]byte, 33))),
		cbor.Entry("grants", valList(s7Grant(f.p.localPeer))),
	))
	zeroChain := []Entity{granter.PeerEntity(), granter.SignEntity(zero)}

	// A chain MaxChainDepth+2 links deep whose leaf names the author: 400 chain_depth_exceeded.
	var deep []Entity
	var parent []byte
	for i := 0; i < MaxChainDepth+2; i++ {
		pairs := []cbor.Pair{
			cbor.Entry("granter", cbor.Bytes(granter.IdentityHash())),
			cbor.Entry("grantee", cbor.Bytes(f.me.IdentityHash())),
			cbor.Entry("grants", valList(s7Grant(f.p.localPeer))),
		}
		if parent != nil {
			pairs = append(pairs, cbor.Entry("parent", cbor.Bytes(parent)))
		}
		tok, err := MakeEntity("system/capability/token", cbor.NewMap(pairs...))
		if err != nil {
			t.Fatal(err)
		}
		deep = append(deep, tok)
		parent = tok.Hash
	}
	leaf := deep[len(deep)-1]
	deepChain := append([]Entity{granter.PeerEntity()}, deep[:len(deep)-1]...)

	for _, row := range []struct {
		what    string
		expires uint64
		cap     *Entity
		chain   []Entity
		forge   bool
		status  uint64
		code    string
	}{
		{"expired, unresolvable grantee", past, &zero, zeroChain, false, 403, "request_expired"},
		{"control: in time, unresolvable grantee", later, &zero, zeroChain, false, 401, "unresolvable_grantee"},
		{"expired, chain over-deep", past, &leaf, deepChain, false, 403, "request_expired"},
		{"control: in time, chain over-deep", later, &leaf, deepChain, false, 400, "chain_depth_exceeded"},
		{"expired, bad author signature (401 unchanged)", past, &zero, zeroChain, true, 401, "authentication_failed"},
	} {
		env := f.cc.BuildExecute(f.me, tree, "get", EmptyParams(),
			ExecOptions{ExpiresAt: row.expires, Capability: row.cap, CapabilityChain: row.chain, Resource: target, HasResource: true})
		if row.forge {
			forgeAuthorSignature(env, f.me)
		}
		r, ok, timedOut := f.cc.SendWithin(env, 5*time.Second)
		if !ok || timedOut {
			t.Fatalf("%s: no response", row.what)
		}
		if ResponseStatus(r) != row.status || responseCode(r) != row.code {
			t.Errorf("AL-1 %s: %d %q, want %d %q", row.what, ResponseStatus(r), responseCode(r), row.status, row.code)
		}
	}
}

// forgeAuthorSignature replaces the request's signature with one by another key that
// still names the author as signer.
func forgeAuthorSignature(env Envelope, author Identity) {
	for k, e := range env.Included {
		if e.Type == "system/signature" {
			if tg, _ := e.Bytes("target"); bytes.Equal(tg, env.Root.Hash) {
				delete(env.Included, k)
			}
		}
	}
	other, _ := MakeIdentity(fixedSeed(0x91))
	sb, _ := other.SignEntity(env.Root).Bytes("signature")
	env.Included.Add(mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(env.Root.Hash)), cbor.Entry("signer", cbor.Bytes(author.IdentityHash())),
		cbor.Entry("algorithm", cbor.Text("ed25519")), cbor.Entry("signature", cbor.Bytes(sb)))))
}

// ── AL-2 · `once` with no author ────────────────────────────────────────────

// connectWith is a session operation carrying extra members.
func connectWith(cc *ClientConnection, op string, extra ...cbor.Pair) Envelope {
	pairs := []cbor.Pair{
		cbor.Entry("request_id", cbor.Text(cc.nextRequestID())),
		cbor.Entry("uri", cbor.Text("system/protocol/connect")),
		cbor.Entry("operation", cbor.Text(op)),
		cbor.Entry("params", EmptyParams().ToCbor()),
	}
	return NewEnvelope(mustEntity("system/protocol/execute", cbor.NewMap(append(pairs, extra...)...)))
}

// Re-derived at 0.8.3.40 (`once` leaves the core; §2.10): `once` on a connect operation
// is an unknown member and is ignored, so `renew` with `once: true` is served and `ping`
// is 501 for being unimplemented. BEFORE (until 2026-12-01): `renew, once: true` was 400
// invalid_request (AL-2, then D-7 at §4.7 step 4).
func TestAL2OnceWithNoAuthor(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	for _, row := range []struct {
		what   string
		env    Envelope
		status uint64
		code   string
	}{
		{"renew, once: true (ignored)", connectWith(f.cc, "renew", cbor.Entry("once", cbor.Bool(true))), 200, ""},
		{"ping, once: true", connectWith(f.cc, "ping", cbor.Entry("once", cbor.Bool(true))), 501, "unsupported_operation"},
		{"renew, once: false (read as absent)", connectWith(f.cc, "renew", cbor.Entry("once", cbor.Bool(false))), 200, ""},
		{"control: renew", connectWith(f.cc, "renew"), 200, ""},
	} {
		r, ok, timedOut := f.cc.SendWithin(row.env, 5*time.Second)
		if !ok || timedOut {
			t.Fatalf("AL-2 %s: no response", row.what)
		}
		if ResponseStatus(r) != row.status || responseCode(r) != row.code {
			t.Errorf("AL-2 %s: %d %q, want %d %q", row.what, ResponseStatus(r), responseCode(r), row.status, row.code)
		}
		if !f.cc.ResponseVerifies(r, row.env.Name()) {
			t.Errorf("AL-2 %s: the response is not signed and named", row.what)
		}
	}
}

// ── AL-3 · a response that fails the receive boundary ───────────────────────

// withEnvelopeKey re-encodes frame payload with one extra member in its envelope map.
func withEnvelopeKey(t *testing.T, payload []byte) []byte {
	t.Helper()
	v, err := cbor.Decode(payload)
	if err != nil {
		t.Fatal(err)
	}
	v.Map = append(v.Map, cbor.Entry("extra", cbor.Uint(1)))
	b, err := cbor.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// framesWithin collects every frame the far end receives.
func framesWithin(remote net.Conn) chan []byte {
	got := make(chan []byte, 4)
	go func() {
		for {
			b, err := ReadFrame(remote)
			if err != nil {
				return
			}
			got <- b
		}
	}()
	return got
}

func TestAL3ResponseFailingTheBoundary(t *testing.T) {
	// Row: a genuine signed, named response with one extra envelope key → discarded,
	// counted, nothing written back, and the request times out.
	tio, remote := rhPipe(t)
	tio.signer = &rhRemote
	frames := framesWithin(remote)
	before := DiscardedResponses.Load()
	go func() {
		req := <-frames
		env, _ := EnvelopeOfFrame(req)
		_ = WriteFrame(remote, withEnvelopeKey(t, rhAnswer(env, 200)))
	}()
	_, ok, timedOut := tio.outboundWithin(rhRequest("al3"), 400*time.Millisecond)
	if !timedOut || ok {
		t.Errorf("AL-3 response with an extra envelope key: accepted (ok=%v), want the request to time out", ok)
	}
	select {
	case b := <-frames:
		e, _ := EnvelopeOfFrame(b)
		t.Errorf("AL-3 response with an extra envelope key: a frame was written back (%d %q)", ResponseStatus(e), responseCode(e))
	case <-time.After(300 * time.Millisecond):
	}
	if DiscardedResponses.Load() <= before {
		t.Error("AL-3 response with an extra envelope key: the discard counter did not rise")
	}

	// Control (unchanged): an EXECUTE with the same defect is answered §4.11's 400.
	tio2, remote2 := rhPipe(t)
	tio2.signer = &rhRemote
	frames2 := framesWithin(remote2)
	b, _ := FrameOfEnvelope(rhRequest("al3-exec"))
	_ = WriteFrame(remote2, withEnvelopeKey(t, b))
	select {
	case b := <-frames2:
		e, _ := EnvelopeOfFrame(b)
		if ResponseStatus(e) != 400 || responseCode(e) != "invalid_request" {
			t.Errorf("AL-3 control, EXECUTE with an extra key: %d %q, want 400 invalid_request", ResponseStatus(e), responseCode(e))
		}
	case <-time.After(3 * time.Second):
		t.Error("AL-3 control, EXECUTE with an extra key: no frame written back")
	}
}

// ── AL-4 · caller routing ───────────────────────────────────────────────────

func TestAL4RoutedByRequestIDAndRequest(t *testing.T) {
	for _, row := range []struct {
		what   string
		id     func(req Envelope) string
		accept bool
	}{
		{"a different request_id, naming the outstanding envelope", func(Envelope) string { return "not-the-id" }, false},
		{"control: its own request_id", func(r Envelope) string { id, _ := r.Root.Text("request_id"); return id }, true},
	} {
		tio, remote := rhPipe(t)
		go func() {
			payload, err := ReadFrame(remote)
			if err != nil {
				return
			}
			req, _ := EnvelopeOfFrame(payload)
			signer := &transportIO{signer: &rhRemote}
			b, _ := FrameOfEnvelope(signer.sealResponse(NewEnvelope(MakeResponse(row.id(req), 200, EmptyParams())), req.Name()))
			_ = WriteFrame(remote, b)
		}()
		_, ok, timedOut := tio.outboundWithin(rhRequest("al4"), 400*time.Millisecond)
		if row.accept && (!ok || timedOut) {
			t.Errorf("AL-4 %s: not accepted", row.what)
		}
		if !row.accept && !timedOut {
			t.Errorf("AL-4 %s: accepted, want discarded and the request timed out", row.what)
		}
	}
}

// ── AL-5 · retired at the fold ──────────────────────────────────────────────
// AL-5 measured "carries a signature" in the fold trigger's legacy arm, which the fold
// removed (core 0.8.3.27, §3.3). Its rule — the response's signature is the one over its
// root — is F127's, and TestFoldResponseSignatureIsOverItsRoot (fold_0827_test.go) holds
// it on the one arm left.

// ── AL-6 · the mistyped EXECUTE ─────────────────────────────────────────────

// execWith is an EXECUTE built member by member (any member may be mistyped).
func execWith(pairs ...cbor.Pair) Envelope {
	return NewEnvelope(mustEntity("system/protocol/execute", cbor.NewMap(pairs...)))
}

func TestAL6MistypedExecute(t *testing.T) {
	// On a closing session a mistyped EXECUTE is 503 session_closing.
	tio, remote := rhPipe(t)
	tio.signer = &rhRemote
	tio.closing.Store(true)
	frames := framesWithin(remote)
	b, _ := FrameOfEnvelope(execWith(
		cbor.Entry("request_id", cbor.Text("al6-closing")), cbor.Entry("uri", cbor.Text("system/tree")),
		cbor.Entry("operation", cbor.Uint(5)), cbor.Entry("params", EmptyParams().ToCbor())))
	_ = WriteFrame(remote, b)
	select {
	case b := <-frames:
		e, _ := EnvelopeOfFrame(b)
		if ResponseStatus(e) != 503 || responseCode(e) != "session_closing" {
			t.Errorf("AL-6 closing session, mistyped operation: %d %q, want 503 session_closing", ResponseStatus(e), responseCode(e))
		}
	case <-time.After(3 * time.Second):
		t.Error("AL-6 closing session, mistyped operation: no answer")
	}

	// On a live session: the typing step answers before the address gate.
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	bad := "/foo/system/tree" // fails validate_absolute_path (a short, non-canonical peer id)
	base := func(op cbor.Value, extra ...cbor.Pair) Envelope {
		return execWith(append([]cbor.Pair{
			cbor.Entry("request_id", cbor.Text(f.cc.nextRequestID())), cbor.Entry("uri", cbor.Text(bad)),
			cbor.Entry("operation", op), cbor.Entry("params", EmptyParams().ToCbor())}, extra...)...)
	}
	for _, row := range []struct {
		what   string
		env    Envelope
		status uint64
		code   string
	}{
		{"mistyped operation, uri failing the address gate", base(cbor.Uint(5)), 400, "invalid_request"},
		{"mistyped audience, uri failing the address gate", base(cbor.Text("get"), cbor.Entry("audience", cbor.Uint(1))), 400, "invalid_request"},
		// F126 at the fold: the member-types step covers what §3.2 declares, deliver_to
		// included, and deliver_token too since 0.8.4.11 (core -C Am. 9 row 66).
		// BEFORE (2026-10-16 until 2026-12-11): deliver_token was open content, the address
		// gate answered 400 invalid_path; before that, 400 invalid_request as now.
		{"mistyped deliver_to, uri failing the address gate", base(cbor.Text("get"), cbor.Entry("deliver_to", cbor.Text("x"))), 400, "invalid_request"},
		{"mistyped resource, uri failing the address gate", base(cbor.Text("get"), cbor.Entry("resource", cbor.Text("x"))), 400, "invalid_request"},
		{"mistyped bounds, uri failing the address gate", base(cbor.Text("get"), cbor.Entry("bounds", cbor.Uint(3))), 400, "invalid_request"},
		{"mistyped deliver_token (§3.2's since 0.8.4.11), uri failing the address gate", base(cbor.Text("get"), cbor.Entry("deliver_token", cbor.Text("x"))), 400, "invalid_request"},
		{"control: well-typed, uri failing the address gate", base(cbor.Text("get")), 400, "invalid_path"},
	} {
		r, ok, timedOut := f.cc.SendWithin(row.env, 5*time.Second)
		if !ok || timedOut {
			t.Fatalf("AL-6 %s: no response", row.what)
		}
		if ResponseStatus(r) != row.status || responseCode(r) != row.code {
			t.Errorf("AL-6 %s: %d %q, want %d %q", row.what, ResponseStatus(r), responseCode(r), row.status, row.code)
		}
		if !f.cc.ResponseVerifies(r, row.env.Name()) {
			t.Errorf("AL-6 %s: not signed and named", row.what)
		}
	}
}

// ── AL-7 · the type drift the oracle reported as WARN ───────────────────────

// 0.8.3.40 (`once` leaves the core; TYPE-SYSTEM 4.12): hello and authenticate lose
// `once_max_ms` and execute loses `once` — asserted ABSENT below. BEFORE (until
// 2026-12-01): hello and authenticate each declared `once_max_ms` (primitive/uint, optional).
func TestAL7DeclaredFields(t *testing.T) {
	absent := map[string]string{
		"system/protocol/connect/hello":        "once_max_ms",
		"system/protocol/connect/authenticate": "once_max_ms",
		"system/protocol/execute":              "once",
	}
	for _, td := range coreTypeDefs() {
		k, ok := absent[td.name]
		if !ok {
			continue
		}
		delete(absent, td.name)
		fields, _ := td.entity().Field("fields")
		if _, present := MapField(fields, k); present {
			t.Errorf("0.8.3.40 %s: still declares %q", td.name, k)
		}
	}
	for name := range absent {
		t.Errorf("0.8.3.40: no type %s", name)
	}
	want := map[string][2]string{ // type → {field, type_ref}; each optional
		"system/protocol/execute": {"audience", "system/peer-id"},
	}
	for _, td := range coreTypeDefs() {
		w, ok := want[td.name]
		if !ok {
			continue
		}
		delete(want, td.name)
		fields, _ := td.entity().Field("fields")
		spec, ok := MapField(fields, w[0])
		if !ok {
			t.Errorf("AL-7 %s: no field %q", td.name, w[0])
			continue
		}
		ref, _ := MapField(spec, "type_ref")
		opt, _ := MapField(spec, "optional")
		if ref.Text != w[1] || opt.Kind != cbor.KindBool || !opt.Bool {
			t.Errorf("AL-7 %s.%s: type_ref %q optional %v, want %q optional", td.name, w[0], ref.Text, opt.Bool, w[1])
		}
	}
	for name := range want {
		t.Errorf("AL-7 %s: not rendered", name)
	}
}
