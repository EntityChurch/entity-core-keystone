// amend-probe — drives the wire-observable inputs of the amendment
// PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF (Parts B, C, D)
// against ONE responder and prints what it answered, one line per row:
//
//	probe: <row>\t<outcome>\t<detail>
//
// <outcome> is "<status> <code>" ("200" for success), "no-frame/ended" (the session ended
// with nothing written back), "no-frame/timeout" (nothing within the wait, session still
// up), "established" (an authenticate row that succeeded) or "setup-fail <why>".
// It JUDGES NOTHING: what each outcome means is tools/amend-probe/README.md's table.
//
// Built inside a scratch copy of protocol-generator/go/src (build.sh), as cmd/amendprobe,
// so it reuses the go peer's initiator (binding, session proof, signing) unchanged.
//
//	amendprobe [-repeat N] [-only REGEX] [-skip-destructive] plain://127.0.0.1:PORT
package main

import (
	"bytes"
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/peer"
)

var (
	repeat    = flag.Int("repeat", 8, "repetitions of each order-sensitive row (D-4, D-5)")
	only      = flag.String("only", "", "run only rows whose name matches this regex")
	skipDestr = flag.Bool("skip-destructive", false, "skip Part B (it overwrites a grant in the responder's tree)")
	wait      = flag.Duration("wait", 5*time.Second, "how long a row waits for an answer")
)

// ── the tap: every response the read loop decodes, before routing ────────────

type tapT struct {
	mu   sync.Mutex
	seen []peer.Envelope
}

var tap = &tapT{}

func (t *tapT) mark() int { t.mu.Lock(); defer t.mu.Unlock(); return len(t.seen) }
func (t *tapT) since(m int) []peer.Envelope {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]peer.Envelope(nil), t.seen[m:]...)
}

// ── rows ─────────────────────────────────────────────────────────────────────

var onlyRE *regexp.Regexp

func want(name string) bool { return onlyRE == nil || onlyRE.MatchString(name) }

func emit(name, outcome, detail string) {
	fmt.Printf("probe: %s\t%s\t%s\n", name, outcome, detail)
}

// result is what came back for one frame.
type result struct {
	outcome string
	named   bool // the response's `request` names the envelope sent
	signed  bool // signed by the responder over its root
	ended   bool // the session ended within 500 ms after
	body    string
}

func (r result) String() string {
	s := fmt.Sprintf("named=%v signed=%v ended-after=%v", r.named, r.signed, r.ended)
	if r.body != "" {
		s += " " + r.body
	}
	return s
}

// bodyOf summarizes a 200's result: what was SERVED (its type; a listing's path, count and
// entry names; an error's message), so a 200 says what data left the responder.
func bodyOf(e peer.Envelope) string {
	res, ok := peer.ResponseResult(e)
	if !ok {
		return "result=<undecodable>"
	}
	out := "result=" + res.Type
	if res.Type == "system/tree/listing" {
		path, _ := res.Text("path")
		n, _ := res.Uint("count")
		var names []string
		if ents, ok := res.Field("entries"); ok {
			for _, kv := range ents.Map {
				names = append(names, kv.Key.Text)
			}
		}
		out += fmt.Sprintf(" path=%s count=%d entries=%v", path, n, names)
	} else if res.Type == "system/peer" {
		pid, _ := res.Text("peer_id")
		out += " peer_id=" + pid
	} else if m, ok := res.Text("message"); ok {
		out += fmt.Sprintf(" message=%q", m)
	}
	return out
}

func statusOf(e peer.Envelope) string {
	s := peer.ResponseStatus(e)
	if s == 200 {
		return "200"
	}
	code := ""
	if res, ok := peer.ResponseResult(e); ok {
		code, _ = res.Text("code")
	}
	return fmt.Sprintf("%d %s", s, code)
}

// fire writes payload on cc and waits for the response correlated by rid (or an
// uncorrelated one: §4.11 makes request_id a MAY on a boundary refusal).
func fire(cc *peer.ClientConnection, payload []byte, rid string, name []byte) result {
	m := tap.mark()
	if err := cc.WriteRawFrame(payload); err != nil {
		return result{outcome: "setup-fail write: " + err.Error()}
	}
	end := time.Now().Add(*wait)
	for {
		for _, e := range tap.since(m) {
			id, _ := e.Root.Text("request_id")
			if id == rid || id == "" {
				got, _ := e.Root.Bytes("request")
				r := result{outcome: statusOf(e), named: name != nil && bytes.Equal(got, name), signed: cc.ResponseSignedByPeer(e), body: bodyOf(e)}
				time.Sleep(500 * time.Millisecond)
				r.ended = cc.Ended()
				return r
			}
		}
		if cc.Ended() {
			return result{outcome: "no-frame/ended", ended: true}
		}
		if time.Now().After(end) {
			return result{outcome: "no-frame/timeout"}
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func fireEnv(cc *peer.ClientConnection, env peer.Envelope) result {
	b, err := peer.FrameOfEnvelope(env)
	if err != nil {
		return result{outcome: "setup-fail encode: " + err.Error()}
	}
	rid, _ := env.Root.Text("request_id")
	return fire(cc, b, rid, env.Name())
}

// ── the run's context ─────────────────────────────────────────────────────────

type probe struct {
	addr      string
	me, other peer.Identity
	responder string
}

func (p *probe) open() (*peer.ClientConnection, error) {
	cc, err := peer.DialProbe(p.addr)
	if err != nil {
		return nil, err
	}
	if err := cc.Handshake(p.me); err != nil {
		cc.Abort()
		return nil, err
	}
	if p.responder == "" {
		p.responder = cc.RemotePeerID()
	}
	return cc, nil
}

func (p *probe) openPre() (*peer.ClientConnection, error) {
	cc, err := peer.DialProbe(p.addr)
	if err != nil {
		return nil, err
	}
	if err := cc.ProbeOpen(p.me); err != nil {
		cc.Abort()
		return nil, err
	}
	return cc, nil
}

// exp is an authored row's expires_at: now + 60 s, taken when the row is BUILT. It was one
// value fixed at start-up, so every row sent more than 60 s into a run (the D-4/D-5
// repeats take longer than that) answered 403 request_expired and asked nothing.
func (p *probe) exp() uint64 { return peer.NowMillis() + 60000 }

func (p *probe) tree() string { return "/" + p.responder + "/system/tree" }

// stdPairs is an authored get's data: the -check rows' *get*, expires_at = later.
func (p *probe) stdPairs(uri, op string, capHash []byte) []cbor.Pair {
	return []cbor.Pair{
		cbor.Entry("request_id", cbor.Text(peer.RandomID())),
		cbor.Entry("uri", cbor.Text(uri)),
		cbor.Entry("operation", cbor.Text(op)),
		cbor.Entry("params", peer.EmptyParams().ToCbor()),
		cbor.Entry("author", cbor.Bytes(p.me.IdentityHash())),
		cbor.Entry("audience", cbor.Text(p.responder)),
		cbor.Entry("capability", cbor.Bytes(capHash)),
		cbor.Entry("resource", peer.ResourceTarget("system/type/system/peer")),
		cbor.Entry("expires_at", cbor.Uint(p.exp())),
	}
}

// authored builds the envelope of an authored EXECUTE from its data pairs, under the
// given capability (nil: the session grant), signed by me over the root.
func (p *probe) authored(cc *peer.ClientConnection, pairs []cbor.Pair, capTok *peer.Entity, chain []peer.Entity, extra ...peer.Entity) peer.Envelope {
	exec := peer.ExecuteOf(pairs)
	inc := []peer.Entity{p.me.PeerEntity(), p.me.SignEntity(exec)}
	if capTok != nil {
		inc = append(inc, *capTok)
		inc = append(inc, chain...)
	}
	inc = append(inc, extra...)
	return peer.NewEnvelope(exec, inc...)
}

// own is an authored request under the session grant; edit shapes its data.
func (p *probe) own(cc *peer.ClientConnection, uri, op string, edit func([]cbor.Pair) []cbor.Pair) peer.Envelope {
	tok, gp, sig := cc.Session()
	pairs := p.stdPairs(uri, op, tok.Hash)
	if edit != nil {
		pairs = edit(pairs)
	}
	return p.authored(cc, pairs, &tok, []peer.Entity{gp, sig})
}

// delegated is an authored request under a child of the session grant.
func (p *probe) delegated(cc *peer.ClientConnection, uri, op string, grantee []byte, grants *cbor.Value, created uint64, expires *uint64, edit func([]cbor.Pair) []cbor.Pair) peer.Envelope {
	tok, gp, sig := cc.Session()
	g, _ := tok.Field("grants")
	if grants != nil {
		g = *grants
	}
	if grantee == nil {
		grantee = p.me.IdentityHash()
	}
	child, csig := peer.Delegate(p.me, tok, grantee, absolutize(g, p.responder), created, expires)
	pairs := p.stdPairs(uri, op, child.Hash)
	if edit != nil {
		pairs = edit(pairs)
	}
	return p.authored(cc, pairs, &child, []peer.Entity{csig, tok, gp, sig})
}

// connectEnv is an unauthored session operation; edit shapes its data.
func connectEnv(op string, edit func([]cbor.Pair) []cbor.Pair) peer.Envelope {
	pairs := []cbor.Pair{
		cbor.Entry("request_id", cbor.Text(peer.RandomID())),
		cbor.Entry("uri", cbor.Text("system/protocol/connect")),
		cbor.Entry("operation", cbor.Text(op)),
		cbor.Entry("params", peer.EmptyParams().ToCbor()),
	}
	if edit != nil {
		pairs = edit(pairs)
	}
	return peer.NewEnvelope(peer.ExecuteOf(pairs))
}

func set(key string, v cbor.Value) func([]cbor.Pair) []cbor.Pair {
	return func(ps []cbor.Pair) []cbor.Pair { return peer.SetPair(ps, key, v) }
}

func chainEdits(es ...func([]cbor.Pair) []cbor.Pair) func([]cbor.Pair) []cbor.Pair {
	return func(ps []cbor.Pair) []cbor.Pair {
		for _, e := range es {
			ps = e(ps)
		}
		return ps
	}
}

// row runs one row on a session of its own (most rows may end it).
func (p *probe) row(name string, build func(cc *peer.ClientConnection) (peer.Envelope, error)) {
	if !want(name) {
		return
	}
	cc, err := p.open()
	if err != nil {
		emit(name, "setup-fail", "session: "+err.Error())
		return
	}
	defer cc.Abort()
	env, err := build(cc)
	if err != nil {
		emit(name, "setup-fail", err.Error())
		return
	}
	r := fireEnv(cc, env)
	emit(name, r.outcome, r.String())
}

// preRow writes its own authenticate on a pre-establishment session.
func (p *probe) preRow(name string, build func(cc *peer.ClientConnection) peer.Envelope) {
	if !want(name) {
		return
	}
	cc, err := p.openPre()
	if err != nil {
		emit(name, "setup-fail", "session: "+err.Error())
		return
	}
	defer cc.Abort()
	r := fireEnv(cc, build(cc))
	if r.outcome == "200" {
		r.outcome = "established"
	}
	emit(name, r.outcome, r.String())
}

// distribution runs an order-sensitive row n times and prints the outcome counts.
func (p *probe) distribution(name string, n int, build func(cc *peer.ClientConnection, i int) ([]byte, string, []byte, error)) {
	if !want(name) {
		return
	}
	counts := map[string]int{}
	var order []string
	for i := 0; i < n; i++ {
		out := ""
		cc, err := p.open()
		if err != nil {
			out = "setup-fail"
		} else {
			payload, rid, nm, err := build(cc, i)
			if err != nil {
				out = "setup-fail " + err.Error()
			} else {
				out = fire(cc, payload, rid, nm).outcome
			}
			cc.Abort()
		}
		if counts[out] == 0 {
			order = append(order, out)
		}
		counts[out]++
	}
	var parts []string
	for _, o := range order {
		parts = append(parts, fmt.Sprintf("%s ×%d", o, counts[o]))
	}
	outcome := order[0]
	if len(order) > 1 {
		outcome = "NONDETERMINISTIC"
	}
	emit(name, outcome, strings.Join(parts, " | ")+fmt.Sprintf(" (of %d)", n))
}

// ── the inputs ───────────────────────────────────────────────────────────────

// badTarget canonicalizes to NEVER_MATCH (§5.4 canonicalize: a LEADING "./" or "../", or "*/"):
// 400 invalid_path at admission (§6.5). It was "system/../tree", whose `..` is INTERIOR —
// canonicalize maps it to /<peer>/system/../tree and validate_absolute_path passes it (it
// tests only the first segment), so it never reached the admission arm the rows ask about
// (go's reference answered it 404 not_found, swift 400 invalid_path from its handler).
var badTarget = "../system/tree"

// narrowOps keeps ONLY the session grant's catch-all entries (handlers include "*") and
// narrows their `operations` to one that does not exist. It used to narrow `operations` on
// EVERY entry and keep the rest of each entry; go's reference peer then refused the child
// 403 "capability not properly attenuated" (an entry carrying the parent's system/query
// `allowances`/`constraints` with an operation outside that parent entry's {find, count}
// is covered by no parent entry), so f128_scope_control failed there and rows 3-4 asked
// nothing. Keeping one catch-all entry is a subset of the parent on every reading.
func narrowOps(g cbor.Value) cbor.Value {
	out := cbor.Value{Kind: cbor.KindArray}
	for _, e := range g.Array {
		if e.Kind != cbor.KindMap || !catchAll(e) {
			continue
		}
		n := cbor.NewMap(peer.SetPair(e.Map, "operations", cbor.NewMap(cbor.Entry("include", peer.StrList("amend-probe-no-such-operation"))))...)
		out.Array = append(out.Array, n)
	}
	return out
}

// catchAll reports whether a grant entry's handlers include "*".
func catchAll(e cbor.Value) bool {
	for _, kv := range e.Map {
		if kv.Key.Kind != cbor.KindText || kv.Key.Text != "handlers" || kv.Val.Kind != cbor.KindMap {
			continue
		}
		for _, hk := range kv.Val.Map {
			if hk.Key.Kind == cbor.KindText && hk.Key.Text == "include" {
				for _, h := range hk.Val.Array {
					if h.Kind == cbor.KindText && h.Text == "*" {
						return true
					}
				}
			}
		}
	}
	return false
}

// absolutize rewrites every RELATIVE resource pattern of a grants array as the absolute
// pattern under the responder ("x" -> "/<responder>/x"), so the child means the same thing
// whichever frame a peer canonicalizes a delegated link's patterns in. Before this, the child
// copied the session grant's relative patterns verbatim; go's reference peer canonicalizes
// each link against ITS OWN granter (here: the probe), read the child as covering the
// probe's namespace, and refused every delegated row 403 "capability not properly
// attenuated" — so every delegated row's control failed there and the rows asked nothing.
func absolutize(g cbor.Value, responder string) cbor.Value {
	abs := func(v cbor.Value) cbor.Value {
		if v.Kind != cbor.KindArray {
			return v
		}
		out := cbor.Value{Kind: cbor.KindArray}
		for _, e := range v.Array {
			if e.Kind == cbor.KindText && !strings.HasPrefix(e.Text, "/") {
				e = cbor.Text("/" + responder + "/" + e.Text)
			}
			out.Array = append(out.Array, e)
		}
		return out
	}
	out := cbor.Value{Kind: cbor.KindArray}
	for _, e := range g.Array {
		if e.Kind != cbor.KindMap {
			out.Array = append(out.Array, e)
			continue
		}
		pairs := append([]cbor.Pair(nil), e.Map...)
		for i := range pairs {
			if pairs[i].Key.Kind == cbor.KindText && pairs[i].Key.Text == "resources" && pairs[i].Val.Kind == cbor.KindMap {
				rm := append([]cbor.Pair(nil), pairs[i].Val.Map...)
				for j := range rm {
					rm[j].Val = abs(rm[j].Val)
				}
				pairs[i].Val = cbor.NewMap(rm...)
			}
		}
		out.Array = append(out.Array, cbor.NewMap(pairs...))
	}
	return out
}

// narrowResources replaces every grant entry's `resources` with {include: inc}: the child
// covers ONLY those paths, whatever its parent covered.
func narrowResources(g cbor.Value, inc ...string) cbor.Value {
	out := cbor.Value{Kind: cbor.KindArray}
	for _, e := range g.Array {
		if e.Kind != cbor.KindMap {
			out.Array = append(out.Array, e)
			continue
		}
		n := cbor.NewMap(peer.SetPair(e.Map, "resources", cbor.NewMap(cbor.Entry("include", peer.StrList(inc...))))...)
		out.Array = append(out.Array, n)
	}
	return out
}

// diag is a compact diagnostic rendering of a CBOR value (bytes as h'..').
func diag(v cbor.Value) string {
	switch v.Kind {
	case cbor.KindText:
		return fmt.Sprintf("%q", v.Text)
	case cbor.KindBytes:
		return fmt.Sprintf("h'%x'", v.Bytes)
	case cbor.KindArray:
		var parts []string
		for _, e := range v.Array {
			parts = append(parts, diag(e))
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case cbor.KindMap:
		var parts []string
		for _, kv := range v.Map {
			parts = append(parts, diag(kv.Key)+": "+diag(kv.Val))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case cbor.KindUint:
		return fmt.Sprintf("%d", v.Uint)
	case cbor.KindBool:
		return fmt.Sprintf("%v", v.Bool)
	default:
		return fmt.Sprintf("<kind %d>", v.Kind)
	}
}

func zeroHash() []byte { return make([]byte, 33) }

func randSeed() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func main() {
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: amendprobe [-repeat N] [-only REGEX] [-skip-destructive] plain://HOST:PORT")
		os.Exit(2)
	}
	if *only != "" {
		onlyRE = regexp.MustCompile(*only)
	}
	peer.ResponseTap = func(e peer.Envelope) { tap.mu.Lock(); tap.seen = append(tap.seen, e); tap.mu.Unlock() }
	me, _ := peer.MakeIdentity(randSeed())
	other, _ := peer.MakeIdentity(randSeed())
	p := &probe{addr: flag.Arg(0), me: me, other: other}
	now := peer.NowMillis()
	cc, err := p.open()
	if err != nil {
		emit("setup", "setup-fail", err.Error())
		os.Exit(1)
	}
	onceMax, offers := cc.RemoteOnceMaxMs()
	emit("setup", "established", fmt.Sprintf("responder=%s channel=%s once_max_ms=%d offered=%v", p.responder, cc.Channel(), onceMax, offers))
	{
		tok, _, _ := cc.Session()
		emit("setup_session_grant", "info", fmt.Sprintf("%s", diag(tok.Data)))
	}
	cc.Abort()

	nohandler := "/" + p.responder + "/amend-probe/no-handler"
	setTarget := func(t string) func([]cbor.Pair) []cbor.Pair { return set("resource", peer.ResourceTarget(t)) }
	past := now - 2*3600*1000
	created := now - 3*3600*1000

	// ── C / F128: resource admission and handler resolution before scope ──
	p.row("f128_bad_target_control", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.own(cc, p.tree(), "get", setTarget(badTarget)), nil
	})
	p.row("f128_scope_control", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		tok, _, _ := cc.Session()
		g, _ := tok.Field("grants")
		n := narrowOps(g)
		return p.delegated(cc, p.tree(), "get", nil, &n, now, nil, set("expires_at", cbor.Uint(p.exp()))), nil
	})
	p.row("f128_bad_target_outside_scope", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		tok, _, _ := cc.Session()
		g, _ := tok.Field("grants")
		n := narrowOps(g)
		return p.delegated(cc, p.tree(), "get", nil, &n, now, nil, setTarget(badTarget)), nil
	})
	p.row("f128_bad_uri_outside_scope", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		tok, _, _ := cc.Session()
		g, _ := tok.Field("grants")
		n := narrowOps(g)
		return p.delegated(cc, "/foo/system/tree", "get", nil, &n, now, nil, nil), nil
	})
	p.row("f128_no_handler_control", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.own(cc, nohandler, "get", nil), nil
	})
	p.row("f128_bad_target_no_handler", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.own(cc, nohandler, "get", setTarget(badTarget)), nil
	})
	p.row("f128_expired_cap_control", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.delegated(cc, p.tree(), "get", nil, nil, created, &past, nil), nil
	})
	p.row("f128_expired_cap_no_handler", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.delegated(cc, nohandler, "get", nil, nil, created, &past, nil), nil
	})

	// ── S: a malformed `resource` under a RESOURCE-NARROWED child (the scope-bypass question) ──
	// The child copies the session grant and narrows `resources` to one absolute path that
	// holds nothing. A get of system/type/system/peer must then be refused (control 1); a
	// get of the covered path must pass dispatch (control 2: 404 not_found, the cap is
	// otherwise good). The malformed rows ask whether a `resource` the scope test cannot
	// read lets the request past the resources dimension, and what — if anything — is served.
	onlyHere := "/" + p.responder + "/amend-probe/only-here"
	narrowRow := func(name string, edit func([]cbor.Pair) []cbor.Pair) {
		p.row(name, func(cc *peer.ClientConnection) (peer.Envelope, error) {
			tok, _, _ := cc.Session()
			g, _ := tok.Field("grants")
			n := narrowResources(g, onlyHere)
			return p.delegated(cc, p.tree(), "get", nil, &n, now, nil, edit), nil
		})
	}
	setRes := func(v cbor.Value) func([]cbor.Pair) []cbor.Pair { return set("resource", v) }
	narrowRow("s_narrow_control_uncovered", nil)
	narrowRow("s_narrow_control_covered", setTarget(onlyHere))
	narrowRow("s_narrow_control_root_listing", setTarget("/"+p.responder+"/"))
	narrowRow("s_narrow_targets_int", setRes(cbor.NewMap(cbor.Entry("targets", cbor.Uint(5)))))
	narrowRow("s_narrow_targets_text", setRes(cbor.NewMap(cbor.Entry("targets", cbor.Text("system/type/system/peer")))))
	narrowRow("s_narrow_targets_text_listing", setRes(cbor.NewMap(cbor.Entry("targets", cbor.Text("/"+p.responder+"/")))))
	narrowRow("s_narrow_targets_mixed", setRes(cbor.NewMap(cbor.Entry("targets", cbor.Value{Kind: cbor.KindArray, Array: []cbor.Value{cbor.Uint(5), cbor.Text("system/type/system/peer")}}))))
	narrowRow("s_narrow_targets_empty_array", setRes(cbor.NewMap(cbor.Entry("targets", cbor.Value{Kind: cbor.KindArray}))))
	narrowRow("s_narrow_targets_key_absent", setRes(cbor.NewMap(cbor.Entry("exclude", cbor.Value{Kind: cbor.KindArray}))))
	narrowRow("s_narrow_resource_int", setRes(cbor.Uint(5)))
	narrowRow("s_narrow_resource_absent", func(ps []cbor.Pair) []cbor.Pair { return peer.DelPair(ps, "resource") })
	narrowRow("s_narrow_exclude_int", setRes(cbor.NewMap(cbor.Entry("targets", peer.StrList("system/type/system/peer")), cbor.Entry("exclude", cbor.Uint(5)))))

	// ── C→D / F135: the all-zero grantee ──
	p.row("f135_delegated_control", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.delegated(cc, p.tree(), "get", nil, nil, now, nil, nil), nil
	})
	p.row("f135_zero_leaf_grantee", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.delegated(cc, p.tree(), "get", zeroHash(), nil, now, nil, nil), nil
	})
	p.row("f135_absent_leaf_grantee", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		g := append([]byte{0x00}, bytes.Repeat([]byte{0x5a}, 32)...)
		return p.delegated(cc, p.tree(), "get", g, nil, now, nil, nil), nil
	})
	p.row("f135_zero_capability_member", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.own(cc, p.tree(), "get", set("capability", cbor.Bytes(zeroHash()))), nil
	})
	p.preRow("f135_zero_authenticate_grant_token", func(cc *peer.ClientConnection) peer.Envelope {
		return cc.AuthenticateEnvelope(p.me, func(ps []cbor.Pair) []cbor.Pair {
			return peer.SetPair(ps, "grant", cbor.NewMap(cbor.Entry("token", cbor.Bytes(zeroHash()))))
		}, nil)
	})

	// ── C / F130: once with no author ──
	p.row("f130_once_no_author", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		tok, _, _ := cc.Session()
		pairs := peer.DelPair(p.stdPairs(p.tree(), "get", tok.Hash), "author")
		pairs = peer.DelPair(pairs, "capability")
		pairs = peer.SetPair(pairs, "once", cbor.Bool(true))
		return peer.NewEnvelope(peer.ExecuteOf(pairs)), nil
	})

	// ── D-1: member types on a connect operation ──
	secondAuth := func(execEdit func([]cbor.Pair) []cbor.Pair) func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return func(cc *peer.ClientConnection) (peer.Envelope, error) {
			return cc.AuthenticateEnvelope(p.me, nil, execEdit), nil
		}
	}
	p.row("d1_second_auth_control", secondAuth(nil))
	p.row("d1_second_auth_mistyped_audience", secondAuth(set("audience", cbor.Uint(1))))
	p.preRow("d1_preest_auth_control", func(cc *peer.ClientConnection) peer.Envelope {
		return cc.AuthenticateEnvelope(p.me, nil, nil)
	})
	p.preRow("d1_preest_auth_mistyped_audience", func(cc *peer.ClientConnection) peer.Envelope {
		return cc.AuthenticateEnvelope(p.me, nil, set("audience", cbor.Uint(1)))
	})

	// ── D-2: how deep member types go ──
	p.row("d2_control", func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", nil), nil })
	p.row("d2_params_bare_map", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.own(cc, p.tree(), "get", set("params", cbor.NewMap())), nil
	})
	p.row("d2_params_false_hash", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		bad := cbor.NewMap(cbor.Entry("type", cbor.Text("primitive/any")), cbor.Entry("data", cbor.NewMap()),
			cbor.Entry("content_hash", cbor.Bytes(append([]byte{0x00}, bytes.Repeat([]byte{0xab}, 32)...))))
		return p.own(cc, p.tree(), "get", set("params", bad)), nil
	})
	p.row("d2_resource_targets_int", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.own(cc, p.tree(), "get", set("resource", cbor.NewMap(cbor.Entry("targets", cbor.Uint(5))))), nil
	})

	// ── D-4: precedence among receive-boundary causes ──
	// Entry N: a map with exactly {type, data, content_hash} whose `type` is not text —
	// it passes every closed-wrapper (key-set) test and fails the entity test. Entry K:
	// a well-formed entity filed under a key that is not its hash. The keys are chosen
	// so N sorts FIRST (variant a) or LAST (variant b) in ECF key order.
	stray, _ := peer.MakeEntity("test/stray", cbor.NewMap(cbor.Entry("n", cbor.Uint(1))))
	notEntity := cbor.NewMap(cbor.Entry("type", cbor.Uint(5)), cbor.Entry("data", cbor.NewMap()),
		cbor.Entry("content_hash", cbor.Bytes(append([]byte{0x00}, bytes.Repeat([]byte{0x11}, 32)...))))
	key := func(b byte) []byte { k := append([]byte{0x00}, bytes.Repeat([]byte{b}, 32)...); return k }
	d4 := func(entries []cbor.Pair) func(cc *peer.ClientConnection, i int) ([]byte, string, []byte, error) {
		return func(cc *peer.ClientConnection, i int) ([]byte, string, []byte, error) {
			env := p.own(cc, p.tree(), "get", nil)
			v := env.ToCbor()
			for j := range v.Map {
				if v.Map[j].Key.Kind == cbor.KindText && v.Map[j].Key.Text == "included" {
					v.Map[j].Val.Map = append(v.Map[j].Val.Map, entries...)
				}
			}
			b, err := cbor.Encode(v)
			rid, _ := env.Root.Text("request_id")
			return b, rid, env.Name(), err
		}
	}
	p.distribution("d4_not_entity_only", *repeat, d4([]cbor.Pair{{Key: cbor.Bytes(key(0x01)), Val: notEntity}}))
	p.distribution("d4_miskeyed_only", *repeat, d4([]cbor.Pair{{Key: cbor.Bytes(key(0x80)), Val: stray.ToCbor()}}))
	p.distribution("d4_both_not_entity_first", *repeat, d4([]cbor.Pair{{Key: cbor.Bytes(key(0x01)), Val: notEntity}, {Key: cbor.Bytes(key(0x80)), Val: stray.ToCbor()}}))
	p.distribution("d4_both_not_entity_last", *repeat, d4([]cbor.Pair{{Key: cbor.Bytes(key(0xfe)), Val: notEntity}, {Key: cbor.Bytes(key(0x80)), Val: stray.ToCbor()}}))

	// ── D-5: a second signature over the root ──
	// The honest request plus one extra system/signature whose target is the root. Its
	// position in ECF key order (by content hash) is ground until it sorts FIRST or LAST
	// relative to the author's real signature.
	d5 := func(kind string, first bool) func(cc *peer.ClientConnection, i int) ([]byte, string, []byte, error) {
		return func(cc *peer.ClientConnection, i int) ([]byte, string, []byte, error) {
			for tries := 0; tries < 4096; tries++ {
				env := p.own(cc, p.tree(), "get", nil)
				real := p.me.SignEntity(env.Root)
				var extra []peer.Entity
				switch kind {
				case "forged_by_author":
					extra = []peer.Entity{peer.ForgedSignature(env.Root.Hash, p.me.IdentityHash())}
				case "forged_by_other":
					extra = []peer.Entity{peer.ForgedSignature(env.Root.Hash, p.other.IdentityHash()), p.other.PeerEntity()}
				case "valid_by_other":
					extra = []peer.Entity{p.other.SignEntity(env.Root), p.other.PeerEntity()}
				}
				if (bytes.Compare(extra[0].Hash, real.Hash) < 0) != first {
					continue
				}
				for _, e := range extra {
					env.Included.Add(e)
				}
				b, err := peer.FrameOfEnvelope(env)
				rid, _ := env.Root.Text("request_id")
				return b, rid, env.Name(), err
			}
			return nil, "", nil, fmt.Errorf("could not grind the order")
		}
	}
	for _, k := range []string{"forged_by_author", "forged_by_other", "valid_by_other"} {
		p.distribution("d5_"+k+"_sorts_first", *repeat, d5(k, true))
		p.distribution("d5_"+k+"_sorts_last", *repeat, d5(k, false))
	}

	// ── D-6: a connect EXECUTE carrying author / capability ──
	p.row("d6_renew_control", func(cc *peer.ClientConnection) (peer.Envelope, error) { return connectEnv("renew", nil), nil })
	p.row("d6_renew_with_author", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return connectEnv("renew", set("author", cbor.Bytes(p.me.IdentityHash()))), nil
	})
	p.row("d6_renew_with_author_signed", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		e := connectEnv("renew", chainEdits(set("author", cbor.Bytes(p.me.IdentityHash())), set("audience", cbor.Text(p.responder)), set("expires_at", cbor.Uint(p.exp()))))
		return peer.NewEnvelope(e.Root, p.me.PeerEntity(), p.me.SignEntity(e.Root)), nil
	})
	p.row("d6_renew_with_capability", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		tok, gp, sig := cc.Session()
		e := connectEnv("renew", set("capability", cbor.Bytes(tok.Hash)))
		return peer.NewEnvelope(e.Root, tok, gp, sig), nil
	})
	p.row("d6_ping_control", func(cc *peer.ClientConnection) (peer.Envelope, error) { return connectEnv("ping", nil), nil })
	p.row("d6_ping_with_author", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return connectEnv("ping", set("author", cbor.Bytes(p.me.IdentityHash()))), nil
	})

	// ── D-7: once on a connect operation ──
	onceT := set("once", cbor.Bool(true))
	authoredOnce := chainEdits(onceT, set("author", cbor.Bytes(p.me.IdentityHash())), set("expires_at", cbor.Uint(p.exp())))
	p.row("d7_unimpl_connect_control", func(cc *peer.ClientConnection) (peer.Envelope, error) { return connectEnv("frobnicate", nil), nil })
	p.row("d7_once_unimpl_connect", func(cc *peer.ClientConnection) (peer.Envelope, error) { return connectEnv("frobnicate", onceT), nil })
	p.row("d7_once_unimpl_connect_authored", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return connectEnv("frobnicate", authoredOnce), nil
	})
	p.row("d7_once_second_auth", secondAuth(onceT))
	p.row("d7_once_second_auth_authored", secondAuth(authoredOnce))
	p.row("d7_once_renew", func(cc *peer.ClientConnection) (peer.Envelope, error) { return connectEnv("renew", onceT), nil })
	p.row("d7_once_renew_authored", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return connectEnv("renew", authoredOnce), nil
	})
	p.preRow("d7_once_preest_auth", func(cc *peer.ClientConnection) peer.Envelope {
		return cc.AuthenticateEnvelope(p.me, nil, onceT)
	})

	// ── DRAFT 3 (K-32-1): D-10 … D-14 ──
	// D-10: no `resource` answers what naming the root would — under the session grant
	// (same 200, same count) and under the narrowed child (both 403).
	rootT := setTarget("")
	noRes := func(ps []cbor.Pair) []cbor.Pair { return peer.DelPair(ps, "resource") }
	p.row("d10_own_targets_root", func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", rootT), nil })
	p.row("d10_own_resource_absent", func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", noRes), nil })
	narrowRow("d10_narrow_targets_root", rootT)
	// (the narrowed child's absent case is s_narrow_resource_absent above)
	// D-11: the two minimums §3.2 states, against the two empties (still path_required).
	p.row("d11_own_targets_empty", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.own(cc, p.tree(), "get", setRes(cbor.NewMap(cbor.Entry("targets", cbor.Value{Kind: cbor.KindArray})))), nil
	})
	p.row("d11_request_id_empty", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.own(cc, p.tree(), "get", set("request_id", cbor.Text(""))), nil
	})
	p.row("d11_two_empties_control", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.own(cc, p.tree(), "get", setRes(cbor.NewMap(cbor.Entry("targets", peer.StrList("system/type/system/peer")), cbor.Entry("exclude", peer.StrList("system/type/system/peer"))))), nil
	})
	// D-14: an exclude that canonicalizes to NEVER_MATCH is 400 invalid_path, before 403.
	exclRes := func(x string) func([]cbor.Pair) []cbor.Pair {
		return setRes(cbor.NewMap(cbor.Entry("targets", peer.StrList("system/type/system/peer")), cbor.Entry("exclude", peer.StrList(x))))
	}
	p.row("d14_own_exclude_control", func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", exclRes("system/type/no-such")), nil })
	for _, x := range []struct{ n, v string }{{"dotdot", "../system/tree"}, {"dot", "./x"}, {"star_seg", "*/x"}, {"double_slash", "a//b"}} {
		x := x
		p.row("d14_own_exclude_"+x.n, func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", exclRes(x.v)), nil })
	}
	narrowRow("d14_narrow_exclude_dotdot", exclRes("../system/tree"))
	// D-12: inside the hash-format cause, malformed wins whatever the order. An included key
	// of an unrun format (0x7e, 6 bytes) beside a SHA-256 key at 8 bytes (the unrun key sorts
	// first) and at 2 bytes (the malformed key sorts first).
	hk := func(f byte, n int) []byte { return append([]byte{f}, bytes.Repeat([]byte{0x5a}, n-1)...) }
	p.distribution("d12_unsupported_only", *repeat, d4([]cbor.Pair{{Key: cbor.Bytes(hk(0x7e, 6)), Val: stray.ToCbor()}}))
	p.distribution("d12_both_unsupported_sorts_first", *repeat, d4([]cbor.Pair{{Key: cbor.Bytes(hk(0x7e, 6)), Val: stray.ToCbor()}, {Key: cbor.Bytes(hk(0x00, 8)), Val: stray.ToCbor()}}))
	p.distribution("d12_both_malformed_sorts_first", *repeat, d4([]cbor.Pair{{Key: cbor.Bytes(hk(0x7e, 6)), Val: stray.ToCbor()}, {Key: cbor.Bytes(hk(0x00, 2)), Val: stray.ToCbor()}}))
	// D-13: audience / expires_at alone on a connect EXECUTE, after 501 and 409.
	audT := set("audience", cbor.Text(p.responder))
	expT := set("expires_at", cbor.Uint(p.exp()))
	p.row("d13_renew_with_audience", func(cc *peer.ClientConnection) (peer.Envelope, error) { return connectEnv("renew", audT), nil })
	p.row("d13_renew_with_expires_at", func(cc *peer.ClientConnection) (peer.Envelope, error) { return connectEnv("renew", expT), nil })
	p.row("d13_unimpl_connect_with_audience", func(cc *peer.ClientConnection) (peer.Envelope, error) { return connectEnv("frobnicate", audT), nil })
	p.row("d13_unimpl_connect_with_expires_at", func(cc *peer.ClientConnection) (peer.Envelope, error) { return connectEnv("frobnicate", expT), nil })

	// ── 0.8.3.29 + post-0.8.3.29 DRAFT 2 (K-33/K-34): admission, each refused input beside
	// an admitted one (GUIDE-CONFORMANCE §2.4a, F165) ──
	// F157 / F164: §1.4's path rules on each entry as written; no first-segment test.
	p.row("k34_f164_exclude_star_secret", func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", exclRes("/*/secret")), nil })
	p.row("k34_f157_exclude_abs_double_slash", func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", exclRes("/a//secret")), nil })
	p.row("k34_f164_targets_not_peer_id", func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", setTarget("/not-a-peer-id/x")), nil })
	p.row("k34_f157_targets_leading_double_slash", func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", setTarget("//x")), nil })
	// D-15: the scheme is not a segment. Same answer as the absolute form, local and foreign.
	foreign := "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFZ"
	for _, x := range []struct{ n, v string }{
		{"abs_local_control", "/" + p.responder + "/system/type/system/peer"},
		{"uri_local", "entity://" + p.responder + "/system/type/system/peer"},
		{"abs_foreign_control", "/" + foreign + "/x"},
		{"uri_foreign", "entity://" + foreign + "/x"},
		{"uri_local_double_slash", "entity://" + p.responder + "//x"},
		{"uri_foreign_double_slash", "entity://" + foreign + "//x"},
		{"uri_no_peer", "entity:///x"},
		{"uri_bare", "entity://"},
	} {
		x := x
		p.row("k34_d15_"+x.n, func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", setTarget(x.v)), nil })
	}
	// D-16: C0 and DEL refused at admission, also where scope would deny; C1 and SPACE admitted.
	for _, x := range []struct{ n, v string }{{"c0", "system/a\x01b"}, {"del", "system/a\x7fb"}, {"c1", "system/a\u0085b"}, {"space", "system/a b"}} {
		x := x
		p.row("k34_d16_own_"+x.n, func(cc *peer.ClientConnection) (peer.Envelope, error) { return p.own(cc, p.tree(), "get", setTarget(x.v)), nil })
		narrowRow("k34_d16_narrow_"+x.n, setTarget(x.v))
	}

	// ── go's extra: an extension-added EXECUTE member, mistyped ──
	p.row("x_deliver_token_mistyped", func(cc *peer.ClientConnection) (peer.Envelope, error) {
		return p.own(cc, p.tree(), "get", set("deliver_token", cbor.Uint(5))), nil
	})

	// ── Part B (LAST: it overwrites the responder's grant for system/capability) ──
	// A compiled handler with a non-empty grant scope, its grant made present-and-invalid
	// by a tree:put of a non-token over it. Narrow reading: 403 permission_denied. Wide
	// reading (a failing grant "is treated identically to a missing grant", and a missing
	// one dispatches a compiled handler): the operation is reached, 501.
	if !*skipDestr {
		capURI := "/" + p.responder + "/system/capability"
		p.row("pb_capability_noop_before", func(cc *peer.ClientConnection) (peer.Envelope, error) {
			return p.own(cc, capURI, "amend-probe-no-such-operation", nil), nil
		})
		p.row("pb_overwrite_grant", func(cc *peer.ClientConnection) (peer.Envelope, error) {
			junk, _ := peer.MakeEntity("test/amend-probe-not-a-grant", cbor.NewMap(cbor.Entry("n", cbor.Uint(1))))
			put, _ := peer.MakeEntity("system/tree/put-request", cbor.NewMap(cbor.Entry("entity", junk.ToCbor())))
			return p.own(cc, p.tree(), "put", chainEdits(set("params", put.ToCbor()), setTarget("system/capability/grants/system/capability"))), nil
		})
		p.row("pb_capability_noop_after", func(cc *peer.ClientConnection) (peer.Envelope, error) {
			return p.own(cc, capURI, "amend-probe-no-such-operation", nil), nil
		})
	}
	fmt.Println("probe: done")
}
