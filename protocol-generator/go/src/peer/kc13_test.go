package peer

// K-C-13 — post-0.8.3.30 D DRAFT 2 (core entity-core-protocol @ 16cf700, not yet folded).
//
// Item 1, §5.2 extract_peer replaced:
//
//	extract_peer(uri, local_peer_id):
//	  canonical = dispatch_path(uri, local_peer_id)   ; §1.4 — the SAME parser dispatch uses
//	  if canonical is error: return NO_PEER
//	  return split(canonical[1:], "/")[0]
//
// A uri dispatch_path refuses names NO peer and is never read as local; NO_PEER is not a
// peer-id, so §3.6's "a comparand that is not a peer-id satisfies no grant" refuses it.
// BEFORE (until 2026-11-01, F195): any first segment that was not a peer_id read as LOCAL.
//
// Item 2, §6.3 put order (write and removal alike): path check (403) → expected_hash
// (409 hash_mismatch) → for a removal, the binding test (bound → 200 removed, unbound →
// 404). The zero hash never removes: bound → 409, unbound → 404. The order was already
// path → CAS → binding (treeHandler.put); item 2 is rows only.
//
// PLANTS (each must redden the named tests, and nothing else):
//   P1 extractPeer back to the local fallback  → TestKC13ExtractPeer, TestKC13GrantCoversDeniesNoPeer,
//                                                 TestKC13OutboundRefusedTargetIsInvalidPath
//   P2 treeHandler.put runs the CAS before the path check → TestKC13PutPathBeforeCASAtTheHandler
//   P3 treeHandler.put runs the binding test before the CAS → TestKC13PutPreconditionBeforeBindingTest
//   P4 a removal with no binding test (unbound → 200)       → TestKC13RemovalRows (+ TestTreePutWithoutEntityRemovesTheBinding)
//   P5 dispatch-outbound drops its noPeer refusal            → TestKC13OutboundRefusedTargetIsInvalidPath (403, not 400)
// Run 2026-11-01: each reddened exactly the tests named, nothing else. P2 reddens only the
// handler-seam arm — on the wire check_permission refuses the unwritable caller first.

import (
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// kcNotAPeer is a first segment §1.4's grammar refuses: not a peer_id.
const kcNotAPeer = "foo"

// ── item 1 ──────────────────────────────────────────────────────────────────

func TestKC13ExtractPeer(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xA1))
	if err != nil {
		t.Fatal(err)
	}
	local := p.localPeer
	other, _ := MakeIdentity(fixedSeed(0xA2))
	for _, c := range []struct{ what, uri, want string }{
		{"(i) entity://{local}/system/tree", "entity://" + local + "/system/tree", local},
		{"(ii) peer-relative system/tree", "system/tree", local},
		{"(iii) entity://{other valid peer}/x", "entity://" + other.PeerID() + "/x", other.PeerID()},
		{"(iii') absolute /{other}/x", "/" + other.PeerID() + "/x", other.PeerID()},
		{"(iv) entity://X/system/tree, X not a peer_id", "entity://" + kcNotAPeer + "/system/tree", noPeer},
		{"(iv') /X/system/tree, X not a peer_id", "/" + kcNotAPeer + "/system/tree", noPeer},
		// A leading `/` makes the path ABSOLUTE (§1.4), so `/system/tree` names the
		// first segment `system`, which is not a peer_id: refused, not local.
		{"(iv'') /system/tree (absolute, first segment `system`)", "/system/tree", noPeer},
		{"(iv''') dot-relative ./system/tree", "./system/tree", noPeer},
		{"(iv'''') 46-char non-canonical spelling of the local peer", "/" + sha256Form(p.identity) + "/system/tree", noPeer},
	} {
		if got := extractPeer(local, c.uri); got != c.want {
			t.Errorf("%s: extract_peer = %q, want %q", c.what, got, c.want)
		}
	}
	if isPeerID(noPeer) || isCanonicalPeerID(noPeer) {
		t.Fatal("NO_PEER must not be a peer-id")
	}
}

// (v) / §4 row (b): check_grant_covers — this peer's check_permission — on a uri
// dispatch_path refuses is DENY under a grant whose `peers` scope is absent (which covers
// the local peer), and under `peers: ["*"]` alike. Control: the same grant, the local uri.
func TestKC13GrantCoversDeniesNoPeer(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xA3))
	if err != nil {
		t.Fatal(err)
	}
	local := p.localPeer
	grant := func(withPeers bool) Entity {
		pairs := []cbor.Pair{
			cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"*"}, nil)),
		}
		if withPeers {
			pairs = append(pairs, cbor.Entry("peers", scopeCbor([]string{"*"}, nil)))
		}
		return mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
			cbor.Entry("grants", valList(cbor.NewMap(pairs...))),
		))
	}
	pattern := "/" + local + "/system/tree"
	for _, withPeers := range []bool{false, true} {
		tok := grant(withPeers)
		ctl := MakeExecute("kc", "entity://"+local+"/system/tree", "get", EmptyParams())
		if !checkPermission(local, local, ctl, tok, pattern, nil) {
			t.Fatalf("control (peers present=%v): the local uri is denied", withPeers)
		}
		bad := MakeExecute("kc", "entity://"+kcNotAPeer+"/system/tree", "get", EmptyParams())
		if checkPermission(local, local, bad, tok, pattern, nil) {
			t.Errorf("peers present=%v: check_grant_covers ALLOWED entity://%s/system/tree — NO_PEER must satisfy no grant",
				withPeers, kcNotAPeer)
		}
	}
}

// §4 row (a): an internal sub-dispatch whose target dispatch_path refuses → 400
// invalid_path and NOTHING is dispatched — whether or not the connection has a remote
// peer (the LOCAL → caller rewrite must never reach it). Control: the same at
// entity://{local}/... is dispatched. The control uses system/validate/echo: the
// dispatch-outbound handler's grant is narrow by design (echo on system/validate/echo
// only), so entity://{local}/system/tree would be refused 403 by that grant, not by
// item 1.
func TestKC13OutboundRefusedTargetIsInvalidPath(t *testing.T) {
	p, err := NewPeer(make([]byte, 32), WithConformance())
	if err != nil {
		t.Fatal(err)
	}
	pattern := "/" + p.localPeer + "/system/validate/dispatch-outbound"
	own, ok := p.validateOwnGrant(pattern)
	if !ok {
		t.Fatal("precondition: dispatch-outbound grant does not validate")
	}
	caller, _ := MakeIdentity(fixedSeed(0xA4))
	call := func(target, remote string) (outcome, bool) {
		sent := false
		exec := MakeExecute("kc13", pattern, "dispatch", mustEntity("primitive/any", cbor.NewMap(
			cbor.Entry("target", cbor.Text(target)),
			cbor.Entry("operation", cbor.Text("echo")),
			cbor.Entry("value", cbor.NewMap(cbor.Entry("x", cbor.Uint(1)))),
		)))
		c := &conn{
			remotePeerID: remote,
			outbound: func(Envelope) (Envelope, bool) {
				sent = true
				return NewEnvelope(MakeResponse("x", 200, mustEntity("primitive/any", emptyMap()))), true
			},
			outboundWithin: func(Envelope, time.Duration) (Envelope, bool, bool) {
				sent = true
				return NewEnvelope(MakeResponse("x", 200, mustEntity("primitive/any", emptyMap()))), true, false
			},
		}
		out := dispatchOutboundHandler{p}.handleOp("dispatch",
			&dispatchCtx{exec: exec, conn: c, included: make(Included), pattern: pattern, ownGrant: own})
		return out, sent
	}
	for _, target := range []string{
		"entity://" + kcNotAPeer + "/system/tree",
		"entity://" + kcNotAPeer + "/system/validate/echo",
	} {
		for _, remote := range []string{"", caller.PeerID()} {
			out, sent := call(target, remote)
			if out.status != 400 || ocCode(out) != "invalid_path" {
				t.Errorf("target %s (remote %q): answered %d %q, want 400 invalid_path", target, remote, out.status, ocCode(out))
			}
			if sent {
				t.Errorf("target %s (remote %q): the sub-dispatch was SENT — a refused uri dispatches nothing", target, remote)
			}
		}
	}
	out, sent := call("entity://"+p.localPeer+"/system/validate/echo", "")
	if out.status != 200 || !sent {
		t.Errorf("control entity://{local}/system/validate/echo: answered %d %q, sent=%v; want 200, dispatched", out.status, ocCode(out), sent)
	}
}

// ── item 2 ──────────────────────────────────────────────────────────────────

type kcPut struct {
	c      s7Chain
	p      *Peer
	wide   Entity // may write anywhere under /{local}/
	narrow Entity // may write only under /{local}/test/kc13-ok/
	path   string // P — outside the narrow cap
	T      Entity // the entity bound at P
}

func newKCPut(t *testing.T) kcPut {
	t.Helper()
	c := newS7(t)
	p := c.f.p
	L := p.identity
	wide := s10Wide(t, c)
	narrow := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(L.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(c.f.y.IdentityHash())),
		cbor.Entry("grants", valList(cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"/" + p.localPeer + "/test/kc13-ok/*"}, nil)),
		))),
	))
	c.inc.Add(narrow)
	c.inc.Add(L.SignEntity(narrow))
	T := s10Target("kc13")
	return kcPut{c: c, p: p, wide: wide, narrow: narrow, path: "/" + p.localPeer + "/test/kc13/p", T: T}
}

// putParams: a write (entity = T) or a removal (entity absent), with expected_hash when
// non-nil.
func (k kcPut) putParams(write bool, expected []byte) Entity {
	pairs := []cbor.Pair{}
	if write {
		pairs = append(pairs, cbor.Entry("entity", k.T.ToCbor()))
	}
	if expected != nil {
		pairs = append(pairs, cbor.Entry("expected_hash", cbor.Bytes(expected)))
	}
	return mustEntity("system/tree/put-request", cbor.NewMap(pairs...))
}

func (k kcPut) wire(cap Entity, write bool, expected []byte) outcome {
	return s10PutParams(k.c, cap, k.path, k.putParams(write, expected))
}

// handler is the tree handler's own put, called as dispatch would call it AFTER
// check_permission — the seam at which the handler's ORDER (path → CAS → binding) is
// observable. On the wire, check_permission already refuses an unwritable caller before
// the handler runs, so an order defect inside the handler cannot show there.
func (k kcPut) handler(t *testing.T, cap Entity, write bool, expected []byte) outcome {
	t.Helper()
	pattern := "/" + k.p.localPeer + "/system/tree"
	own, ok := k.p.validateOwnGrant(pattern)
	if !ok {
		t.Fatal("precondition: the tree handler's grant does not validate")
	}
	exec := MakeExecute("kc13", pattern, "put", k.putParams(write, expected),
		withAuthor(k.c.f.y.IdentityHash()), withCapability(cap.Hash), withResource(ResourceTarget(k.path)))
	inc := make(Included)
	for h, e := range k.c.inc {
		inc[h] = e
	}
	inc.Add(k.c.f.y.PeerEntity())
	return treeHandler{k.p}.put(&dispatchCtx{exec: exec, conn: &conn{established: true}, included: inc,
		callerCap: cap, hasCap: true, pattern: pattern, ownGrant: own})
}

func (k kcPut) bind()   { k.p.store.Bind(k.path, k.T) }
func (k kcPut) unbind() { k.p.store.Unbind(k.path) }

func (k kcPut) get() outcome {
	exec := MakeExecute("kc13", "/"+k.p.localPeer+"/system/tree", "get", EmptyParams(),
		withAuthor(k.c.f.y.IdentityHash()), withCapability(k.wide.Hash), withResource(ResourceTarget(k.path)))
	return r4Run(k.p, exec, k.c.inc, k.c.f.y)
}

var kcZero = make([]byte, 33)

// kcOtherHash is a non-zero 33-byte hash that is not T's.
func kcOtherHash() []byte {
	h := make([]byte, 33)
	h[1] = 0x5A
	return h
}

// Removal of nothing → 404; control: bound → 200, then get → 404. Removal of an
// unwritable path → 403, bound or unbound (the path check is first).
func TestKC13RemovalRows(t *testing.T) {
	k := newKCPut(t)
	k.unbind()
	r4Expect(t, k.wire(k.wide, false, nil), 404, "not_found", "removal of an unbound path")
	if _, ok := k.p.store.GetAt(k.path); ok {
		t.Error("a removal of nothing bound something")
	}
	k.bind()
	r4Expect(t, k.wire(k.wide, false, nil), 200, "", "control: removal of a bound path")
	r4Expect(t, k.get(), 404, "", "get after the removal")
	for _, bound := range []bool{true, false} {
		if bound {
			k.bind()
		} else {
			k.unbind()
		}
		r4Expect(t, k.wire(k.narrow, false, nil), 403, "", "unwritable removal, bound="+boolStr(bound))
		r4Expect(t, k.handler(t, k.narrow, false, nil), 403, "", "unwritable removal at the handler, bound="+boolStr(bound))
		if got := k.p.store.HashAt(k.path) != ""; got != bound {
			t.Errorf("unwritable removal (bound=%v) changed the binding", bound)
		}
	}
	// The zero hash never removes: bound → 409, unbound → 404 (a caller that may write).
	k.bind()
	r4Expect(t, k.wire(k.wide, false, kcZero), 409, "hash_mismatch", "zero-hash removal of a bound path")
	if k.p.store.HashAt(k.path) == "" {
		t.Error("a zero-hash removal removed the binding")
	}
	k.unbind()
	r4Expect(t, k.wire(k.wide, false, kcZero), 404, "not_found", "zero-hash removal of an unbound path")
}

// Zero-hash row: a caller that may NOT write P sends a write and a removal with the zero
// expected_hash, P bound and P unbound → 403 all four. Guessed-hash row: same caller, P
// bound, the bound entity's hash and a different non-zero hash, write and removal → 403
// all four. Asked on the wire AND at the handler seam: the handler arm is what makes the
// path-before-CAS order observable (a CAS-first handler answers 409 on the bound zero
// rows and on the different-hash rows).
func TestKC13PutPathBeforeCASAtTheHandler(t *testing.T) {
	k := newKCPut(t)
	type row struct {
		what     string
		bound    bool
		write    bool
		expected []byte
	}
	var rows []row
	for _, bound := range []bool{true, false} {
		for _, write := range []bool{true, false} {
			rows = append(rows, row{"zero hash", bound, write, kcZero})
		}
	}
	for _, write := range []bool{true, false} {
		rows = append(rows, row{"guessed: the bound entity's hash", true, write, k.T.Hash})
		rows = append(rows, row{"guessed: a different non-zero hash", true, write, kcOtherHash()})
	}
	for _, r := range rows {
		what := r.what + ", bound=" + boolStr(r.bound) + ", write=" + boolStr(r.write)
		for _, seam := range []string{"wire", "handler"} {
			if r.bound {
				k.bind()
			} else {
				k.unbind()
			}
			var o outcome
			if seam == "wire" {
				o = k.wire(k.narrow, r.write, r.expected)
			} else {
				o = k.handler(t, k.narrow, r.write, r.expected)
			}
			r4Expect(t, o, 403, "", seam+": unwritable caller, "+what)
			if got := k.p.store.HashAt(k.path); (got != "") != r.bound || (r.bound && got != hexOf(k.T.Hash)) {
				t.Errorf("%s: unwritable caller, %s: the binding changed", seam, what)
			}
		}
	}
	// Control: the same handler seam answers the precondition for a caller that MAY
	// write — so the 403s above are the path check, not a broken seam.
	k.bind()
	r4Expect(t, k.handler(t, k.wide, true, kcOtherHash()), 409, "hash_mismatch", "control: writable caller, different hash")
	r4Expect(t, k.handler(t, k.wide, true, k.T.Hash), 200, "", "control: writable caller, the bound hash")
}

// Precondition before the binding test: a caller that MAY write P sends a removal with a
// non-zero expected_hash on unbound P → 409, not 404.
func TestKC13PutPreconditionBeforeBindingTest(t *testing.T) {
	k := newKCPut(t)
	k.unbind()
	for _, h := range [][]byte{k.T.Hash, kcOtherHash()} {
		r4Expect(t, k.wire(k.wide, false, h), 409, "hash_mismatch", "removal with a non-zero expected_hash on an unbound path")
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
