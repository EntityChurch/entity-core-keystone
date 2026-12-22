package peer

import (
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// The release drafts at entity-core-protocol 51ce6d6 — PROPOSAL-POST-0.8.3.41-A (DRAFT 6),
// -B (DRAFT 9), -C (DRAFT 7) — the rows NO oracle check drives at go 934d066e, pinned
// here so they are measured at all:
//
//	-C F4    a present manifest.pattern differing by bytes → 400
//	         manifest_pattern_mismatch, nothing installed      → TestPost41F4ManifestPattern
//	-C F9    dispatch-time provenance re-read the root's issuance record; superseded by
//	         §5.1 as core -F §5 rules it (the record is not read) → TestPost41F9RootRecordReread
//	-A Z6    a listing's `offset` and `limit` window, and their typing; `mode` outside
//	         {"entity","hash"} beyond ""                         → TestPost41ListingWindow,
//	                                                              TestPost41ModeOutsideItsSet
//	-B G14   a dial is bounded from its start to the verified authenticate response
//	                                                            → TestPost41G14DialBound
//
// Each is planted red: drop the code the comment above it names and exactly that test fails.

func p41Exec(p *Peer, by Identity, capH []byte, op, target string, params Entity, inc Included) outcome {
	exec := MakeExecute("p41", "/"+p.localPeer+"/system/tree", op, params,
		withAuthor(by.IdentityHash()), withCapability(capH), withResource(ResourceTarget(target)))
	return r4Run(p, exec, inc, by)
}

func p41Get(kv ...cbor.Pair) Entity {
	return mustEntity("system/tree/get-request", cbor.NewMap(kv...))
}

// -C F4: the install pattern is the resource's; a present manifest.pattern that differs by
// bytes is 400 manifest_pattern_mismatch and nothing is installed. Equal, absent or null
// installs.
func TestPost41F4ManifestPattern(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	reg := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	register := func(name string, mp *cbor.Value) outcome {
		m := []cbor.Pair{cbor.Entry("name", cbor.Text(name)), cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap())))}
		if mp != nil {
			m = append(m, cbor.Entry("pattern", *mp))
		}
		exec := MakeExecute("p41", "/"+p.localPeer+"/system/handler", "register",
			mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(m...)))),
			withAuthor(f.y.IdentityHash()), withCapability(reg.Hash), withResource(ResourceTarget("system/handler/app/"+name)))
		return r4Run(p, exec, inc, f.y)
	}
	installed := func(name string) bool {
		_, ok := p.store.GetAt("/" + p.localPeer + "/system/handler/app/" + name)
		return ok
	}
	for _, row := range []struct {
		name   string
		mp     *cbor.Value
		status uint64
		code   string
	}{
		{"mism", ptr(cbor.Text("system/tree")), 400, "manifest_pattern_mismatch"},
		{"glob", ptr(cbor.Text("app/*")), 400, "manifest_pattern_mismatch"},
		{"nottext", ptr(cbor.Uint(1)), 400, "manifest_pattern_mismatch"},
		{"same", ptr(cbor.Text("app/same")), 200, ""},
		{"absent", nil, 200, ""},
		{"null", ptr(cbor.Null()), 200, ""},
	} {
		r4Expect(t, register(row.name, row.mp), row.status, row.code, "F4 register app/"+row.name)
		if got, want := installed(row.name), row.status == 200; got != want {
			t.Errorf("F4 app/%s: installed=%v, want %v", row.name, got, want)
		}
	}
}

// §5.1 (core -F §5, arch -07-a §6): a handler grant minted under a caller's token does
// not read its root's issuance record at dispatch. A dropped record leaves the handler
// served; a `revoke` of the root ends it (403 permission_denied).
// BEFORE (2026-12-01 to 2026-12-07): -C F9 — a dropped record answered 403 permission_denied.
func TestPost41F9RootRecordReread(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	reg := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	other := r14Root(t, p, f.x, inc, s7Grant(p.localPeer))
	in := valList(r11Grant([]string{"app/h"}, []string{"/" + p.localPeer + "/app/*"}, []string{"run"}))
	r4Expect(t, r14Register(p, f.y, reg.Hash, "h", &in, inc), 200, "", "register under reg")
	// The call carries only the caller's own chain (the test fixture records every root
	// a dispatch carries, so carrying reg would re-record it).
	call := make(Included)
	for _, e := range []Entity{other, p.identity.SignEntity(other), p.identity.PeerEntity(), f.x.PeerEntity()} {
		call.Add(e)
	}
	r4Expect(t, r14Call(p, f.x, other.Hash, "h", call), 501, "unsupported_operation", "antecedent: the grant validates (no body)")
	p.store.Unbind(issuedPath(p.localPeer, reg.Hash))
	r4Expect(t, r14Call(p, f.x, other.Hash, "h", call), 501, "unsupported_operation", "§5.1: the registrant's root record dropped, the handler still served")
	p.store.Bind(revocationMarkerPath(p.localPeer, reg.Hash), mustEntity("system/capability/revocation",
		cbor.NewMap(cbor.Entry("token", cbor.Bytes(reg.Hash)), cbor.Entry("revoked_at", cbor.Uint(nowMillis())))))
	r4Expect(t, r14Call(p, f.x, other.Hash, "h", call), 403, "permission_denied", "control: the registrant's root revoked")
}

// -A Z6 at a listing: entries in segment order, `offset` skipped, at most `limit`
// returned, `count` the total; a non-uint limit or offset is 400 invalid_params; null is
// absent.
func TestPost41ListingWindow(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	tok := r14Root(t, p, f.x, inc, s7Grant(p.localPeer))
	for _, s := range []string{"c", "a", "d", "b"} {
		p.store.Bind("/"+p.localPeer+"/app/w/"+s, mustEntity("primitive/any", cbor.Text(s)))
	}
	list := func(kv ...cbor.Pair) (outcome, []string) {
		o := p41Exec(p, f.x, tok.Hash, "get", "app/w/", p41Get(kv...), inc)
		var segs []string
		if es, ok := o.result.Field("entries"); ok {
			for _, kv := range es.Map {
				segs = append(segs, kv.Key.Text)
			}
		}
		return o, segs
	}
	for _, row := range []struct {
		what string
		kv   []cbor.Pair
		want string
	}{
		{"no window", nil, "a,b,c,d"},
		{"limit 0", []cbor.Pair{cbor.Entry("limit", cbor.Uint(0))}, ""},
		{"limit 2", []cbor.Pair{cbor.Entry("limit", cbor.Uint(2))}, "a,b"},
		{"offset 1 limit 2", []cbor.Pair{cbor.Entry("offset", cbor.Uint(1)), cbor.Entry("limit", cbor.Uint(2))}, "b,c"},
		{"offset 3", []cbor.Pair{cbor.Entry("offset", cbor.Uint(3))}, "d"},
		{"offset past the end", []cbor.Pair{cbor.Entry("offset", cbor.Uint(9))}, ""},
		{"null limit is absent", []cbor.Pair{cbor.Entry("limit", cbor.Null())}, "a,b,c,d"},
	} {
		o, segs := list(row.kv...)
		got := ""
		for i, s := range segs {
			if i > 0 {
				got += ","
			}
			got += s
		}
		if o.status != 200 || got != row.want {
			t.Errorf("Z6 listing, %s: %d %q entries [%s], want 200 [%s]", row.what, o.status, ocCode(o), got, row.want)
		}
		if n, _ := o.result.Uint("count"); o.status == 200 && n != 4 {
			t.Errorf("Z6 listing, %s: count %d, want the total 4", row.what, n)
		}
	}
	for what, kv := range map[string]cbor.Pair{
		"limit: \"2\"": cbor.Entry("limit", cbor.Text("2")),
		"offset: -1":   cbor.Entry("offset", cbor.Int(-1)),
	} {
		o, _ := list(kv)
		r4Expect(t, o, 400, "invalid_params", "Z6 listing, "+what)
	}
}

// -A Z6 at an entity get: `mode` outside {"entity","hash"} — not only "" — is 400
// invalid_params; "entity" and null read the entity; "hash" a system/hash whose data is
// the bound hash (-B R28).
func TestPost41ModeOutsideItsSet(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	tok := r14Root(t, p, f.x, inc, s7Grant(p.localPeer))
	e := mustEntity("primitive/any", cbor.Text("v"))
	p.store.Bind("/"+p.localPeer+"/app/m", e)
	get := func(mode cbor.Value) outcome {
		return p41Exec(p, f.x, tok.Hash, "get", "app/m", p41Get(cbor.Entry("mode", mode)), inc)
	}
	for _, m := range []cbor.Value{cbor.Text(""), cbor.Text("Hash"), cbor.Text("entity "), cbor.Uint(0)} {
		r4Expect(t, get(m), 400, "invalid_params", "Z6 mode outside its set")
	}
	for _, m := range []cbor.Value{cbor.Text("entity"), cbor.Null()} {
		if o := get(m); o.status != 200 || !bytesEqual(o.result.Hash, e.Hash) {
			t.Errorf("Z6 mode %v: %d, want 200 and the entity", m, o.status)
		}
	}
	o := get(cbor.Text("hash"))
	if o.status != 200 || o.result.Type != "system/hash" || o.result.Data.Kind != cbor.KindBytes || !bytesEqual(o.result.Data.Bytes, e.Hash) {
		t.Errorf("R28 mode hash: %d %s %v, want 200 system/hash whose data is the bound hash", o.status, o.result.Type, o.result.Data.Kind)
	}
}

// -B G14: a dial is bounded from its start to a verified authenticate response. The
// counterpart completes the binding and sends a genuine first frame, then never answers
// `authenticate`: the dial fails within the bound. BEFORE (until 2026-12-01) the deadline
// was cleared before `authenticate` was sent, and this dial hung.
func TestPost41G14DialBound(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xE1))
	if err != nil {
		t.Fatal(err)
	}
	me, _ := MakeIdentity(fixedSeed(0xE2))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		sc, err := session.Accept(raw, PreEstablishmentBytes)
		if err != nil {
			return
		}
		tio := newTransportIO(sc)
		if tio.writeFramed(p.responderFirstFrame(sc.ChannelName(), sc.Binding())) != nil {
			return
		}
		buf := make([]byte, 4096)
		for { // read, never answer
			if _, err := raw.Read(buf); err != nil {
				return
			}
		}
	}()
	saved := DialEstablishDeadline
	DialEstablishDeadline = 400 * time.Millisecond
	defer func() { DialEstablishDeadline = saved }()

	start := time.Now()
	done := make(chan error, 1)
	go func() {
		cc, err := DialAddress("ecs://"+ln.Addr().String(), p.LocalPeer())
		if err == nil {
			err = cc.Handshake(me)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("G14: a counterpart that never answers authenticate established")
		}
		if el := time.Since(start); el > 3*time.Second {
			t.Errorf("G14: the dial failed after %v, past its 400 ms bound", el)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("G14: the dial did not end within 5 s of a 400 ms bound")
	}
}
