package peer

// round_e_test.go — core PROPOSAL-POST-0.8.4-E DRAFT 2 (Amendment 2), the behaviour rows a
// generated peer owes besides the type descriptors (type_registry_test.go):
//
//	E3 (§6.3) the live tree is type-blind: a `system/deletion-marker` put at a path is an
//	   ordinary binding, and a listing shows it. → TestE3ListingShowsAMarkerBinding
//	E7 (§3.3) a resource-requiring operation answers a single target ending in `/` with
//	   400 malformed_resource; tree:get is not resource-requiring and still lists.
//	   → TestE7PutTrailingSlashIsMalformed (register/unregister: TestKC19RegisterCardinality)
//
// Plant: restore the listing filter → TestE3 goes red; drop the trailing-/ arm in put →
// TestE7 goes red.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func e3List(f kFix, rel string) outcome {
	exec := MakeExecute("e3", "/"+f.p.localPeer+"/system/tree", "get", EmptyParams(),
		withAuthor(f.x.IdentityHash()), withCapability(f.tok.Hash), withResource(ResourceTarget(rel)))
	return r4Run(f.p, exec, f.inc, f.x)
}

func listedSegments(t *testing.T, o outcome) map[string]bool {
	t.Helper()
	if o.status != 200 {
		t.Fatalf("listing: %d %q", o.status, ocCode(o))
	}
	seen := map[string]bool{}
	entries, _ := o.result.Field("entries")
	for _, kv := range entries.Map {
		if kv.Key.Kind == cbor.KindText {
			seen[kv.Key.Text] = true
		}
	}
	return seen
}

func TestE3ListingShowsAMarkerBinding(t *testing.T) {
	f := newKFix(t, 0xF0)
	marker := mustEntity("system/deletion-marker", cbor.NewMap())
	r4Expect(t, r11Put(f.p, f.x, f.tok.Hash, "app/e3/gone", marker, f.inc), 200, "", "put a deletion marker")
	r4Expect(t, r11Put(f.p, f.x, f.tok.Hash, "app/e3/here", mustEntity("app/note", cbor.NewMap()), f.inc), 200, "", "put a control")
	seen := listedSegments(t, e3List(f, "app/e3/"))
	if !seen["gone"] {
		t.Errorf("E3: the listing omits the marker-bound path (listed %v)", seen)
	}
	if !seen["here"] {
		t.Errorf("control: the listing omits an ordinary binding (listed %v)", seen)
	}
}

func TestE7PutTrailingSlashIsMalformed(t *testing.T) {
	f := newKFix(t, 0xF2)
	e := mustEntity("app/note", cbor.NewMap())
	r4Expect(t, r11Put(f.p, f.x, f.tok.Hash, "app/e7/", e, f.inc), 400, "malformed_resource", "put at a trailing /")
	if _, ok := f.p.store.GetAt("/" + f.p.localPeer + "/app/e7"); ok {
		t.Error("E7: a refused put bound something")
	}
	r4Expect(t, r11Put(f.p, f.x, f.tok.Hash, "app/e7", e, f.inc), 200, "", "control: the concrete path")
	if o := e3List(f, "app/"); o.status != 200 {
		t.Errorf("E7: tree:get at a trailing / is a listing, answered %d %q", o.status, ocCode(o))
	}
}
