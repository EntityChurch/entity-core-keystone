package peer

// Tranche A of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 — the 28 L2 `check_path_permission`
// cells (`python3 tools/scope-cell-table.py | grep '^| \`L2'`), driven IN-PROCESS at
// this peer's check_path_permission (`checkPathPermission`, capability.go). Not a spec
// rule and not a wire run: no oracle vector reaches any L2 cell at the pinned set, so
// this table is the only measurement of them, and it is reported as exactly that.
//
// SHAPE (recipe). One grant; the two dimensions not under test carry `["*"]` and admit
// the probe; the dimension under test carries the operand as its include (IN), or
// `include:["*"]` plus the operand as its exclude (GX). Each cell has a DENY arm (a
// probe the operand must not admit, or must exclude) and a POSITIVE CONTROL (a probe it
// must admit, or that the exclude must leave admitted).
//
// EVERY EXPECTED ANSWER BELOW WAS DERIVED FROM THE TEXT BEFORE THE TABLE RAN —
// §6.3 check_path_permission → §5.2 matches_scope / scope_value_matches → §5.4
// canonicalize + matches_pattern (handlers, resources: path-scope) or the §5.2 id-scope
// grammar (operations: literal, bare `*`, trailing `/*` segment-prefix, NO §5.4
// transforms). The frame is local_peer_id L; F is a second canonical peer-id.
//
// ONE-ARM CELLS — an arm that cannot exist is not invented and the cell counts as one:
//   *-IN-NEVER_MATCH   the include canonicalizes to NEVER_MATCH; matches_pattern is false
//                      on either operand, so it admits nothing — no positive arm.
//   *-GX-NEVER_MATCH   an unmatchable path-scope exclude excludes EVERYTHING (§5.2
//                      matches_scope, 0.8.2.21) — no positive arm.
//   OPE-IN-bareS       id-scope bare `*` matches any value — no deny arm.
//   OPE-GX-bareS       include `*` minus exclude `*` leaves nothing, and id-scope has
//                      nothing wider than `*` — no positive arm.
// HAN-GX-bareS / RES-GX-bareS are TWO arms, but the positive arm WIDENS the include to
// `/*/*`: under the recipe's `include:["*"]` both sides canonicalize to /L/* and no
// positive arm exists. Bare `*` canonicalizes to /L/* (local only, §5.4), so a foreign
// subject is admitted by `/*/*` and NOT carved out by the `*` exclude — which is the
// discriminating fact the cell is about. The widening is stated on the arm.
//
// PLANTS (each must redden named rows):
//   A1 drop the exclude test on one dimension  → every GX deny on that dimension
//      (run per dimension: A1h handlers, A1o operations, A1r resources)
//   A2 canonicalize `operations` as a path     → OPE-IN-path-formstring (deny) and
//                                                OPE-GX-path-formstring (positive)
//   A3 matches_pattern treats NEVER_MATCH as * → HAN-IN-NEVER_MATCH, RES-IN-NEVER_MATCH

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

const (
	taAllow = true
	taDeny  = false
)

// taArm is one probe. `value` replaces the probe on the dimension under test; the other
// two keep the defaults (handler `system/tree`, operation `get`, path /L/app/notes/a).
// `widenIncl`, when set, replaces `include:["*"]` for this arm only (stated, see above).
type taArm struct {
	want      bool
	value     string
	widenIncl []string
	why       string
}

type taCell struct {
	id      string
	dim     string // handlers | operations | resources
	gx      bool   // grant-exclude polarity
	operand string // the pattern under test
	oneArm  string // non-empty: the cell has one arm, and this says why
	arms    []taArm
}

func taCells(L, F string) []taCell {
	abs := func(p string) string { return "/" + L + "/" + p }
	foreign := func(p string) string { return "/" + F + "/" + p }
	return []taCell{
		// ── handlers (path-scope; the value is handler_pattern, canonicalized to /L/…) ──
		{id: "L2-HAN-IN-concrete", dim: "handlers", operand: "system/tree", arms: []taArm{
			{taDeny, "system/capability", nil, "/L/system/capability ≠ /L/system/tree"},
			{taAllow, "system/tree", nil, "exact match after canonicalization"},
		}},
		{id: "L2-HAN-IN-trailingS", dim: "handlers", operand: "system/*", arms: []taArm{
			{taDeny, "app/notes", nil, "/L/app/notes lacks prefix /L/system/"},
			{taAllow, "system/tree", nil, "/L/system/tree has prefix /L/system/"},
		}},
		{id: "L2-HAN-IN-Sinterior", dim: "handlers", operand: "/*/system/tree", arms: []taArm{
			{taDeny, "system/capability", nil, "rest system/capability ≠ system/tree"},
			{taAllow, "system/tree", nil, "peer segment stripped; rest system/tree == system/tree"},
		}},
		{id: "L2-HAN-IN-bareS", dim: "handlers", operand: "*", arms: []taArm{
			{taDeny, foreign("system/tree"), nil, "bare * is /L/* (§5.4), not universal; /F/… is outside it"},
			{taAllow, "system/tree", nil, "/L/system/tree under /L/*"},
		}},
		{id: "L2-HAN-IN-NEVER_MATCH", dim: "handlers", operand: "*/system/tree",
			oneArm: "include canonicalizes to NEVER_MATCH and admits nothing", arms: []taArm{
				{taDeny, "system/tree", nil, "matches_pattern false on a NEVER_MATCH operand"},
			}},
		{id: "L2-HAN-GX-concrete", dim: "handlers", gx: true, operand: "system/tree", arms: []taArm{
			{taDeny, "system/tree", nil, "excluded exactly"},
			{taAllow, "system/capability", nil, "not the excluded handler"},
		}},
		{id: "L2-HAN-GX-trailingS", dim: "handlers", gx: true, operand: "system/*", arms: []taArm{
			{taDeny, "system/tree", nil, "under the excluded subtree"},
			{taAllow, "app/notes", nil, "outside /L/system/"},
		}},
		{id: "L2-HAN-GX-Sinterior", dim: "handlers", gx: true, operand: "/*/system/tree", arms: []taArm{
			{taDeny, "system/tree", nil, "any peer's system/tree is excluded"},
			{taAllow, "system/capability", nil, "rest ≠ system/tree"},
		}},
		{id: "L2-HAN-GX-bareS", dim: "handlers", gx: true, operand: "*", arms: []taArm{
			{taDeny, "system/tree", nil, "exclude /L/* covers every local handler"},
			{taAllow, foreign("system/tree"), []string{"/*/*"}, "include WIDENED to /*/*: /F/… is admitted and /L/* does not exclude it"},
		}},
		{id: "L2-HAN-GX-NEVER_MATCH", dim: "handlers", gx: true, operand: "*/system/tree",
			oneArm: "an unmatchable exclude excludes everything", arms: []taArm{
				{taDeny, "system/capability", nil, "even a handler the exclude's spelling does not name"},
			}},

		// ── operations (id-scope: literal; bare * and trailing /* only; no §5.4) ──
		{id: "L2-OPE-IN-literal", dim: "operations", operand: "get", arms: []taArm{
			{taDeny, "put", nil, "put ≠ get"},
			{taAllow, "get", nil, "get == get"},
		}},
		{id: "L2-OPE-IN-trailingS", dim: "operations", operand: "compute/*", arms: []taArm{
			{taDeny, "compute", nil, "compute lacks the literal prefix compute/"},
			{taAllow, "compute/apply", nil, "literal segment-prefix compute/"},
		}},
		{id: "L2-OPE-IN-bareS", dim: "operations", operand: "*",
			oneArm: "id-scope bare * matches every value; no deny arm exists", arms: []taArm{
				{taAllow, "get", nil, "bare * matches any value"},
			}},
		{id: "L2-OPE-IN-path-formstring", dim: "operations", operand: "/*/get", arms: []taArm{
			{taDeny, "get", nil, "F40: /*/get is a literal; it does not match the identifier get"},
			{taAllow, "/*/get", nil, "the literal string equals itself"},
		}},
		{id: "L2-OPE-GX-literal", dim: "operations", gx: true, operand: "put", arms: []taArm{
			{taDeny, "put", nil, "excluded literally"},
			{taAllow, "get", nil, "get ≠ put"},
		}},
		{id: "L2-OPE-GX-trailingS", dim: "operations", gx: true, operand: "compute/*", arms: []taArm{
			{taDeny, "compute/apply", nil, "under the excluded literal prefix"},
			{taAllow, "compute", nil, "compute lacks the prefix compute/, so is not excluded"},
		}},
		{id: "L2-OPE-GX-bareS", dim: "operations", gx: true, operand: "*",
			oneArm: "include * minus exclude * is empty; nothing wider than * exists", arms: []taArm{
				{taDeny, "get", nil, "bare * excludes every value"},
			}},
		{id: "L2-OPE-GX-path-formstring", dim: "operations", gx: true, operand: "/*/get", arms: []taArm{
			{taDeny, "/*/get", nil, "the literal excludes only itself"},
			{taAllow, "get", nil, "F40: the literal /*/get does NOT exclude get (canonicalizing inverts this)"},
		}},

		// ── resources (path-scope; the subject path is canonicalized) ──
		{id: "L2-RES-IN-concrete", dim: "resources", operand: "app/notes/a", arms: []taArm{
			{taDeny, abs("app/notes/b"), nil, "≠ /L/app/notes/a"},
			{taAllow, abs("app/notes/a"), nil, "exact match"},
		}},
		{id: "L2-RES-IN-trailingS", dim: "resources", operand: "app/notes/*", arms: []taArm{
			{taDeny, abs("app/other/a"), nil, "lacks prefix /L/app/notes/"},
			{taAllow, abs("app/notes/a"), nil, "has prefix /L/app/notes/"},
		}},
		{id: "L2-RES-IN-Sinterior", dim: "resources", operand: "/*/app/notes/a", arms: []taArm{
			{taDeny, abs("app/notes/b"), nil, "rest app/notes/b ≠ app/notes/a"},
			{taAllow, foreign("app/notes/a"), nil, "any peer: rest app/notes/a matches"},
		}},
		{id: "L2-RES-IN-bareS", dim: "resources", operand: "*", arms: []taArm{
			{taDeny, foreign("app/notes/a"), nil, "bare * is /L/* (§5.4); /F/… is outside it"},
			{taAllow, abs("app/notes/a"), nil, "under /L/*"},
		}},
		{id: "L2-RES-IN-NEVER_MATCH", dim: "resources", operand: "*/app/notes/a",
			oneArm: "include canonicalizes to NEVER_MATCH and admits nothing", arms: []taArm{
				{taDeny, abs("app/notes/a"), nil, "matches_pattern false on a NEVER_MATCH operand"},
			}},
		{id: "L2-RES-GX-concrete", dim: "resources", gx: true, operand: "app/notes/a", arms: []taArm{
			{taDeny, abs("app/notes/a"), nil, "excluded exactly"},
			{taAllow, abs("app/notes/b"), nil, "a sibling is not excluded"},
		}},
		{id: "L2-RES-GX-trailingS", dim: "resources", gx: true, operand: "app/notes/*", arms: []taArm{
			{taDeny, abs("app/notes/a"), nil, "under the excluded subtree"},
			{taAllow, abs("app/other/a"), nil, "outside /L/app/notes/"},
		}},
		{id: "L2-RES-GX-Sinterior", dim: "resources", gx: true, operand: "/*/app/notes/a", arms: []taArm{
			{taDeny, abs("app/notes/a"), nil, "any peer's app/notes/a is excluded"},
			{taAllow, abs("app/notes/b"), nil, "rest ≠ app/notes/a"},
		}},
		{id: "L2-RES-GX-bareS", dim: "resources", gx: true, operand: "*", arms: []taArm{
			{taDeny, abs("app/notes/a"), nil, "exclude /L/* covers every local path"},
			{taAllow, foreign("app/notes/a"), []string{"/*/*"}, "include WIDENED to /*/*: /F/… is admitted and /L/* does not exclude it"},
		}},
		{id: "L2-RES-GX-NEVER_MATCH", dim: "resources", gx: true, operand: "*/app/notes/a",
			oneArm: "an unmatchable exclude excludes everything", arms: []taArm{
				{taDeny, abs("app/other/a"), nil, "even a path the exclude's spelling does not name"},
			}},
	}
}

// taToken is a one-grant capability: `["*"]` on the two dimensions not under test, and
// incl/excl on `dim`. No `peers` — check_path_permission does not read it (§6.3).
func taToken(dim string, incl, excl []string) Entity {
	sc := func(d string) cbor.Value {
		if d == dim {
			return scopeCbor(incl, excl)
		}
		return scopeCbor([]string{"*"}, nil)
	}
	grant := cbor.NewMap(
		cbor.Entry("handlers", sc("handlers")),
		cbor.Entry("resources", sc("resources")),
		cbor.Entry("operations", sc("operations")),
	)
	return mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(grant))))
}

func TestTrancheAL2CheckPathPermission(t *testing.T) {
	l, err := MakeIdentity(fixedSeed(0xA0))
	if err != nil {
		t.Fatal(err)
	}
	f, err := MakeIdentity(fixedSeed(0xA1))
	if err != nil {
		t.Fatal(err)
	}
	L, F := l.PeerID(), f.PeerID()
	cells := taCells(L, F)

	// The table IS the 28 cells — no more, no fewer, no duplicate.
	seen := map[string]bool{}
	arms := 0
	for _, c := range cells {
		if seen[c.id] {
			t.Fatalf("duplicate cell %s", c.id)
		}
		seen[c.id] = true
		if (c.oneArm != "") != (len(c.arms) == 1) {
			t.Fatalf("%s: one-arm reason and arm count disagree", c.id)
		}
		arms += len(c.arms)
	}
	if len(cells) != 28 {
		t.Fatalf("table has %d cells, want the 28 L2 cells", len(cells))
	}
	if arms != 50 {
		t.Fatalf("table has %d arms, want 50 (22 two-arm cells + 6 one-arm cells)", arms)
	}

	for _, c := range cells {
		for _, a := range c.arms {
			incl, excl := []string{c.operand}, []string(nil)
			if c.gx {
				incl, excl = []string{"*"}, []string{c.operand}
			}
			if a.widenIncl != nil {
				incl = a.widenIncl
			}
			handler, op, path := "system/tree", "get", "/"+L+"/app/notes/a"
			switch c.dim {
			case "handlers":
				handler = a.value
			case "operations":
				op = a.value
			case "resources":
				path = a.value
			}
			tok := taToken(c.dim, incl, excl)
			got := checkPathPermission(L, op, path, tok, handler)
			arm := "deny"
			if a.want {
				arm = "positive"
			}
			if got != a.want {
				t.Errorf("%s [%s] operand %q value %q: got ALLOW=%v, want ALLOW=%v (%s)",
					c.id, arm, c.operand, a.value, got, a.want, a.why)
			}
		}
	}
}
