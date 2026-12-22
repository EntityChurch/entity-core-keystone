#!/usr/bin/env python3
"""Enumerate the §5 capability scope algebra as a decision table, and report coverage.

WHY THIS EXISTS
---------------
Twenty-one point revisions of `0.8.2.x` in twelve days moved almost nothing except ten
functions (`ENTITY-CORE-PROTOCOL.md` §5.2/§5.4/§5.6/§6.8).  Every finding in that arc has
one of three shapes: *this cell says A here and B there*, *this cell is unreachable*, or
*the sweep covered 3 of 7 sites*.  Those are not N defects.  They are one defect --
**the cells are nowhere enumerated** -- reported N times.

This script derives the cells from the algorithm's own structure, so the count is a
computation rather than an assertion, and so a fold can be checked against a table
instead of against another reading of the prose.

METHOD, AND ITS LIMIT
---------------------
The axes are read off the normative pseudocode, not invented:

  * LAYER      -- the four call sites that answer an authorization question.
  * DIMENSION  -- the four grant dimensions.  Their scope TYPE is not a free axis: it is
                  fixed by the dimension (`grant-entry`, §3.6 lines 1010-1013).
  * POLARITY   -- which arm of the scope decides.  `resources` at dispatch has two arms
                  the other dimensions do not (a pattern arm and a caller-exclude arm)
                  because it is the only dimension whose subject is a SET.
  * OPERAND    -- the pattern forms the matcher distinguishes.

Reachability is computed from the pseudocode's control flow.  A cell that no input can
reach is reported as DEAD rather than as uncovered -- the distinction matters, because a
dead cell needs deleting and an uncovered one needs a vector.

**The coverage column is a source read and is `unknown` until a harness executes it.**
It maps oracle check NAMES onto cells.  A name is evidence about intent, not about what
the check drives; this repo has published a wrong cohort claim from exactly that
inference before.  Cells marked `?` are the honest state, not an accusation.

Usage:
    python3 tools/scope-cell-table.py            # markdown table to stdout
    python3 tools/scope-cell-table.py --summary  # counts only
    python3 tools/scope-cell-table.py --gaps     # unruled / dead / uncovered only
    python3 tools/scope-cell-table.py --notes    # each cell's ruling note (the table omits them)
"""

from __future__ import annotations

import sys
from dataclasses import dataclass, field

# --------------------------------------------------------------------------------------
# AXIS 1 -- the layers.  Each is a call site in ENTITY-CORE-PROTOCOL.md that returns
# ALLOW/DENY or true/false over a grant scope.  `dims` is what that layer actually
# consults, read off the pseudocode's own loop body.
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Layer:
    key: str
    fn: str
    section: str
    dims: tuple[str, ...]
    subject: str  # what is compared against the scope
    frame: str  # whose peer_id canonicalization is relative to: handlers, operations, peers
    res_frame: str  # the same, for the resources dimension (0.8.3.32: it differs)


LAYERS = (
    Layer(
        "L1",
        "check_permission / check_grant_covers",
        "§5.2",
        ("handlers", "operations", "peers", "resources"),
        "value (resources: a target SET)",
        "local",
        "targets + caller excludes local; grant patterns in the presented cap's granter frame (§5.5a surface 1, `pattern_frame`)",
    ),
    Layer(
        "L2",
        "check_path_permission",
        "§6.8 / §6.3",
        # `peers` since 0.8.4.10 (core -G G1): matched against the LOCAL peer, in the same grant.
        # BEFORE (until 2026-12-08): three dimensions, no `peers` -- the function read none.
        ("handlers", "operations", "peers", "resources"),
        "value",
        "local",
        "path local; grant patterns in `frame_of(authority)` (a K-of-N root: local)",
    ),
    Layer(
        "L3",
        "scope_subset (chain attenuation)",
        "§5.5a",
        ("handlers", "operations", "peers", "resources"),
        "pattern",
        "local",
        "each side in its own granter frame, before the subset (§5.5a surface 2, `absolute`)",
    ),
    Layer(
        "L4",
        "scope_subset (§6.2 mint)",
        "§6.2",
        ("handlers", "operations", "peers", "resources"),
        "pattern",
        "local",
        "minted side local; presented cap in its granter frame (§5.5a surface 4, X-12)",
    ),
)

# --------------------------------------------------------------------------------------
# AXIS 2 -- the dimensions.  Scope type is DETERMINED, not free.  This is the single
# biggest correction to the naive product: it halves the space.
# --------------------------------------------------------------------------------------

DIM_TYPE = {
    "handlers": "path",
    "resources": "path",
    "operations": "id",
    "peers": "id",
}

# --------------------------------------------------------------------------------------
# AXIS 3 -- polarity.  `resources` at L1 is the only (layer, dimension) pair with more
# than the two ordinary arms, because it is the only one whose subject is a set carrying
# its own exclusions.  That asymmetry is the generator of most of this arc's findings.
# --------------------------------------------------------------------------------------


def polarities(layer: Layer, dim: str) -> tuple[str, ...]:
    if layer.key in ("L3", "L4"):
        return ("include-coverage", "exclude-inheritance")
    if layer.key == "L1" and dim == "resources":
        return (
            "include",
            "grant-exclude/concrete",
            "grant-exclude/pattern",
            "caller-exclude",
        )
    return ("include", "grant-exclude")


# --------------------------------------------------------------------------------------
# AXIS 4 -- operand forms the matcher distinguishes.  Derived from `matches_pattern`
# (§5.4) and the id-scope grammar (§5.2).  `/*/interior` and NEVER_MATCH exist only on
# the path side: id-scope is forbidden the path transforms, and never canonicalizes, so
# it has no way to produce the sentinel.
# --------------------------------------------------------------------------------------

OPERANDS = {
    "path": ("concrete", "trailing/*", "/*/interior", "bare *", "NEVER_MATCH"),
    # "path-form string" is the F40 trap: a pattern carrying path syntax, which id-scope
    # MUST match literally.  It is a distinct cell precisely because the wrong answer
    # looks correct on every other operand.
    "id": ("literal", "trailing/*", "bare *", "path-form string"),
}


@dataclass
class Cell:
    layer: Layer
    dim: str
    polarity: str
    operand: str
    reachable: bool = True
    dead_reason: str = ""
    ruled: str = "yes"
    note: str = ""
    collapsed: str = ""  # non-empty: the cell selects no matcher arm; names the one outcome
    vectors: list[str] = field(default_factory=list)
    # Checks that drive the cell only OUTSIDE `--profile core` (GUIDE-CONFORMANCE §3.6a item 2a):
    # shown, never counted as coverage, because a core figure does not contain them.
    oop_vectors: list[str] = field(default_factory=list)

    @property
    def stype(self) -> str:
        return DIM_TYPE[self.dim]

    @property
    def cid(self) -> str:
        op = self.operand.replace("/", "").replace(" ", "").replace("*", "S")
        pol = {
            "include": "IN",
            "grant-exclude": "GX",
            "grant-exclude/concrete": "GXC",
            "grant-exclude/pattern": "GXP",
            "caller-exclude": "CX",
            "include-coverage": "INC",
            "exclude-inheritance": "XIN",
        }[self.polarity]
        return f"{self.layer.key}-{self.dim[:3].upper()}-{pol}-{op}"


# --------------------------------------------------------------------------------------
# REACHABILITY + RULING.  Every rule below is a statement about the pseudocode's control
# flow or about a normative sentence, with the site named.  Nothing here is taste.
# --------------------------------------------------------------------------------------


def classify(c: Cell) -> None:
    L, dim, pol, op = c.layer.key, c.dim, c.polarity, c.operand

    if op == "NEVER_MATCH" and pol in ("include", "include-coverage"):
        # canonicalize() yields NEVER_MATCH only from malformed input; as an INCLUDE it
        # covers nothing, so the grant grants nothing.  Safe, and it is a real cell --
        # but it can never ALLOW, so it needs no vector beyond the fail-closed control.
        c.note = "fail-closed by construction (matches_pattern rejects either operand)"
        c.ruled = "yes"
        return

    # ---- peers: one live call site ----------------------------------------------
    if dim == "peers" and L == "L1":
        c.note = (
            "target_peer = extract_peer(uri); §1.4 refuses foreign inbound at §6.5 "
            "step 3, so this is live only on the internal-dispatch / outbound class"
        )

    # ---- the id-scope trap -------------------------------------------------------
    if c.stype == "id" and op == "path-form string":
        c.note = (
            "F40: MUST match literally. Canonicalizing over-grants on include and "
            "INVERTS intent on exclude (§5.2 line 1085)"
        )

    # ---- resources-at-dispatch: the set-shaped dimension -------------------------
    if L == "L1" and dim == "resources":
        if pol == "grant-exclude/pattern" and op == "NEVER_MATCH":
            c.note = (
                "CLOSED at 0.8.2.22: check_resource_scope's pattern arm tests "
                "`cge == NEVER_MATCH` first, before the patterns_overlap `continue` "
                "(§5.2). BEFORE (until 2026-11-27, arch C-26a (b)): marked DEFECT, citing "
                "the 0.8.2.21 fail-open the next revision closed"
            )
        if pol == "caller-exclude":
            c.note = (
                "effective_targets (§5.2, 0.8.2.20/.21) — the subject BOTH layers must "
                "derive from. F68/F71: the ruled COUNT does not close it; the selection does"
            )

    # ---- delegation / mint -------------------------------------------------------
    if L in ("L3", "L4"):
        if pol == "exclude-inheritance":
            c.note = (
                "child must carry every parent exclude; pattern_covers has no "
                "NEVER_MATCH arm, so a sentinel parent exclude fails closed"
            )
        if c.stype == "id":
            c.ruled = "yes, UNGATED"
            c.note = (
                (c.note + " · " if c.note else "")
                + "F50 ruled the id/path split reaches scope_subset; scope_subset takes "
                "no scope-type argument in 0 of 20 peers where it is nameable"
            )

    if L == "L3":
        c.note = (
            (c.note + " · " if c.note else "")
            + "per-link GRANTER frame on resources (§5.5a); a K-of-N root has no granter and takes local"
        )

    # ---- peers under 0.8.3.21: a value is `*` or a peer-id, or the scope is unreadable --
    # §3.6 rule 1 refuses anything else at mint; §5.2 `peers_scope_readable` makes a
    # received grant holding one satisfy no dispatch, in EITHER polarity.  A peer-id in a
    # form §1.5 does not admit is a third member of the same unreadable class, which is why
    # no form-of-value axis is added: under .21 form is a readability question, and these
    # two operands already ask it.  Outside `peers` the form question does not arise as an
    # operand: a non-canonical first path segment fails `validate_absolute_path` (§5.4),
    # which is the NEVER_MATCH operand, and `operations` carries no peer-ids.
    if dim == "peers" and op in ("trailing/*", "path-form string"):
        # 0.8.3.24: these values make the GRANT unreadable, and `grant_readable` runs before
        # any dimension is matched -- at L1 (§5.2 check_permission / check_grant_covers) and,
        # through `grant_subset` (§5.6, both operands), at L3 and L4. So the cell selects no
        # matcher arm at all: every one answers "covers nothing, covered by nothing". It is a
        # REDUCTION, not a dead cell (the input is reachable) and not a live one (it has one
        # outcome, shared by all twelve). go's 2026-10-05 -c §3 named L1/L4; L3 is the same
        # call. The notes below are kept for the history of each cell.
        c.collapsed = "grant_readable = false (0.8.3.24): covers nothing, covered by nothing"
        if L == "L1":
            c.note = (c.note + " · " if c.note else "") + (
                "0.8.3.21: unreadable (§5.2 peers_scope_readable) -- the grant satisfies NO "
                "dispatch, include AND exclude; expected DENY for every target. The exclude "
                "row REVERSES: it used to exclude nobody and grant the rest"
            )
        elif L == "L4":
            c.note = (c.note + " · " if c.note else "") + (
                "0.8.3.21: refused at mint, 400 invalid_request (§3.6 rule 1)"
            )
        elif L == "L3":
            c.note = (c.note + " · " if c.note else "") + (
                "0.8.3.21: fail-closed by construction -- no peer-id contains '/', so this "
                "parent value covers no readable child value, and an inherited unreadable "
                "exclude makes the child unreadable at L1"
            )


# --------------------------------------------------------------------------------------
# COVERAGE -- a source read of the 778-check executed set, by NAME.  Conservative: a
# check is credited to a cell only where its name names the dimension or the mechanism
# unambiguously.  Everything else stays `?`.
# --------------------------------------------------------------------------------------

VECTOR_MAP = {
    "L1-HAN-IN": ["handler_scope_denied", "handler_scope_denied_core_1"],
    "L1-OPE-IN": ["operation_scope_denied"],
    "L1-RES-IN": ["resource_scope_denied"],
    "L1-OPE-GX": ["f40_id_scope_exclude_literal"],
    "L1-OPE-IN-pathformstring": [
        "f40_id_scope_include_no_overgrant",
        "f40_id_scope_include_control",
    ],
    # `chain_*_exclude_*` drive the DELEGATION link, not the caller's own exclude set.
    # An earlier cut of this table filed them under L1 caller-exclude, which reported a
    # false ZERO on exclude-inheritance and a false cover on the F68 arm -- wrong in both
    # directions from one mis-assignment. The caller-exclude arm (F68/F71) genuinely has
    # no vector in the pinned set; `tools/f68-probe` is the only instrument that drives it.
    "L3-RES-XIN": ["chain_parent_exclude_drop_denied"],
    "L3-OPE-XIN": ["chain_operation_exclude_denied"],
    "L3-RES-INC": [
        "authz_attenuation_foreign_granter_1",
        "authz_attenuation_foreign_granter_deep",
        "authz_attenuation_foreign_granter_wildcard_leaf",
    ],
    # Amendment DRAFT 3's D-10 row (pinned 2026-10-18): a get with no `resource` under a child
    # narrowed to `/<responder>/amend-probe/only/*` — the trailing-`*` operand, denied at the
    # handler's row-1 check on the root. The CONCRETE operand (`L2-RES-IN-concrete`, the cell
    # arch's disclosure names) has no oracle vector; `tools/amend-probe/`'s narrowed child is
    # concrete and drives it (`s_narrow_resource_absent`, `d10_narrow_targets_root`).
    "L2-RES-IN-trailingS": ["session_amend_d10_absent_resource_checked_on_its_prefix"],
    # core -G G1 (0.8.4.10): G-1 drives the literal include (B scoped to another peer omits the
    # entry) and its `*` control drives the bare-`*` include. Arch's -G disclosure names these two
    # as driven and L2-PEE-GX-literal / L2-PEE-GX-bareS as having no vector (arch -08-i §3).
    "L2-PEE-IN-literal": ["path_check_peers_listing_omits_entry_scoped_away"],
    "L2-PEE-IN-bareS": ["path_check_peers_listing_omits_entry_scoped_away"],
    "L4-RES-INC": ["authz_scope_exceeds_1", "request_rejects_scope_widening"],
    "L4-ANY": ["request_token_attenuated", "authz_delegate_grant_1"],
}

# Driven, but only by a check outside `--profile core` (A-19e-10(1)). Arch C-26a (a), 2026-11-26.
OOP_VECTOR_MAP = {
    # subscriptions (EXTENSION-SUBSCRIPTION's category): a `/*/` exclude against a concrete target.
    "L2-RES-GX-Sinterior": ["subscriptions.peer_wildcard_exclude_subscribe"],
    # exclude_matrix: CORE-EXCLUDE-UNMATCHABLE-1 (§5.4), a core rule in a non-core category. A
    # tree:get with a CONCRETE resource target under a grant exclude `*/secret`: dispatch's concrete
    # arm refuses first (read in the check's setup at go 14ac2151), so it is GXC, not L2 or GXP.
    "L1-RES-GXC-NEVER_MATCH": ["exclude_matrix.unmatchable_exclude_deny_all"],
}

# The 0.8.3.36 (-M) defect is in the PAIR -- a `/*/` operand on BOTH sides of patterns_overlap --
# and this table has one operand axis, the grant pattern's. A cell cannot name the target's form,
# so these eight cells can read `yes` and still hide -M. A target-form axis is owed, not built.
M_PAIR_CELLS = ("L1-RES-GXP-", "L2-RES-GX-")


def attach_vectors(cells: list[Cell]) -> None:
    for c in cells:
        base = "-".join(c.cid.split("-")[:3])
        opkey = f"{base}-{c.operand.replace('/', '').replace(' ', '').replace('*', 'S')}"
        for key in (opkey, base):
            if key in VECTOR_MAP:
                c.vectors = VECTOR_MAP[key]
                break
        c.oop_vectors = OOP_VECTOR_MAP.get(opkey, [])
        if c.cid.startswith(M_PAIR_CELLS) and c.operand in ("concrete", "trailing/*", "/*/interior", "bare *"):
            c.note = (c.note + " · " if c.note else "") + (
                "0.8.3.36 (-M): the defect is in the target x exclude PAIR; this table has no "
                "target-form axis, so this cell cannot show it (arch C-26a (a))"
            )


def build() -> list[Cell]:
    out: list[Cell] = []
    for layer in LAYERS:
        for dim in layer.dims:
            for pol in polarities(layer, dim):
                for op in OPERANDS[DIM_TYPE[dim]]:
                    c = Cell(layer, dim, pol, op)
                    classify(c)
                    out.append(c)
    attach_vectors(out)
    return out


def reduction() -> list[tuple[str, int, str]]:
    """What the naive product would have been, and what removes each factor.

    Reported rather than assumed: the whole argument of this table is that the space is
    smaller than it looks, and a reduction nobody can see is a reduction nobody can
    check.  Each row is asserted non-zero -- a reduction that removes nothing is a rule
    the code no longer implements, and it must not sit here reading as load-bearing.
    """
    n_layers, n_dims = len(LAYERS), len(DIM_TYPE)
    max_pol = max(len(polarities(l, d)) for l in LAYERS for d in l.dims)
    max_op = max(len(v) for v in OPERANDS.values())

    # Staged, each stage derived from the one above, so the arithmetic closes by
    # construction rather than by three independent estimates agreeing.
    s0 = n_layers * n_dims * 2 * max_pol * max_op  # scope type as a free axis
    s1 = n_layers * n_dims * max_pol * max_op  # type fixed by dimension
    id_dims = [d for d in DIM_TYPE if DIM_TYPE[d] == "id"]
    s2 = s1 - n_layers * len(id_dims) * max_pol * (max_op - len(OPERANDS["id"]))
    # BEFORE (until 2026-12-08): `s3 = s2 - max_pol * len(OPERANDS["id"])`, "L2 drops `peers`".
    # 0.8.4.10 (core -G G1) gave check_path_permission a `peers` dimension, so that reduction
    # removes nothing and is gone; every layer consults all four.
    s3 = s2
    s4 = len(build())  # polarity is per-pair, not max
    s5 = s4 - sum(1 for c in build() if c.collapsed)  # one readability outcome, not N arms

    rows = [
        ("naive product (scope type as a free axis)", s0, "—"),
        ("type is FIXED by the dimension (§3.6 grant-entry)", s1 - s0, "halves it"),
        ("id-scope has no /*/ and no NEVER_MATCH (§5.2)", s2 - s1, "never canonicalizes"),
        ("only (L1,resources) has 4 arms; the rest 2", s4 - s3, "set-shaped subject"),
        (
            "peers `trailing/*`/path-form select grant_readable=false (0.8.3.24)",
            s5 - s4,
            "one outcome, L1-L4",
        ),
    ]
    for label, n, _ in rows[1:]:
        assert n != 0, f"reduction {label!r} removes nothing -- stale rule"
    assert s4 == len(build()), "reduction does not close"
    assert s5 == len([c for c in build() if not c.collapsed]), "readability reduction does not close"
    return rows


def main() -> int:
    cells = build()
    collapsed = [c for c in cells if c.collapsed]
    live = [c for c in cells if c.reachable and not c.collapsed]
    dead = [c for c in cells if not c.reachable]
    covered = [c for c in live if c.vectors]
    defects = [c for c in live if c.ruled == "DEFECT"]
    ungated = [c for c in live if c.ruled.endswith("UNGATED")]

    if "--summary" in sys.argv or "--gaps" in sys.argv:
        for label, n, why in reduction():
            print(f"  {n:>6}  {label}  {'' if why == '—' else '(' + why + ')'}")
        print()
        print(f"enumerated cells          {len(cells)}")
        print(f"  excluded by construction{'':2}{len(dead)}")
        print(f"  collapsed (one outcome) {len(collapsed)}")
        print(f"  live                    {len(live)}")
        print(f"    with a named vector   {len(covered)}")
        print(f"    UNMEASURED            {len(live) - len(covered)}")
        print(f"    known DEFECT          {len(defects)}")
        print(f"    ruled but UNGATED     {len(ungated)}")
        if "--summary" in sys.argv:
            return 0

    if "--notes" in sys.argv:
        for c in cells:
            if c.note:
                print(f"- `{c.cid}` -- {c.note}")
        return 0

    rows = live if "--gaps" not in sys.argv else [c for c in live if not c.vectors]
    print("| cell | layer | fn | dim | type | polarity | operand | frame | ruled | vector |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for c in rows:
        v = ", ".join(f"`{x}`" for x in c.vectors) if c.vectors else "**—**"
        if c.oop_vectors:
            v += " (out of profile: " + ", ".join(f"`{x}`" for x in c.oop_vectors) + ")"
        print(
            f"| `{c.cid}` | {c.layer.key} | `{c.layer.fn.split(' ')[0]}` | {c.dim} | "
            f"{c.stype} | {c.polarity} | `{c.operand}` | {c.layer.res_frame if c.dim == 'resources' else c.layer.frame} | {c.ruled} | {v} |"
        )
    if collapsed and "--gaps" not in sys.argv:
        print(
            f"\n**Collapsed — {len(collapsed)} cells select no matcher arm "
            f"({collapsed[0].collapsed}):**\n"
        )
        print(", ".join(f"`{c.cid}`" for c in collapsed))
    if dead:
        print("\n**Structurally dead — needs deleting, not a vector:**\n")
        for c in dead:
            print(f"- `{c.cid}` — {c.dead_reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
