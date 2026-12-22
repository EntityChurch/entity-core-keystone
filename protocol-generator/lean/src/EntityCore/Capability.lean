/-
  Capability system (L3) — the §5 verification core, written as a PURE TOTAL
  function so it is both the running verdict AND the Track-B proof surface (T4/T5).

  ── The provability cut (the whole point of the Lean peer) ───────────────────
  §5.10 says the Layer-1 cap-chain verdict "MUST be a function of the chain and
  these Layer-1 inputs only." We realize that literally: `verifyChain` is a pure
  total `def` of `(ResolvedChain, localPeer, now)` → determinism is then a free
  corollary (T4). Two deliberate factorings, each surfacing a 1b finding:

    • TIME is a single explicit parameter `now`, sampled once by the shell — not
      `now()` re-sampled per link (OCaml `capability.ml:361`). Forcing this is
      A-LEAN-1: §5.5 samples time per-link (V7:2630) while §5.10 demands a
      cross-peer-deterministic verdict listing TTL as a Layer-1 input.

    • REVOCATION is EXCLUDED from the pure core — a factoring, NOT an opt-out:
      `is_revoked` reads the local mutable entity tree (V7:1969) — not cross-peer
      state — so it cannot live in a function "of the chain and Layer-1 inputs
      only." That is A-LEAN-2; the running `verifyRequest` (shell) composes this
      proven core with `Peer.isRevoked`, which reads a marker at EVERY link on every
      request (revision 12 S-7 deletes `supports_revocation` and its `false` arm,
      and the ancestor short-circuit; this peer keeps no revocation cache).

    • CRYPTO (Ed25519 verify) is opaque FFI, so per-link signature validity is a
      RESOLVED `Bool` input (`ResolvedLink.sigValid`), exactly as `Float.toBits`
      is the float boundary. Likewise the per-link GRANTER peer_id frame (§5.5a,
      a store lookup of the granter identity) is resolved by the shell into
      `ResolvedLink.granterPeer`. The pure core reasons about structural linkage,
      attenuation, temporal validity, and depth — never about the primitive.

  ── Pattern model (a representation choice made for provability) ──────────────
  §5.4 patterns/paths are modeled as SEGMENT LISTS (`List String`), not raw
  strings: the shell splits on '/', and `matchesSeg` is structurally recursive on
  the two lists → total (no string-length termination dance) and tractable for the
  T5a subset-transitivity proof, while staying faithful to the §5.4 grammar
  (a leading `/*/` peer-wildcard = one segment, AT THE PATTERN'S FIRST SEGMENT ONLY;
  trailing `/*` = ≥1 segment; else exact — an interior `*` is LITERAL). This is the
  running matcher too (no prove-vs-run gap).
-/
import EntityCore.Model
import EntityCore.Base58
import EntityCore.PeerId

namespace EntityCore.Capability

open EntityCore (Value)
open EntityCore.Model

/-- The §5.10 Layer-1 verdict. The dispatcher maps `deny`→403, and the
`unresolvableGrantee` §5.5 carve-out→401. -/
inductive ChainVerdict where
  | allow
  | deny
  | unresolvableGrantee
  deriving Repr, DecidableEq, Inhabited

/-- A bare allow/deny (the §5.2 dispatch-authz gate). -/
inductive Verdict where
  | allow
  | deny
  deriving Repr, DecidableEq, Inhabited

structure Scope where
  incl : List String
  excl : List String
  deriving Inhabited

structure Grant where
  handlers : Scope
  resources : Scope
  operations : Scope
  peers : Option Scope
  /-- §5.2 `grant_readable` (`grantReadable`, 0.8.3.24). An unreadable grant satisfies
  NOTHING — `checkPermission`, the PD-2 gate, `checkPathPermission` and `grantSubset`
  all require it first. -/
  wellTyped : Bool := true
  /-- §5.5a `constraints` as ECF-encoded `(key, value)` byte pairs: `some []` when
  absent (`or {}`), `none` when present and NOT a map — which `grantSubset` refuses on
  either side (0.8.3.23 text). -/
  constraints : Option (List (List UInt8 × List UInt8)) := some []
  /-- §5.5a `allowances`, read exactly as `constraints`. -/
  allowances : Option (List (List UInt8 × List UInt8)) := some []
  deriving Inhabited

-- ── parse helpers (pure over `Value`) ────────────────────────────────────────

def textList (v : Value) : List String :=
  match v with
  | .array xs => xs.filterMap (fun x => match x with | .text s => some s | _ => none)
  | _ => []

def parseScope (v : Value) : Scope :=
  { incl := match mapGet v "include" with | some a => textList a | none => []
    excl := match mapGet v "exclude" with | some a => textList a | none => [] }

/-- §1 (`.23`): a PRESENT CBOR `null` on an OPTIONAL field is ABSENT (Q-R, 2026-10-03,
one reading for all five M1 peers). Applied to exactly the optional members of §3.6's
types — a grant's `peers` (and `constraints`/`allowances`, read by `parseAttenMap`) and a
scope's `exclude` — and to NOTHING required: a null `handlers`/`resources`/`operations`
or `include` stays unreadable. Until 2026-10-03 a null `peers` read as a present
non-map dimension: unreadable, refused at mint and satisfying nothing at dispatch. -/
def optField (v : Option Value) : Option Value :=
  match v with
  | some .null => none
  | x => x

/-- A `peers` scope as the verifier must read it (§5.2 `peers_scope_readable`,
0.8.3.21): a non-text entry, or an `include`/`exclude` that is not an array, is KEPT as
`""` — which is not `*` and not a peer-id — so the scope reads UNREADABLE. `parseScope`
drops such an entry, and a dropped EXCLUDE carves out nothing: a received
`{include:["*"], exclude:[7]}` read as no exclude at all and admitted every target
(fail-open; found by the swift porter, the same shape here). -/
def parsePeersScope (v : Value) : Scope :=
  let side (k : String) : List String :=
    -- a PRESENT CBOR null exclude is absent (P-1, post-0.8.3.23: `scope.exclude or []`;
    -- Q-R R1: §1's null-on-an-OPTIONAL-field rule, through `optField`)
    let raw := mapGet v k
    match (if k == "exclude" then optField raw else raw) with
    | none => []
    | some (.array xs) => xs.map (fun x => match x with | .text s => s | _ => "")
    | some _ => [""]
  { incl := side "include", excl := side "exclude" }

/-- One scope is WELL-TYPED: a map whose `include`/`exclude`, where present, is an
array of text. `parseScope` filter-maps a non-text entry away and reads a non-array
side as `[]`, so on its own an `exclude: [7]` or `exclude: "x"` carved out NOTHING
(fail-open) on every dimension, not only `peers`. §5.2/§3.6 state the fail-closed
reading for `peers` alone (`peers_scope_readable`); this peer extends it to all four
dimensions — the cohort decision, reported upstream as a spec gap. -/
def scopeWellTyped (v : Value) : Bool :=
  -- = P-1's `scope_readable` (post-0.8.3.23 proposal, rev 1), minus its `peers` element
  -- test, which `peersScopeReadable` carries: a map · `include` PRESENT and an array ·
  -- `exclude` absent, null, or an array · every element text. Until 2026-10-03 an
  -- ABSENT include read as `[]` (readable, matches nothing) and a null exclude read as
  -- ill-typed — both fail-closed, both now the proposal's reading.
  match v with
  | .map _ =>
    let texts (xs : List Value) : Bool := xs.all (fun x => match x with | .text _ => true | _ => false)
    let inclOk := match mapGet v "include" with
      | some (.array xs) => texts xs
      | _ => false
    let exclOk := match optField (mapGet v "exclude") with
      | none => true
      | some (.array xs) => texts xs
      | some _ => false
    inclOk && exclOk
  | _ => false

/-- P-1's `scope_readable`, the name the proposal uses (`scopeWellTyped` is the same). -/
def scopeReadable (v : Value) : Bool := scopeWellTyped v

/-- The three REQUIRED dimensions of `system/capability/grant-entry` (§3.6, `.23`). -/
def requiredDims : List String := ["handlers", "resources", "operations"]

/-- One dimension of a grant is READABLE (Q-R R1/R2, 2026-10-03). A REQUIRED dimension
must be PRESENT and `scopeReadable` — missing or null is unreadable (it was read as an
empty scope and minted, until 2026-10-03); the OPTIONAL `peers` is readable when ABSENT
(a present null is absent, `optField`) and otherwise must be `scopeReadable`. -/
def dimReadable (g : Value) (d : String) : Bool :=
  if requiredDims.contains d then
    match mapGet g d with
    | none => false
    | some s => scopeWellTyped s
  else
    match optField (mapGet g d) with
    | none => true
    | some s => scopeWellTyped s

/-- The `peers`-VALUE clause of §5.2 `scope_readable(grant.peers, true)` (0.8.3.21,
0.8.3.24): every element, include and exclude, is `"*"` or `is_canonical_peer_id` — which
now includes the digest length (V-1). Absent or null `peers` → readable (it takes the
default). The STRUCTURE of the scope is `dimReadable`'s; this is only the element test,
kept apart so mint can give the structural refusal (`invalid_request`) and the form
refusal (`unsupported_key_type`) their own codes. -/
def peersValuesReadable (g : Value) : Bool :=
  match optField (mapGet g "peers") with
  | none => true
  | some sv =>
    let side (k : String) : List Value :=
      match (if k == "exclude" then optField (mapGet sv k) else mapGet sv k) with
      | some (.array xs) => xs
      | _ => []
    (side "include" ++ side "exclude").all (fun x => match x with
      | .text "*" => true
      | .text t => EntityCore.PeerId.isCanonicalPeerId t
      | _ => false)

/-- §5.2 `grant_readable`'s last clause (0.8.3.24, V-2): `constraints` and `allowances`,
if present and not null, are maps. -/
def attenMapsReadable (g : Value) : Bool :=
  ["constraints", "allowances"].all (fun k =>
    match mapGet g k with
    | none => true
    | some .null => true
    | some (.map _) => true
    | some _ => false)

/-- §5.2 `grant_readable` (0.8.3.24) — THE ONE readability predicate. A PRECONDITION on
the grant, checked before any dimension is matched, by every algorithm that decides
authority from a grant: `checkPermission`, `checkPathPermission` (every listing and
`checkCallerPath`), `grantSubset` (chain walk and request/delegate mint), the PD-2 gate
`checkOutboundSubDispatch`, and the shell's credential relaxation. Each reads it as
`Grant.wellTyped` (set by `parseGrant` from this function and nothing else). The grant is
a map; its three required dimensions are present and `scope_readable`; `peers` is absent,
null, or `scope_readable` with every value `*` or a canonical peer-id; `constraints` and
`allowances` are absent, null or maps.

0.8.3.24 (V-2, V-3, 2026-10-05): the last two clauses JOINED here. Before, this function
asked the structure only: the `peers` values were tested by `peersMatch` at dispatch and
PD-2 but not at the listing site or in `grantSubset` (a child `peers:{include:["garbage"]}`
under a parent `["*"]` attenuated), and a `constraints: 7` grant was refused at mint and in
`grantSubset` but authorized dispatch, listing and PD-2. -/
def grantReadable (v : Value) : Bool :=
  (match v with | .map _ => true | _ => false)
  && ["handlers", "resources", "operations", "peers"].all (dimReadable v)
  && peersValuesReadable v
  && attenMapsReadable v

/-- A `constraints`/`allowances` field as `grant_subset` reads it: absent → `{}`
(`some []`); a PRESENT CBOR `null` → `{}` too (the pseudocode's `x or {}`, and §1's
"SHOULD treat as equivalent to absent" — the cohort reading, shared with go, ocaml and
swift); a CBOR map → its entries as ECF-encoded `(key, value)` bytes, so "same key" and
`bytes_equal` are byte comparisons; anything else → `none` (not a map — refused, never
read as empty). Keys are unique: the decoder refuses a duplicate key. -/
def parseAttenMap (v : Option Value) : Option (List (List UInt8 × List UInt8)) :=
  match v with
  | none => some []
  | some .null => some []
  | some (.map kvs) => some (kvs.map (fun kv =>
      ((EntityCore.Codec.encode kv.1).data.toList, (EntityCore.Codec.encode kv.2).data.toList)))
  | some _ => none

def parseGrant (v : Value) : Grant :=
  let sc (key : String) : Scope :=
    match mapGet v key with | some s => parseScope s | none => { incl := [], excl := [] }
  { handlers := sc "handlers", resources := sc "resources", operations := sc "operations",
    peers := match optField (mapGet v "peers") with | some s => some (parsePeersScope s) | none => none,
    wellTyped := grantReadable v,
    constraints := parseAttenMap (mapGet v "constraints"),
    allowances := parseAttenMap (mapGet v "allowances") }

def grantsOfToken (token : Entity) : List Grant :=
  match field token "grants" with
  | some (.array l) => l.map parseGrant
  | _ => []

-- ── §5.4 pattern matching (segment model) ────────────────────────────────────

/-- Bitcoin Base58 alphabet membership (peer-id segment test, §5.2). -/
def base58Char (c : Char) : Bool := EntityCore.Base58.alphabet.contains c

/-- Split a path into segments. Drops the LEADING empty (from an absolute path's
leading `/`) but KEEPS a trailing empty segment — a trailing `/` is the §3.9
listing marker, and it is exactly what lets a trailing-`*` pattern match a bare
directory path (`/{peer}/` matches `/*/*`) while a non-slashed path does not.
Interior `//` cannot occur in a valid target (pathFlexOk rejects it). -/
def splitSegs (s : String) : List String :=
  match s.splitOn "/" with
  | "" :: rest => rest
  | parts => parts

/-- §1.4 URI normalization: strip the `entity://` scheme to an absolute path. The identity on
every input that does not start with `entity://`. -/
def normalizeUri (uri : String) : String :=
  if uri.startsWith "entity://" then "/" ++ (uri.drop "entity://".length).toString else uri

/-- §1.4's path rules, THE ONE SITE (post-0.8.3.29 DRAFT 2, D-16 / F163): no control
character — U+0000 to U+001F, or U+007F — and no empty segment (consecutive `/`). Every other
UTF-8 character is valid in a segment: C1 (U+0080–U+009F, two bytes in UTF-8) and SPACE are
admitted. Called first by `validateAbsolutePath` (dispatch, storage, entity-data path fields)
and by §6.5 resource admission on each NORMALIZED entry (`Peer.resourceEntryAdmissible`).
`true` = the rules hold. -/
def pathRulesHold (path : String) : Bool :=
  !path.toList.any (fun c => c.toNat ≤ 0x1F || c.toNat == 0x7F)
    && (path.splitOn "//").length == 1

/-- The unmatchable value (0.8.2.20), in this peer's SEGMENT representation:
`splitSegs "/never-match"`. Unreachable as a canonical path by CONSTRUCTION — its
only segment cannot be a peer_id, since `isPeerId` requires >= 46 Base58 characters
and `-` is outside the Base58 alphabet. -/
def neverMatch : List String := ["never-match"]

/-- Canonicalize a path/pattern to absolute SEGMENTS under a frame peer (§5.4):
absolute (`/…`) passes through; a relative path is rooted at `/{frame}/…`. Built
by splitting the absolute STRING (not consing), so a relative `""` or `foo/`
yields the correct trailing-empty segment — exactly the cohort `canonicalize`
(`"" → "/{frame}/"`, `"*" → "/{frame}/*"`).

TOTAL (0.8.2.20): the return domain is "canonical segments OR `neverMatch`". The
two reserved arms were ABSENT here — `../x` came back as `[frame, "..", "x"]`, which
matched no literal, so a grant exclude carrying it carved out nothing and the grant
was silently wider than its author wrote (measured on the wire 2026-09-14). A
non-match is the desired outcome in an INCLUDE and the opposite of it in an EXCLUDE. -/
def canonSegs (frame : String) (path : String) : List String :=
  -- An absolute path passes through. Tested FIRST: no absolute path starts with `./`, `../`,
  -- `*/` or `entity://`, so the order of these arms is unobservable, and this one is the arm
  -- `canonSegs_absolute_frame_independent` reduces by.
  if path.startsWith "/" then splitSegs path
  -- post-0.8.3.29 DRAFT 2, D-15: `canonicalize`'s FIRST step is `normalize` (§1.4) — the
  -- scheme's `//` is URI syntax, not two separators, so `entity://{p}/x` is `/{p}/x`. Without
  -- it the peer-relative arm below rooted it as `/{local}/entity:/…/x`, unmatchable.
  -- `entity://{p}//x` and `entity:///x` normalize to paths with an empty segment, which §1.4's
  -- path rules (admission) still refuse.
  else if path.startsWith "entity://" then splitSegs (normalizeUri path)
  else if path.startsWith "./" || path.startsWith "../" then neverMatch
  else if path.startsWith "*/" then neverMatch
  else splitSegs ("/" ++ frame ++ "/" ++ path)

/-- §5.4 `matches_pattern` AFTER the peer-wildcard step: subtree and exact, nothing else.
Total, structurally recursive on both lists.
  • trailing `*` (pattern `["*"]`) matches ≥1 remaining segment — §5.4's "pattern ends with
    `/*`: `path starts with` the pattern without its `*`", which over segments is "the
    literal prefix, then at least one more segment" (`/{P}/a/*` does NOT match `/{P}/a`: the
    prefix `/{P}/a/` is not a prefix of it; it DOES match `/{P}/a/`, `[P, a, ""]`). Read as
    a recursive remainder, the same arm is §5.4's `pattern == "*"`: the remainder of a
    `/*/` step is never empty, so `!path.isEmpty` is `true` there exactly as the text says.
  • every other segment, `*` included, compares LITERALLY.
There is NO wildcard arm here, and that is the point (K2 / formalization's K-4a,
2026-11-27): §5.4's `/*/` arm tests `pattern starts with "/*/"`, which only the WHOLE
canonical (absolute) pattern can do — its recursion hands the remainder back WITHOUT a
leading `/`, so a second `*` segment is never a peer wildcard again. -/
def matchesLit : List String → List String → Bool
  | path,    ["*"]      => !path.isEmpty
  | [],      []         => true
  | _ :: _,  []         => false
  | [],      _ :: _     => false
  | s :: ps, p :: pt    => s == p && matchesLit ps pt

/-- §5.4 `matches_pattern` over canonical segments — the running matcher AND the T5a proof
surface. Both operands are canonical (absolute) segment lists, the leading `/` dropped.
  • `/*/rest` (pattern `"*" :: rest`, rest ≠ []): strip the path's first segment and match
    the remainders with `matchesLit` (a path of one segment has no `/` after its peer:
    false, as `second_slash < 0` is in the text);
  • otherwise `matchesLit` — `/*` (`["*"]`) is §5.4's subtree arm with prefix `/`, true of
    every non-empty path.

BEFORE (until 2026-11-27): one function whose arm `_ :: ps, "*" :: pt => matchesSeg ps pt`
fired at EVERY segment position, so `matchesSeg ["P","q","x"] ["P","*","x"] = true` — an
interior wildcard §5.4 does not define, true in an include (over-grant) and in an exclude
(over-refusal). §5.4 has exactly: NEVER_MATCH (`matchesSegNM`), bare `*`, `/*/` at the
front, trailing `/*`, exact. Found by `entity-core-formalization` (their K-4a; our K2).

KNOWN RESIDUAL DIVERGENCE, documented rather than modelled (a pattern with an EMPTY
segment, `//`, which no path can have — `pathRulesHold` — but a grant pattern is not
admitted through it): §5.4's recursion re-tests `starts with "/*/"` on the remainder, so a
pattern `/*//*/x` (remainder `/*/x`) takes the peer-wildcard arm TWICE, and the text's
`index_of(path[1:], "/")` on the relative `path_rest` then strips one more segment. Here
the remainder `["", "*", "x"]` is compared literally and matches nothing. Logged in
`status/SPEC-AMBIGUITY-LOG.md` (A-LEAN-K2-1). -/
def matchesSeg : List String → List String → Bool
  | _ :: ps, "*" :: p :: pt => matchesLit ps (p :: pt)
  | path,    pat            => matchesLit path pat

/-- `matchesSeg` with the §5.4 sentinel rule in front: `neverMatch` never matches, in
EITHER operand (0.8.2.20).

This is a WRAPPER rather than a new first arm of `matchesSeg`, deliberately.
`matchesSeg` is not only the running matcher, it is the T5a PROOF SURFACE — the
transitivity theorem and its arm-characterization lemmas in
`EntityCoreProofs.CapabilityProofs` are facts about its exact clause order. Adding a
clause would re-derive every one of them to prove a property that is not about pattern
matching at all. The rule is a MATCHER rule and not a property of the value, which is
why it cannot simply be left to the construction: `matchesLit`'s first arm answers
`true` for ANY non-empty path against the `["*"]` pattern, sentinel included. -/
def matchesSegNM (path pat : List String) : Bool :=
  if path == neverMatch || pat == neverMatch then false else matchesSeg path pat

/-- AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (0.8.2.21). The sentinel is fail-CLOSED
in an include (covers nothing -> the grant grants nothing) and fail-OPEN in an exclude
(carves out nothing), so the reading is chosen where the POSITION is known and the
matcher stays uniform over its operands.

EVERY CALL SITE MUST GUARD IT ON PATH-SCOPE (0.8.2.24, N2/N3). This used to be asked
of every dimension — the comment here said so, "transcribing §5.2's loop literally",
and that was true of the loop as it then read. §5.2's exclude test now sits INSIDE
`if dimension_type == "system/capability/path-scope"`, and §5.4 says the same from the
other side: "a capability carrying an unmatchable PATH-SCOPE pattern is INVALID ... It
does NOT reach `operations` or `peers` [MUST]".

`neverMatch` is a §5.4 PATH-canonicalization sentinel with no meaning on an id-scope
dimension, whose patterns are literal identifiers that §5.2's own id-scope arm forbids
putting through the §5.4 transforms. Asked outside the type dispatch it ran an id
pattern through those transforms purely to classify it and then DENIED THE WHOLE
DIMENSION on a property unrelated to whether the exclude carves anything out: an
`operations` exclude of `*/apply` — an ordinary namespaced operation name, a literal
matching nothing under the id-scope grammar — canonicalized to the sentinel and denied
every operation. Over-denial, and invisible on any well-formed grant. -/
def excludeUnmatchable (frame : String) (excl : List String) : Bool :=
  excl.any (fun p => canonSegs frame p == neverMatch)

/-- `value` (canonicalized in `valueFrame`) is covered by some pattern in `pats`
(each canonicalized in `patFrame`). -/
def covered (valueFrame patFrame : String) (value : String) (pats : List String) : Bool :=
  let cv := canonSegs valueFrame value
  pats.any (fun p => matchesSegNM cv (canonSegs patFrame p))

/-- Which §5.2 matcher a grant dimension uses (0.8.1, F40). Named at every call site —
there is no default — so a new one cannot inherit the wrong matcher silently, which is
exactly the F40 defect. -/
inductive ScopeKind where
  /-- `operations`, `peers` — `system/capability/id-scope`. -/
  | id
  /-- `handlers`, `resources` — `system/capability/path-scope`. -/
  | path
  deriving DecidableEq, Repr

/-- §5.2 id-scope match (0.8.1, F40): literal comparison with exactly two wildcard forms
— bare `*` and a trailing slash-star segment-prefix. None of the §5.4 path transforms
apply, so a pattern carrying path syntax is matched as a literal string: a non-match,
never a fault. -/
-- `dropEnd`, not `dropRight`: the latter is deprecated in Lean 4.29.1 and the
-- replacement returns a `String.Slice` rather than a `String`. That reads like a
-- breaking change and is not one here — `String.startsWith` is generic over
-- `String.Slice.Pattern.ForwardPattern`, so the slice is accepted directly with no
-- `.toString` copy. Verified by differential evaluation over 21 inputs (segment-prefix
-- hits and misses, bare `*`, `/*`, empty value, and 2- and 3-byte multi-byte prefixes):
-- ZERO divergence from the `dropRight` form. Disclosed to us by
-- entity-core-formalization, whose ledger pins this file by digest.
def matchesIdPattern (value pattern : String) : Bool :=
  if pattern == "*" then true
  else if pattern.length ≥ 2 && pattern.endsWith "/*" then
    value.startsWith (pattern.dropEnd 1)
  else value == pattern

def coveredId (value : String) (pats : List String) : Bool :=
  pats.any (fun p => matchesIdPattern value p)

/-- §5.2 scope membership, typed by scope kind (0.8.1, F40): `path` canonicalizes both
sides on the LOCAL frame; `id` compares literally. Value in include, not in exclude. -/
def matchesScope (localPeer : String) (value : String) (s : Scope) (kind : ScopeKind) : Bool :=
  match kind with
  -- The two id-scope dimensions reach the literal matcher UNGUARDED, and that is
  -- correct rather than an omission (0.8.2.24, N2/N3 — see `excludeUnmatchable`):
  -- under the id-scope grammar every non-`*` pattern is a literal, and a literal is
  -- never structurally unmatchable, so there is nothing here for the sentinel to
  -- detect. §5.4 says so outright and leaves the id-scope form of the
  -- carves-out-nothing hazard deliberately open rather than minting a second
  -- sentinel for it.
  | .id => coveredId value s.incl && !coveredId value s.excl
  | .path =>
    if excludeUnmatchable localPeer s.excl then false   -- 0.8.2.21 — deny
    else covered localPeer localPeer value s.incl && !covered localPeer localPeer value s.excl

-- ── §5.2 the `peers` dimension: one form per key_type (0.8.3.21) ─────────────

/-- §5.2 `peers_scope_readable` (0.8.3.21): every value, include AND exclude, is `*` or
a peer-id in the one form §1.5 admits (§3.6 rule 2). A grant whose scope fails it
satisfies no dispatch — an unreadable exclude must not carve out nothing, and an
unreadable include must not grant. A received capability is signed and is not repaired.
A path-shaped (`/x/y`) or prefix-shaped (`abc/*`) value is not a peer-id either: the
path-form exclude used to exclude nobody. -/
def peersScopeReadable (s : Scope) : Bool :=
  (s.incl ++ s.excl).all (fun p => p == "*" || EntityCore.PeerId.isCanonicalPeerId p)

/-- Dimension 4 of one grant at EVERY call site (§5.2 `check_permission`, the §1.4 PD-2
gate's grant AND its credential relaxation), in the text's order: `peers_scope_readable`
→ `is_canonical_peer_id(target)` → the id-scope LITERAL match. The caller supplies §5.2's
`{include: [local_peer_id]}` default. One function, so no call site can skip a step.

0.8.3.21 DELETED what this used to be: `resolve_peer_scope` + `canonical_peer_id`
(0.8.2.29 / 0.8.3.20), which resolved a SHA-256-form value through a RECORDED
`system/peer` or an identity-form value EMBEDDED in the scope, dropped an unresolvable
include and refused the grant on an unresolvable exclude. There is no second spelling
left to resolve, so `{include:[X SHA-256]}` against target X now DENIES where 0.8.3.20
allowed it (R-T's case 6, withdrawn). -/
def peersMatch (localPeer targetPeer : String) (s : Scope) : Bool :=
  peersScopeReadable s
  && EntityCore.PeerId.isCanonicalPeerId targetPeer
  && matchesScope localPeer targetPeer s .id

-- ── §5.6 attenuation (the T5a surface) ───────────────────────────────────────

/-- §5.6 scope subset under per-side §5.5a granter frames: every child include is
covered by some parent include (child frame vs parent frame), and the child
inherits every parent exclude (parent frame vs child frame). When the two frames
are equal (same-peer chain) this is the pre-Amendment behavior byte-for-byte.

TYPED BY SCOPE KIND (F50, ruled YES at 0.8.2.16). §3.6's grammar binds the scope
TYPE, not one function — "an implementation on the canonicalizing reading is
non-conformant and MUST adopt the literal matcher" — so F40's id-scope pin reaches
here exactly as it reaches `matchesScope`, with delegation-chain WIDENING named as
the reason. This function used to canonicalize both operands on every dimension, so
an `operations` or `peers` pattern went through the §5.4 path transforms purely to
be compared: `entity-core-formalization` measured 2 of 64 include pairs and 2 of 64
exclude pairs diverging (`/tree/get` vs `*`, `*/apply` vs `*`), FAIL-CLOSED, with a
16-pair control alphabet reporting zero — which is why every hand-tried example
missed it. The kind has NO DEFAULT and is named at every call site, because a
default is how the next dimension inherits the wrong matcher silently, which is the
original F40 defect.

AND IT CALLS `matchesSegNM`, NOT `matchesSeg` (K-6, 0.8.2.22). `covered` already
took the guarded wrapper and this function did not, so §5.4's "never matches in
either operand" was bypassed on the ATTENUATION path — in the PERMISSIVE direction.
"A sentinel arm is a control-flow obligation, not a line ... the guard MUST sit on
every path that reaches the decision it protects." The wrapper exists precisely so
the running matcher can be guarded without touching `matchesSeg`, which is the T5a
proof surface: six `rfl`-level lemmas in `EntityCoreProofs.CapabilityProofs` are
facts about its exact clause order, and a new first arm would re-derive all of them
to prove a property that is not about pattern matching. -/
def scopeSubset (kind : ScopeKind) (childFrame parentFrame : String)
    (child parent : Scope) : Bool :=
  match kind with
  | .id =>
    child.incl.all (fun cp => parent.incl.any (fun pp => matchesIdPattern cp pp))
    && parent.excl.all (fun pe => child.excl.any (fun ce => matchesIdPattern pe ce))
  | .path =>
    child.incl.all (fun cp =>
      let cc := canonSegs childFrame cp
      parent.incl.any (fun pp => matchesSegNM cc (canonSegs parentFrame pp)))
    && parent.excl.all (fun pe =>
         let cpe := canonSegs parentFrame pe
         child.excl.any (fun ce => matchesSegNM cpe (canonSegs childFrame ce)))

/-- §5.5a `grant_subset`'s tail (0.8.3.23): both `constraints` and both `allowances`
MUST be maps (absent = `{}`); every PARENT constraint `(key, value)` must appear in the
child byte-equal (a dropped or changed constraint is escalation), and every CHILD
allowance `(key, value)` must appear in the parent byte-equal (an added or changed
allowance is escalation). With unique keys, "key present and value byte-equal" is
exactly pair membership. -/
def attenuationSubset (child parent : Grant) : Bool :=
  match child.constraints, parent.constraints, child.allowances, parent.allowances with
  | some cc, some pc, some ca, some pa =>
      pc.all (fun kv => decide (kv ∈ cc)) && ca.all (fun kv => decide (kv ∈ pa))
  | _, _, _, _ => false

/-- §5.6 grant subset. Handlers/operations/peers compare on the LOCAL frame;
RESOURCES use the §5.5a per-link granter frames (`childFrame`/`parentFrame`). The
scope KIND is named per dimension alongside the frame: `handlers`/`resources` are
path-scope, `operations`/`peers` id-scope (§3.6, F40/F50).

An UNREADABLE grant on EITHER side (§5.2 `grant_readable` — since 0.8.3.24 including the
`peers` values, V-3) is never a subset (cohort reconciliation, attenuation, 2026-10-02). The parsed scopes are LOSSY — `parseScope` drops a
non-array side and a non-text entry — so a parent `operations exclude:"delete"` read
as no exclude at all, and a wider, well-typed child `{operations include:["*"]}` was
judged within it: fail-open across a delegation chain, invisible to the dispatch-site
`wellTyped` guard because the LEAF is well-typed. Neither side can be compared if it
cannot be read.

After the four dimensions, `attenuationSubset` — §5.5a constraint retention and
allowance containment (0.8.3.23). Before it, `parseGrant` read neither field, so a
child that dropped a parent constraint or added an allowance attenuated (fail-open on
the chain walk and at request/delegate mint alike). -/
def grantSubset (localPeer childFrame parentFrame : String) (child parent : Grant) : Bool :=
  child.wellTyped && parent.wellTyped
  && scopeSubset .path localPeer localPeer child.handlers parent.handlers
  && scopeSubset .id localPeer localPeer child.operations parent.operations
  && scopeSubset .path childFrame parentFrame child.resources parent.resources
  && (let cp := child.peers.getD { incl := [localPeer], excl := [] }
      let pp := parent.peers.getD { incl := [localPeer], excl := [] }
      scopeSubset .id localPeer localPeer cp pp)
  && attenuationSubset child parent

/-- §5.6 grant coverage: every child grant is covered by some parent grant. -/
def grantsCovered (localPeer childFrame parentFrame : String) (child parent : Entity) : Bool :=
  let cg := grantsOfToken child
  let pg := grantsOfToken parent
  cg.all (fun c => pg.any (fun p => grantSubset localPeer childFrame parentFrame c p))

/-- §5.6's expiry half (landed; post-0.8.3.25 rev 14 S-8 keeps it): a link is refused when
its `expires_at` is later than its parent's ("two fields, compared exactly"), AND — landed
§5.6's nil-vs-finite rule — a link with NO `expires_at` under a parent that has one is
refused: the absent child is infinite, which exceeds any finite parent. An absent parent
bounds nothing. No other field of the parent is compared (not its `created_at`).

Revision 5 relaxed the absent-child arm to "accepted"; revision 12 kept that; revision 14
removes it ("Landed §5.6's nil-vs-finite rule stands unchanged"), so the acceptance arm and
its tests are deleted (2026-10-12). -/
def expiryNotLater (child parent : Entity) : Bool :=
  match uintField parent "expires_at", uintField child "expires_at" with
  | some pe, some ce => ce ≤ pe
  | some _,  none    => false
  | none,    _       => true

/-- §5.6 attenuation: every child grant is covered by some parent grant, and the
child's `expires_at` is not later than the parent's (an absent child under a finite parent
IS later — landed §5.6). Both halves compose along a chain (see the proofs). -/
def isAttenuated (localPeer childFrame parentFrame : String) (child parent : Entity) : Bool :=
  grantsCovered localPeer childFrame parentFrame child parent
  && expiryNotLater child parent

/-- Post-0.8.3.25 rev 3 S-13, the `delegation_caveats` half of "a restriction a verifier
does not understand denies" (K-29): the block, when present and not null, is a map whose
every key is one this peer implements, each of its type — `no_delegation` a bool,
`max_delegation_depth` / `max_delegation_ttl` a uint; a known caveat that is null reads
as absent (§5.7's pseudocode). Any other key, an ill-typed value, or a non-map block is
unreadable, and a link carrying it denies. Landed §5.7 let an unknown field go
unenforced and `checkDelegationCaveats` reads a malformed one as "no caveat": both
widened a link past what its delegator wrote. Asked of a PARENT by `checkDelegationCaveats`
(-K K1, 0.8.4.13): a link's caveats restrict what is delegated from it, never its own use.
BEFORE (until 2026-12-09): checked per LINK by `walk`, the presented token included. -/
def delegationCaveatsReadable (e : Entity) : Bool :=
  match field e "delegation_caveats" with
  | none => true
  | some .null => true
  | some (.map kvs) => kvs.all (fun kv =>
      match kv.1, kv.2 with
      | .text "no_delegation", .null => true
      | .text "max_delegation_depth", .null => true
      | .text "max_delegation_ttl", .null => true
      | .text "no_delegation", .bool _ => true
      | .text "max_delegation_depth", .uint _ => true
      | .text "max_delegation_ttl", .uint _ => true
      | _, _ => false)
  | some _ => false

/-- §5.7 delegation caveats: a parent's caveats constrain its direct child.

-K K1 (core 0.8.4.13 §5.7, `check_delegation_caveats`): *"an unknown key in a link's caveats
denies every link delegated from it, 403 `capability_denied` ... The carrier itself is not
denied for its own caveats. They are read when a link is delegated from it"*, and the same for a
block that is present, not null and not a map, and a defined caveat of the wrong type. So the
readability test (`delegationCaveatsReadable`) is asked HERE, of the PARENT, before any caveat is
read — the pseudocode's order. BEFORE (S-13, 2026-10-06 → 2026-12-09): it was asked of EVERY
link by `walk`, so the presented carrier of an unknown caveat key — a link nothing is delegated
from — was denied for its own caveats. -/
def checkDelegationCaveats (parent child : Entity) (depth : Nat) : Bool :=
  if !delegationCaveatsReadable parent then false else
  match field parent "delegation_caveats" with
  | none => true
  | some caveats =>
      let noDeleg := match mapGet caveats "no_delegation" with | some (.bool b) => b | _ => false
      if noDeleg then false
      else
        let depthOk := match mapGet caveats "max_delegation_depth" with
          | some (.uint m) => (UInt64.ofNat depth) < m
          | _ => true
        -- S-8 (rev 5): under the caveat a link with no `expires_at` is refused, and
        -- `child_ttl` runs from `min(created_at, F + S)`. That minimum IS `created_at`
        -- wherever the link can pass: `walk` refuses a link whose `created_at` is later
        -- than `F + S` (`linkValidity`, the same link, same `F`), so measuring from
        -- `created_at` here keeps the caveat clock-free — `now` still enters `walk` only
        -- through `temporalOk` (T4). Natural-number difference: an `expires_at` before
        -- `created_at` is a ttl of 0, and that empty interval is refused by `temporalOk`.
        let ttlOk := match mapGet caveats "max_delegation_ttl" with
          | some (.uint maxttl) =>
              (match uintField child "expires_at", uintField child "created_at" with
               | some ex, some cr => decide (ex.toNat - cr.toNat ≤ maxttl.toNat)
               | some _,  none    => true
               | none,    _       => false)
          | _ => true
        depthOk && ttlOk

-- ── §5.5 chain verification (the T4 surface) ─────────────────────────────────

/-- A chain link with the shell-resolved boundary facts the pure verdict needs.
`granterPeer` = the §5.5a granter frame (store lookup; `none` ⇒ hard-fail deny).
`sigValid` = the Ed25519 verify result (opaque FFI). `granteeResolvable` = the
§5.5 grantee store lookup. `isMultiSig` = the §3.6 multi-granter root marker (the
single-sig per-link signature check is skipped; the quorum is `rootAuthorityOk`,
and a multi-sig link is allowed ONLY at the root). -/
structure ResolvedLink where
  entity : Entity
  granterPeer : Option String
  sigValid : Bool
  granteeResolvable : Bool
  isMultiSig : Bool := false
  deriving Inhabited

/-- A shell-resolved multi-sig signer (§3.6). `key` = hex of the signer identity
hash (M3 distinctness); `isLocal` = peerId == localPeer (M6); `signed` = a valid
signature from this signer over the cap content hash exists (M4's count). `verified` =
that signature verifies — §5.5 M6's "MUST have signed". (Withdrawals, which once split the
two, are deleted with case (b), revision 11 round 2026-10-11.) `verified` defaults to
`signed`; the shell sets both. -/
structure ResolvedSigner where
  key : String
  isLocal : Bool
  signed : Bool
  verified : Bool := signed
  deriving Inhabited

/-- Resolved root authority: single-sig (granter derives local peer) or §3.6 M3
multi-sig (root-only). -/
inductive RootAuthority where
  | single (isLocal : Bool)
  | multi (signers : List ResolvedSigner) (threshold : Nat) (parentNull : Bool)
  deriving Inhabited

/-- A resolved authority chain, leaf → root, plus the resolved root authority
(single-sig: root granter derives `localPeer`; §3.6 multi-sig: k-of-n quorum). -/
structure ResolvedChain where
  links : List ResolvedLink
  rootAuthority : RootAuthority
  deriving Inhabited

/-- M3 distinct signers: no repeated signer key. -/
def noDupKeys : List ResolvedSigner → Bool
  | [] => true
  | s :: rest => !(rest.any (fun t => t.key == s.key)) && noDupKeys rest

/-- §3.6 M3 / §5.5 M4·M6 multi-sig root gate (PURE). M3 structure (root-only,
n≥2, 2≤threshold≤n, distinct signers) precedes the M4 quorum count; M6 = "the
local peer MUST be in the cap's `signers` set AND MUST have signed" — the second
half was not checked until 2026-10-07 (a 2-of-3 listing the local peer and signed
by the other two verified). The M4 count is over DISTINCT signers (the list is
distinct by M3), so a duplicate signature can't inflate the quorum.

The M6 signed conjunct sits BEFORE the membership one on purpose: `&&` nests left,
and `multiSigRootOk_quorum` reads the last two conjuncts positionally. -/
def multiSigRootOk (signers : List ResolvedSigner) (threshold : Nat) (parentNull : Bool) : Bool :=
  parentNull
  && (2 ≤ signers.length)
  && (2 ≤ threshold) && (threshold ≤ signers.length)
  && noDupKeys signers
  && signers.any (fun s => s.isLocal && s.verified)
  && signers.any (fun s => s.isLocal)
  && (threshold ≤ (signers.filter (fun s => s.signed)).length)

def rootAuthorityOk : RootAuthority → Bool
  | .single isLocal => isLocal
  | .multi signers threshold parentNull => multiSigRootOk signers threshold parentNull

/-- §6.2 CAP-6a: every temporal field on a RECEIVED token must be either ABSENT
(legal) or representable as `primitive/uint`.

This is the reader-side half of CAP-6 and where a peer fails OPEN: `uintField`
answers `none` for BOTH an absent field and a present non-uint one, so a token
carrying `expires_at: -1` slips past the range checks below and is honoured.
§6.2 CAP-6a: such a token "is malformed. A verifier MUST refuse it and MUST NOT
treat the unrepresentable field as absent." -/
def temporalFieldsRepresentable (e : Entity) : Bool :=
  ["expires_at", "not_before", "created_at"].all (fun k =>
    match field e k with
    | none => true            -- absent is legal
    | some (.uint _) => true  -- representable
    | some _ => false)        -- present but undecodable as uint64

/-- §5.6 rule 3: convert a DURATION term to an absolute timestamp, or `none` when
it contributes no ceiling. An overflowing conversion is treated as ABSENT exactly
as a null term is -- never wrapped, never saturated (saturating manufactures
`expires_at = 2^64-1`, a finite bound indistinguishable from a deliberate one).

`ttl = 0` is deliberately NOT special-cased: §5.6 rule 2 makes it a DEFINED value
yielding `created_at` (expire immediately), and letting it fall out of the
arithmetic is what keeps it from collapsing into the absent/"no bound" spelling. -/
def addTtl (createdAt ttl : UInt64) : Option UInt64 :=
  let sum := createdAt + ttl
  if sum < createdAt then none else some sum

/-- §5.6 MIN_DEFINED: the minimum over the DEFINED terms only; `none` when no term
is defined (the token genuinely has no expiry). Absolute terms enter directly;
durations must be converted with `addTtl` first. -/
def minDefined (terms : List (Option UInt64)) : Option UInt64 :=
  terms.foldl (fun acc t =>
    match acc, t with
    | none, x => x
    | x, none => x
    | some a, some b => some (if b < a then b else a)) none

/-- What core 0.8.4.18 §5.7 `mint_caveats` returns (-N, with Am. 5): whether the chain denies,
the least `max_delegation_ttl` in force (it clamps a lifetime and is never carried), and the
`max_delegation_depth` a token minted under it carries (`none`: no link carries one). -/
structure MintCarry where
  denied : Bool
  ttl : Option UInt64
  depth : Option UInt64
  deriving Repr, BEq, Inhabited

/-- core 0.8.4.18 §5.7 `mint_caveats` (§6.2 *Mints at a caller's request* rule 4): a mint at a
caller's request is judged as a delegation from the presented leaf. The minted authority is read
as the leaf's child — created at `createdAt`, expiring at the ttl bound alone — and link `j` of
`chain` (`[leaf, ..., root]`) is its parent at depth `j`, judged by `checkDelegationCaveats`
(which asks `delegationCaveatsReadable` of the parent first). A denial carries depth 0 and keeps
the ttl (Am. 5): a caller that does not refuse (a handshake; a mint whose grants are empty)
takes what it carries. Admitted, the carried depth is the least `D_j - (j + 1)`, which no
admitted link makes negative.
OURS: where `createdAt + ttl` is not representable, the child's `expires_at` saturates at the
largest uint rather than dropping out, so a huge `max_delegation_ttl` cannot deny through "no
expires_at under a ttl caveat"; the mint's own term drops out (§5.6 rule 3), as `addTtl` does at
each caller (`MintCarry.ttlTerm`).
PLANTS P-N-OFF0 (D_j - j) / P-N-OFF2 (D_j - (j + 2)) / P-N-DEN0 (a denial carries no depth):
`tests/M1N.lean`'s "N U" rows red, counts in its header. -/
def mintCaveats (createdAt : UInt64) (chain : List Entity) : MintCarry :=
  let caveat (link : Entity) (k : String) : Option UInt64 :=
    match field link "delegation_caveats" with
    | some c@(.map _) => match mapGet c k with | some (.uint v) => some v | _ => none
    | _ => none
  let ttl := minDefined (chain.map (caveat · "max_delegation_ttl"))
  let child := make "system/capability/token" (.map
    ([(.text "created_at", .uint createdAt)]
     ++ (match ttl with
         | some t => [(.text "expires_at", .uint ((addTtl createdAt t).getD (0 - 1)))]
         | none => [])))
  let indexed := chain.zipIdx
  let admitted := indexed.all (fun (link, j) => checkDelegationCaveats link child j)
  if !admitted then { denied := true, ttl, depth := some 0 }
  else
    -- admitted: j + 1 <= D_j at every link carrying one, so no term is negative
    let depth := minDefined (indexed.map (fun (link, j) =>
      (caveat link "max_delegation_depth").map (fun d => d - UInt64.ofNat (j + 1))))
    { denied := false, ttl, depth }

/-- The carried ttl as an expiry term at `createdAt` (request step 4's fourth term, register's
rule-4 clamp, the handshake's): `none` with no ttl in force, and dropped where the sum is not
representable (§5.6 rule 3). -/
def MintCarry.ttlTerm (c : MintCarry) (createdAt : UInt64) : Option UInt64 :=
  c.ttl.bind (addTtl createdAt)

-- ── S-8: one validity predicate, on the verifier's clock (post-0.8.3.25 rev 5) ──

/-- `S`, this peer's declared clock skew, in milliseconds (S-5/S-8: RECOMMENDED 30 s). -/
def SKEW_S_MS : Nat := 30000

/-- `S_MAX`, the protocol constant bounding every declared `S` (S-5: 300 s). -/
def SKEW_S_MAX_MS : Nat := 300000

/-- `S ≤ S_MAX`, checked at build time. -/
theorem skew_within_max : SKEW_S_MS ≤ SKEW_S_MAX_MS := by decide

/-- `R`, the discard record (S-5 rev 5): durable, never decreasing, the highest `end +
S_MAX` of every record the peer has discarded. **R rises only when state is discarded;
this peer discards nothing** (it removes no marker, peer revocation or request record on
its own decision; a holder whose token covers the path may, and that is not a discard. The -K
issuance-record sweep, `Peer.sweepIssuanceRecords`, drops a record only past its root's
`expires_at + S`, and dropping a record only NARROWS — an absent record refuses — so it is not
a discard that could re-admit anything, and it does not raise `R`), so `R` never rises, and its constant initial value is a build-time
timestamp (2026-10-08T00:00:00Z). `D`, the discard guard, is not built: nothing reads it. -/
def DISCARD_RECORD_R_MS : Nat := 1791417600000

/-- What S-8's one predicate answers for an interval. -/
inductive Validity where
  | valid
  | notYetValid
  | expired
  deriving DecidableEq, Repr, Inhabited

/-- S-8 (post-0.8.3.25 rev 5), §5.5's ONE validity predicate: a statement with interval
`[start, end)` is valid at `F` iff `start < end ∧ start − S ≤ F ∧ max(F, R) < end + S`.
Below `start − S` is NOT YET VALID; at or past `end + S` is EXPIRED. An absent bound is no
bound. An EMPTY interval (`start ≥ end`, CAP-6 rule 2's `ttl_ms: 0`) is valid at no instant;
this peer answers it EXPIRED (the remedy is to renew — our reading, the text names no code
for it). Natural-number arithmetic: no underflow at `start − S`, no wrap at `end + S`. -/
def intervalValidity (start end_ : Option Nat) (f r s : Nat) : Validity :=
  let emptyIv := match start, end_ with
    | some a, some b => !(decide (a < b))
    | _, _ => false
  if emptyIv then .expired
  else if (match start with | some a => decide (f + s < a) | none => false) then .notYetValid
  else if (match end_ with | some b => decide (b + s ≤ max f r) | none => false) then .expired
  else .valid

/-- S-8 for a capability or link: `start = not_before` if present else `created_at`, and
`end = expires_at`. The verifier's `F` is `now`; `R` and `S` are this peer's constants.

Plus §5.7's future-dating rule (S-8, rev 5): "a link is refused when its `created_at` is
later than `F + S`" — whatever its `not_before`. With no `not_before` that is already the
interval's own not-yet-valid test; with an earlier `not_before` it is not, and before
2026-10-08 such a link (created an hour ahead, `not_before` in the past) was admitted. It
answers NOT YET VALID (our reading: the link becomes acceptable once `F + S` reaches its
`created_at`, which is exactly what that code means).

E6, created_at FIRST (core §5.5 *Validity*, 0.8.4 / 0.8.4.10): the future-dating test "is
decided before the interval test", so a link created later than `F + S` is NOT YET VALID
whatever its interval says — expired or empty included. Only the verdict's order moves: it is
still a per-link verdict that `classifyChain` reads after the untimed chain walk, so a link that
also fails the chain step (it outlives its parent, §5.7) or scope still answers that step's
code. Applied to every link, as before (this peer does not carve out §1.4's target-minted
credential here). BEFORE (until 2026-12-08): the `created_at` test ran only when the interval
verdict was `.valid`, so such a link with an expired or empty interval answered EXPIRED. -/
def linkValidity (e : Entity) (now : UInt64) : Validity :=
  let startU : Option UInt64 := match uintField e "not_before" with
    | some nb => some nb
    | none => uintField e "created_at"
  let iv := intervalValidity (startU.map UInt64.toNat) ((uintField e "expires_at").map UInt64.toNat)
    now.toNat DISCARD_RECORD_R_MS SKEW_S_MS
  match uintField e "created_at" with
  | some c => if now.toNat + SKEW_S_MS < c.toNat then .notYetValid else iv
  | none => iv

/-- Per-link temporal validity (§5.5) against the single explicit `now`.

CAP-6a runs FIRST and must: the range checks use `uintField`, which cannot tell "absent"
from "present but not a uint" -- exactly the ambiguity that made an unrepresentable field
fail open. Since 2026-10-08 the range check is S-8's one predicate (`linkValidity`): a skew
`S` either side, `created_at` as the start when `not_before` is absent (a future-dated link
is not yet valid), and an empty interval never valid. Until then it was `not_before ≤ now ≤
expires_at` exactly, with no skew and no `created_at` test. -/
def temporalOk (e : Entity) (now : UInt64) : Bool :=
  temporalFieldsRepresentable e && linkValidity e now == .valid

/-- Structural linkage + attenuation + §5.7 caveats for one (child, parent) edge
under the per-link granter frames. A `none` granter frame on either side hard-fails
(§5.5a §4 scrutiny: never silently fall back to the local frame). -/
def edgeOk (localPeer : String) (depth : Nat) (child parent : ResolvedLink) : Bool :=
  match child.granterPeer, parent.granterPeer with
  | some cf, some pf =>
      (match bytesField parent.entity "grantee", bytesField child.entity "granter" with
       | some pg, some cg => baEq pg cg
       | _, _ => false)
      && isAttenuated localPeer cf pf child.entity parent.entity
      && checkDelegationCaveats parent.entity child.entity depth
  | _, _ => false

/-- The §5.5 single-sig chain walk, leaf → root, as a PURE TOTAL function of
`(links, localPeer, now)`. Mirrors the cohort `verify_capability_chain`:
short-circuits to `deny` on the first failing link; a reached link whose grantee
is unresolvable yields `unresolvableGrantee` (the 401 carve-out), taking
precedence over a same-link signature failure (faithful to the cohort's
raise-after-sig ordering). -/
def walk (localPeer : String) (now : UInt64) : Nat → List ResolvedLink → ChainVerdict
  | _,     []              => .allow
  | depth, link :: rest =>
      if !link.granteeResolvable then .unresolvableGrantee
      else
        -- -K K1 (0.8.4.13): a link's own `delegation_caveats` are NOT read here; an unreadable
        -- block denies the links delegated from it (`checkDelegationCaveats`, in `edgeOk`).
        -- BEFORE (S-13, until 2026-12-09): `&& delegationCaveatsReadable link.entity`, every link.
        let here := temporalOk link.entity now
          && (match rest with
              | []          => if link.isMultiSig then true else link.sigValid   -- root: quorum handled by rootAuthorityOk
              | parent :: _ => !link.isMultiSig && link.sigValid && edgeOk localPeer depth link parent)
        if here then walk localPeer now (depth + 1) rest else .deny

/-- §5.5 verdict: the root authority must hold (single-sig: root granter derives
the local peer; §3.6 multi-sig: k-of-n quorum), then the per-link walk. PURE,
TOTAL, `now` explicit, revocation excluded — the §5.10 Layer-1-minus-revocation
entry point (T4). -/
def verifyChain (rc : ResolvedChain) (localPeer : String) (now : UInt64) : ChainVerdict :=
  if !rootAuthorityOk rc.rootAuthority then .deny
  else walk localPeer now 0 rc.links

/-- `walk` with the temporal RANGE test removed (CAP-6a representability is kept: an
unrepresentable field is malformed, never "expired"). Used only to CLASSIFY a denial —
`classifyChain` — so a chain refused for nothing but its validity interval gets S-6's code.
A copy rather than a flag on `walk`, which is a T4/T5a proof surface. -/
def walkUntimed (localPeer : String) : Nat → List ResolvedLink → ChainVerdict
  | _,     []              => .allow
  | depth, link :: rest =>
      if !link.granteeResolvable then .unresolvableGrantee
      else
        let here := temporalFieldsRepresentable link.entity
          && (match rest with
              | []          => if link.isMultiSig then true else link.sigValid
              | parent :: _ => !link.isMultiSig && link.sigValid && edgeOk localPeer depth link parent)
        if here then walkUntimed localPeer (depth + 1) rest else .deny

/-- Core -L (0.8.4.14): walking `links` leaf first under `walkUntimed`'s tests, is the FIRST
link that fails one whose single-sig granter's `key_type` this peer does not verify
(`unverified`, parallel to `links`)? The key-type test opens a link's signature step (§5.5's
per-level loop), so it is asked before the link's other tests. A WRAPPER beside `walkUntimed`,
not an arm of `walk`, which is a T4/T5a proof surface. -/
def firstFailIsUnverifiedKey (localPeer : String) : List Bool → Nat → List ResolvedLink → Bool
  | u :: us, depth, link :: rest =>
      if u then true
      else if !link.granteeResolvable then false
      else
        let here := temporalFieldsRepresentable link.entity
          && (match rest with
              | []          => if link.isMultiSig then true else link.sigValid
              | parent :: _ => !link.isMultiSig && link.sigValid && edgeOk localPeer depth link parent)
        if here then firstFailIsUnverifiedKey localPeer us (depth + 1) rest else false
  | _, _, _ => false

/-- The §5.2 chain step's outcome with S-6's validity codes: `expired` / `notYetValid`
when the chain is refused ONLY for a link's interval (S-8), `deny` for anything else. -/
inductive ChainOutcome where
  | allow
  | deny
  | unresolvableGrantee
  | expired
  | notYetValid
  deriving DecidableEq, Repr, Inhabited

/-- §5.7's `max_delegation_ttl` with the verifier's clamp: `child_ttl = expires_at −
min(created_at, now + S)`. `checkDelegationCaveats` measures from `created_at` alone, which is
the same number wherever a link can PASS (`linkValidity` refuses a `created_at` later than
`now + S`), so the walk and its proofs keep the clock-free form. The clamp matters only for
the CODE of a refusal: a forward-dated link whose clamped ttl breaks the caveat fails §5.2's
chain step, which comes before validity, so it is `403 capability_denied`, not
`capability_not_yet_valid` (arch `-27-j` K-27a-6, F299). `true` when the parent carries no
such caveat; the absent-`expires_at` arm is `checkDelegationCaveats`'s and is not repeated. -/
def ttlCaveatClampedOk (parent child : Entity) (now : UInt64) : Bool :=
  match field parent "delegation_caveats" with
  | none => true
  | some caveats =>
      match mapGet caveats "max_delegation_ttl", uintField child "expires_at", uintField child "created_at" with
      | some (.uint maxttl), some ex, some cr =>
          decide (ex.toNat - min cr.toNat (now.toNat + SKEW_S_MS) ≤ maxttl.toNat)
      | _, _, _ => true

/-- `ttlCaveatClampedOk` over every (child, parent) edge, leaf → root. -/
def chainTtlClampedOk (now : UInt64) : List ResolvedLink → Bool
  | link :: parent :: rest =>
      ttlCaveatClampedOk parent.entity link.entity now && chainTtlClampedOk now (parent :: rest)
  | _ => true

/-- `verifyChain`, then — only on a denial — whether the chain would verify but for its
links' validity intervals. If so, the answer is the verdict of the FIRST link from the leaf
that fails §5.5's four tests (`rc.links` is leaf first, root last): §5.2 *The order*, "every
other link test, link by link from the leaf, each link's tests in §5.5's order (signature,
grantee, validity, delegation): the first failing test decides" (core 0.8.4.11, arch -08-l §3
item 3). Verdicts are not combined across links. PURE, like `verifyChain`; `now` is the one
sampled `F`. The code is still emitted at validity's step, after scope (`verifyRequest`).
BEFORE (until 2026-12-08, K-08l-1): combined — `expired` if ANY link was expired, else
`notYetValid` if any was — so a not-yet-valid leaf under an expired root answered
`capability_expired`, the root's.

The untimed walk alone is not "would verify but for its intervals": §5.7's ttl caveat reads
the clock through its `min(created_at, now + S)` clamp, and that half belongs to the chain
step, so `chainTtlClampedOk` is part of the test (since 2026-11-28; BEFORE: a forward-dated
link breaking the clamped caveat answered `capability_not_yet_valid`). -/
def classifyChain (rc : ResolvedChain) (localPeer : String) (now : UInt64) : ChainOutcome :=
  match verifyChain rc localPeer now with
  | .allow => .allow
  | .unresolvableGrantee => .unresolvableGrantee
  | .deny =>
    if rootAuthorityOk rc.rootAuthority && walkUntimed localPeer 0 rc.links == .allow
        && chainTtlClampedOk now rc.links then
      match (rc.links.map (fun l => linkValidity l.entity now)).find? (· != .valid) with
      | some .expired => .expired
      | some .notYetValid => .notYetValid
      | _ => .deny
    else .deny

/-- Is the resolved root a §3.6 multi-signature quorum? -/
def rootIsMultiSig : RootAuthority → Bool
  | .multi _ _ _ => true
  | .single _    => false

/-- `verifyChain` with the ROOT frame named separately from the verifying peer.

§1.4's PD-2 presented-authority arm needs this: the credential it evaluates is
minted by the TARGET peer, so root-trust is relaxed away from the local peer. The
shell already expresses that by resolving `RootAuthority.single isLocal` against
the ROOT peer rather than the local one, so the single-sig case needs nothing here.

What DOES need saying is the quorum case. A MULTI-SIGNATURE ROOT IS ONLY EVER VALID
LOCALLY (§1.4, 0.8.2.19): *minted by the target* means the target SOLELY minted it,
and a K-of-N root is a GROUP's authority — its co-signers authorized it too.
Verifying the quorum in a foreign frame and accepting it would let any one signer's
target confer the whole group's grant, which is E3/F66's over-acceptance. §5.5's M6
also requires the LOCAL peer in the signer set, so the quorum arm has no meaning in
a foreign frame even on its own terms.

A WRAPPER, NOT A NEW CLAUSE IN `verifyChain`. That function and `multiSigRootOk`
are T5a proof surfaces: the transitivity theorem and the arm-characterization lemmas
below depend on their exact shape, so adding an arm would re-derive all of them to
prove a property that is not about chain walking at all. The guard is expressible
outside, and outside is where it goes. -/
def verifyChainRootedAt (rc : ResolvedChain) (localPeer : String) (now : UInt64)
    (frameIsLocal : Bool) : ChainVerdict :=
  if !frameIsLocal && rootIsMultiSig rc.rootAuthority then .deny
  else verifyChain rc localPeer now

/-- Post-0.8.3.33 -I DRAFT 1 (§1.4 PD-2, *"The presented credential MUST be verified"*): the
sender's PROVENANCE check on a credential the target minted — *"the capability chain verifies
(§5.5); its ROOT is a single-signature root whose granter resolves to the target peer"* — and
NOTHING the target alone can judge: no `now` parameter, because the credential's expiry is the
target's (-I §6: an expired credential the target minted is SENT). `walkUntimed` keeps every
structural test of the walk: per-link signature, linkage, `grant_subset` attenuation (an
unreadable grant on a delegated link fails it), §5.7 caveats, CAP-6a representability (a
malformed temporal field is a malformed chain, not an expiry). A WRAPPER for the reason
`verifyChainRootedAt` is one: `verifyChain` and `walk` are T4/T5a proof surfaces. -/
def provenanceVerdict (rc : ResolvedChain) (localPeer : String) (frameIsLocal : Bool) : ChainVerdict :=
  if !frameIsLocal && rootIsMultiSig rc.rootAuthority then .deny
  else if !rootAuthorityOk rc.rootAuthority then .deny
  else walkUntimed localPeer 0 rc.links

/-- §4.10(b) structural pre-check: does the chain exceed the max depth (64)?
Purely structural (counts links), gated BEFORE the authz walk so an over-deep
chain reports `400 chain_depth_exceeded`, distinct from a `403` authz denial
(arch v7.75 ruling). An unreachable parent is NOT a depth problem — the shell
truncates the resolved chain there, and the walk denies it (403). -/
def chainExceedsDepth (rc : ResolvedChain) : Bool := rc.links.length > 65

-- ── §5.2 dispatch-authz gate (the v7.73 §3.2.3 boundary) ─────────────────────

def firstSegment (uri : String) : String :=
  let u := if uri.startsWith "/" then (uri.drop 1).toString else uri
  match splitSegs u with | seg :: _ => seg | [] => u

def isPeerId (seg : String) : Bool :=
  seg.length ≥ 46 && seg.all base58Char

/-- `validate_absolute_path`'s 0.8.3.21 arm (§5.4), narrowed by P-3 of the post-0.8.3.23
proposal: an absolute path whose first segment is a peer-id (`is_peer_id`) that DECODES
with a key_type that HAS A DECLARED FORM (§1.5's canonical-form table, Reserved codes
included) and another hash_type names no peer, and the path is invalid (`400 invalid_path` at every call site). This is the arm the text
reaches only AFTER `is_peer_id` passes, so it is guarded by `isPeerId` here. Used by
`pathFlexOk` (resource targets); inbound dispatch runs the whole function,
`validateAbsolutePath` (R1, 2026-10-02), so no `isPeerId` guard differs there. -/
def nonCanonicalPeerSegment (path : String) : Bool :=
  path.startsWith "/" &&
  (let seg := firstSegment path
   isPeerId seg && EntityCore.PeerId.nonDeclaredFormSegment seg)

/-- §5.4 `canonicalize` over a STRING, total: the reserved relative forms (`./`, `../`)
and the bare peer wildcard (`*/`) yield `NEVER_MATCH` (`/never-match`); an absolute
path passes through; a peer-relative one is rooted at `/{localPeer}/`. -/
def canonicalizePath (localPeer path0 : String) : String :=
  -- D-15: normalize first (the identity on everything but `entity://…`).
  let path := normalizeUri path0
  if path.startsWith "./" || path.startsWith "../" || path.startsWith "*/" then "/never-match"
  else if path.startsWith "/" then path
  else "/" ++ localPeer ++ "/" ++ path

/-- §5.4 `validate_absolute_path`, EVERY arm: absolute; the first segment (of
`split(path[1:], "/")`, so `//x` has an EMPTY first segment) `is_peer_id`; and a first
segment that decodes as a peer-id whose key_type has a declared form is in that form (P-3;
a key_type with no declared form passes on `is_peer_id` alone). `NEVER_MATCH` fails by
construction (`never-match` is not a peer-id). `true` = ok. -/
def validateAbsolutePath (path : String) : Bool :=
  -- post-0.8.3.29 DRAFT 2, D-16: §1.4's path rules FIRST (`pathRulesHold`), then the
  -- absolute-path and first-segment tests. Its callers answer `400 invalid_path`.
  pathRulesHold path &&
  path.startsWith "/" &&
  (let seg := (((path.drop 1).toString.splitOn "/").head?).getD ""
   isPeerId seg
   -- P-3 (post-0.8.3.23 proposal): the DECLARED form, never `isCanonicalPeerId`.
   && !EntityCore.PeerId.nonDeclaredFormSegment seg)

/-- §1.4 `dispatch_path`: normalize, canonicalize, validate. `none` = `400 invalid_path`. -/
def dispatchPath (localPeer uri : String) : Option String :=
  let c := canonicalizePath localPeer (normalizeUri uri)
  if validateAbsolutePath c then some c else none

/-- §5.2 `NO_PEER` (post-0.8.3.30 D DRAFT 2 item 1): what `extract_peer` answers for a uri
`dispatch_path` refuses. It is NOT a peer-id (`!` is outside base58), so `isCanonicalPeerId`
refuses it and §3.6's "a comparand that is not a peer-id satisfies no grant" makes every
`peers` comparison against it a DENY (`peersMatch`), whatever the scope says. -/
def noPeer : String := "!no-peer"

/-- §5.2 `extract_peer`, the D DRAFT 2 pseudocode (F195):
```
canonical = dispatch_path(uri, local_peer_id)   ; §1.4 — the SAME parser the dispatch chain uses
if canonical is error: return NO_PEER
return split(canonical[1:], "/")[0]
```
A peer-relative uri targets the local peer because canonicalization qualifies it; a uri
`dispatch_path` refuses (`entity://X/...`, X not a peer_id) targets NO peer and is never read
as local. BEFORE (to 2026-11-01): the first segment if `isPeerId`, else `localPeer` — a
refused uri fell back to LOCAL, and `dispatch-outbound` then rewrote that to the caller. -/
def extractPeer (localPeer uri : String) : String :=
  match dispatchPath localPeer uri with
  | none => noPeer
  | some canonical => (((canonical.drop 1).toString.splitOn "/").head?).getD noPeer

/-- §5.2 `effective_targets`' set, as one function the authorizer (`checkResourceScope`)
and the handler (`effectiveTargets`) share — §5.2: "THE AUTHORIZER AND THE HANDLER MUST
BOTH DERIVE THEIR SUBJECT FROM THIS ONE FUNCTION". F156's arm first: an unmatchable caller
exclude covers every target. -/
def effectiveSurvivors (localPeer : String) (targets callerExcl : List String) : List String :=
  if callerExcl.any (fun x => canonSegs localPeer x == neverMatch) then [] else
  targets.filter (fun t =>
    !(callerExcl.any (fun x => matchesSegNM (canonSegs localPeer t) (canonSegs localPeer x))))

/-- A pattern target ends in `*` (§5.2: "Pattern targets (ending in *)"). -/
def isPatternSegs (ct : List String) : Bool :=
  (ct.getLast?.map (fun s => s.endsWith "*")).getD false

/-- §5.2 `is_pattern` over segments: the path contains `*`. -/
def segsArePattern (p : List String) : Bool := p.any (fun s => s.contains '*')

/-- §5.2 `after_peer` over canonical segments: `p` without its first segment. `/*` (one
segment, a pattern for every path of every peer) gives `*`, every path; any other one-segment
path gives the EMPTY STRING `""`, which is the one-segment list `[""]` (`"".splitOn "/"`), the
spelling a relative `""` has everywhere else in this model. (Bare `*` never reaches here:
`canonSegs` roots it in its frame.)

BEFORE (until 2026-11-27): `[_] => []`, the empty LIST. `matchesLit [] ["*"]` is `false` where
§5.4's `matches_pattern("", "*")` is `true`, so `/ab*` against `/*/*` answered DISJOINT where the
text answers overlap — false more often than the spec, the direction `patternsOverlapSegs`
MUST NOT err in (no concrete path matches both, so nothing was over-granted; the contract was
still broken). -/
def afterPeerSegs : List String → List String
  | ["*"] => ["*"]
  | [_] => [""]
  | _ :: rest => rest
  | [] => []

/-- §5.2 `strip_wildcard` then `starts_with`, over the STRING each segment list spells (the
segments joined by `/`), as the pseudocode compares them: a character-prefix sibling
(`/{P}/sec/*` against `/{P}/secret/*`) answers true — the permitted direction. -/
def prefixesOverlap (a b : List String) : Bool :=
  let strip (p : List String) : List String := if p.getLast? == some "*" then p.dropLast else p
  let pa := "/".intercalate (strip a)
  let pb := "/".intercalate (strip b)
  pa.startsWith pb || pb.startsWith pa

/-- `patterns_overlap` after the peer step: both operands relative to the first segment. A
concrete operand is matched exactly — by `matchesLit`, the matcher §5.4 applies to a relative
remainder (no `/*/` arm: a remainder does not begin with `/`); otherwise one prefix contains
the other. Not recursive: what follows `after_peer` no longer begins `/*/`.
BEFORE (until 2026-11-27, K2): `matchesSeg`, whose (then every-position) wildcard read a
remainder's leading `*` as a peer wildcard — answering true more often, the permitted
direction, but not the text's function. -/
def patternsOverlapTail (a b : List String) : Bool :=
  if !segsArePattern a then matchesLit a b
  else if !segsArePattern b then matchesLit b a
  else prefixesOverlap a b

/-- §5.2 `patterns_overlap` (0.8.3.36, -M): true if some concrete path could match both. THE
ERROR DIRECTION IS THE CONTRACT — a wrong true over-refuses, a wrong false skips a grant exclude
in `checkResourceScope`'s pattern arm — so this MAY answer true more often than the spec's
function and MUST NOT answer false more often.
  1. A concrete operand: it overlaps a pattern exactly when the pattern matches it (§5.4).
  2. A `/*/` operand on either side (first segment `*` with more after it): compare what
     follows each operand's first segment (`afterPeerSegs`), the step `matchesSeg` takes, so
     the two cannot disagree on `/*/` — and, as there, the remainders compare with
     `matchesLit`: an interior `*` is literal (`/{P}/*/x` against `/{P}/q/*` is DISJOINT).
  3. Otherwise: one fixed prefix contains the other, compared as strings.
BEFORE (until 2026-11-27): step 3 alone, and over SEGMENT prefixes. `/*/secret` against
`/{P}/secret` share no prefix, so the exclude was skipped (the -M hole); `/{P}/a` against
`/{P}/a/*` overlapped although `/*` gives a subtree no bare-prefix self-match; and
`/{P}/sec/*` against `/{P}/secret/*` answered false where the text answers true. -/
def patternsOverlapSegs (a b : List String) : Bool :=
  let peerWild (p : List String) : Bool := match p with | "*" :: _ :: _ => true | _ => false
  if !segsArePattern a then matchesSeg a b
  else if !segsArePattern b then matchesSeg b a
  else if peerWild a || peerWild b then patternsOverlapTail (afterPeerSegs a) (afterPeerSegs b)
  else prefixesOverlap a b

/-- §5.2 `check_resource_scope`, the pseudocode whole (K-33 follow-up, 2026-10-20), under the
§PR-8 frame split: the request TARGET + caller EXCLUDE stay on the local frame; the GRANT's
resource patterns canonicalize on the GRANTER frame. Until then this was the "concrete-target
subset": it skipped caller-excluded targets inline (a second derivation of the effective set),
never ran `validateAbsolutePath` on a concrete target — so F164's `/not-a-peer-id/x` passed
scope and reached the store as `404` where the text and the reference answer `403` — and had
no pattern arm. -/
def checkResourceScope (localPeer granterPeer : String) (resource : Value) (s : Scope) : Bool :=
  let targets := match mapGet resource "targets" with | some a => textList a | none => []
  let callerExcl := match mapGet resource "exclude" with | some a => textList a | none => []
  let coveredLocal (pats : List String) (ct : List String) : Bool :=
    pats.any (fun p => matchesSegNM ct (canonSegs localPeer p))
  let coveredGrant (pats : List String) (ct : List String) : Bool :=
    pats.any (fun p => matchesSegNM ct (canonSegs granterPeer p))
  -- An unmatchable GRANT exclude excludes everything (0.8.2.21) — PER TARGET, inside the
  -- loop, as the pseudocode places it: first test in each arm's grant-exclude loop. Until
  -- 2026-10-24 it ran once BEFORE the loop and an empty `targets` returned false; §5.2
  -- loops over effective_targets and returns true when there is nothing to check, and
  -- the reference's CheckResourceScope does the same (PT CRS12, CRS13).
  (effectiveSurvivors localPeer targets callerExcl).all (fun tgt =>
    let ct := canonSegs localPeer tgt
    -- Concrete targets are validated at the protocol boundary, the verdict consumed.
    if !isPatternSegs ct && !validateAbsolutePath (canonicalizePath localPeer tgt) then false
    else if !coveredGrant s.incl ct then false
    else if isPatternSegs ct then
      -- every grant exclude overlapping the pattern must be covered by a caller exclude
      s.excl.all (fun ge =>
        let cge := canonSegs granterPeer ge
        cge != neverMatch && (!patternsOverlapSegs ct cge || coveredLocal callerExcl cge))
    else
      -- concrete target: a NEVER_MATCH grant exclude refuses before matches_pattern
      s.excl.all (fun ge =>
        let cge := canonSegs granterPeer ge
        cge != neverMatch && !matchesSegNM ct cge))

/-- Post-0.8.3.25 rev 4 S-13, the `constraints` half: every key of a grant entry's
`constraints` map is one the TARGET handler declares (`constraint_keys`, §3.6
`system/handler` as rev 4 amends it). `constraints` is a restriction-bearing container,
so an undeclared key makes the entry UNREADABLE for that handler — it is skipped, exactly
as an entry failing `grant_readable` is, and its siblings still count (a grant is a
union). A non-text key is never declared. An ill-typed `constraints` (`none`) is
`grant_readable`'s to refuse, not this predicate's. Built-in handlers declare none. -/
def constraintsDeclared (declared : List String) (g : Grant) : Bool :=
  match g.constraints with
  | none => true
  | some kvs => kvs.all (fun kv =>
      declared.any (fun k => (EntityCore.Codec.encode (.text k)).data.toList == kv.1))

/-- §5.2's scope-matching inner loop, ONE grant against ONE target tuple — shared by
`checkPermission` (the tuple extracted from an EXECUTE) and `checkGrantCovers` (supplied
directly), as the pseudocode permits. Order as written: `grant_readable`,
`constraints_declared`, operations, handlers, `peers` (absent = `{include: [local_peer_id]}`,
and a target that is not a canonical peer-id satisfies nothing), then resources when present. -/
def grantCoversTuple (localPeer granterPeer operation handlerPattern targetPeer : String)
    (resource : Option Value) (declaredKeys : List String) (g : Grant) : Bool :=
  g.wellTyped
  && constraintsDeclared declaredKeys g
  && matchesScope localPeer operation g.operations .id
  && matchesScope localPeer handlerPattern g.handlers .path
  && peersMatch localPeer targetPeer (g.peers.getD { incl := [localPeer], excl := [] })
  && (match resource with
      | none => true
      | some r => checkResourceScope localPeer granterPeer r g.resources)

/-- §5.2 dispatch authorization gate. `granterPeer` is the §PR-8 frame for the
cap's resource patterns; every other dimension stays local. `declaredKeys` is the
target handler's `constraint_keys` (S-13 rev 4; none for a built-in). -/
def checkPermission (localPeer granterPeer : String)
    (exec token : Entity) (handlerPattern : String) (declaredKeys : List String := []) : Verdict :=
  let operation := (textField exec "operation").getD ""
  let uri := (textField exec "uri").getD ""
  let targetPeer := extractPeer localPeer uri
  let resource := field exec "resource"
  if (grantsOfToken token).any
      (grantCoversTuple localPeer granterPeer operation handlerPattern targetPeer resource declaredKeys)
  then .allow else .deny

/-- Core -G Amendment 1 G4 (§5.2, after `check_permission`'s pseudocode) `[MUST]`: *"A handler
decides from the grant entry dispatch matched"*. When `checkPermission` allows a request, the
entry it matched is the FIRST entry of the presented capability's `grants`, in order, that
passes every test of its loop — `grantCoversTuple`, the same predicate, over the same list, in
the same order, so this is `some` exactly when `checkPermission` answers `.allow`. Answers the
RAW entry (a `Value`), so a handler that applies a grant's `allowances` or `constraints` reads
that entry's own. Dispatch carries it in `DispatchCtx.matchedGrant`. Any further decision a
handler makes from the caller's grants goes through `checkPermission`, `checkGrantCovers` or
`checkPathPermission`, never by matching grant fields itself. (No handler of this peer applies
`allowances` or `constraints` today; the entry is exposed for the first that does.)
A separate function rather than a change to `checkPermission`, which is a proof surface
(`checkPermission_no_grants_deny`). -/
def matchedGrantEntry (localPeer granterPeer : String)
    (exec token : Entity) (handlerPattern : String) (declaredKeys : List String := []) : Option Value :=
  let operation := (textField exec "operation").getD ""
  let uri := (textField exec "uri").getD ""
  let targetPeer := extractPeer localPeer uri
  let resource := field exec "resource"
  let entries : List Value := match field token "grants" with | some (.array l) => l | _ => []
  entries.find? (fun v =>
    grantCoversTuple localPeer granterPeer operation handlerPattern targetPeer resource declaredKeys (parseGrant v))

/-- Core -H H1 (§5.5 `verify_capability_chain`, the M3 loop's FIRST test, post-0.8.4 -H DRAFT 1)
`[MUST]`: *"Every entity a chain collects is a `system/capability/token`"* — the presented
capability AND every parent fetched by hash. One that is not is refused at the chain step, `403
capability_denied`, with M3's structural checks and before any signature, at every caller: a
request's chain (`verifyRequest`), stored authority (`storedAuthorityVerdict`, §6.5), and §1.4's
presented-authority arm (`targetMintedPeersRelaxation`). The signature rule (§7.3) separates
entities by type, which is inside the hashed bytes; read without its type, a signature over any
entity the granter signed for another purpose would verify as a delegation.
-H Amendment 1 (§10): **exact** — a STRING comparison of the link's `type`. A type that
`extends` `system/capability/token` (§2.9) is not one, and type conformance (§2.11) is not this
test: no definition is resolved and no `extends` is followed (this peer has no is-a resolver, and
none may be added here).
BEFORE (until 2026-12-07): no caller tested any link's type, so a `primitive/any` entity
carrying a token's fields, signed by a holder, was that holder's delegation. -/
def chainLinksAreTokens (chain : List Entity) : Bool :=
  chain.all (·.typ == "system/capability/token")

/-- Core 0.8.4.11 §5.5 `verify_capability_chain`, the M3 loop's NEVER_MATCH pass (§5.4: *"a
capability carrying an unmatchable PATH-SCOPE pattern is INVALID [MUST]"*): `true` when some
grant of `e` carries a `handlers` or `resources` pattern, include or exclude, that canonicalizes
to `NEVER_MATCH`. Read exactly as the pseudocode walks it: `grants` absent or not an array → no
grants; a grant that is not a map, a scope that is not a map, and a pattern that is not a text
string are skipped (other steps judge their shape); an `include`/`exclude` that is not an array
contributes no pattern. `operations` and `peers` are id-scope and are NOT scanned (§5.4: *"It
does NOT reach `operations` or `peers` [MUST]"*). Whether a pattern canonicalizes to the
sentinel does not depend on the frame (§5.4), so `localPeer` is the frame the text names. -/
def grantsCarryUnmatchablePattern (localPeer : String) (e : Entity) : Bool :=
  let unmatchable : Value → Bool
    | .text p => canonSegs localPeer p == neverMatch
    | _ => false
  let listUnmatchable : Option Value → Bool
    | some (.array ps) => ps.any unmatchable
    | _ => false
  match field e "grants" with
  | some (.array gs) => gs.any (fun g =>
      match g with
      | .map _ => ["handlers", "resources"].any (fun dim =>
          match mapGet g dim with
          | some scope@(.map _) =>
              listUnmatchable (mapGet scope "include") || listUnmatchable (mapGet scope "exclude")
          | _ => false)
      | _ => false)
  | _ => false

/-- §3.6 M3, structural validity of one collected entity (§5.5 `verify_capability_chain`'s
structural pass, *"for entity in chain: ... if entity.data.granter is a multi-granter: if
entity.data.parent is not null: return DENY; if len(multi.signers) < 2 ...; if
has_duplicates(multi.signers) ...; if multi.threshold < 2 or multi.threshold >
len(multi.signers): return DENY"*). `true` for a single-signature granter (anything that is not a
map: other steps judge it). A multi-granter whose `signers` is not an array of byte strings, or
whose `threshold` is not a `primitive/uint`, cannot satisfy M3's tests and is refused here too
(fail closed; the text types both, §3.6). Signers are compared by their bytes.

-K K2 (core 0.8.4.13 §5.2 *The order*, the chain step's pass (1)): M3 is a STRUCTURAL test, so it
runs over every link before pass (2), the format of every address (`400
unsupported_content_hash_format`). BEFORE (until 2026-12-09): M3 was read only at root trust
(`rootAuthorityOk`'s `multiSigRootOk`) and off-root by `walk`, both after the format pass, so a
root with `threshold: 1` whose leaf's granter was under an unrun format answered the format's
`400` instead of `403 capability_denied`. -/
def m3Valid (e : Entity) : Bool :=
  match field e "granter" with
  | some g@(.map _) =>
      let parentNull := match field e "parent" with
        | none | some .null => true
        | some _ => false
      let signers : Option (List ByteArray) := match mapGet g "signers" with
        | some (.array xs) => xs.foldr (fun x acc => match x, acc with
            | .bytes b, some r => some (b :: r)
            | _, _ => none) (some [])
        | _ => none
      let threshold : Option Nat := match mapGet g "threshold" with
        | some (.uint t) => some t.toNat
        | _ => none
      match signers, threshold with
      | some ss, some t =>
          let rec distinct : List ByteArray → Bool
            | [] => true
            | b :: rest => !(rest.any (baEq b ·)) && distinct rest
          parentNull && 2 ≤ ss.length && distinct ss && 2 ≤ t && t ≤ ss.length
      | _, _ => false
  | _ => true

/-- §5.5 `verify_capability_chain`'s structural pass over EVERY collected entity — the M3 loop
that runs with M3's structural checks and before any signature, `403 capability_denied` on any
failure: the link is exactly a `system/capability/token` (-H H1, `chainLinksAreTokens`), its
multi-granter (if any) passes M3 (`m3Valid`, -K K2, 0.8.4.13), and no grant of it carries a `handlers`/`resources` pattern that canonicalizes to `NEVER_MATCH` (core
0.8.4.11, `grantsCarryUnmatchablePattern`). The ONE function every chain-verification caller
runs — a request's chain (`verifyRequest` and `chainOutcomeOf`), stored authority
(`storedAuthorityVerdict`, §6.5), §1.4's presented-authority arm (`targetMintedPeersRelaxation`)
and `chainVerdictOf` — so none can skip one half.
BEFORE (until 2026-12-08, K-08r-1): only the type test ran here; a link whose `resources`
exclude was `*/secret` verified, and the exclude carved out nothing — the grant was wider than
its author wrote. -/
def chainStructurallyValid (localPeer : String) (chain : List Entity) : Bool :=
  chainLinksAreTokens chain && chain.all m3Valid && !chain.any (grantsCarryUnmatchablePattern localPeer)

/-- §5.2 `check_grant_covers` (0.8.3.42 names it at `revoke` and `configure`, §6.2 *`revoke`
and `configure` are authorized on the path they write*; §6.14 SHOULD expose it). The target
tuple is supplied directly rather than extracted from an EXECUTE: `handlerPath` is the URI the
dispatch would target, used both as the handler pattern and to extract the target peer;
`resource` MAY be absent (the resource dimension is then unchecked). `frame` is
`frame_of(capability, local_peer_id, ctx)` as the caller resolved it — `none` (did not
resolve) DENIES, as the pseudocode's `if frame is null: return DENY`. `declaredKeys` is the
`constraint_keys` of the handler `handlerPath` names on this peer (`[]` for a built-in, and
for a handler this peer does not hold — a remote one included, §5.6).

UNLIKE `checkPermission`, NOTHING UPSTREAM GUARANTEES THE CAPABILITY: an absent one, or one
that is not a `system/capability/token`, DENIES (*"an absent capability has no grants — fail
closed (0.8.3.19)"*). The scope loop is `checkPermission`'s own (`grantCoversTuple`), which
the pseudocode permits (*"MAY share the scope-matching inner loop"*), so the two cannot drift.
BEFORE (until 2026-12-07): `revoke` and `configure` called `checkPermission` on a synthetic
EXECUTE probe — the same loop, but an absent capability ALLOWED (read as the peer's own call),
a non-token entity carrying `grants` was read as one, and an unresolved frame fell back to the
local peer. -/
def checkGrantCovers (localPeer handlerPath operation : String) (resource : Option Value)
    (capability : Option Entity) (frame : Option String) (declaredKeys : List String := []) : Verdict :=
  match capability, frame with
  | some cap, some granterPeer =>
    -- -H H2: "decodable as a capability" includes its type, exactly `system/capability/token`
    -- (§5.5; -H §10: a string compare, never through `extends`).
    if cap.typ != "system/capability/token" then .deny else
    let targetPeer := extractPeer localPeer handlerPath
    if (grantsOfToken cap).any
        (grantCoversTuple localPeer granterPeer operation handlerPath targetPeer resource declaredKeys)
    then .allow else .deny
  | _, _ => .deny

-- ── §5.2 effective targets and §6.3 check_path_permission ────────────────────

/-- §5.2's effective target list (0.8.2.20): the caller's own `resource.exclude`
removes entries from the request BEFORE anything else looks at it.

Survivors come back in the caller's OWN SPELLING, not canonicalized — 0.8.2.21 is
explicit that `effective_targets` yields raw survivors, and the distinction is
load-bearing because the value flows on to the store lookup, which canonicalizes
for itself.

The `Bool` says whether a `resource` was present AT ALL. An ABSENT resource and a
resource whose every target was excluded are different inputs to §3.3 — the first
is "no resource", the second is an empty effective list — and for a
resource-OPTIONAL operation 0.8.2.24 (N7) makes them DIFFERENT REQUESTS with
different answers, not merely different inputs to one.

THE PAIR IS THE NON-LOSSY PROJECTION §3.3 REQUIRES [MUST] (0.8.2.25, N11): "where
an implementation projects resource.targets onto the effective set ahead of the
handler, that projection MUST NOT be lossy about its own emptiness — narrow when
narrowing leaves something, and retain the raw pair when narrowing would empty it."
A function returning only a list cannot satisfy that: collapsing `[qA] exclude
[qA]` to `[]` deletes the two-empties discriminator before any handler can read it,
and the handler's refusal arm becomes dead code that only a WIRE drive can detect.

A `targets` key PRESENT but not an array reads as PRESENT-and-empty, never as
absent: reading it as absent answers it with the ABSENT case, which for `get` is the
whole root listing — wider than the request, which is the answer §3.3 forbids. -/
def effectiveTargets (localPeer : String) (exec : Entity) : List String × Bool :=
  match field exec "resource" with
  | some r@(.map _) =>
    match mapGet r "targets" with
    | none => ([], false)
    | some targetsV =>
      let targets := textList targetsV
      let callerExcl := match mapGet r "exclude" with | some a => textList a | none => []
      -- 0.8.3.29 F156: AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET. FIRST, before any
      -- target is tested: `matchesSegNM` is false on `NEVER_MATCH`, so without this arm the
      -- exclude is ignored and the operation is wider than the request. An inbound request
      -- never reaches here with one (§6.5 admission refuses it); in-process sub-dispatch can.
      -- The set is empty: §3.3's narrowed-to-empty (`resource` PRESENT).
      -- (This SUPERSEDES the 0.8.2.21 reading this site used to carry — the caller arm here
      -- was fail-OPEN on the sentinel and the target SURVIVED. §5.4's table now rules this
      -- site as the fifth: the sentinel covers every target. `is_covered_by` elsewhere, the
      -- per-entry listing filter, is unchanged.) The arm lives in `effectiveSurvivors`,
      -- shared with `checkResourceScope`.
      (effectiveSurvivors localPeer targets callerExcl, true)
  | _ => ([], false)

/-- §6.3's handler-level path check.

IT IS NOT A SECONDARY CHECK (§5.2, 0.8.2.20). It is the enforcement wherever the
subject is derived after dispatch, and the dispatch-level check can be made VACUOUS
by caller-controlled input: a caller who excludes the one target its capability does
not cover removes that target from `checkPermission`'s view entirely, and a handler
that then acts on it has authorized nothing.

FOUR DIMENSIONS, ONE GRANT (core -G G1, post-0.8.4, DRAFT 1). `peers` is matched against
`local_peer_id` in the same grant as `handlers`, `operations` and `resources`, after
`operations` and before `resources`, by the same matcher `checkPermission` uses
(`peersMatch`: readability, canonical peer-id, id-scope match); absent is the default
`{include: [local_peer_id]}`, not a skip (§3.6). A path check touches THIS peer's tree, so
the peer under test is the local peer on every dispatch class (a path under a foreign
peer-id prefix is local namespace, *Peers vs resources*), and §6.8's Dimension-4
relaxation is outbound-only and never reaches here.
BEFORE (until 2026-12-07): THREE DIMENSIONS, NOT FOUR — `peers` was not consulted, read as
"the path is local by construction" — so a grant scoped to another peer (`peers: {include:
[Q]}`) authorized this peer's paths whenever a sibling grant passed dispatch: listed, and
read or written with `resource` omitted (-G §1). Every path decision in this peer calls this
function (`checkCallerPath`, the listing filter via `entryVisible`, row 2 via `ownWriteOk`,
the serve bound as `checkCallerPath`'s ceiling), so each inherits G1 through the call.

THE TARGET PATH IS IN THE LOCAL FRAME; A PRINCIPAL'S `grant.resources` ARE IN ITS
GRANTER'S (post-0.8.3.25 rev 14 §5, F93 — superseding the reading this note used to give,
that §6.3's signature passes `local_peer_id` for both). §5.5a canonicalizes a capability's
resource patterns against its granter on every surface a target path is matched; the serve
bound and a handler's own grant are granted by the local peer and keep the local frame
(`resourceFrame = none`).

There is no caller-exclude set here: the subject is a single concrete path and the
caller's exclusions were already applied in DERIVING it, so every grant exclude
covering the subject denies — which `matchesScope` already implements, including
0.8.2.21's sentinel rule, so this is three calls to it and nothing else.

An empty `resources.include` is a legal grant shape (§5.2: handlers that touch no
tree paths) and DENIES every path, which is what that note says it should: `any`
over an empty include list is false. A malformed path canonicalizes to the sentinel,
which matches no grant (§5.4), so it falls through to DENY rather than being matched
against anything. -/
/- §6.3 (0.8.3.17): an authority that is null or not decodable as a capability DENIES.
A non-capability entity carrying a covering `grants` array is not authority — the type is
the test, the field alone is not (found on haskell; go and lean had the same gap). -/
def checkPathPermission (localPeer operation path : String) (token : Entity)
    (handlerPattern : String) (declaredKeys : List String := [])
    (resourceFrame : Option String := none) : Bool :=
  -- Post-0.8.3.25 rev 14 §5 (F93): for a PRINCIPAL's capability `grant.resources`
  -- canonicalize against that capability's GRANTER `peer_id` (§5.5a), exactly as
  -- `checkResourceScope` does at dispatch; the target `path` stays in the local frame.
  -- `none` is the local frame — the serve bound and a handler's own grant, which the
  -- local peer granted. Until 2026-10-12 every caller passed the local frame, so a
  -- foreign-granted relative pattern (`app/*`, the granter's `app`) was read as the
  -- LOCAL peer's and a listing showed entries the dispatch check refuses.
  let rf := resourceFrame.getD localPeer
  -- -H H2: "decodable as a capability" includes its type, exactly `system/capability/token`
  -- (§5.5; -H §10: a string compare, never through `extends`).
  token.typ == "system/capability/token" &&
  (grantsOfToken token).any (fun g =>
    g.wellTyped   -- §5.2 `grant_readable`, the same predicate dispatch calls (0.8.3.24, V-3)
    -- S-13 rev 4: the target handler here is the tree handler (built-in, declares no
    -- constraint key), so an entry carrying any `constraints` key is skipped.
    && constraintsDeclared declaredKeys g
    && matchesScope localPeer handlerPattern g.handlers .path
    && matchesScope localPeer operation g.operations .id
    -- -G G1: `peers` against the LOCAL peer, the same grant, `checkPermission`'s matcher.
    && peersMatch localPeer localPeer (g.peers.getD { incl := [localPeer], excl := [] })
    && (!excludeUnmatchable rf g.resources.excl
        && covered localPeer rf path g.resources.incl
        && !covered localPeer rf path g.resources.excl))

/-- §6.3's `check_caller_path` (0.8.3.1; ceiling 0.8.3.2): §6.8 ROW 1, an access that
serves a caller's request. TWO authorities, ONE frame — `check_path_permission` on the
PRINCIPAL's capability, then on the CEILING (the handler's serve bound, a `grants`
list), both with the same `handlerPattern` (the handler that OWNS the operation).
"A single `check_path_permission` call on either set alone is not row 1": on the
principal alone it omits the ceiling; on the handler's grant alone it is the
substitution §6.8 forbids.

The ceiling is wrapped as a token-shaped entity only so `checkPathPermission` can read
it; it is never signed, never stored, and confers nothing (its hash is empty). -/
def checkCallerPath (localPeer operation path : String) (principal : Entity)
    (ceiling : List Value) (handlerPattern : String) (principalFrame : Option String := none) : Bool :=
  checkPathPermission localPeer operation path principal handlerPattern [] principalFrame
  && checkPathPermission localPeer operation path
       { typ := "system/capability/token", data := .map [(.text "grants", .array ceiling)],
         hash := ByteArray.empty } handlerPattern

-- ── §1.4 PD-2: outbound sub-dispatch authorization ───────────────────────────

/-- Strip the §1.4 scheme and leading peer segment, answering the PEER-RELATIVE path.

§1.4 admits three spellings of one address — `system/tree`, `/{peer}/system/tree`
and `entity://{peer}/system/tree` — and §1.4's PD-2 block requires Dimension 1's
handler pattern to be the target uri's peer-relative path, because a grant names
HANDLERS and a handler pattern never carries a peer segment. Matching a grant
against the absolute or schemed form matches nothing, silently, which reads at the
wire as an authority refusal.

The first segment is dropped ONLY when it is a peer_id. A peer-relative
`system/protocol/connect` must not lose `system` — the standing defect on
`smalltalk` and `forth`, where an unconditional strip made every self-minted grant
unusable while the handshake stayed green. -/
def peerRelativeOf (uri : String) : String :=
  let p := normalizeUri uri
  if !p.startsWith "/" then p
  else
    match splitSegs (p.drop 1).toString with
    | seg :: rest => if isPeerId seg then String.intercalate "/" rest
                     else String.intercalate "/" (seg :: rest)
    | []          => p

/-- Store key of a handler's OWN grant (§6.8: `system/capability/grants/{pattern}`),
tolerant of the pattern arriving absolute or peer-relative.

§6.6's tree walk answers an ABSOLUTE pattern because store keys are absolute, while
the grant path is built from the PEER-RELATIVE one. The two are one segment apart
and concatenating the wrong one yields a doubled peer segment whose lookup misses —
which fails closed as "no handler grant" and is indistinguishable, at the wire, from
a genuine authority refusal. -/
def grantPathFor (localPeer pattern : String) : String :=
  let pfx := "/" ++ localPeer ++ "/"
  let rel := if pattern.startsWith pfx then (pattern.drop pfx.length).toString else pattern
  "/" ++ localPeer ++ "/system/capability/grants/" ++ rel

/-- §1.4's PD-2 gate: `check_permission` run before a locally-originated
sub-dispatch LEAVES the peer, with all four dimensions applied.

ONE GATE AND ONE EXEMPTION, in §1.4's own words:

* the EXECUTING HANDLER'S GRANT decides all four dimensions (§6.8), evaluated in
  the LOCAL frame, with Dimension 1's pattern the target uri's PEER-RELATIVE path;
* a capability MINTED BY THE TARGET PEER naming this peer as `grantee` (its chain
  verifying) relaxes Dimension 4 (`peers`) AND ONLY DIMENSION 4, to the TARGET
  (post-0.8.3.33 -I I1; until 2026-11-19: to the peers that capability covers). What the
  credential covers, its expiry and its revocation are the target's to decide on arrival.

*"The target answers WHERE; the handler's grant answers WHAT."* A credential is NOT
a grant: with no handler grant there is nothing to supply Dimensions 1-3, so the
sub-dispatch is refused however good the credential is. That is the COMPOSE, and the
BYPASS it is distinguished from is a peer that treats the credential as a standalone
authorizer and steers past its own grant — §6.8's confused-deputy substitution. Both
obvious vectors agree under either reading (sources agree → allow, no source →
refuse), so the only input that separates them is a VALID credential presented to a
handler whose own grant does NOT cover the request, which MUST refuse.

`relaxTo` is the peers scope the credential earned, already decided by the shell
(which owns resolution and the clock); `none` is both the ambient arm and a
credential that failed any clause. A credential failing verification relaxes NOTHING
and the handler grant gates unrelaxed — it does not turn the verdict into an error.

PURE and TOTAL: every resolution the decision needs has been done by the caller, so
this is a function of the grant, the request and one already-computed relaxation. -/
def checkOutboundSubDispatch
    (localPeer targetPeer handlerPattern operation : String)
    (handlerGrant : Entity) (resource : Value) (relaxTo : Option Scope) : Bool :=
  let grantOk (g : Grant) : Bool :=
    -- READABILITY FIRST (§5.2 `grant_readable`, 0.8.3.24, V-4): an unreadable handler
    -- grant satisfies nothing, and the credential relaxation below CANNOT rescue it.
    -- Until 2026-10-05 `wellTyped` did not carry the `peers`-value test, which lived
    -- only in `peersMatch`, so `peersMatch g.peers || peersMatch relaxTo` let a
    -- target-minted credential satisfy Dimension 4 for a grant whose own `peers` was
    -- unreadable (`{include:["garbage"]}`).
    if !g.wellTyped then false else
    matchesScope localPeer handlerPattern g.handlers .path
    && matchesScope localPeer operation g.operations .id
    && checkResourceScope localPeer localPeer resource g.resources
    -- Dimension 4. §5.2's default for an absent `peers` scope is
    -- {include: [local_peer_id]}, so a foreign target fails unless this grant names
    -- it or a target-minted credential relaxes it.
    -- Both scopes run the same three §5.2 steps (0.8.3.21) — the grant's AND the
    -- credential's relaxation: an unreadable relaxation relaxes nothing.
    && (peersMatch localPeer targetPeer (g.peers.getD { incl := [localPeer], excl := [] })
        || (match relaxTo with
            | some s => peersMatch localPeer targetPeer s
            | none   => false))
  (grantsOfToken handlerGrant).any grantOk
end EntityCore.Capability
