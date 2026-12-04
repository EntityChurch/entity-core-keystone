# Sweep recipe — `0.8.3.20` → `0.8.3.23` (tier M1)

**Scope:** tier M1 (`go haskell lean ocaml swift`), after `SWEEP-RECIPE-0.8.3.13-to-0.8.3.19.md` (R-f′…R-T) is
landed on all five, which it is. The other 41 peers are parked by operator direction.

**Text:** `spec-data/v0.8.3.23/` (core `5dc3280b…`, ECF 1.10 `e51d2dc6…`, type system 4.6 `ec4f036c…`). The `.20 → .23`
diff of the core text was read in full for this file, every hunk, not summarized from arch's packets. **Target is
fixed:** arch's `ROUTING-2026-10-02-b-entity-core-go-core-is-held-at-0-8-3-23-build-it-report-what-you-hit-and-tranche-a-is-l2`
holds core at `.23` until the cohort reports. There is no build order across `.21`–`.23`.

**Oracle:** the then-current 797-check set (`b210e9b3…`, go `765b37a`; retired 2026-10-05). **No go oracle has `.21`–`.23` yet**, so every rule
here is invisible to the oracle. A source read of the pinned check set (2026-10-02) found **no check that `.21`
reverses for a generated peer**: its SHA-256-form inputs are local computations (`peer_canon_2`), a hex probe path
(`peer_mut_2`), or the canonical form of `0xFE`/Ed448; its lazy-mint checks send an identity-form id, which `.21`
still accepts. **Expected pinned movement: 0 of 797.** Anything that moves is a finding.
⛔ **CORRECTION (2026-10-02, measured): that prediction was WRONG, and five checks move on all five peers.** The census
read `797 · 342P/336W/5F/114S` on every M1 peer. All five FAILs come from ONE oracle fixture,
`uasFixturePeerID = "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z"` (`universal_address_space.go`), which decodes to
**`key_type 0x00` (Reserved), `hash_type 0x38`**: it was never a peer-id, and it passed `validate_absolute_path` only
because that function tested "Base58, ≥ 46 chars" until `.21`. `.21`'s new arm refuses a first segment that decodes and
is not canonical, so `foreign_namespace_publish_lands_at_absolute_path` is `400 invalid_path` (and its three dependents
are blocked) and `dispatch_inbound_foreign_namespace_refused` gets `invalid_path` where it asserts `invalid_request`.
**The peers apply the text; the fixture is a check-set item for go.** The source read searched for SHA-256-form inputs
only and never asked whether a fixture "peer-id" is a peer-id at all. A unit gate with plants is
the only evidence any rule here landed.

## ⛔ READ FIRST

1. **`.21` is mostly DELETION.** Everything R-T built at `.20` (`canonical_peer_id`, recorded-key resolution, the
   scope-embedded arm, `resolve_peer_scope`'s use of it) comes out. **R-T's case 6 is WITHDRAWN and reverses**
   (arch `-a` §1 case 4): `{include:[X SHA-256]}` → target X canonical is now **DENY**. Delete or invert every R-T
   test; do not leave a test asserting ALLOW on it.
2. **R-x predates `.23`.** §1.11 / ECF §9.2 have required `400 non_canonical_ecf` for the WHOLE non-canonical class
   since `0.8.2.27`. Arch's `-a` §3.1 retracts their own packet that called it optional. A source read of the M1 peers
   found the tag walker as the only `non_canonical_ecf` source: go's decoder already refuses non-minimal ints,
   indefinite lengths and duplicate keys, but they reach `400 invalid_request`. **Drive each member before claiming
   a peer passes it.**
3. **Nothing here is NETWORK.** No generated peer implements `ping`. NETWORK 1.14/1.15 bind nothing on M1.

## The rules

### R-u — one peer-id per identity (`.21`; §1.5, §3.6, §4.6 step 3, §4.7 step 7, §5.2, §5.4, §7.4)

**RULE.** `is_canonical_peer_id(p)` = `decode_peer_id(p)` decodes (§7.4: Base58 → varint `key_type` → varint
`hash_type` → non-empty digest), `key_type` allocated, and `hash_type == canonical_hash_type(key_type)` (Ed25519 →
`0x00`). A value that decodes in any other form is **not a peer-id**:

| where | answer |
|---|---|
| `hello.peer_id` | `400 unsupported_key_type` at §4.7 **step 7** (after protocols 5 and hash_formats 6) |
| `authenticate.peer_id` | `400 unsupported_key_type` at **§4.6 step 3's place**, after the signature (as R-m). Never `401 identity_mismatch`, never `200` |
| a `peers` value at `configure` / `request` / `delegate` | `400 invalid_request` if not `*` and it does not decode; `400 unsupported_key_type` if it decodes non-canonically |
| first segment of an absolute path | `validate_absolute_path` → `400 invalid_path` |
| a `peers` value in a **received** capability, include OR exclude | `peers_scope_readable` false → **that grant satisfies no dispatch** (`continue`) |
| the dispatch **target** | `is_canonical_peer_id(target)` false → **satisfies no grant** (`continue`) |

Then `peers` matching is the id-scope literal match, byte equality. `check_permission`, the PD-2 gate and
`check_grant_covers` (where present) each run, per grant: `peers_scope = grant.peers or {include:[local_peer_id]}`
→ `peers_scope_readable` → `is_canonical_peer_id(target)` → `matches_scope`. **Delete** `canonical_peer_id`, every
recorded-key lookup used only by it, the scope-embedded arm, canonicalize-on-acceptance at the handshake (the stored
`remote_peer_id` is the presented one, which is now always canonical), and any lazy / pending-canonicalization mint
state. Never construct a non-canonical id (`derive_peer_id` only in the canonical `hash_type`).

**EVIDENCE — arch's seven proposal-§4 cases, each at `check_permission` and the PD-2 gate where the case is a
dispatch:** (1) `hello` with an Ed25519 SHA-256-form `peer_id` → `400 unsupported_key_type`; (1b) the same on
`authenticate` with a valid signature → `400 unsupported_key_type`; (2) `{include:["*"], exclude:[Y]}`, target Y
SHA-256 → DENY; (3) received `{include:["*"], exclude:[Y SHA-256]}`, target Z ≠ Y canonical → **DENY**; (4)
`{include:[X SHA-256]}`, target X canonical → **DENY**; (5) `{include:[X]}`, target X, both canonical → **ALLOW**
(positive control); (6) mint (`configure` and `delegate`) with a SHA-256-form `peers` value →
`400 unsupported_key_type`, and with `"foo/*"` → `400 invalid_request`; (7) absolute path whose first segment is
an Ed25519 SHA-256-form id → `400 invalid_path`. **Plus (8):** received `{include:["abc/*"]}` → DENY for every target,
and `{include:["*"], exclude:["/x/y"]}` → DENY for every target (the path-form exclude used to exclude nobody).

**PLANTS:** U1 accept the SHA-256 form at `hello` (1 goes 200/401); U2 skip `peers_scope_readable` on `exclude` only
(3 goes ALLOW); U3 skip the target predicate (2 goes ALLOW); U4 keep a canonicalizing arm (4 goes ALLOW); U5 skip
the form test in `validate_absolute_path` (7 passes); U6 deny everything (5 goes DENY).

**SITES — go (vanguard, 2026-10-02):** `CanonicalHashType` + `IsCanonicalPeerID` in `src/peerid.go` (allocated =
`0x01`/`0x02`/`0x03`; reserved and experimental `0xFE` are not peer-ids here); `ParsePeerID` now refuses an empty digest
(§7.4); `PeerIDFromPublicKey` takes the hash_type from the table — **it chose the form BY KEY SIZE**, so an Ed25519
`system/peer` with a >32-byte key derived the SHA-256 form. `src/peer/peer_scope.go` rewritten: `canonicalPeerID`,
`resolvePeerScope`, `scopeValues`, `peerEntities` DELETED; `peersMatch` = `peersScopeReadable` → `isCanonicalPeerID(target)`
→ `matchesScope`, called from `checkPermission` (lost its `store` parameter) and twice in `checkOutboundSubDispatch`;
`mintPeersRefusal` called from `mintBounded` (request + delegate) and `configure`. Handshake in `handlers.go`: hello
step 7 and authenticate step-3's-place test `isCanonicalPeerID`; `bindsPeerID` (`identity.go`) is now string equality
with the canonical derivation; canonicalize-on-acceptance deleted. `validate_absolute_path`'s arm is
`nonCanonicalPeerSegment` (`capability.go`), used by `pathFlexOK` and `runChain` (dispatch path → `400 invalid_path`,
which skips the foreign-namespace `invalid_request` gate). Tests `src/peer/one_form_test.go` (13, incl. a wire row for
(7)); `target_canonical_test.go` (7) and `peer_scope_test.go` (8) DELETED as withdrawn; `binding_test.go` (4)
inverted. Plants U1–U6 all caught (U1 `TestRuHelloSha256FormIsUnsupportedKeyType`, U2
`TestRuUnreadableExcludeDeniesEveryone`, U3 `TestRuSha256TargetOfExcludedPeerDenies`, U4
`TestRuSha256IncludeDoesNotReachItsPeer`, U5 `TestRuNonCanonicalFirstSegmentIsInvalidPath` + its wire row, U6
`TestRuCanonicalIncludeAdmitsItsPeer` and 17 others). **Not changed, unsure:** `configure`'s Base58 `peer_pattern`
still admits a SHA-256-form string (it is not a `peers` value and §1.5 names no code for it); it can no longer match,
because the seed lookup keys on the canonical remote id.

**SITES — go (reconciliation, 2026-10-02):** R1 — `runChain` (`src/peer/peer.go`) now consumes the WHOLE
`validate_absolute_path` (`validAbsolutePath`, `capability.go`) after `verifyRequest`, before handler resolution; the
pre-auth foreign-namespace gate is guarded on the same predicate. BEFORE: `/foo/system/tree` → `404
handler_not_found`; now `400 invalid_path` (unauthenticated still `401`). R2 — `parseScope` read both sides through
`textElems`, which DROPPED non-text entries and read a non-array side as empty: driven BEFORE, `exclude:[42]`,
`include:["*",42]` and a non-array exclude ADMITTED on all four dimensions at `checkPermission`, the PD-2 gate,
`checkPathPermission` (three dims) and `scopeSubset` attenuation; a non-array include already denied. Now
`scope.illTyped` → `matchesScope`, `checkResourceScope`, `peersScopeReadable`, `scopeSubset` all false. go has no
separate `check_grant_covers`. R3 — `mintPeersRefusal` refuses a non-array `peers` side (`400 invalid_request`; was
200 at `configure`). Tests `dispatch_path_test.go` (2) + `ill_typed_scope_test.go` (2); floor 121 → 125. Plants D1
(old dispatch-path consumption), S1 (no `illTyped`), S1b (no resource guard), S2 (skip non-array side) caught; the
`peersScopeReadable` guard alone is unobservable (`matchesScope` also guards).

**SITES — go (peers subset, 2026-10-02):** `scopeSubset` (`src/peer/capability.go`) now takes the dimension's
`scopeKind` from `grantSubset` and covers through a new `patternCovers` (§5.5a `pattern_covers`): `peers` and
`operations` id-scope (`matchesIDPattern`, no §5.4 transforms), `handlers`/`resources` path-scope as before; the
`illTyped` fail-closed opening is unchanged. BEFORE it canonicalized every dimension. Driven at `isAttenuated` and at
`capability/request` mint (`mintBounded`): peers parent `[/*/*]` ⊇ child `[X]` was attenuated `true` / mint `200`, now
`false` / `403 scope_exceeds_authority` (matches swift); peers `[X]` ⊇ `[/{local}/X]` attenuated `true` → `false` (mint
refuses that child at §3.6 rule 1); ops `[/*/get]` and `[/*]` ⊇ `[get]` `true`/`200` → `false`/`403`; ops `[*/x]` ⊇
`[*/x]` was `false`/`403` (NEVER_MATCH over-denial) → `true`/`200`. Unchanged both ways: peers `[*]`⊇`[X]`, `[X]`⊇`[X]`,
`[X]`⊉`[Y]`, an un-inherited peers exclude, ops `[get]`⊇`[get]`, handlers `[/{local}/system/tree]`⊇`[system/tree]`. Test
`peers_subset_test.go` (1); floor 125 → 126. Plants Q1 (`peers` → path) and Q2 (`operations` → path) caught.

**SITES — go (constraints/allowances, 2026-10-02):** `grantSubset` (`src/peer/capability.go`) — the one subset function
under both `isAttenuated` (chain verification) and `mintBounded` (`request` + `delegate`) — now runs §5.5a's two
attenuation loops after the four scope dimensions. `parseGrant` keeps `constraints`/`allowances` RAW (absent or `null` →
`{}`, else verbatim) so a non-map reaches `grantSubset` and is refused there; `mapKeysContained` compares keys and values
by canonical ECF encoding. BEFORE, `grantSubset` read only the four scopes (only `typedefs.go` named the fields): every
escalation row — child drops a parent constraint, changes a constraint value, adds an allowance, changes an allowance
value, and a non-map (uint/array/text) `constraints` or `allowances` on either side — answered attenuated `true` and
mint `200` (the escalating token was MINTED; `delegate` likewise). Now `false` / `403 scope_exceeds_authority`.
Antecedents unchanged both ways (`true`/`200`): constraints byte-equal, child adds a constraint, child allowances a
subset, child drops every allowance, none either side, `{}` both sides, `null` both sides. Tests
`grant_attenuation_test.go` (2); floor 126 → 128. Plants C1 (constraint loop dropped), C2 (allowance loop dropped),
C3 (non-map read as `{}`) caught. ⬜ *Unsure:* `null` read as absent (the pseudocode's `x or {}`) rather than as a
non-map; a non-map at mint answers `403`, not `400`.

**SITES — ocaml (2026-10-02):** `Peer_id.canonical_hash_type` / `is_canonical` / `derive` in `src/peer_id.ml` (allocated
= `0x01`/`0x02`/`0x03`, as go); `Peer_id.parse` refuses an empty digest (§7.4). `Identity.peer_id_of_pubkey` goes through
`Peer_id.derive`, and `binds_peer_id` is now byte equality (bool). The agility harness's `derive_peer_id`
(`src/agility/peer_identity.ml`) **chose the form BY KEY SIZE** like go's — agreed with the table on every well-formed
key; now by algo. `src/capability.ml`: `canonical_peer_id`, `scope_values`, `resolve_peer_scope` DELETED (and
`Store.peer_entities`, read only by them); new `is_canonical_peer_id`, `peers_scope_readable`, `peers_match ~local_peer`
(readable → target canonical → literal), `non_canonical_peer_segment`, `validate_absolute_path`; `check_permission`
lost `~store`; `check_outbound_sub_dispatch` uses `peers_match` for the grant and the relaxation. **Extra, beyond go:**
`parse_peers_scope` keeps a non-text `peers` member (or a non-array side) as an unreadable value — `text_list` DROPPED
it, so `{include:["*"], exclude:[42]}` excluded nobody. `src/peer.ml`: hello step 7 and authenticate step-3's-place
test `is_canonical_peer_id`; canonicalize-on-acceptance deleted (stored id = presented); `mint_peers_refusal` in
`mint_bounded` (request + delegate) and `configure`; `path_flex_ok` takes the form arm, and **the dispatch path now
runs the WHOLE `validate_absolute_path`** (§1.4 `dispatch_path`) before the foreign-namespace gate — go's gap (a): a
`/foo/…` or `./x` uri used to fall through as LOCAL to verify/resolve (→ 401 unauthenticated); now `400 invalid_path`.
Tests `test/m1_sweep23.ml` `r_u` (64 rows: predicate 9, derive 1, handshake 5, `peers` 15 cases × 2 sites + non-text 1
+ relaxation 2, mint 12, (7) 4) + `r_u_wire` (4 over TCP: (7) + antecedent, gap (a) ×2; plant GA → the 2 gap rows). DELETED as withdrawn: `m1_rules.ml` `r_g` (12) and `r_t` (14);
`r_i` 4 of 7 INVERTED (SHA-256 form at hello/authenticate → `400 unsupported_key_type`). Plants: U1 → `R-u (1) hello`
+ 2 `r_i`; U1b (authenticate back to `allocated_hash_type`) → `R-u (1b) SIGNED` + 2 `r_i`; U2 → 9 (`(3)`, `(8)` exclude,
non-text); U3 → 4 (`(2)`, `(2')`); U4 → 7 (`(4)` ×6, relaxation); U5 → 3 (incl. the wire row); U6 → 27; DER (derive by
size) → the derive row; M (drop the mint refusal) → 9; NT (drop non-text) → 1. All caught.

**SITES — ocaml (reconciliation, 2026-10-02):** **R1** `Peer.dispatch` (`src/peer.ml`): `validate_absolute_path` is
computed once; the §4.7 foreign-namespace `invalid_request` gate runs before `verify_request` only on a VALID path, and
`400 invalid_path` is a `Req_allow when not path_valid` arm AFTER the verdict — an unsigned `/foo/…`, `./x` or SHA-256-form
local uri is `401 authentication_failed` again (as at HEAD); signed, the same three are `400 invalid_path`.
**R2** BEFORE (h = handlers, o = operations, r = resources; sites check_permission / PD-2 gate / check_path_permission):
h, o, r with `exclude:[7]`, `include:["*",7]` or `exclude:"x"` → **ALLOW at all three** (`text_list` dropped the value);
`include:"*"` or a non-map scope → DENY (empty include); `peers` → DENY at check_permission and PD-2 (the R-u parser) but
**ALLOW at check_path_permission for all five shapes** (no `peers` dimension there). Fix: `Capability.grant_well_formed` +
`grants_of_token` drops any grant with a present dimension not a map, or an include/exclude not an array of text — the one
reader under every dispatch site, the attenuation check and the mint subset check (dropping only narrows); no
`check_grant_covers` here. **R3** verified (`mint_peers_refusal`); it had NO non-text / non-array test. Tests
(`test/m1_sweep23.ml` `r_recon`, +74, floor 408 → 482): R1 4 + 1 wire (foreign canonical → `400 invalid_request` still
pre-auth), `r_u_wire`'s three gap rows inverted to 401, R2 63 (4 dims × 5 shapes × 3 sites + 3 antecedents), R3 6. Plants
all caught: R1 (refusal back above the verdict) → the 3 unauthenticated wire rows; R1′ (drop the post-verdict arm) → the
3 authenticated rows; WF (unfiltered `grants_of_token`) → 32 rows; M3 (the two non-text mint arms) → 6. ⚠ NT alone is now
SILENT (WF masks it); WF+NT → the R-u non-text row + 11 `peers` rows. **Unsure:** a `peers` scope that is not a map
(`peers: 7`) still mints 200 at configure / request / delegate — it can satisfy nothing now, but mint does not refuse it.

**SITES — ocaml (constraints/allowances, 2026-10-02):** §5.5a `grant_subset`'s constraint/allowance attenuation was
**absent**: the `grant` record carried neither field, so it was never compared. BEFORE (sites: the chain walk
`verify_capability_chain` → `is_attenuated`, and the mint subset check `mint_bounded` via `request` and via `delegate`):
child drops a parent constraint, changes a constraint value (incl. `1` → `1.0`), adds an allowance, changes an allowance
value, and non-map constraints / allowances on either side → **ACCEPTED at all three**; every antecedent (byte-equal
constraints, an added constraint key, a child allowance subset, none on either side) → accepted. Fix in the ONE function
both paths use, `Capability.grant_subset` (`src/capability.ml`): the record now carries `constraints` / `allowances` raw;
new `domain_map` (absent or NULL → `{}`, any other non-map → refuse), `entries_retained` (key present, canonical encodings
byte-equal; unencodable fails closed) and `domain_attenuated` (constraints: every parent key kept; allowances: every child
key in the parent). Tests (`test/m1_sweep23.ml` `r_ca`, +54, floor 482 → 536 in `selftest.ml` and `run-s2.sh`): 18 rows
(7 accept, 11 refuse) × 3 sites; a refusal at mint must be `403 scope_exceeds_authority`. Plants all caught, unplanted copy
green: CA1 (drop the constraint loop) → 12 rows; CA2 (drop the allowance loop) → 9; CA3 (non-map read as `{}`) → 12.
`run-s2.sh` OK (ECF 71/71, selftest 536, type-registry 53/53, agility 25/25), `run-s3.sh` OK. **Unsure:** a present NULL
`constraints` / `allowances` is read as absent (§1's "SHOULD treat as equivalent to absent"; the pseudocode's `or {}`);
a peer that reads NULL as a non-map refuses where this one accepts.

**SITES — swift (2026-10-02):** `PeerID.canonicalHashType` + `PeerID.isCanonical` in `Sources/EntityCoreProtocol/PeerID.swift`
(allocated = `0x01`/`0x02`/`0x03`, go's cut); `PeerID.parse` (= `decode_peer_id`) refuses an empty digest. Derivation was
already by table (`fromEd25519`; a non-32-byte "Ed25519" key derives nothing — there was no key-size branch). `PeerScope.swift`
rewritten: `canonicalPeerID`, `PeerCanonicalizer`, `scopeValues`, `resolvePeerScope`, `sha256FormPeerID` DELETED, with
`Store.peerEntities` and `Peer.peerCanonicalizer` (the recorded-key lookup only they used); `peersMatch` =
`peersScopeReadable` → `isCanonicalPeerID(target)` → `matchesScope(.id)`, from `checkPermission` and twice in
`checkOutboundSubDispatch` (both lost `canonicalPeer:`); no `check_grant_covers` here. **Surprise:** `Scope.from`
`compactMap`ped non-text entries away, so a received `peers {include:["*"], exclude:[7]}` read as NO exclude (fail-open);
`Scope.wellFormed` (new) makes it unreadable. `mintPeersRefusal` in `capabilityRequest` (before the subset check) and
`capabilityConfigure` (after `invalid_peer_pattern`); **`delegate` is `501` on this peer** (v1 self-attenuation only), so
there is no delegate mint to refuse — pinned by a `501` row. Handshake (`PeerHandlers.swift`): hello step 7 and authenticate
step-3's-place test `isCanonicalPeerID`; `bindsPeerID` is string equality with the one derivation; hello-vs-authenticate is
byte equality; canonicalize-on-acceptance deleted. `nonCanonicalPeerSegment` (`Capability.swift`) feeds `validateAbsolutePath`
(→ DENY in `check_resource_scope`), `pathFlexOK`, and `dispatchInner` (skips the foreign-namespace gate, `400 invalid_path`
after the verdict, as go). Tests `OneFormTests.swift` (17: cases 1–8, a wire row for (7) through a real `Server` + handshaken
`PeerClient`, PeerScopeTests' wire row inverted to `403`, a relaxation row, gap (b)'s literal-subset row);
`TargetCanonicalTests.swift` (7) and `PeerScopeTests.swift` (12) DELETED as withdrawn; `BindingTests.swift` inverted 7 → 6
(`testSha256FormBindsAndIsCanonicalized` → `testSha256FormIsRefusedNotBound`, `testHelloAndAuthenticateCompareCanonically` →
`…CompareAsStrings`, the mismatch rows' SHA-256 arms → `400`). Plants all caught: U1 `testRuHelloSha256FormIsUnsupportedKeyType`;
U1b (authenticate accepts it) `testRuAuthenticateSha256FormIsUnsupportedKeyType` + 2 Binding; U2
`testRuUnreadableExcludeDeniesEveryone` + 2; U2b (drop `wellFormed`) the same; U3 `testRuSha256TargetOfExcludedPeerDenies`;
U4 `testRuSha256IncludeDoesNotReachItsPeer` + the dispatch row; U5 `testRuNonCanonicalFirstSegmentIsInvalidPath` + its wire row;
U6 `testRuCanonicalIncludeAdmitsItsPeer` and 31 others; U7 (no mint refusal) `testRuMintRefusesNonPeerIDPeersValues`; B1
(`peers` subset as path-scope) `testRuMintPeersSubsetIsLiteral`. Note: ANY ≥46-char first segment that decodes in a
non-canonical or unallocated form (46 × `1` = key_type `0x00`) is now `400 invalid_path`, was foreign-namespace
`invalid_request` — as the text says.

**SITES — swift (reconciliation, 2026-10-02):** R1: `dispatchInner` (`Peer.swift`) computes `pathValid =
validateAbsolutePath(canonURI)` once; the pre-auth foreign-namespace gate fires only on a VALID path naming another
peer, and `!pathValid` → `400 invalid_path` sits after `verifyRequest`, before `resolveHandler` (replaces the form-arm-only
`nonCanonicalSegment`). BEFORE `/foo/…`, `./…`, `../…`, `*/…`, `entity://foo/…` → `404 handler_not_found` (extract_peer
read them LOCAL); unauthenticated → `401` before and after. R2: `GrantEntry.wellFormed` (`Capability.swift`, all four
`Scope.wellFormed`) checked first, `continue`, in `checkPermission`, `checkPathPermission`, `checkOutboundSubDispatch`,
and the relaxation (`targetMintedPeersRelaxation` → nil). BEFORE, per dimension (cP/PD-2/cPP): handlers & operations —
`include:["*",7]`, `exclude:[7]`, non-array exclude ALLOW at all three; non-array include and non-map DENY. resources — same,
except non-array include / non-map ALLOW at cP when the EXECUTE has no `resource`. peers — DENY at cP/PD-2 (R-u's
`wellFormed`), ALLOW at cPP for every shape (it never reads `peers`). An ill-typed credential grant relaxed D4; wire
`operations exclude:[7]` read `200`. R3: `mintPeersRefusal` already refused non-array / non-text (BEFORE = AFTER `400
invalid_request`, configure + request; delegate `501`); now gated. Tests `ReconciliationTests.swift` (8). Plants P1 (form arm
only) · P2 (validate before verify) · P3/P4/P5 (drop the check at cP/PD-2/cPP) · P6 (relaxation) · P7 (mint guards) · P8
(deny all) — all caught. Floor 206 → 214. Not changed, unsure, NOT DRIVEN: a `peers` that is not a map passes
`mintPeersRefusal` by source read (R3 names include/exclude only); such a grant is refused at every dispatch.

**SITES — swift (attenuation, 2026-10-02):** `Capability.scopeSubset` (`Capability.swift`) now opens with `guard
child.wellFormed && parent.wellFormed else { return false }` — one site, shared by the §5.5 chain walk (`verifyChain` →
`isAttenuated` → `grantSubset`, all four dimensions) and the §6.2 mint check (`capabilityRequest` → `grantCoveredBy`); a
failed link is the existing `403 capability_denied` (at mint, the existing `403 scope_exceeds_authority`). BEFORE (driven on a signed two-link chain `local→local→x`, `delegate`
being `501`): parent `exclude: "delete"` or `exclude: [7]` under a wide well-typed child → `.allow` in ALL four dimensions
(fail-open); the reverse (child ill-typed, parent wide) → `.allow` too, including a child dimension that is not a map;
a parent dimension not a map was already denied (empty include). Mint `grantCoveredBy` → covered on both sides. Tests
`AttenuationTests.swift` (4: parent ill-typed ×4 dims ×3 shapes, child the same, the real-array-exclude antecedent per
dimension — dropped refused, carried accepted — and the mint subset both sides). Plants A1 (drop the guard) · A2 (parent
side only) · A3 (drop exclude inheritance) · A4 (deny every link) — all caught. Floor 214 → 218; run-s3 smoke 11/0.

**SITES — swift (constraints/allowances, 2026-10-02):** `Capability.grantSubset` (`Capability.swift`) already carried
§5.6's constraint-retention and allowance-containment loops (byte-equal via `cborEqual`, canonical re-encode); what it
lacked was the non-map refusal — `GrantEntry.from` read a present non-map `constraints`/`allowances` as `{}`
(`mapPairs ?? []`). Now `GrantEntry.extrasWellTyped` (each field absent or a map) is asked first in `grantSubset`, on
BOTH sides — the one function shared by the §5.5 chain walk and the §6.2 `request` mint check (`delegate` is `501`;
`configure` stores policy and runs no subset check). BEFORE (driven on a signed `local→local→x` chain AND through
`capabilityHandler("request")` with a caller cap as parent): child drops / changes a constraint, adds / changes an
allowance → already refused on both paths (`capability_denied` / `403 scope_exceeds_authority`); antecedents (byte-equal
constraints, an extra child constraint, a subset of parent allowances, none / empty maps) → accepted. Non-map (text,
array, uint) parent `constraints` with child none, child `constraints` with parent none, parent `allowances` with child
none, child `allowances` with parent none → **allow / 200 on both paths (fail-open)**; a non-map on the side that is not
iterated with the other side populated was already refused, by accident. AFTER: every non-map row refused on both paths.
Tests `ConstraintAllowanceTests.swift` (3, each row asked of both paths). Plants C1 (drop constraint loop) · C2 (drop
allowance loop) · C3 (non-map read as empty) · C4 (deny every link) — all caught. Floor 218 → 221; run-s3 smoke 11/0.
⬜ Unsure, not driven: a present CBOR `null` — the pseudocode's `x or {}` may read it as absent; the type is
`opt(map_of)`, so this peer refuses it as a non-map.

**SITES — lean (2026-10-02):** `parsePeerId` (= `decode_peer_id`, refuses an empty digest), `canonicalHashType` (go's
cut: `0x01`/`0x02`/`0x03`) and `isCanonicalPeerId` in `src/EntityCore/PeerId.lean` — pure, so the capability core asks it
without leaving the proof surface; `Identity.parsePeerId` delegates. Derivation was already identity-form only
(`peerIdOfPubkey`, now reading the table; no key-size branch). `Identity.canonicalPeerId`, `ed25519Digest`,
`Capability.{PeerCanon, scopeValues, resolvePeerScope}` and `Peer.peerResolver` (the store's `system/peer` list) DELETED;
`Capability.peersMatch` = `peersScopeReadable` → `isCanonicalPeerId(target)` → `matchesScope .id`, from `checkPermission`
and twice in `checkOutboundSubDispatch` (both lost their resolver parameter; `checkPermission_no_grants_deny` in
`proofs/` lost it too, still 41 graded); no `check_grant_covers` here. **Surprise (swift's, same shape):**
`parseScope` filter-maps non-text entries away, so a received `peers {include:["*"], exclude:[7]}` read as no exclude
(fail-open); `parsePeersScope` (new) keeps such an entry, or a non-array side, as `""` → unreadable. `mintPeersRefusal`
(`Peer.lean`) at the top of `mintBounded` (request + delegate) and in `configure` after `invalid_peer_pattern`. Handshake:
hello step 7 and authenticate step-3's-place test `isCanonicalPeerId`; `bindsPeerId` is string equality with the one
derivation; hello-vs-authenticate is byte equality; canonicalize-on-acceptance deleted (seed lookup keys on the presented
id). `Capability.nonCanonicalPeerSegment` — **guarded by `isPeerId`** (the text reaches the form arm only after `is_peer_id`;
go's is not, so a short Base58-decodable first segment differs: lean keeps its old disposition) — feeds `pathFlexOk` and
`dispatch` (skips the foreign-namespace gate; `400 invalid_path` after the verdict, as go). Tests in `Selftest.lean`
`ruCases` (56: the predicate table, derive, (1)/(1b), (2)–(5)/(8) at both sites, (3″) non-text, inbound dispatch and
dispatch-outbound through the real `dispatch`, (6) ×3 ops ×5, (7) incl. a signed wire row through `serveConnection`);
`rgCases` (14) and `rtCases` (14) DELETED as withdrawn; `riCases` 9 → 8 (five inverted to `400 unsupported_key_type` /
`401 invalid_nonce`, the stored-canonical row deleted). Plants: U1 → `R-u (1) hello` + 2 `R-i/R-u`; U2 → `(3)` ×2 + `(8)`;
U2b (peers through `parseScope`) → `(3″)`; U3 → `(2)`/`(2′)` ×4; U4 (SHA-256 value readable + matched via its key) → 10;
U5 → 3 incl. the wire row; U6 → 29. All caught.

**SITES — lean (reconciliation, 2026-10-02):** R1 — `Capability.{canonicalizePath, validateAbsolutePath, dispatchPath}`
(every §5.4 arm: absolute, `is_peer_id` on `split(path[1:])[0]`, the form arm; `./` `../` `*/` → `NEVER_MATCH`); `Peer.dispatch`
computes it once: the pre-auth foreign-namespace gate fires only on a VALID path naming another peer, and after the verdict
a failing path → `400 invalid_path` before `resolveHandler`. BEFORE: signed `/foo/…`, `/system/…`, `./…`, `../…`, `*/…`,
`entity://foo/…` and a 45-char Base58 first segment all answered `404 handler_not_found`; the `isPeerId` guard difference
from go on the dispatch path is gone (`nonCanonicalPeerSegment` now serves `pathFlexOk` only). R2 — `scopeWellTyped` /
`grantWellTyped` → `Grant.wellTyped`, required by `checkPermission`, `checkOutboundSubDispatch` (and a credential's
relaxation: an ill-typed one relaxes nothing) and `checkPathPermission`; no `check_grant_covers` here. BEFORE (4 shapes
beside a `*` include × 3 sites): handlers/resources/operations ALLOWED `exclude:[7]`, `include:["*",7]` and
`exclude:"zzz"` at all three sites and denied `include:"*"`; peers denied all four at check_permission/PD-2 and ALLOWED all
four at check_path_permission (which never reads `peers`). R3 — `mintPeersRefusal`: a non-array side, and a `peers` that is
not a map, → `400 invalid_request` (non-text entries already were); BEFORE both minted. Tests: `rzCases` in `Selftest.lean`,
86 rows (R1 15 over a socket, R2 53, R3 18); floor 379 → 465. Plants: Z1 (dispatch skips the validator) → 7 RZ R1 + R-u (7)
wire; Z2 (`grantWellTyped` ≡ true) → 33; Z3 (non-array side accepted) → 6. All caught.

**SITES — lean (attenuation, 2026-10-02):** `Capability.grantSubset` now opens with `child.wellTyped && parent.wellTyped`
— one site, shared by the §5.5 chain walk (`verifyChain` → `walk` → `edgeOk` → `isAttenuated`, all four dimensions) and
the mint subset check (`Peer.mintBounded`, request + delegate); a failed link is the existing `deny` → `403
capability_denied` (at mint, by source read and NOT driven, the existing `403 scope_exceeds_authority`). BEFORE (pure
two-link `verifyChain`, single-sig local root): parent `exclude:"x"` or `exclude:[7]` under a wide well-typed child →
`allow` in handlers/resources/operations (fail-open); the reverse (child ill-typed, parent `include:["*"]`) → `allow` in
ALL four dimensions, including a child dimension that is not a map; parent-side `peers` was already denied
(`parsePeersScope` keeps a bad entry as `""`, an exclude the child cannot cover), as was a parent dimension not a map
(empty include). Through the real `dispatch` (peer → clientSelf → clientSelf, leaf presented): parent `operations
exclude:"delete"` / `handlers exclude:"system/tree"` → `200`. Proofs: `grantSubset_trans` carries the conjunct through,
`grantMatchable` gains `g.wellTyped = true` (an ill-typed grant is not its own subset), still 41 graded. Tests: `rzaCases`
in `Selftest.lean`, 36 rows (1 antecedent + 4 dims × (3 shapes × parent/child + real-array exclude dropped → deny /
carried → allow) + 3 wire rows); floor 465 → 501; run-s3 501/0. Plant ZA (the conjunct ≡ `true`) → exactly the 20
BEFORE rows red (18 chain + 2 wire `200`). Caught.

**SITES — lean (constraints/allowances, 2026-10-02):** `Capability.grantSubset` gains a last conjunct,
`attenuationSubset` (new): `parseGrant` now reads `constraints`/`allowances` through `parseAttenMap` (absent → `{}`,
a CBOR map → its entries as ECF-encoded `(key, value)` byte pairs, anything else → `none` = not a map) and the
conjunct requires all four to be maps, every parent constraint pair present in the child, every child allowance
pair present in the parent (keys unique — the decoder refuses a duplicate key — so pair membership = "key present
and value byte-equal"). One site, shared by the chain walk (`verifyChain` → `edgeOk` → `isAttenuated`) and
`Peer.mintBounded` (request + delegate). BEFORE: `Grant` carried neither field, so all 8 refusal rows ACCEPTED on
every path — chain `allow`, request/delegate mint `200`, and through the real `dispatch` (two-link chain, leaf
presented) a leaf dropping the root's constraint or adding an allowance → `200`; the 4 antecedents already accepted.
AFTER: chain `deny`, mint `403 scope_exceeds_authority`, dispatch `403 capability_denied`. Proofs:
`attenuationSubset_{iff,trans,refl}` (new), `grantSubset_trans` carries the conjunct, `grantMatchable` gains both
fields `isSome`; graded 41 → 44, `PROOF_FLOOR` raised. Tests: `caCases` in `Selftest.lean`, 39 rows (12 × chain/
request/delegate + 3 wire); floor 501 → 540; run-s2 71/71 vectors, 540/0, 44 graded; run-s3 540/0. Plants: CA1
(constraint loop ≡ true) → 7 red · CA2 (allowance loop ≡ true) → 7 · CA3 (non-map read as `{}`) → 12. All caught.
**Unsure:** a present `constraints: null` is refused here (not a map), not read as the pseudocode's `or {}`.

**SITES — haskell (2026-10-02):** `parsePeerId` (= `decode_peer_id`, now refuses an empty digest), `allocatedKeyType`
(go's cut) and `isCanonicalPeerId` in `src/EntityCore/PeerId.hs`; `derivePeerId` was already by table (no key-size
branch). `src/EntityCore/Capability.hs`: `KnownPeers`, `canonicalPeerId`, `scopeValuesOf`, `resolvePeerScope`,
`peersCover` DELETED (with `Store.peerEntities` and the dispatch-time `known` set, read only by them); new
`isCanonicalPeerIdT`, `peersScopeReadable`, `peersMatch` (readable → target canonical → literal), `nonCanonicalPeerSegment`,
`validateAbsolutePath`; `checkPermission` and `checkOutboundSubDispatch` lost their `KnownPeers` argument, the latter
using `peersMatch` for the grant and the relaxation; no `check_grant_covers` here. **Surprise (swift's/lean's, same
shape):** `parseScope`'s `textList` dropped a non-text `peers` member and read a non-array side as empty, so
`{include:["*"], exclude:[42]}` excluded nobody (fail-open); `parsePeersScope` (new) keeps either as `""` → unreadable.
`src/EntityCore/Peer.hs`: hello step 7 and authenticate step-3's-place test `isCanonicalPeerIdT` (replacing R-m's
`allocatedHashType` test, which is now only the digest-length decision); `bindsPeerId` (`Identity.hs`) is byte equality
with the one derivation (`Bool`, was `Maybe canonical`); hello-vs-authenticate is byte equality; canonicalize-on-acceptance
deleted (seed lookup keys on the presented id). `mintPeersRefusal` first in `mintBounded` (request + delegate) and in
`configure` after `invalid_peer_pattern`; `pathFlexOk` takes the form arm. **Dispatch path (gap (a), fixed):** the
foreign-namespace gate skips a non-canonical segment, and after the verdict the WHOLE `validateAbsolutePath` runs on the
canonical path → `400 invalid_path`; `/foo/system/tree` and `./system/tree` answered **404 `handler_not_found`** before
(they fell through as local to handler resolution). Tests `test/OneFormSpec.hs` (43: predicate 9-row table + derive,
(1)/(1′)/(1b)/(1b′), (2)–(5)/(8) at `checkPermission` AND the PD-2 gate, (9) non-text member, (D) through `dispatch`,
(6) ×3 ops, (7) predicate + 2 through `dispatch` + gap (a)); `PeerScopeSpec.hs` (26 = R-g 12 + R-T 14) DELETED as
withdrawn — R-T case 6 is (4) here, R-g (D) is (D) inverted to 403; `BindingSpec.hs` 7 → 8 (rows 1, 2b, 3 INVERTED to
`400 unsupported_key_type`, row 4 re-pointed to a canonical other-key hello). Plants (`output/scratch/hs-sweep-23/plants.py`,
applied in place, reverted byte-identically): U1 → `(1) hello` + Binding (1) + R-m (1); U1b (authenticate back to
`allocatedHashType`) → `(1b)` + Binding (2b)/(3); U2 → `(3)` ×2 + `(8)` exclude ×6 + `(9)`; U3 → `(2)`/`(2′)` ×4; U4
(SHA-256 include matched via the target's key) → `(4)`/`(4′)` ×4 + `(D)`; U5 → 3 `(7)` rows; U6 → 45; NT (`textList`
again) → `(9)`; M (no mint refusal) → the 2 `(6)` refusal rows; GA (form arm only on the dispatch path) → gap (a) row.
All caught.

**SITES — haskell (reconciliation, 2026-10-02):** **R1** verified, no code change: the whole `validateAbsolutePath` runs in
the `ReqAllow` arm (`dispatch`, `src/EntityCore/Peer.hs`); new wire row: `/foo/system/tree` unauthenticated → `401
authentication_failed`, authenticated → `400 invalid_path`. **R2 BEFORE** (driven, `test/IllTypedScopeSpec.hs` against the
pre-fix tree): handlers/operations/resources at `checkPermission`, the PD-2 gate and `checkPathPermission` — `exclude:[7]`,
`exclude:"zz"`, `include:["*",7]` all **ALLOW** (`textList` dropped the member / read the side as empty); only a non-array
include denied (empty include). `peers` already DENY at the first two (`parsePeersScope`), but **ALLOW at
`checkPathPermission`** (peers not consulted). Through `dispatch`, handlers/operations/resources `exclude:[7]` → 200. Fix:
`Grant.grWellTyped` (`scopeWellTyped` over all four dimensions, in `parseGrant`), required by `checkPermission`,
`checkOutboundSubDispatch`, `checkPathPermission` and `targetMintedPeersRelaxation` (an ill-typed credential relaxes
nothing); no `check_grant_covers` here. **R3 BEFORE:** a non-array `peers` side minted 200 at all three ops (non-text
entries were already refused); `mintPeersRefusal` now refuses a non-array side and a non-map `peers` with `400
invalid_request`. Tests: `IllTypedScopeSpec` 17 (R1 1; R2 12 = 3 sites × 4 dims × 4 ill-typings + antecedent, 1 dispatch,
1 relaxation; R3 2). Plants: WT → 3 dims + dispatch row; WTG → 3; WTP → 4; WTD (only `peers` typed) → 11; WTR → relaxation
row; M3 → R3 row; R1 (path check above auth) → R1 row. All caught. `run-s2.sh` floor 361 → 378; `run-s3.sh` 16/16.

**SITES — haskell (attenuation, 2026-10-02):** `grantSubset` (`src/EntityCore/Capability.hs`) now opens with
`grWellTyped child && grWellTyped parent`; it is the one subset test for both the §5.6 chain walk (`isAttenuated`, under
`verifyCapabilityChainRootedAt`) and the mint bound (`mintBounded` in `src/EntityCore/Peer.hs`, request/delegate). **BEFORE**
(driven, `test/AttenuationTypedSpec.hs`, two-link chain local → X → local through `verifyCapabilityChain`), shapes
[`exclude:"zz"`, `exclude:[7]`, `include:base++[7]`, dimension not a map]: **parent ill-typed, child well-typed and wider**
— handlers/operations/resources **ALLOW, ALLOW, ALLOW**, DENY (a non-map parent dimension parsed to an empty include);
`peers` DENY, DENY, **ALLOW**, DENY (`parsePeersScope` keeps a bad exclude as `""`, which the child cannot inherit, but a
non-text include member was not seen). **Child ill-typed, parent well-typed** — ALLOW in all 16 cells (the leaf's
`grWellTyped` refuses later at `checkPermission`, so that half was not fail-open end-to-end; the parent half was). **Mint:**
a requested grant with handlers/operations/resources `exclude:"zz"` minted **200** at request and delegate. AFTER: every
cell DENY; that mint → `403 scope_exceeds_authority`; a chain failing attenuation is `Deny` → `403` as before. Tests:
`AttenuationTypedSpec` 11 (8 = 4 dims × parent/child, 4 shapes each; 1 antecedent: parent operations `exclude:["delete"]`,
child dropping it → Deny, carrying it → Allow, plain chain → Allow; 2 mint incl. the well-typed 200 antecedent). Plants:
both guards dropped → the 8 dimension rows + mint row (9); parent guard only → the 4 parent rows; child guard only → the 4
child rows + mint row. All caught. `run-s2.sh` floor 378 → 389; `run-s3.sh` 16/16.

**SITES — haskell (constraints/allowances, 2026-10-02):** `grantSubset` (`src/EntityCore/Capability.hs`) — the one subset
test under both `isAttenuated` (chain verification) and `mintBounded` (`src/EntityCore/Peer.hs`, request + delegate) — gains
§5.5a's two conjuncts after the four dimensions: parent constraints `retainedIn` child, child allowances `retainedIn` parent
(keys and values compared by canonical `CBOR.encode`). `Grant` gains `grConstraints`/`grAllowances` holding the received
value VERBATIM (`parseGrant`); `caMap` reads absent or `null` as `{}` (cohort rule), any other non-map as unreadable →
`false`. BEFORE (driven, `test/ConstraintAttenuationSpec.hs`, chain local → X → local via `verifyCapabilityChain` and
request/delegate through `dispatch`): every escalation row — child drops a parent constraint (one of one, one of two),
changes a constraint value (incl. `1` vs `"1"`), adds an allowance (parent none / key parent lacks), changes an allowance
value, a non-map `constraints`/`allowances` on either side (array/text/uint/bool), and parent constraint + child `null`
— was chain **Allow** and mint **200** at both request and delegate (only the type registry named the fields). AFTER:
`Deny` / `403 scope_exceeds_authority`. Antecedents (Allow / 200 before and after): none either side, constraints byte-equal,
child adds a constraint, child allowances a subset, child drops every allowance, `{}` both sides; null rows `null`/`null`
(both fields), parent `null` + child none (both fields), child allowances `null` + parent none. Tests 10 (5 row groups ×
{chain, mint}, 26 rows, mint rows run at request AND delegate). Plants: constraint conjunct dropped → constraint + non-map
+ null groups red on both paths (6); allowance conjunct dropped → allowance + non-map groups (4); non-map read as `{}` →
non-map group (2). All caught; antecedents green under every plant. `run-s2.sh` floor 389 → 399; `run-s3.sh` 16/16.
⬜ *Unsure:* a non-map at mint answers `403`, not `400` (the request type `map_of` is not validated before the bound).

### R-v — `hello.timestamp` is required; its value is never refused (`.22`; §4.6, §4.7 step 4)

**RULE.** §4.7 step 4 owes every field the connect type declares without `optional: true`, at every §2.11 level.
`hello` with `timestamp` absent, or present and not an unsigned integer → `400 invalid_request` at step 4 (after
step 3's state refusal, before step 5's protocols). **A `hello` is never refused for the timestamp's value**,
including `0`, a far-future value, or any skew. Our own outbound `hello` must carry it (swift sent only two fields
until R-f′).

**EVIDENCE.** absent → 400; text-string `"1"` → 400; negative int → 400; `0` → admitted; `2^63` → admitted. Double:
no `timestamp` AND empty `protocols` → 400 `invalid_request` (step 4 is both). State-before-structure: on an
established connection, a second `hello` with no `timestamp` → `409 connection_already_established`.
**PLANTS:** V1 make it optional (absent → 200); V2 refuse a timestamp of 0 or skewed; V3 check it after protocols.

**Half-open `ping` (`.22`).** `409` only from a responder that implements `ping`. Ours do not, so it is
`501 unsupported_operation` in every state — R-f′'s step 2. **Verify, do not change:** one test, half-open
`ping` → 501.

**SITES — go (vanguard, 2026-10-02):** `connectHandler.hello` step 4 in `src/peer/handlers.go` — go had **no timestamp
check at all** (absent → 200). Added `params.Uint("timestamp")`, and the same step now types `compression` and
`encryption` (§3.8 declares them; `.22` makes §3.8 the membership). Our outbound hello (`transport.go`) and the
response leg already carried it. Tests `src/peer/hello_timestamp_test.go` (8, incl. a loopback handshake and the
half-open `ping` → 501, which needed no change). Plants V1 (`TestRvTimestampAbsentIsStructure`), V2
(`TestRvTimestampValueIsNeverRefused`), V3 (`TestRvTimestampIsStepFour`) caught.

**SITES — ocaml (2026-10-02):** `connect_handler` hello step 4 in `src/peer.ml` — ocaml had **no timestamp check
either** (absent → 200). Added `Model.uint_field params "timestamp"`, and step 4 now types `compression` and
`encryption`. **No client exists** (no outbound hello anywhere in the peer); the response leg already carried it.
Three `m1_rules.ml` fixtures (`handshake_as`, two `r_e` hellos) had no timestamp and got one. Tests `m1_sweep23.ml`
`r_v` (20: absent, 5 wrong types, 5 values incl. `0`/`2^63`/`2^64-1`/±1 year, 2 step-4 doubles, the 409 state row, 4
optional lists, our response's timestamp, half-open `ping` → 501 unchanged). Plants V1 → 7, V2 → 44 (every fixed-
timestamp fixture too), V3 → `R-v step 4 before step 5` — caught.

**SITES — swift (2026-10-02):** `connectHello` step 4 in `Sources/EntityCoreProtocol/PeerHandlers.swift` — swift had **no
timestamp check either** (absent → 200). `p.uintAt("timestamp") != nil` joins the step-4 guard; `compression`/`encryption`
are typed beside `hash_formats`/`key_types`. Outbound hello (`PeerClient.handshake`) and the response leg already carried it.
Tests `HelloTimestampTests.swift` (8, incl. a loopback handshake against a `Server` and half-open `ping` → `501`, unchanged).
Plants V1 `testRvTimestampAbsentIsStructure` (+2), V2 `testRvTimestampValueIsNeverRefused` (+26 — every fixture hello sends
`timestamp: 1`), V3 `testRvTimestampIsStepFour`.

**SITES — lean (2026-10-02):** `connectHello` step 4 in `src/EntityCore/Peer.lean` — lean had **no timestamp check
either** (absent → 200). `uintField params "timestamp"` joins step 4, and `compression`/`encryption` are typed beside
`hash_formats`/`key_types` (`textArrayField`). **No client exists** (no outbound hello in the peer); the response leg
already carried it. Tests `Selftest.lean` `rvCases` (20: absent, 5 wrong types, 5 values incl. `0`/`2^63`/`2^64-1`/±1
year, 2 step-4 doubles, the 409 state row, 4 optional lists, the response's timestamp, half-open `ping` → 501 unchanged).
Plants V1 → 7, V2 (refuse `0` or > now + 1 day) → 4, V3 → `R-v step 4 … not step 5` — caught.

**SITES — haskell (2026-10-02):** `helloRefusal` step 4 in `connectHandler` (`src/EntityCore/Peer.hs`) — haskell had **no
timestamp check either** (absent → 200). `uintField params "timestamp" == Nothing` joins the step-4 list after `nonce`,
and `compression`/`encryption` are typed beside `hash_formats`/`key_types`. **No client in the library** (no outbound
hello; the S3 smoke client in `test/Smoke.hs` already sent one and handshakes green against the stricter peer); the
response leg already carried it. Tests `test/HelloTimestampSpec.hs` (8: absent, 5 wrong types, 5 values incl.
`0`/`2^63`/`2^64-1`/±1 year, 2 step-4 doubles, the 409 rows established + half-open, 4 optional lists + antecedent, the
response's timestamp, half-open `ping` → 501 unchanged). Plants V1 → `(1)`,`(2)`,`(4)`; V2 (refuse `0`) → `(3)`; V3 →
`(4) step four` — caught.

### R-x — every non-canonical ECF frame is `400 non_canonical_ecf` (`0.8.2.27`, `.23`; §1.11, §4.7, §4.11; ECF §6.3, §9.2)

**RULE.** Bytes that **decode as CBOR** and are not canonical ECF → `400 non_canonical_ecf`, wherever they are in the
frame: inside `data` at any depth, in an `included` entity, in the envelope, in an entity wrapper, or wrapping the
whole frame (`.23`). Members: a CBOR tag (major type 6, including 55799), a non-minimal integer or length argument,
an indefinite length, map keys out of ECF order, a duplicate map key, a non-shortest float. Bytes that **do not
decode** as CBOR (truncated item, reserved additional-info, invalid UTF-8 in a text string, trailing bytes after
the root) stay `400 invalid_request`. A mis-keyed `included` entry stays `400 hash_mismatch`. **The frame obligation is
§4.11's:** a correlated coded response where the `request_id` is salvageable, the stream stays synchronized.

⚠ **Where the line between "does not decode" and "non-canonical" falls for a member the text does not name**
(e.g. invalid UTF-8, a simple value other than false/true/null, a float that could be an integer) is an
**unsure** item for the report. Classify by the text, record the call, do not invent a third code.

**EVIDENCE.** One frame per member at THREE positions — inside `data`, in the envelope (e.g. a non-minimal
`request_id`, a tagged `uri`), and a tag wrapping the whole frame — each → `400 non_canonical_ecf`, correlated where
the `request_id` survives. A truncated frame → `400 invalid_request`. A canonical frame → admitted (control). The
same peer serves a canonical request on the same connection afterwards.
**PLANTS:** X1 map one member back to `invalid_request`; X2 let a non-minimal integer decode; X3 check tags in `data`
only.

*(Correction, go vanguard 2026-10-02: the RULE above lists "invalid UTF-8 in a text string" as bytes that do not
decode. The text does not say so — §4.7/§4.11 name only un-parseable, truncated and never-completing frames, and
ECF §9.2 lists "Validate UTF-8" as its own item. It is the ⚠'s unsure item, not a stated non-member; go classes it
`invalid_request` and says why.)*

**SITES — go (vanguard, 2026-10-02):** `cbor.Decode` in `src/internal/cbor/decode.go` is now three passes: a
well-formedness pass (`liberalItem`, new: reads every non-canonical member, refuses truncation, AI 28–30, a misplaced
break, mixed chunks, `f8` < 32, invalid UTF-8, trailing bytes) → the existing strict pass → **re-encode and compare**
(§10.3). Any error after pass 1 is wrapped `ErrNonCanonical` (the member stays reachable via `errors.Is`).
`preAdmissionRefusal` (`wire.go`) maps the class, not the tag; `DecodeSalvage` is pass 1 and `salvageRequestID` looks
through tags at every step, so every member is now CORRELATED (before: only tags inside `data`/`uri`). **Surprises:**
keys out of order, a non-shortest float and a non-canonical NaN payload were **ADMITTED (200)** before — go's decoder
never checked them, the recipe's READ FIRST 2 did not list them; and a tag wrapping the whole frame or the
`request_id` answered **uncorrelated**. Tests `src/peer/non_canonical_ecf_test.go` (2: a 24-row socket table + a
codec partition table), `pre_admission_test.go` rows now use real decoder errors, `cbor_test.go` pins each member's
named cause. Plants: X1 (indefinite → `invalid_request`) caught by `TestRxWireNonCanonicalMembers` + 3; **X2 and X3
are each caught on the wire only with the compare ALSO removed** — the compare alone refuses a non-minimal integer
and an envelope tag with the right code — so with the compare intact X2 is caught by `TestRejectNonMinimalInt` and X3
by `TestRejectTopLevelTag` (they pin the named member). X4 (drop the compare) caught by the wire table. **Unsure,
classified by the text:** invalid UTF-8 → `invalid_request`; `undefined` (`f7`) and unassigned simple values →
`non_canonical_ecf` (well-formed CBOR, no ECF value); `1.0` as `f9 3c00` is canonical (Rule 4's own example).

**SITES — ocaml (2026-10-02):** `Cbor.decode` in `src/cbor.ml` is ONE well-formedness walk (`walk`, new) that reads every
member and records the FIRST it meets — non-minimal head (tags' too), indefinite, keys out of order / duplicate (raw
key bytes, length-then-lex), a float that is not `encode_float` of its value (non-shortest, NaN ≠ `f9 7e00`), `f7`,
unassigned simples, a tag at any position — and raises `Decode_error` for truncation (counts checked against what is
left, before allocating), AI 28–30, a misplaced break, indefinite on major 0/1/6, a mixed chunk, `f8` < 32, invalid
UTF-8, trailing bytes; then **re-encode and compare** (§10.3). New `Cbor.Non_canonical of string`; `Tag_rejected` kept
for the tag member; `Wire.pre_admission_refusal` maps both to `non_canonical_ecf`. `Cbor.decode_liberal` (= the walk)
replaces `decode ~keep_tags` in `Wire.salvage_request_id` and loads the ECF fixture in `test/conformance.ml` (its inputs
are non-canonical on purpose). One decode per frame, so envelope, wrapper, `included` and whole-frame positions need no
site of their own. **BEFORE (HEAD, same harness):** non-minimal int/length at all 4 positions, keys out of order at all
5, a non-shortest float and a non-canonical NaN were **ADMITTED (200)** — ocaml's decoder checked none of them, so the
non-minimal rows differ from go; indefinite (3 positions) → `400 invalid_request` uncorrelated; duplicate key (2) →
`400 invalid_request` correlated (the encoder's dup check, raised while hashing); `f7`/`f0` → `invalid_request`
uncorrelated; tags already `non_canonical_ecf` and correlated at every position, whole frame included; invalid UTF-8 →
`400 hash_mismatch` (decoded, then the spliced value missed its hash). 19 of 27 rows red at HEAD, 0 after. Tests
`test/m1_rx.ml` `r_x_wire` (27 rows over TCP to `Transport.listen`+`accept_loop`, each followed by a canonical hello on
the same connection; adds an `included` position and the top map reversed to go's set) + `m1_sweep23.ml` `r_x_codec` (40:
26 partition, 5 antecedents, 7 member-name pins, salvage under a whole-frame tag, the mapping). Plants: X1 (indefinite →
`Decode_error`) → 5; **X2 alone and X3 alone are caught only by a NAME pin** (the compare answers the class: X2 →
`member named: 18 05`, X3 = whole-frame tag not noted → `tag-reject bare`); X2a/X3a (+ X4) → 7 / 3 incl. wire rows.
**X4 (drop the compare) SURVIVES, by design:** the walk names every member the compare could catch, so no input reaches
it; X2a/X3a show it is live. **Unsure, go's calls kept:** invalid UTF-8 → `invalid_request`; `f7`, unassigned simples
and `f8` ≥ 32 → `non_canonical_ecf`; `f8` < 32 → `invalid_request`.

**SITES — swift (2026-10-02):** `CBOR.decode` in `Sources/EntityCoreProtocol/CBOR.swift` is go's three passes: `Liberal`
(new; refuses truncation, AI 28–30, a misplaced break, an indefinite head on an int or tag, mixed chunks, `f8` < 32, invalid
UTF-8, trailing bytes) → the strict `Decoder` (an error not already in the class is rewrapped `.nonCanonicalECF`;
`.limitExceeded` kept) → re-encode and compare. `preAdmissionRefusal` (`Wire.swift`) maps `.tagRejected` / `.duplicateKey` /
`.nonCanonicalECF`; `decodeAllowingTags` IS the liberal pass, so `salvageRequestID` correlates every member. **Surprises:**
(1) as on go, keys out of order, a non-shortest float and a non-canonical NaN were ADMITTED (200) on HEAD; non-minimal,
indefinite, duplicate, `f7`/`f0` answered `invalid_request` UNCORRELATED; tags were already `non_canonical_ecf` and correlated
at every position, the whole frame included. (2) **HEAD CRASHED on a 13-byte frame**: `5b ff×8` (a byte string of length
2^64−1) trapped `Not enough bits` at `readBytes(Int(len))` — measured on HEAD in a scratch copy; a remote DoS, impl bug. Both
passes now compare a declared length against the bytes REMAINING. (3) Text moved from `String(bytes:encoding:)` to stdlib
validation + `String(decoding:)`: a Foundation decode may drop a leading BOM, which pass 3 would then read as non-canonical.
Tests `NonCanonicalECFTests.swift` (3: a 27-row raw-socket table against a real `Server` with the same-connection
follow-up hello, a 28-row codec partition table, a salvage row). Plants: X1 (indefinite → ill-formed) wire + codec; X2
`CodecSelftests.testNonMinimalIntRejected` + the codec table, on the wire only with X4 too (X2a); X3 (tags at depth < 3
decode) two `CodecSelftests` tag rows + the codec table, on the wire only with X4 (X3a, + the corpus and `TagAndOrderTests`);
X4 wire + codec; X5 (drop pass 1's remaining-length guard) crashes `testRxDecoderClassifies`. Unsure items classed as go.

**SITES — lean (2026-10-02):** `Codec.decode` in `src/EntityCore/Codec/CBOR.lean` is go's three passes: `wellFormed`
(new `liberalItem` family; refuses truncation, AI 28–30, a misplaced break, an indefinite head on an int or tag, mixed or
nested chunks, `f8` < 32, invalid UTF-8 per chunk, trailing bytes) → the strict `decodeItem` (its `keepTags` salvage arm
removed; an error not already in the class is rewrapped `.nonCanonical`) → re-encode and compare. `CodecError.malformed`
and `CodecError.isNonCanonical` (the class) in `Codec/Error.lean`; `Wire.PreAdmission.tagRejected` → `.nonCanonical`, and
`envelopeOfPayloadE` maps by class. `decodeSalvage` IS pass 1 (trailing tolerated), so `salvageRequestId` correlates
every member. BEFORE (HEAD, driven): tags at all five positions already `non_canonical_ecf` correlated; non-minimal,
indefinite, keys out of order, duplicate key, non-shortest float, `f7`, `f0` → `invalid_request` UNCORRELATED; **a
non-canonical NaN (`f9 7e01`) ADMITTED 200** (keys out of order and the float were already refused here, not admitted as on
go). AFTER: every member `400 non_canonical_ecf` correlated; truncated / AI 0x1c / invalid UTF-8 `invalid_request`
uncorrelated, trailing bytes `invalid_request` correlated (salvage tolerates trailing); the same connection serves a
canonical hello after every refusal. Tests `Selftest.lean` `rxWire` (27: 26 frames written raw to a loopback socket served
by the real `Transport.serveConnection`, + the `rawEnc` antecedent) and `rxCodecRows` (30: 15 members, 10 does-not-decode
incl. "non-minimal integer then truncated", 3 canonical antecedents, 2 strict-pass-names rows); the old
`.tagRejected` table row renamed. Plants: X1 → 3 wire + 2 codec; X2 → only `the STRICT pass names a non-minimal integer`
(the compare keeps the wire right), X2a (+ no compare) → 5 wire + 6 codec; X3 (tag-transparent strict pass) → only `… names
a tag`, X3a → 6 wire + 2 `R-k` + 5 codec; X4 → the NaN wire row + 2 codec. Unsure items classed as go.

**SITES — haskell (2026-10-02):** `decode` in `src/EntityCore/Codec/CBOR.hs` is go's three passes: `liberalItem` (new, with
`liberalCollect`/`liberalString`/`liberalTake`/`liberalArg`/`liberalSimple`; refuses truncation — lengths compared as
`Integer` against what is left —, AI 28–30, a misplaced break, an indefinite head on an int or tag, mixed chunks, `f8` < 32,
invalid UTF-8 per chunk, trailing bytes) → the strict `decodeItem` (its `rejectTags` flag and look-through arm removed;
`asNonCanonical` relabels anything not already `NonCanonicalEcf`/`TagRejected`/`DuplicateKey`) → re-encode and compare.
New `CodecError.Malformed` (`Codec/Error.hs`); `preAdmissionRefusal` (`Wire.hs`) maps all three class constructors to
`non_canonical_ecf`; `decodeSalvage` (= pass 1, trailing tolerated) replaces `decodeAllowTags` in `salvageRequestId`.
**Encoder bug (Rule 4a), fixed:** `encodeFloatShortest` kept a NaN's sign (`-NaN` → `f9 fe00`) and could not narrow a
payload NaN (→ `fb 7ff0…01`); every NaN is now `f9 7e00`. **BEFORE (HEAD, same table):** tags at all 5 positions already
`non_canonical_ecf` correlated; non-minimal int/length (5), indefinite (3), keys out of order (4 incl. the top map),
duplicate key (2), non-shortest float, `f7`, `f0` → `400 invalid_request` UNCORRELATED (keys and the float were refused,
not admitted as on go); **`f9 7e01` ADMITTED 200**; `f9 fe00` → `400 hash_mismatch` (decoded to `-NaN`, re-hashed as
`f9 fe00`); trailing bytes uncorrelated. 19 of 29 rows red at HEAD, 0 after. AFTER: every member `400 non_canonical_ecf`
correlated; truncated and invalid UTF-8 `invalid_request` uncorrelated, trailing bytes `invalid_request` correlated; the
same connection serves a canonical hello after EVERY refusal, the truncated-item row included (it is a complete frame).
Tests `test/NonCanonicalSpec.hs` (4): `wire:` 29 rows written raw to `listenOn`+`acceptLoop` (go's 24 + an `included`
position ×2, the top map reversed, `-NaN`, a tag in `included`), the codec partition (27 rows incl. `5b ff×8` — HEAD did
NOT crash here, it answered `invalid_request` via a negative `Int` length — + 5 antecedents), 14 member-name pins, the
Rule 4a encoder row. Plants: X1 (duplicate → `invalid_request`) → wire + partition; **X2 alone, X3 alone (whole-frame tag
looked through) and X3b alone (a tag on a `uri`/`request_id` value looked through) are caught only by the NAME pins** (the
compare keeps the wire right); X2a/X3a/X3c (each + no compare) → wire + partition + names (+ 2 `SelftestSpec` rows; X3a
also `tag_reject.4` of the corpus); X4 → wire (NaN rows) + partition + names. Unsure items classed as go.

## Apply order

R-u → R-v → R-x, each its own commit. **The go vanguard goes first and records SITES here.**

## Done means

Every rule on all five, each with its own unit gate and every plant caught; the pinned census `797 · 0F` on all
five with the P/W/F/S breakdown and the `budget_exhausted` grep; `spec_pin` → `0.8.3.23` on the M1 roster rows.

## Tranche A — the 28 L2 `check_path_permission` cells, driven in-process (arch `-b` §2)

**Not a spec rule; a measurement arch asked every seat for.** "A, B and D green" is the written trigger for `CP-16`.
No oracle vector reaches any L2 cell at the pinned set (`tools/scope-cell-table.py`: 28 of 28 `—`), so on M1 these
are driven **in-process, at the peer's `check_path_permission`** — a table test, not a wire run, and reported as
exactly that.

**The cells** (`python3 tools/scope-cell-table.py | grep '^| \`L2'`): `{handlers, resources}` × `{include,
grant-exclude}` × `{concrete, trailing/*, /*/interior, bare *, NEVER_MATCH}` = 20, plus `operations` ×
`{include, grant-exclude}` × `{literal, trailing/*, bare *, path-form string}` = 8.

**Shape of each cell.** One grant whose other two dimensions admit the probe (`["*"]`), and whose dimension under
test carries the operand (include) or `include:["*"]` plus the operand as `exclude` (grant-exclude). Two arms:
the **deny** (a probe the operand must not admit, or must exclude) and the **positive control** (a probe it must
admit, or that the exclude must leave admitted). **The expected answer is what §5.4 `matches_pattern` computes after
§5.5 canonicalization** (path dims) or the id-scope literal grammar (`operations`) — derive it from the text, per
operand, before running. Where an arm cannot exist (a `NEVER_MATCH` include admits nothing, so it has no positive
arm), say so in the test and count the cell as one arm, never as two. **If two readings of §5.4 give different
answers for an operand, that is an `unsure` item for the report**, not a test to fudge.

**PLANTS:** A1 drop the exclude test on one dimension (every GX deny goes ALLOW); A2 canonicalize `operations` as a
path (the `path-form string` cells move); A3 make `matches_pattern` treat `NEVER_MATCH` as `*`.

**SITES — go (Tranche A, 2026-10-02):** `checkPathPermission` (`src/peer/capability.go`) driven in-process by ONE table
test, `TestTrancheAL2CheckPathPermission` in `src/peer/tranche_a_test.go`: 28 cells, **50 arms** (asserted by the test).
Frame L = a canonical local id, F = a second canonical id; the non-tested dimensions carry `["*"]`; defaults handler
`system/tree`, op `get`, path `/L/app/notes/a`. Operands: handlers `system/tree` · `system/*` · `/*/system/tree` · `*` ·
`*/system/tree`; resources `app/notes/a` · `app/notes/*` · `/*/app/notes/a` · `*` · `*/app/notes/a`; operations `get`
(GX: `put`) · `compute/*` · `*` · `/*/get`. Every expected answer derived from §6.3 → §5.2 `matches_scope` → §5.4 /
id-scope grammar before running; **the peer agreed on all 50 arms, no code change.** **Six cells are ONE arm**, each
stating why: `{HAN,RES}-IN-NEVER_MATCH` (admits nothing), `{HAN,RES}-GX-NEVER_MATCH` (an unmatchable exclude excludes
everything, §5.2 0.8.2.21 — a second recipe-shaped arm cannot be positive), `OPE-IN-bareS` (id-scope `*` admits every
value — **no deny arm**), `OPE-GX-bareS` (`*` minus `*` is empty). **One deviation from the recipe's shape, stated on
the arm:** `{HAN,RES}-GX-bareS`'s positive arm WIDENS the include to `/*/*` — under `include:["*"]` both sides are
`/L/*` and no positive arm exists; widened, a foreign `/F/…` subject is admitted and not carved out by the local-only
`*` exclude, which is the fact the cell is about. The `bareS` include deny arm on path dims is likewise the foreign
subject (bare `*` is `/L/*`, not universal). Plants, each in a scratch copy under `output/`: **A1** run per dimension —
A1h reddens the 5 `HAN-GX` deny arms, A1o the 4 `OPE-GX`, A1r the 5 `RES-GX`; **A2** (operations through `kindPath`)
reddens `OPE-IN-path-formstring` deny and `OPE-GX-path-formstring` positive; **A3** reddens `HAN-IN-NEVER_MATCH` and
`RES-IN-NEVER_MATCH`. Nothing else moved under any plant. `run-s2.sh` floor 120 → 121.

**SITES — ocaml (Tranche A, 2026-10-02):** `Capability.check_path_permission` driven in-process by `m1_sweep23.ml`
`tranche_a`: the same 28 cells / **50 arms** / six one-arm cells / `{HAN,RES}-GX-bareS` widening as go, each row
re-derived from §6.3 → §5.2 → §5.4 / id-scope before it ran, plus one shape check (28 unique ids, 50 arms, one-arm
reason ⇔ one arm) = 51 checks. **The peer agreed on all 50 arms, no code change, no unsure item.** Plants in a scratch
copy: A1h → the 5 `HAN-GX` deny arms; A1o → the 4 `OPE-GX`; A1r → the 5 `RES-GX` + the older `cpp: a grant exclude
covering the path denies`; A2 → `OPE-IN-path-formstring` deny + `OPE-GX-path-formstring` positive; A3 → the two
`IN-NEVER_MATCH` deny arms + the older `eff: unmatchable caller exclude carves out nothing`. Selftest floor (also
`run-s2.sh`) 228 → 408 = − 26 (R-g 12, R-T 14 deleted) + 206.

**SITES — swift (Tranche A, 2026-10-02):** `Capability.checkPathPermission(operation:path:handlerPattern:authority:localPeerID:)`
(§6.3's authority signature) driven by `TrancheATests.testTrancheAL2CheckPathPermission`: go's 28 cells / 50 arms, same
operands, the same six one-arm cells and the two widened `GX-bareS` positive arms, every answer derived from the text before
the run. **The peer agreed on all 50 arms, no code change, no unsure item.** Plants in a scratch copy: A1h → the 5 `HAN-GX`
deny arms; A1o → the 4 `OPE-GX`; A1r → the 5 `RES-GX` + `ScopeAlgebraTests.testGrantExcludeCoveringThePathDenies`; A2 → the
two `path-formstring` arms; A3 → the two `IN-NEVER_MATCH` arms + `ScopeAlgebraTests.testUnmatchableCallerExcludeCarvesOutNothing`.
`run-s2.sh` floor 195 → 206 (+31: OneForm 17, HelloTimestamp 8, NonCanonicalECF 3, TrancheA 1, RequestID 2; −20: PeerScope
12, TargetCanonical 7, Binding 1).

**SITES — lean (Tranche A, 2026-10-02):** `Capability.checkPathPermission` driven in-process by `Selftest.lean`
`trancheA`: go's 28 cells / **50 arms**, same operands, the same six one-arm cells and the two widened `{HAN,RES}-GX-bareS`
positive arms, every answer re-derived from §6.3 → §5.2 → §5.4 / id-scope before the run, one row per arm plus one shape row
(28 unique ids, 50 arms, one-arm reason ⇔ one arm) = 51 rows. **The peer agreed on all 50 arms, no code change, no unsure
item.** Plants (scratch edit, reverted, sources md5-checked): A1h → the 5 `HAN-GX` deny arms; A1o → the 4 `OPE-GX` + the
older `sentinel ID-SCOPE: the exclude still EXCLUDES…`; A1r → the 5 `RES-GX` + 2 older scope-algebra rows; A2 → the two
`path-formstring` arms + `sentinel ID-SCOPE: an operations exclude of */apply does NOT deny`; A3 → the two `IN-NEVER_MATCH`
arms + `effectiveTargets: the caller-exclude arm is fail-OPEN…`. Selftest floor (`selftest-floor.sh`, read by `run-s2.sh` and
`run-s3.sh`) 224 → 379 = − 28 (R-g 14, R-T 14) − 1 (R-i) + R-x 57 + R-u 56 + R-v 20 + Tranche A 51.

**SITES — haskell (Tranche A, 2026-10-02):** `checkPathPermission` (`src/EntityCore/Capability.hs`) driven in-process by
`test/TrancheASpec.hs` (one example): 28 cells / **50 arms** / six one-arm cells, each saying why, and the two widened
`{HAN,RES}-GX-bareS` positive arms, as go. Operands: handlers `system/tree` · `system/*` · `/*/system/tree` · `*` ·
`../system/tree`; resources `app/x` · `app/*` · `/*/app/x` · `*` · `../app/x`; operations `get` · `tree/*` · `*` · `/*/get`;
the path-dim bare-`*` include deny arm is a foreign `/F/…` subject. Every answer derived from §6.3 → §5.2 `matches_scope` →
§5.4 / the id-scope grammar before the run; the example also asserts the shape (28 cells, 50 arms, 6 one-arm cells, a
reason on each, one deny per two-arm cell). **The peer agreed on all 50 arms, no code change, no unsure item.** Plants
(in place, reverted byte-identically): A1h → the 5 `HAN-GX` deny arms; A1o → the 4 `OPE-GX` + the older `ID-SCOPE: the
exclude still EXCLUDES what it literally names`; A1r → the 5 `RES-GX` + 2 older `checkPathPermission`/sentinel rows; A2 →
`OPE-IN-path-formstring` deny + `OPE-GX-path-formstring` positive (+ the older `operations exclude … does NOT deny`); A3 →
the two `IN-NEVER_MATCH` deny arms (+ 2 older sentinel rows). `run-s2.sh` floor 330 → 361 (− 26 PeerScopeSpec; + OneForm
43, Binding +1, HelloTimestamp 8, NonCanonical 4, TrancheA 1).
