# Sweep recipe — `0.8.2.31` → `0.8.3.13` (tier M1)

**What this is.** A per-rule recipe for bringing the five tier-M1 peers from `0.8.2.31` to
`ENTITY-CORE-PROTOCOL 0.8.3.13`. Derived from the vendored text
(`protocol-generator/shared/spec-data/v0.8.3.13/`, diffed against `v0.8.3/`; CBOR `1.8 → 1.9`,
TYPE-SYSTEM `4.3 → 4.5`), the spec repo's thirteen fold commits and the proposals they fold,
and a read-only source walk of all five peers. **Nothing here was compiled, run or driven.**
Format follows `SWEEP-RECIPE-0.8.2.25-to-31.md`. Read that recipe's FIELD CORRECTIONS first —
the ones that bind here are restated below, not re-derived.

> ⚠ **This file is NOT in `spec-data/v0.8.3.13/`, on purpose** — that directory is a verbatim
> SHA-256-pinned snapshot, architecture's to author. Derived guidance lives here in `lifecycle/`.

## ⛔ READ FIRST — four things that make this sweep different from the last one

**1. NO RULE IN THIS RECIPE HAS AN ORACLE GATE.** The oracle implements **no** `0.8.3.x` rule:
`check_caller_path`, `serve_bound` and `peer_id_of` occur in **0** `.go` files of `entity-core-go`,
at the pinned `78db4a9` **and** at `dev` HEAD `6da96a7` (re-grepped 2026-10-01). `deadline_ms` (R-h)
and `resolve_peer_scope` (R-g) also occur in **0**. The only rule in this document that any oracle
gates is R-l, and only the **candidate** (`undefined_op_unauthorized_is_403_not_501`, declared in
`cmd/internal/validate/connectivity_section33.go` at `6da96a7`, **absent at `78db4a9`**). So **every
rule ships with a local test, a named PLANT that turns it red, and the R-W wiring (a tested exit
code AND a count floor)** — or it does not ship. A census going green after this sweep is evidence
of **no regression**, never evidence that a rule landed.

**2. ⛔ R-f (connect refusal order) IS HELD — WRITTEN, DO NOT APPLY.** See R-f's banner. Two of its
changes would also redden checks the pinned and candidate oracles both run today.

**3. THE `.31` RECIPE'S R5 IS SUPERSEDED IN ITS CODE AND ITS SITE.** R5 told peers to answer
`403 capability_denied` when `dispatch-outbound`'s own grant is absent. `0.8.3.6`/`.13` give that
failure its own code, **`403 permission_denied`**, and move it to the **dispatch layer** (after
`check_permission`, before any handler body). **R13 is NOT superseded** — a *valid* own grant that does
not cover the onward dispatch stays `capability_denied`, and `0.8.3.13` now says so normatively.
Details under R-d.

**4. THE PLANT IS PART OF THE RULE.** Carried from the `.31` recipe's corrections, which all bind here:

| `.31` # | what it teaches, applied to this sweep |
|---|---|
| **C1, C3** | An evidence test is worthless until a **named plant** turns it red. Every EVIDENCE block below names its plant. |
| **C25** | A worker who cannot execute owes **the exact plant and its fixture, in the report**; running it is the coordinator's step. |
| **C26** | Every refusal row needs a **positive antecedent through the same call**, and the plant must redden the rule row **while the antecedent stays green** — or the fixture only proves "refuses everything". |
| **C10, C21, C33** | Wire **both** a tested exit code (catches a break) **and** a count floor or exact count (catches a deletion). Read the rc **outside any pipe**. Read the marker before deciding which you still owe. |
| **C19, C32** | Check whether the thing you are about to *validate* exists, is *signed*, and is minted *after* identity. R-d hits this on 4 of 5 peers. |
| **⭐ meta** | A worker's green suite is not a measurement. The pin moves on the coordinator's census + per-check diff, never on a report. |

## Provenance — what was read

| | |
|---|---|
| Spec text | `spec-data/v0.8.3.13/ENTITY-CORE-PROTOCOL.md` (`6909eeec…`), `ENTITY-CBOR-ENCODING.md` (`592fceba…`), `ENTITY-NATIVE-TYPE-SYSTEM.md` (`3f6b0d28…`); the "before" is `spec-data/v0.8.3/`. Quotes below are verbatim from the `.13` files |
| Non-vendored | `GUIDE-CONFORMANCE.md` §7a.1b (R-h's only home) — `entity-system-architecture` `guides/`, sha256 `1304d79d…`, **equal to `guide_conformance` in `tools/oracle-pin.env`** (re-hashed 2026-10-01) |
| Fold commits | `entity-core-protocol` `55a9c4c..61e37a3 -- specs` (13 commits, `0.8.3.1`…`.13`) |
| Proposals (conformance cases) | `PROPOSAL-ROW-ONE-IS-TWO-AUTHORITIES-AND-THE-ALGORITHM-TAKES-ONE` §3 · `…-THE-CEILING-IS-THE-HANDLERS-DECLARED-REACH-AND-ITS-OWN-GRANT-IS-THE-DEFAULT` §7 · `…-THE-HANDLERS-OWN-GRANT-HAS-A-CODE-AND-A-HANDLER-WITH-NO-BODY-IS-NOT-IMPLEMENTED` §5 + §7.6 · `…-A-RESERVED-CODE-IS-HELD-NOT-ALLOCATED` §5 + §7.1 · `…-THE-PEER-ID-IS-DERIVED-AND-THREE-SITES-STILL-READ-IT` §3 (all under `entity-core-protocol/docs/proposals/`) |
| Our review of the text | `docs/outbox/` packet `ROUTING-2026-10-01-a-entity-system-architecture-the-review-you-asked-for-two-rulings-pushed-back-the-connect-order-is-not-total-yet-and-gos-worklist-is-half-done` — §2.1 (connect order not total), §2.4 (`.13`'s Level-2 gap), §3 (ground-up census) |
| Oracles | then-pinned `78db4a9` (executed set `7aa6f3de…`, 778 checks; retired 2026-10-01); candidate `entity-core-go` `dev` `6da96a7` (23 commits past the pin) |
| Peer source | `protocol-generator/{go,haskell,lean,ocaml,swift}/` at keystone `dev` `c2faef04`, every peer read for 16 named sites; ~15 load-bearing cells re-read by hand (marked ✓ where it matters) |

## Scope — who is owed this

**Exactly the five M1 peers: `go` `haskell` `lean` `ocaml` `swift`.** All five carry
`spec_pin = 0.8.2.31` in `tools/peer-tiers.tsv` and are `778 · 0F` on the pinned oracle.

**The `.25 → .31` backlog is PARKED, not abandoned** (operator decision 2026-10-01; ledger and
resume point in `docs/status/HANDOFF-2026-09-28-sweep-backlog-coordinator-state.md`). Do not apply
this recipe to a peer still at `0.8.2.25` — it presumes the `.31` PD-2 gate and §6.8 scaffold grant.

**Baseline (2026-10-01): no M1 peer implements any `0.8.3.x` rule, and no generated peer of the 46
does.** The §4 screen scores **0 on all six markers on all five**.

---

# 1. The rules

Each rule: **RULE · SPEC · SITE (per peer) · EVIDENCE (cases + PLANT) · SEEN IN · ORDER · SIZE.**
`SITE` cells are `(symbol, file)` relative to `protocol-generator/<peer>/`; for the long paths,
**go** = `src/peer/`, **hs** = `src/EntityCore/`, **lean** = `src/EntityCore/`, **ml** = `src/`,
**sw** = `Sources/EntityCoreProtocol/`. *"SEEN IN"* is interop context from the ground-up
implementations, **never a template**.

Rule index: **R-a** `check_caller_path` · **R-b** `peer_id_of` · **R-c** `serve_bound` ·
**R-d** handler-grant validation + no-body `501` · **R-e** reserved codes · **R-f** ⛔ HELD connect
order · **R-g** `resolve_peer_scope` · **R-h** `deadline_ms` · **R-i** §4.6 step 3 binding ·
**R-j** §4.11 bounded close · **R-k** tag policy at any depth · **R-l** `501` only after
`check_permission` · **R-W** wire the tests.

## R-a — Row 1 is TWO authorities: `check_caller_path` (caller capability AND ceiling, one frame)

**RULE.** Every handler-level path check on an access that serves a caller's request — tree `get`,
tree `put`, every listing entry — is `check_caller_path`: `check_path_permission` on the
**principal's capability**, then `check_path_permission` on the **ceiling** (`serve_bound`, R-c),
**both with the same `handler_pattern`** (the handler that owns the operation). Both must ALLOW.
`check_path_permission` itself stays single-authority. The listing filter takes both sets. And where
a handler expands a subject into paths (a pattern target, **a prefix — a directory listing is one**),
a path the request's own `resource.exclude` covers (`is_covered_by`) is **omitted**, no code added.

**SPEC.** §6.3, `check_caller_path` pseudocode (`0.8.3.1`, ceiling `0.8.3.2`):

> ```
> check_caller_path(operation, path, principal_capability, ceiling, handler_pattern, local_peer_id):
>   ; §6.8 ROW 1 — an access that exercises a PRINCIPAL'S authority (0.8.3.1;
>   ; the ceiling corrected 0.8.3.2). principal_capability is the live caller's
>   ; verified capability, or a standing capability a principal armed for this
>   ; handler (an installation grant, a continuation's dispatch_capability) —
>   ; never a propagated one. ceiling is serve_bound(...). Both calls use the
>   ; same frame: handler_pattern names the handler that OWNS the operation,
>   ; whichever set is being consulted.
>   if check_path_permission(operation, path, principal_capability, handler_pattern, local_peer_id) != ALLOW:
>     return DENY
>   return check_path_permission(operation, path, ceiling, handler_pattern, local_peer_id)
> ```

§6.3, *"**Row 1 has one algorithm `[MUST]` (0.8.3.1).** … A single `check_path_permission` call on
either set alone is **not** row 1: on the principal's capability alone it omits the ceiling, and on
the handler's grant alone it is the substitution §6.8 forbids."* §6.3 *Listing filter*: *"**The
authority is §6.8 row 1** — the caller's verified capability, with the handler's serve bound as a
ceiling; both MUST pass — **and the check is therefore `check_caller_path`, never one
`check_path_permission` call (0.8.3.1; ceiling 0.8.3.2).**"* and the new signature
`filter_listing(listing, operation, prefix, caller_capability, ceiling, handler_pattern, local_peer_id)`.
§5.4 (`0.8.3.1`): *"**Where a handler expands a subject into paths** — a pattern target, a prefix —
**every path the expansion yields is a path derived within the caller's request**: it is checked
under §6.8 row 1 (`check_caller_path`, §6.3), **and a path the request's own `resource.exclude`
covers (`is_covered_by`) MUST NOT be acted on `[MUST]` (0.8.3.1).** … An excluded member is omitted,
as the listing filter omits; no code is added."*

**SITE.** Identical shape on all five: one wrapper passes the **caller capability only**, and returns
`true` when there is none. No function takes both sets.

| peer | wrapper (caller-only today) | call sites to convert | listing filter |
|---|---|---|---|
| go | `checkPathPermission` (`capability.go`), called direct, gated on `ctx.hasCap` | tree `handleOp` get + put (`handlers.go`) | `buildListing` / `entryVisible` (`handlers.go`) |
| haskell | `pathPermitted` (hs `Peer.hs`) → `checkPathPermission` (hs `Capability.hs`) | `treeGet`, `treePut` (`Peer.hs`) | `buildListing` / `entryVisible` (`Peer.hs`) |
| lean | `pathPermitted` (lean `Peer.lean`) → `checkPathPermission` (`Capability.lean`) | `treeGet`, `treePut` | `buildListing` / `entryVisible` |
| ocaml | `tree_handler`'s local `path_permitted` (`peer.ml`) → `Capability.check_path_permission` | tree get + put (`peer.ml`) | `Peer.build_listing` / `entry_visible` (`peer.ml`) |
| swift | `Peer.pathPermitted` (`PeerHandlers.swift`) → `Capability.checkPathPermission` | `treeHandler` get + put | `Peer.buildListing` (`PeerHandlers.swift`) |

Add one `check_caller_path` beside `check_path_permission` in each capability module, route every
cell above through it, and add the request's `resource.exclude` test to the listing loop. **The
no-capability early `true` stays** — that is §6.8's peer-root row (*"A peer-root dispatch → **no
check**"*), not row 1. ⚠ **swift:** the "no capability" arm is also reached by a *capability held
only in the store* — see §6 incidental finding (S-1); do not let R-a inherit it.

**EVIDENCE.** Proposal §3's three discriminators, each with its plant and antecedent:

| case | input | expected | PLANT that must redden it (antecedent stays green) |
|---|---|---|---|
| (1) ceiling binds | caller cap covers `P`; the serving handler's serve bound does **not** | `403 capability_denied` | replace the second `check_path_permission` with `ALLOW` |
| (1′) antecedent | same caller, serve bound **does** cover `P` | `200` | — |
| (2) listing omits | same setup through a listing of `P`'s parent | entry absent, `count` excludes it | filter on the caller cap only |
| (3) caller exclude binds the expansion | listing of `dir/` with caller `resource.exclude` covering `dir/x` while the grant does not | `dir/x` absent | delete the `is_covered_by` test |

⚠ **(1) is unconstructible with the tree as shipped**: its own grant is empty, so the antecedent
(1′) cannot be green until R-c declares the tree's reach. That is R-c's ⛔, and it is why R-c goes
first. Drive (1)/(1′) with a fixture handler whose serve bound you control, or with the tree after
R-c using a path outside the declared `max_scope`. **The defect is wire-invisible in the both-ALLOW
case** (proposal §3) — no census sees it.

**SEEN IN.** none yet — `check_caller_path` occurs in 0 files of `entity-core-{go,rust,py}`.

**ORDER.** After R-c. **SIZE.** Small per peer (one function, ~3 call sites); the expansion test is
the only new logic.
**go DONE 2026-10-01:** `checkCallerPath` + `callerExcludes`/`coveredByCallerExclude`
(`serve_bound.go`); tree get, put and `entryVisible` routed through `treeHandler.callerPathAllowed`.
`caller_path_test.go`: 6 tests (including R-c's case 3, *reach never authorizes*); 5 plants, all
caught. Census moved 0 of 778 / 790. **Found on the way, carry to the other four:** `serveBound`
must strip an ABSOLUTE pattern (the tree walk hands the handler `/{peer}/system/tree`). Without
that, a declared `max_scope` is silently skipped and the default own grant answers, so the bound
"works" for the wrong reason. Plant A3 is what found it.

## R-b — `peer_id_of`: a `system/peer`'s peer_id is DERIVED with the key_type table, never read

**RULE.** Every place that needs the identity of a resolved `system/peer` (root-granter check,
multisig member check, grantee check, signature-ingestion binding path) calls one
`peer_id_of(peer)`: map `data.key_type` through the §1.5 string→code table; **unallocated or
unsupported → `null`**; else derive from `(public_key, code)`. A `null` is treated as unresolvable:
a root check **denies**, ingestion **does not bind**.

**SPEC.** §7.4 (`0.8.3.1`):

> ```
> peer_id_of(peer):
>   ; The peer_id of a resolved system/peer entity. §3.5's type is
>   ; {public_key, key_type} and carries NO peer_id field (v7.65), so every
>   ; consumer derives it here and never reads a field (0.8.3.1).
>   code = key_type_code(peer.data.key_type)   ; §1.5 string → code table
>   if code is null: return null               ; unallocated key_type — no peer_id
>   return derive_peer_id(peer.data.public_key, code)
> ```

*"**A `system/peer`'s `peer_id` is derived, never read `[MUST]` (0.8.3.1).** … each call site treats
a null `peer_id` as it treats an unresolvable entity (a root check denies; ingestion does not bind).
An implementation MUST derive with the same `key_type` table it verifies signatures with: a recovery
narrower than that table does not fail — it binds a signature at a different path, and the later
lookup misses."*

**SITE.** **No peer reads a `peer_id` field** (all five derive — audit result, ✓). **All five
derive IGNORING `key_type`**, hard-coding Ed25519, which is what R-b changes:

| peer | derivation today | call sites |
|---|---|---|
| go | `peerIDOfPublicKey` (`identity.go`/`capability.go`) | root granter + multisig M6 + `resolveGranterPeerID` + grantee check (`capability.go`); `ingestSignatures` (`peer.go`) |
| haskell | `peerIdOfPubkey` (hs `Identity.hs`, `derivePeerId 0x01`) | `verifyCapabilityChainRootedAt`, `verifyMultiSigRoot`, `resolveGranterPeerId`, `linkGranterPeer`, `granteeIsLocal` (`Capability.hs`); `ingestSignatures` (`Peer.hs`) |
| lean | `Identity.peerIdOfPubkey` (`formatPeerId 0x01 0x00`) | `linkGranterPeer`, `rootAuthorityOf`, `dispatchGranterPeer`, `targetMintedPeersRelaxation`, `ingestSignatures` (`Peer.lean`) |
| ocaml | `Identity.peer_id_of_pubkey` (`identity.ml`) | `verify_capability_chain`, `verify_multisig_root`, `resolve_granter_peer_id`, `link_granter_peer`, `target_minted_peers_relaxation` (`capability.ml`); `ingest_signatures` (`peer.ml`) — which **reads `text_field "peer_id"` and discards it**: delete that read |
| swift | `PeerID.fromEd25519` (`PeerID.swift`) | `verifyChain`, `verifyMultiSigRoot` (`Capability.swift`); `granterPeerIDFrom`, `granterPeerID(of:)`, `ingestSignatures` (`Peer.swift`) |

Every peer verifies **Ed25519 only** on the wire (haskell's Ed448 is test-only in `AgilitySpec.hs`;
ocaml's `src/agility/key_types.ml` table is not linked into `bin/host`), so the table R-b uses is
`{"ed25519" → 0x01}` and **everything else → null**. That is "the same table it verifies signatures
with"; do not import the agility table into the derivation without importing it into verification.

**EVIDENCE.** (a) a capability chain whose root `system/peer` carries the **local** public key but
`key_type = "ed448"` (or an unallocated string): root check **denies** — PLANT: ignore `key_type`
(today's behaviour) → it verifies. Antecedent: the same chain with `"ed25519"` verifies. (b) an
inbound envelope whose `included` signer `system/peer` has an unallocated `key_type`: **no** binding
under `/{…}/system/signature/` — PLANT: same. ⚠ The proposal's discriminator (*"a chain whose
signer's `key_type` is not Ed25519 has its signature bound at and found at…"*) is **not applicable**
to a peer that verifies only Ed25519 — say so in the test, do not fake it.

**SEEN IN.** The proposal records every ground-up seat as already deriving (`Impact`); not re-read.

**ORDER.** Independent; first is fine. **SIZE.** Small — one helper, ~5 call sites, one `null` arm each. **go DONE
2026-10-01:** `peerIDOf` (`identity.go`, table `{"ed25519"}`, absent `key_type` → none) at six sites
(`ingestSignatures`, `resolveGranterPeerID`, `linkGranterPeer`, M6 membership, root granter, grantee
check). The authenticate binding in `handlers.go` derives from the request's own key fields, not a
resolved `system/peer`, and is R-i's. `peer_id_of_test.go`: 4 tests, 3 plants caught. The fixture that
discriminates is the **local** key under `key_type: "ed448"`: every signature still verifies, so
only the key-type rule can refuse it. Census moved 0 of 778 / 790, so the oracle always sends
`key_type`.

## R-c — The ceiling is the SERVE BOUND: `max_scope` when declared, else the handler's own grant

**RULE.** `serve_bound(handler, handler_grant)` returns `{grants: handler.max_scope}` when the
manifest declares `max_scope`, else the handler's own grant. It is a **bound, never an authority**:
it is only ever the ceiling half of `check_caller_path`, never a substitute for the principal. It is
exposed in the handler context beside `handler_grant` and `caller_capability`. The principal half
is the live caller's verified capability **or a standing capability a principal armed** (an
installation grant, a continuation `dispatch_capability`) — **never a propagated one**.

**SPEC.** §6.3 (`0.8.3.2`):

> ```
> serve_bound(handler, handler_grant):
>   ; §6.8 ROW 1'S CEILING — how far a caller may direct this handler (0.8.3.2).
>   ; The manifest's max_scope when declared; otherwise the handler's own grant.
>   ; Never absent. A bound is not an authority: it is only ever intersected
>   ; with a principal's capability, so it is not signed and confers nothing.
>   …
>   if handler.data.max_scope is present:
>     return {data: {grants: handler.data.max_scope}}
>   return handler_grant
> ```

§6.8: *"⛔ **Row 1's ceiling is the handler's SERVE BOUND, and it is never absent `[MUST]` (0.8.2.24;
corrected 0.8.3.2).** … **A handler whose caller-serving reach exceeds its own grant MUST declare
`max_scope` `[MUST]`:** its own grant is the authority it spends **for itself** (row 2) and is kept
to its own work; the serve bound is how far a caller may **direct** it, and confers nothing."* §3.7's
`max_scope` comment lost *"System handlers (system/*) SHOULD NOT set max_scope"* in the same fold.

**SITE.** `max_scope` is **declared in the type floor and read nowhere** on all five: go
`typedefs.go`, haskell `TypeDefs.hs`, lean `TypeDefs.lean`, ocaml `type_defs_data.ml`, swift
`TypeRegistry.swift`. The function lands in each capability module; it is fed from the resolved
manifest at the dispatch site (go `runChain`, hs/lean/ml `dispatch`, sw `Peer.dispatchInner`).

⛔ **THE TREE'S OWN GRANT IS EMPTY ON ALL FIVE — AND THAT IS A `0.8.2.3` DEFECT, NOT A GAP FOR A
CONVENTION.** *(Corrected 2026-10-01 at the go vanguard. This paragraph said to DECLARE the tree's
reach as `max_scope` and called the value "a keystone convention, not spec". That was wrong.)* §6.8
pins a **default self-grant** for every handler that declares neither `requested_scope` nor
`internal_scope`, normative since `0.8.2.3` and quoted from the vendored text:

> ```
> grant_scope = manifest.data.requested_scope
>            or manifest.data.internal_scope
>            or [ { handlers:   {include: ["*"]}
>                 , operations: {include: ["*"]}
>                 , resources:  {include: ["/*/*"]}
>                 ; peers: OMITTED — defaults to {include: [local_peer_id]} (§3.6)
>                 } ]
> ```
>
> *"…an implementation that reads `[]` literally produces handlers that cannot function."*

All five bind `[]` for the bootstrap handlers (go: `bootstrapHandlerEntities` when
`spec.ownGrants == nil`), and go's `register` also defaulted to `[]` **and dropped a declared
`max_scope`** from the handler entity. Nothing read the grant as a ceiling until R-a, which is why
it never showed. **So R-c is three things, all spec-derived:** (i) the default self-grant at both
sites, with an explicit `[]` kept (*"MAY be empty"*); (ii) `register` carries `max_scope` onto the
handler entity; (iii) `serve_bound`. **No `max_scope` is declared for the tree.** With the default
grant it is `/*/*`, and `EXTENSION-TREE` §8.5 says the same: *"a handler whose own grant is a
wildcard pays no practical cost for the second check."* **Measured on go: the change moved 0 of 778
and 0 of 790 checks.** The only reader of an own grant today is the `dispatch-outbound` PD-2 gate,
which keeps its explicit narrow grant.

**EVIDENCE.** Proposal §7's four, each a pair:

| case | expected | PLANT |
|---|---|---|
| (1) declared reach serves — own grant covers only its namespace, `max_scope` covers `P`, caller covers `P` | allow | ignore `max_scope` (use own grant) |
| (2) default bound binds — same handler, no `max_scope` | refuse | treat absent `max_scope` as "no ceiling" (the `EXTENSION-TREE` §8.5 reduction — the exact misreading §6.8 names) |
| (3) reach never authorizes — caller does **not** cover `P`, `max_scope` does | refuse | return the serve bound as the authority (one call on `max_scope`) |
| (4) standing authority | allowed iff `dispatch_capability` **and** the target's serve bound cover `P` | — **N/A on all five**: no continuation extension. State it in the test file; do not invent one |

(1) and (2) are each other's antecedent.

**SEEN IN.** none as a function. Interop note only: our review packet §3 item 5 records go's
`advertisedServedScope` (`core/peer/peer.go`) putting `MaxScope` verbatim into the authenticate
advertisement, and py's builder passing `max_scope=internal_scope` — one object in a mislabelled slot.

**ORDER.** First of the authority arc (before R-a). **SIZE.** Small. **go DONE 2026-10-01:**
`serve_bound.go` + `serve_bound_test.go` (7 tests, 8 plants all caught), `run-s2.sh` floor 32.

## R-d — The handler's own grant is validated at DISPATCH: missing/invalid → `403 permission_denied`; resolved but bodiless → `501 unsupported_operation`

**RULE.** In the dispatch path, **after `check_permission` ALLOWs and before any handler body runs —
language-native or entity-native** — resolve `system/capability/grants/{pattern}` and validate it:
**presence · authority** (`granter` == local identity hash) **· signature** (verifies against the
local key) **· temporal validity**. Any failure → **`403 permission_denied`**, no fallback to the
caller's capability. Carry the validated grant in the handler context. Then, a handler that resolves
but has **no runnable body** (no native body and no `expression_path`; an `expression_path` that names
nothing; an expression this peer cannot evaluate) → **`501 unsupported_operation`**, never `404`,
never a private spelling. Order: `404 handler_not_found` (resolution) → `403 capability_denied`
(`check_permission`) → `403 permission_denied` (grant) → `501` (body) → the handler.

**SPEC.** §6.5 (`0.8.3.13`): *"**The handler grant is validated AFTER `check_permission`, and before
the handler step `[MUST]` (0.8.3.13).** … An implementation MUST NOT answer **`403
permission_denied`** to a request `check_permission` would refuse … And because the grant is
validated before the handler step, a request that fails both is **`permission_denied`**, never
`501`."* §6.8: *"1. **Presence.** … If absent → **403 `permission_denied`** (§3.3). 2. **Authority.**
The `granter` field equals the local peer's identity hash … 3. **Signature.** The signature verifies
against the local peer's public key. 4. **Temporal validity.** … A grant that fails any check is
treated identically to a missing grant: dispatch MUST return **403 `permission_denied`** (§3.3)."*
§6.1 (`0.8.3.6`): *"**No runnable body `[MUST]` (0.8.3.6).** A handler that resolves but cannot be
executed here — no language-native body is bound to it and it has no `expression_path`; its
`expression_path` names no entity; or its expression is of a kind this peer cannot evaluate — answers
**501 `unsupported_operation`** (§3.3), after `check_permission` and the handler-grant validation
(§6.5) … It is never `404 handler_not_found`"*. §3.3's 403 row (`0.8.3.13`): *"The two codes split on
**whether a coverage check ran** … A valid handler grant that does not cover an access is therefore
`capability_denied`, never `permission_denied`."* §9.1: *"This applies to every handler,
language-native or entity-native: a missing grant is never passed over."*

**⛔ SUPERSESSION OF THE `.31` RECIPE.** **R5** said: unbind the `dispatch-outbound` grant and
*"the answer must be `403 capability_denied`"*. Under `.13` that input never reaches the handler:
dispatch answers **`403 permission_denied`**. R5's in-body absent branch (`"no handler grant for …"`
→ `capability_denied`, present on go/hs/lean/ml; sw folds it into the gate's `false`) becomes
**unreachable** once dispatch validates — **delete it and read the grant from the context**, which
also discharges `.31`'s C7(b) (*"carry it rather than re-read it" had no referent*). R5's EVIDENCE
line is **wrong as of `.13`** and any test pinning `capability_denied` for an absent grant must be
re-pointed. **R13 stands**: a *valid* own grant that does not cover the onward dispatch is
`403 capability_denied` (§3.3's sentence above is now its normative home, not only
`GUIDE-CONFORMANCE` §7a.1a). ⚠ §6.6 item 2 still reads *"**Fail-closed on missing grant.** A
handler whose grant chain does not cover the request returns `403 capability_denied`"* — a stale home
we reported (review packet §2.4); §6.8 and §6.5 govern.

**SITE.** **No peer validates any own grant on the inbound path** (all five: `NOT LOCATED`, searched
`capability/grants`, `grantPathFor`, `ownGrant`; native handlers dispatch with no lookup). The
landing site is the line between the `check_permission` ALLOW and the handler match:

| peer | land between | no-body today (must become `501 unsupported_operation`) | ⛔ bootstrap grant signature |
|---|---|---|---|
| go | `checkPermission` and the `p.handlers` dispatch in `runChain` (`peer.go`) | `entityNativeDispatch` (`peer.go`): `501 no_handler_body` ✓, `404 expression_not_found` ✓, `501 unsupported_expression` | **discarded** — `token, _ := p.mintToken(…)` in `bootstrapHandlerEntities` (`bootstrap.go`) ✓ |
| haskell | `checkPermission` and the handler match in `dispatch` (`Peer.hs`) | `entityNativeDispatch`: `501 no_handler_body` ✓, `404 expression_not_found` ✓, `501 unsupported_expression` | **discarded** — `(token, _) <- mintToken …` in `installBootstrapHandler` ✓ |
| lean | `checkPermission` `.allow` arm and the stripped-pattern `match` in `dispatch` (`Peer.lean`) | `entityNativeDispatch`: `501 no_handler_body` ✓, `404 expression_not_found` ✓, `501 unsupported_expression` | **discarded** — `let (token, _)` in `bootstrapHandler` |
| ocaml | `check_permission` and the handler match in `Peer.dispatch` (`peer.ml`) | `entity_native_dispatch`: `501 no_handler_body` ✓, `404 expression_not_found` ✓, `501 unsupported_expression` | **discarded** — `let token, _` in `Peer.create` |
| swift | the `checkPermission` block and `invokeHandler` in `Peer.dispatchInner` (`Peer.swift`) | `invokeHandler`'s `default:` → **already `501 unsupported_operation`** ✓; no entity-native path exists (`expression_path` NOT LOCATED) | **stored** — `installHandler` binds the signature at `system/signature/{hex}` ✓ |

⛔ **THE C19/C32 TRAP, AND IT BITES 4 OF 5.** §6.8 step 3 needs the grant's **signature**; go,
haskell, lean and ocaml **mint the bootstrap grant and throw its signature away**. Land R-d's
validation first and **every request to every bootstrap handler answers `403 permission_denied`** —
loud on the census, which is the better failure, but expect it. **Bind the signature first** (swift's
`installHandler` is the in-cohort shape), and re-check where identity derivation sits relative to it
(C32). Also confirm the **`register`** path stores a signature: lean, ocaml and go mint and sign;
**haskell `registerHandler` and swift `registerHandler` (binds `grants: []`) — NOT VERIFIED whether the
signature is bound**; read before landing.

⚠ **Two scoping decisions, stated so they are not rediscovered.** (i) **Connect.** §6.5's chart
sends `system/protocol/connect` down the pre-auth branch, which has no `check_permission` and no grant
step, while §9.1 says *"every handler"* — a conflict we reported (review §2.4, "Smaller"). **Do not
add grant validation to the pre-auth connect route.** (ii) **Level 2.** Our review §2.4 shows `.13`'s
non-interference holds at `check_permission` but not at `check_caller_path`, which runs inside the
handler after grant validation. That is a spec gap, routed; **implement the text as written**.

⚠ **Side effect to expect on four peers.** On go, haskell, lean and ocaml, a connect URI spelled any
way other than the exact string `system/protocol/connect` already falls into `entityNativeDispatch`
and answers `501 no_handler_body` (source read, not driven). After R-d it answers `501
unsupported_operation`. Not a regression; do not "fix" it inside this sweep.

**EVIDENCE.** Proposal §5 + §7.6, seven rows. All are local (no wire seam unbinds a grant):

| # | input | expected | PLANT |
|---|---|---|---|
| 1 | grant **absent**, caller covered | `403 permission_denied` | skip validation (go's own pass-through shape) |
| 2 | grant valid, caller **not** covered | `403 capability_denied` | — (pairs with 1: one code for both passes either alone) |
| 3 | caller not covered **and** grant missing | `403 capability_denied` | move validation **before** `check_permission` |
| 4 | covered caller, **no grant and no body** | `403 permission_denied` | test the body before the grant |
| 5 | covered caller, **language-native** handler (e.g. `system/validate/echo`), grant unbound | `403 permission_denied` | exempt native handlers |
| 6 | grant present, **signature** not verifying (or `granter` ≠ local, or expired) | `403 permission_denied` | drop the signature check |
| 7 | grant valid, `expression_path` names nothing | `501 unsupported_operation` | restore `404 expression_not_found` |
| A | antecedent: grant valid, body present, caller covered | `200` | must stay green under every plant above |

Row 6 is the one go/haskell/lean/ocaml cannot pass until the signature is bound — it is the test that
proves the trap above was cleared rather than validation relaxed.

**SEEN IN.** Interop, never template (`entity-core-*` at `6da96a7` / `69a15f7` / `7da380f`): go
seeds bootstrap grants in `createHandlerGrants` (`core/peer/peer.go`) and loads them in
`loadValidatedGrant` (`core/protocol/execute.go`) — but **passes a missing grant through for
language-native handlers** and answers the undefined code `missing` otherwise; py refuses a missing
grant in `Peer._authorize_handler_grant` (`packages/entity-core/src/entity_core/peer/peer.py`) **with
`capability_denied`, not the defined code**. The proposal's own §7.1 census: *"no seat emits the
defined code today."* So: none yet.

**ORDER.** After R-c/R-a is not required; R-d is independent of the authority arc but **must land with
the signature bind in the same change**. **go DONE 2026-10-01:** bootstrap signature bound; `validateOwnGrant` (`serve_bound.go`) in
`runChain` after `checkPermission`; grant carried as `dispatchCtx.ownGrant`, and `dispatch-outbound`'s
in-body absent branch deleted (R5 superseded). Three no-body spellings → `501 unsupported_operation`.
`grant_dispatch_test.go`: 11 tests over a live loopback, 11 plants all caught, including the TRAP plant
(an unbound signature reddens the antecedent). **Carry to the other four: row 6 needs a case with a
signature that NAMES the grant and the local signer but whose bytes do not verify.** Without it, plant
D6 (drop only the cryptographic verify) survived every other row: each of them removed or
mis-addressed the signature, so the lookup refused first. Census moved 0 of 778 / 790; the oracle's
no-body checks accept the defined code. Before R-l (which it subsumes). **SIZE.** Medium: one
validation step + the signature bind + three code renames; the signature verify reuses the chain
verifier's primitive.

## R-e — A Reserved code is never emitted, and is refused AS A CODE IN AN ADDRESS; an offer list just does not intersect

**RULE.** (1) Never mint or transmit content under a Reserved `content_hash_format` (e.g. `0x02`) or
`key_type`. (2) A Reserved code **in an address** — a hash, a key, a `peer_id` — is refused with the
table's unsupported code (`400 unsupported_content_hash_format` / `400 unsupported_key_type`).
(3) A Reserved **identifier in a hello's `hash_formats`/`key_types` offer** is not refused: it does
not intersect. (4) Never advertise one. A codec's construction function serialising a code is
**not** emitting; the obligation is on the peer's mint/transmit paths.

**SPEC.** §1.2 (`0.8.3.8`, `0.8.3.12`): *"**Reserved** — **held, not allocated** … A peer **MUST
NOT** emit a reserved code and **MUST** refuse one it receives with the table's unsupported code —
`400 unsupported_content_hash_format` here, `400 unsupported_key_type` in §1.5. … **What is emitted
and refused is a CODE in an address — a hash, a key, a `peer_id` (0.8.3.12).** Advertising a reserved
algorithm's identifier in a hello's `hash_formats` or `key_types` is advertising support no peer has,
and a peer MUST NOT do it; a responder that receives one does not refuse the hello for it — the
identifier is a value it does not support and simply does not intersect (§4.5). Serialising a code is
not emitting it: a codec's construction path does not consult this table"*. CBOR §4 (v1.9):
*"**Serialising is not emitting (v1.9).**"*

**SITE.** Mostly **already conformant by construction** (source read):

| arm | go | haskell | lean | ocaml | swift |
|---|---|---|---|---|---|
| peer mints only `0x00` | `MakeEntity` (`model.go`) | `makeEntity` | `make` | `Model.make` | `Model.make` / `computeContentHash` |
| library fn accepts any code (allowed) | `Entity.ContentHash` (`src/hash.go`, any code → SHA-256 under its prefix) | `contentHash`/`digestFor` (`ContentHash.hs`, `0x02` → SHA-512) | `ContentHash.contentHash` | `Hash.content_hash` (`hash.ml`) | `ContentHash.hashDigest` (`0x02` → SHA-512) |
| tree `put` refuses Reserved | `admitPut` (`handlers.go`): `0x00`,`0x01` ok, else `unsupported_content_hash_format` ✓ | `admitPut`/`hashDigestLen` same | `admitPut`/`hashDigestLen`: **`0x00` only** | `admit_put`/`hash_digest_len` same as go | `admitPut`/`hashDigestLen` same as go |
| `included` / root ingest of a non-`0x00` hash | `EntityOfCbor` (`model.go`) recomputes under `0x00` → **`400 hash_mismatch`** | `entityOfCbor` (`Model.hs`) → `hash_mismatch` | `Model.ofCborE` → `hash_mismatch` | `Model.of_cbor` → `hash_mismatch` | `decodeEnvelope` (`Wire.swift`) — **reported NOT to recompute or format-check `included`; NOT VERIFIED by hand** |
| hello offer list | `contains` test; extras ignored ✓ | `elem`; extras ignored ✓ | `contains` ✓ | `List.mem` ✓ | containment ✓ |
| hello `peer_id` key type ≠ `0x01` | `400 unsupported_key_type` ✓ | ✓ | ✓ | ✓ | ✓ |
| advertises | `ecfv1-sha256`, `ed25519` only ✓ | same ✓ | same ✓ | same ✓ | same ✓ |

**The one change is the ingest row.** A Reserved code in an `included` entity's or the root's hash
is a *code in an address*, and the peers answer `hash_mismatch` (nothing was mis-hashed; the format is
unsupported). Map **"carried format ∉ supported set"** to `400 unsupported_content_hash_format`
**before** the recompute, and keep `hash_mismatch` for a supported format whose digest is wrong. ⚠
This sits inside §4.7's held refusal-order step 1 (R-f) only for *precedence against other
failures*; the **code** for the single-failure input is not held. ⚠ go/hs/ml also refuse a valid
`0x01` hash at ingest with `hash_mismatch` while accepting it at `put` — `0x01` is **Validated**
(MAY support), so refusing is allowed but the code should be `unsupported_content_hash_format`.
**Swift:** verify the claim before acting.

**EVIDENCE.** Proposal §5 + §7.1: (1) entity under `0x02` at `put` → `400
unsupported_content_hash_format`, control under `0x00` → `200`; (2) same `0x02` entity in `included`
→ `400 unsupported_content_hash_format` — PLANT: drop the pre-recompute format test → reads
`hash_mismatch`; antecedent: a `0x00` entity with a wrong digest still reads `hash_mismatch`; (3) a
hello whose `hash_formats` lists `ecfv1-sha512` **plus** `ecfv1-sha256` is accepted and `0x00` is
selected — PLANT: refuse on any unknown identifier; (4) a hello whose `peer_id` encodes a Reserved
key type (`0x04`) → `400 unsupported_key_type`. (1) and (4) are already passing by source read; keep
them as regression rows. **Do not** write a check requiring `0x03` (Allocated) to be refused or
accepted (proposal §5 case 3).

**SEEN IN.** Proposal §3 census: rust `core/hash` `digest_len_for_format` supports `0x00`/`0x01`
only; py's verify path refuses `0x02`, its construction path still mints it.

**ORDER.** Independent. **SIZE.** Small (one branch at ingest per peer, plus swift's audit). **go DONE 2026-10-01:**
`ErrUnsupportedHashFormat` in `EntityOfCbor` (`model.go`), decided before the recompute, mapped in
`preAdmissionRefusal`. `hash_format_test.go`: 5 tests, 5 plants caught. **Carry to the other four:**
(i) the format is a **varint**, so decode it with the codec, never by reading the first byte (plant E3:
a truncated varint would read as "unsupported" instead of malformed); (ii) **audit existing fixtures
for an accidental format code.** go's `TestDecodeBoundaryCauseSplit` "tampered" hash was 33 × `0x22`,
which names format `0x22`, and it reached `hash_mismatch` only because nothing checked the format
first. The fixture was corrected to flip a digest byte of the real `0x00` hash; the assertion is
unchanged. Census moved 0 of 778 / 790.

## R-f — ⛔ HELD — DO NOT APPLY — total connect refusal order; `501` for an unimplemented connect op

> ⛔ **HELD (2026-10-01). Written so the work is ready; applying it now is a defect.**
> **Why.** (1) We reported `0.8.3.10`'s §4.7 order as **not total** (review packet §2.1):
> refusal-order step 1 (*"every §4.11 cause"*) swallows §4.11's *"Connect-auth proof-of-possession
> failure"* row, putting `401 authentication_failed` ahead of step 0's `400 unsupported_key_type`;
> §4.2, §6.5's chart and the Hardening block give a post-establishment connect request **two answers**
> (`409` vs `401`); an **absent `nonce`** lands on step 4 (`400 invalid_request`) and on the
> `invalid_nonce` row (`401`); and step 4's *"it is step 5 or 6"* is **off by one** (5 is `protocols`,
> 6 `hash_formats`, 7 key types). (2) The pinned oracle's **`agility_unknown_1`** sends a hello with
> `entity-core/v7` and a bad key type (`cmd/internal/validate/format_agility.go`); it passes today
> **only because every M1 peer checks key types before `protocols`** — reorder protocols-first and it
> answers `400 incompatible_protocol` and **reddens all five**. (3) **Both oracles** — `78db4a9` and
> `6da96a7` — still assert **`400 invalid_request`** for an unknown connect operation
> (`connect_unknown_operation`, `connect_unknown_operation_established`, `scoreConnErr`,
> `connectivity_conn_errors.go`, category `connectivity` — core, `FAIL:wrong-status` on mismatch).
> Answering `501` fails two core checks on both.
> **Release condition — BOTH:** arch corrects §4.7 in a later revision, vendored in its own directory;
> **AND** `tools/oracle-pin.env` is re-pinned to an oracle carrying go's agility fix and the `501`
> expectation. Then re-derive this rule from that text; do not apply this draft verbatim.

**RULE (as `.13` states it).** For a connect input failing several rows, answer the first in:
pre-admission → operation (unimplemented connect op → **`501 unsupported_operation`**, in any state)
→ connection state (`409`; parameters not evaluated) → structure (`400 invalid_request`) →
`protocols` (`400 incompatible_protocol`) → `hash_formats` (`400 incompatible_hash_format`) → key
types (`400 unsupported_key_type`). `authenticate` with **no live nonce** → `401 invalid_nonce`
**before** §4.6 step 0; a nonce *mismatch* stays after step 0.

**SPEC.** §4.7 *"**Refusal order across rows `[MUST]` (0.8.3.5).**"* (steps 1–7, quoted in full in
the snapshot), *"**Steps 6 and 7 are ordered although neither depends on the other (0.8.3.10).**"*,
the row *"**Unimplemented connect operation** — … | `unsupported_operation` | **501**"*; §4.6 step 1,
*"**The no-live-nonce arm of this step is evaluated BEFORE step 0 `[MUST]` (0.8.3.10).**"*

**SITE (today).** All five order hello **`hash_formats` → `key_types` → `peer_id` key type →
`protocols`** and answer an unknown op `400 invalid_request`: go `connectHandler.handleOp`/`hello`/
`authenticate` (`handlers.go`); haskell `connectHandler`'s `refusal` list (`Peer.hs`); lean
`connectHandler` (`Peer.lean`); ocaml `Peer.connect_handler` (`peer.ml`); swift `Peer.handleConnect`
(`PeerHandlers.swift`) plus the established-connection arm in `Peer.dispatchInner`. **The
no-live-nonce half is ALREADY conformant on all five** (pre-hello and replay → `401 invalid_nonce`
before the key-type checks; mismatch after) — source read, not driven. So when released, the change
is the reorder and the `501`, nothing on `authenticate`.

**EVIDENCE (for when released).** One single-failure hello per dimension *"its `protocols`
intersecting and every other field acceptable"*, plus one deliberately doubly-failing hello per
adjacent pair (protocols+hash_formats, hash_formats+key types) — PLANT: swap the adjacent pair. The
unknown-op row: `501` — PLANT: restore `400`.

**ORDER.** Not applied. **SIZE.** Small code; blocked on upstream.

## R-g — `resolve_peer_scope`: §1.5 FORM canonicalization of the `peers` dimension, fail-closed asymmetric (`.29`, fn ¹⁴(a))

**RULE.** Before the literal `peers` match, canonicalize each entry's peer-id form; an
**unresolvable `include` is dropped**, an **unresolvable `exclude` makes the grant skip** (another
grant may still authorize); `*` passes through. Applies to every `peers` matcher — inbound
`check_permission` **and** the `.31` PD-2 gate's Dimension 4.

**SPEC.** §5.2 `resolve_peer_scope` (`0.8.2.29`): *"UNRESOLVABLE INCLUDE -> DROP IT. The grant is
narrower than its author wrote, which is the fail-CLOSED direction"* … *"UNRESOLVABLE EXCLUDE ->
REFUSE THE GRANT. … treating "cannot tell" as "does not match" carves out nothing: the grant is
SILENTLY WIDER than its author wrote and the excluded peer is admitted."*; and in `check_permission`:
`peers_scope = resolve_peer_scope(grant.peers or {include: [local_peer_id]}, local_peer_id)` /
`if peers_scope is null: continue`.

**SITE.** NOT LOCATED on all five (searched `resolve_peer_scope`, `canonical_peer`,
`canonicalPeer`). Landing: the `peers` arm of `checkPermission` (go `capability.go`, hs
`Capability.hs`, lean `Capability.lean`, ml `capability.ml`, sw `Capability.swift`) and of each
peer's `checkOutboundSubDispatch` / `check_outbound_sub_dispatch`. All match literally today
(`matchesIDPattern` / `matchesIdPattern` / `matchesScope .id` / `matches_id_pattern`).
`canonical_peer_id` for Ed25519: identity form (`hash_type 0x00`) is canonical and resolves to
itself; a SHA-256-form id resolves only if the public key is on hand (a stored `system/peer`).

**EVIDENCE.** (1) grant `peers: {include:[X_sha256form]}`, X's `system/peer` stored → target X
(identity form) **allowed** — PLANT: literal match → refused. (2) `peers: {include:["*"], exclude:
[Y_sha256form]}`, Y **not** resolvable → **refused** (grant skipped) — PLANT: treat unresolvable
exclude as non-matching → allowed (the fail-open the function exists to close). Antecedent for (2):
the same grant with Y resolvable and target ≠ Y → allowed. (3) unresolvable include only → the
include is dropped → refused.

**SEEN IN.** none yet — 0 files in `entity-core-{go,rust,py}`.

**ORDER.** After R-b (reuses the key-type table). **SIZE.** Small–medium (needs a store-backed
resolver threaded into a pure matcher — pass it as a parameter, as `.31`'s C27 did for revocation). **go DONE 2026-10-01:** `peer_scope.go` (`canonicalPeerID`, `resolvePeerScope`,
`Store.peerEntities`); `checkPermission` gains a `store` parameter; the PD-2 gate resolves the grant's
`peers` **and** the credential's relaxation. `peer_scope_test.go`: 8 tests, 5 plants caught.
**Carry to the other four: plant G2 (keep an unresolvable include verbatim instead of dropping it)
survived every row the recipe lists**, because a verbatim SHA-256 string can never match an
identity-form target. The discriminating row spells the **target** in that same SHA-256 form. Census
moved 0 of 778 / 790. *Not acted on:* the target peer from the URI is not form-canonicalized; that is
§1.4's URI canonicalization, not R-g.
⚠ **Corrected 2026-10-01 — that "not acted on" was the defect.** §5.2 says the canonicalization *"applies to
BOTH operands"*; leaving the target raw lets `exclude:[Y]` admit Y's SHA-256 form. Driven ALLOW on all five.
See `SWEEP-RECIPE-0.8.3.13-to-0.8.3.19.md` R-T and the arch finding N-2.

## R-h — `deadline_ms` on `dispatch-outbound`, enforced at the REQUEST layer (`GUIDE-CONFORMANCE` §7a.1b, fn ¹⁴(b))

**RULE.** `system/validate/dispatch-outbound` accepts an optional `deadline_ms` (uint), independent
of the reentry triple's all-or-none rule. Present → apply it as the per-request deadline on the
outbound reentry EXECUTE, **at the request layer** (§6.11(c)); expiry surfaces **`recv_timeout`**
(`503`, relayed or wrapped). `0` or non-integer → `400 invalid_params`. A value the peer cannot honour
→ **`400 invalid_params`, never a silently substituted value.** Absent → today's behaviour.

**SPEC.** Not in `spec-data/` — `GUIDE-CONFORMANCE` §7a.1b (`1304d79d…`): *"**When `deadline_ms` is
present, the peer MUST apply it as the per-request deadline on this invocation's outbound reentry
EXECUTE, enforced at the request layer per §6.11(c) `[MUST]`.** … A value of `0`, or a non-integer,
is `400 invalid_params`"* and *"**A peer that cannot honour the requested `deadline_ms` MUST refuse
the invocation with `400 invalid_params`. It MUST NOT apply a different value `[MUST]`.**"* Core
§6.11(c): *"Per-request deadlines MUST be enforced at the request layer, not via connection-wide
deadline primitives … that would race across concurrent in-flight requests on the same connection."*

**SITE.** ⚠ **Larger than it looks: none of the five has ANY outbound per-request deadline** — every
outbound waits until a reply or connection close. So this is §6.11(c) itself, not just a param:

| peer | params read | outbound wait (no timer today) | substrate primitive to use |
|---|---|---|---|
| go | `dispatchOutboundHandler.handleOp` (`handlers.go`) | `transportIO.outbound` blocks on `<-ch` (`transport.go`) | `select` on `ch` / `time.After` — per call, never `SetDeadline` |
| haskell | `dispatchOutboundHandler` (`Peer.hs`) | `outboundDispatch` → `Transport.outbound` STM `retry` (`Transport.hs`) | `registerDelay` TVar in the same STM `orElse` |
| lean | `dispatchOutboundHandler` (`Peer.lean`) | `Transport.outbound` `IO.wait p.result?` (`Transport.lean`) | a sleeping task racing the promise (`IO.waitAny`) — **verify the toolchain's API first** |
| ocaml | `dispatch_outbound_handler` (`peer.ml`) | `Transport.outbound` `Condition.wait` (`transport.ml`) | stdlib `Condition` has **no timed wait** — a timer thread that signals, or `Unix.select` |
| swift | `dispatchOutboundHandler` (`PeerCapabilityHandler.swift`) | `Connection.originate` awaits a continuation (`Transport.swift`) | `withThrowingTaskGroup` racing `Task.sleep`; resume the continuation **once** |

On expiry, **remove the pending `request_id` entry** so a late reply is dropped, not mis-routed.

**EVIDENCE.** (1) the mandatory anti-vacuity control: a call at `deadline_ms = D` to a target that
never answers times out **near `D`** with `recv_timeout` — PLANT: ignore `deadline_ms` → hangs
(bound the test itself). (2) the discriminator: two staggered deadlines on **one** connection, the
second answered between them → the first expires, the second succeeds — PLANT: one connection-wide
timer (both fail, or the first never expires). (3) `deadline_ms = 0` → `400 invalid_params`. (4) a
value above the peer's ceiling → `400 invalid_params` — PLANT: clamp silently. Needs a never-answering
target: a local loopback stub, not the reference peer.

**SEEN IN.** none — `deadline_ms` occurs in 0 files of `entity-core-{go,rust,py}` (go has only
`completion_deadline_ms`, a continuation field).

**ORDER.** Independent. **SIZE.** ⚠ **The largest item here** — a new concurrency primitive per
substrate. Estimate ~½–1 worker-day per peer, ocaml and lean the most.

**go DONE 2026-10-01:** `transportIO.outboundWithin` (a per-call `time.Timer` in a `select` on the
call's own channel, never `SetDeadline`; the pending entry is removed on expiry); `conn.outboundWithin`;
`outboundDispatch` gains a deadline and reports expiry; the handler validates `deadline_ms` (absent
means unchanged; `0` or a non-uint is 400; above `maxDeadlineMs` = 10 min is 400, never clamped) and
maps expiry to `503 recv_timeout`. `deadline_test.go`: 6 tests (3 transport over `net.Pipe`, 3
handler); plants *ignore d*, **connection-wide `SetReadDeadline`**, *clamp*, *ignore `deadline_ms`*,
*expiry as `no_outbound_seam`* and *pending not removed* all caught. **Carry to the other four: bound
every call in the test itself, preconditions included.** An unbounded precondition first turned two
plants into a 60-second test-binary timeout instead of a named failure. Census moved 0 of 778 / 790.

## R-i — §4.6 step 3 tests the BINDING, not the FORM (fn ¹⁴(c))

**RULE.** In `authenticate`, derive the peer-id **in the `hash_type` the presented `peer_id`
declares** and compare that; a well-formed non-canonical form that binds is **accepted** and
**canonicalized on acceptance** (stored `remote_peer_id`, tree lookups, cap state all canonical).
`401 identity_mismatch` only for different key material. Compare hello vs authenticate peer-ids in
canonical form. A peer MAY instead refuse the form (strict) — but then with **`400 invalid_request`**,
never `identity_mismatch`. **Recommend accept** (it is what the step describes; strictness is local
policy and not a conformance surface either way).

**SPEC.** §4.6 step 3 (`0.8.2.29`): *"**This step tests the BINDING, not the FORM `[MUST]`
(0.8.2.29).** The derivation is run **in the `hash_type` the presented `peer_id` declares**, not in
the canonical one: a peer-id in a non-canonical but well-formed wire form … that decodes to the
presented `public_key` **binds correctly and MUST NOT be refused `401 identity_mismatch`** … The
responder MUST then **canonicalize on acceptance** per §1.5"* and *"a strict peer emits **`400
invalid_request`**"*.

**SITE.** All five compare the presented string against the **canonical** derivation — a SHA-256-form
peer-id for the right key is refused `401 identity_mismatch` (non-conformant): go `authenticate`
(`handlers.go`, `peerIDOfPublicKey(pub)` string equality); haskell `connectHandler` (`claimedPeer /=
Just (peerIdOfPubkey publicKey)`); lean `connectHandler` (`Peer.lean`); ocaml `connect_handler`
(`peer.ml`); swift `handleConnect` (`PeerID.fromEd25519(pubkey).format()`). Each then compares with
the hello peer-id by string — canonicalize both. Parsers available: go `src/peerid.go`, hs `PeerId.hs`,
lean `PeerId.lean`, ml `peer_id.ml`, sw `PeerID.swift`.

**EVIDENCE.** (1) authenticate with a SHA-256-form (`hash_type 0x01`) peer-id for the presented key
→ accepted, and the stored remote id is canonical (assert on the stored value — the drivable half) —
PLANT: compare against canonical form → `401 identity_mismatch`. (2) antecedent/attack row: a
peer-id for **another** key → `401 identity_mismatch` — PLANT: compare only the `key_type` byte. (3)
hello in canonical form, authenticate in SHA-256 form, same key → accepted.

**SEEN IN.** not checked in the ground-up trees.

**ORDER.** After R-b. **SIZE.** Small. **go DONE 2026-10-01:** `bindsPeerID` (`identity.go`) derives in the
declared `hash_type`; `authenticate` compares the hello id canonically and **overwrites
`conn.helloPeerID` with the canonical form**, because that field is later read as the remote's identity
(the PD-2 target fallback). A parse failure stays `identity_mismatch` (unchanged); the strict-`400`
path is not taken. `binding_test.go`: 4 tests, driven in-process so the stored id is asserted; 6
plants caught. Census moved 0 of 778 / 790.

## R-j — §4.11: where the close is a choice, it is BOUNDED by what is in flight (fn ¹⁴(d))

**RULE.** A pre-admission refusal on a frame **consumed whole** — undecodable, wrong root type,
**oversize**, `hash_mismatch`, connect-auth — MUST NOT close the connection while **any admitted
request is in flight on it**; emit the coded frame and continue. Only the **truncated** arm may force
a close.

**SPEC.** §4.11 (`0.8.2.29`): *"**And where the close is a choice, it is bounded by what it costs
`[MUST]` (0.8.2.29).** … where **any admitted request is in flight on that connection**, §4.9(c) owes
each of them a response and §4.10 forbids degrading service to them, so the peer **MUST NOT** close
and MUST continue after emitting the coded frame."* §9.1's arm (f): *"it binds **only the members
whose frame was consumed whole — (a1), (b), (c), (d), (e)**"* — **(c) is oversize.**

**SITE.** Whole-decoded refusals already **continue** on all five ✓ (go `readLoop`
`transport.go` ✓, hs `readLoop` `Transport.hs`, lean `Transport.readLoop`, ml `Transport.read_loop`,
sw `Connection.readLoop`). **The gap is the OVERSIZE arm: all five send `413` and then close** —
go's comment says it outright: *"an oversize body was never drained … so the coded frame goes out and
THEN the loop ends"* ✓. The length prefix completed, so the stream **is** resynchronizable: discard
the declared length (stream it, never buffer it — §4.10(a)'s allocation-safety still binds) and
continue. **No peer counts in-flight requests** (searched `inflight`, `in_flight`, `in-flight`), so
either (a) always drain-and-continue, or (b) add a per-connection admitted-request counter and close
only at zero. (b) keeps a DoS-sized prefix cheap to refuse; (a) is simpler. Coordinator's call.

**EVIDENCE.** On one connection: admit a request whose handler is slow (or targets a never-answering
stub), then send an oversize frame → the `413` arrives **and** the admitted request still gets its
response — PLANT: restore the unconditional close. Antecedent: the truncated arm still closes. Same
row with an undecodable frame is already expected to pass (regression row).

**SEEN IN.** The spec records all three ground-up implementations as carrying the arm-(a) split.

**ORDER.** Independent. **SIZE.** Small–medium (drain loop; the counter if option (b)). **Coordinator's call: (b).**
It meets the MUST exactly and keeps a DoS-sized prefix cheap on an idle connection. **go DONE
2026-10-01:** `transportIO.inflight`, incremented on the read loop **before** the request's goroutine
starts; on `ErrFrameTooLarge` with requests in flight, `CopyN(Discard, declared)` and continue
(`readFrameDeclared` returns the declared length; the `ErrFrameTooLarge` sentinel is unchanged).
`bounded_close_test.go`: 2 live-loopback tests (a slow handler held in flight; an idle antecedent);
plants *unconditional close*, *always drain* and *never decrement* all caught. The truncated arm is
unchanged and not driven. Census moved 0 of 778 / 790.

## R-k — Tag policy at ANY nesting depth, tag 55799 a member (fn ¹⁴(e))

**RULE.** Any CBOR major-type-6 item anywhere within any entity's `data`, at any depth, including
`included` entities and tag 55799 wrapping a whole `data`, is `400 non_canonical_ecf`.

**SPEC.** §4.7 (`0.8.2.29`): *"**The tag member's scope is ANY NESTING DEPTH, and
`ENTITY-CBOR-ENCODING.md` §6.3 is its sole authority `[MUST]` (0.8.2.29).** … **Tag 55799 is a member
like any other**"*; CBOR §6.3: *"Detection covers any CBOR major-type-6 item appearing anywhere within
an entity's `data` field at any nesting depth"*.

**SITE.** **Audit-only — conformant by source read on all five**: one recursive decoder rejects
major type 6 for every tag number, no 55799 special case, over the whole envelope (go
`decoder.decodeItem`, `internal/cbor/decode.go` ✓; hs `decodeItem`, `Codec/CBOR.hs`; lean
`Codec.decodeItemT`, `Codec/CBOR.lean`; ml `Cbor.decode`, `cbor.ml`; sw `CBOR.Decoder.decodeItem`,
`CBOR.swift`). The only tag-tolerant path on each is request-id salvage, which still refuses the frame.

**EVIDENCE.** Pin it so it cannot regress: (1) tag 0 nested three deep inside an `included` entity's
`data` map → `400 non_canonical_ecf`; (2) tag 55799 wrapping a root `data` → same — PLANT: special-
case 55799 as transparent → (2) red, (1) green; PLANT: tag check only at depth 0 → (1) red. This is
`tools/pa-probe`'s `D5` arm; if pa-probe already drives it per peer, cite that run instead of
duplicating.

**ORDER.** Any. **SIZE.** Tests only. **go DONE 2026-10-01:** `tag_and_order_test.go` splices tags into otherwise-valid frames
(tag 0 three deep in `included`; 55799 wrapping a root's `data`) plus an untagged antecedent; plants
*depth-0 only* and *55799 transparent*, both caught in `internal/cbor`.

## R-l — `501` is reachable only AFTER `check_permission` (fn ¹⁴(f)) — overlaps R-d

**RULE.** An operation outside the caller's grant answers `403` whether or not the handler implements
it; `501` only after `check_permission` passed (and, since `.13`, after grant validation — R-d).

**SPEC.** §6.5 (`0.8.2.30`): *"**Operation-existence is tested INSIDE the handler step, after
`check_permission` `[MUST]` (0.8.2.30).** … `501` is reached only where permission **passed** and the
resolved handler does not implement the named operation."* — and *"**This is a confidentiality
property and not a preference.**"*

**SITE.** **Conformant by source read on all five**: every `501 unsupported_operation` is emitted
inside a handler body, which runs only on the `check_permission` ALLOW arm (go `op501` +
`handlers.go`; hs/lean/ml `treeHandler`/`capabilityHandler`/`handlersHandler`/`typesHandler`; sw the
`invokeHandler` default and handler bodies). The entity-native `no_handler_body` / `unsupported_expression`
sites are likewise after it. **R-d re-establishes this order with the grant step in between** — R-d's
rows 3 and 4 are this rule's discriminators. ⚠ **swift:** `check_permission` is skipped entirely when
the capability is store-held (S-1), so on that input a `501` can precede any authorization — fix S-1
or R-l is not true on swift.

**EVIDENCE.** The **candidate** oracle drives it (`undefined_op_unauthorized_is_403_not_501`) — first
time a census sees it. Locally: grant covering one operation of a handler, call another the handler
does not implement → `403 capability_denied`; antecedent: a grant covering the unimplemented op →
`501` — PLANT: test the manifest before `check_permission`. ⚠ Attribute the candidate check **by
category against `coreProfileCategories`** before counting it in a core number — not verified here.

**ORDER.** With R-d. **SIZE.** Tests only (plus S-1 on swift). **go DONE 2026-10-01:** two loopback rows in
`tag_and_order_test.go` (`frobnicate` on `system/tree`: 403 outside the grant, 501 inside); plant
*existence before permission* caught. **swift's S-1 is fixed** (`aa995c2b`), so the swift caveat above is discharged.

## R-W — Wire every rule's test into the harness: a tested exit code AND a count floor

**RULE.** Each rule above lands with its cases in the peer's existing suite, and the harness (a)
reads the suite's exit code **directly, outside any pipe**, and (b) fails on a **count below a floor**
(or an exact rendered count) that is **raised in the same commit** that adds the cases.

**SPEC.** Not spec — the keystone peer contract's *"a requirement of that kind ships with its
executable gate or it does not ship"* (`AGENTS.md`, `docs/CONTRACT-LAYERS.md`). Here it is the
**only** gate any of these rules has (READ FIRST, item 1).

**SITE.** What each peer has today:

| peer | suite → harness | exit code read directly? | count floor today | what R-W owes |
|---|---|---|---|---|
| go | `go test ./...` in `run-s2.sh` (25 `Test*` funcs incl. `pd2_outbound_gate_test.go`, `pre_admission_test.go`); `run-s3.sh` runs only `TestSmokeLoopback` | ✓ (`set -euo pipefail`, no pipe) | **none** | a floor: `go test -json` / `-v` count of `--- PASS` ≥ N in `run-s2.sh`, outside a pipe (capture then count, as swift does) |
| haskell | `cabal test conformance` (hspec `test/Spec.hs`: …`PD2Spec`…) in `run-s2.sh`; `cabal test smoke` in `run-s3.sh` | ✓ (`set -euo pipefail`) | **none** (only `ConformanceSpec`'s `length vectors \`shouldBe\` 71`, a vector count) | a floor on hspec's `N examples, 0 failures` line; new specs wired in `test/Spec.hs` |
| lean | `.lake/build/bin/selftest` + `conformance` in `run-s2.sh`; `lake exe selftest` in `run-s3.sh` | ✓ (`set -eu`, direct) | **none for selftest** (`PROOF_FLOOR=41` counts proofs, not tests; conformance's `69/69` is a comment) | a floor on `verdict-core selftest: N pass · 0 fail (of N)` — the marker already renders the count, so assert it (C21) |
| ocaml | `test/selftest.exe` (+ `conformance`, `type_registry`) in `run-s2.sh`; `selftest.exe` in `run-s3.sh` (`dune test` runs nothing — no `test` stanza) | ✓ (`set -euo pipefail`) | **`let floor = 68`** in `test/selftest.ml` (79 `check` lines in source) — the floor lives **in the file whose cases it counts** (C33: move or mirror it in the harness) | raise the floor; mirror it in `run-s2.sh` |
| swift | `swift test` in `run-s2.sh` (76 tests: `PD2Tests` 7, `ScopeAlgebraTests` 34 …); `run-s3.sh` runs `smoke` | ✓ (`set -euo pipefail`; output captured, not piped) | **`FLOOR="${SWIFT_TEST_FLOOR:-76}"`**, parsed from `Executed N tests, with 0 failures` — equals today's count exactly | raise `76 → 76+k`; the comment above it still says "RAISED 35 -> 69" and is stale |

⚠ **`run-s4.sh` on all five ends `"$ORACLE" … || true`** — the census's exit code is swallowed by
design (the JSON is the result). That is fine for S4; it means **nothing in S4 can stand in for R-W**.

**EVIDENCE.** The C10 pair, per peer, run by the coordinator: delete one new case → the floor
reddens; break one → the exit code reddens. Neither alone.

**ORDER.** Last, and nothing is finished until it exists.

---

# 2. Apply-order summary

```
R-b  peer_id_of (key_type table)  ───────┬─→ R-g resolve_peer_scope
                                          └─→ R-i binding-not-form
R-c  serve_bound + the tree's max_scope ═══ R-a check_caller_path + listing + exclude   (SAME change)
R-d  grant validation ═══ bind bootstrap-grant signatures   (SAME change)  ─→ R-l (tests)
     └─ delete R5's in-body absent branch; R13 stays
R-e  reserved code at ingest → unsupported_content_hash_format
R-j  oversize arm: drain + continue (or close only when nothing in flight)
R-k  tag-depth regression rows
R-h  deadline_ms + the request-layer timer (largest; can run in parallel)
R-W  floors + exit codes, raised in the commit that adds the cases
R-f  ⛔ HELD — not applied
```

Pairs that must not be split:

- **R-c + R-a** — R-a alone refuses every tree access on all five (empty tree grant).
- **R-d + the signature bind** — R-d alone refuses every bootstrap handler on go/haskell/lean/ocaml.
- **R-d + the R5 test re-point** — or the suite pins the superseded `capability_denied`.

# 3. What each peer is owed — the short form

| | go | haskell | lean | ocaml | swift |
|---|---|---|---|---|---|
| R-a | convert 3 sites | 3 | 3 | 3 | 3 |
| R-b | change | change | change | change (+ drop the discarded `peer_id` read) | change |
| R-c | add; tree `max_scope` | same | same | same | same |
| R-d | add; **bind sig**; rename 3 codes | same | same | same | add; sig already bound; no-body already `501` ✓ |
| R-e | ingest code | ingest code | ingest code | ingest code | **verify** ingest, then ingest code |
| R-g | add | add | add | add | add |
| R-h | add timer + param | add | add (API check) | add (no timed wait) | add |
| R-i | change | change | change | change | change |
| R-j | oversize arm | oversize arm | oversize arm | oversize arm | oversize arm |
| R-k | tests | tests | tests | tests | tests |
| R-l | tests | tests | tests | tests | tests **+ S-1** |
| R-W | **add a floor** | **add a floor** | **add a floor** | raise + mirror | raise |

# 4. One grep that answers "has this peer been swept"

```sh
for k in 'check.?caller.?path' 'serve.?bound' 'permission_denied' \
         'resolve.?peer.?scope' 'deadline.?ms' 'key.?type.?code'; do
  printf '%-24s %s\n' "$k" \
    "$(grep -rliE "$k" --exclude-dir={status,reference,.lake,_build,dist-newstyle,.build} \
        --exclude='*.md' "protocol-generator/$1" | wc -l)"
done
```

**Baseline 2026-10-01: 0 / 0 / 0 / 0 / 0 / 0 on all five M1 peers** (measured). Two of the six are
**wire names, so the grep is the property's presence on one side**: `permission_denied` (a code only
R-d emits) and `deadline_ms` (a param only R-h reads). The other four are vocabulary (`.31`'s C9: the
screen measures names, not behaviour). **R-e, R-i, R-j and R-k change no name and are invisible to
it**, as are R-a's exclude test and R-d's ordering. A screen, never a verdict; ≥5 means read the
peer, 0 means unswept.

# 5. Verifying the change did not move a number

Every census here answers **"did anything regress"**, not "did the rule land" (READ FIRST, item 1).
Run each swept peer against **two** oracles, one census at a time (`CONCURRENCY=1`), and grep each
JSON for `budget_exhausted` before reading its summary:

1. **Pinned** — `output/s4-oracles/` (`78db4a9`; executed set `7aa6f3de…`, 778 checks; verify with
   `tools/oracle-bootstrap.sh`, which checks fingerprint **and** `check_set_digest`).
   `tools/sweep-verify.py --pinned <peer>` against the peer's tracked report. **Expect zero moved.**
2. **Candidate** — built by hand from `entity-core-go` `dev` `6da96a7` in `containers/go` with
   `CGO_ENABLED=0 GOWORK=off` into **`output/s4-oracles-cand/`** (gitignored; `oracle-bootstrap.sh`
   builds only the pin), then `ORACLE=/work/output/s4-oracles-cand/validate-peer ./run-s4.sh` (the
   harness honours `ORACLE`). Confirm the new vector compiled: `strings
   output/s4-oracles-cand/validate-peer | grep undefined_op_unauthorized_is_403_not_501`. Then
   `tools/sweep-verify.py --candidate <report.json> <peer>`. Record the candidate's own digests beside
   the numbers; a candidate number is never published as the peer's conformance.

**Expected movers, so they are not read as regressions:** R-l's check appears only in the candidate.
R-d moves the four `no_handler_body`/`expression_not_found` spellings — no oracle check at either ref
asserts them (grepped), so expect **no** move. **If anything moves on the pinned oracle, stop**: the
two loud traps (R-c's empty tree grant, R-d's unsigned bootstrap grants) both present as mass
`403`s. R-f is held precisely because it *would* move `agility_unknown_1` and the two
`connect_unknown_operation*` checks.

**`spec_pin` in `tools/peer-tiers.tsv` moves to `0.8.3.13` only after** the coordinator's census on
**both** oracles, the per-check diff (0 severities moved on the pinned set), the R-W plant pairs
actually run, and a recorded statement of what is **not** implemented — R-f at minimum, which means a
`0.8.3.13` pin will mean *swept to `.13` except the held connect order*, and `CONFORMANCE-MATRIX.md`
must say so in a footnote the way ¹⁴ does for `.31`. Then `tools/spec-pin-gate.py --since
<sweep-start>~1` for the set difference.

# 5a. The baseline this sweep starts from — MEASURED 2026-10-01, before any rule landed

All five, each against **both** oracles, per-check diffed on `severity` (not `status` — a diff keyed
on the wrong field compared 778 `None`s and reported "0 moved"; that run was discarded):

| peer | pinned `78db4a9` | candidate `6da96a7` | pinned vs tracked report | pinned → candidate |
|---|---|---|---|---|
| go · haskell · lean · ocaml · swift | `778 · 335P/336W/0F/107S` | `790 · 340P/336W/0F/114S` | 778 compared, 0 moved | 776 compared, **+14 −2, 0 moved** |

None starved (`budget_exhausted` absent). The +14: 7 PASS (`undefined_op_unauthorized_is_403_not_501`,
three `core_register_capability_*`, three `dispatch_outbound_*`), 3 tree SKIP under the §9.0 carve-out
(the live stream prints `FAIL tree_operations.merge_noncanonical_byte_fidelity`; the JSON files it as a
carve-out SKIP — read both), 4 non-core categories SKIP. The −2 are `core_register_reserved_*`, which
go deleted. Both oracles carry one skip that counts as FAIL, `connect_ping_before_hello` — the known
upstream item in `memory/ORACLE-AND-PINS.md`, identical in both. **So the re-pin costs M1 nothing, and
every number after this sweep must equal these unless a rule's own row says why it moved.**

# 6. Incidental findings — not rules of this sweep, route them

- **S-1 (swift, source read, NOT driven): `check_permission` is skipped for a store-held
  capability.** `Peer.dispatchInner` (`Peer.swift`) runs `checkPermission` only `if let cap = caller`,
  where `caller = env.included(…)`; `verifyRequest` accepts a capability resolved from the store
  (`store.getByHash`). On that input the four-dimension check never runs and `pathPermitted` reads
  `callerCapability == nil` as the peer-root row and returns `true`. If reachable, a grantee can spend
  a stored capability **outside its scope**. go/haskell/lean/ocaml answer `403 capability_denied` when
  the capability is not in `included` (subagent read; not re-verified). **Drive it before claiming
  it**, then fix it in its own change with its own test.
- **O-1 (go oracle, source read, both oracles):** `connect_unknown_operation` and
  `connect_unknown_operation_established` (`cmd/internal/validate/connectivity_conn_errors.go`) score an
  unimplemented connect operation against **`400 invalid_request`**. Per arch, `0.8.2.30` already made
  it `501`, and `0.8.3.10` restates it. The vector contradicts the text: route to `entity-core-go` with
  the R-f hold. Until it moves, a peer that implements the `501` goes RED.
- **S-1 DRIVEN AND FIXED 2026-10-01.** Real: a `public/*` read capability, presented by hash (token
  omitted, signature and granter carried), read `private/secret` with **200**. Fixed in
  `Peer.dispatchInner`, gated by `StoreHeldCapabilityTests` (floor 76 → 80), and the census moved 0 of
  778/790 at both oracles, so **no oracle check sees it**. See `memory/AUTHORITY-AND-SCOPE.md`. Owed:
  the same question asked of go/haskell/lean/ocaml (the subagent's "403 when not in `included`" is
  still a read), and a wire vector from `entity-core-go`.
- **Stale harness comment (swift):** `run-s2.sh`'s floor comment says *"RAISED 35 -> 69"* while the
  default is `76`.
- **R5's EVIDENCE sentence in `SWEEP-RECIPE-0.8.2.25-to-31.md`** is wrong as of `.13` (R-d). That file
  is history for the parked backlog; annotate it rather than rewrite it, when the backlog resumes.
