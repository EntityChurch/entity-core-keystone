# entity-core-protocol-lean — Spec Ambiguity Log (S3 discipline)

Every guess + every proof-surfaced spec gap goes here. The proof track adds a NEW
class: items surfaced by *attempting a formal proof* (a proof needing an unstated
hypothesis = under-specified precondition; a counterexample = a spec defect). These
escalate to architecture via `research/stewardship/` after S4 dedup.

**Status legend:** OPEN · RESOLVED · ESCALATED · verify-against-existing (= flagged by
the proof track in S1/1b; must be diffed against the cohort logs in S4 before any
escalation — several are likely already known).

---

## Proof-track findings (S1/1b — the Lean-1b provability ledger)

These are *candidates from desk analysis*; each is re-confirmed (or dropped) when the
actual proof is attempted in S2/S3. None blocks Track A conformance.

### A-LEAN-1 — `now()` sampled per-link vs the §5.10 deterministic-verdict claim
**verify-against-existing.** §5.5 `verify_capability_chain` evaluates temporal validity
with `t = now()` *inside the per-link loop* (V7:2630), but §5.10 requires the Layer-1
verdict to "be a function of the chain and these Layer-1 inputs only… identical across
conformant peers." Wall-clock is neither chain-observable nor cross-peer-identical, and
per-link re-sampling means the verdict isn't a function of one time value. Proving T4
(determinism) **forces** `now` to a single explicit parameter sampled once at entry,
and forces §5.10 to declare time part of "Layer-1 state." *Surfaced-by:* T4 factoring.

### A-LEAN-2 — revocation is "Layer-1 deterministic" (§5.10) yet reads the local mutable tree (§5.1)
**verify-against-existing.** §5.10 lists revocation among Layer-1 (cross-peer-deterministic)
inputs; §5.1 `is_revoked` reads `ctx.entity_tree.get(marker_path)` — local mutable state.
A pure `verifyChain(chain, included, localPeer, now)` cannot include revocation without
adding tree-state as an explicit input, contradicting "function of the chain only."
Reconcile: revocation is Layer-2, OR the determinism claim is qualified "relative to a
fixed tree snapshot." *Surfaced-by:* T4 factoring (the clean theorem excludes revocation,
matching the core-peer `supports_revocation=false` path).

### A-LEAN-3 — §5.6 `scope_subset` canonicalization frame is stale vs §5.5a Amendment 1
**verify-against-existing (likely already logged).** `scope_subset(child, parent, local_peer_id)`
(V7:2802) canonicalizes both sides against `local_peer_id`, but §5.5a Amendment 1
(V7:2725, surface 2) normatively requires per-link attenuation to canonicalize each side
against THAT link's own granter `peer_id`. Internal spec inconsistency; the Lean model
uses the normative per-link granter frame. Almost certainly the v7.73 granter-frame
erratum the keystone already shipped (`v773-pr8-v2a-keystone-closeout`) — the proof
*confirms* it, does not find it new. *Surfaced-by:* T5a modeling.

### A-LEAN-4 — `matches_pattern` used as a pattern-subset test (T5a transitivity crux)
**verify-against-existing.** `scope_subset` decides "child ⊑ parent" via
`matches_pattern(canon child, canon parent)`, but `matches_pattern` (V7:2401) is defined
over (concrete-path, pattern) and treats arg1 as a literal string. Global attenuation
(leaf authority ⊆ root) follows from per-link checks only if this relation is a
transitive preorder; transitivity across the `/*/` peer-wildcard recursion is non-obvious.
Proving it certifies the security heart of delegation; a 3-pattern counterexample is a
spec defect (highest signal). *Surfaced-by:* T5a — the highest-value proof in the set.

### A-LEAN-CRYPTO — Ed448 deferred (not a defect; scope note)
Ed448 (crypto-agility higher bar) deferred, as for most peers. Sourced via libentitycore_codec
C-ABI when in scope (1c crypto-FFI spike proved the mechanism). Ed25519/SHA-256 floor unaffected.

---

## Minor / low-priority (1b §4)

- **decoder tag tension:** ECF §9.2.2 ("Decoders MUST… Preserve unknown tags") vs §6.3
  ("MUST reject… MUST NOT preserve" tags on data fields). Reconciled by layering
  (generic decoder preserves; protocol-message layer rejects). Not a proof target;
  flag in S4 if it bites. **OPEN-minor.**

---

---

## S2 outcomes (codec build + Track-B T2/T3)

**No new codec-layer finding; the proofs CONFIRM the spec.** S2 surfaced no
spec ambiguity in the codec. Two notes:

- **Float "same value" equality (1a §5 T3 / §7 had flagged this as a likely
  A-LEAN candidate) — RESOLVED in the spec's favour.** Proving T3 forced the
  question "widens back to the *same value* — bit-equality or numeric-equality?"
  The answer is **pinned by ECF Rule 4a** (the spec gives exact bytes for NaN /
  ±0 / ±Inf) and by Rule 4 (bit round-trip for finite values). The Lean proof
  models exactly this (bit round-trip + Rule-4a special bytes) and closes
  cleanly — `encode_nan`/`encode_inf` proved parametric over the whole special
  class. So the precondition 1a worried might be missing is in fact present.
  **Not a finding; a confirmation.** (`status/FORMALIZATION-REPORT.md` T3.)

- **No codec guesses to log.** The ECF spec (§4.1, §9.1) is precise enough that
  the encoder/decoder required no under-specified judgement calls. Decoder
  leniency on non-canonical f16 specials matches the cohort and is a known
  implementation latitude, not a spec gap.

The proof-track findings **A-LEAN-1..4 remain OPEN/verify-against-existing** —
they live in the verdict/attenuation layer (T4/T5) and surface in S3, not S2.

---

## S3 Track-B outcomes (the verdict/attenuation proofs)

All four A-LEAN candidates were re-examined by *actually proving* T4/T5 against the
running pure verdict core (`src/EntityCore/Capability.lean`). Proofs in
`proofs/EntityCoreProofs/CapabilityProofs.lean`; per-theorem ledger in
`status/FORMALIZATION-REPORT.md`. **No counterexample anywhere — the spec holds.**

### A-LEAN-4 — `matchesSeg` transitivity → **RESOLVED in the spec's favour.**
The crux. `matchesSeg` (the §5.4 segment matcher) is **proven transitive**
(`matchesSeg_trans`, axioms `[propext]` only — Classical-free). A brute-force
search over all segment lists ≤ length 3 across `{a,b,*,""}` first found **0
counterexamples in 2345 constrained triples**; the proof then certified it for
all inputs. The `/*/` peer-wildcard (one segment) vs trailing `/*` (≥1 segment)
interaction — the worry — never desyncs lengths, because a `"*"` segment is
*always* a wildcard, never a literal. **Consequence:** per-link §5.6 attenuation
checks provably compose to global *leaf authority ⊆ root authority*
(`isAttenuated_trans`) — delegation never broadens. The security heart of
delegation is machine-certified. **No spec change needed; no escalation.**

### A-LEAN-3 — §5.6 stale `local_peer_id` frame vs §5.5a per-link granter frame → **CONFIRMED (dedup: = the shipped v7.73 erratum).**
The transitivity lift only composes *because* the shared middle link
canonicalizes on its own granter frame, used on BOTH of its chain edges (this is
literally what the generic `all_any_compose` combinator consumes). The proof thus
*confirms* the v7.73 granter-frame erratum is load-bearing for the security
property — not merely a bugfix. **Already shipped + logged cohort-wide
(`v773-pr8-v2a-keystone-closeout`); the proof corroborates, finds nothing new.**
Per the dedup discipline: **NOT re-escalated.**

### A-LEAN-1 — `now()` per-link vs §5.10 deterministic verdict → **CONFIRMED, now precise.**
The running peer samples `now` once (`Peer.verifyRequest`) and the pure
`verifyChain` takes it as one explicit `UInt64` param. Two theorems make A-LEAN-1
exact: `walk_time_stable` (the walk's ONLY coupling to `now` is the per-link
`temporalOk`; agree there ⇒ identical verdict) and `verifyChain_time_independent`
(a chain with no TTLs is *fully* time-independent). So the §5.10 "function of the
chain and Layer-1 inputs only" claim is satisfiable **iff** time is sampled once
and declared a Layer-1 input — exactly the factoring. **The finding stands for
arch (a §5.5/§5.10 wording reconciliation); the proofs sharpen, not drop it.**

### A-LEAN-2 — revocation "Layer-1 deterministic" (§5.10) vs local-tree read (§5.1) → **CONFIRMED structurally.**
`verifyChain` provably does **not** consult revocation — it is not a field of
`ResolvedChain`; `isRevoked` is a `Peer` store read composed *outside* the proven
core. The clean pure-core theorem exists *because* revocation was excluded. So
"Layer-1 verdict is deterministic" holds for the pure core precisely by excluding
revocation, which §5.10 lists as Layer-1. **The §5.10-vs-§5.1 tension stands for
arch (revocation is Layer-2, or determinism is "relative to a tree snapshot").**

### A-LEAN-FORMALIZATION (NEW, tooling note — not a spec finding)
The `#print axioms` honesty audit surfaced that every lemma whose *statement*
mentions path canonicalization (`scopeSubset_trans`, `grantSubset_trans`,
`isAttenuated_trans`, the `verifyChain_*` set) carries `Classical.choice` — traced
NOT to any proof tactic but to Lean's **stdlib `String.splitOn`** (well-founded
recursion), which `canonSegs`/`splitSegs` call. The matcher-level core
(`matchesSeg_trans`, `all_any_compose`, `chainExceedsDepth_iff`) stays
`[propext]`-clean. **Zero `sorryAx` anywhere.** This is a benign formalization
artifact, recorded for honesty (a real proof-track payoff: the axiom audit even
exposes which standard-library primitives the spec's path model rides on).

*(S3 peer-build guesses, if any arise, append below per S3 discipline.)*

---

## K-31-1 — amendment DRAFT 2 (post-0.8.3.28), built 2026-10-18

### A-LEAN-K31-1 — D-4's "hash format over every hash" names one cause and two codes → **RULED by DRAFT 3's D-12 (F154), BUILT — it already held (2026-10-18)**
*Superseded in place.* This entry used to read **OPEN**, with the text below as its body. Amendment
DRAFT 3 D-12 rules exactly the choice made here: *"Across the hashes of one envelope, the cause
answers `400 invalid_request` if any hash is malformed, and `400 unsupported_content_hash_format`
otherwise"*, per hash classified as `put` admission orders it. `Model.boundaryCause` already
did this, so nothing moved; K-32-1 added `k32Cases`' D-12 rows (both sort orders, root and
value hashes, the socket) and planted a POSITIONAL order inside the cause to show they bite.
Remaining wrinkle, logged separately: A-LEAN-K32-2. The original body:

D-4 rules *"size → framing → depth → non-canonical ECF → closed wrapper → entity test over
every entity → hash format over every hash → root binding → `included` key bindings; the first
failing cause's code is emitted."* The hash-format step has two codes of its own: a hash that does
not decode or has the wrong width for its code (`400 invalid_request`, §6.3 `put` step 1's width
rule) and a well-formed code this peer does not run (`400 unsupported_content_hash_format`, §1.2).
An envelope carrying one of each is answered by whichever the reader meets first unless the step
ranks them, and the text does not. **Chosen here:** `malformed` before `unsupported` over the whole
envelope (`Model.boundaryCause`) — a hash that is not a hash before a hash this peer cannot
compute — so the answer is still a function of the entry set (`boundaryCause_perm`). Wants one
sentence ranking the two, or naming them as two causes in the order.

### A-LEAN-K31-2 — F128 puts handler resolution before validity; this peer answered validity first when no handler exists → **NOT AN AMBIGUITY: ruled by DRAFT 2's F128 order, FIXED (2026-10-18)**
*Superseded in place.* This entry used to read **OPEN (not changed in K-31-1)**: it noted that
`Peer.dispatch`'s no-handler arm answered a DECIDED validity refusal (`capability_expired` /
`capability_not_yet_valid` / `capability_revoked`) ahead of `404` (*"No handler, so no scope to
evaluate: a decided validity answer stands"*, from the rev 5/6 round), and left it "for the census
to decide with the cohort" because no measured row covered it. That was wrong on both counts: the
text is not open, and a row now covers it. Amendment DRAFT 2 Part C, F128 row, fixes §5.2's tail
as *"→ resource admission (`400 invalid_path`) → handler resolution (`404 handler_not_found`) →
scope (`403 capability_denied`) → validity → revocation → the handler's grant (`403
permission_denied`) → operation-existence (`501`) → the `once` step → the handler"* — one order,
no degree of freedom. `tools/amend-probe` row `f128_expired_cap_no_handler` measured the defect
(a `system/tree:get`-shaped request at a no-handler path under a delegated child expired 2 h ago
answered `403 capability_expired`; required `404 handler_not_found`). **Fixed:** the no-handler
arm answers `404 handler_not_found` unconditionally; the decided validity answer is reached only
past resolution and scope (it was already deferred there on the handler arm). Selftest
`k31F128Exp`: the no-handler row → `404`, and the control (same cap at the tree handler) stays
`403 capability_expired`. Planted (the old `deferred.getD` arm) → red, 1841 · 1 fail of 1842.

---

## K-32-1 — amendment DRAFT 3 (post-0.8.3.28) Part D, D-10–D-14, built 2026-10-18

Built from `PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF` DRAFT 3
(protocol `origin/dev` @ `31ee818`, sha256 `a2c03690…`). Rows: Selftest `k32Cases`, one group per
ruling, each planted red. What was built, so the next session does not re-derive it:

- **D-10 (F151)** — `Peer.treeGet`'s absent-`resource` arm checks the root (`/{local}/`) with
  `callerPathAllowed` (§6.8 row 1, `check_caller_path`) before `buildListing`; denied → `403
  capability_denied`. Under a catch-all grant the absent and `targets: [""]` listings are equal.
- **D-11 (F152)** — `Wire.executeFieldsTyped`: `resource.targets` must be a NON-EMPTY array and
  `request_id` a NON-EMPTY string, at member types. The `request_id: ""` refusal carries
  `request_id: ""` (read best-effort; it is also D-8's value, so the two readings agree).
- **D-12 (F154)** — already held (A-LEAN-K31-1).
- **D-13 (F155 a)** — `Wire.connectAuthoringMembers` = `author`, `capability`, `audience`,
  `expires_at`; `Peer.connectStructureFault` (receiver, §4.7 step 4, after `501`/`409`) and
  `Wire.sendable` (sender, every frame via `Transport.writeFramed`) both read it.
  `outboundDispatch`'s connection branch already built the EXECUTE bare.
- **D-14 (F155 b)** — `Peer.resourceAdmissible` = the F128 targets gate AND
  `excludeEntryAdmissible` on every `exclude` entry, at the same dispatch step.

### A-LEAN-K32-1 — D-14 says "yielding `NEVER_MATCH`", and an exclude is a PATTERN → **RULED by 0.8.3.29 F157 and post-0.8.3.29 DRAFT 2 F164 / D-16, BUILT (K-33-1, 2026-10-20)**
**Superseded in place.** 0.8.3.29 §6.5 admits each entry of `targets` and `exclude` on exactly
three causes — §1.4's path rules, or `NEVER_MATCH` — and DRAFT 2 names the rules' one site
(`path_rules_hold`, D-16: C0, DEL, `//`) and says admission does NOT test the first segment
(F164). Built as `Peer.resourceEntryAdmissible`, one predicate for both members. **What the chosen
reading below used to do and no longer does:** it refused interior `.`/`..` segments in an
exclude, and the targets gate refused an absolute target whose first segment is not a peer-id
(`/not-a-peer-id/x`); neither is one of the three causes, so both are now admitted at admission and
answered by scope (the tree handler still refuses a `.`/`..` segment at its storage boundary,
`pathFlexOk`). The original body:

D-14: *"each entry of `targets` **and of `exclude`** is canonicalized at admission, and one yielding
`NEVER_MATCH` is **`400 invalid_path`**"*. By §5.4's `canonicalize` only `./`, `../` and `*/`
leading yield `NEVER_MATCH`; `a//b` does not, yet the targets gate (F128, CORE-TREE-PATH-FLEX-1)
already refuses an empty segment. And an exclude entry is a pattern: `/*/secret` is the control in
CORE-EXCLUDE-UNMATCHABLE-1, so the targets gate's *"an absolute path's first segment is a peer-id"*
test cannot be applied to it. **Chosen here:** an exclude entry is admitted by the path rule MINUS
that peer-id test — no NUL, no empty / `.` / `..` segment, canonical form not `NEVER_MATCH` — so
`a//b`, `./y`, `../x`, `*/x` are `400 invalid_path` and `/*/secret` is admitted. Wants one sentence
saying which path rule admits an exclude entry beyond `NEVER_MATCH`.

### A-LEAN-K32-2 — D-12 classifies "as `put` admission orders it", and this peer's two classifiers differ on a code with an empty digest → **RESOLVED 2026-10-24 (the text already said it)**
D-12: *"Each hash is classified as §6.3's `put` admission already orders it: a hash that does not
decode is `invalid_request`; one whose format the peer does not run is
`unsupported_content_hash_format`, whatever its length"*. A hash that is a format code and nothing
else (`0x01`, empty digest) is `malformed` at the receive boundary (`Model.wireHashForm`, the DRAFT
7 width rule: *"a format code with an EMPTY digest"* does not decode) and
`unsupported_content_hash_format` at `put` admission (`Peer.admitPut`, which reads the varint and
then asks only whether it runs the code). Either reading of *"does not decode"* is defensible; D-12's
cross-reference makes them one rule, and this peer has two. No measured row drives the empty-digest
case at either site. Not changed in K-32-1 (the boundary reading is what DRAFT 7 states); wants the
text to say whether an empty digest *decodes*.
**Resolved 2026-10-24.** The text says it, and has since `0.8.3.27`, which this peer's `0.8.3.29` pin
includes: §6.3 `put` step 1, *"A `system/hash` that does not decode (a truncated varint, an empty digest)
is `400 invalid_request`"*, judged before *"a code it does not run … whatever the length"*. So the
boundary reading was right and `Peer.admitPut` was not: it now refuses an empty digest
`invalid_request` before `hashDigestLen`. Rows `R-e (1e)` (0x02 alone; 0x00 alone as control) in
`reCases`; planted red (guard dropped → the 0x02 row fails, 1 of 1994). Floor 1992 → 1994. **The
miss was ours:** this entry asked the text a question the vendored snapshot already answered.

### A-LEAN-K32-3 — D-10 says `check_path_permission`; the handler's row-1 check is `check_caller_path` → **NOTE (no degree of freedom here)**
D-10: *"the handler checks the subject the request ranges over … with `check_path_permission`"*,
quoting §6.3 item 2. §6.8 makes every handler access serving a caller row 1, `check_caller_path`
(principal, then the serve bound), and *"a single `check_path_permission` call on either set alone
is not row 1"*. Built as row 1. The tree handler's serve bound (`/*/*`) covers the root
(`["{local}", ""]`), so the result equals the principal's `check_path_permission`, and the
catch-all equivalence row holds. Recorded so a reader of D-10's sentence does not "fix" it to a
single call.

## K-33-1 / K-34 / K-35-1 — `0.8.3.29` (F156 F157 F159) and post-`0.8.3.29` DRAFT 2, built 2026-10-20

Built from `ENTITY-CORE-PROTOCOL` `0.8.3.29` (vendored, sha256 `1804033a…`) and
`PROPOSAL-POST-0.8.3.29-A-SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-VERIFIES-AND-A-SCHEME-IS-NOT-A-SEGMENT`
DRAFT 2 (protocol `origin/dev`, read from the working tree; the brief names `d21c900`). Rows:
Selftest `k33Cases`, one group per ruling, each planted red. What was built:

- **F156** — `Capability.effectiveTargets`: an unmatchable caller exclude → `([], true)`, before any
  target. The `scopeCases` row that asserted the caller arm fail-OPEN is superseded in place.
- **F157 / F164 / D-15 / D-16** — `Peer.resourceEntryAdmissible`: the entry normalized, then
  `Capability.pathRulesHold`, then not `NEVER_MATCH`; nothing else (no first-segment test).
  `pathRulesHold` is also the first test of `validateAbsolutePath` (so `dispatchPath`) and of the
  tree's `pathFlexOk`. `canonSegs` and `canonicalizePath` normalize first (D-15); the tree handler
  normalizes its effective target before its storage check. **F164 at the tree:** a `get` of
  `/not-a-peer-id/x` was still `400 invalid_path` after admission was fixed — the handler's own
  `pathFlexOk` tested the first segment (measured: `session_post29_f164_first_segment_not_tested`
  red on the first category run). A read now skips that one test (`pathFlexOk (write := false)`)
  and is answered by scope (`403`, or `404` where scope allows); a `put` keeps it (storage,
  `validate_absolute_path`). See A-LEAN-K33-4.
- **F159 / F160 item 1, 2, 4, 5** — `Peer.signatureVerifies`, the one predicate: request signature,
  each chain link (`resolveLink`, which was select-then-judge — the F159 defect), each multi-sig
  constituent, the §4.6 proof, the response arm (`Transport.signedBy`). `findSignature` and
  `findSignaturesBySigner` are deleted.
- **F160 items 3, 6** — `Peer.authenticateResponderFrame`: one condition over one `system/peer`
  candidate, returning the candidate; `Transport.dial` records it (it re-selected by `find?`).
- **D-17** — `Peer.treePut` at a signature slot: `400 signature_path_conflict` (was `403
  permission_denied`), nothing bound anywhere. The store's slot test (`Store.verifiesAtSlot`)
  already compared the target. Ingestion unchanged (`bindCarriedSignatures` skips).

### A-LEAN-K33-1 — two candidates satisfy §4.7 and the session must record one → **RESOLVED (post-0.8.3.29 DRAFT 3, F170)**
DRAFT 2 F160 item 6: *"A reader downstream of the check … takes the candidate that satisfied the
check"* — and item 3 let more than one satisfy: a decoy `system/peer` with the honest key and an
extra data member, plus a copy of the honest signature re-attributed to the decoy's hash, satisfies
all three clauses (Ed25519 signs the target, not the `signer` field). **This entry used to record
the choice made here:** the floor-hash candidate when one satisfied, *else the first satisfying
one* — and that fallback was a defect, not a neutral tie-break: a frame carrying ONLY the signing
decoy passed §4.7 and the session recorded the decoy. **DRAFT 3 resolves it from the definition:**
the candidate is *"some `system/peer` in `included` whose content hash is the floor hash of its own
`{public_key, key_type}` (§4.5a item 1a), with `peer_id_of` …"*, so at most one candidate per key
satisfies. `Peer.authenticateResponderFrame` now carries the floor-hash test as a conjunct of the
one condition, with no fallback. Gated by `k33Cases`' F170 rows (signing decoy both orders, order
observed; signing-decoy-only refused, in memory and at the dial); planted `K33-F170a` (conjunct
dropped, 5 rows red) and `K33-F170b` (fallback reinstated, 3 rows red).

### A-LEAN-K33-2 — §1.4's path rules do not include `.`/`..` segments, and the tree handler refuses them → **NOTE**
§1.4 (as D-16 rewrites it) and §6.5 admission name control characters and empty segments only.
This peer refuses an interior `.`/`..` segment at the tree handler (`pathFlexOk`, from
`EXTENSION-TREE`'s malformed-path rows) and no longer at admission. So `get a/../b` is `400
invalid_path` at the tree and admitted (answered by scope) at any other handler. Logged so a reader
does not move it back into admission; whether `.`/`..` is a §1.4 rule is the text's to say.

### A-LEAN-K33-3 — PD-2's "the grant the target delivered in `authenticate`" on the reentry seam → **NOTE (not built)**
DRAFT 2 §5: a sub-dispatch's presented credential comes from the target, by `authenticate`'s grant.
`system/validate/dispatch-outbound` here sends on the session the request arrived on (the §6.11
reentry seam), so it is connected before it gates; but when params carry no reentry credential it
gates on the handler's grant alone and never presents the grant the remote delivered in its
`authenticate` (`Conn.remoteGrant` is recorded and read by nothing). No measured row fails on it;
building it changes which ambient rows pass, so it was not built in K-33.

### A-LEAN-K33-4 — F164 says admission does not test the first segment; it does not say what a READ at the handler does → **OPEN (chosen)**
DRAFT 2 F164: *"A concrete entry whose first segment is not a peer-id is admitted and is answered
by scope."* D-16: `validate_absolute_path` is called by *"dispatch, storage, entity-data path
fields"*. A `tree:get` of `/not-a-peer-id/x` that scope allows reaches the handler, which is
neither dispatch nor a write. **Chosen here:** a read is not storage, so it skips the first-segment
test and finds nothing (`404 not_found`); a write is storage and is `400 invalid_path`. The
candidate's `session_post29_f164_first_segment_not_tested` passes with this and failed without it.
Wants the text to say whether a handler READ of such a path is `404` or `400`.


## post-`0.8.3.30` C DRAFT 2 — *a signature means what its math says*, built 2026-10-25

Built: the store's signature-slot predicate, held slot, reclaim and never-displaced rule are
deleted (`Store.bindCore`); tree:put's `400 signature_path_conflict` arm and its carried-signature
bind are deleted (`Peer.treePut`; `bindCarriedSignatures` gone); §3.5's read recipe is one
predicate (`Identity.isSignatureBy`: target, signer = the signer entity's hash, math) behind one
pointer reader (`Peer.signatureFoundAt`), used by the §6.8 grant check and — new — the §6.9a seed
reader, which until now verified bytes only; `persistAuthority` checks target, the link's granter
and the math before it stores; `verifySignature` dispatches from `key_type` and reads no
`algorithm`. Gated by `pcCases` and PT RR1–RR8.

### A-LEAN-C-1 — §2 item 3a's "until it replaces or unregisters what they sign" beside item 5's "`unregister` removes no signature" → **NOTE (no degree of freedom here)**
3a reads as a lower bound on how long the peer keeps its own grant signature, so keeping it after
`unregister` (item 5) satisfies both. Logged because a reader can take 3a as permission — or an
instruction — to remove the signature on unregister, which item 5 forbids. This peer removes none.

### A-LEAN-C-2 — two of the peer's own grants can be ONE entity, so a write at one pointer replaces both → **NOTE (fixture-only here)**
§2 item 5a: a party with write at the peer's `system/signature/` can replace a grant's signature and
the handler then fails closed. An empty-scope self-grant (`grants: []`, local granter and grantee, no
`expires_at`/`minted_under`) minted in the same millisecond as the tree's own `[]` grant is the same
entity, at the same pointer, so replacing one fails both handlers. In this peer it arises only in a
test fixture (B-2 gives the built-ins that declare no scope no grant; a `register` over the wire
carries `minted_under`), and was measured there. The text is consistent with it; logged so the
"no two built-in grants are identical" property is not assumed to hold for internally minted
grants in general.

### A-LEAN-C-3 — strict verification is the linked codec's, not this peer's code → **NOTE**
§7.3's strict rule (`S ≥ L` refused) is met by the C-ABI codec this peer links
(`entity-core-codec-ffi-rust`: `ed25519-dalek` 2.2.0 `VerifyingKey::verify`, without the
`legacy_compatibility` feature, so the scalar must be canonical). Measured by PCv1 at the FFI and
PCv2/PCv3/PT RR8 end to end. A peer linking a different codec implementation inherits ITS
strictness: the C-ABI contract (`ffi-generator/c-abi/spec/ENTITY-CODEC-C-ABI-V1.md`) says nothing
about it (no "strict", "5.1.7" or `S < L` in `ffi-generator/c-abi/spec/`, grep 2026-10-25), so the
contract is where a strictness clause would bind every codec implementation — outside this peer,
and routed to the lead rather than edited here.


## post-`0.8.3.30` C DRAFT 5 — *the fields locate, the math judges*, built 2026-10-25

Built: the pointer reader compares no field (`Peer.signatureFoundAt` → `Identity.verifiesOver`,
the ONE verification entry point: the signer's `key_type` dispatches, the `signature` bytes are
verified over the hash the caller asks about under the key of the identity the caller expects);
`included` readers locate by `target` and `signer` and verify the same way (`signatureVerifies`,
`persistAuthority`); `algorithm` is gone from `signEntity` and from the `system/signature` type;
`system/signature:keep` is installed at bootstrap (`Peer.signatureHandler`, `keepAdmit`). Gated
by `c5Cases` (PC7 strict corpus, PC7a, PCk) and the re-pointed PCr / PCg / PT RR / R-d 6f rows.
A-LEAN-C-3 above is superseded by C-ABI §3.7's exact set: PC7 measures the codec per vector.

### A-LEAN-C5-1 — does "no field of the entity is compared" at a pointer include the entity's TYPE? → **OPEN (built: no)**
§2 item 2: *"get the entity at the path, and verify its `signature` bytes over H under B's key …
At a pointer no field of the entity is compared."* The type is not a data field, and the text
names none to check. Built literally: an entity of any type at B's pointer whose `signature`
member verifies over H under B's key is found (PCr6, PT RR2). Only B's key makes those bytes,
so it is B's statement over H either way; but a peer that keeps a `typ == "system/signature"`
filter at the pointer answers *not found* for it, and the two would split on bytes a third
party with write at the pointer can place. Wants the text to say whether the type is checked.

### A-LEAN-C5-2 — `keep`'s refusals are unordered → **PROVISIONAL (built: request-only first)**
§2 item 3c names `400 invalid_params` (implicitly), `400 signature_unverified` and `404
target_not_held` without ordering them. Built in the order keystone has asked arch to rule:
shape (`invalid_params`) → identity is the signer's (exactly `{public_key, key_type}` on the raw
map, content_hash = `signer`) → key_type verifiable → bytes verify → target held. A genuine
signature over an unheld target with a wrong identity is `400` here; the reverse order gives `404`.

### A-LEAN-C5-3 — `keep`, a key_type the peer cannot verify: `signature_unverified` vs §1.5's `unsupported_key_type` → **PROVISIONAL (built: the text's code)**
Item 3c says `400 signature_unverified`; §1.5 elsewhere answers an unsupported key type `400
unsupported_key_type`. Built the text's code (comment in `keepAdmit`); keystone has filed it.

### A-LEAN-C5-4 — `keep`'s params type, and missing members inside `signature` → **NOTE**
The text gives the params type (`system/signature/keep-request`) but not what a params entity of
another type, or a `signature` map missing `signer` / `target` / `signature`, is answered. Built:
a params entity of another type is `400 invalid_params` (it is not the keep-request shape); **a
`signature` map missing a member is also `400 invalid_params`** (D2 below; `keepAdmit` step a,
pinned by PCk3's three signature-lacking rows at a met and an unmet peer). *Until 2026-10-25 this
entry read: "a `signature` map missing a member flows on — no `signer` cannot name the identity,
no `target` or no bytes cannot verify — so `400 signature_unverified`" — the one M1 peer that
answered so.* The keep-request / keep-result TYPES are not added to this peer's published §9.5
floor (still 54; pinned by PCk0). At a pointer the entity's `type` is not compared
(`signatureFoundAt`, and keep's already-verifies test, read only the `signature` bytes; pinned by
PCk2's other-typed-entity rows).

**M1 cohort agreement (2026-10-25).** The five M1 peers (go, haskell, ocaml, lean, swift) were built to DRAFT 5 independently and diverged on three readings the text does not settle explicitly; they now agree, each pinned by a unit test in every peer: **(D1)** at an invariant pointer the entity's `type` is a field and is not compared — an entity at `/{B}/system/signature/{hex(H)}` is B's signature over H iff its `signature` bytes verify over H under B's key, whatever its `type` (finding candidates in `included` still filters on type/target/signer); **(D2)** a keep whose `signature` member is not a map, or lacks any of `signer`, `target`, `signature` (bytes), is the input_type's shape failing → `400 invalid_params` (step a), never `signature_unverified`; **(D3)** `system/signature/keep-request` / `keep-result` are NOT published in the peer's type set — the §9.5 floor stays exactly 54 (the proposal does not amend §9.5). These are agreed readings, not text; a ruling from arch supersedes them.

## C DRAFTs 6 and 7 (2026-10-26) — built

**Built to the ruled text** (core `PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK` DRAFT 7, item 3c and §6), mirroring the go★ reference's behaviour. Unit-measured only (`run-s2.sh`: 2147 pass · 0 fail, floor 2147); the census against go `553f837` is run separately and is not claimed here.

- **`keep`'s order is ruled (A-LEAN-C5-2 → CLOSED)** and is the order built at DRAFT 5. Step a is now `keepParse`; steps b–f are `keepCore`, shared with the peer's own handlers.
- **An unverifiable `key_type` → `400 unsupported_key_type` (A-LEAN-C5-3 → CLOSED, §1.5)**, not `signature_unverified`. This peer advertises `key_types: ["ed25519"]` (hello / authenticate) and **verifies Ed25519 only — Ed448 is NOT verified**; Ed448, ML-DSA-65, SLH-DSA-* and every other code answer `unsupported_key_type` (pinned by PCk3: ed448, ml-dsa-65, slh-dsa-sha2-128s, at a met and an unmet peer).
- **Held is a binding or a declared retention** — `Store.held`: bound at any path, or `Store.retain`ed against an owner that is still bound. The one declared retention here is the chain a built-in handler stores (`retainAuthority`), each link recorded against the entity it serves — the handler grant `register` binds, the policy entry `configure` binds — and held only while that owner is bound somewhere (**C DRAFT 10 item 3c, core @ `eed0a1d`, K-C-15, 2026-11-03**): `unregister`, the entry's removal and a replacement at the same pattern or key release it with no hook; a replacement whose chain holds the same link keeps it (per target). The handler retains, binds the owner, THEN keeps the links' signatures (`keepAuthoritySigs`) — `keep` refuses a target not held, and a link retained for an owner not yet bound is not held. Pinned by `kc15Cases` KR/KC. *What this used to say (DRAFT 6–9): "Retentions have no release; nothing here removes a stored chain."* Content-store presence is NOT held. Pinned by `c67Cases` PCh (bind T, unbind, keep → `404 target_not_held` while T is in the content store; control: bound at a second path → `200`). Keep fixtures that made a target held by `putEntity` now bind it (`c5Hold`).
- **D3 is superseded:** `keep-request` / `keep-result` ARE published beside the floor (`TypeDefs.signatureHandlerTypes`; 56 bound, the floor stays 54). PCk0 inverted in place. A-LEAN-C5-4's last sentences and the D3 paragraph above record the DRAFT 5 reading.
- **The peer's own handlers keep through `keep` (DRAFT 7 item 3c):** `system/handler` and `system/capability` no longer hold `/*/system/signature/*` (`ownGrantsFor`); `persistAuthority` (since K-C-15 `retainAuthority` + `keepAuthoritySigs`, split around the owner's bind) puts and retains every link, then keeps each link's verifying signature through `keepEntity` with its granter's identity, and `register`'s grant signature goes through `keepEntity` after the grant is bound. No `system/peer` is stored as a separate step — only identities `keep` stores (granters); the leaf grantee's is not (B5 row inverted). **Residue:** `system/handler`'s own scope is `*` (local), which still covers the local `system/signature/…`; nothing writes there through it. The peer-bootstrap seed/owner and built-in grant signatures are still bound directly at bootstrap (not a handler; as go★).

### A-K41-1 — `tree:put` with `entity` absent or null (§6.3), and what it answers → **RULED by post-0.8.3.30 D DRAFT 2 item 2 (not yet folded), BUILT, TESTED (K-C-13, 2026-11-01)**

**The result of a removal is now ruled too: core 0.8.4.20 §6.3 *put's result* (`-M`) — `200` with a `system/hash` whose `data` is `ZERO_HASH`, built here 2026-12-22.** It used to be the reference's `system/tree/put-result {removed: true}`, which neither draft ruled.

§6.3: *"When `entity` is absent or null: removes the binding at the path. The entity remains in the content store."* This peer refused it with `400 unexpected_params "put: missing entity"` from v0.8.0 until 2026-10-26. *What this entry used to say:* OPEN — the text stated neither the result of a removal nor the answer for an unbound path, and the peer was built to the reference's reading (`404 not_found` unbound), pending a ruling.

**D DRAFT 2 (core `entity-core-protocol` @ `16cf700`) rules the order, for a write and a removal alike:** after admission, the path check (§5.4, `403`) → the `expected_hash` precondition (§3.9, `409 hash_mismatch`) → for a removal, the binding test: bound → removed, `200`; unbound → `404 not_found`, nothing changes. The zero hash never removes: bound → `409`, unbound → `404`. **That is the order `treePut` already had** (`callerPathAllowed` → `casOk` → the `none | some .null` arm), so no source moved at DRAFT 2. **Corrected by D DRAFT 3 item 2 (core @ `eed0a1d`, F200, K-C-15, 2026-11-03):** DRAFT 2's *"after admission"* was mis-read (here, as everywhere) as admission FIRST; DRAFT 3 names the order in full — path check (`403`) → for a write, `put` admission (structure, then hash: `400`) → `expected_hash` (`409`) → for a removal, the binding test (`404`). `treePut` ran admission LAST (after the precondition), so a tampered entity with a stale `expected_hash` answered `409`; admission now runs right after `callerPathAllowed`, writes only. Pinned by `kc15Cases` KP (tampered + stale → `400 hash_mismatch`; control → `409`) and KQ (unwritable + tampered → `403` at the handler seam; control → `400`); the result BODY of a removal was ruled only at 0.8.4.20 (above); *it used to read:* `system/tree/put-result {removed: true}` is still the reference's shape — the draft rules the status, and the body is not re-read here as ruled.

Tests added (`Selftest.lean` `d2Cases`, D2z/D2g/D2u/D2p — 15 rows; each row starts from the same state): a caller whose grant does not cover P sends the zero `expected_hash` as a write and a removal, P bound and unbound → `403` all four, nothing changes; the same caller sends the bound entity's hash and another non-zero hash, write and removal, P bound → `403` all four; its plain removal, bound and unbound → `403`; a caller that MAY write P sends a removal with a non-zero `expected_hash` on unbound P → `409`, not `404`; control: a bound removal → `200`, then `get` → `404`. The existing `c67Cases` TPr rows (removal of nothing → `404`; CAS `409` on a bound removal) stand. Planted red, one at a time, nothing outside `d2Cases` reddening: CAS before the path check → 4 rows (the zero hash on bound P and the wrong hash, write and removal; where CAS passes the path check still answers, so those rows cannot see this order); the binding test before CAS → 1 (D2p); a CAS-matching `expected_hash` standing in for the path check → 8; a removal skipping the path check → 6. Unit-measured (`run-s2.sh`, selftest floor 2147 → 2173); no census run.

### A-K-F195 — §5.2 `extract_peer` on a uri `dispatch_path` refuses → **RULED by post-0.8.3.30 D DRAFT 2 item 1 (not yet folded), BUILT, TESTED (K-C-13, 2026-11-01)**
Register `F195`. Until this change `Capability.extractPeer` took the raw uri's first segment if it passed `isPeerId`, else answered the LOCAL peer — so `entity://X/system/tree` with `X` not a peer_id was read as local, though `dispatchPath` refuses the same uri `400 invalid_path`, and `system/validate/dispatch-outbound` then rewrote that "local" target to the connection's remote peer. **D DRAFT 2 replaces the pseudocode:** `canonical = dispatch_path(uri, local_peer_id)`; on error return `NO_PEER`; else `split(canonical[1:], "/")[0]`. Built as written: `extractPeer` calls the same `dispatchPath` the wire address gate uses, and answers `Capability.noPeer` (`"!no-peer"`, not base58, so not a peer-id) on a refusal. `peersMatch` already refuses any comparand `isCanonicalPeerId` rejects, so through `checkPermission` a `NO_PEER` target is a DENY whatever the `peers` scope. `dispatch-outbound` answers a `target` whose `extractPeer` is `NO_PEER` with `400 invalid_path` before the PD-2 gate and before anything is dispatched, and never rewrites it to the caller.

Call sites (all three): `checkPermission` (the `uri` reaching it has passed the address gate, so `NO_PEER` there needs a sub-dispatch); `dispatch-outbound`'s `target` (above); the inbound address gate's foreign-namespace test, which passes it an already-canonical path (unchanged answer). Tests: `d2Cases` D2x (i)–(v) and (a) — 11 rows. *A note on the brief's row (ii):* it wrote the peer-relative form as `/system/tree`; under §1.4 a leading `/` is the ABSOLUTE form (its first segment `system` is not a peer_id), so that uri is refused → `NO_PEER`, and the peer-relative row is `system/tree` → local. Both are pinned. *A note on row (a):* under the OLD code this unit's refused `target` did not reach the seam either — the rewritten-to-caller target then failed PD-2 → `403 capability_denied`; the 400 is new, the non-dispatch is not. Planted red: the old fallback → 5 rows.

### A-K-C15-1 — §6.2 `register`/`unregister`'s pattern is the EFFECTIVE target, canonicalized → **BUILT, TESTED (K-C-15, 2026-11-03)**
§6.2 reads the pattern as *"effective_targets(EXECUTE.resource, local_peer_id)[0]"*. `registerPattern` took `resource.targets[0]` raw and tested a `system/handler/` prefix on it, so `/{local}/system/handler/x` and `entity://{local}/system/handler/x` — the same local path — answered `400 invalid_resource` (found by go 06dc70d's C DRAFT 10 register row, the first oracle row to send the absolute form; this peer had the same defect). Now: the effective list (exactly one survivor, else `400 ambiguous_resource`), canonicalized (`Capability.canonicalizePath`, which normalizes `entity://` first), then a `/{local}/system/handler/` prefix test; a target in another peer's namespace is `400 invalid_resource` and installs nothing. *Two side effects of reading the effective list, as go's peer now does:* a `resource` with two surviving targets, formerly read as its first, answers `400 ambiguous_resource`; and one whose caller exclude leaves exactly one survivor registers that survivor, where the raw read took `targets[0]` whatever the exclude said. Neither is pinned by a row here. Pinned by `kc15Cases` KN.

## post-0.8.3.33 -K DRAFT 2 (+ §11.1) and -I DRAFT 1 (amended 11-17) — built (M1, 2026-11-19)

Built to the drafts' text; EXTENSION-DURABILITY retired in the same change (EXECUTE's `durability_request` and EXECUTE_RESPONSE's `durability` deleted from `TypeDefs`). Unit-measured by `kdCases` (61 rows, selftest floor 2261 → 2322) and measured against the candidate oracle (`output/s4-oracles-cand`): 952 · 496 P / 330 W / 0 F / 126 S, from 490 / 332 / 4 / 126; the six moved verdicts are the four target FAILs and the two `type_system_protocol_execute*_match` WARNs → PASS. Cohort-consistent with the reference seats' builds, not independent convergence.

### A-LEAN-K-1 — where the record check sits, and which revocation answer it gives → **RESOLVED by 0.8.3.34 (rebuilt 2026-11-27)**
0.8.3.34 makes the record §5.2 step 4b, its own step after scope, validity and revocation, answering `403 capability_denied` deferred past scope like step 4's codes. Built: `Peer.issuanceRecordStep`, called from `verifyRequest` only on a chain that verified and is unrevoked (`ReqVerdict.noRecord`, deferred by `dispatch`). Both consequences recorded here are gone: an out-of-scope request under a revoked root answers `capability_denied` whether or not its record is held, and an expired unrecorded root answers `capability_expired`. Pinned by `f38Cases` F38-K1…K3.
*What this entry used to say (2026-11-19, -K DRAFT 2):* built literally at root trust (`Peer.rootTrustRecord`, before the walk), answering the marker pin `capability_revoked` AT the chain step (`ReqVerdict.revokedUnrecorded`), so (a) the record's presence changed the code of an out-of-scope revoked root, and (b) a revoked unrecorded root with a bad signature answered `capability_revoked`.

### A-LEAN-K-2 — is a handler grant minted at a CALLER's request a "presentable root"? → **BUILT: not recorded**
-K §5.1: *"The handler grants the peer mints for itself (§6.8) are roots of this kind"*, against the by-subject test of the same paragraph: *"Every root whose granter is the local peer … and which the peer would honor if presented to it"*. A `register`ed grant minted under a caller's capability carries `minted_under`, and a presented chain carrying `minted_under` is refused `403` here (B C-10), so it is never honoured if presented. Recording it anyway has a second effect: *"A record holds its token, as every binding does"* keeps the grant BOUND after `unregister`, so the retention of the caller's chain (C DRAFT 10 item 3c: released when its owner is bound at no path) is never released — measured: KR's "unregister ends it" rows went red when every handler grant was recorded. Built: the peer's OWN handler grants (bootstrap, an internal `register`) are recorded; a caller-minted one is not. No road in this peer presents a handler grant (no NETWORK self-execute), so the self-presented row has nothing to drive here.

### A-LEAN-K-3 — the `207` body (§6.10 K7, §3.3's `207` row) → **OPEN (built: `{halted, hash?}`)**
§3.3: *"Partial success — binding committed but cascade halted. See SYSTEM-COMPOSITION.md §2.7A for the `system/tree/partial-result` response envelope"*; -K K7: *"The write then answers `207` (§3.3), naming the consumer that halted."* §2.7A is not vendored with the core snapshot, and no field "names" a consumer. Built: result type `system/tree/partial-result`, `{halted: [consumer names], hash: <bound hash>}` (no `hash` on a removal); consumers carry a registration name (`Store.registerTreeConsumer … (name := …)`). The status is the text's; the body is this peer's.

### A-LEAN-K-4 — whose authority writes a record → **NOTE (built: the peer's own write)**
-K §5.1 says the operation that signs a root writes its record, and who may write `system/capability/issued/` by `tree:put` (*"Grant it as you would grant administration"*). It does not say whether the minting handler's own grant (§6.8, B1 here: a built-in's own writes must be covered by its own grant) must cover the record path. Built as a peer-level write of the signing act (`Peer.recordIssuance`, like `keep`'s store at a pointer), so no built-in's declared scope changed.

### A-LEAN-I-1 — what "the chain verifies" keeps at the sender → **NOTE (built: every structural test, no validity range)**
-I §5: *"The capability chain verifies (§5.5); … The sender MUST NOT refuse a credential that passes them on its own `handlers`, `operations`, `peers` or `resources`, its expiry, or its revocation"*; §6's last row keeps `grant_subset` (§5.6) as structural. §5.5's walk also tests CAP-6a representability, §5.7 caveats and §5.6's child-`expires_at`-not-later-than-parent rule, which is temporal but compares two fields of the chain rather than the clock. Built (`Capability.provenanceVerdict` = `walkUntimed`): all three kept; only the validity interval against `now` is dropped. A delegated credential whose child outlives its parent is therefore still refused at the sender.

### A-LEAN-K-5 — §11.1 and K8 on a store that cannot fail → **NOTE**
This peer's store is an in-memory `Std.HashMap` under one mutex (`Store.Store`); `Store.treeSnapshot` is a single atomic read, so in production a listing cannot fail partway and no bind/unbind/read can fail. The `500 storage_error` arms are built on a test-only fault seam (`Store.Faults`, `Store.injectFaults`; empty unless a test sets it — no backend was added) and measured by `kdStoreCases`: a listing whose per-entry read fails answers `500`, never a shorter `200`; a failed unbind answers `500`, never `404`. The record sweep (§5.1 SHOULD) runs at each handshake (`currentGrant`); the text names no trigger.

### K5 — restart → **second branch, verified**
Memory-only with a persistent key (`--name`): `Store.create` starts empty and nothing in `src/` writes a file (the one `IO.FS` call is `Host.lean`'s keypair READ). Pinned by KD-K10: a new instance with the same seed holds no record or marker of the old one, and every root the old one issued — unrevoked or revoked — answers `403 capability_denied`; a fresh `authenticate` works.

## core 0.8.3.34–.39 — built (M1, 2026-11-27), ported from the go peer's two commits

Built against `spec-data/v0.8.3.38` and `v0.8.3.39`. Unit-measured by `f38Cases` and `f39Cases` (69 rows, selftest floor 2322 → 2391); not yet measured against an oracle here. Cohort-consistent with the go peer's build, which these rows mirror, not independent convergence.

- **.34 -K** — the record step (A-LEAN-K-1 above); `nonce` (16 bytes, `IO.getRandomBytes`) on every runtime mint (`Peer.mintNonce`: request, delegate, handshake, boot handler grants, the L0 seed capability) and an optional `nonce: primitive/bytes` on the token descriptor; a revocation marker that does not land is `500 storage_error` / `507 storage_full` (`Store.tryBindIfAbsent`).
- **.36 -M** — `Capability.patternsOverlapSegs`: a concrete operand is matched exactly; a `/*/` operand compares `after_peer`; otherwise the string prefixes. The old segment-prefix comparison answered *disjoint* for character-prefix siblings (`/{P}/sec/*` against `/{P}/secret/*`), which is more often than §5.2 allows, so the prefix arm now compares the joined strings.
- **.38 -P** — `Peer.currentGrant` (the one function behind `authenticate`, `renew` and the dialer's reciprocal grant in `Transport`) revokes, by marker, the live handshake token it replaces, under a per-peer mutex (`Peer.handshakeLive`). The dialing end is a source read: no row here drives a dial.
- **.35 -L and .37 -I** — no code change (source read; the -I rows are `kdICases`).
- **.39 -37-A** — **no code change**, and that is a finding about this peer rather than an omission: `Capability.checkDelegationCaveats` has measured `child_ttl` as `expires_at − created_at` at every site since S-8 (rev 5), and the sender's walk (`Capability.provenanceVerdict` = `walkUntimed`) has been untimed since -I DRAFT 1. The `f39Cases` F39-A rows pin it.
- **GUIDE-CONFORMANCE §7a.1 `reentry_ancestors`** — accepted at `dispatch-outbound`; without the triple, or not an array of entities, `400 invalid_params` and nothing is sent; with it the links join the verification bundle and travel in the outbound `included`.
- **Types** — `system/peer` loses `peer_id`, `system/delivery-spec.operation` is optional, `system/protocol/execute/response` gains `budget_consumed`, `system/protocol/error` loses `rejected_marker`. All five changed hashes (with the token's) equal the go peer's render, byte for byte (`f39Cases` F39-Y).

### A-LEAN-39-1 — at the TARGET, which refusal a forward-dated link over the cap gets → **NOTE (built: `403 capability_not_yet_valid`)**
§5.7's pseudocode measures `child_ttl = expires_at − min(created_at, now + S)`, and its prose says *"A link whose `created_at` is later than `now + S` is 403 `capability_not_yet_valid`"*. A link that is both forward-dated past `now + S` and over the cap measured from `now + S` (but under it measured from its own `created_at`) fails both rules. This peer measures the caveat from `created_at` (byte-fixed) and refuses the link on the walk's clock (`linkValidity`), so it answers `capability_not_yet_valid` (`f39Cases` F39-T). A peer that measures from `now + S` fails the caveat in the structural walk and answers `capability_denied` (the go peer's `checkDelegationCaveats` at the target). Both refuse; the text does not order the two. Wherever a link can pass the clock, `min(created_at, now + S)` is `created_at`, so the admitted set is the same.

## K2 (formalization's K-4a) — §5.4 `matches_pattern` transcribed again (2026-11-27)

**A transcription defect of this peer's, not a spec ambiguity.** `Capability.matchesSeg` carried an arm `_ :: ps, "*" :: pt => matchesSeg ps pt` that fired at EVERY segment position, so `/P/*/x` matched `/P/q/x`. §5.4 (`spec-data/v0.8.3.39`) has exactly: `NEVER_MATCH` in either operand; `pattern == "*"`; `starts with "/*/"` (strip the path's first segment and recurse on the remainders, which carry no leading `/`, so a second `*` is never a peer wildcard again); `ends with "/*"` (string prefix); exact. Now: `matchesSeg` is the top-level `/*/` step over `matchesLit` (subtree + exact, every other `*` literal); `patternsOverlapTail` compares remainders with `matchesLit`; `afterPeerSegs` of a one-segment non-`/*` path is `[""]` (the string `""`), not `[]`. Rows K2-1..24 in `Selftest.lean`; `matchesSeg_trans`/`_refl` re-proved with unchanged statements; `ms_lead`/`ms_lit` restated. The other M1 peers (go, haskell, ocaml, swift) transcribe the function on strings and carry no interior-wildcard arm (source read).

### A-LEAN-K2-1 — a pattern with an EMPTY segment re-enters the peer-wildcard arm → **NOTE (built: literal; not modelled)**
§5.4's recursion re-tests `pattern starts with "/*/"` on the remainder, and a grant pattern is not put through §1.4's path rules (`validate_absolute_path` is "NOT called on patterns"). So `/*//*/x` (remainder `/*/x`) takes the peer-wildcard arm twice, and the second time `index_of(path[1:], "/")` runs on a RELATIVE `path_rest`, where `path[1:]` drops the first CHARACTER of a segment rather than a leading `/`: `matches_pattern("/P/q/x", "/*//*/x")` is `true` by the text. This peer's segment model compares the remainder `["", "*", "x"]` literally and answers `false`; the go, haskell, ocaml and swift peers are string transcriptions and follow the text (source read, not executed). In an include the segment model under-grants; in an EXCLUDE it carves out less than the text does. No path can carry `//` (`pathRulesHold`), so the question is only what such a pattern denotes — the text gives it a meaning by accident of its character indexing, and that is the ambiguity. Not changed here.

### A-LEAN-K2-2 — `afterPeerSegs` of a one-segment pattern answered `[]` → **FIXED (2026-11-27)**
`after_peer("/ab*")` is `""`, and `patterns_overlap("", "*")` is `matches_pattern("", "*")` = `true`. `[]` made `matchesLit [] ["*"]` `false`, so `patternsOverlapSegs ["ab*"] ["*","*"]` answered disjoint — false more often than §5.2's function, the direction its contract forbids. No concrete path matches both (one has one segment, the other needs two), so nothing was over-granted; the contract was still broken. Row K2-23.


## core 0.8.3.40–.41 — built (2026-11-29), lean alone of tier M1

Built against `spec-data/v0.8.3.41` (which carries `.40`). **`.40`:** `once` deleted — the dispatch `once` step (`501 once_unsupported`), the structure refusals (`once` without `author` or `expires_at`), §4.7 step 4's connect refusal (D-7), `once`'s member typing, and the members from three type renders (`execute.once`, `hello`/`authenticate` `once_max_ms`; the last two hashes return to their pre-AL-7 values). **`.41` B1:** `Peer.currentGrant` already revoked the replaced token keyed on what it had recorded (`handshakeLive` is written at the record, before delivery); one ordering defect fixed (A-LEAN-41-1). **B3, B4:** no code change (`Capability` already denies an unknown `delegation_caveats` key; B4 is a threat-table row). Selftest floor 2416 → 2420. At the pin, 967 · 5F, every F a withdrawn `once` row; at go `be8b5c50`, 976 · 0F. Cohort-consistent with go, not independent.

### A-LEAN-41-1 — what a handshake whose replaced-token marker cannot be written leaves behind → **NOTE (built: nothing; the fresh record is unbound)**
`.41` §4.2: recording the fresh token revokes the earlier ones *"in the same step"*. -K K3 says a failed RECORD write fails the mint and delivers nothing; nothing says what a failed MARKER write does to a record already written. Until 2026-11-29 lean wrote the record, then the marker, and on a failed marker returned `500`/`507` with the fresh record still bound: a recorded, undelivered, live token beside the one it should have replaced, the two-live-tokens state B1 exists to prevent. Reordering (marker first) is worse: a failed record then revokes the remote's working token as a side effect of a refused operation (selftest KD-K4 caught that). **Built:** record, then marker; on a failed marker, unbind the fresh record (dropping a record only narrows) and refuse. KD-B1 rows; PLANT B1-R. **The reading is ours.** A store with transactions does both or neither natively; the text could say which outcome a failure must leave.

## 2026-12-02 — core `-42-A` DRAFT 3 P4 (not yet folded): (g) counts to the end of the first `authenticate`

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED` DRAFT 3
(protocol `dev` @ `de21f4c`), read against `0.8.4`. Measured first with `tools/a42-probe` at oracle `8f2aefec`: every
`-42-A` §4 row already held here **except P4-a and P4-b with the `authenticate` and the next frame in one transport
message**, where the session ended before the `authenticate` was answered (the same at all five M1 peers and at go's
reference). Cohort write-up: `protocol-generator/shared/lifecycle/SWEEP-RECIPE-0.8.4-to-proposal-post-42-A-draft3.md`.

- **Was:** `preEstablish` compared `bytesIn` after the first frame, and `bytesIn` covers the whole transport message
  (on tls13 the whole recv chunk) carrying the frame's tail. **Now:** `SessionIO.bytesInToHere` subtracts the
  frame-stream bytes past the read point and what the TLS stack holds unread (`ec_lean_tls_unconsumed`); `readFrame`
  takes a `bound` and drops a first frame whose declared end passes it on its 4-byte header. The tls13 handshake check
  is now `raw_in - BIO_ctrl_pending(rbio) > limit`, so data pipelined behind the client's Finished is not handshake input.
- **Tests:** `Selftest.lean` `p4Cases`, 16 rows (P4-a, P4-b, control ×ecs/tls13/plain). Red before: 9 fail of 2468.
  `run-s2.sh` exit 0: vectors 71/71, selftest 2468 · 0 fail (floor 2452 → 2468), proofs 76 graded (none touches this code).
- **Readings taken:** the carrying message's overhead counts whole, only frame-stream bytes past the end are given
  back; on tls13 application data arriving with the client's Finished is not the binding's exchange.

## 2026-12-02 — core `-42-A` DRAFT 5 (not yet folded): what (g) counts, what the responder holds, what ends the drain

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED`
DRAFT 5 (§2's §4.2 bullet and §4.10(g) edit), on the DRAFT 3 build above.

- **K-02b-2 (count): held already.** `SessionIO.bytesInToHere` counts the carrying message whole (ecs: len16, AEAD,
  tag; tls13: the record's header, inner type and tag) less the plaintext past the frame end. P4-c measured passing by
  go's DRAFT 5 oracle before this build; the tls13 path's reads changed (below), so it needs re-measuring.
- **K-02b-3 (hold): fixed on tls13; held on ecs and plain** (exact-size socket reads, one message at a time).
  **Was:** the TLS shim `recv`'d up to 32 KiB per read (records past the authenticate's sat in `rbio`), and
  `pullMessage` read the binding's inner `len16 ‖ type ‖ body` message whole (up to 64 KiB, four records) — the count
  subtracted both. **Now:** `ec_tls_shim.c` `pull_record` reads one record (header, then exactly its length), in the
  handshake and after it; under `readFrame`'s `bound` `pullMessage` takes a `want` and reads a tls13 `DATA` body only as
  far as the frame needs (`SessionIO.msgLeft`). Tests: `d5Cases` K-02b-3 rows (plants H1, H2).
- **K-02b-4 (drain): fixed.** **Was:** frame reads (a frame up to §4.10(a) buffered whole) under the §4.10(f)
  watchdog, so the authenticate deadline ended the drain. **Now:** `drainUntilClosed` discards whole transport messages
  without parsing frames; the watchdog is re-armed at the refusal to `drainDeadlineMs` (30 s). Never ended by (g).
- **Obligations 4 and 5: held already** (every pre-establishment exit is `.dropped` → `closeFd`, no CLOSE, no
  close_notify; `preEstablish` reads exactly one frame). Tests: `d5Cases` obligation-5 rows.
- **Readings taken:** (1) tls13's transport message is the TLS record, not the binding's inner message. (2) In the
  carrying record, lean subtracts every plaintext byte past the frame end, including a later inner message's 3-byte
  header (or a whole `CLOSE` message), which are not "bytes of later frames"; DRAFT 5 read literally counts them.
  (3) A refused session keeps its §4.10(e) slot through its drain (now up to 30 s, was up to (f)).

## 2026-12-02 — core `-42-A` DRAFT 6 (not yet folded): the unit read whole, the drain's closed list, (f) at the decision, P7

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED`
DRAFT 6 (§2's §4.0, §4.2, §4.10(f)/(g) edits; §2a's three binding rows), on the DRAFT 5 build above.

- **K-02c-1/K-02c-2 (count through the unit read whole): held already.** `SessionIO.bytesInToHere` on tls13 is
  `raw_in − unconsumed − buf`: the record carrying the authenticate's end counts whole (header, inner type, tag) and
  every plaintext byte after the end — a later inner message's `len16 ‖ type`, its body, a whole `CLOSE` — is given
  back. DRAFT 5 reading (2) above is what DRAFT 6 now says. ecs and plain: the unit is the transport message, which
  carries no later message. Test: `d6Cases` K-02c-2 rows, at the exact boundary (65,536 answered; 65,537 not).
- **The refusal closes CLOSE-first: held already** (`serveConnection` `.refused`: refusal, `sendClose`, drain, since
  before DRAFT 5; `d5Cases` K-02b-4 row 1 asserts the CLOSE).
- **K-02c-3 (the drain's closed list): held already.** `drainUntilClosed` ends at `.close`, `.eof`, `.failed` and the
  watchdog's drain deadline (30 s). §4.10(e) here refuses new sessions at its cap and evicts none, so (e) never drops a
  draining session; the draining session holds its slot until the drain ends.
- **(f) at the decision: fixed.** **Was:** the watchdog was re-armed to the drain deadline after the refusal was
  written, so an (f) expiry between the decision and the end of that write ended the session with no byte. **Now:**
  `preEstablish`'s `decided` re-arms it at the decision, before the write.
- **P7-a: held already** (a `CLOSE` before the authenticate is `.closed` → `.dropped` → no byte).
- **Readings taken:** (1) A `CLOSE` the initiator writes before it has read the responder's first frame still sees that
  first frame: the responder writes it before reading anything, so it is not an answer to the `CLOSE`. (2) On ecs the
  codec will not seal an unknown type or a `CLOSE` with a body, so those drain ends are driven on tls13 and plain only;
  on ecs an opened message reaches the same `pullMessage` type arms (`.failed`), which are not driven separately there.

## 2026-12-07 — core `-F` DRAFT 1 + Amendment 1, `-E` DRAFT 2 Am. 2, `-A` R8 (not yet folded): the go pilot's round, plus F6 and F3 widened

**Built to** `PROPOSAL-POST-0.8.4-F-A-MINT-REVOKES-NOTHING-AND-A-WITHDRAWAL-REVOKES-EVERY-ROOT-ISSUED-TO-THE-IDENTITY`
(§4 F1/F3, §10 Amendment 1), ported from the go pilot (`7f51b4f3`) site by site.

- **F1:** `currentGrant` writes no marker and drops no record; `Peer.handshakeLive`, its mutex and
  `revokeReplacedHandshake` are gone. One function still serves authenticate, renew and the dialer's
  reciprocal grant. This peer mints FRESH at every handshake (reuses nothing), so the earlier token stays
  live beside the new one. A-LEAN-41-1 above is moot: there is no marker write left to fail.
- **F6:** `storedAuthorityVerdict` is the one predicate both `minted_under` readers call (`validateOwnGrantAt` at
  dispatch, `policyEntryLive` at authenticate/renew/request); the root's issuance-record re-read is gone from it.
- **F3 widened:** `issuedRootsFor` = the union, by root hash, of the records' roots and the roots of every stored
  handler grant / policy entry carrying `minted_under` (legacy `parent` on a grant), fail-closed.
- **E2a/E2b, E3, E7, R8:** as the pilot (type hashes `ff85b74c…`, `c4b837b7…`).

### A-LEAN-F-1 — a root held as a link of a stored chain whose OTHER link is dead → **RESOLVED by -F Amendment 2 F9: named**
§10.2's F3 names every unexpired, unrevoked root *"which it holds … as a link of a chain a stored entry carrying
`minted_under` persisted"*; Amendment 2 §11.3 adds *"whatever the state of that chain's other links"*. **Built
(2026-12-07):** `issuedRootsFor` walks every stored entry's chain to its root with no reader verdict, filters on the
root only, and fails closed (an error) on a `minted_under` or chain that does not resolve. **This entry used to
say** the opposite was built: an entry the shared predicate refused was skipped, so its root went unnamed (F3-c's
unresolvable-entry row asserted the skip; it is inverted in place).

## 2026-12-07 — core `-G` DRAFT 1 G1 (not yet folded): a grant scoped away from this peer authorizes none of its paths

**Built to** `PROPOSAL-POST-0.8.4-G-A-GRANT-SCOPED-AWAY-FROM-THIS-PEER-AUTHORIZES-NONE-OF-ITS-PATHS` §4 G1:
`checkPathPermission` matches `peers` (absent: `{include: [local]}`) against the local peer by `peersMatch`, in the
same grant, after `operations`, before `resources`. Every path decision here calls it (`checkCallerPath` for
principal and serve bound, `entryVisible`'s listing filter, `ownWriteOk` for row 2); nothing re-implements it.

### A-LEAN-G-1 — G-2/G-3's omitted-`resource` input has no address at this tree handler → **NOTE**
§6's G-2/G-3 drive a `get`/`put` of `app/secret` *with `resource` omitted*. Here EXTENSION-TREE §2.2a's
declarations decide that request: `get` with `resource` absent is the root listing (BROAD-RESULT), `put` is
resource-REQUIRED (`400 path_required`), and the handler reads no URI suffix, so no request without `resource`
names `app/secret`. The omitted form is driven as the root listing of a token whose B covers a root-level entry
(G-2r), and the handler's own row-1 check on `app/secret` is driven directly (G-2p/G-3p). The named forms are
refused at `check_permission` on either reading.

## 2026-12-10 — M1 re-pin `0.8.4.13 → 0.8.4.15`: core `-L` (folded at `0.8.4.14`), core `-O` (folded at `0.8.4.15`), and the keystone's dispatch-outbound third-peer arm

**Built to** `spec-data/v0.8.4.15/ENTITY-CORE-PROTOCOL.md` (`9f2e95fd…`). `-O`: the `-I` mode, its code and
`dispatch-outbound`'s field are removed (the §6.11 seam, tracked in either direction, stays: it is every
handler-made outbound EXECUTE's road). `-L`: `Identity.verifiesKeyType` (§7.3's `verifies_key_type`) at the author
(`verifyRequest` step 1 and dispatch's inline signature step), at a single-sig granter (`chainKeyTypeRefused` →
`Capability.firstFailIsUnverifiedKey`, a wrapper beside `walkUntimed`; `walk` is untouched), not at a multi-granter's
signer (never counted: `verifiesOver` verifies no other type); `Wire.paramsUnrunFormat` after `executeFieldsTyped`
at both dispatch sites (pre-establishment `authenticate` and every established EXECUTE, connect operations included).
`keep`'s signer (§6.2) already refused it. Pre-admission (§4.11) already read exactly the root's and every
`included` value's `content_hash` and every `included` key.

### A-LEAN-L-1 — an `author` whose `system/peer` has NO `key_type` → **DECISION: `400 unsupported_key_type`**
§5.2 step 2's pseudocode asks `verifies_key_type(author.data.key_type)` of the resolved author, and §1.5 says a
`key_type` whose `key_type_code` is null is one the peer does not verify. An absent `key_type` has a null code on the
plainest reading, so it is `400`, not `401`. The text never says so of absence in words; a reader who takes
"absent" as "not a `system/peer`, so no author" would answer `401`. Built: `400`; row `KT author with no key_type`.

### A-LEAN-L-2 — a single-sig granter of an unverified `key_type` NOT at the leaf → **NOTE (built: `403` there)**
§1.5 binds the refusal at "a single-sig `granter` in a chain", and the MANIFEST's counterparty says the requester
"learns which link". But the per-level loop judges link `i-1` (nearer the leaf) first, and its delegation step's
`is_attenuated` canonicalizes against each link's own granter `peer_id` (§5.5a), which for link `i`'s unverified
granter is `peer_id_of` = null. This peer's per-link frame then fails closed at link `i-1` (`403 capability_denied`)
before link `i`'s signature step is reached, so the `400` is reachable only when the unverified granter signs the
leaf. The text does not say what a null frame does to `is_attenuated`; if it is meant to defer to link `i`, the
`400` reaches every depth. Rows cover the leaf position only.

### A-LEAN-L-3 — `params` under an unrun format on a pre-establishment `authenticate` → **NOTE**
§4.7 step 1a says the `authenticate` has every member but `uri` and `operation` judged at member types, "and one
refused here is refused as this section refuses an `authenticate`". `-L` adds the unrun-format refusal to step 1a.
Built: `400 unsupported_content_hash_format` on `authenticate`, answered and then refused like any other refused
`authenticate` (the session ends). Whether the code or the session-ending is the binding half is not said.

### A-LEAN-DO-1 — dispatch-outbound to a peer that is not the caller (keystone decision 2026-12-10) → **DECISION**
GUIDE-CONFORMANCE §7a.1 sends back to the caller over the inbound connection; core §4.7's row
`origination.a_dial_that_names_a_peer_refuses_a_listener_answering_as_another` needs the target to dial a harness
peer that is not the caller. Built, as at the other four M1 peers: a `target` naming the caller, or peer-relative,
takes the reentry seam, unchanged; a `target` naming any other peer `P` reads `P`'s profiles from THIS peer's tree
at `system/peer/transport/{hex(P's identity hash)}/{profile-id}` (EXTENSION-NETWORK §6.5.1, read at its own path, D7),
rejects a profile whose `transport_type` is not its type suffix (D5) or that lacks a §6.5.1 required member, dials
only `tcp` (D4's `tcp://host:port`, `channel` absent = `ecs`), in `(priority asc, profile-id lex)` order with
`primary` unset = 0 (D1), naming `P`, so §4.7's initiator checks refuse any other responder with no frame sent. The
EXECUTE then goes as the reentry road sends it; the session is then KEPT open (served by the dispatch chain, §4.1;
never reused; closed when the remote closes it or at shutdown, `closeDialedSessions`), per the lead's addendum.
**Codes (ours; the text
names none):** no usable profile, and an establishment that fails for any reason, are both `503
service_unavailable`, the message saying which. `{h}` is derivable only from an identity-form Ed25519 peer-id; any
other target has no profile path here (503). The `peer_id` member's VALUE is not compared (D7: position, not the
field, confers authority). **The ambient arm** (no credential in params): on the reentry road it carries no
`capability`, unchanged; to a third peer the authority this peer holds there is the grant the target answered our
`authenticate` with (§4.4), so that token is presented, with the entities that response carried to verify it — a
request with no `capability` is `403` at any target (§5.2). Measured: without it the oracle row's control read
inner `403 capability_denied` — but see the next sentence: the measured cause was `resource`. **No `resource` on the
wire, on either road** (lead's addendum): §3.2 makes it optional and `echo` touches no path; the
`system/handler/{pattern}` value is THIS peer's §1.4 gate input, which a target's credential scoped to the handler it
names does not cover (traced at the oracle row's control: inner `403 capability_denied`, "insufficient capability for
handler scope", with the harness's presented credential carried). A first build closed the dialed session after the
answer, which turned `security.renew_served_by_the_dialing_end` from WARN to FAIL; the addendum reverses that.

### A-LEAN-EX-1 — how far ahead an unprotected outbound EXECUTE's `expires_at` is set (K-09c-3) → **DECISION**
§4.2a obliges an authored request over a binding that is not secure to carry `expires_at` and leaves its distance
to the author. Built: 60 s ahead of the send, or the request's own `deadline_ms` when that is longer (so the
receiver never refuses `request_expired` a request the caller is still waiting on). The same value as haskell's.
