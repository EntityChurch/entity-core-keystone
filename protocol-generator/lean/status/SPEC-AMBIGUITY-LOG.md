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

### A-LEAN-K32-1 — D-14 says "yielding `NEVER_MATCH`", and an exclude is a PATTERN → **OPEN (chosen, logged)**
D-14: *"each entry of `targets` **and of `exclude`** is canonicalized at admission, and one yielding
`NEVER_MATCH` is **`400 invalid_path`**"*. By §5.4's `canonicalize` only `./`, `../` and `*/`
leading yield `NEVER_MATCH`; `a//b` does not, yet the targets gate (F128, CORE-TREE-PATH-FLEX-1)
already refuses an empty segment. And an exclude entry is a pattern: `/*/secret` is the control in
CORE-EXCLUDE-UNMATCHABLE-1, so the targets gate's *"an absolute path's first segment is a peer-id"*
test cannot be applied to it. **Chosen here:** an exclude entry is admitted by the path rule MINUS
that peer-id test — no NUL, no empty / `.` / `..` segment, canonical form not `NEVER_MATCH` — so
`a//b`, `./y`, `../x`, `*/x` are `400 invalid_path` and `/*/secret` is admitted. Wants one sentence
saying which path rule admits an exclude entry beyond `NEVER_MATCH`.

### A-LEAN-K32-2 — D-12 classifies "as `put` admission orders it", and this peer's two classifiers differ on a code with an empty digest → **OPEN (not changed)**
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

### A-LEAN-K32-3 — D-10 says `check_path_permission`; the handler's row-1 check is `check_caller_path` → **NOTE (no degree of freedom here)**
D-10: *"the handler checks the subject the request ranges over … with `check_path_permission`"*,
quoting §6.3 item 2. §6.8 makes every handler access serving a caller row 1, `check_caller_path`
(principal, then the serve bound), and *"a single `check_path_permission` call on either set alone
is not row 1"*. Built as row 1. The tree handler's serve bound (`/*/*`) covers the root
(`["{local}", ""]`), so the result equals the principal's `check_path_permission`, and the
catch-all equivalence row holds. Recorded so a reader of D-10's sentence does not "fix" it to a
single call.

