# Cohort sweeps — keystone memory

Landing one rule across 46 peers: vanguard first, what propagates by rebuild and what does not, and the controls on the closing claim.

**Arrive here when:** a rule must land on every peer, or a cohort-wide claim needs a closing measurement.

Durable findings, not status — each entry names what happens, the mechanism behind it, and
the enforcement point. Moved verbatim out of `AGENTS.md`; the dated session diaries live in
`research/stewardship/` and `docs/status/`. See [`INDEX.md`](INDEX.md) for the other files.

## Entries

- **THE M1 RE-PIN NEVER TOOK THE VANGUARD RULE THE 41 SWEEPS RUN ON — FIVE BUILDERS ON ONE BRIEF FIND EACH BRIEF
  DEFECT SEPARATELY, AND THE BRIEF NEVER LEARNS.** CANDIDATE 2026-12-10 (operator: *"we gotta stop just churning
  through all these agents … do one, see what the changes are, then refine the process"*). **What happened:** the
  `0.8.4.15` re-pin briefed go, haskell, lean, ocaml and swift at once. Two of the brief's instructions were wrong:
  it sent `resource` on the third-peer dial (the oracle's credential does not cover `system/handler/…`: go and ocaml
  each hit the 403 independently), and it closed the dialed session (which turned the dialing-end renew rows red).
  The session cost 3.32 h with 610 overseer turns plus five builders (`COST-LEDGER.csv`, session `a4091131`), and
  the same lesson was paid for more than once. The 41-peer sweeps have run *vanguard first* since `0.8.2.31`;
  every M1 re-pin since has fanned out. **Mechanism:** a parallel launch freezes the brief at its least-informed
  version, and the M1 cohort is small enough that fanning out *looks* cheap. **Do:** `ORCHESTRATION.md` *"One peer
  first, then the rest"*: pilot one (go, the one closest to the reference), fold its corrections into the brief, then
  run the other four on it. The per-builder rows in `COST-LEDGER.csv` should fall after the pilot.
  **Enforcement point: none yet, so this is theater until one lands.** The candidate check: in the cost ledger, a re-pin
  session's pilot row must precede every other builder's row.

- CURRENT STATE 2026-08-21 — the `c1b0708` re-pin IS landed; M1 is 5/5 at 0-FAIL
- BRING ONE OR TWO PEERS ALL THE WAY TO THE TARGET BEFORE SWEEPING 45 — IT IS THE ONLY THING THAT ANSWERS "IS THE TEXT IMPLEMENTABLE AS WRITTEN", AND IT PAYS FOR ITSELF IN ONE CORRECTION
- A CATCH-UP'S SESSION STEP BREAKS EVERY HARNESS THAT DIALS THE PEER, NOT ONLY THE ORACLE — SO THE WIRE A HARNESS SPEAKS IS DECLARED PER PEER, NEVER GUESSED, AND A CATCH-UP RE-RUNS THE PLANTS AS WELL AS THE REPORT
- A PORT CARRIES THE REFERENCE'S NON-TEXT ARTIFACTS ACROSS, AND FINDS ~NOTHING ABOUT THE TEXT — THE DISCOVERY CHANNEL IS A BLIND READ USED AS A COVERAGE INSTRUMENT
- IN A CATCH-UP, PORT THE REFERENCE'S MODULE WHOLE, NOT ITS FAILING ROWS ONE BY ONE — ONE `capability` PORT CLOSED 91 OF 194
- FIX THE EMPTY-`included` ENCODER IN THE SAME STEP AS THE SESSION — WITHOUT IT ~70 ROWS READ "NO ANSWER" AND THE SESSION CODE CANNOT BE VERIFIED AGAINST THE ORACLE AT ALL
- A PEER BEHIND THE MANDATORY SESSION CANNOT BE MEASURED BY TODAY'S ORACLE AT ALL — ITS PRE-CONTROL IS "UNMEASURABLE", NEVER A FAIL COUNT, AND THE SESSION LAYER IS STEP ZERO OF ANY CATCH-UP
- A CATCH-UP COSTS WHAT A FRESH BUILD COSTS WHEN IT FOLLOWS A SETTLED TEXT, AND 6-7x WHEN IT BUILDS AHEAD OF ONE — MEASURE IT WITH `make cost`, NEVER FROM MEMORY
- RATIFIED, SECOND OCCURRENCE AND FIRST IN A GATE — A SELECTOR KEYED ON ONE SPELLING OF A CONVENTION ACCUSES THE COMMITS THAT DEVIATE FROM IT, AND THE DEVIANTS ARE THE ONES THAT HAD A REASON TO
- THIRD OCCURRENCE, AND IT IS A MEASUREMENT RATHER THAN A SELECTOR — A COHORT GREP KEYED ON `<peer>/src/` EXAMINES 41 OF 46, AND THE FIVE IT CANNOT SEE ARE THE FIVE WITH AN IDIOMATIC SOURCE ROOT
- A READ-LOOP FIX IS NOT INHERITED BY A PEER THAT REIMPLEMENTS THE READ LOOP — and depending on the crate that holds the fix looks exactly like inheriting it
- A CORRECTIVE PASS SCOPED BY FILE TYPE MISSES WHATEVER TYPE IS NOT ON THE LIST — the `run-origination-core.sh` retirement sweep
- RATIFIED, SECOND OCCURRENCE — PARALLEL BUILDERS SPLIT WHEREVER THE TEXT IS SILENT OR DISAGREES WITH ITSELF, AND ONLY A ROW PER PEER SHOWS WHO
- A SPIKE BUILT TO A DRAFT'S END STATE ENFORCES WHAT THE DRAFT PHASES IN — CARRYING IT TO `dev` UNCHANGED CUTS OFF EVERY SEAT STILL MID-PHASE

- A BUILDER BRIEF'S EXAMPLE IS A CLAIM ABOUT THE TEXT — AND WHEN IT IS WRONG, THE SPLIT IT CAUSES READS EXACTLY LIKE ONE THE TEXT CAUSED
- RATIFIED, SECOND OCCURRENCE — A BRIEF THAT DICTATES A MECHANISM ACROSS TWO CODE SITES SPLITS EACH PEER FROM ITSELF; BRIEF THE INVARIANT THAT TIES THE SITES
- A FUNCTION THE SPEC GIVES AS PSEUDOCODE DRIFTS IN EVERY GENERATED PEER AT ONCE, AND A 0F CENSUS CANNOT SEE IT — the oracle's rows drive the inputs its author pictured, and the handler's re-check masks the rest
- WHERE THE TEXT NAMES THE FUNCTION TO CALL, A PEER CALLING ITS NEAR-TWIN IS CONFORMANT ONLY UNTIL THE TWO DIVERGE — and nothing watches the day they do
- A WHOLE-MODULE PORT DELETED 21 UNIT TESTS AND THE CENSUS STAYED AT 0F — nothing in the pipeline notices a test that stops existing

- **A FUNCTION THE SPEC GIVES AS PSEUDOCODE DRIFTS IN EVERY GENERATED PEER AT ONCE, AND A 0F CENSUS CANNOT SEE IT — the oracle's rows drive the inputs its author pictured, and the handler's re-check masks the rest.** CANDIDATE 2026-10-20 (first occurrence). **What happened:** the K-34 probe split one input,
  `targets: ["/not-a-peer-id/x"]` — `404` at lean and ocaml, `403` at go, haskell, swift and go's reference.
  Reading each peer's `check_resource_scope` against §5.2's pseudocode then found three gaps, on all five, at
  a `905 · 0F` pin: the subject derived a second time inline instead of from `effective_targets` (against the
  section's own *"MUST BOTH DERIVE THEIR SUBJECT FROM THIS ONE FUNCTION"*), no pattern arm at four, no concrete
  validation at two. **Mechanism:** one generation lineage paraphrased the function once (*"concrete-target
  subset only"*, said a comment) and every peer inherited the paraphrase; the oracle's rows drive concrete
  targets under catch-all grants, where the paraphrase and the text agree; and §6.3's handler re-check refused
  what the scope check let through, so nothing reached the wire. **The same build found the F160 class at all
  five (§4.7's identity selected before judged)**, which no site list named — the same shape: a check set built
  from the inputs someone pictured is blind to the paraphrase. **Enforcement point (BUILT 2026-10-24 on all five M1 peers):** a
  pseudocode-transcription unit test per M1 peer, rows taken from the arms of §5.2's `check_resource_scope`,
  `effective_targets` and `signature_verifies` — each arm one input, refused beside admitted. One shared arm
  list (SV1–SV8, ET1–ET7, CRS1–CRS11, read off the pinned `0.8.3.29` pseudocode) so every peer asks the same
  arms; arms already covered exactly map to the existing row by name. Files: go★ `src/peer/pt_test.go`,
  haskell `test/PTSpec.hs`, lean `Selftest.lean` `ptCases`, ocaml `test/m1_pt.ml`, swift
  `PseudocodeTranscriptionTests.swift`; each floor raised; every peer planted red per function. **Its first
  run found what the census could not:** at lean, two of three plants turned **no other row** red — those
  arms were ungated — and the read-through surfaced one cohort-wide departure from the pseudocode that no arm
  in the list named (§5.2 `check_resource_scope` hoists the unmatchable-grant-exclude test before the target
  loop, and four of five refuse an empty `targets`; the reference does neither). **Fixed the same day on all
  five, with arms CRS12/CRS13 planted red**; census unchanged (no oracle row drives either input). The comment
  at four sites cited the spec's *"THIS ARM IS FIRST"* — which means first *inside the per-target exclude loop*
  — as licence to hoist: one misreading, copied down a shared generation lineage. **The arm list itself is a list someone
  authored**, so it inherits this file's own lesson: a transcription test covers the arms you enumerated, and
  the read-through beside it is what finds the rest.

---


- **WHERE THE TEXT NAMES THE FUNCTION TO CALL, A PEER CALLING ITS NEAR-TWIN IS CONFORMANT ONLY UNTIL
  THE TWO DIVERGE — and nothing watches the day they do.** CANDIDATE 2026-12-07, **two shapes seen the
  same day; enforcement landed.** *Shape 1:* core §6.2 (0.8.3.42) authorizes `revoke`/`configure` with
  `check_grant_covers` (§5.2); haskell, ocaml and swift called the path check, which read no `peers`
  until `-G` G1, so a grant scoped to another peer could revoke and configure at three of five with
  every census row green. G1 closed it by accident. *Shape 2 (the A1 round):* where a peer DID have the
  named function, nothing called it but tests, and it had drifted — ocaml's and swift's
  `check_grant_covers` read resources in the local frame and skipped `constraints_declared`; lean's and
  go's call sites accepted a non-token entity as a capability. **Mechanism:** a transcription with no
  live caller is checked by nothing, and a twin with a live caller is checked only on the inputs its
  author pictured. **Enforcement (2026-12-07, peers at `e1aec507`):** all five call the named
  function at both sites, with rows on every separating input any builder found (peers scoped away,
  `system/capability`'s `constraint_keys`, `frame_of` a foreign granter, a non-token entity, a null
  capability where built) and a plant per row. *(This entry said "enforcement owed" and named only
  shape 1.)* After G1 no core input separates the two at these sites; the rows guard the named
  function itself. Promotion waits on a third shape outside `check_grant_covers`.
- **CURRENT STATE 2026-08-21 — the `c1b0708` re-pin IS landed; M1 is 5/5 at 0-FAIL.** Both anchors
  moved (oracle `de8f807 → c1b0708`, spec snapshot `v0.8.0 → v0.8.2`), `--tier M1` initially came
  back **0 of 5**, and all five were then fixed to **`755 · 0F — 312P/337W/0F/106S`**, identical
  across the five. `tools/tier-status.py --gate` exits 0. The failures were never regressions:
  §5.6's MIN_DEFINED mint ceiling (CAP-5/CAP-6) had **never been implemented in any peer** —
  `mintToken` set no `expires_at` at all — and no vector exercised it until this pin. Three defect
  classes came out of it, all now ratcheted above: the §6.3 rejection-status rule, the
  absent-vs-unrepresentable accessor collapse (CAP-6a, a fail-OPEN in three peers), and swift's
  §5.5a frame over-scoping. **The same fix is owed to the other 40 peers** — author it once from the
  spec and propagate; the five M1 diffs are the reference. One known intermittent, recorded not
  hidden: `go`'s `concurrency/t1_2_concurrent_reentry` (§6.11 reentry cross-talk) failed **once** in
  a census run and passed 3/3 isolated plus on the census re-run — unexplained, load-dependent, not
  yet root-caused. Full detail:
  `research/stewardship/SESSION-2026-08-21-release-repin-c1b0708-v0.8.2-and-M1-capability-gap.md`.
  **M1 AND M2 ARE NOW BOTH COMPLETE — 13 of 45 peers publishable (2026-08-22).** `typescript`
  (84F→0F), `csharp` (INVALID→0F), then `rust` `python` `java` `kotlin` `elixir` `common-lisp`
  (3F→0F each). **The fix shape did not change once across thirteen languages** — ~200 lines over
  5–6 files, the same five places (capability mint, codec salvage, wire 400, read loop, policy
  lookup) — and that invariance is itself the evidence the spec reading is right, not just that the
  tests pass. Two peers needed a lesson the first eleven did not: rust and common-lisp reached 0F
  while still scoring CAP-6a **WARN**, because the `>2^64` half arrives only as a major-type-6 tag
  and is therefore rejected at DECODE — it needs the §6.3 answer to be *scored* as a refusal at all.
  **So on any peer, §6.3 is not optional even when the FAIL count is already zero.**
  Remaining owed: 32 peers (M3, the probes, `node-red`/wasm).
  **Re-verified 2026-08-22 (release-readiness pass), and the cohort's remaining work is smaller than
  the 40 suggests.** Gate re-run from the committed artifacts: `make lint` OK (both spec snapshots),
  `tier-status.py --gate` exits 0, and the census is **41/45 comparable with exactly the 4 INVALIDs
  §1a names** — the extra three the gate had been reporting were the stale-overlay bug, now fixed.
  Failure composition measured across all 45 reports: **CAP-5 + CAP-6 (§5.6 ceiling) is the whole
  gap for all 40** unfixed peers; CAP-6a adds to 30 of them; CAP-2/3 to 8; **CAP-7 fails on nobody.**
  Only **two** peers carry a defect outside the CAP family — `cobol` (27, standing) and the asm/ISA
  trio's shared connection-pressure family (1 visible + 2 starved). Everything else in the cohort is
  one feature. `typescript` and `csharp` are the same §6.3 fix (§1c), not two.
  **CLOSED 2026-08-28 — the propagation is done. 39 of 45 measured peers are at `755 · 0F`, up from
  13.** 23 peers fixed in one pass (all of M3 but `cobol`, 11 probes, `sql`), plus three that were
  never broken (below). The fix shape did not vary across **thirty-six** languages. `make lint`'s
  tracked gate reports **39 publishable, 0 stale**; the census is 23/23 comparable at the pinned
  check set.
  **What remains is SIX SEPARATE PROBLEMS, not one — say it that way, because "6 peers still fail"
  invites the reader to assume it is the same debt.** `cobol` 30F (its standing liveness cascade),
  the asm/ISA trio (INVALID, connection-pressure), `wasm-wat` 2F and `turbowarp` 3F (hand-authored /
  exploratory, unstarted), `apl` unmeasurable. None of them is the mint ceiling.
  **THREE OF THE PEERS IN THAT COUNT WERE NEVER BROKEN, AND THE CENSUS SAID THEY WERE.**
  `rust-wasm`, `rust-wasm-wasmtime` and `node-red` are thin seams over `../rust` (a path dep) and the
  `typescript` engine; both parents were fixed 2026-08-22. `out/peer.wasm` was dated 2026-08-17 —
  **seven days older than the source it compiles** — and `run-cohort-census.sh` hardcodes `NOBUILD=1`
  for the wasm peers, while `node-red`'s harness rebuilds `dist/` only when `index.js` is MISSING,
  never when it is merely stale. A forced rebuild took all three to 0F on the first try. **This is
  the standing stale-build-artifact rule firing on a plain SIBLING-CRATE fix rather than on an
  isolated-worktree merge** — the trigger is broader than that entry says, and the check is the same
  one second: `stat -c %Y` the artifact against `git log -1 --format=%cI` the source it derives from.
  **Compounding it, `tools/tier-status.py` was applying `output/scratch/reverify/` UNCONDITIONALLY —
  the identical defect `check-set-gate.py` was fixed for on 2026-08-22, in the file sitting next to
  it, reading the same directory.** Three reports left there on 2026-08-17 at the retired 740-check
  pin therefore outranked the fresh census indefinitely, and those same three peers displayed as
  current-and-0-FAIL on eleven-day-old evidence measured against a different check set. Fixed the
  same way (overlay applies only when NEWER, and says so on stderr when it skips one).
  **This is the "harden one anchor, check its siblings the same day" rule failing on its own terms,
  six days after it was written down.** The sibling was not a subtle one — same directory, same
  overlay, same file naming. **Enforcement, and it is the cheap one this repo already prescribes:
  when `tier-status.py` and `check-set-gate.py --tracked` disagree about which peers are green,
  suspect the INPUT before the peers.** They disagreed here, and the tracked gate was right.

- **A CATCH-UP'S SESSION STEP BREAKS EVERY HARNESS THAT DIALS THE PEER, NOT ONLY THE ORACLE — SO THE WIRE A HARNESS SPEAKS IS DECLARED PER PEER, NEVER GUESSED, AND A CATCH-UP RE-RUNS THE PLANTS AS WELL AS THE REPORT.** CANDIDATE 2026-12-08 (python pilot, step 0); driver fixed 2026-12-09. **This entry used to say** the
  peer-contract driver still spoke `0.8.2.31`, that python's committed 35/35 described the tree before its session
  and could not be re-measured, and that there was no enforcement point. **What happened:** python's session landed and
  the oracle measured it, and `tools/peer-contract/run.sh python` then failed every case at dial: the driver
  (`tools/peer-contract/driver/wire.go`) opened with the `0.8.2.31` raw-frame `hello`/nonce handshake. **Mechanism:**
  `report.py --check` in `make lint` recomputes the verdict from the COMMITTED observations, so it stayed green while
  nothing could reproduce them — a gate over a record, not over the peer. **The fix:** the driver speaks both wires and
  takes `-wire` from the peer: `KPC_WIRE` in `protocol-generator/<peer>/contract/artifacts.env` names what the peer's
  SOURCE speaks (`legacy-0.8.2.31` or `session-0.8.4.11`), which in a catch-up runs ahead of `spec_pin`. No default, no
  try-one-then-the-other: a peer on the wrong wire fails at dial (python dialled legacy: 10/56, every wire case red).
  The session wire's channel is entity-core-go's own `core/session` from a `git archive` at `oracle-pin.env`'s commit
  (stamped into the report's `driver.wire`); the session proofs and `authenticate` are the driver's own codec, because
  go's `core/protocol` drags in a store and SQLite its go.sum at the pin does not close over. Re-measured: python 56/56
  certified on the session (core 1044 · 0F), rust and typescript 56/56 on legacy, case by case equal to their
  committed reports. **The second half:** python's plants then ran 30/35 — five anchors were in `capability.py` and
  `peer.py`, which the catch-up ported whole, so `plant.py` reported them NOT APPLIED (it refuses a vacuous plant —
  that refusal is what made this visible). Re-anchored to the same defect at the new site, 35/35. **Enforcement point:**
  `run.sh` refuses an absent or unknown `KPC_WIRE`, and a peer pinned at `0.8.4` or later declaring legacy. Still owed:
  a contract report whose peer source moved after it is flagged stale, as `s3-gate` flags an S3 smoke. ⚠ A rust or
  typescript report re-taken today reads `not-certified` on core alone — their committed `CONFORMANCE-REPORT.json` is
  behind the pinned check set — so their certification stands on the committed record until they catch up.

- **A PORT CARRIES THE REFERENCE'S NON-TEXT ARTIFACTS ACROSS, AND FINDS ~NOTHING ABOUT THE TEXT — THE DISCOVERY CHANNEL IS A BLIND READ USED AS A COVERAGE INSTRUMENT.** CANDIDATE 2026-12-08 (python and c pilots + blind reader). **What happened:** both ports reached
  1044 · 0F and reported no text-vs-reference disagreement. A blind reader given only the two snapshots wrote 167
  items and 22 gaps; mapped against the six peers and the reported checks it found 7 spec findings, 8 MUSTs no peer
  implements, and 18 behaviours python's port skipped that no check sees. Both ports had also COPIED two things the
  text does not contain: the validity floor `max(F, R)` with R fixed at 2026-10-08, and the code `forbidden_pattern`.
  **Mechanism:** a port answers "does it pass the checks the reference passes", so it inherits whatever the reference
  added beyond the text and cannot see what both omit; a blind read answers "what does the text oblige", and only
  becomes useful when crossed against peers and checks. **Enforcement point:** a catch-up batch is paired with a blind
  checklist of its delta, and a ported peer's `spec_pin` does not move until the checklist's list (c) for it is closed
  or accepted by name (pilot log, the convergence section).

- **IN A CATCH-UP, PORT THE REFERENCE'S MODULE WHOLE, NOT ITS FAILING ROWS ONE BY ONE — ONE `capability` PORT CLOSED 91 OF 194.** CANDIDATE 2026-12-08 (python pilot, step 1). **What happened:** python went 194F → 0F at go
  `227ca862` in five milestones; the decisive one was porting `capability.py` whole from go's `capability.go` and
  `peer_scope.go` (159 → 68 with the session remainder), because the `0.8.2.31` `verify_request` differed from `0.8.4.11` in ~15
  places that no row-by-row reading would have enumerated. Whole cost of steps 0+1: ~0.18M output to python plus
  ~0.08M around it — near a fresh build's median, not M1's 6-7x. **Mechanism:** a follow-mode catch-up is translation;
  a row names a symptom, a module names the unit that changed. **Enforcement point:** the recipe is a module list keyed
  by the reference's function names (pilot log, `docs/status/PILOT-2026-12-08-…`), and a brief says *port the module*.

- **FIX THE EMPTY-`included` ENCODER IN THE SAME STEP AS THE SESSION — WITHOUT IT ~70 ROWS READ "NO ANSWER" AND THE SESSION CODE CANNOT BE VERIFIED AGAINST THE ORACLE AT ALL.** CANDIDATE 2026-12-08 (python pilot). **What happened:** python's first session-mode census
  was 1044 · 387P/337W/194F/126S, and 72 of the 194 were one row: *"decode envelope … `included` is present
  with no entries"* — the `0.8.2.31` encoder writes `included: {}`, and the 0.8.4.11 oracle cannot read an answer
  that carries it, so every refusal the session code produced was unreadable. With the empty map omitted
  (local experiment, reverted) the session's whole authenticate-refusal family passed. **Mechanism:** the
  catch-up's step 0 is verified ONLY by the oracle reading its answers, and the envelope encoder sits under
  every answer. **Enforcement point:** the recipe's step 0 names both; a step-0 census whose failures cite
  `included` is not a measurement of the session.

- **A PEER BEHIND THE MANDATORY SESSION CANNOT BE MEASURED BY TODAY'S ORACLE AT ALL — ITS PRE-CONTROL IS "UNMEASURABLE", NEVER A FAIL COUNT, AND THE SESSION LAYER IS STEP ZERO OF ANY CATCH-UP.** CANDIDATE 2026-12-08 (first occurrence). **What happened:** the catch-up pilots'
  pre-build control (`tools/run-cohort-census.sh python c` at go `227ca862`) wrote NO report for either:
  `refpeer: ERROR … entity-peer has no plaintext mode (session only)`, rc 3, the census flagging the
  on-disk JSON as stale. **Mechanism:** go's reference peer and the oracle now speak only the §4.0 session
  (`-channel ecs|tls13|plain`; even `plain` is the session's framing and `hello`/`authenticate` handshake, not
  the raw frame stream), and every `0.8.2.31` peer speaks raw frames. So a `0.8.2.31` row's `778 · 0F` is reproducible
  only against a retired oracle, and **there is no failing-row list to drive a catch-up until the peer can
  open a session.** The text and the M1 code agree on what step zero is: an `ecs` channel (§4.0a, the floor:
  X25519 + ML-KEM-768, ChaCha20-Poly1305) plus §4.1/§4.6's `hello` · `session-proof` · `authenticate`.
  **What makes step zero cheaper than it looks:** the codec C-ABI ships the channel
  (`ffi-generator/c-abi/entity-core-codec-ffi-c/src/session.c`, `entitycore_session_draft.h`; haskell compiles
  it in place, ocaml/lean/swift bind it), libsodium ≥ 1.0.22 carries ML-KEM, and python's pinned
  `cryptography` 48.0.0 (OpenSSL 4.0.0 in-wheel) exposes `MLKEM768PrivateKey`, X25519 and ChaCha20Poly1305 —
  probed in `python-toolchain`, so a native python session needs no new dependency. **Enforcement point:** the
  census's own rc-3 stale-JSON refusal (it already refuses to score a run that wrote nothing); a pilot's
  pre-control is recorded as *unmeasurable at `<pin>`, reason*, and its first measured row is the one after
  the session layer lands. **And a scratch census still stamps the roster:** `run-cohort-census.sh` rewrote
  `tools/peer-tiers.tsv`'s measured-pin column for python (`78db4a9 → 227ca862`) on a scratch run while its tracked
  report was the old one; the stamp was reverted. Review `git diff tools/peer-tiers.tsv` after every pilot census.

- **A CATCH-UP COSTS WHAT A FRESH BUILD COSTS WHEN IT FOLLOWS A SETTLED TEXT, AND 6-7x WHEN IT BUILDS AHEAD OF ONE — MEASURE IT WITH `make cost`, NEVER FROM MEMORY.** 2026-12-05, measured from every
  Claude Code transcript this repo has (2026-07-11 on; the internal cost ledger `make cost` writes), output tokens
  per peer: **from-scratch second-wave builds ~0.3M** (median; assembly and wasm 1.2-1.7M), **the
  September `0.8.2.25 → 0.8.2.31` recipe sweep ~0.22M**, **M1's `0.8.2.31 → 0.8.4` ~1.7-2.2M** — ⚠ *corrected
  2026-12-06: that figure spreads the window's cohort-wide 5.92M evenly over five peers. Attributed
  directly, M1 cost go 1.60M · swift 1.12M · haskell 0.80M · ocaml 0.77M · lean 0.53M (window
  09-22 → 12-03), so ~1.2M of each "per-peer" figure is shared overhead, not peer work.*
  **What the patch WAS (git, `archive/dev-0.8.4`, base `548f703b` → tip, source only, tests apart):**
  each peer grew 2.3-2.5x (haskell 4.9k → 11.3k lines); **69-85% of the `0.8.2.31` lines survived**; net
  new code 6.5-9.8k lines = **65-72% of the final peer**; gross written 10-14k, of which **3.4-4.3k
  (~30%) was written and deleted again inside the window** — the leading tax; and the change sat in
  three hotspot files per peer (peer/handlers, capability, transport, each 3-5x) with ≤20% of their
  old lines deleted: **additive, not a rewrite.** Go and swift also wrote ~20k lines of per-revision
  tests each. So in lines, a follow-mode patch writes ~2/3 of what a rebuild writes; the ceiling on
  patching's saving is ~1/3, because most of a 0.8.4 peer is new code either way. The spec doubled in
  that time (core text 49k → 109k words, 682 → 1028 checks; hard MUSTs 365 → 838, words per MUST flat
  at ~158, so it is 2.2x the obligations, not wordier rules; ~50-55% of the growth is clarification of
  behaviour 0.8.0 already had, ~20% new mechanism — mostly the mandatory session — ~15% the §9
  conformance rows, ~10% inline provenance; of 64 folded proposals ~56 name an implementer seat,
  **keystone 26**), which explains ~2x. ⚠ *Corrected the same day: "keystone named on 26" says who
  FOUND the holes, not that each fix belonged in core. A line-by-line audit (`docs/status/REVIEW-2026-12-06-a`)
  puts protocol proper at 58.6% of the text; the rest is restatement, rationale, internal-implementation
  rulings (7.3%, some self-declared "not observable on the wire"), conformance apparatus and provenance (948
  version stamps; arch's own B-60 to remove them is open). A clean rewrite is ~52% of today, ~40% with the
  SMELL designs simplified. **Before costing a catch-up, ask what share of the target text is protocol.**
  And "1028" is not the core's size: go's 1028 is 564P/336W/128S, the skips and 332 warns being extension
  scope; core is ~564 hard checks (July: 292).* The rest: M1 built
  ~17 revisions ahead of any reference and ~27% of what it wrote was later deleted, and **every
  revision carries a floor of ~0.25M per peer** whatever it adds (a 1-check revision cost more than a
  64-check one). **And since August half or more of all output (50-63% a month) is cohort-wide work —
  packets, trackers, re-pins, docs, gates — not any peer.** So the impression that a ground-up
  build was cheaper than a catch-up was real, and the variable is *following vs leading*,
  not *patching vs rebuilding*: a sweep that follows a settled text with a working reference is
  translation, which is what was cheap. Whether REGENERATING a lagging peer against an M1 reference
  beats PATCHING it is still unmeasured — run one of each and compare their ledger rows before
  choosing for 41. Mechanism of the ledger: `tools/cost/harvest.py` (attribution, pins by segment,
  merge; its `--self-test` is in `make lint`). **Enforcement point: `make cost` at every handoff, and a
  sweep's closing claim cites its ledger rows** — the claim is not yet gated; the self-test is.

- **BRING ONE OR TWO PEERS ALL THE WAY TO THE TARGET BEFORE SWEEPING 45 — IT IS THE ONLY THING THAT
  ANSWERS "IS THE TEXT IMPLEMENTABLE AS WRITTEN", AND IT PAYS FOR ITSELF IN ONE CORRECTION.**
  RATIFIED 2026-09-14 (`go` and `python` taken to `0.8.2.23`: the §3.3 ladder,
  `check_path_permission`, the listing filter — ~90 lines each, the shape identical across a static
  and a dynamic substrate). Three things came out of it that no amount of reading produced:
  - **A frame error of ours.** The first `go` cut threaded the per-link GRANTER frame into
    `check_path_permission` by analogy with §5.5a. §6.3's own block settles it —
    `matches_scope(canonical_path, grant.resources, "path-scope", local_peer_id)`, and **there is no
    granter parameter to pass**. §5.5a governs chain ATTENUATION, where the subject is a pattern
    compared against a parent's pattern; that call site compares a CONCRETE LOCAL PATH. **The
    sibling `python` peer had it right and said so at the definition** (*"do not add a granter frame
    to it"*) — the standing *"when a scope question has 45 answers in the tree, ask them"* rule,
    reached from the side where the tree was right and we were not. Record that with the same weight
    as a catch.
  - **A genuine spec ambiguity, and the vanguard is what made it concrete rather than theoretical.**
    §3.3 says an empty effective list IS the absent case; §6.3's grammar makes the listing route a
    trailing-slash TARGET; and every peer answers an absent `resource` with a root listing while
    nothing in the check set objects. **Both vanguards keep the shipped behaviour and say so at the
    branch rather than resolving it unilaterally** — it is one sentence to ask now and a cohort-wide
    change after 43 peers are swept. **A sweep is the most expensive possible place to discover an
    ambiguity; a vanguard is the cheapest.**
  - **The measurement that turns a coverage complaint into a fact: `0 of 778` severities moved on
    EACH.** Two peers went from violating three landed MUSTs to conformant and the pinned check set
    could not tell. That is the same shape as `F62` and the H1 census, and it is a sharper argument
    for vectors than any count of uncovered cells.
  **Enforcement: for any cohort-wide rule not yet gated by the oracle, land it on two peers in
  DIFFERENT substrates and re-census both check-by-check before authoring the sweep.** Two is the
  number: one proves it compiles, two proves the shape transfers.
  *(Sub-lesson, and it is the examined-zero-things class in a new shape: **a count that disagrees
  with the detail printed beside it is worse than no count.** `arc-probe`'s family-A tally tested
  `Conforms == "yes"` while one row answers `"yes — total canonicalization…"`, so a fully conformant
  peer scored **4 of 5** next to a row printing five yeses. Prefix, not equality — and the tell is
  that the summary and the detail disagree, which is visible only because the detail was printed.)*

- **RATIFIED, SECOND OCCURRENCE AND FIRST IN A GATE — A SELECTOR KEYED ON ONE SPELLING OF A
  CONVENTION ACCUSES THE COMMITS THAT DEVIATE FROM IT, AND THE DEVIANTS ARE THE ONES THAT HAD A
  REASON TO.** The first was `run-s4.sh`'s argv sweep, where a `^"$ORACLE"` pattern skipped the five
  (six) harnesses that hold the exit code. 2026-09-16 it reached `tools/spec-pin-gate.py`, whose
  `--since` reconciliation selects sweep commits by SUBJECT with `^(sweep tranche|vanguard)`.
  **The TAIL of a sweep is not a numbered tranche**: closing the last two peers produced
  `sweep fortran to 0.8.2.25, …`, which matched nothing, so the gate reported both peers as
  *pin-advanced-but-never-touched* — **it accused the two commits that closed the hole it exists to
  catch.** Broadened to `^(sweep |vanguard)`.
  **Enforcement is the standing detector rule and it is what makes the broadening safe: DIFF THE HIT
  LIST, never the count.** Over the range the gate is run on: 17 matches before, 18 after, and the
  single addition is the `fortran` sweep — no other subject in the range begins with `sweep`. A
  loosening that swept in a whole unrelated class would also have produced a plausible number.
  *(And the meta-lesson is about where to look for this: the defect lived in the ONE arm of the gate
  that had never been run end-to-end against a real sweep. `--self-test` was green throughout,
  because a self-test builds its own commits and therefore its own subjects.)*
  **THIRD OCCURRENCE 2026-09-17, IN THE SAME GATE, UNDER THIS ENTRY'S OWN COMMENT — AND THE PATTERN
  WAS ANCHORED WHERE THE WORD IS NOT.** `^(sweep |vanguard)` cannot see **"second vanguard: python
  takes the same shape…"**, so closing the `0.8.2.31` sweep reported `python` as
  pin-advanced-but-never-touched and the claim had to be waved through with `--ack-unchanged` — the
  silent default that flag exists to prevent. **`vanguard` is a WORD in the subject, not a prefix of
  it**, and the fix is `^sweep |\bvanguard\b`: anchor on the TOKEN, not on the position, because the
  position is a property of one author's word order on one day. Hit lists diffed over both ranges
  rather than the counts trusted (22 → 23 and 41 → 42, the single addition being that one commit in
  each). **The generalizable half: after broadening a selector once, the next deviation will be a
  different AXIS of the same convention** — the second occurrence was a missing *word* (`tranche`),
  the third a missing *position*. A pattern that must be loosened twice is measuring the convention's
  spelling rather than its meaning.

- **THIRD OCCURRENCE OF THE SPELLING CLASS IN A NEW PLACE, 2026-09-27 — A COHORT GREP KEYED ON
  `<peer>/src/` EXAMINES 41 OF 46, AND THE FIVE IT CANNOT SEE ARE THE FIVE WITH AN IDIOMATIC SOURCE
  ROOT.** The three occurrences above are all *selectors* (a gate choosing commits, a harness
  choosing argv); this one is a **measurement**, which is worse, because a selector that misses
  prints a wrong verdict while a measurement that misses prints a **plausible number**. Measuring the
  two name-is-the-property `0.8.2.31` items (`deadline_ms`, `resolve_peer_scope`), the first cut walked
  `protocol-generator/*/src/` and reported `0 of 46`. The true population was **41**: `swift` keeps
  source in `Sources/`, `elixir` / `ruby` / `dart` in `lib/`, `prolog` in `prolog/` + `c/`. **The
  answer did not change — both items really are 0 — which is exactly why this is worth an entry: a
  sweep can be wrong about its population and right about its result, and nothing in the output
  distinguishes that from having asked all 46.**
  ⚠ **FOURTH OCCURRENCE, 2026-12-06, and the first in a DURABLE tool — so "the greps are one-off"
  below no longer holds.** `tools/cost/harvest.py` classed a write as peer work only under
  `src|lib|app|…`, so swift's whole 0.8.4 catch-up read **0.04M of source writes; it was 0.76M** —
  a plausible number again. Fixed and gated in its `--self-test` (four idiomatic roots asserted,
  planted against the old pattern). **Still owed:** one shared definition of a peer's code roots,
  derived from the tree, that every cohort tool reads — four hand-written lists is how this recurs.
  **Enforcement, and it is a habit rather than a gate because the greps are one-off: a cohort grep
  publishes its EXCLUSION SET and carries a POSITIVE CONTROL, or its zero is unpublishable.** The
  re-run walked each peer's whole tree minus `status/`, `arch/`, `reference/` and `*.md` (prose that
  names these very fields, i.e. the false-positive direction), and swept `capability_denied` as the
  control: **44 of 46**, the two misses being `rust-wasm` and `rust-wasm-wasmtime`, thin seams that
  delegate to `../rust` and legitimately hold no authority strings. That is what makes the zero a
  measurement instead of a shrug — *examined 44 trees that have source, found none* is a different
  claim from *found none*.
  ⚠ **And name the limit the control cannot reach:** a peer may implement `resolve_peer_scope`'s
  canonicalization inline without ever writing the name, so that row is reported as *0 of 46 NAME it,
  behaviour not driven* — never as *0 of 46 implement it*. `deadline_ms` is the opposite case and the
  reason both were measured this way: it is a **wire field**, so the name IS the property.

- **A READ-LOOP FIX IS NOT INHERITED BY A PEER THAT REIMPLEMENTS THE READ LOOP — and depending on
  the crate that holds the fix looks exactly like inheriting it.** RATIFIED 2026-09-14 (the §6.3
  silent-refusal sweep reaching `rust-wasm`, `rust-wasm-wasmtime` and `node-red`), and it is the
  standing *"an inheriting peer takes its parent's fix by rebuilding"* rule with its limit found.
  Rebuilding genuinely propagates a fix in the parent's **codec, model or capability** modules — that
  is how all three took the §5.4 sentinel, verified on the wire rather than assumed. It does **not**
  propagate a fix in the parent's `read_loop`, because a thin transport seam's whole reason to exist
  is that it *owns* the read loop. The August §6.3 sweep landed `reject_non_canonical` in
  `peer/transport.rs`; these three kept `Err(_) => continue` and answered a refused frame with
  silence for four months, and `ingest_rejects_unrepresentable_expiry` was WARN on all three saying
  so. **Enforcement: when a fix lands in a parent, classify it by MODULE — a change below the seam
  propagates by rebuild, a change AT the seam must be made in each seam — and the cheap tell is that
  the inheriting peer's own source contains a function with the same job as the one you just fixed.**

- **A CORRECTIVE PASS SCOPED BY FILE TYPE MISSES WHATEVER TYPE IS NOT ON THE LIST — the
  `run-origination-core.sh` retirement sweep.** (Moved out of `AGENTS.md` 2026-10-06 for the 30 KiB
  budget; text as it stood.) The corrective pass is DONE (2026-09-27): 23 `README.md`, 3 `LOAD.md`,
  3 `run-s4.sh` comments, 5 `Makefile` dist lists, 3 `profile.toml` fields, `rust/Cargo.toml`'s
  include list and `cpp/CMakeLists.txt` — 36 mentions. **The first sweep claimed DONE at 26 and had
  grepped `.md`/`.sh`/`.yml` only**, so it missed every BUILD file — including five `make dist`
  targets that `cp` a deleted file (three hid it behind `|| true`). **A corrective pass is scoped by
  file type and the type list is the thing that goes stale**; grep the tree with no type filter, then
  subtract what is deliberate. The per-peer `status/` reports and the matrix's dated rows still name
  the script and are correct as written.

- **RATIFIED, SECOND OCCURRENCE — PARALLEL BUILDERS SPLIT WHEREVER THE TEXT IS SILENT OR DISAGREES WITH ITSELF, AND
  ONLY A ROW PER PEER SHOWS WHO.** *This entry used to read "a brief that says 'follow the text' gives no instruction
  when the text disagrees with itself", a candidate with no enforcement point.*
  **First (2026-10-11, revision 12):** §6.3 and §5.5a disagreed; go, haskell and ocaml followed one, swift the other.
  **Second, in a wider shape (2026-10-13, 0.8.3.26):** five builders of revision 15 and then the session split on
  six points — four where the text is SILENT (a dead entry's lifetime at the handshake, 3–2; how many session proofs;
  closing a connection entity; the R3 ordering) and two where it DISAGREES (§4.2a vs §6.5's tree on a missing
  `author`; §4.7's "501 in any state" vs §4.2's "no frame"). Every report stated its own choice accurately, and each
  choice was defensible; the cohort was still split. When rows were written for one reading, the proof count went
  red on go, haskell and swift, and the missing author on all five. **Mechanism:** each builder resolves a silent point locally and
  correctly-looking; nothing compares five local resolutions. **Do:** the three steps in
  `protocol-generator/shared/lifecycle/ORCHESTRATION.md` *"When several builders take the same rule in parallel"* —
  ask for the list by name, diff it, then an alignment brief where every peer writes a row for the chosen reading
  (`output/scratch/session-align-brief.md` was the first). **Enforcement point:** the alignment rows themselves, one
  per peer per reading (e.g. go `TestRfExactlyOneSessionProof`, haskell `Rev15Spec`/`SessionPeerSpec` A1–A3, swift
  `SessionAlignTests`), which hold each peer to the reading; the lifecycle paragraph is the process check, read by
  every overseer. There is no gate that detects a NEW split — that remains the report diff.

- **PARALLEL PER-PEER BUILDERS SHARE `/tmp`, AND A FIXED SCRATCH NAME IS A CROSS-PEER WRITE (2026-10-15).** Five
  builders ran the M1 re-pin at once, one worktree each. The haskell and ocaml builders both saved plant backups
  as `/tmp/cap.bak` and `/tmp/peer.bak`; haskell's restore wrote OCaml source into two `.hs` files. It was caught
  because the haskell suite went red, repaired from git, and ocaml's merged commit was re-verified by rebuilding
  and re-running its suite on `dev` (71/71, 1676/1676). **Mechanism:** a worktree isolates the tree, not the
  host; every absolute scratch path is shared. **Enforcement point, until it is a tool:** a parallel builder's
  prompt names its scratch directory **inside its own worktree** (`output/scratch/`), and after a parallel sweep
  every merged peer's suite is re-run on the merged tree before the census, whatever its builder reported.
- **A fresh per-peer worktree is missing gitignored build inputs (2026-10-15; widened 2026-10-16).** ocaml's
  `run-s2.sh` needs the codec build at `ffi-generator/c-abi/entity-core-codec-ffi-c/build/`, swift's needs
  `.build/` (its dependency checkouts), lean's needs `.lake/` and the rust codec's
  `ffi-generator/c-abi/entity-core-codec-ffi-rust/target/release/`, and every census needs `output/s4-oracles/`.
  All are gitignored, so a `git worktree add` has none, and the first run fails for a reason that is not the
  change. Copy them in from the main checkout before the first build. **`output/s4-oracles/` must be the PINNED
  oracle, never a candidate copied over it:** `run-cohort-census.sh` compares its `PROVENANCE.txt` with
  `tools/oracle-pin.env` and refuses to run (*"the installed oracle is not the pinned oracle"*) — that refusal
  caught it on 2026-10-16, when four worktrees were seeded with the candidate in both places. A candidate goes
  to `output/s4-oracles-cand/` and is selected with `ORACLE=`; the refusal is the enforcement point.

- **A SPIKE BUILT TO A DRAFT'S END STATE ENFORCES WHAT THE DRAFT PHASES IN — CARRYING IT TO `dev` UNCHANGED CUTS OFF EVERY SEAT STILL MID-PHASE (2026-10-15, candidate).** `spike/plain` was built to the channel
  and carried-request drafts as if folded: the caller discards an unsigned response and the
  responder refuses a proof without K-1/K-2 **on every binding**. Channel DRAFT 4 §3/§10 (F113)
  phases that in — *emit first, enforce second*: enforced from the first build over `plain`, only
  from the fold over `ecs`/`tls13`, so rust and py stay audible over `ecs` while they build. Every
  measurement against go stayed green, because go already signs and already sends both fields, so
  **no row we run can see the difference; only a seat that has not built yet can.** The mechanism:
  a spike answers *"is the end state implementable"*, and its strictness is invisible to an
  oracle that is itself at the end state. **Enforcement point (landed 2026-10-16, K-29-1; this entry
  said "owed" until then):** one named fold trigger per M1 peer, OFF on `dev`, and a row per peer that a
  BARE `ecs` response (neither a signature over its root nor `request`) and an `ecs` proof without
  `channel`/`declarations` are accepted with it OFF and refused with it ON, and that `plain` refuses both —
  go `TestFoldTriggerResponse`/`TestFoldTriggerProof`, haskell `PlainSpec` T1–T5, and lean/ocaml/swift's own
  trigger rows. Plants on go and haskell: FT1 (enforce unconditionally, the spike's behaviour) reddens the OFF
  arm, FT2 (ignore the trigger) the ON arm, FT3 (treat `plain` as secure) the `plain` arm. **At the fold (2026-10-16,
  `0.8.3.27`) the switch and those rows were DELETED on all five, with FT1–FT3**: the rule is unconditional now and
  its rows assert it on every binding (go's fold tests, haskell T1/T3/T5, lean FOLD-1/2, ocaml P-SW, swift S1/S2). The
  pattern stands for the next phased rule; the enforcement above is history.

- **A SPAWNED BUILDER'S WORKTREE CAN START FROM A STALE BASE — check that it holds the tip before it builds
  (2026-10-16).** Eleven builder worktrees were spawned for the fold and its reconciliation; **every one started
  behind `dev`** — at `master`, or at a commit 272 behind — and so without the `v0.8.3.28` snapshot vendored minutes
  earlier. Each was caught only because its brief said *"first check your HEAD contains `<sha>`; if not,
  `git merge --ff-only dev`"*. A builder that skipped it would have implemented the fold against `.26`'s text and
  reported green. **Rule: every builder brief names the commit its base must contain, and the builder proves it before
  its first edit.** Enforcement point: the brief (prose, not yet a check); a candidate check is a pre-merge
  `git merge-base --is-ancestor <brief-sha> <branch>` in whatever merges builder branches.

- **A BUILDER'S AMBIGUITY LOG CAN SHELVE A RULED ITEM, AND A BUILDER'S GREEN ON THE ORACLE'S ROWS SAYS NOTHING
  ABOUT AN INPUT THOSE ROWS DO NOT DRIVE (2026-10-18, K-31-1).** Five builders built amendment DRAFT 2, and all five
  reported every one of go's eleven `session_amend_*` rows PASS. Two were still wrong on F128's order: an expired
  capability at a path with no handler answered `403 capability_expired`, where the ruling's order puts `404` first.
  lean's builder logged it as an open ambiguity (A-LEAN-K31-2, *"please decide it there"*) although the ruling it
  was building states the order verbatim. go★'s builder never noticed. go's `f128` row has no expired-cap arm, so
  the oracle could not see it; only `tools/amend-probe/`'s `f128_expired_cap_no_handler` row, run on the merged
  tree, caught both. **Mechanism:** a builder measures against the instrument in its brief, and "the text does not
  say" is cheaper to write than a re-read of the ruling. **Enforcement point (prose, until it is a check):** the
  overseer reads every new `SPEC-AMBIGUITY-LOG.md` entry against the ruling text before merging, and when a pass
  condition names an instrument (here the probe), that instrument runs on the merged tree before the packet,
  whatever each builder's own measurement said.

- **A BUILDER BRIEF'S EXAMPLE IS A CLAIM ABOUT THE TEXT — AND WHEN IT IS WRONG, THE SPLIT IT CAUSES READS EXACTLY LIKE ONE THE TEXT CAUSED.** (2026-10-18, K-32-1.) The DRAFT 3 brief listed `a//b` as an exclude that
  canonicalizes to `NEVER_MATCH`. It does not: §5.4's `canonicalize` yields the sentinel only for a leading `./`, `../`
  or `*/`. Four builders caught it from the text and built D-14 as written. One (lean) applied the path rules
  generally and refused it. The probe then showed `a//b` splitting the cohort 4–2 with the reference on lean's side,
  which is indistinguishable from a split the text caused. **Mechanism:** an example in a brief is a fact about the
  text that nobody derived; five parallel readers each either trust it or override it, and the brief is the one input
  they all share. **What saved it:** every builder reported the disagreement, and the probe row drove the input at all
  six seats. **Enforcement point:** every example input in a builder brief cites the spec sentence that makes it the
  example (or says "not ruled — record what you do"), and each such input gets a probe row, so a wrong example shows
  up as a split rather than as a silent cohort choice. F157 is the routed half.

- **RATIFIED, SECOND OCCURRENCE — A BRIEF THAT DICTATES A MECHANISM ACROSS TWO CODE SITES SPLITS EACH PEER FROM ITSELF
  WHEREVER THE MECHANISM AND THAT PEER'S OTHER SITE DISAGREE; BRIEF THE INVARIANT THAT TIES THE SITES.** (2026-12-07,
  `-F` Am. 1, F3 widened.) The brief fixed F3's walk as *"`minted_under` (or legacy `parent` on a stored grant)"*.
  F3 and the dispatch/policy readers are two sites that must agree — a root the readers walk to is one a withdrawal
  must name, and a root they do not walk to is one a `revoke` cannot end there — and the five peers' readers already
  differed on legacy `parent`. So the brief produced three within-peer mismatches: haskell's reader followed `parent`
  on policy entries and its F3 did not (an admitted entry unnameable); lean's and swift's F3 followed `parent` on
  grants and their readers did not (a named root whose revoke ends nothing). Go's builder departed from the brief and
  was the only one consistent. No row sees it (no current path writes `parent`); only a lead-side grep of each
  peer's two sites found it, before measuring. **The first occurrence** (above, 2026-10-18) was an example; this one
  is a mechanism. **Mechanism:** the brief is the one input every builder shares, and a mechanism stated in it
  overrides the builder's view of its own code. **Enforcement point:** a brief that dictates an implementation
  touching more than one site states the invariant binding the sites (here: *the naming follows exactly the hop its
  own readers follow*) and leaves the mechanism to it; the lead greps each peer's sites against the invariant before
  the census. Promotion owed: an in-process test per peer that an entry its reader admits is one F3 names.
- **AN ISOLATED AGENT WORKTREE STARTS AT THE RELEASE CUT, NOT AT `dev` (2026-11-12).** Five M1 build agents, each
  given `isolation: worktree`, all found their branch at `548f703b` (`release: cut 0.8.3`), 470 commits behind
  `dev`, with no `v0.8.3.32` snapshot. All five noticed because the brief named a snapshot path, and fast-forwarded
  to `dev`'s tip before editing. A brief that names no path would have had an agent build against the 0.8.3 tree
  and report green. **Every agent brief that uses a worktree says: verify `git merge-base HEAD dev` is `dev`'s tip,
  else fast-forward before the first edit.** Then check each returned commit's parent before merging (`git
  rev-parse <c>~1`). **Enforcement point:** the parent check at merge time; none at the worktree's creation.

- **A COHORT BUILT FROM ONE TEXT SPLITS WHERE THE TEXT IS SILENT, AND THE SPLIT IS THE REVIEW'S EVIDENCE (2026-11-12).**
  The core draft `POST-0.8.3.33-A` was built on all five M1 peers from one brief carrying our own readings. They
  still landed on two answers for each of three inputs: the code for a walked link that does not resolve, whether
  clauses 1–2 run on walked links, and whether rule 3's readers follow the walk. All three are unobservable at a
  core-only peer, so the census was `0F` throughout. The third became F223, a revocation gap. **Build the cohort
  before finalizing a draft review, ask each porter to list what it had to choose, and tabulate the choices across
  peers.** A split means the draft is silent. Do not harmonize before the ruling: building our guess five times
  only hides the evidence. **Enforcement point:** the brief's "list every choice the draft did not settle" line,
  and the packet's per-peer split table (`ROUTING-2026-11-12-a` §4).

- **A WHOLE-MODULE PORT DELETED 21 UNIT TESTS AND THE CENSUS STAYED AT 0F — nothing in the pipeline notices a test that stops existing** (2026-12-09, rust, catch-up batch 2; candidate, first occurrence). Recipe note 11 (*port whole modules,
  not rows*) took rust's `capability.rs` from 129F to 0F in one commit, and the same commit deleted 21 unit tests in
  `capability/tests.rs`, `core.rs` and `type_defs.rs` (multisig k-of-n, the PD-2 outbound gate, scope-kind subset, F40,
  §5.4 matching, the tree ladder). The builder's message said *"cargo test 90 passed"* against 101 the commit before,
  and nothing flagged the drop. 18 of the 21 still held at 0.8.4.11 and were restored, each shown red under a one-line
  plant (`2344d5c3`). **Mechanism:** the oracle measures the wire, so a rule it covers stays green while the peer's own
  units for it vanish; a unit count is printed and never compared. **Recipe rule:** a whole-module port re-expresses the
  module's tests against the new API, and drops one only with the section that retired its rule. **Enforcement point:
  none yet.** Proposed: a check that diffs the set of test names across a commit range for a peer and fails on any
  removal the commit message does not name. That needs a per-language test-name extractor, so it is owed, not built.
