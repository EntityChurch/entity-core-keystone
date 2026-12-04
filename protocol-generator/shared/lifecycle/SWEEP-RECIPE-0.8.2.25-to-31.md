# Sweep recipe — `0.8.2.25` → `0.8.2.31`

**What this is.** A per-rule recipe for applying the `0.8.2.25 → 0.8.2.31` sweep to a peer
that never got it. Derived from the vendored spec text
(`protocol-generator/shared/spec-data/v0.8.3/ENTITY-CORE-PROTOCOL.md`, which is `.31` plus
`.32`'s restatement-home annotations and nothing behavioural) and cross-checked against the
source diffs of the peers that did get it.

> ⚠ **This file is NOT in `spec-data/v0.8.3/`, and that is deliberate.** `AGENTS.md` declares
> `protocol-generator/shared/spec-data/<version>/` a boundary: a verbatim SHA-256-pinned
> snapshot, architecture's to author, immutable once stamped, and explicitly not a place to
> *"extract facts"* into. A derived recipe there would also make the directory
> non-re-derivable for a reviewer re-vendoring it. It lives in `lifecycle/` with the other
> per-phase operational guidance instead.

## ⛔ FIELD CORRECTIONS — read these BEFORE the rule you are implementing

Sixteen peers have now been swept against this recipe (`tcl`, `io`, `sql`, `fortran`, `oz`,
2026-09-27; `forth`, `datalog`, `unison`, `apl`, `pd`, `wasm-wat`, `smalltalk`, `turbowarp`,
2026-09-28, from reading only; `asm-x86_64`, `asm-arm64`, `riscv64`, 2026-10-25). The 2026-09-28
eight were first EXECUTED on 2026-10-25, with plants. Together they returned **forty-five** defects
**in the recipe**, most of them in the EVIDENCE tests rather than the rules. *(This read "thirteen
peers … thirty-six" until 2026-10-25; C37–C45 are what executing the read-only sweeps found.)*
Nine were reached independently by two or more workers, which is why they are weighted highest
(C2, C3, C5, **C18, C19, C22, C29, C37, C43**). **C37 is the heaviest: seven of seven.** **A rule
whose evidence test is inert is worse than a rule with no test**, because it certifies the absence of
the thing it was written to find. Applied here rather than left in nine separate reports.

| # | rule | the correction | found by |
|---|---|---|---|
| **C1** | **R3** | ⛔ **The named evidence test is INERT.** `f("system/protocol/connect") == "system/protocol/connect"` returns at the `beginsWith("/")` guard one line earlier and never reaches the conditional strip — proven by planting the strip unconditional and watching the case stay green. **The discriminating input is an ABSOLUTE path whose first segment is not a peer-id.** `ruby`'s `peer_relative_of` has the same early-return shape, so **any peer that implemented only the suggested test has an inert test for R3.** | `io` |
| **C2** | **R10** | ⛔ **The four-case table does not cover the gate — it leaves whole dimensions unmeasured, and this was found TWICE independently.** Because the resource target is derived from the same peer-relative target as the handler pattern, deleting Dimension 1 entirely left all four cases green on `io` (Dimension 3 answered for both); on `sql` the BYPASS row drives naturally on the *operation*, so deleting the `resources` dimension reddened nothing. ⇒ **One BYPASS row PER DIMENSION — four, not one** — with the pattern and the resource decoupled. The cohort's four-case tests may be blind to a missing Dimension 1. ⚠ **AND DIMENSION 4's ROW IS NOT THE AMBIENT ROW — see C16, folded in here because a worker implementing this correction in order writes three rows and stops.** Ambient tests the absent-`peers` DEFAULT; D4's row is *a valid target-minted credential whose relaxation scope does NOT name the target → refuse.* Two different deletions, and C26 adds that all four rows owe a positive antecedent through the same call. | `io` + `sql` |
| **C3** | **R8** | ⛔ **All three cases can pass with the guard dead**, hit twice on `sql`: a blanket "refuse any multi-sig link" and a guard placed inside a join that a NULL multi-sig granter fails anyway both left the three cases green while **planting the frame test away reddened nothing.** §1.4 warns about the arm that looks implemented and denies everything; this is its mirror. ⇒ **Verify R8 by PLANTING THE GUARD AWAY**, and note it needs the root frame to be a real parameter with two callers or the guard is subsumed. Separately (`tcl`): the discriminating fixture must have **both** local and target as signers — a quorum co-signed by the target but not including the local peer is refused by §5.5's M6 anyway and proves nothing. | `sql` + `tcl` |
| **C4** | **R9** | ⛔ **Clause 1 (`target != local`) is unobservable with a foreign-minted fixture** — with `target == local` the root frame is local too, so root trust already refuses a B-minted chain. **The discriminating fixture is a SELF-minted credential.** | `sql` |
| **C5** | **R9** | ⚠ **The clause list omits a `[MUST]`, and NO peer implements it.** §1.4: a relaxing credential *"must additionally authorize the request on its own four dimensions `[MUST]`"*. Absent from `ruby`, `typescript` and `python`. **Do NOT add it unilaterally** — one peer refusing an input the other 25 accept partitions the cohort, which is the mistake `entity-core-py` already corrected this repo on. Registered as **`F86`** (arch, open) and logged per-peer (`A-TCL-009`, `A-RX-015`). | `tcl` + `rexx` |
| **C6** | **R1** | ⚠ **"Never a silently shorter list" is untestable with a one-member malformed array** — both readings answer the empty list. **The discriminator is one GOOD member plus one BAD one.** Also: the reader has three independent rejection branches (absent kind, wrong kind, decode failure) and one malformed shape drives only one. | `io` |
| **C7** | **R5** | ⚠ **Two overstatements.** (a) *"absent or invalid → refuse"*: none of the cited references verifies the grant's signature — they check absence only, so nobody should record "invalid → refuse" as implemented. (b) *"carry the resolved grant rather than re-read it"* **has no referent on a peer whose dispatch layer never resolves the handler's own grant** (`tcl`, `rexx`, `io`, `sql` all resolve only the caller's capability) — a store read is the sole option there, not a drift risk. | `io` + `tcl` + `rexx` |
| **C8** | **R6** | ⚠ **The key-discipline half presumes §1.8 mechanism (a).** On a mechanism-(b) peer the entity's hash is recomputed and never taken from the wire, so the mis-keying failure mode cannot occur and there is no key to force. The **merge** half still applies. On a peer whose signature lookup SCANS values by their `target` field, a mis-keyed *signature* entry is invisible — recorded (`A-TCL-010`), not "fixed", because the scan is conformant. | `io` + `tcl` |
| **C9** | **the §3 grep screen** | ⚠ **It is language-shaped.** `sql` scores 6/6 only because `rooted_at` hits prose — its parameterized verifier is a bound `:root_peer`, not a named function. **A declarative peer can be fully swept and score low, or score high on comments.** A bound parameter is the declarative form of R7. Fine as a screen; never as evidence. | `sql` |
| **C10** | **R16** | ⛔ **BOTH mechanisms are required; the recipe offers them as alternatives and that is wrong.** A tested exit code catches a test that **breaks**; it cannot catch a test that is **DELETED** — nothing goes red and the suite exits 0. A pass-count floor catches the deletion and not the break. R16's own quoted `prolog` text says *"deleting this step does not turn a number red"*, which is the argument against its own "or". **Wire the exit code AND a floor.** | `fortran` |
| **C11** | **R14** | ⛔ **The EVIDENCE test invites a check that misses the failure it names.** *"assert its `operations` include list is `["echo"]` and not `*` or empty"* — a `size == 1` assertion **passes `{include:["*"]}`**. Assert the VALUE, not the length. ⚠ **And the evidence needs the peer booted in the mode that BINDS the grant** (`smalltalk`): on a peer that binds handler grants only under `--validate`, reading the bound entity is the right check and it reads *absent* against a default boot — which is indistinguishable from an unswept peer. | `fortran` + `smalltalk` |
| **C12** | **R10** | ⚠ **The recipe's SITE and the `c` reference peer disagree on the gate's signature.** R10 prescribes a pure predicate taking the relaxation as a parameter (`ruby`'s shape); `c`'s `ec_cap_check_outbound_sub_dispatch` takes the store, credential and envelope and computes the relaxation INSIDE. A worker told to cross-check the references gets two shapes. **Follow the recipe's SITE** — it is what makes R10's rows unit-drivable with no store. Related: **C2's per-dimension rows are only reachable as DIRECT predicate calls**, because on every peer the resource target is derived from the same `rel_target` as the pattern (that coupling *is* C2's diagnosis), so they cannot be decoupled through the handler. | `fortran` |
| **C13** | **R2** | ⚠ **No code is assigned to an absent or empty `target`.** `value` missing gets its own `400 invalid_params`; `target` is unruled. Keep whatever the peer already answered and say so. | `fortran` |
| **C14** | expectations | ⚠ **The ambient arm is a BEHAVIOUR CHANGE on a pre-sweep peer that required the triple.** On `fortran` an ambient `dispatch-outbound` moves `400 invalid_params` → `403 capability_denied` (foreign target, grant names no peers). That is R2 + R10 working as written, but it is an observable transition, so **expect it and tell the coordinator** rather than treating a moved check as a regression. | `fortran` |
| **C15** | **R9** | ⛔ **The clause list omits the EXCEPTION CHANNEL, and the cohort has a live bug because of it (`F89`).** On a peer whose chain verifier implements §5.2's 401 carve-out as an exception, an unresolvable per-link grantee **propagates out of the relaxation** and `dispatch-outbound` answers `401 unresolvable_grantee` — where §1.4 says the credential *"is not presented authority, and the sub-dispatch is decided on the handler's grant alone, unrelaxed"*, and R9's own text says it *"is not an error and does not refuse the dispatch."* Confirmed on `ruby` (no rescue at `capability.rb:877`); `python` is clean because it uses a verdict instead. ⇒ **CONTAIN the carve-out at clause 2**: catch or test it, and read it as *relaxes nothing*, never as a refusal. | `oz` |
| **C16** | **C2** | ⚠ **C2 does not name Dimension 4's bypass row, and AMBIENT is not it.** Ambient tests the absent-`peers` DEFAULT; the fourth row must be *a valid target-minted credential whose `peers` scope does NOT name the target → refuse.* Those are two different deletions. | `oz` |
| **C17** | **R16** | ⚠ **The SITE assumes `run-s3.sh` exists — seven peers have no S3 axis.** On those, ride the S2 harness and say in it why the authorities are still separately readable. | `oz` |
| **C18** | **R3** | ⛔ **THE RULE NEVER STATES THE ORDER, AND BOTH HALVES OF THE NORMALIZATION ARE MISSING — found TWICE independently.** R3 says "drops the scheme, then drops the first path segment" and that is not implementable as written. (a) **Normalize the scheme to a leading `/` FIRST.** Dropping all nine bytes of `entity://` leaves `X/p`, which has no leading slash, so the peer-id test is never reached and **the peer segment is silently kept** — a too-loose Dimension 1 that no probe reports (`forth`). Reaching for the leading-slash test before normalizing classifies `entity://{peer}/rest` as *already relative* and never strips the peer (`datalog`, which is that peer's own recorded historical defect). Every swept reference normalizes first (`ec_normalize_uri`, `normalize_uri`, `ruby`'s `normalize_uri`); drop 8 bytes, keeping the authority-closing slash. (b) **Then say the leading slash comes off.** A peer that keeps it produces an absolute value that canonicalizes to itself and matches no concrete grant — silent OVER-denial, the mirror failure. ⇒ The order is **normalize scheme → test leading slash → test first segment → drop the slash.** ⚠ **C1's corrected test catches NEITHER half**: `f("/system/tree")` never exercises the scheme branch, and it discriminates against an *unconditional* strip but not against a *no-strip* implementation. The test set is three cases — a schemed URI, an absolute non-peer-id path, and an absolute peer-id path. ⇒ (c) **AND THE TWO BRANCHES ARE NOT THE SAME CONDITIONAL.** R3's prose reads as though one peer-id test covers both spellings; it does not. On `entity://X/p` the authority is stripped **UNCONDITIONALLY** — there it is the authority by URI grammar, not a segment that happens to look like a peer-id — while on `/X/p` the first segment comes off **only if** it is peer-id-shaped. A peer that applies the peer-id test to the authority mis-handles every non-base58 authority. Pin both (`r3_non_peer_id_first_segment_is_not_stripped`, `r3_scheme_and_authority_are_stripped`). ⇒ (d) **C1's own generalization is implementation-shaped and over-reaches.** *"Any peer that implemented only the suggested test has an inert test"* holds only where an early `beginsWith("/")` return exists (`ruby`, `io`). On a guard-free peer where the leading `/` is stripped and one conditional decides both spellings (`smalltalk`), the suggested test **does** reach the strip and is sound. The instruction is **check for an early return, THEN choose** — otherwise a worker either mistrusts a sound test or drops it. | `forth` + `datalog` + `pd` + `smalltalk` |
| **C19** | **R14** + apply order | ⛔ **R14 IS A CREATE, NOT A NARROW, AND THE APPLY ORDER DOES NOT SAY SO — found TWICE independently.** R14 reads as though the scaffold's grant exists and merely "stops being unconditionally empty". On `datalog` **no handler had a grant entity at all**; on `unison` only `registerHandler` bound one, so no bootstrap handler had it. **Check whether the peer binds ANY own grant before assuming you are narrowing one.** The consequence the apply-order summary omits: **R5 landed before R14 answers `403` on every dispatch** — loud and red rather than inert, which is the better failure but only if you expect it. On `wasm-wat` the same: `system/capability/grants/{pattern}` was written **only** by `$serve_register`, so R5 had nothing to read. | `datalog` + `unison` + `wasm-wat` |
| **C20** | **R6** + **R9** | ⛔ **THE LOCAL PEER'S OWN IDENTITY IS A BUNDLE MEMBER, AND R6'S ENUMERATION OMITS IT.** R6 lists "the envelope's `included` plus the credential plus every granter plus every signature" — that set does not contain the local peer's identity, which §5.5's per-link grantee check needs, because a credential minted *for* us names *us* as grantee. A peer whose resolver reads `included` only **and** which never stores its own identity (`forth`) **fails closed on every legitimate reentry credential**, and the symptom is indistinguishable from a genuine authority refusal. Peers with a store fallback that also `store-put` their identity at create (`c`) never notice. ⇒ Add it to the **bundle**, not to the store: the store route would also let a cap rooted at us verify with its granter entity absent from `included`, an inbound loosening nobody asked for. | `forth` |
| **C21** | **R16** | ⚠ **THE MARKER IS A FLOOR ONLY IF IT CARRIES THE COUNT, AND THAT CUTS BOTH WAYS.** Beside `prolog`'s tested exit code and `swift`'s numeric floor there is a third mechanism the recipe does not name: a harness whose success marker is already an **exact rendered count** (`grep -qF "SMOKE n/n"` in a `&&` chain under `set -e`) **is a floor for free** — the count *is* the assertion, so a deleted case changes the number and reddens the gate (`unison`). The mirror is the trap: a marker with **no** count (`grep "SELFTEST: PASS"`) reddens on a case that FAILS and stays green on a case silently DROPPED (`apl`), which is C10's two-mechanism argument arriving through the harness instead of the test file. ⇒ **Read the marker before deciding which mechanisms you still owe.** | `unison` + `apl` |
| **C22** | **R15** | ⛔ **R15 HAS NO "THE PEER HAS NO PROBE" ARM, AND MOST UNSWEPT PEERS ARE IN THAT STATE — found on three peers.** Its SITE presumes a `dispatch-outbound` probe exists to have its credential corrected. `apl`, `forth` and `datalog` have **none** — their smokes drive handshake, 404 and demux only, and on `forth` the responder does not even boot with `--validate`, so the scaffold handler is never registered. A worker with no arm for this either invents a blind two-peer scenario or silently records R15 as DONE. ⇒ **Give R15 an N/A arm and assert the property instead**: mint the fixture in the unit tests target-minted, and pin that a *session-shaped* capability (granter = us, grantee = them) relaxes NOTHING — so if a probe is ever added, the row already says what its credential must not be. Adding a live wire probe is new harness surface and is the **coordinator's** call, not the worker's. `smalltalk` is the fourth: zero hits for a reentry probe across `tests/*.st`, `tests/*.sh` and `run-s4.sh`, so **the defect R15 exists to fix cannot exist there** — the target-minted shape goes in the local PD-2 fixtures instead. | `apl` + `forth` + `datalog` + `smalltalk` |
| **C23** | **R10** | ⛔ **CITE §3.6's NORMATIVE DIMENSION→MATCHER MAPPING; DO NOT COPY THE PEER'S OWN INBOUND CONVENTION.** §3.6 fixes `handlers`+`resources` as **path**-scope and `operations`+`peers` as **id**-scope, *"supplied by the call site `[MUST]`"*. A worker who mirrors the local `check_permission` ships a path dimension matched literally — which §5.2 calls *"a conformance defect"* in as many words. This is not hypothetical: `apl`'s inbound `CapCheckPermission`/`CapCheckPathPermission` match `handlers` with the **id** matcher while its own `GrantSubset` matches the same dimension as a path. The two readings agree on every well-formed grant the oracle drives, which is why the row is `0F` and nothing reports it. **Use the path matcher in the new gate; log the inbound divergence, do not fix it inside this sweep.** | `apl` |
| **C24** | **R1** | ⚠ **THE TRANSITIONAL EXIT CONDITION IS STATED AGAINST ONE ORACLE AND THERE ARE TWO.** The pinned oracle `78db4a9` sends the **singular** carriers; `entity-core-go` **HEAD** sends the **plural** ones. R1's comment-borne exit condition ("delete the singular fallback when the oracle re-pins") is only checkable if both are named — otherwise the peer carries a fallback nobody can prove is still load-bearing. State both. | `apl` |
| **C25** | the ⛔ plant steps | ⚠ **A WORKER FORBIDDEN TO EXECUTE CANNOT RUN A PLANT, SO "VERIFY BY PLANTING IT AWAY" (C3, C2, C11) IS A COORDINATOR STEP.** What the worker owes instead is **the exact plant and the fixture that makes it fire**, named in the report — e.g. *"delete `→(~rootPeer≡local)/0` in `VerifyChainRootedAt`; `R8 (b)` must redden and nothing else."* Unstated, the plant is never run by anyone and the ⛔ correction silently degrades into the inert-test failure it was written to prevent. Related and worth saying precisely: the then-current 778-check set declares **exactly one** check on this seam (`dispatch_outbound_reentry`, the positive — no ambient probe and no out-of-scope bypass probe exist in `78db4a9`'s `origination.go`), so *"nothing in the pinned set drives this input"* is **literally true** and should be written that way rather than hedged. | `apl` |

| **C26** | **C2** + **C4** | ⛔ **A REFUSAL ROW NEEDS A POSITIVE ANTECEDENT THROUGH THE SAME CALL, AND NEITHER CORRECTION SAYS SO.** (a) C2's four decoupled BYPASS rows are **all satisfied by a predicate that refuses every decoupled input** — hand-built calls share a shape the end-to-end COMPOSE row does not exercise, so the COMPOSE row does not cover it. Add an **antecedent** driven through the *same* decoupled predicate call (`pd2_all_four_dimensions_covered_allows`), plus a row proving the relaxation does not rescue Dimensions 1–3. (b) C4's self-minted fixture makes clause 1 the deciding clause **only if that self-minted chain actually verifies in the local frame** — otherwise `relaxed == 0` for the wrong reason and planting clause 1 away reddens nothing. `sql` got this right in practice (`pd2_self_minted_chain_verifies`); the correction states the fixture and stops. ⇒ **Every ⛔ "prove it reddens" row owes its antecedent.** (c) **And so does every PLANT instruction**: planting R8's guard away must turn the rule case red **while its antecedent stays GREEN** — if both redden, the fixture was only ever proving "refuses everything", which is the C3 failure wearing the plant's clothes. Write the pairing into the test in place, not into the report. | `pd` + `wasm-wat` |
| **C27** | **R9** | ⚠ **THE CLAUSE LIST INVITES A REDUNDANT GUARD, WHICH IS THE C3 SHAPE.** Clause 2 (*`verify_chain_rooted_at` returns ALLOW*) already **subsumes clause 3 (revocation)** on any peer whose chain walk checks revocation per link, as `pd`'s does. Listed separately, it invites a second check site whose removal reddens nothing — precisely the dead guard C3 exists to catch. ⇒ **Say which clauses MAY be discharged inside the walk**, and if one is, say so at the site instead of re-checking it. ⚠ **And where it is NOT discharged there, clause 3 contradicts R10's SITE** (`smalltalk`): R9 lists *"check `/{local}/system/capability/revocations/{hex}`"* as a clause while the store read is supposed to belong to the caller, so a pure predicate cannot perform it. `tcl` resolves this by taking `revoked` **as a parameter**; the recipe should say so rather than leaving every worker to rediscover it. | `pd` + `smalltalk` |
| **C28** | **R14** | ⭐ **`peers = absent` IS THE LOAD-BEARING LINE AND THE RECIPE PRESENTS IT AS A COMMENT.** In R14's grant block it reads as a trailing note beside three scopes — but an absent `peers` is what makes Dimension 4 default to `{include:[local]}`, which is what makes the AMBIENT-foreign-target row a **refusal** and the relaxation observable at all. A worker who reads the block as "three scopes plus a note" can write `peers = {include:["*"]}` and **every gate row still passes**, with the dimension silently unmeasured. It earns the same ⭐ the other load-bearing lines get. | `pd` |

| **C29** | **R4** | ⛔ **THE SITE PRESCRIBES A LITERAL KEY AND THE PEER'S STORE SPELLING WINS — found twice.** R4 says the helper "builds `/{local}/system/capability/grants/{pattern}`". On a peer whose store keys are **peer-relative** — `wasm-wat`, where `$canon_path` declares the two spellings the same key and stores the relative one, and `pd`, whose keys are `canonical_key`-form — building that literal string produces a key that **misses**, and R5 then fail-closes on a grant that is present. ⇒ **What R4 requires is the TOLERANCE, not the prefix.** Build in the peer's own store spelling, the one its `register` path already binds at, and make the resolver accept both. | `wasm-wat` + `pd` |
| **C30** | **R13** | ⚠ **THE EVIDENCE TEST HAS NO REFERENT ON A PEER WITH NO SEAM CODE, AND READS AS UNSWEPT.** `grep -rn 'no_outbound_seam'` returns nothing on `wasm-wat` because the peer has no such status code at all — indistinguishable from *never swept*, and the §3 screen scores it accordingly. ⇒ The check is **the gate's refusal carries `capability_denied`**; the `no_outbound_seam` half is conditional on the peer *having* a seam that can be absent. | `wasm-wat` |
| **C31** | **R10** + **R15** | ⛔ **DIMENSION 2 IS UNDRIVABLE ON A PEER THAT HARDCODES THE RELAYED OPERATION, AND THE RECIPE NEVER SAYS SO.** `wasm-wat` sent `operation = echo` unconditionally, so gating on an operation the wire cannot vary makes the D2 bypass row **unreachable from a census** — the dimension is implemented, tested by a direct predicate call, and permanently unmeasured end-to-end. ⇒ **The gate must authorize what actually leaves**, so the relayed operation has to be caller-visible (`params.operation`, defaulting to `echo`, as `c` does). Check this before writing the D2 row, or the row is a unit test with no wire behind it. | `wasm-wat` |
| **C32** | **R14** | ⛔ **MINT THE SCAFFOLD GRANT AFTER IDENTITY DERIVATION — A DORMANT ORDERING HAZARD BECOMES AN AUTHORIZATION BUG THE MOMENT R14 LANDS.** On `wasm-wat`, `$set_validate` → `$publish_validate` ran **before** `$seed_to_pubkey`/`$identity_hash`. Harmless while it published interface entities only; with R14 it would have minted a grant **granted by all zeroes and signed by an unkeyed seed**, bound at a real path — a grant that *exists*, satisfies §6.8's "never absent", and authorizes nothing. ⇒ **Check where your peer derives its identity relative to where R14's bind lands**, and note the general shape: a dormant ordering hazard is invisible until something downstream starts reading the value, and then presents as an authorization bug rather than as a startup bug. | `wasm-wat` |

| **C33** | **R16** | ⛔ **"WIRE THE EXIT CODE" IS NOT ACTIONABLE WITHOUT "AND DO NOT ROUTE IT THROUGH A PIPE" — and this is the MECHANISM behind the very shape R16 cites.** Make recipes run under `/bin/sh` with **no `pipefail`**, so the idiomatic `<runner> … | tee | grep` wrapper **silently discards the runner's exit status** and the target reports the *grep's*. `smalltalk`'s own `st_driver` is exactly that wrapper, on four targets. A worker who "wires the exit code" into such a pipeline has written the decoration R16 warns about, and it looks wired. ⇒ **Read the rc DIRECTLY, outside any pipeline**, and put the floor in the harness file rather than in the file whose cases it counts. | `smalltalk` |
| **C34** | **R16** | ⚠ **THE CITED EXAMPLE IS HISTORY AND READS AS A PRESENT STATE.** R16 cites *"the `smalltalk` shape"* — a printed verdict nobody reads — as though it were current. It was **fixed on that peer before this sweep** (`Makefile`'s `st_driver`, with the measurement recorded in place); the citation is sound as a past finding and misleads as a description. `prolog/run-s3.sh` carries the same wording. ⇒ **Date a cited defect, or a worker sweeps a peer to fix something already fixed** — and the general form is that a recipe's examples rot on a different clock from its rules. | `smalltalk` |

| **C35** | **the §3 grep screen** | ⛔ **THE SCREEN MISCLASSIFIES A DELEGATING PEER AS UNSWEPT, AND "SWEPT BY CONSTRUCTION" IS A THIRD STATE THE RECIPE DOES NOT HAVE.** `turbowarp` has no capability module, no chain verifier and no dispatch engine — `ec-core-browser.js` imports them from `typescript/dist/`, and `typescript` is swept. So R1–R14 are present **by construction** and `grep -rn 'reentry_granters' turbowarp` correctly returns nothing: the screen scores it 0/6 and the stated threshold reads *unswept*, which is false. The true state is **swept by construction and completely unmeasured**, and what such a peer owes is **the gate, not the code** (R16 is the only rule it owns). ⇒ Add the clause: *score ≤1 **plus a verified inheritance edge** = swept-by-construction.* ⚠ **But do NOT read a pin off that clause.** The worker inferred an inconsistency — `node-red` pinned `0.8.2.31` on an inheritance basis while `turbowarp` sits at `0.8.2.25` — and the two positions are **not** identical: `node-red`'s pin is backed by its own verified census (`778 · 335P/336W/0F/107S`, 0 of 778 severities moved), and `turbowarp` has none *and* has now changed its own source. The distinction that moves a pin is the **measurement**, never the inheritance. | `turbowarp` |
| **C36** | **C17** | ⚠ **"HAS AN S3 AXIS" IS NOT "HAS A PLACE TO PUT A LOCAL TEST".** C17's carve-out keys on whether `run-s3.sh` exists — `turbowarp` has one, so the carve-out does not fire, but it is a **pure delegation** to `typescript/run-s3.sh` and running it measures the *parent*. ⇒ The local step must be wired **before** the delegation, and its verdict must never be read off the delegated one. A delegated green is the parent's green wearing the child's name. | `turbowarp` |
| **C37** | **R7** | ⛔ **THE ROOT-GRANTER CHECK IS UNMEASURED BY EVERY FIXTURE THIS RECIPE NAMES — found on SEVEN of seven peers measured for it.** R7's evidence asks for an acceptance arm and a refusal arm, and every fixture the recipe names is target-minted, self-minted or quorum-rooted. None of them separates *"the root granter must be the TARGET"* from *"the root granter must not be LOCAL"*. So deleting or neutering the target-frame comparison reddened nothing on `datalog`, `unison`, `pd`, `wasm-wat`, `apl`, `forth` and `turbowarp`, and a credential minted by any third peer, naming us, relaxed Dimension 4 for any target. ⇒ R7's evidence MUST include a credential minted by a third peer C: **antecedent** — it verifies rooted at C; **rule** — rooted at the target it is refused, and presented for the target it relaxes nothing. **Enforcement:** plant the target-frame compare away; the C-minted rule row must redden and its antecedent must stay green. C4's sentence *"a foreign-minted fixture cannot observe this"* is true only of clause 1 with target == local; read more widely, it talks a worker out of exactly this case. | `datalog` `unison` `pd` `wasm-wat` (2026-10-25), then `apl` `forth` `turbowarp` on audit |
| **C38** | **R5** + **C32** | ⛔ **C32 IS INVISIBLE WHERE R5 ONLY ASKS WHETHER THE GRANT EXISTS — measured on four peers.** C32 predicts *"every outbound sub-dispatch refuses with a 403"*. On `wasm-wat`, the full core census with the scaffold grant minted BEFORE identity derivation was byte-identical to the clean run, because nothing downstream reads the corrupted `granter`. ⇒ R5 refuses with 403 when the handler grant's `granter` is not this peer's own identity. **Enforcement (a wire plant, run on `wasm-wat`, `asm-x86_64`, `asm-arm64` and `riscv64`):** with the granter check in place, the C32 plant fails exactly `dispatch_outbound_reentry` and `t1_2_concurrent_reentry`; with the check also removed, the run is byte-identical to clean. | `wasm-wat`; confirmed on the ISA trio |
| **C39** | **C16** | ⛔ **A D4 ROW THAT PASSES "NO RELAXATION" IS THE AMBIENT DEFAULT UNDER A NEW NAME.** On `pd`, ignoring the relaxing credential's own `peers` scope reddened nothing at 65 cases, because the only D4 row passed `have_relax=0`. ⇒ Add a row where a valid target-minted credential carries a PRESENT `peers` scope naming a third peer: it refuses for the target (antecedent: the same credential scoped to the target allows). **Enforcement:** plant "ignore the relaxation scope"; exactly that row reddens. | `pd` (2026-10-25); present already on `apl` `forth` `turbowarp` |
| **C40** | **C25** | ⚠ **"R8 (b) MUST REDDEN AND NOTHING ELSE" IS WRONG WHEREVER THE RELAXATION DRIVES THE SAME GUARD.** On `apl`, `CapTargetMintedRelaxation` calls `VerifyChainRootedAt` as its clause 2, so removing the quorum-frame guard correctly reddens every R8 row downstream of it. ⇒ The acceptance is C26(c)'s: the R8 rule rows redden, and both antecedents stay green. | `apl` |
| **C41** | **R10** + **C23** | ⚠ **THE PATH-MATCHER PLANT IS INERT ON EXACT-STRING GRANTS.** The scaffold grant's patterns are exact strings, and on those the literal and path matchers agree. So matching path dimensions literally stays green until a test carries a wildcard or absolute-pattern grant. ⇒ Add one. | `riscv64` |
| **C42** | **R9** + **C20** + **C27** | ⚠ **TWO TEST-FIXTURE SHAPES THAT LEAVE A CLAUSE UNMEASURED.** (a) Where revocation is NOT checked inside the chain walk, clause 3 is a live guard of its own, and the recipe gives it no evidence test: bind a revocation marker on the credential's own hash → it relaxes nothing; unbind → it relaxes again. (b) A test helper that builds the bundle by hand, adding the local identity itself, never exercises the C20 line it imitates. Drive the real bundle builder with an empty inbound `included`. | `forth` |
| **C43** | **R3** + **R4**, the porting template | ⛔ **THE VERIFIED REFERENCE PORT CARRIED A C18(c) DEFECT, AND C29 CUTS BOTH WAYS — found by two porters independently.** `wasm-wat`'s `$peer_relative_of` turns the scheme into a leading slash, then strips only a peer-id-shaped segment, so a non-peer-id `entity://` authority is kept. C18(c) forbids exactly that. A port made "from the verified version" inherits it, and no pinned check drives the input. Separately, the template's peer-relative grant key misses a peer whose store keys are absolute (`asm-arm64`). ⇒ A template is evidence about the rules it was measured on, never a substitute for them: re-read C18 and C29 against your own peer. | `asm-x86_64` `asm-arm64` |
| **C44** | **C2** / the plant list | ⛔ **A PLANT LIST OF CLAUSE DELETIONS MISSES THE DEFECTS THAT LIVE IN A CLAUSE'S INPUTS.** On `pd`, 2 of 8 plants had no victim although the worker's design claim — *"rows structured so each plant has a named victim"* — was explicit, and was made from reading alone. Both survivors were *input* perturbations: the scope value (C39) and the root identity (C37). ⇒ For every clause, plant at least one perturbation of what it compares against, not only its removal. | `pd`; the shape behind C37 and C39 |
| **C45** | **R16**, flat-memory and assembly peers | ⚠ **A HAND-LAID TEST FIXTURE CAN CORRUPT ITSELF, AND A C STAND-IN FOR A LEAF IS A DIFFERENT PROGRAM.** (a) `wasm-wat`'s first assembled run failed because fixture lengths were stored INSIDE their own 33-byte hash and entities overran their slots; the symptom is a key miss, which reads as a peer refusal. Give every hash, length and entity its own slot. (b) The ISA ports link the shipped objects into a C test. Their leaf helpers (`strlen`, `mcpy`, `write_all`) must stay assembly stubs with the original clobber sets: hand-written callers rely on a leaf touching only its own scratch registers, and libc is free not to. | `wasm-wat` `asm-x86_64` `riscv64` |

**Confirmations that added weight but no new rule** (2026-09-28, from `forth`, `datalog`, `unison`,
`apl`, `pd`, `wasm-wat`, `smalltalk`, `turbowarp`): **C16's Dimension-4 row was re-derived independently three more times** — each worker
arrived at *a valid credential whose relaxation names a different peer*, and each noted that the
literal reading of C2 yields three new rows plus a rename of AMBIENT, so C16 is the load-bearing
half of C2 rather than a footnote to it. **C7(b) now holds on seven peers** (`tcl`, `rexx`, `io`,
`sql`, `unison`, `apl`, `pd`, and `datalog`'s `DispatchCtx` carries `caller_cap` and `pattern` but
never the handler's own grant) — on a peer of that shape the store read is the only option and there
is no drift to avoid. At seven of ten it is no longer a footnote: **R5's "carry it rather than
re-read it" should be corrected in R5's own body**, because R5 is where a worker looks and the
sentence as written is an instruction that cannot be followed. **C8's mechanism-(b) arm holds on six
more** (`forth`, `datalog`, `unison`, `apl`, `pd` — where `included_find`'s bind check additionally
makes a wrong key MISS rather than silently resolve — and `wasm-wat`). ⚠ **Read C8's scope
narrowly**: it retires R6's KEY-DISCIPLINE half only. The **merge** half and its negative test are
the valuable part and survive on every mechanism-(b) peer; taking C8 as retiring R6 is the misreading
to avoid. Each of those peers re-materializes nested entities through a hash-recomputing constructor,
so R6's mis-keying failure mode is not merely avoided but **unrepresentable** — and the merge half
stays load-bearing exactly as on every other peer. **C9 was confirmed from the other side**: `datalog` scored 0/6 before and 6/6 after
with no comment-stuffing, purely because the worker adopted the cohort's names — the screen measures
vocabulary, not behaviour, in both directions. **And C9's class is wider than "declarative"**: `pd`
scores low on `own_grants_for`/`outbound_sub_dispatch` because its scaffold grant is a
`build_outbound_scaffold_grants` + `bootstrap_own_grants` pair rather than a lookup table — a peer
whose handler set is a **static C table** scores low for the same reason a declarative one does. Two items are promotions into rule bodies rather than
corrections: **C4 belongs in R9's own clause list** (it presents clause 1 as trivial when it is
unobservable without a self-minted fixture) and **C6's three-rejection-branch point belongs in R1's**
(all three are distinct on every peer that has looked, and one malformed shape drives one).

⭐ **And the meta-lesson, which cost a real regression:** `io` passed **96 of its own cases and 29 of 29
planted defects**, and still crashed the peer on the wire — `tree:put` at a peer-relative path,
`EOF`, then every later check `broken pipe`. **A worker's green suite is not a measurement.** Every
peer swept this way gets a census and a per-check diff run by the coordinator before its pin moves,
and the pin does not move on a worker's report.

## Provenance — what was read

| | |
|---|---|
| Spec text | `spec-data/v0.8.3/ENTITY-CORE-PROTOCOL.md` (quotes below are verbatim from it); `spec-data/v0.8.2.25/ENTITY-CORE-PROTOCOL.md` for the "before" |
| Non-vendored input | `GUIDE-CONFORMANCE.md` §7a.1 / §7a.1a / §7a.2a — **arch-owned, not in `spec-data/`**, pinned by hash as `guide_conformance` in `tools/oracle-pin.env`. Three rules below have no other normative home, and they are marked |
| Sweep commits (24 peers) | `ed3bbcc2` M1 · `a807d12a` M2 · `358bea38` M3 · `a57a8c7c` M3-closes |
| Vanguard (2 peers) | `4407e8d1` — `go` + `python`, and **its peer diffs are a DIFFERENT rule set** (see "What the vanguard commit is not") |
| Peers read in full | `ruby` (M3), `typescript` (M1), `python` (vanguard), `java` (M2) cross-check, plus `swift`/`rust`/`haskell`/`prolog`/`cobol`/`ada`/`csharp` spot-checks |
| Cohort greps | run over all 46 peer trees, excluding `status/`, `reference/` and `*.md` |

**The sweep is ONE arc, not eleven.** Every rule below is one part of a single mechanism:
**§1.4's PD-2 gate on the outbound sub-dispatch seam**, plus the two things that make it
non-vacuous (§6.8's narrow scaffold grant) and drivable (§7a.1's plural carriers). Ten of the
eleven candidate items in `spec-data/v0.8.2.31/MANIFEST.md`'s *"changes a peer could have to
act on"* checklist are **not in any swept peer's diff** — that is §4 of this document and it
is the most load-bearing finding here.

## Scope — who is owed this

`spec_pin` in `tools/peer-tiers.tsv` says `0.8.2.31` on 26 rows and `0.8.2.25` on 20. The 20
owed this recipe:

```
apl  asm-arm64  asm-x86_64  datalog  forth  fortran  io  oz  pd  rexx
riscv64  rust-wasm  rust-wasm-wasmtime  smalltalk  sql  tcl  unison  wasm-wat
node-red  turbowarp
```

All 20 already have a `dispatch-outbound` seam and 16 of them already read
`reentry_capability`, so this is a change to an existing surface rather than a new one. The
pre-sweep shape to look for is the **singular** carrier with no gate:
`grep -rn 'reentry_granter\b' <peer>` hits, `grep -rni 'outbound.sub.dispatch' <peer>` does
not.

---

# 1. The rules

Each rule: **RULE · SPEC · SITE · EVIDENCE · SEEN IN · ORDER.**

## R1 — Accept the reentry credential carriers as ARRAYS, with the singular spelling as an array of one

**RULE.** The `dispatch-outbound` params carry `reentry_granters` and
`reentry_cap_signatures` as **arrays of nested entities**. The peer reads the plural key
first; where it is absent it falls back to the singular `reentry_granter` /
`reentry_cap_signature` and treats the value as a list of one. An array whose members do not
all decode is reported as **absent**, never as a silently shorter list.

**SPEC.** `GUIDE-CONFORMANCE.md` §7a.1 (`0.8.2.19`) — **not vendored**; arch-owned, pinned as
`guide_conformance = 821341f4…` in `tools/oracle-pin.env`. The reason is in the core text:
§1.4's multi-signature-root rule cannot be driven with a single-credential carrier, because
*"a K-of-N root is a **group's** authority: its co-signers authorized it too"*
(`ENTITY-CORE-PROTOCOL.md` §1.4, *Root granter under multi-signature `[MUST]` (0.8.2.19)*).
Driving that input needs two granter identities and two signatures.

**SITE.** The `system/validate/dispatch-outbound` handler body's params read, and the
handler-facing outbound-dispatch helper that builds `included`.

**EVIDENCE IT IS ALREADY DONE.** `grep -rn 'reentry_granters' <peer>` — a wire field name, so
the grep *is* the property on the read side. It cannot tell you the singular fallback is
present; for that, read the branch.

**SEEN IN.** `ruby/lib/entity_core/peer.rb` — `Peer.entity_list_field` (:943), called at
:801. `typescript/src/handlers/conformance-handlers.ts` — the local `entityList` closure
(:116). `java/.../peer/Peer.java` — `entityListField`, called :1173. `python` —
`Entity.sub_entities` (`peer/model.py`:143), called `peer/handlers.py`:998.
`swift/Sources/EntityCoreProtocol/PeerCapabilityHandler.swift`:288.

⛔ **The singular fallback is TRANSITIONAL and its exit condition is named.** The pinned
oracle (`78db4a9`, executed set `7aa6f3de…`) sends the **singular** names. A plural-only peer
reads the triple as absent there, takes the ambient arm and refuses — measured on the `go`
vanguard as **2 of 778 severities moving PASS → FAIL**. Remove the fallback when
`tools/oracle-pin.env`'s `ref` names an oracle whose `dispatch-outbound` probe sends the
plural carriers, and not before.

**ORDER.** First. R2 tests what R1 parsed.

## R2 — The credential triple is ALL-OR-NONE; a partial set is `400 invalid_params`

**RULE.** Count how many of `{reentry_capability, reentry_granters, reentry_cap_signatures}`
are present. **3 → the presented arm. 0 → the ambient arm. 1 or 2 → `400 invalid_params`.**
An **empty array counts as absent**, and `value` missing is its own separate
`400 invalid_params`.

**SPEC.** `GUIDE-CONFORMANCE.md` §7a.1 — **not vendored**. The core text supplies the
semantics the arms select between: §1.4's **Ambient** (*"no credential is presented, and the
handler's grant decides on all four dimensions"*) versus **Presented** (*"a capability minted
**by the target peer**, naming **this peer** as `grantee`"*). A partial credential is
malformed, not ambient — reading it as ambient would silently downgrade a caller's intent.

**SITE.** The `dispatch-outbound` handler body, immediately after the params read and before
anything is resolved.

**EVIDENCE IT IS ALREADY DONE.** `grep -rni 'all-or-none' <peer>` hits on every swept peer
(the phrase is in the transcribed comment cohort-wide) — but that is a **comment** grep and
comments can be copied without the branch. The observable behaviour: send
`dispatch-outbound` with `reentry_capability` present and both other keys absent, and assert
**`400 invalid_params`**, not a 403 and not a success. Nothing in the then-current 778-check set
drives this input.

**SEEN IN.** `ruby/lib/entity_core/peer.rb` (`n_present`, the `[0, 3].include?` test).
`typescript/src/handlers/conformance-handlers.ts` (`nPresent`, :274). `java/.../Peer.java`
(`nPresent`, :278). Same shape and same message string on all 26.

**ORDER.** After R1, before everything else in the handler.

## R3 — Normalize the target URI to its PEER-RELATIVE path, and strip only a leading peer-id

**RULE.** A helper maps §1.4's three spellings of one address — `system/tree`,
`/{peer}/system/tree`, `entity://{peer}/system/tree` — onto the peer-relative form. It drops
the scheme, then drops the first path segment **only if that segment is a peer-id**. The
result is used for two things: Dimension 1's handler pattern in the gate, and the resource
target the gate checks.

**SPEC.** §1.4, `[MUST]` (`0.8.2.18`): *"On an outbound sub-dispatch, Dimension 1's handler
pattern is the peer-relative path component of the target uri `[MUST]`… A remote peer's
handler table is not resolvable from the dispatching peer… so the resolved pattern the §6.6
tree walk supplies on a local sub-dispatch does not exist here, and the check §5.2 obliges
would otherwise have no defined input."* And the failure mode, stated: *"Leaving the
substitute to the implementation is a silent-ALLOW divergence: one that is too permissive
passes every probe, because a sub-dispatch that succeeds cannot report that the grant was
read too loosely."*

**SITE.** A capability-module helper (pure string function), called from the
`dispatch-outbound` handler body.

**EVIDENCE IT IS ALREADY DONE.** `grep -rni 'peer.relative.of\|peer-relative' <peer>` names
the function on 25 of 26 (`cobol` spells it `cap-peer-relative`,
`cobol/src/capability.cob`:2339). The **conditional strip** is the half a grep cannot
confirm, and it is the half that broke two peers: an unconditional strip turns a
peer-relative `system/protocol/connect` into `protocol/connect` and makes every self-minted
grant unusable **while the handshake stays green** — the standing defect on `smalltalk` and
`forth`. Test it directly: `f("system/protocol/connect") == "system/protocol/connect"`.

**SEEN IN.** `ruby/lib/entity_core/capability.rb`:839 `peer_relative_of`.
`typescript/src/capability/permissions.ts` `peerRelativeOf`. `java/.../Capability.java`
`peerRelativeOf`. `python/src/entity_core/peer/capability.py`:851.
`csharp/.../Capability/Permissions.cs`:299 `PeerRelativeOf`. Unit-tested in
`haskell/test/PD2Spec.hs` (*"a NON-peer-id first segment is NOT stripped"*) and
`swift/Tests/EntityCoreProtocolTests/PD2Tests.swift` (`testPeerRelativeOf`).

**ORDER.** Before R5 (which uses it to build the grant path is a *different* helper — see R4)
and before R10 (Dimension 1's input).

## R4 — Resolve the handler's own grant path tolerantly of either pattern spelling

**RULE.** A helper builds `/{local}/system/capability/grants/{pattern}`, stripping a leading
`/{local}/` from `pattern` first if present.

**SPEC.** §6.8: *"§6.8's dispatch-time grant validation requires the grant entity to exist at
`system/capability/grants/{pattern}`"*.

**SITE.** Capability module, beside R3.

**EVIDENCE.** `grep -rni 'grant.path.for\|grantPath' <peer>`. The tolerance is the point and
a grep cannot see it: **§6.6's tree walk answers an ABSOLUTE pattern** because store keys are
absolute, while the grant path is built from the peer-relative one. Concatenating the wrong
one yields a doubled peer segment whose lookup **misses, fails closed as "no handler grant",
and is indistinguishable at the wire from a genuine authority refusal.** Test both spellings
map to the same key — `haskell/test/PD2Spec.hs` does exactly that (*"absolute (what §6.6's
tree walk answers) does not double the peer segment"*).

**SEEN IN.** `ruby/…/capability.rb`:860 `grant_path_for`. `typescript/…/permissions.ts`
`grantPathFor`. `swift/…/Capability.swift`:873 `grantPath`.
`python/…/peer/capability.py`:877. `java/.../Capability.java` `grantPathFor`.

**ORDER.** Before R5.

## R5 — Resolve the EXECUTING handler's own grant, and refuse when it is absent

**RULE.** Before dispatching onward, read the executing handler's own grant from
`system/capability/grants/{pattern}`. **Absent or invalid → refuse.** Never fall back to the
presented credential.

**SPEC.** §6.8, ⛔ `[MUST]` (`0.8.2.24`): *"Row 1's ceiling is the executing handler's OWN
GRANT, and it is never absent `[MUST]`… A handler grant is mandatory at every dispatch: §6.8's
dispatch-time grant validation requires the grant entity to exist at
`system/capability/grants/{pattern}`, treats a missing or invalid one as `permission_denied`,
and forbids falling back to the caller's capability. **A handler with no valid grant does not
run**."*

**SITE.** The `dispatch-outbound` handler body. Where the dispatch layer already resolved the
grant for this dispatch, **carry it** rather than re-reading the store — re-resolving invites
the two to drift.

**EVIDENCE.** Behavioural: unbind `/{local}/system/capability/grants/system/validate/dispatch-outbound`
and drive `dispatch-outbound`; the answer must be `403 capability_denied`, not a success and
not a 503. `grep` can locate the read but not prove the fail-closed branch.

**SEEN IN.** `ruby/lib/entity_core/peer.rb` — `own_grant.nil?` → `Outcome.err(403,
"capability_denied", …)`. `typescript/src/handlers/conformance-handlers.ts` —
`authorizeOutboundSubDispatch`, `if (ownGrant === null) return false`, preferring
`ctx.handlerGrant` over a fresh store read. `java/.../Peer.java`, same shape.

**ORDER.** After R4. Before R10.

## R6 — Merge the in-band credential bundle into `included` before verifying the chain

**RULE.** The credential, its granters and its signatures arrive **nested in `params`**, not
in `envelope.included`. Build a merged bundle — the envelope's `included` plus the credential
plus every granter plus every signature — and hand **that** to the chain verifier. The merged
map must be keyed the same way the envelope keys `included`: **by content hash.**

**SPEC.** `GUIDE-CONFORMANCE.md` §7a.2a — **not vendored** (ratified shape (a), in-band). The
core text says why it matters: §5.5's verification algorithm resolves chain links out of
`included` by hash, and §5.8 has the authority chain travelling in `included`. A verifier
handed the bare envelope cannot resolve a single link, so **every credential reads as invalid
and the legitimate reentry is refused.**

**SITE.** The `dispatch-outbound` handler body, between the params read and the chain
verification.

**EVIDENCE.** ⚠ **A grep cannot tell you this is right, and the WIRE CANNOT EITHER.** The
validator also carries the credential in the parent envelope, so a peer that builds the
bundle with the **wrong keys** still passes the wire probe — it is working off a copy nobody
put there. That is exactly how the `python` vanguard passed with a mis-keyed bundle
(recorded in `typescript/src/handlers/conformance-handlers.ts`'s
`authorizeOutboundSubDispatch` doc comment). The only sound check is a local test that
constructs the bundle and asserts the credential resolves out of it, plus the negative:
**drop the cap signature from the bundle and the chain must become unverifiable.**

**SEEN IN.** `ruby/lib/entity_core/peer.rb` (`bundle = ctx.included.dup` then push cred +
granters + sigs). `typescript` — built through the `Envelope` constructor precisely so the
hash keying stays true. `java/.../Peer.java` (`bundle = new ArrayList<>(ctx.included())`).

**ORDER.** After R2. Before R9.

## R7 — Parameterize chain verification by the expected ROOT granter

**RULE.** Split the chain verifier into `verify_chain(local, …)` — unchanged behaviour,
delegating — and `verify_chain_rooted_at(local, root_peer, …)`, where the single-signature
root's `granter` must resolve to **`root_peer`** rather than to the local peer. Everything
else (per-link signatures, grantee resolution, temporal validity, attenuation, caveats) is
unchanged. **Parameterize; do not fork** — a second copy of a chain walk is a second copy
that drifts.

**SPEC.** §1.4, `[MUST]` (`0.8.2.18`): *"The presented capability is evaluated end to end in
the granter's — the target's — frame `[MUST]`… §5.5's root-trust rule, `the single-sig root's
granter must be the local peer`, rejects every target-minted root outright."* And the tell
for getting it wrong: *"An implementation that passes its own peer id on this path has an arm
that **looks implemented and denies everything**: it satisfies the refusal case and fails the
acceptance case, which is why a check set MUST discriminate both (§9.1)."*

Also §1.4 (`0.8.2.18`): **`granter` is read at the chain ROOT, `grantee` at the leaf** —
*"Reading `granter` at the leaf accepts only the unattenuated grant and refuses every
narrowing of it, inverting every other attenuation rule here."*

**SITE.** The capability chain verifier.

**EVIDENCE.** `grep -rniE 'rooted.?at|root_peer|rootPeer' <peer>` — 26 of 26 maintained
peers, 0 of the other 20. Both arms must be driven: a **refusal** test (foreign root refused
where local is expected) and an **acceptance** test (a genuinely target-minted single-sig
root accepted) — the refusal alone passes a stub that denies everything.

**SEEN IN.** `ruby/…/capability.rb`:654 `verify_capability_chain_rooted_at`.
`typescript/src/capability/chain-verifier.ts` — `rootPeerId: string = localPeerId` default
param. `java/.../Capability.java` `verifyCapabilityChainRootedAt`.
`python/…/peer/capability.py`:498. `swift/…/Capability.swift` — `rootPeerID: String? = nil`.

**ORDER.** After R6 is available as its input; before R8 and R9. The **default argument**
matters: every existing call site must keep meaning "rooted at local" with no edit.

## R8 — A multi-signature (K-of-N) root NEVER relaxes Dimension 4

**RULE.** In `verify_chain_rooted_at`, when the resolved root is a
`system/capability/multi-granter` **and `root_peer != local_peer`**, refuse the root
**outright** — do not run the quorum validation.

**SPEC.** §1.4, `[MUST]` (`0.8.2.19`): *"**A multi-signature root NEVER relaxes Dimension
4.** *Minted by the target* means the target **solely** minted it — a single-signature chain
root whose `granter` resolves to the target. A K-of-N root is a **group's** authority: its
co-signers authorized it too, so it is not the target's sole decision, and treating a
constituent as the granter would let any one signer's target confer the group's grant."*

⛔ **This closed a live over-acceptance in every implementation, and it is a composition bug,
not a coding error.** §5.5's multi-signature branch accepts a root when *"the frame peer is
among the signers AND has signed"* — correct for its original purpose, a peer verifying its
**own** group root in the **local** frame. R7 repurposes that frame parameter, and *"changing
what a shared parameter MEANS re-scopes every check that reads it, and those readers are
listed nowhere."* A K-of-2 credential merely **including** the target then passed the root
check and relaxed Dimension 4.

**SITE.** The multi-signature branch of the chain verifier, guarded by the frame test.

**EVIDENCE.** ⭐ **The discriminating input is a CO-SIGNED root, not an unsigned one.** At
K-of-N with N>K, a root the target genuinely signed alongside others still is not the
target's sole authority. A peer that probes only *listed but not signed* finds it correctly
refused and wrongly concludes the branch is sound. So the test needs **three** cases:
(a) antecedent — the same quorum **does** verify in the local frame; (b) the same quorum
rooted at the **target** is refused; (c) a **single-signature** root minted by the target
**does** relax. Without (a) and (c) the test cannot distinguish "correctly refuses quorum"
from "refuses everything".

**SEEN IN.** `ruby/…/capability.rb`:664 (`root_peer == local_peer && multisig_root_ok?`).
`typescript/src/capability/chain-verifier.ts` (`rootPeerId !== localPeerId ||
!verifyMultiSigRoot(…)`). `java/.../Capability.java` (`rootPeer.equals(localPeer) &&
verifyMultiSigRoot(…)`). Tests:
`haskell/test/PD2Spec.hs` — *"§1.4: a MULTI-SIGNATURE root never relaxes Dimension 4"* with
all three cases; `swift/Tests/…/PD2Tests.swift` —
`testQuorumVerifiesLocallyButIsRefusedInTheTargetFrame` +
`testSingleSigTargetMintedCredentialDoesRelax`.

**ORDER.** With R7, same change. R7 without R8 **opens** the hole.

## R9 — Compute the Dimension-4 relaxation a target-minted credential earns, fail-closed on every clause

**RULE.** A helper answers *"what `peers` scope does this credential relax Dimension 4 to,
if any"*. Every clause is required, and failing any one relaxes **NOTHING** — it is not an
error and does not refuse the dispatch:

1. `target_peer != local_peer` (nothing to relax otherwise);
2. `verify_chain_rooted_at(local, target_peer, …)` returns ALLOW — i.e. chain valid, root
   granter resolves to the **target**, not a multi-signature root (R8);
3. the credential is **not revoked** (check `/{local}/system/capability/revocations/{hex}`);
4. the **leaf `grantee`** resolves to an identity whose peer-id is the **local** peer;
5. the credential carries at least one grant entry.

The relaxation value is that grant entry's `peers` scope, **or `{include: [target_peer]}`
where `peers` is absent** — absent means the granter, which is the ordinary reentry shape
*"you may dispatch back to me."*

**SPEC.** §1.4: *"**The presented credential MUST be verified as follows, or it is
forgeable.**… The capability **chain's ROOT** `granter` resolves to the **target peer's**
identity (§3.6); the **leaf's** `grantee` resolves to the **local peer's** identity; it is
**valid** — not expired, not revoked, chain-verified (§5.5…); and its own `handlers`,
`operations`, `peers` and `resources` dimensions authorize the request (§5.2). **A credential
failing any of these is not presented authority**, and the sub-dispatch is decided on the
handler's grant alone, unrelaxed."*

And on why the absent-`peers` default must be the **target**: §1.4 (`0.8.2.18`) — evaluated
in the dispatcher's frame instead, *"§5.2's Dimension 4 default for an absent `peers` field
resolves to `{include: [the dispatcher]}` and is tested against a target that is not the
dispatcher — **so the arm refuses every credential it exists to accept**, a target-minted
grant ordinarily carrying no `peers` field at all."*

**SITE.** Capability module. **Return the pair `(relaxed?, scope)`**, or a nullable scope with
a separate "did it verify" signal — a lone scope return collapses *"relaxes to the target"*
(a legitimate `null`/absent result) into *"relaxes nothing"*, which is the absent-vs-present
conflation in the direction that **refuses a valid reentry**.

**EVIDENCE.** Two tests that a grep cannot substitute for: *"a credential whose signature
does not verify relaxes NOTHING (not an error)"* and *"a credential granted to SOMEONE ELSE
relaxes nothing"* (both in `haskell/test/PD2Spec.hs`).

**SEEN IN.** `ruby/…/capability.rb`:874 `target_minted_peers_relaxation` (returns
`[verified, scope]`). `java/.../Capability.java` `targetMintedPeersRelaxation`.
`swift/…/Capability.swift` `targetMintedPeersRelaxation`.
`python/…/peer/capability.py`:893. In `typescript` it is inlined in
`authorizeOutboundSubDispatch` and the pair collapses to `relaxTo: Scope | null`.

**ORDER.** After R6, R7, R8, R11. Before R10.

## R10 — The four-dimension gate: `check_permission` before the sub-dispatch leaves the peer

**RULE.** For each grant entry in the executing handler's own grant, in the **local** frame:

1. Dimension 1 — `handlers` matches the **peer-relative** target pattern (R3), **path**-kind
   matcher;
2. Dimension 2 — `operations` matches the operation name, **id**-kind matcher;
3. Dimension 3 — `check_resource_scope` passes for the resource target
   (`system/handler/{relTarget}`), both frames local;
4. Dimension 4 — `peers` matches `target_peer`, where an **absent** `peers` scope defaults to
   `{include: [local_peer_id]}` and is **still checked**; **or** the R9 relaxation matches
   `target_peer`.

Allow on the first entry that passes all four; otherwise refuse. **The relaxation is
consulted only at step 4 and only after 1–3 have passed.**

**SPEC.** §1.4, *The enforcement point* (`0.8.2.17`; corrected `0.8.2.19`): *"An
implementation **MUST** evaluate `check_permission` **before a locally-originated sub-dispatch
leaves the peer**, with all four dimensions applied and `target_peer = extract_peer(uri,
local_peer_id)`. **There is one gate and one exemption:** The executing handler's grant is
the gate, on all four dimensions (§6.8). A valid credential minted by the TARGET peer relaxes
Dimension 4 — and only Dimension 4 — to the peers that credential covers… **The target
answers *where*; the handler's grant still answers *what*.**"*

On Dimension 4's default: *"A grant carrying no `peers` scope therefore defaults to
`{include: [local_peer_id]}` (§3.6) and is **still checked**… Implementations MUST NOT
conclude from the inbound path's invariant that the dimension is inert and MUST NOT skip the
check on an absent `peers` field; doing so authorizes a foreign namespace under a grant nobody
scoped for one."*

On the scope of the rule: §1.4 `[MUST]` (`0.8.2.18`, restated `0.8.2.19`) — *"the test is:
does this dispatch spend a handler's grant, or the peer's own root authority? Every outbound
dispatch that spends a handler's grant is in scope. **The common case is a body executing
under an inbound EXECUTE; it is not the test**"*. A timer, a subscription delivery and a
continuation advance are each in scope, *"which is why an implementation keyed on dynamic
extent (a thread-local current-grant) gets the caller-directed case right and misses
these."* A peer originating **as itself** is out of scope.

**SITE.** A pure capability-module predicate taking `(local, target_peer, handler_pattern,
operation, handler_grant, resource, relaxation)`. The store reads, clock and revocation read
belong to the caller.

**EVIDENCE.** ⛔ **The defect this rule closes is WIRE-INVISIBLE and the oracle does not see
it.** §6.8 says so in terms: *"the defect is wire-invisible, because both readings produce a
well-formed response and differ only in which authority was consulted."* The oracle's
`dispatch_outbound_reentry` check going green is **not** evidence; `tools/arc-probe`
explicitly files the PD-2 arm under `notDriven` (`tools/arc-probe/main.go`:520, :1589,
*"needs a second peer"*).

⭐ **The discriminating vector, and it is the only one.** §1.4: *"A check set MUST discriminate
a COMPOSE from a BYPASS: the two obvious vectors — both sources agree → allow, no source →
refuse — are exactly the two that pass a peer whose credential path bypasses the grant. The
discriminating vector is a **valid credential presented to a handler whose own grant does not
cover the request → MUST refuse**."* So the minimum test set is four:

| case | input | expected |
|---|---|---|
| COMPOSE | valid credential + handler grant covers | allow |
| **BYPASS** | **the SAME valid credential, an operation the handler grant does NOT cover** | **refuse** |
| AMBIENT | no credential, foreign target, grant names no peers | refuse |
| quorum | K-of-N-rooted credential (co-signed by the target) | refuse, and `relaxTo == none` |

**SEEN IN.** `ruby/…/capability.rb`:916 `check_outbound_sub_dispatch`.
`typescript/src/capability/permissions.ts`:346 `checkOutboundSubDispatch`.
`java/.../Capability.java`:1238. `python/…/peer/capability.py`:934.
`csharp/.../Permissions.cs`:369. `swift/…/Capability.swift`:943. Tests:
`haskell/test/PD2Spec.hs` *"one gate and one exemption (§6.8 confused-deputy)"* — all four
cases; `swift/Tests/…/PD2Tests.swift` `testComposeAllows…` / `testBypassRefuses…` /
`testAmbientArmRefuses…`; `prolog/test/spec0831.pl`; `cobol/test/pd2-test.cob`;
`ada/tests/run_peer_tests.adb`; `rust/src/peer/capability/tests.rs`;
`csharp/test/.../OutboundDispatchTests.cs`.

**ORDER.** After R3, R4, R5, R9, R11. **Must land with R14** — see R14's order note.

## R11 — Derive `target_peer` from the URI, with the connection's remote as the fallback

**RULE.** `target_peer = extract_peer(uri, local_peer_id)`. **Where that answers the local
peer** — because the uri arrived peer-relative — fall back to the **connection's remote peer
id**, which is the §6.11 reentry seam's actual destination.

**SPEC.** §1.4: *"`target_peer = extract_peer(uri, local_peer_id)`"*, plus the reason the
fallback is required rather than defensive: on a peer-relative uri there is no peer in it, so
Dimension 4 would be tested against the local peer and **pass vacuously** on the default
`{include: [local]}` — *"the exemption would then never be exercised and a bypass would read
as a compose."*

**SITE.** The `dispatch-outbound` handler body. **Not** inside the gate predicate — derive it
at the call site and pass it in; the predicate has no business knowing about connections.

**EVIDENCE.** A grep will not find this. Drive `dispatch-outbound` with a **peer-relative**
target over a live reentry connection and assert the refusal arms still fire; a peer with
the naive derivation allows everything on that input.

**SEEN IN.** `ruby/lib/entity_core/peer.rb` (`uri_peer == @peer.local_peer &&
ctx.conn.hello_peer_id`). `typescript/src/handlers/conformance-handlers.ts` (`uriPeer ===
local ? (ctx.connection?.remotePeerId ?? uriPeer) : uriPeer`). `java/.../Peer.java`
(`uriPeer.equals(localPeer) && ctx.conn().helloPeerId != null`).

**ORDER.** Before R9 and R10 (it is their input).

## R12 — The ambient arm carries NO `capability` field at all

**RULE.** The outbound-dispatch helper's authority parameter becomes **nullable**. On the
ambient arm the outgoing EXECUTE omits the `capability` field entirely. An **empty hash will
not do.**

**SPEC.** §5.2 — a present field resolving to nothing is an **unresolvable capability**, not
an absent one, and the two take different verdicts (`unresolvable_grantee` → 401 versus the
absent-capability path).

**SITE.** The handler-facing outbound-dispatch helper (§6.13(b) seam).

**EVIDENCE.** Behavioural, on the wire: an ambient `dispatch-outbound` must produce an
EXECUTE with no `capability` key. Observable by capturing the frame.

**SEEN IN.** `ruby/lib/entity_core/peer.rb`:917 `outbound_dispatch` (`capability&.content_hash`).
`typescript/src/dispatch/outbound-dispatch.ts` (`authority: OutboundAuthority | null`,
`capability: authority === null ? null : …`) and
`typescript/src/handlers/handler-abstractions.ts` (the doc comment stating the empty-hash
trap).

**ORDER.** With R1 (same signature change). Before R10's ambient test case.

## R13 — The refusal surfaces as `403 capability_denied`

**RULE.** When R10 refuses, answer **`403 capability_denied`**. Never a transport- or
gateway-class code (`503`, `502`, `no_outbound_seam`).

**SPEC.** `GUIDE-CONFORMANCE.md` §7a.1a — **not vendored**. Consistent with §8.3's
authentication-boundary rule as restated in §9.1: *"request-time `verify_request` DENY maps
to 403"*. Surfacing a transport class code launders an authorization verdict into a route
fault, and the ambient and presented branches then disagree about what the same gate decided.

**SITE.** The `dispatch-outbound` handler body, the refusal branch.

**EVIDENCE.** `grep -rn 'no_outbound_seam' <peer>` should show it reachable **only** for a
genuinely absent seam; the gate's refusal must carry `capability_denied`. Drive the BYPASS
vector and read the code, not just the status class.

**SEEN IN.** `ruby/lib/entity_core/peer.rb` (`Outcome.err(403, "capability_denied",
"outbound sub-dispatch not authorized by the handler grant")`, with the `503
no_outbound_seam` left for the seam). `typescript/src/handlers/conformance-handlers.ts`
(`Status.Forbidden, "capability_denied"`). Same string cohort-wide.

**ORDER.** After R10.

## R14 — Give the `dispatch-outbound` scaffold handler a NARROW own grant

**RULE.** At handler install, the self-issued grant bound at
`system/capability/grants/{pattern}` stops being unconditionally **empty**. It stays empty for
every handler that never dispatches onward, and for `system/validate/dispatch-outbound` it
becomes **narrow and specific**:

```
handlers   = { include: ["system/validate/echo"] }
operations = { include: ["echo"] }
resources  = { include: ["system/handler/system/validate/echo"] }
peers      = absent          # so Dimension 4 defaults to {include:[local]} and is checked
```

**SPEC.** §6.8 (`0.8.2.24`), as under R5: the grant *"is never absent"*, is the ceiling row 1
intersects against, and *"a handler with no valid grant does not run"*. The **narrowness**
requirement is `GUIDE-CONFORMANCE.md` §7a.1's scaffold contract — **not vendored** — and its
reason is a measurement property rather than a security one:

> With a **wide** grant, consulting it and skipping it give the same answer on every input, so
> the confused-deputy discriminator cannot fire and a **bypass reads as conformant.**

**SITE.** Handler registration / install — wherever the peer mints and binds the per-handler
grant. A pure `own_grants_for(pattern)` lookup keeps it a table rather than a special case.

**EVIDENCE.** `grep -rniE 'own.?grants' <peer>` names the function on 20 of 26 (the rest
inline it: `python` uses a `_OWN_GRANTS` dict, `peer/peer.py`:741/:766; `swift` uses
`Peer.ownGrants(for:)`, `Peer.swift`:158). The **stronger** check is that the grant is narrow:
read the bound entity at
`/{local}/system/capability/grants/system/validate/dispatch-outbound` and assert its
`operations` include list is `["echo"]` and not `*` or empty.

⚠ **An empty grant and a wide grant fail in opposite directions and both look fine.** Empty →
the gate refuses the legitimate probe and the smoke goes red immediately (loud, easy). Wide →
the gate accepts everything, the smoke goes green, and the BYPASS test cannot fire. The
second is the one that ships.

**SEEN IN.** `ruby/lib/entity_core/peer.rb`:898 `Peer.own_grants_for`, used at :1206.
`typescript/src/handlers/handler-registry.ts`:251 `ownGrantsFor`, used :80.
`java/.../Peer.java`:1559, used :1549. `csharp/.../HandlerRegistry.cs`:128, used :58.
`swift/Sources/EntityCoreProtocol/Peer.swift`:148–158.

**ORDER.** ⛔ **Land R14 in the same change as R10, never after.** R10 without R14 refuses the
legitimate reentry (empty grant) or is vacuous (wide grant); R14 without R10 is inert.

## R15 — Fix the peer's own smoke/probe to send the credential the TARGET minted

**RULE.** The peer's local smoke and any `dispatch-outbound` probe must mint the reentry
credential **by the target peer**, naming the dispatching peer as `grantee`, with a **narrow**
grant and **no `peers` scope** (so absent → the granter → "you may dispatch back to me"). The
**session capability is the wrong credential.**

**SPEC.** §1.4's Presented arm: *"a distinct capability minted **by the target peer**, naming
**this peer** as `grantee`."*

**SITE.** The peer's own test/smoke harness, not `src/`.

**EVIDENCE.** This is where the sweep found live defects: **two smokes had been passing the
session capability all along** — `granter` = the responder rather than the target, so under
R9 it relaxes nothing and the gate refuses. It had always been the wrong credential; nothing
checked until PD-2 landed. The probe's own comment admitted it was standing in *"to prove the
seam parses."*

**SEEN IN.** `kotlin/src/test/kotlin/org/entitycore/protocol/peer/SmokeTest.kt`
(`runReentryProbe` now takes `initiator` + `responderPeerId` and mints
`initiator.mintToken(responderPeerId, …)`). Also touched: `dart/test/smoke_test.dart`,
`php/tests/SmokeTest.php`, `elixir/test/peer_test.exs`, `haskell/test/Smoke.hs`,
`prolog/test/dispatch_outbound_probe.pl`.

**ORDER.** With R9/R10, or the peer's own suite goes red for the right reason and you will be
tempted to loosen the gate.

## R16 — Wire a local PD-2 test into the harness with a TESTED exit code

**RULE.** Add the four-case gate test (R10) plus the three-case quorum test (R8) plus the
`peer_relative_of` / `grant_path_for` unit tests (R3/R4) to the peer's own suite, and make
sure the harness **reads the exit code**.

**SPEC.** Not a spec rule — this is the keystone peer contract's *"a requirement of that kind
ships with its executable gate or it does not ship"* (`AGENTS.md`, `docs/CONTRACT-LAYERS.md`).
The rule it guards has **no wire-observable surface**, so a census cannot substitute.

**SITE.** `run-s3.sh` (or the existing test target it already invokes).

**EVIDENCE.** `prolog/run-s3.sh` is the reference and states the requirement in place:

> **THIS IS THE ONLY THING THAT MEASURES THE RULE.** … the oracle's `dispatch_outbound_*`
> checks going green is not evidence for it. … Deleting this step does not turn a number red;
> it **silently stops measuring a security rule.**
>
> **EVERY rc REACHES THIS CONDITION.** A step whose exit code is printed and not tested is a
> gate that cannot go red — the shape recorded on `smalltalk`, whose sibling make targets each
> printed their own "FAILED" verdict while nothing read it and the target exited 0.

`swift` took the other valid route: its tests live in the existing suite and
`run-s2.sh`'s `SWIFT_TEST_FLOOR` went `69 → 76`, so a silently-dropped test fails the floor.
**One of those two mechanisms, or the test is decoration.**

**SEEN IN.** `prolog/run-s3.sh` step `[3b/4]` + `prolog/test/spec0831.pl`;
`swift/run-s2.sh` `FLOOR=76`; `haskell/test/PD2Spec.hs` wired through
`haskell/test/Spec.hs`; `lean/Selftest.lean`; `cobol/Makefile` + `cobol/test/pd2-test.cob`.

**ORDER.** Last. Nothing else is finished until this exists.

---

# 2. Apply-order summary

```
R1  plural carriers ─────────┐
R12 nullable authority ──────┤  (one signature change)
R2  all-or-none ─────────────┘
R3  peerRelativeOf ──┐
R4  grantPathFor ────┴─→ R5  own-grant resolution, fail closed
R7  rooted-at chain verify ──→ R8  quorum refused in a foreign frame   (SAME change)
R11 target_peer derivation ──┐
R6  merged included bundle ──┴─→ R9  relaxation, fail-closed per clause
R10 the four-dimension gate ═══ R14 narrow scaffold grant   (SAME change)
R13 403 capability_denied
R15 fix the smoke's credential
R16 wire the test, read the exit code
```

Three pairs must not be split:

- **R7 + R8** — R7 alone opens the over-acceptance R8 closes.
- **R10 + R14** — R10 alone is either red (empty grant) or vacuous (wide grant).
- **R9 + R15** — the gate and the credential the peer's own harness sends.

# 3. One grep that answers "has this peer been swept"

```sh
for k in reentry_granters peer_relative_of grant_path_for \
         outbound_sub_dispatch rooted_at own_grants_for; do
  printf '%-24s %s\n' "$k" \
    "$(grep -rliE "${k//_/[_ -]?}" --exclude-dir=status --exclude-dir=reference \
        --exclude='*.md' "protocol-generator/$1" | wc -l)"
done
```

Measured over all 46 trees, the split is clean but **it is not six-versus-zero** and the
recipe says so rather than rounding it:

| hits | peers |
|---:|---|
| **6** | `c` `common-lisp` `cpp` `crystal` `csharp` `dart` `elixir` `haskell` `java` `julia` `kotlin` `lean` `nim` `ocaml` `odin` `php` `ruby` `rust` `typescript` `zig` (20) |
| **5** | `ada` `go` `prolog` `python` |
| **4** | `swift` |
| **3** | `cobol` |
| **1** | `node-red` (a vendored `node_modules` Python file), `unison` (one prose comment) — **both false positives** |
| **0** | the other 18 unswept peers |

The sub-six maintained rows are **naming, not gaps**: `cobol` spells R3 `cap-peer-relative`
(`cobol/src/capability.cob`:2339) and inlines R4; `python` uses a `_OWN_GRANTS` dict
(`peer/peer.py`:741) and `swift` a `Peer.ownGrants(for:)` for R14. So the threshold to act on
is **≥3 means swept, ≤1 means unswept, and anything between 3 and 5 means read the peer.**

Treat it as a **screen, not a verdict** — five of the sixteen rules above (R2's branch, R3's
conditional strip, R6's key discipline, R11's fallback, R14's narrowness) are invisible to it,
and R6's is invisible to the wire as well.

# 4. What the MANIFEST checklist predicted and the sweep did NOT do

`spec-data/v0.8.2.31/MANIFEST.md`'s *"changes a peer could have to act on"* enumerates eleven
candidate items, ordered by expected cohort cost. **Measured against the four sweep commits'
peer diffs (14 204 lines): `0.8.2.29` is cited zero times, `0.8.2.30` zero times.** Every
`0.8.2.31` citation in those diffs is about §1.4's PD-2 gate or §9.1's floor-row correction as
the *reason* the PD-2 work was done. Section-citation tally across the whole sweep diff: §1.4
× 429, §6.8 × 241, §7a.1 × 129, §5.5 × 78, §6.11 × 67, §5.2 × 61, §3.6 × 44, §7a.2a × 43,
§9.1 × 3.

| MANIFEST item | in the sweep? | evidence |
|---|---|---|
| `resolve_peer_scope` (§5.2, `.29`) — §1.5 FORM canonicalization of the `peers` dimension, unresolvable `include` dropped / unresolvable `exclude` refuses the grant | **NO — 0 of 46** | `grep -rniE 'resolve[_ -]?peer[_ -]?scope'` over all 46 trees returns **nothing**. Matches `CONFORMANCE-MATRIX.md` fn ¹⁴(a) |
| §9.1's authority-selection floor row corrected (`.31`) — caller's capability **AND** the handler's grant, **both** must pass | **effectively NO — comment only** | `grep 'check_path_permission\|checkPathPermission'` over the sweep diff returns **nothing**. The one change is `rust`'s justification comment: the *code* already carried the pair from the earlier `0.8.2.25` sweep, and *"the reason written beside it was a superseded one"*. **Verify per peer rather than assuming** — the listing filter and `check_path_permission` were the `0.8.2.25` sweep's work, so an unswept peer may be missing the behaviour as well as the comment |
| §6.2/§6.5/§6.7 — `501` reachable only **after** `check_permission`, so unauthorized-and-unimplemented is `403` (`.30`) | **NO** | no diff touches the ordering. The six `unsupported_operation` lines in the sweep diff are unrelated dispatch arms. Fn ¹⁴(f): the `go` vanguard passes the candidate oracle's `undefined_op_unauthorized_is_403_not_501`; the cohort is **unknown until driven** |
| §4.11 — where the close is a CHOICE it is bounded: MUST NOT close while any admitted request is in flight (`.29`) | **NO** | one incidental `in-flight` hit, in unrelated context. Fn ¹⁴(d) |
| Tag policy at **ANY nesting depth**, tag **55799** a member (`.29`) | **NO** | `55799` × 0, `nesting depth` × 0. This is `tools/pa-probe`'s `D5` arm. Fn ¹⁴(e) |
| §4.6 step 3 tests the **BINDING**, not the FORM — a non-canonical but well-formed `peer_id` decoding to the presented `public_key` MUST NOT be `401 identity_mismatch` (`.29`) | **NO** | `identity_mismatch` × 0 in the sweep diff. Fn ¹⁴(c) |
| §3.6 — a `peers:` IdScope value is **FLAT** (bare Base58 or bare `*`, never a path), and rule 4 canonicalizes a RECEIVED pattern at comparison (`.29`) | **NO** | the three `IdScope` hits are Haskell's scope-**kind** argument inside the new PD-2 code, not the value grammar |
| `peer_id` is **NOT a field** on `system/peer` (`.29`) | **not in the sweep, and already true** | `not a field` × 0. The MANIFEST records this as already implemented (`tools/put-probe`, 2026-09-07) — upstream catching up to the cohort. **Verify rather than assume** on a peer you are bringing up |
| §4.2's `ping` is an EXAMPLE, not a core operation; unimplemented → `501`, and `400 invalid_request` is NOT conformant (`.30`) | **NO** | every `ping` match in the sweep diff is inside `skipping` / `mapping` |
| §4.7's half-open `ping` is `409`, premise corrected (`.30`) | **NO** — and the **outcome was already right**; only the stated reason changed, so there is no peer cost | — |
| §9.1 rows NAME their normative home (`.31`), + four `.23` rules gain rows | **NO peer cost** — a document rule about the floor's own prose | — |

**The honest headline.** A `0.8.2.31` `spec_pin` means **SWEPT to `.31`, not implementing every
`.31` rule.** The sweep implemented four rules — §7a.1's plural carriers, §7a.2a's merged
bundle, §6.8's narrow scaffold grant, §1.4's PD-2 gate — **whose revision stamps are
`0.8.2.17`–`0.8.2.19`**. It was a backlog sweep of rules the cohort had been behind on,
occasioned by `.31`'s discovery that §9.1's floor row had published a superseded discriminator
for eight revisions. Six `.29`/`.30`/`.31` behaviour items remain outstanding cohort-wide;
**none is gated by the pinned 778-check set**, so a `778 · 0F` row is silent about all six.

# 5. What the vanguard commit is not

`4407e8d1` ("vanguard") is listed with the sweep and touches `go` + `python` plus seven
re-touched peers, but **its `go`/`python` source diffs are a different rule set**: they cite
`0.8.2.20` × 6/5, `.21` × 10/7, `.24` × 13/11, `.25` × 8/14 and **no `.26`–`.31` at all**. The
two clean-room peers were deliberately held out of the earlier `0.8.2.25` cohort sweep to
preserve independence, and this commit is their catch-up: §3.3's effective-targets ladder and
the two-empties discriminator (`_effective_targets` returning `None` vs `[]`), §6.3's listing
filter and `check_path_permission` at the tree handler, §4.11's pre-admission refusal
classification split (`TagRejectedError` keeping `non_canonical_ecf`, `HashMismatchError`
taking `hash_mismatch`, everything else `invalid_request`), and §4.10(a)'s oversize frame
becoming an emitted `413` rather than a bare close.

**Do not read that commit as the `.25 → .31` recipe.** It is the `.20 → .25` recipe, applied
late to two peers. If you are bringing up a peer that is **also** behind on `0.8.2.25`, read
`4407e8d1 -- protocol-generator/python/src/` — it is the most legible transcription of that
earlier arc in the tree.

# 6. Verifying the change did not move a number

`tools/sweep-verify.py` is the per-peer half of the sweep verification standard: run both
check sets, diff **per check**, and refuse a vacuous comparison. Its three assertions are
there because its predecessor could not fire any of them:

- **denominator non-zero** — a diff over an empty check map prints *"0 moved"*, the same string
  a clean run prints;
- **`budget_exhausted` scanned over the RAW TEXT** — a starved run files whole categories under
  `skipped` and its P/W/F/S is a floor, not a result;
- **name coverage ≥ 90 %** — below that the diff is measuring a schema change, and *"everything
  moved"* and *"nothing moved"* are both meaningless.

Its severity map is keyed by `(category, name, ordinal)` and not by `name`: a 778-check report
collapses to **740 distinct names**, so 38 checks share one and a `name`-keyed dict silently
drops all but the last.

```sh
tools/sweep-verify.py --pinned <peer>              # vs the peer's TRACKED report
tools/sweep-verify.py --candidate <report.json>    # a candidate-oracle report
tools/spec-pin-gate.py --since <sweep-start>~1     # the SET DIFFERENCE: which peers no commit touched
```

The set-difference run is the control that matters when a sweep closes. A sweep run
tranche-by-tranche measures each peer as its tranche lands, so **a peer that no tranche touched
is measured by nothing and appears in no tranche's report** — which is how `fortran` and
`unison` published a false `0.8.2.25` for a day.
