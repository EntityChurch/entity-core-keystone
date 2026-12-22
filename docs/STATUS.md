# entity-core-keystone — status

_Updated: 2026-12-22 · oracle pin: the 1097-check set `a708c097…` (the 9 peers at `0.8.5`) · spec snapshot vendored: **`v0.8.5`** · spec snapshot implemented: **`0.8.5`** on 9 (the 5 M1 peers, `python`, `c`, `rust`, `java`), **`0.8.2.31`** on the other 37. Entries below this line are dated and record the state on their own date; `CONFORMANCE-MATRIX.md` is the current per-peer state._

> **Two spec facts, deliberately apart.** The vendored snapshot is what peers are WRITTEN against; the ORACLE pin is what turns a row red, and it moves on its own schedule. One released text is vendored, pinned by digest, and moving the pin deletes the old copy (2026-12-03). `spec_pin` is gated per peer (`tools/spec-pin-gate.py`).
>
> ⚠ **A `0.8.2.31` pin means SWEPT to `.31`, not that every `.31` rule is implemented.** Six behaviour items are outstanding cohort-wide and **none of them is gated by the pinned 778-check set**, so a `0F` row is silent about all six: `resolve_peer_scope` (0 of 46 name it; not driven), §7a.1b's per-call `deadline_ms` `[MUST]` (**0 of 46** — a wire field, so the name IS the property), §4.6 step 3's binding-not-form test, §4.11's bounded close, tag policy at any nesting depth (`pa-probe` `D5`), and `501`-only-after-`check_permission` (a confidentiality property; the `go` vanguard passes the candidate oracle's check for it, cohort unknown until driven). Enumerated per item in `CONFORMANCE-MATRIX.md` footnote ¹⁴.

## 2026-12-22 (later): the oracle moves to `entity-core-go`'s release build, 1095 → 1097, and none of the nine fails

**Where things stand.** The nine peers built to `0.8.5` are re-measured at the oracle `entity-core-go`'s release is cut
from, so the oracle behind these numbers is one a reader can obtain. The set grows by two checks, both on delegated
minting: a handler registration under a chain with no delegation left is refused and writes nothing, and a mint
request whose `ttl` is past the range is admitted. Both pass at all nine. `go` 630P/330W/0F/137S, `haskell`
635/325/0/137, `lean` 637/323/0/137, `ocaml` and `swift` 636/324/0/137; `java` 618/328/0/133, `c` 617/329/0/133,
`python` and `rust` 611/335/0/133 (these four execute 1079 of the 1097). No category was cut short by the time budget.
The M1 restart measurement holds at all five, and the five pass their source-tree checks. One recorded run at `swift`
failed `session_layer/core_preadmission_multiplex_inflight_survives`, a check that races its own in-flight witness
under load. It passed on the other two runs at this oracle, the recorded re-run passes, and a fix to the check is
with its author. The nine share one generation process: this is consistency across the cohort, not independent
confirmation.

## 2026-12-22: all nine current peers are built to `0.8.5`, and none fails a check

**Where things stand.** Tier M1's `go`, `haskell`, `lean`, `ocaml` and `swift` and `java`, `python`, `c` and `rust` are
built to the `0.8.5` text, the core's next release (the cut of `0.8.4.20`, whose text it repeats under the released number), and each is measured at the 1095-check
set with no FAIL: `go` 628P/330W/0F/137S, `haskell` 633/325/0/137, `lean`, `ocaml` and `swift` 634/324/0/137; `java`
616/328/0/133, `c` 615/329/0/133, `python` and `rust` 609/335/0/133 (these four execute 1077 of the 1095; they host no
signature-keep handler). No check is declared as a draft. The `0.8.4.18` and `0.8.4.20` texts are no longer vendored.

**What the text changed.** A `put` that removes a binding answers a `system/hash` of the all-zero hash, as a write answers
the hash it bound; it used to answer `{removed: true}`. A response to a request another identity authored carries the
responder's identity entity, so its caller can verify it under the key the request was addressed to. `lean`, `ocaml` and
`swift` built both today, the last three; the checks for both failed at each before and pass now. Four rules on handler
authority have no check in the core profile, and were checked by reading each peer: only `rust` and `python` have a handler that
dispatches to another in process, and both were changed on 2026-12-21; every peer matches a handler's serve bound on its
grants in the local frame. The nine share one generation process: this is consistency across the cohort, not independent
confirmation.

**Correction, the same day.** This entry first said those four rules have *no oracle check*. Three of them do, in the
oracle's `entity_native` category, which sits outside the core profile; two of the three arrive together, in one check,
with a later build of the oracle. None of them can measure these peers: each drives the rule through a compute-extension expression such as
`compute/apply`, which none of the nine evaluates, and every one answers `501 unsupported_operation` before the rule is
reached (tried against that later build). Our published matrix said the same and is corrected, and its headline, which
was a day out of date, is now checked against the per-peer rows on every lint.

**The keystone peer contract** is re-measured at `rust` and `python`, whose hosts changed with the new authority rules: both are certified, 23/23 required and 56/56 driver cases, and every planted defect is caught (19/19, 35/35).

**Also fixed.** Two container recipes that no longer built from a clean pull: one copied the C codec without the header
directory its build reads (now checked for every recipe), and the .NET peer pinned a CBOR library version with a published
advisory (moved to the patched release).

## 2026-12-21 (night): the peer contract re-measured — `rust` and `python` certified, `typescript` not

**Where things stand.** The keystone peer contract was re-run on today's code. `rust` and `python` are certified at the
current oracle pin: 23/23 required, 56/56 driver cases, and every named defect planted in a scratch copy was caught
(`rust` 19/19, `python` 35/35), both on the session wire. `typescript` is not certified. It is built to `0.8.2.31` and
was last measured at the retired check set, so its conformance does not hold at the current pin. Two of six runs
today also lost its event-consumer cases (49/56). Traced and fixed: two handlers registered in the same millisecond
received byte-identical grants, so one signature, and closing one handler removed it, which left the other's grant
unsigned. Six runs since are 56/56. `rust` and `python` removed the same signature at in-process close, though not at
the wire `unregister`; both now keep it, as the spec says, with a test each.

**What changed in the bar.** A conformance failure that tests a proposal not yet in the spec, declared for that peer,
no longer blocks certification. It is still counted in the report, as `failed_declared_draft`. The certification is
now recomputed against the current pin on every check, so one made before the pin moved stops verifying when it does.
Until today it was not, and all three earlier certifications had gone stale without any check noticing.

## 2026-12-21 (later): the five M1 peers are built to `0.8.4.18`, the delegated-mint rule included

**Where things stand.** Nine peers are built to `0.8.4.18`: tier M1's `go`, `haskell`, `lean`, `ocaml` and `swift`,
and `python`, `java`, `c` and `rust`, which caught up on 2026-12-21. The four measure 1077 of the 1095 checks (they host
no signature-keep handler): `java` 615P/328W/1F/133S, `python` and `rust` 605/335/4/133, `c` 611/329/4/133, each FAIL a
declared draft. The other 37 remain at `0.8.2.31`. For M1: A capability's delegation
limits now bind every authority a peer mints because its holder asked: `request`, `configure` and `register` refuse a
mint the presented chain forbids, a minted token carries the depth that remains and expires within the chain's least
delegation lifetime, and a handshake under a configured policy entry is bounded by the chain that configured it. At the
then-current 1095-check set `80f570c5…`: `go` 624P/330W/4F/137S, `haskell` 630/325/3/137, `lean` 632/323/3/137, `ocaml` and
`swift` 631/324/3/137. Every failure is a check the pin declares by name, for proposals not yet in the text (three, and one
more at `go`). The ten checks for the rule pass at all five.

**One reading we decided.** Where a handler mints on its own behalf, the text bounds the mint by the caveats of the
caller whose request created the handler's authority. We read the chain behind a stored grant through every grant it
was minted under, not only the first, so a depth limit counts every handler in between. No conformance check can reach
an own-behalf mint, so each peer's own tests hold it. It is recorded as finding F370, with the wording it would take
to close it.

**The same reading at revocation, and three of our peers did not hold it.** Revoking a caller's token ends what was
minted under it. Measured with one test at each of the five: three peers ended the grant one handler down but left the
grants two and three own-behalf handlers down running on authority their caller had lost. All five now read every
grant in between, and the test fails on the old reading at each. Recorded as finding F371.

**One open question for the text.** Where a caller's `max_delegation_ttl` is so large that the mint time plus it does
not fit, the text gives two answers: its pseudocode with the overflow rule refuses the mint, and its own sentence says
the lifetime test passes by construction. Every implementation we read admits it, and so do ours. Recorded as F372.

**Next.** `java`, `python`, `c` and `rust` are brought to the 1095-check set and then to `0.8.4.18`.

## 2026-12-21: M1 re-pinned to the 1095-check set; the delegated-mint rule folded and is built next

**Where things stand.** The newest vendored text is `0.8.4.18` (vendored the same day, ahead of building it); the five M1 peers are built to `0.8.4.15`. They are measured at the then-current 1095-check
set `80f570c5…`: every failure is a check the pin declares by name (`tools/draft-rows.toml`), thirteen at four peers
and fourteen at `go`. Two rulings on the `0.8.4.15` text were built for it at all five: a malformed `deliver_token` is
refused with the other declared members, and an identity naming no key type answers `401` or `403`, never
`400 unsupported_key_type`. `java`, `python`, `rust` and `c` stay measured at the retired 1083-check set until they are
brought to the new one.

**What moved upstream.** The specification folded the delegated-mint proposal at `0.8.4.18`: the delegation limits of
a presented capability now bind every authority a peer mints because its holder asked, and a minted token carries the
depth and lifetime that remain. Ten of the declared checks are that rule. It is built next, peer by peer, each peer's
pin moving to `0.8.4.18` as it lands.

## 2026-12-13: a stable hold — nine peers current, 37 disclosed as behind, one re-pin left

**Where things stand.** The vendored text is `0.8.4.15`. Nine peers are built to it and measured at the then-current
1083-check set: every failure on those nine is a check the pin declares as testing a draft proposal
(`tools/draft-rows.toml`). The other 37 are written against `0.8.2.31`, and `CONFORMANCE-MATRIX.md` says so row by
row. **They will not be caught up in this release.** Keeping 46 implementations current with a moving specification
costs more than this project's budget. A peer at `0.8.2.31` is a documented state, not a defect report: its row says
what it was measured against.

**What is left before this repository holds still.** The specification's core line is closing to a stable cut. When it
lands, three things follow, once each: the folded text is vendored, the nine current peers move to the oracle at that
cut, and the whole cohort is measured once against it. That one cohort run matters because the oracle now delivers a
grant when it authenticates, and the 37 older peers have never been measured against that. After that, this repository
reports conformance against what is landed and does not chase drafts.

**Also this week:** a seed-policy file's `constraints` and `allowances` have a value shape (see `CHANGELOG.md`).

## 2026-09-27: the spec was released as `0.8.3` under us — vendored, measured at zero cost, and the pin vocabulary is now gated

**The `0.8.2` revision series closed and nothing on our side knew.** `entity-core-protocol` cut
`0.8.3` on 2026-09-22: the fourth component is a development-only marker and **the operator strips it
at a release cut** — their changelog says so in those words, and notes `0.8.0.x` was stripped at
`0.8.2` the same way. So `0.8.2.32` is the last four-component mark that will ever exist and `0.8.3`
**is** its text. Development resumes at `0.8.3.N`.

**`protocol-generator/shared/spec-data/v0.8.3/` is stamped** — the three normative documents copied
byte-for-byte from the released tip, each hashed from the source blob and compared before acceptance.
`ENTITY-CBOR-ENCODING.md` and `ENTITY-NATIVE-TYPE-SYSTEM.md` are **byte-identical** to `v0.8.2.31`
(established by digest, not by their `Version:` headers — the standing `F79` rule).

**The `.31 → 0.8.3` delta costs the cohort NOTHING, and that is an accounting rather than a
reassurance.** One file changed: 6 hunks, **32 added / 28 removed** lines. **26 of the 32 added lines
are exactly their removed line plus `**§X is the normative home and this row is a restatement
(0.8.2.32).**`** — proven by normalizing the clause away and matching the two sets, 26 of 26, **0
lines unexplained in either direction**. The remaining six: the version header, two `>` paragraphs in
§9.1's preamble, and three repaired cross-references in §"Envelope"'s `included` note (`§1057` was a
line number sitting in a section-number slot). **New `[MUST]` obligations: zero.** So there is no
`0.8.3` sweep, and `spec_pin` stays `0.8.2.31` on 26 rows / `0.8.2.25` on 20.

⭐ **`.32` is a self-application fold and it is OURS — `KS-87`/`F87`, filed 2026-09-16 and ruled the
day arch read it.** `.31` added the rule *a row that restates a rule stated elsewhere NAMES that
section as its normative home* and applied it to the two rows it was investigating; `.32` applies it
to the other 25. **The fold went further than our finding**, reaching a 26th row in §1.11 *Boundary
Conformance* — a second normative floor our ask never named. Recorded with the weight of a catch,
because it is a correction against us.

**Two vocabulary hazards a comparator cannot see, now gated in `tools/spec-pin-gate.py` (check 4 +
`CLOSED_SERIES`, 8 plants, all caught):**

- **`0.8.2.32` is LEVEL with `0.8.3`, not behind it.** As integer tuples `(0,8,2,32) < (0,8,3)`, so
  an un-normalized column reports a peer swept to `.32` as behind one swept to `0.8.3` — **a peer
  penalised for spelling.** Ordering now runs on a canonical form; the roster-vs-matrix equality
  check still compares the literal strings, because two copies of one fact that disagree on spelling
  are still drifting.
- **`0.8.2.33` and up are an ERROR.** Such a value names a revision that cannot exist *and sorts
  above `0.8.3`*, so left alone it silently becomes the cohort pin every other row is reported
  behind: the output would read as a 45-peer backlog caused by one typo.

⛔ **And the sentence in `AGENTS.md` naming the newest vendored snapshot is now gated against the
directory listing, because it has rotted TWICE** — it read *"`v0.8.2` is the current pin"* through
four snapshots and a cohort sweep, then held `v0.8.2.31` across a release that renumbered the spec.
Both times **every gated number was correct throughout.** That is the whole shape: a pin is a claim,
and the sentence stating it rots while the numbers hold. Second occurrence is this repo's promotion
bar, so it stopped being something a reader is asked to remember.

**Two of the six ungated `.31` behaviour items re-measured, with a control** — `deadline_ms` **0 of
46** and `resolve_peer_scope` **0 of 46 name it** (behaviour not driven; a peer could canonicalize
inline without the name, and that distinction is kept). *The first cut of this measurement walked
`protocol-generator/*/src/` and examined **41** of 46 — `swift` keeps source in `Sources/`,
`elixir`/`ruby`/`dart` in `lib/`, `prolog` in `prolog/`. The answer did not change, which is exactly
why it is written down: a sweep can be wrong about its population and right about its result, and
nothing in the output tells them apart. The re-run declares its exclusions and carries a positive
control — `capability_denied` reaches **44 of 46**, the two misses being the `rust-wasm` seams that
delegate to `../rust`.* ⚠ One of the six, **`501`-only-after-`check_permission`**, now publishes in
`0.8.3`'s notes under *"Changed in ways that can break an existing caller"*; our cohort state for it
is **`unknown` on 46 peers**, and closing it is ours.

**The arch channel is reconciled and stable, and that is now a two-sided claim.** Arch opened
`TRACKER-entity-core-keystone.md` on 2026-09-17 **on our own ask**, and their §5 Standing records that
nothing of theirs blocks them, that they are signed off on the design and not the measurement, and
that they owe — in their stated order — the `KS-40`…`KS-62` set, then a `.32` packet to us. **Their
channel finding explains the whole backlog: 14 of our 18 open asks were filed as `HANDOFF-TO-ARCH-*`
while their inbox gate globbed `ROUTING-*` under `docs/status/`.** They fixed the reader the same
session; the backlog had never been re-presented through it, so a packet doing exactly that is
drafted and **held** — their cadence rule is *route on a body of rulings, not because a session
ended*, and the send is the operator's call.

**All seven counterpart watermarks moved, and the method is the load-bearing half.** Every checkout
was verified current by `git ls-remote refs/heads/dev` against the remote — the claim a fetch
establishes, without writing to a sibling's tree. **Nothing addressed to us is dated after
2026-09-17 anywhere in the estate**; the whole ecosystem went quiet at the release boundary, and
arch's own `-17-a` calls itself *"the last ruling packet before release mode."* Three trackers
carried a stale note that a counterpart had no committed `docs/outbox/` — all three now do
(`entity-core-go` 130, `entity-system-generator` 43, `entity-core-formalization` 24,
`entity-system-conformance` 15). **`TRACKER-entity-system-conformance.md`'s watermark said `09-14`
while its own body recorded and closed their `09-16-a`** — the index understating what had been read,
which is the opposite direction from the usual failure and just as wrong.

### The peer catch-up: 20 of 20 pinned to `0.8.2.31`, and what the sweep actually IS

**Oracles built and anchor-matched** (`7aa6f3de…`, fingerprint `8261a033…`, check set `866ef058…`), and
the rig was proven before anything was touched: `python` re-measured **778 · 335P/336W/0F/107S**,
identical to its tracked report.

**Three peers moved `0.8.2.25` → `0.8.2.31`, each verified per-check rather than asserted:**
`rust-wasm`, `rust-wasm-wasmtime` and `node-red`, all **778 · 335P/336W/0F/107S with 0 of 778
severities moved**. They are the three peers whose protocol payload is *delegated*: `rust-wasm` and
its wasmtime twin compile `../rust` unmodified (their Makefile's target depends on `../rust/src/*.rs`,
so the inheritance is mechanical, not asserted), and `node-red` delegates the §6.5 dispatch engine to
the compiled TS peer, which its harness rebuilds unconditionally. Both parents are swept. The wasmtime
peer needed `make aot` — the plain `peer` target produces `peer.wasm` and its harness runs
`out/peer.cwasm`, so a `make peer` alone leaves the AOT artifact missing and the peer exits before
listening.

**Then two HAND-AUTHORED peers, swept by the recipe and verified the same way — `tcl` and `rexx`, both
`778 · 0F` with `0 of 778` severities moved.** Each landed all 16 rules with its own executed gate
(`tcl` 69 cases, `rexx` 55) and each was **plant-proven**: named defects in a scratch copy had to turn
named cases red — `tcl` 17 of 17 caught. **Then three more, measured the same way** — `sql` (16/16, 55
checks, plant-verified), `fortran` (15 + 1 N/A, 53 assertions, its own gate floor raised 18 → 71) and
`oz` (15 + 1 N/A, 40 cases, four per-dimension rows; `328P/343W/0F/107S`, matching its own baseline
exactly). The counter only moves on a verified census: a pin does not move on a worker's report.

**The last twelve closed on 2026-10-25, each measured the same way** — `forth`, `datalog`, `unison`,
`apl`, `pd`, `wasm-wat`, `smalltalk`, `turbowarp` and `io`, which had been swept in source from
reading alone and never run, and the three ISA peers `asm-x86_64`, `asm-arm64` and `riscv64`, which
had not been swept at all and were ported from the verified `wasm-wat` structure. Every one is
`778 · 0F` at the set it was last measured at, with **0 of 778 severities moved**. Each ran its own
gate for the first time and was planted until named cases turned red. Two of the eight read-only
sweeps did not compile or load as written (`smalltalk`'s test exceeded a Pharo method frame;
`wasm-wat`'s hand-laid test data overwrote its own hashes). The swept gate code itself was right
wherever it ran. What was wrong was the evidence. **On every peer measured for it — seven of seven —
deleting the check that a credential's root is the *target* turned nothing red**, because no test
fixture was minted by a third party. Each of those peers gained that case, and the recipe now
requires it. `io`'s earlier red census was host load against a 60-second idle close; on a quiet host
it measured `778 · 0F` like the rest.

The whole cohort now implements at least `0.8.2.31`. That is still a statement about one set of
vectors and one generation lineage — cohort-consistent, not independent convergence.

⛔ **And the recipe is the artifact the sweep is actually producing.** Sixteen peers swept against it,
and the first execution of the eight read-only sweeps, have returned **45 defects in the recipe
itself**, nine of them reached independently by two or more workers — most in its EVIDENCE tests rather than its rules, which is the failure that matters: a rule
whose test is inert certifies the absence of the thing it was written to find. The heaviest are a
URI-normalization rule that never stated its own ordering (so a peer silently keeps the peer segment,
and the correction's own replacement test does not catch it), a "narrow the scaffold grant" rule that
is a *create* rather than a *narrow* on any peer whose handlers were installed without one, a missing
bundle member without which a peer fails closed on every legitimate credential, and a "wire the exit
code" instruction that a shell pipeline silently discards — each indistinguishable, from the outside,
from correct behaviour. The sharpest single one: a scaffold grant minted **before** the peer derives
its identity is granted by all zeroes and signed by an unkeyed seed, so it satisfies the rule that
says the grant must never be absent, matches no caller, and refuses every outbound sub-dispatch with
a correct-looking `403` — while nothing fails at startup and nothing reports an error.

⛔ **AND THAT RULE EARNED ITSELF IMMEDIATELY. `io` passed 96 of its own cases and 29 of 29 planted
defects, and its census came back `314P/337W/20F` — which I reported as a regression, and it was not
one.** No crash: later checks answer in 2–3 ms on the same port, the harness's two stderr/exception
dump guards printed nothing, and the mechanism is `src/Transport.io`'s silent 60-second idle close,
committed a month before the sweep. The oracle holds ONE session and leaves it silent through the whole
concurrency phase; whether that crosses 60 s is host speed. A quiet re-run of the same swept code
scored `334P/337W/0F/107S`, **identical to io's committed pre-sweep row**. Detail and the three
discriminators: [`memory/CENSUS-AND-REPORTS.md`](agents/memory/CENSUS-AND-REPORTS.md).
⚠ **Measurement, not sweeping, is the bottleneck on this host — and it fails in two independent ways.**
`rexx`'s first census returned **737 of 778** with `budget_exhausted` seven times and four
`universal_address_space` checks simply absent, while its summary line still read like a result; it
verified clean at a **stated 25-minute budget** (517 s elapsed). `io`'s row is **VOID** here rather
than a result, and its pin is owed a quiet lane. The box runs 1.8–3.4× slower than the numbers those
per-peer budgets were calibrated against.

⛔ **AND THE SWEEP IS NOT WHAT ITS NAME SAYS. The `.25 → .31` arc did not implement the `.29`/`.30`/
`.31` rules.** Derived from the four sweep commits and checked independently: `0.8.2.29` and
`0.8.2.30` are cited **zero times** across them, and `resolve_peer_scope` appears in **0 of 46** peer
source trees. **Ten of the eleven items in `v0.8.2.31/MANIFEST.md`'s own "changes a peer could have to
act on" checklist appear in no swept peer's diff** — including `501`-after-`check_permission`, §4.11's
bounded close, tag depth, §4.6's binding-not-form test, flat `peers:` IdScope and `ping`-is-not-core.
What the 26 actually got is the **`.17`–`.19` arc**: §1.4's PD-2 gate on the outbound sub-dispatch
seam, §7a.1 plural reentry carriers, the §7a.2a merged `included` bundle, and the §6.8 narrow scaffold
grant — **16 rules, three pairs of which must not be split.** It was a *backlog* sweep, occasioned by
`.31` discovering that §9.1 had published a superseded discriminator for eight revisions.
⇒ So a `0.8.2.31` pin means **swept, not implemented**, exactly as this file already said — now with
the mechanism behind it. The recipe is written up at
`protocol-generator/shared/lifecycle/SWEEP-RECIPE-0.8.2.25-to-31.md`; it is **not** in `spec-data/`,
because that tree is a verbatim architecture-authored snapshot and a derived recipe has no business
there.

⚠ **The screen that separates swept from unswept is one grep, and it is clean: `reentry_granters`
(§7a.1's plural carrier, a wire field name) is present in all 26 swept peers and absent in all 20
unswept.** For the three delegating peers it lives in the parent, which is the inheritance claim
stated precisely. **The rule's own behaviour is NOT visible to the then-current 778-check set** — §6.8 says
the confused-deputy defect is invisible on the wire, and `arc-probe` files the PD-2 arm under
`notDriven` — so a green census proves *no regression*, never *the rule landed*. The discriminating
vector is a valid credential presented to a handler whose own grant does not cover the request, and
nothing in the pinned set sends it. The 20 will therefore end up on exactly the same evidentiary
footing as the 26, which is the goal and also the limit.

### The cold build ran for the first time since 2026-08-28 and found two broken recipes

**Final state: 45 of 46 images build from scratch. Four recipes were broken; three are fixed and
verified by rebuild, one is an open decision.** The first monolithic run was stopped deliberately after
~6.5 h (see the timing note below) and the rest were driven in named batches of five or six, each
taking two to four minutes — `KEEP=1` throughout, because the default prunes what it just built.

| image | mechanism | state |
|---|---|---|
| `datalog-toolchain` | exact pin on a library, macro sibling unpinned; a `Cargo.lock` the comment claimed and that did not exist | ✅ fixed, rebuilt **OK 44 s** |
| `cobol-toolchain` | a file moved between packages upstream; unversioned soname let the floating sibling win | ✅ fixed, rebuilt **OK 37 s** |
| `swift-toolchain` | the signing-key URL now serves gzip under `text/plain` with no `Content-Encoding` | ✅ fixed, rebuilt **OK 66 s** |
| `pharo-toolchain` | `…-stable.zip` is a rolling pointer and upstream republished it; **our digest caught it** | ⛔ **open — a supply-chain acceptance decision, not a mechanical fix** |

⛔ **`pharo` is the one thing this pass will not decide on its own.** `vm.zip: FAILED` is the digest
check doing its job: `https://files.pharo.org/get-files/130/pharo-vm-Linux-x86_64-stable.zip` now
serves different bytes (70,494,313 B, and a different sha256) than the pinned download. **The path publishes
only rolling names** — listed it: every Linux artifact there is `-stable` or `-latest`, with no
versioned or archival URL — so re-pinning means accepting a new 70 MB VM binary sight-unseen, and it
will rot again at the next republish. That is the same class the Koji migration exists to remove, and
this upstream offers no immutable coordinate to migrate to. **Recorded as a disclosed limitation
rather than papered over by chasing digests.**
⬜ *`dart-toolchain` also fetches through a URL containing `stable`, and it is NOT this problem: the
path pins an exact version (`3.11.6`), so the artifact is immutable and the word is a channel name.
That distinction is why no "flag rolling URLs" gate rule was added — it would cry wolf on `dart`, and a
control with a known false positive trains people to ignore it.*

⛔ **`datalog-toolchain` — FIXED and verified the same session (rebuilt: OK in 44 s).**
`cannot find function run_rule in module ascent::internal`, with **not one byte of the recipe
changed** — the registry had. The crate pins `ascent = "=0.8.0"`, an exact pin on the **library**,
and nothing pinned `ascent_macro`: cargo paired a newly-published macro 0.8.1 with the 0.8.0 library
and the `ascent!` expansion referenced a symbol that exists only in 0.8.1. **The crate's own comment
claimed the closure was handled** — *"Cargo.lock (full transitive pin) is generated at build and
recorded at S2"* — and **no `Cargo.lock` existed in that directory**, while the selftest's fallback
arm re-resolved everything from crates.io on every cold build. The lockfile is now committed
(ascent, ascent_base, ascent_macro all at 0.8.0) and both arms build `--locked`. **A claimed
lockfile is not a lockfile**, and the tree already did this correctly one layer down: the same
Containerfile does `cargo fetch --locked` against the *peer's* real lock.

⛔ **`cobol-toolchain` — FIXED and verified (rebuilt: OK in 37 s). A third rot mechanism, and the
pin group was "complete" by the audit's own definition.**
*"file `/usr/bin/cobcrun` conflicts between attempted installs of gnucobol-3.2-8.fc43 and
libcob-3.2-11.fc43."* The recipe pins `gnucobol 3.2 8.fc43` and never mentions `libcob` — it did not
have to, because at `-8` that file lived in `gnucobol`. Between `-8` and `-11` Fedora moved
`/usr/bin/cobcrun` into the separate `libcob` package, and because gnucobol's dependency on libcob is
an **unversioned soname**, dnf satisfies it from the rolling repo at the newest NVR — so the pinned
package and the floating one own the same path. **Nothing in the recipe changed; the sibling's file
layout did.** Beside the two mechanisms `cold-build-gate.sh` documents (an NVR vanishing, a base tag
republished), this is the third. Closed by pinning `libcob` at the same NVR.

⛔ **AND CHASING THAT FOUND THE REAL DEFECT: ONE PARSER MADE BOTH PIN AUDITS LIE, IN OPPOSITE
DIRECTIONS.** `tools/koji-pin.py` parsed recorded pins with a single `re.search` per logical line —
but every recipe fetches several packages in one `RUN`, and every such line opens
`chmod +x /usr/local/bin/koji-fetch.sh &&`, so **the first match was the chmod's argument** and the
tokens captured as (source, version, release) were `&&`, `koji-fetch.sh`, `gcc`. Measured parse-only
over the live tree: **0 of 98 recorded RPM pins across 16 images landed in a well-formed group.**
From that one cause:

- **`verify` was false-RED on every pin in the tree** — building `…/&&/koji-fetch.sh/gcc/…`, getting
  404s, printing `GONE` for all 98 with the mangled NVR visible in the message. An audit that screams
  about everything is read as broken and stops being run, which is how it survived.
- **`closure` was false-GREEN** — its `resolve_url` guard returned None and it `continue`d, printing
  *"0 incomplete pin group(s)"* **after examining nothing.**

**Repaired: iterate every invocation, VALIDATE the parse rather than trust position, and assert
`examined == recorded` against a count taken by a different code path.** After the repair `verify`
reports **98 of 98 checked, 0 bad** — green for the first time.

⛔ **And the repaired `closure`, driven across the tree, found 18 INCOMPLETE pin groups on 7 images
that nothing had ever reported** — 101 pins examined of 101 recorded: `ada` 4, `riscv64` 3, `cpp` 3,
`asm-arm64` 3, `c` 2, `asm-x86_64` 2, `nim` 1. **Every one is latent rot**: the images build today
because dnf can still satisfy the unpinned sibling from the rolling repo, and each turns into
`nothing provides X = <the NVR you pinned>` the day that repo moves — which reads as rot and is not.
The dominant misses are the ones no reader would guess from the pin list: **`cpp` and `libgomp` (5
images each, required by the pinned `gcc`)** and **`cmake-data`/`cmake-filesystem` (4 each)**. All 18
are now pinned at their group's own NVR with digests fetched from Koji, and `containers-gate` is
green across all 46 recipes.

⚠ **THE CLOSURE IS A FIXPOINT AND ONE PASS IS NOT THE ANSWER — 18 → 2 → 1 → 0 over four passes,
closing at 133 pins examined of 133 recorded, which is the first time this tree's RPM closure has been
complete.** Each package you pin
brings *its own* version-locked requires into scope for the first time: pinning `glibc` surfaced
`glibc-common`, pinning `clang-libs` surfaced `clang-resource-filesystem` and `llvm-libs`, pinning
`llvm-libs` surfaced `llvm-filesystem`. **Every pass is honest and none of them is the size of the
job.** Run it to zero; a single pass tells you about one layer of a graph.

⛔ **A third cold-build failure surfaced in batch two — `swift-toolchain` — and it is the sharpest of
the three. FIXED, rebuilt OK in 66 s.** `gpg: no valid OpenPGP data found`, *after* the tarball's own
sha256 passed. `https://swift.org/keys/all-keys.asc` now answers **200 `text/plain` with gzip bytes**
(magic `1f 8b`) and **no `Content-Encoding: gzip`**, so curl does not decompress and `gpg --import` is
handed a compressed stream. Nothing rotted and no pin moved: an upstream CDN changed how it serves a
file whose name still ends `.asc`. Three lessons, and the third has teeth:
**(1)** `curl … | gpg --import -` with no `pipefail` reports a curl failure as gpg's exit 2, which
sends the reader to the wrong end — it sent me there. **(2)** A 200 is not the content you asked for:
my first diagnostic fetched the URL, counted 12,782 bytes and called the key fine; the bytes were
gzip. **(3)** ⛔ **The trust anchor was the one download in that image with NO pin** — the tarball had
a digest *and* a signature, while the key that signature is checked against arrived over the network
with nothing asserting what it was, so the signature was worth today's DNS. Now pinned by the sha256
of the decompressed armored keyring (21,975 B, 10 keys).
⚠ **`containers-gate` scored that fetch as verified, because its unit is the logical LINE** — the same
`RUN` carried `sha256sum -c` and `gpg --verify`, so one verified download laundered the others.
**Measured before touching the gate: exactly one line in the tree fetches several URLs under a single
verification, and it is `apl`'s `curl A || curl B || curl C` mirror fallback for one artifact**, where
one digest is correct. So the rule holds in practice and its *scope* is the thing to remember: it asks
whether a verification exists on the line, never whether every fetch on it is verified.

**Verified by rebuilding, not by reading: 6 of the 7 patched images built from scratch, 0 failed** —
`ada` 34 s · `asm-arm64` 70 s · `asm-x86_64` 19 s · `c` 22 s · `cpp` 39 s · `riscv64` 30 s, about
3.5 min for the six, which is also the measurement that says the earlier 6.5 h was almost entirely one
image. **`nim` is the seventh and is verified differently, stated plainly rather than folded in:** a
full rebuild is 5 h 40 m, and the expensive step (Nim from source) sits *after* the layer that changed,
so a cached rebuild would not have avoided it either. Instead the **pin layer alone** was extracted to
a generated probe Containerfile and built `--no-cache` — which is exactly the thing that changed, and
it succeeds. That is weaker than the other six (it does not prove the whole image still builds) and it
is recorded as weaker.
⬜ *This entry previously said `closure` missed cobol because "a control keyed on what you declared
cannot see what you omitted." That was written before the audit was run. Run, the truth was worse —
it had examined nothing at all — and the cobol shape is outside its question for a third reason:
`gnucobol`'s soname dependency is not version-locked, so the repaired audit still does not see it.
The control for the control failed too: the first `recorded_pin_count` counted `FROM …@sha256:` as a
pin, so every image read as short by one and sent me hunting a parser bug that was not there.*

⚠ **`make images-cold` is not a 35-minute job, and `AGENTS.md` said it was.** On a 12-core / 15 GiB
host under unrelated load, 28 images took **~6.5 h** and **`nim-toolchain` alone took 20,401 s —
5 h 40 m.** Nothing was wrong; the estimate was a property of one host and was stated as a property
of the gate. Corrected there, with the operational half: **named batches, and `KEEP=1`.** A
monolithic run also competes with the census for the same cores, and a starved peer reads as a peer
defect.

⇒ **This is our own half of `entity-system-conformance`'s `X11`** (*"10 peers and 3 toolchain images
do not build on a fresh machine"*) beginning to be answered with a list rather than a count: **2 of
the first 28 fail, one already closed.** The remaining 18 images are owed, in batches.

### The catch-up starts with the instrument the backlog was missing — `pa-probe` `D8`

**The `.25 → 0.8.3` gap, decomposed rather than counted.** 230 added / 64 removed lines in the core
protocol, 35 added lines carrying `[MUST]` — but 32 of the added lines are a removed line *extended*,
so the genuinely-new text is 200 lines carrying **29** new `[MUST]`s, and reading them, most are
normative-home declarations. **Roughly 10–11 are behaviour-bearing, and 6 of those are the items
outstanding cohort-wide anyway**, so the 20-peer-specific gap is about **4–5 rules**: flat `peers:`
IdScope, `ping` unimplemented → `501` not `400`, `400 non_canonical_ecf` not conformant on the framing
arm, `400 hash_mismatch` at the decode boundary, and BROAD-RESULT default → `400 path_required`.

⚠ **And on every instrument we own, the 20 measure identical to the 26** (2026-09-17: census 46/46
`0F`, `arc-probe` all 46, `pa-probe` 46 reported / 43 at 0 of 6). So this backlog is real and
**ungated** — nothing turns red while it sits, which is the condition under which it rots.

**§4.11's bounded close had no instrument at all, and now it does.** `pa-probe` gains
**`D8_admitted_request_in_flight_at_the_refusal`**: an admitted EXECUTE and a forbidden-tag frame
**pipelined in one write**, because the obligation exists only while something is outstanding and a
probe that waited for the first answer would dismantle its own antecedent.

⭐ **The grading is the design, and it avoids this repo's most expensive recurring trap — an
instrument whose input shape only one architecture can satisfy.** A strictly sequential peer answers
frame 1, refuses frame 2, and at that moment **nothing admitted is outstanding**, so closing is
conformant *in the rule's own words*. An arm graded on *"did it close"* would redden every
single-threaded peer in the cohort and call it a spec violation. The discriminator is the narrower one
the rule states — **did the ADMITTED request get its response** — with a distinct verdict for D5's
drop (counted there, not twice) and an explicit `inconclusive` where neither frame was answered, since
that removes the antecedent rather than failing the rule. Correlation is by `request_id`, never by
arrival order: a demultiplexing peer may answer the second frame first.

⚠ **`N of 6` and `N of 7` are not comparable.** The owed count is derived from the arms, so it moved
when `D8` landed; every committed per-peer report and every published *"0 of 6"* predates it. Same
rule as a check-set digest, same reason. *(Also corrected here: two present-tense lines in this file
still called `pa-probe` a six-arm probe.)*

*(The probe compiles and vets clean — measured in a container, because there is no host Go. A first
attempt reported `BUILD+VET OK` from a shell where `go: command not found` twice and an `&&` fired off
a successful `head`: a vacuous green produced while adding an instrument whose whole subject is
vacuous greens.)*

**Unchanged by any of this:** all 46 peers at `778 · 0F`, the oracle pin, the matrix, every axis. No
peer source moved.

## 2026-09-17: the doc standard, adopted — `AGENTS.md` is 508 KiB → 26 KiB and nothing was deleted

The 2026-09 ecosystem doc/memory/routing standard is in force here. The headline is a byte count and
the headline is not the point: **`AGENTS.md` was 508,792 B against a 30,720 B budget because it was
the only file whose name invited a session to put what it had just learned somewhere.** Cutting it
would have been the wrong move and the standard says so — one fleet sibling cut its own from 4,663
lines to 289 and was back to 5,037 twenty-one days later, because nothing had changed about where a
session puts a finding. **The fix is a destination, not a cleanup.**

**[`docs/agents/memory/`](agents/memory/INDEX.md) — thirteen files, one per part of the system, all
published.** Split on the existing entries and **moved, not rewritten**: every one of the 171 entry
bodies was verified present verbatim in the new tree before the old one was cut, plus 12 blocks
relocated out of the setup, build and boundary sections (those were carrying memory inline, which is
why the lessons move alone only reached 64 KiB). Each file opens with an ***Arrive here when*** line,
because a reader arrives with a symptom rather than a filename, and `AGENTS.md` now routes by symptom
instead of carrying the content. **They publish deliberately**: this is the durable answer to *"we
implemented one protocol in 46 substrates, what did that teach"*, it is the same material this repo
already published inside `AGENTS.md`, and undeclared it would be stripped at a cut.

**The promotion question is asked next, not during the split** — *could a test, a lint rule or a gate
make this impossible instead of merely documented?* Mixing a move with a rewrite turns a two-hour job
into a week and arrives unreviewable. Most entries already name their enforcement point; several of
`make lint`'s gates started life as one of them.

**`docs/outbox/` — 46 packets, never declared canonical**, because routing is
internal and publishing the corpus is the expensive mistake. Old `HANDOFF-TO-*` names are **not
renamed**: they are cited by dated records elsewhere, and back-editing a dated snapshot destroys its
value as evidence of what was believed then. Our addressable name is stated in `AGENTS.md`.

⭐ **The watermark scan returned a packet on its first run, and the fetch is the load-bearing half.**
Each tracker now carries *"Last read X's outbox through `<date>`, at `<ref>` @ `<sha>`"*. Scanning
seven counterparts at `origin/dev` surfaced `entity-system-architecture`'s `ROUTING-2026-09-17-b`,
addressed to us and dated that day — §5.3a folded and **binding now**, the disclosure analyzer built,
**nothing asked of us**, and our `F88` closed by being acted on rather than answered. **Two
counterpart checkouts were behind `origin/dev`**, which is precisely the hazard the convention names:
a checkout you have not pulled lists nothing new and looks exactly like a clean scan, after which the
watermark advances *past* packets never seen. And `git ls-tree origin/dev` is the right question, not
`ls` — several seats have an outbox on disk that has not reached their own tip.

⚠ **The set-difference control found two missing counterparts, and both had open items against us.**
Six seats keep a `TRACKER-entity-core-keystone.md`; we kept five. `entity-core-py` and
`entity-core-rust` — the two ground-up lineages — both track us and we had no file for either, so
every packet they addressed to us was **an absent row in an absent table**. Fourth occurrence of that
shape, and the control was already written down here and had not been run. Both trackers are open now
with their inbound recorded. `entity-core-py`'s standing note is carried verbatim because it is a
finding about **us**: they declined an arm on the ground that *refusing where a sibling accepts
partitions the cohort* — having polled two of three families. Our 46 peers already required the
field, so **they were the partition and could not see it.** The obligation that puts on us is to be
greppable, not to route more.

**Two stale claims fixed, both found by doing this rather than by any gate.** `AGENTS.md` asserted
that it *"is not a published surface and is not in `coherence-gate` check 6's scope"* — it is
declared, it ships on public `master`, and it is not in `PIN_EXEMPT`, so **both clauses were false**
and check 6 had been gating it all along. That is the pin-paragraph class with the subject changed
from a number to a **scope**, and a scope sentence is an *exculpation*, which is the kind nobody
re-reads. And `docs/STATUS.md` — this file — cited two packets **by path** under a directory the
release strips, which is the index-shipped-and-the-evidence-did-not shape in the one document a
reader opens for status. Both now cite the routing date.

**The clone test, actually run.** `master` and `dev` cloned into clean directories: **319 relative
links resolve**, `make lint` is green from a fresh clone, and `tools/oracle-bootstrap.sh` with the
documented `GO_REPO=` override builds all three oracles and exits 0. One confidently-wrong line
found and fixed — a de-SHA sweep had spliced *"the commit is internal, see README"* into the middle
of *"built in an isolated temp dir"* in the `go` harness header, leaving a sentence that parses as
nonsense.

**Enforcement — `tools/doc-standard-gate.py`, in `make lint`, offline, ten checks.** Required set
present **and declared** · `CLAUDE.md` is a shim · every declared doc exists · outbox never declared
· the memory index agrees with the directory **in both directions** · every memory file declared and
carrying its symptom line · no file named for a category of feeling · `AGENTS.md` against its budget
· every tracker carrying a watermark that **names a tip** · the counterpart set derived from the
**world** rather than from the trackers we already keep · Tier-1 make verbs · dated docs placed.
**Every check prints the count it examined.** 13 plants, 13 caught, and the self-test refuses to run
against a red baseline because a `CAUGHT` from an already-failing tree proves nothing. The
`AGENTS.md` budget is **advisory this release and blocking from the next**; we are at **89%** of it.

**Unchanged by any of this:** all 46 peers at `778 · 0F`, the pin, the matrix, the axis sweeps. This
was a documentation and routing pass; not one line of peer source moved.

## 2026-09-17: the `0.8.2.31` sweep is **26 of 46** — every maintained tier, and M3 closed last

**M1 5/5 · M2 8/8 · M3 13/13.** The 20 probe/exploratory peers are honestly at `0.8.2.25` and the
gate reports the gap with a count rather than failing — tracked backlog, countable because
`spec_pin` exists. Every swept peer measured at **both** check sets, per-check, with the denominator
asserted non-zero and no `budget_exhausted`: **pinned `778 · 0F`, 0 of 778 severities moved** against
its own committed report, and **candidate `790 · 0F`**.

**THE SET-DIFFERENCE CONTROL, RUN BEFORE THE CLAIM AND NOT AFTER IT.** A sweep run tranche-by-tranche
cannot see a peer no tranche touched, and every tranche reports honestly while it happens — that is
what cost `fortran` and `unison` a false `0.8.2.25` row a day earlier. Diffing the roster's
maintained tiers against every peer directory the sweep's own commits modified: **26 swept, 26
maintained, both differences empty.**

**And the reconciliation that proves it failed on us first, for the THIRD time in the same shape.**
`spec-pin-gate --since` selects sweep commits by SUBJECT, and its pattern — already broadened once,
under a comment explaining that a pattern keyed on one spelling misses the deviants systematically —
was `^(sweep |vanguard)`. It cannot see **"second vanguard: python takes the same shape…"**, so
closing this sweep reported `python` as pin-advanced-but-never-touched and the claim had to be waved
through with `--ack-unchanged`, which is the silent default that flag exists to prevent. `vanguard`
is a WORD in the subject, not a prefix of it. Broadened with the hit lists **diffed** rather than the
counts trusted: 22 → 23 over this sweep's range, 41 → 42 over the wider one, and in both the single
addition is that one commit.

**The two peers closed last, and what each cost:**

- **`ada`** — **Dimension 1's handler pattern is the TARGET URI's peer-relative path, and the first
  cut passed the EXECUTING handler's own.** Measured as 2 FAIL refusing the oracle's legitimate
  reentry with a `403` indistinguishable at the wire from an authority verdict. **One trace print
  settled it and no amount of reading would have:** every input was correct and the relaxation
  VERIFIED, so the refusal was in Dimensions 1–3 — the opposite end from where a 403 on a
  credential-bearing request invites you to look. **The unit gate had it right while the call site
  did not**, which is the standing rule about a control that constructs its own input shape, reached
  from the side where the control was faithful. Also: `ada` carried the superseded §6.8 discriminator
  in its dispatch source, the third peer after `go` and `prolog` (arch's **C-11**), and the §1.4 chain
  call had to move out of a `declare`'s declarative part — in Ada an exception raised while
  elaborating one is **not** handled by that block's own handler (LRM 11.4), the standing defect in
  this very peer.
- **`cobol`** — **`boot-handler` bound NO GRANT AT ALL.** Only the §6.2 wire register op ever wrote
  one, so every built-in handler had no own-authority record at the path §6.8 says the grant MUST
  exist at, and the gate could not be landed without first landing the thing it reads (the `nim`
  shape). The candidate oracle had named the gap before the work started — `1F` on
  `dispatch_outbound_ambient_refused`, with the F63 narrow-grant discriminator and the multisig row
  SKIPPED behind it, which is the rule that a shared early answer hides an unknown number of causes.
  Its §5.2 dispatch check also matches `handlers` with the **ID-scope** matcher under a comment
  asserting F40 made it id-scope; §3.6 fixes the mapping and says a path dimension matched literally
  is a conformance defect. **Disclosed at the new matcher's definition rather than smoothed into this
  tranche** — it is a different rule (`0.8.2.22`), invisible for the patterns this peer writes, and
  it diverges on §5.4's leading-`/` universal reading and `/*/` interior wildcard.

### The closing claim is three ROSTER RUNS, not a sum of tranche reports

**Conformance — `tools/run-cohort-census.sh`, all 46, one at a time (`CONCURRENCY` stays 1).**
46 of 46 conforming at the then-current 778-check set, every peer on the identical check set, report-age
span **0.315 h**, report set asserted equal to the roster (none missing, none extra), every report
content-checked for the row being counted, **no `budget_exhausted` anywhere**, and every denominator
asserted non-zero (46 of 46). Compared per-check against all 46 committed reports: **1 of 35 788
severities moved** — `dart` `concurrency/t1_1_concurrent_demux` WARN → PASS, the documented timing
ratio (footnote ¹¹). **It is NOT banked**: a single sample is not a rate, it moved in the flattering
direction, and the tracked row stands.

**§5 authority — `tools/arc-probe`, all 46, single-age (span 0.04 h).** **41 peers at 0 of 15**, all
controls and antecedents green. The other five — `asm-arm64` `asm-x86_64` `riscv64` `sql` `wasm-wat`
— refuse every `system/capability:request` under the §6.9a discovery floor, so their C/E/F/G family
controls fail and those rows grade **VOID, which is unmeasured rather than conformant**; they were
re-driven through the documented instrument (`tools/arc-probe/run-mint-floor.sh`): four at **0 of
15** and `sql` reproducing its one known **`F85`** row (Dimension 4 not checked on the inbound path).
**Nothing new, and the reproduction is worth as much as a catch.** ⚠ Reading
`output/scratch/arc/` as one table now would be wrong — the mint-floor run writes a SEPARATE
directory (`output/scratch/arc-mint-floor/`) precisely so the roster picture stays single-age, and
only the mint families may be read out of it.

**§4.11 pre-admission refusals — `tools/pa-probe`, all 46, single-age (span 0.047 h).** 46 of 46
reported, every `P0`/`D3` control PASS, **43 peers at 0 of 6**, and the remaining four arms sit on
exactly the three peers already disclosed: `io` (`D2` substrate limit + `D4` ruled not owed),
`smalltalk` (`D2` substrate limit), `sql` (`D4` ruled not owed). **No arm anywhere is
owed-and-unexplained**, and both newly-swept peers are `0 of 6`.

*(Sub-lesson from the arc-probe verification, and it is the examined-zero-things class catching the
person who keeps citing it: my first read of the mint-floor reports counted a `verdict` field that
**does not exist in the raw JSON** — the summarizer computes it — and printed a confident
`0 void, 0 no` for all five peers. The number was vacuous and would have published `sql` as clean.
Read the artifact through the tool that grades it, and when a hand-rolled read of five files agrees
perfectly, suspect the read.)*

**Two plants per peer, each reddening DISJOINT named cases**, and the multisig row carries its
antecedent (**F70**): the same quorum root is asserted to verify in the LOCAL frame first, because a
deny establishes nothing on its own. **No check set on any peer measures that clause** — the oracle's
K-of-2 root is not co-signed by the local peer, so §5.5's M6 refuses it first for an unrelated reason
and planting the §1.4 guard out leaves the row green.

---

## ✅ CLOSED 2026-09-16: the `0.8.2.25` sweep is **46 of 46** — and it got there by being corrected to 44 first

**This section headlined *"46 of 46"* for one day and it was wrong.** A **single-age** roster run of
`tools/arc-probe` (46 of 46 reported, report-age span **0.04 h**) plus `tools/pa-probe` measured both
peers at the **pre-sweep state on both axes**: six `arc-probe` rows owed each — `A1`/`A2`/`A3`/`A4`
(the §3.3 effective-targets ladder) and `G2`/`G4` (§6.3's `check_path_permission` and the listing
filter, i.e. **`F84`**) — where the other 44 conform, and **5 of 6 §4.11 arms each**. Their last
substantive commit is the `0.8.2.21` sentinel transcription; **no `sweep tranche` or vanguard commit
touches either of them**, verified as a set difference: **44 peers swept, 46 on the roster.**

**Why nothing caught it, and this is the part worth carrying: a sweep run tranche-by-tranche measures
each peer as its tranche lands, so a peer that NO tranche touched is measured by nothing and appears
in no tranche's report as anything.** Every tranche truthfully reported its own peers at `0 of 15`;
none of them ranged over the roster. `output/scratch/arc/` then read as a cohort picture while
spanning **29.5 hours**, with seven peers' reports older than their own sweep commit and these two
peers' reports dating from the pre-sweep census. **The control is a set difference, not a
measurement** — diff the roster against the peers the sweep commits actually modified — and it costs
one command. `CONFORMANCE-MATRIX.md` footnote ¹³ carries the detail; the two rows now publish
`0.8.2.21`.

**✅ BOTH PEERS ARE SWEPT, later the same day** (`fortran` first, and `unison` after it). Each
went **6 `arc-probe` rows owed → 0 of 15** and **5 of 6 §4.11 arms owed → 0 of 6**, every control
green, with the census measured **twice per peer** so RULES A/G and RULE D are attributable
separately. **`unison` moved 0 of 778 severities on both halves; `fortran` moved 0 on the first and
exactly ONE on the second** — `capability/ingest_rejects_unrepresentable_expiry` WARN→PASS, because
the §6.3 salvage decode turned three transport-drops into the `capability_denied` disposition CAP-6a
asks for. Corroboration worth recording: `fortran`'s suite went **62.3 s → 2.1 s**, stable over two
runs, because every dropped frame had been billing the caller a full read deadline. *Presents as
slow, is actually wrong*, one more time.

**And the closing claim is a ROSTER RUN, not a sum of tranche reports** — which is the correction
this whole section is about. `tools/arc-probe` re-driven across all 46 after both peers landed:
**46 of 46 reported, all `trusted`, report-age span 0.038 h, none missing**, and every report
content-checked for the family-`G` rows so a report from an older binary cannot be silently counted.
**46 of 46 at `0 of 15`.** The five peers that refuse `system/capability:request` under the §6.9a
discovery floor report their `E`/`F`/`G` families VOID there and were driven through
`run-mint-floor.sh` instead: four clean, and `sql` carries its one known **`F85`** row (Dimension 4
not evaluated inbound), which is an open finding of ours and not a sweep gap.

**The reconciliation is the test that this is closed, and it failed first — on us.**
`tools/spec-pin-gate.py --since b71b940f~1` is supposed to go quiet once every advanced pin is
backed by a tree change. It instead named **both peers**, because its sweep-commit selector was
`^(sweep tranche|vanguard)` and **the tail of a sweep is not a numbered tranche** — so it accused
the two commits that closed the hole it exists to catch. Broadened to `^(sweep |vanguard)`, with the
**hit list diffed** rather than the count trusted (17 → 18 over that range, the one addition being
the `fortran` sweep). It is quiet now.

**What IS true, and it is 44 peers rather than 46.** The spec had moved fourteen revisions under a
cohort pinned at `v0.8.2.11`; the peers were brought forward a tranche at a time and the last nine
— `asm-arm64` `asm-x86_64` `riscv64` `wasm-wat` `cobol` `forth` `oz` `pd` `smalltalk` — landed on
2026-09-15. **The oracle pin did NOT move**: every row was still measured on the then-current 778-check set
`7aa6f3de…`, so the numbers stay comparable with each other and with the pre-sweep tree. **All 46
peers remain `778 · 0F`** — the two unswept peers are 0-FAIL on the executed check set exactly like
the other 44, which is the whole point of the section below.

**What the whole sweep moved at this check set: ONE check.** All 46 tracked reports were re-measured
(`run-cohort-census.sh --to-status`, serially — a measurement, never a copy), and a per-check diff
against the pre-refresh tree compared **35 788 checks and found 3 severities moved**:

| peer | check | | why |
|---|---|---|---|
| `turbowarp` | `capability/ingest_rejects_unrepresentable_expiry` | WARN → **PASS** | the only real one — §4.11 made it answer a coded frame where it had dropped the connection, and CAP-6a scores a transport drop as WARN because a drop is a refusal but not the §5.2 disposition |
| `dart` | `concurrency/t1_1_concurrent_demux` | PASS → WARN | the timing ratio; a WARN, never a FAIL — `CONFORMANCE-MATRIX.md` footnote ¹¹ |
| `typescript` | `concurrency/t1_1_concurrent_demux` | PASS → WARN | as above |

**That is the honest shape of this arc and it is worth stating plainly: the rules the sweep landed
are almost entirely ungated by the executed check set.** Conformance-green did not and could not
measure them, which is why `tools/pa-probe` (§4.11, six arms + two controls then; **seven since 2026-09-27**)
and `tools/arc-probe`
(the §5 scope algebra, 15 rows) exist and why neither ever enters a published number. `smalltalk`
carries one **disclosed gap** rather than a pass — Pharo cannot write a half-closed socket, so
§4.11's truncation refusal is detected and undeliverable (`A-ST-018`, traced).

**One peer was fixed in the closing measurement and it was not a sweep regression.** `ocaml` came
back `778 · 1F` on `concurrency/t2_1_sustained_load` — *"4/10000 sustained requests dropped (first
error: tree get status 404)"*. Root-caused to a data race present since the peer's initial release:
an unsynchronized `Hashtbl` store under thread-per-EXECUTE dispatch, driven across resize thresholds
by unscoped §6.5 signature ingestion (the third occurrence of a class this repo has ratified twice —
Io `A-IO-022`, Rexx `A-RX-014` — and the first where the consequence is a wrong answer rather than a
timeout). Measured **2 of 40 → 0 of 80 → 0 of 40** as the driver and then the race itself were
closed; `0 of 778` severities moved. M1 is 5/5 current and 0-FAIL.

**The headline rule of the arc is §4.11 (pre-admission refusal):** a peer that refuses a frame
before it becomes an admitted request MUST put a **coded** `EXECUTE_RESPONSE` on the wire, and the
code belongs to the **cause** rather than to the class. §4.9(c)'s deliver-or-signal rule is scoped
to requests the peer *admits* and reaches none of those inputs, which is why §4.11 exists.

**The executed check set has no vector on that surface**, so it is measured by
`tools/pa-probe` — **seven** arms, two controls, per-peer JSON, and it never enters a published
number. Baseline when the nine were measured: **5 or 6 of 6 arms owed on every one of them** — at six
arms, and `N of 6` is not comparable to `N of 7`.

✅ **DRIVEN ACROSS THE WHOLE ROSTER FOR THE FIRST TIME, 2026-09-16 — 46 of 46 reported, all
`trusted`, report-age span 0.22 h** (single-age by construction: the directory was moved aside
before the run, and the span includes one peer re-measured after a fix):

| state | peers | |
|---|---:|---|
| **0 of 6 arms owed** | **42** *(→ **43** after `fortran` and `unison` landed; re-driven 2026-09-16, span 0.046 h)* | |
| substrate-limited, **disclosed not deferred** | 2 arms | `io` D2 — its `Socket` `close(2)`s the descriptor the instant a read returns zero, so there is no instant at which it both knows the stream ended mid-frame and can write; `smalltalk` D2 — `A-ST-018`, Pharo cannot write a half-closed socket |
| **ruled NOT OWED** | 2 arms | `io` and `sql` D4. Both implement §1.8 mechanism **(b)** — discard the wire key, address by a validated `content_hash` — so a mis-keyed entry **misses** and §5.2a's own table answers `401`/`403`. §5.2a scopes `400 hash_mismatch` to a peer refusing at the **decode boundary**, which is mechanism (a); forcing it would abandon a conformant mechanism |
| ~~**genuinely owed**~~ | ~~2 peers~~ | ✅ **CLOSED the same day** — `fortran` and `unison` were 5 of 6 each, the never-swept pair above; both are **0 of 6** now |

⇒ **Every §4.11 arm in the cohort is now conformant, disclosed as a substrate limit, or ruled not
owed.** Re-driven across the whole roster after the two peers landed — **46 of 46 reported, all
`trusted`, report-age span 0.046 h**, every report content-checked for the `D7` row so an older
binary's output cannot be counted: **43 peers at 0 of 6**, and the remaining **four arms sit on three
peers** — `io` (`D2` substrate limit + `D4` not owed), `smalltalk` (`D2` substrate limit), `sql`
(`D4` not owed). **No arm anywhere is owed-and-unexplained.**

*(The count in this line was 44 in its first draft and the roster run said 43. It is written from
the measurement now — which is the whole argument of the section above it: a cohort number assembled
by arithmetic is the one that goes wrong.)*

**`ada` was the one undisclosed gap and it is closed.** It owed **3 of 6** — and it is *not* the
never-swept shape: a tranche **did** touch it, it measured `0 of 15` on `arc-probe`, and its
`0.8.2.25` row was true. That tranche landed §4.11 on *"odin, php and prolog"* — three of the six
peers it names — so `ada` took the §5 rules and not this one, and **nothing tracked which rule had
reached which peer.** *Per-peer coverage is not per-rule coverage*, and the set-difference control
is keyed on the peer, so it reports `ada` as swept and is right.
The defect underneath was **three instances of one Ada scope rule**: an exception raised while
elaborating a block's or subprogram's **declarative part** is not handled by that unit's own handler
(LRM 11.4), so `Read_Frame`'s `Payload_Too_Large`/`Truncated_Input` went past the arm naming them by
name, and `Salvage_Request_Id` — a function whose whole purpose is to be total — leaked past its own
`when others` for the same reason. **A source read clears the peer in all three cases.** Measured
`3 of 6 → 1 → 0`, each step one named mechanism, **0 of 778 severities moved at every step.**

**A note for anyone measuring this cohort:** ⚠ **the cohort is NOT uniform — `fortran` and `unison`
are at `0.8.2.21`**, and the sentence that stood here said it was, which is the correction this file
carries above. A run taken today crosses a two-revision cohort.

✅ **And the field that says so per row now exists.** `tools/peer-tiers.tsv` carries a **`spec_pin`**
column — the spec revision each peer was last swept to, `unknown` spellable and a blank cell an
error — gated by `tools/spec-pin-gate.py` in `make lint` against `CONFORMANCE-MATRIX.md` §1, so the
two copies cannot drift silently. It answers `entity-system-conformance`'s `Y-2` /
their `K-ASK-1` in the shape they asked for, and their census consumes it rather than re-deriving
it. **A verdict is only a measurement if it records the peer's spec revision per row**; until today
the git log was the only authority for that and this is what replaces it.
**Read the limit too:** `make lint` gates that the column is complete, well-formed and consistent
with what we publish. It does **not** and cannot check that a pin is *true* — that a peer really was
swept to the revision its row claims. The check for that is
`tools/spec-pin-gate.py --since <ref>`, a **set difference** over the sweep's own commits, run when
a sweep closes; against this sweep's start it names `fortran` and `unison` and nothing else.

> **For where this is going — the seats keystone sits between, the state of every verification
> axis, the measured size of the queued work and what freeze looks like — see
> [`docs/PROGRAM.md`](PROGRAM.md).** This file is the current-state note; that one is the
> trajectory.

> **`CONFORMANCE-MATRIX.md` is authoritative for every per-peer number.** This file is a
> short orientation note, deliberately kept thin. When the two disagree, the matrix wins.
> The revision this one replaces is archived verbatim at
> `docs/archive/STATUS-2026-08-23-13-peer-95edd774.md` — it described a 13-publishable cohort
> and listed "propagate the CAP fix to the remaining 32 peers" as the next step, both closed on
> 2026-08-28. A superseded status revision is archived rather than corrected in place, because a
> snapshot that gets back-edited stops being evidence of anything.

## Where it is

The **canonical cross-language conformance keystone** for the entity-core ecosystem
(provided, not mandatory — anyone may build a ground-up implementation instead). The
`/entity-rosetta` generator skill turns one pinned spec snapshot into a full **core-protocol
peer** (`entity-core-protocol-<lang>`) for any target language, and the repo owns the **codec
C-ABI** (`ffi-generator/c-abi/spec/`) for languages without mature canonical-CBOR + Ed25519
stacks. Generating peers is the *means*; **spec refinement is the end**.

Maturity: **0.8 pre-release research surface.** Oracle-pinned and reproducible, still
evolving as spec amendments run through the generator.

## Conformance state

> **2026-10-25: tier M1's source is ahead of its pin.** It is built to the fifth draft of the signature amendment. At the current 912-check pin it reads `912 · 5F` on all five rows: four failures assert rules the amendment withdraws, and one compares the `system/signature` type the amendment changes. At the reference implementation's next oracle (`921`, not yet the pin) it reads `0F` on all five. The paragraph below describes the source as it stood on 2026-10-21. See `CONFORMANCE-MATRIX.md`'s ⚠ note.

**46 peers in the tree · 46 measured · 46 at 0-FAIL, at two pins by the tier policy:** tier M1 (5)
at the current 912-check set `23552437…` (2026-10-21, encrypted-session mode, the session in the core
profile), **0F on all five** — `458P/338W/0F/116S` on four, `459P/337W/0F/116S` on `lean`; the other 41 at
the retired 778-check set `7aa6f3de…` (2026-09-08), whose modal row is `335P/336W/0F/107S`. The pin is
a content digest, not a commit; `CONFORMANCE-MATRIX.md` §"The pin" carries the full anchor set and
why. Nothing is carried forward from an earlier pin.

**Before the 0.8.3.26 fold, tier M1 implemented the draft that followed `0.8.3.24`** (the post-`0.8.3.24` proposal, revision 1, to be folded as
`0.8.3.25`). That draft changes four refusal codes and one ordering:
- a policy hex key is always a floor hash;
- the experimental `0xFE` key type's peer-ids are readable on every peer;
- a wrong-length `peer_id` at `hello` is `unsupported_key_type`;
- `configure` checks a policy key's forms in one fixed order;
- the address is checked before the signature in every connection state.

The five rows were re-measured afterwards on 2026-10-05 at the same `798 · 347P/336W/0F/115S`, with no check changing
verdict. No check in the pinned set drives these rules, so each peer's own unit tests are the evidence for them, and a
deliberately planted bug turns each test red. The declared spec stayed `0.8.3.24` until the fold; it is now `0.8.3.26`.

**Tier M1 went `911 · 0F` → `912 · 0F` on 2026-10-21, on the amendment's next draft, which changes wording only.**
A signature an operation carries whose slot already holds a different verifying one is not bound, and the operation is
not refused for it; and the responder identity a session accepts is the identity entity, whose hash is derived from its
own key — not another `system/peer` carrying the same key, even one whose own signature verifies. Against the 911 set: 1
check added (in `security`), PASS on all five; none removed; one tightened to assert the code; no verdict moved. Measured
before the source change, every row was already `912 · 0F`. **The identity rule is not reachable by a `--profile core`
check, and building it found every one of these peers keeping the wrong entity:** three took the first satisfying
candidate, one the lowest hash, and one fell back to the first when the derived entity was absent. Every unit test for it
planted a decoy that signed nothing, and so could not see the rule; each now plants a decoy that signs, in both orders,
and turns red with the fix reverted. `458P/338W/0F/116S` on four and `459P/337W/0F/116S` on `lean`, executed set
`23552437…`, identical on all five; 75 of 75 pair-bindings interoperate.

**Tier M1 went `905 · 0F` → `911 · 0F` on 2026-10-20, built to the folded `0.8.3.29` and the first proposed amendment to it.**
The fold ruled two more resource-admission choices (an `exclude` entry is judged on the same path rules as a target, and an
exclude that can never match empties the request's targets) and fixed one security defect: a signature check took the first
candidate it found and judged it, so a third party who added a signature that does not verify could deny an honest chain.
The proposed amendment states that rule for every signature check and adds three path rulings and one code. M1's declared spec
moves to `0.8.3.29`. Against the 905 set: 6 checks added (5 in `session_layer`, 1 in `security`), all PASS; none removed; one
widened; no verdict of a check in both sets moved. Measured before the source change, every row failed 5 or 6 of them and nothing
else. **Building it found the same defect class in these peers that the fold found in the reference:** on all five, the
session's check of the responder's identity selected one candidate before judging it; at two, a chain link did; at one, a
delivered grant's signature was kept without being verified. All are fixed with a unit test each that fails with the fix reverted.
A probe of the amendment's inputs against the reference also showed every peer's resource scope check had drifted from the
spec's own pseudocode (a second derivation of the request's subject, and no pattern arm at four); all five now follow it.
`457P/338W/0F/116S` on four and `458P/337W/0F/116S` on `lean`, executed set `96437c8d…`, identical on all five; 75 of 75
pair-bindings interoperate; on the probe's 103 inputs every ruled row agrees with the reference at all six seats.

**Tier M1 went `900 · 0F` → `905 · 0F` later on 2026-10-18, on the amendment's next draft.** It rules five more
choices the text had left open, and it is still not folded, so M1's declared spec stays `0.8.3.28`. Against the 900
set: 5 checks added, all in `session_layer` and all PASS, one per ruling; none removed, and no verdict of a check in
both sets moved. Measured before the source change, every row failed 4 or 5 of the 5 and nothing else. What changed
on the wire: a `get` with no `resource` is checked on the prefix it lists, as if the caller had named it, so a
capability that does not cover the root is `403` instead of an empty listing; an empty `targets` list and an empty
`request_id` are malformed; one malformed hash decides an envelope's code whatever the order of its other hashes; a
session's own operations carry no `audience` or `expires_at`; and an `exclude` entry that can never match is refused
as an unmatchable target is. `451P/338W/0F/116S` on four and `452P/337W/0F/116S` on `lean`, executed set
`cfc73bc1…`, identical on all five; 75 of 75 pair-bindings still interoperate. Against the reference implementation
on the amendment's own inputs, every ruled row agrees at all six seats. **One unruled input still splits** (an
`exclude` entry with an empty path segment: two seats refuse it, four admit it), and two wording points were found in
the draft; all three are reported upstream. Every new behaviour has a unit test per peer that was shown to fail with
its fix reverted.

**Tier M1 went `889 · 0F` → `900 · 0F` on 2026-10-18, on a proposed amendment to the folded text.** The
amendment corrects places where `0.8.3.28` contradicts itself and rules nine choices two careful
implementations had answered differently; it is not yet folded, so M1's declared spec stays `0.8.3.28`. Against
the 889 set: 11 checks added, all in `session_layer` and all PASS, one per ruling (each opens with a control and
reports the row as not driven if the control fails); none removed, and no verdict of a check in both sets moved.
Measured before the source change, every row failed 6 or 7 of the 11 and nothing else. What changed on the wire:
every member of a request is typed in full before anything else; a malformed resource target is refused before
handler resolution and authority, and a path with no handler is `404` even under an expired capability;
receive-boundary refusals no longer depend on the order of `included`; any verifying signature by the author
suffices, which closes a denial anyone on a `plain` path could force by adding a signature; a session's own
operations carry no author or capability; and a refusal that read no request id carries the empty string. Three
defects of our own were fixed with it (`ocaml`'s `500` on a malformed `params`, `go`'s session on an all-zero
grant token, `swift`'s skipped resource check). `446P/338W/0F/116S` on four and `447P/337W/0F/116S` on `lean`,
executed set `eb9585af…`, identical on all five; 75 of 75 pair-bindings still interoperate. **Two unruled inputs
still split the five** (an empty `targets` list, and the order within one receive-boundary cause); both are
reported upstream, and no check in the set drives either. Every new behaviour has a unit test per peer that was
shown to fail with its fix reverted.

**Tier M1 went `881 · 0F` → `889 · 0F` on 2026-10-17, on the folded text.** The revision M1 had implemented
ahead of its fold is now part of the spec (`0.8.3.27`, restated without a rule change as `0.8.3.28`; unreleased),
and M1's declared spec moved to `0.8.3.28` with this measurement. The one opt-in the draft allowed — a secure
channel still accepting a response that is neither signed nor named — is gone on all five, so a counterpart that
has not built the revision is no longer heard; and a session proof must name its channel binding and its
declarations on every binding. Against the 881 set: 8 checks added, all in `session_layer` and all PASS (the
author's deadline against an over-deep chain, `once` on a session renewal, `once: false` read as absent, `once`
judged after operation-existence, a response failing the receive boundary never answered, member types before
the signature, an unreferenced mis-keyed `included` entry, and the `authenticate` grant as a bare record); none
removed. One check in both sets, the session proof's type, moved PASS → WARN while the oracle still typed its
two new fields optional and is PASS now. `435P/338W/0F/116S` on four and `436P/337W/0F/116S` on `lean`, executed
set `c8214dbe…`, identical on all five. All five now also serve all three channel bindings (`ecs`, `tls13`,
`plain`), and every ordered pair of them completes a session on each — 75 of 75, 24 checks per pair. That run
caught a defect no single-peer measurement could: four of the five wrote the `authenticate` grant as an entity
envelope, where the spec makes it a bare record, and their servers accepted only that form; each peer's own tests
passed because each tested against itself. Fixed on both ends before this measurement.

**Tier M1 went `862 · 0F` → `881 · 0F` on 2026-10-16, on a proposed revision it implements ahead of its fold.**
Every response is now signed by its responder and names the request it answers, by a hash over the request's
root and its `included` keys; a request carried on another party's session is verified on its own signature,
runs under its own capability and carries its author's deadline; and a frame's wrapper is closed (an envelope
holds only `root` and `included`, an entity directly in it only `type`, `data` and `content_hash`, and an empty
`included` is written absent). Measured before the source change, `go` was `881 · 36F`, every one a new check or
the closed wrapper refusing the `included: {}` it then wrote (as three of the other four did). M1 built it on all five and was
re-measured: `881 · 0F`, `427P/338W/0F/116S` on four and `428P/337W/0F/116S` on `lean`, executed set
`d2237b05…`, identical on all five. Against the 862 set: 20 checks added, all in `session_layer` and all PASS,
and 1 removed (the session-authorship rule the revision deletes). Where the revision's text leaves a choice open,
the five were aligned on one reading each, with a unit test per peer per reading, and the choices were reported
upstream. A check enforced only on the receiving side waits behind one switch per peer until the revision
folds, so a seat that has not built it yet is still heard on a secure channel.

**Tier M1 went `856 · 0F` → `862 · 0F` on 2026-10-15, on two more rulings.** A capability field that records
which grant a handler grant was minted under is renamed `minted_under`, and a capability carrying it is refused
when presented: such a grant is a peer's own dispatch authority, never a bearer credential. And each side's
session proof now names the channel binding it was made on and covers the declarations it was sent with, so
neither can be altered without failing the proof. Measured before the source change, `go` was `862 · 6F` on
exactly those checks. M1 built both on all five and was re-measured: `862 · 0F`, `407P/339W/0F/116S` on four and
`408P/338W/0F/116S` on `lean`, executed set `f216c639…`, identical on all five. Against the 856 set: 7 checks
added (the refusal, the four proof checks, and two audience checks that now apply on every channel) and 1
removed (the session-only audience check they replace), all PASS. No verdict of a check in both sets moved, and
`core_gate_fingerprint` did not. A proof that omits either new field is still accepted; when that changes is not
yet ruled.

**Tier M1 went `828 · 0F` → `856 · 0F` later still on 2026-10-13, on the first rulings that close out the
session revision.** The oracle now refuses an unauthored request on a session as an authentication failure,
runs the session category under `--profile core`, checks a dead policy entry's token lifetime, and refuses a
handshake carrying two identity proofs. Measured before any source change, each M1 row was `856 · 1F`, on the
unauthored-request check. M1 then built the four rulings — that refusal; a connection record that lives only
as long as its session, with no closed history; no grant for a built-in handler that declares no scope; and
exactly one identity proof per handshake, which all five already enforced — and was re-measured: `856 · 0F`,
`401P/339W/0F/116S` on four and `402P/338W/0F/116S` on `lean`, executed set `efd636b8…`, identical on all
five. Against the 828 set: +28 `session_layer` and +1 `security`, all PASS, and the `session_layer`
placeholder skip is gone (117 → 116). No verdict of a check in both sets moved. `core_gate_fingerprint`
moved, because the core category set gained `session_layer`. Two rulings are not visible to the core check
set — the connection record's lifetime, and the absent grant — so each peer's own tests gate them.

**Tier M1 went `828 · 2F` → `828 · 0F` later on 2026-10-13, with the executed set unchanged.** The
oracle's maintainers corrected the two rows, and the five were re-measured, not copied, at the same
828-check set `95578d3d…`: three verdicts moved, identically on all five —
`handlers/handler_connect_operations_match` and `security/s15_register_token_revoked_handler_refused`
FAIL → PASS, and `type_system/type_system_protocol_execute_response_match` WARN → PASS (the oracle
stopped expecting a response field §3.3 does not define). `session_layer`, run by name, is now
**27P/0F on all five**. `check_set_digest` moved `ad24dfcc…` → `00f9377e…`; the fingerprint did not.

**The set moved on 2026-10-13 for tier M1: `798 → 828`.** The oracle now measures against spec snapshot
`v0.8.3.26`, and M1's source implements the same revision — the first pin at which the two agree. At
0.8.3.26 every connection is one mutually authenticated, encrypted session and there is no plaintext
mode, so the validator and the reference peer run in session mode, and the executed set is a
session-mode set. Attributed by category: 23 `connectivity` checks that probe the plaintext nonce
handshake are not run on a session (the `session_layer` category drives the session's own, outside
`--profile core`), and `handlers/core_register_unregister_signature_removed` is gone; 54 checks are
added — 30 `security`, 9 `authz`, 3 `multisig`, 2 each in `capability`, `origination` and
`type_system`, 1 each in `connectivity` and `handlers`, and 4 that SKIP under the core profile (3
`tree_operations` rows and the `session_layer` placeholder), so skips go 115 → 117. In both sets,
`authz_grantee_1` goes FAIL → PASS, `authz_revoked_1` SKIP → PASS and
`handlers/handler_connect_operations_match` PASS → FAIL. **The five rows FAIL the same two checks**,
both asserting text 0.8.3.26 no longer carries (`CONFORMANCE-MATRIX.md` footnote ¹⁵), reported to the
oracle's maintainers. `session_layer`, run by name, is 26P/1F on all five, its one FAIL also an oracle
row asserting a field the spec does not define. `core_gate_fingerprint` moved for the first time at
any recorded pin, `8261a033…` → `2c0d1a0c…`, because the type floor gained
`system/protocol/connect/session-proof`; the category set did not move. `check_set_digest` moved
`8eb83ba0…` → `ad24dfcc…`. The 798-check set `8c590c56…` (2026-10-05; `344P/337W/2F/115S` on all five
from 2026-10-12) was then-current.

**The set moved on 2026-10-05 for tier M1: `797 → 798`.** The oracle then measured against spec snapshot
`v0.8.3.23`, and M1's source was swept to `0.8.3.24`. Every moved check is attributed by category, both
core: `peer_canonicalization` gained `peer_canon_2_sha256_form_is_not_a_peer_id` (all five M1 rows PASS)
and lost `peer_canon_2_canonicalize_on_storage` (its rule was withdrawn at spec 0.8.3.21);
`tree_operations` gained `merge_canonical_byte_fidelity` and `merge_noncanonical_ecf_refused` and lost
`merge_noncanonical_byte_fidelity`, all three SKIPs under the §9.0 EXTENSION-TREE carve-out — the same
kind as the existing ones, so the skip count goes 114 → 115. `core_gate_fingerprint` is unchanged for
the seventh time; `check_set_digest` moved `7eeafd21…` → `8eb83ba0…`. The 797-check set `b210e9b3…`
(2026-10-01, all five `347P/336W/0F/114S`) was then-current.

**The set moved on 2026-10-01 for tier M1: `778 → 797`.** The oracle then measured against spec snapshot
`v0.8.3.19`, and M1's source was swept to `0.8.3.20`. Fourteen checks are new in core categories. **Three
checks in both sets reverse their verdict** (`connect_unknown_operation`, its established-state twin,
and `agility_unknown_1`): they pass on the old set exactly when a peer has NOT implemented §4.7's total
refusal order (0.8.3.14), and fail on the new one. So the 41 lower-tier rows hold their 0-FAIL at the
old set, and moving them is that work, not a re-run. Re-measuring M1 at the new set also caught a
latent race present since the initial release: haskell could reuse an outbound request_id under
concurrency, and one reentry's response reached another caller. go and lean had the same shape. All
three are fixed, and ocaml is hardened.

| State | Count | Peers |
|---|---:|---|
| **0-FAIL** — publishable | **46** | M1 5/5 · M2 8/8 · M3 13/13 · probe 18/18 · exploratory 2/2 |
| Not measured | 0 | — |

**The set moved again on 2026-09-08: `758 → 778`, against spec snapshot `v0.8.2.11`.** Nineteen
core checks landed, thirteen of them in the core `connectivity` category, and the cohort took the
§4.7 address-table row with them — 46 of 46 at 0-FAIL on the larger set. **`758` and `778` are not
comparable and no row may be diffed across that boundary either.**

**The 2026-09-03 flip, kept because the reasoning is the reusable part.** The census now passes
`-reference-peer`, so the executed set went **756 → 758** and three `origination` checks run for all
46 peers rather than the 31 that happened to have a separate harness. Forty-five peers are at 0-FAIL
on the larger set. **`io` briefly was not** — the new coverage exposed a real §4.9(c) silent drop in
its §6.11 reentry loop, which was found and fixed the same day (item 11). New coverage that reddens a
peer is the coverage working, and this is what it bought.

**The two sets are NOT comparable and no row may be diffed across the boundary.**

The most recent re-pin added a check for a **privilege escalation**, and five peers were live to
it. An inbound EXECUTE naming *another* peer's namespace must be refused on the address itself,
before any handler is resolved. Four peers instead stripped the foreign peer id, resolved their
own handler at what remained, and let the caller's grant authorize it — status **200**. A fifth
refused, but reached the refusal by resolving locally and then failing the authorization check,
which is the same defect with a luckier outcome and is why a passing-looking result meant
nothing here. All five now refuse at canonicalization. The pattern is the recurring one in this
repo: **a check that passes can be passing for a reason unrelated to what it tests**, in both
directions.

**Read the 46 as a statement about the wire, not about the peers.** They share a generation
lineage and pass one author's vectors at one pinned check set: **cohort-consistent, not
independent convergence**. Three of the four defects closed on 2026-08-30 had been *passing*
checks for months for reasons unrelated to what those checks test — and one of the four peers
was quarantined that whole time under a diagnosis that turned out to be wrong. One row carries a
disclosed gap behind a green verdict — `cobol`'s two unreachable concurrency payloads — named in
`CONFORMANCE-MATRIX.md` §1a and its footnotes rather than left to be discovered. The ISA trio's
type-registry over-publication was the second such gap and is **closed as of 2026-08-30**; the fix
*lowered* those peers' pass counts by 282, which is what closing a matched-if-present scope
violation looks like.

**The last five peers, 2026-08-30.** `cobol` 30F → 0F: 24 of the 30 were a cascade behind one
unchecked copy of wire data into a fixed field, which hardened libc turned into a process kill.
`asm-x86_64`, `asm-arm64` and `riscv64` INVALID → 0F: the "connection-pressure family" they were
quarantined for was a §4.9(c) silent drop — an op-routing ladder that dispatches on length
answered *nothing* for `ping`, which collides with `echo` at 4 bytes, so every connection cost
the caller a full 20 s timeout and the suite's budget expired with nine categories never run.
All three also gained the §5.5 delegation chain, ported from `wasm-wat`. And `apl` — carried as
"unmeasurable, upstream-blocked" — turned out to be measurable all along: the container had built
on 2026-08-28 and nobody re-ran the peer, GNU had *reorganized* rather than deleted the 1.9
tarball, and the census hard-coded a skip that made the exclusion self-perpetuating. One run,
109 s, 8 real FAILs, all closed the same session (§1d).

**The fix shape did not vary across thirty-seven languages** — roughly 200 lines over five or six
files, in the same five places every time (capability mint, codec salvage decode, wire `400`,
read loop, policy lookup). That invariance is the strongest evidence the spec reading is right,
rather than merely that the tests pass.

**Two peers were carrying more than the CAP trio, and both were found the same way: fixing a
wrong denial made the FAIL count go UP, and the new failures were the truth.** `sql` went
2F → 7F → 0F once a §5.5a scope-canonicalization bug stopped standing in for two authorization
checks it had never implemented; `datalog` was the same shape via an `entity://` URI-parsing
defect. `nim` was the only peer that already *had* a §5.6 ceiling, and having a wrong one was
worse than having none — it minted tokens that outlived their own authority by ten years and
still returned `200`.

**Publication rule is unchanged: "no green report → no publish."** Tier M1's five have a green report
at the 911-check pin (2026-10-20), and the other 41 at the then-current 778-check pin (2026-09-08). Per [ADR-0012] they are **cohort-consistent, not independent
convergence** — they share a generation lineage and, for the FFI-hybrid peers, one codec `.so`.

## The verification axes

Conformance is **one of four** per-peer axes, and until 2026-09-02 only it had a cohort runner. The
other three were measured per-peer, by hand, whenever someone happened to touch them — which is to
say they rotted, invisibly, behind a green conformance number that was never wrong. The inventory is
now data in `tools/run-axis-sweep.sh` (`--list`); an axis absent from it has no cohort runner.

**Run them with one command: `make gate`.** There is no "re-run S2" or "re-run S3" as a separate
act. `make check` is static only — it runs `lint` plus a `test` target that prints a paragraph and
verifies no peer behaviour — and until 2026-09-03 no target ran the verification at all. That is
how a tree publishing 46 of 46 could carry 21 failures on two axes simultaneously.

**Where each axis gets its authority.** This matters because keystone **authors no conformance**:
`GUIDE-CONFORMANCE.md` §7.0 (architecture-owned, pinned by digest in `tools/oracle-pin.env`)
names three kinds of artifact — oracle checks authored by `entity-core-go`, fixture corpora authored
by architecture, and impl-internal unit tests which are "that repo's own concern" — and says
outright that *"`entity-core-keystone` authors none of these"*, that asking it for a vector *"asks
the scorer to write the exam."*

| Axis | What it asks | Authority | State |
|---|---|---|---|
| **S2** codec / crypto-agility | do our bytes match the corpus | **architecture** — ECF + crypto-agility fixture corpora, vendored byte-identical, digest-pinned (guide §2, §6) | 46 GREEN · 0 RED |
| **S4** conformance | the published number | **`entity-core-go`** — the `validate-peer` oracle, `--profile core`, pinned by content digest | 46 GREEN · 0 RED |
| ~~**origination**~~ | *(retired 2026-09-03)* | folded into S4 — the census now passes `-reference-peer`, so its three checks run for **all 46** peers instead of the 31 that had a harness | n/a |
| **S3** loopback interop | do two peers talk, both directions | **ours** — hand-written assertions, 17 of 18 with no oracle behind them | **18 GREEN · 0 RED** · 28 no gate |

So three of the four axes are consumption of somebody else's ground truth, and nothing in them is
invented here. One is not, and it is the one that rotted.

**S3 is the open question, and it should be answered rather than carried.** Under the guide's
taxonomy it is row three — an impl-internal test, explicitly legitimate and explicitly *not*
conformance. It must never be reported as though it were conformance.

> **This paragraph used to end by recommending that S3 be retired in favour of the oracle's
> `-peers` surface. That recommendation was measured and withdrawn the same day (item 8), and the
> withdrawal did not reach this section for a further day.** `-peers` does not extend a core run; it
> switches to a different 200-check suite that is entirely standard-extension territory we
> deliberately do not build. The flag has now been run — that much of the old text is simply out of
> date — and what it measures is not ours. **What S3 needs is a decision about what it IS (item 9),
> not a replacement.** The durable form of the answer is `docs/CONTRACT-LAYERS.md`: S3's *content*
> is verification of a keystone-specific peer property, and its *authority* is ours, which is a
> legitimate combination and the one that carries the highest rot risk.

**Why the hand-written axis is the one that went stale is not a coincidence.** An assertion with an
oracle behind it moves when the oracle is re-pinned, and the check-set digest makes that visible.
An assertion we wrote ourselves has nothing watching it: `apl`'s passed an absolute path where the
peer takes a stripped one, `sql`'s never signs its post-auth requests. Both peers are `756 · 0F` on
the wire. **A test with no authority behind it drifts against the code it is meant to check, silently.**

**First sweep of S3 and origination found 21 failures** — a third of the authored S3 gates and half
the authored origination gates. Fifteen were one class (an entry point that only worked the way its
author invoked it), one was an unpinned Go reference built from the wrong sibling checkout, two were
the stale assertions above. All twenty-one are closed as of 2026-09-03: `sql`'s selftest was the last, and it was the test
that was wrong — it drove its post-auth EXECUTEs through a helper commented *"no author/capability —
§4.2 pre-authorized"*, which is true of the connect path and false of everything after leg 2. It now
presents a signed, capability-bearing request built from the grant material lifted out of leg 2, and
two planted controls confirm the green discriminates: a corrupted signature returns `401
authentication_failed`, withheld grant material returns `403 capability_denied`.

### Pre-release axis sweep, 2026-09-17 — every axis driven, and the S3 backlog is named

| axis | authority | result |
|---|---|---|
| **s2** codec / crypto-agility corpus | ARCHITECTURE (vendored, digest-pinned) | **46 GREEN · 0 RED · 0 NO-GATE** |
| **s3** two-direction loopback interop | **OURS** — hand-written, no oracle behind it | **39 GREEN · 0 RED · 7 NO-GATE** |
| **s4** conformance | `entity-core-go` ORACLE, content-pinned | **46 of 46 conforming**, 1 of 35 788 severities moved (the documented flake) |
| **ffi** codec C-ABI arm | ARCHITECTURE (corpus) + OURS (ABI, differential, leak) | **PASS** — 0 leak records through the exported ABI, all spec-declared symbols probed |
| **contract** keystone peer contract | OURS (Layer 2d) | **3 of 3 brought-up peers certified** — 23/23 REQUIRED, 56/56 driver cases each |

**The 7 `NO-GATE` on s3 are named rather than counted: `cobol` `asm-arm64` `asm-x86_64` `oz` `pd`
`riscv64` `wasm-wat`.** None has a `run-s3.sh`. That is backlog and it is printed on every run so it
cannot quietly become an exclusion — the standing `apl` lesson — and it is worth saying which axis it
is: **s3 is the one axis with no external authority**, which is exactly the axis whose per-peer
assertions went stale silently once before.

**A `NO-GATE` column entry is backlog, not an exemption.** It means that peer has no harness on that
axis; the count is printed on every run so it cannot quietly become an exclusion, which is the
standing `apl` lesson.

## What's next

**Four live items, all measured. Everything below them is closed and kept for the record.**

**A. F62 is CLOSED at 7 of 7 — and it mis-scoped three of its own peers.** §6.6 makes
index-equivalence with the tree walk a **MUST**, and seven peers answered `404 handler_not_found`
at a pattern where a `system/handler` entity provably exists — the oracle's own
`core_register_handler_at_path` writes it and asserts its type on all 46. **No check catches it**:
`core_register_*` is nine checks that prove every WRITE and never dispatch at the pattern they just
proved exists. All seven now answer `501 no_handler_body`, every negative control is still 404, and
**0 of 778 severities moved on every peer** — which is what a MUST with no check looks like in
numbers.

It was **three** repairs, not the two the finding predicted. `smalltalk` had the container and the
walk and only the wire path unwired. **`cobol`, `fortran` and `forth` were already walking the
entity tree** — the finding said they needed a container and they did not; the 404 came from the
rung *below* resolution, where a body-selection ladder spelled "I resolved this and have no body"
as `handler_not_found`. `forth`'s was the sharpest: its walk was real and **querying a key space
nothing else wrote** — bootstrap bound at the bare pattern, every other write at
`/<local>/<pattern>` — so equivalence had nothing to be equivalent to. Only the **ISA trio** needed
what the finding described, and they got a real §6.6 walk over the store, consulted after the
native index so an empty store behaves exactly as before.

**The scope error came from our own census field.** `dispatch_read_site` — the H5 field that
exists precisely to tell a live host from a dead map — named the *ladder* rather than the
*resolution site* on those three peers, and the estimate built on it was wrong in the expensive
direction. All six are corrected.

**The gate is owed and is deliberately not six unit tests.** `smalltalk` shipped one, and the same
shape across COBOL, Forth, Fortran and three assembly languages would be six divergent gates over
one rule — the ISA units cannot reach the dispatch path at all. The right artifact is one **Kind C**
independent check for §6.6 index/walk equivalence: 46 peers, one reading, and it retroactively gates
`smalltalk`. Until it exists, `tools/host-seam-probe` is the evidence and it does not gate. The
§6.13(a) evaluator none of the seven has is a **separate** item, and is the honest `501` rather
than a defect.

**B. The extension-host track — the wire census is not H1, and H1 is executed on two peers.** All
46 profiles carry an `[extension_host]` block. Its **`entity_native_*`** fields are measured on the
wire: **26 of 46 peers dispatch a wire-registered entity-native body, 20 do not.** None of that is a
conformance failure — §6.13(a) is an extension surface — but two of the three failure shapes report
success for a registration that can never be dispatched, and one of them turned out to be item A.
**Until 2026-09-12 that verdict was written into `h1_status`, and it is not H1**: H1's Observation
installs a *language-native* body through the public surface and names the entity-native path as
the one that cannot satisfy it. So 26 profiles read `host` on H1, 17 of them declaring no in-process
install path — `rust` among them, which is why the generator's rust measurement closed with nothing
moving. `h1_status` now comes only from an executed H1 harness: **`rust` and `typescript` `host`,
`python` `not-yet` (its container is reachable but H3 excludes a raw container), 43 `unknown`.**
`rust` gained the whole surface the same day — H1/H3, H6, H7, H9, a local `dispatch_execute` seam
and a seed policy as a value — each with a two-peer test and a plant that reddens it.

**C. The architecture backlog — seventeen items, consolidated and routed.** One front door rather
than seventeen packets, grouped by the kind of answer each needs. The four worth taking first are
**F62** (a core MUST unmet behind seven green rows — our half is now closed, the vector ask is
not), **F59** (the oracle exits non-zero on a fully green run, including against `go`), **F61**
(0.8.2.13 withdrew a requirement two core checks still gate) and **F49** (an id-scope pin that
landed in the prose and not in the pseudocode the generator reads). Nothing in the set blocks a
release. Register:
`research/stewardship/SPEC-FINDINGS-LOG.md`.


**D. The keystone specification layer — one document landed, one owed.** `SPEC-KEYSTONE-PEER` v1.0
is written, digest-pinned and gated in `make lint`: the obligations that bind *our* peers and nobody
else's, which is why nobody upstream will write them and why arch accepted the boundary rather than
absorbing it. **`SPEC-KEYSTONE-PROFILE` is the one still owed**, and it is better authored now than
it was a week ago — Track A was its field research, so the schema is derivable from what 46 peers
actually carry rather than from what we imagined they would.

*(Detail and sizing for all four: [`docs/PROGRAM.md`](PROGRAM.md) §3.)*

---

1. ~~**`authz_peers_target_from_uri`**~~ ✅ **CLOSED 2026-09-01 — and we had the answer the whole
   time.** This item described a cohort split (40 WARN / 6 PASS) over whether a peer must resolve
   its own handler for a URI naming *another* peer's namespace, and reported the spec as silent.
   **It is not silent.** §1.4 *URI and Path Model* says an inbound EXECUTE's path **MUST** target
   the local peer's namespace and a mismatch **MUST** be rejected with `400 invalid_request` — text
   that is byte-identical across both spec snapshots we have been building against, in the very
   section the question was about. Our search used the vocabulary of authorization (`peers`,
   `target_peer`, `check_permission`); the rule is written in the vocabulary of addressing, and
   contains none of those words. **A "the spec does not say" claim is a claim about the search.**
   The upshot: refusing is correct, and *both* groups had the disposition wrong — the 40 answered
   `404 handler_not_found`, the 6 answered `403` or `200`. The check has been retired in favour of
   one that tests the refusal directly, all forty-six peers now pass it, and the escalation it
   guards against (strip the foreign peer id, resolve locally, let a matching `peers` grant
   authorize it) is closed cohort-wide. Full correction:
   [`peers-dimension-reachability.md`](../protocol-generator/shared/findings/peers-dimension-reachability.md).
2. ~~**The ISA trio's type-registry over-publication**~~ ✅ **CLOSED 2026-08-30**
   (`CONFORMANCE-MATRIX.md` ⁹). `typestore.s` published ~200 entries including whole
   standard-extension vocabularies, which the oracle scores *matched-if-present* — so 282
   `type_system` checks that WARN for every other peer PASSed for these three, which was the whole
   reason they read `594-595P/53-55W` against the cohort-standard `312P/337W`. Now filtered to the
   53-name core floor: `313P/336W` / `312P/337W` / `312P/337W`, all still `755 · 0F`, exactly 282
   checks changed and none outside `type_system`. **The fix lowered a published pass count**, which
   is the correct direction here and the one a reviewer reverts by reflex. Two things surfaced in
   the doing: the filter lives in the generator as a fail-closed **keep-list** (the harvest is taken
   from the FULL reference peer and stays intact as evidence), and **`riscv64`'s harvest input had
   never been committed**, so its generator could not run from a clean clone.
3. ~~**Port `asm-x86_64`'s four `host.s` hardenings to `asm-arm64` and `riscv64`**~~ ✅ **DONE
   (2026-08-30)** — the inherited listen fd, the 30 s socket idle deadline, the §4.10(c) admission
   bound and the §4.10(a) oversize path. `r3_connection_flood` WARN→PASS on both, exactly one check
   moved on each peer, and all three ISA rows now read `313P/336W` at `755 · 0F`. Done for **ISA
   parity, not catch-up**: `r3_connection_flood` was WARNing on **44 of 46 peers** with only
   `asm-x86_64` and `pd` self-bound, and is now 42 of 46. §4.10(c) is a SHOULD that most peers
   delegate to the supervisor, so this never gates — and describing it as something two ISA peers
   owed a third had it backwards. Two things worth carrying: the admission counter must be **reaped
   twice** (before the blocking `accept4` *and* after it returns, or children that exit while the
   parent is parked still count as live and the bound presents as a dead peer), and on **RISC-V the
   bound is a value comparison** rather than a compare-then-branch-on-flag, the same restatement
   §5.6 rule 3's overflow test needed.
3a. ~~**The vector-layout migration**~~ ✅ **DONE (2026-09-02)** — and it was not the rename it
   looked like. `GUIDE-CONFORMANCE.md` §5.1 forbids a version stamp in a corpus directory or
   artifact name; `shared/test-vectors/v0.8.0/*-vectors-v1.*` broke that twice, across 90 functional
   consumers that **no `run-s4.sh` reads**, so the S4 census could not have caught a mistake. The
   corpora are now `ecf-conformance/`, `crypto-agility/` and a new keystone-owned `type-registry/`,
   each with a changelog in place of a version integer. **What the move exposed:** the directory
   held the crypto-agility corpus TWICE, and the copy the peers actually read had been **superseded**
   upstream — `hash-format-sha-384.2` inverted (the re-hash it pinned is now a construction that MUST
   be refused; §4.5a item 1a floor-pins `system/peer`) and the M3/M6 identity hashes moved to
   floor-form. Nothing failed while both copies existed. `elixir` and `ruby`, which LOAD the corpus,
   failed two gates each the moment the duplicate went; `ocaml` and `csharp`, which TRANSCRIBE the
   pins, **passed while carrying the identical defect**, because peer and test were wrong in the
   same direction. All four fixed and re-measured. `haskell` is predicted to fail and is
   **unmeasured** — its image cannot resolve its own test-suite dependencies, so that peer's S2 has
   no runnable gate here, which is a bigger finding than this one. **No published conformance number
   moves**: the agility corpus is not in `--profile core`, and a second axis was red on two peers
   while the gated axis was green.
3b. **`zig`'s intermittent process abort** — **MECHANISM REMOVED 2026-09-02; the rate
   cannot be re-measured, and that is the honest state.** *(This item read "OPEN … not fixed" until
   2026-09-03, which was stale by a few hours — the fix landed the same session it was filed. The
   row asserting work is owed is the row people re-read, so it should have been the first thing
   corrected.)* The peer now `join()`s its dispatch threads instead of `detach()`ing them, so the
   `std.Thread` `Instance`-reuse window is gone by construction; the enforcement is a grep
   (`detach()` appears in `zig/src/` only inside comments explaining its removal). **The
   justification is structural, not statistical, and the numbers are why:** the abort measured
   **5 in 60** runs in the morning, and by the afternoon it would not reproduce at all — 0 of 130
   sequential runs, 0 of 100 category runs, on the *unfixed* source. So post-fix greens prove
   nothing here and are not claimed. What *was* measurable: the same change removed a 20.6-second
   `t2_2_connection_churn` stall, unfixed **7 of 100**, fixed **0 of 100**, with a half-fix build
   scoring **10 of 100** to isolate the cause. Four earlier investigations reported "no crash, empty
   stderr" because `run-s4.sh` writes the peer's stderr to a path inside a `--rm` container — the
   evidence was being deleted every run. **Closed separately in the same session:** the peer had no
   §4.10(c) admission bound at all, so a 256-connection flood became 256 concurrent threads and `r3`
   failed **9 of 30** runs on plain saturation; a 64-connection bound eliminated that shape (**0 of
   60**) and took `r3` WARN→PASS, moving zig to `315P/335W`. Two independent defects behind one
   check — the bound is not the fix for the abort.
3c. **`sql`'s S3 selftest** — OPEN, root-caused 2026-09-02, not fixed. The peer is right and the
   test is under-built: it sends its post-auth EXECUTEs through a helper commented *"no
   author/capability — §4.2 pre-authorized"*, true of the connect path and false of everything
   after it, so the peer correctly answers `401 authentication_failed` and two checks fail. It
   passed while the peer was more permissive and has been red since the §5.5a/§6.2 authority work
   landed under it. Fixing it means lifting the granted capability entity out of the leg2
   response's `included` and re-including it with a request signature — real CBOR work in
   `src/host/peer.c`, where a subtle error produces a false green, which is worse than the red.
   The diagnostic is landed: the check line now prints the disposition **code**, not just the
   status, because `401` is nine sites in that file and `401 authentication_failed` is one.
4. **`cobol`'s 8192-byte per-entity ceiling**, if a peer that can hold larger entities is wanted.
   Two concurrency probes stage 256 KiB and 16 KiB payloads; the first cannot fit its 65535-byte
   frame cap at all, and the second is refused with `413`. Raising the ceiling means raising every
   reader's buffer in lockstep — the store hands `lk-len` bytes back to a caller's fixed buffer —
   and missing one reintroduces exactly the overflow class that was just closed.
5. **Regenerate the cohort against the `v0.8.2` spec snapshot.** Every peer in the tree was
   generated against `v0.8.0`; the snapshot has been pinned since 2026-08-21 and no peer has moved
   to it. Tracked, not overlooked — **but measured 2026-08-30, the gap is much smaller than "no
   peer has been regenerated" implies, and it is a PROVENANCE gap far more than a BEHAVIOUR one.**
   The pinned oracle post-dates the 0.8.1/0.8.2 work, so the conformance loop has already dragged
   every peer onto the v0.8.2 reading of the surfaces it tests: F40 typed id-scope matching
   (`f40_id_scope_include_control` / `_exclude_literal` / `_include_no_overgrant`), RT-14 lowercase
   hex in path segments (`hash_hex_path_segment_lowercase`), RT-6 nonce single-use elevated to a
   MUST (`handshake_nonce_single_use`), and the key_type gate — **all PASS on all 46 peers today.**
   So regeneration buys the *untested corners*, the provenance of what each peer was authored
   against, and confidence that nothing v0.8.2 says is unimplemented where no vector looks. Scope
   it from the spec diff (≈197 changed lines in `ENTITY-CORE-PROTOCOL.md`, 29 in the CBOR encoding,
   40 in the type system), not from the assumption that the cohort is a version behind on the wire.
6. **Package-registry publish** and **Ed448/SHA-384 agility** stay demand-driven.
7. ~~**Fold `-reference-peer` into the census**~~ ✅ **DONE 2026-09-03.** The census now passes
   the flag; the executed set moved **756 → 758** (`core_executed_check_set_digest`
   `d30c3dd0…` → `c34abcae…`), the three `origination` checks replaced the single
   `origination: skipped` placeholder, and the delta is exactly +3/−1 and nothing else —
   verified by diffing the sorted check-name sets. **The origination axis is retired and its 31
   harnesses are deleted**; the 15 peers that never had one now carry the checks. All 46 re-censused
   and all 46 tracked reports, prose banners and §1 rows re-measured (never copied). The invariant is
   gated: `tools/fold-reference-peer.py --check`, the ninth `make lint` gate, regression-tested
   against four planted defects. **Cost, stated plainly: `io` regressed — see item 11.**
8. ~~**Retire S3 in favour of `validate-peer -peers`**~~ ❌ **WITHDRAWN 2026-09-03, same day it was
   proposed — measure before recommending.** The proposal was that the oracle's Live-peer-matrix
   surface should replace our hand-written S3 assertions. Measured: `-peers` does **not** extend a
   core run, it switches to a **different 200-check suite**, and that suite is *entirely* standard
   extension territory — its 38 skips are `convergence` (10), `route` (8), `relay_source_route` (6),
   `relay_offline_delivery` (5), `cross_peer_http_subscription` (5), `relay_multi_peer` (4), and its
   one FAIL is `relay_offline_delivery_registry` needing a peer started with `--inbox-relay-registry`.
   **RELAY, NETWORK and SUBSCRIPTION are explicitly out of scope for this repo** (`AGENTS.md`), so
   adopting `-peers` would mean measuring surfaces we deliberately do not build. It is not the
   replacement for S3 and running it is not owed. *(The underlying observation still stands and is
   still worth recording: that flag has never been run here. What it measures is simply not ours.)*
9. ~~**Decide what S3 IS**~~ ✅ **SETTLED 2026-09-03 — option (a): keep it, labelled.** It is
   implementation-internal detail the spec permits, which `GUIDE-CONFORMANCE.md` §7.0 files as row
   three — *"that repo, its own concern"* — and which the guide's §7 surface map immediately
   qualifies with *"wire conformance doesn't exempt it."* So it stays, it is **never reported as
   conformance**, and the 28 `NO-GATE` peers are **not backlog**. What it is *not* is a lesser gate:
   it remains the only axis whose checks have gone stale under peers that kept getting fixed
   (`apl`, `sql`, both `756 · 0F` on the wire throughout), because an assertion with no external
   authority has nothing watching it. The general form of that boundary — what binds every peer,
   what binds only the peers we generate, and what binds only this repo — is now
   **`docs/CONTRACT-LAYERS.md`**.
10. ~~**Run the Lean proof gate here**~~ ✅ **DONE 2026-09-03 — and the claim it was making was
   false.** `lake build EntityCoreProofs` was called *the proof check* in three of this repo's own
   documents and **no Makefile, script or harness built that target**; `run-s2.sh` built the peer,
   `run-s4.sh` builds `host`. Worse, **the exit code is not the check**: measured in the peer's own
   pinned toolchain, a `sorry` is a *warning* — `lake` prints `Build completed successfully` and
   exits **0** — and a hand-written `axiom` substituted for a proof exits 0 with no warning at all.
   Only a type-check failure is non-zero, so a gate trusting the exit code catches one failure mode
   in three, and misses the two a proof check exists for. `protocol-generator/lean/run-s2.sh` now
   builds the target and **grades the axiom set**: no declaration may depend on `sorryAx` or on any
   axiom outside the Lean-standard three, and the count of graded declarations must meet a floor,
   because a module that stopped emitting `#print axioms` would pass every name check vacuously.
   **Measured: 40 declarations graded, all clean** (37 until 2026-09-06; the three §5.5a companion
   theorems below took it to 40 and the floor moved with them). Regression-tested by planting a `sorry` (caught)
   and by raising the floor above reality — which was **not** caught on the first attempt, because
   the harness re-execs into its container and did not forward the variable, so the control could
   not run. Fixed and both plants now fire. The false parenthetical is corrected in all three
   documents rather than quietly dropped. *(The sibling gate in `entity-core-formalization` grades
   the same declarations against a declared per-declaration axiom set and is the stronger check;
   this one is the keystone-side obligation — the target our own documents name is now built and
   graded by the axis that runs on every peer.)*

   **CLOSED 2026-09-06 — the second half, and it found a real gap in our proof coverage.** The
   companion proposal (`PROPOSAL-DRAFT-2026-08-30-KEYSTONE-HFRAMED`) had been sitting unadopted for
   six days; both files it pinned by digest were still byte-identical, so its asks applied unchanged.
   Its finding: `grantPattern_namespace_isolation` proves §5.5a namespace isolation for the
   **peer-relative** pattern form only, and the `hframed` hypothesis that scopes it is **false** for
   the absolute form — verified here by evaluation, `canonSegs "P" "/Q/*" = ["Q","*"]`. That is not a
   defect in the peer: §5.5a *requires* cross-peer authority to be expressed absolutely, and the
   pass-through branch implements it correctly. It is a theorem whose name reads wider than the
   theorem, and our own comment calling the hypothesis *"mechanical stdlib plumbing"* is what created
   that reading. **§5.5a now has a theorem per pattern form** — `absolutePattern_names_one_peer`
   (asked for), plus `canonSegs_absolute_frame_independent` and `wildcardPattern_peer_agnostic`
   (not asked for, and they complete the table). Each was witness-checked for non-vacuity, because a
   theorem with an unsatisfiable hypothesis proves nothing.
   **One ask was declined and the reason corrects the comment a second time:** discharging `hframed`
   from a syntactic `¬ p.startsWith "/"` is not mechanical either. Core Lean ships **five constants
   matching `splitOn` and not one theorem** among them; `splitOnAux` is `@[irreducible]`, well-founded
   over raw byte positions, with `extract` cutting a `ByteArray` under a UTF-8 validity proof — and
   the proofs target is deliberately mathlib-free. So the comment was wrong about scope *and* wrong
   about cost, and only the first was routed to us. Reply, with both new digests for their ledger,
   routed to `entity-core-formalization` on 2026-09-06.
   The shipping-library edit in the same commit (`String.dropRight` → `dropEnd`, deprecated in
   4.29.1) was re-measured rather than assumed: **0 of 758 severities moved.**

11. ~~**`io` is RED at 28F**~~ ✅ **FIXED 2026-09-03, same day, and the defect was real.** The
   `-reference-peer` fold exposed it; it did not create it. **A response frame for a DIFFERENT
   in-flight reentry on the same connection was silently discarded.** Two reentries can be live on
   one connection, because dispatching a non-correlated inbound EXECUTE re-enters `peer dispatch`
   and that handler may itself call `outboundDispatch` on the same conn. The inner loop then saw the
   outer's `request_id` on a response frame, matched neither its own rid nor the
   `system/protocol/execute` arm, and fell off the end of the `foreach`. The outer loop could never
   see that frame again, so it waited out its **full 20-second deadline** — and on this
   single-threaded event loop that starves every other connection behind it. So a §4.9(c) silent
   drop of a *correlated response*, presenting as a concurrency and latency problem rather than a
   correctness one. The fix parks a non-matching response for its own loop instead of dropping it.
   **Measured: pre-fix 3 of 6 full-suite runs failed, post-fix 0 of 12** (p≈0.02% by chance against
   that baseline). Per-check diff: exactly **1 of 758** severities moved, and it was
   `t1_1_concurrent_demux` WARN→PASS, which is the known timing-ratio flake — WARN in 5 of the 6
   post-fix runs, so the stable row is `316P/337W/0F/105S`, identical to the pre-fix passing run.
   The fix removed the failure mode and changed nothing else.

12. ~~**Note to `entity-core-go`: a bare `-peers` core run is red against their own reference peer**~~
   ✅ **DRAFTED 2026-09-03**, routed to `entity-core-go` that day, in flight.
   `validate-peer -profile core -peers a,b` against two instances of the pinned `entity-peer`
   returns `200 total, 161 passed, 1 failed, 38 skipped` — the FAIL naming a missing
   `--inbox-relay-registry`. Reads as a harness/config gap their own `validate-complete.sh` exists
   to close, not a peer defect, and RELAY/NETWORK/SUBSCRIPTION are out of scope here so we are not
   asking for the 38 skips. The one ask is whether a bare `-peers` run should preflight its own
   configuration and skip-with-a-reason rather than FAIL.

**New this session — `tools/coherence-gate.py`, in `make lint`.** The sixth root-level gate, and
the first that asks whether a document agrees with itself: all 46 primary-table rows and all 46
per-peer prose banners must equal the peer's committed report. The other five ask whether numbers
are comparable, whether anchors resolve, whether links reach real files — and all of them pass a
tree publishing `595P/54W` for a peer whose own report says `313P/336W`. It found one defect
immediately: 13 published banners were still anchored on a dead `dev` commit eight days after the
tool that prevents that shipped. **It does not retire the hand-walk**, and notably does not catch
the `§5` defect that motivated half of it — there is no way to distinguish "§5 of this file" from
"§5 of the spec".

**Closed 2026-09-08 — the `0.8.2.11` catch-up and the §6.3 put-admission ladder, together.** Both
anchors moved in one step: spec snapshot `v0.8.2.3` → **`v0.8.2.11`**, executed set `758` → **`778`**
(`c34abcae…` → `7aa6f3de…`), nineteen new core checks of which thirteen are `catConnectivity`. All 46
peers are 0-FAIL on the larger set and every tracked report was **re-measured**, not copied.

**The put ladder is the part worth remembering, because it was the arc's first ACCEPT-side rule and
the measurement was the maximum bad case.** §6.3 governs what a peer *accepts*: a submitted entity
must be a map with non-empty text `type`, present `data` and a well-formed `content_hash`, and a peer
**MUST NOT** compute a missing `content_hash` on the submitter's behalf. Arch's instruction was
explicit — *do not size this from the assumption that the cohort is conformant* — and it was right:
**0 of 46 implemented any row**, **36 accepted a two-key `{type, data}` submission and STORED it**
(holding an entity under a hash nobody supplied), and **10 bound a path to content that did not hash
to the hash they were given**, a §1.8 failure the code table does not even reach. Closed at 46 of 46,
6 of 6 on `tools/put-probe`, `+4,201 / −128` across 56 files — one ladder authored from the spec and
propagated. **It moved no conformance check**, verified per-check rather than by summary: the pinned
oracle carries no vector on that surface, so the ladder is additive at this check set and the re-pin
that will gate it is a separate step.


**Closed 2026-08-30 — the cohort. `cobol` and the three ISA peers reached `755 · 0F`, and two of
the four had been misdiagnosed.** `cobol`'s 30F was 24 cascade + 5 real + 1: an unchecked copy of
wire data into a fixed 8192-byte field let a 16 KiB `tree.put` trip glibc's fortify check and kill
the process, after which every check reported connection-refused. The ISA trio's "connection-
pressure family" was a §4.9(c) silent drop — an op ladder that dispatches on length answered
*nothing* for `ping`, which collides with `echo` at 4 bytes, so every connection cost the caller a
full 20 s timeout until the budget expired. Both diagnoses had survived multiple investigations
because a silent drop bills the caller and a fortify abort leaves no trace. The trio also took the
§5.5 delegation chain, ported from `wasm-wat`. `CONFORMANCE-MATRIX.md` §1a carries the retraction
with the superseded measurements left intact.

**Closed 2026-08-29 — `wasm-wat` got a real §5.5 delegation chain and is `755 · 0F`.** Its three
remaining failures were never the mint ceiling: the peer had no chain walk at all, so CAP-5, CAP-6
and CAP-6a were refused two gates before the mint they are named after, and about ten `security`
chain vectors were passing because it refused every chain rather than because it evaluated one.
The walk, §5.5a canonicalization on both the attenuation and dispatch surfaces, §5.6 attenuation
including constraints/allowances and the nil-vs-finite expiry rule, delegation caveats, CAP-6a
representability and §3.6 K-of-N all landed together; the row reached what was then the
cohort-standard 312P/337W/0F/106S. Two of the mistakes along the way were found only by measuring: framing the
chain surface without the dispatch surface, and a pattern matcher that refused every root listing.

**Closed 2026-08-29 — `turbowarp`, the other peer the propagation had not reached, took the
ordinary CAP fix and is `755 · 0F`.** The fix shape did not vary in the 37th language either:
MIN_DEFINED by construction rather than a `<= caller_exp` comparison, `created_at` sampled once,
overflow terms dropped, and `grants: []` accepted as the CAP-2 withdrawal form. Measured twice by
two destinations of the same tool, agreeing byte-for-byte.

**Closed 2026-08-28 — the CAP propagation, 13 publishable → 39.** All of M3 but `cobol`, 13 of
the 18 probes, and `node-red`. Three of the peers in that count were **never broken**:
`rust-wasm`, `rust-wasm-wasmtime` and `node-red` are thin seams over `../rust` and the
`typescript` engine, both fixed on 2026-08-22, and were being measured against build artifacts a
week older than the source they compile. A forced rebuild took all three to 0F on the first try.
Fixing that surfaced a tooling defect worth naming: `tools/tier-status.py` was applying its
reverify overlay unconditionally — the identical bug `tools/check-set-gate.py` had been fixed for
six days earlier, in the file beside it, reading the same directory. It disagreed with the tracked
gate about which peers were green; the tracked gate was right.

**Closed 2026-08-23 — the release-readiness pass.** Three defects routed in from DevOps, plus five
more found by walking the published tree by hand:

- **The 25 spec findings now publish.** They moved `research/stewardship/` →
  `protocol-generator/shared/findings/` under undated names. `SPEC-FINDINGS-LOG.md` — declared
  canonical, and therefore shipping — indexed all of them, called one a front door, and every
  document it named was being deleted from the public tree by the release keep-list. The register
  itself deliberately did **not** move (canon-filter is fail-closed on a declared path that is
  absent). Two of the 25 were archived findings cited from *published* fortran files at paths that
  had not existed for weeks.
- **Nine more files that the published surface names were being deleted** — four diagnostics and
  five cross-cutting paradigm surveys, now under `protocol-generator/shared/{diagnostics,
  evaluations}/`. The sharpest was not a doc link: `check-set-gate.py` prints the starved-categories
  probe's path *at runtime* as the reader's next step.
  **The fix for this class is to MOVE the file, not to declare it.** `CANONICAL-DOCS.toml` declares
  canonical documents; `protocol-generator/**` is outside every doc-root prefix and publishes with
  no declaration at all. Net keep-list change for the whole pass: **+1 entry, this file.**
- **This file moved `docs/status/` → `docs/`** and publishes again, per [ADR-0031] as corrected: the
  *dated* snapshots are working memory, the single rolling log is canonical. The move is the durable
  half — the two kinds are now separable by path instead of by remembering a filename.
- **Two internal-token leaks fixed** on files that already publish. Post-move re-scan: 0 hits across
  2,706 publishable files.
- **README self-contradiction** ("13 of 45 publishable" then "binds 40 peers"), plus a missing 4F
  group that had it accounting for 43 of 46 peers.
- **New gate — `tools/link-gate.py`, in `make lint`.** Nine gates run across this repo and the
  release pipeline and none asked whether a published document points at something a reader can
  open. It caught three breaks the findings rename itself introduced.

**Closed 2026-08-24 — the strip list, the ADR ruling, and a correction to our own rule.**

- **The eight dated cross-cutting syntheses now publish** — the red-team critical review of our
  own claims (954 lines), the convergence set, substrate-theory alignment, the machine-boundary
  assessment. `protocol-generator/shared/syntheses/`, undated, with an index. They were stripping
  at release while three of them were cited from the published surface. **The `research/` bucket
  of the strip list is now empty**; the remaining 111 files are the four buckets that are correct
  by ruling — ADRs, `docs/status/`, `docs/archive/`, in-flight `research/stewardship/`.
- **The ecosystem ADRs do not publish** — standing operator ruling. All 33 strip, deliberately.
  Citing `[ADR-NNNN]` by number stays fine; pointing a reader at the path does not.
- **Our documented `canon-filter` scope was FALSE and is corrected.** It said prose under a doc
  root drops "regardless of extension"; the tool was fixed to **prose-only** on 2026-08-23 after
  the old rule shipped a go mirror that failed its own test suite on stripped `.cbor` vectors.
  Found because a routed 119-file strip list disagreed with our own recomputation by three `.sh`
  files. Only the `.md` diagnostic was ever at risk; the moves stand, the recorded reason did not.
- **A near-miss that arrived through good behaviour:** the faithfully re-synced
  `AGENTS-STANDARD.md` pointed a public reader at `docs/adr/ecosystem/`, which strips. DevOps
  repaired the master; we re-synced again and found **three more of the same in our own authored
  files**, which their repair could not have reached.

**Closed 2026-08-22 — the committed reports match what we publish.** Every tracked per-peer
`status/CONFORMANCE-REPORT.{md,json}` had drifted a full oracle pin behind the matrix, so a clone
showed each peer contradicting its own published row. §1 was never wrong — it is census-backed — but
nothing gated those files. All 13 publishable peers were **re-measured** (each reproduced its
published number exactly) and `make lint` now runs `check-set-gate.py --tracked`. As of 2026-08-28
all 40 publishable peers carry a committed report at the pinned check set; the remaining 5 stay
behind by design — they owe the *fix*, not the paperwork.

## Where the detail lives

| Question | Doc |
|---|---|
| Where this is going, and how it ends | `docs/PROGRAM.md` |
| Per-peer conformance, tiers, catch-up backlog | `CONFORMANCE-MATRIX.md` |
| What the substrates taught us | `research/SUBSTRATE-TAKEAWAYS.md` |
| What 46 implementations found wrong with the spec | `protocol-generator/shared/findings/` |
| Session records / in-flight escalations | `research/stewardship/`, `docs/status/` |
| Oracle + spec pin provenance | `tools/oracle-pin.env` |
| Maintenance tier roster | `tools/peer-tiers.tsv` |
