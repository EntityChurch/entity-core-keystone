# Running the S1→S5 pipeline as an overseer + per-stage sub-agents

> Process note (plain prose, not a state machine — per AGENTS.md). This is *how*
> we drive the phase contracts in this directory, not a new set of gates. The
> gates are still the ones in `PHASE-S*.md` and the oracle.

There are two ways to run `/entity-rosetta <lang>` S1→S5:

1. **Single session, all five phases inline.** One agent walks S1→S5 in one
   context. Simple, but the context accumulates every phase's noise; late phases
   drift and slow down (the "it took quite a bit of time" problem).
2. **Overseer + sub-agents (this note).** A primary/overseer session holds only a
   thin coordination thread and spawns a **fresh sub-agent per stage**. Each
   sub-agent starts clean, does one phase, hands back a report; the overseer
   reviews it against the phase gate and either advances or bounces it back.
   Fresh-context-per-stage is what keeps late phases from bogging down.

## Relationship to the coordination-layer runbook (the established practice)

The coordination discipline itself — the worktree/two-clone model, memory-seeding,
and S4-port-isolation for concurrent runs — is owned by an internal coordination
runbook that is **not part of this repo and is not published**. It is named here by
role rather than by path, because a public reader cannot open it and a citation they
cannot resolve is worse than none. What matters for anyone reading *this* file is
that the discipline lives somewhere else on purpose: **do not duplicate it here.**

**Per-stage-sub-agent is the practiced model, not a new idea.** That runbook's
prose header talks about "a sub-agent per language," but its own proof records are
explicit that the *actual* decomposition was per **stage**: *"one sub-agent per
phase, all background"* (the Common Lisp and Zig full-pipeline entries). The
overseer spawns a fresh sub-agent for S1, reviews, spawns a fresh one for S2, and
so on — tracking only the transitions between them. The parallelism ceiling
reached so far was **two languages at once** (C+Ada, Ruby+Go+Prolog), each still
decomposed stage-by-stage and gated forward on its own report — not two languages
each run end-to-end in a single sub-agent. This note just writes that practice
down in the keystone repo so it's local to the phase contracts it drives.

## The overseer does / does not

The overseer (primary session):

- **Does:** brief each stage sub-agent; review its report against the phase exit
  gate; run/read the oracle verdict at the gate; commit each green stage locally
  (DCO-signed); decide advance-vs-bounce; keep the ambiguity/findings log honest;
  write the handoff.
- **Does NOT:** write peer code, hand-roll the codec, run `podman build` inline,
  or "just fix it myself." Stage work happens in the sub-agent. If the overseer
  starts editing `src/`, the pattern has collapsed back to single-session.

## The briefing packet (what each stage sub-agent gets)

A fresh sub-agent has none of the overseer's context, so brief it explicitly:

- The phase contract: `lifecycle/PROMPT-CONSTANTS.md` + `lifecycle/PHASE-S<N>-*.md`.
- The spec: the newest snapshot under `spec-data/` (or the one named) and its `MANIFEST.md`.
  The phase files carry process only; behaviour comes from the spec.
- The profile: `protocol-generator/<lang>/profile.toml` (once S1 authors it) — the
  authority on every library/idiom/packaging choice. *Profile decides; the agent
  doesn't.*
- The prior stage's handoff: `protocol-generator/<lang>/status/PHASE-S<N-1>.md`
  and the ambiguity log, so it picks up where the last stage left off.
- Cohort precedents to study (not copy): the nearest already-shipped peers. For
  an FFI-hybrid alien substrate, that's COBOL / Tcl / Rexx (`status/` + `profile.toml`).
  **Withhold them on a control build** — one that measures whether a peer can be
  built from the spec — and say in the handoff that they were withheld.
- The boundaries: spec-data is immutable, oracles are never doctored, no writes
  outside the working tree, container-bound execution with the resource caps.

## One peer first, then the rest

When the same change has to land on several peers, do not brief them all at once. **Brief one —
the pilot — and run it to its report.** Before any other builder starts, fold what the pilot
learned back into the brief: every instruction that turned out wrong, every point the text did
not decide and the reading the pilot chose, every slow step and how to avoid it. Then brief the
rest with the corrected brief; those may run side by side.

A defect in a brief costs once when the pilot finds it, and once per builder when every builder
finds it for itself. Launching all at once freezes the brief at its least-informed version. Pick
as the pilot the peer closest to the reference implementation, so that what goes wrong is the
brief's fault and not the substrate's. Measure the cost of the pilot and of each follow-on run,
and it should fall: if the second builder costs as much as the first, the brief did not learn.

## When several builders take the same rule in parallel

Five builders reading one text will split wherever it is silent or disagrees with itself, and each split is
invisible unless the reports are compared. So every parallel brief carries, and the overseer does, three things:

1. **The brief asks for it by name:** *"Where the text does not decide, or two clauses disagree, choose the
   fail-closed reading, name the sentence(s), and list it under 'where the text did not decide'."*
2. **The overseer diffs those lists across the builders** before committing anything as cohort behaviour.
3. **An alignment brief fixes one reading per split, and every builder writes a unit row asserting it** — first
   checking what its peer does now. A row that goes red names the peer that diverged; a row green from the start
   is evidence, not an assumption. The split also goes upstream as a finding: the alignment is M1's reading, not
   the text's.

**A builder's side finding is reported, not built, and it does not open a round.** Builders reading the same
functions will report drift next to what they were sent for. The overseer sorts each one: **ours** (the text is
clear and we are wrong), or **the spec's** (unclear or silent, so it goes upstream as a finding). It then routes
the spec's and lists ours. A second round goes to the operator first. *(2026-12-07: four items built clean, six side
findings came back, and the overseer briefed five more builders on them unasked. The operator stopped it: the job was
parity on the four.)* For the same reason, a brief's "choose the fail-closed reading" clause applies only to the
items the brief names. A builder that applies it to adjacent code it was not sent to creates a split that did not
exist before (2026-12-07: two of five did, on a null caller capability).

**Never wait on the slowest builder, and do not send a second wave for a few lines.** Align the finished builders'
splits as soon as their reports are in; the slow one (Lean: minutes per rebuild, and each plant is a rebuild) is
aligned when it lands. When the alignment is a handful of lines per peer, the overseer makes it directly, with a row
and a plant each, rather than spawning another builder per peer. *(2026-12-07: four peers sat finished for an hour
while Lean ran its plants, and a second five-builder wave was briefed for four small splits. The operator stopped it;
the overseer made the four alignments directly in about the time one builder would have taken to start.)*

Two more things every parallel brief states outright, because each was learned by a builder deviating
from a brief that did not:

- **Workers get source edits and their own compile/test runs only** — `--security-opt label=disable`,
  no `:Z`/`:z` on any mount. Every `run-s*.sh`, probe, sweep and census mounts the repo `:Z` and is run
  by the overseer, serially, after the workers stop.
- **A plant is restored from a copy of the worker's own green file, never by `git checkout`.** The
  worker's change is uncommitted, so a checkout reverts the change along with the plant (2026-12-07: a
  brief said `git checkout`; all five builders saw the trap and restored from scratch copies).

## The per-stage gates (advance only when the gate is green)

| Stage | Sub-agent produces | Gate the overseer checks before advancing |
|---|---|---|
| **S1** profile | `profile.toml`, `arch/PROFILE-RATIONALE.md`, `containers/<lang>-toolchain/`, `status/PHASE-S1.md`, ambiguity log | Every profile field populated (no `TBD` blocking S2); container authored; no blocking-severity ambiguity |
| **S2** codec | codec `src/`, `status/CHECKLIST.md`, `status/PHASE-S2.md` | **`wire-conformance` byte-identical on every vector, 0 fail** (or the FFI differential); every `session/` known-answer vector replayed |
| **S3** peer | peer `src/`, smoke runner, `status/PHASE-S3.md` | **Smoke runner green** (the spec's connection establishment both ways over the mandatory channel, an unserved path, out-of-order replies); peer compiles; reads as native `<lang>` |
| **S4** conformance | `CONFORMANCE-REPORT.{md,json}`, `status/PHASE-S4.md` | **`validate-peer --profile core` Result: PASS — 0 FAIL**; every skip outside core scope explained; report is `P/W/F/S @ <check_set_digest>` |
| **S5** publish | README, license, CI, packaging, `status/PHASE-S5.md`, matrix row | Publishable artifact; **no green report → no publish**; `CONFORMANCE-MATRIX.md` row added |

A failed gate **bounces to the same stage** (re-spawn or `SendMessage` the stage
sub-agent with the specifics) — never advance on a red or a skip. A skip counts as
a failure until it's bisected and honestly allow-listed.

## Isolation on this machine

The parallel runbook's worktree/two-clone model is for a machine running several
languages at once. On a machine building **one** language, the established local
convention is to build **in-place on `dev`** (that's how Tcl #23 and Rexx #24 were
done here), committing per stage. The stage sub-agents share this one tree — which
is *required* for the per-stage model, since S2 builds on S1's committed profile,
S3 on S2's codec, and so on. Commits stay **local; pushing is a deliberate
operator step** (no force-push, no history rewrite — the golden rules hold).

**When the lead also commits in the tree a builder is working in, the lead commits by pathspec:
`git commit -s -- <paths>`, never a bare `git commit` after `git add`.** There is one index per tree. A builder's
staged work (a `git rm`, a `git mv`) is in it, and a bare commit takes the whole index, whatever the lead added. It
happened twice in different shapes: a builder's commit went out inside the lead's push (2026-12-08), and the lead's
commit carried a builder's staged deletion of a peer's old sources (2026-12-10, java). Checking `git log
origin/dev..HEAD` before a push catches the first shape and not the second. A commit by pathspec takes only the named
paths, whatever is staged. Better still, when the lead expects to commit during a builder's run, start the builder in
its own worktree.
