# spec-data v0.8.3 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**:
0.8.3` on line 3, `ENTITY-CBOR-ENCODING.md` carries `**Version**: 1.8`, and
`ENTITY-NATIVE-TYPE-SYSTEM.md` carries `**Version**: 4.3` — **all three read out of this snapshot,
not assumed.**
**Snapshot type:** verbatim copy of the authoritative normative spec files — **no paraphrase,
byte-for-byte** (S2). Each file was hashed from the source blob with
`git show 55a9c4c:specs/<file> | sha256sum` and compared against the written copy **before**
acceptance; all three matched.

**Supersedes for new work:** `v0.8.2.31/`, `v0.8.2.28/`, `v0.8.2.25/`, `v0.8.2.11/`, `v0.8.2.3/`,
`v0.8.2/` and `v0.8.0/` (all kept in place as point-in-time pins — a snapshot is immutable once
stamped and amendments get a new directory, never an in-place edit).

**`EXTENSION-TREE.md` is NOT vendored, deliberately** — unchanged policy. We pin the three core
normative documents only; its Appendix A stays load-bearing *by reference* for §6.3's `put` error
codes and §2.2a for the resource-optional/BROAD-RESULT declarations §3.3 consumes. Read it in the
sibling; do not copy it here.

## ⭐ THE FIRST SNAPSHOT VENDORED FROM A RELEASED ARTIFACT SINCE `v0.8.2` — and it buys less than it sounds like

Every snapshot from `v0.8.2.3` through `v0.8.2.31` was vendored from an **unreleased** line, and each
manifest said so: *"there is no published artifact to vendor from,"* so the SHA-256 table was not
merely the preferred anchor but the only one. `0.8.3` **is** published — it is the tip of the source
repo's `master` — so that sentence no longer applies. **Two measurements say the digests stay the
only anchor anyway:**

- ⛔ **`0.8.3` IS PUBLISHED AND IS NOT TAGGED.** `git ls-remote --tags` on the source repo returns
  **`v0.8.0` and nothing else**, so the release this snapshot copies has no tag to cite and neither
  did `0.8.2`. [ADR-0015] says a tag is a release and a push is not; from inside a consumer's tree a
  published-and-untagged release is indistinguishable from one that never shipped. **Recorded here
  rather than worked around, and routed** — it is not ours to fix.
- ⬜ **The published history is authored fresh at the release boundary ([ADR-0027]), and this is the
  first snapshot where we can watch it happen.** `v0.8.2.31`'s provenance names source `dev` @
  `8958aab`; that commit is **no longer reachable from `dev`** and survives only on
  `archive/dev-0.8.3` / `release/0.8.3`. It still carries the digest we recorded
  (`f1024e65…`, verified here by re-hashing that blob), which is the whole reason a digest is the
  anchor and a commit is a convenience. **A source coordinate in an older manifest is not wrong; it
  has moved branches.**

## ⬜ THE `v0.8.3/` NAMING RULE IS SATISFIED, NOT BROKEN

`v0.8.2.31`'s own manifest and README carry the standing rule: *"Per the standing rule we do **not**
vendor a `v0.8.3/`: the fourth component is an arch-managed in-flight signal that the operator strips
and renames at the release cut."* **That rule was about not guessing an unreleased name, and its
condition has now occurred** — the operator stripped the component and named the number, so `0.8.3`
is no longer a prediction about what a cut would be called but the version string inside the file.
The directory is named for what its `ENTITY-CORE-PROTOCOL.md` says on line 3, which is the convention
every snapshot here follows.

**The series closed rather than continued.** `0.8.2.32` is the last four-component mark that will
ever exist; the text it names is the text in this directory. Per the source repo's own changelog the
component *"is stripped when a release is cut, the same way `0.8.0.x` was stripped at `0.8.2`"*, and
the per-revision marks stay in its release notes **because implementations cite them** — which we do,
in `tools/peer-tiers.tsv`'s `spec_pin` column and in `CONFORMANCE-MATRIX.md` §1. Development resumes
under `0.8.3.N`.

⚠ **Do not read this snapshot as `0.8.2.32` in prose, and do not read a `0.8.2.NN` pin as behind it
by arithmetic.** `0.8.3` **is** `0.8.2.32`'s text (measured below: two lines differ, one of them the
version header). A row pinned `0.8.2.31` is behind this snapshot by exactly one fold and that fold
added no obligation — so *behind* here is a provenance fact and not a conformance one.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` |
| Source ref | **`master`** (the released tip) at `55a9c4c`, also on `dev` and `release/0.8.3` |
| Source subject | `release: cut 0.8.3 — the heading, and the fourth component stripped from the spec header` |
| Method | `git show 55a9c4c:specs/<file>` into the snapshot path; each output hashed and compared against the source blob before acceptance. All three matched. |
| Read at | 2026-09-27 |
| Spec text unmoved since the cut | verified — no commit touches `specs/` after `55a9c4c` |

## Files (the three authoritative normative inputs)

| File | SHA-256 | vs `v0.8.2.31` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `681ee52f593eed61cb113008f5ad60f3bf453850c8a8243e5cc3b5052eb1770a` | moved (`f1024e65…`) |
| `ENTITY-CBOR-ENCODING.md` | `36e83350944d304316fc7f434c85bdd5e0060f00f0ea1bc50d67bd0fa8664d5f` | **byte-identical** |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `6272423bb134693d4d09111e5ffdf07372845217c40d5f08c167a60c1b49e4de` | **byte-identical** |

⚠ **The two identical rows were established by DIGEST, not by their `Version:` headers** — the
standing rule, and it was earned on `ENTITY-NATIVE-TYPE-SYSTEM.md` reading `4.2.1` on both sides of a
content move (`entity-system-conformance`'s `F79`). Here the headers agree *and* the bytes agree, in
both directions, which is the only state in which a header-keyed read happens to be right and still
tells you nothing about the next snapshot.

## What moved since `v0.8.2.31` — measured here, line by line, not read off a packet

One revision (`0.8.2.32`) plus the release cut. **One file changed. 6 hunks, 32 added lines, 28
removed.** The whole delta is accounted for, with nothing left over in either direction:

| what | lines | |
|---|---:|---|
| A §9.1 floor row, re-emitted with an authority clause appended | **26** | each added line is **exactly** its removed line plus `**§X is the normative home and this row is a restatement (0.8.2.32).**` (and that sentence's period) — proven by normalizing the clause away and matching the two sets, 26 of 26, 0 unexplained |
| A two-paragraph note in the §9.1 preamble | 4 | two `>` spacers and two `>` paragraphs: the rule is now satisfied across the section, and *a row that CITES a section is not thereby a restatement* |
| The version header | 1 | `0.8.2.31` → `0.8.3` |
| Three internal cross-references repaired in §"Envelope"'s `included` parenthetical | 1 | `ENTITY-NATIVE-TYPE-SYSTEM §1057` → **`§8.3`**, `EXTENSION-QUERY §5.5` → **`§4.3`**, `EXTENSION-REVISION §4.3` → **`§4.4.2`**. `§1057` is a line-number fossil in a section-number slot; made at the cut itself, not in the fold |

### New `[MUST]`-marked obligations: **ZERO** — and the accounting above is the evidence, not a scan

The count is not *"we grepped for MUST and found nothing new"* — 12 added lines contain the word,
because a re-emitted floor row carries whatever its rule said. It is that **every added line is a
removed line plus a pointer**, so no added line states a rule its removed twin did not. `.32` is a
**self-application fold**: `0.8.2.31` added the rule *a row here that restates a rule stated
elsewhere NAMES that section as its normative home `[MUST]`* and applied it to the two rows it was
investigating; `.32` applies it to the other 25 it governs.

⭐ **This fold is `KS-87`, ours, filed 2026-09-16 and ruled the day it was read** — and the fold went
further than the finding: it found a **26th** row, in §1.11 *Boundary Conformance*, a second
normative floor our ask did not name. Their tracker also records the half we understated: the
501/404 pair's authorities point **opposite ways** (§6.2 declares itself §3.3's restatement for 501,
§3.3 declares itself §6.2's for 404), and two rows were ruled **not owed** a pointer because this
list is their only home.

### What this costs the cohort: **nothing to sweep**

A peer's behaviour is untouched by 26 pointers, a preamble note and three repaired citations. **There
is no `0.8.3` sweep**, and a `spec_pin` of `0.8.2.31` does not become false. What *is* owed is
unchanged by this vendor and is stated here so the two are not confused: the **six `.31` behaviour
items outstanding cohort-wide**, none of them gated by the pinned 778-check set
(`resolve_peer_scope`; §7a.1b's per-call `deadline_ms` `[MUST]`, at **0 of 46**; §4.6 step 3's
binding-not-form test; §4.11's bounded close; tag policy at any nesting depth; and
`501`-only-after-`check_permission`). `CONFORMANCE-MATRIX.md` footnote ¹⁴ enumerates them per item.

⚠ **One of those six is now published as a BREAKING change, and that is new information even though
the rule is not.** The source repo's `0.8.3` notes file *"`501 unsupported_operation` is reachable
only after the permission check passes"* under **Changed in ways that can break an existing caller**
— a request both unauthorized and unimplemented answers `403`, and until a peer reorders, its
`501`-versus-`403` is a two-valued oracle that enumerates a handler's whole operation set to any
caller holding any grant on the path. The rule landed at `0.8.2.30`; what changed at the cut is that
it is now a published obligation against a published version number, and our cohort state for it is
**unknown on 46 peers** (the `go` vanguard passes the candidate oracle's check; nothing drives it
elsewhere).

## Consumption state

**Not consumed at the moment of stamping, and vendored ahead of the work on purpose** — the correct
order, recorded as a remedy in `v0.8.2.25`'s manifest and held since. At stamping time `spec_pin` is
**`0.8.2.31` on the 26 maintained-tier rows and `0.8.2.25` on the other 20** (gated by
`tools/spec-pin-gate.py`), so nothing in the tree claims this snapshot yet.

**The oracle pin does NOT move with this vendor**, unchanged policy: the spec snapshot is what peers
are *written against*, the oracle pin is what they are *measured against*, and nothing requires the
two to move together. It remains `78db4a9` / executed set `7aa6f3de…` / 778 checks.

**`GUIDE-CONFORMANCE.md` is unmoved and was verified, not assumed.** `tools/oracle-pin.env` pins
`guide_conformance = 821341f4…` (read 2026-09-22); re-hashed at the source repo's `dev` tip on
2026-09-27 — **identical**. The guide is not vendored here (non-normative, arch-owned) and stays
pinned by hash in that file.
