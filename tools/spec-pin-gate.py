#!/usr/bin/env python3
"""spec-pin-gate — the per-peer SPEC pin is declared, machine-readable, and reconciled.

WHY THIS GATE EXISTS
  `CONFORMANCE-MATRIX.md` §1's `Spec` column published `v0.8.0` on all 46 rows while the
  cohort sat at `0.8.2.25`, and nothing objected: the column was HAND-MAINTAINED and no gate
  watched it. It was corrected on 2026-09-16 with a footnote ending "a value that is correct
  today and ungated is a value that is correct today" — and it was FALSE ON TWO ROWS THE SAME
  DAY, because `fortran` and `unison` had never been swept at all and the column published
  them at `0.8.2.25` regardless.

  So there are two separate defects and this gate answers both:
    (1) a per-peer fact kept only as prose drifts, and
    (2) a sweep run TRANCHE-BY-TRANCHE cannot see a peer that no tranche touched — every
        tranche reports honestly about its own peers and none ranges over the roster.

  `tools/peer-tiers.tsv` gains a `spec_pin` column: the spec revision each peer was last
  SWEPT to, written by the sweep that moves the peer, with an explicit `unknown` token and
  never an empty cell. Requested in exactly this shape by `entity-system-conformance`
  (`ROUTING-2026-09-16-a-entity-core-keystone-the-per-peer-spec-pin-is-a-column-in-the-roster-…`
  §1), whose census consumes it; named as owed by our own matrix footnote 12 the same day.

WHY `unknown` MUST BE SPELLABLE, AND AN EMPTY CELL IS AN ERROR
  Conformance's §4, and it is the argument: an empty cell reads as "not applicable" to one
  reader and "nobody has established this" to another, and those are different claims. An
  explicit `unknown` costs one token and makes the gap countable. This gate refuses a blank.

WHY NOT `profile.toml`
  Every peer already has a `[spec]` table with `v7_version_pinned`, and conformance measured
  it before answering: present on 24 of 46, spanning five distinct v7-era values plus three
  peers carrying the free-text `"v0.8.0 / V8"`, and 0 of 46 mention `0.8.2`. A STALE field is
  worse than an absent one — it parses, it is plausible, and it answers with confidence, so
  nothing in the path goes red. That is the argument for a column with a WRITER and a GATE
  rather than a second value in a table nobody is obliged to update.

WHAT IT CHECKS
  1. COMPLETE + WELL-FORMED. Every roster row declares a `spec_pin`; each is a revision token
     (`0.8.2.25`) or the literal `unknown`. Blank is an ERROR.
  2. COHERENT WITH WHAT WE PUBLISH. Every §1 row's `Spec` cell equals that peer's roster
     `spec_pin`. Two hand-maintained copies of one fact drift; this is the only thing that
     can see it. Fails.
  3. BEHIND THE COHORT. Peers whose pin is not the newest declared revision are REPORTED with
     a count, not failed — a gate held permanently red by disclosed backlog gets ignored,
     which is worse than no gate (written down three times in AGENTS.md before this file).
  4. THE NEWEST VENDORED SNAPSHOT, AND THE SENTENCE IN `AGENTS.md` THAT NAMES IT. The directory
     listing of `protocol-generator/shared/spec-data/` is the fact; the prose is a claim about
     it. ERROR if they disagree, or if the sentence cannot be found at all.

     WHY THIS ONE IS A GATE AND NOT A NOTE: that sentence has rotted TWICE. It read "`v0.8.2`
     is the current pin" through four snapshots and a whole cohort sweep, and then held
     `v0.8.2.31` across a release that renumbered the spec to `0.8.3`. Both times every GATED
     number was correct throughout — which is the point. A pin is a claim, and the sentence
     stating it rots while the numbers hold. Second occurrence in a different shape is this
     repo's promotion bar, so it stops being a thing a reader is asked to remember.

     The implementation gap (newest VENDORED vs newest IMPLEMENTED) is REPORTED, never failed:
     vendoring deliberately runs ahead of implementation, so a gap is the discipline working.
     What is checked is that the gap is STATED CORRECTLY.

  5. THE PIN FILE'S `spec_snapshot` LINE, AGAINST THE M1 ROWS. `tools/oracle-pin.env`'s live
     `spec_snapshot = v<X>` must name the `spec_pin` every M1 roster row carries. ERROR if not.
     WHY: at the 0.8.4.13 re-pin (2026-12-09) the roster moved to `0.8.4.13`, and the pin file kept
     `v0.8.4.11` with M1 described as "built to it". coherence-gate copies that line into all
     five M1 banners and checks only that they AGREE with it, so five published reports said
     `v0.8.4.11` and every gate was green. Third rot of a pin sentence while the numbers held.

  6. THE MATRIX'S **Cohort:** HEADLINE, AGAINST THE ROSTER AND THE §1 ROWS. Every spec version the
     headline names in backticks must be a `spec_pin` some roster row carries, the newest pin
     the roster carries must be among them, and every check-set digest it names (`<8 hex>…`) must
     be one a §1 row carries in its Oracle-pin column. ERROR otherwise, or if the headline is gone.
     WHY: on 2026-12-22 the headline still said M1 was built to `0.8.4.15` and "0-FAIL outside
     thirteen declared draft-proposal checks", with java, python, rust and c "at the retired
     1083-check set `b35e97eb…`" — a day after every one of those had moved, while every §1 row
     under it was right and `coherence-gate` (which reads the rows) was green. Fourth rot of a pin
     sentence while the numbers held; the first in the document a public reader opens first.

  `--since <ref>`  THE SWEEP RECONCILIATION, and it is the check that would have caught the
     two unswept peers. It is a SET DIFFERENCE, not a measurement:
       (a) peer's source changed in the range, `spec_pin` row did NOT  -> the sweep moved the
           peer and failed to record it. Unambiguous; ERROR.
       (b) `spec_pin` advanced in the range, peer's source did NOT     -> "recorded but not
           swept". This is the `fortran`/`unison` shape.
     (b) is NOT automatically a defect: the 0.8.2.25 sweep had rules that several peers
     satisfied BY CONSTRUCTION, and a peer measured-and-needing-nothing is a real outcome.
     It is an ERROR *unless acknowledged* with `--ack-unchanged <peer>[,<peer>…]`, which
     forces the claim to be made out loud by whoever closes the sweep instead of being the
     silent default. That is the whole point: the claim "we measured it and it needed
     nothing" is fine, and it must be SAID.

USAGE
    python3 tools/spec-pin-gate.py [--quiet]
    python3 tools/spec-pin-gate.py --since <ref> [--ack-unchanged a,b]
    python3 tools/spec-pin-gate.py --self-test
"""

import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ROSTER = REPO / "tools" / "peer-tiers.tsv"
MATRIX = REPO / "CONFORMANCE-MATRIX.md"

UNKNOWN = "unknown"
# A spec revision as the ecosystem spells it: 0.8.2 / 0.8.2.25. Deliberately NOT accepting a
# leading `v`: the matrix published `v0.8.0` for months and the bare form is what the
# snapshot directories and every routing packet use.
REVISION = re.compile(r"^\d+\.\d+(?:\.\d+){0,2}$")

# THE 0.8.2 SERIES IS CLOSED, AND THE COMPARATOR CANNOT SEE THE EQUIVALENCE THAT CLOSED IT.
# `0.8.2.32` and `0.8.3` are THE SAME TEXT. The fourth component is an in-flight marker that lets
# core text move without inventing a release number, and the operator STRIPS it at the cut — the
# source repo's changelog says so in those words, and says `0.8.0.x` was stripped at `0.8.2` the
# same way. Measured here when `v0.8.3/` was vendored: the released file differs from the `.32`
# fold by two lines, one of which is the version header.
#
# Two consequences, and each needs a rule rather than a reader who happens to remember:
#
#   1. A row pinned `0.8.2.32` is LEVEL with one pinned `0.8.3`, not behind it. Compared as
#      integer tuples (0,8,2,32) < (0,8,3), so an un-normalized column reports the `.32` peer as
#      behind the cohort — a peer penalised for spelling.
#   2. `0.8.2.33` and up name revisions that CANNOT EXIST. Worse than merely wrong: such a value
#      sorts ABOVE `0.8.3`, so it silently becomes the `top` every other row is reported behind,
#      and the report reads as a 45-peer backlog caused by one typo. That is this gate's own
#      failure mode — a hand-maintained value nothing objected to — aimed at the version
#      vocabulary instead of at the column.
#
# Deliberately NOT generalized to `0.8.0.x`: that series is closed too, but its last mark was
# never recorded here and inventing a bound would be the same mistake in the other direction.
CLOSED_SERIES = {"0.8.2": (32, "0.8.3")}
SERIES_MARK = re.compile(r"^(\d+\.\d+\.\d+)\.(\d+)$")


def canonical(pin):
    """A pin as the RELEASED vocabulary spells it. `0.8.2.32` -> `0.8.3`; everything else as-is.

    Used for ORDERING only. The roster-vs-matrix equality check compares the literal strings on
    purpose: two copies of one fact that disagree on spelling are still drifting, and a
    normalizing comparison there would hide it.
    """
    m = SERIES_MARK.match(pin)
    if m and m.group(1) in CLOSED_SERIES:
        last, released = CLOSED_SERIES[m.group(1)]
        if int(m.group(2)) == last:
            return released
    return pin

# Display names in §1 that do not normalize to their directory. Kept in step with
# tools/coherence-gate.py's copy by hand; both are three entries and a rename would break
# check 2 loudly rather than silently, which is the acceptable direction.
ALIASES = {"c#": "csharp", "c++": "cpp", "oz / mozart": "oz", "pure data": "pd"}

ROW = re.compile(r"^\|\s*\*\*([^*]+)\*\*[^|]*\|")
PWFS = re.compile(r"\d{3}P/\d{2,3}W/\d+F/\d{3}S")

# Commit subjects that constitute a cohort sweep. Override with --sweep-grep. This is the
# convention this repo already writes ("sweep tranche 9g: …", "sweep fortran to 0.8.2.25, …",
# "vanguard: go and python to 0.8.2.25, …") and a proxy is all a commit graph can offer —
# see swept_peers().
#
# BROADENED 2026-09-16 from `^(sweep tranche|vanguard)`, and the reason is this file's own
# subject matter. The tail of a sweep is not a numbered tranche: closing `fortran` and
# `unison` — the two peers this gate exists because nobody swept — produced subjects of the
# form "sweep <peer> to <rev>", which the tranche-only pattern could not see. It then
# reported both peers as pin-advanced-but-never-touched, i.e. it accused the commits that
# closed the hole it was built for. A pattern keyed on the ONE spelling that existed when
# it was written misses the deviants systematically, not randomly.
#
# The hit list was DIFFED across the change rather than the count being trusted (the
# ascii-wire-gate lesson: a tightening that drops three whole syntax families still returns
# a plausible number). Over `b71b940f~1..HEAD`, the range this gate is run on: 17 matches
# before, 18 after, and the single added commit is the fortran sweep. No other subject in
# the range begins with "sweep".
#
# BROADENED AGAIN 2026-09-17, THIRD SPELLING, AND IT IS THE SAME DEFECT THIS COMMENT WAS
# WRITTEN ABOUT. `^(sweep |vanguard)` cannot see "second vanguard: python takes the same
# shape…" — the python vanguard of the 0.8.2.31 arc — so closing that sweep reported
# `python` as pin-advanced-but-never-touched and the claim had to be waved through with
# --ack-unchanged, which is exactly the silent default the flag exists to prevent. A
# pattern anchored at the start of the subject is keyed on the ONE word order that existed
# when it was written; `vanguard` is a WORD in the subject, not a prefix of it.
#
# Hit lists diffed over both ranges rather than the counts trusted: `39273373~1..HEAD`
# (this sweep) 22 -> 23, `b71b940f~1..HEAD` (the wider range) 41 -> 42, and in BOTH the
# single addition is that one commit. Nothing else in either range contains the word.
SWEEP_SUBJECT = r"^sweep |\bvanguard\b"


def peer_dir(display):
    key = display.strip().lower()
    return ALIASES.get(key, key.replace(" ", "-"))


def read_roster(text=None):
    """[(lineno, peer, spec_pin)] — blanks preserved so check 1 can see them.

    The column is located BY HEADER NAME, never by index. `spec_pin` was inserted at index 3
    on 2026-09-16 and moved `note` from 3 to 4; `--since <ref>` reads the roster as it stood
    at an arbitrary older commit, where index 3 is the note. A positional read would have
    scored every peer's note as its pin and reported the whole cohort as moved — the
    five-parsers-one-file defect this repo ratified the day before, inside the gate written
    to answer it. A roster with no `spec_pin` header yields "" for every peer, which is the
    honest answer: that revision declared none.
    """
    src = text if text is not None else ROSTER.read_text(encoding="utf-8")
    idx = None
    out = []
    for n, line in enumerate(src.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        if f[0] == "peer":
            idx = f.index("spec_pin") if "spec_pin" in f else None
            continue
        out.append((n, f[0], f[idx] if idx is not None and len(f) > idx else ""))
    return out


def matrix_specs(text=None):
    """peer -> (lineno, spec cell). A §1 row is a bolded name plus a P/W/F/S."""
    src = text if text is not None else MATRIX.read_text(encoding="utf-8")
    out = {}
    for n, line in enumerate(src.splitlines(), 1):
        if line.lstrip().startswith(">"):
            continue  # a dated `>` note block is history, not a live claim
        if not line.startswith("| **") or not PWFS.search(line):
            continue
        m = ROW.match(line)
        if not m:
            continue
        cells = [c.strip() for c in line.split("|")]
        if len(cells) < 4:
            continue
        # Strip a trailing footnote marker (` 13`, superscript) and the backticks.
        cell = re.sub(r"[^\x00-\x7f].*$", "", cells[3]).strip().strip("`").strip()
        out[peer_dir(m.group(1))] = (n, cell)
    return out


def newest(pins):
    """The highest revision present, as a sort key over integer components.

    Ordering runs on canonical() so a closed series' last mark does not sort below the release
    that renamed it — see CLOSED_SERIES.
    """
    vals = [canonical(p) for p in pins if REVISION.match(p)]
    if not vals:
        return None
    return max(vals, key=lambda v: tuple(int(x) for x in v.split(".")))


SPEC_DATA = REPO / "protocol-generator" / "shared" / "spec-data"
AGENTS = REPO / "AGENTS.md"
SNAPSHOT_DIR = re.compile(r"^v(\d+\.\d+(?:\.\d+){0,2})$")
# The claim in AGENTS.md's spec-data paragraph. Matched loosely after the version so the
# sentence can keep saying whatever else it needs to about the snapshot.
AGENTS_CLAIM = re.compile(r"\*\*`v(\d+\.\d+(?:\.\d+){0,2})` is the newest vendored")


def vendored(root=None):
    """Every snapshot directory name, as bare revisions. Ordered newest-first by canonical()."""
    root = root or SPEC_DATA
    vals = []
    for p in sorted(root.iterdir() if root.is_dir() else []):
        m = SNAPSHOT_DIR.match(p.name)
        if p.is_dir() and m:
            vals.append(m.group(1))
    return sorted(vals, key=lambda v: tuple(int(x) for x in canonical(v).split(".")), reverse=True)


def check_vendored(agents_text=None, root=None):
    """Check 4. Returns (errors, reports, n_snapshots)."""
    errors, reports = [], []
    snaps = vendored(root)
    if not snaps:
        return ([f"{SPEC_DATA}: no v<revision>/ snapshot directories found. Either the tree "
                 f"moved or this check is reading the wrong place — it must never pass by "
                 f"examining zero things."], [], 0)
    newest_vendored = snaps[0]
    text = agents_text if agents_text is not None else AGENTS.read_text(encoding="utf-8")
    m = AGENTS_CLAIM.search(text)
    if not m:
        errors.append(
            "AGENTS.md: the sentence naming the newest vendored snapshot is GONE or reworded "
            "past this check (wanted: **`v<revision>` is the newest vendored). The claim is "
            "gated because it has rotted twice; if the wording must change, change the regex "
            "in the same commit."
        )
    elif m.group(1) != newest_vendored:
        errors.append(
            f"AGENTS.md: claims **`v{m.group(1)}`** is the newest vendored snapshot; the "
            f"directory listing says **`v{newest_vendored}`**. The prose has rotted — this is "
            f"the third occurrence of that shape and the reason this check exists."
        )
    return errors, reports, len(snaps)



# Check 4c. ONE RELEASED TEXT IS VENDORED. 2026-12-03: `spec-data/` held 25 snapshot
# directories, every superseded text kept "as a point-in-time pin", and nothing read 22 of them.
# A second copy of a normative text is a second authority (ORACLE-AND-PINS, the vendored-corpus
# entry), and a copy kept "in case" is a copy nobody re-checks. So the newest snapshot is the one
# vendored text, and every OTHER directory must be named here with what reads it. Moving the pin
# leaves the previous newest unlisted, which is an ERROR until it is deleted in the same commit
# or given a reader here. A RETAINED entry naming a directory that is gone is an error too: a
# reason for something that does not exist is a claim nothing can check.
RETAINED = {
    "0.8.0": "the codec C-ABI contract (ffi-generator/c-abi/spec/) points its section "
             "references into this text; retargeting them is a C-ABI revision",
    "0.8.2.11": "tools/kind-c/connect-errors is derived from this text and names it as the "
                "source its derivation is checked against",
}


def check_retained(root=None, retained=None):
    """Check 4c. Returns a list of errors."""
    retained = RETAINED if retained is None else retained
    snaps = vendored(root)
    if not snaps:
        return []  # check 4 already refuses an empty listing; do not report it twice
    errs = []
    for s in snaps[1:]:
        if s not in retained:
            errs.append(f"protocol-generator/shared/spec-data/v{s}/: superseded by v{snaps[0]} "
                        f"and nothing is declared to read it. Delete it in the commit that moved "
                        f"the pin, or name its reader in RETAINED (tools/spec-pin-gate.py).")
    for s in sorted(retained):
        if s not in snaps:
            errs.append(f"tools/spec-pin-gate.py RETAINED names v{s}, which is not vendored. "
                        f"Remove the entry.")
        elif s == snaps[0]:
            errs.append(f"tools/spec-pin-gate.py RETAINED names v{s}, the newest snapshot. "
                        f"The newest needs no reason; remove the entry.")
    return errs

# Check 4b. The SAME paragraph also states what the cohort IMPLEMENTS, as two counts, and
# those rotted the way the snapshot name did: "26 rows at .31, 20 at .25" stood while the
# roster moved to 34/12 (eight backlog peers pinned 2026-09-28) — found 2026-10-01 by a
# recipe-drafting read, not by any gate. Every count the sentence names must equal the
# roster's count for that pin.
# Any number of `<pin>` on N clauses, and every pin the roster carries must be named
# (2026-10-01): the first re-pin under the tier policy left THREE implemented pins (M1 swept
# ahead to 0.8.3.20), and a two-pin regex could not read the sentence that said so.
IMPLEMENTS_CLAIM = re.compile(r"IMPLEMENTS is\s+\*\*(.+?)\*\*", re.S)
PIN_COUNT = re.compile(r"`(\d+(?:\.\d+){1,3})` on (?:the )?(\d+)\b")


def check_implemented(roster, agents_text=None):
    """Check 4b. Returns a list of errors."""
    from collections import Counter
    text = agents_text if agents_text is not None else AGENTS.read_text(encoding="utf-8")
    m = IMPLEMENTS_CLAIM.search(text)
    pairs = PIN_COUNT.findall(m.group(1)) if m else []
    if not pairs:
        return ["AGENTS.md: the sentence stating what the cohort IMPLEMENTS (**`<pin>` on N rows "
                "and `<pin>` on M**) is GONE or reworded past check 4b. Change the regex in "
                "the same commit as the wording."]
    have = Counter(v for _, _, v in roster)
    errs = []
    for pin, n in ((p, int(c)) for p, c in pairs):
        if have.get(pin, 0) != n:
            errs.append(f"AGENTS.md: claims `{pin}` on {n} rows; tools/peer-tiers.tsv has "
                        f"{have.get(pin, 0)}. The prose has rotted while the column held.")
    claimed = {p for p, _ in pairs}
    other = {p: c for p, c in have.items() if p not in claimed}
    if other:
        errs.append(f"AGENTS.md: the IMPLEMENTS sentence names {sorted(claimed)} but the roster also "
                    f"carries {dict(other)} — the sentence no longer describes the cohort.")
    return errs


def check(roster, specs):
    """Checks 1-3. Returns (errors, reports, n_examined)."""
    errors, reports = [], []

    for lineno, peer, pin in roster:
        if not pin:
            errors.append(
                f"tools/peer-tiers.tsv:{lineno}  {peer}: spec_pin is EMPTY. Write the "
                f"revision or the literal '{UNKNOWN}' — a blank is two different claims."
            )
        elif pin != UNKNOWN and not REVISION.match(pin):
            errors.append(
                f"tools/peer-tiers.tsv:{lineno}  {peer}: spec_pin {pin!r} is neither a "
                f"revision (0.8.2.25) nor '{UNKNOWN}'."
            )
        else:
            m = SERIES_MARK.match(pin)
            if m and m.group(1) in CLOSED_SERIES:
                last, released = CLOSED_SERIES[m.group(1)]
                if int(m.group(2)) > last:
                    errors.append(
                        f"tools/peer-tiers.tsv:{lineno}  {peer}: spec_pin {pin!r} names a "
                        f"revision that cannot exist — the {m.group(1)} series CLOSED at "
                        f".{last}, whose text was released as {released!r}. Left alone it "
                        f"sorts above {released} and becomes the cohort pin every other row "
                        f"is reported behind."
                    )

    declared = {p: v for _, p, v in roster}
    for peer, (lineno, cell) in sorted(specs.items()):
        if peer not in declared:
            errors.append(
                f"CONFORMANCE-MATRIX.md:{lineno}  §1 row '{peer}' is not on the roster "
                f"(tools/peer-tiers.tsv). Add it — do not skip the row."
            )
            continue
        if cell != declared[peer]:
            errors.append(
                f"CONFORMANCE-MATRIX.md:{lineno}  {peer}: §1 Spec publishes {cell!r}, the "
                f"roster declares {declared[peer]!r}. Two copies of one fact have drifted."
            )
    for _, peer, _ in roster:
        if peer not in specs:
            errors.append(
                f"tools/peer-tiers.tsv  {peer}: on the roster with no §1 row carrying a "
                f"P/W/F/S. A peer that publishes no number cannot have its pin checked."
            )

    top = newest(declared.values())
    if top:
        behind = sorted(p for p, v in declared.items() if canonical(v) != top)
        for p in behind:
            reports.append(f"  {p}: {declared[p]}  (cohort is at {top})")
    return errors, reports, len(roster)


def _git(*args):
    r = subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stderr)
        sys.exit(2)
    return r.stdout


def swept_peers(ref, pattern):
    """Peers whose directory the SWEEP'S OWN COMMITS touched, between <ref> and HEAD.

    SCOPING IS THE WHOLE CHECK, and the obvious scoping is wrong. A plain `<ref>..HEAD`
    diff reports all 46 peers as touched, because the range also contains the closing
    re-measurement (which rewrites every peer's committed report) and the previous
    revision's transcription. Measured: `--since b71b940f~1` over the raw range says 46 of
    46 and the truth is 44. The commits that constitute the sweep are selected by SUBJECT.

    That is a convention-keyed proxy and it is stated as one rather than dressed up: it
    answers "did a sweep commit touch this peer", never "was this peer measured". A sweep
    can legitimately produce no diff for a peer that already satisfied the rule — which is
    why the answer is reconciled against the recorded pin and acknowledged out loud, rather
    than being trusted on its own.
    """
    peers = set()
    for line in _git("log", "--format=%H %s", f"{ref}..HEAD").splitlines():
        sha, _, subject = line.partition(" ")
        if not re.search(pattern, subject, re.I):
            continue
        for p in _git("show", "--name-only", "--format=", sha, "--", "protocol-generator").splitlines():
            parts = p.split("/")
            if len(parts) > 2 and parts[1] != "shared":
                peers.add(parts[1])
    return peers


def reconcile_sets(before, after, touched, ack, ref="<ref>"):
    """The pure set difference behind --since, so the self-test can drive it without git."""
    errors = []
    moved = {p for p in after if before.get(p) != after[p]}

    for p in sorted(touched & set(after)):
        if p not in moved:
            errors.append(
                f"  {p}: a sweep commit touched protocol-generator/{p}/ since {ref} and "
                f"spec_pin did not move (still {after[p]!r}). The sweep moved this peer "
                f"and did not record it."
            )
    for p in sorted(moved - touched):
        if p in ack:
            continue
        errors.append(
            f"  {p}: spec_pin advanced to {after[p]!r} since {ref} but NO sweep commit "
            f"touched protocol-generator/{p}/. Either it was never swept — the "
            f"fortran/unison shape — or it was measured and needed nothing. Say which "
            f"with --ack-unchanged {p}."
        )
    return errors


def reconcile(ref, ack, pattern):
    """--since. Returns (errors, rows_reconciled)."""
    touched = swept_peers(ref, pattern)
    before = {p: v for _, p, v in read_roster(_git("show", f"{ref}:tools/peer-tiers.tsv"))}
    after = {p: v for _, p, v in read_roster()}
    return reconcile_sets(before, after, touched, ack, ref), len(after)


PIN_ENV = REPO / "tools" / "oracle-pin.env"


def check_snapshot_line(roster_text=None, pin_text=None):
    """5. The live `spec_snapshot` names the version every M1 row is pinned to."""
    rt = roster_text if roster_text is not None else ROSTER.read_text(encoding="utf-8")
    pt = pin_text if pin_text is not None else PIN_ENV.read_text(encoding="utf-8")
    m = re.search(r"^spec_snapshot\s*=\s*v?(\S+)", pt, re.M)
    if not m:
        return ["tools/oracle-pin.env: no live `spec_snapshot = v<X>` line"]
    snap = m.group(1)
    tier_i = pin_i = None
    m1 = []
    for line in rt.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        f = line.split("\t")
        if f[0] == "peer":
            tier_i = f.index("tier") if "tier" in f else 1
            pin_i = f.index("spec_pin") if "spec_pin" in f else None
            continue
        if pin_i is not None and len(f) > max(tier_i, pin_i) and f[tier_i] == "M1":
            m1.append((f[0], f[pin_i]))
    if not m1:
        return ["tools/peer-tiers.tsv: no M1 row found; check 5 examined nothing"]
    bad = [f"{p} ({v})" for p, v in m1 if canonical(v) != canonical(snap)]
    if bad:
        return [f"tools/oracle-pin.env: spec_snapshot is v{snap}, but M1 rows are pinned otherwise: "
                + ", ".join(bad) + ". Move the line (and regenerate the banners) with the pin"]
    return []


COHORT_LINE = re.compile(r"^\*\*Cohort:\*\*.*$", re.M)
HEAD_VERSION = re.compile(r"`(\d+\.\d+\.\d+(?:\.\d+)?)`")
HEAD_DIGEST = re.compile(r"`([0-9a-f]{8})…`")


def row_digests(matrix_text):
    """The 8-hex prefixes §1 rows carry in their Oracle-pin column (column 4)."""
    out = set()
    for line in matrix_text.splitlines():
        if not line.startswith("| **") or not PWFS.search(line):
            continue
        cells = [c.strip() for c in line.split("|")]
        if len(cells) > 4:
            out.update(HEAD_DIGEST.findall(cells[4]))
    return out


def check_cohort_headline(roster, matrix_text=None):
    """6. The **Cohort:** headline names only pins the roster carries and digests a row carries."""
    text = matrix_text if matrix_text is not None else MATRIX.read_text(encoding="utf-8")
    m = COHORT_LINE.search(text)
    if not m:
        return ["CONFORMANCE-MATRIX.md: the **Cohort:** headline is GONE or reworded past check 6. "
                "Change the regex in the same commit as the wording."]
    head = m.group(0)
    pins = {canonical(v) for _, _, v in roster if v}
    named = HEAD_VERSION.findall(head)
    errs = [f"CONFORMANCE-MATRIX.md headline: names `{v}`, which no roster row is pinned to. "
            "The prose has rotted while the rows held." for v in named if canonical(v) not in pins]
    top = newest({v for _, _, v in roster if v})
    if top and canonical(top) not in {canonical(v) for v in named}:
        errs.append(f"CONFORMANCE-MATRIX.md headline: does not name `{top}`, the newest pin the "
                    "roster carries.")
    have = row_digests(text)
    errs += [f"CONFORMANCE-MATRIX.md headline: names check set `{d}…`, which no §1 row carries."
             for d in HEAD_DIGEST.findall(head) if d not in have]
    return errs


def run(quiet=False):
    roster = read_roster()
    specs = matrix_specs()
    errors, reports, n = check(roster, specs)
    v_errors, _, n_snaps = check_vendored()
    errors = errors + v_errors + check_implemented(roster) + check_retained() + check_snapshot_line()
    errors += check_cohort_headline(roster)

    if errors:
        print("spec-pin-gate: FAIL")
        for e in errors:
            print(f"  {e}")
        return 1
    if not quiet or reports:
        # Print the COUNT, always. A gate that examined zero things prints the same word
        # as one that examined forty-six.
        print(f"spec-pin-gate: {n} roster row(s) examined, {len(specs)} matrix row(s) matched, "
              f"{n_snaps} vendored snapshot(s) listed")
        snaps = vendored()
        top = newest({v for _, _, v in roster})
        if snaps and top and canonical(snaps[0]) != canonical(top):
            # REPORTED, never failed: vendor-then-implement is the discipline, so a gap here is
            # the order being kept. What the gate refuses is a gap stated wrongly.
            print(f"  REPORT — newest VENDORED snapshot is v{snaps[0]}; newest IMPLEMENTED pin "
                  f"is {top}. Vendoring runs ahead on purpose.")
        if reports:
            print(f"  REPORT — {len(reports)} peer(s) behind the cohort spec pin (tracked "
                  f"backlog, not a failure):")
            for r in reports:
                print(r)
        print("PASS — every peer declares a spec pin, the matrix agrees with the roster, and "
              "AGENTS.md names the snapshot the directory actually holds.")
    return 0


def self_test():
    """Plant each defect this gate exists to catch and require it to be caught."""
    roster_src = ROSTER.read_text(encoding="utf-8")
    matrix_src = MATRIX.read_text(encoding="utf-8")
    ok = True

    def expect(name, errs, want):
        nonlocal ok
        got = bool(errs)
        flag = "ok " if got == want else "FAIL"
        if got != want:
            ok = False
        print(f"  [{flag}] {name}: errors={len(errs)} (wanted {'some' if want else 'none'})")

    base_roster = read_roster(roster_src)
    base_specs = matrix_specs(matrix_src)
    errs, _, n = check(base_roster, base_specs)
    expect("clean tree", errs, False)
    # The examined-zero-things control: assert the population, not just the emptiness.
    if n != len(base_specs) or n == 0:
        ok = False
        print(f"  [FAIL] clean tree examined {n} roster rows vs {len(base_specs)} matrix rows")
    else:
        print(f"  [ok ] population: {n} roster rows == {len(base_specs)} matrix rows")

    # Plant 1 — a blank cell. The defect the `unknown` rule exists for.
    blanked = re.sub(r"^(go\tM1\t[^\t]+)\t[^\t]+\t", r"\1\t\t", roster_src, count=1, flags=re.M)
    assert blanked != roster_src, "plant 1 did not apply"
    errs, _, _ = check(read_roster(blanked), base_specs)
    expect("plant: blank spec_pin", errs, True)

    # Plant 2 — a malformed token.
    bad = re.sub(r"^(go\tM1\t[^\t]+)\t[^\t]+\t", r"\1\tv0.8.0-ish\t", roster_src, count=1, flags=re.M)
    assert bad != roster_src, "plant 2 did not apply"
    errs, _, _ = check(read_roster(bad), base_specs)
    expect("plant: malformed spec_pin", errs, True)

    # Plant 3 — the matrix drifts from the roster. This is the live defect: the column was
    # hand-maintained and published a value the tree did not support.
    drifted = dict(base_specs)
    victim = sorted(drifted)[0]
    drifted[victim] = (drifted[victim][0], "0.0.0")
    errs, _, _ = check(base_roster, drifted)
    expect("plant: matrix Spec drifts from roster", errs, True)

    # Plant 4 — a roster peer with no §1 row. A peer that publishes no number is unchecked.
    thin = {k: v for k, v in base_specs.items() if k != victim}
    errs, _, _ = check(base_roster, thin)
    expect("plant: roster peer missing from the matrix", errs, True)

    # Plant 5 — a mark beyond the closed series' last. `0.8.2.33` cannot exist, and if it is
    # tolerated it sorts above 0.8.3 and becomes the cohort pin every other row is behind.
    impossible = re.sub(r"^(go\tM1\t[^\t]+)\t[^\t]+\t", r"\1\t0.8.2.33\t", roster_src,
                        count=1, flags=re.M)
    assert impossible != roster_src, "plant 5 did not apply"
    errs, _, _ = check(read_roster(impossible), base_specs)
    # Filtered to THIS arm's message: the plant also drifts go's roster cell from its matrix
    # cell, so an unfiltered `errors > 0` would pass on the wrong error.
    expect("plant: revision beyond the closed series (0.8.2.33)",
           [e for e in errs if "cannot exist" in e], True)

    # Control for plant 5, and it is the half that would rot silently: the LAST mark of the
    # closed series is LEVEL with the release that renamed it. A row pinned `0.8.2.32` beside
    # rows pinned `0.8.3` must NOT be reported behind — canonical() is the only thing making
    # that true, so a regression here reads as an ordinary backlog line and nothing fails.
    if canonical("0.8.2.32") != "0.8.3" or canonical("0.8.2.31") != "0.8.2.31":
        ok = False
        print("  [FAIL] canonical(): the closed-series alias is not applied as specified")
    else:
        print("  [ok ] canonical(): 0.8.2.32 == 0.8.3, 0.8.2.31 unchanged")
    level = {"a": "0.8.2.32", "b": "0.8.3"}
    top = newest(level.values())
    behind = [p for p, v in level.items() if canonical(v) != top]
    if top != "0.8.3" or behind:
        ok = False
        print(f"  [FAIL] closed-series equivalence: top={top!r} behind={behind}")
    else:
        print("  [ok ] closed-series equivalence: 0.8.2.32 is level with 0.8.3, none behind")

    # --- check 4: the newest vendored snapshot vs the prose that names it ----------------
    agents_src = AGENTS.read_text(encoding="utf-8")
    errs, _, n_snaps = check_vendored(agents_src)
    expect("clean tree: AGENTS.md names the newest vendored snapshot", errs, False)
    if n_snaps < 2:
        ok = False
        print(f"  [FAIL] vendored(): listed {n_snaps} snapshot(s) — this check must not pass "
              f"by examining zero or one")
    else:
        print(f"  [ok ] population: {n_snaps} vendored snapshot(s) listed, newest "
              f"v{vendored()[0]}")

    # Plant 6 — the prose goes stale, which is the defect this check was promoted from. Written
    # as the ACTUAL historical wording so the plant is the real event and not a caricature.
    stale = AGENTS_CLAIM.sub("**`v0.8.2.31` is the newest vendored", agents_src, count=1)
    assert stale != agents_src, "plant 6 did not apply"
    errs, _, _ = check_vendored(stale)
    expect("plant: AGENTS.md names a stale snapshot", errs, True)

    # Plant 7 — the sentence is reworded past the check. A claim nothing can find is a claim
    # nothing gates, and it reads exactly like a clean scan.
    gone = AGENTS_CLAIM.sub("**the newest vendored snapshot", agents_src, count=1)
    errs, _, _ = check_vendored(gone)
    expect("plant: the claim sentence is reworded past the regex", errs, True)

    # Plant 8 — the directory is empty / read from the wrong place.
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        errs, _, _ = check_vendored(agents_src, Path(td))
        expect("plant: no snapshot directories found (examined-zero-things)", errs, True)

    # --- check 4c: one released text, every other directory named with its reader ------
    expect("clean tree: every superseded snapshot names its reader", check_retained(), False)
    with tempfile.TemporaryDirectory() as td:
        for name in ("v0.8.4", "v0.8.3.42", "v0.8.0"):
            (Path(td) / name).mkdir()
        # Plant 12 - the pin moved and the old copy stayed: v0.8.3.42 has no reader.
        expect("plant: a superseded snapshot nothing reads is kept",
               check_retained(Path(td), {"0.8.0": "x"}), True)
        # Control: the same tree with every non-newest directory named is clean.
        expect("control: superseded snapshots all named",
               check_retained(Path(td), {"0.8.0": "x", "0.8.3.42": "y"}), False)
        # Plant 13 - a reason for a directory that is gone.
        expect("plant: RETAINED names a snapshot that is not vendored",
               check_retained(Path(td), {"0.8.0": "x", "0.8.3.42": "y", "0.8.2": "z"}), True)
        # Plant 14 - the newest is listed, so the next pin move would silently keep it.
        expect("plant: RETAINED names the newest snapshot",
               check_retained(Path(td), {"0.8.0": "x", "0.8.3.42": "y", "0.8.4": "z"}), True)

    # --- check 4b: the IMPLEMENTS counts vs the roster ---------------------------------
    expect("clean tree: AGENTS.md's IMPLEMENTS counts match the roster",
           check_implemented(read_roster(), agents_src), False)
    # Plant 9 — the historical rot, verbatim in shape: the counts from before eight peers moved.
    _span = IMPLEMENTS_CLAIM.search(agents_src).group(1)
    _stale = PIN_COUNT.sub(lambda x: x.group(0)[: -len(x.group(2))] + str(int(x.group(2)) + 1), _span, count=1)
    stale_n = agents_src.replace(_span, _stale, 1)
    assert stale_n != agents_src, "plant 9 did not apply"
    expect("plant: AGENTS.md IMPLEMENTS counts are stale (one count off by one)",
           check_implemented(read_roster(), stale_n), True)
    # Plant 11 - a pin the roster carries is dropped from the sentence.
    _first = PIN_COUNT.search(_span).group(0)
    expect("plant: the IMPLEMENTS sentence omits a pin the roster carries",
           check_implemented(read_roster(), agents_src.replace(_first, "`9.9.9` on 0", 1)), True)
    # Plant 10 — reworded past the regex.
    expect("plant: the IMPLEMENTS sentence is reworded past the regex",
           check_implemented(read_roster(), agents_src.replace("IMPLEMENTS is", "implements is", 1)), True)

    # --- check 5: the pin file's spec_snapshot line vs the M1 rows ---------------------
    _r = "peer\ttier\tref\tspec_pin\tnote\na\tM1\tx\t0.8.4.13\tn\nb\tM1\tx\t0.8.4.13\tn\nc\tM2\tx\t0.8.2.31\tn\n"
    expect("clean tree: the pin file's spec_snapshot names the M1 pin", check_snapshot_line(), False)
    expect("check 5: line agrees with M1", check_snapshot_line(_r, "spec_snapshot = v0.8.4.13  (x)\n"), False)
    expect("plant: the 2026-12-09 rot (line left at v0.8.4.11)",
           check_snapshot_line(_r, "spec_snapshot = v0.8.4.11  (x)\n#   (was) spec_snapshot = v0.8.4.13\n"), True)
    expect("plant: no live spec_snapshot line", check_snapshot_line(_r, "#   (was) spec_snapshot = v0.8.4.13\n"), True)
    expect("plant: no M1 rows", check_snapshot_line(_r.replace("M1", "M2"), "spec_snapshot = v0.8.4.13\n"), True)

    # --- check 6: the matrix's **Cohort:** headline vs the roster and the rows ----------
    expect("clean tree: the matrix headline names current pins and row digests",
           check_cohort_headline(read_roster(), matrix_src), False)
    _head = COHORT_LINE.search(matrix_src).group(0)
    # Plant 15 - the 2026-12-22 rot, in shape: a pin and a retired set nothing carries any more.
    _cur = HEAD_DIGEST.findall(_head)[0]  # the current set, whatever it is: the plant must survive a re-pin
    _rot = _head.replace(f"`{newest({v for _, _, v in read_roster() if v})}`", "`0.8.4.15`", 1).replace(f"`{_cur}…`", "`b35e97eb…`", 1)
    assert _rot != _head, "plant 15 did not apply"
    errs = check_cohort_headline(read_roster(), matrix_src.replace(_head, _rot, 1))
    expect("plant: headline names a pin no row carries", [e for e in errs if "0.8.4.15" in e], True)
    expect("plant: headline omits the newest roster pin", [e for e in errs if "newest pin" in e], True)
    expect("plant: headline names a check set no row carries", [e for e in errs if "b35e97eb" in e], True)
    # Plant 16 - reworded past the regex.
    expect("plant: the headline is reworded past check 6",
           check_cohort_headline(read_roster(), matrix_src.replace("**Cohort:**", "**Cohort**", 1)), True)

    # --- the --since set difference, driven directly ------------------------------------
    # Three peers: `a` swept and recorded, `b` swept and NOT recorded, `c` recorded with no
    # sweep commit (the fortran/unison shape). Each arm must fire on its own.
    before = {"a": "0.8.2.21", "b": "0.8.2.21", "c": "0.8.2.21"}
    after = {"a": "0.8.2.25", "b": "0.8.2.21", "c": "0.8.2.25"}

    expect("since: all swept and recorded",
           reconcile_sets(before, {"a": "0.8.2.25"}, {"a"}, set()), False)
    errs = reconcile_sets(before, after, {"a", "b"}, set())
    expect("since: swept but pin not recorded (b)", [e for e in errs if " b:" in e], True)
    expect("since: recorded but never swept (c)", [e for e in errs if " c:" in e], True)
    expect("since: --ack-unchanged silences the never-swept arm",
           reconcile_sets(before, {"c": "0.8.2.25"}, set(), {"c"}), False)
    # A control for the control: the ack must NOT silence the other direction.
    expect("since: --ack-unchanged does not silence the unrecorded arm",
           reconcile_sets(before, {"b": "0.8.2.21"}, {"b"}, {"b"}), True)

    print("spec-pin-gate --self-test:", "OK" if ok else "FAILED")
    return 0 if ok else 1


def main():
    argv = sys.argv[1:]
    if "--self-test" in argv:
        return self_test()
    if "--since" in argv:
        ref = argv[argv.index("--since") + 1]
        ack = set()
        if "--ack-unchanged" in argv:
            ack = {s.strip() for s in argv[argv.index("--ack-unchanged") + 1].split(",") if s.strip()}
        pattern = SWEEP_SUBJECT
        if "--sweep-grep" in argv:
            pattern = argv[argv.index("--sweep-grep") + 1]
        errs, n = reconcile(ref, ack, pattern)
        if errs:
            print(f"spec-pin-gate --since {ref}: FAIL  ({n} roster row(s) reconciled)")
            for e in errs:
                print(e)
            return 1
        print(f"spec-pin-gate --since {ref}: {n} roster row(s) reconciled")
        print("PASS — every peer the sweep touched recorded its pin, and every pin that "
              "moved is backed by a tree change or an explicit acknowledgement.")
        return 0
    return run(quiet="--quiet" in argv)


if __name__ == "__main__":
    sys.exit(main())
