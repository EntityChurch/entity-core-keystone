#!/usr/bin/env python3
"""verdict-gate — a packet that says a design HOLDS has attacked the design's premise first.

WHY THIS EXISTS. `ROUTING-2026-11-12-a` opened "the draft holds ... the right repair of rule 3"
and then filed six findings (F218-F223) about the mechanism. Not one asked why the mechanism
existed: it existed only because ROLE had a private mint beside system/capability, and our own
§3 noticed that ("the draft's weight is in the extension half") and filed it under "What we did
not find". Arch absorbed the six findings into a DRAFT 2 that grew a second chain walker, then
withdrew both drafts the same day on the premise attack we never made. Six detail findings on a
wrong design are evidence AGAINST it, and we reported them as "none reverses it".
Second occurrence of the 2026-10-11 candidate (a review answering the threat as framed), so it
is ratified; see docs/agents/memory/FINDINGS-AND-ESCALATION.md.

WHAT IT CHECKS (GATING), over docs/outbox/ROUTING-*.md dated 2026-11-12 or later, except the
packet that earned it:

  A packet whose TITLE line or `## §0` section states a favourable design verdict ("holds",
  "is right", "is sound", "survives", "the right repair", "no objection") MUST carry a section
  whose heading contains "Premise attack", and that section MUST name
    - the alternative design it weighed ("Alternative:"), and
    - why the design under review should not exist, argued at its strongest ("Strongest case against:").

  CHECK 2 (GATING): the live `spec_snapshot` line of tools/oracle-pin.env names what M1 is BUILT
  to. If it names a DRAFT, some packet of ours (docs/outbox or docs/archive/outbox, any date) must
  name that proposal AND carry a complete Premise attack. "Never build what you have not tried to
  kill" — the half of the 2026-11-12 entry that was prose until this check. A DRAFT the gate cannot
  identify fails closed.

  CHECK 3 (GATING), packets dated 2026-11-13 or later: every Premise attack section MUST carry
  "What breaks if removed:" — the necessity question, answered before any detail. And if the
  section KEEPS the design (a paragraph opening "**Why ... still"), every reason it keeps it for is
  a line "Case:" that cites the text it rests on (a "§<n>") and says how it was traced
  ("Checked:"). WHY: `-11-12-c` and `-11-12-d` both passed checks 1-2. -12-d's strongest case
  ("live `mint` is an ergonomic shortcut for a lend") was right; it was overruled by
  "`target_extract`'s grantee is not known when the principal is present", which CONTINUATION
  §4.2(iii) contradicts (the grantee is the host, fixed at install) and nobody traced. -12-c was
  overruled by "the keyless principal exists", which -12-d itself refuted a packet later. The
  premise attack was asked and won; an untraced rebuttal lost it. Third occurrence.

  CHECK 4 (GATING), every spec-data/<version>/MANIFEST.md read on or after 2026-12-10: its
  "What this text obliges" table has a "Counterparty" column, and every row answers it — who
  depends on the obligation, or who is protected by it (arch's DC-10, both prongs). A cell that
  opens "none" cites the finding we routed about it (F<NN>); a cell that opens "n/a" is for a
  removal and says so. WHY: core -I (`open_connection_only`, 0.8.4.12) was a MUST no other peer
  could observe, depend on or be protected by. We built it at all five M1 peers with unit rows and
  plants, and F361 saw the symptom ("a peer can implement §6.8 exactly and still not be
  measurable on it") and asked for test plumbing. Check 2 never fired: it keys on a DRAFT in the
  pin, and -I reached us already folded (draft to fold in under seven hours). Arch removed it at
  0.8.4.15. Fourth occurrence of the 2026-11-12 entry; this puts the question where folded text
  enters our tree, which is vendoring. A manifest with no "Read at" date fails closed unless it is
  in LEGACY_MANIFESTS.

A phrase satisfies the letter of this gate and not its point: the section is read by the
reviewer of the packet, and an empty or ritual one is a finding against the packet. The gate
only makes "we never asked" impossible to ship silently.

  python3 tools/verdict-gate.py            # gate the outbox
  python3 tools/verdict-gate.py --self-test
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTBOX = ROOT / "docs" / "outbox"
ARCHIVE = ROOT / "docs" / "archive" / "outbox"
PIN = ROOT / "tools" / "oracle-pin.env"
DRAFT_ID = re.compile(r"post-(\d+(?:\.\d+)+)(?:[- ]([A-Z]))?\b[^;()]*?\bDRAFT\s+\d+", re.I)
SINCE = "2026-11-12"
SINCE3 = "2026-11-13"
KEEPS = re.compile(r"^\*\*Why [^\n]*\bstill\b", re.M | re.I)
HISTORY = {
    # the occurrence that earned the gate; kept as it was sent
    "ROUTING-2026-11-12-a-entity-system-architecture-entity-core-go-the-core-draft-holds-the-retained-record-decides-a-revoked-mint-s-code-and-k-5-k-6-do-not-discriminate.md",
}

VERDICT = re.compile(
    r"\bholds\b|\bis right\b|\bis sound\b|\bsurvives?\b|\bthe right repair\b|\bno objection\b", re.I
)
DATED = re.compile(r"ROUTING-(\d{4}-\d{2}-\d{2})-")
SPEC_DATA = ROOT / "protocol-generator" / "shared" / "spec-data"
SINCE4 = "2026-12-10"
LEGACY_MANIFESTS = {"v0.8.0"}  # predates the Provenance table's "Read at" row
READ_AT = re.compile(r"^\|\s*Read at\s*\|\s*(\d{4}-\d{2}-\d{2})", re.M)


def verdict_region(text):
    # The TITLE is the first `# ` heading. It is NOT line 1: every packet opens with the
    # **To:**/**From:** block the standard requires, so reading lines[0] read the To: line and the
    # title arm never fired on a real packet from 2026-11-12 to 2026-11-13 (found when ours
    # -13-c titled "-H's model holds" passed clean). The self-test now carries an addressee block.
    m0 = re.search(r"^# [^\n]*", text, re.M)
    title = m0.group(0) if m0 else ""
    m = re.search(r"^## §0\b.*?(?=^## )", text, re.M | re.S)
    return title + "\n" + (m.group(0) if m else "")


def premise_section(text):
    m = re.search(r"^##+ [^\n]*Premise attack[^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S | re.I)
    return m.group(1) if m else None


def check_text(name, text):
    if not VERDICT.search(verdict_region(text)):
        return []
    sec = premise_section(text)
    if sec is None:
        return [f"{name}: states a favourable verdict and has no 'Premise attack' section"]
    errs = []
    if not re.search(r"Alternative:", sec):
        errs.append(f"{name}: Premise attack names no 'Alternative:'")
    if not re.search(r"Strongest case against:", sec):
        errs.append(f"{name}: Premise attack makes no 'Strongest case against:'")
    return errs


def check_traced(name, text):
    """CHECK 3: necessity answered; a kept design is kept only for traced, cited cases."""
    sec = premise_section(text)
    if sec is None:
        return []
    errs = []
    if "What breaks if removed:" not in sec:
        errs.append(f"{name}: Premise attack does not answer 'What breaks if removed:'")
    m = KEEPS.search(sec)
    if m:
        rebuttal = sec[m.start():]
        cases = [l for l in rebuttal.splitlines() if re.match(r"\s*(?:[-*]\s*)?(?:\*\*)?Case:", l)]
        if not cases:
            errs.append(f"{name}: keeps the design with no 'Case:' line")
        for c in cases:
            if not re.search(r"§\s?\d", c) or "Checked:" not in c:
                errs.append(f"{name}: a 'Case:' line lacks a § citation or a 'Checked:' clause: {c.strip()[:60]}")
    return errs


def live_snapshot(pin_text):
    for line in pin_text.splitlines():
        if re.match(r"spec_snapshot\s*=", line):
            return line
    return ""


def premise_complete(text):
    sec = premise_section(text)
    return bool(sec and "Alternative:" in sec and "Strongest case against:" in sec)


def check_built_drafts(snapshot, packets):
    """packets: iterable of (name, text). Returns errors for drafts M1 is built to unattacked."""
    if not re.search(r"\bDRAFT\b", snapshot):
        return []
    ids = DRAFT_ID.findall(snapshot)
    if len(ids) != len(re.findall(r"\bDRAFT\s+\d+", snapshot)):
        return ["spec_snapshot names a DRAFT the gate cannot identify (write it as post-<ver>[-<L>] DRAFT <n>)"]
    errs = []
    for ver, letter in ids:
        pid = f"POST-{ver}" + (f"-{letter.upper()}" if letter else "")
        pat = re.compile(re.escape(pid).replace(r"\-", r"[- ]") + (r"\b" if letter else r"(?![.\d]|-[A-Z]\b)"), re.I)
        if not any(pat.search(t) and premise_complete(t) for _, t in packets):
            errs.append(f"M1 is built to {pid} and no packet of ours names it with a complete Premise attack")
    return errs


def cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


def check_manifest(name, text, legacy=False):
    """CHECK 4: a snapshot read on or after SINCE4 answers who each new obligation is for."""
    m = READ_AT.search(text)
    if not m:
        return [] if legacy else [f"{name}: no '| Read at | <date> |' row; cannot tell whether check 4 applies"]
    if m.group(1) < SINCE4:
        return []
    sec = re.search(r"^## What this text obliges[^\n]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    if not sec:
        return [f"{name}: no 'What this text obliges' section"]
    rows = [l for l in sec.group(1).splitlines() if l.lstrip().startswith("|")]
    if len(rows) < 2:
        return [f"{name}: 'What this text obliges' has no table"]
    head = [c.lower() for c in cells(rows[0])]
    col = next((i for i, c in enumerate(head) if "counterparty" in c), None)
    if col is None:
        return [f"{name}: the obligations table has no 'Counterparty' column"]
    errs = []
    for r in rows[2:]:
        c = cells(r)
        v = c[col] if col < len(c) else ""
        low = v.lower().strip("*` ")
        label = c[0][:50]
        if low in ("", "-", "—", "?", "tbd"):
            errs.append(f"{name}: obligation '{label}' does not say who depends on it or is protected by it")
        elif low.startswith("none") and not re.search(r"\bF\d+\b", v):
            errs.append(f"{name}: obligation '{label}' has no counterparty and cites no finding (F<NN>) routed about it")
        elif low.startswith("n/a") and "remov" not in low:
            errs.append(f"{name}: obligation '{label}' says n/a and is not a removal")
    return errs


def run():
    errs = []
    packets = [(p.name, p.read_text(encoding="utf-8"))
               for d in (OUTBOX, ARCHIVE) if d.is_dir() for p in sorted(d.glob("ROUTING-*.md"))]
    if PIN.exists():
        errs += check_built_drafts(live_snapshot(PIN.read_text(encoding="utf-8")), packets)
    for mf in sorted(SPEC_DATA.glob("v*/MANIFEST.md")):
        errs += check_manifest(f"{mf.parent.name}/MANIFEST.md", mf.read_text(encoding="utf-8"),
                               legacy=mf.parent.name in LEGACY_MANIFESTS)
    for p in sorted(OUTBOX.glob("ROUTING-*.md")):
        m = DATED.match(p.name)
        if not m or m.group(1) < SINCE or p.name in HISTORY:
            continue
        text = p.read_text(encoding="utf-8")
        errs += check_text(p.name, text)
        if m.group(1) >= SINCE3:
            errs += check_traced(p.name, text)
    return errs


def self_test():
    ok = "# ROUTING — x is fine\n\n## §0\nnothing\n\n## §1\n"
    held = "# ROUTING — the draft holds\n\n## §0\n1. it holds\n\n## §1 F\n"
    hollow = held + "## §2 Premise attack\nwe thought about it\n"
    full = held + ("## §2 Premise attack\nAlternative: one mint.\n"
                   "Strongest case against: the mechanism exists only for one extension.\n")
    in_s0 = "# ROUTING — findings\n\n## §0\nThe design survives.\n\n## §1\n"
    addressed = "**To:** `x`\n**From:** `y`\n\n# ROUTING — the model holds\n\n## §0\nfindings\n\n## §1\n"
    plural = "# ROUTING — findings\n\n## §0\nThe invariant and the model survive.\n\n## §1\n"
    cases = [
        (ok, 0, "no verdict, no obligation"),
        (held, 1, "verdict with no premise section"),
        (hollow, 2, "premise section naming neither"),
        (full, 0, "premise section complete"),
        (in_s0, 1, "verdict in §0 only"),
        (addressed, 1, "verdict in a title below the addressee block"),
        (plural, 1, "plural verb: 'survive'"),
    ]
    snap = "spec_snapshot = v0.8.3.32  (M1 is built to it plus core post-0.8.3.33-A DRAFT 1 items 1-2)"
    attacked = ("p", "Re: PROPOSAL-POST-0.8.3.33-A-X\n" + full)
    other = ("q", "Re: PROPOSAL-POST-0.8.3.33-B-X\n" + full)
    built = [
        ("spec_snapshot = v0.8.3.33  (landed text)", [], 0, "no draft built"),
        (snap, [], 1, "draft built, no packet"),
        (snap, [("p", "Re: PROPOSAL-POST-0.8.3.33-A-X\n" + held)], 1, "packet without premise attack"),
        (snap, [other], 1, "premise attack on a different letter"),
        (snap, [attacked], 0, "draft built after its premise attack"),
        ("spec_snapshot = v1 (plus companion DRAFT 7)", [attacked], 1, "unidentifiable draft fails closed"),
    ]
    nec = "Strongest case against: x.\nWhat breaks if removed: nothing.\n"
    traced = [
        (held + "## §2 Premise attack\nAlternative: a.\nStrongest case against: x.\n", 1, "no necessity answer"),
        (held + "## §2 Premise attack\nAlternative: a.\n" + nec, 0, "necessity answered, design not kept"),
        (held + "## §2 Premise attack\n" + nec + "**Why we still keep it:** reasons.\n", 1, "kept with no case"),
        (held + "## §2 Premise attack\n" + nec + "**Why we still keep it:**\n- Case: grantee unknown.\n", 1,
         "case untraced"),
        (held + "## §2 Premise attack\n" + nec + "**Why we still keep it:**\n- Case: grantee unknown (§4.2). "
         "Checked: read §4.2(iii).\n", 0, "case cited and traced"),
    ]
    tbl = "## What this text obliges a generated peer to change\n\n"
    prov = "| Field | Value |\n|---|---|\n| Read at | {} |\n\n"
    good = tbl + "| where | obligation | Counterparty |\n|---|---|---|\n| §4.7 | a dial names a peer | the dialer: it reaches the peer it chose |\n"
    manifests = [
        (prov.format("2026-12-09") + tbl + "| where | obligation |\n|---|---|\n| §6.8 | x |\n", False, 0, "read before the cutoff"),
        (prov.format("2026-12-10") + good, False, 0, "every row answered"),
        (prov.format("2026-12-10") + tbl + "| where | obligation |\n|---|---|\n| §6.8 | x |\n", False, 1, "no column"),
        (prov.format("2026-12-10") + good + "| §6.8 | a mark | |\n", False, 1, "an empty cell"),
        (prov.format("2026-12-10") + good + "| §6.8 | a mark | none: local only |\n", False, 1, "none, no finding"),
        (prov.format("2026-12-10") + good + "| §6.8 | a mark | none: local only, routed F361 |\n", False, 0, "none, finding cited"),
        (prov.format("2026-12-10") + good + "| §6.8 | a mark | n/a |\n", False, 1, "n/a that is not a removal"),
        (prov.format("2026-12-10") + good + "| §6.8 | gone | n/a: removes -I |\n", False, 0, "n/a for a removal"),
        (prov.format("2026-12-10"), False, 1, "no obligations section"),
        ("# no provenance\n", False, 1, "no Read at fails closed"),
        ("# no provenance\n", True, 0, "legacy manifest"),
    ]
    bad = 0
    for text, legacy, want, label in manifests:
        got = len(check_manifest("m", text, legacy))
        if got != want:
            print(f"self-test FAIL: {label}: {got} errors, want {want}")
            bad += 1
    for text, want, label in traced:
        got = len(check_traced("t", text))
        if got != want:
            print(f"self-test FAIL: {label}: {got} errors, want {want}")
            bad += 1
    for s_, pk, want, label in built:
        got = len(check_built_drafts(s_, pk))
        if got != want:
            print(f"self-test FAIL: {label}: {got} errors, want {want}")
            bad += 1
    for text, want, label in cases:
        got = len(check_text("t", text))
        if got != want:
            print(f"self-test FAIL: {label}: {got} errors, want {want}")
            bad += 1
    if HISTORY and not all((OUTBOX / h).exists() for h in HISTORY):
        print("self-test FAIL: a HISTORY packet is absent; the exemption would cover nothing")
        bad += 1
    print("self-test:", "FAIL" if bad else f"ok ({len(cases) + len(built) + len(traced) + len(manifests)} plants)")
    return 1 if bad else 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    errs = run()
    for e in errs:
        print("verdict-gate:", e, file=sys.stderr)
    if errs:
        sys.exit(1)
    if "--quiet" not in sys.argv:
        print("verdict-gate: ok")
