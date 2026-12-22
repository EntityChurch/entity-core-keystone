#!/usr/bin/env python3
"""draft-rows-gate — an M1 report FAILs only the draft rows tools/draft-rows.toml declares, and each exclusion retires.

WHY THIS EXISTS (operator, 2026-12-10). Go's oracle builds rows for DRAFT proposals ahead of their fold; the
0.8.4.15 pin, go e76822a4, carries ten (core -N DRAFT 1, -M DRAFT 1). Our rule is vendor, then implement, so M1
does not build them, and their FAILs stand in the M1 reports. The operator's condition: excluding a row has to be
deliberate, and an exclusion must not quietly outlive its reason. The oracle's own `-exclude` fails that test (it
deletes the check from the report), so the exclusion lives here, on our side, and this gate holds it.

WHAT IT CHECKS (GATING):
  1. tools/draft-rows.toml is well-formed: every [[row]] has check (category.name), draft, fold_marker, peers,
     and the file states who `decided`.
  2. FOLD. For every M1 peer, the snapshot its spec_pin names (spec-data/v<pin>/MANIFEST.md): if a declared row's
     fold_marker appears in that MANIFEST's **Spec version:** paragraph, the draft is text now -> ERROR (build it,
     then delete the entry).
  3. For every M1 peer whose tracked status/CONFORMANCE-REPORT.json was measured at the pinned executed set
     (`core_executed_check_set_digest` in tools/oracle-pin.env):
       a. every FAIL in the report is declared for that peer         -> else ERROR (a real failure);
       b. every row declared for that peer FAILs in the report       -> else ERROR (it passes, warns or left the
          oracle: delete the entry).
     A report not at the pinned set is reported and skipped here; check-set-gate --tracked is what fails it.
  4. A peer OUTSIDE M1 may be named in `peers` once it is measured at the pin (the catch-up peers go to the M1 pin's
     text, operator 2026-12-10; java was the first). It is held to 3a/3b like an M1 peer, its fold is judged against
     the M1 snapshot (its own spec_pin names the text it was last swept to, which may not be vendored), and naming
     one whose report is NOT at the pinned set is an ERROR: a declaration for a peer not measured there claims nothing.

  python3 tools/draft-rows-gate.py [--quiet]
  python3 tools/draft-rows-gate.py --self-test
"""
import hashlib
import json
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def m1_pins(root):
    out = {}
    lines = (root / "tools" / "peer-tiers.tsv").read_text().splitlines()
    head = None
    for line in lines:
        if not line or line.startswith("#"):
            continue
        f = line.split("\t")
        if f[0] == "peer":
            head = f
            continue
        if len(f) >= 2 and f[1] == "M1":
            pin = f[head.index("spec_pin")] if head and "spec_pin" in head and len(f) > head.index("spec_pin") else None
            out[f[0]] = pin
    return out


def pinned_executed(root):
    for line in (root / "tools" / "oracle-pin.env").read_text().splitlines():
        if line.strip().startswith("core_executed_check_set_digest"):
            return line.split("=", 1)[1].strip().split()[0]
    return None


def executed(doc):
    names = sorted(f'{c["category"]}/{c["name"]}' for c in doc.get("checks", []))
    return hashlib.sha256("\n".join(names).encode()).hexdigest()


def declared_for(root, peer):
    """The `category.name` rows tools/draft-rows.toml declares for `peer` (empty if none or unreadable).

    The one reader status-banner.py and check-set-gate.py share, so "all FAILs are declared" means the same thing
    in the banner, the publishable-claim set and this gate. It says nothing about whether the declaration is
    still valid; that is check() above, in `make lint`.
    """
    try:
        doc = tomllib.loads((root / "tools" / "draft-rows.toml").read_text())
    except (OSError, tomllib.TOMLDecodeError):
        return set()
    return {r["check"] for r in doc.get("row", []) if peer in r.get("peers", []) and r.get("check")}


def failing(doc):
    """`category.name` of every FAIL in a validate-peer report."""
    return {f'{c["category"]}.{c["name"]}' for c in doc.get("checks", []) if c.get("severity") == "FAIL"}


def spec_version_paragraph(manifest):
    m = re.search(r"\*\*Spec version:\*\*(.*?)(?:\n\s*\n)", manifest, re.S)
    return m.group(1) if m else ""


def check(root):
    errs, notes = [], []
    p = root / "tools" / "draft-rows.toml"
    if not p.exists():
        return ["tools/draft-rows.toml is missing"], notes
    try:
        doc = tomllib.loads(p.read_text())
    except Exception as e:
        return [f"tools/draft-rows.toml does not parse: {e}"], notes
    rows = doc.get("row", [])
    if rows and not str(doc.get("decided", "")).strip():
        errs.append("tools/draft-rows.toml: no `decided` line — an exclusion is a decision; say whose and when")
    m1 = m1_pins(root)
    declared = {}  # peer -> {check: row}
    for i, r in enumerate(rows):
        miss = [k for k in ("check", "draft", "fold_marker", "peers") if not r.get(k)]
        if miss:
            errs.append(f"draft-rows.toml row {i + 1}: missing {', '.join(miss)}")
            continue
        if not re.fullmatch(r"[a-z0-9_]+\.[A-Za-z0-9_]+", r["check"]):
            errs.append(f"draft-rows.toml row {i + 1}: check '{r['check']}' is not category.name")
        for peer in r["peers"]:
            declared.setdefault(peer, {})[r["check"]] = r
    others = sorted(set(declared) - set(m1))  # 4. peers outside M1, measured at the pin
    m1_snapshots = sorted({pin for pin in m1.values() if pin})

    # 2. fold
    for peer, pin in sorted(m1.items()):
        man = root / "protocol-generator" / "shared" / "spec-data" / f"v{pin}" / "MANIFEST.md"
        if not man.exists():
            errs.append(f"{peer}: spec_pin {pin} has no spec-data/v{pin}/MANIFEST.md")
            continue
        para = spec_version_paragraph(man.read_text())
        for chk, r in declared.get(peer, {}).items():
            if r["fold_marker"] in para:
                errs.append(f"{peer}: {chk} is excluded as {r['draft']}, but v{pin}'s MANIFEST says "
                            f"{r['fold_marker']} is folded — it is text now: build it and delete the entry")
    for peer in others:
        for pin in m1_snapshots:
            man = root / "protocol-generator" / "shared" / "spec-data" / f"v{pin}" / "MANIFEST.md"
            para = spec_version_paragraph(man.read_text()) if man.exists() else ""
            for chk, r in declared.get(peer, {}).items():
                if r["fold_marker"] in para:
                    errs.append(f"{peer}: {chk} is excluded as {r['draft']}, but the pin's text v{pin} has "
                                f"{r['fold_marker']} folded — build it and delete the entry")

    # 3. reports
    want = pinned_executed(root)
    for peer in sorted(m1) + others:
        rp = root / "protocol-generator" / peer / "status" / "CONFORMANCE-REPORT.json"
        if not rp.exists():
            errs.append(f"{peer}: no status/CONFORMANCE-REPORT.json")
            continue
        rep = json.loads(rp.read_text())
        if want and executed(rep) != want:
            if peer in m1:
                notes.append(f"{peer}: report not at the pinned executed set; not judged here (check-set-gate --tracked)")
            else:
                errs.append(f"{peer}: named in tools/draft-rows.toml but its report is not at the pinned executed set "
                            f"— a declaration for a peer not measured at the pin claims nothing")
            continue
        sev = {f'{c["category"]}.{c["name"]}': c.get("severity") for c in rep.get("checks", [])}
        fails = failing(rep)
        mine = declared.get(peer, {})
        for k in sorted(fails - set(mine)):
            errs.append(f"{peer}: {k} FAILs and is not a declared draft row — a real failure")
        for k in sorted(set(mine) - fails):
            state = sev.get(k, "absent from the report")
            errs.append(f"{peer}: {k} is declared ({mine[k]['draft']}) but is {state} — the exclusion has "
                        f"outlived its reason; delete it from tools/draft-rows.toml")
        if mine and not (fails - set(mine)) and not (set(mine) - fails):
            notes.append(f"{peer}: {len(fails)} FAIL, all declared draft rows; 0 outside them")
    return errs, notes


def self_test():
    with tempfile.TemporaryDirectory(dir=Path.home() / ".cache") as td:
        t = Path(td)
        (t / "tools").mkdir()
        (t / "tools" / "peer-tiers.tsv").write_text("peer\ttier\tspec_pin\nx\tM1\t9.9\ny\tM2\t1.0\n")
        rep = {"checks": [{"category": "c", "name": "draft", "severity": "FAIL"},
                          {"category": "c", "name": "ok", "severity": "PASS"}]}
        (t / "tools" / "oracle-pin.env").write_text(f"core_executed_check_set_digest = {executed(rep)}\n")
        sd = t / "protocol-generator" / "shared" / "spec-data" / "v9.9"
        sd.mkdir(parents=True)
        man = sd / "MANIFEST.md"
        man.write_text("# m\n\n**Spec version:** 9.9: 9.8 with core `-L` folded.\n\nrest mentions core `-Z`\n")
        st = t / "protocol-generator" / "x" / "status"
        st.mkdir(parents=True)
        (st / "CONFORMANCE-REPORT.json").write_text(json.dumps(rep))
        toml = t / "tools" / "draft-rows.toml"
        good = ('decided = "test"\n[[row]]\ncheck = "c.draft"\ndraft = "core -Z DRAFT 1"\n'
                'fold_marker = "core `-Z`"\npeers = ["x"]\n')
        toml.write_text(good)
        e, _ = check(t)
        assert e == [], e
        # the shared reader status-banner and check-set-gate use
        assert declared_for(t, "x") == {"c.draft"} and declared_for(t, "y") == set()
        assert failing(rep) == {"c.draft"}
        # an undeclared FAIL
        toml.write_text('decided = "test"\n')
        e, _ = check(t)
        assert any("not a declared draft row" in x for x in e), e
        # a declared row that passes
        toml.write_text(good + '[[row]]\ncheck = "c.ok"\ndraft = "d"\nfold_marker = "core `-Z`"\npeers = ["x"]\n')
        e, _ = check(t)
        assert any("outlived its reason" in x for x in e), e
        # the draft folds
        toml.write_text(good)
        man.write_text("# m\n\n**Spec version:** 9.9: 9.8 with core `-Z` folded.\n\n")
        e, _ = check(t)
        assert any("is text now" in x for x in e), e
        # no decided line
        man.write_text("# m\n\n**Spec version:** 9.9.\n\n")
        toml.write_text(good.replace('decided = "test"\n', ""))
        e, _ = check(t)
        assert any("no `decided`" in x for x in e), e
        # a report off the pinned set is not judged
        toml.write_text('decided = "test"\n')
        (t / "tools" / "oracle-pin.env").write_text("core_executed_check_set_digest = 00\n")
        e, n = check(t)
        assert e == [] and any("not at the pinned" in x for x in n), (e, n)
        # 4. a peer outside M1, measured at the pin, declared: held like M1
        (t / "tools" / "oracle-pin.env").write_text(f"core_executed_check_set_digest = {executed(rep)}\n")
        sy = t / "protocol-generator" / "y" / "status"
        sy.mkdir(parents=True)
        (sy / "CONFORMANCE-REPORT.json").write_text(json.dumps(rep))
        toml.write_text(good.replace('peers = ["x"]', 'peers = ["x", "y"]'))
        e, _ = check(t)
        assert e == [], e
        # ... its undeclared FAIL is a real failure
        (sy / "CONFORMANCE-REPORT.json").write_text(json.dumps(
            {"checks": [{"category": "c", "name": "draft", "severity": "FAIL"},
                        {"category": "c", "name": "ok", "severity": "FAIL"}]}))  # same names: at the pin
        e, _ = check(t)
        assert any(x.startswith("y: c.ok") and "real failure" in x for x in e), e
        # ... and naming it while its report is off the pinned set is an error, not a note
        (sy / "CONFORMANCE-REPORT.json").write_text(json.dumps({"checks": [{"category": "c", "name": "z", "severity": "PASS"}]}))
        e, _ = check(t)
        assert any("claims nothing" in x for x in e), e
        # ... and its fold is judged against the M1 snapshot
        (sy / "CONFORMANCE-REPORT.json").write_text(json.dumps(rep))
        man.write_text("# m\n\n**Spec version:** 9.9: 9.8 with core `-Z` folded.\n\n")
        e, _ = check(t)
        assert any(x.startswith("y:") and "build it" in x for x in e), e
    print("draft-rows-gate self-test: ok (11 cases)")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    errs, notes = check(ROOT)
    if "--quiet" not in argv:
        for n in notes:
            print(f"  {n}")
    if errs:
        print("draft-rows-gate: FAIL")
        for e in errs:
            print(f"  {e}")
        return 1
    print("draft-rows-gate: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
