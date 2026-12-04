#!/usr/bin/env python3
"""kprobe-gate — every tier-M1 peer carries a restart measurement taken at the pinned oracle.

WHY THIS EXISTS. F271 (a revoked token admitted after a restart under the same key) was found by
a probe that ran once, by hand, against one non-M1 peer. Core -K is the fix, and its rows split:
two run in the oracle's census, and the restart cannot, because a validator cannot restart a peer
it did not launch. Arch asked for the restart probe "as a standing check" (A-17e-3). A probe that
nothing re-runs at a re-pin is the shape this repo keeps finding stale (AGENTS.md: the fourth kind
of requirement ships with its executable gate or it does not ship), so this is the gate.

WHAT IT CHECKS (GATING), for every peer whose tier in tools/peer-tiers.tsv is M1:
  1. protocol-generator/<peer>/status/K-PROBE-REPORT.json exists (written only by
     `tools/k-probe/run.sh --to-status <peer>`, never by hand);
  2. its `oracle_commit` is the `commit` in tools/oracle-pin.env — a re-pin that did not re-run
     the probe fails here;
  3. both phases are present, each with `controls_hold: true` and a verdict starting "HOLDS",
     and phase B has at least one measured arm (an empty phase B is a restart nobody presented to).

  python3 tools/kprobe-gate.py
  python3 tools/kprobe-gate.py --self-test
"""
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def pin_commit(root):
    for line in (root / "tools" / "oracle-pin.env").read_text().splitlines():
        m = re.match(r"^commit\s*=\s*([0-9a-f]{7,40})", line)
        if m:
            return m.group(1)
    return None


def m1_peers(root):
    out = []
    for line in (root / "tools" / "peer-tiers.tsv").read_text().splitlines():
        if not line or line.startswith("#") or line.startswith("peer\t"):
            continue
        f = line.split("\t")
        if len(f) >= 2 and f[1] == "M1":
            out.append(f[0])
    return out


def check(root):
    errs = []
    pin = pin_commit(root)
    if not pin:
        return ["tools/oracle-pin.env has no commit line"]
    for p in m1_peers(root):
        rp = root / "protocol-generator" / p / "status" / "K-PROBE-REPORT.json"
        if not rp.exists():
            errs.append(f"{p}: no status/K-PROBE-REPORT.json — run tools/k-probe/run.sh --to-status {p}")
            continue
        try:
            d = json.loads(rp.read_text())
        except ValueError as e:
            errs.append(f"{p}: K-PROBE-REPORT.json does not parse: {e}")
            continue
        if d.get("oracle_commit") != pin:
            errs.append(f"{p}: measured at oracle {d.get('oracle_commit')}, pin is {pin} — re-run the probe at this pin")
        for ph in ("A", "B"):
            r = (d.get("phases") or {}).get(ph)
            if not r:
                errs.append(f"{p}: phase {ph} missing")
                continue
            if not r.get("controls_hold"):
                errs.append(f"{p}: phase {ph} controls did not hold ({r.get('verdict')})")
            elif not str(r.get("verdict", "")).startswith("HOLDS"):
                errs.append(f"{p}: phase {ph}: {r.get('verdict')}")
            if ph == "B" and not any(not a.get("control") for a in r.get("arms", [])):
                errs.append(f"{p}: phase B measured nothing")
    return errs


def self_test():
    good_arm = {"name": "K_restart_x", "control": False, "ok": True}
    def tree(report):
        t = Path(tempfile.mkdtemp())
        (t / "tools").mkdir()
        (t / "tools" / "oracle-pin.env").write_text("ref = abc1234\ncommit = abc1234\n")
        (t / "tools" / "peer-tiers.tsv").write_text("# x\npeer\ttier\ngo\tM1\tx\nc\tM2\tx\n")
        (t / "protocol-generator" / "go" / "status").mkdir(parents=True)
        if report is not None:
            (t / "protocol-generator" / "go" / "status" / "K-PROBE-REPORT.json").write_text(json.dumps(report))
        return t
    ok = {"oracle_commit": "abc1234", "phases": {
        "A": {"controls_hold": True, "verdict": "HOLDS: 7 of 7", "arms": [good_arm]},
        "B": {"controls_hold": True, "verdict": "HOLDS: 3 of 3", "arms": [good_arm]}}}
    assert check(tree(ok)) == [], check(tree(ok))
    plants = {
        "missing report": None,
        "stale pin": {**ok, "oracle_commit": "0000000"},
        "phase B missing": {**ok, "phases": {"A": ok["phases"]["A"]}},
        "control failed": {**ok, "phases": {**ok["phases"], "A": {"controls_hold": False, "verdict": "UNMEASURED", "arms": []}}},
        "verdict fails": {**ok, "phases": {**ok["phases"], "B": {"controls_hold": True, "verdict": "FAILS: 3 of 3", "arms": [good_arm]}}},
        "phase B empty": {**ok, "phases": {**ok["phases"], "B": {"controls_hold": True, "verdict": "HOLDS", "arms": [{"control": True}]}}},
    }
    for name, rep in plants.items():
        assert check(tree(rep)), f"plant '{name}' was not caught"
    print(f"kprobe-gate self-test: control clean, {len(plants)} plants caught")
    return 0


def main():
    if "--self-test" in sys.argv:
        return self_test()
    errs = check(ROOT)
    for e in errs:
        print("kprobe-gate: " + e, file=sys.stderr)
    if errs:
        return 1
    print(f"lint: kprobe-gate — {len(m1_peers(ROOT))} M1 peers carry a restart measurement at the pinned oracle, all HOLDS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
