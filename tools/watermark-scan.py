#!/usr/bin/env python3
"""watermark-scan — every packet a counterpart committed since our recorded tip, and which
of them name us without a row on our tracker.

WHY THIS EXISTS
  The receiving half of the routing protocol is a watermark per counterpart: *"Last read X's
  outbox through <date>, at dev @ <tip>"*, rescanned by listing filenames dated AFTER the
  date. A date is not a position. A packet the counterpart commits LATER THE SAME DAY carries
  the watermark's own date, is not "after" it, and no listing finds it.

  It bit twice. 2026-10-02: rust's and py's second 2026-10-01 packets, caught only because the
  recorded tip differed from the fetched one — the memory entry named the enforcement step and
  called it "candidate for a check". 2026-10-26: entity-system-conformance's
  `ROUTING-2026-10-01-c-…` and `-d-…`, both `To:` us, landed after our 2026-10-01 scan at
  `53a6c5c` and sat unrowed for 25 days, one of them a crash in a peer we certify.

  So this keys on the TIP, never the date: everything ADDED under the counterpart's
  `docs/outbox/` or `docs/archive/outbox/` between the recorded tip and their current
  `origin/dev` is listed, and a packet that names `entity-core-keystone` anywhere and whose
  stem appears nowhere in our tracker is UNROWED.

WHAT IT DOES NOT DO
  It does not read the packets for you, and an unchanged tip is the only "nothing new" it
  reports without a listing. It does not fetch unless asked (`--fetch`): a tree you have not
  fetched compares against a stale ref and looks clean, and the report says which it did.

EXIT  0 clean · 1 an unrowed packet names us · 2 a counterpart could not be looked at
USAGE tools/watermark-scan.py [--fetch] [--root DIR]    (siblings at DIR/<counterpart>, default ..)
      tools/watermark-scan.py --self-test
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

US = "entity-core-keystone"
HOMES = ("docs/outbox", "docs/archive/outbox")
TIP_RE = re.compile(r"@ `([0-9a-f]{7,40})`")


def git(repo: Path, *args: str) -> tuple[int, str]:
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    return p.returncode, p.stdout.strip()


def watermark(tracker: Path) -> tuple[str, str] | None:
    """(counterpart, recorded tip) from the tracker's `_Last read` line, or None."""
    for line in tracker.read_text().splitlines():
        if line.startswith("_Last read"):
            m = TIP_RE.search(line)
            cp = tracker.stem.removeprefix("TRACKER-")
            return (cp, m.group(1)) if m else (cp, "")
    return None


def scan(repo_root: Path, sib_root: Path, fetch: bool) -> int:
    worst = 0
    trackers = sorted((repo_root / "docs/status").glob("TRACKER-*.md"))
    if not trackers:
        print("watermark-scan: no docs/status/TRACKER-*.md — nothing to scan")
        return 2
    for tr in trackers:
        wm = watermark(tr)
        if wm is None:
            print(f"✗ {tr.name}: no `_Last read` line — this tracker has no watermark")
            worst = max(worst, 2)
            continue
        cp, tip = wm
        sib = sib_root / cp
        if not (sib / ".git").exists():
            # A counterpart can CONTAIN us: a coordinating checkout two levels up. Siblings
            # alone left it unscanned for ten weeks (2026-12-05).
            sib = next((a for a in repo_root.resolve().parents
                        if a.name == cp and (a / ".git").exists()), sib)
        if not tip:
            print(f"✗ {cp}: the watermark records no tip — could not compare")
            worst = max(worst, 2)
            continue
        if not (sib / ".git").exists():
            print(f"✗ {cp}: COULD NOT LOOK — no checkout at {sib}")
            worst = max(worst, 2)
            continue
        if fetch:
            git(sib, "fetch", "-q", "origin")
        # dev where a seat has one; a seat that works on master (meta) is read there.
        ref = next((r for r in ("origin/dev", "dev", "origin/master", "master")
                    if git(sib, "rev-parse", "-q", "--verify", r)[0] == 0), None)
        if ref is None or git(sib, "cat-file", "-e", f"{tip}^{{commit}}")[0] != 0:
            print(f"✗ {cp}: COULD NOT LOOK — {'no dev or master ref' if ref is None else f'recorded tip {tip} is not in the checkout'}")
            worst = max(worst, 2)
            continue
        head = git(sib, "rev-parse", ref)[1]
        how = "fetched" if fetch else "NOT fetched — local ref only"
        if head.startswith(tip):
            print(f"✓ {cp}: tip unchanged at {tip} ({how})")
            continue
        _, out = git(sib, "diff", "--name-only", "--diff-filter=A", tip, ref, "--", *HOMES)
        added = [Path(f) for f in out.splitlines() if f.endswith(".md") and Path(f).name != "README.md"]
        text = tr.read_text()
        unrowed = []
        for f in added:
            _, body = git(sib, "show", f"{ref}:{f}")
            if US in body and f.stem not in text:
                unrowed.append(f)
        mark = "✗" if unrowed else "·"
        print(f"{mark} {cp}: {tip} → {head[:7]} ({how}): {len(added)} packet(s) added, {len(unrowed)} name us and are unrowed")
        for f in unrowed:
            print(f"    UNROWED  {f}")
        if unrowed:
            worst = max(worst, 1)
    return worst


def self_test() -> int:
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        me, cp = root / US, root / "entity-core-other"
        (me / "docs/status").mkdir(parents=True)
        (cp / "docs/outbox").mkdir(parents=True)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")

        def commit(name: str, body: str) -> str:
            (cp / "docs/outbox" / name).write_text(body)
            subprocess.run(["git", "-C", str(cp), "add", "."], check=True, env=env)
            subprocess.run(["git", "-C", str(cp), "commit", "-qm", name], check=True, env=env)
            return git(cp, "rev-parse", "--short", "HEAD")[1]

        subprocess.run(["git", "init", "-q", "-b", "dev", str(cp)], check=True)
        t0 = commit("ROUTING-2026-10-01-a-x.md", f"**To:** `{US}`\n")
        tracker = me / "docs/status/TRACKER-entity-core-other.md"
        tracker.write_text(f"_Last read through 2026-10-01, at `dev` @ `{t0}`._\nROUTING-2026-10-01-a-x\n")
        assert scan(me, root, False) == 0, "an unchanged tip is clean"
        # SAME DATE, later commit — the case a date listing cannot see.
        commit("ROUTING-2026-10-01-b-y.md", f"**To:** `{US}`\n")
        commit("ROUTING-2026-10-01-c-z.md", "**To:** `entity-core-go`\n")
        assert scan(me, root, False) == 1, "a same-date packet naming us is UNROWED"
        tracker.write_text(tracker.read_text() + "ROUTING-2026-10-01-b-y\n")
        assert scan(me, root, False) == 0, "rowed, and the packet not naming us is not owed a row"
        tracker.write_text(f"_Last read through 2026-10-01, at `dev` @ `deadbee`._\n")
        assert scan(me, root, False) == 2, "a tip the checkout lacks is could-not-look, never clean"
    print("watermark-scan self-test: PASS")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--fetch", action="store_true")
    ap.add_argument("--root", type=Path)
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    repo = Path(__file__).resolve().parent.parent
    return scan(repo, (a.root or repo.parent).resolve(), a.fetch)


if __name__ == "__main__":
    sys.exit(main())
