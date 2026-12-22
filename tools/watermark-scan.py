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

SENDING (`--sending`, in `make lint`)
  A packet of ours sent while a packet naming us sits unread answers a conversation that has
  moved. 2026-12-07: arch's `-07-g` (To us, "build it with K-07f-1") landed at 17:15 while our
  builders ran; at 19:00 we sent arch "K-07f-1 is built" without rescanning, and `-07-g` came
  back carried in `-07-i` as unbuilt — a round lost to a scan nobody ran. `make watermarks` was
  the enforcement point and it was prose. So `--sending` is a gate, and it is narrow on purpose:
  it does nothing unless a packet of OURS is new under `docs/outbox/` (untracked, staged, or in
  a commit `origin/dev` lacks), so a sibling's packet never blocks an ordinary commit. When one
  is, it scans without fetching (offline, as lint is) and FAILS on any unrowed packet naming
  us. Unfetched, a sibling's local `dev` is read where it is ahead of its `origin/dev`: the
  seats share this machine, and their `dev` is where a packet lands first.

EXIT  0 clean · 1 an unrowed packet names us · 2 a counterpart could not be looked at
      (`--sending`: 1 only; could-not-look is printed and does not block)
USAGE tools/watermark-scan.py [--fetch] [--root DIR]    (siblings at DIR/<counterpart>, default ..)
      tools/watermark-scan.py --sending                 (the lint gate; a no-op unless sending)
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


def newest_ref(sib: Path) -> str | None:
    """dev where a seat has one, master where it works on master (meta). Of a local branch
    and its origin, the one that DESCENDS from the other: unfetched, origin/ is stale, and a
    seat on this machine commits to its local branch first (2026-12-07, `--sending`)."""
    have = lambda r: git(sib, "rev-parse", "-q", "--verify", r)[0] == 0
    for br in ("dev", "master"):
        cands = [r for r in (f"origin/{br}", br) if have(r)]
        if len(cands) == 2 and git(sib, "merge-base", "--is-ancestor", cands[0], cands[1])[0] == 0:
            return cands[1]
        if cands:
            return cands[0]
    return None


def sending(repo_root: Path) -> list[str]:
    """Packets of ours under docs/outbox/ that are new: untracked, staged/modified-as-added,
    or added by a commit origin/dev lacks. Empty → we are not sending."""
    new = set()
    _, out = git(repo_root, "ls-files", "--others", "--exclude-standard", "--", "docs/outbox")
    new |= set(out.splitlines())
    base = "origin/dev" if git(repo_root, "rev-parse", "-q", "--verify", "origin/dev")[0] == 0 else "HEAD"
    _, out = git(repo_root, "diff", "--name-only", "--diff-filter=A", base, "--", "docs/outbox")
    new |= set(out.splitlines())
    return sorted(f for f in new if f.endswith(".md") and not f.endswith("README.md"))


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
        ref = newest_ref(sib)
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
        # --sending: nothing new of ours → not sending; a new packet of ours + an unrowed one → 1.
        subprocess.run(["git", "init", "-q", "-b", "dev", str(me)], check=True)
        tracker.write_text(f"_Last read through 2026-10-01, at `dev` @ `{t0}`._\nROUTING-2026-10-01-a-x\nROUTING-2026-10-01-b-y\n")
        subprocess.run(["git", "-C", str(me), "add", "."], check=True, env=env)
        subprocess.run(["git", "-C", str(me), "commit", "-qm", "t"], check=True, env=env)
        assert sending(me) == [], "no new packet of ours: not sending"
        (me / "docs/outbox").mkdir(parents=True)
        (me / "docs/outbox/ROUTING-2026-10-02-a-reply.md").write_text("x")
        assert sending(me) == ["docs/outbox/ROUTING-2026-10-02-a-reply.md"], "an untracked packet is a send"
        commit("ROUTING-2026-10-02-a-later.md", f"**cc:** `{US}`\n")
        assert scan(me, root, False) == 1, "sending while an unrowed packet names us fails"
    print("watermark-scan self-test: PASS")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--fetch", action="store_true")
    ap.add_argument("--root", type=Path)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--sending", action="store_true")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    repo = Path(__file__).resolve().parent.parent
    root = (a.root or repo.parent).resolve()
    if a.sending:
        ours = sending(repo)
        if not ours:
            return 0
        import contextlib, io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = scan(repo, root, False)
        if rc == 1:
            print("✗ watermark-scan --sending: we are sending " + ", ".join(Path(f).name for f in ours)
                  + "\n  while a packet naming us is UNROWED. Read and row it first (it may change what you send):")
            print("\n".join("  " + l for l in buf.getvalue().splitlines() if "UNROWED" in l or l.startswith("✗")))
            return 1
        print(f"watermark-scan --sending: {len(ours)} packet(s) of ours new; every packet naming us is rowed (unfetched, local refs)")
        return 0
    return scan(repo, root, a.fetch)


if __name__ == "__main__":
    sys.exit(main())
