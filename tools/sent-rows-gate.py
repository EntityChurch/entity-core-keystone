#!/usr/bin/env python3
"""sent-rows-gate — every packet we send has a row in a counterpart tracker.

WHY THIS EXISTS (2026-12-22). `make watermarks` asks whether every packet a counterpart sent US has a row. Nothing
asked the same of the packets WE send, and a sent packet with no row is one whose answer nobody is waiting for:
`Filed` is never set, so it can never become `routed` or `answered`. Measured the day this was written: ours `-21-j`
and `-21-k` (both to arch and go, the answer to arch's A-21i-4) had been sent with no row in any tracker, and 13
older packets of the 152 in docs/outbox/ had none either.

WHAT IT CHECKS
  Every docs/outbox/ROUTING-*.md has its full stem (the file name without `.md`) in at least one
  docs/status/TRACKER-*.md. A packet dated on or after SINCE that has no row is an ERROR. One dated before it is
  BACKLOG: reported with a count and listed, never failed, because a gate held red by disclosed debt gets ignored.
  Row the backlog and the count goes down; it never needs this file edited.

  python3 tools/sent-rows-gate.py [--quiet]
  python3 tools/sent-rows-gate.py --self-test
"""

import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SINCE = "2026-12-22"
DATED = re.compile(r"^ROUTING-(\d{4}-\d{2}-\d{2})-")


def check(root):
    """(errors, backlog): the unrowed packets dated on/after SINCE, and those dated before it."""
    trackers = "\n".join(p.read_text(encoding="utf-8") for p in sorted((root / "docs/status").glob("TRACKER-*.md")))
    errs, backlog = [], []
    for f in sorted((root / "docs/outbox").glob("ROUTING-*.md")):
        stem = f.stem
        if stem in trackers:
            continue
        m = DATED.match(stem)
        if m is None or m.group(1) >= SINCE:
            errs.append(f"docs/outbox/{f.name}: sent, and no docs/status/TRACKER-*.md names it. Row it in the "
                        f"tracker of every seat in its To: line (Filed, not established).")
        else:
            backlog.append(stem)
    return errs, backlog


def self_test():
    ok = True

    def expect(label, got, want):
        nonlocal ok
        good = got == want
        ok &= good
        print(f"  [{'ok ' if good else 'FAIL'}] {label}: {got} (wanted {want})")

    with tempfile.TemporaryDirectory() as d:
        r = Path(d)
        (r / "docs/outbox").mkdir(parents=True)
        (r / "docs/status").mkdir(parents=True)
        new = "ROUTING-2026-12-22-a-entity-core-go-a-packet"
        old = "ROUTING-2026-12-01-a-entity-core-go-an-old-packet"
        for s in (new, old):
            (r / "docs/outbox" / f"{s}.md").write_text("x")
        t = r / "docs" / "status" / ("TRACKER-" + "plant.md")  # a scratch tracker, built in a temp dir
        t.write_text("")
        e, b = check(r)
        expect("plant: a new packet with no row is an error", len(e), 1)
        expect("plant: an old packet with no row is backlog, not an error", b, [old])
        t.write_text(f"> 📤 `{new}` Filed.\n> 📤 `{old}` Filed.\n")
        e, b = check(r)
        expect("control: both rowed", (len(e), len(b)), (0, 0))
        t.write_text(f"> 📤 `{new[:-3]}` Filed.\n")
        e, _ = check(r)
        expect("plant: an abbreviated stem is not a row", len(e), 1)
    e, b = check(ROOT)
    expect("clean tree: no unrowed packet on or after SINCE", len(e), 0)
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


def main(argv):
    if "--self-test" in argv:
        return self_test()
    errs, backlog = check(ROOT)
    for e in errs:
        print(f"  ERROR {e}")
    if backlog and "--quiet" not in argv:
        print(f"sent-rows-gate: backlog — {len(backlog)} packet(s) sent before {SINCE} have no tracker row:")
        for s in backlog:
            print(f"    {s}")
    if errs:
        print(f"sent-rows-gate: FAIL — {len(errs)} packet(s) sent with no tracker row")
        return 1
    print(f"sent-rows-gate: ok ({len(backlog)} older packet(s) unrowed, disclosed)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
