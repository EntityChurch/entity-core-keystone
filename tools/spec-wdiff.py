#!/usr/bin/env python3
"""spec-wdiff — every changed word run between two revisions of a spec text, numbered, with context.

Used to verify a counterpart's edit round on a spec we vendor (arch's core cleanup, 2026-12-06: lanes 2,
3a and 1 of core `-0.8.4-B`/`-C`). `git diff --word-diff` hides list items behind its own `-`/`+` prefix
when filtered with grep, and truncates badly on long paragraphs; this prints each changed run once, as

    #N L<old>→L<new> …<12 words before> [-removed-]{+added+} <8 words after>…

so a reader can map every run to the row of the ruling that claims it, and count the runs no row claims.

    python3 tools/spec-wdiff.py OLD.md NEW.md
    python3 tools/spec-wdiff.py --git ../entity-core-protocol 64bb506 3e7ec35 specs/ENTITY-CORE-PROTOCOL.md
"""
import argparse
import difflib
import subprocess


def runs(a, b):
    sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
    n = 0
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            continue
        A = " ".join(a[i1:i2]).split(" ")
        B = " ".join(b[j1:j2]).split(" ")
        ws = difflib.SequenceMatcher(None, A, B, autojunk=False)
        for o, x1, x2, y1, y2 in ws.get_opcodes():
            if o == "equal":
                continue
            n += 1
            pre = " ".join(A[max(0, x1 - 12):x1])
            post = " ".join(A[x2:x2 + 8])
            yield (f"#{n} L{i1 + 1}→L{j1 + 1} …{pre} [-{' '.join(A[x1:x2])}-]"
                   f"{{+{' '.join(B[y1:y2])}+}} {post}…")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--git", metavar="REPO", help="read OLD and NEW as revisions of PATH in REPO")
    ap.add_argument("old")
    ap.add_argument("new")
    ap.add_argument("path", nargs="?")
    o = ap.parse_args()
    if o.git:
        if not o.path:
            ap.error("--git needs REV1 REV2 PATH")
        show = lambda rev: subprocess.run(["git", "-C", o.git, "show", f"{rev}:{o.path}"],
                                          check=True, capture_output=True, text=True).stdout
        a, b = show(o.old), show(o.new)
    else:
        a, b = open(o.old).read(), open(o.new).read()
    for r in runs(a.split("\n"), b.split("\n")):
        print(r + "\n")


if __name__ == "__main__":
    main()
