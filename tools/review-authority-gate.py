#!/usr/bin/env python3
"""review-authority-gate — a fix we propose to a spec names the token that authorizes the write it bounds.

WHY THIS EXISTS. Our `ROUTING-2026-10-08-a` review was asked to find durable writes a fresh
identity could make. It found real ones, and proposed fixes keyed on WHO the caller was:

  R-2  "a chain-made durable write binds only when the root grantee holds a policy entry
        or a stored non-floor root"            -> became revision 7's "party the operator chose"
  R-3  "a capability on system/validate/* that the floor never covers"
                                               -> became the seam rule revision 11 withdrew whole

The capability model has one rule: the token presented is checked, and what it grants is its
minter's decision. The question every one of those findings needed first was "what token
authorized this write?" -- for R-1, R-2 and R-4 the answer was NONE, and the fix was to require
one or persist nothing, never to add a rule about who may take the path.
See docs/agents/memory/FINDINGS-AND-ESCALATION.md (the 2026-10-11 entry).

WHAT IT CHECKS (GATING), over docs/outbox/ROUTING-*.md dated 2026-10-11 or later:

  1. Every proposed-fix paragraph (a paragraph containing `*Fix` / `**Fix` / `Proposed fix`)
     names its authority: "authorized by <token>", or says it persists nothing.
  2. No proposed-fix paragraph is keyed on who a party is or on what a token may contain:
     "holds a policy entry", "operator chose", "chosen", "stranger", "free identity",
     "named key", "floor never covers", "may not cover", "neither the floor".

A paragraph that only QUOTES such a phrase to reject it is not a fix and is not matched.
Packets before 2026-10-11 are history and are not re-judged.

  python3 tools/review-authority-gate.py            # gate the outbox
  python3 tools/review-authority-gate.py --self-test
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTBOX = ROOT / "docs" / "outbox"
SINCE = "2026-10-11"

FIX = re.compile(r"\*\*?Fix\b|\bProposed fix\b", re.I)
AUTHORITY = re.compile(r"\bauthori[sz]ed by\b|\bpersists? nothing\b", re.I)
IDENTITY_KEYED = re.compile(
    r"holds? a policy entry|operator[- ]chos|\bchosen\b|\bstranger\b|free identity|named key"
    r"|floor never covers|may not cover|neither the floor",
    re.I,
)
DATED = re.compile(r"ROUTING-(\d{4}-\d{2}-\d{2})-")


def paragraphs(text):
    return [p for p in re.split(r"\n\s*\n", text) if p.strip()]


def check_text(name, text):
    errs = []
    for p in paragraphs(text):
        if not FIX.search(p):
            continue
        head = " ".join(p.split())[:90]
        if not AUTHORITY.search(p):
            errs.append(f"{name}: a proposed fix names no authorizing token: «{head}…»")
        m = IDENTITY_KEYED.search(p)
        if m:
            errs.append(f"{name}: a proposed fix is keyed on who a party is or on token content ({m.group(0)!r}): «{head}…»")
    return errs


def gate():
    errs = []
    for f in sorted(OUTBOX.glob("ROUTING-*.md")):
        m = DATED.match(f.name)
        if not m or m.group(1) < SINCE:
            continue
        errs += check_text(f.name, f.read_text(encoding="utf-8"))
    return errs


def self_test():
    r2 = "**R-2.** text.\n*Fix:* a chain-made durable write binds only when the root grantee holds a policy entry or a stored non-floor root.\n"
    r3 = "*Fix:* a capability on `system/validate/*` that the floor never covers; authorized by the operator's token.\n"
    bare = "*Fix:* bind an included signature only when a handler dereferences it.\n"
    good = "*Fix:* a carried signature persists nothing; a bind is the effect of an operation authorized by the caller's `tree:put` token.\n"
    quoted = "Our R-3 fix was *\"a capability that the floor never covers\"*, which is the seam rule.\n"
    cases = [(r2, True), (r3, True), (bare, True), (good, False), (quoted, False)]
    for i, (text, want_err) in enumerate(cases):
        got = bool(check_text(f"case{i}", text))
        if got != want_err:
            print(f"self-test FAILED on case {i}: expected {'error' if want_err else 'clean'}", file=sys.stderr)
            return 1
    print("review-authority-gate self-test: 5/5 (R-2 and R-3 as written are refused)")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    errs = gate()
    for e in errs:
        print(f"review-authority-gate: ERROR {e}", file=sys.stderr)
    if errs:
        sys.exit(1)
    if "--quiet" not in sys.argv:
        print("review-authority-gate: clean")
