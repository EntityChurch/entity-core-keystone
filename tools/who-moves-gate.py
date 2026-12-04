#!/usr/bin/env python3
"""who-moves-gate — a packet that splits tier M1 names every seat; it never leaves one to be inferred.

WHY THIS EXISTS. Three times in a row a who-moves claim we sent named the wrong seat, and the third had a
shape no prose rule had named. Our `-02-c` (2026-12-02) wrote of K-02c-2: *"go, haskell, ocaml and lean give
them back (count them as later); the other reading counts them"*. swift was in neither half. Its builder had
not reported, and arch's `-02-j` ruled *"swift changes"*, reading the unnamed fifth as the other reading.
swift had built the give-back all along (memory: FINDINGS-AND-ESCALATION, the who-moves entry).

WHAT IT CHECKS (GATING): every routing packet we have sent (`docs/outbox/`, `docs/archive/outbox/`). A
paragraph, list item or table row that names exactly FOUR of the five tier-M1 peers AND hands the rest a
verdict with a residual phrase (*the other(s)*, *the other reading*, *the rest*, *the remaining*) fails. Write
the fifth seat's state where the other four are: *"swift: not reported"* is a claim, the silence is a guess.

SCOPE, MEASURED: run over every packet in both directories on 2026-12-02, this rule fires once, on the sentence
that caused it (now in EXEMPT, with its correction named). Four-of-five alone fires 31 times, all table rows and
lists whose fifth seat sits on the next row, which is why the residual phrase is required.

  python3 tools/who-moves-gate.py
  python3 tools/who-moves-gate.py --self-test
"""
from __future__ import annotations
import pathlib, re, sys

REPO = pathlib.Path(__file__).resolve().parent.parent
DIRS = [REPO / "docs" / "outbox", REPO / "docs" / "archive" / "outbox"]
M1 = ["go", "haskell", "lean", "ocaml", "swift"]
RESIDUAL = re.compile(r"\b(the other(s| reading| way| one)?|the rest|the remaining|everyone else)\b", re.I)
SPLIT = re.compile(r"\n\s*\n|\n(?=\|)|\n(?=- )|\n(?=\d+\. )")
# Sent before the gate existed; each names the packet that corrects it. Never add a new packet here.
EXEMPT = {
    "ROUTING-2026-12-02-c-entity-system-architecture-entity-core-go-a-02i-2-draft-5-built-at-five-peers-1027-0f-x5-the-hold-and-drain-were-wrong-at-all-five-and-no-row-sees-either.md":
        "K-02c-2 omitted swift; corrected in ROUTING-2026-12-02-d-...-all-five-sent-close-one-by-a-race-no-row-drives §3",
}


def named(text: str) -> set[str]:
    return {m for m in M1 if re.search(r"(?<![\w/-])" + m + r"(?![\w/-])", text)}


def findings(text: str) -> list[tuple[str, str]]:
    out = []
    for para in SPLIT.split(text):
        n = named(para)
        r = RESIDUAL.search(para)
        if len(n) == 4 and r:
            out.append(((set(M1) - n).pop(), " ".join(para.split())[:160]))
    return out


def self_test() -> int:
    bad = "2. **K-x** go, haskell, ocaml and lean give them back; the other reading counts them."
    good = "2. **K-x** go, haskell, ocaml and lean give them back; swift: not reported. The other reading counts them."
    table = "| go, haskell, ocaml, swift | 900 · 0F |\n| lean | 900 · 0F |"
    ok = (findings(bad) and findings(bad)[0][0] == "swift" and not findings(good) and not findings(table))
    real = next((d / k for d in DIRS for k in EXEMPT if (d / k).exists()), None)
    ok = ok and (real is None or bool(findings(real.read_text())))  # the plant: the packet that caused it
    print("who-moves-gate self-test:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    bad = 0
    for d in DIRS:
        for f in sorted(d.glob("*.md")) if d.exists() else []:
            if f.name in EXEMPT:
                continue
            for miss, para in findings(f.read_text()):
                bad += 1
                print(f"who-moves-gate: {f.relative_to(REPO)}: names four of the five M1 seats and gives the rest a "
                      f"verdict; say what {miss} does (or 'not reported'):\n    {para}", file=sys.stderr)
    if bad:
        return 1
    print("who-moves-gate: every M1 split in a sent packet names all five seats")
    return 0


if __name__ == "__main__":
    sys.exit(main())
