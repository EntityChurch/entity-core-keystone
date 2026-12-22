#!/usr/bin/env python3
"""generator-spec-free-gate — the generator's phase files carry process, never protocol text.

WHY THIS EXISTS. Until 2026-12-06 the `/entity-rosetta` phase files quoted the spec: a surface table, the
handshake's message count, status codes, "V7 v7.72 §9.0" category lists. The spec moved two generations on
(the mandatory secure channel arrived at 0.8.3.26) and the phase files did not, so the generator as shipped
described a peer nobody could build any more, and every catch-up ran on one-off sweep recipes instead
(docs/status/REVIEW-2026-12-06-a §3). A rule copied out of the spec goes stale and is then read as
authoritative — the same restatement defect the core spec itself carries.

WHAT IT CHECKS (GATING): the skill and its phase files (FILES). A line fails if it
  - cites a section of the core spec by number: a `§N` not preceded on the line by an RFC number or a
    named document other than the core spec (an external standard or our own C-ABI contract is fine);
  - names a spec version: `0.8.N…`, `vN.NN`, `V7`, `V8`.
Behaviour comes from the newest spec snapshot; a phase file says where to read it.

  python3 tools/generator-spec-free-gate.py
  python3 tools/generator-spec-free-gate.py --self-test
"""
from __future__ import annotations
import pathlib, re, sys

REPO = pathlib.Path(__file__).resolve().parent.parent
LIFE = REPO / "protocol-generator" / "shared" / "lifecycle"
FILES = [REPO / "skills" / "entity-rosetta" / "SKILL.md", LIFE / "PROMPT-CONSTANTS.md", LIFE / "ORCHESTRATION.md",
         *sorted(LIFE.glob("PHASE-S*.md"))]

VERSION = re.compile(r"\b0\.8\.\d+(\.\d+)?\b|\bv7\.\d+|\bV[78]\b")
SECTION = re.compile(r"§\s?\d")
# What may sit before a `§` on the same line: an RFC, or a named document that is not the core spec.
EXTERNAL = re.compile(r"RFC\s?\d+|`?(?<![A-Za-z0-9-])(?!ENTITY-CORE-PROTOCOL)[A-Z][A-Z0-9-]+(-V\d+)?\.md`?")


def violations(text: str) -> list[tuple[int, str]]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if VERSION.search(line):
            out.append((n, "names a spec version"))
        for m in SECTION.finditer(line):
            if not EXTERNAL.search(line[:m.start()]):
                out.append((n, "cites a core-spec section by number"))
                break
    return out


def self_test() -> int:
    cases = {
        "Read the spec's resource bounds.": 0,
        "Canonical CBOR (RFC 8949 §4.2 deterministic encoding).": 0,
        "see `ffi-generator/c-abi/spec/ENTITY-CODEC-C-ABI-V1.md` §3.4": 0,
        "iterate until clean under the V7 v7.72 §9.0 core-profile": 2,
        "the handshake (§4.1: 3 EXECUTE + 3 EXECUTE_RESPONSE)": 1,
        "tracks ENTITY-CORE-PROTOCOL 0.8.4": 1,
        "per `ENTITY-CORE-PROTOCOL.md` §4.0a": 1,
    }
    bad = [(t, len(violations(t)), want) for t, want in cases.items() if len(violations(t)) != want]
    for t, got, want in bad:
        print(f"generator-spec-free-gate self-test: FAIL — {t!r}: {got} violation(s), want {want}", file=sys.stderr)
    if bad:
        return 1
    print(f"generator-spec-free-gate self-test: {len(cases)} cases hold")
    return 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    found = 0
    for f in FILES:
        for n, why in violations(f.read_text()):
            print(f"generator-spec-free-gate: {f.relative_to(REPO)}:{n}: {why} — behaviour belongs to the spec, "
                  "not the phase file", file=sys.stderr)
            found += 1
    if found:
        return 1
    print(f"generator-spec-free-gate: {len(FILES)} generator files cite no core-spec section or version")
    return 0


if __name__ == "__main__":
    sys.exit(main())
