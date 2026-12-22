#!/usr/bin/env python3
"""conformance-summary.py — the generated tier, machine-readable: CONFORMANCE-SUMMARY.json.

WHY THIS EXISTS
---------------
A site that presents the generated tier (papers' status renderer, 2026-12-21) needs three facts
per peer — the spec text it is built to, the check set it was measured on, and the P/W/F/S that
measurement produced — and it must not copy them out of CONFORMANCE-MATRIX.md by hand: a copied
number goes stale the day the matrix moves and nothing notices. So the numbers are DERIVED here,
from the same committed inputs every gate reads, and `make lint` (`--check`) recomputes the file
and fails if the committed copy differs. A reader of the file therefore reads the tree.

Inputs, each with one canonical home:
    tools/peer-tiers.tsv                                   tier + spec_pin (the text a peer is built to; not last_measured_pin)
    tools/oracle-pin.env                                   the current text and the current check set
    tools/draft-rows.toml                                  FAILs that are declared draft rows
    protocol-generator/<peer>/status/CONFORMANCE-REPORT.json   the measurement

WHAT IT REFUSES TO SAY
----------------------
- No commit ids. Published commits are authored fresh at the release boundary, so a `dev` SHA
  resolves for no reader; the check set is named by its content digest, the text by its version.
- No percentage and no "converged". Every peer carries its full P/W/F/S, a skip is counted, and
  the file states once that the cohort shares one generation lineage.
- No wall-clock generation time. The file is a pure function of its inputs (`source_digest`), so
  `--check` can recompute it byte-for-byte; `as_of` is the newest measurement's date.

USAGE
-----
    tools/conformance-summary.py            # write CONFORMANCE-SUMMARY.json
    tools/conformance-summary.py --check    # exit 1 if the committed file is not what the inputs give
"""
from __future__ import annotations
import hashlib, importlib.util, json, pathlib, sys

REPO = pathlib.Path(__file__).resolve().parent.parent
OUT = REPO / "CONFORMANCE-SUMMARY.json"
ROSTER = REPO / "tools" / "peer-tiers.tsv"
PIN = REPO / "tools" / "oracle-pin.env"
DRAFTS = REPO / "tools" / "draft-rows.toml"
SCHEMA = 1

_spec = importlib.util.spec_from_file_location("draft_rows_gate", REPO / "tools" / "draft-rows-gate.py")
DR = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(DR)


def pin_values():
    out = {}
    for line in PIN.read_text().splitlines():
        if line.lstrip().startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.split("#", 1)[0].strip()
    return out


def roster():
    rows = []
    for line in ROSTER.read_text().splitlines():
        if not line.strip() or line.startswith("#") or line.startswith("peer\t"):
            continue
        f = line.split("\t")
        rows.append({"peer": f[0], "tier": f[1], "spec_pin": f[3] if len(f) > 3 else ""})
    return rows


def version_key(v):
    return tuple(int(x) for x in v.lstrip("v").split("."))


def executed_digest(doc):
    names = sorted(f'{c["category"]}/{c["name"]}' for c in doc.get("checks", []))
    return hashlib.sha256("\n".join(names).encode()).hexdigest()


def build():
    pin = pin_values()
    current_text = pin["spec_snapshot"].split()[0].lstrip("v")
    current_set = pin["core_executed_check_set_digest"].split()[0]
    # The digest covers what the file is BUILT FROM, field by field, never a whole input file: the
    # roster also carries `last_measured_pin`, which a scratch census rewrites and nothing here
    # reads, so hashing its bytes failed `--check` after every scratch census (2026-12-21).
    rows = roster()
    src = hashlib.sha256()
    src.update(json.dumps([[r["peer"], r["tier"], r["spec_pin"]] for r in rows]).encode())
    src.update(json.dumps([current_text, current_set, pin["core_gate_fingerprint"], pin["check_set_digest"]]).encode())
    src.update(DRAFTS.read_bytes())
    peers, as_of = [], ""
    for r in rows:
        rp = REPO / "protocol-generator" / r["peer"] / "status" / "CONFORMANCE-REPORT.json"
        raw = rp.read_bytes()
        src.update(raw)
        doc = json.loads(raw)
        s = doc["summary"]
        fails = DR.failing(doc)
        digest = executed_digest(doc)
        at_current = digest == current_set
        # tools/draft-rows.toml declares rows at the CURRENT check set only; a FAIL measured at an
        # older set was classified by the declaration as it stood then, which this file cannot read.
        declared = fails & DR.declared_for(REPO, r["peer"]) if at_current else None
        measured = doc["timestamp"][:10]
        as_of = max(as_of, measured)
        peers.append({
            "peer": r["peer"],
            "tier": r["tier"],
            "deployable": r["tier"] != "exploratory",
            "built_to_text": r["spec_pin"],
            "at_current_text": r["spec_pin"] == current_text,
            "measured": {
                "date": measured,
                "profile": "core",
                "executed_check_set_digest": "sha256:" + digest,
                "at_current_check_set": at_current,
                "budget_exhausted": any("budget_exhausted" in (c.get("message") or "")
                                        for c in doc.get("checks", [])),
                "total": s["total"], "passed": s["passed"], "warned": s["warned"],
                "failed": s["failed"], "skipped": s["skipped"],
                "failed_declared_draft": len(declared) if at_current else None,
                "failed_undeclared": len(fails - declared) if at_current else None,
            },
        })
    texts = {}
    for p in peers:
        texts[p["built_to_text"]] = texts.get(p["built_to_text"], 0) + 1
    return {
        "schema": SCHEMA,
        "what": "The keystone-generated core-protocol peers: the spec text each is built to and its latest "
                "validate-peer --profile core measurement. Derived from the committed per-peer reports; "
                "CONFORMANCE-MATRIX.md is the prose companion and wins on any disagreement.",
        "basis": "Every peer here comes from one generation process. Agreement among them is cohort-consistent, "
                 "not independent convergence. A skip counts as a failure; read P/W/F/S whole, never as a "
                 "percentage. A FAIL counted in failed_declared_draft is a check for a proposal the current "
                 "text has not yet folded; both FAIL splits are null for a peer measured at an older check set, "
                 "where CONFORMANCE-MATRIX.md states what each FAIL is.",
        "current_text": current_text,
        "current_check_set": {
            "executed_check_set_digest": "sha256:" + current_set,
            "core_gate_fingerprint": "sha256:" + pin["core_gate_fingerprint"],
            "check_set_digest": "sha256:" + pin["check_set_digest"],
        },
        "texts": [{"text": t, "current": t == current_text, "peers": n}
                  for t, n in sorted(texts.items(), key=lambda kv: version_key(kv[0]), reverse=True)],
        "as_of": as_of,
        "source_digest": "sha256:" + src.hexdigest(),
        "peers": peers,
    }


def render():
    return json.dumps(build(), indent=2, ensure_ascii=True) + "\n"


def main(argv):
    text = render()
    if "--check" in argv:
        have = OUT.read_text() if OUT.exists() else ""
        if have != text:
            print("conformance-summary: CONFORMANCE-SUMMARY.json is not what its inputs give — "
                  "run tools/conformance-summary.py and commit the result", file=sys.stderr)
            return 1
        if "--quiet" not in argv:
            print("conformance-summary: CONFORMANCE-SUMMARY.json matches its inputs")
        return 0
    OUT.write_text(text)
    print(f"conformance-summary: wrote {OUT.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
