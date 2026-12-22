#!/usr/bin/env bash
# oracle-delta.sh — what would a re-pin change? Measured, never assumed.
#
# Builds a candidate oracle at a go ref beside the pin (never touching output/s4-oracles/ or
# tools/oracle-pin.env), runs the named peers against it with `--profile core`, and prints, per
# peer, every check added, removed, or whose result moved against that peer's TRACKED report.
#
# WHY THIS EXISTS: a re-pin was parked behind a counterpart's milestone three times without
# being measured — 2026-09-16 (a version count), 2026-12-14 (arch's "core cut", whose content
# was an extension), and 2026-12-22 (G-21q-2, held "until after the cut" on one out-of-profile
# row while go released from a tip whose oracle we did not measure, so our published numbers sat
# on an oracle no reader could obtain). Each time the measurement took minutes and answered the
# question. Before writing "the re-pin waits on X", run this.
#
# Usage:
#   tools/oracle-delta.sh                       # go's dev tip, the nine current peers
#   tools/oracle-delta.sh <ref> [peer ...]      # a named ref, named peers
#   make oracle-delta [REF=<ref>] [PEERS="go rust"]
# Exit: 0 no FAIL at any peer · 1 a FAIL somewhere · 2 usage / build error.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GO="${GO_TREE:-$ROOT/../entity-core-go}"
REF="${1:-}"; [ $# -gt 0 ] && shift || true
PEERS=("$@")
[ ${#PEERS[@]} -eq 0 ] && PEERS=(go haskell lean ocaml swift java c rust python)

if [ -z "$REF" ]; then
  git -C "$GO" fetch -q origin 2>/dev/null || echo "oracle-delta: could not fetch $GO (using local refs)" >&2
  REF="$(git -C "$GO" rev-parse --short=8 origin/dev 2>/dev/null || git -C "$GO" rev-parse --short=8 dev)"
fi
SHORT="${REF:0:8}"
SUB="s4-oracles-cand-$SHORT"
OUT="$ROOT/output/$SUB"

if [ ! -x "$OUT/validate-peer" ]; then
  echo "oracle-delta: building candidate at $REF into output/$SUB"
  ORACLE_OUT="$OUT" REPIN=1 ORACLE_REF="$REF" "$ROOT/tools/oracle-bootstrap.sh" \
    > "$ROOT/output/oracle-delta-$SHORT.log" 2>&1 || { echo "oracle-delta: build failed (output/oracle-delta-$SHORT.log)" >&2; exit 2; }
fi
grep -E '^(ref|core_gate_fingerprint|check_set_digest)' "$OUT/PROVENANCE.txt" | sed 's/   #.*//;s/^/  candidate /'
grep -E '^(ref|core_gate_fingerprint|check_set_digest) ' "$ROOT/tools/oracle-pin.env" | sed 's/   #.*//;s/^/  pinned    /'

rm -rf "$ROOT/output/scratch/validate-peer"
SESSION_TIERS="${SESSION_TIERS:-M1,M2,M3}" ORACLE_SUB="$SUB" \
  "$ROOT/tools/run-cohort-census.sh" --probe validate-peer "${PEERS[@]}" \
  > "$ROOT/output/scratch/oracle-delta-$SHORT.log" 2>&1 || true

python3 - "$ROOT" "${PEERS[@]}" <<'PY'
import json, sys, pathlib
root = pathlib.Path(sys.argv[1]); peers = sys.argv[2:]; bad = 0
for p in peers:
    t = root / f"protocol-generator/{p}/status/CONFORMANCE-REPORT.json"
    c = root / f"output/scratch/validate-peer/{p}.json"
    if not c.exists():
        print(f"{p}: NO REPORT — the run wrote nothing (output/scratch/census-logs/{p}.log)"); bad = 1; continue
    a = {(x["category"], x["name"]): x["severity"] for x in json.load(open(t))["checks"]} if t.exists() else {}
    d = json.load(open(c)); b = {(x["category"], x["name"]): x["severity"] for x in d["checks"]}
    s = d["summary"]
    starved = any("budget_exhausted" in json.dumps(x) for x in d["checks"])
    print(f"{p}: {s['total']} · {s['passed']}P/{s['warned']}W/{s['failed']}F/{s['skipped']}S"
          + ("  !! A CATEGORY WAS STARVED (budget_exhausted): this is a floor" if starved else ""))
    for k in sorted(set(b) - set(a)): print(f"    + {k[0]}/{k[1]} = {b[k]}")
    for k in sorted(set(a) - set(b)): print(f"    - {k[0]}/{k[1]} (was {a[k]})")
    for k in sorted(set(a) & set(b)):
        if a[k] != b[k]: print(f"    ~ {k[0]}/{k[1]}: {a[k]} -> {b[k]}")
    if s["failed"] or starved: bad = 1
print("oracle-delta: a FAIL or a starved category above — read it before re-pinning" if bad
      else "oracle-delta: no FAIL at any peer — nothing to wait for; re-pin")
sys.exit(bad)
PY
