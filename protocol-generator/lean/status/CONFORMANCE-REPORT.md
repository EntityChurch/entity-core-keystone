<!-- current-pin-banner:a708c097683f -->
> **CURRENT (2026-12-22) — spec snapshot `v0.8.5`, executed check set `a708c097683f…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **1097 total · 637 pass · 323 warn · 0 FAIL · 137 skip** (elapsed 20036 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

