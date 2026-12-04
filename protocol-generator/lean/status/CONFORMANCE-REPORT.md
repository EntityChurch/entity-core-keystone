<!-- current-pin-banner:920cb19df9da -->
> **CURRENT (2026-12-02) — spec snapshot `v0.8.4`, executed check set `920cb19df9da…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **1028 total · 565 pass · 335 warn · 0 FAIL · 128 skip** (elapsed 35707 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

