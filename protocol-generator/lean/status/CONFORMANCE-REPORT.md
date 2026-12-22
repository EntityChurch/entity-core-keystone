<!-- current-pin-banner:80f570c5ecee -->
> **CURRENT (2026-12-22) — spec snapshot `v0.8.4.20`, executed check set `80f570c5ecee…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **1095 total · 634 pass · 324 warn · 0 FAIL · 137 skip** (elapsed 25089 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

