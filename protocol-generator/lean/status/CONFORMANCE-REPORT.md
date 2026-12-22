<!-- current-pin-banner:65b94fde3ea5 -->
> **CURRENT (2026-12-07) — spec snapshot `v0.8.4`, executed check set `65b94fde3ea5…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **1033 total · 575 pass · 330 warn · 0 FAIL · 128 skip** (elapsed 31202 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

