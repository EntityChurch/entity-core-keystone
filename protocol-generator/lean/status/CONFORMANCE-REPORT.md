<!-- current-pin-banner:1e33e6ceea1b -->
> **CURRENT (2026-12-08) — spec snapshot `v0.8.4.11`, executed check set `1e33e6ceea1b…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **1042 total · 586 pass · 326 warn · 0 FAIL · 130 skip** (elapsed 31523 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

