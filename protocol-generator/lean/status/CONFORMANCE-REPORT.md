<!-- current-pin-banner:1634746f8579 -->
> **CURRENT (2026-11-03) — spec snapshot `v0.8.3.29`, executed check set `1634746f8579…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **942 total · 490 pass · 336 warn · 0 FAIL · 116 skip** (elapsed 7642 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

