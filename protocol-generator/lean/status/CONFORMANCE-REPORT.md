<!-- current-pin-banner:55ee5835c1fb -->
> **CURRENT (2026-12-02) — spec snapshot `v0.8.4`, executed check set `55ee5835c1fb…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **1027 total · 564 pass · 335 warn · 0 FAIL · 128 skip** (elapsed 36002 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

