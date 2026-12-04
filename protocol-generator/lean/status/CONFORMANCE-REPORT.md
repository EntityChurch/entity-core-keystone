<!-- current-pin-banner:23552437744e -->
> **CURRENT (2026-10-21) — spec snapshot `v0.8.3.29`, executed check set `23552437744e…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **912 total · 459 pass · 337 warn · 0 FAIL · 116 skip** (elapsed 4699 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

