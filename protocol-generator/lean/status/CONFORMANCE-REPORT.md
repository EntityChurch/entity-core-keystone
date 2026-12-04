<!-- current-pin-banner:f216c6394af7 -->
> **CURRENT (2026-10-15) — spec snapshot `v0.8.3.26`, executed check set `f216c6394af7…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **862 total · 408 pass · 338 warn · 0 FAIL · 116 skip** (elapsed 3604 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

