<!-- current-pin-banner:c9e73748f2b2 -->
> **CURRENT (2026-12-09) — spec snapshot `v0.8.4.11`, executed check set `c9e73748f2b2…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **1059 total · 604 pass · 325 warn · 0 FAIL · 130 skip** (elapsed 124666 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

