<!-- current-pin-banner:c8214dbe47de -->
> **CURRENT (2026-10-17) — spec snapshot `v0.8.3.28`, executed check set `c8214dbe47de…`.**
> `validate-peer --profile core` → **PASS, 0 FAIL** · **889 total · 436 pass · 337 warn · 0 FAIL · 116 skip** (elapsed 4010 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.

---

