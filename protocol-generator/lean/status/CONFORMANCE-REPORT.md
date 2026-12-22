<!-- current-pin-banner:80f570c5ecee -->
> **CURRENT (2026-12-21) — spec snapshot `v0.8.4.15`, executed check set `80f570c5ecee…`.**
> `validate-peer --profile core` → **0 FAIL outside the declared draft rows; 13 FAIL, all declared** · **1095 total · 622 pass · 323 warn · 13 FAIL · 137 skip** (elapsed 19515 ms).
>
> That digest is the pinned `core_executed_check_set_digest`, so this number is
> comparable to every other row in `CONFORMANCE-MATRIX.md` §1 — and it is a CONTENT
> anchor, which is the only kind that survives the release boundary ([ADR-0012] Am. 1).
> The machine-readable `CONFORMANCE-REPORT.json` beside this file is the authoritative
> artifact; `tools/check-set-gate.py --tracked` gates it, and this banner is generated
> from it by `tools/status-banner.py` rather than typed.
>
> **The 13 FAILs are rows for DRAFT proposals the pinned spec text does not yet
> contain.** The oracle carries them ahead of the fold; this peer is written against the
> pinned text, so it does not implement them yet. Each is declared by name in
> `tools/draft-rows.toml`, and `tools/draft-rows-gate.py` fails if any other row FAILs, if a
> declared row stops failing, or once the draft is folded into the pinned text.

---

