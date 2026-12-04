# spec-data v0.8.3.28 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.28**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.28`, `ENTITY-CBOR-ENCODING.md` carries `1.15` and `ENTITY-NATIVE-TYPE-SYSTEM.md` carries `4.8`. The three channel binding documents under `channels/` each carry `1.0`. **All three core files moved from `v0.8.3.26`; the three binding documents are new.** Every version was read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show 537480f:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance. All six matched.

**Supersedes for new work:** `v0.8.3.26/` and every earlier snapshot. All are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `537480f`** (fetched). The fold is `6d89b8e` (`0.8.3.27`); `537480f` is the restatement correction cut minutes after it and changes no rule. Not on `master`; **no tag** |
| Source subject | `fix: every restatement the last two folds moved is re-read against its authority (0.8.3.28, ECF 1.15)` |
| Revisions since `v0.8.3.26` | `0.8.3.27` (`6d89b8e`, never vendored here) — the fold of carried-request DRAFT 8, channel DRAFT 7 and proposal B — and `0.8.3.28` |
| Read at | 2026-10-16 |

**A `dev` SHA is a convenience; the digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.26` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `ae016ab942a1f0643db3b8efef501dd9ea961a2da6cdd21ad9545120a10a6a0f` | moved (`52e08998…`), 413 added / 221 removed |
| `ENTITY-CBOR-ENCODING.md` | `8da0bfb219a160bd553b365025576b90c9976f6e50ce621fac30571d73081a32` | moved (`fe3dd0bb…`), 19 / 6 |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `a856d11ba25a4a93ea382da295d4be6beeda79db8bc0b4515410e47b19ba44a6` | moved (`5981f36d…`), 42 / 20 |
| `channels/ENTITY-CHANNEL-ECS.md` | `11a74c696c076920e9f7d6bd8534aa32c0bef64c8ad017ef938a360f557be98c` | new (was core §4.0) |
| `channels/ENTITY-CHANNEL-TLS13.md` | `a7f6e2f8a7c2d51e6f63cf44670a166606c10a5f0fab58201c9c992e0b66a696` | new |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `1f1b1742b642761347655b051b8e9ba8818fd5aa693771b842597a18462edfe8` | new |

## What `.28` obliges a generated peer to change

**Tier M1** was built to carried-request DRAFT 7 behind one switch (K-29-1). It owes the switch, the DRAFT 7 → 8 delta
and the fold-time `once` placement. `ecs` is the floor; `tls13` and `plain` are optional bindings (core §4.0a). The
worklist and its state are kept in `docs/status/` and in the arch tracker, not here: this file states what the text is.

**The other 41 peers:** every recipe from their pin forward, in order.
