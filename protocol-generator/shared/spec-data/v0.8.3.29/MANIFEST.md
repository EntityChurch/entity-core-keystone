# spec-data v0.8.3.29 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.29**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.29`, `ENTITY-CBOR-ENCODING.md` carries `1.16` and `ENTITY-NATIVE-TYPE-SYSTEM.md` carries `4.9`. The three channel binding documents under `channels/` each carry `1.1`. **All six files moved from `v0.8.3.28`.** Every version was read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show 070dbe1:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance, and against the same path at `d21c900` (the source tip when read; no spec file moved after the fold). All six matched.

**Supersedes for new work:** `v0.8.3.28/` and every earlier snapshot. All are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `070dbe1`** (fetched; unchanged through `d21c900`). Not on `master`; **no tag** |
| Source subject | `fold: the fold is corrected where it contradicts itself (0.8.3.29, NTS 4.9, ECF 1.16, channels 1.1)` |
| Revisions since `v0.8.3.28` | `0.8.3.29` only — the fold of `PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF` DRAFTs 2–4 (Parts B–D, D-1–D-14) and F159 |
| Read at | 2026-10-20 |

**A `dev` SHA is a convenience; the digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.28` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `1804033a61698f62bf3286ecd24a1e77c7f315c6606ac09b2dec7a1f41dda4ab` | moved (`ae016ab9…`), 135 added / 89 removed |
| `ENTITY-CBOR-ENCODING.md` | `2287c8cc440513d953ac2c5a86082093a3a583d16943fbcada262eaae22854b5` | moved (`8da0bfb2…`), 3 / 8 |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `6793116cb8bc68806a4ac6875f9777ca38209c615820941ae76a0413da9c5db3` | moved (`a856d11b…`), 19 / 7 |
| `channels/ENTITY-CHANNEL-ECS.md` | `314fea309ac1b928749898078d3cd66e02d0a1b678ee9989daf50a9a1920049b` | moved (`11a74c69…`), 2 / 2 |
| `channels/ENTITY-CHANNEL-TLS13.md` | `9e811df831c8d437340121c38aefe86cf2ec77a1578f1b3d86bfab468197aae3` | moved (`a7f6e2f8…`), 4 / 4 |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `03412723f23b16aaf9781e35a56a009c57dd5708e508105bdd3ec8259ca30693` | moved (`1f1b1742…`), 2 / 2 |

## What `.29` obliges a generated peer to change

**Tier M1** was built to the amendment DRAFT 3 ahead of this fold (K-32-1). It owes DRAFT 4's two rulings (F156, F157)
and F159, which was found while folding. Post-`0.8.3.29` amendments (not folded) are tracked in the arch tracker.

**The other 41 peers:** every recipe from their pin forward, in order.
