# spec-data v0.8.3.33 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.33**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.33`, `ENTITY-CBOR-ENCODING.md` carries `1.17` and `ENTITY-NATIVE-TYPE-SYSTEM.md` carries `4.11`. The three channel binding documents under `channels/` each carry `1.1`. Every version was read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show 328bd81:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance, and against the same path at the source `dev` tip when read (`df0cac3`, where `specs/` is unchanged since `328bd81`). All six matched.

**Supersedes for new work:** `v0.8.3.32/` and every earlier snapshot. All are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `328bd81`** (fetched). Not on `master`; **no tag** |
| Source subject | `0.8.3.33: §9 carries the three rules 0.8.3.32 added; 16 pointers re-read and re-pinned` |
| Revisions since `v0.8.3.32` | `0.8.3.33` (hygiene: §9 restates §5.5a surface 4's mint frame, §6.2's `keep` remote road and §1.4's leading-slash rule) |
| Read at | 2026-11-12 |

**A `dev` SHA is a convenience; the digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.32` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `287f95fa4a2b07ed787af543bf406a3a99dde9776e79d925aa6f7c013f344379` | moved (`25f1d67b…`): the version line and two §9 rows added, one §9 row rewritten |
| `ENTITY-CBOR-ENCODING.md` | `ce88fc86decf3737c26f5b6431f96fc3b3b73129612a93fe0174809eb77fd530` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `11775e18c9271e1e1f3c37e319b20ce8df21275c7199ea12d09b08430bc958e2` | unchanged |
| `channels/ENTITY-CHANNEL-ECS.md` | `314fea309ac1b928749898078d3cd66e02d0a1b678ee9989daf50a9a1920049b` | unchanged |
| `channels/ENTITY-CHANNEL-TLS13.md` | `9e811df831c8d437340121c38aefe86cf2ec77a1578f1b3d86bfab468197aae3` | unchanged |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `03412723f23b16aaf9781e35a56a009c57dd5708e508105bdd3ec8259ca30693` | unchanged |

## What `.33` obliges a generated peer to change

**Nothing.** Every row `.33` adds or rewrites restates a rule `.32` already carries, and names `.32`'s section as its
home. A peer swept to `.32` is swept to `.33`; tier M1 moves its `spec_pin` with no source change.

**Not implemented here, on purpose:** core `PROPOSAL-POST-0.8.3.33-A` and `-B` were built on M1 (A DRAFT 1) and then
declined by architecture without a fold. Their code was reverted before M1 was re-pinned to this text.

**The other 41 peers:** every recipe from their pin forward, in order.
