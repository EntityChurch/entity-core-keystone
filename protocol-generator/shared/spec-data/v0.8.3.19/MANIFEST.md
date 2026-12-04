# spec-data v0.8.3.19 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.19**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.19`; `ENTITY-CBOR-ENCODING.md` (`1.9`) and `ENTITY-NATIVE-TYPE-SYSTEM.md` (`4.5`) are **byte-identical to `v0.8.3.18`**. All three were read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show ad5690b:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance. All three matched.

**Supersedes for new work:** `v0.8.3.18/` and every earlier snapshot. All are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` |
| Source ref | **`dev` @ `ad5690b`** (fetched; local == `origin/dev`). Not on `master`; **no tag** |
| Source subject | `fold: check_grant_covers denies on a null capability, as check_path_permission already did` |
| Revisions since `v0.8.3.18` | `0.8.3.19`, one fold commit |
| Read at | 2026-10-01 |

**A `dev` SHA is a convenience; the digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.18` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `f6831281d4a66bf26b8acbaa6ae764f6eacbfea3d2a08e6c6bc487cda9777df4` | moved (`6b1f41b6…`), 8 added / 1 removed |
| `ENTITY-CBOR-ENCODING.md` | `592fceba7022c9d7f031fc8fa7ad991702662faf63fc6351d05aabb1f6ad2538` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `3f6b0d286c85002f903c36dd817e0e541d821a1a6127b66ed6c801024f85cc3f` | unchanged |

## What `.19` obliges a generated peer to change (from `0.8.3.18`)

| rev | change | peer code change |
|---|---|---|
| `.19` | §5.2 `check_grant_covers` returns **DENY** on a null or undecodable capability (the guard `.17` gave `check_path_permission`, on its sibling). The other diff lines are the version header and a comment saying why the capability can be absent | **none in M1** — measured by search, not assumed: no M1 peer has a `check_grant_covers` (searched `grant_?covers`/`grantCovers`, case-insensitive, across `go haskell lean ocaml swift`). Its only core caller is an extension's pre-flight probe; §11's checklist says implementations **SHOULD** expose it, and that SHOULD was unmet in all five before `.19` and is unchanged by it |

**Not in this snapshot and not keystone's to vendor:** `EXTENSION-NETWORK` 1.13 (`entity-system-architecture` `dev` @ `718450d`), landed the same day. Its §5.0 obliges *every end* of a full-duplex connection to answer `connect:ping`; no generated peer implements NETWORK. That rule's reach over a core-only peer is a finding routed to arch, not an obligation taken here.
