# spec-data v0.8.3.20 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.20**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.20`; `ENTITY-CBOR-ENCODING.md` (`1.9`) and `ENTITY-NATIVE-TYPE-SYSTEM.md` (`4.5`) are **byte-identical to `v0.8.3.19`**. All three were read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show 68e206c:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance. All three matched.

**Supersedes for new work:** `v0.8.3.19/` and every earlier snapshot. All are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` |
| Source ref | **`dev` @ `68e206c`** (fetched; local == `origin/dev`). Not on `master`; **no tag** |
| Source subject | `fold: the peers match canonicalizes the target, not only the grant` |
| Revisions since `v0.8.3.19` | `0.8.3.20`, one fold commit |
| Read at | 2026-10-01 |

**A `dev` SHA is a convenience; the digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.19` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `e6be9a2f9bacdacb999c57ca08c84b64a0086b63223305b5b826f51a2a428d7f` | moved (`f6831281…`), 52 added / 13 removed |
| `ENTITY-CBOR-ENCODING.md` | `592fceba7022c9d7f031fc8fa7ad991702662faf63fc6351d05aabb1f6ad2538` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `3f6b0d286c85002f903c36dd817e0e541d821a1a6127b66ed6c801024f85cc3f` | unchanged |

## What `.20` obliges a generated peer to change (from `0.8.3.19`)

| rev | change | peer code change |
|---|---|---|
| `.20` | §3.6 rules 2 and 4, §5.2: the `peers` match canonicalizes **both** operands. `canonical_peer_id(p, local_peer_id, scope_values)` is now defined: already canonical → itself; identity form → derived; SHA-256 form → resolved from a **recorded** key, or from a key **embedded in an identity-form value of the scope under evaluation**, else null. `check_permission` and `check_grant_covers` canonicalize the target with the grant's own include + exclude values, and a null target **does not satisfy the grant** (the third fail-closed arm). `resolve_peer_scope` uses the same function | **every M1 peer** — all five were driven admitting `{include:["*"], exclude:[Y]}` to Y's SHA-256 form on outbound sub-dispatch (register `F91`). Recipe row **R-p** |

**Not in this snapshot and not keystone's to vendor:** `EXTENSION-NETWORK` 1.14 (`entity-system-architecture` `dev` @ `9a2573b`), which answers our `F90`: any correlated reply to a ping, `501` included, is an answer. No generated peer implements NETWORK, and a core-only peer owes nothing.
