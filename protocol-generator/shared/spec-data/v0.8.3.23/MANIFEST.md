# spec-data v0.8.3.23 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.23**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.23`, `ENTITY-CBOR-ENCODING.md` carries `1.10` and `ENTITY-NATIVE-TYPE-SYSTEM.md` carries `4.6`. **All three moved from `v0.8.3.20`.** All three were read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show d815a31:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance. All three matched.

**Supersedes for new work:** `v0.8.3.20/` and every earlier snapshot. All are kept in place. **`.21` and `.22` are not vendored separately:** revisions are cumulative, and the target is `.23` (no build order across `.21`–`.23`).

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` |
| Source ref | **`dev` @ `d815a31`** (fetched; local == `origin/dev`). Not on `master`; **no tag** |
| Source subject | `fold: a tag is not ECF at any position, and the admission side was already a MUST` |
| Revisions since `v0.8.3.20` | `0.8.3.21`, `0.8.3.22`, `0.8.3.23` — three fold commits plus three proposal commits |
| Read at | 2026-10-02 |

**A `dev` SHA is a convenience; the digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.20` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `5dc3280ba742499a925ba37678c4c5ed981a83631bfa43b8f83b9fc79b1b9d17` | moved (`e6be9a2f…`), 75 added / 127 removed |
| `ENTITY-CBOR-ENCODING.md` | `e51d2dc699c0dccbcf302e4e83da31c651be2f87f6e6056c011194d5988cf8bf` | moved (`592fceba…`), 3 / 3: §6.3 and §9.2 item 2 (a tag at any position) |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `ec4f036c3f62bda36e8dc4b73c2e66c357cb926513507b9c61df492257ee5d29` | moved (`3f6b0d28…`), 2 / 2: an absolute path's first segment is a peer-id in its one admitted form |

## What `.21`–`.23` oblige a generated peer to change (from `0.8.3.20`)

Recipe: `protocol-generator/shared/lifecycle/SWEEP-RECIPE-0.8.3.20-to-0.8.3.23.md`.

| rev | change | peer code change |
|---|---|---|
| `.21` | §1.5: one `hash_type` per `key_type`; any other form is not a peer-id. `canonical_peer_id`, `recorded_public_key`, lazy canonicalization and canonicalize-on-acceptance are deleted. §5.2 adds `is_canonical_peer_id` and `peers_scope_readable`; §7.4 defines `decode_peer_id`; §5.4 `validate_absolute_path` refuses a non-canonical first segment | **every M1 peer** — R-T (`.20`) is removed and replaced. Recipe **R-u** |
| `.22` | §4.7 step 4 owes every declared non-optional connect field at every level; `hello.timestamp` absent or not a uint → `400 invalid_request`, its value never refused. Half-open `ping` is `409` only where `ping` is implemented | **every M1 peer** (timestamp). `ping`: none implements it, so `501` (no change). Recipe **R-v** |
| `.23` | §4.7, §4.11, ECF §6.3/§9.2: a CBOR tag anywhere in a frame is `400 non_canonical_ecf` | **every M1 peer**, together with the `0.8.2.27` non-canonical class the M1 peers map to `invalid_request` today. Recipe **R-x** |

**Not in this snapshot and not keystone's to vendor:** `EXTENSION-NETWORK` 1.14/1.15 (`entity-system-architecture`). No generated peer implements NETWORK, and a core-only peer owes nothing.
