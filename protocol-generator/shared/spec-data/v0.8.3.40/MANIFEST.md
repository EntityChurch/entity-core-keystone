# spec-data v0.8.3.40 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.40**. Each version below was read from this snapshot, not assumed:

| Document | Version |
|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.3.40` |
| `ENTITY-CBOR-ENCODING.md` | `1.17` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.12` |
| `channels/ENTITY-CHANNEL-ECS.md`, `channels/ENTITY-CHANNEL-TLS13.md` | `1.1` each |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `1.2` |

**Snapshot type:** a verbatim, byte-for-byte copy. Each file was written with `git show aa52741:specs/<file>`, and the
written copy was hashed and compared against the source blob before acceptance. All six matched.

**Supersedes for new work:** `v0.8.3.39/` and every earlier snapshot. All of them are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `aa52741`** (fetched). Not on `master`; **no tag**. `dev` was at `c414a0f` when read; `c414a0f` touches no file under `specs/` |
| Source subject | `fold: once leaves the core; at-most-once is EXTENSION-ONCE's (0.8.3.40)` |
| Revisions since `v0.8.3.39` | `.40` (`aa52741`, the fold of `PROPOSAL-ONCE-LEAVES-THE-CORE-AND-AT-MOST-ONCE-IS-AN-EXTENSION-IF-A-USE-IS-NAMED`), 2026-11-28 |
| Read at | 2026-11-28 |

**A `dev` SHA is a convenience. The digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.39` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `cd6605ca3205bc2be3e9a7dc99206845334368e0f7a08453577dba5a6d52f3e8` | moved (`910a8f14…`): one fold, a removal, 40 hunks |
| `ENTITY-CBOR-ENCODING.md` | `ce88fc86decf3737c26f5b6431f96fc3b3b73129612a93fe0174809eb77fd530` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `378d91deb8ffd9b417eb246a252a881732273d6c1c9453133097e25419c97ea9` | moved (`11775e18…`): `4.11 → 4.12`, three type members removed |
| `channels/ENTITY-CHANNEL-ECS.md` | `314fea309ac1b928749898078d3cd66e02d0a1b678ee9989daf50a9a1920049b` | unchanged |
| `channels/ENTITY-CHANNEL-TLS13.md` | `9e811df831c8d437340121c38aefe86cf2ec77a1578f1b3d86bfab468197aae3` | unchanged |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `bcf3f032cf08c733cfe83d311e4c1ba3ed9e0bee8694b5b9c0ef8d80cd67eeca` | moved (`03412723…`): `1.1 → 1.2`, the replay row's `once` clause removed |

`specs/test-vectors/` is unchanged: the same tree (`6db20459…`) at `4f42ae8` and `aa52741`.

## What `.40` obliges a generated peer to change

| rev | fold | obligation |
|---|---|---|
| `.40` | once leaves the core | **Delete `once`.** <br>• §4.2b is removed and its number is never reused; P-11 (§1.12) is retired. <br>• EXECUTE loses the `once` member; `hello` and `authenticate` lose `once_max_ms` (`ENTITY-NATIVE-TYPE-SYSTEM` §9.2, §9.3, the EXECUTE definition and Appendix A). **The three type hashes move**, so every peer's type-registry entry for `execute`, `hello` and `authenticate` moves with them. <br>• `501 once_unsupported` and `503 once_record_full` are withdrawn; `409 duplicate_request_id` leaves the core's code table (it stays as `EXTENSION-INBOX`'s). <br>• §5.2's request order loses the `once` step, and the structure step no longer refuses on `once`. <br>• **§4.7 step 4 no longer refuses `once: true` on a connect EXECUTE.** It is an unknown member and is ignored (§2.10). A peer that still refuses it `400 invalid_request` implements the old text. <br>• `once: true` on any EXECUTE is an unknown member: the request is served as if it were absent. |

**Nothing is added.** At-most-once is restated as `EXTENSION-ONCE` 0.1 (Draft, architecture), a handler at
`system/once`. It is required by nothing, and no seat builds it.

**Not in this snapshot:** `-N`, `-O`, `-38-A`, `-38-B`, `-38-C`, `-38-D`, `-39-A`, `-39-B` and `-39-C` (unfolded), and `-H` (held).
