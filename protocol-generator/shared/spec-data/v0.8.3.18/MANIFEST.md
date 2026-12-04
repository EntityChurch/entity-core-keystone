# spec-data v0.8.3.18 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.18**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.18`; `ENTITY-CBOR-ENCODING.md` (`1.9`) and `ENTITY-NATIVE-TYPE-SYSTEM.md` (`4.5`) are **byte-identical to `v0.8.3.13`**. All three were read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show ab9c854:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance. All three matched.

**Supersedes for new work:** `v0.8.3.13/` and every earlier snapshot. All are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` |
| Source ref | **`dev` @ `ab9c854`** (fetched; local == `origin/dev`). Not on `master`; **no tag** |
| Source subject | `fold: an envelope's own signature is not ingested` |
| Revisions since `v0.8.3.13` | `0.8.3.14` … `0.8.3.18`, five fold commits |
| Read at | 2026-10-01 |

**A `dev` SHA is a convenience; the digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.13` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `6b1f41b6e019e3e795c1be62c8c5f5cd011bc879e552defc25fbe971695f257f` | moved (`6909eeec…`), 61 diff lines |
| `ENTITY-CBOR-ENCODING.md` | `592fceba7022c9d7f031fc8fa7ad991702662faf63fc6351d05aabb1f6ad2538` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `3f6b0d286c85002f903c36dd817e0e541d821a1a6127b66ed6c801024f85cc3f` | unchanged |

## What `.14`–`.18` oblige a generated peer to change (from `0.8.3.13`)

**These five revisions are the fold of keystone's own review of `0.8.3.10`–`.13`.** Each answers a defect that review reported.

| rev | change | peer code change |
|---|---|---|
| `.14` | §4.7 is **total**. `authenticate` runs pre-admission · operation · state · structure, then §4.6 steps 0–3 in order. Connect is pre-authorized in **every** state. Every admitted `authenticate` consumes the live nonce, accepted or refused. An absent `nonce` field → `400 invalid_request`. A second `hello` → `409 connection_already_established` (established) / `409 connection_sequence_error` (half-open). Both `hello` legs are authored at `0x00` | **yes** — the connect reorder that `.10` asked for is **no longer held** |
| `.15` | a future security-bearing negotiated field needs **both** peers' signatures; the transcript is the two `hello` entities' content hashes | no |
| `.16` | *address* defined (dispatched on or dereferenced). A `peer_id` with an unallocated or unimplemented `hash_type` → `400 unsupported_key_type` | **yes** (small) |
| `.17` | `check_path_permission` on a null or undecodable authority → **DENY**. Level-2 property: for a path the caller has no authority over, no answer carries a fact about the path. §6.6 item 2 corrected. **The §6.8 peer-root row ("no check") is unchanged** | audit + test pin |
| `.18` | §6.5 ingestion **skips the envelope's own signature** (target = the root entity), in the content store and the tree | **yes** |
