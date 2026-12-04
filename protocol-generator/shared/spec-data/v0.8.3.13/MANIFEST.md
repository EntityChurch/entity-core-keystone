# spec-data v0.8.3.13 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.13**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.13`, `ENTITY-CBOR-ENCODING.md` carries `**Version**: 1.9`, and `ENTITY-NATIVE-TYPE-SYSTEM.md` carries `**Version**: 4.5`. All three were read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show 61e37a3:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance. All three matched.

**Supersedes for new work:** `v0.8.3/` and every earlier snapshot. All are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` |
| Source ref | **`dev` @ `61e37a3`** (fetched; local == `origin/dev`). Not on `master`; **no tag** (`git ls-remote --tags` still returns `v0.8.0` alone) |
| Source subject | `fold: the handler-grant refusal follows the caller check, and the 403 row says what it is` |
| Revisions since `v0.8.3` | 13 commits touch `specs/` (`55a9c4c..61e37a3`) — `0.8.3.1` … `0.8.3.13` |
| Read at | 2026-10-01 |

**A `dev` SHA is a convenience.** The source repo authors its published history fresh at a release cut, so `61e37a3` will not survive onto `master` under that name. **The digests below are what identifies this text.**

## Files

| File | SHA-256 | vs `v0.8.3` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `6909eeecd11dc8ebecd456e1ce4c576e46c1cf5ec296d2abb63c6d9a554e535d` | moved (`681ee52f…`), 218 diff lines |
| `ENTITY-CBOR-ENCODING.md` | `592fceba7022c9d7f031fc8fa7ad991702662faf63fc6351d05aabb1f6ad2538` | moved (`36e83350…`), 1.8 → 1.9, 4 diff lines |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `3f6b0d286c85002f903c36dd817e0e541d821a1a6127b66ed6c801024f85cc3f` | moved (`6272423b…`), 4.3 → 4.5, 6 diff lines |

**Diff a snapshot by digest, never by its `Version:` header.** That is the standing rule, and here all three headers moved anyway.

## What this text obliges a generated peer to change (from `0.8.3`)

This is the source repo's own change list, classified by whether a generated peer has to change code. **It says nothing about which peers implement it; today none do.**

| rev | change | peer code change |
|---|---|---|
| `.1` | `check_caller_path` (§6.3): row 1 is two authorities, the caller's capability **and** the ceiling; `filter_listing` takes both; a caller exclude binds a pattern's expansion (§5.2). `peer_id_of` (§7.4) derives; it never reads a field | **yes** (`peer_id_of`: only where a peer reads the field) |
| `.2` | the ceiling is `serve_bound`: `max_scope` when declared, the handler's own grant when not | **yes** |
| `.3`, `.4`, `.7` | naming and wording | no |
| `.5` + `.10` | total connect refusal order; `hash_formats` before key types; `authenticate` with no live nonce → `401 invalid_nonce` before step 0; unimplemented connect op → `501` | **yes** — ⚠ **held**, see below |
| `.6` + `.13` | `403 permission_denied` for the handler's own grant missing or invalid, validated **after** `check_permission`; a handler with no runnable body → `501`, never `404` | **yes** |
| `.8` + `.12` | a Reserved code is never emitted, and is refused **as a code in an address**; a reserved identifier in an offer list simply does not intersect | **yes** (small) |
| `.9` + `.11` | a future security-bearing negotiated field waits on transcript binding | no (signing bytes unchanged) |

⚠ **Vendoring is not acceptance.** On the day this was vendored we reported `0.8.3.10`'s connect order as **not total**, and `0.8.3.11`, `.12` and `.13` as each carrying a gap. That review is internal routing to the spec's authors, dated 2026-10-01. **The connect-order work is held until the authors answer.** A corrected text will be a later revision and gets its own directory; this one is never edited.
