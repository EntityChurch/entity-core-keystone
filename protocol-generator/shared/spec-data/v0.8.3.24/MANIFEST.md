# spec-data v0.8.3.24 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.24**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.24`, `ENTITY-CBOR-ENCODING.md` carries `1.11` and `ENTITY-NATIVE-TYPE-SYSTEM.md` carries `4.6`. **Two files moved from `v0.8.3.23`; the type system is byte-identical.** All three versions were read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show 2df3768:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance. All three matched.

**Supersedes for new work:** `v0.8.3.23/` and every earlier snapshot. All are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` |
| Source ref | **`dev` @ `2df3768`** (fetched; `origin/dev` was `f9cec8a`, one later commit that touches only the proposal document, not `specs/`). Not on `master`; **no tag** |
| Source subject | `fold: a grant the verifier cannot read grants nothing, and the path guard reads the declared form` |
| Revisions since `v0.8.3.23` | `0.8.3.24` alone — the fold of the post-`0.8.3.23` proposal at its revision 2, plus that proposal's two drafting commits |
| Read at | 2026-10-05 |

**A `dev` SHA is a convenience; the digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.23` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `065d11e2b71d9d0988fcff9bc754b9ec1a193e6f9f88dc0a7ceb174d7edc19ca` | moved (`5dc3280b…`), 138 added / 43 removed |
| `ENTITY-CBOR-ENCODING.md` | `b9ec0ce49a3b193565a5f014da61abf8a0924348e27f53094da877e9d14a195f` | moved (`e51d2dc6…`), 10 / 5: `undefined` is not ECF (§3.5); §9.2 items 4–6 and the well-formedness line; the limits are MUSTs at the boundary |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `ec4f036c3f62bda36e8dc4b73c2e66c357cb926513507b9c61df492257ee5d29` | identical |

## What `.24` obliges a generated peer to change

**From the proposal's revision 1** (what tier M1 built, recipe `SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.md`):
recipe `protocol-generator/shared/lifecycle/SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24.md`, items V-1…V-5.

| change | section | M1 peer code change |
|---|---|---|
| a peer-id carries the digest length its form fixes (`in_declared_form`) | §1.5, §5.2, §5.4 | **every M1 peer** — V-1 |
| `grant_readable` is one precondition at every grant loop, including a non-map `constraints`/`allowances` | §3.6, §5.2, §5.6, §6.3 | **every M1 peer** (V-2); go, lean, ocaml also at listings and `grant_subset` (V-3); lean's PD-2 relaxation (V-4) |
| a hex `peer_pattern` is the active `content_hash_format`'s length | §6.2 | haskell (V-5) |
| a missing required dimension, `null` on an optional field, `grants` absent or not an array, the mint order, per-pair attenuation, `has_declared_form`, the pre-establishment order, the depth bound, the well-formedness line, the initiator `hello` check | §3.6, §4.7, §4.10(d), §5.2, §5.6, §6.5; ECF §9.2 | none — built at revision 1 or in its reconciliation (Q-R) |

**From `0.8.3.23`** (the other 41 peers): both recipes, in order.

**Not in this snapshot and not keystone's to vendor:** `EXTENSION-NETWORK` 1.16 (`entity-system-architecture`). No generated peer implements NETWORK, and a core-only peer owes nothing.
