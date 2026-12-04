# spec-data v0.8.3.26 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.26**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.26`, `ENTITY-CBOR-ENCODING.md` carries `1.13` and `ENTITY-NATIVE-TYPE-SYSTEM.md` carries `4.7`. **All three files moved from `v0.8.3.24`.** All three versions were read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show b3f2f30:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance. All three matched.

**Supersedes for new work:** `v0.8.3.24/` and every earlier snapshot. All are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` |
| Source ref | **`dev` @ `b3f2f30`** (fetched). The fold is `e1afffe`; `b3f2f30` is one later commit that touches only proposal B, not `specs/`. Not on `master`; **no tag** |
| Source subject | `fold: a connection is one mutually authenticated, encrypted session, and every status is declared` |
| Revisions since `v0.8.3.24` | `0.8.3.25` (`edab26a`, never vendored here) and `0.8.3.26` — the fold of the post-`0.8.3.25` proposal A at its revision 15 |
| Read at | 2026-10-13 |

**A `dev` SHA is a convenience; the digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.24` | vs `0.8.3.25` (not vendored) |
|---|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `52e08998ff1f1fdf14e8896b4b0244bd0a5670d71942207ccc34200ae2dae462` | moved (`065d11e2…`) | moved (`53cdf2c7…`), 442 added / 416 removed |
| `ENTITY-CBOR-ENCODING.md` | `fe3dd0bbf5f46ae4d63258957aa1cfc86a48bb717b81c7e533cbfcc06c7107fc` | moved (`b9ec0ce4…`) | moved (`b1951c4c…`), 4 / 5 |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `5981f36dcb618c06c5c8018203b3be03a655d16f9d0f81b343b557860f936f7f` | moved (`ec4f036c…`) | moved (`ec4f036c…`, identical to `.24`), 44 / 35: the connect types and `session-proof`; the §9.5 floor is 54 types |

## What `.26` obliges a generated peer to change

**Tier M1** was built to proposal A through revision 14 (the authority items) and owes revision 15's rulings plus
the session itself (§4.0–§4.7, `connect:renew`, connection state keyed by session). The worklist, and which items are
done, is kept in `docs/status/` and in the arch tracker, not here: this file states what the text is.

**The other 41 peers:** every recipe from their pin forward, in order.
