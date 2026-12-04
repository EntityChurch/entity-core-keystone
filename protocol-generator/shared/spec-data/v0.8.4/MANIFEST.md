# spec-data v0.8.4 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.4**, as released: `-42-A` folded as DRAFT 9 under the same number. Each
version below was read from this snapshot, not assumed:

| Document | Version |
|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.4` |
| `ENTITY-CBOR-ENCODING.md` | `1.18` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.14` |
| `channels/ENTITY-CHANNEL-ECS.md` | `1.2` |
| `channels/ENTITY-CHANNEL-TLS13.md` | `1.3` |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `1.5` |

**Snapshot type:** a verbatim, byte-for-byte copy. Each file was written with `git show 02475ab:specs/<file>`, and the
written copy was hashed and compared against the source blob before acceptance. All six matched.

**The core header did not move and the text did.** This directory held the `0.8.3.42` text, cut as `0.8.4` at
`edc7a9c`, until 2026-12-03; that text is now `v0.8.3.42/`, unchanged. `-42-A` (before establishment, only an
`authenticate` the responder can read is answered) was then folded into `0.8.4` itself (`102c9a3`, then `02475ab`
correcting the header from `0.8.4.1` back to `0.8.4`; the release is untagged). **Diff by digest, never by header.**

**Supersedes for new work:** `v0.8.3.42/` and every earlier snapshot. All of them are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `02475ab`** (fetched 2026-12-03). Not on `master`; **no tag** |
| Source subject | `fold: -42-A is in 0.8.4, not a 0.8.4.1 [operator]` |
| Revisions since `v0.8.3.42` | `-42-A` DRAFT 9 folded (`102c9a3`, `02475ab`), 2026-12-02 |
| Read at | 2026-12-03 |

**A `dev` SHA is a convenience. The digests below identify this text.** `ENTITY-CORE-PROTOCOL.md`'s digest is the one
`entity-core-formalization` signed off on (1202 of 1202, their `ROUTING-2026-12-02-d-entity-system-architecture-0-8-4-AS-RELEASED-IS-SIGNED-OFF-THE-FOLD-HOLDS-ON-EVERY-ENGINE-AND-ITS-DEADLINE-HAS-A-MODEL`).

## Files

| File | SHA-256 | vs `v0.8.3.42` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `79f84bb1b76d3e05dfbba9690b745bda845f9965eab1fa6cb2d9e35157548668` | moved (`583c6994…`): `-42-A` DRAFT 9 (§4.0, §4.2, §4.10, §9.1) |
| `ENTITY-CBOR-ENCODING.md` | `f9f9d1b15bc61752d7f1f39f8e5ea6379439dc1a42a9dba07b05edc9996da55e` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `8b006781b5662f29dc6b1df45f1a271cbbbdcde618d7a6c6f93b4cfb587dc2b1` | unchanged |
| `channels/ENTITY-CHANNEL-ECS.md` | `f29db13305b8e3495d5fb85f123cf52bac7367d37ab850f332e6f7b4a1635516` | moved (`314fea30…`): `1.1 → 1.2`, the *Read whole* row (each transport message) |
| `channels/ENTITY-CHANNEL-TLS13.md` | `3b2cf07b5215aa664338ce8249a1b71d6f2197e263244a863e4c6075286c1e7f` | moved (`cb48ee90…`): `1.2 → 1.3`, the *Read whole* row (each TLS record) |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `d0413876ff7ff440abdf2559834864aca3b0fbec0a37b0d84b50a827d9230bc4` | moved (`feff1113…`): `1.4 → 1.5`, the *Read whole* row (each transport message) |

## What the fold obliges a generated peer to change

The five M1 peers were built to `-42-A` DRAFT 6 read against the `0.8.3.42` text and measured there at
**1028 · 0F ×5** (go `4d8a5999`). DRAFT 7 to 9 move nothing they built:

| draft | obligation | at the five |
|---|---|---|
| 6 | each binding declares the unit it reads whole; (g) counts through its protection; the refusal closes `CLOSE`-first; the drain's closed list of ends; a `CLOSE` before the `authenticate` gets no byte (P7) | built (K-02c-1 to -3) and measured |
| 7, 8 | the two stale homes (§4.0 *Close* (3), §9.1) refer to §4.2; (f) is the time to the first `authenticate`, no longer *verified*; timer start points are the implementation's | wording and a relaxation; each of our choices is allowed |
| 9 | **a refused session MUST end within a finite, declared time, the refusal's and the `CLOSE`'s writes included, counted from no later than the decision** | met: one declared 30 s deadline starts at the decision and covers both writes and the drain |

**Nothing is added to the wire.** No type hash moves. The 41 non-M1 rows are not built to this snapshot.

**Not in this snapshot:** the conformance scaffolding (`GUIDE-CONFORMANCE.md`, pinned in `tools/oracle-pin.env`), the
extension texts, and every proposal still under `docs/proposals/active/`.
