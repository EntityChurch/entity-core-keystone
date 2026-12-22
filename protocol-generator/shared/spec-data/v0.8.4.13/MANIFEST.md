# spec-data v0.8.4.13 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.4.13**: `0.8.4.11` with core `-I` folded at `0.8.4.12`, and core `-J`,
`-K`, `-C` Amendment 4 and `-38-B` Amendment 1 folded at `0.8.4.13`. The fourth component marks moved text, not a
release. Each version below was read from this snapshot, not assumed:

| Document | Version |
|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.4.13` |
| `ENTITY-CORE-CONFORMANCE-SUITE.md` | `1.4` |
| `ENTITY-CBOR-ENCODING.md` | `1.18` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.15` |
| `channels/ENTITY-CHANNEL-ECS.md` | `1.3` |
| `channels/ENTITY-CHANNEL-TLS13.md` | `1.3` |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `1.7` |

**Snapshot type:** a verbatim, byte-for-byte copy. Each file was written with `git show e70e1b2:specs/<file>`, and the
written copy was hashed and compared against the source blob before acceptance. All seven matched.

**Five of seven are byte-identical to `v0.8.4.11`'s copies.** Only the core text and the conformance suite moved.
**Diff by digest, never by header.**

**Supersedes:** `v0.8.4.11/` as the newest text. `v0.8.4.11/` is retained, because the 41 peers outside M1 catch up
to it first (its reader is named in `tools/spec-pin-gate.py`).

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `e70e1b2`** (read 2026-12-09; `specs/` unchanged through `784cd7f`). Not on `master`; **no tag** |
| Source subject | `fold: an entity-native handler runs the expression register recorded, a caveat binds delegation from its carrier, and the chain step runs its passes in one order` |
| Read at | 2026-12-09 |

**A `dev` SHA is a convenience. The digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.4.11` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `edb318f8232941539b678e6c46014c4fbb0a16750b40d3b6c1b2b82e4eb17fcc` | moved (`945e897d…`): `0.8.4.11 → 0.8.4.13` |
| `ENTITY-CORE-CONFORMANCE-SUITE.md` | `002d6fe1e14eebc144bc75251fadc4e063fa5d1f85a153f7de4b970dcba544ef` | moved (`65f19895…`): `1.3 → 1.4`, §2's not-applicable scoring |
| `ENTITY-CBOR-ENCODING.md` | `16107fd79dd7c21f47f81e729f38cd18a9add171d2ebe83a9001983f99c05f0b` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `e91e96a0cc8f3f0355f935c86b7ab7424c158abb053f21308e4da8467a476acc` | unchanged |
| `channels/ENTITY-CHANNEL-ECS.md` | `19fb5db2fa7f2343c8dc5c017eacdc2d69f077325c1e9d2f3f59a65d1e07a647` | unchanged |
| `channels/ENTITY-CHANNEL-TLS13.md` | `3b2cf07b5215aa664338ce8249a1b71d6f2197e263244a863e4c6075286c1e7f` | unchanged |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `c60f2588e514ffe2c47286019067d5abd2fa99ad0d4879f7bae41585346d7224` | unchanged |

## What this text obliges a generated peer to change

Against `0.8.4.11`, which the five M1 peers were built to:

| where | obligation |
|---|---|
| §6.8 *Context propagation*, §6.12, §3.3 (`-I`, `0.8.4.12`) | the context may carry `open_connection_only`: an outbound dispatch under it begins no session and dials nothing, rides a session established in either direction, or fails `503 no_open_connection`; a failed send answers as any send; inherited by every sub-request; never on the wire |
| §3.7, §6.1 step 2, §6.2 `process_registration`, §6.8 item 1 (`-J`) | `system/handler` gains `expression`; `register` records the bound expression's hash; an entity-native dispatch runs only that expression, else `403 permission_denied` without evaluating. The rendered `system/handler` block moves (`ff85b74c…` → `580b25a3…`); no other floor type moves |
| §5.2 *The order*, §5.5 (`-K` K2) | after the leaf's grantee tests, collection and `minted_under`: structural pass over every link, then the format pass, then the root's trust, then link by link from the leaf |
| §5.7 (`-K` K1) | an unknown or malformed delegation caveat denies every link delegated from its carrier, not the carrier |
| §6.9a.0 | a tree-as-trust-root seed entry has no issuance record; each token minted from it is recorded at its mint |
| SUITE §2 (`-38-B` Am. 1) | scoring only: a conditional handler's row at a peer that does not register it is not-applicable, established by `404 handler_not_found` |

**Not in this snapshot:** the conformance scaffolding (`GUIDE-CONFORMANCE.md`, pinned in `tools/oracle-pin.env`), the
extension texts, and every proposal still under `docs/proposals/active/` (core `-L`, `-M`, and `-C` Amendment 5 among
them).
