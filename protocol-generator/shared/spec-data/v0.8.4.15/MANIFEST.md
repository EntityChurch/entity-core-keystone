# spec-data v0.8.4.15 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.4.15**: `0.8.4.13` with core `-L` folded at `0.8.4.14` and core `-O` folded
at `0.8.4.15`. `-O` removes `-I` (`open_connection_only`, folded at `0.8.4.12`) from the core. The fourth component
marks moved text, not a release. Each version below was read from this snapshot, not assumed:

| Document | Version |
|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.4.15` |
| `ENTITY-CORE-CONFORMANCE-SUITE.md` | `1.4` |
| `ENTITY-CBOR-ENCODING.md` | `1.18` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.15` |
| `channels/ENTITY-CHANNEL-ECS.md` | `1.3` |
| `channels/ENTITY-CHANNEL-TLS13.md` | `1.3` |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `1.7` |

**Snapshot type:** a verbatim, byte-for-byte copy. Each file was written with `git show 74ef808:specs/<file>`, and the
written copy was hashed and compared against the source blob at `74ef808` and at the source's `dev` tip before
acceptance. All seven matched at both.

**Six of seven are byte-identical to `v0.8.4.13`'s copies.** Only the core text moved. **Diff by digest, never by
header.**

**Supersedes:** `v0.8.4.13/` as the newest text, and as the five M1 peers' pin once they are measured at it.
`v0.8.4.11/` is retained, because the 41 peers outside M1 catch up to it first.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `74ef808`** (read 2026-12-10; `specs/` unchanged through `e22dcb1`). Not on `master`; **no tag** |
| Source subject | `fold: when a host dials is the host's -- open_connection_only leaves the core` |
| Read at | 2026-12-10 |

**A `dev` SHA is a convenience. The digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.4.13` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `9f2e95fda52c98cf315721bcb34cd38d7870f2c359e18f3dd203e6fe09b55fac` | moved (`edb318f8…`): `0.8.4.13 → 0.8.4.15` |
| `ENTITY-CORE-CONFORMANCE-SUITE.md` | `002d6fe1e14eebc144bc75251fadc4e063fa5d1f85a153f7de4b970dcba544ef` | unchanged |
| `ENTITY-CBOR-ENCODING.md` | `16107fd79dd7c21f47f81e729f38cd18a9add171d2ebe83a9001983f99c05f0b` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `e91e96a0cc8f3f0355f935c86b7ab7424c158abb053f21308e4da8467a476acc` | unchanged |
| `channels/ENTITY-CHANNEL-ECS.md` | `19fb5db2fa7f2343c8dc5c017eacdc2d69f077325c1e9d2f3f59a65d1e07a647` | unchanged |
| `channels/ENTITY-CHANNEL-TLS13.md` | `3b2cf07b5215aa664338ce8249a1b71d6f2197e263244a863e4c6075286c1e7f` | unchanged |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `c60f2588e514ffe2c47286019067d5abd2fa99ad0d4879f7bae41585346d7224` | unchanged |

## What this text obliges a generated peer to change

Against `0.8.4.13`, which the five M1 peers were built to. Each row says who depends on the obligation or who is
protected by it (the `Counterparty` column is checked by `tools/verdict-gate.py` check 4).

| where | obligation | Counterparty |
|---|---|---|
| §1.5 *Where this binds*, §5.2 step 2, §5.2a table (`-L`) | a request whose `author`'s `key_type` the peer does not verify (§7.3) is `400 unsupported_key_type`, judged at the signature step, never `401` | the requester: a distinct code tells it to sign under a key type the peer verifies, where `401` would say its signature is bad |
| §1.5, §5.2 step 3 item 4, §5.5 `verify_capability_chain` (`-L`) | a single-sig `granter` in the chain whose `key_type` the peer does not verify is `400 unsupported_key_type`, named, at that link | the requester presenting the chain: it learns which link the peer cannot verify |
| §1.5, §5.5 (multi-granter) (`-L`) | a signer whose `key_type` the peer does not verify is not counted toward a threshold, and nothing is refused for it | the principal the threshold protects: a signature the peer cannot check never counts toward an authority |
| §1.5 (`keep`'s `signer`, §6.2) (`-L`) | `keep` refuses a `signer` whose `key_type` the peer does not verify, `400 unsupported_key_type` | the caller of `keep`: it learns the peer cannot check what it asked it to keep |
| §5.2 *member types*, §3.2's `params` row, §5.2a table (`-L`) | a `params` whose `content_hash` is under a format the peer does not run is `400 unsupported_content_hash_format` at member types, after every member is well-typed (malformed wins), never as a hash that does not bind | the requester: the code says which format to use, and does not depend on which formats the peer runs when the input is malformed |
| §4.11 pre-admission table and order, §4.7 item 1 (`-L`) | the root's and every `included` value's `content_hash`, and every `included` key, under a format the peer does not run is `400 unsupported_content_hash_format`, pre-admission | the sender: one frame, one code, whatever the peer's format set |
| §6.8, §6.12, §3.3 (`-O`) | **removed:** `open_connection_only` and `503 no_open_connection` leave the core. The five M1 peers remove the mode, the code and `dispatch-outbound`'s field | n/a: a removal. `-I` had none: no peer could observe, depend on or be protected by it (F361; our `-09-c`) |

**Not in this snapshot:** the conformance scaffolding (`GUIDE-CONFORMANCE.md`, pinned in `tools/oracle-pin.env`), the
extension texts, and every proposal still under `docs/proposals/active/`. That includes core `-C` Amendment 7, `-M`
Amendment 2 and `-N` Amendment 1, whose rows go's oracle carries from `b65b3431`; they are not M1's pin.
