# spec-data v0.8.4.11 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.4.11**: `0.8.4.10` with core `-E` (E2–E8, Amendments 1–3), `-A` (R1–R4,
R6, R8, R9) and `-38-D` (D1–D4) folded. The fourth component marks moved text, not a release. Each version below was
read from this snapshot, not assumed:

| Document | Version |
|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.4.11` |
| `ENTITY-CORE-CONFORMANCE-SUITE.md` | `1.3` |
| `ENTITY-CBOR-ENCODING.md` | `1.18` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.15` |
| `channels/ENTITY-CHANNEL-ECS.md` | `1.3` |
| `channels/ENTITY-CHANNEL-TLS13.md` | `1.3` |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `1.7` |

**Snapshot type:** a verbatim, byte-for-byte copy. Each file was written with `git show f024a8b:specs/<file>`, and the
written copy was hashed and compared against the source blob before acceptance. All seven matched.

**One header did not move and the text did, at an earlier revision.** `ENTITY-CBOR-ENCODING` keeps `1.18` and is
byte-identical to `v0.8.4.10`'s copy. **Diff by digest, never by header.**

**Supersedes:** `v0.8.4.10/`, removed in the commit that vendored this one.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `f024a8b`** (read 2026-12-08). Not on `master`; **no tag** |
| Source subject | `fold: the order decides, each type has one definition, the live tree is type-blind, and ecs has a known-answer set` |
| Read at | 2026-12-08 |

**A `dev` SHA is a convenience. The digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.4.10` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `945e897d1e182b20396773c22821da83a133e4f09ea20eb116a1deb8a83f79ea` | moved (`b88ecf05…`) |
| `ENTITY-CORE-CONFORMANCE-SUITE.md` | `65f198957aa743b0c0fae8ac6d131e608b47a73b5bf27bb3fc63793857460ddc` | moved (`978749ad…`): `1.2 → 1.3` |
| `ENTITY-CBOR-ENCODING.md` | `16107fd79dd7c21f47f81e729f38cd18a9add171d2ebe83a9001983f99c05f0b` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `e91e96a0cc8f3f0355f935c86b7ab7424c158abb053f21308e4da8467a476acc` | moved (`4ee287e5…`): `4.14 → 4.15`, its copies of core types become references (E2a) |
| `channels/ENTITY-CHANNEL-ECS.md` | `19fb5db2fa7f2343c8dc5c017eacdc2d69f077325c1e9d2f3f59a65d1e07a647` | moved (`f29db133…`): `1.2 → 1.3`, §7 names the known-answer set (E8) |
| `channels/ENTITY-CHANNEL-TLS13.md` | `3b2cf07b5215aa664338ce8249a1b71d6f2197e263244a863e4c6075286c1e7f` | unchanged |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `c60f2588e514ffe2c47286019067d5abd2fa99ad0d4879f7bae41585346d7224` | unchanged |

**Not copied:** the ECS known-answer set the fold moved into the specification's repository,
`specs/test-vectors/channel-bindings/ecs-session-vectors.json` (sha256
`9039a18e24a9e549966259c2d77cefcb524b0782b0427bb8c3f8a20d028bf3a6`, verified at `f024a8b`). It is a corpus, not
specification text; this repository's own `test-vectors/session/` corpus is the one the five replay.

## What this text obliges a generated peer to change

The five M1 peers were built to `0.8.4.10` plus `-E` E2a/E2b/E3/E7 and `-A` R8 ahead of their fold, and measured at
**1042 · 0F ×5** (oracle `core_executed_check_set_digest` `1e33e6ce…`). Against this text:

| where | obligation | at the five |
|---|---|---|
| §6.7 (R4), §6.2 `request` step 4 (R8), §1.2/§1.5/§7.3 (R2), §5.5 (E6's four tests), §3.3 (E7), §6.10/§9.5 (E3), §9.5/NATIVE (E2a/E2b) | as built ahead of the fold | built; the census at the pinned oracle is the measurement |
| §5.5, `-E` Am. 3 item 1 | the `created_at` test applies at **every link, the root included**, wherever a chain is judged, stored-authority walkers among them | go and lean test every link; haskell, ocaml and swift tested delegated links only; no stored-authority walker of the five applied it |
| §5.2 chain step (R3) | link by link from the leaf, each link's tests in §5.5's order; the first failing test decides. Verdicts are not combined across links | to be checked at each peer |
| §3.10, §9.5 conditional class (`-38-D`) | a peer that registers `system/type` publishes `system/type/validate-request`, `validate-result` and `violation` as §3.10's blocks. `validate` itself is optional (§9.3, Level 2): `501` conforms; a validator that checks nothing and answers `valid: true` does not | none of the five published the three; four answer `501`, swift answered `valid: true` |

**Not in this snapshot:** the conformance scaffolding (`GUIDE-CONFORMANCE.md`, pinned in `tools/oracle-pin.env`), the
extension texts, and every proposal still under `docs/proposals/active/` (core `-I` among them).
