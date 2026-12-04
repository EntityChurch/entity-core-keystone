# spec-data v0.8.3.38 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.38**. Each version below was read from this snapshot, not assumed:

| Document | Version |
|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.3.38` |
| `ENTITY-CBOR-ENCODING.md` | `1.17` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.11` |
| the three channel binding documents under `channels/` | `1.1` each |

**Snapshot type:** a verbatim, byte-for-byte copy. Each file was written with `git show 760c13e:specs/<file>`, and the
written copy was hashed and compared against the source blob before acceptance. All six matched. `specs/` is
identical at `4c87f26` (the `.38` fold) and `760c13e`.

**Supersedes for new work:** `v0.8.3.33/` and every earlier snapshot. All of them are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `760c13e`** (fetched). Not on `master`; **no tag** |
| Source subject | `Proposal post-0.8.3.38 -A, DRAFT 1: a result delivery is the answer to a request, not an origination` (no `specs/` change; the last `specs/` commit is `4c87f26`) |
| Revisions since `v0.8.3.33` | `.34` (`6dba959`, -K), `.35` (`d8b1e2d`, -L), `.36` (`f42738e`, -M), `.37` (`43d8d05`, -I), `.38` (`4c87f26`, -P), all on 2026-11-25 |
| Read at | 2026-11-26 |

**A `dev` SHA is a convenience. The digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.33` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `66334fc7106c8e8ad3fed2393a04fcba6a325cb007376dd0d02625dd41de3805` | moved (`287f95fa…`): five folds |
| `ENTITY-CBOR-ENCODING.md` | `ce88fc86decf3737c26f5b6431f96fc3b3b73129612a93fe0174809eb77fd530` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `11775e18c9271e1e1f3c37e319b20ce8df21275c7199ea12d09b08430bc958e2` | unchanged |
| `channels/ENTITY-CHANNEL-ECS.md` | `314fea309ac1b928749898078d3cd66e02d0a1b678ee9989daf50a9a1920049b` | unchanged |
| `channels/ENTITY-CHANNEL-TLS13.md` | `9e811df831c8d437340121c38aefe86cf2ec77a1578f1b3d86bfab468197aae3` | unchanged |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `03412723f23b16aaf9781e35a56a009c57dd5708e508105bdd3ec8259ca30693` | unchanged |

`specs/test-vectors/` is unchanged across the five revisions: `channel-bindings`, `crypto-agility` and
`ecf-conformance` have the same tree hashes at `328bd81` and `760c13e`.

## What `.34`–`.38` oblige a generated peer to change

| rev | fold | obligation |
|---|---|---|
| `.34` | -K | **§5.1 issuance records `[MUST]`.** <br>• Every presentable root the local key signs is recorded at `system/capability/issued/{hex(h)}` before it leaves. This covers `authenticate`, `renew`, `capability:request`, the seed entries, handler grants and co-signed multi-sig roots. <br>• A failed record write fails the mint (`500`/`507`). Children are not recorded. <br>• **Verify step 4b**, after revocation: a root this peer signed whose record it does not hold is `403 capability_denied`. <br>• **Marker before unbind.** A marker that does not land is `500 storage_error`, and so is a failed marker read. <br>• **Across a restart:** either every marker survives, or no record and no `minted_under` entry does. <br>• **`nonce`** (16 CSPRNG bytes) on every runtime-minted `system/capability/token`. <br>• A Phase 1 halt is answered `207`. |
| `.35` | -L | **§6.8: a hash the request names is authority to nothing.** <br>• The entity is admitted only if it was supplied in this operation, or is readable at a path the operation names. <br>• An inadmissible hash answers exactly as "not held", and causes no off-peer work. |
| `.36` | -M | `patterns_overlap` uses `after_peer` for `/*/` operands. It may answer "overlaps" too often, never "disjoint" too often. |
| `.37` | -I | **§1.4 PD-2.** The sender verifies three things: the chain, a single-sig root whose `granter` is the target, and a leaf `grantee` that is the local peer. It MUST NOT refuse on scope, expiry or revocation. The §6.2 *Capability validity* exception. |
| `.38` | -P | §4.2: a fresh `authenticate`/`renew` mint revokes, by marker, the token it replaces. At most one live handshake token per remote. The reuse rule is how a granter avoids churn. |

## ⚠ A reading this text does not settle

**`.37` §1.4 reads two ways.**
- It says *"The capability **chain verifies** (§5.5)"*, and §5.5's `verify_capability_chain` itself returns
  `403 capability_expired` on the verifier's clock.
- The next sentence says the sender *"MUST NOT refuse … its expiry"*.
- `PROPOSAL-POST-0.8.3.37-A-AT-THE-SENDER-A-CHAIN-CHECK-THAT-READS-THE-CLOCK-IS-THE-TARGET-S` (DRAFT 1, not folded)
  is the fix.

**Keystone builds the -37-A reading**: the sender runs the byte-fixed steps of §5.5 (linkage, signatures,
attenuation) and not the clock-reading ones. The second sentence is the `[MUST]`. The question is routed in ours
`ROUTING-2026-11-26-a-…` A-K-26a-1.

**Not in this snapshot:** `-N`, `-O`, `-37-A` and `-38-A` (unfolded), and `-H` (held).
