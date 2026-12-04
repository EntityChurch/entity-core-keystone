# spec-data v0.8.3.39 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.39**. Each version below was read from this snapshot, not assumed:

| Document | Version |
|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.3.39` |
| `ENTITY-CBOR-ENCODING.md` | `1.17` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.11` |
| the three channel binding documents under `channels/` | `1.1` each |

**Snapshot type:** a verbatim, byte-for-byte copy. Each file was written with `git show 4f42ae8:specs/<file>`, and the
written copy was hashed and compared against the source blob before acceptance. All six matched.

**Supersedes for new work:** `v0.8.3.38/` and every earlier snapshot. All of them are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `4f42ae8`** (fetched). Not on `master`; **no tag** |
| Source subject | `fold, the content: -37-A's text at 0.8.3.39 (22ca10d carried only the move)` |
| Revisions since `v0.8.3.38` | `.39` (`22ca10d` + `4f42ae8`, -37-A), 2026-11-27. `22ca10d` alone carries the proposal's move and not the text; the two are one fold |
| Read at | 2026-11-27 |

**A `dev` SHA is a convenience. The digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.38` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `910a8f142cc90c927f7592cd57e3f1087d63807425516b9daac783ff1150fb0c` | moved (`66334fc7…`): one fold, +6 / −5 |
| `ENTITY-CBOR-ENCODING.md` | `ce88fc86decf3737c26f5b6431f96fc3b3b73129612a93fe0174809eb77fd530` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `11775e18c9271e1e1f3c37e319b20ce8df21275c7199ea12d09b08430bc958e2` | unchanged |
| `channels/ENTITY-CHANNEL-ECS.md` | `314fea309ac1b928749898078d3cd66e02d0a1b678ee9989daf50a9a1920049b` | unchanged |
| `channels/ENTITY-CHANNEL-TLS13.md` | `9e811df831c8d437340121c38aefe86cf2ec77a1578f1b3d86bfab468197aae3` | unchanged |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `03412723f23b16aaf9781e35a56a009c57dd5708e508105bdd3ec8259ca30693` | unchanged |

`specs/test-vectors/` is unchanged: the same tree (`6db20459…`) at `760c13e` and `4f42ae8`.

## What `.39` obliges a generated peer to change

| rev | fold | obligation |
|---|---|---|
| `.39` | -37-A | **§1.4 PD-2, at a sender presenting a target-minted credential.** <br>• Of §5.5–§5.7's chain checks the sender **keeps** those the credential's bytes fix: signatures, linkage, attenuation, depth, a link's `expires_at` against its parent's, and `max_delegation_ttl` measured as `expires_at − created_at`. <br>• It **MUST NOT refuse** on a check that reads its own clock: `expires_at` or `not_before` against now, a `created_at` later than `now + S`, or the `now + S` bound on `child_ttl`. <br>• Homes: §1.4, the §5.7 pseudocode comment and prose, §6 *Capability validity*, and §9.1's outbound sub-dispatch row (which now names the check-set rows A-a…A-d). |

**This settles `.37` §1.4's two readings** (recorded in `v0.8.3.38/MANIFEST.md`) the way keystone built them: the
second sentence's `[MUST]` wins, and the chain check runs only its byte-fixed half.

**Not in this snapshot:** `-N`, `-O`, `-38-A`, `-38-B`, `-38-C` and `-38-D` (unfolded), and `-H` (held).
