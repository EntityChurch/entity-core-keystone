# spec-data v0.8.3.42 — Snapshot Manifest

> **Re-labelled 2026-12-03: this directory was `v0.8.4/`. It is the `0.8.3.42` text** (only the version line differs,
> which reads `0.8.4`). The release was re-folded under the same number at `02475ab` (`-42-A` DRAFT 9), so the name
> `v0.8.4/` now holds that text. Not one byte below this note has changed, and the digests still identify it.

**Spec version:** Entity Core Protocol **0.8.4**. Each version below was read from this snapshot, not assumed:

| Document | Version |
|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.4` |
| `ENTITY-CBOR-ENCODING.md` | `1.18` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.14` |
| `channels/ENTITY-CHANNEL-ECS.md` | `1.1` |
| `channels/ENTITY-CHANNEL-TLS13.md` | `1.2` |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `1.4` |

**Snapshot type:** a verbatim, byte-for-byte copy. Each file was written with `git show edc7a9c:specs/<file>`, and the
written copy was hashed and compared against the source blob before acceptance. All six matched.

**This is the `0.8.3.42` text under the release number.** `0.8.3.42` folded the three release drafts (`-41-A` DRAFT 6,
`-41-B` DRAFT 11 except G6, `-41-C` DRAFT 7). The cut then changed one line, `ENTITY-CORE-PROTOCOL.md`'s
`**Version**: 0.8.3.42` → `**Version**: 0.8.4`. Nothing else under `specs/` moved except the channel-binding corpus
README's wording about `ecs` vectors. `0.8.3.42` is not vendored separately: no peer is pinned to it, and this
snapshot is its text.

**Supersedes for new work:** `v0.8.3.41/` and every earlier snapshot. All of them are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `edc7a9c`** (fetched 2026-12-02). Not on `master`; **no tag** (the source repo's only tag is `v0.8.0`) |
| Source subject | `release: cut 0.8.4 — the fourth component stripped from the spec header` |
| Revisions since `v0.8.3.41` | `.42` (`5669c31` -41-A, `fdff393` -41-B, `bfb4a61` -41-C, records `9889907`), 2026-12-01; the `0.8.4` cut (`edc7a9c`), 2026-12-02 |
| Read at | 2026-12-02 |

**A `dev` SHA is a convenience. The digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.41` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `583c6994a98b9db05768c0196014c427e8349e00c178589f80a77884bc54b916` | moved (`054e1244…`): the three drafts' folds and the version line |
| `ENTITY-CBOR-ENCODING.md` | `f9f9d1b15bc61752d7f1f39f8e5ea6379439dc1a42a9dba07b05edc9996da55e` | moved (`ce88fc86…`): `1.17 → 1.18` (-41-A, -41-B) |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `8b006781b5662f29dc6b1df45f1a271cbbbdcde618d7a6c6f93b4cfb587dc2b1` | moved (`36e95bd3…`): `4.13 → 4.14` (-41-A) |
| `channels/ENTITY-CHANNEL-ECS.md` | `314fea309ac1b928749898078d3cd66e02d0a1b678ee9989daf50a9a1920049b` | unchanged |
| `channels/ENTITY-CHANNEL-TLS13.md` | `cb48ee909a9a171ae413245a44cc44ee41d9bea39d5c3f2f3861b29d70245e9c` | moved (`9e811df8…`): `1.1 → 1.2` (-41-C) |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `feff1113aeaa6d3f269e10920a5ab0f65f1b69959d3ccec21afa20191cf5597d` | moved (`4051eece…`): `1.3 → 1.4` (-41-B R9, G5) |

`specs/test-vectors/` moved only in two prose files (`channel-bindings/README.md`, `ecf-conformance/CHANGELOG.md`);
no vector moved.

## What `0.8.4` obliges a generated peer to change

The five M1 peers were built to the three drafts before they folded (`-41-A` DRAFT 6, `-41-B` DRAFT 9 with DRAFT 10's
G14, `-41-C` DRAFT 7). Against that build, the folded text moves one obligation:

| rev | fold | obligation |
|---|---|---|
| `.42` | `-41-B` G14, DRAFT 11 (§4.10(i)) | **Resolving the counterpart's address is inside the dialer's one bound**, a host name included. Read per peer: `go` (`net.DialTimeout`), `lean` (the dial runs in its own task and the caller returns at the bound) and `swift` (dials IP literals only) already met it; **`haskell` and `ocaml`'s host tool resolved before the clock started, and both were changed** (2026-12-02), each with a test that stubs a resolver that does not answer and is red on the old order. |
| `.42` | DRAFT 10 (§4.10(i)) | A dispatch waiting on another's establishment answers as its own dial would. None of the five coalesces dials: met trivially. |
| `.42` | the fold's pseudocode (`verify_request` G10/G11 leaf tests and walker refusals, G12's order) | None. Each aligns pseudocode with prose the drafts already carried, and each has a passing check at all five (`chain_leaf_grantee_not_well_formed_401_unresolvable_grantee`, `chain_collection_order_depth_unreachable_absent_grantee`, the two `validity_*` G12 rows). |
| `0.8.4` | the cut | None. One header line. |

**Nothing is added to the wire past what the drafts already added.** No type hash moves against the draft build.

**Not in this snapshot:** `-41-B` G6 (not folded; its §6 Q1), the extension half of `-41-A` (Z5, Z7, folded in
`EXTENSION-SUBSCRIPTION` / `EXTENSION-TREE`), `GUIDE-CAPABILITIES` §8.5's install/subscribe chain obligation (extension
tier; no generated peer hosts either), and every proposal still under `docs/proposals/active/`.
