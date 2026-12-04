# spec-data v0.8.3.32 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.32**. `ENTITY-CORE-PROTOCOL.md` carries `**Version**: 0.8.3.32`, `ENTITY-CBOR-ENCODING.md` carries `1.17` and `ENTITY-NATIVE-TYPE-SYSTEM.md` carries `4.11`. The three channel binding documents under `channels/` each carry `1.1` and are byte-identical to `v0.8.3.29`'s. Every version was read out of this snapshot, not assumed.

**Snapshot type:** verbatim copy, byte-for-byte. Each file was written with `git show 6309fc7:specs/<file>`, and the written copy was hashed and compared against the source blob **before** acceptance, and against the same path at the source `dev` tip when read. All six matched.

**Supersedes for new work:** `v0.8.3.29/` and every earlier snapshot. All are kept in place. `0.8.3.30` and `0.8.3.31` were never vendored: this snapshot carries both folds, and no peer is pinned to either.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `6309fc7`** (fetched). Not on `master`; **no tag** |
| Source subject | `fold, the text: 0.8.3.32 — the core edits, the CHANGELOG, and both proposals' fold records and cell disclosures` |
| Revisions since `v0.8.3.29` | `0.8.3.30` (a signature check accepts any candidate that verifies; a scheme is not a segment; NTS 4.10) · `0.8.3.31` (one floor peer reaches every other; a signature means what its math says; an address names a peer or is refused; NTS 4.11, CBOR 1.17) · `0.8.3.32` (the folds of `PROPOSAL-POST-0.8.3.31-A` and `-B`: a mint is judged in the frame its grant was written in; `keep` answers only what the caller could read; a path is absolute iff it begins with a slash) |
| Read at | 2026-11-09 |

**A `dev` SHA is a convenience; the digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.29` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `25f1d67b1aacb78a67f2cbdafd7aa32d4f4448066140b3a3879082eb4986fbb7` | moved (`1804033a…`), 243 added / 112 removed |
| `ENTITY-CBOR-ENCODING.md` | `ce88fc86decf3737c26f5b6431f96fc3b3b73129612a93fe0174809eb77fd530` | moved (`2287c8cc…`), 2 / 2 |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `11775e18c9271e1e1f3c37e319b20ce8df21275c7199ea12d09b08430bc958e2` | moved (`6793116c…`), 4 / 5 |
| `channels/ENTITY-CHANNEL-ECS.md` | `314fea309ac1b928749898078d3cd66e02d0a1b678ee9989daf50a9a1920049b` | unchanged |
| `channels/ENTITY-CHANNEL-TLS13.md` | `9e811df831c8d437340121c38aefe86cf2ec77a1578f1b3d86bfab468197aae3` | unchanged |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `03412723f23b16aaf9781e35a56a009c57dd5708e508105bdd3ec8259ca30693` | unchanged |

## What `.32` obliges a generated peer to change

**Tier M1** was built to the `.30`/`.31` drafts ahead of their folds (post-`0.8.3.29` DRAFT 3, C DRAFT 10, D DRAFT 3,
companion DRAFT 7 where it binds core handlers). It owes `.32`: §5.5a surface 4 (a mint at a caller's request reads
the minted side in this peer's frame and the presented capability in its granter's, at `request`, `configure` and
`register`), `frame_of` / `granter_peer_id` at dispatch and at `is_attenuated`, `keep`'s remote road (by path, the
dispatcher's scope check first, signer = author), `keep` outside the floor, and §1.4's leading-slash rule. Whatever
of `.31` M1 did not build from the drafts is owed as well; the sweep that lands `.32` on M1 states it.

**The other 41 peers:** every recipe from their pin forward, in order.
