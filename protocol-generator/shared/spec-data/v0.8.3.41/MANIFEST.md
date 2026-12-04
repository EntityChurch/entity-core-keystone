# spec-data v0.8.3.41 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.3.41**. Each version below was read from this snapshot, not assumed:

| Document | Version |
|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.3.41` |
| `ENTITY-CBOR-ENCODING.md` | `1.17` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.13` |
| `channels/ENTITY-CHANNEL-ECS.md`, `channels/ENTITY-CHANNEL-TLS13.md` | `1.1` each |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `1.3` |

**Snapshot type:** a verbatim, byte-for-byte copy. Each file was written with `git show 3f1389a:specs/<file>`, and the
written copy was hashed and compared against the source blob before acceptance. All six matched.

**Supersedes for new work:** `v0.8.3.40/` and every earlier snapshot. All of them are kept in place.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `3f1389a`** (fetched). Not on `master`; **no tag** |
| Source subject | `fold: one live handshake token is keyed on the record (0.8.3.41)` |
| Revisions since `v0.8.3.40` | `.41` (`3f1389a`, the fold of `PROPOSAL-POST-0.8.3.39-B-ONE-LIVE-HANDSHAKE-TOKEN-IS-KEYED-ON-THE-RECORD-AND-ONCE-SURVIVES-A-CLOCK-THAT-STEPS-BACK` B1, B3, B4), 2026-11-29 |
| Read at | 2026-11-29 |

**A `dev` SHA is a convenience. The digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.3.40` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `054e124457022771a03000c8271c4e2eb918b9522f3b5e89c2d288c52e6bfbbc` | moved (`cd6605ca…`): version line, §4.2 (B1), §5.7 (B3) |
| `ENTITY-CBOR-ENCODING.md` | `ce88fc86decf3737c26f5b6431f96fc3b3b73129612a93fe0174809eb77fd530` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `36e95bd3c618bf8b562e534611220a049fb3154787b08afcb80e9c83c8848223` | moved (`378d91de…`): `4.12 → 4.13`, one prose sentence under §9.10's table (B3); no type definition moved |
| `channels/ENTITY-CHANNEL-ECS.md` | `314fea309ac1b928749898078d3cd66e02d0a1b678ee9989daf50a9a1920049b` | unchanged |
| `channels/ENTITY-CHANNEL-TLS13.md` | `9e811df831c8d437340121c38aefe86cf2ec77a1578f1b3d86bfab468197aae3` | unchanged |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `4051eeceabc332a96f55a55bdb76a6565943b4d6e1b644c36e0c844e28b86d1d` | moved (`bcf3f032…`): `1.2 → 1.3`, §5's injected-`connect` row (B4) |

`specs/test-vectors/` is unchanged: the same tree (`6db20459…`) at `aa52741` and `3f1389a`.

## What `.41` obliges a generated peer to change

| rev | fold | obligation |
|---|---|---|
| `.41` | B1 (§4.2) | **Recording** a freshly minted handshake token for a remote identity (at `authenticate` or `renew`) revokes, in the same step, every handshake token recorded for that identity that is unexpired and unrevoked, **whether or not its response was delivered**. `.38`'s rule was keyed on *delivered*; `.41` keys it on the record. |
| `.41` | B3 (§5.7, type system §9.10) | No new obligation. The sentence saying unknown `delegation_caveats` fields are preserved and not enforced is deleted from both homes; §5.7's `[MUST]` (an unknown key denies the link, in force since `0.8.3.26`) governed already. |
| `.41` | B4 (PLAIN §5) | None on a peer. The threat row now says an injected `connect` is availability only: at a granter that mints fresh, an injected `renew` revokes the victim's token. |

**Nothing is added to the wire.** No type hash moves.

**Not in this snapshot:** `-N`, `-O`, `-38-A`, `-38-B`, `-38-C`, `-38-D`, `-39-A`, `-39-C` (unfolded; `-39-C` deferred past the release), and `-H` (held). `-39-B` B2 is withdrawn.
