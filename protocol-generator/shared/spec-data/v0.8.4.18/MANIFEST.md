# spec-data v0.8.4.18 — Snapshot Manifest

**Spec version:** Entity Core Protocol **0.8.4.18**: `0.8.4.15` with core `-P` folded at `0.8.4.16`, core `-R` folded at
`0.8.4.17` (wording only) and core `-N` folded at `0.8.4.18`. The fourth component marks moved text, not a release. Each
version below was read from this snapshot, not assumed:

| Document | Version |
|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `0.8.4.18` |
| `ENTITY-CORE-CONFORMANCE-SUITE.md` | `1.4` |
| `ENTITY-CBOR-ENCODING.md` | `1.18` |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `4.15` |
| `channels/ENTITY-CHANNEL-ECS.md` | `1.3` |
| `channels/ENTITY-CHANNEL-TLS13.md` | `1.3` |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `1.7` |

**Snapshot type:** a verbatim, byte-for-byte copy. Each file was written with `git show 13c85e0:specs/<file>`, and the
written copy was hashed and compared against the source blob at `13c85e0` and at the source's `dev` tip before
acceptance. All seven matched at both.

**Six of seven are byte-identical to `v0.8.4.15`'s copies.** Only the core text moved. **Diff by digest, never by
header.**

**Supersedes:** `v0.8.4.15/` as the newest text. `v0.8.4.15/` is retained while peers are still built to it: the five
M1 peers and `python`, `java`, `c` and `rust` (`tools/spec-pin-gate.py` RETAINED). It is deleted when the last of them
moves.

## Provenance

| Field | Value |
|---|---|
| Source repo | `entity-core-protocol` (sibling) |
| Source path | `specs/` (and `specs/channels/`) |
| Source ref | **`dev` @ `13c85e0`** (read 2026-12-21; `specs/` unchanged at the `dev` tip). Not on `master`; **no tag** |
| Source subject | `fold: a mint at a caller's request passes on no more than the capability could (-N, with Am. 5)` |
| Read at | 2026-12-21 |

**A `dev` SHA is a convenience. The digests below identify this text.**

## Files

| File | SHA-256 | vs `v0.8.4.15` |
|---|---|---|
| `ENTITY-CORE-PROTOCOL.md` | `968d25c567ac1678facc657031c5e717407d0a5534a27803a2c4d727b3c96cb2` | moved (`9f2e95fd…`): `0.8.4.15 → 0.8.4.18` |
| `ENTITY-CORE-CONFORMANCE-SUITE.md` | `002d6fe1e14eebc144bc75251fadc4e063fa5d1f85a153f7de4b970dcba544ef` | unchanged |
| `ENTITY-CBOR-ENCODING.md` | `16107fd79dd7c21f47f81e729f38cd18a9add171d2ebe83a9001983f99c05f0b` | unchanged |
| `ENTITY-NATIVE-TYPE-SYSTEM.md` | `e91e96a0cc8f3f0355f935c86b7ab7424c158abb053f21308e4da8467a476acc` | unchanged |
| `channels/ENTITY-CHANNEL-ECS.md` | `19fb5db2fa7f2343c8dc5c017eacdc2d69f077325c1e9d2f3f59a65d1e07a647` | unchanged |
| `channels/ENTITY-CHANNEL-TLS13.md` | `3b2cf07b5215aa664338ce8249a1b71d6f2197e263244a863e4c6075286c1e7f` | unchanged |
| `channels/ENTITY-CHANNEL-PLAIN.md` | `c60f2588e514ffe2c47286019067d5abd2fa99ad0d4879f7bae41585346d7224` | unchanged |

## What this text obliges a generated peer to change

Against `0.8.4.15`, which the nine `0.8.4.15` peers were built to. Each row says who depends on the obligation or who is
protected by it (the `Counterparty` column is checked by `tools/verdict-gate.py` check 4).

| where | obligation | Counterparty |
|---|---|---|
| §6.2 *Mints at a caller's request* rule 4, §5.7 `mint_caveats` (`-N`) | a mint at a caller's request (`request`, `configure`, `register`) is judged as a delegation from the presented capability: under `no_delegation`, an exhausted `max_delegation_depth` at any link, or a caveat the peer cannot read on the leaf, it is refused `403 capability_denied`, before the scope check and before the operation's first write; a mint whose `grants` is empty is not refused | the holder of the presented capability's ancestors: a delegation limit they set binds what the peer mints on the holder's behalf, where before any holder of a mint operation could pass the authority on through the peer |
| §6.2 rule 4, §5.7 `mint_caveats`, `request` step 4 (`-N`) | a token minted at a caller's request carries `max_delegation_depth` = the least, over the chain, of each link's depth less its hops to the token, and its `expires_at` is clamped within the least `max_delegation_ttl` in force; a clamp that leaves no lifetime is `403 capability_expired` | every later verifier of the token, and the grantors upstream: the minted token cannot be passed on further, or live longer, than a child of the presented capability could |
| §6.2 rule 4, `register`'s pseudocode (`-N`) | a handler's grant created at `register` is clamped within the presented chain's least `max_delegation_ttl`; a denying chain refuses it unless its grant scope is empty | the grantors of the registering caller's chain: a handler they could not have been delegated cannot outlive their limit |
| §4.4, §5.7 `mint_caveats` (`-N`, Am. 5) | a handshake or `renew` token minted under a live policy entry carries the depth and ttl clamp of the chain the entry's `minted_under` names, the token in the child's place; where that chain denies, the token carries `max_delegation_depth: 0` and the handshake does not refuse; an entry with no `minted_under` imposes none; a policy entry itself is not clamped | the grantor whose capability configured the entry: a standing entry cannot mint, at every later handshake, more delegable or longer-lived authority than that grantor allowed |
| §5.2, §3.6 (`-P`) | the entry that authorizes an access is the first that ADMITS it (its `allowances` and `constraints` admit what is asked), not the first that passes; a handler reads a term so delegation cannot widen it; an unreadable `allowances` value is read as absent | none: F369 (routed 2026-12-20, agreed by go and arch). No core handler declares a constraint key or reads an allowance, so on a core-only peer first-passes and first-admits are the same entry and nothing observable moves |

`-R` (`0.8.4.17`, §1.2a, §1.5, §8.1, §1.4) is wording only and obliges nothing: its own `CHANGELOG.md` entry says no
answer on the wire and nothing a peer must do changes.

**Not in this snapshot:** the conformance scaffolding (`GUIDE-CONFORMANCE.md`, pinned in `tools/oracle-pin.env`), the
extension texts, and every proposal still under `docs/proposals/active/`. That includes core `-M` (response identity,
`put`'s answer) and `EXTENSION-ROLE`'s amendment, whose rows go's oracle carries; they are not this text.
