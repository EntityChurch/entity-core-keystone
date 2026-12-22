# Type-Registry Render Corpus — Changelog

**This file is the corpus's version.** The directory is named for what the corpus tests and the
artifacts carry no version stamp; what changed, when, why, and who re-blessed it lives here instead.

A citation names `(oracle pin, corpus-name, artifact sha256)`. The sha is the exact identifier;
this file is the narrative behind it.

---

## What this corpus is, and what it is NOT

**It holds two artifact sets, and they answer different questions.**

| Artifacts | Derived from | Answers |
|---|---|---|
| `type-registry-core-vectors.{cbor,diag}`, `type-registry-core-shapes.json` | the specification's own type blocks, by the rule `ENTITY-CORE-PROTOCOL.md` §9.5 states | *what does a `--profile core` peer publish?* — **the set to render against** |
| `type-registry-vectors.{cbor,diag}`, `type-registry-shapes.json` | a harvest of the reference implementation's registry (below) | *what did one implementation publish?* — a record, kept byte-identical because peers read it by path |

The rest of this section describes the harvest. The core set is described in the 2026-12-09 entry.

**It is not an arch-authored canonical corpus, and the distinction is load-bearing.** The two
sibling corpora here — `ecf-conformance/` and `crypto-agility/` — are vendored byte-identical from
`entity-core-protocol`, which authors them. This one is **derived**: it is harvested from
`entity-core-go`'s `types.RegisterCoreTypes` plus the connect/tree handler types, i.e. the same
registry `validate-peer`'s `runTypeSystem` walks.

Its role is a **drift/diff target**, not a normative pin. A peer renders its own
`system/type/<name>` entities natively from its own data model and diffs each `content_hash`
against this set. That is the standing cohort rule — *render natively, don't ingest bytes* — and
this corpus exists to give the render something to be wrong against.

**Consequence for regeneration:** when the oracle re-pins, this corpus can go stale without
anything failing, because it is an input to code generation rather than a gate on it. Regenerate
from the Go oracle when `entity-core-go` moves; `protocol-generator/shared/tools/dump-type-registry/`
is the harvester.

**Consequence for scope:** the harvest is taken from a **full** peer, so it carries 150 types
including standard-extension vocabularies. A core peer publishes the 53-name core floor and no
more. **The scope filter belongs in each peer's `tools/gen-typedefs.py`, not in this harvest** —
the harvest is evidence of what the reference peer serves, and pruning it destroys that. See
`AGENTS.md` on the type-registry over-publication finding for why that filter is a keep-list and
never a drop-list.

---

## 2026-12-22 — the core set re-rendered from `ENTITY-CORE-PROTOCOL` 0.8.4.20; no type moved

Re-rendered when the last peers built to 0.8.4.18 moved to the 0.8.4.20 text (with `ENTITY-NATIVE-TYPE-SYSTEM.md`
`4.17`). `type-registry-core-vectors.cbor` and `type-registry-core-shapes.json` are byte-identical to the 0.8.4.18
render: 0.8.4.20 changes no core type block. The only change is the `Source:` lines of `type-registry-core-vectors.diag`,
which now name `ENTITY-CORE-PROTOCOL.md` 0.8.4.20 and `ENTITY-NATIVE-TYPE-SYSTEM.md` 4.17 with their sha256. The harvest
set is untouched.

| Artifact | sha256 |
|---|---|
| `type-registry-core-vectors.diag` | `bbf59b90216c02a2640a7f6a2208d1f40f076ccb697ee56faeeb43a854590e24` |

---

## 2026-12-21 — the core set re-rendered from `ENTITY-CORE-PROTOCOL` 0.8.4.18; no type moved

Re-rendered when the last peers built to 0.8.4.15 moved to the 0.8.4.18 text. `type-registry-core-vectors.cbor`
and `type-registry-core-shapes.json` are byte-identical to the 0.8.4.15 render: 0.8.4.18 changes no core type block.
The only change is the `Source:` line of `type-registry-core-vectors.diag`, which now names `ENTITY-CORE-PROTOCOL.md`
0.8.4.18 and its sha256. The harvest set is untouched.

| Artifact | sha256 |
|---|---|
| `type-registry-core-vectors.diag` | `6442ea14aba9d37792fa6076e3350c13208fcc307cccaaa1e4b5c70534a6bced` |

---

## 2026-12-10 — the core set re-rendered from `ENTITY-CORE-PROTOCOL` 0.8.4.15; no type moved

Re-rendered when the peers moved to the 0.8.4.15 text. `type-registry-core-vectors.cbor` and
`type-registry-core-shapes.json` are byte-identical to the 0.8.4.13 render: 0.8.4.15 changes no core type block.
The only change is the `Source:` line of `type-registry-core-vectors.diag`, which now names `ENTITY-CORE-PROTOCOL.md`
0.8.4.15 and its sha256. The harvest set is untouched.

| Artifact | sha256 |
|---|---|
| `type-registry-core-vectors.diag` | `a23f19d39fa5a047f9639cce02c69e9e0d764d9d86786a6dbb317672ae3d4f09` |

---

## 2026-12-09 (later) — the core set re-rendered from `ENTITY-CORE-PROTOCOL` 0.8.4.13; one type moved

The core set is rendered from the newest vendored text, which is now 0.8.4.13. **One type moved,
`system/handler`**: it gains `expression` (`system/hash`, optional; the hash of the expression bound
at `expression_path` when `register` ran). Its content hash moves `ff85b74c…` → `580b25a3…`. The other
58 types are byte-identical; a few source line numbers in `type-registry-core-shapes.json` moved with
the text above them.

| artifact | sha256 |
|---|---|
| `type-registry-core-vectors.cbor` | `baa0324ffee685c9256a8a514f4707dc740128bff091b3b3f0598799ac89e60b` |
| `type-registry-core-vectors.diag` | `a7e5ff5f348d8c88017c922c2b5c6b562d24247c6330a37ed43db1a96b74977b` |
| `type-registry-core-shapes.json` | `0f012f8c6ae1d1c0a168f55987e33ef4eeb28162e01f462dfa2d460973f3e043` |

The harvest set is untouched.

## 2026-12-09 — the core floor, rendered from the specification's blocks; three artifacts added

**Three artifacts are new. The three harvest artifacts did not change**, byte for byte.

| Artifact | sha256 | Note |
|---|---|---|
| `type-registry-core-vectors.cbor` | `35bf5750e7b66f8bc38f8f04e59fa9ece7f7bc0570c5af4db669fe127acd82aa` | **New. This is the number to cite** |
| `type-registry-core-vectors.diag` | `d499877903f4b926d4c54275464c47613ee98c5d06fd499fbc52e1ad7b628540` | New |
| `type-registry-core-shapes.json` | `325440bfbb3b01f06763199a54c8de0b0036ac7f77eea79d1a55abb57cfe92b5` | New |
| `type-registry-vectors.{cbor,diag}`, `type-registry-shapes.json` | as in the 2026-09-02 entry | **Unchanged** |

**What the new set is.** The types a `--profile core` peer publishes at `ENTITY-CORE-PROTOCOL.md` `0.8.4.11`
(with `ENTITY-NATIVE-TYPE-SYSTEM.md` `4.15`), each rendered from its own block by the rule §9.5 states — *"A core
block determines its published entity"*: name, `extends` only where the block has it, each field-spec as written,
comments not part of it. **59 types:** the 54 §9.5 lists as unconditional, and its conditional class —
`system/type/validate-request`, `…/validate-result` and `…/violation` where the `system/type` handler is registered,
`system/signature/keep-request` and `…/keep-result` where `system/signature` is. The record shape is the harvest's
(`{name, tree_path, content_hash, data}`, sorted by name) and the shapes file uses the harvest's schema, so a reader
of either moves to the new one by changing a path.

**How it is made.** `protocol-generator/shared/tools/render-type-floor/render_type_floor.py` reads the vendored
text and nothing else: it parses each type's home block (§9.5 names the home of each class), renders it, encodes it
canonically (`ENTITY-CBOR-ENCODING.md` §4.1) and hashes `{type: "system/type", data}` (§4.2). No value is typed in
by hand. Before it writes anything it reproduces the deletion-marker instance hash `ENTITY-NATIVE-TYPE-SYSTEM.md`
§4.9 publishes (`689ae467…e0a6`) from its own encoder. `--check` regenerates in memory and compares byte for byte;
the `.diag` header records the two source documents by sha256.

**Against the harvest, 18 types differ** — 15 of the 54, and three of the conditional class:

| type | what the block says | harvest | core |
|---|---|---|---|
| `system/bounds` | + optional `chain_depth` | `cd0b0a87…422d` | `af53b402…f05e` |
| `system/capability/policy-entry` | + optional `expires_at`, `minted_under` | `35b8798e…c4e7` | `37895a0d…516c` |
| `system/capability/token` | + optional `minted_under`, `nonce` | `a5e7ebbd…0d6b` | `a2e9d1c4…d960` |
| `system/deletion-marker` | `fields: {}` is written (below) | `2a887a7e…8dc0` | `e1658260…342f` |
| `system/delivery-spec` | `operation` optional | `dd3caa62…a70c` | `dd6866ff…4e1e` |
| `system/handler` | + optional `constraint_keys` | `dd2302c2…9935` | `ff85b74c…1719` |
| `system/handler/manifest` | its own block: no `extends`, `pattern` optional, + optional `constraint_keys` | `cae7ff32…e2e7` | `c4b837b7…71e9` |
| `system/peer` | no `peer_id` | `47772b56…f322` | `fea300f9…c553` |
| `system/protocol/connect/authenticate` | no `nonce`; + `protocols`, `timestamp`, optional `hash_formats`, `key_types`, `grant` | `659b8253…46b8` | `c3b51a03…4371` |
| `system/protocol/connect/hello` | no `nonce`, `compression`, `encryption`; + optional `skew_ms` | `5c107209…0620` | `71cc75da…79f3` |
| `system/protocol/connect/session-proof` | new | absent | `2a6b5a26…22cd` |
| `system/protocol/error` | `{code, message?}` only | `5b20c13a…9e5e` | `9d4fd215…d5a7` |
| `system/protocol/execute` | no `durability_request`; + optional `audience`, `expires_at` | `71dd3207…da77` | `002dedb6…f7a3` |
| `system/protocol/execute/response` | no `durability`; + optional `request`, `budget_consumed` | `abb33f58…4eb5` | `defe1d0d…7a3c` |
| `system/signature` | no `algorithm` | `a15f82c8…7024` | `7f2fdbed…001c` |
| `system/type/validate-request` | `type_name`, not `type_path` | `b52b1dcc…f444` | `ecc33f2f…25e6` |
| `system/signature/keep-request` | new | absent | `a6a9020c…2c6f` |
| `system/signature/keep-result` | new | absent | `52bc97a1…85d6` |

The other 41 types are byte-identical to the harvest, which is independent evidence that the two renders agree
wherever the text and the reference registry did not move apart.

**`system/deletion-marker` follows the text, and the implementations do not yet.** `ENTITY-NATIVE-TYPE-SYSTEM.md`
§4.9 writes the type as `{"name": "system/deletion-marker", "fields": {}}`, and `ENTITY-CBOR-ENCODING.md` §4.1 Rule 6
forbids dropping a present member, so the entity carries `fields` as an empty map. The harvest, and every
implementation measured here, publish it without `fields`; the conformance suite currently passes that. Whether it
also passes `fields: {}` is not established here. A peer diffing against this set sees that one row differ until it
publishes the text's shape.

**Cross-checked.** The five tier-M1 peers generated in this repository assert type digests in their own tests —
three for all 54 types, one for 53, one for a subset of ten — and each passes the conformance suite's type checks at
its current pin. Every digest they assert equals this set, except `system/deletion-marker`, above. The generated
peers share one lineage, so this is agreement within a cohort, not independent convergence. A check in this
repository (`tools/type-floor-gate.py`) holds the two equal from now on. The five conditional types are not pinned
by digest at any of them.

**Why the harvest was not regenerated in place.** Sixteen peers carry a test that reads `type-registry-vectors.*` by path,
one serves its data bytes at runtime, and six generate their type tables from `type-registry-shapes.json`. A peer
that implements an older revision diffs its render against the harvest's digests: one such peer's check reads 53 of
53 equal against the harvest, and 39 of 53 against this set. Two of the five M1 peers also assert, for each type they
render ahead of the harvest, that the harvest still carries the old digest. Moving the harvest's bytes would turn
those checks red with no peer having changed; adding the core set beside it turns nothing red. A peer moves to the
core set when it implements the revision the set records, by changing the path it reads.

## 2026-12-08 — a fifth core type moved, `system/bounds`; not regenerated

**No artifact changed.** The conformance oracle now fails any difference between a published core type and the
specification's block, where it used to warn on a missing optional field. `system/bounds` in this corpus lacks the
block's optional `chain_depth: {type_ref: "primitive/uint", optional: true}`, so a peer rendering it as harvested fails.
At all five tier-M1 peers the type moves to the specification's block, by the 2026-11-27 rule below:

| type | change | corpus | the spec's block |
|---|---|---|---|
| `system/bounds` | an optional `chain_depth` | `cd0b0a87…422d` | `af53b402…f05e` |

The last column equals the conformance oracle's own render of the block, and is pinned in each peer's type-registry
test. The corpus is not regenerated, for the reason the 2026-11-27 entry gives.

## 2026-11-27 — four more core types moved, and the corpus's source is no longer the reference; not regenerated

**No artifact changed.** Since `0.8.3.39` the conformance measurement of a type is against the **specification's own
type block**, not against the reference implementation's registry. This corpus is a harvest of that registry, so it is
now a record of what one implementation published, and no longer the thing a peer's render is measured against.

Four core types move away from it, each to the specification's block, at all five tier-M1 peers:

| type | change | corpus | the spec's block |
|---|---|---|---|
| `system/peer` | no `peer_id` field | `47772b56…f322` | `fea300f9…c553` |
| `system/delivery-spec` | `operation` optional | `dd3caa62…a70c` | `dd6866ff…4e1e` |
| `system/protocol/execute/response` | an optional `budget_consumed` | `5dc73695…15c2` | `defe1d0d…7a3c` |
| `system/protocol/error` | `{code, message?}`, without an extension's instance field | `5b20c13a…9e5e` | `9d4fd215…d5a7` |

Each value in the last column is equal to the conformance oracle's own render of the specification's block. They are
pinned in each peer's type-registry test, not here.

**Why it was not regenerated here.** A regeneration from the same source would restate the registry the measurement
has stopped using. The replacement is a corpus derived from the specification's type blocks, which is open work.

## 2026-10-16 — still stale, four more types ahead of it; not regenerated

**No artifact changed.** At the next oracle pin (`check_set_digest` `28a375c8…`) four more core types moved,
from a proposed revision tier M1 implements ahead of its fold: `system/protocol/execute` (optional `expires_at`,
`once` and `audience`), `system/protocol/execute/response` (optional `request`), and
`system/protocol/connect/hello` and `…/authenticate` (optional `once_max_ms`). The five tier-M1 peers render
each identically, and the oracle's own type checks for all four PASS on all five: `execute` `43e08459…`, `hello` `83872d91…`, `authenticate` `5fc0a6a1…`, and
`execute/response` `10774ace…`. They are pinned in each peer's own type-registry test, not here, for the
reason the entry below gives.

## 2026-10-15 — known stale; not regenerated

**No artifact changed. This entry records that the corpus is behind the reference registry, by how much,
and what a reader should do meanwhile.**

Harvested again from the reference registry at the current oracle pin (`check_set_digest`
`5097abcc…`; the harvester's module path was corrected so it runs), the registry renders **222**
types against this corpus's **150**:

- **72 types are absent here.** Most are standard-extension vocabularies (`system/registry/*`,
  `system/relay/*`, `system/network/*`, `system/encryption/*`, `system/discovery/*`), plus
  `system/connection`, `system/route` and `system/note`.
- **Seven constraint types were renamed** from `snake_case` to `kebab-case`: `max-count`,
  `max-length`, `min-count`, `min-length`, `one-of`, `not-one-of` and `type-pattern`.
- **Two types moved home** (`system/protocol/inbox/delivery` and `…/notification`).
- **About a dozen shapes moved**, among them `system/capability/token` (an optional `minted_under`)
  and `system/capability/policy-entry` (`parent` renamed `minted_under`), both from the same ruling.
- `system/protocol/connect/session-proof` is still not in the harvest at all.

**What a peer does meanwhile.** It renders natively, as before, and pins any type that is ahead
of this corpus in its own type-registry test, declared as ahead, with the hash it renders. The
tier-M1 peers render the moved types identically and match the reference registry where it has
them: `token` `f0f4b7e7…` (four of the five report it) and `policy-entry` `37895a0d…` (all five).
`session-proof` renders `251c1e50…` on all five, with no reference value to compare. They are
pinned locally, not here.

**Why it was not regenerated here.** Regenerating moves 72 entries and several dozen hashes that
every peer's type-registry test diffs against, which is a cohort-wide change in its own right, not
part of one ruling's re-pin.

## 2026-09-02 — de-versioned

**No vector value changed and the normative artifact did not move.**

| Artifact | sha256 | Note |
|---|---|---|
| `type-registry-vectors.cbor` | `7ae1021d0e58b704a2528ff346f09c6fd037f01766b73286b99f1ca56d9c6d48` | **Unchanged.** Measured on both sides of the rename; identical. **This is the number to cite** |
| `type-registry-vectors.diag` | `1b0ddf3a91cdeec3e085da195497904c32d775d49201940dbaf13ff09883a880` | was `2737f0259e8f775097e7b8809ea477808368bdb786f6f770c958bcc0101dbf28` — **two comment lines**, see below |
| `type-registry-shapes.json` | `15cc691705373e63198b4f6fd6a72d27ae46339f21ea67e35987c483ca481b29` | **Unchanged.** |

**150 types, unchanged.**

Renamed out of `test-vectors/v0.8.0/`, where it had been sitting undeclared: the directory's
`MANIFEST.md` documented the ECF and crypto-agility corpora and **never mentioned these three
files at all**. `GUIDE-CONFORMANCE.md` §5.1 (MUST, revised 2026-08-22) forbids a spec-revision
stamp or an artifact version in a corpus directory or artifact name; `v0.8.0/type-registry-vectors-v1`
carried both. The stem now names the same subject as its directory, as §5.1 requires.

The `.diag` moved because two lines of its header comment carried the old name — the title's
`— v1` and a self-reference to `type-registry-vectors-v1.cbor`. Both edits sit inside the file's
opening `/ … /` span; no `name`, `tree_path`, `content_hash` or `h'…'` value moved, and the
`.cbor` digest confirms the encoding did not change.

**Verified by decode, not by sha** (`GUIDE-CONFORMANCE.md` §3 rule 6): the `.cbor` parses to
exactly 150 entries with no trailing data, the name sequence is identical and identically ordered
to the `.diag`'s, `type-registry-shapes.json` holds the same 150 shapes, every `content_hash` is a
well-formed `ecf-sha256:` + 64 hex, and no field carries a `TBD`/`PENDING` placeholder.
