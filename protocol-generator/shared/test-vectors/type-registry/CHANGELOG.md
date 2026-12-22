# Type-Registry Render Corpus — Changelog

**This file is the corpus's version.** The directory is named for what the corpus tests and the
artifacts carry no version stamp; what changed, when, why, and who re-blessed it lives here instead.

A citation names `(oracle pin, corpus-name, artifact sha256)`. The sha is the exact identifier;
this file is the narrative behind it.

---

## What this corpus is, and what it is NOT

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
