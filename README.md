# entity-core-keystone

**One protocol, forty-six substrates, one conformance bar.**

entity-core-keystone generates a complete **entity-core protocol peer** — Layers 0–4: substrate,
identity, interaction, capability, bootstrap — for an arbitrary target language, from a pinned snapshot
of the normative spec. It has done so 46 times, in languages ranging from Rust to COBOL to APL to
hand-written x86-64 assembly to Pure Data patches, and measured every one of them against the same
conformance oracle.

This is the **keystone** in the literal sense: the place where every language and every ecosystem in the
project meets and has to agree. A peer here is not a port or a binding — it is an independent
implementation of the same wire contract, and it either clears the bar or it doesn't.

**Generating peers is the means; spec refinement is the end.** Every run of the generator forces a
careful reading of the spec through a new substrate's constraints, and every ambiguity that surfaces
goes back to architecture. The peers are valuable, but the sharpened spec is the point.

---

## Start here

New to the project? These three, in order:

1. **This file** — what it is, how to run it (below).
2. **[`research/PEER-ATLAS.md`](research/PEER-ATLAS.md)** — every peer, what it was built to stress, and
   what it taught. The best single answer to *"why is there a peer written in SQL?"*
3. **[`CONFORMANCE-MATRIX.md`](CONFORMANCE-MATRIX.md)** — the per-peer transparency contract. Check a
   peer's row here before you pull it. This file is never the authoritative number; that one is.

Then, depending on what you came for:

| You want to… | Go to |
|---|---|
| Know where this is going, and how it ends | [`docs/PROGRAM.md`](docs/PROGRAM.md) |
| Run the thing, generate a peer | [Quick start](#quick-start) ↓ |
| Understand what 46 substrates taught us | [`research/SUBSTRATE-TAKEAWAYS.md`](research/SUBSTRATE-TAKEAWAYS.md) |
| Read the cross-language cryptography survey | [`research/CRYPTO-LANDSCAPE.md`](research/CRYPTO-LANDSCAPE.md) |
| See the whole language territory + what's viable | [`research/PARADIGM-MAP.md`](research/PARADIGM-MAP.md) |
| Read the narrative capstone | [`research/PROJECT-RETROSPECTIVE.md`](research/PROJECT-RETROSPECTIVE.md) |
| See what 46 implementations found wrong with the spec | [`protocol-generator/shared/findings/`](protocol-generator/shared/findings/README.md) |
| Read the adversarial review of our own claims | [`protocol-generator/shared/syntheses/`](protocol-generator/shared/syntheses/README.md) |
| Add a peer in your language | [Adding a peer](#adding-a-peer) ↓ |
| Work in this repo as an agent or contributor | [`AGENTS.md`](AGENTS.md) + [`AGENTS-STANDARD.md`](AGENTS-STANDARD.md) |
| Know what goes wrong before it goes wrong for you | [`docs/agents/memory/`](docs/agents/memory/INDEX.md) — every durable finding this work has earned, filed by the **symptom** you would arrive with |

---

## Quick start

**The host needs only `make` and `podman`.** No language toolchains — every build, test, and conformance
run happens inside a pinned per-toolchain container. Nothing is written outside the working tree.

### You need `entity-core-go` cloned beside this repo

**This is the one thing that is not self-contained, and it is worth understanding before you start.**
The conformance oracles — `validate-peer` (the live-peer gate) and `entity-peer` (the reference peer) —
are Go binaries built from the sibling `entity-core-go` repo. They are **deliberately not committed
here**: keystone validates *against* them and must not derive peer code *from* them, which is the
clean-room boundary the whole project rests on. So a fresh clone of this repo alone has no oracle, and
without one there is no conformance gate.

Clone them as siblings:

```sh
mkdir entity-core && cd entity-core
git clone <entity-core-keystone>
git clone <entity-core-go>          # the oracle source — required
cd entity-core-keystone
```

```
entity-core/
├── entity-core-keystone/     ← you are here
└── entity-core-go/           ← the oracle is built from this
```

The layout is the default; override with `GO_REPO=/path/to/entity-core-go` on any tool that needs it.

Then:

```sh
make build                    # the shared base image (the release gate)
make go                       # the go toolchain image — needed to build the oracle
tools/oracle-bootstrap.sh     # build validate-peer + entity-peer into output/s4-oracles/
```

`oracle-bootstrap.sh` needs network **once** (Go module download). Every conformance run after that is
sealed offline. It verifies what it built against the content digests in
[`tools/oracle-pin.env`](tools/oracle-pin.env) and **refuses with exit 3 if they do not match**, rather
than building a different oracle and reporting a green run against it.

Run a peer's conformance harness:

```sh
podman run --memory=4g --memory-swap=4g --pids-limit=2048 --cpus=4 --rm \
  --network=none --security-opt label=disable -v "$PWD":/work:Z \
  entity-core-keystone/go:latest \
  sh /work/protocol-generator/go/run-s4.sh   # -profile core by default
```

Every peer has the same entry point — `protocol-generator/<lang>/run-s4.sh` — and each script documents
its own exact invocation in its header comment. Runs are sealed offline (`--network=none`) and every
container carries hard memory/pid/cpu ceilings so a runaway build cannot take the host down. Per-machine
overrides go in a gitignored `caps.local.mk`; see [`RESOURCE-CAPS.md`](RESOURCE-CAPS.md).

**Other useful verbs:** `make images` (every toolchain), `make lint` (spec-snapshot integrity plus the
committed-report, published-anchor and link-integrity gates), `make check` (lint + test), `make clean`.

> ### If `oracle-bootstrap.sh` exits 3
>
> It is telling you the oracle it built is not the oracle these numbers were measured on, and it
> names both digests. That is the gate working — the alternative is a clean build of the *wrong*
> check set and a green run that means nothing.
>
> The usual cause is that your `entity-core-go` clone predates the pinned oracle. Update it and
> re-run. Every published number here is anchored on a **content digest** of the oracle's check set
> rather than a commit hash ([ADR-0012] Amendment 1, and [The pin](CONFORMANCE-MATRIX.md) for the
> full anchor set), so the check succeeds against any clone carrying that oracle regardless of what
> the commit is called — verified against a republished history, byte-identical result.
>
> **Only `entity-core-go` is load-bearing.** The other siblings (`entity-core-protocol` for spec
> sources, `entity-system-architecture` for guides) are not needed to build or run anything here —
> the spec snapshot is vendored and SHA-256-pinned under `protocol-generator/shared/spec-data/`.
> Generating a peer, reading the research, building any toolchain image and `make lint` all work
> from a clean clone with no oracle at all.

## Generating a peer

The user-facing surface is the `/entity-rosetta` skill — a tool-neutral Agent-Skill in
`skills/entity-rosetta/`, readable by any `SKILL.md`-aware agent, not tied to a vendor.

```
/entity-rosetta <lang>                 # full S1 → S5 pipeline
/entity-rosetta <lang> --phase codec   # codec layer only
/entity-rosetta <lang> --phase peer    # peer machinery only
/entity-rosetta <lang> --phase verify  # conformance only
/entity-rosetta --profile-only <lang>  # S1 only: research + author the profile
/entity-rosetta --list                 # status across all targets
```

The five phases run S1 (research the ecosystem, author `profile.toml`) through S5 (packaging). They are
**loose guidance for an agent, not a deterministic pipeline** — deliberately so.

The rule that keeps generated peers idiomatic rather than transliterated: **the profile decides, the
agent doesn't.** Library choice, error model, async style, naming, and packaging all come from
`profile.toml` + `templates/`. An unauthorized decision goes in the ambiguity log instead — nobody picks
"the popular logger" on the fly.

## How conformance works

Two oracles built from `entity-core-go` are ground truth. **They are never doctored.** If an oracle
disagrees with a generated peer, the peer is wrong — and a genuine oracle bug is escalated to
architecture, never patched here. They are gitignored local tools, not committed source — see
[Quick start](#you-need-entity-core-go-cloned-beside-this-repo) for how to build them.

- **`wire-conformance`** — the pure codec oracle. Byte-identical output or nothing.
- **`validate-peer`** — the live-peer oracle, driven per language by `run-s4.sh`.
  **`--profile core` is the gating profile.**

Every published number is **anchored on a content digest with its full breakdown** — the `go` peer
reads `1095 · 14F — 614P/330W/14F/137S @ 80f570c5…`, every one of the fourteen a declared check for a proposal the text it is built to does not yet contain (its core figure, without the 135 out-of-profile skips, `960`, with the same fourteen) — never a bare percentage, and never a commit hash ([ADR-0012]
Amendment 1: published commits are authored fresh at the release boundary, so a hash from our
internal history resolves for no outside reader, while a digest of the oracle's own check set
survives it — `CONFORMANCE-MATRIX.md` §"The pin" carries the full anchor set). A skip counts as a failure. A peer measured on a different set of
checks than its neighbours is not a low-scoring peer, it is an **invalid measurement**, and it gets
quarantined rather than listed in the same column; `tools/check-set-gate.py` enforces that mechanically.

Two commands you'll want:

```sh
tools/tier-status.py                      # where every peer stands vs the current oracle pin
tools/run-cohort-census.sh --tier M1      # re-measure the gating tier (5 peers)
```

**Maintenance tiers** (`tools/peer-tiers.tsv`) govern re-measurement *cadence*, not quality and not
whether a peer may be published. An oracle re-pin is landed when **M1** — `go` `haskell` `lean` `ocaml`
`swift` — is re-run at 0 FAIL. Everything runs before a release.

## Where things live

Three arms, each owning its own status; cross-arm coordination flows through `research/`.

| Arm | Owns | Path |
|---|---|---|
| **protocol-generator** | per-language full-peer generation, profiles, per-peer status | `protocol-generator/<lang>/` |
| **ffi-generator** | FFI binding generation — the codec C-ABI first | `ffi-generator/<shape>/` |
| **research** | landscape, evaluations, diagnostics, stewardship, escalation | `research/` |

Each peer holds `src/` (generated source), `profile.toml`, `templates/`, `status/` (phase reports,
`CONFORMANCE-REPORT.{md,json}`, `SPEC-AMBIGUITY-LOG.md`), `reference/` (golden drift files), and
`run-s4.sh`. Shared, language-agnostic material is in `protocol-generator/shared/` — the pinned spec
snapshot and test vectors, the lifecycle prompts, and the cross-cutting output: `findings/` (the spec
findings routed to architecture), `syntheses/` (the convergence analysis and the red-team review of our
own claims), `evaluations/` (the paradigm-frontier verdicts) and `diagnostics/`.

The **codec C-ABI** (`ffi-generator/c-abi/spec/`) is a language-agnostic contract with interchangeable
implementations — `entity-core-codec-ffi-{rust,c}`, both building the same `libentitycore_codec` +
`entitycore_codec.h`. Seventeen substrates that cannot reach canonical CBOR + Ed25519 in-language consume
it; native-codec languages cross-check against it. It is what makes the long tail of the language
landscape reachable at all.

Plus `containers/` (per-toolchain Podman images), `tools/` (the census, the pin tooling, and the
read-only gates `make lint` runs), `skills/entity-rosetta/`, and
[`docs/agents/memory/`](docs/agents/memory/INDEX.md) (every durable finding this work has earned,
filed by symptom). CI is **per peer**, at `protocol-generator/<lang>/.github/workflows/` where a peer
has it — 15 of 46 do, and the other 31 are measured identically, just not on a hosted runner.
Release is not in this repo at all ([ADR-0031]); `ops/README.md` says where each actually lives.

**Out of scope:** standard-extension implementations (TREE, CONTENT, IDENTITY, ATTESTATION, QUORUM,
REGISTRY, RELAY). The community installs those atop a generated peer.

## The spec and the vectors

The two inputs everything is generated against are co-versioned and **arch-authored** — operators never
hand-edit them. Each `<version>/` directory is immutable once stamped; an amendment lands as a new
subdirectory, never an in-place edit.

| Input | Path |
|---|---|
| **The spec** — 3 normative files, the conformance-suite document, plus the channel bindings | `protocol-generator/shared/spec-data/v0.8.4.15/` (the one current text; `v0.8.4.11` is kept while the lower tiers catch up to it, `v0.8.0` only because the codec C-ABI contract cites into it, and `v0.8.2.11` because one conformance tool is derived from it) |
| **Conformance / diagnostic vectors** — ECF codec, crypto-agility, type-registry corpora | `protocol-generator/shared/test-vectors/{ecf-conformance,crypto-agility,type-registry}/` |

The spec snapshot is a verbatim, byte-for-byte, SHA-256-pinned copy with provenance in its own
`MANIFEST.md`; `make lint` verifies the pins.

**A vector corpus is identified by its NAME, never by a version stamp** — one directory per corpus,
named for what it tests, artifacts with no `-v1` suffix, and a `CHANGELOG.md` in place of a version
integer. A conformance citation names `(spec-version, corpus-name, artifact sha256)`. The first two
corpora are byte-identical vendors of architecture's canonical fixtures; `type-registry/` is
**derived** rather than vendored — it is harvested from the reference implementation as a drift
target, not a normative pin, and says so in its own changelog.

## Conformance state, honestly

The cohort is measured at **three** pins, by the tier policy: tier M1 (5 peers) at the current
1095-check set `80f570c5…`, against the spec snapshot `v0.8.4.15`, 0-FAIL outside thirteen checks (fourteen at `go`) for proposals that text does not yet contain, each declared by name (measured 2026-12-21). Ten of them are the delegated-mint rule the specification has since folded at `0.8.4.18`, which is built next. At this set two rulings on the `0.8.4.15` text are built: a malformed `deliver_token` is refused with the other declared members, and an identity naming no key type answers `401` or `403` rather than `400 unsupported_key_type`. Earlier, from 2026-12-10, the 1083-check set `b35e97eb…` against `v0.8.4.15`, 0-FAIL outside ten declared checks; `java`, `python`, `rust` and `c` are still measured there. `v0.8.4.15` is `v0.8.4.13` with an unsupported key type refused at the author and the granter, and the open-connection-only dispatch rule removed. Earlier, from 2026-12-09, the then-current 1059-check set `c9e73748…` against `v0.8.4.13`, which folds into the `0.8.4` release the amendments on what a withdrawal
reaches, what a fresh token revokes, which peer a path grant is scoped to, that every link of a capability chain is a capability token, the order of a request's authorization tests, one definition per type, the type handler's `validate` types, a dispatch that may only travel over an open connection, the handler type's `expression`, and the order of a capability chain's passes (measured 2026-12-09; the three opt-in checks for the open-connection rule are not in the set, because the harness cannot yet drive them at a core-only peer; earlier, from 2026-12-08, the 1044-check set `d69f55d0…` against `v0.8.4.11`, re-measured 2026-12-08 at an oracle corrected so that five checks can fail what they name, two checks added: a pattern that matches nothing refused in any grant entry, bare listing entries, each core type exactly as defined, and a cut frame answered by how it was cut; earlier that day at the then-current 1042-check set `1e33e6ce…`, at an oracle that required those types where the handler is registered, the same 1042 checks; earlier that day against `v0.8.4.10`, after two fixes, no check moving; first measured 2026-12-07, with the session in the core profile; the
then-current 1040-check set `bfafe19e…` earlier that day, without the last; the then-current 1033-check set `65b94fde…` earlier that day, without the last; the then-current 1028-check set
`920cb19d…`, against `v0.8.4` plus the final draft of one proposed amendment on what a peer answers before a connection is
authenticated, held from 2026-12-02; that amendment's previous draft held at the then-current 1027-check set `55ee5835…` earlier that day; the then-current
1015-check set `3b589ba1…` against `v0.8.4` held earlier that day, and the same set measured `v0.8.3.41` plus the three proposed amendments `0.8.4` folds on 2026-12-01,
at the same breakdown; the then-current 967-check set `2682128b…`
against `v0.8.3.39` held from 2026-11-27, the 952-check set `b1f8607f…` against `v0.8.3.33` plus two proposed amendments held from 2026-11-19, the 956-check set `9ef5f46b…` held from 2026-11-12, the 942-check set `1634746f…` held from 2026-11-03, of which four passes measured nothing, the 939-check set `1d8f974a…` held from 2026-11-01, the 928-check set `3eba062a…` held from 2026-10-26, the 912-check set `23552437…` held from 2026-10-21, the 911-check set `96437c8d…` held from 2026-10-20, the 905-check set `cfc73bc1…` held from 2026-10-18, the 900-check set `eb9585af…` held earlier that day, the 889-check set `c8214dbe…` held from 2026-10-17, the 881-check set `d2237b05…` held from 2026-10-16, the 862-check set `f216c639…` held from 2026-10-15, the 856-check set `efd636b8…` held from 2026-10-13, the 828-check set `95578d3d…` held earlier that day, and the 798-check set `8c590c56…` against `v0.8.3.23` held from 2026-10-05), and the other
37 at the retired 778-check set `7aa6f3de…`, against `v0.8.2.11` (2026-09-08). Every row is a fresh
measurement at the pin it names, and no row is compared across pins:

> **Two pins move independently here, and a reader outside this repo cannot tell them apart from a
> version string alone.** `v0.8.3.29` (M1) and `v0.8.2.11` (the rest) are what the *conformance oracle* measures against;
> `tools/peer-tiers.tsv`'s `spec_pin` column is the revision each peer's *source* has been swept to,
> currently `0.8.3.29` on tier M1, `0.8.2.31` on the 41 others. A peer can implement a rule the pinned oracle has no vector for — that is
> most of what the `0.8.2.x` arc has been — so the source pin runs ahead of the measurement pin by
> design, and a conformance number is only ever a claim about the second one.

- **46 of 46 peers pass `--profile core` 0-FAIL, at two pins.** Tier M1 is built to spec 0.8.3.29,
  where every connection is an encrypted session over one of three channel bindings (`ecs`, `tls13`,
  `plain`; all five serve all three, and every ordered pair interoperates on each), and is measured in
  session mode at the 912-check set (2026-10-21): **0F on all five**. M2 (8/8), M3 (13/13), probes 18/18 and exploratory 2/2 are
  0-FAIL at the retired 778-check set (2026-09-08) and still speak the pre-session protocol, so they
  cannot connect to a 0.8.3.26-or-later peer (`CONFORMANCE-MATRIX.md` footnote ¹⁵). Every peer in
  the tree is measured, with no exclusions, and every committed per-peer report is at the same pin the
  matrix publishes for it.
- **The 756th check — added at the pin two flips before this one — was a privilege escalation, and
  five peers were live to it.** An inbound EXECUTE
  naming *another* peer's namespace must be refused on the address, before any handler is resolved
  (§1.4 / §6.5 step 3). Four peers instead stripped the foreign peer id, resolved their own handler
  at what was left, and let the caller's grant authorize it — status **200**. A fifth refused, but
  only by resolving locally and then failing the authorization check, which is the same defect with
  a luckier outcome. All five now answer `400 invalid_request` at canonicalization.
- **`cobol` was 30F, and 24 of those were a cascade behind one memory-safety defect** — an unchecked
  copy of wire data into a fixed field, which hardened libc turned into a process kill. The peer
  died on a 16 KiB `tree.put` and every later check reported connection-refused. Bounding the three
  such copies, then fixing the five real defects underneath, took it to 0-FAIL.
- **The three ISA peers were quarantined as INVALID MEASUREMENTS for a diagnosis that was wrong.**
  Filed for months under a "connection-pressure family", the actual cause was a §4.9(c) silent drop:
  the op-routing ladder compares an operation's *length* before its bytes, `ping` collides with
  `echo` at length 4, and that branch answered nothing at all. Every connection-churn cycle ends
  with a `ping`, so every cycle burned the caller's full 20 s read deadline until the suite's budget
  expired and nine categories never ran. `concurrency` went from 599 s to 1.1 s. **A silent drop is
  billed to the caller, so it presents as the peer being slow rather than wrong** — which is why
  five investigations of the peer's health all found a healthy peer.
- **`wasm-wat`** was the last peer the propagation had not reached, and its failures turned out not
  to be the CAP feature at all: the hand-authored WebAssembly peer had **no §5.5 delegation chain**,
  so a delegated capability was refused two gates before the mint was reached, and about ten
  `security` chain vectors were passing *because* of that refusal rather than because of anything
  they test. The chain walk, §5.5a canonicalization, §5.6 attenuation, delegation caveats and §3.6
  K-of-N landed 2026-08-29; it is 0-FAIL. It then became the reference for the same gap in all three
  ISA peers. *(`turbowarp`, the block-interpreter probe, took the ordinary CAP fix the same day.)*
- **`apl` was never unmeasurable, and the label had outlived its reason by three days.** It was
  carried as "upstream-blocked" on the claim that GNU had deleted `apl-1.9.tar.gz`. GNU had
  *reorganized* the download tree into per-version subdirectories; the tarball answers HTTP 200
  today. The container had already been moved to APL 2.0 and **built successfully on 2026-08-28** —
  nobody re-ran the peer against it. One harness invocation produced a valid 755-check measurement
  in 109 s. The 8 failures it exposed were closed the same session, and **seven of the eight were
  cohort defect classes this peer had sat out** — including the §6.2 register guard that had reached
  44 of 45 peers on 2026-08-17. An exclusion is a claim with an expiry date; this one was enforced
  by the very tool that would have disproved it.

**The failures were never regressions — they were a feature nobody had implemented.** §5.6's
MIN_DEFINED temporal ceiling (a minted capability's lifetime must be clamped by the caller's expiry
and the policy's `ttl_ms`) was absent in every peer: `mintToken` set no `expires_at` at all, and no
conformance vector exercised it until this pin. Fixing M1 also turned up a **fail-open** —
`go`/`haskell`/`ocaml` *honored* a capability whose `expires_at` was negative — and a §6.3 rule every
peer was breaking: a rejected frame is owed a `400 non_canonical_ecf`, not silence.

**The fix shape did not vary across thirty-seven languages** — roughly 200 lines over five or six
files, in the same five places every time — and that invariance is the strongest evidence the spec
reading is right, rather than merely that the tests pass. Two peers turned out to be carrying more
than the CAP trio, and both were found the same way: **fixing a wrong denial made the FAIL count go
UP, and the new failures were the truth.** `sql` went 2F → 7F → 0F once a scope-canonicalization bug
stopped standing in for two authorization checks it had never implemented.

> **The honest one-line summary: all 46 peers in the tree are publishable today.** "No green report
> → no publish" is unchanged and now withholds nothing. **Read that as a statement about the wire,
> not about the peers.** These 46 share a generation lineage and pass one author's vectors at one pinned check
> set: cohort-consistent, not independent convergence. One row carries a disclosed gap behind its
> 0-FAIL verdict — `cobol` cannot accept two of the concurrency probes' payloads — named in
> `CONFORMANCE-MATRIX.md` rather than left to be found. The ISA trio's extension type-vocabulary
> over-publication, disclosed here until 2026-08-30, is **closed**; the fix *lowered* those three
> peers' pass counts by 282, which is the correct direction for a scope violation the oracle scores
> matched-if-present. That file is authoritative: its banner carries the full accounting, §1a the
> retracted invalid-measurement diagnosis, §1b the cascade.

### On the word "independent"

Read this before citing a peer count anywhere.

These peers are **keystone-*generated***. They share a generation lineage, and most FFI-hybrid ones share
a single codec `.so`. They are **not** 46 independently-authored code bases and we do not claim they are.
A cohort of generated peers all passing one author's vectors is **cohort-consistent, not independent
convergence**.

What *is* real and load-bearing is **spec-forced convergence**: dozens of substrates with different
integer widths, float models, crypto stacks, string models, and concurrency runtimes each converge on the
*same* conformance fixed point. That is strong evidence the spec is unambiguous on the tested surface —
but it is convergence on a shared spec via a shared generator, not independent authorship.

The genuinely independent code bases are the ground-up sibling repos `entity-core-{go,rust,py}`, built
without the generator. (Confusingly, keystone *also* ships clean-room Go/Rust/Python peers — "clean-room"
there means the generator never opened the hand-written sibling, i.e. independence *of generation*. Still
generated, still shared lineage.)

## Adding a peer

**New peers are welcome, and the set is not finished.** We are collecting *forms*, not languages — a peer
earns its place by forcing the protocol through a shape no existing peer forced it through.
[`research/PEER-ATLAS.md`](research/PEER-ATLAS.md) §6 spells out what we would most like to see: new
computational models, unusual runtimes and platforms, and especially **substrates that lack a primitive
everything else assumes**.

That said — if you want a peer in your language simply because it's your language, that is a good enough
reason and the generator exists for exactly that. Just know it will likely corroborate rather than
discover, and that's fine.

To propose one, open an issue naming the substrate and, most usefully, **which axis you think it varies**.
See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the DCO sign-off requirement — contributions are Apache-2.0,
AI use is welcome and unrestricted, and the gate is an accountable human plus the quality bar.

## Background

This repo is the operational descendant of architecture's peer-generator and repo-setup explorations —
the *why* (scope, the FFI-vs-native-vs-hybrid choice, the cross-language matrix) and the *how* (this
repo's structure, its standards, and the hand-off boundary).

## License

Apache-2.0 ([`LICENSE`](LICENSE)) for the generator and its outputs by default; a per-language profile may
set a different license per its ecosystem norm. Spec text is licensed separately.

---

## Supporting the project

This project is developed in the open. If it's useful to you, the best support is to use it, report
issues, and contribute back — see [`CONTRIBUTING.md`](CONTRIBUTING.md).

To support the work directly, see the project's funding page.
