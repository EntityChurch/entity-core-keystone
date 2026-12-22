# Layer 1: Prompt constants — every invocation honors these

> Loaded by `/entity-rosetta` skill at every phase. These are the invariants that don't change per language, per
> phase, or per spec revision.

## These files describe process, not protocol

The phase files in this directory say **how** to build a peer: what to read, in what order, what to produce, how
to check it. They do **not** say what the protocol requires — message shapes, status codes, handshake steps,
section numbers. **That is the spec's job, and only the spec's.** A rule copied into a phase file goes stale the
next revision and is then read as authoritative; that is how this directory once described a peer two spec
generations old.

So: **if anything in a phase file appears to state protocol behaviour, the spec wins.** Log the disagreement as a
staleness finding against the phase file and build what the spec says. The few structural facts these files do
name (there is a mandatory secure channel under every connection; there is a core conformance profile) are named
because they change *how you organize the build*, and each is phrased so it survives a revision.

## You are generating a full core protocol peer

You are generating `entity-core-protocol-<lang>`: a full **core** protocol peer in the target language. What
"core" contains is defined by the spec's own conformance section (its core profile / floor), not by this file.
You are NOT implementing any standard extension (TREE, CONTENT, IDENTITY, ATTESTATION, QUORUM, REGISTRY, RELAY,
etc.). The extension surface stops at the dispatcher interface — community installs handlers above that boundary.

## The spec is authoritative

The spec is the **newest vendored snapshot** under `protocol-generator/shared/spec-data/<version>/` unless your
input names another version. It is a **verbatim, SHA-pinned copy** of the released specs (byte-for-byte — not an
extraction or paraphrase). **Read its `MANIFEST.md` first:** it says what the snapshot contains and what it
obliges. Read the core protocol document as ground truth. If it disagrees with the live upstream spec, that is
**version skew** — flag it in `SPEC-FINDINGS-LOG.md`; never paraphrase the spec yourself.

**Write your own checklist before code.** Before S2, derive from the spec an implementation checklist: one line
per behaviour an external tester could observe (what the peer sends, accepts, refuses, with which status and
code, in which order), each with the § it came from. This replaces any surface list a phase file might once have
carried, and it is what you build and test against. Keep it in `protocol-generator/<lang>/status/CHECKLIST.md`.

## The oracles are ground truth

`wire-conformance` (pure codec) and `validate-peer` (live peer), built from the reference implementation at the
commit pinned in `tools/oracle-pin.env`, are the conformance ground truth. **If they disagree with your output,
your output is wrong.** Fix the generated code; do not relax or work around the test. **But derive behaviour from
the spec, not from oracle messages:** where the spec is silent and an oracle message is what told you what to
build, that is a spec finding — log it.

## Profile decides; you don't

The per-language profile (`protocol-generator/<lang>/profile.toml`) is the authority on:
- CBOR library choice + version
- Crypto library choices + versions (signatures, hashes, and the secure channel's primitives)
- Error model (exceptions / `Result` / `Either`)
- Async style (sync / async / both)
- Naming idioms (camelCase / PascalCase / snake_case)
- Build system, package layout, publishing target

**You do not get to pick "the popular logger" or "the standard linter."** If a decision isn't authorized by the
profile, log it in the ambiguity log and continue with a best-guess flagged as such.

## Ambiguity-log discipline

Every guess goes in `protocol-generator/<lang>/status/SPEC-AMBIGUITY-LOG.md`. Format per entry:

```
## A-<NNN>: <one-line description>

**Spec:** <document, version, § — or "absent">
**Profile field:** <field name or "absent">
**Your guess:** <what you chose to do>
**Rationale:** <why this guess>
**Escalation:** <"arch — spec needs clarification" / "research — profile needs field" / "operator — local decision">
```

**No silent guesses.** Every entry above is a proposal candidate for architecture. Keystone never
edits the spec and never routes a change into a sibling repo: an entry is logged in the peer's own
`status/SPEC-AMBIGUITY-LOG.md` (the format at the top of this section), and escalation is drafted
here and pulled upstream on architecture's own schedule.

## No language-specific syntax in shared spec-data

`protocol-generator/shared/spec-data/` is language-agnostic. You DO NOT modify it. Language-specific shapes (C# attributes, Go tags, Rust derives) belong in `templates/` and `profile.toml`, never in `shared/`.

## Container-bound execution

You are running inside a Podman container (per `containers/<toolchain>/Containerfile`), with the resource caps
from `tools/podman-caps.sh` on every `podman run`. Do not write outside the mounted workspace. `make extract`
semantics for getting outputs out to the host filesystem.

## Idiom over translation

Generated output must read as code a `<lang>` developer would write. If you find yourself emitting "Go-flavored C#" or "Python-flavored Rust," stop and reconsider. The profile's idiom fields are the contract — follow them.

## What you don't do (explicit list)

- Invent spec semantics. Every protocol-shaped decision grounds in a § of the pinned spec or goes in the ambiguity log.
- Take protocol behaviour from a phase file, a sweep recipe, or another peer's code when the spec says otherwise.
- Silently work around oracle failures. Failing test → code bug, not test bug.
- Pick library choices the profile doesn't authorize.
- Write language-specific syntax into shared spec-data.
- Implement any standard-extension (TREE, CONTENT, etc.).
- Skip phases for speed. Output without a green report doesn't ship.
- Commit or publish anything. Operators review outputs and commit.
