# Phase S3 — Peer machinery

> Loaded by `/entity-rosetta <lang> --phase peer` or as third phase of full `/entity-rosetta <lang>`.

## Objective

Build the peer machinery of `entity-core-protocol-<lang>` on top of the S2 codec: everything the pinned spec
requires of a core peer, as listed in your `status/CHECKLIST.md` (see `PROMPT-CONSTANTS.md` — the checklist is
derived from the spec, not from this file).

## Build order — structural, and it does not change with a revision

The spec's layers, bottom up. Read each layer's sections in the pinned snapshot as you reach it.

| Layer | What it is | Why it is built in this order |
|---|---|---|
| **Transport** | Listener + dialer, framing, connection lifecycle | everything rides on it |
| **Secure channel** | The mandatory channel binding every connection runs over (the S2 crypto core, plus its handshake, record framing, and refusal/close behaviour) | **every message the oracle sends arrives through it** — until it works, every other check reads red. If the spec defines an unencrypted binding a peer may opt into for testing, implement it too and use it to make progress on the layers above while the channel is unfinished; never make it a fallback |
| **Messages** | The protocol's message types, request correlation, out-of-order replies, per-request transport errors | the dispatcher's input |
| **Connection establishment** | Whatever the spec defines after the channel is up (identification, authentication, admission) | gates every request |
| **Capabilities** | Token shape, chain walk, signature verification, attenuation, expiry, revocation, the authority boundary | every request is judged here |
| **Handlers + dispatch** | The handler interface contract, registration, resolution, the core handlers the spec requires | actual domain handlers are community-installed |
| **Store + processor** | Content-addressed store (in-memory is enough), processor loop | under the handlers |

## What you do NOT implement

- Any standard extension (TREE, CONTENT, IDENTITY-as-extension, ATTESTATION, QUORUM, REGISTRY, RELAY, GROUP, ROLE,
  ENCRYPTION, GC, BRIDGE-HTTP, COMPUTE, SUBSCRIPTION, CONTINUATION, REVISION, INBOX, DURABILITY, DISCOVERY)
- Concrete domain handlers (`local/files`, `local/processes`, …)
- The standard-peer composition (which extensions are bundled — community decision)

## Idiom rules per profile

The peer surface is where idiom matters most. Per the profile:
- Async or sync? E.g. `async Task` on .NET, callbacks on Node, `async fn` in Rust, threads in Java
- Error model: throw vs Result vs Either
- Concurrency primitive: tasks, goroutines, threads, futures, actors
- Hosting pattern: dependency injection, plain functions, builder pattern

If the profile's idiom guidance is silent on a question, log it in the ambiguity log and pick a reasonable default — flag it as a profile-gap candidate.

## Host flags (keystone convention, not protocol)

The peer host takes `--port`, `--name NAME` (identity from `~/.entity/peers/NAME/keypair`), and `--validate`
(enables the spec's conformance handlers; **off by default**). Match an existing peer's `run-s4.sh` for the exact
launch line.

## Smoke runner

Write a smoke runner that:
1. Boots a `entity-core-protocol-<lang>` peer on a localhost port
2. Boots the reference peer (`output/s4-oracles/entity-peer`, pulled into the container)
3. Completes the spec's connection establishment **in both directions**, over the mandatory channel
4. Sends a request to a path no handler serves and checks the answer the spec prescribes for that case
5. Confirms reply correlation for out-of-order replies
6. Tears down cleanly

Smoke runner passing means the peer can talk to the network at the wire level. Conformance details come in S4.

## Lessons that hold across revisions (read before building)

These are about **runtimes and failure classes**, not protocol text — every cohort peer hit them. Where one
mentions a protocol rule, the spec states the rule; this only says where peers went wrong.

- **Bug classes from the reference implementations:** `research/diagnostics/conformance-invariants.md` **N5–N8**
  — preserve an envelope's included material on both request and result side (N5); dispatch inbound requests
  concurrently with your own outbound ones (N6); reentrant transport with request-id demux (N7); a capability
  verdict is deterministic (N8). Enforce at design time, not at S4.
- **Store safety under concurrent dispatch.** A data race that crashes is a failure. Pick the idiom that makes
  safety structural: actor/mailbox (Swift, Elixir), STM (Haskell), RW-lock / sharded / single-writer (Zig,
  Common Lisp, Go). That choice belongs in the profile.
- **Under load: stay responsive, bound resources, deliver-or-signal, never silently drop, never crash.**
- **Resource bounds are finite and declared.** Enforce the spec's payload and chain-depth bounds, refuse with the
  codes the spec names, and keep serving after every refusal. **Check a structural limit before any per-link
  authorization walk** (a chain too deep is a structural refusal, not an authorization one; the spec says which
  code) — the one bound every peer in the cohort got wrong the first time.
- **Never run blocking syscalls (`read`/`accept`/…) on a bounded cooperative pool** — it starves the pool (Swift's
  structured-concurrency pool stalled on `read()` for 60 s; fixed by moving blocking I/O to dedicated OS threads).
  If the runtime's default executor is a small cooperative pool, the profile MUST say where blocking I/O runs.
- **Set `TCP_NODELAY`** on raw-socket peers.
- **Refusal order is observable.** Where the spec states the order in which a request's problems are judged,
  the code that answers depends on it; build the order as one function, not as checks scattered across layers.

## Phase output

- `protocol-generator/<lang>/src/` filled in with peer modules per the profile's layout
- `protocol-generator/<lang>/src/<smoke-runner>` — runs the smoke scenario
- `protocol-generator/<lang>/status/PHASE-S3.md` — phase summary
- `protocol-generator/<lang>/status/CHECKLIST.md` — every item marked built / not yet / not applicable
- `protocol-generator/<lang>/status/SPEC-AMBIGUITY-LOG.md` — updated

## Phase exit criteria

Smoke runner green; peer compiles cleanly; idiom-level review done (the code reads as `<lang>` code, not transpiled).
