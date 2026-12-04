# TurboWarp/Scratch — spec ambiguity / finding log

Peer #32. Log candidate findings here; route real spec findings to `research/stewardship/
SPEC-FINDINGS-LOG.md`.

## A-NR-transport (matured here) — the conformance apparatus assumes TCP + a dedicated process

Opened in the Node-RED log as the parked question. **TurboWarp answers it:** a sandboxed visual
peer can open a WebSocket but **cannot** `listen` on TCP or be dialed by the TCP oracle — so it
**cannot be oracle-gated without a WebSocket↔TCP bridge**. This is a concrete datum that the
`validate-peer` apparatus (and every `run-s4.sh`) is coupled to **TCP + a dedicated OS process**;
transports that are equally valid at the §1.6 framing layer (WebSocket) are not directly gate-able.
Not a wire-core defect — the §1.6 framing is transport-agnostic — but a real observation about the
*tooling's* TCP assumption. Mitigation (buildable): the WS↔TCP multiplexing bridge (profile
`[conformance].bridge`). Resolution: **documented scope** — TurboWarp is visualization-first;
oracle-gating is optional via the bridge.

**Status:** matured (was parked from Node-RED); documented as a tooling-coupling observation, not
routed to arch as a wire finding.

## A-TW-throughput (expected, carry from A-NR-throughput)

The Node-RED throughput boundary (event-loop saturation under §6.11 sustained load) is expected to
**recur and worsen** on TurboWarp: the Scratch VM steps blocks on a frame loop (30/60 fps by
default; TurboWarp can uncap), adding per-operation overhead well above Node-RED's. If the oracle
gate is pursued via the bridge, expect `t2_*` (and possibly more) to FAIL for the same
substrate-throughput reason. Pre-registered here so it's a confirmation, not a surprise.

**Status:** predicted; confirm/deny at S4 only if the bridge path is built.

## A-TW-pd2-canvas — the one authorization decision that is NOT on the canvas

Opened 2026-09-28 by the `0.8.2.25 → 0.8.2.31` sweep. Not a spec ambiguity — a **substrate /
authoring-boundary** finding, logged here because it is the kind of gap this peer exists to surface.

This peer's thesis is that the protocol's branching lives on the canvas and only the things Scratch
physically cannot express (sockets, bytes, maps, crypto) sit behind the `ecutils` seam. The §5.2
permission check honours that: `g_perm` is a visible `if` with its own `403 capability_denied`
terminal. **§1.4's PD-2 gate does not.** `system/validate/dispatch-outbound` has no `route(...)` arm
in the dispatch spine, so it falls through to `run handler body` and its entire authorization
decision — the four-dimension check against the handler's own grant, the target-minted credential's
Dimension-4 relaxation, the 403 — happens inside the delegated TypeScript handler where no block
shows it.

**Two readings, and the sweep took the second deliberately.**

1. *Author it.* §1.4's gate is an authorization decision, and every other one is on the canvas. It
   is expressible: a guard ladder over two new seam blocks (a relaxation-verdict reporter and a
   four-dimension Boolean), which is the same shape `pathPermits` / `capabilityPermits` already take.
2. *Leave it where it runs, and TEST it there.* The sweep recipe's R5 warns that re-resolving the
   handler grant *"invites the two to drift"* and R7 says *"parameterize; do not fork"* — a canvas
   copy of the gate is a second reading of the same rule, on the one axis this peer does not gate
   (the block interpreter is not the tracked-census path). A second reading that nothing measures is
   how a gate starts lying.

Taken: (2), plus `src/test/pd2.test.mjs` behind a tested exit code and a pass-count floor in
`run-s3.sh`. **The gap is real and stays open**; what is closed is the possibility of the gate
silently disappearing. (1) remains the right end state for a visualization-first peer and is the
natural next canvas increment — it needs the two seam blocks and a `.sb3` rebuild, which is why it
was not folded into a sweep that could not rebuild the artifact.

**Status:** open, documented, not routed to arch (no spec content — this is about where THIS peer
draws its authored/delegated line).

## (S1 exits clean — visualization-first GO; transport crux resolved with a default + optional path)
