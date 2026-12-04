# Changelog — entity-core-protocol-turbowarp

Versions track peer maturity, not the spec (spec surface: entity-core v0.8.0 / V8).

## [Unreleased]

### Security — the default seed grant is the discovery floor (2026-11-06)
- Both browser extensions now run the conformant seed policy, with the conformance handlers off. Open grants and
  `validate` are opt-in (`EC_DEBUG_OPEN_GRANTS=1` / `EC_VALIDATE=1` under node, or the same names as page
  globals). Before this, both were always on in a browser. `harness/run-blocks.mjs` opts in explicitly.

### Measured — the sweep holds at the 778 set, and the block path no longer drops a request

- **First execution of the sweep's 57 PD-2 cases (2026-10-25): 57/57.** Two plants into the
  inherited `checkOutboundSubDispatch` each reddened their named rows: dropping Dimension 2 → the
  D2 bypass, the R10/R13 wire bypass and the seam row; Dimension 4 relaxing unconditionally → 10
  rows, including the self-minted (C4) and wrong-`peers` (C16) rows. Census at the retired 778
  set: `778 · 335P/336W/0F/107S`, 0 of 778 severities moved against the pre-sweep report.
- **Fixed: `runHandlerBody` swallowed every exception and returned `""`**, and `sendResponse("")`
  returns silently — so on the block path a throwing handler produced no response at all, which
  is §4.11's silent drop. The node harness and the parent dispatcher answer `500 internal_error`
  for the same input; the block path now does too. A 58th PD-2 case (`params` with no `target`)
  was red before the fix and is green after it; the floor is 58. The census does not reach this
  path, and its numbers did not move.
- **The R7 root check was only half measured — four third-party-mint cases added, floor 58 →
  62.** Planting, in the inherited `verifyCapabilityChain`, a foreign-frame root check that
  refuses only a LOCAL granter (instead of requiring the TARGET) left all 58 cases green: every
  fixture was target-, self- or quorum-minted, and the self-minted C4 row catches only the
  cruder "accept any foreign root" plant. New: a credential minted by a third peer, granted to
  us, no `peers` scope — it verifies in its minter's frame and relaxes D4 for its minter
  (antecedents), and is refused in the target's frame and relaxes nothing for the target, `403`
  with no outbound call (rules). Under both plants the rule rows turn red and the antecedents
  stay green. The relaxation-scope plants (the credential's own `peers` ignored, either side of
  the gate) were already caught by the C16 D4 row and the wrong-`peers` end-to-end row. Tests
  only; the inherited engine source was restored byte-for-byte and `dist` rebuilt from it.
- **Kept, decided:** the sweep's `EC_DEBUG_OPEN_GRANTS` hunk (default on). The measured
  configuration stays byte-identical and `ec-peer-node.js` already carries the same switch, so
  dropping it would make the two harnesses differ for no gain.

### Swept `0.8.2.25` → `0.8.2.31` — §1.4's PD-2 gate on the outbound sub-dispatch seam

**Nothing about the peer's wire behaviour changed, and that is the finding, not a shortcut.**
This peer loads the TypeScript peer's compiled capability/dispatch surface through
`extension/ec-core-browser.js`, and `typescript` is swept — so all fifteen behavioural rules of
the sweep (the plural reentry carriers and the singular fallback, the all-or-none triple,
`peerRelativeOf`'s conditional strip, `grantPathFor`'s spelling tolerance, the fail-closed
own-grant resolution, the merged in-band bundle, the root-parameterized chain walk, the K-of-N
root refused in a foreign frame, the Dimension-4 relaxation, the four-dimension gate, the
connection-remote `target_peer` fallback, the null-not-empty ambient authority, the narrow
scaffold grant and the `403 capability_denied`) were already present **by construction**.

**What was missing was the only rule this peer actually owns: the gate that measures them.**

### Added
- **`src/test/pd2.test.mjs`** — 57 driven cases for §1.4's PD-2 gate. Not a grep and not a
  census: §6.8 says the defect the gate closes is WIRE-INVISIBLE, the oracle's
  `dispatch_outbound_*` checks are not evidence for it, `tools/arc-probe` files the arm under
  `notDriven`, and nothing in the then-current 778-check set drives the discriminating input —
  *a valid credential presented to a handler whose own grant does not cover the request*, which
  this file drives twice (through the handler, and through this peer's own `run handler body`
  seam). Every refusal row is paired with an antecedent, so *"refuses everything"* cannot pass.
  Carries the sweep recipe's field corrections in place: C1 (R3's discriminating input is an
  ABSOLUTE non-peer-id first segment; the suggested test is inert and is kept only as a labelled
  shape check), C2/C12/C16 (one BYPASS row per dimension, four, with the handler pattern and the
  resource target decoupled, as direct predicate calls; Dimension 4's row is a valid
  target-minted credential whose `peers` scope does not name the target — ambient is a separate
  case), C3 (the quorum antecedent is the plant: the frame test is the only thing left refusing
  the foreign-frame case, and the fixture names local *and* target among the signers), C4 (R9
  clause 2 is driven with a SELF-minted credential), C6 (the malformed-array case carries one
  good member and one bad one), C11 (the scaffold grant is asserted by VALUE, not by length) and
  C15 (the §5.2 401 unresolvable-grantee carve-out is tested to stay contained — `F89`'s shape).
- **`run-s3.sh` step `[2/3]`** — runs that test with BOTH mechanisms sweep-recipe correction C10
  requires: a **tested exit code** (via `PIPESTATUS`, because `| tee` would otherwise report
  tee's status) *and* a **pass-count floor**. The first catches a test that breaks; only the
  second catches a test that is deleted. A missing count line is red too.
- `npm run test:pd2` for running it directly.

### Changed
- `ec-utils-extension.js`'s `debugOpenGrants` is read from `EC_DEBUG_OPEN_GRANTS` instead of
  being hardcoded — **ON by default, so the launched configuration is unchanged** and every
  measurement so far remains comparable. Same measurability fix `harness/ec-peer-node.js`
  already carries: a grant configuration frozen in source is invisible to the probes that make
  exactly one edit to a harness.

### Fixed (documentation)
- `src/BLOCK-DESIGN.md` claimed `run handler body` was reached by *"nothing in the core
  surface"*. **False**: `system/validate/dispatch-outbound` resolves through the §6.6 walk, has
  no `route(...)` arm in the spine, and hits the catch-all on every PD-2 request. Withdrawn and
  replaced with the standing boundary, logged as `A-TW-pd2-canvas`.

### Known limitations
- **§1.4's PD-2 gate is delegated, not authored on the canvas** — the one authorization decision
  in this peer that no block shows, while §5.2's sits right above it as a visible guard. Logged
  as `A-TW-pd2-canvas`; deliberately not folded into this sweep (R5/R7: a canvas copy of the gate
  is a fork of the gate, on the axis this peer does not gate).
- **Nothing here was executed.** The test, the floor and the harness step are written and read
  against `typescript`'s sources and the finished sibling peers; no container, build or test was
  run. The peer's tracked `778 · 0F` report is untouched and is still the pre-sweep measurement.

## [0.1.0-pre] — 2026-07-13

First cut of the TurboWarp/Scratch visual-blocks peer (#32). **Experimental
visualization-first probe** — runs + correctness-complete via the bridge, but not gate-green
(throughput boundary below); not published.

### Added
- **Browser bundle** (`extension/ec-core-browser.js` → esbuild IIFE): the pure-JS surface of the
  TS peer (codec, model, identity, capability, store, emit, types, dispatch), self-contained, zero
  `node:` deps. The delegated core, runnable in a sandbox.
- **WS↔TCP bridge** (`bridge/ws-tcp-bridge.js`): makes the sandboxed peer oracle-reachable
  (LISTENs on TCP for the oracle, relays to the peer over one multiplexed WebSocket).
- **Custom extension** (`extension/ec-turbowarp-extension.js` → `dist/entitycore.js`, self-contained):
  loadable in TurboWarp; 10 blocks (connect + reporters + a "when protocol event" hat). Owns the
  WebSocket transport + §1.6 framing + delegated §6.5 dispatch; exposes observable state.
- **Stage project** (`project/entity-core-peer.sb3`, committed + openable; builder
  `project/build-sb3.mjs`): a Scratch 3.0 project that visualizes the peer live on the stage
  (peer id, connection counts, last path/status, a dispatch heartbeat).
- **`run-viz.sh`** (serve extension + bridge for the editor) and **`run-s4.sh`** (oracle gate via
  the bridge). `BLOCK-DESIGN.md` narrates the stage.
- Conformance via the bridge @ `cc1970f`: connectivity **22/22** (proven with the real extension
  code); full `--profile core` **249 P / 293 W / 2 F / 101 S** — identical to Node-RED.

### Known limitations
- **A-TW-throughput** (documented): the 2 FAILs are §6.11 sustained-load/churn robustness; they
  pass standalone and fail only under the full-suite marathon. The lean harness hits the same wall
  as Node-RED → it's the shared delegated engine's sustained-load behavior (engine-level), not a
  per-runtime artifact. Not a correctness defect, not memory-bound.
- Vanilla Scratch (no unsandboxed JS extensions) would need a heavier delegation story — future #33.
- Rich stage art / broadcast-style handler blocks — natural in-editor polish.
