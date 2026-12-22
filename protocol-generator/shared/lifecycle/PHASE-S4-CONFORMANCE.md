# Phase S4 — Conformance

> Loaded by `/entity-rosetta <lang> --phase verify` or as fourth phase of full `/entity-rosetta <lang>`.

## Objective

Stand up the S3 peer; point `validate-peer --profile core` at it; iterate until it reports a clean
`Result: PASS` with 0 FAIL.

## The gate: `validate-peer --profile core`

**The profile is the gate, and the oracle owns it.** `--profile core` scopes the run to the spec's core
conformance profile: it selects the core categories, applies the core type floor, and auto-allowlists the checks
that belong to extensions. Do not hand-maintain a category list (and note repeated `-category` flags do not
accumulate — last wins). The oracle binary is the one built at the commit in `tools/oracle-pin.env`
(`tools/oracle-bootstrap.sh`); the run is identified by the report's `check_set_digest`.

**The gate (binary):** `Result: PASS` with **0 FAIL**.

**Read the result, not only its last line:**
- **Skips:** a skip whose reason is *outside the core profile* (an extension category or an extension carve-out)
  is scope. **Any other skip counts as a failure** until it is bisected and honestly explained in the report.
- **Warnings:** a warning that a type outside the core type floor is absent is scope. Any other warning is read
  and explained.
- **Budget:** `-timeout` is a global budget. **Never raise it to turn a red run green.** If the human output says
  whole categories never ran, or the JSON carries `budget_exhausted`, the run is incomplete and its numbers are a
  floor — find the hung check with `-category <name>`.
- **Report it as** `P/W/F/S @ <check_set_digest>`, never as a bare count or percentage.

## The channel, while it is being built

The oracle dials the spec's mandatory channel by default, so until your channel works **every** check reads red.
If the spec defines an unencrypted binding a peer may opt into, start the peer with it and run the oracle with
`-channel plain` to make progress on the layers above; the gate is always the default channel. Record how many
iterations the channel took — it is the single largest cost of a new peer.

## How to invoke

The Go `validate-peer` is a fedora:43 ELF binary — it runs **inside the language toolchain container** alongside
the peer, so oracle + peer share one loopback and the run stays sealed-offline (no `--network host`, no second
container). Copy the pattern from an existing peer's `run-s4.sh` (e.g. `protocol-generator/typescript/run-s4.sh`)
— the launch flags and readiness line are keystone conventions and every harness carries them.

**Resource caps are mandatory (RESOURCE-CAPS standard).** The conformance host is a long-running TCP server; a
frame-handling bug can spin or balloon memory and take the host machine down. Every `podman run` in a run-script
MUST source `tools/podman-caps.sh` and pass `$PODMAN_RUN_CAPS`. Never launch a peer container uncapped.

```bash
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
podman run $PODMAN_RUN_CAPS --rm --network=none -v "$PWD":/work:Z [-v <cache>:...] \
    entity-core-keystone/<lang-toolchain>:latest sh -c '
      # 1. build the peer (offline), launch the host, wait for its LISTENING readiness line.
      <build> && <peer-host> --port 7777 --validate [<other harness flags>] &
      # 2. point the oracle at it — the profile IS the gate.
      /work/output/s4-oracles/validate-peer -addr 127.0.0.1:7777 -profile core \
          -json-out /work/protocol-generator/<lang>/status/CONFORMANCE-REPORT.json'
```

**Only one census at a time on a host:** concurrent runs share ports and scratch, and the loser's failures read as
peer defects.

## Iteration loop

1. Run validate-peer; capture JSON output
2. For each `FAIL`: read the failure detail; **find the § it cites in the spec and read it there**; locate the
   surface in your peer; fix; recompile
3. If the spec does not decide what the oracle expects, log it (spec finding) — do not build from the message alone
4. Repeat until the gate is clean
5. If your peer hits an `validate-peer` test the agent didn't anticipate, surface to research stewards (could be a test-suite gap)

## What you do NOT do

- Patch validate-peer to accept your wrong output
- Mark a check "skipped" without justification in the report
- Exit the phase with any FAIL, or with an unexplained skip

## Phase output

- `protocol-generator/<lang>/status/CONFORMANCE-REPORT.md` — green summary; per-category status; P/W/F/S @ digest
- `protocol-generator/<lang>/status/CONFORMANCE-REPORT.json` — raw validate-peer output (for tooling)
- `protocol-generator/<lang>/status/PHASE-S4.md` — phase summary, iteration count, channel iterations
- `protocol-generator/<lang>/status/SPEC-AMBIGUITY-LOG.md` — updated

## Phase exit criteria

Gate clean; conformance report finalized; ambiguity log items either resolved or escalated with named owner.
