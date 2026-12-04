# Changelog — entity-core-protocol-apl

All notable changes to this peer. Format loosely follows Keep a Changelog; versions track
the Entity Core protocol spec version explicitly.

## [Unreleased]

### `0.8.2.25` → `0.8.2.31` sweep — §1.4's PD-2 gate on the outbound sub-dispatch seam

The arc is one mechanism, not eleven changes: `check_permission` on all four dimensions
against the EXECUTING HANDLER'S OWN GRANT before a locally-originated sub-dispatch leaves the
peer (§1.4, §6.8), plus the two things that make it non-vacuous (§6.8's narrow scaffold grant)
and drivable (§7a.1's plural credential carriers).

- **`src/capability.apl`** — `CapPeerRelativeOf` (§1.4's three uri spellings → the
  peer-relative path, stripping a first segment ONLY when it is a peer-id); `CapGrantPathFor`
  (the §6.8 own-grant key, tolerant of either pattern spelling); `VerifyChain` split into a
  delegating wrapper over `VerifyChainRootedAt`, parameterized by the expected ROOT granter,
  with a K-of-N root REFUSED OUTRIGHT in a foreign frame (a quorum is a group's authority, not
  the target's sole decision); `CapTargetMintedRelaxation` (what Dimension 4 relaxes to,
  fail-closed on every clause, returning the pair); `CapCheckOutboundSubDispatch` (the gate).
- **`src/peer.apl`** — the `dispatch-outbound` handler reads the credential carriers as ARRAYS
  with the singular spelling as an array of one, treats the triple as ALL-OR-NONE
  (`400 invalid_params` on a partial set, and the AMBIENT arm is now reachable), resolves its
  own grant and fails CLOSED when it is absent, merges the in-band credential bundle for chain
  verification, derives `target_peer` from the uri with the connection's authenticated remote
  as the fallback, runs the gate, and surfaces a refusal as **`403 capability_denied`** (never
  a transport-class code). `OwnGrantsFor` gives `system/validate/dispatch-outbound` a NARROW
  own grant (`echo` on `system/validate/echo`, `peers` deliberately ABSENT) and every other
  handler an empty one. Also repaired: the outbound resource target was built from the RAW
  uri, yielding `system/handler/entity://{peer}/…`.
- **`src/ent.apl`** — `EntEntityList`, the array read behind the plural carriers. One member
  that does not decode makes the whole carrier ABSENT, never a silently shorter list.
- **`test/s3_selftest.apl`** — the local PD-2 suite, **the only thing that measures this rule**:
  the defect is wire-invisible (§6.8: both readings produce a well-formed response and differ
  only in which authority was consulted), so no census can substitute. One BYPASS row per
  dimension with the pattern and the resource decoupled; the quorum test carries its local-frame
  antecedent and its single-sig acceptance case; the relaxation's clause 1 is driven by a
  SELF-minted credential, the only fixture on which it is observable. The suite now asserts a
  **check-count floor**, because `make selftest` greps for a marker and a silently dropped test
  function would leave that marker printed.

**No conformance number is claimed for this change.** It has not been built or censused here —
the peer's `spec_pin` moves on the coordinator's census and per-check diff, never on this entry.

### The sweep, executed — first run on GNU APL 2.0 (2026-10-25)

The source above was written by reading alone; this is the first time it ran, and the first
run of this peer on GNU APL 2.0 (the toolchain image was forced off 1.9 when GNU withdrew it).
**No source change was needed** — every gate passed on its first execution:

- S2: corpus `CONFORMANCE: ALL PASS (71/71)` + `UNIT: ALL PASS`.
- S3: `SELFTEST: PASS (97/97)` at a floor of 97 + `SMOKE: PASS (5/5)`.
- S4, executed check set `7aa6f3de0c67…`: **778 · 334P/337W/0F/107S**, not budget-exhausted,
  and **no check's severity moved** (0 of 778) against this peer's pre-sweep measurement on the
  same set. That set drives exactly one check on this seam (`dispatch_outbound_reentry`, the
  positive case), so it is evidence that the gate does not over-deny the legitimate reentry —
  nothing more. The PD-2 rule itself is measured only by the self-test.
- The self-test was shown to have teeth by planting defects one at a time and restoring each:
  deleting the multi-signature-root guard in `VerifyChainRootedAt` reddens exactly the two R8
  rule rows (`R8 (b)` and the quorum-relaxes-nothing row) while both antecedents stay green;
  dropping each of Dimensions 1, 2 and 3 from `CapCheckOutboundSubDispatch` reddens that
  dimension's BYPASS row (Dimension 2 also the live wire bypass); an unconditional
  Dimension-4 relaxation reddens only the D4 row; skipping the absent-`peers` default reddens
  the D4, AMBIENT and wire-ambient rows; removing the relaxation's clause 1 reddens only the
  self-minted discriminator; widening the scaffold grant to `operations = *` reddens the R14
  value row and both D2 bypass rows; and dropping a test function trips the check-count floor.
- `Makefile`'s default `APL_ROOT` now names `/opt/apl-2.0` (the image's `ENV` already did).

### The R7 root-granter comparison was unmeasured — a third-party-mint case added (2026-10-25)

Neutering the root-granter == target comparison in `VerifyChainRootedAt`'s foreign frame
(`rootOk` forced true whenever the root frame is not local) reddened **nothing**: every
fixture was target-, self- or quorum-minted, so no row ever presented a chain minted by a
third peer. Added to `TestTargetMintedRelaxation`: a credential minted by C, granted to us,
no `peers` scope — antecedents (it verifies rooted at C, and relaxes Dimension 4 for target
C) and rules (rooted at target B it is refused, and presented for B it relaxes nothing).
Under the plant the two rule rows turn red and both antecedents stay green. Self-test floor
97 → 101; `SELFTEST: PASS (101/101)`. The relaxation-scope plant (ignore the credential's own
present `peers`) was already caught — helper-side by the EXPLICIT-scope row, gate-side by
the D4 BYPASS row. Tests only; no peer behaviour changed.

## [0.1.0-pre] — 2026-07-12

First pre-release. **Tracks ENTITY-CORE-PROTOCOL v0.8.0 (V8)** (core wire byte-unchanged
across the V7→V8 cutover). Generated by the keystone `/entity-rosetta` pipeline as the
**array / value-model alien-substrate probe** (the array-as-primitive-value axis).

### Conformance

- `validate-peer --profile core` → **682 · 0F @ oracle `cc1970f`** (291 P / 295 W / 0 F /
  96 S), `Result: PASS`. Core-gate fingerprint `8261a033…`. The 96 skips are §9.0 extension
  carve-outs, auto-allowlisted by the profile (no skip counts as a FAIL); the 295 warns are
  non-gating (292 matched-if-present type-vocabulary + a tree path-flex advisory + a
  concurrency no-parallel-speedup informational + a `resource_bounds` SHOULD connection-flood).
- Keystone-generated peer sharing the cohort generation lineage — **cohort-consistent, not
  independent convergence** ([ADR-0012]). No spec-vs-oracle divergence; no arch handoff.
- S2 codec: pinned v0.8.0 ECF corpus **69 / 69** byte-identical.
- S3 peer machinery: offline self-test **18 / 18** + two-peer loopback smoke **5 / 5**.
- **Genuine K-of-N multisig accept-path** (`valid_2of3_peer_signed_accepted` PASS — the peer
  co-signs as its provisioned keypair; not env-skipped, not vacuous).
- §6.13(b) handler-outbound dispatch reentry wired live (`concurrency.t1_2`/`t1_3` PASS);
  §4.9 sustained load + churn PASS under the single-thread serialized reentry pump.

### Codec / crypto

- Pure-APL canonical CBOR **value** codec (the array-model probe): base-conversion (`⊤`/`⊥`
  base-256) + grade (`⍋` length-then-lex key sort) over vectors. The `uint64` tower
  `[2⁶³, 2⁶⁴−1]` carried as an 8-octet big-endian array (never `256⊥`'d into a scalar —
  APL silently promotes `≥2⁶³` to lossy IEEE double, sharper than Fortran's controllable
  signed carrier); mandatory boundary self-test on `{0, 2⁶³−1, 2⁶³, 2⁶⁴−2, 2⁶⁴−1}`.
  f64/f32 bits hand-rolled by arithmetic decomposition (no APL bit-reinterpret primitive);
  hand-rolled f16 + shortest-float ladder.
- Crypto / entity-framing / base58 via `libentitycore_codec` **C-ABI 1.1**, bound through a
  GNU APL **native function** (`⎕FX`) C++ shim (`src/ext/ec_native.cc`). Crypto floor:
  **Ed25519 + SHA-256**. Ed448 / SHA-384 agility deferred (opt-in via C-ABI `ec_ed448_*`).
- Transport is native `⎕FIO` Berkeley sockets — **no C net-shim** (unlike COBOL/Fortran);
  single-thread select-pump, structural §7b store-safety.

### Packaging

- Build: GNU APL 1.9 built from the SHA-256-pinned GNU source tarball (not in fedora dnf) +
  `make` driving the native-fn shim compile. The `.apl` source is interpreted, not compiled.
- `make dist` → `dist/entity-core-protocol-apl-0.1.0-pre.tar.gz` (source distribution: the
  `.apl` workspace + `ec_native.cc` shim source + build recipe).
- No package registry (APL has none mature); publish = a git tag. Registry/tag is an
  operator decision after review — the whole cohort is parked at `0.1.0-pre`.

### Known / deferred

- Ed448 / SHA-384 agility deferred (floor is Ed25519 + SHA-256; no native APL Ed448).
- Durable GNU-APL-1.9 idiom cookbook logged across `A-APL-012…017` (no `:If`/dfn-guard under
  `--script`; niladic dfns eval at load; two `⎕FIO[40]` select bugs worked around;
  `⊃`=disclose-not-first, `≡`=rank-sensitive, `⍺∘≡¨⍵`=DOMAIN, label∥variable=SYNTAX) —
  reusable for any future GNU APL peer / generator run. No spec impact.
