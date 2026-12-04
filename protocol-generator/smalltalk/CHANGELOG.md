# Changelog — entity-core-protocol-smalltalk

All notable changes to this peer. Spec-version tracked literally per the keystone lifecycle
(S5 §Version-pin). Format loosely follows Keep a Changelog.

> **Version note:** Pharo/Smalltalk has no binary package registry and no version-grammar field
> to satisfy — distribution is a git repo + a Metacello baseline. The `0.1.0-pre` marker lives
> here + in README.md only; there is nothing analogous to a `Cargo.toml`/`package.json` version
> field to carry it (a Metacello baseline is a load recipe, not a versioned manifest). `make dist`
> stamps the tarball name from `VERSION` (default `0.1.0-pre`).

## [Unreleased]

### Security — the default seed grant is the discovery floor (2026-11-06)
- `EC_PEER_OPEN_GRANTS=1` now does what it says. `mintSeedTokenFor:` minted the open `default → *` scope
  unconditionally and `openGrantsOn` was read by nothing. The default seed grant is the §4.4 discovery floor
  (`discoveryFloorGrants`). `tests/s3-selftest.st` pins both postures.

### `0.8.2.25` → `0.8.2.31` sweep — §1.4's PD-2 outbound sub-dispatch gate

Applied per `protocol-generator/shared/lifecycle/SWEEP-RECIPE-0.8.2.25-to-31.md`, including its
FIELD CORRECTIONS C1–C17. It was written from reading alone (the `pharo-toolchain` image could
not build: its Pharo VM came from a rolling URL whose content changed), and was **loaded, run and
measured on 2026-10-25** — see *Verified* below.

#### Verified (2026-10-25)

- **Image:** `pharo-toolchain` builds again. The VM is fetched from its versioned, immutable
  name (`PharoVM-v10.3.9+0.33e04bb`, re-pinned by SHA-256 at fetch time) instead of the
  `get-files/130/…-stable.zip` alias, and every fetch is bounded (`--speed-limit`/`--max-time`).
- **Gates:** S2 green (conformance 71/71, int-boundary, crypto-accept, SUnit 6/6 + 4/4);
  S3 green (SELFTEST 25/25, handler-resolution 6/6, **PD-2 47/47 at floor 47**, SMOKE 6/6).
- **Census** at the retired `78db4a9` oracle, executed set `7aa6f3de…`:
  **`778 · 334P/337W/0F/107S`**, check-set gate PASS, no `budget_exhausted`, and **0 of 778
  severities moved** against the prior report. The one non-carve-out skip is
  `connect_ping_before_hello`, the cohort-wide disclosed gap present in the baseline.
  `dispatch_outbound_reentry` PASSES. The predicted ambient `400 → 403` transition moves
  nothing because the `78db4a9` set has no ambient probe (recipe C25).
- **Two substrate defects in the swept test file, both fatal before case one:** `tests/pd2.st`
  as swept did not COMPILE — 64 top-level temporaries exceed one method's frame
  (`Cannot compile -- stack including temps is too deep`; past 64 it is `genStorePopTemp: index
  out of range 0 to 63`). Section temps now live in `[ | … | … ] value` blocks. And a handler
  case that got past the gate raised out of `drive` and killed the driver with no case named;
  `drive` now answers the raise as a red case.
- **Two source fixes:** `peerRelativeOf:` stripped the `entity://` authority only when it was
  peer-id-shaped — recipe C18(c) says the authority is stripped UNCONDITIONALLY; and the
  dispatch-outbound bundle now carries THIS peer's identity (C20), which the per-link grantee
  check needs when a caller's envelope does not.
- **Six cases added (41 → 47):** R3 scheme + non-peer-id authority (C18(c)); a THIRD-peer-minted
  credential (antecedent: verifies rooted at its real minter; refused in the target frame;
  relaxes nothing); and the relaxation's own `peers` scope end to end (antecedent scoped to the
  target → ALLOW; scoped to a third peer → REFUSE).
- **Plants, each reddening named cases and restored byte-for-byte:** D1, D2, D3 (one BYPASS row
  each); D4 (BYPASS/D4, AMBIENT, the scope row, R13); R7 root-granter (four R7 rows incl. both
  third-party rows); R8 quorum guard (R8(b), R8(c) — antecedent R8(a) stays green); R9 clauses
  1–5 (each its own clause row; clause 2 also the third-party and quorum rows); relaxation scope
  ignored (BYPASS/D4 + the scope row); R3 unconditional strip; C18(c) authority conditional;
  R5 own-grant check removed.

**The arc is one mechanism, not eleven:** `check_permission` now runs on the executing handler's
OWN grant, on all four dimensions, BEFORE a locally-originated sub-dispatch leaves the peer
(§1.4 `[MUST]`, `0.8.2.17`/`.18`/`.19`; §6.8's ceiling rule, `0.8.2.24`), with a credential
minted by the TARGET peer relaxing Dimension 4 — and only Dimension 4.

- `src/EntityCore-Capability/EcCapAuthz.st` — `peerRelativeOf:` (the CONDITIONAL peer-id strip,
  now the one string function `execHandlerPath:` is a line over), `grantPathFor:local:`
  (tolerant of either pattern spelling), `peerOfUri:local:` (`extract_peer` as a string
  function, shared with the inbound §5.2 check), `verifyChain:local:rootedAt:in:` (the chain
  verifier parameterized by the expected ROOT granter, with the pre-existing
  `verifyChain:local:in:` delegating to it unchanged), the `[MUST]` that a **K-of-N root NEVER
  relaxes Dimension 4**, `targetMintedRelaxation:local:target:revoked:in:` (fail-closed on every
  §1.4 clause, answering the `(verified, scope)` PAIR, with §5.2's 401 unresolvable-grantee
  carve-out CONTAINED — it relaxes nothing and never surfaces as a refusal), and
  `checkOutboundSubDispatch:...` (the four-dimension gate, pure).
- `src/EntityCore-Peer/EcValidate.st` — `entityListField:key:singular:` reads §7a.1's PLURAL
  reentry carriers as arrays with the singular spelling as a list of one (a half-decoding array
  is ABSENT, never a silently shorter list); the handler takes §7a.1's all-or-none arm selection
  (`1` or `2` of the triple is `400 invalid_params`), reads its own §6.8 grant and **fails
  closed** when it is absent, merges the in-band credential bundle before verifying, derives
  `target_peer` from the uri with the connection's remote as the fallback, refuses with
  **`403 capability_denied`** (never a transport class), and omits the outgoing `capability`
  field ENTIRELY on the ambient arm. `ownGrantsFor:` narrows the
  `system/validate/dispatch-outbound` scaffold grant to `handlers:[system/validate/echo]`,
  `operations:[echo]`, `resources:[system/handler/system/validate/echo]`, `peers` ABSENT.
- `src/EntityCore-Peer/EcHandlerContext.st` + `EcPeer.st` — the dispatcher carries the RESOLVED
  handler pattern into the context (it keys the handler's own grant), and binds that grant at
  install; `EcWire` gained the optional §4.4 `resource` on the EXECUTE builder.
- `tests/pd2.st` + `tests/pd2.sh` + `Makefile` + `run-s3.sh` — **41 local PD-2 assertions** (47
  after verification, above), and
  they are the only thing that measures the rule: the gate has no wire-observable surface, so
  the oracle's `dispatch_outbound_*` checks going green is not evidence for it. The harness
  reads the driver's **exit code** AND asserts a **pass-count floor** — the first catches a case
  that breaks, the second a case that is deleted, and neither catches the other. Covers the
  four-dimension BYPASS matrix (one row PER dimension, pattern and resource decoupled), the
  three-case quorum discrimination, R3's discriminating absolute-path input, R9's clause-by-clause
  fail-closed behaviour including a SELF-minted fixture for clause 1, and the bundle negative.

**Observable transitions to expect at the next census** (both are the rules working as written,
not regressions): an AMBIENT `dispatch-outbound` (no credential triple) moves
`400 invalid_params` → `403 capability_denied`, and the outgoing reentry EXECUTE now carries a
`resource` naming `system/handler/{relTarget}` as it does cohort-wide.

**Disclosed:** `A-ST-019` (§1.4's sixth relaxation clause is unimplemented, deliberately, at
cohort parity — arch `F86`) and `A-ST-020` (the §6.8 per-handler grant is bound for the
`--validate` handlers only; widening it is owed with the census).

## [0.1.0-pre]

**Tracks Entity Core v0.8.0 (V8)** spec-data (`protocol-generator/shared/spec-data/v0.8.0/`);
**codec corpus v0.8.0**. The core wire contract is byte-unchanged across the V7→V8 cutover.
Oracle pin: **`entity-core-go @cc1970f`**.

First release line. **Peer #26 — the cohort's first pure-object / live-image / message-passing
probe** (Pharo 13.0: everything is an object, all control flow is message-sends, the program is a
persisted memory image). Derived spec-first as an **FFI-hybrid**: **pure-Smalltalk canonical
CBOR** (the peer owns the whole ECF byte-layer as a polymorphic `encodeOn:` double-dispatch over
tagged `EcValue` objects), crypto + SHA over the codec C-ABI (`libentitycore_codec`) via Pharo's
**in-process** UFFI `ffiCall:module:`. Not yet published — parked at `-pre` pending architecture
v0.1 sign-off + a first external Pharo consumer (the S5 promotion gate).

The probe's payoff is **generator robustness down to a pure-object / message-passing model**
(A-ST-000: corroboration — the recursive canonical-CBOR encoder/decoder and the §5 capability
chain-walk read as native message-sends, not a translated procedure), plus the **S4 code-bug
findings** the alien substrate flushed out (below). Exact `--profile core` parity with the Rexx
(#24) and Forth (#25) peers.

### Conformance
- `validate-peer --profile core`: **Result: PASS** — **682 total · 291P / 295W / 0F / 96S**
  (all 96 skips are §9.0 auto-allowlisted extension carve-outs; 0 fail-counting), oracle
  `entity-core-go @cc1970f` (core-gate fingerprint `8261a033…`, fingerprint-verified current).
  **Exact parity with Rexx (#24) and Forth (#25) — `682·0F`.**
- Codec (S2): **69/69** byte-identical to `conformance-vectors-v1` — pure-Smalltalk ECF; content_hash
  + signature legs cross the C-ABI for SHA/Ed25519. Bignum uint64 `[2^63, 2^64-1]` boundary
  self-test (carried FREE on the arbitrary-precision integer substrate — no fixed-width tax).
- §9.5 53-type floor: **53/53** byte-identical (render-from-model over the peer's own data model,
  asserted equal to the Go reference — not ingested).
- S3: foundation self-test **25/25** + two-peer loopback smoke **6/6** (in-process native Sockets +
  UFFI crypto; no co-process daemon).
- origination-core §10.2: **3/3** over a real two-peer connection (`dispatch_outbound_reentry` —
  the §6.11 reentry pump cross-impl wire-proven against the Go `entity-peer` reference).
- multisig: genuine 2-of-3 M3+M4+M6 with a positive accept-path (`valid_2of3_peer_signed_accepted`)
  + a 4/4 in-image accept-path unit test (`make multisig-accept`).

### Added
- **Pure-Smalltalk canonical CBOR / ECF byte-layer** (`src/EntityCore-Codec/`: `EcCborEncoder`,
  `EcCborDecoder`, `EcValue`, `EcVarint`, `EcBase58`, `EcPeerId`, `EcContentHash`,
  `EcFloatBits`): a polymorphic `encodeOn:` double-dispatch per tagged value class (int-vs-float,
  bytes-vs-text intent lives in the object's CLASS — `EcInt`/`EcFloat`, `EcByteString`/
  `EcTextString`), shortest-float ladder (f16/f32/f64 — f32/f64 assembled from NATIVE IEEE bits
  via `Float asIEEE64BitWord`/`asIEEE32BitWord`; only the f16 leg + shortest-form ladder are
  hand-rolled bit arithmetic), recursive major-type-6 tag reject at every node (N2), length-then-
  lex key sort, minimal-head re-validation, full-consume, N4 entity byte-fidelity (forward
  original wire, never re-encode). Bignum uint64 carried FREE (arbitrary-precision integers).
- **In-process UFFI C-ABI crypto binding** (`src/EntityCore-Crypto/EcLibEntityCoreCodec.st`):
  Ed25519 sign/verify/seed→pubkey, SHA-256/384 over `libentitycore_codec` (C-ABI v1.1, libsodium
  1.0.22) via `ffiCall:module:` — a genuine in-process libffi call, **no subprocess / FIFO /
  co-process** (the same clean shape as Forth's libcc; Rexx's transport pain does not arise).
  Provenance via `ec_impl_info()`.
- **Native BSD Sockets + single-event-loop serve pump** (`src/EntityCore-Peer/EcNet.st`,
  `EcPeer.st`): §6.5/§6.6 dispatch, §5 capability chain-walk + authz trichotomy, §4.10(a)/(b)
  floor, §6.11 request_id reentry demux — all in-process over the Pharo VM SocketPlugin (single
  green process on one OS thread → §7b store-safety is structural).
- §7a conformance handlers (`--validate` / `EC_PEER_VALIDATE=1`): `system/validate/echo`,
  `system/validate/dispatch-outbound` (`src/EntityCore-Peer/EcValidate.st`).
- **`handler` register/unregister full protocol** (the 5 spec writes) + the render-from-model
  53-type §9.5 core floor (`src/EntityCore-Peer/EcCoreTypes.st`) + tree put/CAS/deletion-marker +
  listing + `system/capability` request/configure/revoke (`EcPeerHandlers2.st`).
- The §5.2/§5.5 chain verifier (`src/EntityCore-Capability/EcCapAuthz.st`) — a NATIVE message-send
  port over `EcEntity`/`EcValue` objects: root single-sig + multisig M3/M4/M6, per-link signature +
  grantee + §5.6 validity + attenuation subset, §5.4 canonicalization + `/*/`/`/*` pattern + scope,
  §5.7 caveats, §5.1 revocation, the §5.2 permission gate, §6.2 mint-bounded.
- `bin/peer.st` host driver: `EC_PEER_PORT`, `EC_PEER_NAME` (Ed25519 identity from
  `~/.entity/peers/NAME/keypair`), `EC_PEER_SEED` (keypair-free test convenience),
  `EC_PEER_VALIDATE`, `EC_PEER_OPEN_GRANTS`. Prints `LISTENING <port>` on stdout.
- **SUnit** conformance mirror (`tests/EntityCore-Tests/EcCodecTest.st`) — Pharo ships the
  original xUnit in the base image at zero dependency cost (unlike the rest of the FFI-hybrid
  cohort, which hand-rolled a harness).
- **`make dist`** source-tarball packaging (the profile `package_command`) + `LOAD.md` load stub +
  a Metacello baseline load convention (documented in `LOAD.md`).

### Fixed (S4 — code bugs in the generated peer, not relaxed vectors)
- **A-ST-016 (the headline):** dispatch caught only `EntityCoreError`, so a live
  `doesNotUnderstand:` (`ByteString>>#tokenize:` — the right selector is `findTokens:`) deep in
  `pathFlexOk:` escaped the frame and crashed `serveForever` → every subsequent request broke →
  **229 cascaded FAILs from one bug.** Fix: `handleExecute:` catches `Error` (→ 500),
  `serveConn:`/`onFrame:` catch `Error` (→ swallow + keep serving). On a no-static-check substrate
  the resilience frame MUST be the language's ROOT error class — a generator-robustness lesson for
  any future dynamic/live-image peer.
- **A-ST-014:** per-connection nonce counter → cross-connection handshake replay (F12,
  `handshake_replay_cross_connection`). Fix: a PEER-GLOBAL monotonic `nonceCounter`.
- **A-ST-015:** uppercase hex on revocation/signature tree paths (`printPaddedWith:to:base:` is
  uppercase; the §3.4/§3.5 convention is lowercase) → `revoke_happy_path` /
  `revoked_cap_denied_on_use` 404-after-200. Fix: force `asLowercase`.
- **A-ST-017:** the single-event-loop 1s blocking accept-poll starved throughput (tree/concurrency
  i/o timeouts). Fix: NON-BLOCKING accept poll (`waitForAcceptFor: 0`), drain every ready
  connection each tick, 2ms `Delay` only when idle; `concurrency` went from collapsed to 5/5 PASS.
  Plus §4.10(c) admission (error-safe `tryAccept:` against the transient ExternalSemaphoreTable
  socket-registration race + a bounded backlog) so the r3 connection flood is a spec-allowed WARN,
  peer stays alive.
- §4.5 negotiation key_type reject (`helloKeyTypeBad:`); root single-sig granter (== our id_hash)
  resolution via injecting our own peer entity into the inbound envelope's included set.

### Known limitations / honest notes
- **Ed448 / SHA-384 agility deferred** (cohort-wide): the Ed25519 + SHA-256/384 floor is
  byte-proven; Ed448 is available over the same C-ABI (`ec_ed448_*`) but not yet wired — a
  documented non-v0.1 item, not a gap.
- **The crypto floor is a C-ABI FFI call, by design** — no audited native Ed25519 in the Pharo
  base image; Smalltalk owns the *codec* byte-layer (pure-Smalltalk ECF), the C-ABI owns the
  *crypto* primitives (SHA-256 is unified there too, though the base image's Cryptography package
  has it — A-ST-009, one audited source).
- The C-ABI oracle ELFs (`output/s4-oracles/`) and the built `.so` are gitignored (byte-built
  floor), not committed. The saved `.image` / `.changes` / `.sources` are build artifacts
  (regenerated by `make image`), also gitignored — sources + run scripts are committed.
- No binary package registry / no version-grammar field (see the version note).

### Spec items surfaced (logged in status/SPEC-AMBIGUITY-LOG.md)
All 18 items **A-ST-000..017** are RESOLVED at their stage or research-owned
(generator-robustness); **none are open spec findings**. On the current saturated wire surface
the pure-object probe surfaced no fresh spec-precision issue — clean corroboration end to end,
which is the answer the profile was built to get. Durable cross-Smalltalk lessons banked:
A-ST-000 (the codec IS idiomatic double-dispatch, not translated), A-ST-012 (a distinguished-object
absent sentinel needs `isAbsent` polymorphic on the `EcValue` supertype, else a DNU faults),
A-ST-016 (catch the ROOT error on a no-static-check substrate), A-ST-010/011/013 (live-image
single-doit class-visibility + headless-driver hygiene). **Owner: operator/research** (no arch
escalation outstanding).
