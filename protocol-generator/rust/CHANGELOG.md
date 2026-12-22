# Changelog — entity-core-protocol-rust

All notable changes to this peer. Spec-version tracked literally per keystone lifecycle
(S5 §Version-pin). Format loosely follows Keep a Changelog.

## [Unreleased]

### Added — §6.2 *Withdrawal*: naming every unrevoked root granted to an identity
- `Peer::issued_roots_for(identity_hash) -> RootsNaming`: the roots named through the issuance
  records, then the roots that stored `minted_under` entries (under `grants/` and `policy/`) rest on,
  deduplicated, revoked ones omitted, and every record or entry it could not judge reported
  (`RootsNaming::complete`). The text's MUST is internal (no oracle row can read it). Ported from the
  keystone `python` peer. 3 unit rows, each red with its fix removed.

### Changed — catch-up to `0.8.4.15` (the five `0.8.4.11` rules step 1 had not built, and `-J`, `-K`, `-L`, §4.7)
- **§7.3:** a varint of more than nine bytes is malformed (a ten-byte format code is `400
  invalid_request`, not an unrun format).
- **§3.2 / §5.2 member types:** `request_id`, `uri`, `operation` and `params` are required on every
  EXECUTE (connect included); a well-typed `params` under a format this peer does not run is `400
  unsupported_content_hash_format`, after every member is typed (core `-L`).
- **§5.4:** a requested grant whose `handlers`/`resources` pattern canonicalizes to NEVER_MATCH is `400
  invalid_path` at `request` / `delegate`, before the scope test.
- **§4.11:** an oversize prefix on an established session is answered `413`, its declared body discarded
  in bounded memory, and the session keeps serving.
- **core `-J`:** `system/handler` gains `expression` (the §9.5 floor regenerated; no type differs from
  the core render); `register` records the hash bound at `expression_path`; entity-native dispatch runs
  only that one, else `403 permission_denied`.
- **core `-K`:** K1, an unreadable `delegation_caveats` denies links delegated FROM its carrier, not the
  carrier; K2, M3 is judged in the structural pass, before the format pass.
- **core `-L`:** an `author`, or a single-sig `granter` at its link, whose `key_type` this peer does not
  verify is `400 unsupported_key_type`; such a multi-granter signer is not counted.
- **§4.7:** `dispatch-outbound` to a third peer dials it through its transport profiles, expecting it,
  sending `grant` (§4.4), serving and keeping the session; `503 service_unavailable` when none
  establishes. The outbound EXECUTE carries no `resource`.
- 19 unit rows added, each shown red with its fix removed (21 plants).

### Fixed — unit coverage the step-1 rewrite deleted
- **18 unit tests restored** against the `0.8.4.11` API (13 in `capability/tests.rs`, 5 in
  `core.rs`): §3.6 K-of-N accept + M3/M4/M6 flips and the single-sig superset, §5.4 patterns and
  `canonicalize`, §5.2 typed scope matching (the F40 cases), the path-scope-only sentinel, §5.6's
  typed `scope_subset`, §5.2 `effective_targets`' two empties, §1.4 PD-2 (multi-sig root never
  relaxes, single-sig does, one gate and one exemption, `peer_relative_of`), and the built-ins:
  §3.3's ladder, selection from the effective set, §6.3's handler-level path check and listing
  filter, and the §7a.1 echo. Each re-read in the text first; each shown non-vacuous by a one-line
  plant that turns it red. `capability.rs` behaviour unchanged.
- **Not restored, because the text moved:** `deletion_marker_omitted_from_listing` (§9.5: *a
  marker put at a path is an ordinary binding*), and two arms of the old `effective_targets` test
  — an unmatchable caller exclude is now *"MUST cover every target"* (§5.2, §5.4), and a
  `resource` with no `targets` reading ABSENT is not in the text. `core_type_count_is_53` and
  `type_registry_renders_byte_identical_to_vector_set` were already replaced at step 1
  (`core_type_count_is_54`, `type_floor_equals_the_core_render`).

### Changed — catch-up `0.8.2.31 → 0.8.4.11`, step 1: the §5 core, the dispatch chain, the built-ins, the type floor
- **`capability.rs` rewritten whole** to §5 at `0.8.4.11`: one validity predicate on the verifier's
  clock (§5.5), the carried-chain collection and `verify_request`'s order, deferred
  expired / not-yet-valid / revoked / no-issuance-record verdicts, every-link revocation, issuance
  records, strict scope readability, constraints declared by the target handler, delegation
  caveats, the PD-2 outbound gate with target-minted relaxation.
- **The dispatch chain (§6.5)**: address → `audience` → `expires_at` and the carried-request rule
  (§4.2a) → signature → `request_expired` → chain → resource admission → resolution → scope → the
  deferred verdicts → the handler's own grant (`permission_denied`, §6.8) → 501.
- **Built-ins (`builtins.rs`)**: tree (`limit`/`offset`, `mode`, removal, `expected_hash`, the
  serve bound), capability (`request` under the policy ceiling, `delegate`, `revoke` authorized on
  its marker, `configure` on its policy path), handlers (the five writes, `minted_under`), and
  `dispatch-outbound` with `reentry_ancestors`. Built-ins declare their own grants; `system/tree`
  declares `max_scope` alone. No `system/type` handler is registered.
- **The §9.5 floor (54 types)** is generated (`tools/gen-typedefs.py`) from the floor
  `render-type-floor` renders from the `0.8.4.11` blocks; `system/deletion-marker` publishes
  `fields: {}`.
- Entity-native handlers with no runnable body answer `501 unsupported_operation` (§6.1).

### Changed — catch-up `0.8.2.31 → 0.8.4.11`, step 0: the `ecs` session
- **The connection is an `ecs` session** (ENTITY-CHANNEL-ECS 1.3; core §4.0–§4.2, §4.6, §4.7):
  Noise `NNhfs` with X25519 + ML-KEM-768 and ChaCha20-Poly1305 transport messages
  (`peer::ecs`), the responder's first frame (`hello` + session proof, `skew_ms`), the
  initiator's `authenticate` with its session proof, `connect:renew`. The `hello` operation and
  the nonce legs are gone. The known-answer `session` corpus replays byte-exact from both ends.
- **BREAKING (in-crate API): `transport::dial(local, host, port, expect)`** replaces
  `transport::initiate`; `Peer::dispatch(&Conn, &Envelope) -> Envelope`; `Peer::authenticate`.
- **The receive boundary (§3.1, §4.11)**: a lenient well-formedness walk (`peer::wf`) before the
  strict decode, the closed wrapper, hash-format classification, every cause its own code.
  **An empty `included` is written absent** (§3.1).
- **Every response is signed and names its request** (§3.3); a caller accepts a response only on
  that test. **§5.2's member-types step** (`peer::member_types`).
- **§7.3 strict Ed25519** in front of `ed25519-dalek` (`signature::verify_ed25519_strict`):
  `ed25519-strict` 11/11 verdicts; `ed448-strict` 25/25 refused (Ed448 is not run here).
  Signatures carry no `algorithm`. Tokens carry a `nonce`.
- **New crates:** `x25519-dalek 2.0.1`, `ml-kem 0.2.1`, `chacha20poly1305 0.10.1`, and
  `curve25519-dalek 4.1.3` direct (see `profile.toml` `[deps]`).

### Changed — the keystone peer contract (v2.0-draft.1); rust is certified against it
- **BREAKING: `Peer::register_handler` is the SDK shape now** (`SDK-OPERATIONS` §11.6):
  `register_handler(self: &Arc<Peer>, HandlerSpec, body) -> Result<HandlerHandle, RegisterError>`.
  `HandlerSpec` carries `internal_scope` (the handler's grant; `None` mints an empty-scope grant) and
  `types` (bound at `system/type/*`, kept on close). **Dropping the handle unregisters** — dispatch
  index first, then the tree entries; `close()` is idempotent; `detach()` keeps the handler for the
  peer's life. The previous surface is **`Peer::install_handler(Arc<dyn Handler>)`** (renamed, `&Peer`).
- **BREAKING: `RegisterError`** is `InvalidHandlerSpec` / `PatternCollision`, with `status()` and
  `code()` returning §12.5's `400 invalid_handler_spec` / `409 pattern_collision`. A spec with no
  operations is refused.
- **`run_host(argv, configure)`** — the host is a library function; `entity-peer-host` is
  `run_host(argv, no-op)`. New flags `--bind`, `--max-frame-bytes`, `--ready-file`. The readiness line
  is `LISTENING {json}` (`keystone-peer-ready/1`: addr, peer_id, posture, posture_digest, limits).
- **Consumers after construction:** `register_tree_consumer` returns a `ConsumerId`;
  `register_content_consumer` (fires on new content, before the bind's tree event);
  `unregister_consumer`. Consumers are copied out before invocation, so one may register another.
- **`HandlerContext::identity_in_authority_chain`** (`SDK-OPERATIONS` §11.3 SEC-3).
- **SECURITY: `Identity.seed` is private**, with a redacting `Debug`. It was readable by every
  installed handler body through `HandlerContext::peer()`.
- **Contract host** `contract/host/` (separate package) and `run-contract.sh`; report
  `status/KEYSTONE-PEER-REPORT.json`, plants `status/KEYSTONE-PEER-PLANTS.json`.

`--profile core` unchanged: `778 · 335P/336W/0F/107S`, 0 of 778 per-check severities moved.

### Added — the extension host surface
- **Handler installation (H1/H3).** `Peer::register_handler(Arc<dyn Handler>)` installs a
  language-native body after construction, binding the same four §11.6.1 entities the wire
  `system/handler:register` op binds; `Peer::unregister_handler` removes it. Refuses malformed
  patterns and any pattern a handler (built-in, native or wire-registered) is already bound at;
  `system/*` is installable, since the §6.2 reservation was withdrawn at 0.8.2.13. A panicking
  body answers `500 internal_error` and the connection survives. Previously there was no
  in-process install path at all.
- **Frame budget (H6).** `HandlerContext::frame_budget()`; configurable with
  `PeerConfig::max_frame_bytes`, and the transport enforces the same number.
- **Entity-native evaluator (H7).** `Peer::set_expression_evaluator`, consulted after the built-in
  `compute/literal` path and before `501 unsupported_expression`.
- **Path predicate (H9).** `capability::check_path_permission`, local frame, no granter frame.
- **Local dispatch.** `HandlerContext::dispatch_execute(LocalExecute)` runs an in-process EXECUTE
  through §6.6 resolution, `check_permission` and body selection under the caller's capability (or
  the handler's own grant, or a valid token this peer issued); depth-bounded
  (`429 bounds_exceeded`), local namespace only.
- **Seed policy as a value.** `SeedPolicy` (`standard`, `debug_open`, `of`, `from_json`,
  `from_file`) and `Peer::create_with(CreateOptions, PeerConfig)`; the host gains
  `--seed-policy PATH`. `CreateOptions::open_grants` and `--debug-open-grants` keep working as the
  deprecated selector of `default → *`, and a declared policy wins over both.

`Peer::create(CreateOptions)` and `CreateOptions` are unchanged. `--profile core` is unchanged:
`778 · 335P/336W/0F/107S @ 7aa6f3de…` (the executed core check set), and not one of the 778
per-check severities moved against the previous report.

## [0.1.0-pre]

**Tracks V7 ENTITY-CORE-PROTOCOL-V7 spec-data v7.75. Codec corpus v0.8.0 (byte-identical
across the v7.56→v7.71 window — the ECF corpus did not change).**

First release line. **Clean-room Rust peer**, derived from the V7 spec + the keystone
`shared/lifecycle` contracts + the cohort's language-neutral sibling profiles — and,
critically, **NOT** from the hand-written Rust siblings `entity-core-rust` /
`entity-core-codec-ffi-rust`. Because a Rust core already exists in those siblings, this
peer's value is an **independent same-language cross-check** (a from-scratch dep-minimized
Rust peer byte-agrees with the Go oracle) + a generator-independence proof. Not yet
published — parked at `-pre` pending architecture v0.1 sign-off + first external consumer
(S5 promotion gate). Distribution is `cargo publish` to crates.io, **deferred per S10**.

### Toolchain & dependency pins (S11)
- **rust / cargo `1.96.0-1.fc43`** — from `containers/rust-toolchain/Containerfile`
  (fedora:43 distro NVR, a reviewed channel — so the ≥30-day age floor relaxes to "pin
  exactly for repro"). Asserted MSRV `rust-version = "1.96"` (the verified-build floor).
- **Two direct registry deps**, exact pins, each ≥30 days old at S2:
  - `ed25519-dalek = "=2.2.0"` — audited pure-Rust RFC-8032 deterministic
    signing; `default-features = false`.
  - `sha2 = "=0.10.9"` — SHA-256 content_hash floor + native SHA-384 agility
    hashing; the settled 0.10.x line (NOT the fresh 0.11.0 major; A-RUST-004).
- **Full transitive closure committed in `Cargo.lock`** (24 packages) with
  `curve25519-dalek` held at `4.1.3` (`4.2.0` was yanked). The ECF canonical-CBOR layer,
  Base58, and the LEB128 varint are **hand-rolled** (no `ciborium` / `bs58` / `leb128`;
  A-RUST-001). `#![forbid(unsafe_code)]` on the crate.

### Conformance
- `validate-peer --profile core` (oracle `entity-core-go` `e8524ed`): **PASS** —
  **665·0F @ e8524ed** (292 pass · 268 warn · 0 FAIL · 93 skip; machine-verified
  `summary.failed == 0`; 0 FAIL-severity records). All 16 core-profile categories 0-FAIL.
  **0 peer-code changes** — green on the first oracle run (the S3 §9.5 registry + full
  surface carried it).
- **multisig 11/11, 0 skip** — incl. `valid_2of3_peer_signed_accepted` PASS (the oracle
  co-signs a genuine 2-of-3 quorum AS the peer via the provisioned `--name conformance`
  keypair); the §3.6 root ALLOWs.
- **origination-core 3/3** — `reference_connect` + `reference_ready` +
  `dispatch_outbound_reentry` over real two-peer TCP (Rust :7777 + Go `entity-peer` :7778),
  exercising the §6.11 reentry seam from the no-async `std::thread` idiom.
- Codec (S2): **69/69 byte-identical** to `conformance-vectors-v1` (64 encode + 5
  decode-reject), first run, 0 codec fixes.
- §9.5 53-type registry: 53/53 byte-identical (render-from-model through the peer's own
  codec). S3 loopback smoke + 33 lib units green. `cargo fmt --check` + `cargo clippy
  --all-targets -D warnings` clean.

### Added
- Hand-rolled canonical-CBOR (ECF) codec (`src/cbor.rs`): Rule 1–5 + §6.3 — shortest int
  head, length-then-lex map-key sort on the *encoded* key bytes (A-RUST-005), definite
  lengths, shortest-float ladder f64→f32→f16 with decode-side minimality enforcement,
  no-duplicate-keys, recursive major-type-6 tag rejection on decode → `400 non_canonical_ecf`.
  LEB128 varints (`src/varint.rs`) + Base58 (`src/base58.rs`), both hand-rolled.
- CBOR head-form integer carrier over native `u64`/`i64` — full §3.2 0..2⁶⁴−1 / −1..−2⁶⁴
  range, no BigInt and no 63-bit trap.
- Ed25519 identity + deterministic signatures (`ed25519-dalek`); SHA-256 content_hash
  (`sha2::Sha256`), SHA-384 agility hashing (`sha2::Sha384`, native). Canonical
  identity-multihash `peer_id` (§1.5; Base58 over `varint(kt)‖varint(ht)‖digest`).
- The live peer: handshake, dispatch (§6.6 routing), capability authorization with §5
  chain attenuation incl. §4.10(a)/(b) bounds, §3.6 K-of-N multisig, §6.13 register-live,
  §6.11 reentry, the §9.5 53-type registry, the §10.1 register-then-dispatch round-trip,
  and the §7a `system/validate/*` opt-in conformance handlers.
- Error model: hand-written `CodecError` enum + `Display` (no `thiserror` / `anyhow`);
  typed error → status code (400/401/403/413) at the dispatcher boundary.
- Concurrency: `std::thread` + `std::sync` (no `tokio`; A-RUST-003); one reader thread per
  connection; `request_id` demux; `RwLock<HashMap>` store (store-race structurally
  unrepresentable — an unsynchronized shared-mutable store is a compile error).
- Handshake nonce from `/dev/urandom` directly + hand-rolled host `--name` PEM base64 decode
  (no `rand` / `getrandom` / `base64` crate; A-RUST-007).

### Known limitations
- **Ed448 / crypto-agility higher bar unsupported** — native-full-agility incl. Ed448 is
  not cleanly reachable in Rust (RustCrypto `ed448-goldilocks` has signing only in a
  `0.14.0-pre` unaudited prerelease; stable `0.9.0` has no signing API; the third-party
  `ed448-goldilocks-plus` is a single-maintainer unaudited fork). Planned: **hybrid** native
  Ed25519 (shipped) + FFI Ed448 via `libentitycore_codec`'s `ec_ed448_*` over the C-ABI when
  agility enters scope — Rust is in the cohort's gap→hybrid-FFI band with Go / Zig / OCaml /
  Swift. Does NOT affect the ECF/Ed25519 conformance floor. A-RUST-002 (the headline crypto
  finding). When agility lands, the manifest gains an `ec_abi_version` pin (lifecycle
  §Version-pin, codec_strategy=ffi clause).
- Public API surface is documented (README §Use, rustdoc), not yet frozen with an explicit
  semver lock — deferred to publish-prep / first external consumer.
- `cargo publish` to crates.io is **deferred per S10**; the crate is `publish = false` to
  guard against an accidental upload (`cargo package` / `cargo publish --dry-run` work).

### Spec items surfaced (ambiguity log, owner-routed)
All S1–S4 entries A-RUST-001…008 are **operator/research-level** profile/library/build
decisions — **no new spec-semantic defect** was discovered (the discovery well is dry for a
same-as-sibling peer, as expected; the v7.75 surface is tight and well-trodden by 9 prior
peers). The headline is **A-RUST-002** (Ed448 deferred→hybrid-FFI). A-RUST-001 (CBOR
hand-roll), 003 (`std::thread` over tokio), 004 (`sha2` 0.10.x pin), 005 (map-key
ordering note), 006 (peer-layer signature target = content_hash), 007 (nonce + PEM decode
without a crate), 008 (S4 offline vendor mirror) — all local/informational, owner-routed.
Full text in [`status/SPEC-AMBIGUITY-LOG.md`](status/SPEC-AMBIGUITY-LOG.md).
