# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed in ways that can break an existing caller

- **The vendored specification text moves from `protocol-generator/shared/spec-data/v0.8.4/` to
  `protocol-generator/shared/spec-data/v0.8.4.15/`, and `v0.8.4/` is removed.** `0.8.4.15` is the `0.8.4` text with its
  history removed and the later core amendments folded. Among them: a fresh token revokes nothing, a withdrawal can
  name every root of an identity, a path grant is checked against the peer it is scoped to, the order of a request's
  authorization tests decides its answer, each type has one definition, `validate` has one request and one result type,
  a key type the peer does not support is refused, and when a host dials a peer is the host's decision (the rule that a
  dispatch travels only over an already-open connection is removed). Anything that pinned a file under `v0.8.4/` must
  read `v0.8.4.15/` instead, or take the `0.8.4` text from the specification's own repository. The new snapshot also
  carries `ENTITY-CORE-CONFORMANCE-SUITE.md`, where the core's §9 oracle mechanics now live. Each file's digest is in
  the snapshot's `MANIFEST.md`. (Intermediate snapshots between `0.8.4` and `0.8.4.15` existed on the development
  branch only, and are removed with it.)
- **`protocol-generator/shared/spec-data/v0.8.4.15/` is removed; the vendored text is `v0.8.4.18/`.** Anything that
  pinned a file under `v0.8.4.15/` must read `v0.8.4.18/` instead (only `ENTITY-CORE-PROTOCOL.md` differs), or take the
  `0.8.4.15` text from the specification's own repository. `.release-removals` records its digest.
- **`protocol-generator/shared/spec-data/v0.8.4.18/` is removed; the vendored text is `v0.8.5/`.** Anything that
  pinned a file under `v0.8.4.18/` must read `v0.8.5/` instead (only `ENTITY-CORE-PROTOCOL.md` and
  `ENTITY-NATIVE-TYPE-SYSTEM.md` differ), or take the `0.8.4.18` text from the specification's own repository.
  `.release-removals` records its digest. (`v0.8.4.20/`, the same text as `0.8.5` under its development number, existed
  on the development branch only, and is removed with it.)
- **Nine peers are built to `0.8.5`: tier M1's five (`go`, `haskell`, `lean`, `ocaml`, `swift`) and `python`, `c`,
  `rust` and `java`.** Each refuses a mint its caller's capability forbids, and the tokens it mints carry the delegation
  depth that remains. The other 37 remain at `0.8.2.31`, and `CONFORMANCE-MATRIX.md` says so for each.
- **A `put` that removes a binding answers a `system/hash` of `ZERO_HASH` at all nine**, the value a following
  conditional `put` names in `expected_hash`, as a write answers the hash it bound. Before, a removal answered
  `system/tree/put-result {removed: true}`. A caller that read `removed` reads the type instead.
- **A response to a request another identity authored carries the responder's `system/peer` in `included` at all
  nine**, for the answer and for every refusal from member types on, so a caller can verify a carried request's answer
  under the key its `audience` names. A request the session's peer authored is answered as before.
- **At `rust` and `python`, an in-process sub-dispatch that supplies no capability runs under the dispatching
  handler's own grant**, and is refused `403` when it has none; before, it ran under the capability of the request that
  reached the handler. A handler acting for its caller supplies that capability explicitly, and an entity-native
  handler doing so is also bounded by its own `max_scope` (its grant when it declares none).
- **`python`, `c`, `rust` and `java` refuse a malformed `deliver_token` `400 invalid_request` before the signature is
  read**, as tier M1 already did; before, `java` ignored it and the other three answered `401`.
- **The generated Java peer's API changed when it was rebuilt from the `0.8.4.15` text.** Its codec and crypto
  packages are unchanged. Fifteen classes of its peer package are gone, among them `Cbor`, `Transport`, `Wire`, `Conn`,
  `Capability`, `Handler` and the peer's exception classes. Encode with `codec.CanonicalCbor`, listen with
  `peer.Host.listen(peer, port)`, and create a peer with `Peer.create(seed, Peer.Config.defaults())`. The peer's
  `README.md` shows the current use, and `.release-removals` lists every removed class.
- **Tier M1's five peers answer two requests differently.** A request whose `deliver_token` is not a well-formed
  hash is refused `400 invalid_request` before its signature is read, as every other member the core declares is;
  before, it was ignored. A request whose author, or a capability whose single-signer granter, names no `key_type`
  string answers `401 authentication_failed` or `403 capability_denied`; before, it answered
  `400 unsupported_key_type`, which is kept for a `key_type` string naming an algorithm the peer does not verify.
  Both are rulings on the `0.8.4.15` text. `python`, `c`, `rust` and `java` follow when they are brought to the
  current check set.
- **A seed-policy file's `constraints` and `allowances` now have a value shape**
  (`protocol-generator/shared/seed-policy/`). Each value is a string, an array of strings, or a boolean, and maps one
  to one onto the CBOR map a grant entry carries. A file with any other value (`null`, a number, a nested object) is
  refused when it is read, naming the key. Before, the schema accepted any object, and the generated `python` peer
  carried such values unchecked. A file that put a number, `null` or a nested object there is now refused.

### Added

- **`CONFORMANCE-SUMMARY.json`: the per-peer conformance table, machine-readable.** For each of the 46 generated
  peers it gives the specification text the peer is built to, the check set it was last measured on (by content
  digest) and that measurement's pass, warn, fail and skip counts. It also names the current text and lists the texts
  newest first. Every value is derived from the peers' committed reports, the file is recomputed and compared on every
  lint, and `CONFORMANCE-MATRIX.md` stays the prose companion and wins on any disagreement. Its `schema` field changes
  if its shape ever breaks.
- **`protocol-generator/shared/spec-data/v0.8.5/`: the released specification text.** Core `0.8.5` and
  `ENTITY-NATIVE-TYPE-SYSTEM` `4.17`, which fold the response-identity, `put`-answer, `validate` and `renew` rules and
  fourteen corrections to the dispatch-authority rules. Its `MANIFEST.md` lists what each obliges a peer to change.
- **`protocol-generator/shared/spec-data/v0.8.4.18/`: the specification text with the delegated-mint rule folded.**
  `0.8.4.18` is `0.8.4.15` with three core amendments: which grant entry authorizes an access (no change a core-only
  peer can observe), wording on key pairs (no change), and the rule that a capability's delegation limits bind every
  authority a peer mints because its holder asked. Only `ENTITY-CORE-PROTOCOL.md` differs from `v0.8.4.15/`; each
  file's digest and what the text obliges a peer to change are in the snapshot's `MANIFEST.md`. `v0.8.4.15/` stays
  while peers are still built to it.
- **The codec C-ABI frames the `ecs` channel (DRAFT, `ENTITY-CODEC-C-ABI-V1.md` §4.8).** Fifteen `ec_ecs_*` symbols,
  declared in `entitycore_session_draft.h` and exported by both implementations, carry the channel's bytes above the
  DRAFT session of §4.7: the initiator's offer of the one suite and its `M1`, the responder's answer, retry and `0xFF`,
  every malformed-flight refusal at the byte its rule names, `len16`-delimited transport messages, the byte stream of
  `DATA` bodies split at 65,518 bytes, and `CLOSE` in each direction. It is sans-IO: the caller feeds the bytes it
  receives, writes what is queued, and keeps the socket, the clock and every bound's value, so a language that cannot
  hand a C library a file descriptor can bind it. Two counters give `ENTITY-CORE-PROTOCOL` §4.10 (g)'s
  pre-establishment count exactly, whatever the chunking. Additive: no existing symbol changed. The `c` peer's `ecs`
  channel now runs on it, and its conformance result is unchanged.

### Fixed

- **`python` answers `503 connection_broken` when the transport breaks under an outbound request it is waiting on.**
  Before, the request waited forever.
- **Revoking a caller's token now ends every handler grant built under it at the `ocaml`, `lean` and `swift` peers.**
  When a handler registered another handler on its own behalf, the new grant names the first handler's grant as what it
  was minted under. These three peers checked only that one link. After the caller's token was revoked, a handler two
  or more such steps down kept running on authority its caller had lost. They now read through every grant in between,
  as `go` and `haskell` already did, and each of the five peers has a test of exactly that case.
- **Tier M1's five peers report an incomplete withdrawal when a stored grant cannot be read.** A capability token at
  the grants or policy home whose `data` is not a map was taken as a root the peer minted itself, so a withdrawal
  reported itself complete. It is now listed as an entry the withdrawal could not judge, as §6.2 requires.
- **Tier M1's five peers decide a delegation link's `created_at` before its validity interval.** A link created
  later than the verifier's clock plus its skew is `403 capability_not_yet_valid` whatever its interval, as §5.5
  requires; one whose interval was also expired or empty was answered `403 capability_expired`.
- **The vendored `ecf-conformance/` and `crypto-agility/` corpora are copies of their source again.** The ECF corpus
  lacked `envelope-name-vectors.{cbor,diag}` (the envelope's name, `ENTITY-CBOR-ENCODING.md` §5.3), which the source
  has carried since `0.8.3.29`, and two prose files had drifted. All three are re-vendored byte-for-byte; no existing
  vector moved. `tools/vendor-gate.py` now checks both corpora against their source and every published corpus pin
  against its file.
- **The `session/` corpus cites the current text.** Its `spec` value named `ENTITY-CORE-PROTOCOL 0.8.3.26 §4.0`; it
  now names `ENTITY-CHANNEL-ECS 1.3 §2–§3`. No value changed, and every value equals the specification's own
  `channel-bindings/ecs-session-vectors.json`, which its changelog now says. The artifact's digest moves
  (`623f62a8…` → `f1e14446…`).

## [0.8.4] — 2026-12-03

This repository's release number follows the core protocol version its conformance oracle measures against, so
this release is `0.8.4`. The generated peers carry their own version numbers, on their own line, and those do
not move with this one.

### Changed in ways that can break an existing caller

- **Superseded specification snapshots are removed from `protocol-generator/shared/spec-data/`.** One released
  text is now vendored, pinned by digest: `v0.8.4/`. The earlier copies `v0.8.2/`, `v0.8.2.3/`, `v0.8.2.25/`,
  `v0.8.2.28/` and `v0.8.2.31/` are gone. Anything that pinned a file under one of those paths must read
  `v0.8.4/` instead, or take the earlier revision from the specification's own repository, which each removed
  manifest named as its source. `v0.8.0/` stays, because the codec C-ABI contract cites its sections, and so does
  `v0.8.2.11/`, from which one conformance tool is derived. The peers whose conformance row says `0.8.2.31` were
  written against that revision; its released successor `0.8.3` adds no obligation to it.
- **Four peers no longer give every connecting peer full authority by default.** forth and smalltalk minted a
  wildcard capability (`default → *`) on every successful authenticate, whatever their flags said: forth's
  `--debug-open-grants` was parsed and ignored, and smalltalk's `EC_PEER_OPEN_GRANTS` set a value nothing read.
  turbowarp's two browser extensions ran with open grants and the conformance handlers always on, because the
  opt-out read an environment variable a browser does not have. node-red's editor demo defaulted both on, and its
  node enabled the conformance handlers unless told not to. All four now mint the §4.4 discovery floor unless open
  grants are asked for explicitly (`--debug-open-grants`, `EC_PEER_OPEN_GRANTS=1`, or `EC_DEBUG_OPEN_GRANTS=1`), and
  `EC_VALIDATE=1` turns the conformance handlers on. forth and smalltalk gain self-tests that pin the seed grant in
  both postures. **A client that relied on the open default now receives `403`.** The conformance harnesses already
  pass the flags explicitly, so their measurements do not change.
- **Tier M1's five peers are built to the fifth draft of the signature amendment:**
  - **At a signature's storage path, no field of the entity is compared, not even its type.** An entity there counts
    as B's signature over H exactly when its bytes verify over H under B's key. A signature whose unsigned `signer`
    or `target` was rewritten is therefore still found. The key is always the one the reader expects, never one the
    signature names.
  - **`algorithm` is removed from `system/signature`.** No peer emits it, and a received one is ignored. The type's
    content hash changes.
  - **Ed25519 verification is exact on every peer:** it refuses `S ≥ L`, non-canonical `A` or `R`, and small-order
    `A` or `R`, and uses the cofactorless equation. It refuses nothing else; a mixed-order key that satisfies the
    equation is accepted. Every peer's own library (Go's standard library, crypton, mirage-crypto-ec, BoringSSL via
    swift-crypto) accepted small-order or non-canonical points by default, and each now has explicit checks in front
    of it.
  - **A new system operation, `system/signature:keep`,** stores a signature at its storage path after verifying it,
    using the signer's identity carried in the request. It reads nothing else the request carries. It answers `400
    invalid_params`, `400 signature_unverified` and `404 target_not_held`. The order of those refusals and the code
    for an unsupported key type are provisional until the amendment rules them.
  - **Removed exported symbols:** swift `Capability.verifySignature(_:by:)` (replaced by
    `verifySignatureBytes(_:over:by:)`); lean `EntityCore.Identity.verifySignature` and `isSignatureBy` (replaced by
    `verifiesOver`).
- **A new corpus, `protocol-generator/shared/test-vectors/ed25519-strict/`:** 11 known-answer vectors for exact
  Ed25519 verification, with their generator. `make lint` regenerates the corpus and fails if it differs.
- **Codec C-ABI §3.7 states the exact strict set**, and the differential drives all 11 vectors against both
  implementations as hard checks. The Rust implementation accepted small-order and non-canonical points and now
  refuses them (`ec_impl_info` `rust 0.1.1`). The C implementation already met the set.
- **Codec C-ABI §3.8 states Ed448's exact strict set** (pure Ed448, empty context): refuse `S ≥ L`, a
  non-canonical or undecodable `A` or `R`, a small-order `A` or `R`, and a failing cofactorless equation, and
  nothing else. Ed448 stays optional, but an implementation that provides `ec_ed448_verify` MUST be exact. The
  differential now drives all 25 `ed448-strict` vectors against both implementations as hard checks. Before this
  change, the C implementation accepted six vectors the set refuses: small-order `A` and `R` of order 4, and the two
  that verify only under the cofactored equation. The Rust implementation refused the two genuine mixed-order keys
  the set accepts. Neither library's own verifier can evaluate the cofactorless equation on a point with a torsion
  component, so both implementations now do that arithmetic themselves (`ec_impl_info` `c 0.1.1`, `rust 0.1.2`).
  Signing and key derivation are unchanged.

- **Tier M1's five peers are built to the next proposed signature amendment** (what a signature means is decided by
  verifying it, never by where it is stored):
  - **A write at a signature's storage path is an ordinary write under the caller's capability.** `400
    signature_path_conflict` is gone, and so is the rule that a verified signature there is never displaced.
  - **Nothing a request carries in `included` is stored**, including a verifying signature over the entity the
    request writes.
  - **The `algorithm` field of a signature is ignored.** The verifier is chosen from the signer's `key_type`, and a
    signer whose `key_type` has no verifier verifies nothing. Before this, every signer was verified as Ed25519.
  - **Ed25519 verification refuses `S ≥ L` on every peer.** The haskell peer's library accepted `S + L` for about half
    of all signatures, and now has a strict check in front of it.
  - **The seed-policy reader and the peer's own grant check verify target, signer and signature** and fail closed.
  - **Removed exported symbols that implemented the withdrawn rule:** haskell `bindChecked`, `SlotVerdict`,
    `signatureSlot`, `signatureSlotVerdict`; swift `Store.bind(path:_:view:)`'s `view:` parameter and
    `Capability.signatureVerifies`'s `algorithm:` parameter; ocaml `Store.bind_raw`. Two test files go with them.
- Measured at the current 912-check pin: `912 · 4F` on all five, every failure on a check that asserts a withdrawn rule.
  At the next oracle (914 checks, not yet the pin): `1F`, on a WebSocket-listener check that the same draft made
  optional. See `CONFORMANCE-MATRIX.md`.
- **Codec C-ABI §3.7: `ec_ed25519_verify` MUST refuse `S ≥ L`.** Both implementations already do, and the differential
  now drives it. It also reports, without failing, that the two implementations disagree on a small-order public key.

- **Tier M1's five peers are built to the next draft of that amendment** (wording only, no ruling reversed):
  - **A dialer accepts the responder's identity only as the identity entity**, the `system/peer` whose content hash is
    derived from its own `{public_key, key_type}`. A responder whose first frame carries its key only in a
    `system/peer` with any further member is refused, even when that entity's own signature over the proof verifies.
    Before, each peer kept some satisfying `system/peer` (the first, or the lowest hash) and could record a planted one.
  - **A signature an operation carries in `included`, whose slot already holds a different verifying signature, is
    skipped and the operation succeeds**; a write that names that slot is still `400 signature_path_conflict`.
- Measured at the 912-check set `23552437…`: **0F on all five** (`458P/338W/0F/116S`, `lean`
  `459P/337W/0F/116S`). See `CONFORMANCE-MATRIX.md`.

- **Tier M1's five peers are built to spec `0.8.3.29`** (unreleased) **and to the first proposed amendment to it:**
  - **Any signature by the named signer that verifies satisfies a check** — the request's, each chain link's and
    constituent's, the session proof in both directions, a response's, and a delivered grant's. A third party who adds a
    signature that does not verify, or a second `system/peer` that derives the same identity, no longer denies anything.
  - **A resource entry (`targets` and `exclude`) with an empty path segment or a control character (U+0000–U+001F,
    U+007F) is `400 invalid_path`**, as is a tree write of such a path. `entity://{p}/x` answers exactly as `/{p}/x`.
  - **A concrete resource entry whose first segment is not a peer id is no longer `400`**: it is answered by scope
    (`403 capability_denied`), and an `exclude` pattern such as `/*/secret` is admitted.
  - **A `tree:put` at a signature slot that cannot bind there is `400 signature_path_conflict`** (was
    `403 permission_denied`) and binds nothing anywhere.
- Measured at the 911-check set `96437c8d…`: **0F on all five** (`457P/338W/0F/116S`, `lean`
  `458P/337W/0F/116S`). See `CONFORMANCE-MATRIX.md`.

- **Tier M1's five peers (`go`, `haskell`, `lean`, `ocaml`, `swift`) are built to spec `0.8.3.28`** (unreleased
  text; `0.8.3.27` folded the revision these peers had implemented ahead of it, and `0.8.3.28` restates it without
  changing a rule), **and a counterpart that has not built it is refused.** A frame's wrapper is closed: an
  envelope holds only `root` and `included`, an entity directly in it only `type`, `data` and `content_hash`, and
  an `included` with no entries must be written absent. **A sender that writes `included: {}` — commonly on
  requests with no author, such as a session renewal — is refused `400 invalid_request` and waits out its
  deadline.** Fields inside `data` stay open exactly as before; only the framing around entities is closed.
- **Every response these peers send is signed and names the request it answers**, by a hash over the request's
  root and its `included` keys, and a caller accepts a response only when both hold. **The opt-in that still
  accepted an unsigned, unnamed response on a secure channel is removed**, so that holds on every binding. A
  session proof must name the channel binding it was made on and the declarations it was sent with.
- **A request carried on another party's session is verified on its own signature and runs under its own
  capability**, and must carry its author's deadline (`expires_at`). Request ids are random per request.
- **These peers do not offer at-most-once execution.** A request carrying `once: true` is refused
  `501 once_unsupported`, after every other refusal that could stop it; `once: true` with no `author` or no
  `expires_at` is `400 invalid_request`, and `once: false` is the same request as no `once`.
- **The `authenticate` grant is a bare record `{token}`, never an entity envelope.** Four of the five used to
  write it as an envelope and accepted only that form, so a counterpart sending the correct record could not
  present a grant to them. Both ends are fixed; the envelope form is now refused `400 invalid_request`.
- **All five serve all three channel bindings the spec defines — `ecs` (the default), `tls13` and `plain`** — and
  every ordered pair of them completes a session on each binding (75 of 75 pair-bindings, 24 checks each).
  `lean`, `ocaml` and `swift` gained `tls13` and `plain` on OpenSSL. `haskell`'s `tls13` now interoperates
  across TLS stacks: its build image patches the TLS library it uses, whose stock release computes the
  RFC 9266 channel-binding exporter incorrectly.
- **These five also implement the proposed amendment to `0.8.3.28` that corrects the fold where its text
  contradicts itself** (not yet folded into the spec text). Each change below refuses an input these peers
  used to accept, or answers it with a different code:
  - **Every member of a request is typed in full before anything else is judged.** `params` must be an
    entity whose content hash binds it, so a bare map or a false hash is `400 invalid_request`. A `resource`'s
    `targets` (required) and `exclude` must be lists of paths. `bounds`, `deliver_to` and `audience` are typed
    the same way, and a member the core does not define is still ignored.
  - **A malformed resource target such as `../x` is `400 invalid_path` before handler resolution and before
    any authority is judged**, so every caller gets the same answer. A request at a path with no handler is
    `404 handler_not_found`, even when its capability has expired.
  - **A refusal at the receive boundary no longer depends on the order of an envelope's `included` map**: the
    causes are judged one at a time across every entity.
  - **A session's own operations (`renew`, the second `authenticate`, and the rest) are refused `400
    invalid_request` if they carry `author` or `capability`**, and these peers never send one that way.
    `once: true` on one is `501`, `409` or `400`, by the same order every other refusal there follows.
  - A refusal that could not read a request id carries the empty string, and these peers never send an
    empty request id.
  - **A `get` with no `resource` is checked on the prefix it lists**, the root for the empty target, as if the
    caller had named it: a capability that does not cover it is `403 capability_denied`, where it used to be a
    `200` with an empty listing.
  - **An empty `targets` list and an empty `request_id` are `400 invalid_request`**, before any authority is
    judged. A target that a request also excludes is still `400 path_required`.
  - **When an envelope carries both a malformed hash and one of a format the peer does not run, the answer is
    `400 invalid_request` whatever their order**, and `400 unsupported_content_hash_format` only when no hash is
    malformed.
  - **A session's own operations are also refused if they carry `audience` or `expires_at`**, still after `501`
    and `409`, and these peers never send one that way.
  - **A resource `exclude` entry such as `../x` is `400 invalid_path`**, as a target already was.
- Measured at the 905-check set `cfc73bc1…`: **0F on all five** (`451P/338W/0F/116S`, `lean`
  `452P/337W/0F/116S`). See `CONFORMANCE-MATRIX.md`.

### Fixed

- **The five tier-M1 peers could hang up on an honest initiator without answering its `authenticate`.** An
  initiator may send its next request right behind `authenticate`. When the two arrived in one transport message
  and together took the connection past the 64 KiB allowed before authentication, the peer ended the connection
  before reading the `authenticate` at all. The peers now count that allowance only up to the end of the
  `authenticate`, decide it, and then treat what follows as a request on the established session, or discard it if
  the `authenticate` was refused. This is the behaviour `0.8.4` specifies
  (the `-42-A` amendment, now folded). Each peer has tests on all three channel bindings that
  failed before the fix.
- **The `typescript` peer exited when a client hung up on it.** A caller that sent a truncated frame and
  reset the connection before reading the refusal made the refusal's write fail, and with no socket error
  listener Node ended the whole process, so every later caller was refused. A failed socket now closes
  that one connection and the peer keeps serving. The peer's suite has a test that crashed before the fix.
- **The cohort census printed one summary line too few in probe mode.** `lean` and `unison` returned
  before printing theirs, and the probe table showed an empty peer name for every probe that succeeded.
  Every announced peer now prints exactly one line.
- **An honest request could be denied by anyone on its path.** A request's author signature was found by
  taking the first signature over the root, so an extra signature added by a third party — valid or forged,
  by any signer — made the request fail: on three of the five whenever the extra signature happened to
  sort first, and on the other two at random. Any
  verifying signature by the author now suffices, and other signatures over the root are ignored.
- **`ocaml` answered a malformed `params` with `500 internal_error`**; it is `400 invalid_request`, and the
  store path can no longer turn a caller's bad bytes into a `500`.
- **`go` established a session on an `authenticate` whose grant token is the all-zero hash**, which is never a
  valid content hash; it is refused `400 invalid_request`, as the other four already did.
- **`swift` skipped the resource check in authorization when a request's `targets` was not a list.** No data
  was served, because the tree handler's own checks caught it, but a handler without them would have been
  exposed. Such a request is now refused before authorization, and the authorization path refuses a resource
  it cannot read instead of skipping it.

- **Two container recipes no longer build, and both are fixed.** `datalog-toolchain` failed because an
  exact pin on a Rust library said nothing about its macro sibling — the two crates were resolved
  fresh from the registry on every build, and when the macro published a new version it emitted a call
  into a symbol the pinned library does not have. A lockfile the crate's own comment claimed to
  generate did not exist; it is now committed and the build is `--locked`. `cobol-toolchain` failed
  because a file moved between two distribution packages: the recipe pinned the one that used to own
  `/usr/bin/cobcrun`, the dependency on the other is unversioned, and the unpinned one arrived at a
  newer version that now owns the same path. Both verified by rebuilding from scratch.
- **The dependency-pin audits were not auditing anything, and one of them was reporting success.**
  Both read recorded pins with a pattern that matched the wrong text on every recipe — the first thing
  on the line that *looked* like a fetch is the command that makes the fetch script executable — so
  the version and release they compared against were nonsense words. Measured: **0 of 98 recorded pins
  across 16 images were being examined.** One audit therefore declared every pin in the tree missing
  (so loudly it read as broken), and the other declared the tree complete after inspecting nothing.
  Repaired, and both now refuse to report at all unless the number of pins they examined equals the
  number the recipes record, counted independently. The repaired audits then found **18 incomplete pin
  groups across 7 images** — packages that a pinned package requires at its own exact version and that
  nothing pinned, each of which becomes an unbuildable image the day the distribution moves on. All 18
  are now pinned.

- **The 26 stale `run-origination-core.sh` instructions are corrected** — 23 peer `README.md`, 3
  `LOAD.md` and 3 `run-s4.sh` comments. `0.8.3` declared this pass as owed; each mention now says
  where those checks run (inside that peer's `run-s4.sh`, for all 46 peers) rather than being deleted
  silently, because a reader who followed the old line needs to know what replaced it. Per-peer
  `status/` reports and the matrix's dated rows still name the retired script and are **correct as
  written** — they are evidence of what was run on a day.

### Added

- **A new corpus, `protocol-generator/shared/test-vectors/ed448-strict/`:** 25 known-answer vectors for exact Ed448
  verification (pure Ed448, empty context), the twin of `ed25519-strict/`, with their generator. The generator
  reproduces RFC 8032's first Ed448 test vector on every run, and `make lint` regenerates the corpus and fails if it
  differs. Its README records what three common libraries answer: none of them is exact on its own.
- **`protocol-generator/shared/spec-data/v0.8.4/`** — the released `0.8.4` specification text, vendored
  byte-for-byte and digest-verified, with the three channel-binding documents under `channels/`. It specifies the
  session layer every connection begins with. The five tier-M1 peers are built to it; the other 41 are written against `0.8.2.31` and catch up.
- **`protocol-generator/shared/test-vectors/session/`** — a new corpus of seeded known-answer values for that
  session layer: the hybrid X25519 + ML-KEM-768 handshake, its retry prologue, and the transport messages. The
  values are the ones three independently written implementations (C, Rust and Go) agree on, field for field;
  provenance is in the corpus's own changelog.
- **`tools/spec-pin-gate.py` gains the version-vocabulary checks** a closed series needs: the last
  four-component mark orders as level with the release that renamed it, a mark beyond it is an error
  rather than a value that quietly becomes the cohort's newest, and the sentence naming the newest
  vendored snapshot is checked against the directory that holds it. It also refuses a superseded snapshot that
  nothing is declared to read, so moving the pin removes the old copy in the same change.

### Known gaps

- **Keystone's shared checks have no row yet for the refused-session deadline; each peer covers it in its own
  tests.**

## [0.8.3] — 2026-09-22

A running record, not a version claim. **`CONFORMANCE-MATRIX.md` is the authoritative
per-peer state** — the entries here are a summary of what moved and why, and they defer to
it on numbers.

### Which of these you already have

This section used to open *"no release has been cut."* That was wrong when it was written
and it is corrected here. **Two releases have been published: `0.8.0`, the initial public
research preview, and `0.8.2`, published 2026-08-24** — the release in which the research
corpus became readable, and the one that took the published tree from 1,368 to 2,720 files.
Neither had a heading in this file until this release, which adds them: everything under
`0.8.2` below is what that release shipped, and everything above it is new here.

**The boundary is exact: everything from *Release readiness (2026-08-23)* downward is what
`0.8.2` shipped. Everything above it is new since.** `VERSION` was corrected to `0.8.2` in
that change, having been left at `0.8.0` through that release; it reads `0.8.3` here.

### Changed in ways that can break an existing caller

**No published conformance number moves and no peer's on-wire behaviour changed.** The
cohort stands at **46 of 46 · 778 · 0F**. The breaks below are to *harness and corpus
paths* — files that were on public `master` and are not in this tree any more — and
anything that pinned one of those paths stops working. `.release-removals` at the repo root
records each of them with where it went.

- **The origination axis is retired. Its 31 `protocol-generator/<lang>/run-origination-core.sh`
  entry points are gone**, with no shim. The three §6.11 reentry checks it carried did not go
  anywhere: they run for **all 46 peers** inside the ordinary census — that peer's
  `run-s4.sh` — instead of for the 31 that happened to have a harness. **If something told
  you to run `run-origination-core.sh`, run `run-s4.sh` instead.** ⚠ That includes 24 peer
  `README.md` files in this tree that still print the old command; they are wrong and are
  being corrected as a separate pass. The per-peer `status/` reports that cite it are dated
  records of what was run on a day, and those are correct as written.
- **The test-vector corpora are de-versioned: `protocol-generator/shared/test-vectors/v0.8.0/`
  no longer exists.** Its nine files are replaced by name-identified corpora under
  `shared/test-vectors/{ecf-conformance,crypto-agility,type-registry}/`, each carrying its
  own `CHANGELOG.md` in place of a version integer. **This one is not a pure rename and a
  repointing consumer should know why.** `v0.8.0/agility-vectors-v1.cbor` was a *superseded
  duplicate* of the crypto-agility corpus that was already correctly vendored beside it, and
  the two did not agree: the old copy pinned a re-hash construction the current specification
  requires a peer to **refuse**. Nothing failed while both copies existed, because every
  consumer reading the old path got the old bytes and agreed with them. **If you pinned the
  old path, you pinned retracted bytes** — repointing is a correctness fix, not a path change.
- **`protocol-generator/{julia,nim}/run-smoke.sh` are renamed `run-s3.sh`**, matching every
  other peer. Same script, same behaviour.
- **Four peer CI workflows lose their `origination-core` step**, which invoked the deleted
  script. The coverage is already in the `run-s4.sh` step above it in the same workflow.
- **`containers/dart-toolchain/prefetch/pubspec.yaml` is gone.** It was a second copy of the
  Dart peer's dependency pins; the prefetch layer now seeds from the peer's own
  `pubspec.lock`. Nothing outside the build image read it.

**Not breaking:** the `/entity-rosetta` skill surface, the codec C-ABI contract, the
`--profile core` gate, the peer startup conventions, and every generated peer's exported
API are unchanged.

### Agent docs restructured to the 2026-09 doc standard (2026-09-17)

**`AGENTS.md` went from 508,792 B to 26,467 B and nothing was deleted.** It had grown to that size
because it was the only file whose name invited a session to record what it had just learned. The
durable findings now live in **`docs/agents/memory/`** — thirteen files, one per part of the system,
each opening with an *"Arrive here when"* line so it is findable by the symptom a reader arrives
with, indexed by `docs/agents/memory/INDEX.md`, and all declared canonical.

- **Moved, not rewritten.** All 171 entry bodies were verified present verbatim in the new tree
  before the old section was cut, plus 12 blocks relocated out of the setup, build and boundary
  sections. Nothing was summarised, condensed or dropped.
- **They publish, deliberately.** This is the durable answer to *"one protocol, 46 substrates, what
  did that teach"* — the same material the repo already published inside `AGENTS.md`.
- **The directory is bounded by one rule:** an entry that could become a check should become one,
  and is then deleted from memory. Memory is where a finding waits while it is still only prose; it
  is not where findings retire.
- **`docs/outbox/`** now holds the cross-repo routing packets, and is never declared canonical.
  Existing packet filenames are unchanged — they are cited by dated records, and back-editing a
  dated snapshot destroys its value as evidence.
- **`CANONICAL-DOCS.toml`** gained `[[area]]` and `[[living]]` declarations describing what each
  directory *is*, so a check that assumes one layout does not fire on ours.
- **New gate — `tools/doc-standard-gate.py`**, in `make lint`: ten checks, each printing the count
  it examined, with a 13-plant regression suite that refuses to run against a red baseline.

Two stale claims were corrected in the process. `AGENTS.md` asserted it was neither published nor in
`coherence-gate` check 6's scope; it is declared, ships on public `master`, and is not exempt, so
both clauses were false. And `docs/STATUS.md` cited two escalation packets by a path the release
strips — now cited by routing date instead.

No peer source changed and no conformance number moved: all 46 peers remain at `778 · 0F`.

### A gate for internal coherence (2026-08-30) — the hole the other five could not see

`make lint` gained `tools/coherence-gate.py`. The five existing gates ask whether numbers are
*comparable*, whether anchors *resolve*, whether links reach real *files* — and all of them pass
a tree in which the status matrix publishes `595P/54W` for a peer whose own committed report says
`313P/336W`. Every documentation defect found in the fortnight before this existed was found by
walking the tree by hand with `make lint` green throughout.

- **Gating:** all 46 primary-table rows and all 46 per-peer prose banners must equal the peer's
  committed `CONFORMANCE-REPORT.json`, headline total and FAIL count included. A row whose name
  does not resolve to a peer directory is an error, never a skip.
- **Reported, not gating:** superseded figures quoted elsewhere in prose. This repo keeps those
  deliberately — one footnote preserves a peer's entire FAIL-count progression because the
  sequence is the finding — and hard-failing them would hold the gate permanently red.
- **Dated `>` note blocks are exempt everywhere.** They are a build log, and a build log that
  gets back-edited stops being evidence of anything.
- **Regression suite included** (`--self-test`): every check is proved against a planted defect,
  including that a dated block is *not* gated and that an external `§9z` is *not* flagged.

**The first thing it found was ours, and eight days stale: 13 published per-peer banners were
still anchored on a dead `dev` commit.** `status-banner.py` was built on 2026-08-28 precisely so
these cite the **content digest** rather than the oracle's commit ([ADR-0012] Am. 1) — but it
only ever changed what *new* banners say. The thirteen written by an earlier hand pass were never
regenerated and still named a commit that resolves for no outside reader, in files that publish.
All 46 are now digest-form, and the gate fails on any banner citing an oracle commit. **A tool
that prevents a defect going forward is not a fix for the instances already on disk** — after
landing one, grep the tree for the class and count.

Two things the build itself taught, both now in `AGENTS.md`. The banner check searched for the
compact `NNNP/NNW/NF/NNNS` form while banners spell the figures longhand, so it matched nothing
and printed *"OK — 46 rows and **0** banners agree"* — **a vacuous check reads exactly like a
passing one, and only printing the count exposed it**; the self-test now asserts the population,
not just an empty error list. And the requested "flag a `§N` with no matching heading" check was
**cut back rather than shipped noisy**: there is no textual discriminator between `§5` meaning
this file's §5 and `§5` meaning the spec's, and the heuristic produced 124 false positives and 0
true positives across the tree. It is scoped to three files with the fragility stated in source.

### ISA host hardening ported (2026-08-30) — `asm-arm64` and `riscv64` reach `313P/336W`

`asm-x86_64`'s four `host.s`/`dispatch.s` hardenings went across to the other two ISA peers, so all
three now sit on the same row: the child closes the **inherited listen fd**; a **30 s socket idle
deadline** bounds a connection waiting on bytes that never arrive; the **§4.10(c) admission bound**
caps live connection children at 64 and refuses the rest by close; and the **§4.10(a) oversize path**
answers `413 payload_too_large` immediately rather than draining the declared body first.

- `r3_connection_flood` WARN → PASS on both. **Exactly one check moved on each peer**, verified
  per-check before against after; both stay `755 · 0F`.
- **This was ISA parity, not catch-up.** `r3_connection_flood` was WARNing on 44 of 46 peers with
  only `asm-x86_64` and `pd` self-bound, and is now 42 of 46. §4.10(c) is a SHOULD that most peers
  delegate to the supervisor; the cohort-wide finding is unchanged.
- **The admission counter has to be reaped twice** — before the blocking `accept4` *and* after it
  returns. The first reap runs before the parent parks, so children that exit while it is parked are
  still counted as live when it wakes; at the bound that makes a working cap present as a dead peer.
- **On RISC-V the bound is a value comparison, not a compare-then-branch-on-flag**, since the ISA has
  no condition-flags register — the same restatement §5.6 rule 3's overflow test needed.
- §4.10(a)'s "reject *before* fully buffering" forbids the drain that reads as the more polite
  choice: draining a declared body to keep the stream framed is the fully-buffering the section
  forbids, one buffer at a time.

### ISA type-registry scope (2026-08-30) — **a correct fix that lowered a published pass count by 282**

The last unambiguous defect behind a green row is closed. `asm-x86_64`, `asm-arm64` and `riscv64`
published ~200 type-registry entries including whole standard-extension vocabularies — `compute/*`,
`system/registry/*`, `clock/*`, `continuation/*`, `relay/*`, `query/*` and more — against the
standing rule that a core peer never pre-publishes them. The oracle scores non-floor types
*matched-if-present*, so those entries had been converting **282 `type_system` WARNs into PASSes**.

- **`src/typestore.s` is now filtered to the 53-name core floor.** `asm-x86_64` `595P/54W →
  313P/336W`; `asm-arm64` and `riscv64` `594P/55W → 312P/337W`. All three remain `755 · 0F`, and all
  three now sit on the cohort-standard row instead of above it.
- **The pass count falling by 282 IS the fix.** Verified per-check on each peer, before against
  after: exactly 282 checks changed, every one in `type_system`, every one PASS→WARN, and nothing
  outside that category moved. The three remaining severity deltas against `go` are all pre-existing
  and named elsewhere. A higher pass count from a scope violation is not better conformance.
- **The scope filter belongs at the point of publication, not in the harvest.** These peers have no
  data model to reflect a registry over, so the store is harvested byte-exact from the *reference*
  peer — which is a full peer and serves every extension vocabulary. The harvest is left intact as
  evidence of what it serves; `gen-typestore.py` filters, carrying the floor as a fail-closed
  **keep-list** (a drop-list would silently publish whatever a future harvest adds, while a missing
  floor type is a loud hard FAIL).
- **`riscv64`'s harvest input had never been committed** — 0 files tracked, not gitignored, simply
  absent — so its generator could not run from a clean clone and its `typestore.s` was an artifact
  with no in-tree input. Now committed; all three regenerate byte-identically from their own copy.

The floor was corroborated exact rather than assumed: `rust python haskell ocaml swift java c
typescript` publish a set byte-for-name identical to `go`'s 53, with no extension vocabulary in any
of them.

### `apl` was never unmeasurable (2026-08-30) — **45 → 46 of 46, the cohort closes for real**

Filed hours after the entry below, which claimed the cohort was closed at 45 with `apl` excluded
"for an upstream toolchain reason." That claim was wrong in three independent ways, and each was
checkable in under a minute:

- **GNU did not delete `apl-1.9.tar.gz`.** It reorganized `gnu/apl/` into per-version
  subdirectories when 2.0 shipped. `ftp.gnu.org/gnu/apl/apl-1.9/apl-1.9.tar.gz` answers **HTTP
  200**. The 2026-08-27 investigation checked six mirrors, found the *flat* path 404 on all of
  them, and read that as deletion — but every mirror carries the same reorganization, so six
  agreeing sources were six copies of one observation. **A path change and a deletion look
  identical from a single URL, and mirroring does not make the sample independent.**
- **The image was not unbuildable.** It had been moved to APL 2.0 on 2026-08-27 and **built
  successfully on 2026-08-28**. Nobody ran the peer against it.
- **The census hard-coded `apl) ... rc=125`**, so the one peer nobody could measure was the one
  peer the census would not attempt. The exclusion removed the only thing that could falsify it.

One harness invocation produced a valid 755-check measurement in 109 s. Final:
**`755 · 0F — 311P/338W/0F/106S` at digest `95edd774…`**, measured twice by two destinations of the
same tool and agreeing byte-for-byte. `check-set-gate.py --tracked` reads **46 / 46**.

**Seven of the 8 failures were cohort classes this peer had sat out**, including the §6.2
reserved-pattern register guard that reached 44 of 45 peers on 2026-08-17 — `apl` was the sole
omission, and the label is why. Two are worth naming:

- **The F40 id-scope pair reproduced `cobol`'s two-defects-holding-each-other-up shape exactly.**
  `handlers`, `operations` and `peers` are ID-scope (§5.2/F40) and must match literally; all three
  were being canonicalized, so an include of `/{local}/get` authorized the bare `get` while an
  exclude of `/*/get` denied it. Removing the canonicalization alone takes every CAP check to 403,
  because the handlers dimension was separately compared as the *absolute resolved path* against
  grants that name handlers relatively. Neither defect is visible while the other stands.
- **The §6.3 400 branch existed and was unreachable.** `OnFrame` had the
  `400 non_canonical_ecf` response ready, but the `WirePeek` that recovers the `request_id` used the
  strict decoder, so a tagged frame bailed two lines earlier and was dropped on the floor. The
  cohort-standard salvage decode took CAP-6a from WARN to PASS on all six variants and cut the run
  from 149 s to 89 s — the dropped frames had been billing each caller a full timeout. **A refusal
  that exists but cannot be reached is a §4.9(c) silent drop.**

**The rule, ratcheted in `AGENTS.md`: an exclusion is a claim with an expiry date.** This one
asserted a fact about someone else's web server, was never re-checked, survived the repair of its
own cause, and was enforced by the tool that would have disproved it — while silently converting a
published headline from a measurement into an assumption. `run-cohort-census.sh` now carries no
per-peer exclusion at all; a peer can only leave the census by leaving the roster, where
`tier-status.py` reports it.

*Also corrected here: `AGENTS.md`'s ratified lesson "an upstream tarball can be DELETED, not merely
superseded" rested on this false premise. The conclusion — record the digest, prefer an archive —
survives; the evidence for it does not, and the entry now says so.*

### The cohort closes (2026-08-30) — 41 publishable peers → **45 of 45 measurable**

*(Superseded the same day by the entry above: it was 46 of 46, and `apl` was measurable. Left in
place because the four peers below are accurate and the wrong premise is the more useful record.)*

The last four peers reached `755 · 0F` at the pinned check set. `apl` remains unmeasurable for an
upstream toolchain reason (GNU deleted the pinned tarball), which is not a conformance state.

**Two of the four had been misdiagnosed, and saying so is the point of this entry.**

- **`cobol` 30F → 0F — 24 of the 30 were a cascade.** `tree-handler` copied the wire entity into a
  fixed 8192-byte field with the length computed from wire offsets and no test between the two. A
  16 KiB `tree.put` — the oracle's own staging payload — overflowed it, glibc's `_FORTIFY_SOURCE`
  **terminated the peer**, and every check after that reported connection-refused. Two more copies
  of the same shape were reachable from the wire. All three now bound before the copy and answer a
  status. **The peer's oversize-frame path was correct throughout**, which is exactly why the defect
  survived: `resource_bounds` passes, so "oversize frames are handled" reads as evidence. The
  in-range path was the one without a guard. Underneath sat five real defects, including a
  `created_at` that was a compile-time constant and an id-scope dimension that was being
  canonicalized — which overgranted *and* over-denied at the same time.
- **`asm-x86_64` · `asm-arm64` · `riscv64` INVALID → 0F — the "connection-pressure family" never
  existed.** These three were quarantined for months as starved runs. The cause was a §4.9(c) silent
  drop: the op-routing ladder compares an operation's *length* before its bytes, `ping` collides
  with `echo` at length 4, and that branch returned without writing any frame. Every
  connection-churn cycle ends with a `ping`, so every cycle burned the caller's full 20 s read
  deadline; the suite's 10-minute budget expired at cycle 29 of 100 with nine categories never run.
  `concurrency`: 599 s → 1.1 s, 6/6. **A silent drop is billed to the caller, so it presents as the
  peer being slow rather than wrong** — five separate investigations of the peer's health all
  correctly found a healthy peer. `CONFORMANCE-MATRIX.md` §1a carries the retraction with the
  superseded measurements left intact.
- **All three ISA peers also gained the full §5.5 delegation chain**, §5.6 attenuation, §5.5a
  framing, §3.6 K-of-N and the §6.2 mint ceiling, ported from `wasm-wat`. Their CAP-5/CAP-6 failures
  were never the mint: both checks present a *delegated* capability and were refused two gates
  earlier by a fail-closed root-trust placeholder. `asm-arm64` and `riscv64` came back
  severity-identical on all 755 checks.

**Disclosed rather than closed.** The ISA trio still over-publishes extension type vocabularies, so
their `594-595P/53-55W` is a scope violation and not better conformance than the cohort-standard
`312P/337W` *(closed later the same day — see the ISA type-registry scope entry above)*;
`asm-arm64`/`riscv64` never received `asm-x86_64`'s §4.10(c) admission bound (a SHOULD,
scored WARN); `cobol` cannot accept two concurrency probes' payloads and now refuses them with `413`
instead of crashing. **45 of 45 is cohort-consistency, not independent convergence** — one
generation lineage, one author's vectors, one pinned check set.

### The CAP propagation (2026-08-28) — 13 publishable peers → 39 of 45

One unimplemented spec feature, measured across the cohort, now closed everywhere it could be
closed. §5.6's MIN_DEFINED mint ceiling was absent in **every** peer — `mintToken` set no
`expires_at` at all — and no conformance vector exercised it until the 2026-08-21 re-pin.

- **36 languages, one fix shape, unchanged.** Roughly 200 lines over five or six files, in the
  same five places every time: capability mint, codec salvage decode, wire `400`, read loop,
  policy lookup. **That invariance is the evidence the spec reading is right**, not merely that
  the tests pass — a reading that needed 36 different shapes would be 36 different readings.
- **Two peers were carrying more than the CAP trio, and both surfaced the same way — fixing a
  wrong denial made the FAIL count go UP, and the new failures were the truth.** `sql` went
  2F → 7F → 0F: a §5.5a scope-canonicalization bug had been denying every delegated capability,
  and that wrong denial was answering five checks it had nothing to do with — the peer had no
  chain-attenuation rung at all and no §6.2 mint-bound check anywhere. `datalog` was the same
  shape via an `entity://` URI-parsing defect. **When a fix raises a peer's FAIL count, do not
  revert to protect the row.**
- **A partial implementation of a new rule is worse than its absence.** `nim` was the only peer
  that already had a §5.6 ceiling, and it was wrong three independent ways: ttl-only, so a minted
  token outlived the capability authorizing it by ten years; the clock sampled twice, so the
  emitted `created_at` and the expiry derived from it were different instants; and an overflowing
  ttl wrapped to an *earlier* expiry instead of dropping the term. All three still returned `200`
  with a plausible-looking `expires_at`. **MIN_DEFINED is a value reached by construction, not a
  bound verified by comparison** — grep for a comparison against the clamped value and treat a
  hit as unimplemented.
- **Three peers in the count were never broken.** `rust-wasm`, `rust-wasm-wasmtime` and
  `node-red` are thin seams over `../rust` and the `typescript` engine, both fixed 2026-08-22.
  They were measured against build artifacts a week older than the source they compile: the
  census hardcodes `NOBUILD=1` for the wasm peers, and `node-red`'s harness rebuilds only when
  its bundle is *missing*, never when it is merely stale. Forced rebuild → 0F, first try.
- **`tools/tier-status.py` was applying its reverify overlay unconditionally** — the identical
  defect `check-set-gate.py` was fixed for six days earlier, in the file beside it, reading the
  same directory. Three reports from a retired pin therefore outranked the fresh census
  indefinitely. Overlay now applies only when newer, and says so on stderr when it skips one.
  **When two gates disagree about which peers are green, suspect the input before the peers.**
- **`tools/status-banner.py`** generates each peer's prose `CONFORMANCE-REPORT.md` banner from
  that peer's own committed JSON, and refuses to write one from a report that is not at the
  pinned check set. A per-peer number that publishes now gets written by a tool that reads the
  measurement, not by a person reading the measurement.

**What remains is six separate problems, not one shared debt:** `cobol` 30F (its standing
liveness cascade), the `asm-x86_64`/`asm-arm64`/`riscv64` trio (INVALID measurements, a
connection-pressure family), `wasm-wat` 2F and `turbowarp` 3F (hand-authored / exploratory,
unstarted), and `apl` (upstream-blocked, unmeasured). None of them is the mint ceiling.

## [0.8.2] — 2026-08-24

### Release readiness (2026-08-23) — the published tree is what we actually claim it is

No peer changed and no number moved. This was the pass that asked, for the first time, whether the
tree a reader receives matches the tree we describe — and the answer was no in eight places.

- **Every published number is anchored on a CONTENT DIGEST, not a commit** ([ADR-0012] Amendment 1).
  Published commits are authored fresh at the release boundary, so a hash from our internal history
  resolves for no outside reader — and it had already fired: the matrix on public `master` anchored
  its 665-check counts on an oracle commit that exists in no repo in the ecosystem, killed by a
  mirror history rewrite six weeks earlier. (Naming that commit here would repeat the defect this
  entry describes, which is how it got into the ecosystem standard's own copy.) The three anchors are now
  published beside the numbers with the reproduction recipe; `tools/pin-gate.py` gates against the
  column reverting to a commit and against a hand-copied digest drifting from `tools/oracle-pin.env`.
- **A fresh clone built the WRONG oracle and exited 0.** `oracle-bootstrap.sh` fell back to a public
  commit whose check set is missing the three `capability` checks that are this release's entire
  finding, printed a NOTE, and installed it — so an adopter got a clean build, a green run, and 32
  peers passing that the matrix says fail. An anchor mismatch is now a **hard stop, exit 3**. A
  second bug in the same script compared the install against itself and reported agreement.
  All 46 peer harnesses gained a preflight; they had been exiting 0 with no oracle present.
- **The 25 spec findings now publish.** `SPEC-FINDINGS-LOG.md` is declared canonical, ships, indexes
  every finding and calls one a front door — and every document it named was being deleted from the
  public tree. They moved to `protocol-generator/shared/findings/` under undated names, with an
  index. Two of them were already dangling from *published* peer status docs at paths that had not
  existed for weeks.
- **Nine more named-but-deleted files** — four diagnostics and five cross-cutting paradigm surveys,
  moved to `protocol-generator/shared/{diagnostics,evaluations}/`. One of them was printed by
  `check-set-gate.py` at runtime as the reader's next step.
- **Eight already-public top-level files were one release from silent deletion** — `AGENTS.md`,
  `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md` and four more sat undeclared under a keep-list
  the repo had documented as a scrub-list. Declaring them is the whole fix.
- **`docs/STATUS.md`** — the rolling log moved out of `docs/status/` and publishes again; the dated
  snapshots beside it do not. Separable by path rather than by filename.
- **New gate:** `tools/link-gate.py` (in `make lint`) resolves every relative markdown link against
  disk. Nine gates ran across this repo and the release pipeline and none asked whether a published
  document points at something a reader can open.
- **Two internal-token leaks** removed from files that already publish.
- **README** corrected a self-contradicting peer count and a cohort breakdown that accounted for 43
  of 46 peers.

### Tier M2 complete (2026-08-22) — **13 of 45 peers publishable**, and the CAP-6a fail-open has two mechanisms

- **Tier M2 is 8/8 at `--profile core` 0-FAIL**, so M1 and M2 are both complete and **13 peers are
  publishable, up from 5.** `rust` `python` `java` `kotlin` `elixir` at `755 · 0F —
  312P/337W/0F/106S`; `common-lisp` at `755 · 0F — 311P/338W/0F/106S`; plus `typescript`
  (`312P/337W`) and `csharp` (`313P/336W`). All six new reports are check-set-comparable with zero
  `budget_exhausted` categories.
- **`typescript` (84F) and `csharp` (INVALID) were ONE defect, not two.** Both were §6.3's missing
  `400 non_canonical_ecf`; the only difference is what the peer does with the connection after
  refusing. `typescript` **closes** → every later check fails instantly → 84F on a valid, complete
  755-check run. `csharp` **drops and holds the connection open** → every later check waits out a
  timeout (CAP-6a alone: 120 060 ms) → budget expires, 9 categories never run → quarantined as an
  INVALID measurement with a *smaller* FAIL count (52). **The hang-form is strictly harder to see:
  it scores lower and files under "harness problem."** The diagnostic that resolved it was cheap —
  compare the first-FAIL index and first-transport-error index against a peer known to carry the
  defect; identical (558/559/560, onset 563) means same bug. `csharp`: 18 m 20 s → **7.2 s**.
- **CAP-6a's fail-open has TWO mechanisms, and the grep that catches one misses the other.** M1
  found only the first. **Null-collapse** (`rust`, `python`, `elixir` + all five M1 peers): the
  accessor answers the same "nothing" for absent and for present-but-negative, so the check is
  **skipped**. **Arithmetic fail-open** (`java`, `kotlin`, `common-lisp`): `Cbor.uint` returns the
  `BigInteger` of *any* int, `entity-uint` is `(when (integerp v) v)` — a negative flows straight
  through, so the check **is not skipped; it runs and returns the wrong answer**, because
  `now < not_before` is false for a negative `not_before`. No null, no `Option`, no skip. **The
  invariant is the ordering, not the null-handling:** a representability check must run *before* the
  range comparison in either shape. Both greps are named in `AGENTS.md`.
- **§6.3 is not optional even when the FAIL count is already zero.** `rust` and `common-lisp` reached
  0F while still scoring CAP-6a **WARN**: the `>2^64` half can only arrive as a major-type-6 tag and
  is rejected at decode, so it needs the §6.3 answer to be *scored* as a refusal at all.
- **The fix shape did not change once across thirteen languages** — ~200 lines over 5–6 files, the
  same five places (capability mint, codec salvage, wire 400, read loop, policy lookup). That
  invariance is itself evidence the spec reading is right, not merely that the tests pass.
- **Tooling fix:** `check-set-gate.py`'s `output/scratch/reverify/` overlay was **unconditional**,
  and that directory is scoped to neither a run nor a pin. Three reports left there on 2026-08-17 at
  the retired 740-check pin outranked the fresh 755-check census indefinitely,
  condemning `node-red`/`rust-wasm`/`rust-wasm-wasmtime` as non-comparable — **7 bad peers reported
  where the truth was 4**, on four-day-old evidence. The overlay now applies only when *newer* than
  what it would replace. **An input that predates what it supersedes is not an override, it is drift.**
- **Committed per-peer reports had drifted a pin behind the matrix — found AND fixed this session.**
  Every tracked `protocol-generator/<lang>/status/CONFORMANCE-REPORT.{md,json}` was at the retired
  740-check set or older (38 at 740, 4 at 682, 1 at 645, none at 755); several `.md` files still led
  with two-pins-ago banners quoting `552`/`576` totals. §1 of the matrix was never wrong —
  it is census-backed — but **a clone showed each peer's own committed report contradicting its
  published row**, and nothing gated those files. The cause was structural, not an oversight:
  `run-cohort-census.sh` deliberately never writes tracked reports (a census must not silently
  rewrite 45 signed-off records) and `output/` is gitignored, so no driver could refresh them.
  **Fixed three ways:** `run-cohort-census.sh --to-status` adds the missing destination to the *same*
  per-peer dispatch table (explicit opt-in, never the default — a second copy of that table is how
  the destinations would drift apart again); all **13 publishable peers were re-measured** against the
  pinned oracle, each reproducing its published number exactly (13/13 comparable); and
  `tools/check-set-gate.py --tracked` — now run by `make lint` — fails if a peer published as 0-FAIL
  carries a report from an older check set. Regression-tested by planting a 740-check report on `go`.
  That gate also fixed a real bug of its own: `collect()` keyed reports by path stem, and every
  tracked report is named `CONFORMANCE-REPORT.json`, so 45 peers collapsed to a single entry.
  The 32 unfixed peers' reports remain behind **by design** — they owe the *fix*, not the paperwork,
  and rejoin the gated set as the CAP fix reaches them. **Refreshing a tracked report is a
  MEASUREMENT — never hand-copy a census JSON onto one.**

### Release re-pin (2026-08-21) — both anchors moved, **M1 fixed, re-pin landed, full cohort re-measured**

- **Spec snapshot re-pinned `v0.8.0` → `v0.8.2`** (`protocol-generator/shared/spec-data/v0.8.2/`,
  a verbatim `cmp`-verified copy from `entity-core-protocol`, SHA-256-pinned per file in the snapshot's `MANIFEST.md`). **No peer has been
  regenerated against it yet** — that is a tracked gap; `pd`'s F37 `system/identity/peer-id` debt
  (3 files, the only peer affected, grep-verified) is its one known consequence.
- **`GUIDE-CONFORMANCE.md` is now pinned by hash** (`7d59fee6…`, `Status: Draft`) in that
  snapshot's `MANIFEST.md`. It stays out of `spec-data/` (non-normative, arch-owned), but
  "operator-carried" meant *unpinned* while every generated peer derives its conformance
  scaffolding from it — so no generation was reproducible. Now it is.
- **Oracle re-pinned — the 740-check set `8537d875…` → the 755-check set `95edd774…`.** 18 declared checks added; **5 gate `--profile core`,
  all in the `capability` category** (CAP-5, CAP-6, CAP-6a, CAP-2/3, CAP-7), the other 13
  extension-only. Attributed by resolving each check to its category *constant* and testing that
  against `coreProfileCategories` — never from commit messages. `core_gate_fingerprint` stayed
  byte-identical for the **fourth** consecutive time in this shape.
- **`--tier M1` re-run: all 5 peers FAILED, and all 5 were then FIXED** — `go` `haskell` `lean`
  `ocaml` `swift` now sit at **`755 · 0F — 312P/337W/0F/106S`**, identical across the five.
  `tools/tier-status.py --gate` exits 0; **the re-pin is landed.**
- **The failures were never regressions — they were a spec feature nobody had implemented.** §5.6's
  MIN_DEFINED temporal ceiling was **absent in every peer**: `mintToken` set no `expires_at` at all,
  so a `request`-minted ROOT token had no lifetime bound. No vector exercised it until this pin.
  Three defect classes came out of the fix, each ratcheted in `AGENTS.md` with an enforcement point:
  **(1)** §6.3's *"Rejection returns `400 non_canonical_ecf`"* — every peer rejected an undecodable
  frame and then said nothing, and on a peer that closes, one bad frame kills the connection (that
  is `lean`'s 81 cascade FAILs, and `typescript`'s 81); **(2)** CAP-6a fails **OPEN** because the
  idiomatic accessor collapses "absent" and "present but not a uint", so a capability with
  `expires_at: -1` skipped the expiry check and was honored with 200 — three of five peers;
  **(3)** `swift` only, §5.5a's per-link granter frames scope the **resource dimension only**, and
  over-applying them made a universal parent grant cover no child grant the moment a delegated cap
  arrived.
- **Full 45-peer census then run at that pin** — so every cell in `CONFORMANCE-MATRIX.md` is a
  fresh measurement at one pin, and the two-pin split is gone. **31 of the 40 unfixed peers fail
  nothing but the new CAP checks** (29 at exactly 3F with a byte-identical breakdown, 2 at 2F):
  **one missing feature measured 31 times, not 31 defects.** `typescript` 84F is 3 real + 81
  cascade (lean's defect); `cobol` 30F is the CAP trio plus its standing 27. **Four peers produced
  INVALID MEASUREMENTS** — `csharp` (new at this pin, 698/755) and the `asm`/`riscv64` trio
  (714/755), all starved; quarantined, not scored.
- **Tooling fix (found by arch):** `check_set_digest` was computed over `git archive` of
  `cmd/internal/validate`, which **includes `_test.go`** — so the anchor this repo makes
  authoritative for carry-forward was hashing go's test fixtures, and a fixture edit could order a
  45-peer census. Measured: the old method moved `ca0c988f… → 3e749f37…` while the real declared
  set was identical at 1137 names. Fixed via a non-test path filter. Digests recorded before this
  fix are **not** comparable to ones after it.

### Conformance oracle

- Re-pinned four times, ending at the current 755-check set `95edd774…`. (The intermediate pins
  are recorded by content in `tools/oracle-pin.env`; the commit hashes they were built from are
  internal and resolve for no public reader — [ADR-0012] Amendment 1.)
  Each carried a full cohort re-measurement. `tools/oracle-pin.env` records what moved at every
  step — including the 2026-08-21 note that `check_set_digest` values before the test-file fix are
  not comparable to ones after it.
- **`check_set_digest` added alongside `core_gate_fingerprint`, and both are now required to
  match** before `oracle-bootstrap.sh` will call an oracle current. The fingerprint tracks
  *which categories run*, never *what they assert* — at the 2026-07-27 cutover four hard-FAIL
  vectors landed inside existing core categories under a byte-identical fingerprint, so the
  old "same fingerprint ⇒ the verdict carries forward" rule was unsound and is withdrawn.

### Conformance fixes, cohort-wide

- **RT-6 (§4.6 nonce single-use)** — closed on all measured peers. 31 wrong-status peers fixed
  mechanically; 7 peers had a real anti-replay hole (a replayed authenticate was re-accepted
  with 200). Root-caused an unrelated unsolicited §4.1 "leg 3" reverse-authenticate,
  independently implemented and independently buggy in three peers.
- **F40 (§5.2 typed scope matching)** — closed cohort-wide via the shared id-scope literal
  matcher (`protocol-generator/shared/scope-matching/`).
- **§6.2 register-reserved-pattern guard** — a register at a reserved `system/*` pattern must be
  refused with 403. Normative pre-existing text that no peer enforced, because the oracle's
  negative-half check did not exist until 2026-08-11. Now enforced by 44 of 45 measured peers.

### Cohort

- Grew well past the original 21 peers; **46 now in the tree, 45 measured, 13 at `--profile core`
  0-FAIL** — tiers M1 (5, fixed 2026-08-21) and M2 (8, fixed 2026-08-22) — **at the 755-check pin**
  (the other 32 owe the §5.6 mint-ceiling fix — see the two entries above; they were 40-at-0-FAIL
  against the superseded 740-check set). Added the ISA ports (`asm-arm64`, `riscv64`), the WebAssembly siblings, the
  visual-paradigm probes (Node-RED, TurboWarp, Pure Data), the authority-as-query probes
  (SQL, Datalog), and the alien-substrate sweep (Tcl, Rexx, Forth, Smalltalk, Fortran, APL, Io,
  Oz, Unison, …). These are **cohort-consistent, not independent convergence** — see the README.
- `tools/run-cohort-census.sh` added: the first re-runnable cohort-wide driver.

### Known-open (not hidden)

- `asm-x86_64` / `asm-arm64` / `riscv64` — **INVALID MEASUREMENTS** at that pin (714 of 755
  checks, 7 starved categories each) on top of a connection-pressure failure family.
  `CONFORMANCE-MATRIX.md` §1a. **These three are why `tools/check-set-gate.py` exits non-zero
  cohort-wide (42/45 conforming); that exit code is the expected, documented state, not a
  regression.** *(`csharp` was a fourth at this pin until 2026-08-22, when it was root-caused as
  `typescript`'s §6.3 defect in its hang-form and fixed — §1c.)*
- ~~`typescript` 84F~~ **fixed 2026-08-22** — it was 3 real FAILs + 81 cascade from one
  connection-killing §6.3 defect, the same one `lean` had. Now `755 · 0F`. `CONFORMANCE-MATRIX.md` §1b.
- ~~Per-peer `status/CONFORMANCE-REPORT.{md,json}` records one pin behind, cohort-wide~~ **fixed
  2026-08-22 for all 13 publishable peers**, and now gated by `make lint`
  (`check-set-gate.py --tracked`). The 32 unfixed peers' reports stay behind by design — they owe
  the CAP *fix*, not the paperwork. See the 2026-08-22 entry above and matrix §3.
- **`python` and `kotlin` unit suites were not run** in the M2 pass — they need pytest / Gradle-plugin
  downloads and the toolchain images are sealed offline. A pre-existing environment limit, not a
  regression, and explicitly not claimed as run. Their 755-check `--profile core` conformance runs are
  the actual gate and are 0F. Suites that did run: `rust` 37/37, `elixir` 28/28, `java` smoke 11/11,
  `common-lisp` smoke PASS.
- **`common-lisp` scores one WARN off the cohort** (311P/338W vs 312P/337W):
  `concurrency/t1_1_concurrent_demux` reports no parallel speedup under load, reproduced on two
  consecutive runs. The check names itself informational and explicitly **not** a §6.11 violation, so
  it does not gate — but it is a real difference and it is in the matrix row, not hidden.
- **`go`'s `concurrency/t1_2_concurrent_reentry`** failed once in a census run and passed 3/3
  isolated plus on the re-run. Load- or timing-dependent, not root-caused, in no published cell.
- `cobol` carries a standing 27-FAIL liveness cascade. `apl` is upstream-blocked and unmeasured.
- `turbowarp` remains an exploratory, non-deployable probe and is not gated.
