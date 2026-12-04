# Sweep recipe — `0.8.3.24` → the post-`.24` proposal, revision 1 (tier M1)

**Scope:** tier M1 (`go haskell lean ocaml swift`), after `SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24.md` (V-1…V-5)
is landed on all five (it is: `7e82978e`). The other 41 peers catch up to `0.8.3.24` first; this proposal may ride that
sweep or the next.

**Text:** `0.8.3.24` (`spec-data/v0.8.3.24/`) **plus** core
`PROPOSAL-POST-0.8.3.24-THE-ADDRESS-IS-READ-BEFORE-THE-SIGNATURE-IN-EVERY-STATE-AND-AN-IDENTITY-KEY-IS-ALWAYS-THE-FLOOR`
revision 1 (`entity-core-protocol` `dev` @ `49c9055`, `docs/proposals/`). It is a DRAFT, not vendored: proposals are not
snapshotted, they are built against and reported on, then folded as `0.8.3.25` + ECF 1.12. Delivered by arch's
`ROUTING-2026-10-05-a-entity-core-go-the-cohort-converged-on-0-8-3-24-fourteen-readings-ruled-into-one-proposal-and-cp-16-d-is-in`
§4. **Read the proposal's own text for each item, not this summary of it.**

**Oracle:** the then-current go `ab75f1a` (`8eb83ba0…`, 798 checks; retired 2026-10-13); all five measure `798 · 347P/336W/0F/115S @ 8c590c56…`. No check in it
drives any item below (C-13…C-18 are asks to go), so the unit gates are the evidence.

## Build — what moves code

### X-1 — a hex `peer_pattern` is `00` + 64 lowercase hex, on every home (reverses V-5's width)

**RULE.** §6.2 as amended: the hex form is always `00` followed by 64 lowercase hex characters, 66 in all, whatever the
active `content_hash_format` (§4.5a item 1a authors the identity entity under the floor). Any other lowercase-hex value
is `400 invalid_request`. V-5 sized it by the active format; on our SHA-256-only peers the width is the same, so the
moving part is the **`00` prefix**, and any code that derives the width from the active format must stop doing so.

**EVIDENCE:** X1a `"00"+64 hex` → stored (control). X1b `"01"+64 hex` (66 chars, not `00`) → `400 invalid_request`.
X1c `"00"+96 hex` (98) → `400 invalid_request`.
**PLANTS.** X1p accept any 66-character lowercase hex (X1b red).

### X-5 — `is_canonical_peer_id` reads §1.5's tables, never local support

**RULE.** ALLOCATED = listed in §1.5's `key_type` seed table with a status other than Reserved: `0x01 0x02 0x03`, the
experimental range `0xF0–0xFD`, and `0xFE`. A `0xFE` id in its declared form (`hash_type 0x01`, 32-byte digest;
`varint(0xFE)` is two bytes, `fe 01`) is therefore canonical **on every peer**, whether or not it implements `0xFE`.
`0xF0–0xFD` are allocated but have no declared form, so `in_declared_form` is false for them and they stay
non-canonical. **The `unsupported_key_type` refusal of a key the peer does not implement binds ONLY where the peer must
verify the identity — a `peer_id` field at `hello`/`authenticate` (§4.7 step 7) — and nowhere else** (proposal X-5,
the new §1.5 *Where this binds*). Widening the allocated set must not open `hello` to a `0xFE` peer.

**EVIDENCE** (`FE = Base58(fe 01 ‖ 01 ‖ 32 B)`):
| row | input | answer |
|---|---|---|
| X5a | `is_canonical_peer_id(FE)` (unit) | true |
| X5b | `FE` with a 31 B and a 33 B digest | false |
| X5c | `peers:{include:[FE]}` at mint (`configure`/`request`/`delegate`, each the peer has) | accepted |
| X5d | received signed grant `peers:{include:["*"], exclude:[FE]}`, at dispatch | readable → 200; control: same grant with `exclude:[<target peer>]` → refused. ⚠ *Corrected 2026-10-05 (ocaml's porter): this row first said `exclude:[caller]`; `peers` binds the TARGET peer (§1.4), not the caller* |
| X5e | `hello.peer_id = FE` (peer does not implement `0xFE`) | `400 unsupported_key_type` (step 7). If the peer implements `0xFE`, record that in SITES and drive it as the supported case |
| X5f | `peer_pattern = FE` at `configure` | stored |
| X5g | first path segment `FE` | valid path (not `invalid_path`) |
| X5h | `Base58(f0 01 ‖ 01 ‖ 32 B)` in `peers` at mint | `400 unsupported_key_type` (no declared form) |

**PLANTS.** X5p1 drop `0xFE` from the allocated set (X5a, X5c, X5d, X5f red). X5p2 let step 7 at `hello` consult
`is_canonical_peer_id` instead of the implemented-`key_type` set (X5e red).

### X-6 — a wrong-length `peer_id` decodes; at `hello` it is step 7, `400 unsupported_key_type`

**RULE.** `decode_peer_id` (§7.4) fails only on invalid Base58, a malformed varint or an empty digest; it does not check
the form. A decoding `peer_id` in a form §1.5 does not admit — wrong digest length included — is §4.7 step 7, `400
unsupported_key_type`, at `hello` and at the matching step of `authenticate` (§4.6) if the peer reads a `peer_id` there.
All five answer `invalid_request` for Ed25519 today (the step-4 decode checks the length).
**⚠ Known text gap, reported, not a porter's choice:** §1.2's Status paragraph still says *"`400 invalid_request` is kept
for a `peer_id` that does not decode — … a digest of the wrong length for its declared types"*, and the proposal does
not edit §1.2. Build X-6 (the ruling); cite the proposal at the site.

**EVIDENCE:** X6a `hello.peer_id = Base58(01 00 ‖ 33 B)` → `400 unsupported_key_type`. X6b the same with 31 B → same.
X6c `hello.peer_id` that is not Base58 (contains `0`) → `400 invalid_request` (control: step 4 is unchanged). X6d a
truncated varint → `400 invalid_request`. X6e `authenticate`, if it carries a `peer_id`: as X6a.
**PLANTS.** X6p restore the length test inside the decode (X6a red; X6c stays green).

### X-7 — `configure` classifies a `peer_pattern` in one stated order

**RULE.** Proposal X-7, verbatim order, first match decides: (1) `default` → default entry; (2)
`is_canonical_peer_id(p)` → Base58 form; (3) non-empty and every char a lowercase hex digit → hex form if `00`+64 hex,
else `400 invalid_request`; (4) `decode_peer_id(p)` decodes → `400 unsupported_key_type`; (5) else `400
invalid_request`. **`is_peer_id`'s 46-character floor is not used here** (lean asks it first today; others may too).

**EVIDENCE:**
| row | `peer_pattern` | answer |
|---|---|---|
| X7a | `"ab"×49` (98 lowercase hex, no `0`) | `400 invalid_request` (step 3; go measured `unsupported_key_type`, the others agreed by read) |
| X7b | `Base58(01 00 ‖ 31 B)` (44 chars) | `400 unsupported_key_type` (step 4) |
| X7c | `Base58(01 00 ‖ 33 B)` | `400 unsupported_key_type` (= V1g) |
| X7d | own canonical id; `"00"+64 hex`; `default` | accepted |
| X7e | `"a/b"`, `""`, `"00abc*"`, `"*"` | `400 invalid_request` |
| X7f | `Base58(01 01 ‖ 32 B)` (Ed25519 SHA-256-form) | `400 unsupported_key_type` |

**PLANTS.** X7p1 the decode test before the hex test (X7a red). X7p2 reinstate the `is_peer_id` floor ahead of step 4
(X7b red).

### X-4 — an initiator refuses a response `hello` whose `peer_id` is not canonical (peers with an initiator)

**RULE.** §4.7 *"The initiator checks the response `hello` too"*, plus §1.5's form rule: an initiator that receives a
`peer_id` that `is_canonical_peer_id` rejects treats the handshake as failed, closes, sends no frame. **go and swift**
have initiators (P-4); **others**: confirm none, record the site where the peer would dial.
**EVIDENCE:** X4a response `peer_id = Base58(01 00 ‖ 33 B)` → handshake failed. X4b Ed25519 SHA-256-form → failed. X4c
canonical → proceeds (control). **PLANTS.** X4p accept any decoding `peer_id` (X4a red).

### X-10 — the generic code at 401, 409, 429, 503

**RULE.** §3.3 as amended: a generic emission at these statuses carries `authentication_failed`, `conflict`,
`rate_limited`, `service_unavailable` respectively. More-specific codes the text defines stay (e.g. `invalid_nonce`,
`identity_mismatch`, `duplicate_request_id`, `path_exists`, `connection_already_established`,
`connection_sequence_error`, `too_many_connections`, `recv_timeout`, `connection_broken`). **Grep every emission at the
four statuses**; respell any generic one that differs; record every spelling found in SITES (arch asked go for its
503 spelling — we report ours the same way). A unit row where an emission is drivable; otherwise the grep is the record.

## Verify — rows only, change nothing if green

- **X-2** (address before `verify_request`, every state). X2a established: foreign-namespace EXECUTE with a bad
  signature → `400 invalid_request`. X2b established: foreign namespace + a capability with an unreadable grant → `400
  invalid_request`. X2c established: a path failing `validate_absolute_path` + bad signature → `400 invalid_path`.
  PLANT X2p move the address gate after verification (X2a red). Reuse an existing row if one already drives it; name it.
- **X-3.** X3a before the handshake: a RELATIVE own-namespace EXECUTE → `401 authentication_failed` (not `invalid_path`).
- **X-9** (ECF). At the decoder, and on the wire where the harness can send raw bytes: X9a a stray `ff` → `400
  invalid_request`. X9b additional-information 31 on major types 0, 1, 6 (`1f`, `3f`, `df`) → `invalid_request`. X9c
  `f8 00` → `invalid_request`. X9d `f8 20` → `non_canonical_ecf` (control). Fix if any lands in the wrong class.
- **X-8, E-1, E-2:** none.

## Apply order

X-1 → X-5 → X-6 → X-7 → X-4 → X-10 → verify rows → housekeeping (rewrite comments and SITES notes describing the old
behaviour — known: V-5's "active format's length" notes, `0xFE` "not allocated here" comments; cite the proposal
`post-0.8.3.24 rev 1` at each changed site).

## Rules for the porter

- **Every podman invocation runs under the shared lock**: `flock /tmp/keystone-podman.lock ./run-s2.sh` (likewise
  `run-s3.sh` and any other container run). Five porters run at once and every run bind-mounts the repo root with `:Z`.
- **Plants run in a scratch copy** (`output/scratch/<peer>-<item>-<random>/`), never in the working tree in place.
- **Raise the unit-count floor in `run-s2.sh`** (and the selftest floor where the peer has one) in the same change, with
  a dated line naming the items.
- **Do not run `run-s4.sh` or the census.** The coordinating session does, once, after all five land.
- **Do not edit `spec-data/`, `reference/`, the oracle, `shared/`, or anything outside the peer's directory. Do not
  commit** — the coordinating session commits per peer.
- A reading the text does not settle is a finding, not a choice: record it under the peer's SITES with the input.

## Done means

Every build item on all five with its unit gate and every plant caught; the verify rows green (or fixed and planted);
`run-s2.sh` and `run-s3.sh` green; the census on all five with P/W/F/S and the `budget_exhausted` grep; the report to
arch states each X-item built / verified / not applicable per peer, and carries what building it found.

## SITES

_Filled per peer by the porter, then by the coordinating session._

### Coordinating session — what the five porters found (2026-10-05)

- **X-2 was RED on all five, not "already done".** The foreign-namespace row was first in every state on all five,
  as our `-10-05-a` reading 5 said. **The `invalid_path` row was not:** on an established connection it ran after
  `verify_request` on every peer (P-5 had placed it before verification only pre-establishment). An established
  bad-signature or unsigned request to an invalid path answered `401 authentication_failed` and now answers `400 invalid_path`.
  Arch's proposal §0 relays our claim as *"go and keystone's five already do this"*, which is half wrong. That is a
  correction we owe them.
- **X2b, as the recipe drew it, cannot detect the order** (go, lean, ocaml, swift). A root capability's unreadable grant is
  refused at `check_permission`, after the address gate under either order. The row that discriminates uses a delegated
  chain whose child grant is unreadable, which `verify_request` refuses. C-13 needs that shape.
- **X5d's control was mis-specified** (corrected in place above): `peers` binds the target peer.
- **X-6 opens the initiator unless X-4 lands with it** (go): X4a was refused only by the length check X-6 deletes.
- **X-4 vs X-5 (go, swift), a text gap:** a response `hello` whose `peer_id` is a declared-form `0xFE` id passes X-4's form
  check. The text gives the initiator no implemented-`key_type` step, and neither initiator verifies the responder's key.
- **X-6 vs §1.2 Status:** built per the ruling; §1.2 still says `invalid_request` for a wrong digest length.
- **X-10:** `503 no_outbound_seam` (a spelling no spec defines; from `SWEEP-RECIPE-0.8.2.25-to-31` R13) split on go,
  haskell, lean and ocaml into `service_unavailable` (no seam) / `connection_broken` (§6.12, closed before the response).
  swift emitted `500 internal_error` for the closed case; fixed to `503 connection_broken` by the coordinating session. **By
  source grep the spelling is in 36 peers**, so it rides the 41's catch-up. Every other spelling at 401/409/429/503 on the
  five is the default or a more-specific code the text defines. `409 hash_mismatch` (tree-put CAS, §3.9) is not in X-10's
  more-specific list; it is defined by §3.9's pseudocode.
- **lean's `selftest-floor.sh`** hid a FAIL row's name when stderr interleaved mid-line; fixed (the count always failed).

### ocaml
- X-1/X-7 built: `capability_handler`'s `configure` arm (src/peer.ml) classifies default → `is_canonical_peer_id` → lowercase hex (`00`+64 only) → `decode_peer_id` (`unsupported_key_type`) → `invalid_request`; `is_peer_id` no longer asked. X-5 built: `Peer_id.is_allocated` (0x01–0x03, 0xF0–0xFE) replaces `allocated_key_types`; hello step 7 keeps its implemented-key-type test (`key_type <> 0x01`), authenticate step 0 likewise. X-6 built: `Peer.decode_peer_id` lost its Ed25519 length arm.
- X-2 **was red** (X2c: established bad-signature `/foo/app/x` answered 401), fixed in `Peer.dispatch`: `invalid_path` and the foreign-namespace test above the state fork. X-3, X-9 green. X-4 n.a.: no initiator; the would-dial site is `Peer.outbound_dispatch`, which reuses the inbound connection and sends no hello.
- X-10: 401 `authentication_failed` `invalid_nonce` `identity_mismatch` `unresolvable_grantee`; 409 `connection_already_established` `connection_sequence_error` `hash_mismatch` (§3.9 CAS); 429 none; 503 `recv_timeout`, plus **`no_outbound_seam`** (no spec code), now split into `service_unavailable` (no seam) and `connection_broken` (closed before the response).
- Gate: test/m1_post24.ml (117 rows: X-1 8, X-5 30, X-6 12, X-7 28, X-2/X-3 13, X-9 21, X-10 5); floor 872 → 989 (selftest.ml + run-s2.sh). BEFORE: 29 of 987 red. 13 rows re-pointed (R-m, R-u, Q-3, Q-5 ×2, Q-8 ×3, Q-R R5 ×3, V1h), each one asserting superseded text.
- Plants caught: X1p→X1b(3)+R5 · X5p1→X5a,X5c(3),X5d(3),X5f(2)+R-u,Q-3,Q-8 · X5p2→X5e · X6p→X6a,X6b,X6e(2),X7b/c (X6c green) · X7p1→X7a,"1"×46 · X7p2→X7b,V1h,R5,Q-8 · X2p→X2a,X2b+4 pre-est foreign rows · X10p→X10a(2).
- Finding (X2b): on this peer a ROOT cap's unreadable grant is refused at `check_permission`, after resolution (local no-handler uri → 404), not in `verify_request`. So a single-link X2b cannot see the order. A chain with an unreadable child grant can, and that is the row X2p turned red. C-13 wants the chain shape.
- Finding (X5d): `peers` binds the TARGET (§1.4), so the control excludes the target (this peer, on echo), not the caller. Finding (X-7): `"1"×46` is all lowercase hex, so step 3 gives `invalid_request` at `configure` while the same value is `unsupported_key_type` in `peers`. That is the split the proposal states. Our old R5 row had called it "Base58 only". §1.2 Status vs X-6: built the ruling, cited at `decode_peer_id`.

### haskell
- X-1/X-7 built: `Peer.policyPatternRefusal` classifies default → `Cap.isCanonicalPeerIdT` → lowercase hex (`00`+64 only, `isFloorHex`) → `parsePeerId` decodes (`unsupported_key_type`) → `invalid_request`; `activeFormatCode`/`activeDigestLen` deleted, Q-R R5's `isPeerId` floor removed. X-5 built: `PeerId.allocatedKeyType` = 0x01–0x03 ∪ 0xF0–0xFE; hello step 7 keeps the implemented test (`pidKeyType /= 0x01`) as its FIRST arm, authenticate §4.6 step 0 likewise (0xFE not implemented here). X-6 built: `Peer.peerIdDecodes` is now `parsePeerId` alone (§1.2 Status gap cited at the site).
- X-2 **was red** for `invalid_path` only (foreign namespace was already first): P-5 had kept the established state verify-first, so established `/foo/system/tree` unsigned / wrong signer answered `401`. Fixed in `Peer.dispatch`: the `not established &&` guard dropped. X-3, X-9 green (X9b rows added). X-4 n.a.: no initiator; `Transport.runWithConn` takes a dialled socket and sends no hello (the hello in test/Smoke.hs is test code).
- X-10: 401 `invalid_nonce` `authentication_failed` `identity_mismatch` `unresolvable_grantee`; 409 `connection_already_established` `connection_sequence_error` `hash_mismatch` (tree:put CAS); 429 none; 503 `recv_timeout`, plus **`no_outbound_seam`** (no spec code) → split: `OutUnavailable` (no seam) `service_unavailable`, new `OutBroken` (closed before the reply, `Transport.outboundWithin`) `connection_broken`.
- Gate: test/Post24Spec.hs (+22), WellFormedSpec X9b (+3), LiveSpec (X10) (+1); floor 509 → 535. 9 rows re-pointed (OneFormSpec, DeclaredFormSpec 0xFE; HashTypeSpec (4); IllTypedScopeSpec R1, PreEstPathSpec (5)/(5′); PolicyPatternSpec (11′); ReconcileSpec R5; Fold24Spec V1h; GrantDispatchSpec R13). run-s3 16/16.
- Plants caught: X1p→X1b(+V5a) · X5p1→X5a,X5c(3),X5d,X5f(+R-u,Q-3) · X5p2→X5e (hello 200) · X6p→X6a,X6b,X6e(+R-m (4)); X6c green · X7p1→X7a(+Q-8 (11′)) · X7p2→X7b(+V1h,R5) · X2p→X2a,X2b,X2c(+Q-5 (5)/(5′), R1, 5 Q-3 wire rows, V1f, X5g) · X10p→(X10).
- Finding (X5d): same as ocaml — `peers` binds the TARGET, so the control excludes this peer's own id, not the caller's. Finding (X-6, authenticate): the form refusal sits at §4.6 step 3's place, after the signature, so an UNSIGNED authenticate with `Base58(01 00 ‖ 33 B)` is `401 authentication_failed`; X6e is driven signed. Finding (X-7): `"ab"×49` and `"a"×64` both decode as Base58; step 3 makes both `invalid_request` here.

### lean
- X-1/X-7 built: `Peer.peerPatternRefusal` is the five-step order (default → `isCanonicalPeerId` → all-`isLowerHex`, `00`+64 only → `parsePeerId` decodes = `unsupported_key_type` → `invalid_request`); the `Capability.isPeerId` floor is gone. X-5 built: `PeerId.allocatedKeyTypes` = 0x01–0x03, 0xF0–0xFD, 0xFE; hello step 7 keeps `initiatorKeyType != 1`, authenticate step 0 keeps `pidKeyType != 1`. X-6 built: `Identity.peerIdDecodes` = `parsePeerId` (length arm and `allocatedHashType` deleted).
- X-2 **was red** (X2c: on an established connection an invalid path with a bad or missing signature answered 401). Fixed in `Peer.dispatch`: `addr.isNone → 400 invalid_path` now applies in every state. Before the fix, the foreign-namespace test already ran first in every state. X-3, X-9 green, no change. X-4 n.a.: no initiator. `Net.tcpConnect` is never called from src, and `Peer.outboundDispatch` (the would-dial site) reuses the inbound §6.11 connection and sends no hello.
- X-10: 401 `invalid_nonce` `authentication_failed` `identity_mismatch` `unresolvable_grantee`; 409 `connection_already_established` `connection_sequence_error` `hash_mismatch` (CAS); 429 none; 503 `recv_timeout`, plus **`no_outbound_seam`**, now split into `service_unavailable` (no seam) and `connection_broken` (`.closed`, §6.12).
- Gate: `xCases` in Selftest.lean (71 rows). SELFTEST_FLOOR 955 → 1026 (selftest-floor.sh). PROOF_FLOOR 44 unchanged. 18 rows re-pinned, not counted: R-m digest length, R-u/P-3/Q-8 0xFE, V1h ×2, Q-R R5 ×2, P-5 established ×6, the R-h/R-u/V2e 503 controls.
- Plants caught (each in its own scratch copy): X1p→X1b+R5 · X5p1→X5a,X5c(6),X5d(4),X5f+R-u,P-3,Q-8 · X5p2→X5e hello · X5p2b (authenticate step 0)→X5e auth · X6p→X6a,X6b,X6e(2),R-m (X6c green) · X7p1→X7a+R5 · X7p2→X7b,V1h(2),R5 · X2p→X2a,X2b,X5g wire+8 foreign wire rows · X2pc→X2c+6 P-5 rows · X10p→X10 closed.
- Findings: (1) X5d's control "exclude:[caller]" answers 200, because `peers` scopes the TARGET (§1.4), so the refusing control is exclude:[local]. The row asserts both. (2) X2b: a root cap's unreadable grant is refused at `check_permission`, after resolution (own namespace → 403), not in `verify_request`. Under X2p the foreign X2b answers 404, which is red but not through verification. Same as ocaml. (3) §1.2 Status vs X-6: built the ruling, cited at `peerIdDecodes`. (4) Harness: `selftest-floor.sh` greps `^FAIL`, and a stderr FAIL line interleaved after stdout's `P6 |` lines is not printed. The count still fails the gate, but the failing row's name is hidden.

### go
- X-1/X-7 built: `capabilityHandler.configure` (src/peer/handlers.go) is the five-step order (default → `isCanonicalPeerID` → all-`allHexLower`, `isPolicyHexForm` = `00`+64 only → `entitycore.ParsePeerID` decodes = `unsupported_key_type` → `invalid_request`); the `isPeerID` floor and `isBase58` are gone. X-5 built: `canonicalFormTable` 0xFE `allocated: true` + new `entitycore.Allocated` (0x01–0x03, 0xF0–0xFE) read by `IsCanonicalPeerID` (src/peerid.go); hello step 7 keeps `parsed.KeyType != KeyTypeEd25519` as its first arm, authenticate step 0 likewise. X-6 built: `peerIDDecodes` = `ParsePeerID` alone (length arm and `allocatedHashType` deleted; §1.2 Status gap cited at the site).
- X-4 built (go has an initiator): `helloMeetsDeclarations` (src/peer/transport.go) asks `isCanonicalPeerID`, not "decodes". X-2 **was red** (X2c: established `/foo/system/tree` or a SHA-256-form segment with a bad or missing signature → 401). Fixed in `Peer.runChain` (src/peer/peer.go): the `!c.established &&` guard dropped, and the post-verify `invalid_path` arm removed. X-3 green (Q-5's "pre-est own namespace, relative" row). X-9 green (X9b rows added).
- X-10: 401 `authentication_failed` `invalid_nonce` `identity_mismatch` `unresolvable_grantee`; 409 `connection_already_established` `connection_sequence_error` `hash_mismatch` (tree put CAS); 429 none; 503 `recv_timeout`, plus **`no_outbound_seam`** (no spec code). That is now split, as on the other three, into `service_unavailable` (no seam) and `connection_broken` (seam closed). Initiator-local `HandshakeError` codes never reach the wire.
- Gate: src/peer/fold_post24_test.go (12 tests); run-s2 floor 162 → 174; run-s3 11/11. BEFORE (HEAD + this file, scratch): 10 of 12 red. Re-pointed in place: R-m `TestRmWrongDigestLengthIsStepSeven`, `TestReconWireUnauthenticatedInvalidPathIs400`, Q-5 established ×2, Q-8 hex row (+1 row), R5 ×4, V1h, Q-3 0xFE.
- Plants caught (unplanted scratch copy 174/0F first): X1p→X1b+Q-8,R5 · X5p1→X5a,X5c(7),X5d(3),X5f+Q-3 · X5p2→X5e hello · X6p→X6a,X6b,X6e+R-m (X6c, X6d green) · X7p1→X7a+X1b,Q-8,R5 · X7p2→X7b+V1h,R5(3) · X4p→X4a,X4b · X2p→X2a,X2b,X2c(2)+Q-5,R8,recon-401 · X10p→both X-10 rows.
- Findings: (1) **X-6 opens the initiator unless X-4 lands with it.** At HEAD, X4a was refused only by the Ed25519 length test inside `peerIDDecodes`. Removing that test alone made the initiator accept `Base58(01 00 ‖ 33 B)`, which is what X4p measures. (2) X2b with a ROOT cap cannot see the order, because the unreadable grant is refused at `check_permission`. The row uses a delegated child with `constraints: 7`, which fails attenuation inside `verify_request` (own namespace → 403), same as ocaml/lean. (3) X5d: `peers` binds the TARGET, so the control excludes the responder. (4) X5c at `delegate`: `include:[caller, FE]` is `403 scope_exceeds_authority`, which is real excess: the owner parent does not cover FE, so it was judged as a peer-id. `exclude:[FE]` mints 200. (5) X-4 vs X-5: a response `hello` with a declared-form 0xFE `peer_id` passes X-4's form check. The text gives the initiator no step-7 (implemented-key-type) obligation. go's initiator never verifies the responder's key, so nothing here refuses it. Input: response `peer_id = Base58(fe 01 ‖ 01 ‖ 32 B)`.

### swift
- X-1/X-7 built: `Capability.policyPeerPatternRefusal` (PeerScope.swift) is the five-step order (default → `isCanonicalPeerID` → all lowercase hex, `isFloorIdentityHex` = `00`+64 only → `PeerID.parse` decodes = `unsupported_key_type` → `invalid_request`); `capabilityConfigure`'s `isFullHex` (any 66 hex) and the `isPeerID` floor are gone. X-5 built: new `PeerID.isAllocatedKeyType` (0x01–0x03, 0xF0–0xFE) read by `PeerID.isCanonical` (`canonicalHashType` deleted); hello step 7 and authenticate step 0 ask new `PeerHandlers.implementsKeyType` (Ed25519) as well. X-6 built: `peerIDDecodes` = `PeerID.parse` alone (length arm and `allocatedHashType` deleted; §1.2 Status gap cited at the site).
- X-4 built: `PeerClient.helloResponseDefect` asks `PeerID.isCanonical` ("peer_id is not a canonical peer-id"). X-2 **was red** (X2c: established invalid path with a bad or missing signature → 401). Fixed in `Peer.dispatch`: `!pathValid → 400 invalid_path` now runs in every state, and the post-verify arm is removed. The foreign-namespace row was already first. X-3 green (Q-5's "own namespace, relative" row, plus X3a). X-9 green (X9b wire rows added to WellFormednessLineTests).
- X-10: 401 `authentication_failed` `invalid_nonce` `identity_mismatch` `unresolvable_grantee`; 409 `connection_already_established` `connection_sequence_error` `hash_mismatch` (tree put CAS); 429 none; 503 `recv_timeout` only. Nothing respelled. The outbound seam closing before the reply is answered **500 `internal_error`**, not 503 (finding (3)).
- Gate: AddressFloorTests.swift (12) + InitiatorHelloTests X-4 (+2); run-s2 floor 261 → 275; run-s3 11/11. Re-pointed in place (count unchanged): ConnectOrder M3 row, PathGuard Q3 0xFE, OneForm Ru 0xFE, PolicyPattern Q8 (0xFE, short Base58), QReconciliation R5 (×3), FoldReadability V1h, Q5Established (bad-signature and unauthenticated rows), R1 P2.
- Plants caught (unplanted scratch copy 275/0F first): X1p→X1b+R5 · X5p1→X5a,X5c(4),X5d,X5f+Ru,Q3,Q8 · X5p2→X5e hello · X6p→X6a,X6b,X6e(2)+M3 (X6c, X6d green) · X7p1→X7a+R5 · X7p2→X7b+V1h,Q8,R5 · X2p→X2a,X2c(2)+Q5Established,R1 (X2b green) · X4p→X4a,X4b.
- Findings: (1) X5d: `peers` binds the TARGET (`extract_peer`), so the refusing control is exclude:[local]. exclude:[caller] answers 200; both are asserted. (2) X2b: a root cap's unreadable grant is refused at `check_permission`, not in `verify_request`, so X2p leaves X2b green. (3) Not an X-10 status: dispatch-outbound maps `SocketError.cannotConnect` (connection closed before the reply) through the handler `catch` to `500 internal_error`, where §6.12's table has `503 connection_broken`. Not changed; go, lean and haskell split the equivalent case. (4) X-4 vs X-5: a response hello whose `peer_id` is a declared-form 0xFE `Base58(fe 01 ‖ 01 ‖ 32 B)` passes X-4's check (by code read, not driven). The text gives the initiator no implemented-key-type step (same as go).
