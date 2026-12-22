# entity-core-protocol-go — Spec / Profile Ambiguity Log

Per PROMPT-CONSTANTS "Ambiguity-log discipline": every guess goes here, no silent
guesses. Entries escalate to architecture as proposal candidates per the
stewardship handoff. **No blocking-severity items** — S1 + S2 exit criteria met
(S2 codec reached 69/69 byte-identical; A-GO-005 added, informational).

Most of this peer's spec-shaped decisions are NOT ambiguities: they are **pre-
resolved cohort traps** carried in from the settled cohort state (v7.75, uniform
576·0F·89skip across 9 peers) and recorded in the profile + rationale rather than
re-litigated here (peer_id §1.5 `hash_type=0x00`, lowercase `%02x` hex tree-paths,
§5.2 401/403/401-unresolvable trichotomy, `data` arbitrary-ECF, §4.10 413/400-not-403
with depth 64 / 16 MiB, §7b store-safety + TCP_NODELAY). They are settled spec
readings, not open questions. The genuine S1-author items are below.

---

## A-GO-001: CBOR library (fxamacker/cbor) vs hand-rolled canonical codec

**V7 section:** ENTITY-CBOR-ENCODING §2.2, §4.x, §6.3 (deterministic encoding rules
2–6 + tag rejection)
**Profile field:** `[codec].cbor_library`
**Your guess:** Hand-rolled canonical CBOR (`internal/cbor`), NOT a third-party
module. `fxamacker/cbor` (the one credible Go candidate, with a CTAP2/Core-
Deterministic encode mode) was considered and rejected.
**Rationale:** (1) The library's deterministic mode does not give ECF's full
guarantees for free regardless — recursive major-type-6 tag rejection on **decode**
→ `400 non_canonical_ecf` (§6.3), **decode-side** shortest-float minimality (Rule 4
on receive), exact float16 special-value bytes (Rule 4a), raw-byte fidelity for the
arbitrary-ECF `data` field — all of which must be hand-written on top of it anyway.
(2) Byte-exactness for a content-addressing substrate must be owned + proven
vector-by-vector. (3) Dependency-minimization (supply-chain stance) — the hand-roll
keeps `go.sum` empty. This is the A-005 pattern every prior native peer confirmed.
**Escalation:** operator — local (Go) decision; not a spec gap. Documented swap-bar:
a future maintainer may adopt the library only after proving it reproduces
`map_keys.*` / `float.*` / `tag_reject.*` byte-for-byte AND enforces decode-side
rejection.

## A-GO-002: Ed448 not in Go stdlib or golang.org/x/crypto — agility seam deferred

**V7 section:** §1.5 / §13.1 crypto-agility seed tables (v7.67); `key_type=0x02`
Ed448 *validated*, not *required* (§9.1 floor unchanged)
**Profile field:** `[codec].ed448_library = { name = "DEFERRED" }`
**Your guess:** DEFER Ed448. The Ed25519/SHA-256 conformance floor is fully native
(`crypto/ed25519` + `crypto/sha256`); SHA-384 agility hashing is native
(`crypto/sha512`); only the Ed448 *signature* family is gapped.
**Rationale:** Go's stdlib has no Ed448, AND `golang.org/x/crypto` has no Ed448
either (it carries ed25519-adjacent + NaCl-family primitives, not the Ed448/Goldilocks
curve). No reviewed-channel pure-Go audited Ed448 exists (no BouncyCastle-equivalent).
This is the **same gap Zig (A-ZIG-002) and OCaml (A-OC-002) hit** — confirming a
cross-cohort finding that the "second managed-crypto provider" route (C#'s
BouncyCastle) does not generalize to languages lacking one. Does NOT affect the
v7.75 `--profile core` target (576·0F). Likely resolution when agility lands: hybrid
native-Ed25519 + **FFI-Ed448** via cgo (consume `libentitycore_codec` for the Ed448
family only) — Go's C-ABI FFI is first-class.
**Escalation:** research — informational, mirrors A-ZIG-002 / A-OC-002 (already an
accepted cohort pattern). No new arch ask; recommend the hybrid-FFI shape if/when the
dual-algorithm conformance-floor raise reaches Go.

## A-GO-003: nint negative-integer range carrier on the uint64 decode path

**V7 section:** §3.2 native type system (`primitive/int` full range); ENTITY-NATIVE-
TYPE-SYSTEM corpus `int.10/15/16/17`
**Profile field:** `[idiom].uint64_native`
**Your guess:** Carry the `[-2^64, -1]` CBOR `nint` band with explicit `uint64`
arithmetic on decode (the additional-info value encodes `|n|-1`), surfacing values
that exceed `int64` per the spec's documented range mapping; capture as an S2 vector
check.
**Rationale:** Go has native fixed-width `int64`/`uint64` (clean, unlike OCaml's
63-bit `int` A-OC-001 or TS's BigInt F7), but the full `nint` band [-2^64,-1] does not
fit `int64`. The spec documents the 0..2^64-1 / -1..-2^64 range; the carrier choice
for the out-of-`int64` negative band is an impl decision the spec leaves to the type
system, not a wire ambiguity. Decided at S1 as an S2 watch-item rather than an open
guess — the wire form is unambiguous; only the in-memory carrier is a Go choice.
**Escalation:** operator — local decision (carrier representation); the wire encoding
is spec-pinned and unambiguous. Validate byte-exactly against the `int.*` corpus at S2.

## A-GO-004: package layout / module path placeholder

**V7 section:** absent (packaging is profile/ecosystem territory, S5)
**Profile field:** `[layout].module_path`, `[publishing].package_id`
**Your guess:** module path `github.com/entity-core/entity-core-protocol-go`;
public API at module root (`package entitycore`), codec internals under
`internal/{cbor,base58,varint}`, S4 host under `cmd/`.
**Rationale:** Go's import-path-as-identity convention needs a module path at
`go.mod` authoring; the exact repo URL is a publish-time decision (S5). The chosen
path follows the cohort's `entity-core-protocol-<lang>` naming. `internal/` gives
compiler-enforced encapsulation of codec internals.
**Escalation:** operator — local decision; the URL host (`github.com/entity-core` vs
another) is confirmable at first publish, NOT a build blocker (the module builds and
tests under any chosen path).

---

## A-GO-005: corpus version skew — profile pins v7.75, no v7.7x ECF corpus past v7.71 (S2)

**V7 section:** ENTITY-CBOR-ENCODING Appendix E (conformance fixture versioning)
**Profile field:** `[spec].codec_corpus = "v7.75"`; PHASE-S2-CODEC §E.3 example
names `v7.56`
**Your guess:** Ran S2 against `shared/test-vectors/ecf-conformance/conformance-vectors.cbor`
— the latest vendored copy. This is **safe and non-ambiguous**: the v7.71 MANIFEST
states the ECF codec corpus "did not change across the whole v7.56→v7.71 window"
and the file is byte-identical (SHA `41d68d2d…`) in v7.56/v7.70/v7.71. There is no
`v7.72`–`v7.75` `test-vectors/` directory (only `spec-data/` advances that far), so
the ECF conformance corpus at the profile-pinned v7.75 reading IS the unchanged
v7.71 file. The PHASE-S2 contract's `v7.56` path in its example is illustrative; the
harness auto-selects the newest present copy of the identical artifact.
**Rationale:** The codec corpus is immutable + additive per Appendix E.5; the byte
content has been stable since the v1 cross-bless (commit `23db254`).
Choosing the newest vendored copy of the identical file is the conservative
reading. No fixture was patched or fudged.
**Escalation:** research — informational. Recommend keystone vendor a
`test-vectors/v7.75/` (even if it is a byte-identical re-stamp of the unchanged
`.cbor`) so the `(spec-version, fixture-version)` reproducibility coordinate the
profile pins resolves to a literal directory, rather than relying on the
"unchanged-since-v7.56" MANIFEST note. NOT a conformance blocker — 69/69 is exact
against the file that IS the v7.75 ECF corpus.

---

## A-GO-006: §5.2 flat "DENY → 403" under-specifies the §4.6 authn(401)/authz(403) boundary (S3)

**V7 section:** §5.2 (verify-request verdict), §4.6 (handshake authn), §5.5 (chain
walk grantee resolution), §4.10(b) (chain-depth → 400)
**Profile field:** `[error_model]` status mapping (already anticipates 401/403/401-
unresolvable/400)
**Your guess:** Implemented `verifyRequest` as a **4-way verdict** rather than the
flat ALLOW/DENY the §5.2 pseudocode literally reads:
- `VerdictAuthnFail` → **401** (missing/mismatched/invalid request signature, or the
  author identity unresolvable) — an *authentication* failure, distinct from authz;
- `VerdictAuthzDeny` → **403** (capability absent / chain invalid / grantee≠author /
  revoked) — the §5.2 AUTHZ_DENY;
- `VerdictUnresolvableGrantee` → **401** (§5.5 carve-out: a grantee that cannot be
  resolved during the chain walk is an *unresolvable* condition, not a denial);
- `VerdictChainTooDeep` → **400 chain_depth_exceeded** (§4.10(b) structural excess,
  gated BEFORE the per-link authz walk — arch ruling: structural ≠ authz).
**Rationale:** A single 403 for both "you failed to authenticate" and "you lack the
capability" loses the §4.6 distinction the caller needs (re-authenticate vs. request a
broader cap). The §4.10(b) 400 is an explicit arch ruling already in the profile. The
401-unresolvable-grantee carve-out lets a caller distinguish a transient resolution gap
from a hard denial. This is the SAME trichotomy the spec-first cohort independently hit
and flagged — **Zig A-ZIG-006, OCaml A-OC-008 (arch F20), Swift A-SW-010, Common-Lisp**;
the Go peer (built clean-room from the spec + the CL blueprint, NOT the oracle) lands on
it too. The convergence across now-5+ independent peers is the finding: §5.2's flat DENY
is an under-specification, and the operational reading is the 3-way authn/authz/
unresolvable split + the §4.10(b) 400.
**Escalation:** arch — spec needs clarification. NOT a new ask (F20 already tracks it);
this entry records the Go peer's independent corroboration so the convergence count is
visible. NOT a conformance blocker — the trichotomy is what the cohort's signed-off
576·0F state already encodes.

---

## A-GO-007: live `--profile core` total at oracle `75c532e` is 653, not the docs' 576 (S4)

**V7 section:** §9.0 core-profile category set (the profile-owned authoritative list)
**Profile field:** `[conformance].conformance_profile = "core"`; the recorded target
"576 total · 0 FAIL · 89 skip"
**Your guess:** Treat the **binary gate** (`summary.failed == 0`) as authoritative and
report the live **653 total · 0 FAIL · 94 skip** at oracle `75c532e`, rather than
forcing the run to the stale 576 figure. The 576→653 delta is entirely in the
non-failing counts: `75c532e` ships newer extension categories (`relay`,
`transport_family`, `serving_mode`, encryption-adjacent, …) that did not exist in the
576-era registry and that SKIP under `--profile core` (auto-allowlisted carve-outs),
plus a wider `type_system` probe (374 checks — 53 floor + matched-if-present extension
vocabulary that WARNs).
**Rationale:** the phase contract names the gate as a clean `Result: PASS` / `failed == 0`
under the §9.0 core-profile, and explicitly says the profile (not a hand-listed total)
IS the gate; the oracle owns the authoritative category list. The total is an emergent
count of that evolving list, so a moving total across oracle commits is expected and
non-anomalous as long as `failed == 0` and the skips are profile carve-outs (93) +ed the
local-env multisig skip (1). 0 FAIL-severity records confirms the summary.
**Escalation:** research — informational. Recommend the keystone refresh the recorded
per-language conformance target string to the live `75c532e` value (653·0F·94S) so the
reproducibility coordinate matches the pinned oracle, rather than carrying the 576 figure
from an earlier oracle. NOT a conformance blocker.

## A-GO-008: the encrypted session (core 0.8.3.26 §4) — where the text did not decide

**Date:** 2026-10-13 · **Spec:** `spec-data/v0.8.3.26` · **Status:** decided locally, fail-closed where possible

1. **An unimplemented connect operation before establishment.** §4.7 step 2: *"501
   unsupported_operation … in any state"*; §4.2 and §6.5's tree: before establishment
   *"`authenticate`, or pipelined behind it → Connection handler; anything else → end the
   session, no frame"*. **Choice:** §4.2/§6.5 — no frame (a `ping`, `hello` or `renew` as the
   first frame ends the session). On an established session it is 501.
2. **The connect URI's spelling.** §4.3 says peer-relative during setup; the candidate oracle
   authenticates at `entity://{peer}/system/protocol/connect`. **Choice:** every §1.4
   spelling that names this peer reaches the connect handler; one naming another peer is
   "anything else".
3. **An EXECUTE with no `author` on a non-connect path.** §4.2a: *"Otherwise it is 401
   not_session_author"*; §6.5's tree and §4.7's address table route only *"author present
   and not the session's peer"* there. **Choice:** the tree — absent author reaches
   `verify_request`, 401 `authentication_failed`. Both are 401.
4. **`audience` absent on an EXECUTE carrying `author`.** §3.2 makes it required but names no
   code for absence. **Choice:** 400 `invalid_request` at the address gate, the code for
   `audience` ≠ local. A request not on a session (in-process dispatch) is not asked for it.
   ENTITY-NATIVE-TYPE-SYSTEM 4.7 §9.4 does not declare `audience`; the execute type is
   rendered from §9.4 unchanged.
5. **A first frame whose root is not an EXECUTE.** §4.11's row answers 400 `invalid_request`;
   §4.2 says anything but `authenticate` ends the session with no frame. **Choice:** no frame.
   A first frame that never becomes an Envelope (undecodable, non-canonical, oversize) is
   answered with its §4.11 code — it is the would-be `authenticate` and the first frame has
   been sent — then drained and closed like a refused `authenticate`.
6. **Which proof.** §4.6 step 1 says "the included proof". **Choice:** responder — the one
   session-proof matching role, peer_id and binding, else 401; initiator — exactly one
   session-proof in the first frame, else the session ends.
7. **`authenticate.grant`.** Checked as structure (an embedded `system/capability/grant`
   with a `token`), recorded on the session, not verified (nothing spends it yet).
8. **Bounds (§4.10 (e)–(h)).** Declared: 256 unauthenticated sessions, oldest dropped; 10 s;
   64 KiB; 1,000 handshakes/s across the peer (`renew` included). *"SHOULD also per source"*
   is not implemented (one bucket).
9. **Drain cut off.** Past the 30 s drain deadline the transport ends WITHOUT `CLOSE`: a CLOSE
   would tell the other end that its admitted, unanswered requests were not admitted.
10. **A retry.** This peer offers one suite, so any retry byte names a `k` it did not offer
    and aborts; the "second retry" rule is unreachable from this initiator.
11. **Session lifetime.** The RECOMMENDED replacement within 24 hours is not implemented.

## A-GO-009: the fold (core 0.8.3.27, read at 0.8.3.28) — where the folded text does not decide

**Date:** 2026-10-16 · **Spec:** `spec-data/v0.8.3.28` · **Status:** items 1, 3, 4 and 5 are
RULED by amendment DRAFT 2 (2026-10-18) and built (K-31-1) — see A-GO-010; items 2 and 6 stand
(2 is DRAFT 2's F135 and was already its answer). The text below is what was decided at the fold
and is kept as the record; where it says "unchanged", DRAFT 2 now says otherwise for 1, 3, 4, 5.

1. **The member-types step and `params`.** §5.2 refuses "a member of the EXECUTE's `data` that
   does not have its declared type"; §3.2 declares `params` `core/entity`, and
   ENTITY-NATIVE-TYPE-SYSTEM 4.8 §9.5 declares it `primitive/any` (and `result`, §9.5's
   response, `primitive/any` against §3.3's `core/entity`). **Choice:** `params` is not typed
   at that step; `uri`, `operation`, `request_id`, `resource`, `bounds`, `deliver_to`, `author`,
   `capability`, `audience`, `expires_at` and `once` are.
2. **A zero leaf grantee.** §5.2: "a well-formed `grantee` that is not the author is 403
   `capability_denied`; `401 unresolvable_grantee` remains for one absent, malformed, or the
   author's and unresolvable". §3.6's token type and §5.5's chain pseudo-code: "zero-hash and
   other unresolvable hashes rejected … with status 401 `unresolvable_grantee`". The zero hash
   (`0x00` ‖ 32 zero bytes) is well-formed by §1.2's width rule. **Choice (unchanged):** 401
   `unresolvable_grantee`, §3.6/§5.5's reading.
3. **No handler, and scope.** §5.2's order puts scope (`check_permission`) before "every other
   refusal §6.5 makes before the handler runs", which includes 404 `handler_not_found`; §6.5's
   chain resolves the handler (404) before `check_permission`, which needs the handler's
   pattern. **Choice (unchanged):** §6.5's chain — validity and revocation of the chain, then 404,
   then scope.
4. **Two signatures over one root.** §3.3 "the signature is one whose `target` is the response's
   root"; §5.2's `find_signature` returns the first match. Neither says what a response (or a
   request) carrying two signatures by the expected signer over its root, one not verifying, is.
   §4.6 answers the same question for session proofs ("exactly one"). **RULED and built:**
   0.8.3.29 F159's `signature_verifies` and post-0.8.3.29 DRAFT 2 F160 item 4 — the response is
   accepted when ANY signature over its root by the peer asked verifies (`signatureVerifies`,
   `transportIO.signedBySessionPeer`, `ClientConnection.ResponseVerifies`; K-33,
   `TestPost29F160Item4ResponseArm`). This item used to record the choice "the first match found
   by target and signer decides (Go map order: not deterministic for that input)".
5. **A `connect` EXECUTE that carries `author`.** §4.2a: an EXECUTE on a session "either targets
   `system/protocol/connect` with no `author` …, or carries `author`, `capability`, `audience`
   and a signature". No disposition is given for the third case. **Choice (unchanged):** the
   connect handler serves it and ignores `author`.
6. **`once` sent to a peer that has not declared it** (§4.2b item 7, an author's MUST). The
   peer's `ExecOptions.Once` is not gated on the remote's `once_max_ms`; its only callers are
   checks that probe item 2's refusal on purpose. Not a text gap: recorded so the library surface
   is not read as enforcing item 7.

## A-GO-010: amendment DRAFT 2 (post-0.8.3.28) — built, and where its text still left a choice

**Date:** 2026-10-18 · **Spec:** `spec-data/v0.8.3.28` + `PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF`
DRAFT 2 (entity-core-protocol `dev` @ `2afb584`, sha256 `3d213525…`) · **Status:** built (K-31-1);
the choices below are local and are offered as Part C candidates

A-GO-009's items are now ruled: 1 by D-2 (`params` is a hash-bound `core/entity`, typed at member
types), 3 by F128 (resource admission → handler resolution → scope), 4 by D-5 (any verifying author
signature; order-independent), 5 by D-6 (a connect EXECUTE carrying `author` or `capability` is
`400 invalid_request` at §4.7 step 4). Choices the DRAFT 2 text did not make:

1. **A required member of a NAMED type is absent.** D-2 types "through every type that declaration
   names". `system/protocol/resource-target.targets` and `system/delivery-spec.uri` are declared
   without `optional: true`. **Choice:** absence of either is a member-types `400 invalid_request`
   (`resource: {exclude: [..]}`, `deliver_to: {operation: ..}`). The top-level absences (`uri`,
   `params`) are left where they were — the dispatch's — because D-2 speaks of members' types, not
   of the EXECUTE's own required set.
   **RULED by DRAFT 3 D-11 (F152) and built (K-32-1):** *"a `resource` with no `targets` key is
   `400 invalid_request` at member types, which D-2 already decides"* — the choice stands as the
   text, and D-11 adds the cardinality half (`targets: []` → `400 invalid_request`; see A-GO-011).
2. **`system/bounds` has two declarations.** Core §3.11 declares seven fields (`ttl`, `budget`,
   `chain_id`, `parent_chain_id`, `cascade_depth`, `chain_depth`, `visited`); ENTITY-NATIVE-TYPE-
   SYSTEM §10.6 declares four (`ttl`, `budget`, `chain_id`, `visited`). **Choice:** core §3.11's
   seven are typed (§3.2 is the declaration member types reads). A text discrepancy, not a design
   question.
3. **A `params` whose `content_hash` names a format this peer does not run.** D-2: a false hash is
   `400 invalid_request`. **Choice:** an unsupported format inside `params` is also `400
   invalid_request` (the binding cannot be shown), not `unsupported_content_hash_format`, which
   §1.2 names for an address at the receive boundary.
4. **D-5's reach.** **RULED by post-0.8.3.29 DRAFT 2 F160 item 1 (the rule over the class) and
   built (K-34):** every check that a named signer signed a target with candidates from
   `included` is `signature_verifies`. This item used to record that choice for five sites —
   chain links, multisig members, the session proof at both ends, the response check — and the
   K-34 sweep found a sixth it had missed: the initiator's acceptance of the grant `authenticate`
   delivers took the FIRST signature over the token, by anyone, and verified nothing
   (`acceptDeliveredGrant` now). `findSignature` and `findSignatureBy` are deleted.
5. **D-6's sender half, "by construction".** **Choice:** `MakeExecute` does not write `author`,
   `capability` or `audience` for a connect path in any §1.4 spelling, for any peer (the sender's
   test names no local peer); `BuildExecute` and `outboundDispatch` build a connect operation bare,
   `{root}`. D-8's sender half is enforced where every outbound EXECUTE is registered
   (`transportIO.outboundWithin`): a `request_id` that is absent, not text, or `""` is never sent.
   **SUPERSEDED by DRAFT 3 D-13 (F155 a), built (K-32-1):** the sender rule is now *"none of
   `author`, `capability`, `audience` and `expires_at`"*, and the receiver refuses all four at §4.7
   step 4. `MakeExecute` now also drops `expires_at` on a connect path. This item used to say the
   sender wrote no `author`/`capability`/`audience` and left `expires_at` unaddressed, and the
   receiver served a `renew` carrying `audience` or `expires_at` alone (`200`).

## A-GO-011: amendment DRAFT 3 (post-0.8.3.28) D-10–D-14 — built, and what the text still leaves

**Date:** 2026-10-18 · **Spec:** `spec-data/v0.8.3.28` + `PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF`
DRAFT 3 (entity-core-protocol `dev` @ `31ee818`, sha256 `a2c03690…`) · **Status:** built (K-32-1),
`peer/draft3_test.go`, each ruling planted red

DRAFT 3 rules the four K-31-1 findings this peer was measured red on at the candidate (go `68cb9fa`):
F151 by D-10, F152 by D-11, F154 by D-12, F155 (a) by D-13 and (b) by D-14. What was built:
D-10 — `treeHandler.get`'s absent-`resource` arm checks the root (`/{peer}/`, what `targets: [""]`
canonicalizes to) before listing, `403 capability_denied` on denial; D-11 — member types requires a
non-empty `request_id` and a non-empty `resource.targets`; D-12 — `EnvelopeOfCbor` classifies every
hash before answering, malformed over unsupported; D-13 — `connectStructure` refuses all four
authoring members, `MakeExecute` writes none of them; D-14 — `resourceTargetsAdmissible` admits
`exclude` entries too. Choices the text did not make:

1. **D-10's check is `check_caller_path`, not bare `check_path_permission`.** The ruling names
   §6.3 item 2's `check_path_permission`. This peer's handler-side path check has been
   `check_caller_path` (the caller's capability AND the tree's serve bound) since 0.8.3.1's R-a, and
   the named-target arm already uses it; the absent arm uses the same function so the two encodings
   of one intent cannot diverge. Under a catch-all grant both answer `200` with the same count
   (tested).
2. **D-11's refusal of `request_id: ""` carries `request_id: ""`.** It is refused in the read loop
   (member types) as every member-types refusal is, echoing what it read — which is `""`, the value
   D-8 reserves for a refusal that read none. The two coincide byte-for-byte, so no peer can tell
   which reading was taken; the text needs no change, recorded so the coincidence is not mistaken
   for a D-8 refusal.
3. **D-14's `NEVER_MATCH` set is §5.4's `canonicalize`, exactly.** `./`, `../` and `*/` leading
   forms yield it; `a//b` does not. **SUPERSEDED by 0.8.3.29 F157 and post-0.8.3.29 DRAFT 2 D-16,
   built (K-33/K-35):** admission now also refuses an entry breaking §1.4's path rules
   (`path_rules_hold`: a control character or `//`), so `a//b` is `400 invalid_path` at admission.
   This item used to say `a//b` was admitted by D-14 and caught later by the handler.
4. **D-12's root hash is in the set.** *"Across the hashes of one envelope"* is read as the root's
   `content_hash`, every `included` key and every included entity's `content_hash`.

## A-GO-012: 0.8.3.29 (F156, F157, F159) and post-0.8.3.29 DRAFT 2 — built, and what the text still leaves

**Date:** 2026-10-20 · **Spec:** `spec-data/v0.8.3.29` (`ENTITY-CORE-PROTOCOL.md` sha256 `1804033a…`) +
`PROPOSAL-POST-0.8.3.29-A-SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-VERIFIES-AND-A-SCHEME-IS-NOT-A-SEGMENT`
DRAFT 2 (entity-core-protocol `dev` @ `d21c900`) · **Status:** built (K-33-1, K-34, K-35-1),
`peer/post29_test.go`, each ruling planted red

Built: F156 (`effectiveTargets` answers `[]` when any caller exclude is `NEVER_MATCH`, first); F157
with D-15/D-16 (`resourceTargetsAdmissible`: each normalized entry of `targets` and `exclude`,
`path_rules_hold` and `NEVER_MATCH`); F159/F160 (`signatureVerifies` is the one helper; every site
listed in item 4 of A-GO-010; §4.7's identity is one candidate, `authenticateResponder`); D-15
(`canonicalize` normalizes first; `effectiveTargets` hands survivors on normalized); D-16
(`pathRulesHold`, called first by `validAbsolutePath` and by `pathFlexOK`); D-17 (a refused slot put
is `400 signature_path_conflict`). Choices the text did not make:

1. **F164's first-segment test lives in scope, and this peer did not have it there.** §5.2's
   `check_resource_scope` runs `validate_absolute_path` on each concrete target and returns false.
   This peer's `checkResourceScope` never did, so under a `/*/*` grant `/not-a-peer-id/x` passed
   scope and the tree handler's own guard answered `400 invalid_path` — the one answer F164 rules
   out. **Built:** the call, in the effective-target loop (a caller-excluded target is not
   validated, as the pseudocode loops `effective_targets`). `/not-a-peer-id/x` is now `403
   capability_denied` under every grant. Not a text gap; recorded because admission alone did not
   satisfy F164.
2. **Item 6 where two candidates satisfy §4.7's three clauses** (keystone F170). Two `system/peer`
   entities with one key and one `peer_id` both satisfy when each has a verifying signature naming
   its own hash. **Choice:** the first candidate found to satisfy all three is recorded; it is one
   the proof's signature names, and both carry the same key, so every later verification is the
   same. The text does not say which entity a handler persisting one should keep.
3. **D-17's last sentence, ingestion** (keystone F167). DRAFT 2 also names `signature_path_conflict`
   for §6.5's ingestion of a carried signature whose slot holds a different verifying one.
   **Choice (per the brief, under query):** ingestion is unchanged — such a signature is skipped
   (`bindCarriedSignatures` ignores the refused bind) and the operation is served (§3.5 "never
   displaced"). Tested in `TestPost29D17SignaturePathConflict`.
4. **D-16 at "entity-data path fields".** The ruling names `validate_absolute_path`'s callers
   (dispatch, storage, entity-data path fields). This peer calls it at dispatch and (through
   `pathFlexOK`) at the tree write; it has no separate validation of `system/tree/path`-typed
   fields inside stored entities (handler `pattern`, `expression_path`), which member types and the
   type registry judge as strings. Not built; nothing in the check set drives it.
5. **PD-2, "connect first, then gate".** This peer's only outbound sub-dispatch is §6.11 reentry
   over the session it is serving; it never dials a new connection, so there is no refusal before
   connecting to remove. The presented credential arrives in `params` (GUIDE-CONFORMANCE §7a.1).
   Recorded so the absence is not read as a skipped item.
6. **C-5.** Both readers (`session.Conn.Read`, `PlainConn.Read`) are frame streams over `DATA`
   bodies and already reassembled; `TestPost29C5FrameSpansDataMessages` pins a frame written as
   3-byte `DATA` messages and an empty one.

## A-GO-013: proposal C DRAFT 5 (post-0.8.3.30, a signature means what its math says) — built, and what the text still leaves

Built from `PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK`
(entity-core-protocol `origin/dev`, DRAFT 5) over the DRAFT 2 build.

1. **`keep`'s refusal order is not stated.** §2 item 3c lists `400 invalid_params` (implicitly),
   `400 signature_unverified` (three causes) and `404 target_not_held` without an order. **Built
   (PROVISIONAL, keystone has asked arch to rule):** request-only checks first — shape → identity
   (exact two members on the raw map, then `content_hash == signer`) → key type → strict
   verification → held → store. A request that fails two of them answers the earlier.
2. **`keep` with a key type the peer cannot verify.** The text answers `400 signature_unverified`;
   §1.5 answers an unsupported key type `400 unsupported_key_type`. **Built:** the text's code,
   marked provisional in `signature_handler.go` (keystone has filed the conflict).
3. **What `keep` stores when the received signature carries a leftover member** (e.g.
   `algorithm`). Item 7a decodes it under MUST-ignore; item 3c says "stores the entity". **Built:**
   the received `system/signature` DATA map is stored verbatim, so a leftover member is kept in the
   stored entity (its content hash differs from a peer that re-encodes from a struct without it).
   Nothing reads the member, and both copies verify; a `get` at the pointer returns the bytes
   received.
4. **The params entity's `type`.** "Not decodable as the keep-request shape" is judged on the
   DATA (members and their CBOR kinds); the params entity's declared `type` is not compared with
   `system/signature/keep-request`, as no other handler in this peer compares it.
5. **At a pointer, is the entity's own `type` a field?** Item 2 says no field is compared.
   **Built (D1 below): yes, it is a field, and it is not compared** — `verifiedAt` reads only the
   `signature` bytes (`TestCPointerComparesNoTypeField`). *Until 2026-10-25 this entry read: "This
   peer still requires the bound entity to be a `system/signature` … an entity of another type at
   a pointer is 'not found here'" — the one M1 peer that did.*
6. **The non-canonical-encoding refusals are not separately observable through a signature.**
   `x = 0` occurs only at `y = ±1`, both small-order, and a large-order key with a `y + p` encoding
   cannot sign (its discrete log is unknown); the corpus's `noncanonical_A` / `noncanonical_R`
   vectors are refused by the small-order rule as well. Both refusals are built and pinned at the
   decoder (`TestStrictNonCanonicalEncodingRefused`); not a text gap.
7. **The keep types are outside the §9.5 floor.** The proposal defines
   `system/signature/keep-request` / `keep-result` in §6.2 and does not amend §9.5. **Built (D3
   below): not published** — the published type set is exactly the 54 (`TestCKeepInstalled`);
   keep's interface still names them as input/output types. *Until 2026-10-25 this entry read:
   "this peer publishes them beside the 54-type floor (not counted in it)" via
   `signatureHandlerTypeDefs()`, now deleted — the one M1 peer that did.*
8. **A `signature` member that is not a map or lacks `signer` / `target` / `signature`.** Built
   (D2 below, unchanged behaviour, now pinned by `TestCKeepSignatureShapeIsInvalidParams`):
   `400 invalid_params`.

**M1 cohort agreement (2026-10-25).** The five M1 peers (go, haskell, ocaml, lean, swift) were built to DRAFT 5 independently and diverged on three readings the text does not settle explicitly; they now agree, each pinned by a unit test in every peer: **(D1)** at an invariant pointer the entity's `type` is a field and is not compared — an entity at `/{B}/system/signature/{hex(H)}` is B's signature over H iff its `signature` bytes verify over H under B's key, whatever its `type` (finding candidates in `included` still filters on type/target/signer); **(D2)** a keep whose `signature` member is not a map, or lacks any of `signer`, `target`, `signature` (bytes), is the input_type's shape failing → `400 invalid_params` (step a), never `signature_unverified`; **(D3)** `system/signature/keep-request` / `keep-result` are NOT published in the peer's type set — the §9.5 floor stays exactly 54 (the proposal does not amend §9.5). These are agreed readings, not text; a ruling from arch supersedes them.

## C DRAFTs 6 and 7 (2026-10-26) — built, measured at go `553f837`

**Built to the ruled text** (core `PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK` DRAFT 7; companion `PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE` DRAFT 7):

- **`keep`'s order is ruled (A-K40-2)** and is the order built at DRAFT 5. **An unverifiable `key_type` → `400 unsupported_key_type` (A-K40-3)**, not `signature_unverified`; ML-DSA-65, SLH-DSA and Ed448 are not verifiable here (this peer advertises `key_types: ["ed25519"]` and verifies Ed25519 only).
- **Held is a binding or a declared retention (A-K40-1)** — `Store.Held`: bound at any path, or `Store.Retain`ed. The one declared retention here is the chain a built-in handler stores (`chainPlan.apply`). Content-store presence is not held. *Retentions have no release; nothing here removes a stored chain.*
- **D3 is superseded by A-K40-8:** `keep-request` / `keep-result` ARE published beside the floor (56 bound; the floor stays 54). Entry 7 above records the DRAFT 5 reading.
- **The peer's own handlers keep through `keep` (DRAFT 7 item 3c):** `system/handlers` and `system/capability` no longer hold `/*/system/signature/*`; `chainPlan.apply` and `register`'s grant signature go through `keepVerified`. Only granter identities are stored (item 20); the leaf grantee's is not. **Residue:** `system/handlers`' own scope is `*` (local), which still covers `system/signature/…` in the local namespace; nothing writes there through it.
- **D1 and `identity` as carried (A-K40-6, A-K40-9)** were already built and are now the ruled text.

**A-K41-1 — `tree:put` with `entity` absent or null (§6.3), and what it answers. RULED by post-0.8.3.30 D DRAFT 2 item 2 (core `16cf700`, not yet folded).** §6.3: *"When `entity` is absent or null: removes the binding at the path."* This peer refused it with `400 unexpected_params "put: missing entity"` from v0.8.0 until 2026-10-26. *It used to say:* "the text states neither the result of a removal nor the answer for an unbound path", built to the reference's reading (`200 system/tree/put-result {removed: true}`; `404 not_found` when nothing is bound). **D DRAFT 2 now rules the order for a write and a removal alike — after admission, the path check (§5.4, `403`) → the `expected_hash` precondition (§3.9, `409 hash_mismatch`) → for a removal, the binding test: bound → removed, `200`; unbound → `404 not_found`, nothing changes; the zero hash never removes (bound → `409`, unbound → `404`).** `treeHandler.put` already ran path → CAS → binding test (2026-11-01 audit), so the ruling moved no code here; it added rows: `TestTreePutWithoutEntityRemovesTheBinding`, `TestKC13RemovalRows` (removal of nothing → 404; bound → 200 then get → 404; unwritable removal → 403 bound or unbound; zero-hash removal 409/404), `TestKC13PutPathBeforeCASAtTheHandler` (an unwritable caller with the zero hash, P bound and unbound, write and removal → 403 ×4; with the bound hash and a different non-zero hash, P bound, write and removal → 403 ×4 — on the wire AND at the handler seam, because on the wire `check_permission` refuses first and an in-handler order defect cannot show), `TestKC13PutPreconditionBeforeBindingTest` (a writable caller's removal with a non-zero `expected_hash` on unbound P → 409, not 404). Plants: CAS before the path check reddens the four handler-seam bound rows; the binding test before the CAS reddens the 409-not-404 row; a removal with no binding test reddens `TestKC13RemovalRows` and `TestTreePutWithoutEntityRemovesTheBinding`. *Residue:* the result entity `system/tree/put-result {removed: true}` is still the reference's shape; D DRAFT 2 as relayed rules the statuses, not that shape.

**F195 — §5.2 `extract_peer` on a uri `dispatch_path` refuses. BUILT to post-0.8.3.30 D DRAFT 2 item 1 (core `16cf700`, not yet folded), 2026-11-01.** The ruled text: `extract_peer(uri, local) = split(dispatch_path(uri, local)[1:], "/")[0]`, and `NO_PEER` when `dispatch_path` refuses — a peer-relative uri targets the local peer because canonicalization qualifies it; a refused uri (`entity://X/…`, `X` not a peer_id) targets NO peer and is never read as local; `NO_PEER` is not a peer-id, so §3.6 refuses it at every `peers` comparison. **BEFORE:** `extractPeer` took `firstSegment(normalizeURI(uri))` and answered LOCAL for any first segment that was not a peer_id, so `entity://foo/system/tree` passed the default `peers` scope `{include: [local]}`, and at `system/validate/dispatch-outbound` a LOCAL result was then rewritten to the connection's remote. **Built:** `dispatchPath` (normalize → canonicalize → `validAbsolutePath`, consumed) is now one function, used by the wire address gate and by `extractPeer`; `noPeer = "<no-peer>"` (`<` is outside Base58, so `isPeerID`/`isCanonicalPeerID` refuse it and `peersMatch` denies it even under `peers: ["*"]`). Call sites: the wire address gate (unchanged behaviour — it already refused the path first), `checkPermission` (the request's uri; inbound it has already passed the gate), and `dispatch-outbound`, which now answers `400 invalid_path` for a `target` naming no peer, before `check_permission` and before anything is sent, and never rewrites it to the caller. Pinned by `TestKC13ExtractPeer` (local, peer-relative `system/tree`, another valid peer, and NO_PEER for `entity://foo/…`, `/foo/…`, `./…`, the non-canonical 46-char spelling — and `/system/tree`, which §1.4 reads as ABSOLUTE with first segment `system`, so it is refused, not local), `TestKC13GrantCoversDeniesNoPeer` (DENY with `peers` absent and with `peers: ["*"]`; control: the local uri allowed) and `TestKC13OutboundRefusedTargetIsInvalidPath` (400, nothing sent, remote set or not; control: `entity://{local}/system/validate/echo` dispatched — `system/tree` is not usable as the control because this handler's grant is narrow by design). Plants: the old local fallback reddens all three; dropping only the outbound `noPeer` refusal reddens the third (it then answers 403). *What the plants could NOT show:* the "nothing dispatched" assertion never went red, because the narrow handler grant already refused the old local reading 403 before the send — the 400-vs-403 status is what carries that row.

## A-GO-014: core post-0.8.3.33 -I DRAFT 1 (amended 11-17) and -K DRAFT 2 (+ §11.1), EXTENSION-DURABILITY retired — built 2026-11-19, and where the text still leaves a choice

**Built to** `PROPOSAL-I-DRAFT1-amended.md` and `PROPOSAL-K-DRAFT2-11.1.md` (operator-carried drafts, not folded). Measured against the candidate oracle (`output/s4-oracles-cand`: entity-core-go `77673ac9`, `check_set_digest f8f40c92…`, `core_gate_fingerprint 03bf404b…`; the census banner stamps the pinned ref, which this run did not use — the reference peer was started from the candidate directory): `952 · 495 P / 331 W / 0 F / 126 S`, from `489 / 333 / 4 / 126`; exactly six verdicts moved (the four FAILs and the two `type_system_protocol_execute*_match` WARNs → PASS), no `budget_exhausted`, default `-timeout`. EXTENSION-DURABILITY: `durability_request` / `durability` dropped from the execute / execute-response type definitions; a received `durability_request` is an unknown member, ignored (`TestDraft2D9OnlyCoreMembers`).

**What has nothing to bind here, with the evidence (not ambiguities):** this peer's store is two Go maps under an `RWMutex` (`Store`, `store.go`). `Store.GetAt` / `HashAt` / `Listing` / `Unbind` return no error and do no I/O, so -K's *"a store failure on either read is 500 storage_error, never absence"*, §11.1's *"a listing whose store read fails partway answers 500, never a shorter 200"* (`Store.Listing` is one pass under the read lock) and K8's *"a failed unbind answers 500, never 404"* (`Store.UnbindReport`; tree:put's `404` is answered only when nothing was bound) have no failure to answer. Nothing invented. The one failure path that exists is the injected `StoreFault` behind `Store.BindChecked`, a test seam the record writes use so K3's *"if the write fails, the mint fails"* can be driven. K5: memory-only with a persistent key — `NewPeer` builds a fresh `Store`, so the peer takes the second branch by starting empty (`TestK5RestartSameKeyDeniesEveryEarlierRoot`).

**A-K2-1 — the SHOULD sweep changes an answer code.** -K §3.2: *"After `expires_at + S` a record decides nothing, and a peer SHOULD drop it."* The record check sits in the chain step, which precedes validity (§6.5), so with the record held an expired root answers `403 capability_expired` (deferred, after handler resolution and scope) and with it swept the same bytes answer `403 capability_denied` at the chain step. The record decides the CODE. **Built:** `Peer.SweepIssuanceRecords` exists and is pinned, but nothing schedules it, so no answer code moves with the wall clock. **Ask:** either the record check yields to a root already past `expires_at + S` (answer the expiry), or the text says the code changes when the record is swept.

**A-K2-2 — is a handler grant minted at a caller's request a recorded root?** K3 names *"the handler grants the peer mints for itself (§6.8)"*, and also bounds the set to roots *"the peer would honor if presented to it"*. A grant `register` mints at a caller's request carries `minted_under`, and §5.2 step 3 refuses any presented link carrying it, so it is never honoured as presented. **Built:** recorded only when the peer registers on its own act (no caller capability, no `minted_under`), and every bootstrap handler grant; a `minted_under` grant is not recorded (recording it would also keep it *held* after `unregister`, §3.2 *A record holds its token*). No road in this peer presents its own handler grant (the ambient dispatch-outbound arm carries no capability; `validateOwnGrantCode` reads the stored grant, not root trust), so -K §8's *self-presented handler grant* row has nothing to drive here.

**A-K2-3 — K7's 207 body.** §6.10 as proposed: *"The write then answers `207` (§3.3), naming the consumer that halted."* The core `207` row defers the body to SYSTEM-COMPOSITION §2.7A's `system/tree/partial-result`, which is not in this peer's vendored set, and core gives a consumer no name. **Built:** `RegisterHaltingTreeConsumer`; a halt after the commit answers `207` with the result the write would have answered `200` with, binding present (`haltAware`, `TestK7ConsumerHaltIs207BindingPresent`). A core-only peer registers zero consumers, so the wire never reaches it.

**A-K2-4 — under whose authority the minting operation writes the record.** §3.2 *Who may write it* governs a writer's `tree:put` (built: an ordinary write, `TestK3OffProtocolRootDeniedThenRecordedAccepted`). It does not say whether the operation that signs a root writes the record under its handler's own grant. Here every built-in write is checked against its own grant (S-15, `ownPut`), but `system/protocol/connect` declares no scope (B-2) and `system/capability`'s declared scope is `policy/*` and `revocations/*`. **Built:** the record is the minting peer's own effect of the mint, bound directly (as the session record and `keep`'s pointer bind are), not checked against a handler grant; no built-in scope was widened. **Ask:** should the built-ins that mint declare `system/capability/issued/*`?

**A-K2-5 — the pinned `capability_revoked` is a chain-step answer, so the record's presence moves the code for a revoked root that is also out of scope.** -K §7 puts the record test *"in each root-check branch, after the granter test"* and its `capability_revoked` arm in §6.5's chain step. `is_revoked` itself answers after scope. So a revoked root that the request's scope does not cover answers `403 capability_denied` while its record is held (`TestRev56RevokedIsCapabilityRevoked`), and `403 capability_revoked` once its record is dropped; likewise the record test runs before the per-link signatures, so a chain with a marker, no record and a forged link answers `capability_revoked`. **Built as written** (`VerdictRevokedInChain`, answered at once). Not a defect in P-6, which only needs *revoked is never admitted*; it is an ordering the text leaves to the record's presence.

**A-I-1 — what "the chain verifies" includes on the -I sender arm.** -I keeps *"(§5.5's signature and attenuation walk)"* and removes *"its expiry"*. The walk also carries CAP-6a's temporal-representability refusal, S-13's `delegation_caveats` readability and §5.7's caveats, one of which (`max_delegation_ttl`) reads the sender's clock. **Built:** `targetMintedPeersRelaxation` admits the walk's deferred temporal verdicts (expired, not yet valid) and keeps every structural refusal, including the caveats and the malformed-temporal-field refusal; it reads no marker and no grant of the credential, and relaxes Dimension 4 to the target only. **Ask:** whether `max_delegation_ttl` (a clock comparison) belongs to the sender's structural walk or to the target.

## 2026-11-26 — the `.34`–`.38` folds, built here first to size the cohort change

Built against `spec-data/v0.8.3.38` and measured against a CANDIDATE validator (go `91ffec6`,
`output/s4-oracles-cand-91ffec6/`), not the pin. **964 · 502 P · 334 W · 0 F · 128 S** (`-profile core`, default
budget, no `budget_exhausted`). All 128 skips are core-profile carve-outs, so they are not in the measurement. The
first run, before any change, was 964 · 497 P · 335 W · **4 F** · 128 S. The tracked report stays at the pin;
`spec_pin` stays `0.8.3.33` until M1 re-pins together.

- **A-K2-1 — RESOLVED by `.34`.** The record is §5.2 step 4b, after validity and revocation, so a swept record no
  longer moves an expired root's code. The fix was the first of the two asks above, and it landed as text.
- **`.37` §1.4 reads two ways** (the MANIFEST of `v0.8.3.38` records it). "The chain verifies (§5.5)" includes §5.5's
  clock checks, and the next sentence forbids refusing on expiry. **Built: the `-37-A` reading**, which was already
  this peer's at -I DRAFT 1 (the three `dispatch_outbound_target_minted_*_is_sent` rows PASS).
- **`type_system_protocol_error_match` WARNs on go's side.** The validator's descriptor carries `declared_by` and
  `missing_hash`, which are EXTENSION-TREE §3.8 fields. Core §3.3 types `system/protocol/error` as
  `{code, message?}`, which is what this peer publishes. Not changed (go `-25-z` §3.2; ours `-26-a` A-K-26a-2).
- **-P's dialing end is unmeasured.** `handshake_token_the_dialer_replaced_is_revoked` and
  `serving_dialer_sends_authenticate_grant` are INCONCLUSIVE WARNs: the target never dials the harness. One
  function (`mintHandshakeToken`) serves authenticate, renew and the dialer's reciprocal grant, so both ends revoke by
  the one rule. That is a source read, not a measurement.
- **-L changed no code here.** `tree:put` binds only the entity its params carry, and this peer has no content-store,
  sync or fetch road that follows a hash. That is a source read.

## 2026-12-02 — core `-42-A` DRAFT 3 P4 (not yet folded): (g) counts to the end of the first `authenticate`

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED` DRAFT 3
(protocol `dev` @ `de21f4c`), read against `0.8.4`. Measured first with `tools/a42-probe` at oracle `8f2aefec`: every
`-42-A` §4 row already held here **except P4-a and P4-b with the `authenticate` and the next frame in one transport
message**, where the session ended before the `authenticate` was answered (the same at all five M1 peers and at go's
reference). Cohort write-up: `protocol-generator/shared/lifecycle/SWEEP-RECIPE-0.8.4-to-proposal-post-42-A-draft3.md`.

- **Was:** each binding's reader cut reads at 64 KiB (`internal/session`), so the message carrying the `authenticate`'s
  tail could not be read whole. **Now:** after the exchange, reads may run one transport message past the bound
  (`PipelineSlack`); `Channel.InputThrough()` counts through the first frame's last byte, and `preEstablishment`
  (`peer/transport.go`) judges (g) on it before anything acts on the frame. tls13 walks the cleartext record headers.
- **Tests:** `TestP4PipelinedPastBoundAccepted`, `TestP4PipelinedPastBoundRefused`, `TestP4AuthenticatePastBoundNoByte`
  (each ×ecs/tls13/plain), `TestP4InputThroughCountsToTheDeliveredByte`, `TestP4ReadsRunOneMessagePastTheBound`. Red
  before on all three bindings; plants: cut-at-the-bound (pipelined red) and no frame-end check (control red).
  `run-s2.sh` 426 · 0 failed · 0 skipped (floor 421 → 426); `run-s3.sh` green.
- **Readings taken:** the count stops at the frame's last body byte (the ecs tag and what follows are not counted;
  exact on ecs and plain, tls13 can count short by a sender's record padding); the drain after a refusal stays bounded
  by (g) plus one message; the count applies to whatever the first frame is.

## 2026-12-02 — core `-42-A` DRAFT 5 (not yet folded): what P4 counts, holds and drains

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED`
DRAFT 5, over the DRAFT 3 build above. go's DRAFT 5 oracle had P4-c failing here on ecs (1616 bytes sent: the 200) and
tls13; every other `session_layer` row passed.

- **K-02b-2 (count) — fixed.** `InputThrough()` counts through the END of the transport message carrying the delivered
  byte, less its bytes not yet delivered: ecs `c.r.n − len(rbuf)` (the 16-byte tag counted), plain the same (no
  trailer), tls13 `lc.n − bufio.Buffered()` — the record's header, inner type, padding and tag counted, its later
  plaintext not. The DRAFT 3 record ledger (plaintext taken as `len − 17`) is gone; padding is now exact.
  Test `TestP4cMessageEndPastG` (ecs, tls13; last byte at 65,534, message ending 65,550 / 65,551 → no byte; control
  64 bytes inside → 200), red before; `TestP4InputThroughCountsToTheMessageEnd` inverted in place.
- **K-02b-3 (hold) — fixed.** ecs and plain: the `countingReader` reads the socket directly while bounded (a bufio
  is created only once the bound is lifted); before, a 64 KiB bufio read ahead from the first byte. tls13: `limitConn`
  caps every bounded read at the current record's end (crypto/tls reads "at least" a record and fills what the socket
  has), and `TLSConn.Read` delivers a DATA body as its records arrive instead of reading the whole in-TLS message, so a
  message spanning records pulls in none behind the one carrying the tail. Test
  `TestP4HoldsNothingPastTheCarryingMessage`, red before on all three bindings.
- **K-02b-4 (drain) — fixed.** `drainAndClose` stops the (f) timer, sets the read deadline to `DrainDeadline` (30 s),
  lifts (g) and skips each frame by its declared length (no buffering, no `MaxFrame` cap). Before: ErrBound ended it at
  (g) + `PipelineSlack` with input unread (a reset), and (f) bounded it. Tests `TestP4DrainIsNotEndedByG`,
  `TestP4DrainIsBoundedByTheDrainDeadline`, red before, each planted.
- **No byte on other pre-establishment exits — held.** Every exit before establishment closes the socket only
  (`closeIO`/`raw.Close`; tls13 sends close_notify only after both CLOSEs). The only CLOSE is the refusal's.
- **Only the first `authenticate` answered — held.** Pinned by `TestP4OnlyTheFirstAuthenticateIsAnswered`.
- **Readings taken (routed, not settled here):** (1) tls13: plaintext after the `authenticate`'s last byte in its
  record that is the NEXT in-TLS message's `len16 ‖ type` header (or a CLOSE) is subtracted with the later frames'
  bytes. The other reading counts it as framing (≤ 3 bytes). (2) A draining session still counts against §4.10(e), so
  it can be closed as the oldest unauthenticated session. We read that as "the transport's end". (3) crypto/tls can
  still send a TLS alert on a malformed record before establishment. That is a binding-layer byte, not a CLOSE or a
  frame, and it is left alone.
- `run-s2.sh` 431 · 0 failed · 0 skipped (floor 426 → 431).

## 2026-12-02 — core `-42-A` DRAFT 6 (not yet folded): the unit read whole, CLOSE-first, the drain's ends, (f) at the decision, P7

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED`
DRAFT 6, over the DRAFT 5 build above. go's DRAFT 6 oracle passed every row here before the change (ecs 92/92,
tls13 89/89, P4-b and P7-a included); what moved is wire-invisible. Tests in `src/peer/p4_draft6_test.go`, plants E1–E6.

- **K-02c-1/K-02c-2 (count through the unit; its later bytes given back) — held.** DRAFT 5 had already taken DRAFT 6's
  reading (log above, reading (1)). Pinned by `TestD6CountGivesBackWhatTheUnitCarriesAfter`: a unit ending past (g)
  whose bytes after the `authenticate` (ecs/plain: a later frame's 1000 bytes in the same body; tls13: a later
  message's `len16 ‖ type` and body, or a whole CLOSE, in the same record) bring the count back within it → 200.
- **The refusal closes CLOSE-first — held** (`drainAndClose` sent CLOSE before draining since DRAFT 3).
- **The drain (K-02c-3) — changed.** It now discards one transport message's body per Read with `BeginFrame` before
  each, parsing no frame length; before, it skipped frames by their declared 4-byte length, so a CLOSE arriving inside
  a declared frame was read as malformed (§4.0) — it still ended the drain at once, but tls13 then sent no
  close_notify. `TestD6DrainEndsAtTheInitiatorsClose` (red before on tls13; plant E2, a drain ignoring CLOSE, reddens
  every binding). (iii) `TestD6DrainEndsAtAMessageThatEndsASession` and (v) `TestD6DrainEndsWhenEvicted` held, pinned.
  Declared drain deadline: `DrainDeadline` 30 s, from the start of the drain.
- **(f) met at the decision — fixed.** The (f) timer and the decision now race for one state (`serveSession`,
  `tio.decide`); before, the timer closed any session not yet ESTABLISHED, so a decision taken inside (f) whose answer
  was still being written lost it (200 or 401+CLOSE). `TestD6FIsMetAtTheDecision`, red before on all six rows.
- **P7-a — held.** A CLOSE before the `authenticate` returns ErrPeerClosed from the first-frame read and nothing is
  written. Pinned by `TestD6P7aCloseBeforeTheAuthenticateNoByte` (plant E6, reply CLOSE, reddens it).
- **Readings taken (routed, not settled here):** (1) a CLOSE the drain reads where a frame was "in progress" is the
  initiator's CLOSE (i), not a CLOSE off a frame boundary (iii): the drain assembles no frame, so it has no boundary.
  Both end the drain at once. (2) "A CLOSE before the responder's first frame": this responder writes its first frame
  before it reads any input, so such a CLOSE is received after it. The first frame is still sent, and then nothing.
- `run-s2.sh` 437 · 0 failed · 0 skipped (floor 431 → 437).

## 2026-12-02 — the drain deadline runs from the decision (keystone's call, K-02d-1)

**Reading taken** (keystone's, of `-42-A` DRAFT 6 §4.2; the peer declares its drain deadline, so when it starts is
ours to declare): after a refused first `authenticate`, the declared `DrainDeadline` (30 s) runs FROM THE DECISION,
before the coded refusal is written, and is ONE budget for writing the refusal, writing the responder's CLOSE, and the
drain; it is not restarted when the drain begins. (f) still ends at the decision (unchanged).
- **Changed.** `startDrainDeadline` (`src/peer/transport.go`) sets the transport's read AND write deadline right after
  `tio.decide` on both refusal paths (handler, receive boundary), never on an accepted one; `drainAndClose` no longer
  sets one. BEFORE (until 2026-12-02): a read deadline set at the drain's start, after the refusal was written, so the
  two writes ran under no deadline (the DRAFT 6 entry above: "from the start of the drain").
- `TestD6DrainDeadlineRunsFromTheDecision` (`p4_draft6_test.go`): drain deadline 600 ms, the answer's write held 400 ms
  past the decision; the transport ended 1.00 s after the decision before (red ×3 bindings), 0.60 s after.
  CLOSE-first, the drain's closed list of ends and P7-a unchanged (every `TestD6*`/`TestP4*` green).
- `run-s2.sh` 438 · 0 failed · 0 skipped (floor 437 → 438).

## 2026-12-10 — M1 re-pin 0.8.4.13 → 0.8.4.15: core `-L` built, `-I` removed (`-O`), dispatch-outbound reaches a third peer

Read from `spec-data/v0.8.4.15/ENTITY-CORE-PROTOCOL.md` (`9f2e95fd…`). `-I` (the context mark and
its 503 code) is gone with its three unit rows; what it added and nothing else read (the dialed-session
set, `trackDialed`, `openSessionWith`, `transportIO.hasEnded`, the context mark) is gone with it. Four choices the
text leaves:

### A-GO-0815-1: an identity whose `key_type` is not a text string at all

**Text:** §1.5 *Where this binds* refuses "a `key_type` it does not verify" at a request's `author` and a single-sig
`granter`, and extends it to "a `key_type` **string** whose code … is Reserved, or that the table does not list". The
`verify_request` pseudocode tests `verifies_key_type(author.data.key_type)`, which a literal reader would make false
for an absent member too.
**Reading taken:** the `400 unsupported_key_type` is for a `key_type` that is a text string other than `"ed25519"`
(Reserved, unlisted, or simply not one this peer verifies). An identity with no `key_type`, or a non-text one, names
no key type, and keeps the answer it had: `401 authentication_failed` as the `author`, `403 capability_denied` as a
granter. `verifiesKeyType` (`src/peer/capability.go`); pinned by `TestL0815AuthorKeyTypeUnverifiable`'s
no-key_type row.

### A-GO-0815-2: dispatch-outbound to a third peer — the parts the keystone contract does not fix

**Contract (keystone, 2026-12-10):** a `target` naming a peer P that is not the caller is reached by dialing P through
its profile in this peer's tree; failure is `503 service_unavailable`. **Choices made here:**
- `{h}` is rebuilt from P's peer-id: only an Ed25519 id in its declared form (identity `hash_type`, the digest is the
  key) names an identity this peer can rebuild. Any other id has no profile here: 503.
- Only `system/peer/transport/tcp` profiles are dialed; a profile of another transport, one missing a §6.5.1 required
  field, one whose `transport_type` is not its type suffix (§6.5.1a D5), one whose url is not `tcp://host:port`, and
  one whose `channel` is not `ecs`/`tls13`/`plain` are skipped as not dialable. `channel` absent is `ecs`, and the
  dialer speaks only the profile's binding. The inner `peer_id` is not read (D7: position is the authority).
- The ambient arm on the dialed session carries no `capability`, exactly as the reentry ambient arm does; it does
  NOT present the grant P delivered at `authenticate`. The presented arm is unchanged.
- `deadline_ms` bounds the send, not the establishment: the dial carries its own bound (`DialEstablishDeadline`,
  10 s, -41-B G14).
- A target naming the local peer is still rewritten to the caller (the reentry path).
- **The outbound EXECUTE carries no `resource`, on both roads** (the reentry path included). `system/handler/{pattern}`
  is the §1.4 gate's Dimension 2 at this peer, not a data path the request accesses at the target (§3.2); absent,
  the target leaves the resource dimension unchecked (§5.2). Sent, it was not covered by a target-minted credential
  scoped to the echo path itself (`/{P}/system/validate/echo`), so P answered 403 — the oracle row's control. Measured
  at `e76822a4`: `origination` 16/16 with the reentry rows and `concurrency` 6/6 unchanged.
- **The dialed session is closed after the response** (the contract). Measured at `e76822a4`: this turns
  `security.renew_served_by_the_dialing_end` and `security.renew_of_an_empty_assembly_is_an_empty_grant` from WARN
  (inconclusive: the peer never dialed) into FAIL, because the harness renews down the session after the answer. With
  the close removed (an experiment, not kept) the first passes and the second is not applicable. Not decided here.

### A-GO-0815-3: core `-L` params under an unrun format — the `type`/`data` of such a params

**Text:** §5.2: a `params` whose `content_hash` is under a format the peer does not run "cannot be bound, and is
refused here, `400 unsupported_content_hash_format` … never as a hash that does not bind", after every member is
well-typed. **Reading taken:** such a `params` must still be a `core/entity` (`type` text, `data` encodable) to count
as well-typed; only the binding is not judged. A `params` whose `content_hash` does not decode is malformed
(`400 invalid_request`) whatever its code. Applies on every EXECUTE path that runs member types, the established
read loop (so `connect:renew`) and the pre-establishment `authenticate`. `executeMemberTypesCode`
(`src/peer/member_types.go`).

### A-GO-0815-4: K-09c-3 — the `expires_at` dispatch-outbound signs over `plain`

**Text:** §4.2a: an authored request over a binding that is not secure carries `expires_at`; the value is the
author's. **Reading taken:** now + 60 s (`DefaultRequestLifetime`, as `ClientConnection.BuildExecute`), or now +
`deadline_ms` when the caller asked for a longer wait, so the reentry does not expire at the target while this peer
still waits on it. Over `ecs` and `tls13` none (unchanged).
