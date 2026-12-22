# entity-core-protocol-ocaml — Spec Ambiguity Log

> S3 discipline: every guess goes here; no silent guesses. Items escalate to
> architecture/research via `research/stewardship/`. OCaml is the spec-tightness
> peer (#3) — its whole value is the NEW probes it surfaces by deriving from V7
> in a distant idiom. Entries prefixed `A-OC-` to namespace from C#/TS logs.
>
> Phase coverage: **S1 (profile) + S2 (codec) + S3 (peer) + S4 (conformance)**.
> S3/S4 added A-OC-006/007/008 and revised A-OC-003. A-OC-007 (peer-id §7.4 vs
> §1.5) is the headline peer-#3 probe; A-OC-008 corroborates arch F20.

---

## A-OC-001: OCaml native `int` is 63-bit — CBOR integers cannot use it

**V7 section:** ENTITY-CBOR-ENCODING.md §3.2 (integer range 0..2^64-1 / -1..-2^64), §7.1.
**Profile field:** `[codec]` (representation choice).
**Your guess:** Carry CBOR integers as `Int64.t` interpreted as an *unsigned* 64-bit
bit pattern (`Uint of int64` / `Nint of int64`), with all width/minimisation
decisions via `Int64.unsigned_compare`. OCaml's tagged native `int` is 63-bit, so
it silently truncates at 2^62 and cannot represent corpus vector `int.10`
(2^63-1), let alone the full uint64 range.
**Rationale:** The spec range demands a full 64-bit unsigned carrier; `Int64`
with unsigned ops is the OCaml-native way (no bignum dep). Proven by `int.10`
(2^63-1) in the corpus and a self-test at 2^63 and 2^64-1 (`test/selftest.ml`).
**Escalation:** operator — local representation decision. **Cross-peer data point
for arch/research:** re-confirms the integer-width bug class (TS surfaced it as
BigInt, finding F7). Distant idiom, same corner — the 63-bit trap is OCaml-specific
and worth a one-line note in any future "integer representation" guidance.

---

## A-OC-002: No native Ed448 in the OCaml ecosystem (agility family gap) — RESOLVED (hybrid FFI)

**V7 section:** ENTITY-CORE-PROTOCOL-V7.md §1.5 (key_type registry, `ed448`),
crypto-agility seam (v7.67); test-vectors agility corpus `KEY-TYPE-ED448-1`,
`MATRIX-M2/M6`.
**Profile field:** `[codec].ed448_library` = `DEFERRED`.
**Your guess:** Implement the Ed25519 floor natively (mirage-crypto-ec 2.1.0);
**defer Ed448** — `mirage-crypto-ec` does not implement it (mirage/mirage-crypto#112,
open since 2021) and no mature pure-OCaml Ed448 library exists. The 69-vector ECF
floor is Ed25519-only and is unaffected; only the agility higher-bar Ed448 vectors
are blocked.
**Rationale:** The codec lower bar (S7) is fully met without Ed448. Forcing Ed448
now would mean an FFI shim or an unaudited hand-roll — neither justified before
the peer (S3) even exists. Native-first stands for the floor.
**Escalation:** research + arch. **Genuine ecosystem finding:** C# hit the same
NSec/libsodium Ed448 gap and reached for BouncyCastle (an independent pure-managed
crypto). OCaml has **no BouncyCastle-equivalent** for Ed448. So the agility-family
strategy that worked for C# (second crypto provider) does **not** generalise to
OCaml. Options to weigh when agility is in scope: (a) FFI the Ed448 family only
(consume `libentitycore_codec`) while keeping Ed25519 native — a *hybrid* the
LANDSCAPE didn't anticipate; (b) wait for an OCaml Ed448; (c) gate OCaml at the
ECF floor + Ed25519-only agility subset. Recommend (a) when agility is required.

**RESOLUTION — option (a), hybrid FFI.** Ed448 (key_type 0x02) is
now sourced from `libentitycore_codec` over the C-ABI v1.1
(`ec_ed448_{seed_to_pubkey,sign,verify}`); Ed25519 + SHA-256/384 stay native
(`Sign` / `digestif`). Ed448 is the ONLY FFI primitive — SHA-384 is native via
digestif and is cross-checked byte-equal against the FFI `ec_sha384` as a
differential. Scoped to the **opt-in `entitycore_agility` sub-library**
(`src/agility/`, dune-guarded by `EC_AGILITY=1`) so the shipped Ed25519+SHA-256
peer stays self-contained and FFI-free; only consumers needing the higher bar
link the sub-lib + the `.so`. The C and Rust FFI impls are byte-interchangeable
(both verified; provenance via `ec_impl_info`, not the filename). **Byte-verified
25/25** against the agility corpus — `KEY-TYPE-ED448-1` (pubkey / peer_id /
system-peer content_hash / 114-byte signature / sign→verify), `HASH-FORMAT-
SHA-384-1`, `MATRIX-M2/M3/M6` peer identities, and the `VARINT-*` /
`FORMAT-CODE-INTERPRETATION-1` reject probes — via
`protocol-generator/ocaml/run-agility.sh` (harness `test/agility.ml`). The §1.5
size-cutoff (≤32B identity-multihash / >32B SHA-256-form) is exercised across
both key families. The C-ABI dependency + `ec_abi_version` (1.1) are recorded in
`profile.toml [codec].ed448_library` per the lifecycle codec_strategy=ffi clause.
The OCaml agility higher bar (S7) is now met; this finding is **closed**.

---

## A-OC-003: Async framework — eio chosen (idiom decision, validated at S3)

**V7 section:** §4.8 / §6.11 / §6.12 (N6/N7 — inbound concurrent with outbound;
reentrant transport + request_id demux).
**Profile field:** `[async].style` = `eio`.
**Your guess:** Commit to **eio** (OCaml 5 effects-based, direct-style structured
concurrency). The N6/N7 reentrancy invariants map onto eio fibers + switches in
direct style without monadic plumbing. Lwt is the conservative fallback.
**Rationale:** This is the OCaml analogue of C#-`Task` / TS-`Promise` — a genuine
S6 profile fork the kickoff flagged. eio is the forward-looking OCaml-5 idiom and
its structured concurrency fits the reentrant transport. The codec (S2) is pure/
synchronous, so this is **not exercised yet** — it is validated at S3, and the
fallback to Lwt remains open if eio's transport story proves thin.
**Escalation:** operator — local S6 decision; recorded so S3 doesn't re-litigate
it silently.

---

## A-OC-004: `format_code = 128` is *emitted* on construction but *rejected* on receive — asymmetry underspecified  ⚑ NEW PROBE

**V7 section:** ENTITY-CBOR-ENCODING.md §4.3 (Hash Format Registry — 0x80 is
unallocated), §4.7 ("Peers MUST always be able to verify ecfv1-sha256"; unknown
formats). Test surfaces: ECF corpus `content_hash.4` vs agility corpus
`VARINT-MULTIBYTE-1`.
**Profile field:** absent — this is a spec/oracle question, not a profile field.
**Your guess:** On the **construction** side, when handed an explicit
`format_code = 128`, emit `varint(128) ‖ SHA256(ECF({type,data}))` (i.e. treat
128 as "sha256 body, just exercising the multi-byte LEB128 prefix"). This passes
`content_hash.4` (encode_equal). I did **not** wire a receive/decode path that
would reject 128.
**Rationale + the finding:** The two normative corpora treat `format_code = 128`
**oppositely**:
  - **ECF `content_hash.4`** (encode_equal) — construct → MUST *emit*
    `varint(128) ‖ sha256(...)`.
  - **Agility `VARINT-MULTIBYTE-1`** (decode) — receive a hash with format `0x80 01`
    → MUST *reject* with `unsupported_content_hash_format`.
These are reconcilable (construction is told which code to use; the receive path
rejects codes it can't verify), but the asymmetry is **not stated anywhere** — a
spec-first reader deriving the codec from §4.3/§4.7 alone would plausibly reject
128 on *both* sides (since 0x80 is unallocated and §4.7 only mandates sha256), and
then *fail* `content_hash.4`. The ECF corpus silently assumes the encoder will
honour an arbitrary caller-supplied code; the agility corpus assumes the decoder
rejects it. Coming at V7 fresh (no C#/TS source to inherit the resolution from),
OCaml surfaces this as a real gap.
**Escalation:** **arch — spec needs a clarifying sentence.** Proposal candidate:
in §4.3/§4.7 state explicitly that (a) `content_hash` *construction* serialises
whatever `format_code` the caller supplies (forward-compat: the multi-byte varint
is the only thing under test for unallocated codes), while (b) the *receive/verify*
path MUST reject any unsupported/unallocated `format_code` with
`unsupported_content_hash_format`. Without it, the two corpora read as contradictory.
This is exactly the kind of re-probe peer #3 exists to produce (peers #1/#2
inherited the construction-side reading wholesale and never flagged the asymmetry).

---

## A-OC-003 (REVISED at S3): Async framework — eio deferred, stdlib threads chosen

**Update (S3).** The S1 commitment to **eio** was reconsidered when the
peer was actually built. For a `--profile core` peer driven by `validate-peer` in
single-peer mode there is **no handler-initiated outbound dispatch** (origination is
extension-only under §9.0), so the §4.8/§6.11 inbound-concurrent-with-outbound
requirement is satisfied by **one stdlib `Thread` per connection** (`Unix` + `Thread`,
both bundled with the OCaml distribution — **zero new opam deps, zero S11 surface**).
This honors the project's strong dependency-minimization stance (the OCaml peer's
two-opam-dep floor) where eio would have pulled in `eio_main`/`uring`/etc.
**Decision:** stdlib threads now; eio/Lwt remain the documented path for when
handler-initiated outbound (origination, subscription, continuation) enters scope —
that is where structured concurrency earns its keep, and it is out of the core floor.
**Escalation:** operator review — this overturns a logged S1 profile decision. A swap
to eio is localized to `transport.ml` (the `Peer.dispatch` brain is transport-agnostic).

---

## A-OC-006: Type-registry render-from-model — 53/53 byte-identical (resolved)

**V7 section:** §9.5 Core Type Floor Manifest. **Profile field:** type-registry strategy.
**Resolution:** the 53 core types are an **in-code override table** (generated once from
the cross-impl Go-rendered `type-registry-shapes.json` model, committed as
`src/type_defs_data.ml`), rendered through the S2 codec and **diffed byte-for-byte**
against `type-registry-vectors` — **53/53 byte-identical, first run**
(`test/type_registry.ml`). Render-from-model, not ingest-bytes: the peer owns its type
definitions; the canonical vectors are the cross-check. No ambiguity surfaced — the
spec-first field-shape derivation matched the cross-impl model exactly.

---

## A-OC-007: §7.4 NORMATIVE peer-id pseudocode contradicts the §1.5 v7.65 canonical-form table  ⚑ NEW PROBE (peer #3 payoff)

**V7 section:** §7.4 "Peer ID Derivation — NORMATIVE" vs §1.5 "Canonical form per
`key_type` (v7.65 v1 contract)". **Profile field:** none — a spec-internal contradiction.
**The finding.** §7.4's pseudocode, labelled **NORMATIVE**, derives an Ed25519 peer_id as
`Base58(varint(0x01) ‖ varint(0x01) ‖ SHA256(public_key))` — i.e. `hash_type = 0x01`,
the digest is **SHA-256 of the public key**. The §1.5 canonical-form table (v7.65 v1
contract) mandates the **opposite** for Ed25519: `hash_type = 0x00` **identity-multihash**,
the digest **IS the raw public_key** (`Base58(0x01 ‖ 0x00 ‖ public_key)`). The two are
byte-different and a peer that uses the §7.4 form fails connectivity — `authenticate`
step-3 identity binding (`peer_id == derive(public_key)`) mismatches the oracle.
**How peer #3 surfaced it.** Deriving from V7 fresh (no peek at the C#/TS source), the
OCaml peer implemented the §7.4 NORMATIVE pseudocode literally and failed every
handshake with `401 identity_mismatch`. Decoding the oracle's claimed peer_id showed
`01 00 ‖ raw_pubkey` — the §1.5 identity-multihash form. Peers #1/#2 inherited the
correct v7.65 reading from prior knowledge and never flagged the §7.4 staleness.
**Escalation:** **arch — §7.4 is stale and contradicts §1.5.** §7.4 still shows the
pre-v7.65 SHA-256-form as NORMATIVE; it should either reference the §1.5 canonical-form
table or carry the identity-multihash construction directly. (Per §1.5's own
"Wire-acceptance carve-out", the SHA-256-form is at most a backwards-compat *decode*
form, never the canonical *construction* form.) Resolved locally by following §1.5.

---

## A-OC-008: §5.2 "DENY → 403" under-specifies the §4.6 authentication/authorization status split (corroborates arch F20)

**V7 section:** §5.2 verdict-to-status ("DENY → 403 except unresolvable_grantee → 401")
vs §4.6 ("connection-auth is the authentication boundary") + the §3.3 401/403 rows.
**Profile field:** none — status-mapping interpretation.
**The finding.** A fresh reader of §5.2 maps *every* `verify_request` DENY to **403**
(the OCaml peer did). The live oracle requires the request-time **authentication-class**
failures — no/absent/wrong-target/mismatched-signer signature, author not resolvable —
to surface as **401**, distinct from the **authorization-class** capability DENY (403).
§5.2's flat "DENY → 403" text does not draw the boundary that §4.6 draws for the connect
phase; the split must be carried into request-time verification too. **This corroborates
arch finding F20 from a third, spec-first peer** — the §5.2 text is the stale surface;
the oracle (and §4.6's boundary) is ground truth. Resolved by a 3-way verdict
(`Req_authn_fail` → 401, `Req_authz_deny` → 403, `Req_allow`). **Escalation:** arch —
tighten §5.2 to state the authn(401)/authz(403) split explicitly (or cross-reference §4.6),
so the §5.2 pseudocode stops reading as "403 for everything".

---

## A-OC-009: unregister type-teardown + system-path registration guard (Phase B / F1) · informational

**V7 section:** §6.2 ("`unregister` reverses all five steps"); §6.2 (user handlers MUST NOT register at `system/*`)
**Cross-impl:** C# A-012, TS A-012.
**Decision (F1):** `unregister` removes the manifest, interface, grant, and grant-signature (writer/unregister symmetry — the half-removed grant/sig state is the §10.1 hazard the teardown coverage prevents). It does **not** remove installed `system/type/*` entities — types may be shared across handlers, so blind removal on unregister is unsafe with no spec-pinned ownership/refcount model; left in place. System-path registration is governed solely by the dispatch cap-check on `EXECUTE.resource` (`system/*` scope required), per §6.2's registration-cap examples — no separate user-vs-bootstrap guard, since every wire `register` is by definition non-bootstrap and the cap scope is the enforcement.
**Escalation:** operator/architecture — informational. A type-ownership/refcount model for unregister teardown would be a spec addition.

## A-OC-010: §10.1 register dispatch round-trip pulls compute/entity-native vocab into the core gate (Phase B / F1) · ESCALATE: arch

**V7 section:** §6.13(a), §6.2 (behavioral register); PROPOSAL-V7-V7.74 §10.1; §9.4 (body-binding mechanism impl-private)
**Cross-impl:** C# A-011, TS A-011.
**Finding:** the Go `core_register_gate.go` §10.1 round-trip hardcodes Go's *entity-native compute* as the body-binding seam — it puts a `compute/literal(42)` at `<pattern>/expr`, registers with `expression_path`, dispatches op `compute`, and asserts the response round-trips `42`. But `EvaluateExpression` is the **compute extension's** pluggable seam in Go (`core/protocol/dispatch.go`); a pure core peer has nothing wired, so the `--profile core` round-trip cannot pass without a core peer evaluating a `compute/literal` — extension vocab pulled into the core gate. Keystone (OCaml `Peer.entity_native_dispatch`) ships the minimal literal-only body-binding seam (reads `compute/literal`, emits `compute/result`; type labels only, NOT in the §9.5 floor) to keep the round-trip GREEN; richer bodies → 501. The five writes (gate steps 1–3, 5) are unambiguous core and fully covered; only step 4 (dispatch round-trip) carries the coupling. Options for arch/Go: (a) §10.1 SKIPs step 4 for non-compute peers; (b) a minimal `compute/literal` evaluator is declared part of the core body-binding floor (then it belongs in spec, not just the gate); (c) peer-declared body-binding-seam negotiation. Verified in-process by `test/selftest.ml`.

## A-OC-002 / A-OC-003-revised UPDATE: handler-initiated outbound is core floor (Phase B / F2) — misclassification corrected

**V7 section:** §6.13(b), §4.8, §6.11, §9.1 floor (v7.74 A2 erratum).
**Correction:** A-OC-003-revised (S3) and the prior `transport.ml` header read the validate-peer `origination`-category skip under `--profile core` as a *capability-scope ruling* — "no handler initiates outbound; origination is extension-only under §9.0," so one-thread-per-connection sufficed. **v7.74 A2 corrects this at the spec level**: §4.8 + §6.11 (the outbound-from-handlers seam) are part of the §9.1 floor under **both** profiles; the category-skip is a single-peer test-harness limit, NOT a capability-scope ruling. F2 builds the seam from zero (OCaml had no client transport / reentry at all): `transport.ml` now demuxes EXECUTE_RESPONSE → pending-correlation by `request_id`, dispatches inbound EXECUTE on its own thread (§4.8 so a handler awaiting outbound does not block the reader), serializes writes, and exposes the per-connection outbound primitive via `Peer.conn.outbound` + the `Peer.outbound_dispatch` handler-facing closure. Present even though no core handler originates (§6.13(b)). The stale §9.0 deferral header is swept. Verified by the socketpair reentry test in `test/selftest.ml`. (A-OC-002 Ed448 gap is unaffected — still informational.)

## A-OC-011: amendment DRAFT 2 (K-31-1) — two inputs its rulings left open · RULED by DRAFT 3, BUILT (K-32-1)

**Superseded in place (2026-10-18, K-32-1).** Both asks below, and the F128 note at the end,
are now ruled by `PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF`
**DRAFT 3** (entity-core-protocol `dev` @ `31ee818`, sha256 `a2c03690…`), Part D, and built
on this peer with one test group per ruling in `test/m1_amend3.ml`, each planted red:

| was | DRAFT 3 | built as |
|---|---|---|
| item 1 (D-4: one cause, two codes) | **D-12 (F154)**: malformed wins across all hashes, else unsupported | `Model.envelope_of_cbor` classifies every hash, then answers |
| item 2 (D-6: `audience` / `expires_at` alone) | **D-13 (F155 a)**: any of `author`, `capability`, `audience`, `expires_at` → 400 at §4.7 step 4; sender sends none | `Peer.connect_structure_refusal` (`authoring_members`); `Transport.check_outbound` |
| the F128 note (`exclude` not admitted) | **D-14 (F155 b)**: `exclude` admitted too → 400 `invalid_path` | `Peer.resource_inadmissible` |
| — (F151, measured by the oracle) | **D-10**: a core `get` with no `resource` is checked on its prefix → 403 | `Peer.tree_handler`'s absent arm |
| — (F152, measured by the oracle) | **D-11**: `targets: []` and `request_id: ""` → 400 at member types | `Peer.execute_mistyped` |

What this peer writes as `request_id` on the `request_id: ""` refusal: `""` (the value
D-8 reserves; nothing else was read). ~~`a//b` in `exclude` is NOT refused at admission~~
— **superseded 2026-10-20 (K-33-1, A-OC-012):** 0.8.3.29 F157 refuses an empty segment in
`targets` and `exclude` at admission (`400 invalid_path`). Until then: §5.4's `canonicalize`
yielded `NEVER_MATCH` only for `./`, `../` and `*/` leading paths, D-14 refused only what
yields `NEVER_MATCH`, and an interior empty segment in a `get` *target* was the tree
handler's `400 invalid_path` (`path_flex_ok`).

What it used to say (DRAFT 2 era):


**Text:** `PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF` DRAFT 2
(entity-core-protocol `dev` @ `2afb584`, sha256 `3d213525…`), over vendored `v0.8.3.28`.

1. **D-4, one cause with two codes.** *"hash format over every hash … the first failing
   cause's code is emitted."* Hash format is ONE cause that answers two codes (§1.2 /
   §6.3 `put` step 1: a malformed system/hash is `400 invalid_request`, a code the peer
   does not run is `400 unsupported_content_hash_format`). A frame carrying one of each,
   in two different entries, is answered by whichever hash is examined first, so the
   cause-major order does not by itself give one input one code. This peer examines the
   root's `content_hash`, then each `included` value's `content_hash`, then each key, in
   ECF key order. Ask: order the two codes within the cause (or state that either is
   conformant).
2. **D-6, a connect EXECUTE carrying `audience` or `expires_at` and no `author`.** The
   ruling names `author` and `capability` only (*"a connect EXECUTE carrying `author` or
   `capability` → 400 invalid_request"*; the sender rule is *"sent with no `author` and no
   `capability`"*). §3.2 makes `audience` *"required with author"* and §6.5's address gate,
   which judges `audience`, is not on the connect branch. This peer serves a connect
   EXECUTE with `audience` or `expires_at` alone, and sends none. Ask: confirm, or extend
   the refusal to every member §4.2a's partition gives only to authored requests.

Also decided here without a text to quote, and recorded so it is visible: D-2's
`core/entity` test for `params` requires a non-empty text `type`, `data`, and a
`content_hash` that is a well-formed 0x00 hash and binds; members beside the three are
not refused (open, §2.10). F128's admission tests `resource.targets` only, as §6.5's
diagram states (*"canonicalize each entry of execute.resource.targets"*); an `exclude`
entry yielding NEVER_MATCH is not refused at dispatch.

## A-OC-012: 0.8.3.29 and post-0.8.3.29 DRAFT 2 (K-33-1 / K-34 / K-35-1) · RULED, BUILT — three readings recorded

**Texts:** vendored `v0.8.3.29` (`ENTITY-CORE-PROTOCOL.md` sha256 `1804033a…`) and
`PROPOSAL-POST-0.8.3.29-A-SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-VERIFIES-AND-A-SCHEME-IS-NOT-A-SEGMENT`
**DRAFT 2** (entity-core-protocol `dev` @ `d21c900`). Built with one test group per ruling in
`test/m1_post29.ml`, each planted red (selftest floor 2117 → 2229).

| ruling | built as |
|---|---|
| F156 — an unmatchable caller exclude empties `effective_targets` | `Capability.effective_targets` (first arm) |
| F157 — admission tests `targets` AND `exclude` against §1.4's rules | `Peer.entry_inadmissible` / `resource_inadmissible` |
| F159 / F160 item 1 — every by-signer check is `signature_verifies` | `Capability.signature_verifies` / `verifying_signature`; `find_signatures_targeting` removed |
| F160 item 3 — §4.7: one `system/peer` candidate satisfies identity + key type + signature | `Peer.verify_first_frame` (two `system/peer` entities are not refused) |
| F160 item 4 — the response arm | `Peer.response_signed_by` |
| F160 item 6 — downstream readers take the satisfying candidate | `verify_first_frame` answers it; `authority_to_persist` persists `verifying_signature` |
| D-15 — `canonicalize` normalizes first; admission tests the normalized entry | `Capability.canonicalize`, `Peer.entry_inadmissible`, `Peer.path_flex_ok` |
| D-16 — `path_rules_hold` (C0, DEL, `//`) | `Capability.path_rules_hold`, called by `validate_absolute_path`, admission and `path_flex_ok` |
| F164 — admission does not test the first segment | `Peer.entry_inadmissible` (never calls `validate_absolute_path`) |
| D-17 — a put at a slot it cannot bind at → `400 signature_path_conflict` | `Peer.tree_handler` put (`Store.bind_checked`'s refusals) |

Readings this peer took where the text does not say, recorded so they are visible:

1. **F164 at the tree handler, not only at admission.** *"A concrete entry whose first
   segment is not a peer-id is admitted and is answered by scope."* The sentence sits in
   §6.5's admission step; this peer's tree handler ALSO tested the first segment
   (`path_flex_ok`, CORE-TREE-PATH-FLEX-1's *"reject leading slash in caller-supplied
   paths"*), so under a scope covering `/not-a-peer-id/x` a `get` answered `400
   invalid_path` — the candidate oracle (go `dc839a4`) failed that. Built: a `get` target's
   first segment is not tested (scope, then the store: `403` / `404`); a `put` keeps the
   whole test, reading D-16's *"`validate_absolute_path` (dispatch, storage, …)"* as
   covering a write. Ask: does the tree handler's own path validation test the first
   segment of a READ's target?
2. **Two satisfying `system/peer` candidates at §4.7 (keystone F170).** The text does not
   say which entity to keep. This peer keeps the first in `included` order; both derive
   the dialed `peer_id` and both signed the proof, so the recorded `peer_id` is the same
   either way.
3. **D-17's last sentence (keystone F167).** *"That is also the code for §6.5's ingestion of a
   carried signature whose slot holds a different one that verifies."* Not built:
   ingestion (`bind_carried_signatures`) still skips a carried signature that cannot bind
   and never refuses the operation (§3.5 *"never displaced"*), per the brief.

Also: D-16 names `validate_absolute_path`'s *"entity-data path fields"* caller; this peer has
no entity-data path-field validation site, so none was added there. §4.0 C-5 (a frame
spanning `DATA` bodies) already held (`Session.take` reassembles); `test/m1_post29.ml` C5
proves it. PD-2: this peer originates only over the session it is serving (the §6.11
reentry seam) and never dials, so there is no refuse-before-connect path to change.


## A-OC-013: core proposal C DRAFT 5 (post-0.8.3.30) — readings taken where the text is silent · BUILT, provisional

Built 2026-10-25 against `PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK`
(DRAFT 5, §2 and §6); `test/m1_c5.ml`.

| ruling | built as |
|---|---|
| item 2 — at a pointer no field is compared | `Capability.signature_found_at` = `Identity.verify_over ~target` on what the pointer holds |
| item 2 / 2a — in `included`, locate by `target`/`signer`, verify over the asked hash under the expected key | `Capability.verifying_signature` → `Identity.verify_over ~target` |
| item 3a — `unregister` removes none of the peer's own signatures | unchanged (`Peer.unregister` unbinds manifest, interface, grant only); C5-KEPT |
| item 7 — strict verification, the exact set | `Sign.verify`: S < L, canonical A and R, A and R not small-order (explicit), then mirage-crypto-ec's cofactorless equation |
| item 7a — `algorithm` removed | `Identity.sign_entity` emits none; `system/signature` type def drops it (pinned digest `7f2fdbed…`) |
| item 3c — `system/signature:keep` | `Peer.signature_keep`; bootstrap handler, no scope, no grant |

Readings this peer took where the text does not say:

1. **`keep`'s refusal order.** The text lists the refusals unordered. Built: shape (`400
   invalid_params`) → identity is the identity `signer` names → key_type verifiable → bytes
   verify (all `400 signature_unverified`) → held (`404 target_not_held`) — the request-only
   checks first, the state-reading check last. Keystone has asked arch to rule it.
2. **An unverifiable key_type at `keep`.** The text answers `400 signature_unverified`; §1.5
   would make it `400 unsupported_key_type`. Built to the text; keystone has filed the
   conflict.
3. **A `signature` member missing `signer`, `target` or `signature` bytes** is read as
   *"params not decodable as the keep-request shape"* → `400 invalid_params` (the text names
   only an absent `identity` there).
4. **`system/signature/keep-request` and `/keep-result` are NOT published as core types.**
   §2 item 3c defines them in §6.2 but amends neither §9.5's floor nor its count, and this
   peer publishes exactly the 54 (`test/m1_session.ml` S6). The handler's interface names
   them as its input/output types. Ask: do they join the §9.5 floor?
5. **The peer's own handlers keep tree get/put over `/*/system/signature/*`** in their
   internal grants (`system/capability`, `system/handler` — `authority_to_persist` writes a
   presented chain's link signatures at their signers' pointers when `register`/`configure`
   store authority). §2 item 3c: *"A peer SHOULD NOT grant tree write under any
   `system/signature/` path"*; item 3a: *"the holder of a capability keeps its links'
   signatures"*. These are the peer's own internal grants, not grants to a caller, and the
   SHOULD was not acted on. Ask: should a handler that stores authority for later keep link
   signatures through `keep` (or the peer's own write) instead of a path grant?
6. **At a pointer, is the entity's `type` a field?** Built: yes, and not compared —
   `Capability.signature_found_at` and keep's `bind_unless` test read only the `signature` bytes.

**M1 cohort agreement (2026-10-25).** The five M1 peers (go, haskell, ocaml, lean, swift) were built to DRAFT 5 independently and diverged on three readings the text does not settle explicitly; they now agree, each pinned by a unit test in every peer: **(D1)** at an invariant pointer the entity's `type` is a field and is not compared — an entity at `/{B}/system/signature/{hex(H)}` is B's signature over H iff its `signature` bytes verify over H under B's key, whatever its `type` (finding candidates in `included` still filters on type/target/signer); **(D2)** a keep whose `signature` member is not a map, or lacks any of `signer`, `target`, `signature` (bytes), is the input_type's shape failing → `400 invalid_params` (step a), never `signature_unverified`; **(D3)** `system/signature/keep-request` / `keep-result` are NOT published in the peer's type set — the §9.5 floor stays exactly 54 (the proposal does not amend §9.5). These are agreed readings, not text; a ruling from arch supersedes them. Here all three were already so in source (items 3, 4, 6); the pins are
`test/m1_c5.ml` C5-REPAIR's other-typed-entity rows (D1), C5-SHAPE's signature-lacking rows (D2),
C5-AUTH's not-published / exactly-54 rows (D3).

## C DRAFTs 6 and 7 (2026-10-26) — built; unit-measured, census pending

**Built to the ruled text** (core `PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK` DRAFT 7, item 3c and §6; companion `PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE` DRAFT 7 item 20), mirroring go★'s behaviour:

- **`keep`'s order is ruled (A-K40-2)** and is the order built at DRAFT 5 (item 1 above, now text). **An unverifiable `key_type` → `400 unsupported_key_type` (A-K40-3)**, not `signature_unverified` (item 2 above superseded). This peer advertises **`key_types: ["ed25519"]`** and verifies **Ed25519 only — it does NOT verify Ed448** (mirage-crypto-ec has none; A-OC-002); Ed448, ML-DSA-65, SLH-DSA and every unknown key_type answer `unsupported_key_type` (C5-SHAPE ed448, C6-KT ml-dsa-65 / slh-dsa-sha2-128s). *One tightening beside it:* step a now also requires `identity.public_key` to be bytes and `identity.key_type` to be text (a wrong CBOR kind is the input shape failing → `400 invalid_params`, as go★ reads it); before, a wrong-kind key_type fell through to step b/c.
- **Held is a binding or a declared retention (A-K40-1)** — `Store.held`: bound at any path, or `Store.retain`ed. The one declared retention here is the chain a built-in handler stores (`Peer.persist_authority`). Content-store presence is not held. *Retentions have no release; nothing here removes a stored chain.* Pinned by C6-HELD (bind, unbind, keep → 404 with T still in the content store; control: bound at a second path → 200).
- **Item 4 above is superseded by A-K40-8 (D3 reversed):** `keep-request` / `keep-result` ARE published beside the floor (`Type_defs.signature_handler_types`; 56 bound, `Type_defs.all` stays 54). C5-AUTH inverted in place.
- **Item 5 above is answered — the peer's own handlers keep through `keep` (DRAFT 7 item 3c):** `system/handler` and `system/capability` no longer hold `/*/system/signature/*`; `persist_authority` puts each link in the content store and retains it, then keeps each link's verifying signature through `Peer.keep_verified` (steps b–f) with its granter's identity; `register`'s own grant signature goes through `keep_verified` once the grant is bound. Only granter identities are stored (item 20); the leaf grantee's is not (m1_rev14 B5). **Residue:** `system/handler`'s own scope is `*` (local), which still covers `system/signature/…` in the local namespace; nothing writes there through it.
- **D1 and `identity` as carried (A-K40-6, A-K40-9)** were already built and are now the ruled text.

**A-K41-1 — `tree:put` with `entity` absent or null (§6.3), and what it answers. · RULED by core proposal D DRAFT 2 item 2 (post-0.8.3.30, entity-core-protocol @ 16cf700, not yet folded), 2026-11-01; built already, rows added (K-C-13).** *What this entry used to say:* §6.3 states neither the result of a removal nor the answer for an unbound path, so it was built to the reference's reading (`200 system/tree/put-result {removed: true}`, `404 not_found` unbound), pending a ruling. *The ruling:* for a write and a removal alike, after admission — path check (§5.4, `403`) → `expected_hash` precondition (§3.9, `409 hash_mismatch`) → for a removal the binding test: bound → removed, `200`; unbound → `404 not_found`, nothing changes. The zero hash never removes: bound → `409`, unbound → `404`. **This peer's tree `put` arm was already in that order** (`caller_path_allowed` → `cas_ok` → `current = None`), so no source changed. Before 2026-10-26 every removal was refused `400 unexpected_params`. Pinned by C6-REMOVE and `test/m1_k13.ml` PUT (on the wire) and PUT-H (the tree handler directly, with the narrow caller's capability as the verified caller capability). **PUT-H exists because the wire cannot see the order:** a caller who may not write P is refused at DISPATCH by `check_permission`'s resource dimension before the handler's path check runs, so the wire's zero-hash and guessed-hash rows answer `403` whatever the handler's order — plant P-K13-CAS left all of them green. The wire rows pin the observable answer; PUT-H carries the order. **The result of a removal is now ruled too: core 0.8.4.20 §6.3 *put's result* (`-M`) — `200` with a `system/hash` whose `data` is `ZERO_HASH`, built here 2026-12-22.** It used to be the reference's `system/tree/put-result {removed: true}`, which neither draft ruled.

**F195 — §5.2 `extract_peer` · BUILT to core proposal D DRAFT 2 item 1 (post-0.8.3.30, entity-core-protocol @ 16cf700, not yet folded), 2026-11-01 (K-C-13).** The ruled text replaces `extract_peer` with: `canonical = dispatch_path(uri, local_peer_id)`; an error is `NO_PEER`; otherwise the first segment of the canonical path. A peer-relative uri targets the local peer because canonicalization qualifies it; a uri `dispatch_path` refuses targets NO peer and is never read as local; `NO_PEER` is not a peer-id, so §3.6 rule 2 refuses it and `check_grant_covers` DENIES. *Before:* `Capability.extract_peer` took the first segment of the NORMALIZED uri when it was peer-id-shaped and answered LOCAL otherwise — so `entity://not-a-peer/system/tree` was the local peer, satisfied the absent-`peers` default `{include: [local]}`, and on `system/validate/dispatch-outbound` was then rewritten to the connection's remote (the caller) by the §6.11 fallback. *Built:* `Capability.dispatch_path` is now one function (normalize → canonicalize → `validate_absolute_path`, verdict consumed) called by the wire address gate in `Peer.dispatch`, by `extract_peer`, and through it by the dispatch-outbound target; `Capability.no_peer` is the empty string, which fails `is_peer_id` and `Peer_id.is_canonical`, and `peers_match` tests `is_canonical_peer_id target` before any pattern, so not even `peers: ["*"]` covers it. `dispatch-outbound` answers a `NO_PEER` target `400 invalid_path` before its PD-2 gate and dispatches nothing. `Capability.check_grant_covers` is new (§5.2 says SHOULD expose; this peer had none) and shares `grant_covers`, check_permission's per-grant loop. Call sites checked: `check_permission` (an inbound uri has passed the address gate, so unchanged there; an in-process uri that `dispatch_path` refuses now DENIES), `outbound_dispatch`'s audience (one caller, which gates first), the address gate's local-peer test (runs on a validated path). Pinned by `test/m1_k13.ml` EP.
*Two readings taken.* (1) The brief for this work called `/system/tree` "peer-relative"; §1.4 says a path with a leading `/` is NOT peer-relative, and under the ruled pseudocode `/system/tree` canonicalizes to itself and fails `validate_absolute_path`, so it is `NO_PEER` here (EP iv′); the peer-relative row is `system/tree`. (2) `check_grant_covers` matches its handler dimension on `handler_path` as given (the pseudocode's `handler_pattern = handler_path`), so a grant's bare `"*"` handler scope — which canonicalizes into the LOCAL namespace — never covers a foreign or refused uri; the EP (v) rows use `handlers: ["/*/*"]` so that the DENY they assert is the `peers` dimension's (measured: with `"*"` the "no peers scope → DENY" row stayed green under plant P-K13-EP).

**Plants (2026-11-01, K-C-13), each in place then restored; nothing outside `m1_k13` reddened except where named:** P-K13-EP (the old local fallback in `extract_peer`) → 7 EP rows red; P-K13-DO (drop dispatch-outbound's `NO_PEER` arm) → EP-DO (a) red (`403 capability_denied` instead of `400 invalid_path`); P-K13-CAS (CAS above the path check) → 4 PUT-H rows red (zero-hash bound ×2, different-hash ×2: `409` for `403`); P-K13-BIND (binding test above CAS) → the PUT and PUT-H precondition-first rows red (`404` for `409`); P-K13-PATH (binding test above the path check) → 4 rows red; P-K13-NOOP (unbound removal answers `200`) → 2 PUT rows and 2 C6-REMOVE rows red; P-K13-HASHAUTH (a matching `expected_hash` skips the path check) → 4 PUT-H guessed-hash (bound entity's hash) rows red. Suite 2408 → 2477.

**Plants (2026-10-26):** `Store.held` reading the content store → C6-HELD's two rows red; removal refused (`400 unexpected_params`) → 11 C6-REMOVE rows red; `unsupported_key_type` → `signature_unverified` → C5-SHAPE ed448 and both C6-KT rows red; keep types unpublished → 2 C5-AUTH rows red; links not retained → 4 B5 rows red (an unretained link is not held, so keep refuses its signature). Each restored; the suite green at 2408.

## A-OC-014: core -K DRAFT 2 (+ §11.1) and core -I DRAFT 1 (amended 2026-11-17), post-0.8.3.33 · BUILT (2026-11-19), provisional — four readings taken

Built from the draft texts, not from the oracle or another peer. Rows: `test/m1_k2.ml`
(83, real `Peer.dispatch`); plants and the oracle A/B are in that file's header.
EXTENSION-DURABILITY is retired in the same change (architecture, 2026-11-17): the two
execute types no longer declare `durability_request` / `durability`, and a received
`durability_request` is an unknown EXECUTE member, ignored. No handler ever read it here.

**What "can fail" means on this peer.** `Store` is one in-memory `Hashtbl` pair under one
mutex: no bind, unbind or read can report failure, and `Store.listing` builds its whole
answer inside one `with_lock` over one `Hashtbl.iter`, so it cannot fail partway (§11.1).
`Store.fault` is a TEST seam (`None` in every peer the host builds) raising
`Store.Storage_error` / `Store.Storage_full`, which `Peer.dispatch` answers `500
storage_error` / `507 storage_full`. K7's seam is `Store.register_{tree,content}_consumer`
(sync-inline, §6.13(c)); a consumer that raises is a halt recorded per thread
(`Store.take_halts`). No consumer is registered in the core peer, so K7 is in-process only.

1. **Which handler grants are recorded (K3).** Proposed §5.1: *"Every root whose granter is
   the local peer … and which the peer would honor if presented to it, is recorded"*, and
   in the same paragraph: *"The handler grants the peer mints for itself (§6.8) are roots of
   this kind."* A handler grant `register` mints at a CALLER's request carries
   `minted_under` (§6.2 rule 3), and §5.2 step 3 refuses a presented chain with
   `minted_under` on any link, so the peer would NOT honour it if presented. Under the
   first sentence it is not recorded; under the second it is. **Built:** not recorded
   (`Peer.mint_token` records only roots with no `parent` and no `minted_under`); the
   bootstrap handler grants and a `register` with no caller ARE recorded. §3.2 also says a
   stored `minted_under` entry *"does not read its root's record"*, which fits. **Ask:**
   say which, in §5.1's text.
2. **What 207 carries, and where it applies (K7).** Proposed §6.10: *"The write then
   answers `207` (§3.3), naming the consumer that halted."* §3.3's 207 row points at
   SYSTEM-COMPOSITION §2.7A's `system/tree/partial-result`, which is not in the core text
   this peer is built to. **Built:** 207 with the write's own result; the halted names are
   not on the wire. Every non-connect EXECUTE that would answer 200 answers 207 when one of
   its own writes halted a consumer, including `request` whose halted write was its
   issuance record. **The connect path keeps 200**: authenticate's only write is its
   token's record, and a 207 there reads to the initiator as a refused handshake while the
   responder has established the session. **Ask:** name the carrier in core, and say
   whether the handshake is in scope.
3. **K5 and equal bytes.** §3.4: *"A memory-only peer meets the second branch for free. It
   starts with no records and honors nothing it issued before the restart"*; §3.2: *"Two
   grants minted with the same fields are one token with one record."* A handshake token
   here is `{granter, grantee, grants, created_at}` with `created_at` in milliseconds, so a
   restarted peer that re-mints for the same identity in the SAME millisecond reproduces a
   pre-restart token's bytes and records it again, and that token, revoked before the
   restart or not, is live again. A real restart takes far longer than a millisecond, so
   this peer is not exposed in practice. The test row was, on timing alone: it went red
   under an unrelated plant until the re-handshake was taken a few ms later and the
   distinctness asserted. **Ask:** is the clock argument enough, or does K5's second branch
   need *"a root minted after the restart is never byte-equal to one minted before it"*
   (for example `created_at` strictly after the start)?
4. **-I: what "the chain verifies" keeps.** Proposed §1.4: *"The sender MUST NOT refuse a
   credential that passes them on its own `handlers`, `operations`, `peers` or `resources`,
   its expiry, or its revocation."* **Built:** `Capability.target_minted_presented` accepts
   `Chain_ok`, `Chain_expired` and `Chain_not_yet_valid`. A `not_before` in the future and a
   future-dated link are read as the same clock as expiry. Delegation caveats
   (`check_delegation_caveats`) stay part of the structural walk. The sender reads neither
   `is_revoked` nor the credential's grants, readability included (-I §6). Per -K §3.2 it
   reads no issuance record (`chain_verdict` skips the record when `root_peer` is not the
   local peer). **Ask:** confirm `not_before` is in "its expiry".

## 2026-11-27 — core 0.8.3.34–.39, ported from the go peer's two commits

Built against `spec-data/v0.8.3.38` and `v0.8.3.39`; measured by the unit suite only
(`run-s2.sh`, selftest 2728), not yet by a census. `spec_pin` is not moved here.

- **Item 3 above (K5 and equal bytes) — CLOSED by `.34`.** Every runtime mint now carries a
  16-byte `nonce` (§3.6, §5.1 *Across a restart*), so a re-mint in the same millisecond is a
  different root. Measured: with the nonce planted out, three -P rows go red because renew
  and the dialer's second mint re-mint the same bytes and there is no other token to revoke.
- **Item 4 above (-I: what "the chain verifies" keeps) — settled by `.39` (-37-A).** The sender
  keeps the byte-fixed checks and drops the clock's. Built: `check_delegation_caveats
  ~as_sender` measures `max_delegation_ttl` as the link's own `expires_at − created_at` when
  the root is foreign; expiry, `not_before` and a forward-dated `created_at` were already
  relaxed (`target_minted_presented` admits `Chain_expired` / `Chain_not_yet_valid`).
- **The record step (`.34` §5.2 step 4b)** moved out of `chain_verdict` (where -K DRAFT 2 put it,
  with a `Chain_revoked` arm) to `Capability.holds_root_record`, asked by the dispatcher after
  revocation. Built to §5.2's pseudocode.
- **§9.1's issuance-record row reads against §5.2.** The row says *"a root with a marker is
  refused `403 capability_revoked` … including when the request is also out of the root's
  scope (the two-condition row)"*; §5.2 step 4 says *"a request failing scope as well is 403
  capability_denied"*, and the same §9.1 row says *"a root out of scope is refused with scope's
  code, with its record held and with it dropped"*. **Built: §5.2** (the normative home; the row
  calls itself a restatement): out of scope and revoked is `capability_denied`.
- **-P's dialing end is unmeasured on the wire** (as on go). `mint_session_grant` is the one mint
  for authenticate, renew and the dialer's reciprocal grant; the dialer's call is driven
  in-process (`m1_fold39` "P replaced: the dialer's mint"), not over a dial.
- **-L (`.35`) changed no code here** — a source read, not a measurement. Note for review:
  `Capability.resolve` falls back to `Store.get_by_hash` (the content store) for chain links,
  granters and signatures, which §6.8's *"that the content store holds it admits it for no
  one"* may reach; not analysed in this port.

## 2026-12-02 — core `-42-A` DRAFT 3 P4 (not yet folded): (g) counts to the end of the first `authenticate`

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED` DRAFT 3
(protocol `dev` @ `de21f4c`), read against `0.8.4`. Measured first with `tools/a42-probe` at oracle `8f2aefec`: every
`-42-A` §4 row already held here **except P4-a and P4-b with the `authenticate` and the next frame in one transport
message**, where the session ended before the `authenticate` was answered (the same at all five M1 peers and at go's
reference). Cohort write-up: `protocol-generator/shared/lifecycle/SWEEP-RECIPE-0.8.4-to-proposal-post-42-A-draft3.md`.

- **Was:** `Session.recv_message` charged each transport message whole and refused one that would overshoot, and
  `tls_stubs.c` `count_cb` failed any socket read past the bound. **Now:** a message is refused only once the bound is
  used up (overshoot at most one message), tls13 reads records whole after the handshake (a `grace` window finishes a
  message the session began), and `Session.first_frame_within_bound` (checked in `transport.ml`) gives back what
  lies past the first frame's end.
- **Tests:** `test/m1_p4.ml` — P4-a, P4-b and the control P4-c ×ecs/tls13/plain at a 16 KiB bound, plus the probe's
  own shape at 64 KiB. Red before: 12 of 2827; plant (frame-end check always true) turns exactly the 6 P4-c rows red.
  `run-s2.sh` rc 0: ECF 71/71, selftest 2827/2827 (floor 2805 → 2827), type-registry 54/54, session_kat 56/56,
  crypto-agility 25/25.
- **Readings taken:** the carrying message's overhead counts whole; buffering is neither acting nor counting; the
  drain after a refusal stays bounded by (g).

## 2026-12-02 — core `-42-A` DRAFT 5 (not yet folded): what P4 counts, holds and drains (K-02b-2..4)

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED`
DRAFT 5, over the DRAFT 3 build above. Of the five obligations: K-02b-2 (count) held already; K-02b-3 (hold) built at
tls13; K-02b-4 (drain) built; no byte on any other pre-establishment exit and only-the-first-`authenticate` held already.

- **K-02b-2 held.** `Session.first_frame_within_bound`: the count runs through the end of the carrying message
  (ecs `len16 ‖ AEAD ‖ tag`, plain `len16 ‖ type ‖ body`, tls13 the record counted whole at the socket) less
  `pending` + `SSL_pending`, the plaintext behind the frame's last byte in it. P4-c passes at go's DRAFT 5 oracle.
- **K-02b-3 built (tls13).** §3's `len16 ‖ type ‖ body` was read whole, and a §3 message spans records, so the records
  after the one carrying the `authenticate`'s tail were read before it was decided (and counted with their record
  overhead). Now `Session.recv_by_record` hands a DATA body over a record at a time; `count_cb`'s `grace` is gone. ecs
  and plain held already (exact-size socket reads of one message). Test `m1_d5` H, exact unread byte counts.
- **K-02b-4 built.** The drain read frames under the (g) count and ended at it; and the (f) watchdog, started at
  accept, cut it at 10 s. Now `Session.drain` lifts the count and discards a message at a time, and the watchdog's
  deadline becomes `drain_seconds` (30 s, §4.0's declared drain deadline) from the refusal. Test `m1_d5` D, DD.
- **Reading taken (may go back):** "it ends at the initiator's CLOSE, at the transport's end, or at the drain
  deadline" read as excluding §4.10(f) once the `authenticate` is decided. The other reading keeps (f) running beside
  the drain deadline. §4.10(e)'s drop-the-oldest still applies to a draining session (it is not established).
- **Reading taken (small):** under tls13 the `len16 ‖ type` of a §3 message beginning in the record behind the frame's
  end is given back with the later frames' bytes.

## 2026-12-02 — core `-42-A` DRAFT 6 (not yet folded): the unit a binding reads whole, CLOSE-first, the drain's closed list, (f) at the decision, P7 (K-02c-1..6)

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED`
DRAFT 6, over the DRAFT 5 build above. Wire before the change, at go's DRAFT 6 oracle: ecs 92/92, tls13 89/89 (P4-a,
P4-b with the responder's CLOSE, P4-c, P7-a all PASS). One obligation built; the rest held and are now proved.

- **(f) met at the decision — built.** The (f) watchdog ran on until the refusal's drain began (or the acceptance was
  recorded), so an answer slow to be written after the decision was cut with no byte. Now `Transport.serve_connection`'s
  `decided` moves the watchdog's deadline at the decision, before the answer is written: none once accepted, the drain
  deadline (30 s) once refused. Test `m1_d6` F4, red ×6 before (plant P-D6F).
- **K-02c-1 count — held.** tls13 counts the record whole at the socket and gives back `SSL_pending` (a later message's
  `len16 ‖ type`, or a whole CLOSE, in the same record); ecs/plain count the message whole and give back `pending`.
  Test `m1_d6` G: a unit ending exactly at the bound once those bytes are given back is within, one byte more is not.
- **CLOSE-first, drain's ends (i)-(v), P7-a — held.** This peer already sent its CLOSE after every refusal (DRAFT 3
  onward), drained a transport message at a time assembling no frame, and stayed in (e)'s queue while draining.
  Tests `m1_d6` X, M, E, P7, R, each red under a named plant.
- **Reading taken (may go back):** *"at the drain deadline (§4.0)"* does not say when that deadline starts. Read as: a
  bound on the whole close, set at the decision (so it also bounds writing the refusal and the CLOSE) and restarted
  when the drain itself begins. The other reading starts it only at the drain, leaving the refusal's write bounded by
  nothing once (f) is met.
- **Observed, not a spec reading:** under ecs, an initiator built on the C-ABI cannot send an unknown type or a CLOSE
  with a body (`ec_session_seal` seals neither), so (iii) is driven there only by a message that fails its tag.

## 2026-12-10 — M1 re-pin 0.8.4.13 → 0.8.4.15: core `-L` (0.8.4.14), core `-O` (0.8.4.15), dispatch-outbound's third peer, K-09c-3

Read from `spec-data/v0.8.4.15/ENTITY-CORE-PROTOCOL.md` (`9f2e95fd…`). Rows: `test/m1_r15.ml`. `-O` removed `-I` whole
(the mark, its 503 code, dispatch-outbound's field); nothing of it needed a reading.

### A-OC-015: a `key_type` that is absent or not a string (`-L`) · BUILT, provisional

§1.5 *Where this binds* refuses "a `key_type` string whose code … is Reserved, or that the table does not list" with
`400 unsupported_key_type`. It does not say what an `author`'s or a single-sig `granter`'s `system/peer` with **no**
`key_type`, or a non-text one, is. **Reading taken:** a key type this peer does not verify (`Identity.verifies_key_type`
is `key_type = "ed25519"` and nothing else), so `400 unsupported_key_type` at the same step. The other readings are
`401` (no identity to verify against) or `400 invalid_request` (a malformed `system/peer`, but nothing types an
`included` value at member types). Rows: `L1 an author of key_type absent / an integer`.

### A-OC-016: a single-sig granter "in a chain" is reachable as `400` only at the LEAF, at this peer (`-L`) · BUILT, finding

§1.5 lists "a single-sig `granter` in a chain (§5.5)" and §5.5's walk refuses it "named, at that link". But the walk
runs per level from the leaf, and a link's delegation test (`is_attenuated(current, parent)`) reads the PARENT's frame,
`frame_of(parent)` → `peer_id_of(parent's granter)`. §7.4: "An implementation MUST derive with the same `key_type` table
it verifies signatures with", and this peer verifies Ed25519 only, so `peer_id_of` of an Ed448 / ML-DSA-65 / Reserved /
unlisted identity is null here and the CHILD's attenuation fails first: `403 capability_denied` at the child link. So
at this peer the named `400` is observable only for the leaf's granter; a middle granter of such a key answers `403`.
**Tension in the text:** §1.5 now glosses `key_type_code` as null for "Reserved, or that the table does not list" — the
§1.5 table, under which Ed448 (`0x02`) and ML-DSA-65 (`0x03`) DO derive a peer_id, and the middle link would reach its own
`400`. §7.4's MUST says the opposite for a peer that does not verify them. We kept §7.4 (no change to
`Identity.key_type_code`). Rows: `L2 the MIDDLE link's granter is unverifiable … 403` and `L2 ORDER … 400 (from the leaf)`.
Also noticed, not changed: in `Capability.chain_verdict`'s per-link walk a link whose signature fails still has its
grantee tested (a malformed one raises `401 unresolvable_grantee`), where "the first failing test decides" reads as
`403`. Only the new key-type arm short-circuits the rest of its link.

### A-OC-017: dispatch-outbound to a third peer — the profile read (keystone decision 2026-12-10) · BUILT, ours

The contract is the keystone's (GUIDE-CONFORMANCE §7a.1 sends back to the caller only). Readings taken where
EXTENSION-NETWORK §6.5.1 / §6.5.1a / §6.5.2a leave room:
- **Required fields**, fail closed: a profile missing `peer_id`, `transport_type`, `endpoint`, `supported_ops`,
  `freshness`, `nonce_required` or `cap_flow`, or holding one of another type (text; `supported_ops` an array of text;
  `nonce_required` a bool; `endpoint` `{url: "tcp://host:port"}`), is skipped. The enum VALUES of `freshness` and
  `cap_flow` are not checked. The inner `peer_id` is typed and never compared (§6.5.1a D7: not evidence; the dial names
  P and its session proof decides).
- **Only `system/peer/transport/tcp`** is dialed (the one family this peer has a dialer for); `transport_type` must equal
  the suffix (D5). `channel` absent = `ecs`; a `channel` this peer does not speak skips the profile (§6.5.1: never a
  fallback). `priority` unset = 100, `primary` unset = 0; a non-uint `priority` skips the profile.
- **`{h}`** is recovered from P's peer_id only for an identity-form Ed25519 id (the digest is the key, §1.5); any other
  form has no profile path here and answers as "no profile".
- **Codes:** no usable profile, and an establishment that fails for any reason, are `503 service_unavailable` (the
  text names none; the message says which). `deadline_ms` bounds the EXECUTE's answer, not the dial, which has its own
  §4.10(i) bound (10 s). The dialed session was first closed after the answer; **the lead reversed that (2026-12-10)**: it stays open, one held per named peer (a newer dial closes the older), because the oracle renews down it (RENEW-DIALER-1).

### A-OC-018: the value of `expires_at` on this peer's own unprotected request (K-09c-3, core §4.2a) · BUILT, ours

§4.2a obliges presence only. **Value taken:** now + 60 s (haskell's), or now + `deadline_ms` when that is longer, so a
deadline never outlives the request. Set wherever `Peer.outbound_dispatch` builds an authored EXECUTE on a session whose
binding is not secure (the reentry seam and the third-peer dial alike). Not set by `bin/host.ml`'s `-check` probe client,
which is not a peer path.

### A-OC-019: dispatch-outbound's sent EXECUTE named the gate's `resource` (found by the third-peer dial) · FIXED, ours

The scaffold builds `resource: {targets: ["system/handler/<target>"]}` as the input of §1.4's outbound gate (the
handler-pattern / resources dimensions, peer-relative). It ALSO put that value in the EXECUTE it sent, so the target
judged the request against `system/handler/<target>`, not against the echo's own path. Unseen while the only target was
the validator; the harness peer B of `origination.a_dial_that_names_a_peer_refuses_a_listener_answering_as_another`
presents a credential covering `/B/system/validate/echo` only and answered the control `403 capability_denied`
("insufficient capability for handler scope"). **Reading taken:** the gate's resource stays local; the EXECUTE names no
resource, so the target reads its effective targets from the `uri` (§5.2, §6.5 "a sub-dispatch that names NO resource
has NO resource"). Every reentry row still passes at `e76822a4` and `b65b3431`. **Cohort note:** haskell and go build the
same `resource` into their outbound EXECUTE (`Peer.hs` `dispatchOutbound`, go `peer.go` `outboundDispatch`'s caller).
