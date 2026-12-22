# entity-core-protocol-swift — Spec Ambiguity Log

Every guess / judgment call made while generating the Swift peer (peer #7). Format per
PROMPT-CONSTANTS.md S3. Items escalate to architecture as proposal candidates via
`research/stewardship/`. **No silent guesses.**

`A-SW-NNN` convention. Severity: a **blocking** item halts the dependent phase; the rest
are recorded decisions / escalations. No blocking items at S1 exit.

---

## S5 finalization — owner + escalation status

Every item tagged at phase exit; none block release. ⚑ = spec-text-tension corroboration routed
to architecture as a v7.75-candidate spec-refinement finding.

| Item | Owner | Status |
|---|---|---|
| **A-SW-001** Ed448 native gap | research — profile/agility | **deferred** (hybrid-FFI when agility in scope; does not touch the §9.1 floor) |
| **A-SW-002** Swift `String` → wire ops on UTF-8 bytes | operator — local | **resolved / informational** (codec discipline; spec unambiguous) |
| **A-SW-003** CryptoKit unavailable on Linux → swift-crypto | operator — local | resolved (platform fact, S1) |
| **A-SW-004** XCTest vs swift-testing | operator — local | resolved (XCTest; non-blocking) |
| **A-SW-005** swift-asn1 explicit older pin (S11) | operator — local | **resolved** (explicit `exact: "1.7.0"`) |
| **A-SW-006** §7a/§7b GUIDE-carried, not in spec-data | research — track arch open-item | resolved-in-peer |
| **A-SW-007** ⚑ §7.3 vs Appendix E signature preimage | **architecture** | escalated (corroboration; first to surface the §7.3-vs-Appendix-E text tension) |
| **A-SW-008** ⚑ §7.4 vs §1.5 peer-id derivation | **architecture** | escalated (high; 4th-peer corroboration of A-OC-007 / A-ZIG-001) |
| **A-SW-009** §9.5 53-type registry render | operator — local | **RESOLVED** at S4 (53/53 byte-identical) |
| **A-SW-010** ⚑ §4.2/§5.1 "403" vs §5.2a 401/403 | **architecture** | escalated (corroboration of F20 / A-OC-008) |
| **A-SW-011** amendment DRAFT 2 residuals | **architecture** | items 1–2 ruled by DRAFT 3 (D-12, D-14) and built; item 3 open |
| **A-SW-012** amendment DRAFT 3 build notes | **architecture** | open (item 1: the caller-exclude second layer) |
| §7b bounded-pool / blocking-syscall finding | operator — local | resolved-in-peer (PHASE-S4.md §8; dedicated OS thread for blocking I/O; reusable generator guidance) |

The §7b finding is recorded narratively in PHASE-S4.md §8 (not given its own A-SW number — it is
a Swift-runtime-mechanics defect, not a spec ambiguity). All other items have full entries below.

---

## A-SW-001: Ed448 (key_type 0x02) native gap — DEFERRED

**V7 section:** §1.5 key_type table (0x02 Ed448, canonical hash_type 0x01 SHA-256-form);
§7.3 (Ed448 validated v7.67); §8.1. Crypto-agility *higher bar*, NOT the §9.1 floor.
**Profile field:** `[codec].ed448_library = { name = "DEFERRED", version = "none" }`
**Your guess:** Defer Ed448 at the profile level. The Ed25519 (`key_type 0x01`) + SHA-256
(`content_hash_format 0x00`) §9.1 conformance floor is fully native via swift-crypto and
is unaffected. swift-crypto / BoringSSL does NOT expose Ed448 (BoringSSL omits it;
CryptoKit has no Ed448 surface), and there is no audited pure-Swift Ed448.
**Rationale:** Same gap OCaml hit (A-OC-002, resolved via hybrid FFI) and Zig deferred
(A-ZIG-002). When agility is in scope the likely shape is a **hybrid**: native Ed25519 +
FFI Ed448 consuming `libentitycore_codec` (C-ABI v1.1 `ec_ed448_*`) for the Ed448 family
only — Swift C interop (a C system-library target + module map over `entitycore_codec.h`)
makes this clean. Deferring with a documented escalation beats a silent gap or an
unaudited hand-roll. Does not block the floor.
**Escalation:** research — profile/agility (the OCaml hybrid-FFI pattern is the precedent;
this is the third peer to hit the same Ed448 native gap, reinforcing the cross-peer
finding that no surveyed native crypto stack covers Ed448).

---

## A-SW-002: Swift String is grapheme-counted + non-Int-indexable — wire ops MUST use UTF-8 bytes

**V7 section:** ENTITY-CBOR-ENCODING §2.1 (text string "Length in bytes (UTF-8)"),
§2.2 Rule 2 (map keys "sorted by encoded length, then lexicographically"), §7.4 (peer_id
base58 + lowercase-hex display).
**Profile field:** `[codec].cbor_library` note; `[idiom].utf8_byte_view_for_wire = true`;
`[memory].bytes_type`.
**Your guess:** The codec treats `String` strictly as a UTF-8 carrier. Text-string CBOR
length = `String.utf8.count` (UTF-8 byte count), **never** `String.count` (grapheme
clusters). Map-key lexicographic ordering runs over the **encoded UTF-8 key bytes**
(`[UInt8]` comparison), **never** Swift `String` comparison (Unicode-canonical /
locale-aware). All wire access is via `String.utf8` / `[UInt8]`; never `String`'s
Int-less indexing.
**Rationale:** Swift `String.count` is grapheme clusters and `String` is not random-access
by `Int` — the single defining Swift idiom trap and the reason peer #7 exists (the
unsaturated string/encoding axis; A-CL-009 proved it is live). The S1 spike showed
`"café".count == 4` vs `.utf8.count == 5`. Using `String.count` for a CBOR length or
`String` ordering for map keys would silently diverge from the wire for any non-ASCII
data. This is a generation-discipline guess (how to map the spec's byte-oriented rules
onto Swift's grapheme-oriented String), not a spec ambiguity — but it is the highest-risk
judgment call, so it is logged.
**Escalation:** operator — local decision (codec implementation discipline). NOT a spec
gap; the spec is unambiguous (bytes/UTF-8). Recorded as the headline Swift watch-item +
reusable generator guidance for any future grapheme-string language (Swift, and partially
Elixir's binaries — though Elixir binaries are already byte-oriented).

---

## A-SW-003: CryptoKit unavailable on Linux — swift-crypto is the correct source

**V7 section:** §7.3 (Ed25519 production signing); §1.5 (key_type 0x01); §8.1/§8.2.
**Profile field:** `[codec].ed25519_library`, `[codec].sha256_source`, `[deps].swift_crypto`.
**Your guess:** Use **swift-crypto** (github.com/apple/swift-crypto), NOT CryptoKit.
**Rationale:** The peer builds + runs on Linux (fedora:43 container). CryptoKit is an
Apple-platforms-only framework (Darwin); it does not exist on Linux. swift-crypto is
Apple's open-source, audited, BoringSSL-backed implementation of the *exact CryptoKit API*
supported on Linux — `Curve25519.Signing` (Ed25519, RFC-8032 deterministic),
`SHA256/384/512`. One audited SwiftPM dependency. **Build-proven at S1** (the spike ran
SHA-256/384 + Ed25519 sign/verify correctly in-container). Not really an ambiguity — a
platform fact — but recorded so a future operator does not "reach for CryptoKit."
**Escalation:** operator — local decision (settled at S1; no spec/profile gap).

---

## A-SW-004: XCTest vs swift-testing — chose XCTest

**V7 section:** absent (test-framework choice; conformance harness shape).
**Profile field:** `[testing].framework = "xctest"`.
**Your guess:** Use **XCTest** (toolchain-bundled, dependency-free) for the conformance
harness + behavioral tests, over the newer macro-based **swift-testing**.
**Rationale:** XCTest is the longest-settled, zero-extra-dependency default shipped with
the toolchain (run by `swift test`), keeping the supply-chain stance tight (no version to
age-check beyond the toolchain pin). swift-testing IS bundled with Swift 6.2's toolchain
and is increasingly idiomatic — it clears S11 via the toolchain pin — but XCTest is the
conservative default for a conformance-bearing harness. swift-testing's parameterized-test
ergonomics could win for the corpus-table tests; revisit at S2 if so.
**Escalation:** operator — local decision (revisitable at S2; non-blocking).

---

## A-SW-005: swift-asn1 transitive auto-resolve breaches the S11 30-day cool-down — explicit older pin

**V7 section:** absent (supply-chain / S11 standard).
**Profile field:** `[deps].swift_asn1 = "1.7.0"`; `[layout].resolved_file` (Package.resolved committed).
**Your guess:** Pin swift-asn1 **explicitly to 1.7.0** (~59 days old)
to OVERRIDE SwiftPM's auto-resolution to **1.7.1** (~6 days old), which
**violates the S11 ≥30-day cool-down**. swift-asn1 is a
transitive dependency of swift-crypto 3.14.0 via a version *range*.
**Rationale:** S11 mandates every dependency — transitive included — be pinned to a version
≥30 days old, and a range-resolved transitive dep is the easy place to breach it. Verified
at S1 that the explicit 1.7.0 pin satisfies swift-crypto 3.14.0 and resolves cleanly; the
committed `Package.resolved` then locks both swift-crypto and swift-asn1 by exact revision.
A future re-pin (e.g. when swift-asn1 1.7.1 ages past 30 days, or a CVE forces a newer one)
is deliberate + reviewed, re-applying the rule. This is the S11/keystone payoff in
miniature — a real cool-down breach caught + fixed at profile time.
**Escalation:** operator — local decision (S11 applied as written; logged as the reusable
SwiftPM generator pattern: always explicitly pin range-resolved transitive deps to clear
the cool-down). Worth a research note as cross-peer guidance for any future
range-resolving package manager (SwiftPM, Cargo with caret ranges, npm).

---

## A-SW-006: §7a/§7b conformance scaffolding is GUIDE-carried, not in v7.74 spec-data

**V7 section:** GUIDE-CONFORMANCE.md §7a (validate handlers) + §7b (concurrency gate) —
explicitly NOT in the three normative spec-data files (per the v7.74 MANIFEST note).
**Profile field:** `[spec].conformance_scaffolding = "guide-conformance-7a-7b"`.
**Your guess:** The Swift peer derives its **protocol surface** from spec-data/v7.74, but
picks up the **conformance scaffolding** (the two `system/validate/{echo,dispatch-outbound}`
handlers behind a `--validate`/builder opt-in, off by default; the §7b store
concurrency-safety gate) from `GUIDE-CONFORMANCE.md` + the keystone generator menu at S3/S4
— not from spec-data.
**Rationale:** The v7.74 MANIFEST explicitly flags this split (§7a/§7b live in the
non-normative guide, not the snapshot). A spec-first peer that reads only spec-data would
otherwise MISS the conformance handlers and fail S4. Recorded now so S3/S4 pulls them from
the right source. (Open arch item per the MANIFEST: whether to fold GUIDE-CONFORMANCE into
the spec-data snapshot set or keep it operator-carried — noted, not owned by Swift.)
**Escalation:** research — operator-carried convention; track the arch open-item on whether
GUIDE-CONFORMANCE joins the snapshot set.

---

## A-SW-007: signature corpus signs the ECF preimage, not the content_hash (§7.3 tension) — CORROBORATION

**V7 section:** §7.3 Signature Computation — NORMATIVE: `message = entity.content_hash`
(the full 33-byte hash bytes, format code + digest). ENTITY-CBOR-ENCODING Appendix E
`signature` category: "the 64-byte Ed25519 signature over the **canonical-ECF-encoded
entity**."
**Profile field:** `[codec].ed25519_library` (the signing surface).
**Your guess:** The `signature` conformance vectors (`signature.1/2/3`) sign over the **raw
ECF bytes of `{type, data}`** — the content_hash *preimage* — NOT over the 33-byte
content_hash. The Swift harness signs `ContentHash.ecfOfEntity(type:data:)` to match the
corpus (the conformance ground truth, S5). Signing over the content_hash instead produced
3/3 byte-MISMATCHES; signing over the ECF preimage produced 3/3 byte-IDENTITY.
**Rationale:** This is **not a fresh Swift discovery** — it is the cross-peer convention the
FFI rust/c impls + the Go/Rust/Py oracle cohort locked at corpus-v1
(the FFI-RUST first-pass session note #3 states verbatim:
"`signature` is Ed25519 over `ECF(entity)` — **not over the content_hash**"; the C-FIRST-PASS
note #3 and the SESSION-HANDOFF "6 codec-correctness facts" repeat it). Swift is the **7th
independent peer** to arrive at it and the first to surface the §7.3-vs-Appendix-E **textual
tension** explicitly in its own log: §7.3's pseudocode says `message = entity.content_hash`,
while the normative Appendix E corpus (which supersedes Appendix A as the conformance gate,
§E preamble) signs the ECF. These are not the same bytes. The two are reconcilable only if
"sign the entity" is read as "sign the entity's canonical encoding" and §7.3's
`entity.content_hash` is treated as illustrative shorthand, not literal. The corpus wins
(S5: oracle is ground truth); §7.3's prose is the loser and should be tightened.
**Escalation:** arch — spec needs clarification. §7.3 NORMATIVE pseudocode (`message =
entity.content_hash`) literally contradicts the normative Appendix E `signature` vectors
(`message = ECF({type,data})`). Recommend §7.3 be amended to state the signed message is the
ECF encoding of `{type, data}` (the content_hash *preimage*), or explicitly cross-reference
that the conformance corpus signs the preimage. Low-severity (every peer already builds to
the corpus, so no interop break) but it is a real normative-text contradiction the keystone
should surface — exactly the spec-quality-crawler payoff.

---

## A-SW-008: §7.4 NORMATIVE peer-id derivation contradicts §1.5 canonical-form table — CORROBORATION

**V7 section:** §7.4 (Peer ID Derivation — NORMATIVE), §1.5 (Identity canonical-form
table, v7.65), §9.1 floor bullet "Peer ID derivation (§7.4)".
**Profile field:** `[codec].ed25519_library`; `PeerID.fromEd25519` / `Identity`.
**Your guess:** Construct the Ed25519 peer_id per the **§1.5 canonical-form table**:
`Base58(varint(0x01) ‖ varint(0x00) ‖ public_key)` — `hash_type = 0x00`
identity-multihash, the digest **IS** the raw 32-byte public key (v7.64/v7.65). NOT
`SHA-256(public_key)`.
**Rationale:** §7.4's v7.74 text now opens "See §1.5 canonical-form per `key_type`
table — this algorithm defers to that table," and its pseudocode dispatches
`hash_type = canonical_hash_type(key_type)` → `0x00` for Ed25519, `digest =
public_key`. So the *current* §7.4 body is reconciled with §1.5. BUT: (a) the §9.1
MUST-implement floor still cites the bullet by the bare number "Peer ID derivation
(§7.4)", and (b) §7.4 retains a "NORMATIVE" stamp that historically (pre-v7.64) read
as the SHA-256-of-pubkey form, which is now only a decode-time wire-acceptance
carve-out (§1.5 Amendment 4/D), explicitly **NOT a valid construction form for
v7.65+**. A spec-first reader who lands on the §9.1 "§7.4" pointer first, or recalls
the pre-v7.64 §7.4 prose, can still construct the wrong (SHA-256) form. The canonical
construction lives in §1.5; §7.4 is derived. This is the **fourth peer** to surface
the §7.4-vs-§1.5 peer-id tension independently — OCaml **A-OC-007** (headline,
§7.4-vs-§1.5), Zig **A-ZIG-001**, and the C#/TS ports all arrived at identity-multihash;
Swift (spec-first on the v7.74 surface) corroborates. Strong convergence signal that
§7.4's NORMATIVE stamp + the §9.1 floor pointer should be re-pointed at §1.5 (make §1.5
the canonical home, §7.4 explicitly REFERENCE-deferring) so the construction form is
unambiguous from any entry point.
**Escalation:** arch — spec needs clarification. Recommend: (1) demote §7.4 from
NORMATIVE to REFERENCE (it already defers to §1.5), or annotate that the *construction*
contract is §1.5 and §7.4 is the illustrative wrapper; (2) re-point the §9.1 floor bullet
"Peer ID derivation" to **§1.5** (canonical) rather than §7.4. No behavioral change — the
cohort + all keystone peers already build to identity-multihash; this is a spec-text
discoverability fix. Mirrors A-OC-007.

---

## A-SW-009: full §9.5 53-type registry render DEFERRED to S4 — **RESOLVED (S4)**

**RESOLUTION:** The full 53-type render landed at S4 (`TypeRegistry.swift` — the FSpec/TypeDef
render-from-model builder, the cross-blessed C#/TS/OCaml/Zig design). Byte-diffs **53/53
byte-identical** to the Go reference vectors (`type-registry-vectors.cbor`) — verified offline by
`TypeRegistryTests` (`swift test`) AND live by the `type_system` conformance category (108/108 PASS).
First-run clean (the S2 byte-green codec meant the only risk was field-shape data, caught per-type by
the digest diff). Swift 6 strict concurrency required `FSpec`/`TypeDef`/`FSpecBox` to be `Sendable`
for the static `allTypes` table (`FSpecBox` = a `final class Sendable` with an immutable `let value`).
No spec ambiguity surfaced — a phase-scoping deferral, now closed. The original S3 deferral text:

---



**V7 section:** §9.5 Core Type Floor Manifest (53 types); §9.0 `type_system` category.
**Profile field:** absent (S3/S4 phase-scoping decision).
**Your guess:** S3 wires the **render-from-model seam** (`TypeRegistry.swift`: declare
→ render via the byte-green S2 codec → publish at `/{peer}/system/type/{name}`) and
seeds a **minimal representative subset** (~16 of the 53 — the types dispatch +
discovery-floor reads exercise). The full 53-type field-spec render + the byte-diff
against the Go reference type-registry vectors (the S8 drift target) is **deferred to S4**.
**Rationale:** The smoke + S3 exit need only that `system/type/*` reads resolve and the
publication path is live; the precise field-spec carriers (`array_of`/`map_of`/
`union_of`/`optional`/omit-empty) for byte-identity are the `type_system` conformance
concern, landed at S4 with the oracle byte-diff in hand. Deferring with the seam in
place (not a stub) matches **Zig A-ZIG-008** and OCaml's S4 type-land exactly — a phase
deferral, not a guess. The minimal seed publishes valid `system/type` entities; S4
swaps the subset for the full 53 + runs the diff.
**Escalation:** operator — local decision (phase scoping; S4 completes it). Tracked as
the top S4-entry precursor.

---

## A-SW-010: §4.2/§5.1 "missing auth fields → 403" vs §5.2a "Author absent → 401" — built to §5.2a

**V7 section:** §4.2 (Pre-Authorization Rules — "EXECUTE targeting any other path
without auth fields MUST be rejected (status 403)"), §5.1 ("Peers MUST reject requests
missing either [author/capability] with status 403"), §5.2a verdict-to-status table
("Request-time §5.2 step 2 — Author absent → **401** authentication_failed").
**Profile field:** absent.
**Your guess:** Build to **§5.2a** — a request-time EXECUTE on a non-connect path with
**author absent** → **401 authentication_failed** (auth-class), and **capability
absent** (author present + signed) → **403 capability_denied** (authz-class). The
§5.2a enumeration is the v7.73 load-bearing table that explicitly splits the auth(401)/
authz(403) boundary; it post-dates and refines §4.2/§5.1's flat "403".
**Rationale:** §5.2a is the normative enumeration that absorbed RULING-F14 (the
auth-vs-authz boundary three peers independently converged on); it is the single source
of truth for the (status, code) tuple per §5.2's own pointer. §4.2 and §5.1 predate it
and say a flat "403" for "missing auth fields", conflating the author-absent (can't
authenticate → 401) and capability-absent (authenticated but no authority → 403) cases
that §5.2a separates. A spec-first reader landing on §4.2/§5.1 first would build the
wrong status for author-absent. The cohort's `security`/`authz` categories assert the
§5.2a tuples, so §5.2a wins.
**Escalation:** arch — spec consistency. Recommend §4.2 and §5.1 cross-reference §5.2a
for the per-field status split (or soften their "403" to "per §5.2a") so the three
surfaces don't read as contradicting. Low interop risk (§5.2a is the gate), real
spec-text tension. Likely already latent in prior peers' logs under the F14/A-OC-008
auth/authz-boundary finding; Swift surfaces the §4.2/§5.1-vs-§5.2a *text* tension
specifically.

---

## A-SW-011: amendment DRAFT 2 (post-0.8.3.28) — three residual degrees of freedom met building it (K-31-1, 2026-10-18) — items 1 and 2 RULED by DRAFT 3 and BUILT (K-32-1)

**Text:** `PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF` DRAFT 2
(sha256 `3d213525…`), over the vendored `v0.8.3.28`. None blocked; each was built one way and
measured green on the candidate oracle's eleven `session_amend_*` rows, none of which probed it.
*Superseded in place by DRAFT 3 (sha256 `a2c03690…`, Part D's D-10–D-14), built K-32-1.*

1. **D-4, inside one cause — RULED: D-12 (F154), BUILT.** *Was:* one hash of each kind in one
   envelope answered by whichever was asked first (root `content_hash`, then each `included`
   entity's, then each key — a fixed positional order). *Now:* `Wire.hashFormCause` asks every
   hash and answers `400 invalid_request` if ANY is malformed, else
   `400 unsupported_content_hash_format` — order-independent
   (`AmendDraft3Tests.testD12MalformedBeforeUnsupportedOrderIndependent`; candidate row
   `session_amend_d12_malformed_hash_wins` PASS).
2. **F128, `exclude` — RULED: D-14 (F155 b), BUILT.** *Was:* `targets` only; a `../` caller
   exclude narrowed nothing and the request was served (`200`). *Now:* `Peer.resourceAdmissible`
   admits every entry of `targets` AND `exclude` by the same test → `400 invalid_path`, before
   `404`/`403` (`testD14ExcludeEntriesAreAdmitted`; `session_amend_d14_exclude_admitted` PASS).
   See A-SW-012 item 1 for the second layer.
3. **F128 vs the chain — OPEN, not ruled by DRAFT 3.** *"A `../` target is `400 invalid_path`
   whatever the caller holds"*, while the order puts resource admission AFTER the chain.
   **Built:** the order — a request whose chain fails is refused at the chain (401/403/400) before
   its target is admitted. If "whatever the caller holds" is meant to reach a failing chain,
   admission moves before the signature and the order line must say so.

Also recorded, *was:* the receiver refused only `author`/`capability` on a connect operation and
served a bare `audience`. **RULED: D-13 (F155 a), BUILT** — `author`, `capability`, `audience` or
`expires_at` on a connect EXECUTE is `400 invalid_request` at §4.7 step 4, after `501`/`409`
(`connectStructureRefusal`); the sender (`Wire.buildExecute`) now drops `expires_at` from a connect
EXECUTE too (`testD13ConnectExecuteCarriesNoAuthoringMember`, `testD13SenderSendsABareConnectExecute`).
Also built from DRAFT 3, with no prior entry here: D-10 (F151, the absent-`resource` `get` checked
on the root, `403`) and D-11 (F152, `targets: []` and `request_id: ""` at member types).
**Escalation:** arch, via the K-31 overseer's packet; items 1–2 closed by DRAFT 3; item 3 open.

## A-SW-012: amendment DRAFT 3 (post-0.8.3.28) — what building D-10–D-14 met (K-32-1, 2026-10-18) — items 1 and 2 RULED by 0.8.3.29 / post-0.8.3.29 DRAFT 2 and BUILT (K-33-1, K-34)

**Text:** the same proposal, DRAFT 3 (sha256 `a2c03690…`), over the vendored `v0.8.3.28`. None
blocks; all five `session_amend_d1{0..4}` rows PASS on the candidate (go `68cb9fa`).

1. **RULED: 0.8.3.29 F156, BUILT (K-33-1).** `effective_targets` now returns `[]` FIRST when any
   caller exclude canonicalizes to `NEVER_MATCH` (`Capability.effectiveTargets`;
   `ScopeAlgebraTests.testF156UnmatchableCallerExcludeCoversEveryTarget`, which supersedes
   `testUnmatchableCallerExcludeCarvesOutNothing`). *Was:* **D-14's "second layer" is not what `0.8.3.28` says for a CALLER exclude.** D-14: *"The other
   answer, an exclude that covers everything and empties the set, is fail-closed but tells the
   caller supply a resource (`path_required`)"* and *"The in-predicate rule stays as the second
   layer (\"`check_resource_scope` treat[s] an unmatchable `exclude` entry as covering
   everything\", §5.4)"*. In the vendored text that sentence sits under the capability-validity
   rule and the §5.4 consumer table rules only the GRANT exclude (*"An unmatchable grant exclude
   MUST deny"*); `effective_targets` (§5.2) decides a caller exclude with
   `is_covered_by(ct, caller_exclude, …)`, where `matches_pattern(_, NEVER_MATCH)` is false — the
   target SURVIVES. This peer follows the pseudocode, so before D-14 a `../x` caller exclude was
   served `200`, not `400 path_required` (measured: the pre-build candidate row reported
   *"exclude ../system/tree: answered 200"*). After D-14 the inbound path never reaches it; an
   in-process caller still gets the pseudocode's fail-open reading. **Built:** unchanged second
   layer. Recommend the fold state which reading the caller-exclude arm takes.
2. **RULED: 0.8.3.29 F157 + post-0.8.3.29 DRAFT 2 F164/D-15/D-16, BUILT (K-33-1, K-34).**
   Admission is now exactly three causes over each NORMALIZED entry of both lists — §1.4's path
   rules (`Capability.pathRulesHold`: a control character, `//`) or `NEVER_MATCH` — and does NOT
   run `validate_absolute_path` (`Peer.resourceAdmissible`); `a//b` in an exclude is `400
   invalid_path`, and a concrete entry whose first segment is not a peer-id is admitted and
   answered by scope (`Post29Draft2Tests.testF157AdmissionJudgesTargetsAndExcludeAndF164NotTheFirstSegment`).
   *Was:* **D-14's test is NEVER_MATCH; this peer applies the target test to `exclude`.** The ruling
   names *"one yielding `NEVER_MATCH`"*. `resourceAdmissible` runs the SAME admission over both
   lists — `NEVER_MATCH`, or a concrete path failing `validate_absolute_path` — so a concrete
   exclude whose first segment is not a peer_id is `400 invalid_path` too. Headline also says
   *"admits every path the caller writes in `resource`"*, which reads as the one test. Note that
   `a//b` is NOT `NEVER_MATCH` by §5.4's `canonicalize` (it is `/{peer}/a//b`), and an interior
   empty segment in an exclude is not refused at admission here (`validate_absolute_path` checks
   the first segment); as a TARGET it is refused by the tree handler's `pathFlexOK`.
3. **D-11 / D-8: the refusal of `request_id: ""` carries `request_id: ""`.** The request's own
   value is `""`, and `""` is also D-8's value for a refusal that read none, so the two readings
   coincide. Measured at dispatch and on the wire (`testD11EmptyRequestIDOnTheWire`).
4. **D-10's subject is checked with `check_caller_path`** (the caller's capability AND the serve
   bound, `pathPermitted`), the same function the listing filter and every handler path check use;
   the root is `/{local}/`. Under a catch-all grant the absent case and `targets: [""]` give the
   same `200` and count (`testD10GetWithNoResourceIsCheckedOnItsPrefix`).
**Escalation:** item 1 (and 2's `a//b` note) to arch via the K-32 overseer.

## A-SW-013: 0.8.3.29 + post-0.8.3.29 DRAFT 2 — what building F156/F157/F159, F160, D-15–D-17 and F164 met (K-33-1, K-34, K-35-1, 2026-10-20)

**Text:** vendored `v0.8.3.29` (`ENTITY-CORE-PROTOCOL.md` sha256 `1804033a…`) and
`PROPOSAL-POST-0.8.3.29-A-SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-VERIFIES-AND-A-SCHEME-IS-NOT-A-SEGMENT`
DRAFT 2 (2026-10-19, entity-core-protocol `dev` @ `d21c900`), built ahead of its fold. Tests:
`Post29Draft2Tests` (12), `SignatureSlotTests` (D-17, +2, six rows re-coded), `ScopeAlgebraTests` (F156).

1. **F160 item 6 / keystone F170 — two candidates that both satisfy §4.7.** *"if you must keep an
   entity, keep the one the proof's signature names"* does not decide the case where the frame
   carries two same-key `system/peer` entities AND a verifying signature naming each. **Built:**
   the satisfying candidate with the lowest content hash (`PeerClient.authenticateFirstFrame`);
   both derive the one `peer_id`, which is what the session records as its peer. The identity
   hash recorded (`remoteIdentityHash`, against which every later response signature is verified)
   is that candidate's recomputed hash — never a second selection from `included`.
2. **F164's "answered by scope" for `/not-a-peer-id/x` is always `403` here.** Admission passes
   it; `check_resource_scope` (§5.2) then calls `validate_absolute_path` on every concrete target
   and consumes the verdict, so even a catch-all grant refuses it `403 capability_denied`. That is
   the pseudocode as written; if "answered by scope" was meant to allow `200` under a grant that
   covers it, `check_resource_scope`'s call needs to say so. Same for `entity://` alone (→ `/`).
3. **`check_resource_scope` here does not iterate `effective_targets`.** It skips caller-excluded
   targets with its own `isCoveredBy` (the result the §5.2 pseudocode reaches), so F156's
   unmatchable-caller-exclude arm makes the HANDLER's set empty while the AUTHORIZER still judges
   every target against the grant — stricter in-process, unreachable inbound (admission refuses
   such an exclude). Left as built; noted because §5.2 says both MUST derive from the one function.
4. **PD-2 (DRAFT 2 §5).** This peer has no handler that dials a remote peer: `dispatch-outbound`
   reenters over the inbound session, already connected, so "connect first" holds trivially. The
   `authenticate.grant` an initiator offers is recorded (`Session.remoteGrantToken`) and read by
   nothing — no acceptance check exists to be select-then-judge, and the ambient arm does not
   present it.
5. **D-17's ingestion sentence (keystone F167, under query).** Built the skip: a carried signature
   whose slot holds a different verifying one is not bound and refuses nothing
   (`testD17IngestionSkipsAConflictingCarriedSignature`).
**Escalation:** items 1–3 to arch via the K-33 overseer.

## post-0.8.3.30 C DRAFT 5 (2026-10-25)

`PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK`
DRAFT 5, built ahead of its fold. Tests: `SignatureKeepTests` (11), PT RR3 (inverted), RR8, RR9;
`SignatureMathTests`, `GrantDispatchTests` 6f and B-2 rewritten for item 2 and item 3a.

1. **`keep`'s refusals are unordered in the text.** Built request-only checks first: shape
   (`400 invalid_params`) → identity exactness and hash (`400 signature_unverified`) → key_type →
   the math → held (`404 target_not_held`). PROVISIONAL, pending arch's ruling (keystone asked).
   Observable: a request failing both the math and *held* answers `400` here.
2. **A key_type the peer cannot verify at `keep`.** The text says `400 signature_unverified`; §1.5
   reads as requiring `unsupported_key_type`. Built the text's code, marked provisional in source.
3. **"At a pointer no field of the entity is compared" — is the entity's TYPE a field?** Built:
   no — `Store.signatureFoundAtPointer` verifies the `signature` member's bytes over H under B's
   key and tests nothing else, so a non-`system/signature` entity carrying B's bytes over H in a
   `signature` member is found (only B's key makes those bytes). `included` still LOCATES by
   `type == system/signature` plus `target` and `signer` (item 2's "finds candidates").
4. **Item 3a vs a stale grant at boot.** "`unregister` removes none" of the peer's own grant
   signatures; this peer also unbound a pre-B-2 stale grant's signature at boot. Built item 3a's
   reading for that path too: the grant goes, its signature stays.
5. **The `keep` operation spec in the interface entity.** The text gives `input_type` /
   `output_type`; this peer's interfaces carry an empty operation-spec map for every built-in, and
   `keep` matches them. The two keep types are not published under `system/type/` (the §9.5 floor
   is exactly 54); the handler decodes the raw params map.
6. **A `signature` member that is not a map or lacks `signer` / `target` / `signature`.** Built:
   step a's shape guard → `400 invalid_params`.

**M1 cohort agreement (2026-10-25).** The five M1 peers (go, haskell, ocaml, lean, swift) were built to DRAFT 5 independently and diverged on three readings the text does not settle explicitly; they now agree, each pinned by a unit test in every peer: **(D1)** at an invariant pointer the entity's `type` is a field and is not compared — an entity at `/{B}/system/signature/{hex(H)}` is B's signature over H iff its `signature` bytes verify over H under B's key, whatever its `type` (finding candidates in `included` still filters on type/target/signer); **(D2)** a keep whose `signature` member is not a map, or lacks any of `signer`, `target`, `signature` (bytes), is the input_type's shape failing → `400 invalid_params` (step a), never `signature_unverified`; **(D3)** `system/signature/keep-request` / `keep-result` are NOT published in the peer's type set — the §9.5 floor stays exactly 54 (the proposal does not amend §9.5). These are agreed readings, not text; a ruling from arch supersedes them. Here all three were already so in source (items 3, 5, 6); the pins are
`testPointerComparesNoTypeField` (D1), `testKeepShapelessSignatureIsInvalidParams` (D2),
`testKeepTypesAreNotPublishedAndTheFloorStays54` (D3).

## C DRAFTs 6 and 7 (2026-10-26) — built; unit-measured (run-s2 564 · 0 failures), census pending

**Built to the ruled text** (core `PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK` DRAFT 7; companion `PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE` DRAFT 7), mirroring go★'s behaviour:

- **`keep`'s order is ruled (A-K40-2)** and is the order built at DRAFT 5 (item 1 above is closed). **An unverifiable `key_type` → `400 unsupported_key_type` (A-K40-3)**, not `signature_unverified` (item 2 above is closed). This peer **advertises `key_types: ["ed25519"]` and verifies Ed25519 only — Ed448 is NOT verified**; ML-DSA-65, SLH-DSA-* and every unknown code are not verifiable here either. Pinned by `testKeepUnverifiableKeyTypeIsUnsupportedKeyType` (ml-dsa-65, slh-dsa-sha2-128s, ed448, an unknown string; step b still precedes it).
- **Held is a binding or a declared retention (A-K40-1)** — `Store.held`: bound at any path, or `Store.retain`ed. The one declared retention here is the chain a built-in handler stores (`persistAuthority`). Content-store presence is not held. *A retention ends when its owner is no longer bound (C DRAFT 10 item 3c, K-C-15, below).* (It used to read: *"Retentions have no release; nothing here removes a stored chain"* — true of the code until 2026-11-03, and the defect F199 names.) Pinned by `testKeepHeldIsVisibleRetention`; every keep test fixture now binds its target at a test path (`hold`) instead of `putEntity`.
- **D3 is superseded by A-K40-8:** `keep-request` / `keep-result` ARE published beside the floor (`TypeRegistry.signatureHandlerTypes`; 56 bound, the floor stays 54). Item 5 above and D3 record the DRAFT 5 reading; the pin is inverted in place as `testKeepTypesArePublishedBesideTheFloorOf54`.
- **The peer's own handlers keep through `keep` (DRAFT 7 item 3c):** `system/handler`'s declared scope no longer names `system/signature/*` (and `registrationPaths` no longer carries the grant-signature pointer); `system/capability` never named it here. `persistAuthority` stores and RETAINS each link, then keeps each expected signer's signature through `keepVerified` (steps b–f) with that signer's `system/peer`; `registerHandler` keeps its grant's signature the same way, after the grant is bound. Only granter identities are stored (item 20); the leaf grantee's is not. Unlike go★, `system/handler`'s local `*` here excludes `system/*`, so no own grant of any built-in covers a `system/signature/` path. The peer's BOOTSTRAP writes (self-grants at install, seed-policy signatures) still bind their signatures directly — they are the peer's own act, not a handler's.
- **D1 and `identity` as carried (A-K40-6, A-K40-9)** were already built and are now the ruled text.

**A-K41-1 — `tree:put` with `entity` absent or null (§6.3), and what it answers — RULED by post-0.8.3.30 D DRAFT 2 item 2 (core @ 16cf700, not yet folded); was open.** §6.3: *"When `entity` is absent or null: removes the binding at the path. The entity remains in the content store."* This peer refused it — an absent `entity` with `400 bad_request`, a null one through `admitPut` — from v0.8.0 until 2026-10-26. When this entry was written the text stated neither the result of a removal nor the answer for an unbound path, and it was built to the reference's reading (`200 system/tree/put-result {removed: true}`; `404 not_found` when nothing is bound). **D DRAFT 2 now states the order, for a write and a removal alike:** after admission, the path check (§5.4, `403`) → the `expected_hash` precondition (§3.9, `409 hash_mismatch`) → for a removal, the binding test (bound → removed, `200`; unbound → `404 not_found`, nothing changes). The zero hash never removes (bound → `409`, unbound → `404`). **Nothing in the source moved** — `case "put"` in `PeerHandlers.swift` was already path → CAS → binding test; K-C-13 (2026-11-01) added the rows that pin it: `DDraft2Tests` P1–P6 (removal of nothing; unwritable removal bound and unbound; the zero-hash and guessed-hash rows ×4 each; precondition before the binding test; the zero hash never removes), each run through dispatch AND on `treeHandler` directly — because dispatch's `check_permission` covers the same single target, the handler's own order is observable only on the handler arm. `testTreePutWithoutEntityRemovesTheBinding` stays. **Ruled since by D DRAFT 3 item 2 (K-C-15, below):** this peer runs `admitPut` (400) after the path check and BEFORE the CAS, which is the ruled order. (It used to read: *"Not changed and not ruled … no row depends on that order (it is being routed upstream)"*.) `Store.unbind` fires the tree `deleted` event. **The result of a removal is now ruled too: core 0.8.4.20 §6.3 *put's result* (`-M`) — `200` with a `system/hash` whose `data` is `ZERO_HASH`, built here 2026-12-22.** It used to be the reference's `system/tree/put-result {removed: true}`, which neither draft ruled.

**Plants (2026-10-26):** `Store.held` reading the content store, the removal refused (`400 bad_request`), and step c answering `signature_unverified` — applied together, they reddened exactly the three new tests (564 executed, 24 assertion failures, all in `testKeepHeldIsVisibleRetention`, `testTreePutWithoutEntityRemovesTheBinding`, `testKeepUnverifiableKeyTypeIsUnsupportedKeyType`) and nothing else; restored green.

## post-0.8.3.30 D DRAFT 2 (core @ 16cf700, not yet folded) — built (K-C-13, 2026-11-01); unit-measured (run-s2 571 · 0 failures), census not run

**F195 — §5.2 `extract_peer` — RULED by D DRAFT 2 item 1 and BUILT.** Landed `extract_peer` took the raw uri, and `first_segment` was not defined for `entity://X/…`; when `X` is not a peer id, §1.4's `dispatch_path` refuses `400 invalid_path` while `extract_peer` answered the LOCAL peer. **This peer had a second defect on top:** `Capability.extractPeer` split the RAW uri without normalizing, so for `entity://P/…` its first segment was `entity:` and a valid named `P` was ignored — the target read as local, and on `system/validate/dispatch-outbound` the §6.11 fallback then replaced it with the CALLER. D DRAFT 2 replaces it: `canonical = dispatch_path(uri, local)`; error → `NO_PEER`; else the first segment of `canonical`. Built as:
- `Capability.dispatchPath(_:localPeerID:)` — normalize + canonicalize + CONSUME `validateAbsolutePath`; `nil` is the `400 invalid_path` arm. The wire address gate (`Peer.dispatch`) now calls it (same answers as before: an invalid path was already `400 invalid_path` ahead of the foreign-namespace `400 invalid_request`).
- `Capability.noPeer` (`"/no-peer"`) — not a peer-id by construction (it carries `/`), never equal to `localPeerID`; `peersMatch` (§3.6 rule 2) refuses it in every grant and every relaxation.
- `Capability.extractPeer` — the pseudocode, through `dispatchPath`.
- `Capability.checkGrantCovers` — §5.2's `check_grant_covers` did not exist on this peer; added as the seam row (b) is asked of (`checkPermission` with `target_peer = extract_peer(handler_path)`; an absent or non-capability capability is DENY).
- `dispatch-outbound` — a `target` that `dispatchPath` refuses is `400 invalid_path` and nothing is dispatched; it is never read as local, so never rewritten to the caller. The peer-relative / local → caller fallback for the §6.11 reentry seam is UNCHANGED.

**Every call site re-read:** `Peer.dispatch` (wire gate, canonical input — unchanged answers), `authorizeOutboundSubDispatch` (raw `target` — now parses the scheme; refused targets never reach it), and the new `checkGrantCovers`. `checkOutboundSubDispatch` takes its target from the caller and is unchanged.

**A degree of freedom met, recorded rather than decided:** the brief listed *"peer-relative `/system/tree` → local"*. By §1.4 a peer-relative path has NO leading `/`; `/system/tree` is absolute with first segment `system`, which `dispatch_path` refuses (the wire answers it `400 invalid_path`). Built to the text: `system/tree` → local, `/system/tree` → `NO_PEER`.

**Rows (`DDraft2Tests`, 7 cases, 564 → 571):** E1–E4 `extractPeer` (local schemed/absolute; peer-relative; another peer schemed and absolute; five refused forms → `NO_PEER`, never local, not a peer-id); E5 `checkGrantCovers` on a refused uri under `/*/system/tree` with no `peers` → DENY (control: the local uri → ALLOW; absent capability → DENY); E6 dispatch-outbound with a refused target → `400 invalid_path`, the seam never called (control: `entity://{local}/system/validate/echo` → 200, called once); P1–P6 as in A-K41-1.

**Plants (2026-11-01), each a full `run-s2` (571 executed), restored and byte-compared after:**
- A — the old `extractPeer` (raw split, local fallback): `testExtractPeerRunsDispatchPath` + `testCheckGrantCoversDeniesNoPeer` red (17 assertions), nothing else.
- B — drop dispatch-outbound's `dispatchPath` guard: `testDispatchOutboundRefusesATargetDispatchPathRefuses` red (403 `capability_denied`, not 400), nothing else. A + B together (the pre-K-C-13 code, filtered run): the same 403 — at this in-process seam the old code refused the refused target on the handler grant rather than sending it, so the wire-visible change for it is `403 → 400 invalid_path`.
- C — `case "put"`'s path check moved after the CAS: `testUnwritableCallerIs403WhateverTheHash` red on its HANDLER arm only (4 × 409 for 403 — zero-hash bound write/removal, other-hash write/removal); the wire arm stays green because dispatch refuses first. **No pre-existing test caught this plant.**
- E — the removal's binding test moved before the CAS: `testPreconditionBeforeTheBindingTest` (404 for 409) + `testZeroHashNeverRemoves` (bound zero-hash removal 200, P removed) red, nothing else.
- F — the unbound-removal `404` dropped (unbind and answer 200): `testRemovalOfNothingIs404` + `testZeroHashNeverRemoves` (unbound) + the existing `testTreePutWithoutEntityRemovesTheBinding` red, nothing else.

## post-0.8.3.30 C DRAFT 10 item 3c + D DRAFT 3 item 2 (core @ eed0a1d, not yet folded) — built (K-C-15, 2026-11-03); unit-measured (run-s2 576 · 0 failures), census not run

**C DRAFT 10 item 3c (F199) — a core retention ends when the authority it serves is no longer bound — BUILT.** `Store.retained` was a flat set with no release, so every re-registration grew what the peer held and what `keep` accepted over it. Now `Store.retain(_:owner:)` records each link against its OWNER — the handler grant `register` binds at `system/capability/grants/{pattern}`, or the policy entry `configure` binds — and `Store.held(h)` is true iff `h` is bound at some path, or some owner of `h` is. Unbound owners are pruned on `retain`, never the owner being recorded (it is bound only after retain). Nothing hooks `unregister`, a removal or a replacement: `held` reads the tree, so the release follows the write that unbinds the owner. Per target: a replacement whose chain holds the same link retains it again under the new owner.
- **Where this peer's structure differed from go★:** go split `chainPlan.apply` into `retain` → (caller binds) → `keepSigs`. Here `persistAuthority` walked the chain and called `keep` in the same pass, BEFORE the caller built and bound its grant or entry; and `registerHandler` ran it ahead of even the manifest write. It now takes the owner and its path and does the three steps itself — retain every link → bind the owner → keep each link's signature — so the order cannot be got wrong at a call site. `registerHandler` builds the grant first and calls it where the grant used to be bound; `capabilityConfigure` builds the entry first. The rows that drove `persistAuthority` directly (PA1–PA3, `PeerIDOfTests`, `StoreHeldCapabilityTests`) go through a test seam, `persistAuthorityOwned`, that binds a stand-in owner at a test path.

**D DRAFT 3 item 2 (F200) — `put`: path check, admission (writes), precondition, binding test (removals) — ALREADY THE ORDER HERE; pinned.** Architecture's suspicion that this peer ran admission AHEAD of the path check does not hold for the source: `case "put"` in `PeerHandlers.swift` ran the effective-target ladder (400 `path_required` / `ambiguous_resource` / `invalid_path` / `malformed_resource`, all about the target, none reading `entity`), then `pathPermitted` (403), then `admitPut` (400), then the CAS (409), then the binding test (404). Only the comment was wrong (*"admitted after CAS (below)"*), and it is corrected. `KC15Tests.testPutAdmissionBeforePrecondition` (wire and handler arms) and `testPutPathBeforeAdmission` (handler seam) pin it.

**§6.2 — register/unregister read the pattern from `effective_targets(EXECUTE.resource, local_peer_id)[0]`, canonicalized — BUILT; this peer's defect had a different shape from go★'s.** go★ did a raw `system/handler/` prefix test and refused the absolute and `entity://` spellings `400 invalid_resource`. Here `patternFromHandlerResource` took `resource.targets[0]` as sent (never the effective list) and cut it after the first `system/handler/` found ANYWHERE, so the local absolute and URI spellings already worked — but `/{other}/system/handler/x` installed `x` HERE at the handler, and a target with no `system/handler/` segment was installed verbatim as a pattern. On the wire the dispatch check refuses a foreign target first, so that half was observable only at the handler seam. Now `handlerPattern`: exactly one effective target (else `400 ambiguous_resource`, unchanged), canonicalized in the local frame, under `/{local}/system/handler/` with a non-empty rest (else `400 invalid_resource`).
- **Open, not decided here:** §6.2 (v0.8.3.29, the paragraph *"Resource carries the install path"*) answers ZERO effective targets `400 path_required` and a single pattern target `400 malformed_resource`; this peer (like go★'s port) still answers both `400 ambiguous_resource`. And this peer's `forbidden_pattern` refusal of a `system/*` pattern contradicts §6.2's *"The protocol places no additional constraint on the `system/*` prefix"* (0.8.2.13). Both predate K-C-15 and are left as shipped.

**Rows (`KC15Tests`, 5 cases, 571 → 576)** and **plants P1–P6** are listed in the test file's header. In short: P1 (held ignores whether the owner is bound) and P2 (retain prunes its own owner) redden the two retention tests — P2 also the four pre-existing keep-through-`persistAuthority` rows, because a link not held is a link `keep` refuses; P3 (admission after the CAS) and P4 (admission before the path check) redden exactly their put row; P5 (raw prefix) and P6 (this peer's own BEFORE) redden the pattern row — P6 only on its handler-seam arm. One run of P5 also reddened `testPT_SV6_orderIndependent`, the known hash-seed flake; it did not recur on a re-run.

## core 0.8.3.32 X-12 (§5.5a surface 4) + X-2 (§6.2 a remote caller's keep) — built (2026-11-09); unit-measured (run-s2 581 · 0 failures), census not run

**X-12 — BUILT; three of four mint sites were local-both.** `capabilityRequest`, `capabilityConfigure` and the `register` arm of `handlersHandler` all bounded the mint by `grantCoveredBy(…, childFrame: localPeerID, parentFrame: localPeerID, …)` (request inline, configure/register through `scopeWithinCaller`). Now `scopeWithinCaller(_:_:presentedFrame:)` is the one subset test for all three: the mint in this peer's frame, the presented capability in `presentedFrame(ctx)` — the granter frame dispatch already resolved (`ctx.callerFrame`), else resolved through `included` + the store; a multi-sig root local; unresolvable → refused. `grantSubset` already framed the resources dimension only and canonicalized each side's excludes in its own frame, so nothing changed there. The request's policy ceiling stays local-on-both-sides. **`capabilityDelegate` was already right** (child local, parent link in its granter's frame via `granterPeerIDFrom` over included + store) and is pinned by `testX12DelegateParentFrame`. The request site's old comment justified local-both by "a grant could not be a subset of ITSELF" for a delegated bare `*` — under §5.5a surface 4 that is the rule refusing an ask for this peer's namespace that the delegated cap never granted, not a trap.

**X-2 — BUILT.** The wire `keep` is `remoteKeep`: params → effective-target ladder (`path_required` / `ambiguous_resource` / `invalid_path` / `malformed_resource`) → signer = author and P not under `/{any}/system/signature` (400 `invalid_params`) → `keepAdmit` (identity, key_type, bytes) → `callerMayGet` (check_caller_path for `system/tree:get`, presented cap in its granter's frame + system/tree's serve bound) → bound-at-P. The peer's own road (`keep(signature:identity:)`, `keepVerified`, and the new test seam `keepOwn`) is unchanged. `SignatureKeepTests`' identity/key-type/bytes/junk/held rows now ask the own road; `testKeepReadsNothingFromItsIncluded` and `testKeepIsAuthorizedByTheOperation` stay on the wire under the new rule. `system/signature:keep` is not in the discovery floor or the default seed (`testKeepIsNotInTheDiscoveryFloor`); the deprecated, opt-in `debugOpen` seed (`default → *`) does grant it.

**Met, recorded rather than decided:**
- §6.2: *"For a remote caller the `identity` and `key_type` checks cannot fail once the session is accepted — the author's identity and key were verified at the handshake"*. True of `key_type` (to reach it the carried identity must hash to `signer` = `author`), **false of `identity`**: a remote caller can carry an identity map other than its own, or its own with an extra member, with `signer` = `author`, and that request reaches the identity check and fails it `400 signature_unverified` (`X2RemoteKeepTests` row "identity not the author's").
- The keep ladder names only `path_required` / `ambiguous_resource` / `malformed_resource` "as §3.3 assigns them"; a target that fails this peer's path parser is `400 invalid_path`, as at `tree:put`. A trailing-slash target is `malformed_resource` here, which `put` on this peer does not itself assign (it has no listing arm) — taken from the brief and go★, not derivable from `put`.
- Not driven: the all-excluded `path_required` arm (the test builder sends no `exclude`; `effectiveTargets` is shared with `tree:put`).

**Plants (2026-11-09), each a full `swift test` (581 executed) in a scratch copy mounted over the source path, the repo read-only; the unplanted scratch copy ran 581 · 0:** local-both → `testX12RequestMintFrame` (A, A′, B, B′, B″) + `testX12ConfigureRegisterMintFrame` (both refusals and both controls, both postures); caller-both → `testX12RequestMintFrame` (A, B″, C) + `testX12ConfigureRegisterMintFrame` (both refusals, both postures); no get-P → `testX2RemoteKeepOrder` (both outside-get rows) + `SignatureKeepTests.testKeepIsAuthorizedByTheOperation`; no signer = author → `testX2RemoteKeepOrder` (another signer, 200); no signature-path refusal → `testX2RemoteKeepOrder` (all three pointer rows); held = `Store.held` → `testX2RemoteKeepOrder` (empty P, T only in included, another entity at P, T retained). Each reddened nothing else.

## post-0.8.3.33 -I DRAFT 1 (amended 11-17) + -K DRAFT 2 (+ §11.1) + EXTENSION-DURABILITY retired — built (M1, 2026-11-19); run-s2 598 · 0 failures; candidate-oracle census 952 = 495 P / 331 W / 0 F / 126 S

**What was built.** -I: `targetMintedPeersRelaxation` keeps provenance only (chain verifies by its structural walk — signatures, grantee resolution, linkage, `grant_subset` — single-sig root = target, leaf grantee = this peer) and relaxes Dimension 4 to the target; validity, revocation and the credential's own grants (coverage AND readability) are no longer read at the sender. -K: issuance records at every site that signs a root granted by this peer (`mintGrant` for authenticate / renew / the initiator's `authenticate.grant`, `capabilityRequest`, `materializeSeedPolicy`, `installHandler`, `registerHandler`); root trust in `verifyRequestBody` → `verifyChainDetailed` with the marker pin; a failed record write fails the mint `500 storage_error` and delivers nothing; the record sweep; `revoke` unbinds nothing; tree:put/removal answer `500 storage_error` on a store refusal and `207` on a Phase 1 consumer halt. DURABILITY: `durability_request` / `durability` dropped from the EXECUTE / EXECUTE_RESPONSE type definitions (both renders now equal the candidate oracle's).

**A-SW-014 — K7's `207` body is not specified anywhere this peer can read.** -K §7, the §6.10 text: *"The write then answers `207` (§3.3), naming the consumer that halted."* §3.3's `207` row points at *"SYSTEM-COMPOSITION.md §2.7A for the `system/tree/partial-result` response envelope"*, which is not in the vendored snapshot and is not in this peer's type floor. Built provisionally: `207` with a `primitive/any` `{result, halted}` (`result` = what the `200` would have carried, `halted` = consumer names) — `Peer.partialResponse`. No core peer registers a consumer, so nothing on the wire reaches it today; `KDraft2Tests.testK7…` drives it in-process.

**A-SW-015 — a record holds its token, and so it holds what the token's binding retains (C DRAFT 10 item 3c × -K K3).** -K §3.2: *"A record holds its token, as every binding does … §6.2's held test needs no exception for `issued/`."* C DRAFT 10 item 3c: *"A retention ends when the authority it serves is no longer bound."* The handler grant `register` mints is now recorded, so after `unregister` (or a replacing `register`) the grant is STILL bound — at its record — and the links retained against it stay held until the record is dropped. Read literally, both texts agree and that is what this peer does (`KC15Tests.testRegisterRetentionEnds` rewritten: held after unregister, released when the grant's record is dropped). But the retention rule's intent (*the operation that ends it: unregister …*) reads as if `unregister` ends it. Which binding counts — the authority's operative path, or any binding of the entity — is not stated.

**A-SW-016 — -I: what "the chain verifies" keeps.** -I §5: *"The capability **chain verifies** (§5.5)"* and *"The sender MUST NOT refuse a credential that passes them on its own `handlers`, `operations`, `peers` or `resources`, its expiry, or its revocation."* §3 glosses it as *"§5.5's signature and attenuation walk"*. Kept here: per-link signatures, grantee resolution, parent linkage, attenuation (`grant_subset`, which applies §3.6 rule 2 to both sides of every link), the delegation caveats, CAP-6a's temporal-representability test and S-13's `delegation_caveats` readability on every link. Dropped: S-8 validity entirely (expired AND not-yet-valid AND a future-dated link — the text names only *expiry*). Also: a *delegated* chain whose ROOT grant is unreadable still fails attenuation (`grant_subset` asks `parent.wellFormed`); the §6 table names only an unreadable CHILD link, so whether an unreadable root grant in a delegated chain is "what it covers" (sent) or "the walk" (not presented) is a degree of freedom. Chosen: the walk.

**A-SW-017 — -K K2: the marker pin's prose and pseudocode differ on what counts.** Prose (§3.3, §7 §5.5): *"unless a link of the chain carries a held revocation marker"*. Pseudocode: `if is_revoked(capability, ctx): return AUTHZ_DENY(capability_revoked)` — and §5.1's `is_revoked` is also true for a link that does not resolve, a cycle, and an exhausted depth guard. Built to the prose: a held marker on any link (`revocationMarkerExists` over the collected chain). Unobservable here, because an unresolvable chain is refused `capability_denied` before root trust runs (`collectChain` nil), but a peer whose walk orders differently would split.

**A-SW-018 — the record check sits BEFORE the per-link signature walk.** -K §7: *"In each root-check branch, after the granter test"*. So a forged local-rooted chain that does not verify, presented with no record, answers by the record arm (`capability_denied`, or `capability_revoked` when a link it names is marked) rather than by its signature failure. Both are `403`; only the marked case changes the code. Built as written.

**A-SW-019 — the SHOULD-sweep changes an expired root's CODE.** -K §3.2: *"After `expires_at + S` a record decides nothing, and a peer **SHOULD** drop it."* It decides the refusal code: with the record held, an expired root passes the chain step and is refused at the validity step, `403 capability_expired`; with the record swept, root trust refuses it first, `403 capability_denied` (a marked one still answers `capability_revoked`, by the pin). So a row asserting `capability_expired` for a peer-minted root becomes timing-dependent on a sweeping peer. Built: the sweep uses §5.5's own validity predicate (`Capability.validity`, expired iff `max(F, R) ≥ expires_at + S`) and runs every 64 recorded mints (`Peer.recordSweepEvery`), never at presentation. Not observed on the census (no verdict moved), but nothing in the text pins which code an expired, swept root answers.

**Evidence for what does not apply here (no build):**
- **§11.1 (a shortened listing):** `Store.listing(prefix:)` is one actor-isolated synchronous pass over the in-memory `tree` dictionary — no I/O, no paging, no suspension point — so it cannot fail partway (documented on the function).
- **K2's "a store read failure on either read is `500 storage_error`":** `Store.hashAt` / `isBound` are dictionary lookups that cannot fail. The test-only write fault (`Store.injectWriteFault`) covers writes only.
- **K5:** memory-only with a persistent key. The host builds every peer with the public `Peer(seed:seedPolicy:conformanceHandlers:)`, which passes `restoring: nil` → `Store()`; `Store` touches no file. So the second branch holds by construction, and `KDraft2Tests.testK5…` drives it (a fresh `Peer` under the same seed denies both an unrevoked and a revoked token issued before).
- **The self-presented handler grant row:** no road of this peer presents its own handler grant (no NETWORK self-execute, no standing continuation; `dispatch-outbound` presents the caller's credential, `PeerClient` presents the token the remote delivered). The grants are recorded anyway (by subject).
- **Reuse path:** none — every handshake mints fresh (`mintGrant`), so there is no cached token to gate on its record.

**Test-suite consequence (recorded, not a spec question):** 144 pre-existing tests signed local-rooted tokens in-process and presented them. Under K2 each is "a root signed outside any operation of the peer", so the fixtures now record what they sign (`Peer.recordOffProtocolRoots`, through `dispatchRecorded` / `dispatchEstablished` / `PeerBox` for the socket fixtures); the -K rows never take that road.

## 2026-12-02 — core `-42-A` DRAFT 3 P4 (not yet folded): (g) counts to the end of the first `authenticate`

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED` DRAFT 3
(protocol `dev` @ `de21f4c`), read against `0.8.4`. Measured first with `tools/a42-probe` at oracle `8f2aefec`: every
`-42-A` §4 row already held here **except P4-a and P4-b with the `authenticate` and the next frame in one transport
message**, where the session ended before the `authenticate` was answered (the same at all five M1 peers and at go's
reference). Cohort write-up: `protocol-generator/shared/lifecycle/SWEEP-RECIPE-0.8.4-to-proposal-post-42-A-draft3.md`.

- **Was:** `SessionChannel.readMessage` charged each transport message whole before reading it, and
  `TLSStream.readExact` charged each raw 16 KiB read. **Now:** a message's length prefix is charged before it is read,
  its body read uncounted and settled by `judgeFirstFrame`, which charges the message less the content past the first
  frame's end and then disarms the budget. `TLSStream` reads records whole and keeps a ledger
  (`inputCount(throughPlain:)`).
- **Tests:** `PipelinedAuthenticateTests` — `testPAAccepted…`, `testPBRefused…`, controls `testPCAnAuthenticateEnding…`
  and `testPDAFirstFrameThatIsNot…`, each ×ecs/plain/tls13. Red before: 18 failures. `run-s2.sh` 622 XCTest · 0
  failures (floor 618); `run-s3.sh` 12/12.
- **Readings taken:** the carrying message's framing counts whole; **the drain after a refusal is not bounded by (g)**
  ("nothing past it counts" read literally), only by the drain deadline — go and ocaml read it the other way.

## 2026-12-02 — core `-42-A` DRAFT 5 (not yet folded): what is counted, held and drained

**Built to** `PROPOSAL-POST-0.8.3.42-A-…` DRAFT 5, §4.2's bullet and §4.10(g), on top of the DRAFT 3 build above.

- **K-02b-2 (count): held already.** `judgeFirstFrame` counts the carrying message whole (ecs: len16, AEAD, tag; plain:
  len16, type, body; tls13: the record via `TLSStream.inputCount(throughPlain:)`) less the content past the first
  frame's end. Go's DRAFT 5 oracle drives P4-c (ecs and tls13) and it passes.
- **K-02b-3 (hold): fixed on tls13; ecs and plain held.** `ecs`/`plain` read each `len16` message exactly off an
  unbuffered socket and `readFrame` stops at the message completing the frame. `tls13` read the whole `len16` message,
  which spans up to five records. Now `SessionChannel.readCountedTLSMessage` reads it a record's plaintext at a time
  (`TLSStream.readSome`) while counting and leaves the rest of the message on the socket (`dataRemaining`) until the
  next `readFrame`, after the decision. `HoldAndDrainTests.testH1…`.
- **K-02b-4 (drain): fixed.** (g) already stopped at the first frame's end, but the drain read FRAMES: it held each one
  whole, and ended with input unread at a prefix past §4.10(a) and at the first undecodable frame. Also §4.10(f)'s
  timer closed the socket mid-drain. Now `SessionChannel.drain()` discards transport messages until CLOSE/EOF (the
  drain deadline ends it from outside), and a refusal cancels (f) (`Connection.onRefused`). `testD1…`, `testD2…`.
- **Obligation 4 (no byte on other pre-establishment exits): held already.** `testO4…` pins (f), a transport error
  and a mid-frame end; PC/PD pin (g) and a non-`authenticate` first frame.
- **Only the first `authenticate` is answered: held already** (two layers); `testO5…` pins it.

**Readings taken (each could go back to arch):**
1. *"the transport message that carries the `authenticate`'s last byte, which it reads whole, as its binding
   requires"* — for `tls13` TLS13 §3 calls `len16 ‖ message` the transport message, and it can span records, but the
   unit the binding reads whole is the TLS record. Read: **the record** (the stricter reading, and the only one under
   which the bound is one message under every binding, as §1 argues). Under the other reading the DRAFT 3 build held.
2. **§4.10(f) against the drain.** (f) is *"time from accept to a verified `authenticate`"*, past which the session
   closes with no byte; DRAFT 5 says the drain ends only at the initiator's CLOSE, the transport's end or the drain
   deadline. Read: a refused-and-answered `authenticate` stops (f)'s clock. **(e)** still counts a draining session and
   may drop it as the oldest — a fourth end the list does not name; kept, since a drain otherwise escapes (e).
3. **A CLOSE received before establishment** is answered with our CLOSE (§4.0 *Close*), a byte. §4.2's *"no byte"*
   names frames; a CLOSE is a transport message, not a frame. Unchanged.

## 2026-12-02 — core `-42-A` DRAFT 6 (not yet folded): the unit read whole, the refusal's close, P7

**Built to** `PROPOSAL-POST-0.8.3.42-A-…` DRAFT 6 (§4.0's *read whole* and *no byte*, §4.2's bullet, §4.10(f)/(g),
the three binding rows), on top of the DRAFT 5 build above. `Draft6Tests` (4 cases; plants in its header).

- **K-02c-1/-2 (count + hold): held already.** The `-02-c` packet reported swift as counting a later message's
  `len16 ‖ type` (or a whole `CLOSE`) carried in the authenticate's `tls13` record. Traced: it does not.
  `judgeFirstFrame` settles (g) to `TLSStream.inputCount(throughPlain:)` at the frame's end, which is the carrying
  record whole LESS every plaintext byte it carries after that end — a later message's framing included, since the
  record is decrypted whole before the count is taken. `testK1A…` lays the records so the count through the frame's
  end and the record's protection is exactly 65,536: green before any change, both arms; red under the plant that
  counts the record whole. `testK1B…` (one byte more → refused) is its control. Our DRAFT 5 entry's *"the carrying
  message's framing counts whole"* meant the message carrying the frame's end (its own `len16`, type, tag), not a
  later one's — the packet's attribution came from that wording, not from the code.
- **Refusal closes CLOSE-first: held already.** Every refusal path runs `refuseAuthenticateAndClose` →
  `beginClose` → `maybeSendClose` (nothing is in flight before establishment). `testD3…` (all three bindings),
  `HoldAndDrainTests.testD1…`/`testO5…`; go's DRAFT 6 P4-b and P6-a passed before this change.
- **The drain (K-02c-3): held already.** Ends: the initiator's CLOSE (`testD3…`: within 5 s of it, the deadline
  being 30 s; red under the plant that steps over the CLOSE), the transport's end, a failing message, the drain
  deadline (`SessionBounds.drainDeadlineMs` = 30 s, `beginClose`), and (e) — a draining session stays in
  `Server.unauthenticated`, and eviction shuts the socket under the drain's read (source read; no row).
- **(f) met at the decision: held** (DRAFT 5's `onRefused`; `testD2…`).
- **P7-a: fixed.** A `CLOSE` read before the `authenticate` was answered with our `CLOSE` (`remoteClosed`), which the
  DRAFT 5 entry above recorded as a reading (*"§4.2's no byte names frames; a CLOSE is a transport message"*).
  DRAFT 6 rules it: no byte, and *no byte* is no transport message. `Connection.readLoop`'s `.closeReceived` now
  ends a responder's pre-establishment session with `finish` (no CLOSE). `testP7a…`, all bindings, both before and
  after the first frame was read: red before, green after. Go's DRAFT 6 oracle saw the old CLOSE as 19 bytes (ecs)
  and 3 (tls13).
- **Other pre-establishment exits: no byte, unchanged** (`testO4…`, PC/PD, DepthBoundTests).

## 2026-12-02 — K-02d-1: the drain deadline runs from the decision (keystone's call)

**Reading taken (keystone's, of `PROPOSAL-POST-0.8.3.42-A` DRAFT 6 §4.2):** *"at the drain deadline (§4.0)"* does not
say when the deadline starts; the peer declares it (`SessionBounds.drainDeadlineMs`, 30 s), so the start is ours to
declare. It runs **from the decision** to refuse the session's first `authenticate`, before the coded refusal is
written, and bounds — as one budget, never restarted — writing the refusal, writing our `CLOSE`, and the drain.
**BEFORE (until 2026-12-02): from the drain's start** — armed in `beginClose`, after the refusal was written, so
neither write was under any deadline; and the timer's expiry entered the `Connection` actor, which a blocked write
holds, so even the `CLOSE` write was unbounded in practice.

- `Connection.refusalDecided` (new) runs at each of the three refusal decisions (`handleRaw`'s salvaged authenticate,
  `handlePreEstablishment`'s mistyped one, and the dispatched one — `peer.isEstablished` is now read before the answer
  is sent): `onRefused` (§4.10(f) stops — moved with it from after the write to the decision) and
  `armDrainDeadline` (new; arms once, `beginClose` and `remoteClosed` no longer restart it). On expiry it shuts the
  socket down from outside the actor (`Socket.shutdownBoth`), then `finish`es.
- `DrainFromDecisionTests` (2 cases, all three bindings, drain deadline 1 s via a test hook, one write stalled until
  the transport is shut under it or 6 s): DD1 stalled refusal, DD2 stalled `CLOSE`. Red before (DD1 ~7.0 s, DD2
  ~6.0 s, limit 2.5 s); green after (~1 s). Plants in the file header, both run red.
- CLOSE-first, the closed list of drain ends, P7-a: unchanged (`Draft6Tests`, `HoldAndDrainTests` green).

## 2026-12-07 — core `-F` DRAFT 1 + Amendment 1, `-E` DRAFT 2 Am. 2, `-A` R8 (not yet folded): built to the go pilot

Built from the proposal text and the pilot (go `7f51b4f3`); run-s2 640 · 0 failures. F1 (`mintGrant` writes no
marker, drops no record; `handshakeLive` and `IssuanceError.markerWriteFailed` gone), F6 (`storedAuthorityHolds`, the
one predicate `validateOwnGrant` and `entryIsLive` call; the root's record is not read), F3 widened
(`issuedRootsFor`), E2a, E3, E7, R8. Readings taken, each ours to state:

- **F3 widened, which stored entries count.** §10.2's text names a root *"as a link of a chain a stored entry carrying
  `minted_under` persisted"* and does not say whether the entry must still be live. Keystone's decided reading: an
  entry `storedAuthorityHolds` refuses (its own interval or marker, a link expired, revoked or unresolvable) is
  skipped, since dispatch and resolution already refuse it. A root it would have named that is unexpired, unrevoked and
  unrecorded is refused when presented (§5.2 step 4b), so the skip leaves nothing honoured.
- **F3 widened names roots, so a withdrawal does not reach a delegated link.** When Y stores authority under a chain
  `local → X (root) → Y (L)`, the root is named for X, its grantee, and L is named for no one. A withdrawal of Y
  (policy write, then `revoke` of every root named for Y) leaves Y's handler and entry under L live until L or the
  root ends. -F §10.5's property (*"nothing minted under a root of that identity"*) is consistent with this, but
  §10.2's motivation (*"a complete withdrawal of R leaves what R built under T1 live"*) recurs for a delegated T1.
  Built as written; reported (`testF3Widened…` pins the reading).
- **E2b: no change here.** This peer's built-in interfaces declare no `input_type` on any operation (an empty
  operation-spec), and `unregister` reads no params, so `primitive/any` changes nothing on the wire.
- **R8 at `request` only**, as the pilot reads the rule; `authenticate`/`renew` with an entry `ttl_ms: 0` still mint
  an already-expired handshake token (Rev12Tests C3, unchanged), and `delegate` is unchanged.

## 2026-12-10 — M1 re-pin core 0.8.4.13 → 0.8.4.15 (`-L` folded at 0.8.4.14, `-O` at 0.8.4.15) + the dispatch-outbound dial (keystone decision) + K-09c-3

Built from the 0.8.4.15 text (`9f2e95fd…`); unit rows and plants in `Core08415Tests`. Readings taken, each ours to state:

- **A-SWIFT-L-1 — `verifies_key_type` is the verifier table, not the allocation table.** §1.5 refuses "a `key_type` it
  does not verify (§7.3)" and says a Reserved or unlisted string is "the same". This peer verifies Ed25519 only, so
  `ed448` (Validated in §7.3's table, but not here), `ml-dsa-65` (allocated, validation deferred) and any unlisted
  string all answer `400 unsupported_key_type` at the author and at a single-sig granter. One predicate,
  `Capability.verifiesKeyType`, is the same `keyTypeCode` table `peer_id_of` and the signature verifier use, so the
  three cannot disagree.
- **A-SWIFT-L-2 — the granter's key-type test sits before its signature, after it resolves.** The pseudocode puts
  `verifies_key_type(granter)` after `granter is null → DENY` and before `signature_verifies`; built in that order, so
  an unresolvable granter is still `403` and a resolvable unverifiable one is `400`, named at that link (leaf first). A
  chain root never reaches it (root trust: `peer_id_of` null → `403`), as §1.5's exception says. Consequence recorded:
  `Rev11Tests.testD8UnresolvableGranterFrameIsARefusalNotTheLocalFrame` (an `ed448` granter, whose missing §5.5a frame
  was the subject) now answers `400 unsupported_key_type` at the signature, before the frame is read — changed in
  place; the frame fallback is no longer reachable on the wire through a key type.
- **A-SWIFT-L-3 — `params`'s format verdict is computed after the whole member-types pass.** "Only a request whose
  members all have their declared types reaches this test": `Wire.memberTypesRefusal` types every member first (an
  unrun-format `params` counts as well-typed there: map, text `type`, `data` present, a `content_hash` that DECODES),
  then answers `unsupported_content_hash_format`. A `params.content_hash` that does not decode, or `0x00` at the
  wrong width, is `invalid_request` (malformed wins). The same function runs at the three member-types sites: the
  responder's pre-establishment `authenticate`, the established-session check (so `connect:renew`, §4.7 step 1a), and
  dispatch. "A format the peer runs" is `0x00` only, this peer's own set; nothing reads a session's `hash_formats`.
- **A-SWIFT-D-1 — dispatch-outbound to a third peer: which peer is "the caller".** The keystone contract says a
  `target` naming the caller takes today's reentry path. Read as: the peer at the other end of the session the request
  arrived on (`ctx.sessionPeerID`, §6.13b's seam), plus a peer-relative `target` and one naming this peer, which
  always went to the caller. A `target` naming the AUTHOR of a carried request (author ≠ session peer) is therefore
  DIALED, not sent over a session with someone else.
- **A-SWIFT-D-2 — profile validation.** EXTENSION-NETWORK §6.5.1's MUST list (`peer_id`, `transport_type`,
  `endpoint`, `supported_ops`, `freshness`, `nonce_required`, `cap_flow`) is required at type; `transport_type` must
  equal the type's suffix (D5); `endpoint.url` must be `tcp://host:port` (D4); `channel` absent = `ecs`, an unknown
  one rejects the profile. Only `system/peer/transport/tcp` is dialed (the one live transport this peer has). The
  inner `peer_id` is NOT compared with the target (D7: position is the authority, the field is self-description);
  the §4.7 check against the dialed peer is what protects the dial. `{h}` is derived from the target's peer-id (an
  Ed25519 id carries its key), so a non-Ed25519 target has no profile here: `503 service_unavailable`.
- **A-SWIFT-D-3 — the dial is a serving dial.** It runs `PeerClient.connect` with this peer as `servePeer`, so its
  `authenticate` carries `grant` (§4.4) and the peer serves what the dialed peer sends on the session until it closes.
  **Superseded by the lead, 2026-12-10:** the session was first closed once the one EXECUTE was answered, and
  `security.renew_served_by_the_dialing_end` (RENEW-DIALER-1), which renews down the dialed session after the dispatch
  returns, went WARN → FAIL. The session now stays open, held as `Peer.dialedSessions[P]`; a newer dial to P replaces
  and closes it.
- **A-SWIFT-E-1 — the `expires_at` window.** §4.2a requires `expires_at` on an authored request over a binding that
  is not secure and names no value. 60 s past now (`Peer.unprotectedRequestLifetimeMs`), as haskell's. Applies to the
  reentry over the inbound session, the third-peer dial over its profile's binding, and `PeerClient.execute`.
