# entity-core-protocol-haskell — Spec Ambiguity Log

Every guess / judgment call made while generating the Haskell peer (peer #8). Format per
PROMPT-CONSTANTS.md S3. Items escalate to architecture as proposal candidates via
`research/stewardship/`. **No silent guesses.**

`A-HS-NNN` convention. Severity: a **blocking** item halts the dependent phase; the rest
are recorded decisions / escalations. **No blocking items at S1 exit.**

---

## S1 exit — owner + escalation status

| Item | Owner | Status |
|---|---|---|
| **A-HS-001** Pure `Either CodecError a`; IO exceptions edge-only | operator — local | resolved (Haskell idiom; error axis low-yield) |
| **A-HS-002** Lazy-eval / strictness discipline in a byte-exact codec | operator — local | **RESOLVED at S2 with concrete evidence** (below) — strictness is space-safety + 1 UTF-8 string-length correctness trap; no surprising lazy-eval wrong-bytes hazard |
| **A-HS-008** Agility `decode_reject` codes are a peer/validate policy, not codec | operator — local | resolved (informational; codec encodes the multi-byte varint, rejection of unallocated §1.2 codes is S4) |
| **A-HS-003** Concurrency = green-threads + STM (TVar) | operator — local | resolved (S3 decision; codec is pure/sync) |
| **A-HS-004** hspec vs tasty vs HUnit | operator — local | resolved (hspec; non-blocking, revisitable at S2) |
| **A-HS-005** cabal-offline mechanics (cold-store index lookup) | operator — local | resolved-at-S1 (warm-store + committed freeze + pinned index-state) |
| **A-HS-006** §7a/§7b GUIDE-carried, not in spec-data | research — track arch open-item | resolved-in-peer (pick up at S3/S4) |
| **A-HS-007** Ed448 NATIVE (crypton) — first native-full-agility peer | research — agility ledger | **resolved / data point** (no defer, no FFI — distinct crypto outcome) |

### S3 exit

| Item | Owner | Status |
|---|---|---|
| **A-HS-009** §9.5 53-type render-from-model: seam + minimal seed at S3, full byte-exact render + byte-diff → S4 | operator — local | **RESOLVED at S4** (below) — full 53-type registry rendered from the in-code model; 53/53 content_hash byte-identical to the Go vectors first run; `type_system` 0 FAIL |
| **A-HS-010** entity-native dispatch evaluates minimal `compute/literal` (the §10.1 round-trip half) — compute vocab in the core path | research — track arch (mirrors A-011/A-OC-010) | recorded (harmless; **no longer gate-exercised** — the §10.1 round-trip now runs through §7a `validate_echo_dispatch`; kept until Go drops it, no flag-day) |
| **A-HS-011** `--seed-policy <file>` JSON parse is the next increment; in-code builders are the S3 floor | operator — local | recorded (cohort-aligned; S5 increment) |
| **A-HS-012** S3 transport deps (`network`/`stm`/`time`/`containers`) pinned in the committed freeze at the pinned index-state | operator — S11 re-pin audit | recorded (LTS-snapshot floor + pinned index-state; confirm `network 3.2.8.0` clears the 30-day floor at re-pin) |

### S4 exit — `validate-peer --profile core` PASS, 0 FAIL

| Item | Owner | Status |
|---|---|---|
| **A-HS-009** §9.5 53-type registry render | operator — local | **RESOLVED** — see below |
| **A-HS-007** Ed448 NATIVE — agility-availability data point | research — agility ledger | **CONFIRMED live at S4** — `crypto_agility key_type_ed448_1` PASS in the core gate with zero FFI; full agility corpus (Ed448 + SHA-384 KATs) runs in-process, no opt-in sub-library (the only such peer). See A-HS-007 update below. |

No new `⚑` spec-text-tension item surfaced at S4 (coverage peer, expected): the
peer-id §7.4→§1.5 reconciliation, the §4.6 401/403 boundary (the ROLE `authz_revoked`
carve-out passing via `authz_revoked_core_1`), and the §PR-8/§5.5a granter frame all
landed consistently with the cohort against the LIVE oracle — an 8th independent
corroboration, not a discovery. **0 peer-correctness fixes; 1 oracle iteration to PASS.**

No new `⚑` spec-text-tension item surfaced at S3 (coverage peer, expected): the
peer-id §7.4→§1.5 reconciliation, the §4.6 401/403 boundary, and the §PR-8/§5.5a
granter-frame shape all landed consistently with the cohort — an 8th independent
corroboration, not a discovery.

No `⚑` spec-text-tension items surfaced at S1: reading v7.74 directly found the peer-id
§7.4-vs-§1.5 tension (OCaml A-OC-007 / Zig A-ZIG-001 / Swift A-SW-008) **already reconciled in
the v7.74 §7.4 body** (the E1 erratum — §7.4 now defers to the §1.5 table), so Haskell
corroborates the *reconciliation* (a 5th read landing on a consistent §7.4 → §1.5) rather than
re-surfacing a contradiction. Codec/peer-build-time findings (hex-case A-CL-009 neighborhood,
the auth/authz 401/403 boundary) are not S1-profile-visible; they re-evaluate spec-first at S2/S4.

---

## A-HS-001: pure codec = `Either CodecError a`; IO exceptions only at the transport edge

**V7 section:** absent (error-model idiom; the protocol pins *status codes* 400/401/403, not a
host-language error mechanism).
**Profile field:** `[error_model].style = "either"`, `error_type = "CodecError"`,
`pure_codec = true`, `io_exceptions_at = "transport-boundary-only"`.
**Your guess:** The pure codec is a total function returning `Either CodecError a` (threaded by
`do`-notation in the `Either` monad); decode/encode failures are *values* (constructors of
`CodecError`), never thrown exceptions. `Control.Exception`/`throwIO`/`bracket` appear ONLY at
the impure S3 transport boundary (sockets/IO). Protocol-status failures map a
`CodecError`/verdict constructor → status code (400 non_canonical_ecf / 401 / 403) at the
module boundary.
**Rationale:** `Either e a` is THE idiomatic Haskell pure-error shape; a pure codec has no IO,
so an exception path would be un-idiomatic (and impossible without `unsafePerformIO`/`error`,
which we forbid on wire data — `no_partial_on_wire`). This converges in SHAPE with OCaml's
`result` (Either-like ADT — the error axis is low-yield and shown idiom-neutral across the
cohort), but is arrived at independently and is *stronger*: OCaml catches a decode-path
exception at the boundary; the Haskell codec has no exception path at all.
**Escalation:** operator — local decision (host-language idiom; no spec/profile gap). Recorded
because it is the primary error-model judgment call.

---

## A-HS-002: lazy-evaluation / strictness discipline in a byte-exact codec — THE headline impl-watch-item

**V7 section:** ENTITY-CBOR-ENCODING §2.2 Rule 2 (map keys "sorted by encoded length, then
lexicographically"), Rule 4 (shortest float), §2.1 (text string "Length in bytes (UTF-8)"),
§4 (raw-byte fidelity). The spec is byte/UTF-8-explicit; this is a host-language mapping call.
**Profile field:** the entire `[memory]` section + `[idiom].prefer_strict_bytestring`,
`force_at_accumulation`, `utf8_byte_view_for_wire`, `language_pragmas` (StrictData/BangPatterns).
**Your guess:** Defeat Haskell's default laziness deliberately wherever bytes accumulate or
determinism matters: (1) strict `Data.ByteString` on the wire path (NOT lazy `ByteString`); the
encoder emits via `Data.ByteString.Builder` and forces to a strict `ByteString`. (2)
`Data.Text` for text strings, with the CBOR text-string length = UTF-8 byte count via
`Data.Text.Encoding.encodeUtf8` — **never** `Text` length (code points). (3) `BangPatterns` /
`seq` / `$!` / strict data fields (`!Field`, `StrictData` pragma) wherever bytes/lengths
accumulate — the map-key length sort, the byte-length fold, the digest input, and decode
position threading are forced; no lazy thunk reaches the wire. (4) `deepseq`/`force` decoded
structures at the API edge before they enter long-lived store state.
**Rationale:** Haskell is lazy by default (every binding is a thunk until forced) — the defining
idiom seam, unique among all 8 peers. In a byte-exact codec a lazily-accumulated buffer can
build a space-leaking thunk chain, and a non-forced fold can defer evaluation in ways that
(while pure) blow the stack or mis-time strictness. This is the ONE place an *implementation*
finding (not a spec finding) could surface from peer #8. **Where it bites (S2 watch-item):**
encoder accumulation, the map-key length sort, decode position threading. QuickCheck round-trip
+ strictness properties (encode∘decode == id; no leaking thunk) are layered at S2 as robustness
insurance.
**Escalation:** operator — local decision (codec implementation discipline; the spec is
unambiguous that lengths/ordering are byte/UTF-8-oriented). Recorded as the **headline Haskell
watch-item** + reusable generator guidance for any future lazy/non-strict language. NOT a spec
gap.

### S2 RESOLUTION — concrete evidence

Built the codec under the full discipline and **probed each hazard concretely** (a probe, not
precaution). Findings:

1. **The ONE genuine correctness trap is the UTF-8 byte-length vs code-point-length confusion,
   and it is a STRING-LENGTH bug, not strictly a laziness bug.** Probe: the string `"héllo☃"` has
   **6 code points but 9 UTF-8 bytes** (`é` = 2 bytes, `☃` = 3). The encoder MUST (and does) emit
   the CBOR text head with length **9** via `Data.Text.Encoding.encodeUtf8` then `BS.length`. A
   naive `Data.Text.length` — the obvious Haskell call — emits **6**, a silently corrupt wire form
   + wrong content_hash. This is the loud flag for any future `Text`-carrying peer. Enforced in
   `EntityCore.Codec.CBOR.buildValue (VText t)`.
2. **No surprising lazy-eval *wrong-bytes* hazard exists in the codec.** A fully-lazy encoder would
   still produce byte-identical output (encoding is pure). The strictness work
   (strict `ByteString` accumulator forced via `BL.toStrict`; map-sort keys bang-materialised
   before `sortBy`; strict decode cursor + `StrictData` fields; `deepseq` at the edge) is a
   **space-leak / determinism-hygiene** discipline: without it the encoder retains the unencoded
   `Value` tree through the fold and re-forces encoded keys during the sort (a leak), but the bytes
   are still right. Verified: a 5000-key map encodes + forces cleanly; the QuickCheck
   `encode (force v) == encode v` property holds over 100 cases (output is thunk-timing-independent).
3. **Net A-HS-002 verdict:** "strictness = space-safety + determinism, plus one UTF-8 string-length
   correctness trap." Reusable generator guidance for any lazy/non-strict language: (a) text wire
   length is ALWAYS `encodeUtf8`-bytes, never the language's string length; (b) force the encode
   accumulator; (c) materialize map-sort keys strictly. The "implementation finding peer #8 could
   surface" surfaced as expected — a discipline + one trap — not a latent wrong-bytes bug.

---

## A-HS-008: agility `varint`/`format-code` `decode_reject` codes are a peer/validate policy, not codec

**V7 section:** §1.2 (`content_hash_format` seed table), §1.5 (`key_type` seed table) — the set of
*allocated* codes is a policy table.
**Profile field:** `[spec].codec_corpus` ("Agility corpus IN SCOPE").
**Your guess:** The 3 agility `decode_reject` probes (`varint-multibyte.1` code 128,
`varint-reserved-ff.{1,2}` code 255, `format-code-interpretation.1` code 0x42) assert
`unsupported_content_hash_format` / `unsupported_key_type` — a **peer/validate-layer** responsibility,
NOT a codec one. The S2 codec's `contentHash` faithfully encodes the multi-byte LEB128 varint prefix
and computes the digest for any code (defaulting unknown codes to SHA-256); *rejecting* an unallocated
code per the §1.2/§1.5 seed table is an S4 surface. The codec-reachable agility crypto vectors (Ed448
pubkey/peer_id/entity/signature + SHA-384 content_hash) ARE exercised at S2 (7/7 native PASS).
**Rationale:** The codec is a total pure transform; the seed-table allocation policy is mint/validate
behavior. Pinning the multi-byte varint *decoder existence* (the actual codec invariant N1) is done by
`peer_id.3`/`content_hash.4` in the main corpus. Recorded so S4 wires the unallocated-code rejection at
the right layer rather than forcing the codec to carry the seed table.
**Escalation:** operator — local decision (layer placement; informational). Non-blocking.

---

## A-HS-003: concurrency = GHC green threads + STM (TVar) — a 3rd data-race-free store shape

**V7 section:** §4.8 / §6.11 (inbound concurrent with outbound; reentry), §6.13b (handler
outbound closure), GUIDE-CONFORMANCE §7b (store concurrency-safety gate). Not exercised by the
codec (S2 is pure/synchronous).
**Profile field:** `[concurrency].style = "green-threads-stm"`, `primitive = "STM (TVar) +
forkIO"`, `structured = "async library"`, `race_free_shape = "STM-transactional"`.
**Your guess:** At the peer (S3) the live store is a `TVar` (or a small set of `TVar`s) mutated
inside `atomically`; one `forkIO` green thread per connection; request_id↔continuation
correlation via an `MVar`/`TVar` demux map; the `async` library (`withAsync`/`race`/
`concurrently`) for structured concurrency. The codec stays pure + synchronous.
**Rationale:** GHC green threads + STM are the idiomatic Haskell concurrency story. STM gives a
**3rd data-race-free store shape** after the Elixir actor (message-serialized) and the Swift
actor (await-serialized) — here *transactional* (composable, lock-free, retry-based) — the
natural §7b-gate target. Recorded now; final shape decided at S3 (where the §7b concurrency gate
runs).
**Escalation:** operator — local decision (S3 concurrency design; codec unaffected).

---

## A-HS-004: hspec vs tasty vs HUnit — chose hspec

**V7 section:** absent (test-framework choice; conformance harness shape).
**Profile field:** `[testing].framework = "hspec"`, `property_testing = "quickcheck-optional"`.
**Your guess:** Use **hspec** (the RSpec-style `describe`/`it` standalone framework, in the
pinned Stackage LTS 23.27 set) for the conformance harness + behavioral tests, over **tasty**
(a test-tree framework hosting HUnit/QuickCheck/hspec providers) and bare **HUnit**. Layer
**QuickCheck** property tests (round-trip + strictness) at S2.
**Rationale:** hspec is the single most-used standalone Haskell test framework, reads cleanly for
corpus-table conformance assertions, and clears S11 via the LTS snapshot pin (no separate
age-audit). tasty is the documented alternative if a multi-provider tree (HUnit + QuickCheck +
hspec together) is wanted at S4. QuickCheck is a strong fit for the A-HS-002 lazy-eval robustness
probe.
**Escalation:** operator — local decision (revisitable at S2; non-blocking).

---

## A-HS-005: cabal `--network=none` cold-store index lookup — warm-store + committed freeze is the offline path

**V7 section:** absent (S1 container / S11 reproducibility mechanics).
**Profile field:** `[container].offline_after_resolve = true`; `[layout].freeze_file`.
**Your guess:** The S2 offline build loop pre-populates the cabal store on a single networked
resolve (`cabal build` / `cabal run` with network on), commits `cabal.project.freeze` + a pinned
`index-state`, and thereafter builds against the **warm store** (`cabal build --offline`); the
**compiled artifact** runs fully `--network=none`. A *cold-store* `cabal build` still consults
the remote Hackage index (cabal refreshes the package index / mirror list), so `--network=none`
on a cold store fails — that is cabal mechanics, not a dependency gap.
**Rationale:** Proven at S1: the throwaway crypton spike compiled with network on, and the
**built binary re-ran under `--network=none` green**; a fresh `cabal build --offline` on a clean
store tried to reach `hackage.haskell.org` (DNS refused → fail) because the index lookup precedes
the store hit. The committed freeze + pinned index-state + warm store is the deterministic offline
recipe (the cabal analog of Swift's "commit Package.resolved + populate .build"). The codec build
itself needs no network once the store is warm.
**Escalation:** operator — local decision (S1-resolved; recorded as the reusable Cabal-peer
offline pattern: resolve-once-then-warm-store, not "every build offline"). Non-blocking.

---

## A-HS-006: §7a/§7b conformance scaffolding is GUIDE-carried, not in v7.74 spec-data

**V7 section:** GUIDE-CONFORMANCE.md §7a (validate handlers) + §7b (concurrency gate) —
explicitly NOT in the three normative spec-data files (per the v7.74 MANIFEST note).
**Profile field:** `[spec].conformance_scaffolding = "guide-conformance-7a-7b"`.
**Your guess:** The Haskell peer derives its **protocol surface** from spec-data/v7.74, but picks
up the **conformance scaffolding** (the two `system/validate/{echo,dispatch-outbound}` handlers
behind a `--validate`/builder opt-in, off by default; the §7b store concurrency-safety gate) from
`GUIDE-CONFORMANCE.md` + the keystone generator menu at S3/S4 — not from spec-data.
**Rationale:** The v7.74 MANIFEST explicitly flags this split (§7a/§7b live in the non-normative
guide, not the snapshot). A spec-first peer reading only spec-data would otherwise MISS the
conformance handlers and fail S4. Recorded now so S3/S4 pulls them from the right source. The §7b
gate is a natural fit for the STM store shape (A-HS-003). (Open arch item per the MANIFEST:
whether to fold GUIDE-CONFORMANCE into the spec-data snapshot set or keep it operator-carried.)
**Escalation:** research — operator-carried convention; track the arch open-item on whether
GUIDE-CONFORMANCE joins the snapshot set (same item Swift A-SW-006 flagged).

---

## A-HS-007: Ed448 is NATIVE via crypton — Haskell is the FIRST native-full-agility peer (data point)

**V7 section:** §1.5 key_type table (0x02 Ed448, canonical hash_type 0x01 SHA-256-form); §7.3
(Ed448 validated v7.67); §8.1. Crypto-agility *higher bar*, ABOVE the §9.1 floor (key_type 0x01
Ed25519 + content_hash_format 0x00 SHA-256).
**Profile field:** `[codec].ed448_library = { name = "crypton Crypto.PubKey.Ed448", version =
"1.0.4", strategy = "native" }`; `[spec].codec_corpus` note ("Agility corpus IN SCOPE").
**Your guess:** Source Ed448 (`key_type 0x02`) NATIVELY from crypton `Crypto.PubKey.Ed448` — NOT
deferred, NOT FFI. The crypto-agility higher bar (Ed448 + SHA-384) is reachable in-band for this
peer, so the agility corpus is in scope (no A-SW-001-style gate).
**Rationale:** **Build-proven at S1** — the crypton spike ran an Ed448 sign/verify round-trip
returning True (57-byte pubkey, 114-byte signature, RFC-8032 deterministic), from the SAME audited
C-backed library as Ed25519, with no FFI and no separate dependency. This is a distinct point on
the cross-peer crypto-availability ledger: OCaml hit the Ed448 native gap (A-OC-002 → hybrid FFI),
Zig deferred (A-ZIG-002), Swift deferred (A-SW-001), and Common Lisp had pure-Lisp Ed448
(ironclad, KAT-gated). Haskell is the **first peer with native full agility incl. Ed448 from an
audited C-backed library**. Not really an ambiguity — a capability fact — but recorded as the
crypto data point that distinguishes peer #8 and feeds the agility-availability synthesis.
**Escalation:** research — agility ledger (the cross-peer crypto-availability finding; Haskell is
the native-full-agility data point alongside OCaml/Zig/Swift's gap and CL's pure-lang impl).

### S4 CONFIRMATION

Confirmed live against the oracle: `crypto_agility` 4/4 + `format_agility` 10/10 PASS under
`--profile core`, incl. **`key_type_ed448_1` PASS (not SKIP)**. The shipped core peer
needs **no agility sub-library at all** — Ed448 + SHA-384 are in the same crypton import as
Ed25519/SHA-256, and `test/AgilitySpec.hs` runs the full Ed448 sign/verify KATs in-process
(25/25, unregressed). HONEST SCOPE: the oracle's `crypto_agility` category is also satisfied
by the FFI-deferred peers (Zig's report shows `key_type_ed448_1` PASS too) — that check
exercises peer-id/key-type string handling at the protocol surface, not a live core-gate
Ed448 signature. The native-vs-FFI distinction lives at the test-corpus / library-availability
layer (where the agility ledger tracks it), not in the `--profile core` scoreboard. The data
point stands: Haskell is the only peer with native full agility and no opt-in sub-library.

---

## A-HS-009: §9.5 53-type registry render — seam + minimal seed at S3, full render deferred to S4

**V7 section:** §9.5 (the 53 core types), §3.9 (type-registry render).
**Profile field:** absent (render-from-model is a cross-peer ruling, not a profile field).
**Your guess:** S3 wires the render-from-model SEAM (`EntityCore.TypeDefs.publish` over an
in-code `coreTypes` model list, through the native S2 codec) + a MINIMAL core-type seed (the 8
primitives + the system types the connect/discovery surface references) so the tree is non-empty
and discovery works. The full §9.5 53-type byte-exact render + the type-registry byte-diff is
deferred to S4 — it is a render-table port (more rows into the same seam), not new protocol
machinery, and the byte-diff gate belongs with the validate-peer `type_system` category.
**Rationale:** Mirrors Swift A-SW-009 / the OCaml `type_defs_data` table. The seam is the single
edit-point: dropping the full 53-entry model list into `coreTypes` lights up the publisher + diff
unchanged. Carrying the full table at S3 would front-load a mechanical port with no smoke-surface
payoff.
**Escalation:** operator — local (S4 work item; non-blocking).

### S4 RESOLUTION

`src/EntityCore/TypeDefs.hs` rewritten into the full render-from-model registry: an
`FSpec`/`TypeDef` builder (`type_ref` / `array_of` / `map_of` / `union_of` / `key_type` /
`byte_size` carriers, omit-empty; `name` / `extends` / `fields` / `layout`) with the **53
core types declared in code** (faithful port of the cross-blessed C#/TS/OCaml/Zig
enumeration). `publish` renders each as a `system/type` entity through the byte-green S2
codec and binds it at `/{peer}/system/type/{name}`.

A build-time byte-diff (`test/TypeRegistrySpec.hs`, in the conformance suite) renders all
53 and compares each `content_hash` digest against the canonical Go-rendered
`type-registry-vectors.cbor` set → **53/53 byte-identical on the first run** (the codec
being byte-green at S2 left field-shape data as the only risk; the omit-empty + canonical
key-sort matched the Go encoder first try). Live: `type_system` 108 PASS / 194 WARN / 0
FAIL under `--profile core` (a core peer publishes only the §9.5 floor; non-floor probes
WARN matched-if-present, refined G4 / F17). **RESOLVED.**

---

## A-HS-010: entity-native dispatch evaluates the minimal `compute/literal` body (compute vocab in the core path)

**V7 section:** §6.13(a) (dynamic register → dispatch), §10.1 (the register round-trip gate),
GUIDE-CONFORMANCE §7a (the A-011 resolution).
**Profile field:** absent.
**Your guess:** A dynamically-registered handler with no in-process body evaluates its
`expression_path` body; the minimal `compute/literal` shape returns a `compute/result` (the §10.1
round-trip shape), richer bodies → 501. This pulls the `compute/literal`/`compute/result` vocab
into the core dispatch path.
**Rationale:** Identical to OCaml A-OC-010 and the cohort-wide A-011. The unified §7a resolution
replaces the §10.1 `compute/literal` round-trip with the native `system/validate/echo` dispatch —
so this evaluator is no longer gate-exercised. Kept (harmless) until Go drops it, to avoid a
flag-day; the §7a echo handler is the real resolve→dispatch proof.
**Escalation:** research — track the arch close (the §7a/§10.1 cleanup; mirrors A-011).

---

## A-HS-011: `--seed-policy <file>` JSON parse is the next increment; in-code builders are the S3 floor

**V7 section:** §6.9a (Peer Authority Bootstrap), keystone `shared/seed-policy/` convention.
**Profile field:** absent (the builder shape is per-language idiom).
**Your guess:** S3 ships the in-code `SeedPolicy` builders (`standardPolicy` = the §4.4 floor;
`SeedPolicyDebugOpen` = the degenerate `default → *`) wired through the real §6.9a mechanism
(owner cap at L0 + dual-form authenticate lookup). The `--seed-policy <file>` JSON parse of the
shared schema is the forward shape, not the S3 floor.
**Rationale:** Exactly the cohort's S3 position (C#/TS/OCaml all shipped the in-code builders, with
file-parse the next increment). The CLI flag + builder API are present; only the JSON loader is
deferred.
**Escalation:** operator — local (S4/S5 increment; non-blocking).

---

## A-HS-012: S3 transport deps — `network`/`stm`/`time`/`containers` pinned at the index-state

**V7 section:** absent (S11 supply-chain / S1 container mechanics).
**Profile field:** `[deps]`; `[layout].freeze_file`.
**Your guess:** S3 adds `network 3.2.8.0`, `stm 2.5.3.1`, `time 1.12.2`, `containers 0.6.8` (the
peer's TCP transport + STM store + clock + maps). All are pinned in the committed
`cabal.project.freeze` regenerated at the pinned index-state (the same pinned
Hackage snapshot as S2). `stm`/`time`/`containers` are GHC-boot / LTS-23.27 libs; `network` is the
one non-boot socket dep, which the pinned index-state selects at `3.2.8.0`. The peer remains
self-contained (no system packages; `network` builds via its bundled Configure).
**Rationale:** The OCaml peer used stdlib `Unix`+`Thread` (zero extra dep); Haskell's idiomatic
socket layer is `network` (in LTS 23.27), so it is the right pin — the cost is one non-boot dep.
The pinned index-state IS the age floor (the cleanest S11 answer per A-HS-005): no per-dep manual
audit, the snapshot date caps every selectable version.
**Escalation:** operator — S11 re-pin audit (confirm `network 3.2.8.0` clears the ≥30-day floor at
the next deliberate re-pin; the index-state already bounds it ≤ the LTS snapshot).

---

## A-HS-013: the `tls` package's TLS 1.3 exporter is wrong — known, recorded here, not filed

**Section:** channel binding `tls13` (RFC 9266 `tls-exporter`; keystone finding F104). Found 2026-10-13 on the
`tls13` spike, not on `dev`.
**What:** `Network.TLS.Context.exporter` derives the exporter secret with `TranscriptHash ""` (empty bytes), where
RFC 8446 §7.5 says `Derive-Secret(Secret, label, "")`, i.e. context `Hash("")`. The package's own key schedule
passes `hash usedHash ""` at every other call site (`Handshake/Common13.hs`). Present in 2.4.3 and still in 2.4.11
(read from source). haskell↔haskell `tls13` agrees with itself; haskell↔go fails on the session proof's binding,
and correcting the one argument makes every cross-library pair pass.
**Our handling:** the spike corrects the argument locally (uncommitted patch). When this peer's `tls13` leaves the
spike branch it carries that correction, or a fixed `tls` release, and `tools/spike/tls13-interop.sh` against the go
peer is its check.
**Escalation:** operator — local. **Not filed upstream, by the operator's decision (2026-10-15):** known, recorded
here, filed later if we pursue it. Not an open question; do not re-raise it as one.

---

## A-HS-014: D-4's "hash format" cause carries two codes — RULED by DRAFT 3 D-12 (F154), BUILT (K-32-1)

**Was (DRAFT 2, K-31-1):** D-4's hash-format cause has two codes (`400 invalid_request` for a hash
that does not decode or has the wrong width for a code the peer runs; `400
unsupported_content_hash_format` for a code it does not run), so an envelope with one of each failed
ONE cause with two codes and the answer depended on visiting order. This peer visited in a fixed
order (every `content_hash`, root first, then every `included` key) and answered whichever failed
first — a function of the bytes, but positional. Recorded as a candidate finding (F154).

**Ruled:** amendment DRAFT 3 D-12 — *"Across the hashes of one envelope, the cause answers `400
invalid_request` if any hash is malformed, and `400 unsupported_content_hash_format` otherwise."*

**Built:** `Model.envelopeOfCbor` classifies every hash (`hashForm`) and lets a malformed verdict win;
`hashForm` keeps §6.3 `put` step 1's per-hash order (an empty digest — the format byte alone — is
"does not decode", malformed whatever its code; an unsupported code at any non-empty length is
unsupported; `0x00` at the wrong width is malformed). Tests: `Amend3Spec` (D12a–c), plant →
red. Candidate oracle `session_amend_d12_malformed_hash_wins` PASS.

## A-HS-015: amendment DRAFT 3 D-10, D-11, D-13, D-14 — ruled and built (K-32-1)

The DRAFT 2-era inputs F151, F152 and F155 had no entry of their own here (they were found at the
reference and routed as F151–F155); recorded now as ruled and built, one line each:

- **D-10 (F151)** — `Peer.treeGet`: a core `get` with no `resource` checks the root with
  `check_path_permission` (`pathPermitted`) before the listing; denied → `403 capability_denied`.
  Three older rows (ReconcileSpec R6, Fold24Spec V2d/V3a — a root listing under no covering readable
  grant) moved `200 count 0` → `403`, re-pointed with the ruling cited.
- **D-11 (F152)** — `Wire.executeMistyped`: `resource.targets: []` and `request_id: ""` are member
  types (`400 invalid_request`). The `request_id: ""` refusal carries `request_id: ""` (the value it
  read, which is also D-8's value for a refusal that read none).
- **D-13 (F155 a)** — `Peer.connectStructureRefusal` refuses `audience` / `expires_at` beside
  `author` / `capability` at §4.7 step 4 (after `501`, `409`); `Wire.senderRefusal` refuses to send
  any of the four on a connect EXECUTE; `Peer.outboundDispatch`'s connect branch already sent it bare.
- **D-14 (F155 b)** — `Peer.dispatch` admission canonicalizes `exclude` entries too (`resourcePaths`).
  ~~**Open, small:** whether D-14 refuses only an entry that yields `NEVER_MATCH`, or any entry that
  is not a valid path (`a//b` in `exclude` was admitted).~~ **SETTLED by `0.8.3.29` F157 and
  post-0.8.3.29 DRAFT 2 D-16 — ruled and built (K-33-1, A-HS-016):** admission refuses an entry
  breaking §1.4's path rules (an empty segment included) as well as one yielding `NEVER_MATCH`.

## A-HS-016: `0.8.3.29` (F156, F157, F159) and post-0.8.3.29 DRAFT 2 — ruled and built (K-33-1, K-34, K-35-1)

Built against `0.8.3.29` (`ENTITY-CORE-PROTOCOL.md` sha256 `1804033a…`) plus DRAFT 2 of
`PROPOSAL-POST-0.8.3.29-A-SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-VERIFIES-AND-A-SCHEME-IS-NOT-A-SEGMENT`
(entity-core-protocol `dev` @ `d21c900`, not folded). Tests: `test/Post29Spec.hs`, one group per id,
every refused input beside an admitted one, every decoy in both orders; each fix planted → red.

- **F156** — `Capability.effectiveTargets`: an unmatchable caller exclude empties the set, first.
  Superseded in place: `ScopeAlgebraSpec`'s "fail-OPEN" row now asserts `([], True)`.
- **F157 / D-15 / D-16 / F164** — `Capability.resourceEntryAdmitted` (normalize, `pathRulesHold`,
  not `NEVER_MATCH`; no first-segment test) at `Peer.dispatch` admission; `Capability.pathRulesHold`
  (U+0000–U+001F, U+007F, `//`) called first by `validateAbsolutePath` and by the tree handler's
  `pathFlexOk`; `Capability.canonicalize` normalizes first (`entity://{p}/x` ≡ `/{p}/x`).
- **F159 / F160 items 1, 4, 5** — `Identity.signatureVerifies` is the one predicate; every check by a
  named signer over `included` calls it (request signature, every chain link, multi-sig constituents
  and their count, §4.6 session proof, §4.7, response signature). `findSignature` (first match by
  target — the chain link's, select-then-judge) and `findSignatureBySigner` are removed.
- **F160 items 3 / 6** — `Peer.verifyResponderFrame`: one `system/peer` candidate must derive the
  dialed peer_id, have a verifiable `key_type` and have signed the proof; the `Remote` recorded is that
  candidate. Two `system/peer` entities are not refused.
- **D-17** — `Peer.treePut`'s signature-slot refusal is `400 signature_path_conflict` (was `403
  permission_denied`); `Store.verifiesAtSlot` already compared `target`. Ingestion unchanged.
  Superseded in place: `SignatureSlotSpec`'s refused rows assert the new code.

**Judgment calls (recorded, not routed by this peer):**

1. **"Answered by scope" (F164) has two readings, and the check set accepts both.** §5.2's
   `check_resource_scope` calls `validate_absolute_path` on every CONCRETE target and fails closed, so
   by the pseudocode `targets: ["/not-a-peer-id/x"]` is always `403 capability_denied` — scope never
   lets it reach the tree. This peer's scope check had not called it (it relied on the tree handler's
   first-segment test, `400 invalid_path`, which F164 makes wrong). Built to the pseudocode: `403`.
   The candidate row `session_post29_f164_first_segment_not_tested` passed this peer at `404` (scope
   not calling it) and at `403`; it does not pin which. `OneFormSpec` (7)'s SHA-256-form resource
   target moved `400 invalid_path` → `403 capability_denied` for the same reason, re-pointed.
2. **Which entity §4.7 keeps where two candidates satisfy (keystone F170).** The text says the
   frame passes if any candidate satisfies all three; it does not say which entity is recorded. Both
   derive the dialed peer_id, which is what the session records; this peer keeps the first satisfying
   candidate in `included` order — whose own signature over the proof verified.
3. **D-17's last sentence (keystone F167)** — that ingestion of a carried signature whose slot holds a
   different verifying one also answers `400 signature_path_conflict` — is under query. Built the
   skip: a carried signature that cannot bind is not bound and refuses nothing (§3.5 "never
   displaced").
4. **§1.4 PD-2's "connect first"** has no site here: this peer originates a sub-dispatch only over the
   caller's live §6.11 reentry session (`dispatch-outbound`), never by dialing a new connection, and
   gates it with `checkOutboundSubDispatch` before sending. §4.0 C-5 (a frame spanning `DATA` bodies)
   holds: `Session.readPlain` reassembles; `SessionSpec` "a frame larger than one message spans DATA
   messages and reassembles".

## A-HS-017: post-0.8.3.30 C DRAFT 5 — built; four readings taken (2026-10-25)

Built: item 2 (no field compared at a pointer), 2a, 3a, 3c (`system/signature:keep`), 7 (the exact
Ed25519 set; `PostCSpec` SX runs all 11 `ed25519-strict` vectors) and 7a (`algorithm` removed).
Readings this peer took where the text leaves a degree of freedom:

1. **Item 2 vs item 2a in `included`.** Item 2 says a reader in `included` "finds candidates by
   `target` and `signer`"; item 2a says a candidate whose bytes verify under the expected key "is that
   signer's signature whatever its fields say". A relabel carried in `included` (signer field naming
   someone else, bytes the expected signer's) is found under the first and not under the second.
   Built the first (as the brief directs): `signatureVerifies` / `signatureIn` locate by both fields,
   then verify over the asked hash under the expected key. `PostCSpec` RR2c pins it (403).
2. **"No field is compared" at a pointer — is the entity's TYPE a field?** Built: no. Only the
   `signature` member is read; a non-`system/signature` entity whose `signature` bytes verify over H
   under B's key would count (only B's key makes such bytes). Nothing observable turns on it.
3. **`keep`'s refusal order** — unordered in the text. Built request-only checks first
   (shape → identity → key_type → bytes → held → pointer), PROVISIONAL pending arch's ruling.
4. **`keep` on a key_type the peer cannot verify** answers the text's `400 signature_unverified`;
   §1.5 would make it `unsupported_key_type`. PROVISIONAL (keystone has filed it).

Not built, by reading: the `keep-request` / `keep-result` type definitions are NOT published in the
type floor (the core floor stays at 54; item 3c's handler is required only of a peer that hosts a
handler that keeps a signature, so its types are not floor types). The built-in `system/capability`
and `system/handler` keep their own-grant tree:put over `/*/system/signature/*` for §6.5's
remaining bullet (persisting a presented chain's signatures); item 3c's SHOULD NOT is about grants
to *other* parties.

**M1 cohort agreement (2026-10-25).** The five M1 peers (go, haskell, ocaml, lean, swift) were built to DRAFT 5 independently and diverged on three readings the text does not settle explicitly; they now agree, each pinned by a unit test in every peer: **(D1)** at an invariant pointer the entity's `type` is a field and is not compared — an entity at `/{B}/system/signature/{hex(H)}` is B's signature over H iff its `signature` bytes verify over H under B's key, whatever its `type` (finding candidates in `included` still filters on type/target/signer); **(D2)** a keep whose `signature` member is not a map, or lacks any of `signer`, `target`, `signature` (bytes), is the input_type's shape failing → `400 invalid_params` (step a), never `signature_unverified`; **(D3)** `system/signature/keep-request` / `keep-result` are NOT published in the peer's type set — the §9.5 floor stays exactly 54 (the proposal does not amend §9.5). These are agreed readings, not text; a ruling from arch supersedes them. Here all three were already so in source; the pins are PostCSpec KP6 (D1), KP7 (D2:
`keepRequest` refuses a missing member as `invalid_params`), KP8 (D3).

## S5 finalization — every item tagged; nothing untagged

S5 publish gate: the ambiguity log is finalized — each item carries an owner + a
resolved/deferred/escalated status. **No NEW spec finding escalates from peer #8** (the 8th,
pure-functional/lazy corroboration peer): the peer-id §7.4→§1.5 reconciliation, the §4.6 401/403
boundary, and the §PR-8/§5.5a granter frame all landed consistent with the cohort against the
live oracle — an 8th independent corroboration, not a discovery.

| Item | Owner | Final status |
|---|---|---|
| **A-HS-001** pure `Either CodecError a`; IO exceptions edge-only | operator — local | **resolved** (Haskell idiom; stronger than OCaml `result` — no codec exception path at all) |
| **A-HS-002** lazy-eval / strictness in a byte-exact codec | operator — local | **resolved at S2** — purity ⇒ codec laziness-immune; one UTF-8 string-length trap; strictness = space-safety + determinism. Reusable lazy-language guidance recorded |
| **A-HS-003** STM + green-threads concurrency | operator — local | **resolved** — §7b gate 5/5 structural at S4 (3rd data-race-free store shape) |
| **A-HS-004** hspec vs tasty/HUnit | operator — local | **resolved** (hspec) |
| **A-HS-005** cabal offline mechanics | operator — local | **resolved** (warm-store + committed freeze + pinned index-state; re-proven sealed-offline at S5) |
| **A-HS-006** §7a/§7b GUIDE-carried, not in spec-data | research — track arch open-item | **resolved-in-peer** (picked up at S3/S4; arch open-item whether GUIDE-CONFORMANCE joins the snapshot — same as Swift A-SW-006) |
| **A-HS-007** Ed448 NATIVE via crypton — first native-full-agility peer | research — agility ledger | **resolved / data point** — confirmed live at S4 (`crypto_agility` PASS, no FFI, no opt-in sub-library) |
| **A-HS-008** agility decode-reject codes are peer/validate policy, not codec | operator — local | **resolved** (informational; layer placement) |
| **A-HS-009** §9.5 53-type render-from-model | operator — local | **RESOLVED at S4** (53/53 content_hash byte-identical to the Go vectors, first run) |
| **A-HS-010** entity-native dispatch evaluates minimal `compute/literal` | research — track arch (mirrors A-011/A-OC-010) | **recorded / deferred** — no longer gate-exercised after the §7a resolution; harmless, kept until Go drops it (no flag-day) |
| **A-HS-011** `--seed-policy <file>` JSON parse | operator — local | **recorded / deferred** — in-code builders are the floor; file-parse is the next increment (cohort-aligned) |
| **A-HS-012** transport deps pinned at index-state | operator — S11 re-pin audit | **recorded / deferred** — confirm `network 3.2.8.0` clears the 30-day floor at the next deliberate re-pin; index-state already bounds it |

**Escalated to architecture (carried, not blocking):** A-HS-006 (GUIDE-CONFORMANCE snapshot
question), A-HS-007 (cross-peer agility-availability ledger data point), A-HS-010 (the §7a/§10.1
`compute/literal` cleanup, mirrors A-011). All others are operator-local, resolved or a recorded
deferral. **No blocking items at S5 exit.**

## C DRAFTs 6 and 7 (2026-10-26) — built; unit-pinned, not yet measured against go `553f837`

**Built to the ruled text** (core `PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK` DRAFT 7; companion `PROPOSAL-A-READER-THAT-DOES-NOT-FIND-A-SIGNATURE-ASKS-FOR-IT-AND-THE-VERIFIER-IS-THE-SIGNER-S-KEY-TYPE` DRAFT 7), mirroring the go★ build's behaviour:

- **`keep`'s order is ruled (A-K40-2)** and is the order built at DRAFT 5 (`keepWith`, Peer.hs). **An unverifiable `key_type` → `400 unsupported_key_type` (A-K40-3)**, not `signature_unverified`. This peer advertises `key_types: ["ed25519"]` (hello and authenticate) and verifies Ed25519 only at the protocol layer. **Ed448 is NOT verified here**: crypton gives the codec native Ed448 primitives (A-HS-007, the `crypto_agility` codec corpus), but no protocol reader admits an `ed448` identity, so `keep` answers it `unsupported_key_type` like ML-DSA-65, SLH-DSA and any unknown code. Pinned by PostCSpec KP9 (ml-dsa-65, slh-dsa-sha2-128s, ed448, an unknown; control ed25519 → 200).
- **Held is a binding or a declared retention (A-K40-1)** — `Store.held`: bound at any path (one STM read of the tree), or `Store.retain`ed (a `TVar (Set ByteString)`). The one declared retention here is the chain a built-in handler stores (`persistAuthority`). Content-store presence is not held. *Retentions have no release; nothing here removes a stored chain.* Pinned by KP10 (bind, unbind, keep → 404 while T is still in the content store; control a second binding → 200); test fixtures that held T by `putEntity` now bind it at `test/held/{hex}`.
- **D3 is superseded by A-K40-8:** `keep-request` / `keep-result` ARE published beside the floor (`TypeDefs.signatureHandlerTypes`; 56 bound, `allTypes` stays 54). KP8 inverted in place.
- **The peer's own handlers keep through `keep` (DRAFT 7 item 3c):** `system/handler` and `system/capability` no longer hold `/*/system/signature/*`; `persistAuthority` and `register`'s grant signature go through `keepEntity` → `keepWith` (steps b–f) with the granter's identity. Only granter identities are stored (item 20); the leaf grantee's is not stored as a separate step. Rev14Spec B1 (declared scopes) and B5 (links retained, granters persisted) updated in place. **Residue:** an internal keep that refuses (it should not: `persistPlan` already located and verified each signature) stores nothing and is not reported — the caller's operation has already succeeded on the authority dispatch verified. `system/handler`'s first own grant is `*` excluding `system/*`, so unlike go★'s it does not reach `system/signature/…` locally either.
- **D1 and `identity` as carried (A-K40-6, A-K40-9)** were already built and are now the ruled text.

**A-K41-1 — `tree:put` with `entity` absent or null (§6.3), and what it answers — RULED by post-0.8.3.30 D DRAFT 2 item 2 (core `16cf700`, not yet folded).** §6.3: *"When `entity` is absent or null: removes the binding at the path."* This peer refused it with `400 unexpected_params "put: missing entity"` from its first build until 2026-10-26. *It used to read:* the text states neither the result of a removal nor the answer for an unbound path, built to the reference's reading and awaiting a ruling. **D DRAFT 2 now rules the order for a write and a removal alike:** after admission, the path check (§5.4, `403`) → the `expected_hash` precondition (§3.9, `409 hash_mismatch`) → for a removal, the binding test: bound → removed, `200`; unbound → `404 not_found`, nothing changes. The zero hash never removes: bound → `409`, unbound → `404`. **This peer was already built in that order** (`treePut`, Peer.hs: `pathPermitted` → `casOk` → `removeAt`, the delete and the binding test one STM transaction in `Store.unbindIfBound`), so item 2 is tests only. The result of a successful removal is now ruled by core 0.8.4.20 §6.3 *put's result* (`-M`): `200` with a `system/hash` `ZERO_HASH`, built 2026-12-21 (TR1 moved with it). *It used to read:* stays `system/tree/put-result {removed: true}` (the reference's shape; DRAFT 2 rules the status, not the body). **Pinned by** PostCSpec TR1 (absent and null) and DDraft2Spec PO1–PO6 (2026-11-01): removal of nothing → 404 with a bound control → 200 then `get` → 404; an unwritable removal → 403 bound and unbound; the zero `expected_hash` from a caller that may not write P → 403 ×4; a guessed hash → 403 ×4; a non-zero `expected_hash` on an unbound removal by a caller that may write → 409, not 404; the zero hash never removes. **PO2–PO4 run both unwritable shapes**, because only one of them reaches the order this item rules: a caller whose capability does not cover P is refused by `check_permission` at dispatch before `treePut` runs, so a CAS-before-path defect inside `put` is invisible to it; a caller whose capability covers P but whose path the tree's serve bound (`max_scope`, §6.3's `check_path_permission` second half) does not reach is refused inside `put`, which is what the plants hit.

**F195 — §5.2 `extract_peer` — BUILT to post-0.8.3.30 D DRAFT 2 item 1 (2026-11-01).** *It used to read* (v0.8.0 → 2026-11-01): the first segment of the normalized uri if `isPeerId`, else the LOCAL peer, so `entity://X/system/tree` with X not a peer_id was the local peer and a grant with no `peers` scope covered it, while `dispatch_path` refused the same uri `400 invalid_path`. **Now** `Cap.extractPeer` calls `Cap.dispatchPath` (§1.4: normalize → canonicalize → consume `validateAbsolutePath`), the ONE parser — the wire address gate was refactored to call it too — and answers `Cap.noPeer` (`"-no-peer-"`: `-` is outside Base58, so neither `isPeerId` nor `isCanonicalPeerIdT` holds) for a refused uri. `peersMatch` tests `isCanonicalPeerIdT target` first, so `NO_PEER` satisfies no grant under any `peers` scope, `*` included. **Call sites:** `checkPermissionDeclaring` (Dimension 4 — now DENY for a refused uri); the wire address gate (unchanged behaviour: it runs only after `dispatchPath` accepted the uri); `system/validate/dispatch-outbound`, which now answers a `target` `dispatchPath` refuses `400 invalid_path` and dispatches nothing, before the LOCAL → connection-remote rewrite, so a refused target is never re-aimed at the caller. *(Before, `entity://not-a-peer/system/validate/echo` was read as local and re-aimed at the caller; it was refused only because the mangled handler pattern `not-a-peer/system/validate/echo` fell outside this handler's narrow grant — `403`, not `400`.)* `checkOutboundSubDispatch` takes its target from that caller and is unchanged. `Wire.uriPeer` (the `audience` a sender stamps on its own EXECUTE) is not `extract_peer` and is unchanged. **No `check_grant_covers` here:** it is an extension pre-flight helper and this peer implements no extension; §4 row (b) is driven through `check_permission`, which shares its `extract_peer` and its scope loop. **Brief vs spec, recorded:** a uri starting `/` is already absolute under §5.4 `canonicalize`, so `/system/tree` is NOT peer-relative — its first segment `system` is refused and it is `NO_PEER`; `system/tree` is the peer-relative form and is local (DDraft2Spec EP2 pins both). **Pinned by** DDraft2Spec EP1–EP5 (local; peer-relative; another valid peer; `NO_PEER`, not a peer-id and not local; `check_permission` DENY under a grant with no `peers` scope, control ALLOW) and LiveSpec DX1–DX2 (live session: a refused target → `400 invalid_path`, and the next frame is the follow-up echo's answer, not a reentry EXECUTE; control `entity://{local}/…` → the reentry EXECUTE reaches the caller and its answer is relayed `200`). The target is `system/validate/echo`, not the row's `system/tree`, because dispatch-outbound's own grant is narrow by design and the control must be able to dispatch.

**Plant (2026-10-26):** `Store.held` reading the content store, and removal answering the old `400 unexpected_params` → exactly KP10 and TR1 red (`1049 examples, 2 failures`); restored → `1049 examples, 0 failures`.

**Plants (2026-11-01, D DRAFT 2), each against the full `conformance` suite, then restored:** EP-old (the v0.8.0 `extractPeer`) → EP2, EP4, EP5 red · DX-guard (dispatch-outbound's `dispatchPath` test dropped) → DX1 red (`403`) · both together → EP2, EP4, EP5, DX1 red · PO-cas (`expected_hash` before the path check) → PO3, PO4 red, on the serve-bound shape only (`409` leaks for bound P) · PO-ord (the binding test before the path check) → PO2, PO3, PO5 red · PO-bt (an unbound removal answers `200 removed:false`) → PO1, PO6, TR1 red · PO-bt2 (a removal skips the precondition) → PO5, PO6 red. Nothing outside the named rows reddened under any plant. Restored → `1062 examples, 0 failures` (was 1049).

## K-C-15 (2026-11-03) — post-0.8.3.30 C DRAFT 10 item 3c, D DRAFT 3 item 2, and §6.2's register pattern — built (core `eed0a1d`, not yet folded)

**F199 — a core retention ends when the authority it serves is no longer bound (C DRAFT 10 item 3c).** *It used to read* (C DRAFTs 6–9, until 2026-11-03): `Store.retain` added to a flat set with no release, so every re-registration grew what the peer held and what `keep` accepted over it. **Now** `stRetained` is target → owners: each link `register` / `configure` persists is retained against the entity whose binding it serves (the handler grant at `system/capability/grants/{pattern}`, or the policy entry), and `Store.held h` is true iff `h` is bound at some path or some owner of `h` is. `unregister`, the entry's removal (a plain unbind), and a replacing `register` / `configure` all release with no hook; a replacement whose chain holds the same link retains it again under the new owner, so it releases nothing of it (per target). `retain` prunes owners bound nowhere, never the owner it is recording (bound only afterwards). **Order:** the old `persistAuthority` (retain and keep in one pass, before the owner was bound) is split into `retainAuthority` → bind the owner → `keepAuthoritySigs`, because `keep` refuses a target that is not held and a link retained for an owner not yet bound is not held. **Reading taken:** the owner is the content hash of the bound entity, so a replacement by a byte-identical grant or entry is the same owner (nothing to release); KC15Spec's controls therefore replace with *different* content (a different `requested_scope`, different `grants`).

**F200 — `put`'s order (D DRAFT 3 item 2).** A-K41-1 above records D DRAFT 2's *"after admission, the path check …"*, which this peer had built as admission-last. **Now** `treePut` runs the path check (`403`), then for a write `admitPut` (structure, then hash: `400 invalid_request` / `400 hash_mismatch` …), then `expected_hash` (`409 hash_mismatch`), then for a removal the binding test (`404`). Before: admission ran after the precondition, so a tampered entity with a stale `expected_hash` answered `409`.

**§6.2 register / unregister pattern.** *It used to read:* a raw `system/handler/` prefix test on `resource.targets[0]` as sent (`resourceTarget`, now deleted), so `/{local}/system/handler/x` and `entity://{local}/system/handler/x` answered `400 invalid_resource`, and a second target was silently ignored. **Now** `registerPattern` reads `effective_targets(EXECUTE.resource, local_peer_id)[0]` (`Cap.effectiveTargets`), canonicalizes it, and requires the `/{local}/system/handler/` prefix; another peer's namespace is `400 invalid_resource`. **Open, not built (parity with go's `registerPattern`):** §6.2 (ENTITY-CORE-PROTOCOL.md v0.8.3.29, the register/unregister *"Resource carries the install path"* paragraph) also says *zero* effective targets → `400 path_required` and a single pattern target → `400 malformed_resource`; this peer, like go, answers `ambiguous_resource` for every count other than one and has no pattern arm here.

**Pinned by** KC15Spec RT1–RT6, PO1–PO2, RP1. **Plants (2026-11-03), each in a scratch copy against the full `conformance` suite after an unplanted copy ran `1071 examples, 0 failures`:** P1 (`held` ignores whether an owner is bound) → RT1, RT2, RT4, RT5 · P2 (`retain` prunes the owner it is recording) → RT1, RT3, RT4, RT6 and Rev14Spec B5's two `[RED]` rows · P3 (admission after the precondition) → PO1 · P4 (admission before the path check) → PO2 · P5 (the raw prefix test) → RP1. Nothing outside the named rows reddened. Suite `1062 → 1071`, floor raised.


## M1, 2026-11-19 — core post-0.8.3.33 -I DRAFT 1 (amended 2026-11-17) and -K DRAFT 2 + §11.1 built; EXTENSION-DURABILITY retired

**Built.** -I: the presented-authority arm of §1.4 PD-2 judges provenance only (`Cap.presentedProvenance`;
`Cap.targetMintedPeersRelaxation` relaxes Dimension 4 to the target, and to nothing else). -K: issuance
records written before a root leaves (`Peer.recordIssued`, at `mintGrantFor` — authenticate, renew and the
initiator's own `authenticate.grant` — at `mintBounded` for `request`, at `installBootstrapHandler` and at
`createPeer` for the L0 owner capability), root trust reading them with the DRAFT 2 marker pin
(`Cap.verifyChain`'s `recordVerdict`), every record or marker read failure `500 storage_error`
(`Cap.ChainStorageError`), revoke unbinding nothing, the SHOULD sweep (`Peer.sweepIssuedRecords`), §11.1's
listing (`Store.tryListing`), K8's unbind (`Store.tryUnbindIfBound`) and K7's halting consumers
(`Store.registerTreeConsumerHalting`, 207 from `treePut`). The store is in-memory `TVar` maps and cannot fail
on its own; every failure arm is driven through the test-only fault seam (`Store.Faults`, `noFaults` in
production). EXTENSION-DURABILITY: `durability_request` / `durability` are no longer declared on
`system/protocol/execute{,/response}` (`TypeDefs`), and nothing ever read them. **Pinned by** KDraft2Spec
(K3a–K3h, K2a–K2f, K4a, R1–R2, L1, U1, C1–C2, S1–S3, W1–W3, D1) and IDraft1Spec (I0–I5, N1–N6); IllTypedScopeSpec
R2-relaxation and Fold24Spec V4a re-pointed to -I. **Plant:** the marker pin removed → exactly K2c and K2e red;
restored → green. Suite `1077 → 1117`.

**A-HS-K-1 — which handler grants K3 records.** -K §7's §5.1 text: *"The handler grants the peer mints for
itself (§6.8) are roots of this kind."* — and the by-subject sentence it hangs from: *"Every root whose granter
is the local peer ... and which the peer would honor if presented to it"*. The grant `register` mints carries
`minted_under`, and a presented link carrying `minted_under` is refused `403 capability_denied` (§5.2 step 3,
C-10), so this peer never honors it presented. Recording it also keeps it BOUND after `unregister` (*"a record
holds its token"*), and C DRAFT 10 item 3c ends a retention only when its owner is bound nowhere — so every link
of the registrant's chain stayed retained for ever (measured: KC15Spec RT1/RT2 red). **Reading taken:** the
registered handler grant is NOT recorded (the qualifier decides); the built-in handlers' grants (no
`minted_under`, grantee this peer) ARE. Route: does §6.8's "handler grants" in K3 mean the grants a peer
PRESENTS (NETWORK self-execute), or every handler grant?

**A-HS-K-2 — *"After `expires_at + S` a record decides nothing"* (-K §3.2, and §5.1's SHOULD).** It decides one
thing: K2 puts the record check at the CHAIN step, ahead of validity, so an expired root WITH its record answers
`403 capability_expired` (after scope) and WITHOUT it `403 capability_denied`; and `expires_at + S` is exactly the
instant the root first reads as expired (§5.5's predicate). A sweep at `+ S` therefore turns every expired-root
answer into `capability_denied` as soon as another mint runs. **Reading taken:** sweep at `expires_at + S_MAX`
(300 s) — still "after", so the SHOULD is met — and W3 pins that a just-expired root keeps answering
`capability_expired`. Route: the sentence, or the order.

**A-HS-K-3 — the 207 body (K7).** §3.3's 207 row points at SYSTEM-COMPOSITION §2.7A's
`system/tree/partial-result`, which is not in the vendored snapshot, and -K §7's §6.10 text says the write
answers 207 *"naming the consumer that halted"* without naming a field. **Reading taken:**
`system/tree/partial-result {hash?, halted: [name]}` — this peer's shape, not a claim about §2.7A.

**A-HS-K-4 — what "the chain verifies" keeps on -I's arm.** -I §5: *"The capability chain verifies (§5.5) ...
The sender MUST NOT refuse a credential that passes them on its own handlers, operations, peers or resources,
its expiry, or its revocation"*. §5.5's walk also carries validity. **Reading taken:** signatures, linkage, the
attenuation walk (`grant_subset`, so an unreadable CHILD link still fails, as -I §6 says), `delegation_caveats`
readability and `minted_under` stay; the validity verdicts expired AND not-yet-valid are the target's (accepted);
a present-but-unrepresentable temporal field stays a refusal (CAP-6a malformation, not "its expiry"). Not-yet-
valid and malformed are not named by -I either way.

**A-HS-K-5 — the pin answers at a different step than revocation does.** With its record, a revoked root is
refused `capability_revoked` only AFTER scope (§5.2's one order: out of scope and revoked is
`capability_denied`); with its record dropped, the pin answers `capability_revoked` AT THE CHAIN STEP (-K §7's
`verify_capability_chain` text, and its §6.5 insertion). So an out-of-scope revoked root answers
`capability_denied` with its record and `capability_revoked` without it. Built as written; not routed as a
defect, recorded so the asymmetry is not rediscovered.

**A-HS-K-6 — a failed record write at `authenticate`.** -K: *"the operation fails ... and delivers nothing"*.
**Reading taken:** the authenticate answers 500/507 and the session is NOT established (KDraft2Spec K3g); on the
initiator's side, where `grant` is optional in authenticate, the grant is omitted rather than the dial failed.

**Note (not an ambiguity) — same bytes, one record.** `handshakeMint` mints byte-identical tokens for one key in
one millisecond (its revocation step-back is unchanged); a record dropped for such a token is re-written by the
next identical mint. -K §3.2 accepts this (*"a peer that means two grants to end separately mints them
distinct"*); this peer has no road that needs two to end separately.

## 2026-11-27 — core `.34`–`.39` (spec-data `v0.8.3.38` and `v0.8.3.39`), ported from the go peer's build

Built from the spec text, with go's two commits as the reference for what changed. Unit gate only
(`run-s2.sh`, 1140 examples); not measured against any oracle here.

- **A-HS-K-2 — RESOLVED by `.34`.** The record is §5.2 step 4b, after validity and revocation, so a swept record
  no longer moves an expired root's answer. The sweep keeps its `+ S_MAX` threshold (still "after").
- **A-HS-K-5 — RESOLVED by `.34`.** The pin is gone: revocation answers first, so an out-of-scope revoked root is
  `capability_denied` with or without its record (Fold0838Spec RS2).
- **The handshake step-back is now unreachable.** Every mint carries a 16-byte `nonce`, so the same-millisecond
  byte-identical mint the note above describes cannot happen; `handshakeMintCapped` keeps the step-back as a guard.
- **`.37` §1.4 read as `-37-A`, which `.39` folds.** At the sender `max_delegation_ttl` is the link's own
  `expires_at − created_at`; expiry, `not_before` and a forward-dated `created_at` were already accepted there
  (`presentedProvenance` admits `ChainExpired` and `ChainNotYetValid`), so the caveat was the one clock read left.
- **`reentry_ancestors` is checked as an array of entities, not of `system/capability/token`s.** GUIDE §7a.1 says
  "capability entities"; go accepts any entity, and so does this peer. A non-token ancestor fails the chain walk.
- **-P's dialing end is a source read, not a measurement.** `mintGrantFor` serves authenticate, renew and the
  dialer's grant, so all three revoke by the one rule. When the replaced token's marker fails at the DIALER, the
  authenticate goes out without `grant` (as for a failed record, A-HS-K-6), rather than failing the dial.
- **-L (`.35`) changed no code here — a source read, not a census.** `tree:put` binds only the entity its params
  carry, and a remote `keep` already answers only for the entity bound at a path the caller may `get` (X-2,
  `remoteKeep`). No other road found that follows a request-named hash.

## 2026-12-02 — core `-42-A` DRAFT 3 P4 (not yet folded): (g) counts to the end of the first `authenticate`

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED` DRAFT 3
(protocol `dev` @ `de21f4c`), read against `0.8.4`. Measured first with `tools/a42-probe` at oracle `8f2aefec`: every
`-42-A` §4 row already held here **except P4-a and P4-b with the `authenticate` and the next frame in one transport
message**, where the session ended before the `authenticate` was answered (the same at all five M1 peers and at go's
reference). Cohort write-up: `protocol-generator/shared/lifecycle/SWEEP-RECIPE-0.8.4-to-proposal-post-42-A-draft3.md`.

- **Was:** `limitStream` (`Session.hs`) and `Tls.tlsServerCounted` hard-cut any raw read that would pass the bound,
  through the first frame. **Now:** `readFirstFrame` (`Transport.hs`) lifts the cut after the exchange, keeps counting,
  and judges (g) when the frame is complete as everything received minus what lies past its end (`Stream`'s new
  `stHeld`, the TLS record's unread bytes, ecs's 16-byte tag). At most one message is read past the bound.
- **Tests:** `test/PipelinedAuthSpec.hs` — P4-a, P4-b and the control P4-g, each ×ecs/tls13/plain. Red before
  (6 failures: P4-a, P4-b ×3); plant (no bound on the first frame) turns P4-g red ×3. `run-s2.sh` 1156 examples ·
  0 failures · 0 pending (floor 1147).
- **Readings taken:** ecs counts to the frame's last byte; tls13 counts record overhead at the socket (high by a few
  dozen bytes, never low); the count applies to whatever the first frame is.
- **Also fixed here, not P4:** `test/Smoke.hs` (`run-s3.sh`) was 11/24 since `938afd6f`: it renewed and kept
  presenting authenticate's token, which `.38` -P revokes. It now adopts renew's grant: 25/25.

## 2026-12-02 — core `-42-A` DRAFT 5 (not yet folded): what P4 counts, holds and drains

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED`
DRAFT 5, §2's §4.2 bullet and §4.10(g) edit, over the DRAFT 3 build above. Go's DRAFT 5 oracle had P4-c failing here
on `ecs` (the peer answered 200) and passing on `tls13`.

- **K-02b-2 (count) — fixed.** `readFirstFrame` (`Transport.hs`) no longer subtracts ecs's 16-byte tag
  (`Session.chanTrailer`, removed): (g) counts through the end of the message carrying the frame's last byte, less
  what lies past the frame end. tls13 already counted that way (the whole record at the socket, less the plaintext past
  the end), which is why it passed; plain has nothing after the body.
- **K-02b-3 (hold) — fixed on tls13; ecs and plain held already.** Over tls13 the first frame was read a whole clear
  `len16 ‖ type ‖ body` message at a time, which spans records, so up to ~48 KiB of records past the one carrying the
  end were read before deciding. Now `Session.pullUnit` takes ONE record at a time (`Stream.stRecvSome`) and a DATA
  message may be left part-taken (`cPartial`, finished by `recvMsg`). ecs and plain read exactly one message.
- **K-02b-4 (drain) — fixed.** The drain after a refused authenticate read whole frames (holding up to 16 MiB each), and
  a frame header past `maxFrame` ended it, closing with input unread. It now discards transport messages until CLOSE,
  the end, a malformed message, or `drainDeadlineMs` (30 s). (g) was already lifted for it.
- **Obligations 4 and 5 — held already.** Every pre-establishment exit except the refusal path is `hangUp` (socket
  close, no CLOSE); behind any refused authenticate, the receive-boundary ones included, the drain answers nothing.
- **Tests:** `test/Draft5P4Spec.hs`, 19 examples. Before the fix 7 were red (P4-c ecs ×2, K-02b-3 tls13 ×2, K-02b-4 ×3);
  plants D5-1/2/3 turn the same 7 red. `run-s2.sh` 1175 · 0 failures · 0 pending (floor 1147).
- **Readings taken (may go back to arch):** (1) under tls13 "the transport message" is the TLS RECORD, though
  `ENTITY-CHANNEL-TLS13.md` §3 names `len16 ‖ type ‖ body` as the transport message (it has nothing after its body;
  P4-c says tls13 is drivable only because the record has). (2) A later clear message's `len16 ‖ type` sitting in that
  record after the frame end is NOT counted, read as part of "later frames' bytes" — the other reading counts it
  (3 bytes; P4-c, with nothing pipelined, cannot tell them apart). (3) A TLS alert the stack sends on a record error
  before establishment is read as the transport ending, not as a byte §4.2 forbids.
- **Test-harness finding:** `readFrameW`'s timeout is swallowed by the streams' `try @SomeException`, so a read that
  times out returns `GotEof`; a "no byte" asserted through it alone can pass against a peer that never closes. The new
  rows check readability of the socket first (`nextAfterQuiet`).

## 2026-12-02 — core `-42-A` DRAFT 6 (not yet folded): the unit read whole, CLOSE-first, the drain's ends, P7

**Built to** `PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED`
DRAFT 6 (§2's §4.0 edits, §4.2 bullet, §4.10(f)/(g), §2a), over the DRAFT 5 build above. Go's DRAFT 6 oracle was
already 92/92 `ecs` and 89/89 `tls13` here before any change: every fix below is wire-invisible to it.

- **K-02c-1/K-02c-2 (count, hold) — held already.** DRAFT 5's reading (2) above is DRAFT 6's text: under tls13 the
  unit is the record, and a later message's `len16 ‖ type`, or a whole CLOSE, in it is given back (`readFirstFrame`
  subtracts `stHeld`). Now tested: P+95 = 65,536 with a later header in the record → read.
- **Obligation 2 (CLOSE-first) — fixed.** The CLOSE was left to `beginClose`'s forked thread while the drain began at
  once; with the initiator's CLOSE already waiting behind the authenticate, the drain and the transport ended before
  that thread ran: 401, then a bare end, 20/20 on every binding. `serveConnectionOn` now writes CLOSE before the drain
  reads. (The oracle's P4-b / P1-e send their CLOSE only after reading ours, so they never saw it.)
- **K-02c-3 (the drain's ends) — (v) fixed; (i)–(iv) held.** The (e) ticket was released at the decision, so a
  draining session did not count toward (e) and (e) could not drop it; it is now held through the drain. Drain
  deadline `Peer.drainDeadlineMs` = 30 s.
- **Obligation 4 ((f) met at the decision) — held.** The (f) `timeout` wraps the exchange through the decision only.
- **P7-a — held.** A CLOSE before the authenticate reads as `FrClosed` → `hangUp`, no byte.
- **Tests:** `test/Draft6Spec.hs`, 25 examples; red before the fix: O2 ×3, K-02c-3 (v) ×3. Plants D6-1, D6-3, D6-4,
  D6-6, D6-7 each turn their named rows red.
- **Reading taken (may go back to arch):** P7's *"a CLOSE before the responder's first frame likewise"*: this
  responder writes its first frame (`hello`) without reading, so a CLOSE the initiator sent before reading it is
  read only after the hello is out; the hello is read as sent unasked, not as an answer, and nothing follows it.

## 2026-12-02 — K-02d-1: the drain deadline runs from the decision (keystone's reading of -42-A DRAFT 6 §4.2)

- **Reading (ours; the peer declares its drain deadline, so when it starts is ours to declare):** after a refused first
  `authenticate`, `drainDeadlineMs` (30 s) runs FROM THE DECISION and bounds, as one budget, the coded refusal's write,
  the responder's CLOSE's write and the drain; it is not restarted when the drain begins. (f) still ends at the decision.
- **Fixed.** `Transport.serveConnectionOn` wrote the refusal inside the (f) `timeout`, the CLOSE under no deadline, and
  started the drain deadline at the drain. `preAuth` now returns the decided answer unwritten (`decideExecute`), (f)
  ends at the decision, and one `timeout drainDeadlineMs` wraps answer, CLOSE and drain. The accepted answer is
  written after (f), under no pre-establishment bound (as ocaml: accepted -> none). CLOSE-first, the drain's closed
  list of ends and P7-a unchanged (Draft6Spec's 25 earlier rows still green).
- **Test seams** (production never writes them): `Transport.drainDeadlineRef`, `Transport.afterDecisionHook`.
- **Tests:** `test/Draft6Spec.hs` +6, (K-02d-1 a) a stall past the deadline after the decision ends the session at it
  with no byte, (K-02d-1 b) a 1 s stall under a 1.5 s deadline leaves the drain 0.5 s; per binding. Red x6 before
  (GotTimeout), green after. `run-s2.sh` floor 1147 -> 1153.

## 2026-12-09 — the M1 re-pin core `0.8.4.11 → 0.8.4.13`: readings taken where the text did not decide

Built: -K K1 (§5.7, the carrier admitted; its caveats read when a link is delegated from it), -K K2 (§5.2 *The
order*'s four passes, M3 in the structural pass), -J (§3.7 / §6.1 step 2 / §6.2: `expression` recorded at register,
dispatch runs only it), -I (§6.8 `open_connection_only`, §6.12 `no_open_connection`), and the oracle-driven rows
(member types' presence, revoke's other zero spellings, `NEVER_MATCH` at mint, §7.3 *One encoding*, the author's
deadline before every chain refusal, the oversize frame on an established session). Tests: `test/Repin0813Spec.hs`,
LiveSpec's -I block. Readings (ours, each fail-closed, each for arch to overrule):

- **-I, the gate order.** A marked dispatch-outbound runs §1.4's PD-2 authorization first (`403 capability_denied`),
  then looks for an open session (`503 no_open_connection`). §6.8 does not order the two.
- **-I, the scaffold field.** `open_connection_only` other than a boolean in dispatch-outbound's params is
  `400 invalid_params`, nothing sent (the field is in no authored contract; reading it as absent would widen).
- **-I, "a session already established with the target, in either direction".** The serving session when its
  authenticated peer is the target, else any established session in the peer's in-memory index
  (`peerOpenSessions`, kept by `recordConnection`) whose peer is the target and whose outbound seam is up. Target
  ids compare as text: a non-canonical spelling matches no session (`no_open_connection`). A closing session is
  still established; a send on it answers `503 session_closing`, as any send does.
- **-J, the order inside dispatch.** A bound expression whose hash is not the recorded one is `403
  permission_denied` even when its kind is one this peer cannot evaluate (`501`): step 2 precedes evaluation.
- **`NEVER_MATCH` at mint (§5.4).** At `request` / `delegate`, after the readability (`400 invalid_request`) and
  the `peers`-form refusals, before the subset bound (`403`). `configure` is not given the rule: §5.4 names
  `request` / `delegate` as the authoring surfaces.
- **revoke's token (§1.2, §5.2).** Every token that does not decode or has a wrong width is `400 invalid_params`,
  not only the zero spellings; `ZERO_HASH` itself keeps `400 unexpected_params` (-C Am. 5 row 59, not folded); a
  well-formed token under a format this peer does not run still writes its marker (`200`), unchanged.
- **§4.11, the oversize frame.** After establishment the declared body is skipped and the session continues
  whether or not anything is in flight (the text permits closing only after establishing nothing admitted is
  outstanding; this peer's in-flight count drops at its own write, which is not the caller's view).

## 2026-12-10 — the M1 re-pin core `0.8.4.13 → 0.8.4.15`: readings taken where the text did not decide

Built: core -L (folded at `0.8.4.14`: §1.5 *Where this binds*, §5.2 step 2 and *The order*, §5.5 per link and
multi-granter, §5.2 *How deep member types goes*, §4.7 step 1a, §4.11's pre-admission row); -O (`0.8.4.15`)
removed -I, so the three -I readings of the 2026-12-09 entry above are WITHDRAWN with the mode (nothing replaces
them); and dispatch-outbound to a third peer (keystone decision, 2026-12-10, with the lead's addendum). Tests:
`test/Repin0815Spec.hs`, LiveSpec's third-peer block (D1-D5, R1). Readings (ours, each for arch to overrule):

- **A-HS-0815-1 — `verifies_key_type` of an absent or non-text `key_type`.** §1.5 names a Reserved or unlisted
  STRING; the §5.2 / §5.5 pseudocode tests `author.data.key_type` (resp. the granter's) as it stands. We read an
  absent or non-text `key_type` as one the peer does not verify: the author's is `400 unsupported_key_type` at the
  signature step, a single-sig granter's the same at its link, a multi-granter signer's is not counted. (The
  alternatives, `401` as an identity that cannot sign, or `400 invalid_request` as a malformed `system/peer`, have
  no step in the order to sit at.) Row (KA4).
- **A-HS-0815-2 — "named, at that link".** The granter's refusal is the code `unsupported_key_type` with a message
  saying a link's granter is unverifiable; the link is not identified by hash in the result. The text does not say
  what names it.
- **A-HS-0815-3 — what "every member is well-typed" covers for `params`.** A `params` whose `type` is absent or
  empty, or whose `data` is absent, or whose `content_hash` does not decode, is `400 invalid_request` even when its
  `content_hash` is under an unrun format (malformed wins, row (PF2)). "Unrun" is §5.2's `unsupported_format`:
  decodes, not `ZERO_HASH`, code not `0x00` (this peer's only format). The rule is judged at admission, so it binds
  every EXECUTE on an established session (`connect:renew` included) and `authenticate`'s place before
  establishment.
- **A-HS-0815-4 — dispatch-outbound to a third peer, the profile.** Read from this peer's own tree at
  `system/peer/transport/{h}/{profile-id}`, `{h}` the hex of P's identity entity hash, recovered from an
  identity-form Ed25519 `peer_id` (any other form has no profile here: `503`). Only `system/peer/transport/tcp` is
  dialed. A profile missing any of EXTENSION-NETWORK §6.5.1's seven required members or with one of the wrong type,
  whose `transport_type` is not `tcp`, whose `endpoint.url` is not `tcp://host:port`, whose `channel` is not one of
  `ecs` / `tls13` / `plain` (absent = `ecs`), or whose `priority` is not an unsigned integer is SKIPPED, never
  repaired. The inner `peer_id` is required but not compared with P (§6.5.1a D7: "self-description and is not
  evidence"); §4.7's initiator check is what proves who answers. Order `(priority asc, profile-id lex)`, `primary`
  unset = 0, else 100.
- **A-HS-0815-5 — dispatch-outbound to a third peer, the codes and the clock.** No profile, no dialer, or no
  establishment over every profile (refused, timed out, a responder proving another peer, any §4.7 check) is
  `503 service_unavailable` with a message saying which; the text names no code for a failed establishment. The
  establishment runs under the dial's own §4.10(i) bound (10 s); `deadline_ms` bounds the EXECUTE only, from its
  send, as on the reentry path. A target naming this peer's own id rides the reentry path, as a peer-relative one
  does (unchanged).
- **A-HS-0815-6 — the dialed session after the response (lead's addendum).** Left open and served by this peer's
  dispatch chain (§4.1), ended when the remote closes or the peer stops; never pooled for a later dispatch-outbound
  (each third-peer dispatch dials). A failed establishment keeps nothing.
- **A-HS-0815-7 — `resource` on the outbound EXECUTE (lead's addendum).** Not sent, on either path: the
  `system/handler/{pattern}` target is this peer's own §1.4 gate input. (BEFORE: sent, and a target whose credential
  names only the handler refused it `403`.)
