# entity-core-protocol-java — Spec Ambiguity Log

> Discipline: every guess goes here; no silent guesses. Items escalate to
> architecture/research via `research/stewardship/`. Java is peer #7 — the
> MAINSTREAM OO/static idiom (classes + interfaces, checked exceptions, JVM
> threading, a vendor-curated stdlib). Its idiom axes are largely SATURATED by the
> prior peers, so the expected spec-refinement yield is small — but any NEW finding
> a mainstream stack surfaces is HIGH-signal (a defect the most-deployed enterprise
> language hits is one almost everyone hits). Entries prefixed `A-JAVA-` to
> namespace from the C#/TS/OCaml/Elixir/Zig/CL logs.
>
> Phase coverage: **S1 (profile)** · **S2 (codec)** · **S3 (peer)** · **S4 (conformance)** ·
> **S5 (publish) — FINALIZED**. Every item below is resolved-in-peer and owner-routed; none
> block release. The arch-bound items (⚑) are consolidated for the escalation bundle in
> `status/ARCHITECTURE-REVIEW.md` Part D. S5 finalization summary at the foot of this file.

---

## A-JAVA-001: spec-data snapshot stops at v7.72 while spec HEAD is v7.74 (folded) — corroborates A-CL-001

**V7 section:** repo-wide (snapshot vs HEAD), not a single section.
**Profile field:** `[spec].v7_version_pinned` / `codec_corpus`.
**Your guess:** Derive the profile + codec from `spec-data/v7.72` (the latest
snapshot) and the `test-vectors/ecf-conformance` corpus (byte-identical encoding spec
v7.71→v7.72, SHA-verified upstream per the cohort). The v7.73 (nonce-echo §4.6) and
v7.74 (register/outbound/emit/owner-cap §6.13/§6.9a + §7a conformance handlers)
folds are **peer-layer** (S3+), not codec — so S1/S2 are unaffected. Resync the peer
layer to the v7.74 surface at S3, mirroring the cohort builds.
**Rationale:** Same posture every prior peer took (A-CL-001, A-ELX-001, A-OC-S3
resyncs). The codec scope is clean at the snapshot; the peer-layer skew is real but
does not block S1/S2.
**Escalation:** **research/arch** — the v7.73/v7.74 spec-data snapshot is still
missing; the keystone needs a SHA-pinned snapshot at HEAD so the S3 peer-layer build
traces to a pinned spec copy rather than to sibling peers. Corroborates A-CL-001 (now
the second cohort to re-flag the same provenance gap). NON-blocking for S1/S2.

---

## A-JAVA-002: Ed448 — JDK SunEC native (default) vs BouncyCastle opt-in cross-check; raw-key spike at S2

**V7 section:** §1.5 (key_type registry, `ed448` `0x02` validated, v7.67 seed table);
agility corpus `KEY-TYPE-ED448-1`, `HASH-FORMAT-SHA-384-1`, `MATRIX-M2/M3/M6`.
**Profile field:** `[codec].ed448_library`.
**Your guess:** Source Ed448 (and Ed25519, SHA-256/384) **natively from the JDK
SunEC provider** by default — `Signature("Ed448")`, `NamedParameterSpec.ED448`,
`MessageDigest("SHA-384")` — no FFI, no opt-in sub-library, no hybrid. The §9.1
floor (Ed25519 + SHA-256) AND the agility higher bar (Ed448 + SHA-384) are both
reachable from the default build with ZERO third-party dependency. **BouncyCastle
(`bcprov-jdk18on` 1.80) is the OPT-IN agility cross-check / fallback ONLY**; the core
build stays BouncyCastle-FREE.
**Rationale + the headline.** This is the **crypto-axis finding for Java**: the JDK
is the first peer whose vendor-curated stdlib closes the FULL agility bar natively —
the contrast with OCaml (A-OC-002, C-ABI Ed448) and Zig (A-ZIG-002, flat gap), and
the company of CL (pure-Lisp ironclad) and Elixir (OTP NIF) but via a third
mechanism (vendor stdlib provider). Java is ALSO the first peer where the SAME
ecosystem offers BOTH a native-stdlib agility path AND an independent managed
cross-check (BouncyCastle, the C# A-009 precedent) — so the agility corpus gets a
free byte-equality cross-check at no runtime-dependency cost. **The S2 spike** (why
this is logged, not just decided): the JDK exposes EdEC keys as an
(x-sign-bit, y-coordinate) point, NOT a raw byte string — so the raw 32-byte
(Ed25519) / 57-byte (Ed448) public-key extraction (for the §1.5 identity-multihash
peer_id) and raw-seed key construction need explicit encoding handling that must be
verified against an RFC-8032 KAT before trust. If a SunEC Ed448 edge bites
(raw-key encoding, a stripped-JDK provider-availability quirk), fall back to
BouncyCastle for the agility corpus (the route is pre-pinned).
**Escalation:** operator/research — local crypto-source decision; the agility-axis
data point (vendor-stdlib-closes-the-bar + native cross-check available) goes in the
cross-peer architectural review ledger. NON-blocking for the §9.1 codec floor (which
is Ed25519 + SHA-256, both unambiguously JDK-native).

**RESOLVED AT S2.** Decision: **SunEC for sign/verify (both curves, core, zero-dep);
native derivation for the raw public key; BouncyCastle stays opt-in/test-scope.** The
S2 spike confirmed SunEC Ed25519 (RFC-8032 TEST-1 sig byte-equal) and Ed448 (agility
KAT sig byte-equal), and the `BouncyCastleCrossCheckTest` shows SunEC's Ed448 signature
== BC's and the native pubkey == BC's, byte-for-byte. The CORE build is BouncyCastle-
free. The S1 bet ("SunEC closes the FULL agility bar natively") is TRUE for sign/verify
but the raw-PUBLIC-KEY half has a JDK gap — split out as **A-JAVA-007** below. The
§9.1 floor + the agility signature primitive are zero-dep native; A-JAVA-002 is closed.

---

## A-JAVA-003: Concurrency model — JVM threads + JDK 21 virtual threads (idiom decision, validated at S3)

**V7 section:** §4.8 / §6.11 / §6.12 (N6/N7 — inbound concurrent with outbound;
reentrant transport + request_id demux; §6.11 reentry over the inbound connection).
**Profile field:** `[async].style` = `threaded`.
**Your guess:** Use **one thread per connection** (`java.lang.Thread`, carried on
**JDK 21 virtual threads** — Project Loom, JEP 444 GA in 21) plus a
`ConcurrentHashMap<requestId, CompletableFuture>` correlation table. The public
surface is blocking + a `CompletableFuture<T>` async variant. No third-party
dependency (`java.util.concurrent` is stdlib).
**Rationale:** The Java analogue of the C#-`Task` / TS-`Promise` / OCaml-`eio` /
Elixir-processes / Zig-`std.Thread` / CL-`sb-thread` fork; for a `--profile core`
peer the N6/N7 invariants are met by one-thread-per-connection without structured-
concurrency machinery, exactly the shape OCaml/Zig/CL arrived at with stdlib threads
(A-OC-003-revised). The Java-21-specific note: virtual threads make
thread-per-connection cheap — the model other peers justified against thread cost is
the *recommended* model on Loom. The codec (S2) is pure/synchronous, so this is
**not exercised yet** — validated at S3.
**Escalation:** operator — local S6 decision; recorded so S3 does not re-litigate it
silently. Revisit if handler-initiated outbound (origination) enters scope.

**RESOLVED AT S3.** The model is **one virtual-thread reader per connection + one
virtual thread per inbound EXECUTE** (§4.8), with a
`ConcurrentHashMap<requestId, SynchronousQueue>` rendezvous table for the §6.11 demux
and a per-connection write lock. The accept loop stays a platform thread (a long-lived
blocking accept has no carrier benefit). The Java-21 refinement that DID land: virtual
threads (JEP 444 GA in 21) make thread-per-connection AND thread-per-request cheap, so
Java spends a thread per inbound EXECUTE (not merely per connection) without the cost
concern other peers reasoned around — the model they justified *against* OS-thread cost
is the *recommended* Loom carrier. Validated by the smoke's 8/8 concurrent request_id
demux (N7) over real loopback TCP, GREEN first run, zero third-party dep. The §6.13(b)
reentry seam (`Io.outbound`) sends + awaits-correlated-reply on the same connection; a
close wakes a parked waiter via a `closed` flag polled on the rendezvous timeout. The
S1 threaded decision stands. `java.nio` async / `CompletableFuture`-everywhere remains
the open path only if handler-initiated outbound origination enters the CORE
(extension-only today); the swap is localized to `Transport.java`.

---

## A-JAVA-008: full §9.5 53-type registry deferred to S4 (deferral, not a guess; mirrors A-ZIG-008)

**V7 section:** §9.5 (the core type-registry floor) + the `type_system` validate-peer
oracle category.
**Profile field:** `[layout]` / N/A (peer-layer build scope, not a profile value).
**The deferral.** S3 seeds a MINIMAL core-type subset (`CoreTypes.java`: the eight ECF
primitives + the system entities the peer materializes — `system/peer`,
`system/signature`, `system/hash`, `system/capability/token`, `system/handler`,
`system/handler/interface`) so `system/type/*` EXISTS under the local namespace (the
§4.4 discovery floor grants `get` on it) and the loopback can probe it. The FULL 53-type
registry, render-from-model with byte-exact content_hashes diffed against the canonical
type-registry vectors, is the `type_system` oracle category and lands at S4. ALSO
deferred: the `system/type:validate` handler body (currently a placeholder echo) needs a
real type-validate at S4.
**Rationale.** Exactly the Zig deferral (A-ZIG-008): the full registry does not block the
core loopback (the smoke probes a handler-interface path inside the discovery floor),
and render-from-model wants the canonical shapes pinned. The CL peer published all 53 at
S3 from an in-code data table; Java parks that to S4 to keep S3 scoped to the wire
surface, matching the systems-peer (Zig) precedent over the image-based (CL) one.
**Escalation:** none (S4-internal sequencing). NON-blocking.
**CLOSED at S4.** Full 53-type §9.5 registry rendered from the in-code
override table (`CoreTypeDefs.java`, generated by `tools/gen-typedefs.py` from the shared
cross-impl `type-registry-shapes.json`, same 53-name floor + order as OCaml/CL/Go's
`coreTypeFloor`). Diffed **53/53 byte-identical** to `type-registry-vectors.diag`
(`TypeRegistryTest`, peer-side dual of the S2 corpus) AND independently confirmed by the
live oracle's `type_system _match` checks (53/53, 0 FAIL). The `system/type:validate`
placeholder echo is replaced with a real `TypeHandler.validate` body (required-field +
unevaluated-field structural validation against the registered type def, returning
`system/type/validate-result`); note the `type` category is EXTENSION (auto-skipped under
`--profile core`), so the body is cohort-parity surface, not a core gate. RESOLVED.

---

## A-JAVA-010: §1.1 entity `data` is an ARBITRARY ECF value (not necessarily a map) — latent everywhere a peer models data as a map; surfaced by the §7b concurrency gate's primitive/string staging ⚑

**V7 section:** §1.1 (entity = `{type, data, content_hash}`; `data` is "an ECF value").
**Profile field:** N/A (peer data-model invariant).
**The bug it caught.** The Java `Entity` modeled `data` as `EcfValue.Map` (every core
*protocol* entity — handler manifests, grants, type defs, listings — happens to be a map,
and the S2 corpus + S3 loopback only ever round-tripped map-data entities, so the gap was
latent through three phases). The §7b concurrency gate (`t1_1`/`t1_3`/`t2_1`) stages
**`primitive/string`** entities via `tree.put` to `system/validate/concurrency/*`; those
have **scalar** data (a CBOR text string, not a map). `Entity.ofCbor` hard-rejected
non-map data with `IllegalArgumentException` → the dispatcher's catch-all turned it into a
silent **500**, which the gate reported (generically) as "no write grant" → 3 un-allowlisted
SKIPs → `Result: FAIL`. The actual cause was a peer data-model bug, not a grant issue.
**Your guess (the fix).** Generalize `Entity.rawData` to `EcfValue` (any node), add
`makeRaw(type, EcfValue)` and `rawData()`; keep `data()` returning a null-safe map *view*
(the map itself for protocol entities, empty map for scalars) so all existing field-readers
and the 8 `.data()` call sites are unchanged. `ofCbor` now accepts any non-null `data`.
With the fix, all 5 concurrency checks PASS (Java virtual threads handle demux + head-of-line
+ sustained load natively).
**Rationale / why it's worth recording.** Java is peer #7 (the saturated-axes,
high-signal-when-novel probe). This is a **latent interop trap**: any peer whose internal
entity model assumes `data: map` — natural in statically-typed OO/record idioms — passes S2
(map corpus) and S3 (map loopback) green, then silently 500s on the FIRST scalar-data
entity it's asked to store/relay (and the concurrency gate is the first place the cohort
exercises that). The spec says "ECF value" but the cohort's lower-bar surfaces never force
the non-map case, so the assumption is easy to bake in undetected.
**Escalation:** **arch/research** — recommend (a) a conformance vector / S2-corpus entry
with a scalar-data entity (e.g. a stored `primitive/string`) so the map-only assumption is
caught at the codec/peer bar, not only at the §7b gate; and (b) a one-line §1.1 emphasis
that `data` MAY be a non-container scalar. NON-blocking (resolved locally, gate GREEN). ⚑ ARCH-BOUND.

---

## A-JAVA-011: §7b concurrency gate now GATES `--profile core` at oracle HEAD 749e57e (was a §9.0 drift-list carve-out); §7a echo/dispatch-outbound is a generic relay returning the downstream result-entity verbatim — corroborates the §7b concurrency-gate matrix ruling #2

**V7 section:** GUIDE-CONFORMANCE §7b (concurrency) + §7a.1 (echo/dispatch-outbound shape).
**Profile field:** N/A (oracle gate scope + handler-result shape).
**Observation (oracle provenance, not a guess).** Built against the mainline's in-flight
Go oracle HEAD `749e57e` ("validate-peer/concurrency: keystone §7b matrix fixes (3 Go-side
bugs)"), which is **14 commits ahead of origin/main** (committed-but-unpushed). At this
HEAD the §7b concurrency category **runs and gates under `--profile core`** (layered
conditional, not skipped) → the core gate is now **573 checks** (568 + 5 concurrency), all
5 PASSing for Java. This is a clean superset of the OCaml/CL fixed-point (568 · 284P), not a
regression: total 573 · **289P/195W/0F/89S**. Must be re-confirmed when this HEAD lands on
origin/main (the +5 concurrency PASS depends on the Go-side `runT22` ephemeral-fallback fix
+ the relay-shape ruling being upstream).
**Relay-shape (applied, was a cohort gap).** Per the §7b concurrency-gate matrix ruling #2,
`system/validate/dispatch-outbound` is a **generic relay**: it forwards the
inbound `value` bytes (the echo `{value: X}` params) **verbatim** as the outbound EXECUTE's
params data and returns the downstream's **result entity verbatim** — no re-wrap, no unwrap.
The S3 Java handler re-wrapped (`{value: value}`), double-nesting so `echoed.value` decoded
as a MAP not a string (the exact non-conformant party the keystone matrix caught in the
cohort). Fixed `DispatchOutboundHandler` to pass the value map through unwrapped →
`t1_2_concurrent_reentry` PASS + origination-core `dispatch_outbound_reentry` PASS.
**Escalation:** **arch/research** — confirm §7b-gates-core is intended for v0.1 (it changes
the canonical core gate from 568 to 573), and re-confirm Java's 573·0F once `749e57e` is
pushed to origin/main. NON-blocking (gate GREEN at the settled HEAD). ⚑ ARCH-BOUND.

---

## A-JAVA-009: §5.2 flat "DENY → 403" under-specifies the §4.6 authn(401)/authz(403) request-time boundary — corroborates A-ZIG-006 / A-OC-008 (arch F20) ⚑

**V7 section:** §5.2 (`verify_request`) vs §4.6 (the authn/authz split) + §5.5 (the
unresolvable-grantee carve-out).
**Profile field:** `[error_model]` (the exception-subtype → status mapping).
**The finding.** §5.2's `verify_request` pseudocode reads as a binary allow/deny, but the
wire status surface distinguishes **401 (authentication failed: bad/absent request
signature, signer≠author, author identity unresolvable)** from **403 (capability denied:
no cap, chain invalid, grantee≠author, revoked)**, and §5.5 carves out a THIRD case —
an **unresolvable grantee mid-chain → 401**, not 403. Implemented as a three-way verdict
(`Capability.RequestVerdict` = ALLOW / AUTHN_FAIL / AUTHZ_DENY) plus the
`UnresolvableGrantee` signal the dispatcher maps to 401. A flat boolean would mis-status
the authn cases as 403.
**Your guess (the resolution, implemented).** Return a three-way verdict from
`verifyRequest`; map AUTHN_FAIL → 401, AUTHZ_DENY → 403, `UnresolvableGrantee` → 401.
This is the §4.6 boundary applied at request time, derived from V7 (spec-first), not
copied from the oracle.
**Why this matters (the convergence).** This is the **fifth peer to independently hit the
same under-spec** (OCaml A-OC-008 / arch F20, Zig A-ZIG-006, and the CL/cohort
421-carve-out reading) — now mainstream-stack corroboration that §5.2 should name the
401/403/401-carve-out trichotomy explicitly rather than leave it implied by the status
table. A "boring enterprise" language reading §5.2 straight lands on the same gap.
**Escalation:** **arch — §5.2 should make the authn(401)/authz(403)/unresolvable-grantee(401)
trichotomy normative** rather than a flat DENY. Resolved locally; corroborates F20. ⚑
ARCH-BOUND.

## A-JAVA-004: §7.4 NORMATIVE peer-id pseudocode contradicts the §1.5 v7.65 canonical-form table — FOURTH spec-first peer (corroborates A-ZIG-001 / A-OC-007 / A-CL-002) ⚑

**V7 section:** §7.4 "Peer ID Derivation — NORMATIVE" (the `derive_peer_id`
pseudocode area) + the §1.5 path skeleton
(`Base58(varint(key_type) || varint(hash_type) || SHA256(public_key))`) vs the §1.5
"Canonical form per `key_type` (v7.65 v1 contract)" table.
**Profile field:** `[spec]` note + `[codec].ed25519_library` (recorded as a
construction mandate).
**The finding (verified directly in `spec-data/v7.72`).** §1.5 **line 448** (the
canonical-form table) declares Ed25519 → `hash_type = 0x00` **identity-multihash**,
"The digest IS the public_key (v7.64)" — i.e. the raw public key bytes, NO hash. But
§1.5 **line 436** (the path skeleton) and **lines 437–438, 442** still show
`PeerID := Base58(varint(key_type) || varint(hash_type) || SHA256(public_key))` with
`hash_type = 0x01` and even assert "peer-IDs at the current spec are 34 bytes total"
— the stale pre-v7.65 SHA-256 form. **Line 3561** (in the §7.4 / §8 crypto area)
likewise still emits `bytes([0x00]) + digest ; 33 bytes: format code + digest` for
content-hash and the surrounding §7.4 `derive_peer_id` text follows the SHA-256-form
skeleton. The two are byte-different; a peer that constructs from the §7.4 / line-436
form fails `authenticate` step-3 identity binding (`peer_id == derive(public_key)`)
against any conforming peer → `401 identity_mismatch`. Per §1.5's own
"Wire-acceptance carve-out" (Amendment 4 / D, line 493) the SHA-256 form is at most a
backwards-compat *decode* form, never the canonical *construction* form.
**Your guess (the mandate baked into the profile):** derive the Ed25519 peer_id from
the **§1.5 canonical-form table** (`hash_type = 0x00`, raw pubkey) and **ignore the
stale §7.4 / line-436 SHA-256 form**.
**Why this is logged proactively (the saved cycle).** S2's conformance corpus uses
**opaque digests**, so a WRONG peer_id construction **passes S2** and only blows up
at the **S4 handshake**. Three prior spec-first peers (Zig A-ZIG-001, OCaml A-OC-007,
Common Lisp A-CL-002) hit or pre-resolved this; baking the §1.5 form into the profile
at S1 dodges a fourth debug cycle.
**Escalation:** **arch — §7.4 (and the §1.5 line-436 skeleton + line-3561 area) are
STALE and contradict the §1.5 v7.65 canonical-form table.** §7.4 should reference the
§1.5 table or carry the identity-multihash construction directly. This is the
**FOURTH spec-first peer** to corroborate the contradiction (after Zig, OCaml, CL) —
now decisive evidence of a real spec defect that a routine read still walks straight
into. Resolved locally by following §1.5. ⚑ ARCH-BOUND.

---

## A-JAVA-005: Maven Central publish requires a verified reverse-DNS namespace — packaging note (S5)

**V7 section:** absent (build/packaging, not a spec question).
**Profile field:** `[publishing]` (`group_id` / `repository_url`).
**Your guess:** Use the reverse-DNS Maven coordinate `org.entitycore:entity-core-protocol`
and leave `repository_url` empty until first publish. Maven Central (Sonatype Central
Portal) requires the publisher to **verify ownership of the `org.entitycore`
namespace** (DNS TXT record or a hosting-provider proof) before the first deploy — a
step that cannot be completed at S1 (no namespace claimed yet).
**Rationale:** Every prior peer parked its registry coordinate similarly (C#
`repository_url = ""`, OCaml/Zig decentralized). The Java specific is the namespace-
verification gate, which is a one-time S5 operator action, not a code decision.
**Escalation:** **operator** — S5 registry step; claim + verify the `org.entitycore`
namespace (or adopt whatever reverse-DNS the project owns) before the first deploy.
NON-blocking for S1–S4. Recorded so S5 does not treat the empty coordinate as a gap.

---

## A-JAVA-006: Maven 3.9.9 sha512 is an S1-authored sentinel (filled at S2 per the no-fetch boundary)

**V7 section:** absent (toolchain/supply-chain).
**Profile field:** `[deps].maven` (the Containerfile `MAVEN_SHA512` ARG).
**Your guess:** The Containerfile fetches Apache Maven 3.9.9 from the Apache dist
mirror with a `sha512sum -c` gate, but the checksum value is a
`REPLACE_WITH_VERIFIED_SHA512_AT_S2` sentinel authored at S1 (S1 does NOT run
podman / fetch the tarball, per the phase boundary). S2 (first build) MUST fetch the
published `apache-maven-3.9.9-bin.tar.gz.sha512` from downloads.apache.org, verify,
and substitute the real digest — the build **fails closed** until then (the sentinel
will never match). The JDK sha256 (`ea3b9bd4…896a4`) is already filled (read from
the Adoptium release API at S1 — a metadata lookup, not a toolchain fetch).
**Rationale:** Honors the S1 "no build / no toolchain fetch" boundary while keeping
the supply chain pinned: the recipe is checksum-gated by construction, the value is
filled by the phase actually allowed to fetch. The zig-toolchain `ZIG_SHA256`
sentinel precedent. Maven is a reviewed-channel build tool, so the ≥30-day age floor
relaxes, but the exact pin + verified digest still stand for reproducibility +
integrity.
**Escalation:** operator — S2 must fill the verified sha512 before the first build is
trusted. NON-blocking for S1 (authoring only).

**RESOLVED AT S2.** Maven 3.9.9 sha512 filled:
`a555254d6b53d267965a3404ecb14e53c3827c09c3b94b5678835887ab404556bfaf78dcfe03ba76fa2508649dca8531c74bca4d5846513522404d48e8c4ac8b`,
verified against the published `.sha512` on **both** `downloads.apache.org` and
`archive.apache.org/dist` (byte-identical). The Containerfile build fails closed on
mismatch and now PASSES with the real digest. ALSO fixed two adjacent S1-carry build
defects (operator notes, not spec): (1) `dlcdn.apache.org` 404s on 3.9.9 (current-only
mirror) → switched the fetch to the permanent `archive.apache.org/dist`; (2) the
S1-authored `prefetch-pom.xml` had illegal `--` sequences inside an XML comment →
rewrote the comment. Container builds clean; A-JAVA-006 closed.

---

## A-JAVA-007: JDK has no SHAKE256 + SunEC exposes no seed→public-key API — native Ed448 raw-pubkey derivation must be hand-rolled ⚑

**V7 section:** §1.5 (key_type registry; the identity-multihash peer_id construction
needs the RAW public key), §8 (crypto primitives). Not a spec *defect* — a JDK
platform-capability gap that shapes the Java crypto sourcing.
**Profile field:** `[codec].ed448_library` / `[codec].ed25519_library` (raw-key
extraction note carried from A-JAVA-002).
**The finding (verified in-container at S2).** Two adjacent JDK gaps make a fully
JDK-native, dependency-free Ed448 *public-key* path impossible via the obvious route:
1. **SunEC has no seed→public-point API.** A private key built from a raw seed
   (`EdECPrivateKeySpec`) carries ONLY the seed in its PKCS#8 encoding (verified:
   `302e020100300506032b6570042204200000…`), and there is no public method to recover
   the public point from it. SunEC computes the public key internally during signing
   but never exposes it. (A `PublicKey`, once you HAVE one, does expose the point via
   `EdECPublicKey.getPoint()` — an `EdECPoint` of y-coordinate + x-sign-bit — so the
   raw-byte EXTRACTION from a known public key is fine; it's the seed→public step that
   has no API.)
2. **The JDK `MessageDigest` registry ships no SHAKE256.** It has SHA3-{224,256,384,512}
   (fixed output) and SHA-512, but NOT SHAKE256 (the extendable-output function). The
   RFC-8032 Ed448 seed-expansion REQUIRES SHAKE256, so even a hand-rolled scalar-mult
   pubkey derivation can't run on JDK digests alone. (Ed25519's expansion uses SHA-512,
   which the JDK HAS — so Ed25519 native derivation is unblocked; only Ed448 hits this.)
**Your guess (the resolution, implemented + verified).** Keep the core BouncyCastle-
free by **hand-rolling the two missing primitives**: a FIPS-202 SHAKE256 (`Shake256`,
verified vs the NIST `SHAKE256("")` KAT) and the RFC-8032 raw-pubkey derivation for
both curves (`EdKeyDerivation`: SHA-512/SHAKE256 expand → clamp → BigInteger Edwards
base-point scalar multiply → little-endian encode). Verified byte-equal to the Ed25519
RFC-8032 TEST-1 pubkey, the agility `KEY-TYPE-ED448-1` pubkey pin, AND BouncyCastle's
`Ed448PublicKeyParameters` (opt-in cross-check). This is the same hand-roll-the-missing-
primitive stance the codec already takes for CBOR/base58/varint.
**Rationale.** The high-signal mainstream-stack finding (Java is peer #7, the
saturated-axes probe): the JDK's vendor-curated crypto stdlib closes the agility
SIGNATURE bar natively but leaves a RAW-PUBLIC-KEY gap (no SHAKE256, no seed→public).
A "boring enterprise" stack hitting this means it's a gap most JVM implementers of an
identity-multihash peer_id will hit — worth recording. The cost was ~250 lines of
pure, dependency-free code; no FFI, no BouncyCastle in the core, supply-chain-clean.
**Escalation:** **arch/research** — cross-peer crypto ledger data point: the JDK
(SunEC + SunMessageDigest) closes Ed25519/Ed448 *sign/verify* with zero deps but NOT
raw-pubkey derivation (no SHAKE256 XOF, no seed→public API). Contrast: OCaml A-OC-002
(C-ABI Ed448), Zig A-ZIG-002 (flat gap), CL/Elixir (pure native incl. their own
SHAKE/SHA3). Java's answer = SunEC-sign + hand-rolled-derive. NON-blocking (resolved
locally, byte-verified). ⚑ ARCH-BOUND.

---

## S5 FINALIZATION — owner + escalation status, all items

S5 closes the log. Every item is resolved-in-peer; none block release. The arch-bound (⚑)
items are lifted into the consolidated escalation bundle in `status/ARCHITECTURE-REVIEW.md`
Part D. Final disposition:

| Item | ⚑ | Owner | Disposition |
|---|---|---|---|
| **A-JAVA-004** §7.4-vs-§1.5 peer-id | ⚑ | architecture | OPEN-to-arch; **4th-peer convergence** (silent-handshake-kill). Resolved via §1.5; peer_id byte-identical to CL. |
| **A-JAVA-009** §5.2 401/403 boundary | ⚑ | architecture | OPEN-to-arch; **5th-peer convergence** (corroborates F20). Resolved via 3-way verdict. |
| **A-JAVA-010** §1.1 scalar entity `data` | ⚑ | arch/research | OPEN-to-arch; **NEW** high-signal interop trap. Recommend scalar-data vector + §1.1 emphasis. Resolved via generalized `Entity`. |
| **A-JAVA-007** JDK raw-pubkey gap | ⚑ | arch/research | OPEN-to-arch; **NEW** crypto-ledger data point. Resolved via hand-rolled KAT-verified SHAKE256 + derivation. |
| **A-JAVA-011** §7b-gates-core (568→573) | ⚑ | arch/research | OPEN-to-arch; **needs the v0.1 §7b-gates-core ruling + re-confirm when `749e57e` lands upstream** (THE merge/handoff item). Gate GREEN at the settled HEAD. |
| **A-JAVA-001** v7.73/v7.74 snapshot | — | research/arch | OPEN; provenance gap, corroborates A-CL-001. NON-blocking. |
| **A-JAVA-005** Maven Central namespace | — | operator | DEFERRED (S5 registry step). Maven supports `-pre` directly (contrast A-CL-010). |
| **A-JAVA-008** 53-type registry | — | — | CLOSED (53/53 byte-identical). |
| **A-JAVA-002** crypto sourcing | — | operator/research | RESOLVED (SunEC sign/verify zero-dep; raw-pubkey → A-JAVA-007). |
| **A-JAVA-003** concurrency model | — | operator | RESOLVED (JDK-21 virtual threads; unlocked the §7b superset). |
| **A-JAVA-006** Maven sha512 | — | operator | RESOLVED (filled + two-mirror-verified; fails closed). |

**Net S5 spec-refinement harvest:** 1 genuinely-new defect (A-JAVA-010), 1 new crypto-ledger
data point (A-JAVA-007), 2 multi-peer-convergence re-confirmations (A-JAVA-004 → 4 peers,
A-JAVA-009 → 5 peers), and 1 gate/provenance question (A-JAVA-011). The corroboration-heavy
profile the saturated-axes mainstream peer was expected to give, plus one discovery the prior
six map-modeling peers structurally hid. Log finalized.

---

# Catch-up `0.8.2.31 → 0.8.4.15`, TEXT-FIRST (batch 3, 2026-12-10)

**How this section was made.** The peer was brought from its `0.8.2.31` behaviour to the
`0.8.4.15` text (`protocol-generator/shared/spec-data/v0.8.4.15/`, the conformance guide the
snapshot pins, and the shared test-vector corpora) **with no other implementation read** — no
other peer, no `entity-core-*` source, no C-ABI, no oracle source. Every entry below was written
**at the moment the choice was made, before any oracle run**; the *Phase B verdict* line of each
is filled only after the oracle ran. Numbering continues from the highest existing id
(`A-JAVA-011`; the file is not in numeric order, so the last-listed `A-JAVA-007` is not the last
number).

Confidence vocabulary: **sure** — a careful reader could differ but the text settles it;
**likely** — the text leans one way; **guess** — the text does not decide and this is a choice;
**stuck** — the text was re-read and still does not say, and this is a best reading.

## A-JAVA-012 — ML-KEM-768 source, and a SEEDED encapsulation for the replay
- **Where:** ENTITY-CHANNEL-ECS §2: *"`e1` — the initiator generates a fresh ML-KEM-768 key pair …
  `ekem1` — the responder applies FIPS 203 Section 7.2's encapsulation-key check … runs
  `ML-KEM.Encaps(ek)` → `(ss, ct)`"*; the session corpus `inputs` carry
  `initiator_mlkem768_seed_d_z` (`KeyGen_internal`) and `responder_encaps_m` (`Encaps_internal`).
- **Needed:** an ML-KEM-768 the JDK 21 lacks, and a way to drive `KeyGen_internal(d, z)` and
  `Encaps_internal(ek, m)` with fixed inputs so the corpus replays byte-exact.
- **Reading:** BouncyCastle `bcprov-jdk18on` 1.80 (already pre-fetched in the image) is promoted
  from test scope to a runtime dependency for ML-KEM **only**. BC 1.80 exposes FIPS 203's internal
  functions directly — `MLKEMKeyPairGenerator.internalGenerateKeyPair(d, z)` and
  `MLKEMGenerator.internalGenerateEncapsulated(ek, m)` — so the seeded replay calls them (amended
  while writing the code: the first plan was a fixed `SecureRandom`, which would have depended on
  how many bytes BC draws). X25519, ChaCha20-Poly1305,
  SHA-256 and HMAC stay on the JDK. The FIPS 203 §7.2 encapsulation-key check is done by the peer
  itself (re-encode each 12-bit coefficient, compare), not left to the library. Rejected:
  hand-rolling FIPS 203 (more code than the rest of the channel, for no gain while a vetted
  implementation sits in the image).
- **Confidence:** likely (that BC's seeded path is `KeyGen_internal` byte-for-byte is exactly what
  the corpus replay tests).
- **Phase B verdict:** held — the session corpus replays byte-exact from both ends (unit test), and the oracle's session established on the first run: `session_layer` 98/98 PASS.

## A-JAVA-013 — the transport nonce's byte encoding is not stated by the ECS document
- **Where:** ENTITY-CHANNEL-ECS §3: *"The nonce is the count of messages in that direction from
  zero"*; §2 names the suite `Noise_…_ChaChaPoly_SHA256`.
- **Needed:** ChaCha20-Poly1305 takes a 96-bit nonce; the document gives a count, not bytes.
- **Reading:** Noise revision 34's `ChaChaPoly` encoding: 32 bits of zeros, then the 64-bit count
  little-endian. The document names Noise rev 34 for the handshake and nothing else for the
  transport, so the suite name is the only pointer. Rejected: big-endian counter (IETF style).
- **Confidence:** likely.
- **Phase B verdict:** held — the corpus's seven transport rows match byte for byte, and every live session ran on it.

## A-JAVA-014 — Noise mechanics the ECS document inherits rather than states
- **Where:** ENTITY-CHANNEL-ECS §2: *"Noise (revision 34) `NN` with KEM tokens `e1` and `ekem1` …
  Every message ends with an empty payload processed by `EncryptAndHash`. The protocol name is the
  44 ASCII bytes above."*
- **Needed:** `InitializeSymmetric` for a 44-byte name, `MixKey`/`HKDF`, the AD of
  `EncryptAndHash`, the order of `Split()`'s outputs.
- **Reading:** Noise rev 34 verbatim: the name is longer than HASHLEN so `h = SHA-256(name)`,
  `ck = h`; `MixHash(prologue)`; `MixKey` = HKDF(ck, ikm) with HMAC-SHA256 two outputs, `n := 0`;
  `EncryptAndHash` uses `h` as AD and is plaintext before the first `MixKey`; `Split()` returns
  `(k1, k2)` with `k1` the initiator→responder key (the corpus labels `k1` initiator→responder).
- **Confidence:** sure.
- **Phase B verdict:** held — as A-JAVA-012/013.

## A-JAVA-015 — which `content_hash_format`s this peer RUNS: only `0x00`
- **Where:** §1.2 *Status*: *"**Validated** — allocated, with cross-implementation byte equality
  established. A peer MAY support it."*; §1.2a: SHA-256 is the floor.
- **Needed:** whether to run `0x01` (SHA-384), which decides every
  `unsupported_content_hash_format` refusal (§4.11, §5.2) and the hello's `hash_formats`.
- **Reading:** run `0x00` only; advertise `["ecfv1-sha256"]`. `0x01` is refused like every code the
  peer does not run. Running it would also require authoring the per-connection wire surface
  under a negotiated non-floor format (§4.5a), a second code path with no oracle row we know of.
- **Confidence:** sure that the text permits it; likely that no core row requires `0x01`.
- **Phase B verdict:** held — `format_agility` 14/14 PASS; no row required `0x01`.

## A-JAVA-016 — which `key_type`s this peer VERIFIES: `ed25519` and `ed448`
- **Where:** §7.3 *"A peer verifies a `key_type` only when this specification states its exact
  verification, as the first item does for Ed25519 and Ed448"*; §4.5 *"A peer SHOULD advertise
  every `key_type` it can verify."*
- **Needed:** the accept-set for `key_types`, and the `unsupported_key_type` boundary (§1.5).
- **Reading:** verify both; advertise `["ed25519", "ed448"]`; the peer's own identity stays
  Ed25519 (the floor). Every other code (`ml-dsa-65`, reserved, experimental, unknown strings) is
  "a `key_type` the peer does not verify".
- **Confidence:** sure.
- **Phase B verdict:** held — `crypto_agility` 4/4, `negotiation` 6/6 PASS.

## A-JAVA-017 — strict verification: own refusal set, then the JDK's cofactorless equation
- **Where:** §7.3 *Verification* `[MUST]`: the exact refusal set (`S ≥ L`; non-canonical `A`/`R`
  encoding or off-curve; small-order `A`/`R`; the cofactorless equation), *"a verifier that refuses
  more or fewer is non-conformant"*.
- **Needed:** the JDK's EdDSA does not document that it applies exactly this set.
- **Reading:** the peer decodes `A` and `R` itself (BigInteger field arithmetic), refuses
  `S ≥ L`, a `y ≥ p` or `x = 0`-with-sign encoding, an Ed448 last octet with low seven bits set,
  an off-curve point, and `[8]P` / `[4]P` = identity; only then does it hand the bytes to the
  JDK's `Signature`, whose verify is the cofactorless `[S]B = R + [k]A`. The JDK is never the
  judge of the refusal set, only of the equation on inputs already inside it. Both strict corpora
  are replayed through this function in the unit tests.
- **Confidence:** likely (that the JDK refuses nothing more on an input that passed the precheck
  is what the corpora test, the mixed-order vectors especially).
- **Phase B verdict:** held — both strict corpora match every verdict in the unit tests; no oracle row disagreed (`security` 0 FAIL).

## A-JAVA-018 — the type floor is rendered from the keystone core render, 54 + the `system/type` three
- **Where:** §9.5 *"A core block determines its published entity `[MUST]`"*; the conditional class
  *"Type handler (3), when `system/type` is registered"*; `shared/test-vectors/type-registry/`
  `type-registry-core-*` (rendered from 0.8.4.15 by that rule).
- **Needed:** the 54 unconditional definitions plus the conditional ones for the handlers this
  peer registers.
- **Reading:** `tools/gen-typedefs.py` now reads `type-registry-core-shapes.json` (the structured
  form of the same render) and emits 57 types: the 54, plus `system/type/validate-request`,
  `-result`, `system/type/violation` because `system/type` is registered. `system/signature` is
  not registered (A-JAVA-024), so its two are not published. `TypeRegistryTest` diffs every
  rendered `content_hash` against `type-registry-core-vectors.cbor`. Rejected: re-parsing the
  spec's blocks with a new parser (more surface, same answer the corpus already pins).
- **Confidence:** sure.
- **Phase B verdict:** held — `type_system` 122 PASS, 0 FAIL (its 324 WARNs are types outside the floor, matched-if-present).

## A-JAVA-019 — the tree handler's serve bound (`max_scope`): its VALUE is not stated
- **Where:** §6.9 *"a compiled bootstrap handler with an empty grant scope, which has none (§6.2,
  `system/tree`, which declares `max_scope` alone, is one)"*; §6.8 ⛔ *"A handler whose own grant is
  empty and that declares no `max_scope` has a serve bound that admits nothing"*; §6.2 *No default
  grant*.
- **Needed:** row 1's ceiling for every tree path check (`check_caller_path`) and every listing.
- **Reading:** `system/tree` gets no grant and declares
  `max_scope = [{handlers: {include: ["system/tree"]}, resources: {include: ["/*/*"]},
  operations: {include: ["get", "put"]}}]` — every path of every peer-id namespace this peer
  stores, `peers` absent (the path check's peer under test is always the local peer). The caller's
  capability is then the only narrowing. Rejected: `resources: ["*"]` (only the local namespace —
  would refuse a caller's cached `/{other}/…` paths, which §1.4 says the local tree holds).
- **Confidence:** likely.
- **Phase B verdict:** held — `tree_operations` passes every non-draft row, the listing filter rows included.

## A-JAVA-020 — `system/type:validate` reads a caller-named path, so it is row 1 under `system/tree`'s frame
- **Where:** §6.8 *Caller-specified paths*: *"When a handler reads or writes at a path determined by
  the caller's request (URI, resource targets, params), the handler MUST verify the caller's
  capability covers that path using `check_caller_path`"*; §6.3 *the handler frame*: the frame is
  the handler that OWNS the operation (a tree read → `system/tree`).
- **Needed:** whether `validate`'s read of `system/type/{type_name}` is authorized, and against what.
- **Reading:** `check_caller_path("get", system/type/{name}, caller cap, serve_bound(system/type),
  "system/tree")`; `system/type` declares `max_scope = [{handlers: ["system/tree"], resources:
  ["system/type/*"], operations: ["get"]}]` and holds no grant (compiled, empty grant scope). A
  denial is `403 capability_denied`. Rejected: reading the definition unchecked (the types are
  public in the floor grant anyway, but the rule has no carve-out).
- **Confidence:** guess.
- **Phase B verdict:** held — no row disagreed (`system/type:validate` rows pass; `handlers` 41 PASS).

## A-JAVA-021 — `get` with no `resource`: which root is "the root listing"
- **Where:** §3.3 BROAD-RESULT: *"`system/tree:get` → the root listing"*; §6.3 *"for a listing, its
  prefix … which for the empty target is the root"*; §1.4's worked example lists `/` as the
  universal root holding peer-ids.
- **Needed:** the prefix an absent-resource `get` lists, and the path `check_caller_path` checks.
- **Reading:** the empty target is peer-relative, so it canonicalizes to `/{local}/` — the local
  namespace's root. That is what the absent case answers and what row 1 checks. The universal `/`
  remains reachable by naming it as a target.
- **Confidence:** guess.
- **Phase B verdict:** held — no row disagreed (`CORE-RESOURCE-TWO-EMPTIES-1`'s absent arm passes).

## A-JAVA-022 — every response also carries the responder's `system/peer` in `included`
- **Where:** §3.3 *"Every EXECUTE_RESPONSE is signed by its responder `[MUST]`, with a
  `system/signature` over the response's content hash in `included`"*; *"A caller accepts a response
  only when … its signature verifies under the identity key of the peer the request was sent to"*.
- **Needed:** what else the response's `included` carries.
- **Reading:** the signature, and the responder's own `system/peer` (so a carried response can be
  verified by a reader that holds only the bytes). Rejected: the signature alone. Neither is
  forbidden; the extra entry binds like any other.
- **Confidence:** likely.
- **Phase B verdict:** held — and it made two DECLARED DRAFT rows pass that every M1 peer fails: `security.response_to_another_author_carries_the_responders_identity` and `…refusal_to_another_author…` (`-M` DRAFT 1 M2, RESP-IDENT-1/2).

## A-JAVA-023 — `included[author]` that is not a `system/peer` is an author that does not resolve
- **Where:** §5.2 `verify_request` step 2: *"author = included[execute.data.author]; if author is
  null: return AUTH_DENY; if not verifies_key_type(author.data.key_type): return
  INVALID(unsupported_key_type)"*.
- **Needed:** an entity of another type under the author's hash has no `key_type`; read literally
  it is `400 unsupported_key_type`.
- **Reading:** an identity is a `system/peer` (§3.5, §1.8 *identity references*); anything else at
  that hash is not the author's identity, so `401 authentication_failed`. The same rule is used
  everywhere an identity is resolved (granters, grantees, signers).
- **Confidence:** guess.
- **Phase B verdict:** held — no row disagreed (untested as far as the run shows).

## A-JAVA-024 — `system/signature` is not registered
- **Where:** §6.2 *"The signature handler is required of a peer that hosts a handler whose operations
  keep a signature for a caller (an extension's), and only of that peer."*
- **Needed:** whether a core peer registers `keep`.
- **Reading:** no — this peer hosts no such handler; its own keeping (grant signatures, the seed
  capability's) is a peer-level write. Consequently `system/signature/keep-*` are not published
  (§9.5's conditional class).
- **Confidence:** sure.
- **Phase B verdict:** held — the oracle agrees: the 18 `system/signature:keep` rows are NOT-APPLICABLE (CONFORMANCE-SUITE §5), established by the `404 handler_not_found` probe.

## A-JAVA-025 — the declared skew S
- **Where:** §5.5 *Validity*: *"S its skew: at most 300 s (a protocol constant), RECOMMENDED 30 s,
  declared in its documentation and its `hello` (`skew_ms`)"*.
- **Reading:** S = 30 000 ms, sent as `hello.skew_ms` and recorded in `profile.toml`.
- **Confidence:** sure.
- **Phase B verdict:** held — no row disagreed.

## A-JAVA-026 — the serve bound is not a token, but `check_path_permission` refuses a non-token
- **Where:** §6.3 `serve_bound`: *"if handler.data.max_scope is present: return {data: {grants:
  handler.data.max_scope}}"* — a bare object; §6.3 `check_path_permission`: *"if authority is null or
  not decodable as a capability: ; "decodable as a capability" includes its type, exactly
  system/capability/token (§5.5) return DENY"*; and `check_caller_path` passes the serve bound as the
  second call's authority.
- **Needed:** taken together and literally, row 1's second call DENIES every path whenever a handler
  declares `max_scope`, i.e. `system/tree`'s ceiling would refuse everything.
- **Reading:** the type test applies to a capability; the serve bound is a declared bound (*"A bound
  is not an authority … so it is not signed and confers nothing"*) read in the LOCAL frame (it is
  the peer's own declaration). `Caps.Authority(grants, frame)` carries both shapes.
- **Confidence:** likely. **Spec finding candidate** (the two pseudocode blocks contradict).
- **Phase B verdict:** held — the serve bound read in the local frame is what every listing-filter and path-check row exercises; none FAILs. **Spec finding candidate** stands (the two pseudocode blocks contradict when read literally).

## A-JAVA-027 — what pass 1 of the chain refuses that the pseudocode does not spell
- **Where:** §5.5 `verify_capability_chain` pass 1 tests the type, M3 and NEVER_MATCH; it branches
  *"if entity.data.granter is a multi-granter"* and otherwise treats `granter` as a hash. §5.6
  *Ingest*: *"A capability token whose `expires_at`, `not_before`, or `created_at` is not
  representable as `primitive/uint` … is malformed … Refusal is the `capability_denied`
  disposition of §5.2"*.
- **Needed:** a `granter` that is neither bytes nor a map; and WHERE in the order a malformed
  temporal field is refused (it decides which code wins against pass 2's `400`).
- **Reading:** both are structural, refused in pass 1, `403 capability_denied`, before any format or
  signature test. Rejected: judging temporal fields at §5.2 step 4 (it would answer
  `capability_expired`-shaped codes for a token that is not well-formed).
- **Confidence:** guess.
- **Phase B verdict:** held — no row disagreed.

## A-JAVA-028 — when a policy entry is "dead"
- **Where:** §6.2 *"An entry that is expired, or whose `minted_under` chain has a link that is not
  valid (§5.5 Validity) or is revoked, still matches and grants nothing, as does an entry stored at a
  policy path that does not decode as a policy entry … or whose bound entity this peer does not
  hold"*; §6.9a.0's two seed shapes.
- **Needed:** "expired" for an entry that has `expires_at` but no `created_at`; liveness of a
  detached-signature seed token.
- **Reading:** a `policy-entry` is expired at `now ≥ expires_at` (this peer's own clock on its own
  entry; no S). A seed token at a policy path is live while its signature at
  `system/signature/{hex}` verifies under the local key, its §5.5 validity holds, and it is not
  revoked. Anything else at a policy path is dead (matches, grants nothing, `ttl_ms` still read).
- **Confidence:** guess.
- **Phase B verdict:** held — no row disagreed; the `-N` draft rows about mint caveats are (D).

## A-JAVA-029 — `register` at a path that is already bound; a grant pattern that matches nothing
- **Where:** §3.3 409 row: *"`path_exists` (a binding already exists at the resolved path — including
  a handler registered where one is already bound)"*; §6.2 (*a write that replaces it (a `register`
  at the same pattern …)*); §5.4 *"At mint, at delegation … `400 invalid_path` at an authoring
  surface (§6.2 `request` / `delegate`)"*.
- **Needed:** whether re-registering replaces or refuses; whether `register`'s `requested_scope` is
  an authoring surface for the NEVER_MATCH rule.
- **Reading:** any binding at the pattern path → `409 path_exists` (the 409 row is explicit; the
  "replaces" wording is read as describing a `register` after the old binding is gone). A
  `requested_scope` pattern that canonicalizes to NEVER_MATCH → `400 invalid_path` (a register mints).
- **Confidence:** guess.
- **Phase B verdict:** held — no row disagreed (register rows pass).

## A-JAVA-030 — `tree_id` on a core peer
- **Where:** §3.9 `get-request.tree_id` / `put-request.tree_id`; §6.3 *"See EXTENSION-TREE.md for
  non-default tree operations. Without `tree_id`, operations target the default tree."*
  (EXTENSION-TREE is not in the snapshot.)
- **Needed:** what a core peer answers for a named non-default tree.
- **Reading:** `get` with a present `tree_id` → `400 invalid_params` (serving the default tree for a
  named one would answer a different question). `put` ignores it. Rejected: `404`.
- **Confidence:** stuck (the owning document is not vendored).
- **Phase B verdict:** held — no row drove `tree_id` (untested).

## A-JAVA-031 — channel bindings built: `ecs` only
- **Where:** §4.0a *"`ecs` … The floor: every peer implements it"*; `tls13`, `plain` *"Optional"*;
  §9.3 lists both as MAY.
- **Reading:** `ecs` only. A responder opening that is not `"ECS" 0x01` is closed at the first
  differing byte with no byte sent (`"ECP"` included — PLAIN §4 rule 3).
- **Confidence:** sure.
- **Phase B verdict:** held — `session_layer`'s plain rows did not FAIL (the oracle was not told to drive `plain`).

## A-JAVA-032 — `put`'s result entity
- **Where:** §6.2 *Tree Handler: operations { get: {...}, put: {...} }* — no `output_type`; §6.3 says
  what `put` does, not what it returns.
- **Reading:** a write returns `system/hash` whose `data` is the bound hash (the same shape §6.3
  gives `get`'s hash mode); a removal returns the empty-params shape (`primitive/any`, `{}`).
- **Confidence:** guess.
- **Phase B verdict:** oracle disagreed ONLY through a declared draft row: `tree_operations.put_removal_answers_zero_hash` (`-M` DRAFT 1 M4, PUT-RESULT-2: a removal answers ZERO_HASH as a `system/hash`). (D), not built. Its sibling `put_answers_the_bound_hash_as_a_system_hash` (PUT-RESULT-1) PASSES: the write half of this guess matched the draft.

## A-JAVA-033 — the listing's shape
- **Where:** §3.9 `system/tree/listing` (`entries: {map_of: listing-entry}`, `count` *"Total entries
  under prefix (in-scope filtered)"*, `offset`); §6.3 *"Pagination (offset, limit) applies to the
  filtered result set"*.
- **Reading:** `entries` values are `{hash?, has_children}` maps (a `map_of` a type holds values of
  that type, not entities); `path` is the canonical prefix; `count` is the filtered total before
  pagination; `offset` the offset applied; no `next_page`. Entries are the prefix's one-level
  children, each checked with `check_caller_path` (§6.3 *Listing filter*). Deletion markers are
  ordinary bindings and are listed (§9.5 *"The tree layer interprets no entity type"*).
- **Confidence:** likely.
- **Phase B verdict:** held — the listing rows pass.

## A-JAVA-034 — `revoke` and `configure` results
- **Where:** §6.2 Capability Handler: `revoke: {input_type: …revoke-request}`, `configure: {input_type:
  …policy-entry}` — no `output_type`.
- **Reading:** each returns the entity it wrote (the revocation marker; the stored policy entry).
- **Confidence:** guess.
- **Phase B verdict:** held — no row read the result shape.

## A-JAVA-035 — `delegate`'s refusals the text does not code
- **Where:** §3.6 delegate notes: *"Handler checks parent.grantee == caller's authenticated identity
  (direct hold, not chain-walk)"*; §6.2 *"validates that the caller is the local peer (else returns
  501 unsupported_operation), that the caller holds the parent directly … and that grants are a
  subset of parent's"*.
- **Needed:** the code for a parent that does not resolve, is not a token, or is not held directly.
- **Reading:** `403 capability_denied` for all three (an authorization fact); a malformed `parent`
  hash is `400 invalid_params`; an excess grant is `403 scope_exceeds_authority`.
- **Confidence:** guess.
- **Phase B verdict:** held — no row disagreed.

## A-JAVA-036 — `system/type:validate` details
- **Where:** §3.10: *"`kind` is a closed set. The core's `validate` reports `structural` only"*;
  `unevaluated_fields` *"fields the validator could not interpret; absent when none"*.
- **Needed:** an unknown `type_name`; what "could not interpret" means.
- **Reading:** an unknown type → `404 not_found`; `unevaluated_fields` lists field paths whose spec
  the core cannot interpret (a `constraints`, a `type_param`, a `type_ref` to a type it does not
  hold) — never unknown DATA fields, which open types make valid (§2.10). A type that extends a
  primitive (e.g. `system/hash`) is checked as that primitive.
- **Confidence:** guess.
- **Phase B verdict:** held — no row disagreed.

## A-JAVA-037 — `dispatch-outbound`'s relay details
- **Where:** GUIDE-CONFORMANCE §7a.1 (*"the relayed `value` IS the params data, passed through as
  `primitive/any` — MUST NOT re-wrap it"*; *"result: { status: uint, result: <downstream result
  entity> }"*), §7a.1a (relayed or wrapped refusal), §7a.1b; core §1.4 PD-2.
- **Needed:** a non-map `value`; whether the outbound EXECUTE carries a `resource`; the target peer of
  a peer-relative `target`; the shapes of local refusals.
- **Reading:** `value` becomes `params.data` verbatim whatever it is; the outbound EXECUTE carries NO
  `resource` (§5.2 *"A sub-dispatch that names NO resource has NO resource"*); the target peer is the
  uri's own peer, else the session's peer (the seam returns to the caller); Dimension 1 is the
  peer-relative path. A gate refusal is relayed as the outer `403 capability_denied`; a deadline or
  a broken session as the outer `503 recv_timeout` / `connection_broken`; a downstream answer is
  wrapped (outer 200). `deadline_ms` above 120 000 is refused `400 invalid_params`.
- **Confidence:** likely.
- **Phase B verdict:** **oracle disagreed** — `origination.a_dial_that_names_a_peer_refuses_a_listener_answering_as_another` (S): the oracle wants `dispatch-outbound` to fresh-dial a THIRD peer through a transport profile the target holds; this reading returned `503 connection_broken` for any target that was not the caller. Fixed by A-JAVA-055. The rest of the entry (verbatim value, no resource, relayed/wrapped shapes) held: `origination` 16/16 after the fix.

## A-JAVA-038 — which pre-establishment frame "is an authenticate"
- **Where:** §4.2 *"A frame is an `authenticate` when its `uri` and `operation` say so; a frame whose
  `uri` or `operation` cannot be read, or is not text, is not one."*; §4.3 *"During connection setup,
  URIs are peer-relative"*.
- **Reading:** read leniently (a non-canonical but well-formed frame is still readable): root `type`
  is `system/protocol/execute`, `operation` is `"authenticate"`, and `uri` canonicalizes to
  `/{local}/system/protocol/connect` (absolute spellings accepted). Anything else — including
  bytes that do not decode or nest past the bound — ends the session with no byte.
- **Confidence:** likely.
- **Phase B verdict:** held — `session_layer`'s pre-establishment rows pass.

## A-JAVA-039 — `authenticate`'s structure step
- **Where:** §4.7 step 4: *"a field the operation's params type declares (§3.8) without `optional:
  true` absent, or any declared field not of its declared type: `400 invalid_request`"*; §4.6
  *Hardening (SHOULD): validate `public_key` length against `key_type` up front.*
- **Reading:** `params` must be a `system/protocol/connect/authenticate` entity (another type →
  `400 invalid_request`); its required members typed; `grant`, if present, a
  `{token: bytes}` map. The SHOULD length check is NOT made up front (the text names no code for
  it); a wrong length fails step 2 or 3.
- **Confidence:** guess.
- **Phase B verdict:** **oracle disagreed** — `session_layer.session_malformed_authenticate_grant_token_400` (M): `grant {token: h''}` must be `400 invalid_request`; a `system/hash` member is judged as a hash (it must decode), not as bytes. Fixed.

## A-JAVA-040 — connect operations on an established session
- **Where:** §4.7 steps 2–4; §4.4 `connect:renew`; §4.2 (`ping` is not core: `501`); §4.10(h).
- **Reading:** order 501 (not `authenticate`/`renew`) → 409 (`authenticate`) → 400 (any of
  `author`, `capability`, `audience`, `expires_at`); `renew` returns what `authenticate` would now
  (floor ∪ live policy, recorded, its included as authenticate's), counted against (h) and refused
  `429 rate_limited` past it; `renew`'s params are not judged.
- **Confidence:** likely.
- **Phase B verdict:** held — the connect-operation rows pass; `renew` at the dialing end too, once dialed sessions were pooled (Phase B).

## A-JAVA-041 — the declared §4.10 bounds
- **Where:** §4.10 (a)–(i): *"each finite and declared"*, recommended defaults.
- **Reading:** (a) 16 MiB; (b) 64; (d) 64 (CBOR heads, outermost = 1); (e) 256 unauthenticated
  sessions, dropping the oldest past it; (f) 10 s; (g) 64 KiB counted on the bytes the channel
  CONSUMES (offer, M1, and every transport message read before establishment — not socket
  read-ahead); (h) 500 handshakes/s, peer-wide (no per-source bucket); the drain deadline after a
  refused `authenticate` 5 s; (i) 10 s.
- **Confidence:** sure (values are the deployment's), likely on the (g) counting point.
- **Phase B verdict:** **oracle disagreed** on the (g) counting point — `session_42a_p4a_…` and `session_42a_p4b_…` (M): §4.10(g) counts through the authenticate's last byte and the protection after it, and NONE of the bytes its transport message carries after it; this peer counted whole messages and ended sessions with no byte. Fixed (per-frame end offsets). The declared values held.

## A-JAVA-042 — an over-maximum frame on an established session is answered and DISCARDED, not closed
- **Where:** §4.10(a) *"before fully buffering or decoding it where the transport allows … whether
  it closes afterwards is its own choice"*; §4.11 *"The close is a CHOICE where the frame was
  consumed whole, and is FORCED where it was not"*, and arm (f) binds (c).
- **Reading:** answer `413 payload_too_large` (request_id `""`) as soon as the length prefix is read,
  then discard the frame's bytes as they arrive without buffering them, so the stream stays
  synchronized and admitted requests keep their responses. Rejected: closing (it would cost an
  admitted request its response, which arm (f) forbids).
- **Confidence:** likely.
- **Phase B verdict:** held — `resource_bounds` over-max_payload → 413 and keeps serving PASS; the multiplexed pre-admission arm PASSES.

## A-JAVA-043 — issuance records: what is recorded, and the record's shape
- **Where:** §5.1 *Issuance records `[MUST]`* (*"recorded by binding
  `system/capability/issued/{hex(h)}` to its content hash h"*; *"a grant minted at a caller's
  request is not"*); `holds_issuance_record` (*"record.content_hash == h"*).
- **Reading:** the record path is bound to the root token itself. Recorded: the self-owner seed
  token, `dispatch-outbound`'s own grant, every `authenticate`/`renew` token, every `request` token.
  Not recorded: `register`/`configure` grants (they carry `minted_under`), `delegate` children.
- **Confidence:** likely.
- **Phase B verdict:** held — the issuance-record rows pass (`security`).

## A-JAVA-044 — `request`'s two ceilings and its expiry terms
- **Where:** §6.2 *Evaluation contract for `request`* steps 2–4; *"A mint under a live entry
  (`request`, the handshake, `renew`) gives its token an `expires_at` no later than the entry's."*
- **Reading:** ask ⊆ presented capability (frames per §5.5a surface 4) AND ⊆ the matched entry: a
  live entry by subset; a dead entry grants nothing, so only an empty ask passes. `expires_at` =
  MIN_DEFINED(cap.expires_at, created+entry.ttl_ms, created+request.ttl_ms, live entry's
  expires_at). Not later than `created_at` → `403 capability_expired`.
- **Confidence:** likely.
- **Phase B verdict:** held for the text; the `-N` DRAFT 1 CAVEAT-MINT rows (mint caveats on `request`/`configure`/handshake) are (D) and not built.

## A-JAVA-045 — where a minted-under chain is "kept"
- **Where:** §6.8 item 5 *"`register` and `configure` persist every link, its verified signature and
  its identities (§6.5) … A chain that is no longer held is not valid."*
- **Reading:** the links and identities go to the content store; each link's verifying signature to
  the content store and its invariant pointer. "Held" = the content store still holds every link
  (it never drops them). Re-read at each use: every link's validity and revocation.
- **Confidence:** likely.
- **Phase B verdict:** held — the `register`/`configure` provenance rows pass.

## A-JAVA-046 — operational-state records
- **Where:** §3.13 (SHOULD populate); *"A record of a session lives exactly as long as its session
  `[MUST]`"*.
- **Reading:** `system/peer/self` is bound at boot; `system/connection/*`, `system/peer/status/*` and
  `system/transport/*` are not written (the MUST then has nothing to bind).
- **Confidence:** sure.
- **Phase B verdict:** held — no row required a record.

## A-JAVA-047 — member types for the `system/hash` members
- **Where:** §5.2 *"A hash that does not decode is malformed whatever its code: member types' 400
  invalid_request for `author` and `capability`"*; §3.2 `deliver_token: {type_ref: system/hash}`.
- **Reading:** `author` and `capability` are decode-tested at member types; `deliver_token` is
  type-tested as bytes only (no sentence names a decode test for it, and nothing core reads it).
- **Confidence:** likely.
- **Phase B verdict:** **oracle disagreed** — `session_layer.session_amend_d9_extension_member_not_core_typed` (A): a mistyped `deliver_token` under a forged signature must answer the signature step's `401`, never a member-types `400`; the oracle reads `deliver_token` as EXTENSION-INBOX's member. The text allows both (it is DECLARED in §3.2's block). Adopted the oracle's reading. **Spec finding candidate.**

## A-JAVA-048 — "the session's peer" for §4.2a protection
- **Where:** §4.2a *"A request whose `author` is the session's peer, on a session whose binding is
  secure … needs no `expires_at`"*.
- **Reading:** `author` equals the identity hash of the `system/peer` the session recorded at
  `authenticate` (built from `{public_key, key_type}` at the floor). Every session here is `ecs`
  (secure), so only a carried request must carry `expires_at`.
- **Confidence:** sure.
- **Phase B verdict:** held — the §4.2a rows pass.

## A-JAVA-049 — a handshake mint under `ttl_ms: 0`
- **Where:** §4.4 *"A token the handshake or `renew` mints under a policy entry — `default` included
  — carries that entry's `ttl_ms` (§5.6's rules, `0` included)"*; §6.2 rule 2 (*a mint at a caller's
  request whose expiry is not later than its creation is refused*).
- **Reading:** the handshake is not "at a caller's request", so it mints the empty-interval token
  (`expires_at = created_at`) rather than refusing; the token is then `capability_expired` at use.
- **Confidence:** likely.
- **Phase B verdict:** held — no row disagreed.

## A-JAVA-050 — the listing prefix is row-1 checked whether or not `resource` is present
- **Where:** §6.3 *"When `resource` is absent, the path checked is the subject the request ranges over
  — for a listing, its prefix"*; *"A grant that covers the root as a named target covers it absent,
  so omitting `resource` is never answered more widely, or less visibly, than naming the prefix
  would be."*
- **Reading:** the prefix gets `check_caller_path` in both cases (with `resource` present the
  dispatch check already covered it, but not under the serve bound). Then every entry.
- **Confidence:** likely.
- **Phase B verdict:** held — the listing rows pass.

## A-JAVA-051 — first-contact canonicalization runs at the lookup
- **Where:** §6.9a.1 *"when a Base58-form policy entry matches, the peer SHOULD canonicalize … impls
  MAY defer"*.
- **Reading:** at every lookup that matches the Base58 key (authenticate, renew, `request`), the
  entry is bound at the hex key and the Base58 binding removed, in that order.
- **Confidence:** sure.
- **Phase B verdict:** held — `policy_dual_form` is outside the core profile; no core row disagreed.

## A-JAVA-052 — a received `CLOSE` and the dialer's outstanding requests
- **Where:** §4.0 *Close* (3) *"Over a secure binding … each of the receiver's requests outstanding on
  that session was **not admitted**"*; §6.12's codes.
- **Needed:** what the caller constructs for a request that was "not admitted".
- **Reading:** they fail `503 connection_broken` locally (the only constructed codes §6.12 defines
  are `recv_timeout` and `connection_broken`). A response that fails §3.3's tests is discarded and
  counted (`Session.discardedResponses`).
- **Confidence:** guess.
- **Phase B verdict:** held — no row disagreed.

## A-JAVA-053 — "allocated" for `is_canonical_peer_id`
- **Where:** §5.2 `is_canonical_peer_id`: *"ALLOCATED means listed in §1.5's seed table with a status
  other than Reserved, so experimental codes, 0xFE included, are allocated"*.
- **Reading:** allocated = `0x01`, `0x02`, `0x03` (allocated, validation deferred), `0xF0`–`0xFE`.
  The canonical-form table (which includes reserved `0x04`–`0x0A`) still decides
  `validate_absolute_path`'s form test, as §5.4 says.
- **Confidence:** likely.
- **Phase B verdict:** held — `peer_canonicalization` 7/7 PASS.

## A-JAVA-054 — strict varint at every decode
- **Where:** §7.3 *One encoding `[MUST]`*: *"A varint of more than one byte whose final byte is
  `0x00`, or of more than nine bytes, is malformed"*.
- **Reading:** one decoder (`Hashes.varint`) for hash format codes and peer-id `key_type` /
  `hash_type`; the codec's older `Varint.decode` stays for the ECF corpus only.
- **Confidence:** sure.
- **Phase B verdict:** held — `peer_canonicalization`, `universal_address_space` PASS.

## A-JAVA-055 — (Phase B, after the oracle) `dispatch-outbound` to a peer that is not the caller
- **Where:** §4.7 *"A dial names a peer"*; §3.13 *"A remote peer's published transports are profiles at
  `system/peer/transport/{peer_id_hex}/{profile-id}` … `EXTENSION-NETWORK` §6.5.1a defines the profile"*
  (not in the snapshot); GUIDE-CONFORMANCE §7a.2a *"a fresh dial to an arbitrary third peer genuinely
  has no core surface"*.
- **Needed:** `origination.a_dial_that_names_a_peer_refuses_a_listener_answering_as_another` drives
  `dispatch-outbound` at a THIRD peer through a profile the target holds. The profile's shape is not
  in the vendored text, so it was read from the oracle's own traffic (`-verbose`): a
  `system/peer/transport/tcp` entity carrying `peer_id` and `endpoint.url = "tcp://host:port"`.
- **Reading:** when the target peer is not the session's, find profiles under
  `system/peer/transport/{hex(identity hash)}/` and any profile anywhere under that subtree whose
  `peer_id` names the target; dial each `tcp://` address (or `addresses`/`address`) over `ecs`,
  authenticate the responder AS the target (§4.7: any other identity ends the dial with no byte),
  send the one EXECUTE, close. No profile or no establishment → `503 connection_broken`, relayed.
- **Confidence:** guess (built after the oracle; the shape is the oracle's, not the text's).
- **Phase B verdict:** this IS the Phase-B fix for an (S) row; the row passes after it.

## Phase B summary — the oracle against the log (go `e76822a4`, session mode, `-profile core`)

- **First contact** (no change needed to connect): 1066 · 590 P · 332 W · **14 F** · 130 S (+18 not-applicable).
  **Final**: 1065 · 600 P · 328 W · **7 F** · 130 S (+19 not-applicable); every FAIL a declared draft row
  (`tools/draft-rows.toml`: the six `-N` CAVEAT-MINT rows and `-M` PUT-RESULT-2). No `budget_exhausted`.
- **The 43 entries written before the oracle (A-JAVA-012..054):** 11 sure · 19 likely · 12 guess · 1 stuck.
  - **sure, and the oracle disagreed: 0.**
  - likely, and the oracle disagreed: 3 — A-JAVA-037 (S, third-peer dial), A-JAVA-041 (M, the (g) count),
    A-JAVA-047 (A, `deliver_token`).
  - guess/stuck, and the oracle disagreed: 1 — A-JAVA-039 (M, `grant.token`); plus A-JAVA-032 only through
    a declared draft row (D).
  - 38 held, two of them (A-JAVA-022, A-JAVA-032's write half) passing rows that are still drafts.
- **What the oracle caught that the log never saw** (implementation slips, not readings): `revoke`'s token
  not judged for width (§4.11 *malformed wins*); the closing flag read when a request ran instead of when it
  was admitted (§4.0 *Close* (3)); and — surfaced only once the third-peer dial existed — the dialer's
  `authenticate` carrying no `grant` (§4.4 *"A serving peer that dials sends `grant` with at least its
  floor"*) and the dialed session being closed before the other end could `renew` on it (no sentence
  requires a dialer to keep a session; pooled per §6.11 (a)).
