# Entity Codec C-ABI Specification

**Version:** 1.1
**Status:** Normative (keystone-authored; not part of V7 core protocol)
**v1.1:** adds the crypto-agility symbol surface (§4.1a, §4.3a) — additive only; the v1.0 Ed25519+SHA-256 floor and every existing signature are unchanged, so this is a minor bump (§9). Decision G2 (per-algorithm symbols, "Option A") is recorded in §4.3a.
**Spec layer:** binding contract. Sits *below* the language peers (`entity-core-protocol-<lang>`) and *beside* the core protocol specs (`spec-data/v0.8.0/`). It does not amend the protocol spec; it specifies a C-ABI surface over the ECF codec that the spec defines.

This specification defines a **single C Application Binary Interface** over the Entity Canonical Form (ECF) codec, peer-id, and crypto primitives of the Entity Core Protocol. It is a language-agnostic contract. **Implementations** of this contract (`entity-core-codec-ffi-rust`, `entity-core-codec-ffi-c`, and any future impl) are interchangeable: a consumer links one shared library and is unaware of which implementation produced it.

> **The normative conformance contract for this specification is §10 (Conformance).** An implementation is conformant iff (a) it exports every symbol in §4 with the declared semantics, and (b) for every test vector it produces **byte-identical encoded output** to — and agrees functionally with — the Go, Rust, and Python reference implementations. The body of this spec defines *what* the ABI is; §10 is *how* conformance is verified. Conformance proves *correct against the test surface*, not *provably bug-free* (keystone standard S8).

---

> **Notation.**
> - **MUST**, **MUST NOT**, **SHOULD**, **MAY** per RFC 2119.
> - Byte sequences shown as hex: `A0`, `F9 7E00`.
> - C signatures use `int32_t` return / `(ptr, len)` argument pairs throughout (§5).
> - "Original bytes" / "wire bytes" mean the exact input octets, never a re-encode (§6, N4).
> - §-pointers into the protocol spec refer to `protocol-generator/shared/spec-data/v0.8.0/`.

---

## 1. Introduction

### 1.1 Purpose

This document specifies a stable C ABI exposing the small, performance-critical, cross-language-correctness surface of the Entity Core Protocol:

- ECF encoding + content-hash computation
- Entity decode with original-byte fidelity
- Peer-id parse/format
- Ed25519 keygen/sign/verify, SHA-256
- Envelope root-hash verification + signature lookup

Everything above this layer — connection management, dispatch, capability chains — is **out of scope** and implemented natively by each peer (§11). The one exception is the DRAFT session (§4.7) and the bytes of the `ecs` channel around it (§4.8): byte-exact, and the same reading everywhere. This is the hybrid split: the codec is the small surface where every language must agree to the byte; the peer machinery is the large surface where native idiom wins.

### 1.2 Why this layer exists

Across the language landscape, CBOR libraries are **not** reliably canonical. Evaluated impls (`research/evaluations/`, the Go/Rust/Python reference history) show that no surveyed CBOR library, out of the box:

- minimizes floats to shortest round-tripping precision (RFC 8949 §4.2 Rule 4 / ECF Rule 4a),
- sorts map keys by encoded-length-then-lexicographic,
- rejects CBOR tags (major-type-6) on receive, and
- preserves original bytes on decode (entity fidelity, V7 §1.8),

*all at once*. Each reference impl had to hand-roll the canonical layer. This ABI gives ecosystems without a credible native canonical-CBOR + Ed25519 stack a drop-in, conformance-proven codec — and gives native-codec ecosystems a bit-identical cross-check oracle.

### 1.3 Scope

| In scope | Out of scope (peer machinery / v2) |
|---|---|
| ECF encode/decode, content_hash | §1.6 frame parsing, the frame-size bound |
| Peer-id parse/format | Connection / transport management: sockets, timeouts, deadlines, the transport's own close |
| Ed25519 (keygen/sign/verify), SHA-256 | Dispatch, capability-chain validation |
| Envelope root-hash verify, signature lookup | Async / callbacks |
| Original-byte fidelity on decode | `included`-preservation policy (peer, N5) |
| DRAFT: the session (§4.7) and the `ecs` channel's bytes — the two flights and the transport messages (§4.8) | When a session starts, closes or is replaced; every bound's value |

### 1.4 Terminology

| Term | Definition |
|---|---|
| ECF | Entity Canonical Form — the deterministic encoding used for hashing (`ENTITY-CBOR-ENCODING.md`) |
| ABI | This C Application Binary Interface — the contract all implementations conform to |
| Implementation / impl | A library that conforms to this ABI (`entity-core-codec-ffi-rust`, `…-c`, …) |
| Arena | A caller-owned region holding decoded-entity bodies across calls (§5, §4.1) |
| Reference impl | The hand-written Go / Rust / Python peers, used as conformance oracles |

---

## 2. Architecture: one ABI, many implementations

```
                    ENTITY-CODEC-C-ABI-V1.md   (this spec — canonical)
                    entitycore_codec.h         (machine-readable face)
                              │ conform to
            ┌─────────────────┼─────────────────┐
   entity-core-codec-ffi-rust │   entity-core-codec-ffi-c   │  (future impls)
   (ciborium/dalek/sha2)      │   (libcbor/tinycbor +       │
                              │    libsodium/monocypher)    │
            └─────────────────┴─────────────────┘
                              │ all build →
                  libentitycore_codec.{so,dylib,dll}   (same name, same header)
                              │ consumed by
        entity-core-protocol-<lang> peers + native-codec cross-check
```

**The spec is canonical; implementations conform or they are wrong (keystone standard S5).** No implementation owns the contract. Architecture/keystone owns the spec; the generator (eventually) emits the implementations from it — they are leaf outputs of a language-agnostic spec, exactly as `entity-core-protocol-<lang>` peers are.

### 2.1 Interchangeability (the drop-in property)

All conforming implementations:

- export the **same symbols** (§4) with the **same semantics**,
- ship the **same C header** (`entitycore_codec.h`),
- build to the **same artifact name** — `libentitycore_codec.so` / `.dylib` / `.dll` — with **no `-rust` / `-c` suffix**. A consumer swaps the binary without recompiling or re-binding.

**Implementations differ only in binary, not in interface or output.** Binaries are obviously not byte-identical to each other; their *codec output* MUST be (§10). Provenance (which impl, which version, which spec version) is carried in **build/version metadata**, queryable at runtime via §4.6 — never in the filename.

### 2.2 Implementation independence + cross-feeding

Implementations are developed **independently** (neither anchors to the other's bugs) but **cross-feed**: a divergence surfaced in one is a candidate bug in the other and a candidate ambiguity in this spec (S3). Sequencing is not strictly parallel and order is not prescribed; both MUST pass §10 against the same vector corpus.

---

## 3. Canonical-enforcement obligations (NON-NEGOTIABLE)

Every implementation MUST enforce the following regardless of which underlying CBOR/crypto library it links. **A library dependency MAY provide primitives; it MUST NOT be trusted for the canonical guarantees.** These mirror conformance-invariants N1–N4 (`research/diagnostics/conformance-invariants.md`).

### 3.1 (N1) Format-code framing is LEB128 varint, not a fixed byte

Hash format codes (V7 §1.2), peer-id `key_type`/`hash_type` (V7 §1.5), and multicodec framing (V7 §7.3) MUST be encoded/decoded as LEB128 varints via the §4.1 primitives — **not** as a hard-coded single byte. Currently allocated codes (`0x00`/`0x01`/`0x02`) are < `0x80` and encode identically today; a fixed-width impl breaks silently at the first code ≥ `0x80`. Conformance includes a synthetic ≥`0x80` vector.

### 3.2 (N2) Tag rejection requires an explicit recursive scanner

The decode path MUST reject any CBOR **major-type-6** item appearing anywhere in a `data` field, at any nesting depth, returning `EC_DECODE_ERROR` (the peer surfaces `400 non_canonical_ecf`). Implementations MUST NOT rely on library defaults (which commonly accept/strip/interpret tags) and MUST NOT strip, preserve, or interpret tags. (File marker tag 55799 is never valid on the wire.)

### 3.3 (N3) Empty params/map encodes as the single byte `0xA0`

An empty CBOR map MUST encode as exactly `0xA0`. Serializer "optimizations" (null, omitted field, non-minimal map) are non-conformant. (F5 — RESOLVED: the old Appendix A.1 `empty_map` hash `44136fa3…` was wrong and arch patched it; the empty-data boundary is now pinned by fixture vector `content_hash.1` over `{type:"system/empty", data:{}}` → `005f3139e342…0ca396b`. The `0xA0` encoding requirement was always correct and is unaffected. See `SPEC-FINDINGS-LOG.md` F5.)

### 3.4 (N4) Entity fidelity — never re-serialize on forward

Per V7 §1.8, after a hash is validated the original bytes MUST be forwarded, never a re-encode of the decoded structure. The decode surface MUST therefore hand the caller the **exact original wire bytes** alongside the decoded view (§4.1, resolved as option (a)).

### 3.5 Shortest-float minimization

Per RFC 8949 §4.2 Rule 4 + ECF Rule 4a, floats MUST encode to the shortest precision that round-trips, with exact f16 encodings for specials: NaN `F9 7E00`, −0 `F9 8000`, +Inf `F9 7C00`, −Inf `F9 FC00`. No surveyed library does this automatically; the implementation owns it. Conformance pins `1.0`, `1.5`, `32768.0` (`F9 7800`), `65504.0` (`F9 7BFF`), NaN, ±Inf, ±0.

### 3.6 Canonical map-key ordering

Map keys MUST be sorted by **encoded length, then bytewise lexicographic** (the CTAP2 canonical rule, RFC 8949 §4.2.1 length-first variant). Conformance pins the `map_keys` category.

### 3.7 Strict Ed25519 verification

`ec_ed25519_verify` implements an **exact** set of refusals, the one core §7.3 rules (post-`0.8.3.30`, C DRAFT 5 item 7; not yet folded). With public key `A`, signature `R ‖ S`, and `k = SHA-512(R ‖ A ‖ M)` reduced modulo `L`, it MUST return `EC_SIGNATURE_INVALID` when, and only when, one of these holds:

1. `S ≥ L`, the group order (RFC 8032 §5.1.7).
2. The encoding of `A` or of `R` is not canonical: its `y` is not less than `p = 2^255 − 19`, or it encodes `x = 0` with the sign bit set. A 32-byte string that decodes to no curve point at all is refused here too; it is not an encoding of anything.
3. `A` or `R` is of small order: `[8]P` is the identity.
4. The cofactorless equation `[S]B = R + [k]A` does not hold.

In every other case it MUST return `EC_OK`. **A verifier that refuses more or fewer is non-conformant**, because the point of an exact set is that two verifiers agree on every byte string. Two consequences follow, and both have caught real libraries:

- **No check may be left to the library's defaults.** A verifier that accepts `S + L`, a small-order `R`, or a non-canonical `A` gives one answer where another verifier gives the other, and anyone can produce those inputs from public bytes. Some Ed25519 libraries reject only `S ≥ 2^253` and reduce `S` modulo `L`; some accept small-order points.
- **No check may be added.** The equation is the cofactorless one, so a signature that verifies only under the cofactored equation `[8][S]B = [8]R + [8][k]A` is refused. Prime-order subgroup membership is **not** tested: a public key that is a genuine key plus a point of order 8 is canonical and not of small order, and when its equation holds it MUST be accepted.

The rule does not order its checks. Every input it refuses is refused whichever check runs first, so an implementation MAY run them in any order.

**Conformance input.** The known-answer corpus `protocol-generator/shared/test-vectors/ed25519-strict/ed25519-strict-vectors.json` carries one vector per refusal plus accept controls, each with its `expect`. An implementation conforms to this section when `ec_ed25519_verify` returns `EC_OK` on every `accept` vector and `EC_SIGNATURE_INVALID` on every `refuse` vector. The cross-impl differential (§10) drives every vector against both implementations and fails on any verdict that differs from `expect`. The C implementation meets the set with libsodium's `crypto_sign_verify_detached` unchanged; the Rust implementation adds explicit encoding and small-order checks in front of ed25519-dalek's `verify`, which accepts small-order and non-canonical points on its own.

Ed448 is covered by §3.8, not here.

### 3.8 Strict Ed448 verification

`ec_ed448_verify` implements an **exact** set of refusals, the one core §7.3 rules for Ed448 (post-`0.8.3.30`, C DRAFT 9 item 7; not yet folded). The variant is **pure Ed448 with an empty context** (RFC 8032 §5.2), not Ed448ph and not Ed448 with a non-empty context. With public key `A`, signature `R ‖ S` (57 octets each), and `k = SHAKE256(dom4(0, "") ‖ R ‖ A ‖ M, 114)` reduced modulo `L`, verification follows RFC 8032 §5.2.7 and MUST return `EC_SIGNATURE_INVALID` when, and only when, one of these holds:

1. `S ≥ L`, the group order.
2. The encoding of `A` or of `R` is not canonical: its last octet has any of its low seven bits set, its `y` is not less than `p = 2^448 − 2^224 − 1`, or it encodes `x = 0` with the sign bit set. A 57-octet string that decodes to no curve point is refused here too.
3. `A` or `R` is of small order: `[4]P` is the identity. On edwards448 these are exactly the four points `(0, 1)`, `(0, −1)`, `(1, 0)` and `(−1, 0)`.
4. The cofactorless equation `[S]B = R + [k]A` does not hold.

In every other case it MUST return `EC_OK`. **A verifier that refuses more or fewer is non-conformant**, for the reason §3.7 gives. As there:

- **No check may be left to the library's defaults.** The common Ed448 libraries compute on a 4-isogenous curve or a Decaf-style encoding that discards a point's torsion component. Such a library cannot evaluate the cofactorless equation on the points as encoded, and will typically accept small-order `A` or `R` and signatures that hold only under the cofactored equation `[4][S]B = [4]R + [4][k]A`.
- **No check may be added.** Prime-order subgroup membership is **not** tested: a public key that is a genuine key plus a point of order 2 or 4 is canonical and not of small order, and when its cofactorless equation holds it MUST be accepted. A library whose key decoder refuses any point with a torsion component refuses more than the set. `S = 0` is not a refusal of its own.

The rule does not order its checks, so an implementation MAY run them in any order. Verification takes only public inputs, so a variable-time implementation of it is acceptable.

**Conformance input.** The known-answer corpus `protocol-generator/shared/test-vectors/ed448-strict/ed448-strict-vectors.json` carries one or more vectors per refusal, the mixed-order accepts that tell the exact set apart from a subgroup-checking one, and the context and Ed448ph rows, each with its `expect`. An implementation that provides Ed448 conforms to this section when `ec_ed448_verify` returns `EC_OK` on every `accept` vector and `EC_SIGNATURE_INVALID` on every `refuse` vector. The cross-impl differential (§10) drives every vector against both implementations and fails on any verdict that differs from `expect`. Neither implementation meets the set through its Ed448 library's verifier: the C implementation evaluates the checks and the equation itself on the untwisted curve over the vendored curve448 field arithmetic, and the Rust implementation does the same over ed448-goldilocks' untwisted point addition, unchecked decompression and reduction modulo `L`. Signing and key derivation are unchanged.

---

## 4. Symbol surface

All functions return `int32_t` (§7 error codes) unless noted. All buffers are `(ptr, len)` pairs (§5). The authoritative declarations live in `entitycore_codec.h` (this spec's machine-readable face); the tables below are normative on semantics.

### 4.1 ECF / hash / entity

| Symbol | Signature (abbrev.) | Behavior |
|---|---|---|
| `ec_encode_ecf` | `(type_ptr,type_len, data_ptr,data_len, out_ptr,out_cap, out_len_ptr)` | ECF-encode `{type, data}` to caller buffer; `EC_OUT_OF_SPACE` writes required size to `out_len_ptr`. Enforces §3.5/§3.6. |
| `ec_content_hash` | `(type_ptr,type_len, data_ptr,data_len, out_ptr)` | `content_hash = varint(format_code 0x00) ‖ SHA256(ECF({type,data}))`; writes 33 bytes. |
| `ec_decode_entity` | `(bytes_ptr,len, arena, out_type_ptr,out_type_len, out_data_ptr,out_data_len, out_orig_ptr,out_orig_len)` | Decode entity into `type`+`data` slices in `arena`; **AND (N4, option a)** write `out_orig_ptr`/`out_orig_len` = a borrowed slice of the **exact original input bytes** of the decoded entity (lifetime tied to the caller's `bytes_ptr` buffer per §5 rule 1). Runs the §3.2 tag scanner; rejects with `EC_DECODE_ERROR`. |
| `ec_hash_format_code_encode` | `(code:uint64, out_ptr,out_cap, out_len_ptr)` | LEB128-encode a format code (N1 primitive). |
| `ec_hash_format_code_decode` | `(in_ptr,in_len, out_code:*uint64, out_consumed:*size_t)` | LEB128-decode a format code (N1 primitive). |

#### 4.1b The FAILURE SET of the encode/hash entry points (v1.2, 2026-09-08)

**Until this section existed, §4.1 declared a behaviour for each symbol and no failure set at
all — so two conforming implementations refused different inputs and neither was violating
anything written down.** Measured 2026-09-07 by `conformance/abi_failset_probe.c`, both
libraries `dlopen`ed side by side: for `ec_content_hash` the two impls **disagree on 5 of 8
`type` inputs**, every divergent case a `type` whose bytes are not valid UTF-8 — the Rust impl
answers `EC_INVALID_ARGUMENT`, the C impl hashes the bytes as given.

**The protocol settles it, and the sentence is normative.** `ENTITY-CBOR-ENCODING.md` §9.2
*Decoder Requirements* item 5: **"Validate UTF-8 in text strings."** An entity's `type` is a CBOR
major-3 text string (§9.1's table; major type 3 is *"Length in bytes (UTF-8)"*), so ECF that
carries a non-UTF-8 `type` is bytes no conformant decoder may accept. An encoder that produces
them has produced invalid ECF, and a content hash over invalid ECF addresses nothing.

**Normative, therefore:**

| Condition | Result |
|---|---|
| any required pointer argument is `NULL` | `EC_INVALID_ARGUMENT` |
| `type` is not valid UTF-8 (`ENTITY-CBOR-ENCODING` §9.2 item 5) | `EC_INVALID_ARGUMENT` |
| output buffer too small (variable-length forms only) | `EC_OUT_OF_SPACE`, required size at `out_len_ptr` |
| unsupported `format_code` (`_with_format` only) | `EC_DECODE_ERROR` |
| otherwise | `EC_OK` |

**On any non-`EC_OK` return the output buffer is UNSPECIFIED and MUST NOT be read.** This is the
half that bites: a caller which ignores the return code compares an unwritten buffer and answers
`400 hash_mismatch` — *an accusation about the submitter's bytes for a refusal that is the
peer's own*. Measured on `asm-x86_64` (2026-09-07) with `EC_OUT_OF_SPACE`; the same shape reaches
every consumer the moment `EC_INVALID_ARGUMENT` becomes producible.

**MIGRATION, STATED BECAUSE IT IS A BEHAVIOUR CHANGE FOR EVERY LINKING PEER AND NOT A PATCH.**
The C impl is the one that moves. It MUST NOT move before its consumers check the return code,
because today a non-UTF-8 `type` is silently hashed and afterwards it yields an untouched output
buffer — trading a wrong answer for a *differently* wrong one. Order:

1. this declaration (done);
2. the cross-impl differential drives REFUSAL inputs and reports the divergence per run — a green
   run over valid vectors only is a shared happy path, not interchangeability (done);
3. audit every consumer of `ec_content_hash*` / `ec_encode_ecf` for an unchecked return code;
4. then the C impl refuses, and the differential's refusal block becomes a hard failure.

Steps 3–4 are open; `ffi-generator/c-abi/status/FFI-ARM-STATE.md` §3 tracks them.

A standalone `ec_entity_original_bytes(bytes_ptr,len, out_ptr,out_len_ptr)` MAY be provided as a convenience that validates a single entity and returns its original-byte span; it is OPTIONAL because `ec_decode_entity` already satisfies N4.

#### 4.1a Format-aware content_hash (v1.1)

| Symbol | Signature (abbrev.) | Behavior |
|---|---|---|
| `ec_content_hash_with_format` | `(type_ptr,type_len, data_ptr,data_len, format_code:uint64, out_ptr,out_cap, out_len_ptr)` | `varint(format_code) ‖ DIGEST_format(ECF({type,data}))`. **Supported codes (V7 §1.2 seed table): `0x00` → SHA-256 (33 B), `0x01` → SHA-384 (49 B).** Variable-length output honors the `EC_OUT_OF_SPACE` protocol. **Any unsupported code → `EC_DECODE_ERROR`** (`unsupported_content_hash_format`); this is an *interpretation* error per V7 §1.2 (v7.68), not a routing miss. `ec_content_hash` (§4.1) is the `0x00` SHA-256 convenience alias. |
| `ec_encode_bare_value` | `(in_ptr,in_len, out_ptr,out_cap, out_len_ptr)` | **Test-only (not a protocol surface).** Decodes one canonical ECF value and re-encodes it through the bare canonical encoder, making the Class-A encoder core reachable across the ABI for the cross-impl differential (closes finding F6). Canonical CBOR in → canonical CBOR out (identity for canonical input). |

### 4.2 Peer ID

| Symbol | Behavior |
|---|---|
| `ec_peerid_parse` | Parse `Base58(varint(key_type) ‖ varint(hash_type) ‖ digest)` → key_type, hash_type, digest (V7 §1.5). Bitcoin alphabet. |
| `ec_peerid_format` | Format the above to a Base58 string into the caller buffer. |

### 4.3 Crypto

| Symbol | Behavior |
|---|---|
| `ec_ed25519_keygen` | Writes 32-byte priv + 32-byte pub. |
| `ec_ed25519_sign` | Signs message; writes 64-byte signature. |
| `ec_ed25519_verify` | `EC_OK` if valid; `EC_SIGNATURE_INVALID` otherwise. |
| `ec_sha256` | SHA-256; writes 32 bytes. |

#### 4.3a Crypto agility (v1.1) — per-algorithm symbols (decision G2)

**Decision G2 — Option A (per-algorithm symbols), ratified.** The agility surface adds one symbol per algorithm rather than a generic `ec_hash(code,…)` / `ec_sign(key_type,…)` dispatcher. Rationale, grounded in this spec: the v1.0 crypto surface is *already* per-algorithm (`ec_ed25519_*`, `ec_sha256`), while only the §3.1/N1 **framing** layer is generic (LEB128 codes round-trip arbitrary `key_type`/`hash_type`/`format_code`). Option A extends the established pattern, keeps each symbol simple/auditable, keeps the cross-impl differential legible (one symbol = one algorithm), and lets new algorithms land as **validated-not-required** exports without disturbing the Ed25519+SHA-256 conformance floor. The seed-table switch stays at the call site, not inside the library.

| Symbol | Behavior |
|---|---|
| `ec_sha384` | SHA-384 (content_hash_format `0x01` digest); writes 48 bytes. |
| `ec_ed448_keygen` | Writes 57-byte priv (seed) + 57-byte pub (RFC 8032 Ed448, key_type `0x02`). |
| `ec_ed448_seed_to_pubkey` | Derive the 57-byte public key from a 57-byte seed. |
| `ec_ed448_sign` | Ed448 pure (no context) sign; writes the 114-byte signature. |
| `ec_ed448_verify` | `EC_OK` if valid; `EC_SIGNATURE_INVALID` otherwise — exactly the refusals of §3.8. |

**Conformance status (v1.1).** Ed25519 + SHA-256 + SHA-384 are the implemented floor across conforming impls. **Ed448 is validated-not-required:** an implementation MAY return `EC_INTERNAL_ERROR` for the `ec_ed448_*` symbols if it has not bound an Ed448 provider (libsodium has none), declaring so via `ec_impl_info`. **An implementation that does provide `ec_ed448_verify` MUST implement §3.8's exact set** — optional to carry, not optional to get right. Both conforming implementations carry Ed448 today: the Rust impl over `ed448-goldilocks`, the C impl over a vendored OpenSSL curve448. Phase-3a/3b families (BLAKE3, ML-DSA) are out of scope here (v7.67 §13.7).

### 4.4 Envelope verification

| Symbol | Behavior |
|---|---|
| `ec_envelope_verify_root_hash` | Decode envelope; verify `root.content_hash` matches the encoded root entity. |
| `ec_envelope_find_signature_for` | Scan `included` for a `system/signature` entity with `data.target == target_hash`; return its bytes. |

### 4.5 Arena management

| Symbol | Behavior |
|---|---|
| `ec_arena_new` | `() → ec_arena_t*` — allocate a caller-owned arena for decoded entity bodies. |
| `ec_arena_reset` | Free all allocations within; keep the arena. |
| `ec_arena_free` | Free the arena entirely. |

### 4.6 Introspection (provenance, since the artifact name is shared)

| Symbol | Behavior |
|---|---|
| `ec_abi_version` | `() → const char*` — this ABI spec version (e.g. `"1.0"`). All conforming impls return the same value for a given ABI revision. |
| `ec_impl_info` | `() → const char*` — implementation provenance string: impl id (`"rust"`/`"c"`), impl version, conformed spec-data version (e.g. `"rust 0.1.0 / ecf-c-abi 1.0 / spec-data v7.56"`). This is how consumers tell which library they linked — not the filename. |

### 4.7 Session — DRAFT, not yet in `entitycore_codec.h` (targets ABI 1.3)

> **Status: DRAFT (2026-10-06; revision 4 on 2026-10-07; transport moved to revision 14 on 2026-10-12).** Tracks
> the core proposal post-`0.8.3.25` S-1 (one hybrid Noise session per connection), which is not folded: the handshake
> as revisions 3–14 write it (unchanged since revision 3), the transport as revision 14 writes it — plaintext
> `type ‖ body`, `DATA` and `CLOSE` only, no rekeying and no padding. **Both implementations carry it** (C over
> libsodium 1.0.22, Rust over RustCrypto `ml-kem` 0.3.2), written independently of each other, and their seeded
> vectors (`C-ABI-SESSION-VECTORS-DRAFT.md`) agree on every field — the agreed set is
> `conformance/session-vectors-draft.json`. **The Go reference's independently produced vectors agree on every
> handshake, retry-prologue and transport field** (2026-10-12); the negative codes are this ABI's alone. The
> symbols are exported, but declared only in `entitycore_session_draft.h`; nothing below enters
> `entitycore_codec.h` or §10's conformance contract until the proposal folds. Open points the ruling may move are
> marked ⚑.

**Why the session is in the codec ABI at all.** §1.3 puts connection management out of scope, and that stays true:
transport, timeouts and when to close remain peer machinery (the framing of the flights and of the transport messages
moved in later, as §4.8, above this section's symbols and changing none of them). What moves in is the
**cryptographic state machine** — the hybrid handshake and the transport record cipher — because it is the
same kind of surface as the codec: small, byte-exact, and the place every language must agree to the byte. The
alternative is 18 C-ABI-consuming languages (COBOL, Forth, two assemblers among them) each writing a Noise state
machine over primitives. This is additive (minor bump, §9), and it is the first ABI surface that holds state across
calls; §5 rule 5's *"no state held across calls"* gains its one exception, an opaque handle the caller owns.

**Suite.** Exactly one: `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256` — Noise rev 34 `NN` with the HFS `e1`/`ekem1`
tokens, ML-KEM-768 per FIPS 203. Token processing, as revision 4's §4.0 now writes it normatively:
`e1` → EncryptAndHash(ek), which is MixHash(ek) because NN message 1 has no key; `ekem1` → EncryptAndHash(ct),
**then** MixKey(ss). `M1` = 1,216 bytes,
`M2` = 1,152 bytes; any other length is refused. The responder applies FIPS 203 §7.2's encapsulation-key check to
`e1`. An all-zero X25519 output aborts.

| Symbol | Behavior |
|---|---|
| `ec_session_new(role, prologue, prologue_len, out_session)` | Allocate a handshake state for `EC_SESSION_INITIATOR` (1) or `EC_SESSION_RESPONDER` (2) under the one suite, with the caller-built prologue (`"entity-core-session/1" ‖ offer [‖ k]`). Fresh ephemerals from the OS CSPRNG. |
| `ec_session_free(session)` | Zeroize every key and free. Accepts `NULL`. |
| `ec_session_write_handshake(session, out, out_cap, out_len)` | Initiator: writes `M1`. Responder (after reading `M1`): writes `M2`. The Noise message only — the 2-byte length and the flight bytes around it are the caller's. |
| `ec_session_read_handshake(session, in, in_len)` | Responder reads `M1`; initiator reads `M2`. Enforces the lengths, the ek check, the zero-DH abort, and `M2`'s tags. Any failure → `EC_SESSION_FAILED`, after which the handle accepts only `ec_session_free`. |
| `ec_session_is_established(session)` | `1` once both handshake messages are processed, else `0`. |
| `ec_session_handshake_hash(session, out32)` | The current `h`: before establishment the running handshake hash, after it the final `h` — the session's binding, which the identity proofs sign. Public, not secret. |
| `ec_session_seal(session, type, body, body_len, out, out_cap, out_len)` | One transport message: plaintext `type ‖ body`, encrypted with empty associated data under the next send nonce; writes `len16be ‖ ciphertext`. `type` ∈ {`EC_SESSION_DATA` 1, `EC_SESSION_CLOSE` 2}; a `CLOSE` has an empty body; `EC_SESSION_MIN_CT` (17) ≤ ciphertext ≤ `EC_SESSION_MAX_CT` (65,535), so a `DATA` body is 0–65,518 bytes. |
| `ec_session_open(session, ct, ct_len, out_type, body, body_cap, body_len)` | Decrypt one ciphertext (without its length prefix) under the next receive nonce; the first plaintext byte is the type, the rest is the body (nothing is stripped). A tag failure, an unknown type (anything but 1 or 2), a `CLOSE` with a non-empty body, anything after a `CLOSE`, or `ct_len` outside 17–65,535 → `EC_SESSION_FAILED` (terminal, as above). |
| `ec_session_counter(session, direction)` | Messages carried in that direction (the nonce), so the host can close before 2⁶⁴ − 1 and apply its own replacement policy (revision 14 RECOMMENDS a fresh exchange within 24 hours; the library holds no clock). |
| `ec_offer_encode` / `ec_offer_parse` | The flight-1 offer: `"ECS" 0x01 ‖ n ‖ n × (len ‖ name)`, with the malformed-offer rules (n 1–16, names 1–64 bytes in `0x21`–`0x7E`, no duplicates). Parse reports bytes consumed. |

**Test-only.** `ec_session_new_seeded(role, prologue, prologue_len, x25519_ephemeral32, mlkem_seed64,
encaps_coins32, out_session)` replaces the CSPRNG for known-answer vectors. It is compiled only when the
implementation is built with `EC_TEST_SEEDS`, and a release artifact MUST NOT export it (checked by the release
build's symbol list). It exists because the vector exchange needs seeded `M1`/`M2` from two implementations.

**Semantics both implementations share, where the table is silent** (each was a divergence or an open choice
when the two were written, and is settled here):
- **Which failures are terminal.** Malformed or failing wire input and every cryptographic failure →
  `EC_SESSION_FAILED`, after which every call except `ec_session_free` answers it. A caller error — a call in the
  wrong phase or role, `type` 0, a seal whose ciphertext would exceed 65,535 bytes, a bad direction — is
  `EC_INVALID_ARGUMENT` and leaves the session alive. `EC_OUT_OF_SPACE` from seal or open consumes no nonce, so the
  retry succeeds.
- **Seal's caller errors (revision 14)** — a `type` other than 1 or 2, a `CLOSE` with a body, any seal after a sealed
  `CLOSE`, a body over 65,518 bytes — are `EC_INVALID_ARGUMENT`, consume no nonce, and are checked before
  `EC_OUT_OF_SPACE`. **A `DATA` with an empty body is legal** (17 bytes): revision 14 says the body is *"bytes of the
  §1.6 frame stream"* and sets the minimum at the tag plus the type byte, and Go's vectors carry one ⚑.
- **Open's order (revision 14).** Anything after an opened `CLOSE` fails before decryption. After decryption, the
  malformed checks (unknown type, a non-empty `CLOSE` body) run **before** `EC_OUT_OF_SPACE`, so a malformed message
  is terminal whatever the caller's buffer. An opened `CLOSE` ends the receive direction; the next open kills the
  session. A sealed `CLOSE` ends only the send direction: the session still opens.
- **No rekeying, no padding, no key limit (revision 14).** There is no `Rekey()` at all: one key per direction for
  the life of the session, and the nonce runs from 0. **Nonce 2⁶⁴ − 1 is never used** (Noise §5.1 reserves it, and
  revision 14 has the peer close before reaching it): a seal or an open at that nonce is `EC_SESSION_FAILED`. That
  makes `2⁶⁴ − 2` the last nonce either end will use, and leaves to the host whether the message there is a `CLOSE`
  (⚑ — the text says *"a peer closes a session before a nonce reaches 2⁶⁴ − 1"* and does not say whether the
  `CLOSE` itself must fit below it; no host can reach the bound in practice).
- **`CLOSE` ends a direction.** After sealing a `CLOSE`, every seal is `EC_INVALID_ARGUMENT`; after opening one,
  every open is `EC_SESSION_FAILED`. Whether a `CLOSE` falls on a frame boundary is the caller's to check (the
  library does not parse frames).
- **`ec_session_handshake_hash`** returns the current `h` at any point after the first handshake message, so a
  vector can record `h` after each message; after the handshake it is the session's binding.
- **`ec_session_counter`** has no error channel: a `NULL` handle or an unknown direction answers `UINT64_MAX`, a
  value no counter reaches — never `0`, which reads as a fresh session.
- **Offer codec.** Encode: a `NULL` pointer → `EC_INVALID_ARGUMENT`; a rule violation (count, length,
  non-printable, duplicate) → `EC_ENCODE_ERROR`. Parse: any violation or truncation → `EC_DECODE_ERROR`; trailing
  bytes are left unread and reported through `consumed`. A name's bytes are `0x21`–`0x7E`: printable
  ASCII **without the space**, so no reader trims one (core revision 5 settled it; this ABI accepted `0x20` before). A duplicate is a byte-equal name.
- **The empty payloads are still processed**: message 1's `EncryptAndHash(empty)` is a `MixHash` of nothing and
  moves `h`; message 2's carries a 16-byte tag. Skipping either is the most likely way an implementation diverges.
- **The ek check runs where the ek is read** (the responder's `ec_session_read_handshake` of `M1`), so every refusal
  surfaces at a read. Both providers also check it inside encapsulation (libsodium's `enc` and `ml-kem`'s key
  decode each refuse a non-reduced key, verified); the explicit check stays so the rule survives a provider change.

**Changes from revision 4 (2026-10-12) — every one breaks a revision-4 caller; the surface is DRAFT, so no major bump:**

| Symbol | Revision 4 | Revision 14 |
|---|---|---|
| `ec_session_seal` | `(session, type, body, body_len, pad_len, out, out_cap, out_len)`; plaintext `body ‖ type ‖ 0x00 × pad_len` | **`pad_len` removed**: `(session, type, body, body_len, out, out_cap, out_len)`; plaintext `type ‖ body` |
| `ec_session_open` | strips trailing zeros; last non-zero byte is the type; `REKEY` runs `Rekey()`; enforces the 2¹⁶ key limit | first byte is the type, nothing stripped; no `Rekey()`, no key limit; an all-zero plaintext is now simply type `0x00`, unknown |
| `ec_session_key_uses` | messages the current key had protected | **removed** (there is one key per direction) |
| `EC_SESSION_REKEY` (3) | the signalled-rekey type | **removed**; `0x03` is an unknown type at open and `EC_INVALID_ARGUMENT` at seal |
| `EC_SESSION_KEY_MAX_MESSAGES` (65536) | the per-key limit | **removed** |
| `EC_SESSION_MIN_CT` | — | **added**, 17 (the type byte and the tag) |

Unchanged: every handshake symbol and its bytes, `ec_session_counter`, the offer codec, the test-only symbols, and
`EC_SESSION_FAILED`.

**New error code (⚑ §9 makes an error-code change a major bump; this one is additive and is argued as minor):**
`EC_SESSION_FAILED -10` — the handshake or a transport message failed; the session is dead.

**Conformance (§10) for this section, when it leaves DRAFT.** Both implementations reproduce the seeded vectors
byte-for-byte (`M1`, `M2`, `h` after each message, both Split keys, the retry prologue, and the transport messages
in each direction through a `CLOSE` each way), the FIPS 203 ML-KEM-768 KATs and the Noise rev 34 vectors for the parts
they cover; and they agree with the Go reference's independently produced vectors (they do, at revision 14). Implementations: C over libsodium ≥ 1.0.21
(`crypto_kem_mlkem768_*`, already statically linked), Rust over RustCrypto `ml-kem`.

### 4.8 Channel framing (`ecs`) — DRAFT, not yet in `entitycore_codec.h` (targets ABI 1.3)

> **Status: DRAFT (2026-12-09).** Frames the `ecs` channel binding (`ENTITY-CHANNEL-ECS.md` 1.3 §2–§3) and the core's
> transport messages (`ENTITY-CORE-PROTOCOL.md` 0.8.4.11 §4.0) over §4.7's session; both are cited from
> `protocol-generator/shared/spec-data/v0.8.4.11/`. **Both implementations carry it**, each written from this section.
> Declared only in `entitycore_session_draft.h`, and it leaves DRAFT with §4.7. Open points are marked ⚑.

**Why.** §4.7 moved the cryptographic state machine in and left the bytes around it to every peer: the offer, the
status byte, the retry, `0xFF`, the `len16`s, the malformed-flight rules, and the byte stream over `DATA` bodies. That is
the same kind of surface as the session — byte-exact, one reading — and every consumer of this ABI wrote it by hand. It
moves in **sans-IO**: the library never touches a socket, a clock or a thread. The caller feeds whatever bytes arrive,
writes whatever the library has queued, and owns every deadline, every bound's value and the transport's own close. A
language that cannot hand a C library a file descriptor can bind that. It also runs unchanged over a WebSocket, because
`feed` never sees message boundaries (`ENTITY-CHANNEL-ECS.md` §6: a receiver reassembles by `len16`).

| The library | The caller |
|---|---|
| Builds flight 1: the offer of exactly the one suite, never narrowed (ECS §2), `len16`, `M1` | Reads and writes the transport; blocking, non-blocking or event-driven, as it likes |
| Parses flight 1 byte by byte and refuses it at the first byte that cannot begin a well-formed one | Every deadline (§4.10 (f), (i)) and every drain deadline (§4.0 *Close*, §4.2) |
| Skips an `M1` under an unsupported `offer[0]` by its `len16`, then answers `k` or `0xFF` | The value of §4.10 (g)'s bound, and closing when it passes (the library supplies the count) |
| Answers `0x00 ‖ len16 ‖ M2`; parses the responder's answer; refuses a wrong `M1`/`M2` length at its `len16` | §1.6 frame parsing and §4.10 (a) |
| Delimits, seals and opens every transport message; enforces the whole of §4.0's *malformed* list | When to send `CLOSE`, and closing the transport after both have passed |
| The byte stream of `DATA` bodies in each direction, split at 65,518 bytes | Serializing calls on one handle (below) |

| Symbol | Behavior |
|---|---|
| `ec_ecs_new(role, out)` | A channel handle for `EC_SESSION_INITIATOR` or `EC_SESSION_RESPONDER`, CSPRNG ephemerals. The initiator queues flight 1 at once: `"ECS" 0x01 ‖ 0x01 ‖ 0x2C ‖ suite ‖ 0x04C0 ‖ M1`, 1,268 bytes, under the prologue `"entity-core-session/1" ‖ offer`. The responder queues nothing. |
| `ec_ecs_free(ecs)` | Zeroize and free, the §4.7 session with it. Accepts `NULL`. |
| `ec_ecs_feed(ecs, in, in_len, consumed)` | Process received bytes, in order and in any chunking down to one at a time: the flights, then every transport message they complete, in the same call. Writes the bytes it took to `consumed`: all of them on `EC_OK`. |
| `ec_ecs_want(ecs)` | `size_t`: input bytes that complete the element being parsed (one byte of the offer prefix, a `len16`'s remaining bytes, the rest of a name, `M1`, `M2`, a skipped `M1`, a transport message's ciphertext); `0` when the handle takes no more input. Feeding more is allowed. |
| `ec_ecs_pending(ecs)` | `size_t`: bytes queued for the caller to write. |
| `ec_ecs_take_output(ecs, out, out_cap, out_len)` | Moves up to `out_cap` queued bytes into `out`, oldest first, and writes the count. A partial take is normal, never `EC_OUT_OF_SPACE`. |
| `ec_ecs_state(ecs)` | A bitmask, `0` while the exchange runs: `EC_ECS_ESTABLISHED` 0x01, `EC_ECS_FAILED` 0x02, `EC_ECS_CLOSE_RECEIVED` 0x04, `EC_ECS_CLOSE_SENT` 0x08, `EC_ECS_RX_MID_FRAME` 0x10 (the received stream ends inside a §1.6 frame). `EC_INVALID_ARGUMENT` for `NULL`. |
| `ec_ecs_binding(ecs, out32)` | The binding value: the final handshake hash `h` (ECS §2 *Keys*, §5). `EC_INVALID_ARGUMENT` before establishment. |
| `ec_ecs_fed(ecs)` | `uint64_t`: every byte `feed` has taken, from the first. |
| `ec_ecs_fed_whole(ecs)` | `uint64_t`: `ec_ecs_fed` less the bytes of a transport message not yet whole. Equal to it before establishment. |
| `ec_ecs_read_mark(ecs)` | `uint64_t`: §4.10 (g)'s count at the read position (below). |
| `ec_ecs_readable(ecs)` | `size_t`: received `DATA` bytes not yet read. |
| `ec_ecs_read(ecs, dst, cap, got)` | Moves up to `cap` received `DATA` bytes into `dst`, across message boundaries, and writes the count. `0` with nothing buffered: the state says whether more can come. |
| `ec_ecs_write(ecs, data, n)` | Seals `n` bytes as consecutive `DATA` messages of at most `EC_ECS_MAX_DATA_BODY` (65,518) bytes each, in nonce order, and queues them; `n = 0` queues one empty `DATA` (17-byte ciphertext, well-formed under §4.0), so every legal message is producible. All or nothing. |
| `ec_ecs_close(ecs)` | Seals and queues `CLOSE`, which ends the send direction (§4.0 *Close*). |

**Test-only.** `ec_ecs_new_seeded(role, x25519_ephemeral32, mlkem_seed64, encaps_coins32, out)` mirrors
`ec_session_new_seeded`, under `EC_TEST_SEEDS` and with the same fence: a release artifact MUST NOT export it. The
responder applies its seeds to the session it creates when it has read the offer, after a retry included.

**The exchange, as the library runs it** (ECS §2):
- **Responder.** It takes the offer one byte at a time, and fails at the first byte that cannot continue a well-formed
  one: the first that differs from `"ECS" 0x01`; an `n` outside 1–16; a name length of 0 or over 64; a name byte outside
  `0x21`–`0x7E`; a name's last byte, when it completes a duplicate. If `offer[0]` is the suite, it reads `len16` and fails
  at its second byte unless it is 1,216; reads `M1`; queues `0x00 ‖ len16 ‖ M2` and is established. If `offer[0]` is
  not, it reads `len16`, skips that many bytes, and then queues `k`, the index of the first offered name that is the
  suite, and continues under the prologue `P ‖ k` (`len16` = 1,216 or fail, `M1′`, `0x00 ‖ len16 ‖ M2′`); or, when no
  name is, queues `0xFF` and fails. ⚑ *Skip first, then answer* is the text's order (*"skips `M1` by its `len16` and
  answers"*), and the robust one: a responder that answered `0xFF` on the offer's last byte and closed with `M1`
  unread would, over TCP, reset the connection, which can destroy the `0xFF` in flight.
- **Initiator.** Any first byte of flight 2 but `0x00` fails it: its offer has one name, so every `k` is one it did not
  offer, and `0xFF` and every other byte abort (ECS §2). Then `len16`, which fails at its second byte unless it is
  1,152, then `M2`, which §4.7 verifies whole. It is then established.
- **A truncated flight** is the transport ending before the flight does. The library has no notion of the transport's
  end: the caller sees it, and closes having sent nothing, which is all the text asks.

**Transport messages** (ECS §3, core §4.0). A `len16` below 17 fails at its second byte. Every whole message is opened
by §4.7 under the next nonce; a tag failure, an unknown type or a `CLOSE` with a body fails the handle. A `DATA` body is
appended to the readable stream, an empty one included (which adds nothing). **A `CLOSE` not on a frame boundary** fails
the handle: the library follows §1.6's `length (4) ‖ payload` through the `DATA` bytes of each direction for this check
alone and parses nothing else, so a `CLOSE` received mid-frame is malformed (§4.0) and `ec_ecs_close` mid-frame is a
caller error. **Anything after `CLOSE`** — the first byte fed after the one that completed the received `CLOSE` — fails
the handle at that byte, before any message is whole. ⚑ The text says *"anything after `CLOSE` in that direction"*; a
first byte is read as anything.

**Errors**, as §4.7 sets them:
- **A failing wire input** answers `EC_SESSION_FAILED` and is terminal: every later call answers it, except `free`,
  `take_output`, `pending` and the counters and state. `consumed` counts through the byte that failed. **A failure
  discards everything queued and buffered**, so a caller that drains output after a failure writes nothing: no byte
  (§4.0). The one exception is the responder's `0xFF`, which is queued after the discard and is the only thing a
  failed handle holds; the caller writes it, then closes.
- **A caller error** — a `NULL` where a pointer is required, a call in the wrong phase (`read`, `write` or `close`
  before establishment), a write or a second close after `CLOSE` was sent, a close mid-frame — answers
  `EC_INVALID_ARGUMENT` and changes nothing. `consumed` is then `0`.
- `ec_ecs_binding` before establishment and `ec_ecs_read` with nothing buffered are not failures: the first is
  `EC_INVALID_ARGUMENT`, the second `EC_OK` with `got` = 0.
- `size_t` and `uint64_t` queries have no error channel: `NULL` answers `0` for `want`, `pending` and `readable`, and
  `UINT64_MAX` for the counters, as `ec_session_counter` does.
- A failure to allocate answers `EC_INTERNAL_ERROR` and fails the handle, since a message may already have been opened.

**The §4.10 (g) count.** The bound counts *"every byte of the session's input from its first, the channel binding's own
exchange included, … through the last byte of the session's first `authenticate` and the protection that follows it in
the unit its binding reads whole, … and none of the bytes that unit carries after it."* For `ecs` the unit is the
transport message, so which of a message's bytes count is known only once it is whole and open. Two counters give the
count exactly, whatever the chunking:
- `ec_ecs_read_mark` is the count **at the read position**: every byte fed through the end of the transport message
  that the last byte `ec_ecs_read` returned came from, less that message's body bytes not yet read. Before the first
  read it is the bytes through the end of the exchange, and before establishment it equals `ec_ecs_fed`. A responder
  that has just read the first `authenticate`'s last byte compares it with its bound.
- `ec_ecs_fed_whole` is the count's **floor while that byte has not arrived**: every byte fed through the last whole
  transport message (all of the exchange before establishment), empty `DATA` messages included, since all of it
  precedes the byte still awaited. A responder still waiting compares it with its bound before it reads more, and
  never compares `ec_ecs_fed`: the bytes of a message still arriving may carry the `authenticate`'s last byte and
  then bytes that do not count, and the caller cannot tell until the message is whole. It always reads the rest of
  the message being received, whatever the bound.

A caller that fed past the message never pays for the bytes after it, and a stream of empty `DATA` messages cannot
hold the count still.

**One handle, not locked.** The library holds no lock: the caller serializes the calls on one handle. Two locks serve a
reader thread beside writer threads without deadlock: a **state lock** around each call, never held across a blocking
socket operation; and a **send lock** held from `ec_ecs_write` until its output is written, so that encrypt-and-write is
one step and the wire carries the messages in nonce order (ECS §3). After establishment `feed` queues nothing, so
everything queued is a writer's.

**Unchanged:** every §4.7 symbol and its semantics. This section calls them and adds none of its state to theirs.

---

## 5. Lifetime + memory rules (the FFI ergonomic discipline)

1. **All inputs are borrowed.** The callee does not retain input pointers past return. (N4 original-byte slices from `ec_decode_entity` are borrowed from the caller's input buffer and are valid only as long as it is.)
2. **All output buffers are caller-allocated.** On `EC_OUT_OF_SPACE` the callee writes the required size to `out_len_ptr` so the caller can grow and retry. No callee-side `malloc` for outputs.
3. **Decoded entity bodies live in an `ec_arena_t`** — the only deviation from rule 2, because CBOR decode produces variable-size nested structures needing a stable region. Caller creates, decode writes, caller resets/frees.
4. **Strings are not null-terminated.** Always `(ptr, len)`. (Exception: the `const char*` introspection strings in §4.6, which are static and null-terminated.)
5. **No callbacks in v1.** No async, no state held across calls beyond the caller-managed arena and the DRAFT opaque handles of §4.7 and §4.8. Callbacks, if ever needed, are v2 with copy-before-return semantics.
6. **Panics/aborts MUST NOT cross the boundary.** Any internal fault is caught and returned as `EC_INTERNAL_ERROR`; the process is left in a defined state.

---

## 6. Error codes

```
EC_OK                0    success
EC_INVALID_ARGUMENT -1    null pointer where required, length mismatch
EC_OUT_OF_SPACE     -2    out buffer too small; required size written to out_len_ptr
EC_DECODE_ERROR     -3    CBOR malformed OR non-canonical (tag present, §3.2)
EC_ENCODE_ERROR     -4    input invalid for canonical encoding
EC_HASH_MISMATCH    -5    envelope verify: declared hash != computed
EC_SIGNATURE_INVALID -6   Ed25519 verify failed
EC_KEY_INVALID      -7    Ed25519 key format error
EC_PEERID_INVALID   -8    Base58 decode failed or length wrong
EC_ARENA_EXHAUSTED  -9    decoded data exceeds arena capacity
EC_INTERNAL_ERROR   -99   caught internal fault (§5 rule 6); SHOULD never fire in v1
```

All implementations MUST use identical numeric values (a consumer's error handling is impl-independent).

---

## 7. Library output requirements

Every implementation, on every platform, MUST produce:

1. **A self-contained shared library** — `libentitycore_codec.so` (Linux), `libentitycore_codec.dylib` (macOS), `entitycore_codec.dll` (Windows). All third-party dependencies (CBOR, crypto) **statically linked in**. The consumer needs no runtime dependency hunt: drop the file in, link, run.
2. **A static library** — `.a` (Unix) / `.lib` (Windows) — for consumers that prefer static linking end-to-end.
3. **The shared header** — identical `entitycore_codec.h` across impls.

Dynamic linkage to third-party CBOR/crypto libraries in the shipped artifact is non-conformant; system C runtime + OS crypto-primitive libraries are the only permitted external dynamic dependencies, and only where unavoidable per platform.

### 7.1 Build matrix (minimum for v1)

| Platform | Target | Artifact |
|---|---|---|
| Linux x86_64 | `x86_64-unknown-linux-gnu` / native | `libentitycore_codec.so` |
| Linux aarch64 | `aarch64-unknown-linux-gnu` / native | `libentitycore_codec.so` |
| macOS arm64 | `aarch64-apple-darwin` / native | `libentitycore_codec.dylib` |

macOS x86_64 and Windows x86_64 are v1 nice-to-have. WASM is a future shape (`ffi-generator/wasm-abi/`), not this spec.

---

## 8. Build + supply-chain discipline (keystone S1 + supply-chain pin rule)

These are hard requirements on *how* implementations are built, not just what they output.

1. **Containers only (S1).** Every build/test/conformance run happens in a `containers/<toolchain>/` Podman image (fedora:43 base). **No host installs, no host filesystem writes outside the working tree's `output/`.** Nothing is grabbed or installed locally.
2. **Pin everything.** Every dependency — base image, language toolchain, every crate / C library / system package — is **version-pinned** (no floating ranges, no `latest`). Lockfiles committed.
3. **30-day cool-down pin.** Every pinned version MUST be **at least 30 days old** at pin time. This is the supply-chain mitigation we can apply without per-dependency review: a freshly-compromised release is most often caught and yanked within its first weeks, so a 30-day-old pin dodges the common attack window. It does not catch everything; it is the floor, applied uniformly. When a CVE forces a newer version, that is an explicit, logged exception.
4. **Re-pin deliberately.** Version bumps are intentional and reviewed, re-applying the 30-day rule — never incidental drift.

---

## 9. Versioning

- **ABI version** (`ec_abi_version`) tracks this spec. Additive symbol additions bump the minor; any change to an existing symbol's semantics or signature, or any error-code change, bumps the major and is a new spec document (`ENTITY-CODEC-C-ABI-V2.md`).
- **Impl version** (in `ec_impl_info`) is per-implementation and independent of the ABI version.
- **Spec-data binding.** Each impl declares the `spec-data/<version>/` it conforms to (e.g. `v7.56`) in `ec_impl_info` and its `MANIFEST.md`.

---

## 10. Conformance (the normative contract)

An implementation is conformant iff **all** hold:

1. **Surface.** Exports every §4 symbol with §5/§6 semantics; `entitycore_codec.h` matches.
2. **Byte-identical output.** For every vector in `protocol-generator/shared/test-vectors/ecf-conformance/`, `ec_encode_ecf` / `ec_content_hash` produce **byte-identical output** to the Go, Rust, and Python reference encoders, and reject every non-canonical vector (§3.2/§3.3).
3. **Functional equivalence.** Decode (incl. N4 original bytes), peer-id round-trip, Ed25519, SHA-256, and envelope verification behave identically to the references on the vector corpus.
4. **Invariants.** N1 (synthetic ≥`0x80` varint), N2 (`tag_reject`), N3 (`0xA0`), N4 (original-byte fidelity), §3.5 (float specials), §3.6 (`map_keys`), §3.7 (`ed25519-strict`) and, for an implementation that provides Ed448, §3.8 (`ed448-strict`) all pass.
5. **Output requirements.** §7 artifacts build under §8 discipline.

### 10.1 The differential matrix

Conformance is measured by a shared harness (`ffi-generator/c-abi/conformance/`) that `dlopen`s **any** conforming `libentitycore_codec.*`, runs the corpus, and cross-checks every output against the three reference impls. With both FFI impls present this is a **5-way agreement** (Go · Rust · Python · rust-ffi · c-ffi). Any pairwise disagreement localizes the bug; a unanimous disagreement against an impl indicts that impl; a disagreement that splits the references indicts the **spec** and is logged as an ambiguity (S3). **No green differential → no publish (S7).**

> NOTE: The reference-impl corpus is generated from `entity-core-go/core/ecf/ecf.go` until the spec's own Appendix E fixture is committed (finding F1). The Go encoder is the interim source of truth for byte-identity.

---

## 11. Deferred to v2 (out of scope)

- Async + streaming (needs callbacks)
- Capability-chain validation (peer machinery, N8)
- §1.6 frame parsing and the frame-size bound (peer machinery; the `ecs` channel's own bytes are §4.8, DRAFT)
- Connection management: sockets, deadlines, the transport's close (peer machinery)
- `included`-preservation policy across dispatch surfaces (peer machinery, N5)
- Inspect taps across FFI

A consuming language needing these implements them natively above the codec. That is the point of the hybrid split (§1.1): the codec is the small, perf-critical, cross-language-correctness surface; everything else is native.

---

## Lineage

This spec promotes and supersedes the architecture-authored `ffi-generator/c-abi/arch/DESIGN-v1.md` (Rust-only, single-impl framing). The contract surface, lifetime rules, and error codes originate there and were reviewed in arch memo `c0513c8`. Changes in this version: (1) the contract is recast as a language-agnostic spec with multiple conforming implementations (Rust **and** C); (2) N1 varint primitives and N4 original-byte fidelity (option a) are folded in as normative; (3) shared artifact name + version-metadata provenance (§2.1, §4.6); (4) static-self-contained output requirement (§7); (5) explicit supply-chain pin discipline (§8); (6) conformance recast as a multi-reference differential (§10). `DESIGN-v1.md` is retained as lineage.

## Cross-references

- ECF / canonical CBOR: `protocol-generator/shared/spec-data/v0.8.0/ENTITY-CBOR-ENCODING.md`
- Core protocol: `…/spec-data/v0.8.0/ENTITY-CORE-PROTOCOL.md`
- Conformance invariants N1–N8: `research/diagnostics/conformance-invariants.md`
- Test vectors: `protocol-generator/shared/test-vectors/ecf-conformance/`
- Machine-readable face: `ffi-generator/c-abi/spec/entitycore_codec.h`
- Snapshot manifest: `ffi-generator/c-abi/spec/MANIFEST.md`
- Arch lineage: `ffi-generator/c-abi/arch/DESIGN-v1.md`
