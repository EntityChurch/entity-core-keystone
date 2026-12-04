# Entity Core Protocol — Normative Specification

**Version**: 0.8.4

**Status**: Active
**Supersedes**: ENTITY-CORE-PROTOCOL-V4.md
**Encoding**: ENTITY-CBOR-ENCODING.md (ECF — Entity Canonical Form, CBOR per RFC 8949 §4.2)

---

> **Path notation.** Paths in this document use peer-relative notation (without leading `/{peer_id}/`). All peer-relative paths resolve to the local peer's namespace: `system/tree` means `/{local_peer_id}/system/tree`. Every path in the entity tree is absolute at rest — rooted at a peer identity. See §1.4 for the path model. Cross-peer examples use absolute paths with explicit peer identities.

## 1. Foundations

### 1.1 Entity

The fundamental data unit. A typed payload with content-addressed identity.

```
Entity := {
  type:         string          ; Semantic type path
  data:         any             ; Typed payload
  content_hash: bytes           ; system/hash — format code + digest (§1.2)
}
```

All entities MUST include `content_hash`.

The entity is fundamentally `{type, data}` — content_hash is a computed property of that identity (§1.2). The protocol requires content_hash to always be present because the system uses it everywhere entities travel: for deduplication (content store lookup), verification (validate on receipt), referencing (hash values in data fields), and embedding (inner entity hash is part of outer entity bytes).

> Note: `entity` here refers to the abstract structural root `{type, data}`. Once a content hash has been resolved into a slot, the materialized form `{type, data, content_hash}` is the `core/entity` type used as a `type_ref` marker in field specs — see ENTITY-NATIVE-TYPE-SYSTEM.md §2.7.1, §3.1.1, and §8.1.

Implementations MAY optimize internal representations (lazy hash computation, caching, omitting the hash in memory structures) as long as entities include `content_hash` at every protocol boundary: handler returns, entity embedding (params, results, envelope included maps), storage, and wire transport. The observable behavior is that entities always carry their identity hash.

**Entity references** are `system/hash` byte strings in data fields. Entities reference other entities by including their content hash in the data payload.

**Envelope structure** bundles a root entity with referenced entities:

```
; Wire format — all hashes are flat byte strings (system/hash = bstr)
envelope := {
  root: {
    type: "system/protocol/execute",
    data: {
      request_id: "...",
      uri: "...",
      operation: "...",
      resource: {targets: ["peer_id/local/files/readme.md"]},
      params: {
        type: "system/tree/get-request",
        data: {},
        content_hash: h'00...'                     ; 33 bytes under SHA-256
      },
      author: h'00...',                            ; system/hash (33 bytes under SHA-256)
      capability: h'00...'                         ; system/hash (33 bytes under SHA-256)
    },
    content_hash: h'00...'                         ; 33 bytes under SHA-256
  },
  included: {
    h'00...': {                                    ; key = content_hash (bytes)
      type: "system/peer",
      data: { public_key, key_type },              ; v7.65: peer_id exits hashable basis
      content_hash: h'00...'
    },
    h'00...': {
      type: "system/signature",
      data: { target: h'00...', signature, signer: h'00...' },
      content_hash: h'00...'
    },
    h'00...': {
      type: "system/capability/token",
      data: { grants, granter: h'00...', grantee: h'00...', created_at, parent: h'00...', ... },
      content_hash: h'00...'
    },
    ...
  }
}
```

The `included` map is a flat pool of all entities needed for the envelope. To resolve a reference, look up the hash in `included`. Signatures are found by scanning `included` for `system/signature` entities where `data.target` matches the target entity's content hash.

### 1.2 Content Hash

```
system/hash := bytes   ; varint format-code + digest (variable)
                       ; On wire: CBOR byte string (bstr)
```

A `system/hash` is a flat byte string. The leading bytes encode the format (encoding version + hash algorithm) as a multicodec-style LEB128 varint; the remaining bytes are the raw digest.

**This section is the single normative home of the `content_hash_format` registry `[MUST]` (0.8.2.27).** §8.2's algorithm table and `ENTITY-CBOR-ENCODING.md` §4.3, §4.4 and §4.6 restate this table for their own readers, and each names this section as its authority; **none of them may state it differently**, and an allocation is made here first. The registry owns three things together and they cannot be split across homes: which code denotes which algorithm, each code's validation state, and the `(format_code, digest)` address-space semantics below.

*(0.8.2.27 — `ENTITY-CBOR-ENCODING` §4.3 and §4.4 transposed `0x03` and `0x04` against this table, so the corpus bound the name `"ecfv1-blake3"` to two different codes and a peer advertising it hashed under a different one depending on which document its author read. §4.5 additionally specified the code as a fixed `OCTET`, the form that preceded the v7.66/v7.67 varint reframing — its tell was a `0xFF` "extension mechanism if >254 formats needed", an escape hatch only a one-byte field needs, in a registry whose own rule is that 255 is never allocatable because a `0xFF` byte cannot terminate a varint. Neither restatement named an authority, so the drift was invisible from both ends; the pin above is what makes the next one a grep.)*

**Format codes — `content_hash_format` seed table (multicodec-style varint encoding; v7.67):**

| Code | Algorithm | Digest | Total | Status |
|------|-----------|--------|-------|--------|
| 0x00 | ECFv1-SHA-256 | 32 B | 33 B | **Production** (validated since v7.0) |
| 0x01 | ECFv1-SHA-384 | 48 B | 49 B | **Validated** (v7.67 Phase 1 — cross-impl byte-equal) |
| 0x02 | ECFv1-SHA-512 | 64 B | 65 B | Reserved (SHA-2 strongest; usually redundant with 0x01) |
| 0x03 | ECFv1-BLAKE3-256 | 32 B | 33 B | Allocated; cross-impl validation deferred (Phase 3a backlog) |
| 0x04 | ECFv1-SHA3-256 | 32 B | 33 B | Reserved (Keccak/sponge construction diversity) |
| 0x05 | ECFv1-SHA3-512 | 64 B | 65 B | Reserved (Keccak strongest) |
| 0x06 | ECFv1-BLAKE2b-256 | 32 B | 33 B | Reserved (BLAKE3 predecessor; wide deployment) |
| 0x07 | ECFv1-BLAKE2b-512 | 64 B | 65 B | Reserved (BLAKE2 strongest) |
| 0x08 | ECFv1-SHAKE128-256 | 32 B | 33 B | Reserved (XOF variant) |
| 0x09 | ECFv1-K12 | variable | variable | Reserved (fast Keccak variant) |
| 0x0A–0x1F | — | — | — | Reserved (future) |
| 0x20–0x7E | — | — | — | **Never allocated** — the first byte of a domain-tagged signing input (§7.3, 0.8.3.26) |
| 0x7F–0xEF | — | — | — | Reserved (future) |
| 0xF0–0xFD | — | — | — | Experimental range |
| 0xFE | — | — | — | Reserved (mirror of `key_type` experimental slot if needed) |
| 0xFF | — | — | — | Reserved for protocol use — DO NOT allocate as a `content_hash_format` (varint expansion, §1.5) |

**The `Status` column has normative force — this paragraph is its single home, for this table and §1.5's `key_type` table `[MUST]` (0.8.3.8).**

- **Production** — every peer supports it, and it is the floor `[MUST · reach]` (§1.2a; 0.8.3.31): a peer that omits it is conformant and not floor-conformant.
- **Validated** — allocated, with cross-implementation byte equality established. A peer MAY support it.
- **Allocated; validation deferred** — allocated: the algorithm is final, cross-implementation agreement is not yet established. A peer MAY support it, and a peer without support is conformant. **A `key_type` in this row addresses and is addressed, and no peer verifies a signature under it until §7.3 states its exact verification `[MUST]` (0.8.3.31).**
- **Reserved** — **held, not allocated**: an algorithm may be earmarked for the code, and the earmark may be withdrawn. A peer **MUST NOT** emit a reserved code and **MUST** refuse one it receives with the table's unsupported code — `400 unsupported_content_hash_format` here, `400 unsupported_key_type` in §1.5. The format code is part of the address (below), so content minted under a code whose assignment is not final carries a permanent name with no fixed meaning, and every other peer must read that name. **What is emitted and refused is a CODE in an address — a hash, a key, a `peer_id` (0.8.3.12).** **An *address* is a value the protocol itself dispatches on or dereferences (0.8.3.16):** an entity's `content_hash` and every `included` key; a hash a protocol algorithm resolves — a capability's `parent`, a signature's `target` and `signer`, a grant's `grantee`/`granter`; a `key_type`; a `peer_id`. **Emitting** is minting or transmitting under the code, wherever the value sits. **Refusing** happens where the receiver dispatches on the value: a `system/hash` held as a value inside application `data`, which no protocol algorithm dereferences, is not refused on receipt, and is refused with the unsupported code at the point anything resolves it. A value that is only compared with an expected one, and dropped when it does not match, is not dispatched on: a candidate signature's `target` and `signer` are refused only where something is looked up by them (0.8.3.42). **A `peer_id`'s code is its `key_type` and its `hash_type`**, and §1.5's `hash_type` registry allocates `0x00` and `0x01` and nothing else: a `peer_id` whose `hash_type` is unallocated, or allocated but not one this peer implements for its `key_type`, is refused **`400 unsupported_key_type`** — a value the version does not allocate is not structure (§4.7 step 4), it is a key-type fact (step 7 at `hello`; §4.6 step 3's place at `authenticate`). `400 invalid_request` is kept for a `peer_id` that does not decode — not Base58, a truncated varint, an empty digest (§7.4 `decode_peer_id`; a digest of the wrong length decodes, and is §4.7 step 7's `400 unsupported_key_type`, 0.8.3.25). Advertising a reserved algorithm's identifier in a hello's `hash_formats` or `key_types` is advertising support no peer has, and a peer MUST NOT do it; a responder that receives one does not refuse the hello for it — the identifier is a value it does not support and simply does not intersect (§4.5). Serialising a code is not emitting it: a codec's construction path does not consult this table (`ENTITY-CBOR-ENCODING.md` §4), and the obligation falls on the peer that mints or transmits content under the code.
- **Never allocated** — permanently excluded: no algorithm is ever assigned the code, and it is refused as a Reserved code is (0.8.3.29).
- **Experimental range** — deployment-local: a peer MAY use it by local agreement and MAY refuse it.

**`ZERO_HASH` `[MUST]` (0.8.3.42).** The zero hash is the 33-byte value `0x00` followed by 32 bytes of `0x00`: the wire form under ECFv1-SHA-256 with an all-zero digest. It is never a content hash. A peer recognizes it by value wherever this document names it, before any test of the format code, and whatever formats the peer runs. No other byte string is the zero hash: an empty byte string, a shorter or longer run of zero bytes, or an all-zero digest under another format code is judged as any other `system/hash` is at that site.

Format codes are encoded as multicodec-style LEB128 varints (per §7.3): codes 0–127 encode as a single byte (no continuation bit), codes ≥128 extend to 2+ bytes (continuation bit set on each non-final byte). The codes this table names all fall in the single-byte range; the on-wire encoding is byte-for-byte identical to a 1-byte fixed-width field. Future code allocations beyond 0x7F naturally extend to 2-byte varints without a wire-format break for existing values.

The format code encodes both the canonical encoding version and the hash function. The same data encoded under different ECF versions produces different digests. A format code pins both.

**Hash computation:**

```
content_hash(entity):
  ; The digest function is the format code's, by the table above; the code
  ; is the content_hash_format the entity is authored under (§4.5a; 0.8.3.42).
  code = the content_hash_format the entity is authored under
  encoded = ecf_v1_encode({type: entity.type, data: entity.data})
  digest = digest_of(code, encoded)
  return varint(code) + digest     ; 33 bytes under 0x00 (SHA-256)
```

- Input: `{type, data}` only. `content_hash` itself is NOT hashed.
- Encoding: ECF v1 (deterministic CBOR per RFC 8949 §4.2, rules in §1.3).
- Same `{type, data}` → same hash. Different types → different hashes even with identical data.

**Display format (UI only, never on wire):**
```
"ecfv1-sha256:" + hex(hash[1:])    ; For logs, debuggers, human display
```

Implementations MUST validate total byte length matches format code.

**Content-hash format-code interpretation (normative, v7.66; reframed v7.67).** The leading varint of any `content_hash` is its `content_hash_format` code. Implementations supporting multiple format codes interpret this varint when decoding, verifying, or matching the hash. An implementation receiving a `content_hash` whose format code it does not support SHALL return `unsupported_content_hash_format` (per §4.7) rather than silently failing or treating an unknown-format hash as a content miss. How an implementation organizes its content store internally — per-format partitions, single unified space, or any other layout — is not specified by this section.

The `content_hash` address space is the tuple `(format_code, digest)`: the format byte is part of the address, not a routing key (consistent with the universal address space of §1.4). When an implementation receives a `system/hash` reference, it inspects the leading varint (format_code), selects the corresponding decoder/verifier from its supported set, and processes the digest. Cross-format references between supported formats are not conflicts — they are normal address resolution. An implementation that does not support a referenced format code returns `unsupported_content_hash_format` (§4.7).

**Varint expansion (normative, v7.67).** The integer value `255` is reserved on both the `content_hash_format` axis (this section) and the `key_type` axis (§1.5) and SHALL NOT be allocated as an algorithm code. Encodings with leading-byte value `≥ 0x80` are normal multi-byte LEB128 sequences per §7.3 and implementations MUST decode them correctly even when no current production allocation exceeds `0x7F`.

**Peer home (content) format.** The content store is an address space keyed by `(content_hash_format, digest)`. A peer authors its own content — stored entities, trie nodes, revision entries, handler-produced results, and **all derived/substrate state it persists (blobs, indexes, derived paths, content-store entries)** — under its **home format**, a deployment property defaulting to `content_hash_format = 0x00` (SHA-256, the §1.2a floor). A peer's persistent state is **uniformly** its home format, with **one named exception** — the peer's own `system/peer` identity entity, which is authored and stored at the ECFv1-SHA-256 floor whatever the home format (§4.5a item 1a). Authoring substrate under the *negotiated-active* format of whatever connection happened to write it (so that the same logical content lands at two hashes) is **non-conformant**. Per-connection wire/identity-surface entities still follow the active format (§4.5a); that is a separate surface. A peer MAY select a different validated home format; doing so places that peer's content in a **distinct address space** that does not dedup or converge with the SHA-256 space (or any other format's space) — content addressing's shared-space benefits (dedup, convergence, the universal tree) hold only *within* one format. The home format is distinct from a connection's **active format** (§4.5): the active format governs the per-connection wire/identity surface and is negotiated; the home format governs where the peer's content lives and is the peer's own choice. A single-format network (all peers one home format) shares one content address space and is the recommended deployment; mixing home formats across peers is the experimental two-address-space mode (§1.2a, §1.5).

### 1.2a Content format: standard compliance and the price of divergence

**Standard compliance is Ed25519 + SHA-256, and it is the floor `[MUST · reach]` (0.8.3.31).** Every peer supports SHA-256 (`content_hash_format = 0x00`) on the wire and includes `ecfv1-sha256` in its `hash_formats`. Every peer verifies Ed25519 and includes `ed25519` in its `key_types`. A floor peer's identity key is Ed25519. SHA-256 is the universal interop fallback and the largest shared content address space, and it is the recommended home format; the home format MAY still differ (§1.2).

The architecture does **not** lock content to SHA-256. A peer MAY:
- select a different validated home format (§1.2) — running a fully content-addressed SHA-384, BLAKE3, or future-PQ network;
- omit SHA-256 or Ed25519 — a peer that omits SHA-256 or Ed25519 is conformant and not floor-conformant (0.8.3.31);
- or even use an unreserved/experimental hash for a closed high-efficiency deployment that accepts the collision risk (the peer is responsible for the consequences).

Divergence from the baseline is permitted and carries two trade-offs the diverging peer accepts:
- **(a) Restricted reach.** A peer that does not speak SHA-256 cannot interoperate with SHA-256-only peers (empty `hash_formats` intersection → reject, §4.7). It has chosen a smaller reachable set.
- **(b) No shared-space benefit.** Content authored under a non-default home format lives in its own address space; it does not dedup or converge with the SHA-256 universe. Cross-format, nothing matches by hash; the peer recreates content in the needed space or translates at the edge (the experimental bridge, §1.5).

A single-format network — all peers on one home format, whether SHA-256 or, for a deliberate deployment or a network-wide migration, another validated format — shares one content address space and is the recommended way to run. Wholesale migration (the reason hash-agility exists) is a network adopting a new home format together. Mixing home formats across peers within one interoperating set is experimental: the two-address-space trade-offs above apply in full, and cross-format content convergence requires bridge-translation, which is out of v1 scope (§1.5).

### 1.3 Entity Canonical Form (ECF)

Deterministic CBOR encoding rules:

- Map keys sorted by encoded byte length, then lexicographically — **RFC 8949 §4.2.3 (*Length-First Map Key Ordering*), never RFC 8949 §4.2.1 `[MUST]` (0.8.2.27).** This section is the ordering's normative home; `ENTITY-CBOR-ENCODING.md` §4.1 Rule 2 and §9.1 restate it. RFC 8949 §4.2.1's core deterministic requirement sorts by the *bytewise* lexicographic order of encoded keys with no length precedence, and **this protocol does not use it.** The two coincide for pure text keys — a text head byte is monotonic in the string's length, so bytewise already sorts by length there — and diverge for keys of different CBOR major types. ⚠ **Check which ordering your CBOR library's "canonical" mode implements before relying on it.** The two families are both in the wild: RFC 7049 canonical form sorts length-first and agrees with this rule; RFC 8949 §4.2.1's core deterministic requirement sorts bytewise and does not. An implementation that inherits the wrong one produces different bytes, a different content hash, and a different address for the same entity, with nothing in its own test suite to say so — which is why the ordering is pinned here and why a discriminating vector is required. *(0.8.2.27 — every normative home stated length-first and `ENTITY-CBOR-ENCODING`'s conformance appendix cited RFC 8949 §4.2.1 in the one cell a vector author reads, so the corpus named the ordering it forbids as the ordering it requires.)*
- Minimal integer encoding
- Definite lengths only
- Shortest float encoding preserving value
- No duplicate map keys
- All field values preserved — no omissions

Optional fields: SHOULD be absent (key not present) rather than present with a null or zero value when constructing new entities. Absent key and null key produce different bytes and different hashes. However, the presence of an optional field with a null or zero value is semantically valid — it signals that the originating type definition includes that field. Implementations MUST NOT reject entities that include optional fields with null or zero values. Implementations receiving null MUST preserve it when forwarding (Entity Fidelity, §1.8), and **MUST** treat it as equivalent to absent for application logic, **except where the field's definition says what null means (§3.9 `expected_hash`)** (0.8.3.42). **A zero value — `0`, the empty string, an empty array or map, `false` — is a present value `[MUST]` (0.8.3.42):** it is never read as absent, and a default stated for an absent field does not apply to it. *MUST NOT reject* means the field's presence is never a decode or structure failure; the value is then judged by what the field's definition says it means. **A field whose definition enumerates its values, given a value outside that set (the empty string included), holds a value the field does not define `[MUST]`:** in a request's `params` it is `400 invalid_params` (§5.2, the handler's to judge); in a record it names nothing a reader acts on, as an unrecognized value would. These rules govern the fields of an entity's `data`. The wire wrapper (§3.1) is framing, not `data`, and is closed.

*Note: Two entities with identical logical content but different optional field presence will have different content hashes. This is intentional — they are structurally distinct entities. Cross-implementation hash comparison of independently-constructed messages is not a protocol goal; hash comparison is meaningful for forwarded and stored entities that maintain fidelity.*

Spec examples use CBOR diagnostic notation (RFC 8949 §8).

### 1.4 URI and Path Model

```
URI := "entity://" peer_id "/" path
```

URIs in protocol messages MAY be fully qualified or peer-relative. Peer-relative URIs (no `entity://` prefix) are implicitly scoped to the local peer. Fully qualified URIs are required when referencing another peer's data. During connection setup (§4), only peer-relative URIs are used because the remote peer's ID may not yet be known.

**Peer namespacing.** All paths are peer-namespaced. The entity tree on any peer holds data organized by peer identity:

```
/local_id/system/handler/system/tree        → H1 ; Local peer's handler index entry
/local_id/system/type/primitive/string      → H2 ; Local peer's type definition
/alice_id/local/files/readme.md             → H3 ; Alice's own data
/bob_id/local/files/readme.md               → H4 ; Alice's knowledge of bob's data
/bob_id/system/type/custom/thing            → H5 ; Alice's cache of bob's type
```

A path without a leading `/` (like `system/handler/tree`) is peer-relative — implicitly scoped to the local peer. This is notation, not a different addressing mode. All handlers are peer-local; there is no mechanism to install a handler in another peer's namespace.

Peers accumulate knowledge about other peers through synchronization and direct exchange. Another peer's data is stored under that peer's id: `/bob_id/system/type/...` on alice's peer is alice's cache of bob's type definitions.

**Local view.** Each peer maintains a local view of the entity tree. This view contains:

1. **Authoritative data** — entities under the local peer's namespace (`/local_id/...`). The local peer holds the private key and is the authority for this data. Other peers treat this data as the canonical source.

2. **Cached remote data** — entities under other peers' namespaces (`/bob_id/...`, `/carol_id/...`). This is the local peer's knowledge of what those peers have. It may be stale, incomplete, or obtained through intermediaries.

No single peer holds the complete tree. The universal entity tree is the union of all peers' authoritative data. Each peer's local view is a partial projection: complete for its own namespace, partial for others. Synchronization updates the cached data. Subscriptions keep it current. The cached namespace for a remote peer is structurally identical to that peer's own authoritative namespace — the same paths, the same types, the same semantics. The difference is authority: only the key holder's data is authoritative.

**Authority layers.** The entity tree has three layers of authority:

1. **Local tree control.** A peer has full write access to its entire local tree. It can write to any path — `/alice_id/data/file1`, `/bob_id/data/file1`. Nothing in the protocol prevents this. The local tree is the peer's own storage.

2. **Namespace authority (cryptographic).** The key holder for a peer_id is the authority for that namespace. Only Bob can produce entities signed with Bob's key. While Alice can write anything to `/bob_id/...` in her local tree, that does not make it authoritative. A third party can verify by checking Bob's signature — if Bob signed it, the content is what Bob claims.

3. **Trust and freshness.** Signatures prove authenticity (Bob signed this). They do not prove freshness (Bob may have changed it since signing). Freshness requires re-fetching from the authoritative peer or receiving updates through a subscription.

   **Non-interactive replay window (security consideration — 0.8.3.27).** A request that arrives other than on its author's own session over a secure binding — forwarded, relayed, stored, carried by hand, or sent over a binding that is not secure — is authenticated and authorized by its own bytes but **not proven fresh**: within its author's `expires_at` it can be presented again at its `audience`, and nowhere else (§4.2a). The core keeps no record of requests, so the window is bounded by what the author signed, not eliminated. Deployments reduce it, in order of leverage: (1) **handler idempotency** — an operation keyed on what it does (an order number, a transfer id) is the primary replay defense, because only the endpoint knows what *"this happened once"* means; capabilities are stateless by design; (2) **short author lifetimes** — an `expires_at` no later than the operation needs; (3) a tight **`revocation_propagation_bound`** (§5.1), which bounds how long a withdrawn capability keeps authorizing; (4) **a session** for the highest-value operations: a request on its author's own session over a secure binding cannot be presented again by anyone else (§4.0 C-2), although its author's own resend after a lost connection is a new presentation the channel cannot see (§4.0 *What a caller learns*).

**Worked example — one cross-peer round-trip (informative).** This traces write → list → fetch across the universal address space on a single peer (Alice), tying together the Local view, the absolute-path storage rule, and the §1.7 content-store dedup. It is the end-to-end picture the per-line examples above describe in pieces:

```
; (1) WRITE — Alice caches one of Bob's entities into her local view.
;     The handler URI targets Alice (her local peer); the *resource target* is
;     an absolute path in Bob's namespace. Cap-check authorizes; nothing about
;     the path being foreign is special (§1.4 layer-1 local tree control).
EXECUTE entity://alice_id/system/tree  operation:"put"
  resource: {targets: ["/bob_id/local/files/readme.md"]}
  params:   {type:"system/tree/put-request", data:{entity: E}}   ; content_hash(E) = H

  ⇒ Content Store:  H → E                                  ; stored once, deduplicated
    Location Index: /bob_id/local/files/readme.md → H      ; bound under Bob's namespace

; (2) LIST — the universal tree root is a set of peer-ids Alice holds.
EXECUTE entity://alice_id/system/tree  operation:"get"
  resource: {targets: ["/"]}            ; trailing-slash / empty ⇒ list
  ⇒ system/tree/listing entries: { alice_id:{has_children:true}, bob_id:{has_children:true}, ... }
;   Listing /bob_id/local/files/ ⇒ { readme.md: {hash:H, has_children:false} }   ; a POINTER, not E

; (3) FETCH — resolve the hash to bytes (the second hop).
EXECUTE entity://alice_id/system/tree  operation:"get"
  resource: {targets: ["/bob_id/local/files/readme.md"]}
  params:   {type:"system/tree/get-request", data:{mode:"hash"}}   ; ⇒ H (the pointer)
;   then content-by-hash ⇒ E.   (Default-mode get dereferences in one call locally;
;   the HTTP poll surface splits it into the path→hash + hash→bytes two-hop — see
;   EXTENSION-NETWORK §6.5.3.1, since a static CDN cannot dereference.)
```

The invariant the example pins: **the tree returns a hash; the content store returns the bytes; the bytes live once even if many paths (on this or any peer) bind to `H`** (§1.7). Every layer that takes a path — store, listing, scope filter, dispatch — operates on the absolute `/{peer_id}/...` form unchanged; none may assume the local peer's id. A binding under `/bob_id/...` is Alice's *cache authority* over her own view of Bob's subtree; Bob's key remains the *namespace authority* for what is canonically true there (layers 1–2 above).

**URI normalization.** Wire URIs use the `entity://` scheme. Normalization strips the scheme and produces an absolute path. The `entity://` scheme maps to RFC 3986: the peer_id is the authority, the rest is the path. The leading `/` is the authority-path separator:

```
normalize(uri):
  if uri starts with "entity://":
    return "/" + uri[9:]    ; strip "entity://", prepend "/"
  return uri                ; already a path (absolute or peer-relative)
```

Examples:
- `"entity://alice_id/local/files/readme.md"` → `"/alice_id/local/files/readme.md"`
- `"entity://alice_id/system/tree"` → `"/alice_id/system/tree"`
- `"system/tree"` → `"system/tree"` (peer-relative, unchanged)
- `"/alice_id/system/tree"` → `"/alice_id/system/tree"` (already absolute)

Normalization produces absolute paths from URIs. Peer-relative paths pass through unchanged — canonicalization (§5.4) resolves them.

**Three addressing forms.** The system uses three representations at different layers:

| Form | Example | When used |
|------|---------|-----------|
| Fully qualified URI | `entity://alice_id/system/tree` | Wire protocol, cross-peer references |
| Absolute path | `/alice_id/system/tree` | Internal operations — the normal form. Leading `/` denotes universal tree root. |
| Peer-relative path | `system/tree` | Caller convenience — no leading `/`. Resolved to the local peer's namespace. |

Normalization strips the `entity://` scheme and prepends `/` to produce an absolute path. Canonicalization (§5.4) resolves peer-relative paths to absolute by prepending `/{local_peer_id}/`. A path like `/alice_id/system/tree` is NOT peer-relative — it already has a leading `/` and a peer_id segment.

**Peer-relative paths.** A peer-relative path is a path with no leading `/`, **whatever its first segment**, other than the reserved `./` and `../` prefixes and the bare peer wildcard `*/` (§5.4) `[MUST]` (0.8.3.32; 0.8.3.42): `{X}/a` is `/{local_peer_id}/{X}/a` even when `X` is a peer_id. Whether a path is absolute is decided by its leading `/` alone (§5.4 `canonicalize`); a path is never classified by decoding a segment. A path checked under one classification and used under another is checked at one address and acts at another. Peer-relative always resolves to the local peer's namespace: `system/tree` becomes `/{local_peer_id}/system/tree`. There is no path in the system that exists outside a peer namespace. Peer-relative is notation, not a different addressing mode. It is permitted in EXECUTE messages targeting the local peer, handler registration, and API-level convenience. Canonicalization resolves peer-relative paths to absolute for all internal operations: capability checking, pattern matching, tree storage, and subscription patterns.

**Storage representation.** All paths in the location index MUST be stored as absolute paths — `/{peer_id}/{rest}`. The leading `/` is part of the stored representation. Peer-relative input (omitting the peer ID) is a caller convenience; the peer canonicalizes it on input per §5.4.

**Resolution scope and path construction (informative — applies at every path-handling layer).** Path resolution is not a property of EXECUTE dispatch alone — it applies *wherever a path parameter is accepted*: listing render, scope filters, namespace enumeration, capability canonicalization, tree-walk, subscription matching, and any handler-internal function that takes a path. Two rules every such layer MUST observe: (1) **Form-agnostic input** — a peer-relative path (no leading `/`) is qualified to `/{local_peer_id}/...`; an **already-absolute** path (leading `/`, e.g. a cached remote namespace `/{other_peer_id}/...`) **passes through unchanged**. A layer MUST NOT re-qualify an already-absolute path — doing so yields the corrupt `/{local_id}//{other_id}/...` (the prepend-local double-segment bug). (2) **Normalized construction** — when building a path by concatenation, normalize the result to remove empty segments (`//`); do not assume a prefix parameter is in any particular form unless the operation's spec says so. The durable guard is the cross-impl `universal_address_space` conformance category, not this note; the note states the invariant the test enforces.

**Peer-relative paths in entity data.** Peer-relative paths that appear in entity data fields (typed as `system/tree/path`) resolve to the peer namespace of the entity's tree binding, not the reader's namespace. An entity at `/{peerB}/system/continuation/xyz` with field `target: "system/inbox"` resolves to `/{peerB}/system/inbox`. Entity data is peer-agnostic — the tree binding provides context. Entities without a tree binding (fetched by hash alone) have unresolvable peer-relative paths.

**Response paths.** All paths in protocol responses, handler results, and index query results are absolute paths — as stored. This includes query result match paths (EXTENSION-QUERY.md §4.3) and any operation that returns entity paths. **Exception — prefix-relative keys.** Operations that return keys relative to a prefix (trie binding keys in snapshots, diff added/removed/changed keys, listing child names) return prefix-relative strings. These are structural keys within a subtree, not paths (see EXTENSION-TREE.md §3, §4).

**Dispatch path resolution.** The dispatch chain resolves the target path by normalizing the URI (strip `entity://` scheme, prepend `/`) and then canonicalizing (prepend `/{local_peer_id}/` if the input is peer-relative, per §5.4). The result is always an absolute path starting with `/`:

```
dispatch_path(uri, local_peer_id):
  normalized = normalize(uri)                          ; strip entity:// scheme → absolute path
  canonical = canonicalize(normalized, local_peer_id)  ; total — may yield NEVER_MATCH (§5.4)
  ; MUST consume the verdict (0.8.2.20). Calling the validator for effect and
  ; discarding its return enforces nothing; NEVER_MATCH fails here by construction.
  if validate_absolute_path(canonical) is error:
    return error(400, "invalid_path")
  return canonical
```

Examples:
- `"entity://alice_id/system/tree"` → `"/alice_id/system/tree"`
- `"entity://alice_id/local/files/readme.md"` → `"/alice_id/local/files/readme.md"`
- `"system/tree"` → `"/{local_peer_id}/system/tree"`
- `"local/files/readme.md"` → `"/{local_peer_id}/local/files/readme.md"`

There is no `extract_handler_path` operation that strips the peer ID. Canonicalization is one-directional: peer-relative → absolute (§5.4). The tree walk receives an absolute path and walks the actual tree.

**Inbound dispatch (wire listener).** When a peer receives an EXECUTE over the wire, the path MUST target the local peer's namespace. If the peer ID does not match the local peer, the peer MUST reject with status 400 (`invalid_request`). Synced remote peer data may include `system/handler` entities (e.g., `/{remote_peer_id}/system/tree`) — these are cached data describing the remote peer's handlers, not locally dispatchable handlers.

**Internal dispatch (handler sub-requests).** A local handler executing a sub-request MAY target a remote peer's namespace (e.g., `/{remote_peer_id}/local/files/readme.md`). The peer runtime recognizes that the canonicalized path targets a different peer and routes the request outbound to that peer's connection infrastructure. This is a locally-originated outbound request, not forwarding of an inbound request.

All handlers are peer-local. A peer processes only requests targeting itself. Cross-peer request forwarding is provided by the relay system extension or other domain-specific handlers — in those cases, the caller explicitly targets the relay handler's path, not the remote peer's URI directly.

**Where the `peers` dimension is evaluated (normative, 0.8.2.2).** The three dispatch classes above are not interchangeable inputs to authorization, and the distinction decides where the §5.2 Dimension 4 (`peers`) check does work:

- On **inbound dispatch**, the refusal above runs at canonicalization — §6.5's address gate, ahead of verification, *before* handler resolution and *before* `check_permission`. So `target_peer == local_peer_id` always holds by the time Dimension 4 runs on this path. **The check is not redundant here; it is unreachable here.**
- On **internal dispatch**, a locally-originated sub-request MAY name a foreign namespace, so `extract_peer(uri, local)` can differ from `local_peer_id`. **This is the class the `peers` dimension exists for**: it scopes which peers a grant may be used *against* on an outbound sub-dispatch, not which peers may call in.

A grant carrying no `peers` scope therefore defaults to `{include: [local_peer_id]}` (§3.6) and is **still checked** — it authorizes sub-dispatch at the local peer's own handlers and nothing further. Implementations MUST NOT conclude from the inbound path's invariant that the dimension is inert and MUST NOT skip the check on an absent `peers` field; doing so authorizes a foreign namespace under a grant nobody scoped for one.

**The enforcement point, and the authority it runs against (normative, 0.8.2.17 — PD-2; corrected 0.8.2.19).** An implementation **MUST** evaluate `check_permission` **before a locally-originated sub-dispatch leaves the peer**, with all four dimensions applied and `target_peer = extract_peer(uri, local_peer_id)`. **There is one gate and one exemption:**

> **The executing handler's grant is the gate, on all four dimensions (§6.8). A credential the TARGET peer minted for this peer relaxes Dimension 4 — and only Dimension 4 — to the target `[MUST]` (0.8.3.37). What the credential covers is the target's to decide, on arrival.** **The target answers *where*; the handler's grant still answers *what*.**

- **Ambient** — no credential is presented, and the handler's grant decides on all four dimensions. A handler whose grant carries no `peers` scope cannot sub-dispatch at a foreign peer, which is the escalation this dimension exists to close: the handler's grant is a **ceiling** a caller must not be able to steer past.
- **Presented** — a credential that is **not** the propagated `caller_capability` (§6.2) but a distinct capability minted **by the target peer**, naming **this peer** as `grantee`. It relaxes the handler grant's `peers` dimension, because the party that decides what may be done at a peer is that peer and it has already decided; requiring the dispatcher's grant to have anticipated the target asks the wrong party. **It does NOT displace Dimensions 1–3.** Which of this peer's handlers may perform which operation on which resources is the dispatching peer's own compartmentalization, about which the target has no standing to speak.

**The presented credential MUST be verified as follows, or it is forgeable (0.8.3.37).** Every check already exists; this is a composition, not new machinery. The capability **chain verifies** (§5.5); its **ROOT** is a single-signature root whose `granter` resolves to the **target peer's** identity (§3.6); and its **leaf** `grantee` resolves to the **local peer's** identity. **A credential failing any of these is not presented authority**, and the sub-dispatch is decided on the handler's grant alone, unrelaxed. **The sender MUST NOT refuse a credential that passes them on its own `handlers`, `operations`, `peers` or `resources`, its expiry, or its revocation `[MUST]`:** the target holds the handler table, the markers and the clock those checks read, and a sender's reading of them is an opinion the target need not share. **Of the chain's checks (§5.5–§5.7), the sender keeps those whose answer the credential's bytes fix** — signatures, linkage, attenuation, depth, a link's `expires_at` against its parent's, and `max_delegation_ttl` measured as the link's `expires_at` less its own `created_at` — **and MUST NOT refuse on a check that reads its own clock `[MUST]` (0.8.3.39):** `expires_at` or `not_before` against now, a `created_at` later than `now + S`, or the `now + S` bound on `child_ttl`. Those are the target's, on arrival, against the clock that counts. On an outbound sub-dispatch the sender cannot know which handler the target resolves (§6.6), so no sender-side reading of Dimension 1 agrees with the target's on a uri that carries a suffix. A sender MAY still choose which of its credentials to present; choosing is not refusing.

> **Why Dimensions 1–3 stay with the handler `[correction, 0.8.2.19]`.** The `0.8.2.17` wording said the presented capability's *"own four dimensions authorize the sub-dispatch"* while exempting only the handler's `peers` scope by name, and the ambiguity was resolved in practice as a bypass of the whole grant. **§6.8 states the gate unconditionally — *the authorization decision for an internal sub-request is made on the executing handler's grant, never on a propagated caller capability* — and that sentence has two halves.** A target-minted credential is indeed **not** the propagated `caller_capability`, which answers the second half; nothing answers the first. **EXTENSION-CONTINUATION.md §3.6b resolves the identical shape** — a `dispatch_capability` rooted at the target and armed at install by a third party — as a two-level model in which the handler's grant is *Level 1, the dispatch gate* and the credential is *Level 2, the caller capability of the chain*. **A target-minted credential is Level 2.** With the grant bypassed, any handler may spend any target-minted credential that reaches it, bounded only by that credential's dimensions — and where the credential arrives as a **caller-supplied parameter**, a caller holding a copy of any `target → this peer` capability can steer a handler whose grant never contemplated that target. The caller cannot wield it itself, the leaf `grantee` being this peer, **which is the confused-deputy shape with the ceiling removed.** Bounding the *target's* exposure — *only toward peers that already granted this peer something* — is not the same claim as bounding the *handler's* authority.

**`granter` is read at the chain ROOT, `grantee` at the leaf, and the asymmetry is deliberate (0.8.2.18).** *"Minted by the target"* is a property of the chain's origin. A credential the target granted and the holder then **re-attenuated** — the ordinary shape of a cross-peer continuation chain, EXTENSION-CONTINUATION.md §4.2 case 3 — has a leaf whose `granter` is the holder, and it is still a credential the target minted. **Reading `granter` at the leaf accepts only the unattenuated grant and refuses every narrowing of it**, inverting every other attenuation rule here and refusing precisely the credential that spends least. The root reading concedes nothing: §5.5's attenuation walk binds every link, so a leaf can carry only what the target granted the root holder.

**The presented capability's chain is verified in the granter's — the target's — frame `[MUST]` (0.8.2.18; scoped 0.8.3.37).** That is the frame the chain verifies in and the frame the credential is answered in on arrival. Verified in the **dispatcher's** frame instead, §5.5's root-trust rule, *the single-sig root's `granter` must be the local peer*, rejects every target-minted root outright. An implementation that passes its own peer id on this path has an arm that **looks implemented and denies everything**: it satisfies the refusal case and fails the acceptance case, which is why a check set MUST discriminate both (§9.1).

**What the check binds is decided by AUTHORITY PROVENANCE, not by timing `[MUST]` (0.8.2.18, restated 0.8.2.19).** The test is: **does this dispatch spend a handler's grant, or the peer's own root authority?** Every outbound dispatch that spends a handler's grant is in scope. **The common case is a body executing under an inbound EXECUTE; it is not the test**, and stating it as one under-covers. A **timer** registered by handler `H`, a **subscription** delivering a notification, a **continuation** advancing — each spends `H`'s grant whenever it fires, whether or not `H`'s body is on a stack, which is why an implementation keyed on dynamic extent (a thread-local current-grant) gets the caller-directed case right and misses these. EXTENSION-CONTINUATION.md §3.6b states the same thing at its own layer: the advance *is a new chain root*, the continuation having been *armed at install with a stated authority*. **An autonomous origination is IN scope, and what relaxes its Dimension 4 is the credential the RECIPIENT armed it with `[0.8.2.19]`.** The boundary is worth stating because a delivery engine running unattended looks like a peer acting as itself, and it is not: **an engine delivering under a credential the recipient minted is a handler spending its grant** — Dimensions 1-3 gate on that grant, and the recipient-minted credential relaxes Dimension 4 to that recipient, exactly as any presented credential does. **A peer MUST NOT exempt the class on the ground that no caller was on the stack.** Where a delivery credential is already required to root at the recipient — EXTENSION-SUBSCRIPTION.md §1.2's `deliver_token`, *issued by the authority of the peer that owns the target inbox* — **that requirement is exactly what makes it presented authority here**, so a delivery-specific `peers` value is neither needed nor to be invented. A credential rooted at the DELIVERING peer instead is not presented authority, relaxes nothing, and is refused — correctly, at the sender. **A dispatch that spends no handler's grant — the peer originating as itself — is out of scope**, and this falls out of the same test rather than being an exception to it: there is no delegated authority to confine, a peer originating as itself being the root of its own and able to mint any grant the check would test against, so a sender-side check constrains nothing there while refusing legitimate traffic the target would honor.

**On an outbound sub-dispatch, Dimension 1's handler pattern is the peer-relative path component of the target uri `[MUST]` (0.8.2.18).** A remote peer's handler table is not resolvable from the dispatching peer — that is what makes the dispatch outbound — so the resolved pattern the §6.6 tree walk supplies on a local sub-dispatch does not exist here, and the check §5.2 obliges would otherwise have no defined input. The peer-relative path is the value a grant author writes into a `handlers` scope. **Leaving the substitute to the implementation is a silent-ALLOW divergence**: one that is too permissive passes every probe, because a sub-dispatch that succeeds cannot report that the grant was read too loosely.

**Which frame that peer-relative value canonicalizes in, per arm `[MUST]` (0.8.2.19).** **On the handler's grant, both sides canonicalize in the LOCAL frame** — the grant being evaluated is local, and the target is carried by Dimension 4 alone. **The presented credential's dimensions are not read at the sender** (above, 0.8.3.37); its chain verifies in the target's frame. Generalizing the presented-arm frame to the handler's grant canonicalizes the value against the target while the grant's own pattern resolves against the local peer, so **Dimension 1 never matches for any foreign target and the gate refuses even a handler legitimately scoped `peers: {include: [target]}`** — the same *looks-implemented-and-denies-everything* failure as passing the local peer id on the presented path, reached from the opposite direction.

**Root granter under multi-signature `[MUST]` (0.8.2.19).** *The chain's ROOT `granter` resolves to the target peer's identity* is undefined when that root is a §3.6 `system/capability/multi-granter`, and M3 makes multi-signature **root-only** — so a K-of-N-rooted credential is exactly where this lands. **A multi-signature root NEVER relaxes Dimension 4.** *Minted by the target* means the target **solely** minted it — a single-signature chain root whose `granter` resolves to the target. A K-of-N root is a **group's** authority: its co-signers authorized it too, so it is not the target's sole decision, and treating a constituent as the granter would let any one signer's target confer the group's grant. A credential with a multi-signature root is not presented authority and the sub-dispatch is decided on the handler's grant alone.

> **The mechanism generalizes past this clause `[0.8.2.19]`.** §5.5's root-granter check has a multi-signature branch that accepts a root when **the frame peer is among the signers AND has signed** — correct for its original purpose, a peer verifying its own group root, where the frame is the **local** peer. *(The signature requirement is part of the branch and stating it matters for self-checking: an implementer who probes only *listed but not signed* finds it correctly refused and concludes the branch is sound. **The tell is a CO-SIGNED root** — at K-of-N with N>K, a root the target genuinely signed alongside others still is not the target's sole authority.)* The presented arm evaluates in the **target's** frame, and **repurposing that parameter silently re-scoped the branch**: a K-of-2 credential merely *including* the target passed the root check and relaxed Dimension 4. **Neither the frame rule nor the signer branch is wrong alone; they composed into a hole.** The transferable form: **changing what a shared parameter MEANS re-scopes every check that reads it, and those readers are listed nowhere** — enumerate them before repurposing a frame. *(An earlier wording named a case that cannot occur — a peer identity is never a multi-granter entity — so the rule read as conditional when its only effect is refusal. State the effect.)*

> **This does not weaken §6.2's confused-deputy prohibition.** That rule forbids falling back to the **propagated caller capability**: the inbound request's authority, re-spent by the deputy at a target the caller chose, where the granter never contemplated this dispatch. A target-minted credential is a different object with a different granter — minted *for this purpose*, by the party being accessed, naming the deputy as grantee — so §6.2's specific prohibition does not reach it. **But that is only half of §6.8, and the half it is not is the operative one:** the authorization decision is made on the executing handler's grant, positively and unconditionally. **The relaxation above is scoped to Dimension 4 for exactly that reason `[0.8.2.19]`.** An earlier wording argued the escalation was *"structurally unavailable — a caller can steer the handler only toward peers that have already granted this peer something, and only within what they granted."* **That bounds the target's exposure, not the handler's authority:** it answers *which peers*, and says nothing about which of this peer's credentials get spent or which handler spends them. Dimensions 1–3 answer that, and they stay with the grant.
>
> **Two rejected readings, recorded because each is locally plausible.** Keying the exemption on *"the connection the request arrived on"* makes an **authority** question turn on a **transport** predicate, and it is wrong at both edges — a fresh dial back to the same peer is the identical authority question and would be refused, while reusing an inbound connection to reach a **third** peer would be wrongly exempted. Requiring handler grants to carry a **per-connection `peers` scope** makes a grant minted at bootstrap, before any caller exists, depend on who later connects: a larger mechanism change than the rule it serves.

**Path rules.** Paths are UTF-8 strings. Two characters are reserved:

| Character | Meaning |
|-----------|---------|
| `/` | Path segment separator; leading `/` denotes absolute path |
| `*` | Wildcard in capability grant patterns (§5.4) |

Paths MUST NOT contain a control character — U+0000 to U+001F, or U+007F — and MUST NOT contain empty segments (consecutive `/` separators) (0.8.3.30). Every other UTF-8 character is valid in a path segment. A path is displayed, logged, served and stored at every peer's edge, and a peer caches another's subtree under the other's id, so the path set is one set: a path one peer stores and another refuses does not replicate. `path_rules_hold` (§5.4) is the one site that tests these rules.

**Absolute paths** start with `/` followed by a peer_id segment: `/{peer_id}/rest`. The leading `/` denotes the universal tree root. **Peer-relative paths** do not start with `/`: `system/tree`, `local/files/readme.md`. Peer-relative paths are resolved to the local peer's namespace by canonicalization (§5.4).

**Two ways peers are referenced.** Paths and entity-internal references use different representations of the same peer:

- **Paths use `peer_id`** (Base58 string per §1.5): `/{peer_id}/...` at the universal root; `system/peer/status/{peer_id}` and similar operational paths under §3.13. peer_id is human-readable, derivable from the public key alone (`Base58(key_type || hash_type || digest)`, the digest per §1.5's canonical form for the `key_type`), and stable across the peer's life unless its key changes. **Path segments MUST use canonical `peer_id` form per §1.5 v7.65 contract** (Ed25519 → `hash_type=0x00` identity-multihash); non-canonical forms in stored tree paths are non-conformant.
- **Entity-internal references use `content_hash`** (type `system/hash`): the `signer` field on signature entities (§3.5), the `grantee` and `granter` fields on capability entities (§3.6), and substrate references in attestation/quorum entities. content_hash is the canonical content hash of the referenced `system/peer` entity (per ECF, §1.2). **Under v7.65, `content_hash(system/peer)` is a pure function of `(public_key, key_type)` and is invariant under wire-form `peer_id` choice** — caps, signatures, attestations, and identity-bindings inherit this invariance.

Given one you can derive the other: peer_id is decoded from its Base58 wire form via `decode_peer_id` (§7.4) to recover `(key_type, hash_type, digest)` — and the public key itself where the form is identity; content_hash is computed by hashing the canonical encoding of `system/peer({public_key, key_type})`. The substrate provides `resolve_peer(content_hash) → system/peer entity` for the hash → entity direction; the inverse is via decoding the wire peer_id (an identity-form peer_id carries the public key; a key type whose canonical form is SHA-256 does not, and its key is learned at the handshake).

**Reserved:** Paths starting with `./` or `../` are reserved for future directory-relative semantics. Implementations MUST reject them. Segments starting with `.` are valid (e.g., `.gitignore`, `.env`).

**Trailing slash semantics.** The trailing `/` appears in two contexts:

| Context | Trailing `/` Meaning | Reference |
|---------|---------------------|-----------|
| `get` request path parameter | List entries under prefix | §6.3 |
| Tree path (entity binding) | Not used — entities bind at paths without trailing `/` | §1.7 |

Entities are never bound at trailing-slash paths. The trailing `/` in a `get` request path is a signal to list entries, not a path to data.

**Peer wildcard in grants.** Grant resource patterns support a peer wildcard prefix `/*/` which matches any peer_id segment. All paths are absolute after canonicalization — peer-relative patterns are resolved to `/{local_peer_id}/...` before matching (§5.4), so `/*/` always operates on a real peer_id.

```
"/*/system/type/*"          ; All peers' type definitions
"/*/local/files/*"          ; All peers' files
"/{alice_id}/system/type/*" ; One specific peer's type definitions (absolute)
"system/type/*"             ; Local peer only (peer-relative, canonicalized)
```

The `/*/` prefix strips the first segment (peer_id) and matches the remainder against the rest of the pattern. Peer wildcard patterns MUST use the absolute form `/*/rest` in entity data. The bare form `*/rest` is refused at admission and at mint (`400 invalid_path`) and matches nothing inside a predicate (§5.4).

Grants may include `exclude` patterns within scope fields (§3.6) to narrow scope:

```
grant: {
  handlers:   {include: ["system/tree"]}
  resources:  {include: ["/*/system/type/*"], exclude: ["/{alice_id}/system/type/*"]}
  operations: {include: ["get"]}
}
```

Summary of grant pattern forms (used in scope `include` and `exclude` arrays). All patterns are peer-relative in entity data and canonicalized to absolute before matching:

| Pattern (in entity data) | After canonicalization | Meaning |
|--------------------------|----------------------|---------|
| `*` | `/{local_peer_id}/*` | Local peer, all paths |
| `pattern/*` | `/{local_peer_id}/pattern/*` | Local peer, subtree |
| `pattern` | `/{local_peer_id}/pattern` | Local peer, exact |
| `/*/*` | `/*/*` | All peers, all paths |
| `/*/pattern/*` | `/*/pattern/*` | All peers, subtree |
| `/{P}/pattern/*` | `/{P}/pattern/*` | Specific peer, subtree |

Bare `*` is peer-relative — it matches all paths under the local peer only. To match all peers, use `/*/*`. The leading `/` always signals universal tree scope.

Future extensions MAY define richer pattern syntax (e.g., peer set matching with `/{alice,bob}/path/*`).

### 1.5 Identity

```
KeyPair := {
  private_key: bytes[32]        ; Ed25519 seed
  public_key:  bytes[32]        ; Ed25519 public key
}

PeerID := Base58(varint(key_type) || varint(hash_type) || digest)
         ; canonical form per key_type — see canonical-form table below.
         ; For Ed25519 (key_type=0x01, hash_type=0x00 identity-multihash):
         ;   digest = public_key (raw 32 bytes; the digest IS the public key, v7.64).
         ; For algorithms with hash_type=0x01 (SHA-256-form; e.g. Ed448, ML-DSA-65):
         ;   digest = SHA-256(canonical_pubkey_encoding).
         ; Total: 34 bytes (Ed25519 / identity-form) for current values; varies by key_type.
```

`key_type` and `hash_type` are encoded as multicodec-style LEB128 varints (per §7.3). Codes 0–127 encode as a single byte (no continuation bit set); codes ≥128 extend to 2+ bytes naturally. The currently allocated `key_type` codes all fall in the single-byte range (e.g., Ed25519 = `0x01`); `hash_type` values likewise (identity-multihash = `0x00`, SHA-256-form = `0x01`). On-wire encoding is byte-for-byte identical to a 1-byte fixed-width field for these values. Future code allocations beyond `0x7F` extend to 2-byte varints without a wire-format break for existing values.

**Canonical form per `key_type` (v7.65 v1 contract, v7.66 extended, v7.67 seed table).** For each allocated `key_type`, exactly one `hash_type` is declared canonical. Wire `peer_id`s in tree-path segments and operational use MUST use canonical form. Declared canonical forms — for allocated codes, and fixed in advance for reserved ones so that allocation needs no second decision (a reserved code is still not usable; §1.2):

| `key_type` | Algorithm | Canonical `hash_type` | Pubkey | Rationale |
|---|---|---|---|---|
| `0x01` | Ed25519 | `0x00` identity-multihash | 32 B | Fits identity-form (raw pubkey ≤ 32 B; below 46-Base58 floor). The digest IS the public_key (v7.64). |
| `0x02` | Ed448 | `0x01` SHA-256-form | 57 B | Identity-form would produce a 59-byte raw segment, exceeding the 46-Base58 informative floor. SHA-256-form forces canonicalization. |
| `0x03` | ML-DSA-65 | `0x01` SHA-256-form | 1952 B | Kilobyte-scale pubkey; identity-form unworkable for the path substrate. SHA-256-form is the only viable option. |
| `0x04` | SLH-DSA-SHA2-128s | `0x00` identity-multihash | 32 B | Tiny pubkey — fits identity-form. The slot's defining property: small PK + big sig. |
| `0x05` | ML-DSA-44 | `0x01` SHA-256-form | 1312 B | As ML-DSA-65. |
| `0x06` | ML-DSA-87 | `0x01` SHA-256-form | 2592 B | As ML-DSA-65. |
| `0x07` | FALCON-512 | `0x01` SHA-256-form | 897 B | As ML-DSA-65. |
| `0x08` | SLH-DSA-SHA2-192s | `0x01` SHA-256-form | 48 B | 48 B raw segment is right at the floor; SHA-256-form for consistency with allocations above the cutoff. |
| `0x09` | secp256k1 | `0x00` identity-multihash | 33 B | Fits identity-form (compressed). |
| `0x0A` | P-256 (secp256r1) | `0x00` identity-multihash | 33 B | Fits identity-form (compressed). |
| `0xFE` | experimental-test | `0x01` SHA-256-form | 64 B (synthetic) | Test-only path-exercise allocation (v7.66; NOT for production). Fixed synthetic public_key `0xAA`×64; no sign/verify semantics. |

Future `key_type` allocations SHALL declare canonical `hash_type` at allocation time per the size-cutoff principle: identity-form (`hash_type=0x00`) for short keys (raw public_key ≤ 32 bytes); designated hash-form for long keys (where identity-form would exceed substrate-compatibility floors — filesystem 255-byte filename segments, HTTP URL ceilings, DB index limits).

**`key_type` seed table (v7.66 reserved-range, v7.67 allocations).** The 8-bit `key_type` space:

| Code | Algorithm | Status |
|---|---|---|
| 0x00 | — | Reserved (defensive against uninitialized-state confusion) |
| 0x01 | Ed25519 | **Production** (v7.65 validated) |
| 0x02 | Ed448 | **Validated** (v7.67 Phase 1 — cross-impl byte-equal) |
| 0x03 | ML-DSA-65 | Allocated; cross-impl validation deferred (Phase 3b backlog) |
| 0x04 | SLH-DSA-SHA2-128s | Reserved (small-PK / big-sig trade-off) |
| 0x05 | ML-DSA-44 | Reserved (smaller PQ parameter set) |
| 0x06 | ML-DSA-87 | Reserved (larger PQ parameter set) |
| 0x07 | FALCON-512 | Reserved (alternative PQ lattice family) |
| 0x08 | SLH-DSA-SHA2-192s | Reserved (mid-tier SPHINCS+) |
| 0x09 | secp256k1 | Reserved (crypto-wallet ecosystem interop) |
| 0x0A | P-256 (secp256r1) | Reserved (NIST classical / hardware-key interop) |
| 0x0B–0xEF | — | Reserved (future real algorithms) |
| 0xF0–0xFD | — | Experimental range (deployments may allocate without coordination) |
| 0xFE | experimental-test | **Experimental** — path-exercise stub (v7.66 §4; no sign/verify); deployment-local like the `0xF0–0xFD` range (0.8.3.12) |
| 0xFF | — | Reserved for protocol use — DO NOT allocate as a `key_type` (varint expansion, §1.2) |

Impls receiving a `key_type` they do not support MUST return `400 unsupported_key_type` (§4.7) — and a **Reserved** `key_type` is one no peer supports (§1.2's `Status` force, which governs this table too); for `0xFE` (or any other experimental allocation), refusal is conformant — only impls participating in the conformance suite agility-validation path implement `0xFE`. **Where this binds `[MUST]` (0.8.3.25):** a peer refuses an unsupported `key_type` where it must **verify** the identity — a `peer_id` field at `hello` or `authenticate` (§4.7 step 7). A `peers` value, a policy `peer_pattern` and a path segment are judged by this section's tables, never by which algorithms the peer implements (`is_canonical_peer_id`, `in_declared_form`, §5.2), so a declared-form `0xFE` id is a peer-id there on every peer.

**Two-layer `key_type` surface (v7.66 errata pin).** `key_type` appears on two structurally distinct surfaces and the two SHALL NOT be conflated:

- **Binary peer_id wire-format prefix** (this section): a varint-encoded byte. Ed25519 is `0x01`. `0xFE` is `0xFE`. The varint encoding is per §7.3.
- **`system/peer.data.key_type` entity-data field** (per §3.5): a `primitive/string`. The canonical lowercase-ASCII string per binary code: `0x01`→`"ed25519"`, `0x02`→`"ed448"`, `0x03`→`"ml-dsa-65"`, `0x04`→`"slh-dsa-sha2-128s"`, `0x05`→`"ml-dsa-44"`, `0x06`→`"ml-dsa-87"`, `0x07`→`"falcon-512"`, `0x08`→`"slh-dsa-sha2-192s"`, `0x09`→`"secp256k1"`, `0x0A`→`"p-256"`, `0xFE`→`"experimental-test"`. Future allocations declare their canonical string at allocation time.

`content_hash(system/peer)` is computed from the entity-data string surface (per v7.65 §3 P×I primitive discipline); the binary varint surface is presentation/routing only. The two are derivable from each other given the allocation table but encode independently on their respective surfaces.

**Why canonical form is mandated (cap-pattern operator-coherence).** Cap patterns are form-bearing strings (`peers: include = ["/{peer_id_form}/..."]`). Without canonical-form mandate, a peer arriving under a different `hash_type` for the same key produces a different `peer_id` string; string-match against the cap pattern fails; the operator's mental model ("this identity has this permission") diverges from system behavior. Forcing operator intent to match system behavior requires patterns to canonicalize, which requires wire form to canonicalize. The canonical form for Ed25519 is identity-multihash by universal property: it is the unique element of the form-fiber from which all other forms are computable (identity-form embeds the raw public_key, generating all other hash_type forms via local computation; hash forms are one-way images that do not generate identity-form).

**One form per `key_type` `[MUST]` (0.8.3.21).** For each `key_type` the canonical `hash_type` in the table above is the only one a peer-id may carry, with the digest length that `hash_type` fixes — the public-key size for identity-multihash, 32 bytes for SHA-256-form (0.8.3.24): a value that decodes with any other `hash_type` — for example the SHA-256 form of an Ed25519 key — or with any other digest length is **not a peer-id**. Implementations MUST NOT construct one and MUST refuse one wherever a peer-id is presented: in a `peer_id` field (§4.6, §4.7 step 7), in a `peers` value at mint (§3.6), and as the Base58 form of a policy `peer_pattern` at `configure` (§6.2) the refusal is `400 unsupported_key_type`; as the first segment of an absolute path, where the `key_type` has a declared form in the table above, it fails `validate_absolute_path` (§5.4), `400 invalid_path` — a `key_type` with no declared form is left addressable, because the universal address space addresses identities this peer cannot verify (§1.4) (0.8.3.24); in a received signed capability it makes its grant satisfy nothing (§3.6). Each identity therefore has exactly one peer-id string, every comparison of peer-ids is byte equality, and no comparison needs a public key. *(0.8.3.21 — this paragraph permitted decoding a non-canonical form "for backwards compatibility with older implementations" and canonicalizing it on acceptance, which required a correlation prohibition and a multi-form scope note beside it. There is no older implementation. A hash-form spelling of an identity-canonical key cannot be turned back into the key, so every comparison against it needed a key lookup, and the lookups were the source of the `peers` defects ruled at 0.8.2.29 and 0.8.3.20.)*

**Cross-content-address-space identity is experimental (not v1) (v7.69).** The paragraph above covers multiple *peer_id wire-forms* of one key. A distinct, also-non-v1 case is one identity named under multiple **`content_hash_format`s** at once (a "two content-address-space" deployment). The core protocol does not forbid it, but v1 does not make identity-equality span content-address spaces: §4.5a keeps one active format per connection, so the question does not arise on the wire. A deployment that genuinely wants heterogeneous per-peer formats accepts two consequences. First, **two content stores' worth of addresses for the same data**: a lookup in one address space will not find content authored in the other, the entity is recreated in the address space where it is needed, and nothing matches by hash across the two. Second, recognition-across-forms therefore becomes a **substrate-level** `(public_key, key_type)` operation — equality at the *entity* layer, not address-level byte-equality. Both belong at the **edge**, never in the core verification algorithm: a **bridge-translator handler** that understands both content-address spaces, and/or internal multi-store / duplicate storage used deliberately to bridge networks. An extension specifying such a bridge-translator handler is welcome but out of v1 scope; cross-form correlation otherwise lives in the IDENTITY/REGISTRY/POLICY layers, never the address or capability layer of core.

### 1.5a Identity and Access Management

The core protocol alone gives each peer a self-rooted identity (the peer ID derived in §1.5) and capability chains rooted at that peer (§5.5). This is sufficient for single-device deployments and for peers that don't need recovery, multi-device recognition, or templated permission management.

Two extensions provide the canonical access-management surface beyond the bare core-protocol floor:

- **`system/role`** (`EXTENSION-ROLE.md`) — templated grant derivation. A peer with role assignments has its caps derived from role definitions, allowing permission management without per-cap issuance.
- **`system/attestation`** (`EXTENSION-ATTESTATION.md`) — substrate primitive: signed-claim entity (the edge type in the system's signed graph). Provides signature validation, supersedes-chain walks, liveness checks, and revocation lookups; consumed by quorum, identity, and any future signed-claim consumer.
- **`system/quorum`** (`EXTENSION-QUORUM.md`) — substrate primitive: K-of-N node + validator + lifecycle attestation conventions (`quorum-update`, `quorum-publish`). Pluggable signer-resolution (concrete | identity-resolved | …); consumed by identity, group, cluster, and any K-of-N-needing extension.
- **`system/identity`** (`EXTENSION-IDENTITY.md`) — structured composition layer over EXTENSION-ATTESTATION + EXTENSION-QUORUM expressing recognizable, recoverable, rotatable presence. Provides recovery (via K-of-N quorum), multi-device recognition (multiple agent peers attested by the same controller), and stable cross-peer recognition across rotations. Identity contributes the convention for `properties.kind`/`function`/`mode` on identity-context attestations and the validation predicates that orchestrate the substrate primitives' helpers; it actively composes the substrates by registering a resolver against EXTENSION-QUORUM at install time and orchestrating substrate ops + core cap-layer ops + sync-hook side effects in single user-visible flows.

Role and identity compose orthogonally. A peer may have role assignments without identity infrastructure (core protocol + role minimum) or with the full identity stack. Together they form a layered access surface: **core protocol (keys + caps) → `system/role` (templated grants) → `system/attestation` + `system/quorum` (signed-graph substrate) → `system/identity` (multi-key management as a composition layer) → `system/group` (collective identities, planned).** Each layer is independently usable; users self-select.

The substrate primitives `system/attestation` and `system/quorum` are reusable beyond identity (group, cluster, VC issuance, reputation, provenance, audit, transaction, governance — all consume them). Identity is one consumer among many.

Implementations of the core protocol alone remain conformant. The extensions are opt-in; this section is informative — it points at the canonical access-management surface without making any of those extensions normative for core conformance.

### 1.6 Wire Frame

```
Frame := [4 bytes: length (big-endian)] [length bytes: CBOR payload]
```

**Frames are carried by the channel (§4.0), in its `DATA` messages (0.8.3.26; 0.8.3.27).** This defines the frame stream every channel binding (§4.0a) carries. The 4-byte length prefix supports frames up to ~4 GiB.

The core protocol places no restriction on entity size. Frame size limits are transport-specific — peers negotiate or agree on limits appropriate to their transport. TCP implementations SHOULD use a reasonable default frame limit (e.g., 16 MiB) to bound memory allocation for incoming messages. The bound is §4.10 (a), and the largest `DATA` body is the binding's (§4.0a) (0.8.3.29).

**Over a WebSocket**, message boundaries carry no meaning and text-mode messages MUST NOT be used (§4.0); how a binding's elements map to WebSocket messages is its document's (§4.0a).

### 1.7 Storage

Two layers:

```
Entity Tree:   URI  → Hash    ; Mutable, location index
Content Store: Hash → Entity  ; Immutable, deduplicated
```

The entity tree is a logical namespace backed by a flat path→hash mapping, not a filesystem. A path may be simultaneously bound to an entity and serve as a prefix for child paths. For example, `system/type/system/handler` is bound to a type definition entity, AND `system/type/system/handler/operation-spec` exists as a child path. Listing entries reflect both dimensions independently: `hash` indicates entity binding (absent if unbound, §3.9), `has_children` indicates child path existence. Implementations MUST NOT assume that entity binding and child path existence are mutually exclusive.

**Remote peer data.** When a peer stores another peer's entities locally, the entities are stored in the content store (deduplicated by content hash) and bound in the location index under the remote peer's namespace:

```
Content Store: H4 → {type: "local/files/file", data: {...}}     ; Deduplicated
Location Index: bob_id/local/files/readme.md → H4               ; Under Bob's namespace
```

If two peers have the same content at different paths, the content store holds one copy:

```
Content Store: H1 → {type: "local/files/file", data: {content: "hello"}}
Location Index: alice_id/local/files/greeting.md → H1           ; Alice's path
Location Index: bob_id/local/files/hello.txt → H1               ; Bob's path (same content)
```

Remote data is structurally identical to local data — same entity types, same tree operations, same subscription mechanisms. The only difference is authority (§1.4).

### 1.8 Entity Fidelity

Implementations MUST maintain fidelity throughout the system:

1. **Validate on receipt**: Compute expected hash from `{type, data}`, compare with `content_hash`, reject on mismatch. **This is self-consistency, and it is only half of the obligation `[MUST]` (0.8.2.23).** An entity that hashes to its own content is still wrong under an address that is not its hash — so: **resolution integrity — an implementation MUST NOT resolve an entity used for any authority decision through an address it has not verified against that entity's content.** **The mechanism is one `[MUST]` (0.8.3.27): bind every key at the receive boundary.** On accepting a received `included` map, the peer refuses the frame if any entry's key is not `content_hash({type, data})` of the entity under it — **referenced or not** — **`400 hash_mismatch`**, a pre-admission refusal (§4.11) that carries no `request` (§3.3). It is one check at one site, which a reviewer can point at, and it fails the envelope closed before anything resolves through it. **Discarding wire-supplied keys and addressing by a validated `content_hash` instead is not conformant:** a response names its request by the hashes the envelope carries (§3.3), and that name identifies the envelope only if every key binds, so a peer that never inspects a key can issue a name for an envelope it has not established. **Retaining a wire-supplied key as an address without binding it is non-conformant.** The map's keying is stated as a property of the envelope in §3.1; this item is the obligation on the receiver. Dispositions are enumerated in §5.2a.
   **An unreferenced mis-keyed `included` entry has one answer `[MUST]` (0.8.3.27):** the frame is refused `400 hash_mismatch` with no `request`, exactly as for a referenced one, and a conformance check asserts it. Whether an entry is referenced is a fact about the receiving peer's resolution, not about the envelope; the boundary check does not consult it.
   **Which received entities this item binds `[MUST]` (0.8.2.28).** It binds every entity the peer receives **as an entity**, at the boundary where it is received. The strengths are not uniform because the exposure is not, and assembling the answer previously required four sections:

   | Surface | Strength | Code on failure | Scoreable as a refusal |
   |---|---|---|---|
   | **EXECUTE / EXECUTE_RESPONSE root** | **MUST** (this item; §6.5 routes it) | **400 `hash_mismatch`** | **yes** — and it is a pre-admission refusal, so a bare close and a silent drop are each non-conformant (§4.11) |
   | **`included` entities** | **MUST** (§3.1) — self-consistency **and** this item's resolution integrity, every key bound at the receive boundary | **400 `hash_mismatch`**, no `request` | **yes** — a mis-keyed entry, referenced or not (0.8.3.27), and it is a pre-admission refusal (§4.11) |
   | **`params`** | **MUST at member types** (§5.2; 0.8.3.29) | **400 `invalid_request`** | **yes** — a `params` whose embedded hash does not bind is the caller's fault, refused before any authority is judged, never a store's `500` |
   | **`result`** | **SHOULD**, MAY defer (§3.4) | — | **no — witness only**, unless the embedded hash is resolved for an authority decision, where this item's resolution-integrity MUST binds |

   **`params`/`result` are not a weaker instance of this rule; they are outside it**, because they are not separately received entities — they are bytes inside a received entity whose hash this item already validates at MUST, and §3.4 states that reasoning. What reaches back into MUST territory is **use**, not receipt: the moment a handler resolves anything through `params.content_hash` for an authority decision, the resolution-integrity obligation above governs and §3.4's *"MAY defer"* does not reach it.

2. **Trust validated hash**: After validation, use `content_hash` for all subsequent operations. MUST NOT recompute from internal structures.
3. **Store original**: Store original entity content indexed by trusted hash.
4. **Forward original**: When re-transmitting, use stored original. MUST NOT re-serialize.
5. **Preserve unknown fields**: MUST preserve fields not understood. Enables forward compatibility and valid signatures through relay. *(0.8.2.10 — this item read SHOULD while §2.10 below, and `ENTITY-NATIVE-TYPE-SYSTEM.md` §2.4, stated the same rule at MUST.)*

**`ENTITY-CBOR-ENCODING.md` §5.4 is the canonical home of this contract; the list above is the short form.** That section carries the property-vs-mechanism distinction, the two conformant forwarding mechanisms with their preconditions, and the scoping that separates *relaying* and *re-encoding* an entity — both bound by this list — from *transforming* one into a derived entity of your own authorship, which produces a new content hash, correctly, and is not a fidelity violation.

**Application — identity references.** A reference to another peer's identity (a cap `grantee`/`granter`, a `signature.signer`, any `system/hash` naming a `system/peer`) is the *authored* `content_hash` of that identity entity — the form its keyholder presents on the wire (carried as `signature.signer` during the handshake, §4.6). An implementation constructing such a reference MUST use that authored hash and MUST NOT recompute the identity entity's hash under its own `content_hash_format`. Under §4.5a item 1a the `system/peer` identity entity is authored at the **ECFv1-SHA-256 floor unconditionally**, so the authored form and the floor-derived form are **the same bytes on every connection** — not a per-connection coincidence to be preserved, but an identity. The prohibition is therefore not in tension with deriving an identity hash from a peer-id in order to build a `{peer_id_hex}` path segment (`SPECIFICATION-FORMAT` §8.4.6 (`entity-system-architecture`)): both routes yield one value. It remains the direct consequence of item 2 ("trust validated hash … MUST NOT recompute from internal structures"), and it still binds every *other* entity: re-deriving a received identity under the local format manufactures a second content_hash for one identity and breaks the §5.2 `grantee == author` / `signer == author` equality.

### 1.9 Namespace Design

The entity tree has two layers of organization. The structural layer — prefix-based dispatch, multi-dimensional capability grants, self-descriptive type and handler metadata — is mathematical. It emerges from the primitives and would be rediscovered by any implementation. The naming layer — hierarchical paths, domain grouping, consistent prefixes — is design. It operates within the space the structure leaves open.

The naming conventions align with the structural properties:

**Prefix alignment.** Each domain uses one name for its handler pattern, type prefix, and data prefix. The handler pattern appears in three structural roles (dispatch routing, grant authorization, resource scoping). Aligning all three to a single prefix produces self-documenting grants. Divergence between handler and resource prefixes is valid (the dimensions are structurally independent) and signals intentional cross-domain access.

**Containment.** Concepts that exist only within another concept's context live under its namespace. The connection handler exists only within the wire protocol domain — it has no local-only function — so it lives at `system/protocol/connect`. All other system handlers function on an isolated peer and sit at the top level.

**Independence.** Top-level `system/` entries represent structurally independent self-description components. Types, capabilities, tree operations, compute, and content each exist independently. Their namespace independence mirrors their structural independence.

**Domain over category.** Handler placement follows the domain it belongs to, not the fact that it's a handler. In entity-native computation, handlers dissolve into compute expressions at paths — "handler" is an organizational convention, not a computational primitive.

These conventions are choices, not requirements. The system functions identically with arbitrary path names. But coherent naming reduces grant complexity, makes security review navigable, and provides one consistent mental model across dispatch, authorization, and code organization.

**Operational state.** Paths under `system/transport/`, `system/config/`, `system/peer/`, and `system/connection/` are reserved for operational state entities (§3.13). These paths follow the same conventions: prefix alignment, containment, independence.

**Convention vs structure.** The path locations specified in this document (`system/type/*`, `system/handler/*`, `system/capability/grants/*`, `system/transport/*`, `system/config/*`, `system/peer/*`, `system/connection/*`) are the recommended convention for organizing core protocol system data. They are not structural requirements for interoperability. Interoperability depends on shared type vocabulary — the `type` field strings in entity data (e.g., `"system/handler/interface"`, `"system/type"`) — not on where entities are stored in the tree. The sole structurally fixed path is `system/protocol/connect` — the pre-authorized connection handler (§4.2). All other path locations are communicated through the initial capability grant (§4.4): the grant's `resources` patterns tell the connecting peer where to find system data on this peer. A connecting peer follows the granted patterns and processes discovered entities according to their types. Peers that follow the recommended convention benefit from predictable tree layout, simpler cross-implementation tooling, and reduced discovery cost. Peers that diverge remain conformant — they communicate their actual paths through grants.

### 1.10 Implementation Notes

**Storage backends are implementation-defined.** The protocol specifies content addressing, the tree's path-to-hash binding, the emit pathway, and capability rules. How a peer stores entities (memory only, mirrored to SQLite, IndexedDB, filesystem, mmap, embedded KV, or any combination) is an implementation choice. SYSTEM-COMPOSITION.md §6.7 describes the consumer-based pattern for adding persistence to memory-primary stores. Memory-only, persistent-only, and mirrored deployments are all conformant. Peer-to-peer interop is preserved by the boundary guarantees of the wire protocol and content addressing, not by shared internal storage architecture.

### 1.11 Boundary Conformance and Internal Divergence (normative)

The protocol's conformance contract is **at the boundary** — what bytes a peer emits to other peers and what bytes it accepts from them. The contract is not on internal architecture: how an implementation represents entities in memory, what additional features it provides for its own use, how it stores data, what custom extensions exist within its own network, and what optimizations it applies are all implementation choices.

An implementation that needs behavior outside the spec for legitimate internal reasons (a custom representation, an in-network extension, a vendor-specific feature, an alternative wire encoding inside its own cluster, etc.) is conformant as long as: **(a)** it emits canonical conformant bytes at the boundary to other peers, **(b)** it accepts only canonical conformant bytes at the boundary from other peers, and **(c)** it owns the translation bridge between its internal representation and the conformant boundary form. The implementer is responsible for the bridge; the spec doesn't legislate internal architecture.

Concretely, an implementation MAY:
- Use a different on-disk format than its wire format (storage divergence).
- Use a non-CBOR internal representation (in-memory divergence).
- Maintain in-network extensions other peers do not have (the bridge degrades them to opaque or strips them at the boundary).
- Use ECF features that are not part of the boundary contract (e.g. tags, per `ENTITY-CBOR-ENCODING.md §6.3` — strip at the boundary; re-add on ingress from same-cluster peers).

An implementation MUST NOT:
- Emit any byte sequence at the boundary that is not canonical ECF.
- Accept any byte sequence at the boundary that is not canonical ECF. **The refusal is `400 non_canonical_ecf` (§4.7, §9.1 pre-admission row, arm (5a)) `[MUST]` (0.8.2.27)**, and it is a pre-admission refusal like any other: a coded frame is mandatory and a silent drop is non-conformant. **Detection is a re-encode-and-COMPARE** (`ENTITY-CBOR-ENCODING.md` §10.3, §5.4 precondition (a)) — a content-hash check alone does not see this, because a sender that encodes non-canonically while hashing the canonical form produces a hash that verifies. *(0.8.2.27 — this clause named no code, and `ENTITY-CBOR-ENCODING` §9.2's "Decoders MUST accept any valid CBOR (not just deterministic)" contradicted it at `MUST` level in the section an implementer reads when writing a decoder. A peer had no conformant way to comply and no code to comply with.)* **§4.7 is the normative home for the code and §4.11 arm (5a) for the pre-admission arm; this row is a restatement of both (0.8.2.32).**
- Diverge in a way that breaks load-bearing boundary invariants (e.g. content-hash computation, signature verification, capability-chain verdict determinism — those are themselves the boundary contract and have no internal-divergence escape).

This pattern is the system's general answer to "what if the spec doesn't allow X?" — internally, however the implementer needs; at the boundary, conformant. The §6.3 tag-policy is one named instance; §1.10's storage-backend flexibility is another; the same shape applies to any future divergence consideration.

### 1.12 Threat model and security properties

**The adversaries (0.8.3.26).** **(A1)** a passive observer of any transport, including one that records traffic to decrypt it with a future quantum computer; **(A2)** an active party on the path, who can read, inject, drop, delay, reorder, replay and redirect bytes, and terminate and open connections; **(A3)** any peer — identities are free, so any number of authenticated peers, each holding the floor; **(A4)** a relay or store (`EXTENSION-RELAY`, `EXTENSION-INBOX`) holding signed statements it did not author; **(A5)** a party that learns one session's keys; **(A6)** clocks that are skewed, stepped, or reset.

| id | property | against | mechanism |
|---|---|---|---|
| P-1 | Each end of a session knows the other's identity key, and the initiator knows it is the peer it dialed | A2, A3 | §4.0 (C-0; C-3 on a secure binding), §4.6, §4.7 |
| P-2 | **Over a secure binding**, everything after the exchange is confidential, including against A1's future quantum computer | A1, A2 | §4.0 (C-1), §4.0a |
| P-3 | **Over a secure binding**, a session's bytes arrive unaltered, in order, without replay; truncation is detected | A2 | §4.0 (C-2, C-5, *Close*) |
| P-4 | Every declaration, and whatever the binding negotiates, cannot be altered undetected | A2 | §4.6 (the proof covers the declarations), §4.0 (C-4), §4.5, §4.7 |
| P-5 | **Over a secure binding**, learning one session's keys exposes no other session | A5 | §4.0 (C-1), §4.0a |
| P-6 | A request executes only under authority its author holds, through a chain none of whose links is revoked or expired | A2, A3, A4 | §5.1, §5.2, §5.5 |
| P-7 | A request executes only at its `audience`, and, unless sent on its author's own session over a secure binding, only before its author's `expires_at` (0.8.3.27) | A2, A3, A4 | §3.2, §4.2a, §6.5 |
| P-8 | A caller accepts a response only from the peer it asked, and only for the request it sent — on every binding (0.8.3.27) | A2, A4 | §3.3 (the responder's signature and `request`, which names the envelope), §6.11 (b) |
| P-9 | Which end dialed confers no authority | A3 | §4.4 |
| P-10 | An identity key's signature is never valid for a purpose its holder did not decide | A3 | §7.3 |
| P-12 | **Losing state never widens what a peer honors.** A peer that loses some or all of its state — a crash, a restart without durable storage, eviction, a mirror that halted — honors at most what it honored before (0.8.3.34) | the peer's own loss of state, and A6 | §5.1 *Across a restart*, §5.5 *Root trust* |
| P-13 | **Knowing an entity's hash grants nothing.** A principal reads, binds, or learns whether a peer holds an entity only as far as it supplied that entity or may already read it (0.8.3.35) | A3 (any caller may name any hash) | §6.8 *A hash the request names* |

**Assumptions (0.8.3.27).** P-1, P-4 and P-6…P-13 rest on the identity key type's signature being unforgeable; P-2, P-3, P-5 and the binding's own negotiation (C-4) rest on the secure binding's assumptions, which its document states (§4.0a).

**Not provided.** Confidentiality, and replay protection beyond `expires_at`, over a binding that is not secure (§4.0a); hiding sizes, timing, or who talks to whom; hiding a responder's identity from whoever dials it; confidentiality of a statement from a relay or store (A4) — that is the statement's, sealed by `EXTENSION-ENCRYPTION`; a relayed or stored message is signed and not encrypted unless `EXTENSION-ENCRYPTION` seals it; deniability; availability beyond §4.10's bounds; **post-quantum authentication** — identity keys are classical until an identity uses a post-quantum key type (§1.5 reserves them); **correct lifetimes under a wrong clock** — *started* and *expired* are judged on the verifier's clock, and an adversary who moves it moves those judgements; **at-most-once execution of a request** (§4.2a) — within its `expires_at` an unprotected request may be presented again at its audience, and after a lost connection its author's resend is a new request (0.8.3.27); **confidentiality of a carried request's response from its carrier** — the responder's signature proves its origin, and the carrier reads it; **which of two arrivals of one envelope a response answers** — on a binding that is not secure, an envelope presented again within its `expires_at` can earn a different answer (`403 request_expired`) under the same `request`; **which presentation a response answers** — a response proves what its responder answered to those request bytes, so a carrier that presents the same bytes twice cannot tell the answers apart, and an author resends under a new `request_id` (§4.2a); **protection from a stolen identity key** — to whoever dials its `peer_id` or verifies its signatures the thief *is* that peer (P-1 authenticates it), until each counterparty's operator withdraws what its policy and tokens grant that identity.

**The rule `[MUST]` (0.8.3.27).** A specification that relies on a security property cites its row. A property with no row is not provided. **No row rests on a channel's own authentication of identity, nor on a property of the network:** a registered binding (§4.0a) provides C-0 and C-5, a secure one C-1 to C-4 as well, and §4.6 alone authenticates peers. No specification may make a row conditional on a TLS connection beneath the binding, a VPN or a trusted network.

---

## 2. Type System

**Top-level type namespaces.** Every type defined by this specification lives in one of four top-level namespaces (`primitive/*`, `core/*`, `compute/*`, `system/*`), plus the bare structural root `entity`. Extension protocol types live at `system/{ext}/*`. The full rule, including the rationale for the `compute/*` exception and the criteria under which a future extension may claim a new top-level namespace, is normative in ENTITY-NATIVE-TYPE-SYSTEM.md §2.7. This document follows that convention throughout.

### 2.1 Type Definition

Every type is an entity of type `system/type`.

```
system/type := {
  name:        system/type/name                 ; Type name (e.g., "system/protocol/execute")
  extends:     system/type/name?                ; Parent type name (single inheritance)
  fields:      map<string, field-spec>?         ; Data field definitions (entity.data)
  layout:      [string]?                        ; Ordered field names for byte decomposition
                                                ; Only valid when extends is primitive/bytes
  type_params: [string]?                        ; Generic parameter names (e.g., ["T", "E"])
  type_args:   map<string, system/type/name>?   ; Concrete bindings when extending generic type
                                                ; See TYPE-SYSTEM §4.1
}
```

Types are stored at `system/type/{type_name}` in the entity tree.

The type extension (EXTENSION-TYPE.md, planned) adds a `constraints` field interpreted as an open-type extension field (§2.10).

### 2.2 Field Specification

```
system/type/field-spec := {
  type_ref:   system/type/name? ; Type name for value's type
  optional:   bool?             ; If true, field may be absent; default false
  array_of:   field-spec?       ; Element spec for arrays
  map_of:     field-spec?       ; Value spec for maps (keys default to strings; see key_type)
  union_of:   [field-spec]?     ; Variant field-specs — value must match one (first match wins)
  type_param: string?           ; Generic type parameter reference (resolved before validation)
  type_args:  map<string, system/type/name>?  ; Concrete bindings for a generic type_ref
  default:    any?              ; Default value when field absent (does NOT affect hashing)
  key_type:   system/type/name? ; Type for map keys; default "primitive/string"
  byte_size:  uint?             ; Fixed byte width within a structured primitive's layout
                                ; See TYPE-SYSTEM §4.2
}
```

**Invariant**: A field-spec MUST contain exactly one of `type_ref`, `array_of`, `map_of`, `union_of`, or `type_param`. Zero or more than one is an error. Applies recursively to nested field-specs. See ENTITY-NATIVE-TYPE-SYSTEM.md §4.2.

**Entity references**: Fields that reference other entities use `type_ref: "system/hash"`. The hash value identifies the referenced entity in the envelope's `included` map or the content store.

### 2.3 Value Constraints

Value constraints (range checks, pattern matching, enumeration) are defined by the type extension (EXTENSION-TYPE.md). Core type definitions describe structure only. The type extension adds a `constraints` field to type definitions as an open-type extension field (see §2.10 Open Types).

### 2.4 Primitive Types

Eight primitives mapping to CBOR value types:

| Type | CBOR Major Type | Description |
|------|----------------|-------------|
| `primitive/string` | 3 (text string) | UTF-8 text |
| `primitive/bytes` | 2 (byte string) | Binary data |
| `primitive/uint` | 0 (unsigned integer) | 0 to 2^64-1 |
| `primitive/int` | 0, 1 (unsigned + negative) | Signed integer |
| `primitive/float` | 7 (float16/32/64) | IEEE 754 floating point |
| `primitive/bool` | 7 (simple: true/false) | Boolean |
| `primitive/null` | 7 (simple: null) | Null value |
| `primitive/any` | Any | Unconstrained |

Type checking is strict: `primitive/bool` rejects integers 0/1. `primitive/int` accepts both unsigned (major type 0) and negative (major type 1). Integer types reject floats; float types reject integers.

### 2.5 Hash Type

`system/hash` is `primitive/bytes` — a flat byte string on the wire (CBOR bstr). The first byte is the format code (§1.2); the remaining bytes are the raw digest.

```
system/hash := primitive/bytes   ; 33 bytes under SHA-256 for ecfv1-sha256 (code 0x00)
```

This is a core type used throughout the protocol for content addressing and entity references. All hash values — `content_hash` fields, `included` map keys, and entity references in data — use the same flat byte representation.

### 2.6 Path Type

`system/tree/path` is `primitive/string` — a tree-path-related string used for tree locations, handler routing, capability scoping, and pattern matching.

```
system/tree/path := primitive/string
```

This is a core type used throughout the protocol for tree addressing and naming-space references. All path values — handler patterns, resource targets, listing paths, capability scope patterns, and URI references — use the same string representation. Format rules are defined in §1.4 (path structure) and §5.4 (pattern syntax, canonicalization).

The entity system has four address primitives: content (hash), naming (path), type (name), and identity (peer-id). Each has a dedicated type.

### 2.7 Type Name Type

`system/type/name` is `primitive/string` — a type name string identifying a type definition (e.g., `"system/protocol/execute"`, `"primitive/string"`, `"system/handler/operation-spec"`).

```
system/type/name := primitive/string
```

This is a core type used throughout the protocol for type identity. All type name values — `type_ref` and `key_type` in field-specs, `name` and `extends` on type definitions, `input_type` and `output_type` on operation specs — use the same string representation. Convention maps type names to tree paths (`system/type/{type_name}`), but the name is the interop contract.

### 2.8 Peer ID Type

`system/peer-id` is `primitive/string` — a peer identity string. Base58-encoded `key_type || hash_type || digest` (§1.5, §7.4). For Ed25519 (identity form): 46 Base58 characters.

```
system/peer-id := primitive/string
```

This is a core type used in the protocol for peer identity. All peer ID values — the `peer_id` field on connect `authenticate` entities, on `system/connection` and the `system/peer/status` family, and every peer-id carried in a path segment — use the same string representation. *(0.8.2.29 — this sentence read "`peer_id` on `system/peer` entities and connection messages". `system/peer` carries no `peer_id` field: §3.5 keeps it out of the hashable basis and `data` is the hashable basis. The type is unaffected; only the example holder was wrong.)*

### 2.9 Inheritance

- A type MAY specify one parent via `extends`. Multiple inheritance is NOT supported.
- Child inherits all `fields` from parent.
- Child MUST NOT redefine a field that exists in the parent.
- Child MAY add new fields.

Constraint inheritance and narrowing rules are defined by the type extension (EXTENSION-TYPE.md).

### 2.10 Open Types

- Entities MAY contain fields in `data` not defined in the type.
- Unknown fields MUST be preserved on storage and forwarding.
- Implementations MUST NOT reject entities because of unknown fields.
- Type validation checks defined fields only.
- **These rules govern fields in `data`, which the content hash covers (0.8.3.27).** The wire wrapper around a frame's entities — the envelope map and each entity map directly in it — is closed (§3.1).

**A restriction is fail-closed `[MUST]` (0.8.3.26).** A field inside a restriction-bearing container is fail-closed when not understood. The open-type rule governs representation; it never widens a restriction. `delegation_caveats` and `constraints` are restriction-bearing (§5.6, §5.7); a field beside them stays MUST-ignore.

Open types are load-bearing: content hashing covers all of `{type, data}` including unknown fields. Entity fidelity requires forwarding original bytes. A peer that strips or rejects unknown fields produces different hashes for the same entity, breaking content addressing for all downstream peers.

### 2.11 Type Conformance Levels

| Level | Name | Requirements |
|-------|------|------------|
| 0 | Unaware | No type system participation. Core protocol only. |
| 1 | Aware | Populate `system/type/*` at startup. Support type discovery via `system/tree` get. |
| 2 | Validating | Level 1 + type resolution with cycle detection + structural validation. |
| 2+ | Constrained | Level 2 + constraint validation. Requires type extension (EXTENSION-TYPE.md). |

Level 0 peers are fully functional protocol participants. **Every level types the EXECUTE's own members (§5.2's member types); the levels govern the validation of other entities (0.8.3.29).** Level 2 peers perform structural validation — field presence, field types, union matching. Constraint validation (value ranges, patterns, enumerations) is provided by the type extension at Level 2+.

---

## 3. Protocol Type Definitions

All protocol types defined as `system/type` entities. This section IS the message specification.

### 3.1 Envelope

```
system/protocol/envelope := {
  fields: {
    root:     {type_ref: "core/entity"}                ; Primary entity (materialized)
    included: {map_of: {type_ref: "core/entity"}, key_type: "system/hash", optional: true}
                                                       ; Bundled entities keyed by content hash (bytes);
                                                       ; absent when it would be null or have
                                                       ; no entries (below, 0.8.3.42)
  }
}
```

The envelope is an entity — it has a type, structured data, and can be content-hashed and stored.

**The wire wrapper is closed `[MUST]` (0.8.3.27).** A frame's envelope is a map holding `root` and, when it has entries, `included`, and nothing else; every entity directly in it, the root and each `included` value, is a map holding `type`, `data` and `content_hash`, and nothing else. Open types (§2.10) govern the fields in `data`, which the content hash covers. The wrapper is framing, which no hash covers, so a key in it would travel bound to nothing a signature or a response's `request` (§3.3) can name. A received request whose wrapper is not this shape is refused **`400 invalid_request`**, with no `request`; a caller discards a response whose wrapper is not this shape (§3.3). This governs the frame only: a `system/envelope` or `core/entity` value held inside `data` is content, and open as content is. **An `included` that is null or has no entries is written as absent (0.8.3.42):** absent and empty are one fact, and the wire gives one fact one spelling, as ECF does for every value. A sender writes `{root}` for a frame that carries nothing beside its root — requests with no author — the session's own connect operations, `renew` among them — are the common case — and a received `included` that is null or has no entries is a wrapper that is not this shape.

**How the wrapper gains a field.** Only by a protocol revision that defines it, adds it to the name (§3.3), and names the declaration (§4.5) by which a peer says it accepts it. **A peer writes the field only to a peer that has declared it**, so no peer ever receives a key it does not define. The declaration travels in `data`, which is open, so no wrapper change is needed to negotiate one. *Anything whose integrity matters belongs in a signed entity, in `data` or in `included`, not in the wrapper, which no signature covers.*

`root`: The primary entity. Determines behavior — if root type is `system/protocol/execute`, peer processes as request.

`included`: Map of supporting entities keyed by their content hash (`system/hash` byte strings). Contains capabilities, identities, signatures, delegation chains, and any other entities referenced by the root entity's data fields. Map keys are CBOR byte strings (bstr), not text strings. **The keying is normative in both directions `[MUST]` (0.8.2.23).** A sender MUST key each entry by the content hash of the entity it holds. A receiver MUST NOT resolve authority through a key it has not verified against the entity under it — see §1.8's resolution-integrity obligation for the mechanism — every key bound at the receive boundary (0.8.3.27) — and §5.2a for the dispositions. *(This sentence stated the map's shape in the indicative for seven revisions and obliged nothing, as did its restatements in `ENTITY-CBOR-ENCODING` §5, `ENTITY-NATIVE-TYPE-SYSTEM` §8.3, `EXTENSION-QUERY` §4.3 and `EXTENSION-REVISION` §4.4.2. Readers building a **decoder** from the schema took it as a constraint and enforced it; readers building a **verifier** from §5.2 took it as a description of how senders build the map — which is what it said — and every authority lookup in §5.2/§5.5/§5.5a then resolved through an unverified address. The same condition and code have been enforced on the content-ingest path, where the consequence is a corrupted store, since `EXTENSION-CONTENT` §6.3 was written.)*

Entities in the `included` map carry `content_hash` per §1.1. The content_hash MUST match the map key. This redundancy is intentional — entities are self-describing and must survive serialization roundtrips through code that does not preserve map key context (delivery chains, continuation transforms, generic CBOR processing).

**Protocol scope.** The `included` map on `system/protocol/envelope` is for protocol-relevant entities: capabilities, identities, signatures, delegation chains, and entities directly referenced by protocol fields (e.g., hash references in EXECUTE `params`). Handlers returning multi-entity results — where the result bundles domain entities alongside the primary response — SHOULD use `system/envelope` (§3.1.1) as the result type, with domain entities in that inner envelope's own `included`. This keeps the outer protocol envelope focused on transport and authorization concerns.

**Wire transport optimization**: On the wire, implementations **MUST** validate each included entity's content_hash individually per entity fidelity (§1.8). Implementations are **NOT REQUIRED** to compute or validate the envelope's own content_hash during transport.

#### 3.1.1 General Envelope

```
system/envelope := {
  fields: {
    root:     {type_ref: "core/entity"}
    included: {map_of: {type_ref: "core/entity"}, key_type: "system/hash"}
  }
}
```

Structurally identical to `system/protocol/envelope`. The distinction is semantic:

- **`system/envelope`** — general entity bundle. Used by extract, ingest, handler responses that package entities. The system can process this (ingest included entities) without protocol-level implications.
- **`system/protocol/envelope`** — wire transport format. Root determines protocol behavior (EXECUTE → process as request). Includes carry protocol entities (capabilities, identities, signatures).

The same applies: entities in the `included` map carry `content_hash` matching the map key (§3.1).

### 3.2 EXECUTE

```
system/protocol/execute := {
  fields: {
    request_id: {type_ref: "primitive/string"}
    uri:        {type_ref: "system/tree/path"}
    operation:  {type_ref: "primitive/string"}
    resource:   {type_ref: "system/protocol/resource-target", optional: true}
    params:     {type_ref: "core/entity"}
    bounds:     {type_ref: "system/bounds", optional: true}
    deliver_to: {type_ref: "system/delivery-spec", optional: true}
    author:     {type_ref: "system/hash", optional: true}
    capability: {type_ref: "system/hash", optional: true}
    audience:   {type_ref: "system/peer-id", optional: true}   ; required with author (0.8.3.26)
    expires_at: {type_ref: "primitive/uint", optional: true}   ; ms since the epoch; the author's deadline (0.8.3.27)
  }
}
```

**`audience` names the peer the request is for `[MUST]` (0.8.3.26)** and is required on every EXECUTE that carries `author`. It is inside the signed entity, so a request taken off its session is valid at no other peer; §6.5's address gate refuses `audience` ≠ the local peer **`400 invalid_request`**, and an EXECUTE that carries `author` without `audience` the same, because the absence is structure (0.8.3.27).

**`expires_at` is the author's deadline, signed with the request `[MUST]` (0.8.3.27).** It is judged by §5.5's one validity predicate: the request is expired at or past `expires_at + S`, and is refused **`403 request_expired`** immediately after the signature step (§5.2's order). An **unprotected** request (§4.2a) — a carried one, or any authored request on a binding that is not secure — MUST carry it, and is refused `400 invalid_request` without one. **A peer sets no ceiling on an `expires_at`:** it keeps no state for such a request, so a long lifetime costs only its author, and a ceiling no author can read would be a refusal no author can avoid. **A peer with no trustworthy clock (§1.12 A6) cannot judge `expires_at`, so it refuses every request that relies on one: an unprotected request.** A request on its author's own session over a secure binding needs no clock, so this costs such a peer nothing there; **over a binding that is not secure every authored request is unprotected, so a peer with no trustworthy clock can serve none of them** (`ENTITY-CHANNEL-PLAIN.md` §4).

All EXECUTE requests MUST include `author` and `capability` — **except** requests targeting the connection path (§4). All referenced entities MUST be in the envelope's `included` map.

**Note**: Signature is NOT in EXECUTE. Signature found via target-matching in envelope — scan `included` for `system/signature` where `data.target` equals `execute.content_hash`.

`resource` is optional. When present, identifies the data paths being accessed as a `system/protocol/resource-target` — the dispatcher checks `grant.resources` against the target scope before handler dispatch (§5.2). When absent, no resource check at dispatch; the handler may still check internally. Since `resource` is in `data`, it is covered by the EXECUTE signature — the author commits to the target scope.

```
system/protocol/resource-target := {
  fields: {
    targets: {array_of: {type_ref: "system/tree/path"}}
    exclude: {array_of: {type_ref: "system/tree/path"}, optional: true}
  }
}
```

`targets` — Array of paths or patterns this operation accesses. MUST contain at least one entry: an empty list is `400 invalid_request` at member types (§5.2, 0.8.3.29). Each entry is a tree path in the same format as `grant.resources` patterns: canonicalized to absolute by the dispatcher. Peer-relative is permitted. Patterns (trailing `*`) are permitted for operations that scope over a subtree (e.g., snapshot, extract).

`exclude` — Optional array of paths or patterns to skip within the target scope. When absent, no exclusions (all targets are active). Each entry is admitted as a target is (§6.5, 0.8.3.29). For pattern targets, caller excludes are part of the dispatch authorization check: if the grant excludes paths that overlap a target pattern, the caller MUST exclude them (or a superset) for the request to pass (§5.2). Grant excludes always take precedence — a caller exclude cannot grant access to paths the grant forbids, it can only confirm the caller isn't requesting them.

**Path-as-resource convention (SHOULD).** When a handler operation acts on a tree path that the caller needs authorization for, that path SHOULD be carried in the EXECUTE's `resource` field rather than as a path-typed field inside `params`. Putting it in `resource` lets the dispatch layer's standard capability check do the authorization. Putting it in `params` works too, but the handler then has to perform its own authorization check against the path the caller actually targeted — duplicating what the protocol already provides. Operation-specific options that don't require their own authorization (budgets, modes, write targets created under the handler's grant, data fields stored in the constructed entity) belong in `params`. `system/tree:get`/`put` (§6.3) is the reference shape — paths in resource, options in params.

**Empty-params wire shape (normative).** `params` is required (no `optional: true` in the field spec). When an operation has no params content, the `params` field MUST be a `primitive/any` entity whose `data` is the canonical CBOR encoding of an empty map (the single-byte sequence `a0` per ENTITY-CBOR-ENCODING.md). The canonical encoding makes the params content_hash stable across implementations. An operation is declared as taking no params via the handler manifest's `operations[op].input_type` — when absent, or when explicitly set to `primitive/any`, the operation has no params content and the empty-params shape applies. Handlers MUST accept the empty-params shape for such operations and SHOULD reject mismatched payload **types** (e.g., a non-`primitive/any` entity passed where empty params is expected) with **400 `unexpected_params`**. Rejection MUST be on the entity type, not on the presence of extra fields inside a `primitive/any` data map — this preserves forward compatibility, so a future spec revision can add an optional field to a currently-empty-params op without breaking old callers.

`bounds` is optional. If absent, the receiving peer applies its own defaults (§5.9).

`deliver_to` is optional. When present, the handler delivers results as an EXECUTE to the delivery URI instead of returning an EXECUTE_RESPONSE. See EXTENSION-INBOX.md. Peers that do not implement inbox delivery ignore this field and return a normal EXECUTE_RESPONSE.

**Signature**: The request author signs the EXECUTE entity. The signature is a separate `system/signature` entity in `included` where `signature.data.target` equals the EXECUTE's content hash. Since the content hash covers `{type, data}`, and `author`, `capability`, `bounds`, and `deliver_to` are in `data`, they are all covered by the signature.

**Request ID**: The requester generates `request_id`. It is part of the signed EXECUTE data.

- **Format**: Any non-empty string. UUIDs are **RECOMMENDED**. **`request_id: ""` is `400 invalid_request` at member types (§5.2), and a sender MUST NOT write it `[MUST]` (0.8.3.29):** the empty string is the value a refusal that read no `request_id` carries (§3.3), and it keeps that one meaning.
- **Scope (0.8.3.27)**: `request_id` is chosen by the author. A peer routes responses on a session by it (§6.11 (b)) and verifies them by `request`, the name of the envelope answered (§3.3), which also tells apart two authors on one session that chose the same `request_id`.
- **Correlation**: A caller routes an EXECUTE_RESPONSE to its EXECUTE by `request_id` and accepts it only by `request` (§3.3); **no response is matched by `request_id` alone**.
- **A resend is a new request** (§4.2a): it carries a new `request_id`.

### 3.3 EXECUTE_RESPONSE

```
system/protocol/execute/response := {
  fields: {
    request_id:      {type_ref: "primitive/string"}
    status:          {type_ref: "primitive/uint"}
    result:          {type_ref: "core/entity"}
    budget_consumed: {type_ref: "primitive/uint", optional: true}
      ; Operations consumed during this EXECUTE's processing.
      ; Optional metadata for cross-peer budget accounting.
      ; Absent means each peer enforces its budget independently.
    request:         {type_ref: "system/hash", optional: true}
      ; The name of the request answered (below); absent when it has none (0.8.3.27).
  }
}
```

**Every EXECUTE_RESPONSE is signed by its responder `[MUST]` (0.8.3.27)**, with a `system/signature` over the response's content hash in `included`, found by target-matching exactly as an EXECUTE's is (§3.2), and **carries `request`, the name of the request it answers**, wherever the responder can establish it (below). This holds on every binding (§4.0): a response verifies by its own bytes, whatever carried it.

- **A request is its envelope** (`ENTITY-CBOR-ENCODING.md` §5.3): the root and everything in `included`. The root's hash does not cover `included`, and `included` carries what decides the answer — the author's signature, and the signatures on its capability chain. Two envelopes with one root can earn different answers, so a response names the envelope.
- **The name.** `request` is SHA-256 over the ECF encoding of one array: the root's `content_hash`, then every key of `included` in the envelope's own canonical order, carried as a `system/hash` under format code `0x00` (`ENTITY-CBOR-ENCODING.md` §5.3). It reuses the hashes the envelope already carries, so it costs one SHA-256 over a few dozen bytes per entity, whatever the envelope's size, and never a second pass over its content. The sender computes it over the envelope it wrote.
- **A responder names an envelope only when it has established that the name identifies it:** the envelope is canonical ECF and its wrapper is closed (§3.1), the root is an entity by `core/entity`'s test (§6.3 `put` step 1), and the root's `content_hash` and every `included` key bind to what they label, under a format the responder runs. Every honest request meets this, and the responder checks all of it at the receive boundary (§1.8, §4.11). **Then two envelopes with one name are one envelope**: the hashes fix every entity, the wrapper carries nothing the hashes do not, and the encoding is canonical. **Anything short of it gets no `request`**: a non-canonical envelope, a root with no `content_hash`, a mis-keyed entry, a root that fails its hash, a format the responder does not run, a key in the wrapper that §3.1 does not define. Each of those can be made from an honest request by anyone on the path, and each would otherwise carry the honest request's name.
- **The one signature covers the whole response.** `result` is inside the response entity, and everything it references is referenced by content hash, so verifying the root verifies every entity reached from it. Nothing below the root is signed separately, and entities in `included` that the response does not reach are covered by their own hashes or signatures, or by nothing, as on a request.
- **A caller accepts a response only when `[MUST]`** its wrapper is closed (§3.1), its signature verifies under the identity key of the peer the request was sent to, and its `request` names an envelope the caller sent and has not had answered. **The signature is one whose `target` is the response's root**; any other signature in `included`, such as one on a grant token the response carries, is not the response's and decides nothing here. A response that fails any of these tests is discarded, on every binding — an unsigned response and one with no `request` included — and the request it claims to answer stays outstanding; at the request's deadline it fails as §6.12's `recv_timeout`. *A forged response must not be able to end a wait it could not answer, and neither may a true answer to another envelope.*
- **A carried request is answered to its author only if its envelope arrives as authored.** A carrier that drops, adds or alters an entry presents a different request, and its answer names that one. *An envelope is content: a carrier forwards it, never rebuilds it.*
- **Correlation.** **A response that carries `request` carries the answered EXECUTE's `request_id` `[MUST]` (0.8.3.42).** On a session a caller routes a response by `request_id` (§6.11 (b)) and verifies `request`; two authors on one session may choose the same `request_id`, and `request` tells them apart.
- **The responder's identity.** The session's peer, for a response on a session; the request's `audience`, for a response forwarded, or delivered by `deliver_to`.
- **A refusal with no `request` ends nothing.** It is signed, and a caller treats it as information only. **It carries the `request_id` it read if that is text, and otherwise the empty string; nothing else `[MUST]` (0.8.3.29; 0.8.3.42)**, for the caller's record: §3.3's schema makes the member required, and §4.11, §4.10 (a) and (d) and the drain's `503 session_closing` may read none; **no response is matched by `request_id` alone**, because a `request_id` is bound to nothing the responder judged. §4.11's refusals that cannot name an envelope are this case. A sender that writes what §5.2 requires never meets it.
- **Responses the caller constructs itself** (§6.12's `recv_timeout`, `connection_broken`) never crossed a wire and are not signed.
- **A caller SHOULD count the responses it discards.** It is the only sign that someone on the path is writing them.
- **A response is never answered `[MUST]`.** §4.11's refusals answer a request. A frame that decodes as CBOR, whose root `type` is `system/protocol/execute/response`, and that fails the receive boundary or these tests, is discarded and counted, and nothing is written back. Anything that does not decode that far keeps §4.11. *A refusal written back to a response is a reply nobody is waiting for, and two peers that each answered the other's bad response would loop.*

Status codes:

| Code | Meaning |
|------|---------|
| 200 | Success |
| 202 | Accepted — the result arrives later; carries the operation's result entity (0.8.3.26). |
| 207 | Partial success — binding committed but cascade halted. See SYSTEM-COMPOSITION.md §2.7A for the `system/tree/partial-result` response envelope. |
| 303 | Redirect — perform the operation at another peer; carries the operation's redirect entity (0.8.3.26). |
| 400 | Bad request — malformed, mis-addressed, or otherwise structurally invalid. Default `code` = **`invalid_request`**; more-specific 400 codes where one applies: `invalid_path`, `invalid_params`, `unexpected_params`, `chain_depth_exceeded`, `signature_unverified` (§6.2; 0.8.3.31), `manifest_pattern_mismatch` (§3.12; 0.8.3.42), `path_required`, `ambiguous_resource`, `malformed_resource`, `non_canonical_ecf`, `hash_mismatch`, `unsupported_content_hash_format`, `unsupported_key_type`, `incompatible_protocol`, `incompatible_hash_format` (the last four 0.8.3.29). *(0.8.2.27 — the last two are added to this enumeration. §8.3 names this row as authoritative for the full 400 code set, and both codes are live, `MUST`-level and pre-admission: `non_canonical_ecf` is §4.7's non-canonical-ECF class row, `hash_mismatch` is §5.2a's resolution-integrity refusal. Neither was reachable from the one enumeration that declares itself complete — the same defect as the `ambiguous_resource` and `malformed_resource` additions above, and found the same way: by enumerating a code's homes by subject rather than by the table it was added to.)* *(0.8.2.20 — `ambiguous_resource` and `malformed_resource` are added to this enumeration. Both name conditions on `resource`, a §3.2 EXECUTE field, so both are core's by this row's own test; `ambiguous_resource` was MUSTed in this row's own prose while absent from its list, and `malformed_resource` was raised by an extension — `EXTENSION-ROLE` §4.3 — and tabulated in `GUIDE-ROLE` while declared nowhere in core.)* **`malformed_resource`** means *a resource target is present and is not a usable path for this operation* — a pattern where a concrete path is required, or a string that is not a path at all. It is distinct from `invalid_path` (structurally invalid anywhere) and from `path_required` (there is no target). **`path_required`** is raised when an operation **whose own specification requires a `resource`** is invoked without one. It is **declared here, and raised by the handler** — it is core's code because the *condition* is core's (`resource` is a §3.2 EXECUTE field, not any handler's invention), and it is available to every handler for that reason; it is **not** a synonym for `invalid_request`, because the remedy differs — *supply a resource* is a different instruction from *fix your request*, and the code is what selects it (0.8.2.14). ***Which* operations require one is stated by each operation's own specification** — `EXTENSION-CONTENT` §6.2/§6.3 are the worked examples — and an operation that **targets no entity binding** carries no requirement: `system/quorum:verify` takes both operands in `params` and binds nothing, so a `resource` would have nothing to name. *(The test is whether the operation targets a binding, not whether it is configuration-shaped: an operation that writes or reads at a path derived from `EXECUTE.resource.targets[0]` requires a resource however administrative it looks.)* **An operation that requires a resource resolves it through `effective_targets` (§5.2) and answers from THAT list, never from `resource.targets` `[MUST]` (0.8.2.20):** an **empty** effective list with **`path_required`**, **more than one** entry with **`ambiguous_resource`**, and **exactly one** entry by proceeding **on that entry**. The two error inputs are different remedies and the code selects which; **a handler specification that collapses them into one code is non-conformant on the absent case**, and answering `ambiguous_resource` for an absent resource inverts them. **An empty effective list IS the absent case** — a request naming one target and excluding it asks for nothing — **for an operation that REQUIRES a resource.** **For an operation that does NOT require one, the two empties are distinct `[MUST]` (0.8.2.24):** a **genuinely absent** `resource` takes that operation's own absent-case behaviour, while a `resource` that is **present** and whose effective list is empty **MUST NOT** be served that behaviour. **Which answer the present-but-empty case gets is decided by whether the absent case is WIDER than the request `[MUST]` (0.8.2.25)**, and the operation's own specification MUST say which of the two it is:

- **BROAD-RESULT — the absent case ranges over more than the caller named.** `system/tree:get` → the root listing (its specification reads *"Path ending with `/` **or empty**: listing"*); `:snapshot` → the whole tree; `:extract` → an envelope of every bound entity under the prefix. The present-but-effectively-empty case **MUST** be refused **`400 path_required`**. The caller named a target and the exclusion removed it; answering the wider thing is §5.4's subject rule — *a handler MUST NOT widen the set* — reached through the front door, and on `get` it turns a request for one excluded path into a listing of the tree.
- **OPTIONAL-FILTER — the `resource` narrows a result set rather than naming the subject.** The empty filter matches nothing, and the operation **MUST** answer the **empty result** rather than refusing. `path_required` instructs the caller to *supply a resource*, and this caller supplied one; and refusing an answer that is **narrower** than the request protects nothing. **This rule exists to stop a request being answered with something wider — never to refuse something honest and narrow.**

**An operation whose specification declares NEITHER is treated as BROAD-RESULT `[MUST]` (0.8.2.26)** — the present-but-effectively-empty case is refused **`400 path_required`**. **This is a fail-VISIBLE default, not a fail-safe one, and the distinction is the reason for the choice:** neither arm widens the answer, so neither default is unsafe, and safety does not pick between them. What separates them is that a wrong refusal **reaches the caller** and cannot be mistaken for service, while a wrong empty result is **indistinguishable from a correct, complete answer** to a request that legitimately matched nothing — the caller receives no signal at all. ⚠ **The default is a FLOOR while the corpus is declared, and MUST NOT be read as a declaration.** An operation relying on it is *undeclared*, not *BROAD-RESULT*, and the obligation on its specification to say which it is stands undischarged. **The declaration is made in the operation's own specification section, using the token `BROAD-RESULT` or `OPTIONAL-FILTER` `[MUST]` (0.8.2.26)**, so that the corpus's compliance with this rule is a grep rather than a re-derivation; there is no wire field and no manifest field, and the `0.8.2.17` note below — which withdrew the dispatch-level reading because `system/handler/operation-spec` carries no such field — stands. *(0.8.2.26 — `0.8.2.25` obliged every resource-optional operation's specification to declare, and said outright that the property is not inferable from a handler's source. One extension specification of twenty-six declared.)*

**The distinction is only decidable if the narrowing preserves it `[MUST]` (0.8.2.25; restated as the invariant 0.8.2.26).** Where an implementation projects `resource.targets` onto the effective set **ahead of the handler** (§5.4, §6.5), **that projection MUST preserve the discriminator between a genuinely ABSENT `resource` and a `resource` that was PRESENT and narrowed to empty.** The effective set is identical either way — `effective_targets` is idempotent and every consumer computes it — so no subject changes; what must survive is *which of the two empties this is*. **Two implementations are sufficient, and an implementation MUST adopt one of them or another that preserves the same distinction:** ① **retain the raw pair** when narrowing would empty it, and let the handler re-derive; or ② **encode the distinction in the SHAPE of the narrowed value** — an absent/null projection for the absent case, an empty-list projection for the present-and-emptied case. ⚠ **② is preferred wherever the representation admits it:** ① hands every downstream consumer a second derivation of the effective set, and two layers that derive one set independently drift (§5.4). **Every seam that narrows is bound alike**, inbound-wire and in-process sub-dispatch, or one request receives two different answers according to which door it arrived through. *(0.8.2.26 — the `[MUST]` named mechanism ① while the sentence immediately after it named the invariant the mechanism exists to preserve. An implementation that preserves the distinction by shape satisfied the property and failed the letter, and obeying the letter would have reintroduced the second-derivation defect.)*

*(0.8.2.24 — read alongside `get`'s "empty → listing" grammar, the unqualified form licensed exactly that: empty effective list → "is the absent case" → absent resource → root listing. 0.8.2.25 — the unqualified form then licensed the mirror error. The failure is symmetric and both halves are the same missing field.)* **And the selection is the load-bearing half: a handler that counts the effective list and then indexes `resource.targets[0]` has implemented this row's arithmetic completely and is still reading a path no authorization covered** (§5.4's subject rule; 0.8.2.20 supersedes 0.8.2.18's count-only form). **A resource-requiring operation takes a CONCRETE path:** where the effective list holds a single entry and that entry `is_pattern`, the operation answers **`400 malformed_resource`**. Pattern targets remain valid for operations whose specification defines a set-valued subject; this clause binds only operations that require **a** resource. *(0.8.2.17 — a dispatch-level reading of this row is **withdrawn**. It required the dispatcher to identify which operations need a `resource`, and `system/handler/operation-spec` declares only `input_type` and `output_type` — so a dispatcher, which resolves the manifest and nothing else, has no field to read. §3.2 states the complementary rule: an absent `resource` means no resource check at dispatch, and the handler may check internally. A manifest field declaring the requirement is a coherent design and is a separate, wire-visible proposal.)* `invalid_request` is the code for an inbound EXECUTE naming a non-local namespace (§1.4, §6.5's address gate) and is the generic 400 code an extension handler uses for a structurally invalid request. |
| 401 | Authentication failed. Default `code` = **`authentication_failed`** (§5.2a). More-specific: §4.7's `identity_mismatch`; `unresolvable_grantee` per §5.5 of this doc — cap's `grantee` does not resolve to a present `system/peer` entity |
| 403 | Forbidden. **Request-time authorization DENY (§5.2):** default `code` = `capability_denied`; the more-specific authorization codes and the surface each answers are enumerated once, in §5.2a's verdict table, which is their one list (0.8.3.27). **Also at 403, before the chain: `request_expired` — the request's own `expires_at` has passed (§3.2, §5.2; 0.8.3.27)**, a different fact from a capability's lifetime, with a different owner. **Outside the §5.2 DENY set, also at 403: `permission_denied` — the executing handler's own grant is missing or fails §6.8 validation** (§6.1, §6.8; 0.8.3.6). The two codes split on **whether a coverage check ran** (0.8.3.13): `capability_denied` says an authorization check was evaluated and denied — the caller's capability, or the serve bound it is evaluated under (§6.3), does not cover the access; `permission_denied` says the handler holds no valid credential, so no check can be evaluated on its authority. A valid handler grant that does not cover an access is therefore `capability_denied`, never `permission_denied`. |
| 404 | Not found. Default `code` = **`handler_not_found`** — no handler is registered at the resolved path (§6.5), **on a path that targets the local peer**. §6.2 is the defining home for this code and this row is its restatement. Distinct from 501, where a handler IS registered and the named operation is not implemented; distinct also from a 404 raised **inside** a registered handler because the requested entity, binding or hash is absent — that is a domain outcome carrying the domain's own code, not this row (0.8.2.7). A path targeting a foreign namespace is neither: it is refused at canonicalization with `400 invalid_request` (§1.4, §5.2a, §6.5's address gate). |
| 409 | Conflict. Default `code` = **`conflict`**; more-specific: `path_exists` (a binding already exists at the resolved path — including a handler registered where one is already bound), §4.7's `connection_already_established`, and any code a spec code set defines at 409. |
| 413 | Payload too large. Default `code` = **`payload_too_large`** (§4.10(a)). |
| 429 | Rate limited. Default `code` = **`rate_limited`**. |
| 500 | Internal error. Default `code` = **`internal_error`** — an internal step failed and no more-specific defined code applies (0.8.2.6). More-specific 500 codes where one applies (0.8.2.8): `io_error` — an operating-system I/O operation failed (`stat`, `read`, `write`, `mkdir`, `readdir`, `delete`); `storage_error` — a content-store or tree bind, unbind or read failed. A store failure is this code, never an answer of absence (`404`), and never a listing missing what the store could not read (0.8.3.34). The two are distinct conditions and are not interchangeable: a filesystem failure in a local-files handler is `io_error`, a store failure anywhere is `storage_error`. |
| 501 | Not supported. Default `code` = **`unsupported_operation`** — a handler IS registered at the path and does not implement the named operation (§6.2) — **including a handler that resolves with no runnable body** (§6.1; 0.8.3.6). **`unknown_operation` is a synonym and MUST NOT be emitted** (0.8.2.6). **Reachable only after `check_permission` passes — an unauthorized operation is `403` whether or not it is implemented (§6.5, §6.7; 0.8.2.30).** |
| 502 | Bad gateway. Default `code` = **`bad_gateway`**; more-specific: §6.12's `protocol_error`. |
| 503 | Service unavailable. Default `code` = **`service_unavailable`**; more-specific: `too_many_connections` (§4.10(c)), `session_closing` (§4.0), the caller-side `recv_timeout` and `connection_broken` (§6.12), and any code a spec code set defines at 503. |
| 507 | Insufficient storage. Default `code` = **`storage_full`**. |

**This table is the complete set of `EXECUTE_RESPONSE` statuses `[MUST]` (0.8.3.26).** A specification that assigns another is the defect; a document proposing one brings its row. A transport binding's own HTTP status on its route is not an `EXECUTE_RESPONSE` status. §8.3 restates it.

Error responses use `system/protocol/error` as the result entity type:

```
system/protocol/error := {
  fields: {
    code:    {type_ref: "primitive/string"}    ; Programmatic identifier (e.g., "capability_denied")
    message: {type_ref: "primitive/string", optional: true}  ; Human-readable detail
  }
}
```

Error codes are scoped per handler — connection errors (§4.7), tree errors (EXTENSION-TREE.md Appendix A), and domain handler errors each define their own `code` values. The `status` field on EXECUTE_RESPONSE provides the numeric category; `result.data.code` provides the specific error within that category.

**Default-code force and the code slot (normative, 0.8.2.7).** Where a row above names a **default `code`**, that code is **mandatory for the generic case** at that status: when a response carries the status and no more-specific defined code applies, `result.data.code` MUST be the named default. The generic case is the one with no other information in it, so it is exactly the case a caller cannot branch on unless the spelling is fixed. A **more-specific code MAY** be used only where one is **defined for the operation in a spec code set** — §4.7 for connection errors, `EXTENSION-TREE.md` Appendix A for tree errors, or the owning domain handler's own error-code table. An **undefined spelling is non-conformant, and it falls back to that status's default (0.8.2.9)** — the absence of a table for an operation is **not** an unfilled slot: a peer that wanted a more-specific code and finds none defined emits the row's default, which is what a default is for. Where the condition genuinely names something a caller would branch on, the peer holds it as a **named divergence and routes it** for a table row rather than minting a site; it does not invent one. This is the *Authorization-path code discipline* paragraph below (*"MUST NOT surface a generic catch-all default … the catch-all is a sign that an authorization failure escaped its defined code"*) stated for every row rather than for the authorization path alone. The **unit of conformance is the code slot** — the set of `code` values an implementation emits at a given status — and **never a single spelling**: an implementation satisfies a row when every generic emit at that status carries the default, so retiring one synonym while a second remains in the same slot does not satisfy it.

**Satisfaction mode (normative, 0.8.2.7; per GUIDE-CONFORMANCE §5.2b.1).** The rows differ in what can drive them, and a check MUST NOT be pinned to a row it cannot reach:

- **501** — drivable over the wire: dispatch an operation absent from a registered handler's manifest.
- **404** — drivable over the wire: dispatch to a path where no handler is registered, targeting the local peer. The foreign-namespace input is a different row (§5.2a). **Exception — the total handler (0.8.2.8):** at a peer that registers a catch-all pattern, **no unregistered path exists**, so the row's input is unconstructible and the probe reaches the catch-all instead. Such a peer is conformant; the check MUST record a **declared SKIP naming the catch-all**, and MUST NOT report the fallback's answer as a failure of this row.
- **500** — **not drivable by a conformance client.** A conformant peer cannot be made to fail internally on demand over the wire, so this row is satisfied by a **source audit** of the implementation's emit sites at a named commit, not by a `validate-peer` check.
- **400 / 403** — by the enumerated specific sets and the authorization-path paragraph below.

**Authorization-path code discipline (normative, v7.71).** A request-time authorization `DENY` (§5.2) MUST be surfaced with `status` per §5.2 (403 default; the single `unresolvable_grantee → 401` carve-out; revocation is **403 `capability_revoked`** everywhere, 0.8.3.26) and `result.data.code` set to the authorization domain's defined code — `capability_denied` by default, or the more-specific code §5.2a's verdict table assigns the failing surface, which is the one list of those codes (0.8.3.27). Implementations MUST NOT surface a generic catch-all default (e.g. `verification_failed`) on an authorization path; the catch-all is a sign that an authorization failure escaped its defined code. **`403 permission_denied` is not a code on this path and not a fifth member of this set**: it is §6.8's refusal when the executing handler's own grant is missing or invalid, which is not a §5.2 DENY of the caller (0.8.3.7). The §3.3 status row is the single source of truth for `status`; the core's authorization codes are listed once, in §5.2a (an extension's own live in its home, e.g. EXTENSION-ROLE.md §5.5), and this paragraph and the §3.3 403 row point there rather than restating the set. Enforcement vectors: GUIDE-CONFORMANCE §9 capability-handler row, `AUTHZ-*` matrix.

**Result carrier and dispatch-surface equivalence (normative).** A handler's `result` is an entity of the operation's declared `output_type`. When a handler returns a **multi-entity result** — domain entities bundled alongside the primary response — the result entity MUST be a `system/envelope` (§3.1.1) carrying those entities in its own `included` map; the outer protocol envelope's `included` is reserved for protocol entities (capabilities, identities, signatures — §3.1). This is the cross-peer wire contract: a peer receiving an `EXECUTE_RESPONSE` for a multi-entity op MUST find the domain subtree in the result envelope's `included`, never in an out-of-band channel. A handler's result MUST be identical regardless of dispatch surface — external EXECUTE (wire `EXECUTE_RESPONSE`), internal sub-dispatch (one handler invoking another in-process), or remote dispatch to another peer. In particular, a `system/envelope` result's `included` subtree MUST be preserved on every surface; internal and remote dispatch MUST NOT drop it or collapse the result to a subset of its fields. Consumers that dispatch handlers internally and read the result back — notably `compute/apply` (EXTENSION-COMPUTE.md §4.1) for navigation/materialization and continuation chains (EXTENSION-CONTINUATION.md §2.1) forwarding a result to the next step — therefore receive the complete result an external caller would. The in-process representation of a result is implementation-private; only the cross-surface equivalence and the `system/envelope` wire carrier are normative.

**Request-side envelope-`included` preservation (normative).** Symmetrically, an EXECUTE envelope's `included` map MUST be preserved on every dispatch surface — local handler invocation, internal sub-dispatch (`ctx.execute`), and remote cross-peer dispatch — so a handler and its downstream continuations resolve hash references from `included` (e.g. via `hctx.Included`) consistently regardless of how the EXECUTE arrived. A dispatcher routing a locally-originated envelope to a remote peer MUST forward `included` (carried in the cross-peer envelope's own `included`); it MUST NOT drop the map before the wire. This is the request-side dual of the result-carrier rule above — the same defect class (a wire-construction site silently dropping `included`) on the inbound/forward direction. It is load-bearing for any chain or continuation that consumes a bundled entity — notably the `include_payload` mirror recipe (EXTENSION-SUBSCRIPTION.md §2.2), where the source-bundled changed entity must survive to the subscriber's continuation for `deref_included` (EXTENSION-CONTINUATION.md §2.2) to resolve it. (Receivers that ingest `included` into the content store on receipt satisfy by-hash *resolvability*; this rule additionally requires the `included` **map itself** to reach the continuation, because a pure transform like `deref_included` reads the envelope map, not the store.)

**Optional `budget_consumed` field.** Peers MAY include a `budget_consumed` field on EXECUTE_RESPONSE to report how many operations the EXECUTE's processing consumed. This enables cross-peer budget accounting for trusted peer groups (e.g., peers operated by the same entity, cluster members, federated deployments where operational cost matters). Semantics:

- **Absent (default)**: No cross-peer budget accounting. Each peer enforces its own budget independently based on the EXECUTE's `bounds` field (§5.9). This is the default behavior — implementations MUST NOT assume cross-peer budget accounting unless `budget_consumed` is present.
- **Present**: The responding peer reports operations consumed. The requesting peer MAY deduct `budget_consumed` from its local budget pool for cross-peer resource coordination.

When to include: A peer SHOULD include `budget_consumed` when the peers are in a trusted relationship and the operation is significant enough that cross-peer accounting matters. A peer MAY omit it when peers don't trust each other for resource accounting or the operation is lightweight.

**Trust model.** `budget_consumed` is a trust signal, not an authorization signal. A misreporting peer could claim low consumption to manipulate a trusting caller's accounting, but the caller's authorization is still enforced per-operation by the receiver — budget accounting is for resource management only. The mechanism for configuring which peers' reports to trust is implementation-defined: per-peer trust configuration, per-capability signaling, or global settings all satisfy the spec.

These are the only two wire message types; the one other frame is the responder's first, whose root is its `hello` (§4.1). **A frame whose root entity is neither EXECUTE nor EXECUTE_RESPONSE, other than that first frame, is invalid, and the peer MUST answer `400 invalid_request` before closing `[MUST]` (0.8.2.25)** on an established session; before establishment §4.2 governs. This is a **pre-admission refusal** and **§4.11 is its normative home**; the close itself remains the peer's choice. *(0.8.2.25 — this sentence read "the connection MUST be closed", assigning no code and requiring no frame, and §6.5's dispatch-chain pseudocode and §9's conformance inventory both restated it that way. It is the fourth member of a class whose other members already forbid exactly that: a bare socket close is indistinguishable from a network fault (§4.6), and on a **multiplexed** connection it destroys unrelated **admitted** requests, which §4.9(c) forbids for each of them.)*

### 3.4 Params and Result as Entities

The `params` and `result` fields are typed as `core/entity` — they contain materialized entities `{type, data, content_hash}`, not raw data values. The `core/entity` type (ENTITY-NATIVE-TYPE-SYSTEM.md §8.1) describes this materialized form: every materialized entity carries its type path, typed payload, and identity hash. The bare structural root `entity` (§3.1.1 of TYPE-SYSTEM) is a separate type and not used as a `type_ref` marker — see TYPE-SYSTEM §2.7.1 for the distinction.

**Validation**: **`params.content_hash` MUST bind its `{type, data}`, and is judged at member types (§5.2): a `params` whose hash does not bind is `400 invalid_request` (0.8.3.29).** What follows is `result`'s rule. Implementations SHOULD validate `result.content_hash` against its `{type, data}` on receipt, consistent with entity fidelity (§1.8). The outer EXECUTE/EXECUTE_RESPONSE content_hash covers the params/result bytes (including the embedded content_hash), so the EXECUTE hash is valid even if the params hash is not independently checked. However, handlers that use `params.content_hash` for sub-requests or storage SHOULD validate it to prevent propagation of incorrect hashes. Implementations MAY defer validation to handler processing time rather than dispatch time. **This SHOULD and this deferral are scoped to handlers that do not resolve through the embedded hash `[MUST]` (0.8.2.28).** The moment a handler resolves anything through `params.content_hash` or `result.content_hash` **for an authority decision**, §1.8 item 1's resolution-integrity obligation governs unconditionally — *an implementation MUST NOT resolve an entity used for any authority decision through an address it has not verified against that entity's content* — and neither the SHOULD nor the deferral above reaches that case. *(0.8.2.28 — this paragraph was read as the whole rule for `params`, which is what a reader looking up the field would do, and the sentence that raises it to MUST lives in §1.8 under a different noun. The two were never in conflict: the SHOULD is about receipt, where the outer hash already covers these bytes, and the MUST is about use as an address.)*

### 3.5 Supporting Types

```
system/peer := {                                  ; v7.65 — peer_id is NOT a hashable field
  fields: {
    public_key: {type_ref: "primitive/bytes"}     ; Raw key bytes (32 bytes for Ed25519; 64 bytes for 0xFE experimental-test)
    key_type:   {type_ref: "primitive/string"}    ; Canonical lowercase-ASCII string per the §1.5 seed table
                                                  ; (e.g. "ed25519"=0x01, "ed448"=0x02, "ml-dsa-65"=0x03,
                                                  ; "experimental-test"=0xFE); future allocations per §1.5
  }
}

; P×I primitive discipline: peer_id MUST NOT appear in
; the system/peer entity's hashable basis. content_hash(system/peer) is a pure
; function of (public_key, key_type) and is invariant under wire-form peer_id
; choice. The wire peer_id (Base58 per §1.5) is a presentation/routing handle
; derived from (public_key, key_type) and the chosen hash_type; conveyed at the
; wire layer (handshake, gossip, cap chains' peers: IdScope patterns) but does
; NOT contribute to content_hash. Caps, signatures, attestations, and identity
; bindings reference content_hash, not the wire peer_id.
;
; Composition with v7.64: v7.64 entities (with peer_id field in data) and v7.65
; entities (without) coexist by content_hash. Pre-v7.65 cap chains remain
; verifiable byte-for-byte against the entities they reference. Post-v7.65 cap
; chains use the new canonical content_hash. Chains MAY interleave; each link
; verifies if its referenced content_hash is locatable.

system/signature := {
  fields: {
    target:    {type_ref: "system/hash"}         ; Content hash of signed entity
    signer:    {type_ref: "system/hash"}         ; Hash of signer's peer entity
    signature: {type_ref: "primitive/bytes"}     ; Raw signature bytes
  }
}
```

**`system/signature` has no `algorithm` field `[MUST]` (0.8.3.31).** The verifier is the signer's `key_type`, which the signer's identity binds (§7.3). A received `system/signature` that still carries the member is decoded under the core's MUST-ignore rule for unknown members; nothing reads it.

**Signature model**: Signatures point TO the content they sign. The signed entity does NOT reference the signature. To find a signature for an entity, scan the envelope's `included` map for `system/signature` entities where `data.target` equals the entity's content hash.

**The key is the expected signer's `[MUST]` (0.8.3.31).** A verifier verifies a signature under the key of the identity it expects (the EXECUTE's `author`, a capability's `granter`, the signer an extension names), never under a key a signature entity names or carries. `target` and `signer` locate candidates in `included` (below); once a candidate is located, they never decide whether it is the expected signer's signature: it is that signer's signature exactly when its bytes verify under the expected key over the asked hash. An ingestion of a solicited response is the same rule: `signer` names whose pointer to store the entity at, and the entity is stored only if it verifies under that identity's key.

**Signature storage in the tree.** The envelope model (scanning `included` for target-matching signatures) applies to in-flight entities. For entities persisted in the tree, implementations SHOULD store signatures using the invariant pointer pattern:

```
/{peer_id}/system/signature/{content_hash_hex}  →  system/signature entity
```

Where `{peer_id}` is the signer's peer identity (base58) and `{content_hash_hex}` is the hex-encoded content hash of the entity that was signed (including the format code byte). For ECFv1-SHA-256, this is 66 hex characters starting with `00`.

**What a signature means is decided by verifying it, never by where it is stored `[MUST]` (0.8.3.31).** The invariant pointer is where a signature is stored and looked for. What sits there is governed like any other path: a peer decides what its own tree holds, and a write by another party is a write under the capability it was granted. A peer that stores a signature at an invariant pointer SHOULD store one that verifies there. **Nothing is permanent at a pointer**, and nothing in this protocol reads a difference between two signatures there that both verify. A signed entity counts as its signer's statement only when its signature verifies and the signer is one its type's specification entitles; presence in a tree or index is neither.

To find whether Peer B signed an entity with content hash H: construct path `bob_id/system/signature/{hex(H)}`, get the entity at the path, and verify its `signature` bytes over H under B's key, dispatched from B's `key_type` (§7.3). **The fields locate; the math judges.** At a pointer no field of the entity is compared, its `type` included: the path already names B and H, and the bytes verify over H under B's key or they do not. An entity there with no `signature` bytes is not B's signature found there. In `included`, a candidate is a `system/signature` whose `target` is H and whose `signer` is B, and nothing else carried is one `[MUST]` (0.8.3.31). A reader verifies each candidate the same way, over the hash it is asking about under the key of the signer it is asking about. **If the path is empty, or the bytes do not verify, B's signature was not found there. That is not a finding that B did not sign.** A reader that needs it looks in what it holds (an envelope's `included`, its own tree), or asks for the same path at B or at any peer that holds B's tree. It is an ordinary `get`, and what it returns is verified the same way.

This convention gives signatures four properties: (1) **Discoverable** — given a content hash and a peer_id, the signature path is deterministic. (2) **Cacheable** — when Alice caches Bob's data under `bob_id/...`, she also caches Bob's signatures under `bob_id/system/signature/...`. (3) **Forwardable** — when Carol asks Alice for Bob's data, Alice can include Bob's signatures. Carol can verify Bob's authority without contacting Bob. (4) **Multi-party** — each signer's signature lives in their own namespace. Multiple peers signing the same content produce signatures at parallel paths.

**Hex encoding convention.** Content hashes in invariant pointer paths use hex encoding (lowercase, format code included). This provides visual distinction from peer IDs (base58, mixed case, 46 chars vs hex, lowercase, 66 chars) and a stable format code prefix (`00` = ECFv1-SHA-256). **Lowercase is normative (0.8.1).** Content-hash hex in **any** tree path segment — not only chain-participating capabilities — MUST be lowercase, format-code byte included. Tree path segments are case-sensitive; an uppercase-hex path segment is non-conformant. (A peer emitting uppercase hex passes self-loopback — its own reads match its own writes — but fails against any peer using the canonical lowercase form.)

**Convention, not requirement — except for chain-participating capabilities (normative — v7.44).** The invariant pointer pattern is SHOULD-level *in general*. The normative requirement for a single EXECUTE is §5.2: requests MUST be verified via envelope target-matching. **However:** a `system/capability/token` that can appear as a link (root or interior) in an authority chain that is **transported and re-verified away from its issuer** — cross-peer dispatch chains (EXTENSION-CONTINUATION.md §4.3), forwarded delegated tokens, any chain bundled by `collect_authority_chain`/`CollectChainBundle` — MUST have its signature discoverable at the invariant pointer path above. Rationale: the only general, peer-agnostic mechanism that *finds a detached signature to bundle it into transport* is the invariant pointer path constructed from `(signer, target)`. A signature stored only at an extension-private path is invisible to that machinery, so the chain cannot be transported and the cap is unverifiable cross-peer — even though it is internally valid. This binds the extension that *locally mints* such a cap (rather than receiving it): it MUST bind the signature at the invariant pointer path (it MAY *additionally* bind at an extension-private path for its own bookkeeping). A peer that receives such a capability and will present it onward keeps its links' signatures itself (§6.5, *who keeps a signature*): carrying them persisted nothing (0.8.3.31). Surfaced by EXTENSION-ROLE role-derived caps (core root caps per ROLE PR-1) binding their signature only at `{RoleDerivedTokenPath}/signature`, making a role-derived-rooted cross-peer continuation chain untransportable. Revocation does **not** have this defect, because it does not look for a path. `is_revoked` reads a marker at `system/capability/revocations/{hex(h)}` for each link's own content hash (§5.1), which any peer can construct from the chain alone. Signature discovery constructs a path too, the invariant pointer from `(signer, target)`, so a signature bound only at an extension-private location was invisible to it. The general SHOULD stands for caps that never leave their issuer.

**Discovery locality — general principle (normative — v7.45).** The signature case above is one instance of a class. Generalizing it once, so each extension does not re-derive-and-miss it (the recurring failure mode): **any entity that generic, cross-peer or cross-consumer core machinery must *discover* (not merely fetch by a hash it already holds) MUST be discoverable by one of two strategies — (A) *observational/recorded* discovery (the discoverer records location/derived state as it ingests or issues, e.g. substrate attestation indexes rebuilt from held entities per SYSTEM-COMPOSITION.md §6.7.4), with a fail-closed default when unresolved; or (B) a *core-general constructable path* (e.g. the §3.5 invariant pointer `/{signer}/system/signature/{target_hex}`, constructable with no extension knowledge, and §5.1's revocation marker and issuance record paths, constructed from a content hash). It MUST NOT rely on *path-construction against an extension-private scheme* — that is the defect class (the discoverer must know a convention it cannot derive; works locally and for the issuer, springs apart cross-peer/cross-consumer, and is typically masked by conformance tests that assert the divergent convention).** Content-addressed lookup (fetch a held hash) is scheme-free and exempt. An extension introducing a new discoverable entity MUST state which strategy it uses and (for A) its fail-closed behavior. This converts "audit indefinitely for new instances" into a checkable invariant; it is the discovery-side analog of §5.2's three-slot capability-provenance note.

### 3.6 Capability Types

```
system/capability/grant := {
  fields: {
    token: {type_ref: "system/hash"}
  }
}
; Used as result type when delivering capabilities.

system/capability/path-scope := {
  fields: {
    include: {array_of: {type_ref: "system/tree/path"}}
    exclude: {array_of: {type_ref: "system/tree/path"}, optional: true}
  }
}
; Scope for path-valued grant dimensions (handlers, resources).
; Values are tree paths, prefixes, or patterns.
; Matched by matches_scope's path-scope arm (§5.2), under §1.4 canonicalization.

system/capability/id-scope := {
  fields: {
    include: {array_of: {type_ref: "primitive/string"}}
    exclude: {array_of: {type_ref: "primitive/string"}, optional: true}
  }
}
; Scope for identifier-valued grant dimensions (operations, peers).
; Values are operation names or peer identifiers.
; Matched literally per the id-scope pattern grammar below — NOT §5.4 matches_pattern.

system/capability/grant-entry := {
  fields: {
    handlers:    {type_ref: "system/capability/path-scope"}    ; Handler scope
    resources:   {type_ref: "system/capability/path-scope"}    ; Data path scope
    operations:  {type_ref: "system/capability/id-scope"}      ; Operation scope
    peers:       {type_ref: "system/capability/id-scope", optional: true}
                                                               ; Peer scope
    constraints: {map_of: {type_ref: "primitive/any"}, optional: true}
                 ; Domain-specific narrowing fields, handler-interpreted.
                 ; String keys → handler-specific values.
                 ; Each key is a named restriction. Absent = unconstrained.
                 ; Adding a key narrows access. Removing a key widens access.
                 ; During delegation: child MUST retain all parent constraint keys
                 ; and values MUST be byte-equal (§5.6).
    allowances:  {map_of: {type_ref: "primitive/any"}, optional: true}
                 ; Domain-specific expanding fields, handler-interpreted.
                 ; String keys → handler-specific values.
                 ; Each key is a named privilege. Absent = most restricted.
                 ; Adding a key expands access. Removing a key narrows access.
                 ; During delegation: child MUST NOT add keys parent doesn't have
                 ; and values MUST be byte-equal (§5.6).
  }
}

system/capability/delegation-caveats := {
  fields: {
    no_delegation:         {type_ref: "primitive/bool", optional: true}
                           ; If true, cannot delegate further.
    max_delegation_depth:  {type_ref: "primitive/uint", optional: true}
                           ; Maximum chain depth from this capability.
    max_delegation_ttl:    {type_ref: "primitive/uint", optional: true}
                           ; Maximum lifetime (ms) for delegated capabilities.
  }
}

system/capability/multi-granter := {
  fields: {
    signers:    {array_of: {type_ref: "system/hash"}}    ; identity hashes allowed to sign
    threshold:  {type_ref: "primitive/uint"}              ; K — how many of `signers` must sign
  }
}
; Multi-signature granter for K-of-N root capabilities (§3.6 "Multi-signature
; granter"). Inline in the cap's data; no separate entity. Each `signers` entry
; is an identity hash (same form `granter` carries in the single-sig case).
; Restricted to root caps (parent: null) by the M3 validity constraint.

system/capability/token := {
  fields: {
    grants:              {array_of: {type_ref: "system/capability/grant-entry"}}
    granter:             {union_of: [
                            {type_ref: "system/hash"},                     ; single-sig (today's behavior)
                            {type_ref: "system/capability/multi-granter"}  ; multi-sig root (M1/M2)
                          ]}                                  ; Granter's peer-entity hash, OR a multi-granter
    grantee:             {type_ref: "system/hash"}   ; Hash of grantee's peer entity
                                                      ; (per v7.39 PR-3: MUST resolve to a present
                                                      ; system/peer entity in the request's
                                                      ; `included` (0.8.3.42); per-link in
                                                      ; chain; ZERO_HASH (§1.2) and other unresolvable
                                                      ; hashes rejected at chain validation with
                                                      ; status 401 `unresolvable_grantee`)
    parent:              {type_ref: "system/hash", optional: true}  ; Delegation parent
                                                      ; (MUST be null when granter is a multi-granter — M3)
    minted_under:        {type_ref: "system/hash", optional: true}
                                                      ; The presented capability a grant was minted
                                                      ; under at a caller's request (§6.2 Mints at a
                                                      ; caller's request, rule 3). Not a §5.5 chain
                                                      ; link; a presented capability any link of whose
                                                      ; chain carries it is refused (§5.2 step 3)
    created_at:          {type_ref: "primitive/uint"}     ; ms since epoch
    nonce:               {type_ref: "primitive/bytes", optional: true}
                                                      ; 16 random bytes on every token a peer mints at
                                                      ; runtime (§5.1, 0.8.3.34). Read by no one: it makes
                                                      ; a root minted after a restart distinct from every
                                                      ; root minted before. Chosen by the minter, never
                                                      ; taken from a request. Configured authority the peer
                                                      ; re-issues at each start MAY omit it
    expires_at:          {type_ref: "primitive/uint", optional: true}
    not_before:          {type_ref: "primitive/uint", optional: true}
    delegation_caveats:  {type_ref: "system/capability/delegation-caveats", optional: true}
    resource_limits:     {type_ref: "system/resource-limits", optional: true}
  }
}
```

**Multi-signature granter (root-only K-of-N caps).** The `granter` field is polymorphic: either a single `system/hash` (single-sig, identical to prior behavior) or a `system/capability/multi-granter` carrying `{signers, threshold}`. A multi-sig cap expresses "this group of K-of-N peers jointly issued this root authority" (joint accounts, escrow, dual control, threshold approval, personal multi-device authority). The verifier finds K signatures from the constituent `signers` set instead of one from a single granter (§5.5 M4/M6). Single-sig caps verify identically to before — this is a strict superset.

**M3 — validity constraint (normative).** A capability whose `granter` is a multi-granter MUST have `parent: null` — multi-sig caps are root-only. (Polymorphic `granter` without polymorphic `grantee` means a non-root multi-sig cap cannot satisfy chain linkage `hash_equals(parent.grantee, child.granter)`; mid-chain multi-sig is deferred.) A multi-granter MUST satisfy: `len(signers) ≥ 2` (use single-sig for N=1), no duplicate `signers` entries, and `threshold` ∈ [2, len(signers)] (K=0/K=1/K>N invalid). These are checked **at chain-walk entry in `verify_capability_chain` for every entity in the chain (MUST)**, SHOULD before adding a cap to the content store, and MAY at envelope decode. **Error-code normalization:** regardless of which pipeline layer detects an M3 violation, when the rejected entity is a `system/capability/token` the caller MUST be surfaced `403 capability_denied` — the response shaper translates a structural-decode rejection to a capability rejection keyed on the failed entity's `type`. **Precedence:** M3 structural validity is checked *before* signature verification on the same cap; both refusals are `403 capability_denied` (§5.2, the chain step).

**Scope types.** Two scope types provide typed structure for grant dimensions. `system/capability/path-scope` is for dimensions whose values are tree paths (handlers, resources) — its `include` and `exclude` arrays hold `system/tree/path` values. `system/capability/id-scope` is for dimensions whose values are identifiers (operations, peers) — its arrays hold `primitive/string` values. Both have the same `{include, exclude}` structure. The `matches_scope` algorithm (§5.2) accesses these fields structurally but matches each dimension **by its scope type** (0.8.1): `path-scope` values (handlers, resources) are canonicalized to absolute paths (§1.4) before comparison; `id-scope` values (operations, peers) are compared as literal identifiers. The two MUST NOT be interchanged — a path dimension matched literally, or an id dimension canonicalized, is a conformance defect. **The scope type is a property of the DIMENSION and is supplied by the call site `[MUST]` (0.8.2.22).** `handlers` and `resources` are `path-scope`; `operations` and `peers` are `id-scope`; this specification fixes that mapping and a grant does not get to restate it. An implementation MUST NOT take the dispatch type from a received entity's `scope.type` field. **A peer MAY reject a `system/capability` whose declared scope `type` contradicts its dimension at ADMISSION (`put`, §6.3), where a caller exists to answer and the field has not yet been dropped. It MUST NOT be required at the matcher `[MUST]` (0.8.2.24):** an implementation that discards `scope.type` at decode — the shape this rule prescribes — cannot observe the contradiction at all, and is conformant. *(0.8.2.22 — `matches_scope` read `scope.type` off the received entity under a comment arguing for it, and `scope_subset` compared two wire values to each other, which establishes only that a malformed pair agrees. Nothing validated either against the dimension: §3.6 declares a type, `put` explicitly does not validate `data` against `type`, M3 is multi-granter shape only, and a root cap never reaches `scope_subset` at all. A mistyped `operations` dimension therefore reached the canonicalizing matcher, which over-grants on `include` and inverts the intent on `exclude`. The corrected text is the one a correct implementation already executes: the type is known at every call site by construction.)* *(0.8.2.24 — `0.8.2.22` additionally required refusing a contradicting `scope.type` with `403 capability_denied`. That clause is **WITHDRAWN**. It was unsatisfiable for the implementation this rule prescribes: an implementation that does not read `scope.type` cannot detect a contradiction in it, so the refusal obliged re-introducing the exact field whose absence is the safety property, plus a targeted MUST-ignore exception, in order to reject a shape a conformant implementation does not produce. A rule that can be satisfied only by undoing the rule beside it is mechanism-shaped; the disposition, where one is wanted, belongs at admission.)*

**id-scope pattern grammar (normative — 0.8.1).** An id-scope pattern (`operations`, `peers`) matches the **raw value as a literal string** with exactly two wildcard forms: **bare `*`** matches any value, and a **trailing `/*`** matches by literal segment-prefix (`compute/*` matches `compute/apply` — meaningful for `/`-namespaced operation names; peer-ids are flat, so peer patterns use a literal id or `*`). id-scope **MUST NOT** apply the §5.4 path transforms: **no** leading-`/` universal-scope reading, **no** `/*/` interior peer-wildcard, **no** peer-relative→`/{local_peer_id}/…` qualification. These are prohibitions on id-scope; they do not describe §5.4's path matcher, which does define an interior peer-wildcard (`/*/…`, `matches_pattern`) (0.8.3.24). A pattern carrying that path syntax (`/*/get`, `/{peer}/op`, `/*/*`) is therefore matched **only as a literal string** and does not match a bare identifier value. This is deliberately **not** the §5.4 `matches_pattern` used for `path-scope` — that function canonicalizes, and applying it to `id-scope` is the defect this grammar forbids. *(Consequence: the conformant reading is literal; a peer that canonicalizes `id-scope` over-grants on `include` path-form patterns and inverts the intent on `exclude`. An implementation on the canonicalizing reading is non-conformant and MUST adopt the literal matcher.)*

**Grant-entry fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `handlers` | `system/capability/path-scope` | Yes | Handler patterns — which handlers can be called (e.g., `{include: ["system/tree"]}`). Uses `matches_pattern` (§5.4). |
| `resources` | `system/capability/path-scope` | Yes | Data path patterns — which paths can be accessed. `exclude` on this scope replaces the former top-level `exclude` field. |
| `operations` | `system/capability/id-scope` | Yes | Allowed operations (e.g., `{include: ["get"]}`). Matched **literally** per the id-scope grammar above (**not** the §5.4 path `matches_pattern`); `{include: ["*"]}` matches any operation, `{include: ["compute/*"]}` any `compute/…` operation. |
| `peers` | `system/capability/id-scope` | No | Peer scope — which peers the grant applies to. When absent, defaults to local peer only (`{include: [local_peer_id]}` constructed at evaluation time) and **is still checked** — absent is a default, not a skip. Peer IDs are explicit — there is no `"self"` alias. **Reachability (0.8.2.2):** the peer under test is `extract_peer(execute.uri, local_peer_id)` (§5.2), which can differ from `local_peer_id` only on §1.4's **internal-dispatch** class; inbound requests naming a foreign namespace are refused at §6.5's address gate and never reach this check. The default is therefore not dead weight — it is what stops an unscoped grant authorizing an outbound sub-dispatch at a peer it was never scoped to. |
| `constraints` | `map_of: primitive/any` | No | Domain-specific narrowing fields (string keys → any values). Handler-interpreted. Keys can't be dropped and values must be byte-equal during delegation (§5.6). |
| `allowances` | `map_of: primitive/any` | No | Domain-specific expanding fields (string keys → any values). Handler-interpreted. Keys can't be added and values must be byte-equal during delegation (§5.6). |

**A grant the verifier cannot read grants nothing `[MUST]` (0.8.3.24).** A grant-entry is *readable* when it is a map; `handlers`, `resources` and `operations` are each present and readable; `peers`, if present and not null, is readable and holds only `*` and peer-ids; and `constraints` and `allowances`, if present and not null, are maps (§5.2 `grant_readable`). A scope is readable when it is a map whose `include` is an array of text strings and whose `exclude`, if present and not null, is likewise. A present CBOR `null` on an optional field is absent (§1), so `peers: null` takes its default; on a required dimension it is unreadable.

1. **At mint** — `configure`, `request` and `delegate` MUST refuse a request whose `grants` is absent or not an array, or carries a grant that is not readable: `400 invalid_request`. The test runs **before** the subset bound, so `403 scope_exceeds_authority` is reserved for real excess. A grant unreadable **only** because a `peers` value decodes as a peer-id in a form §1.5 does not admit is `400 unsupported_key_type`; with any other defect present, `400 invalid_request`.
2. **At every authority decision** — a received capability is signed and is not repaired. An unreadable grant satisfies no check that decides authority from a grant — `check_permission`, `check_grant_covers` (§5.2), `check_path_permission` and through it every listing (§6.3), `grant_subset` (§5.6), and any extension algorithm that filters by grant — whichever dimension and whichever position (`include` or `exclude`) carries the defect, and a missing required dimension is not skipped. A received token whose `grants` is absent or not an array holds no grants. **Each grant is judged alone**: one unreadable grant does not void a readable sibling in the same token, at dispatch or as a delegation parent.

Filtering an unreadable value and continuing narrows an `include` but widens through an `exclude`, and treating a missing dimension as empty fails closed where the dimension is consulted and open where it is not. Both directions are closed by refusing to compute authority from a grant the verifier cannot read.

**Optional field defaults.** All optional fields on capability tokens have well-defined absent behavior:

| Field | When absent |
|-------|-------------|
| `parent` | Root capability — granter must be local peer (§5.5) |
| `expires_at` | No expiration — capability valid indefinitely |
| `not_before` | Immediately valid — no activation delay |
| `delegation_caveats` | Unrestricted delegation — grantee may delegate freely |
| `resource_limits` | No resource constraints — peer defaults apply (§5.9) |
| `peers` (on grant-entry) | Local peer only — `{include: [local_peer_id]}` at evaluation |
| `constraints` | No domain-specific restrictions — handler applies its defaults |
| `allowances` | No domain-specific expansions — handler applies its most restricted mode |

These fields exist because the full computational model (inbox delivery, subscriptions, compute) requires them. A simple request-response peer may never populate them. An absent field leaves unconstrained only the link that carries it. It never skips a comparison against another link: §5.6 compares a child's `expires_at`, `constraints` and `allowances` with its parent's whether either is absent, and §5.7 applies a parent's caveats to every child.

**Capability signature**: The capability is signed by the granter. The signature is found via target-matching — scan `included` for `system/signature` where `data.target` equals the capability's content hash and `data.signer` equals the capability's `granter`.

**Capability handler operation types:**

```
system/capability/request := {
  fields: {
    grants:  {array_of: {type_ref: "system/capability/grant-entry"}}
                        ; Requested scope — the peer asks for this, the handler decides.
                        ; Handler validates these are a subset of (caller's cap) ∩ (policy entry).
    ttl_ms:  {type_ref: "primitive/uint", optional: true}
                        ; Requested lifetime in ms.
  }
}

system/capability/revoke-request := {
  fields: {
    token:   {type_ref: "system/hash"}                   ; Hash of capability token to revoke
    reason:  {type_ref: "primitive/string", optional: true}
                                                          ; Optional human-readable reason;
                                                          ; persisted into the revocation marker.
  }
}

system/capability/revocation := {
  fields: {
    token:       {type_ref: "system/hash"}                ; Hash of the revoked token
    reason:      {type_ref: "primitive/string", optional: true}
                                                          ; Mirrors revoke-request.reason
    revoked_at:  {type_ref: "primitive/uint"}             ; Wall-clock millis since Unix epoch
                                                          ; (handler-set; caller-supplied values
                                                          ; MUST be ignored — see §6.2 cross-cutting
                                                          ; timestamp convention)
  }
}
; Persisted marker entity at system/capability/revocations/{cap_hash_hex}
; where {cap_hash_hex} is the §3.5 invariant-pointer hex form of the
; revoked token's content hash (lowercase, format-code byte included;
; 66 hex characters for ECFv1-SHA-256). NOT the input to the revoke op
; — that is system/capability/revoke-request.

system/capability/delegate-request := {
  fields: {
    parent:  {type_ref: "system/hash"}                    ; Parent capability token's content hash
    grants:  {array_of: {type_ref: "system/capability/grant-entry"}}
                                                          ; Child grants (MUST be subset of parent's
                                                          ; via matches_scope §5.2)
    ttl_ms:  {type_ref: "primitive/uint", optional: true}
                                                          ; Optional child TTL; MUST NOT exceed
                                                          ; parent's remaining TTL
  }
}
; Delegate v1 is self-attenuation only: grantee = caller's authenticated
; identity always. No grantee field. Handler checks parent.grantee ==
; caller's authenticated identity (direct hold, not chain-walk). Third-party
; delegation (grantee = some other peer) is deferred to a future amendment.
;
; Delegate v1 is ALSO same-peer-only: caller MUST equal local_peer. A remote
; caller invoking delegate is rejected with 501 unsupported_operation. Cross-
; peer self-attenuation is performed client-side (construct + sign child cap
; locally from the parent); the handler offers no help there. Rationale (v7.63):
; chain linkage hash_equals(parent.grantee, child.granter) + grantee = caller
; force child.granter = caller, requiring the caller's signature on the child
; cap. The handler runs on the issuer peer and does not hold a remote caller's
; keypair, so cross-peer delegate cannot produce a chain-valid child under the
; v1 shape. Cross-peer delegate is deferred alongside third-party grantee? —
; the two share the "who signs the child cap and how" question.

system/capability/policy-entry := {
  fields: {
    peer_pattern: {type_ref: "primitive/string"}          ; Matches the path segment exactly;
                                                          ; one of the three forms §6.2 names:
                                                          ; "00abc123..." (66-hex identity hash),
                                                          ; a Base58 PeerID (§1.5), or the
                                                          ; literal "default" (fallback for unknown peers).
                                                          ; The glyph "*" is NOT valid as a literal
                                                          ; fallback segment — "*" is the core glob char
                                                          ; (resource-target / grant-entry patterns);
                                                          ; using it as a literal segment overloads
                                                          ; the glyph. (v7.63: renamed from "*".)
    grants:       {array_of: {type_ref: "system/capability/grant-entry"}}
                                                          ; MAY be empty. An empty array is the
                                                          ; withdrawal form — the entry matches and
                                                          ; grants nothing, suppressing the `default`
                                                          ; fallback. See §6.2 writing-policy-entries.
    ttl_ms:       {type_ref: "primitive/uint", optional: true}
                                                          ; Optional CEILING (a duration) on the
                                                          ; lifetime of tokens minted under this
                                                          ; entry — §6.2 request step 4, the
                                                          ; handshake and renew (§4.4) — not a
                                                          ; default. Absent = this entry adds no
                                                          ; temporal bound (issuer can still revoke).
                                                          ; 0 = expire immediately (§5.6 MIN_DEFINED
                                                          ; rule 2). It is the withdrawal latency for
                                                          ; this peer on the `request` path.
    expires_at:   {type_ref: "primitive/uint", optional: true}
                                                          ; Set by configure (§6.2 Mints at a
                                                          ; caller's request); absent on an entry
                                                          ; the peer writes itself.
    minted_under: {type_ref: "system/hash", optional: true}
                                                          ; The configuring caller's presented
                                                          ; capability; set by configure only
                                                          ; (§6.2 Mints at a caller's request,
                                                          ; rule 3). Not a §5.5 chain link.
    notes:        {type_ref: "primitive/string", optional: true}
                                                          ; Operator-facing comment, NOT load-bearing
  }
}
; Persisted at system/capability/policy/{peer_pattern}. Consulted by
; the capability handler's request op (§6.2) and by §4.4's
; authenticate-response initial-grant builder.
```

The `request` operation accepts a `system/capability/request` describing the desired scope. The handler evaluates the request via subset-validation against the caller's authenticated cap AND the matched policy entry (§6.2), returning a `system/capability/grant` containing the issued token. The `revoke` operation accepts a `system/capability/revoke-request`; the handler writes a `system/capability/revocation` marker at `system/capability/revocations/{cap_hash_hex}` and unbinds nothing (§6.2, §5.1). The `configure` operation accepts a `system/capability/policy-entry` and writes it at `system/capability/policy/{peer_pattern}`. Each of `revoke` and `configure` is authorized on the path it writes (§6.2, 0.8.3.42). The `delegate` operation accepts a `system/capability/delegate-request` (parent hash + narrowed grants); the handler validates that the caller is the local peer (else returns `501 unsupported_operation` — v7.63 F1), that the caller holds the parent directly (`parent.grantee == caller's authenticated identity`), and that grants are a subset of parent's; mints a self-attenuated child token signed with the local peer's keypair (which IS the caller's keypair under the same-peer constraint), and returns it.

**Cap-pattern peer references.** A `peers:` IdScope value is a **flat peer-id** — a bare Base58 identifier or the wildcard `*`, never a path `[MUST]` (0.8.2.29) — in the one form §1.5 admits for its `key_type` `[MUST]` (0.8.3.21). Two normative behaviors:

1. **At mint** — `configure`, `request` and `delegate` MUST refuse a `peers` value that is neither `*` nor a peer-id: `400 invalid_request` when it does not decode as a peer-id, `400 unsupported_key_type` when it decodes in a form §1.5 does not admit — ordered after the other readability defects of the grant-readability rule above, of which this is the `peers` instance (0.8.3.24). Stored policy and minted capabilities therefore carry only peer-ids.
2. **At comparison** — the comparand is the peer under test, `extract_peer(execute.uri, local_peer_id)` (§5.2), matched against the scope by literal equality per the id-scope grammar above. A **received** capability is signed and its bytes cannot be rewritten, so a verifier does not repair one: **a grant whose `peers` scope holds a value that is neither `*` nor a peer-id satisfies no dispatch `[MUST]`** — the `peers` instance of the grant-readability rule above — whether the value sits in `include` or in `exclude`, and **a comparand that is not a peer-id satisfies no grant `[MUST]`**; `NO_PEER` (§5.2 `extract_peer`) is not a peer-id (0.8.3.31). One disposition serves both scope positions and fails closed in both: authority is never computed from a scope the verifier cannot read. *(0.8.3.21 — this block had four rules that canonicalized a second spelling: at mint from a recorded key, lazily on first contact through a `pending-canonicalization` state, and at comparison from a key that was recorded or embedded in the scope, with an unresolvable `include` dropped and an unresolvable `exclude` refusing the grant. §1.5 no longer admits a second spelling, so none of them has an input.)*

No §5.4 **path** canonicalization applies to a `peers` value — no leading-`/` universal reading, no interior peer-wildcard, no peer-relative qualification; the id-scope grammar forbids it, and applying it over-grants.

*(0.8.2.29 — this block's header sentence wrote a `peers:` IdScope value as `"/{peer_id}/path"`. That form predates the id-scope grammar above, which matches id-scope values as literal strings with no path transforms: a path-shaped `peers:` pattern therefore matches **no** bare peer-id value at all, silently, so an `include` written this way grants nothing and an `exclude` written this way excludes nobody. The §3.6 field table and §5.2's reachability rule both already described flat values; this sentence and §6.2's note were the surviving shape from before the id-scope grammar.)*

### 3.7 Handler Types

```
system/handler/manifest := {
  fields: {
    pattern:         {type_ref: "system/tree/path", optional: true}
                     ; Descriptive; the install path is the resource's (§3.12, §6.2), and a
                     ; present value that differs from it is 400 manifest_pattern_mismatch.
    name:            {type_ref: "primitive/string"}
    operations:      {map_of: {type_ref: "system/handler/operation-spec"}}
    max_scope:       {array_of: {type_ref: "system/capability/grant-entry"}, optional: true}
    internal_scope:  {array_of: {type_ref: "system/capability/grant-entry"}, optional: true}
    constraint_keys: {array_of: {type_ref: "primitive/string"}, optional: true}
                     ; The `constraints` keys this handler understands (§5.6); absent = none.
    expression_path: {type_ref: "system/tree/path", optional: true}
                     ; When present, the handler is compute-backed: dispatch evaluates
                     ; the expression at this path instead of calling language-native code.
                     ; Absent for language-native handlers (the common case).
  }
}

system/handler := {
  fields: {
    interface:       {type_ref: "system/tree/path"}
                     ; Tree path of the system/handler/interface entity (e.g.,
                     ; "system/handler/system/tree"). The single source of truth for the
                     ; public contract (pattern, name, operations). Resolve to navigate
                     ; from dispatch target to public contract.
    max_scope:       {array_of: {type_ref: "system/capability/grant-entry"}, optional: true}
                     ; The SERVE BOUND: how far a caller may direct this handler — row 1's
                     ; ceiling (§6.8). A bound, never an authority: it only narrows a
                     ; principal's capability. Absent = the handler's own grant is the bound.
                     ; A handler whose caller-serving reach exceeds its own grant MUST
                     ; declare it (0.8.3.2).
    internal_scope:  {array_of: {type_ref: "system/capability/grant-entry"}, optional: true}
                     ; Declares the handler's internal needs. Used by the handlers handler
                     ; (§6.2) to construct the handler's grant during registration.
    constraint_keys: {array_of: {type_ref: "primitive/string"}, optional: true}
                     ; Ships with the handler's code — for register, the stored
                     ; system/handler; for a built-in, the peer's own declaration — and is
                     ; never read from the request (§5.6, 0.8.3.26). Absent = none.
    expression_path: {type_ref: "system/tree/path", optional: true}
                     ; When present, dispatch evaluates the compute expression at this path
                     ; instead of calling language-native code (EXTENSION-COMPUTE).
  }
}

system/handler/operation-spec := {
  fields: {
    input_type:  {type_ref: "system/type/name", optional: true}
    output_type: {type_ref: "system/type/name", optional: true}
  }
}
```

**Handler-op input/output type registration convention (normative).** When a handler operation's `input_type` or `output_type` is an extension-defined entity type that does not pre-exist as a semantic type in the broader vocabulary (e.g., `system/capability/request` already exists as the capability-request type and is referenced directly by `system/capability:request`), the canonical type name MUST follow the pattern `{handler-path}/{op-name}-request` and `{handler-path}/{op-name}-result`. The handler manifest's `input_type` / `output_type` fields reference these canonical names; implementations register the type definitions at `system/type/{type_name}` during handler installation (per §3 type-registry conventions). Tooling and code generators rely on this pattern to derive op shapes without per-extension knowledge.

The core protocol's own core handlers already follow this convention: `system/handler:register` uses `system/handler/register-request` / `system/handler/register-result`; `system/type:validate` uses `system/type/validate-request` / `system/type/validate-result` (per §6.2). Extension handler ops (attestation, quorum, identity, role, compute, continuation, subscription, revision, network, inbox, group, type, history, clock, transaction, query, and any future extension) inherit this convention; their conformance sections reference §3.7 rather than restating the rule.

```

system/handler/interface := {
  fields: {
    pattern:    {type_ref: "system/tree/path"}
    name:       {type_ref: "primitive/string"}
    operations: {map_of: {type_ref: "system/handler/operation-spec"}}
  }
}
```

The **manifest** (`system/handler/manifest`) is the registration input — what callers provide to `system/handler:register`. It carries the full declaration including security configuration. The manifest is a request parameter, not a stored entity.

The **handler** (`system/handler`) is the dispatch target — what tree walk finds at pattern paths. It holds a path reference to the interface entity plus private configuration (`max_scope`, `internal_scope`, `expression_path`). The `interface` field structurally links the handler to its public contract.

The **interface** (`system/handler/interface`) is the external contract — the single source of truth for the handler's pattern, name, and operations. It does not include security configuration, which MUST NOT be exposed to connecting peers. Stored at `system/handler/{pattern}` for discovery.

The handlers handler (§6.2) decomposes the manifest into handler + interface entities during registration.

The dispatch mechanism (§6.6) uses `system/handler` entities at canonical pattern paths. Handler interface entities do not participate in dispatch. The type check (`entity.type == "system/handler"`) provides structural separation.

**`pattern` field semantics.** The `pattern` field in `system/handler/manifest` and `system/handler/interface` is typed `system/tree/path` and **MAY** include glob notation (e.g., `"system/type/constraint/*"`) for human-readable advertisement. The dispatcher does NOT interpret this field — handler resolution is by ENTITY-CORE-PROTOCOL.md §6.6 longest-prefix walk against `system/handler` entities at literal prefix paths. See §6.6 "Registration paths vs spec-advertised patterns" and `GUIDE-EXTENSION-DEVELOPMENT.md` §4.9 for the universal convention and corpus examples. Discovery consumers reading `HandlerInfo.pattern` (SDK-OPERATIONS §9.1) MUST handle this convention: the field is advertisement, not a dispatch URI.

### 3.8 Connection Types

```
system/protocol/connect/session-proof := {
  fields: {
    role:         {type_ref: "primitive/string"}   ; "initiator" or "responder"
    peer_id:      {type_ref: "system/peer-id"}     ; the signer's own
    binding:      {type_ref: "primitive/bytes"}    ; the channel's binding value (§4.0)
    channel:      {type_ref: "primitive/string"}   ; the binding's registered name (§4.0a), e.g. "ecs"
    declarations: {type_ref: "system/hash"}        ; content hash of the hello or authenticate
                                                    ; params it is sent with (§4.6) (0.8.3.27)
  }
}
; Signed by its peer's identity key over its content hash (§4.6);
; the signature is delivered via target-matching in included.

system/protocol/connect/hello := {              ; the responder's declaration (§4.1)
  fields: {
    peer_id:      {type_ref: "system/peer-id"}
    protocols:    {array_of: {type_ref: "primitive/string"}}
    timestamp:    {type_ref: "primitive/uint"}  ; ms since epoch, the responder's clock
    hash_formats: {array_of: {type_ref: "primitive/string"}, optional: true}
    key_types:    {array_of: {type_ref: "primitive/string"}, optional: true}
    skew_ms:      {type_ref: "primitive/uint", optional: true}   ; the responder's declared S (§5.5)
  }
}

system/protocol/connect/authenticate := {       ; the initiator's identity and declarations
  fields: {
    peer_id:      {type_ref: "system/peer-id"}
    public_key:   {type_ref: "primitive/bytes"} ; raw key bytes
    key_type:     {type_ref: "primitive/string"}; e.g., "ed25519"
    protocols:    {array_of: {type_ref: "primitive/string"}}
    timestamp:    {type_ref: "primitive/uint"}
    hash_formats: {array_of: {type_ref: "primitive/string"}, optional: true}
    key_types:    {array_of: {type_ref: "primitive/string"}, optional: true}
    grant:        {type_ref: "system/capability/grant", optional: true}   ; §4.4
  }
}

; connect:renew (§4.4) takes empty params and returns a system/capability/grant.
```

### 3.9 Tree Types

```
system/tree/listing-entry := {
  fields: {
    hash:         {type_ref: "system/hash", optional: true}
    has_children: {type_ref: "primitive/bool"}
  }
}

system/tree/listing := {
  fields: {
    path:      {type_ref: "system/tree/path"}
    entries:   {map_of: {type_ref: "system/tree/listing-entry"}}
    count:     {type_ref: "primitive/uint"}        ; Total entries under prefix (in-scope filtered)
    offset:    {type_ref: "primitive/uint"}        ; Offset of first returned entry
    next_page: {type_ref: "system/hash", optional: true}  ; content hash of the next listing page
                                                          ;   (system/tree/listing); absent on last/only page.
                                                          ;   See EXTENSION-NETWORK §6.5.3.1 (static HTTP pagination).
  }
}
```

Each entry maps a name to a `system/tree/listing-entry`. `hash` and `has_children` are independent dimensions (§1.7): `hash` is the content hash of the entity bound at the path (absent if no entity is bound), `has_children` indicates whether child paths exist under this prefix. A path may have both (entity and children), either one, or neither (which would not appear in a listing).

```
system/tree/get-request := {
  fields: {
    tree_id:  {type_ref: "primitive/string", optional: true}
    mode:     {type_ref: "primitive/string", optional: true}
                                    ; "entity" (default) | "hash"
                                    ; Ignored when resource is a listing request (trailing /).
    limit:    {type_ref: "primitive/uint", optional: true}
                                    ; Maximum entries to return. 0 returns no entries
                                    ; (0.8.3.42). Default: implementation-defined.
                                    ; Capped by agreed frame size.
    offset:   {type_ref: "primitive/uint", optional: true}
                                    ; Skip this many entries. Default: 0.
                                    ; Entries are ordered lexicographically by path segment.
  }
}
; The target path is carried by execute.resource, not params.
; Trailing "/" or empty string on resource: return listing.
; Otherwise: return entity at path.

system/tree/put-request := {
  fields: {
    entity:        {type_ref: "core/entity", optional: true}
                                    ; Present: store entity and bind path.
                                    ; Absent or null: remove binding at path;
                                    ; 404 not_found if none (§6.3, 0.8.3.31).
    expected_hash: {type_ref: "system/hash", optional: true}
                                    ; Conditional write (CAS). The key's presence decides
                                    ; whether the put is conditional [MUST] (0.8.3.42):
                                    ; - ABSENT: the put is unconditional.
                                    ; - PRESENT and ZERO_HASH (§1.2), or PRESENT and null:
                                    ;   CAS-create. The put MUST succeed only if the path is
                                    ;   currently UNBOUND; if a binding exists, return 409
                                    ;   hash_mismatch. A present null is never read as
                                    ;   absent (§1.3).
                                    ; - PRESENT and any other well-formed system/hash: the
                                    ;   put MUST succeed only if the current binding at the
                                    ;   target path has this content hash; if the hash
                                    ;   differs OR no binding exists, return 409
                                    ;   hash_mismatch.
                                    ; - PRESENT and not a well-formed system/hash, judged as
                                    ;   §4.11 "Within hash format, malformed wins" and §9.1's
                                    ;   put admission row judge a hash: one that does not
                                    ;   decode (an empty byte string, a truncated varint, an
                                    ;   empty digest), or whose length does not match a
                                    ;   format code the peer runs, is 400 invalid_params
                                    ;   (§5.2: params.data is the handler's to judge); one
                                    ;   under a format code the peer does not run is 400
                                    ;   unsupported_content_hash_format (§1.2), whatever its
                                    ;   length. Malformed wins (§4.11). Judged at put's
                                    ;   expected_hash step (§6.3), after the path check and
                                    ;   admission.
                                    ; Applies to both write (entity present) and remove
                                    ; (entity absent/null) operations, after the path
                                    ; check and a write's admission (§6.3 orders put's
                                    ; checks, 0.8.3.31). These cases let a caller thread a
                                    ; prior-state hash uniformly: a known prior hash gates
                                    ; replace; ZERO_HASH or null gates create; omission is
                                    ; unconditional. (See EXTENSION-SUBSCRIPTION §2.2,
                                    ; Mirror recipe, which threads a notification's
                                    ; previous_hash into expected_hash; on a created event
                                    ; it is absent and the recipe sends null: CAS-create.)
    tree_id:       {type_ref: "primitive/string", optional: true}
  }
}
; The target path is carried by execute.resource, not params.
```

### 3.10 Types Handler Types

```
system/type/validate-request := {
  fields: {
    entity:    {type_ref: "core/entity"}             ; The entity to validate
    type_name: {type_ref: "system/type/name"}        ; Type to validate against (e.g., "system/protocol/execute")
  }
}

system/type/validate-result := {
  fields: {
    valid:  {type_ref: "primitive/bool"}
    errors: {array_of: {type_ref: "primitive/string"}, optional: true}
  }
}
```

### 3.11 Bounds, Callback, and Resource Types

```
system/bounds := {
  fields: {
    ttl:            {type_ref: "primitive/uint", optional: true}
    budget:         {type_ref: "primitive/uint", optional: true}
    chain_id:       {type_ref: "primitive/string", optional: true}
                     ; Opaque correlation id. MUST be a single tree path segment
                     ; (no "/") so it is safe to embed in marker/continuation paths
                     ; (0.8.1 — pins the format; a generated UUID is the default, not
                     ; the only form). Stable across a flow — identity, not a bound.
    parent_chain_id:{type_ref: "primitive/string", optional: true}
                     ; Parent chain's chain_id. Set when a continuation dispatches
                     ; a new sub-chain (fan-out, dynamic construction). The new chain
                     ; gets a fresh chain_id and records its parent here. Absent for
                     ; root chains. Enables process tree reconstruction via field
                     ; queries. See PROPOSAL-CONTINUATION-MODEL.md (C1).
    cascade_depth:  {type_ref: "primitive/uint", optional: true}
                     ; Current cascade depth in the emit pathway. Propagated
                     ; across peer boundaries via subscription notification
                     ; bounds. Receiving peers continue cascading from this
                     ; value rather than resetting to 0. See SYSTEM-COMPOSITION.md §3.4.
    chain_depth:    {type_ref: "primitive/uint", optional: true}
                     ; Causal continuation-advancement depth (0.8.1), parallel to
                     ; cascade_depth: inherited across peer boundaries (the receiver
                     ; initializes from the incoming bounds value, not reset to 0) and
                     ; +1 per causal advancement. The DETERMINISTIC primary chain-length
                     ; brake, distinct from ttl/budget (the resource backstop). Exceeding
                     ; the peer's uniform ceiling suspends with reason bounds_exceeded (429),
                     ; NOT chain_depth_exceeded (that is the §4.10(b) capability-chain limit,
                     ; 400). Ceiling default is distinct from the ttl default (§5.9). See
                     ; EXTENSION-CONTINUATION §3.9.
    visited:        {array_of: {type_ref: "system/tree/path"}, optional: true}
  }
}

system/delivery-spec := {
  fields: {
    uri:       {type_ref: "system/tree/path"}
    operation: {type_ref: "primitive/string", optional: true}
  }
}

system/resource-limits := {
  fields: {
    max_budget:         {type_ref: "primitive/uint", optional: true}
    max_ttl:            {type_ref: "primitive/uint", optional: true}
    max_visited_length: {type_ref: "primitive/uint", optional: true}
  }
}
```

### 3.12 Handlers Handler Types

```
system/handler/register-request := {
  fields: {
    manifest:        {type_ref: "system/handler/manifest"}
    types:           {map_of: {type_ref: "system/type"}, optional: true}
    requested_scope: {array_of: {type_ref: "system/capability/grant-entry"}, optional: true}
  }
}

system/handler/register-result := {
  fields: {
    pattern:  {type_ref: "system/tree/path"}
    grant:    {type_ref: "system/capability/token"}
  }
}

; unregister has no params content — the pattern is carried in EXECUTE.resource
; per the path-as-resource convention (§3.2). Callers send an empty-params shape:
;   {type: "primitive/any", data: <canonical CBOR empty map>}
```

`manifest` — The `system/handler` entity to register. The installation path is carried in `EXECUTE.resource` as `system/handler/{pattern}` and read as `effective_targets(EXECUTE.resource, local_peer_id)[0]` (§3.2 path-as-resource convention; §6.2). `manifest.pattern` MAY also be set as descriptive data; if present, it MUST match the resource-derived pattern, otherwise the handler rejects with **400 `manifest_pattern_mismatch`**. **Match is byte equality** of `manifest.pattern` and the derived `{pattern}` (0.8.3.42): the comparison is of a descriptive copy with the value it copies, not of a glob with a path. If `manifest.pattern` is absent, the handler derives it from the resource path.

`types` — Optional map of type name to type definition. These are installed at `system/type/{type_name}` during registration.

`requested_scope` — Optional scope declaration. If provided, the handlers handler uses this to create the handler's grant (bounded by the registrant's presented capability, §6.2). If absent, the handler's `internal_scope` field is used; if neither is declared, the handler's grant is empty (0.8.3.26).

`pattern` — For unregister, the pattern of the handler to remove.

`grant` — The capability grant created for the registered handler.

### 3.13 Operational State Types

Operational state types describe a peer's runtime configuration, transport bindings, and peer relationships. These are tree entities — stored via `put`, readable via `get`, listable via trailing-slash `get`, and subscribable via EXTENSION-SUBSCRIPTION.md. No new handlers are required; all operational state is managed through the tree handler.

Conforming peers SHOULD populate these entities for entity-native self-description, subscribability, and crash recovery. Non-population loses these properties but does not affect protocol interoperability. See §9.2.

```
system/transport := {
  fields: {
    protocol:   {type_ref: "primitive/string"}
                ; a transport EXTENSION-NETWORK defines: "tcp", "websocket",
                ; "quic", "webrtc", "http", "http-poll"
    addresses:  {array_of: {type_ref: "primitive/string"}}
                ; "0.0.0.0:4040", "[::]:4040"
    channel:    {type_ref: "primitive/string", optional: true}
                ; The channel binding these addresses serve (§4.0a):
                ; "ecs", "tls13", "plain". Absent means "ecs". A value
                ; that names no registered binding, the empty string
                ; included, names an address no binding serves: a
                ; dialer does not dial it (0.8.3.42).
    status:     {type_ref: "primitive/string"}
                ; "listening", "stopped", "error", "observed"
    parameters: {map_of: {type_ref: "primitive/any"}, optional: true}
                ; Transport-specific: frame_limit, keepalive, etc.
  }
}
```

Stored at `system/transport/{protocol}` for local transports. A remote peer's published transports are profiles at `system/peer/transport/{peer_id_hex}/{profile-id}`, where `{peer_id_hex}` is the lowercase hex of the publishing peer's identity entity's content hash; `EXTENSION-NETWORK` §6.5.1a defines the profile (0.8.3.31).

**`channel` names the binding, and an address is dialed only over the binding it names `[MUST]` (0.8.3.27).** §4.0a is the rule's home. Absent means `ecs`, the floor binding, so an address published without the field keeps its meaning; giving up confidentiality is a choice, made by writing `"plain"`. No registered binding runs over a datagram transport (§4.0a), so `protocol` names no datagram transport. **A binding runs inside the ordered byte stream its transport provides (0.8.3.31)** — a TCP connection, a WebSocket's binary messages in order, a QUIC stream, a reliable ordered WebRTC data channel (§4.0) — and `channel` names it on each. A transport's own security (`wss://`, QUIC's TLS, WebRTC's DTLS) is beneath the binding and proves nothing for §4.6.

*WebSocket addresses.* The `system/transport/websocket` entity's `addresses` field carries full WebSocket URLs (e.g., `"ws://192.168.1.42:4041"`, `"wss://peer.example.com/ws"`). Peers discover a remote WebSocket endpoint by reading that peer's `websocket` profile under `system/peer/transport/{peer_id_hex}/` (§4.0a, `EXTENSION-NETWORK` §6.5.1a; 0.8.3.31). Whether to use TLS (`wss://`), a dedicated port, or a path on a shared port is an operational decision — the transport entity carries the complete URL regardless of topology. A `wss://` URL's TLS is transport beneath the channel binding (§4.0a), not a binding, and no property of this protocol rests on it (§1.12).

```
system/config := {
  fields: {
    concern:    {type_ref: "primitive/string"}
                ; "connection", "capability", "bounds", etc.
    parameters: {map_of: {type_ref: "primitive/any"}}
                ; Configuration key-value pairs
  }
}
```

Stored at `system/config/{concern}`. Open-ended configuration — the `concern` string identifies the subsystem, `parameters` carries its configuration. Domain handlers MAY define their own config entities under `system/config/` with domain-specific types (e.g., `system/config/local-files/shared` storing a `local/files/root-config` entity).

```
system/peer/status := {
  fields: {
    peer_id:      {type_ref: "system/peer-id"}
                  ; The observed peer
    status:       {type_ref: "primitive/string"}
                  ; "connected", "disconnected", "suspect"
    connected_at: {type_ref: "primitive/uint", optional: true}
                  ; ms since epoch, when connection established
    last_seen:    {type_ref: "primitive/uint", optional: true}
                  ; ms since epoch, last message received
    connection:   {type_ref: "system/tree/path", optional: true}
                  ; Path to the connection entity of its live session
                  ; (system/connection/{peer_id}/{session}); absent when
                  ; no session with the peer is live (0.8.3.27)
    reason:       {type_ref: "primitive/string", optional: true}
                  ; Why the status last changed. Kebab enum; the vocabulary and
                  ; its recovery mapping belong to EXTENSION-NETWORK (Amendment
                  ; 12 §A2/§A6.4). A reader MUST treat an unrecognized value as
                  ; generic and fall back to backoff (MUST-ignore-unknowns).
    last_error:   {type_ref: "primitive/string", optional: true}
                  ; Coded/opaque detail for humans and logs. NEVER parsed.
    failing_since:{type_ref: "primitive/uint", optional: true}
                  ; ms since epoch. Set on the transition INTO suspect/
                  ; disconnected; cleared on the transition back to connected.
                  ; One record per failure EPISODE, never one per retry attempt.
  }
}
```

Stored at `system/peer/status/{peer_id}`. State transitions: `(unknown) → connected → suspect → disconnected`. Reconnection returns to `connected`. The `connection` field is a path reference to the corresponding `system/connection` entity.

**This entity is the single canonical declaration home for its own shape.** Consumer extensions describe *when* it is written and *what the values mean*; they do not re-declare the field set. Their put-sites are **minimal writes, not exhaustive shapes** — a bare `{peer_id, status}` write is conformant, and no implementation derives the type shape from an example write. *(Two specs each declaring fields on one entity type is how implementations end up with two shapes; that is the concrete failure this note exists to prevent.)*

**`reason`, `last_error`, `failing_since` (0.8.1, additive).** All three OPTIONAL and omitted when unpopulated, so a peer that never sets them emits byte-identical entities to the pre-0.8.1 shape. **No wire change, no renumber, no new error code.** They are declared here rather than in the extension that gave them meaning, because this is where the type is declared.

**`failing_since` is transition-written, and that is load-bearing.** It records the *episode*, not the attempt: set once when the peer leaves `connected`, cleared once when it returns. Retry `attempt` and `next_attempt_at` are **derived** from `(failing_since, now, backoff-config)` and MUST NOT be stored — storing them would mean a tree write per retry attempt, and every write to this entity fans out to every lifecycle subscriber. The derivation is pinned by the consuming extension (`EXTENSION-NETWORK` §A6.5), because an unpinned derivation relocates a divergence rather than removing it. A durable `failing_since` is also what lets a restarting peer resume at the correct backoff escalation instead of dropping back to its minimum.

```
system/peer/self/status := {
  fields: {
    phase:                 {type_ref: "primitive/string"}
                           ; "starting" | "ready" | "draining"
    started_at:            {type_ref: "primitive/uint", optional: true}
                           ; ms since epoch, when phase first reached "ready"
    last_phase_transition: {type_ref: "primitive/uint", optional: true}
                           ; ms since epoch, last phase change
  }
}
```

Stored at `system/peer/self/status` (single entity per peer). The local peer's own runtime status — analog of `system/peer/status/{peer_id}` (which describes OBSERVED REMOTE peers). State transitions: `(unknown) → starting → ready → draining → (process exit)`. The `phase` value answers "do I expect responses?" for external observers: `ready` = yes; `starting` and `draining` = limited or no. A `stopped` value was considered and rejected: it is not reliably reachable from durable storage in the crash case. Observers detect a peer that is no longer running via connectivity absence (`system/peer/status/{peer_id}.status = "disconnected"`), not via this self-status entity. A process running multiple peers maintains a separate `system/peer/self/status` entity per peer, scoped to that peer's tree. The initial capability grant per §4.4 SHOULD include read access to `system/peer/self/status` so connecting peers and diagnostic tooling can observe lifecycle; this is a deployment-policy decision.

```
system/peer/alias := {
  fields: {
    name:    {type_ref: "primitive/string"}
             ; "alice-laptop", "build-server"
    peer_id: {type_ref: "system/peer-id"}
             ; The peer this name resolves to
  }
}
```

Stored at `system/peer/alias/{name}`. Local name resolution — an `/etc/hosts` analog for the entity system. Resolution is tree lookup at the path; no URI-level redirects. Alias names are local conventions, not protocol identifiers.

```
system/connection := {
  fields: {
    peer_id:        {type_ref: "system/peer-id"}
                    ; Remote peer
    transport:      {type_ref: "primitive/string"}
                    ; a transport that runs a session: "tcp", "websocket",
                    ; "quic", "webrtc"
    address:        {type_ref: "primitive/string"}
                    ; "192.168.1.42:4040"
    status:         {type_ref: "primitive/string"}
                    ; "active", "draining"
    established_at: {type_ref: "primitive/uint"}
                    ; ms since epoch
    parameters:     {map_of: {type_ref: "primitive/any"}, optional: true}
                    ; Negotiated: protocol_version, hash_format;
                    ; channel — the binding the session ran on (§4.0a),
                    ; required on every record of a session; suite —
                    ; OPTIONAL; when written, spelled as the binding's
                    ; document names it: ecs, its offer's suite name;
                    ; tls13, the IANA cipher-suite name; plain, absent
  }
}
```

Stored at `system/connection/{peer_id}/{session}`, where `{session}` is the peer's local identifier for one session: two peers MAY hold more than one session (§4.2), so the entity is keyed by session, not by peer (0.8.3.26). **Confidentiality and integrity are the channel binding's (§4.0, §4.0a), and only a secure binding's; a TLS connection beneath the binding adds nothing the protocol relies on.**

**A record of a session lives exactly as long as its session `[MUST]` (0.8.3.27).** It is written through the emit pathway when the session is established, and removed when the session closes or fails. **It is never persisted:** a peer holds no `system/connection` entry at boot — a crash is a failure for which no close runs — and no entry for a closed session is kept. State follows the authority that caused it, and a handshake, which any stranger can begin, causes none that outlives its session. The number of entries is the number of established sessions, which §4.10 (e) bounds. **`parameters`, with `channel`, is required on every record of a session**, `ecs` included; the schema cannot state conditional presence, so it keeps `optional: true` and a validator checks the requirement by the record, not by the schema (0.8.3.29): this entity records what happened, and a default would make *"ran on `ecs`"* and *"the field was not written"* the same observable. A record that describes no session — an attachment another specification defines that runs none — carries no `channel`, because it has no binding to name. Referenced by `system/peer/status` via the `connection` path reference field while the session is live.

**Operational state path conventions:**

| Path | Content |
|------|---------|
| `system/peer/self` | Local peer's `system/peer` entity (ENTITY-CORE-PROTOCOL.md §3.5; SHOULD-tier — see below) |
| `system/transport/{protocol}` | Local transport bindings |
| `system/config/{concern}` | Peer configuration |
| `system/peer/status/{peer_id}` | Known peer status (remote peer observation) |
| `system/peer/self/status` | Local peer's own runtime status |
| `system/peer/alias/{name}` | Human-readable peer names |
| `system/peer/transport/{peer_id_hex}/{profile-id}` | Remote peer transport profiles (`EXTENSION-NETWORK` §6.5.1a) |
| `system/connection/{peer_id}/{session}` | Active session state |

**Local-peer entity placement.** The local peer's `system/peer` entity (§3.5) SHOULD be bound at the path `system/peer/self`. This makes the entity tree-walkable by handlers that need it; the content_hash of the entity is computable by reading `self` and hashing the canonical encoding.

Conformance: peers that don't populate `system/peer/self` are still core-conformant. They lose tree-walkability for the local-peer entity; handlers that need the entity's content_hash can still compute it, because the entity content is `{public_key, key_type}` (§3.5) and a peer always holds its own key material.

Foreign-peer `system/peer` entities are NOT bound at fixed tree paths. They are content-addressed and reached via `envelope.included` (§6.5) or by content_hash lookup in the local content store. The `system/peer` entity content is `{public_key, key_type}` (§3.5), which is recoverable from an **identity-form** peer-id directly and from a SHA-256-form one only after prior contact (§3.5's derivation note) — so for the identity-form case binding foreign entities at tree paths adds no information beyond what the operational-state subtrees (`system/peer/status/`, `system/peer/transport/`) already enumerate, and for the SHA-256-form case the `included` map or the content store is the only route. *(0.8.2.29 — both sentences read "the entity content is `{peer_id}`, deterministic from peer_id", a third declared shape for this entity alongside §3.5's `{public_key, key_type}` and the type system's retired three-field form. It was also the one shape no section ever specified, and it made a derivation that holds only for identity-form peer-ids read as unconditional.)*

**Three distinct things use the name `system/peer`** — disambiguating:

| Name | What it is |
|------|-----------|
| `system/peer-id` | Type — Base58 string identifier (§2.8) |
| `system/peer` | Entity type — `{public_key, key_type}` keypair-bearing entity (§3.5); `peer_id` is **not** a field (0.8.2.29) |
| `system/peer/...` | Tree subtree — hosts `self`, operational state collections (`status/`, `alias/`, `transport/`); no `system/peer` handler |

---

## 4. Connection Establishment

### 4.0 The channel and the session layer

**The channel `[MUST]` (0.8.3.27).** Every connection runs over a channel provided by a registered channel binding (§4.0a), named by the address (§4.0a). **No guarantee of this protocol rests on the binding:** requests and responses verify by their own signatures (§3.2, §3.3), declarations by the session proofs (§4.6), and replay is bounded by what the author signed (§4.2a). A **secure** binding adds the guarantees below on top of them. Nothing is negotiated: a binding is named by the address, each session proof names the binding it ran on (§4.6), and no binding is a default for, or a fallback from, another.

**Every binding provides**, for the frame stream (§1.6) in each direction:

- **C-0 A fresh binding value:** a byte string both ends compute, to which each end contributed fresh randomness, so a session proof made for one connection is never valid for another made later. It is the only value of the channel the session reads.
- **C-5 Whole transport messages:** the binding delivers each transport message (below) whole and in order. **A frame MAY span transport messages:** a sender splits the frame stream to its binding's largest `DATA` body, and the split is not observable above the channel. **The end of a direction is the core's `CLOSE` message, never the binding's own close signal.** A direction that ends without a received `CLOSE` was truncated, whatever the binding reports (*Close*, below).

**A secure binding also provides:**

- **C-1 Confidentiality and integrity** under keys from a fresh exchange, such that learning one channel's keys exposes no other (§1.12 P-2, P-5).
- **C-2 Order and no replay** within the channel: a byte delivered was sent once, in that position, by the other end of this channel (§1.12 P-3).
- **C-3 An exclusive binding value:** C-0's value is derived from the key exchange, so a party that completes each half separately cannot make it equal at both ends.
- **C-4 A protected negotiation:** whatever the binding negotiates (its suite, group or version) is bound into the binding value or otherwise cannot be altered without failing the exchange (§1.12 P-4).

**A binding declares:** whether it is secure; the transport it requires (an ordered byte stream, for every registered binding); how it protects and delimits a transport message, and the unit it reads whole: the input it must have in full before it delivers any byte of it, and which bytes of that unit are its protection (§4.10(g)); the largest `DATA` body that leaves, and whether a receiver may lower it; the bytes and time its exchange costs before establishment (§4.10 (f)–(g); (e) and (h) are the deployment's); and its name (§4.0a). **A binding authenticates no identity.** Whatever authentication it carries of its own — a certificate, a DNS name, a static key — is never an input to §4.6.

**The core reads whether a binding is secure in exactly three places `[MUST]` (0.8.3.27):** what a session carries (§4.2a — which request is unprotected and must carry `expires_at`, restated by §3.2 and §1.12 P-7); what a received `CLOSE` proves (*Close*, below); and §1.12's rows P-2, P-3 and P-5, which hold only over a secure binding. No other core rule reads which binding a session runs, and a specification that adds a fourth place says so and why. Two invariants keep the list closed, and a change that breaks either adds a place: **no core value is a bearer secret** (a delivered token is bound to its grantee), so losing confidentiality never loses authority; and **a `connect` operation has no effect beyond its own session.**

**The transport is an ordered, reliable byte stream** — TCP, a WebSocket, a QUIC stream, a reliable ordered WebRTC data channel, or another transport that provides one (`EXTENSION-NETWORK` defines each). Reliability is below the channel: a transport that loses or reorders a byte has broken the stream. **Message boundaries carry no meaning:** over a transport that delivers messages (a WebSocket), the channel's input is their concatenation in order, and a receiver reassembles by the lengths its binding defines. Text-mode WebSocket messages MUST NOT be used.

**Transport messages.**

```
message = type (1 byte) ‖ body
type    = 0x01 DATA   body = bytes of the §1.6 frame stream
          0x02 CLOSE  body empty
```

The binding protects and delimits each message (§4.0a) and declares its largest `DATA` body. **A message that fails the binding's protection or is malformed** — an unknown type, a `CLOSE` with a body or not on a frame boundary, anything after `CLOSE` in that direction — **ends the session with no byte sent**: nothing the receiver could send would be authenticated as an answer. A `DATA` message with an empty body is well-formed. **No byte**, wherever this document ends a session with it, means no transport message is sent, neither a `CLOSE` nor a frame; what a binding sends of its own as its transport ends is the binding's, and no rule of this document reads it. *Note:* how long a session lives is the peer's; replacing one by a fresh exchange (RECOMMENDED within 24 hours) bounds what one session's keys expose.

**Close — both directions.** (1) A peer that intends to close stops admitting: a later EXECUTE is refused **`503 session_closing`** (not admitted; the caller MAY send it again, as a new request — §4.2a). (2) When it holds no admitted, unanswered request, it sends `CLOSE`, which closes its direction only; afterwards it reads and discards every EXECUTE without admitting it, and **still delivers to its caller a response that arrives for a request of its own** (0.8.3.27). (3) **What a received `CLOSE` proves depends on the binding (0.8.3.27).** Over a secure binding it was sent by the other end (C-2), so each of the receiver's requests outstanding on that session was **not admitted**. Over a binding that is not secure anyone on the path can write a `CLOSE`, so it ends the direction and proves nothing more: requests outstanding at it have an **unknown** outcome, as after `connection_broken`, and the caller learns *not admitted* only from a `503 session_closing` the other end signed that names its request (§3.3). On either, the receiver answers what it admitted and sends its own `CLOSE`; before establishment §4.2 governs. (4) The transport ends after a peer has sent and received `CLOSE`; ended otherwise — whatever the binding's own close signal reports — it was **truncated**, and outstanding requests fail as `connection_broken` (§6.12), outcome unknown. A drain MAY be cut off after a declared deadline (RECOMMENDED 30 s); after a refused `authenticate` §4.2 requires one.

**What a caller learns.** A request refused `503 session_closing`, or outstanding at the other end's `CLOSE` over a secure binding, was not admitted. After `connection_broken`, or at a `CLOSE` over a binding that is not secure, the outcome is unknown; a resend is a new request (§4.2a), and an operation whose repetition matters is written to be idempotent, and its author learns the outcome from the operation's result.

**Scope.** A *connection* carries EXECUTEs. A fetch that carries none and whose every byte verifies by content hash, or against a statement its owner signed, is not a connection.

### 4.0a Channel bindings

**A channel binding is a document that provides §4.0's contract with one concrete protocol.** Each is a specification versioned on its own, beside this one, in this specification's `channels/` directory, as `ENTITY-CBOR-ENCODING.md` is for the encoding. **This table is the registry `[MUST]` (0.8.3.27).** A binding is registered by its document and its row here, and by nothing else. **A binding over another protocol or transport — over QUIC, for instance — is a further document and a further row**, and changes no rule above the channel: the session proof (§4.6), the session (§4.1–§4.11) and everything above them run unchanged over every binding.

| name | document | secure | transport | what it provides |
|---|---|---|---|---|
| `ecs` | `ENTITY-CHANNEL-ECS.md` | **yes** | ordered byte stream | A hybrid post-quantum key exchange (X25519 with ML-KEM-768) and ChaCha20-Poly1305 transport messages; C-0 to C-5. **The floor: every peer implements it.** Largest `DATA` body 65,518 bytes |
| `tls13` | `ENTITY-CHANNEL-TLS13.md` | **yes** | ordered byte stream | TLS 1.3 restricted to one hybrid post-quantum group, `X25519MLKEM768`, with the RFC 9266 exporter as the binding value; C-0 to C-5. Optional. Largest `DATA` body 65,534 bytes |
| `plain` | `ENTITY-CHANNEL-PLAIN.md` | **no** | ordered byte stream | A fresh binding value from two random openings, and length-delimited transport messages: C-0 and C-5 only — no confidentiality and no integrity of its own. Optional, and never chosen except by name. Largest `DATA` body 65,534 bytes |

**How a connection names its binding `[MUST]` (0.8.3.27): by the address, never by in-band negotiation between bindings.** `system/transport.channel` (§3.13) names the binding its addresses use; **absent means `ecs`**, so an address published without it keeps its meaning, and giving up confidentiality is a choice made by writing `"plain"`. A dialer speaks only the binding an address names; a textual form a tool accepts, such as `tls13://host:port`, is that tool's convention and not the protocol's. **No bytes are exchanged to choose a binding**, so no in-band step exists that a party on the path could alter to pick the weaker one; a downgrade would need a forged address. Within one binding its own agility applies, as its document states. **A specification that publishes a dial address carries the same `channel`, with the same meaning and the same absent value, by reference to this section.** `system/connection.parameters.channel` records the binding a session ran on (§3.13), and each session proof names it (§4.6).

**An address serves the binding it names.** An opening sent to an address that names another binding is the dialer's error, and no answer to it is a conformance fact about the binding the address names; the responder's own binding's rules still govern what it does with the bytes it receives (`ENTITY-CHANNEL-ECS.md` §2, `ENTITY-CHANNEL-PLAIN.md` §4 rule 3) (0.8.3.42). A listener MAY serve several bindings on one port and is not required to; one that does tells them apart by their first bytes — every registered binding's opening differs from every other's within the first three — checks each byte as it arrives, and **closes with no byte at the first that fits no binding it serves**, without waiting for a whole opening.

**The floor is per peer `[MUST · reach]` (0.8.3.27).** `ecs` is the one mandatory binding: two conformant peers that share nothing else always share it, and a peer that publishes any address publishes at least one whose binding is `ecs`. A peer that offers `plain` and not `ecs` is not floor-conformant, and this document names no class for it. **A binding that is not secure is never a fallback:** a dialer whose connection over a secure binding fails never redials over one that is not.

**A listening peer accepts `ecs` over TCP `[MUST · reach]` (0.8.3.31).** It MAY listen on any other transport besides. A peer that only dials needs no listener. A peer that cannot open a TCP listener (one running in a web page) is conformant and not floor-conformant as a listener. A connection within one process or one page crosses no network and is outside this rule.

**A peer that wants browser dialers SHOULD accept `ecs` over a WebSocket** (`EXTENSION-NETWORK` §6.5.2b) (0.8.3.31). A browser on a secure page reaches it only over `wss://`, with a certificate the browser trusts. That certificate is a deployment property this document cannot require. For a peer that serves the WebSocket listener:

- **The WebSocket listener is not the TCP listener.** A byte stream on the TCP listener that does not open with a binding's opening, an HTTP request line included, is still closed with no byte (above).
- **Where the address goes.** A peer that publishes its own transport profiles (`EXTENSION-NETWORK` §6.5.1a) publishes this one, as a `websocket` profile at `system/peer/transport/{peer_id_hex}/{profile-id}`, where `{peer_id_hex}` is the hex of the identity entity's content hash (§3.5). Publication itself stays that extension's SHOULD.
- **No unspecified host.** A published address names a host a dialer can reach. An unspecified address (`0.0.0.0`, `::`) is never published.

**What a binding that is not secure costs.** Over `plain`, §1.12's P-2, P-3 and P-5 do not hold: the session loses confidentiality, and a request can be presented again within its signed lifetime (§4.2a). Each end's identity, the declarations, authority and responses do not rest on the channel and hold unchanged.

### 4.1 Flow

```
Initiator                                             Responder
    +- the binding's exchange (§4.0a) ---------------------->|
    |<-- channel established · T( hello · session-proof ) ---+   responder's first frame
    |  initiator authenticates the responder (§4.7)          |
    +- T( EXECUTE authenticate · session-proof ) ----------->|
    +- T( EXECUTE … ) pipelined, optional ------------------>|
    |<---------- T( EXECUTE_RESPONSE authenticate: grant ) --+
    |                                                        |
    |               Session established                      |
    |                                                        |
    +- T( EXECUTE ) ---------------------------------------->|
    |<---------------------------------------- T( EXECUTE ) -+   either end
```

The binding's exchange (§4.0a) establishes the channel; `T( … )` is a frame in the channel's `DATA` messages (§4.0). **As soon as the channel is established the responder sends its first frame** (0.8.3.27) — not an EXECUTE, and not a response — whose root is its `hello` (§3.8) and whose `included` carries its `system/peer`, its `session-proof` (`role: "responder"`) and the signature over it. The initiator authenticates the responder from that frame (§4.7) before it identifies itself, then sends `authenticate` (§4.6) and MAY pipeline EXECUTEs behind it. The session is established when the responder accepts `authenticate`.

**The session is symmetric `[MUST]` (0.8.3.26).** Once established, either peer MAY send an EXECUTE. Which end dialed confers no authority. Every peer demultiplexes inbound frames by root type and, for a response, by the request it answers (§3.3); an EXECUTE at a peer that serves nothing is refused like any other (`404`, `403`, `501`). There is no third leg.

### 4.2 Pre-Authorization Rules

- **Before establishment the responder answers one frame: the session's first `authenticate`, if it arrives after the responder's first frame and within the size and nesting-depth bounds (0.8.3.26).** A frame is an `authenticate` when its `uri` and `operation` say so; a frame whose `uri` or `operation` cannot be read, or is not text, is not one. **Every other frame before establishment, and a `CLOSE` received before the `authenticate`, ends the session with no byte (§4.0), and the transport ends (0.8.3.42).** Among them: a frame past the size bound (§4.10(a), (g)) or the nesting-depth bound (§4.10(d)), whatever the frame, since both are judged before its `uri` and `operation` can be read; a frame whose root is an EXECUTE_RESPONSE; any frame received before the responder's first frame; and a frame that is not an `authenticate`, whatever cause of §4.7 or §4.11 it would also fail. **The `authenticate` the responder refuses** — for any §4.7 or §4.11 cause — is answered with §4.7's coded refusal, and the responder then closes as §4.0 closes a session: it sends `CLOSE`, then drains, discarding each transport message as it reads it and assembling no frame. The drain holds nothing, so §4.10(g) does not end it, and §4.10(f) does not end it; it ends at the initiator's `CLOSE`, at the transport's end, at a message §4.0 ends a session on, at the drain deadline (§4.0), or when §4.10(e) drops the session, and at nothing else. **Here the drain deadline is required:** the responder MUST end the refused session within a finite time it declares, the refusal's write and the `CLOSE`'s included; its value, and where it is counted from, no later than the responder's decision on the `authenticate`, are the responder's (§4.10). **What is pipelined behind the `authenticate` is judged after it:** the responder decides the `authenticate` before it acts on any byte past it, and until then holds no input past the unit its binding reads whole (§4.0) that carries the `authenticate`'s last byte. If it is accepted, what follows is a frame on the established session, answered as any frame there is, a size or depth refusal included (§4.11); if it is refused, what follows is discarded unanswered, never admitted.
- `system/protocol/connect` is pre-authorized on an established session: §3.2 is the authority — *"All EXECUTE requests MUST include `author` and `capability` — **except** requests targeting the connection path (§4)"*. A connect operation carries no `author` and no `capability` and is the session's own (§4.2a); the session already carries both peers' authenticated identities, and re-proving them on every keepalive is what this exemption exists to avoid.
- ⛔ **`ping` is an EXAMPLE here and is NOT a core operation `[MUST]` (0.8.2.30).** This document
  defines no `ping` operation: no params type, no result type, no manifest entry and no §9 floor row.
  It names `ping` only to illustrate the keepalive class, and **`EXTENSION-NETWORK` is its owner and
  its only definition.** The sentence above is therefore **conditional on implementing it** — a peer
  that implements `ping` on the connect path MUST serve it without `author`, `capability` or
  signature; **a core-profile peer that does not implement it is conformant.** A peer that does not
  implement it answers **`501 unsupported_operation`** (§6.2): the connect handler IS registered at
  this path and the named operation is not implemented, which is that row exactly. **`400
  invalid_request` is NOT conformant for this input** — it says the request was malformed, and a
  well-formed call to an unimplemented operation is not. *(0.8.2.30 — the illustrative `ping` was
  read as a core requirement, which is the only reading under which a peer that omits it is
  non-conformant. A peer that implements the operation and validates its params is
  not the outlier it looks like: serving the call without author or capability is what the rule
  above obliges.)*
- EXECUTE targeting this path MUST be accepted without `author` or `capability` fields.
- EXECUTE targeting any other path whose address passes §6.5's address gate (§4.7) without valid authentication MUST be rejected per §5.2a: a missing/unverifiable `author` or signature is auth-class **401**; an authenticated request lacking a covering capability is authz-class **403** (0.8.1 — this rule previously said a blanket 403, contradicting §4.4/§5.2a).
- **After establishment, a connect operation the state forbids is refused by §4.7's refusal order, step 3.** A second `authenticate` is **409 `connection_already_established`**; an implemented keepalive operation is **served**, per the second bullet.
- **The authenticate exchange delivers the granter's current grant for that identity under its current policy (0.8.3.26).** A granter MAY return a previously minted token only if it is unexpired, unrevoked, its issuance record is held (§5.1), grants the same scope, and was minted under the session's active format (§4.5a item 5). `connect:renew` (§4.4) delivers the same on a live session. The token it mints, at `authenticate` or `renew`, is recorded before the response is sent (§5.1, 0.8.3.34). **A token a fresh mint replaces is revoked `[MUST]` (0.8.3.38).** When the granter records a freshly minted handshake token for a remote identity (at `authenticate` or `renew`), it revokes (§5.1), in the same step, every handshake token it has recorded for that identity that is unexpired and unrevoked (0.8.3.41). Whether an earlier token's response was delivered does not matter. So a granter holds at most one live handshake token per remote identity. This holds at both ends of a handshake: a token the dialing peer delivers to the peer it dials (§4.4, *Both ends grant by one rule*) is a handshake token that peer holds.

Session state is per-session. Two peers MAY hold more than one session; each is independent and begins with its own channel exchange (§4.0a).

### 4.2a What a session carries

**A session carries frames `[MUST]` (0.8.3.27).** An EXECUTE on a session either targets `system/protocol/connect` with no `author` (the session's own operations), or carries `author`, `capability`, `audience` and a signature, and is verified on them (§5.2), whoever sent it. **A connect EXECUTE is sent with none of `author`, `capability`, `audience` and `expires_at` `[MUST]` (0.8.3.29)**, from every path that builds one, not only the keepalive; a receiver refuses one that carries any (§4.7 step 4).

- **A request whose `author` is the session's peer, on a session whose binding is secure** (§4.0, C-2), is protected by the channel: it cannot be replayed onto this session or another (§1.12 P-3), so it needs no `expires_at`.
- **Every other authored request is *unprotected*:** a **carried** request — one whose `author` is not the session's peer — and **any authored request on a session whose binding is not secure**. An unprotected request MUST carry `expires_at`, and is refused without one, **`400 invalid_request`** (§5.2's structure step). *The receiver knows its own binding, so this needs no field: a request the channel cannot protect protects itself.*
- **A carried request runs under its own `capability` and nothing else.** The carrying session's grant, the floor and the policy entry for the session's peer never apply to it; one with no `capability` is refused as §5.2 refuses any request without one. A peer that resolved authority through the session would lend the carrier's authority to the author — the confused deputy. **This rule is about *carried*, never about *unprotected*:** a request whose `author` is the session's peer runs under that session's grant on every binding, `plain` included.
- **Within its `expires_at` it may be presented again at its `audience`.** The core neither detects nor prevents this: **a core peer MUST NOT refuse a request because it repeats one it has answered `[MUST]` (0.8.3.42)**, and at-most-once is `EXTENSION-ONCE`'s. An operation whose repetition matters is written to be idempotent.

**The response to a carried request** returns on the session it arrived on, to its sender. The request's author receives it as the sender forwards it, or by `deliver_to`, and verifies it by its signature (§3.3). **An EXECUTE_RESPONSE answers a request its receiver sent**; one that fails §3.3's tests — no signature over its root by the peer asked, no `request`, or a `request` naming nothing outstanding — is discarded, and nothing is written back (§3.3).

**A resend is a new request `[MUST]` (0.8.3.27).** An author that sends a request again, after any answer or none, sends it under a **new `request_id`**, and so as new bytes. *Why:* a response names the envelope it answers (§3.3), not which arrival of it. Two arrivals of one envelope are named alike, so a party that kept an answer to the first (a `503 session_closing`, a refusal, a result) can write it onto the second, and its signature and `request` both verify. A new `request_id` gives the resend a hash no kept answer names. **A carrier cannot make a resend new**, since it cannot re-sign, so a carrier that presents the same bytes again cannot tell its presentations' answers apart (§1.12 *Not provided*).

**The core keeps no record of requests.** Replay of a request on its author's own session over a secure binding is the channel's to refuse (§4.0 C-2); replay of any other is bounded by its `expires_at` and its `audience` (§1.12 P-7).

### 4.3 URIs During Connection Setup

During connection setup, URIs are peer-relative (`"uri": "system/protocol/connect"`) because the remote peer's ID is not yet known. After connection is established, URIs MAY be either fully qualified or peer-relative (§1.4). Peer-relative URIs are implicitly scoped to the receiving peer. Fully qualified URIs are required only when referencing data belonging to another peer (e.g., cached remote data stored under that peer's id prefix).

### 4.4 Initial Capability Delivery

**The responder's first frame (0.8.3.26).** Its root is the responder's `hello` entity (§3.8), authored under ECFv1-SHA-256 (§4.5a item 1b); its `included` carries the responder's `system/peer`, its `session-proof` and the signature over that proof:

```cbor
; The responder's first frame
{
  "root": {
    "type": "system/protocol/connect/hello",
    "data": {
      "peer_id": "2KZFresponder...",
      "protocols": ["entity-core/1.0"],
      "timestamp": 1737900000000
    },
    "content_hash": h'00...'
  },
  "included": {
    h'00...': { "type": "system/peer", "data": { "public_key": h'...', "key_type": "ed25519" }, "content_hash": h'00...' },
    h'00...': { "type": "system/protocol/connect/session-proof",
                "data": { "role": "responder", "peer_id": "2KZFresponder...", "binding": h'...',
                          "channel": "ecs", "declarations": h'00...' },
                "content_hash": h'00...' },
    h'00...': { "type": "system/signature",
                "data": { "target": h'00...', "signer": h'00...', "signature": h'...' },
                "content_hash": h'00...' }
  }
}
```

It answers no request and receives no response. A negotiation failure is the responder's refusal of `authenticate` (§4.6 step 0), coded and explicit.

**Authenticate response:** The initial capability is delivered in the EXECUTE_RESPONSE to the authenticate operation:
- `result` is an entity of type `system/capability/grant`
- `result.data.token` contains the capability token content hash
- The token entity, granter identity, and capability signature are in the envelope's `included` map

**Normative wire example:**

```cbor
; Authenticate EXECUTE_RESPONSE envelope
{
  "root": {
    "type": "system/protocol/execute/response",
    "data": {
      "request_id": "abc-123",
      "status": 200,
      "result": {
        "type": "system/capability/grant",
        "data": {
          "token": h'00...'                    ; Hash of capability token entity
        },
        "content_hash": h'00...'
      },
      "request": h'00...'                      ; Name of the authenticate envelope answered (§3.3)
    },
    "content_hash": h'00...'
  },
  "included": {
    h'00...': {                                ; Capability token entity
      "type": "system/capability/token",
      "data": {
        "grants": [...],
        "granter": h'00...',                   ; Hash of granter identity
        "grantee": h'00...',                   ; Hash of grantee identity
        "created_at": 1737900000000
      },
      "content_hash": h'00...'
    },
    h'00...': {                                ; Granter's peer entity
      "type": "system/peer",
      "data": {                                ; peer_id is NOT a field (§3.5)
        "public_key": h'...',
        "key_type": "ed25519"
      },
      "content_hash": h'00...'
    },
    h'00...': {                                ; Signature on capability token
      "type": "system/signature",
      "data": {
        "target": h'00...',                    ; Capability token's content hash
        "signer": h'00...',                    ; Granter's identity hash
        "signature": h'...'
      },
      "content_hash": h'00...'
    },
    h'00...': {                                ; The response's own signature (§3.3)
      "type": "system/signature",
      "data": {
        "target": h'00...',                    ; The response root's content hash
        "signer": h'00...',                    ; The responder's identity hash
        "signature": h'...'
      },
      "content_hash": h'00...'
    }
  }
}
```

**Two signatures, and only one is the response's (0.8.3.27).** The caller accepts this response by the signature whose `target` is the response root (§3.3); the signature on the capability token is the token's, and decides nothing about the response.

**The `system/peer` entry above carries two fields and not three `[MUST]` (0.8.2.29).** §3.5 is the normative home: `peer_id` is not in this entity's hashable basis, and because a content hash covers the whole canonical encoding of `{type, data}`, it is therefore not a field. The example matters more than most: it is labelled normative, it is the shape an implementer copies, and the value it produces is `signature.signer`, a capability's `granter`/`grantee` and the `{peer_id_hex}` path segment all at once — so a third field here yields a second `content_hash` for one identity and fails §5.2's `signer == author` equality at connect, on a correct signature with a correct key. *(0.8.2.29 — this block carried the pre-v7.65 three-field shape. `0.8.2.15` corrected §4.5a item 1a and §4.6's `peer_entity` pseudocode for the same rule and stopped there.)*

Implementations SHOULD grant at least the following initial scope (the connecting peer depends on these capabilities being available):

```
grants: [
  { handlers:   {include: ["system/tree"]},
    resources:  {include: ["system/type/*", "system/handler/*"]},
    operations: {include: ["get"]} },
  { handlers:   {include: ["system/capability"]},
    resources:  {include: []},
    operations: {include: ["request"]} }
]
```

Implementations MAY grant additional scope beyond this minimum. The initial scope SHOULD be limited to read-only system operations unless the implementation has a specific reason to grant broader access. **`system/signature:keep` is not in the floor, and a `default` entry a specification recommends MUST NOT grant it (0.8.3.32).** Handler capability grants live at `system/capability/grants/*`, outside the initial scope.

Each grant is self-describing: `handlers` says which handler can be called, `resources` says which data paths can be accessed, `operations` says what can be done. Path dimensions (`handlers`, `resources`) use `system/capability/path-scope`; identifier dimensions (`operations`, `peers`) use `system/capability/id-scope`. Both scope types have the same `{include, exclude}` structure. The first grant authorizes reading type definitions and handler discovery information through the tree handler. The second grant authorizes requesting capabilities through the capability handler. The capability handler grant has empty `resources: {include: []}` because the handler does not access tree paths — it processes capability operations directly. Neither grant specifies `peers`, defaulting to local peer only.

**Policy-table consultation at authenticate-response.** When peer B's authenticate handler builds the initial capability grant for connecting peer A, it consults the `system/capability/policy/*` table (glob — all entries under the policy subtree) for any per-peer grants matching peer A's authenticated identity (exact-match-or-`default`-fallback per §6.2 baseline policy surface — v7.63 F8). The initial grant scope delivered to A is the **union** of the SHOULD floor above and the matched policy entry's grants. Implementations without a policy table populated for peer A deliver only the SHOULD floor.

**No-op when capability handler is not installed.** Policy-table consultation at handshake is conditional on the `system/capability` handler being registered on peer B. Peers that do not install the capability handler deliver only the SHOULD floor — the lookup is a no-op against an empty/absent table. The SHOULD floor itself is a core protocol contract independent of the capability extension; only the policy-additive layer depends on the handler. (Per §6.2 the capability handler is MUST, so this clause is a forward-compat statement; non-conformant peers that omit the handler deliver the floor and nothing else.)

**The two-trigger-point story.** Same evaluation source (the policy table) consulted at two trigger points — handshake (delivers per-peer grants up front) and `system/capability:request` (peer asks for additional/different/narrower grants at runtime). Single source of truth.

**Why handshake is `union` and runtime-request is `subset-validation` (opposite topology).** At authenticate-time, the peer-side authority is the SHOULD floor (a minimum) plus the policy entry (additive operator allowance) — initial grants build UP from nothing. At request-time, the caller already holds an authenticated cap (a maximum); the policy entry is a further constraint; the request payload narrows further still — runtime requests narrow DOWN from an existing cap. Same policy table, opposite assembly direction, by design.

**Worked example.** Peer A connects to peer B.

- SHOULD floor: read `system/type/*`, read `system/handler/*`, `system/capability:request`.
- B's policy table entry for A's hash: `[{handler: 'system/tree', operation: 'get'}]`.
- **Handshake delivers (union):** floor ∪ policy entry = floor + `tree:get`.
- Later, A calls `system/capability:request {grants: [{handler: 'system/tree', operation: 'put'}]}` on B.
- **Request evaluates (subset-validation per §6.2):** the request asks for `tree:put`. Caller's auth cap covers `floor + tree:get` — does NOT cover `tree:put`. Returns `403 scope_exceeds_authority`.
- A re-issues `request {grants: [{handler: 'system/tree', operation: 'get'}]}`.
- **Request evaluates:** the request asks for `tree:get`. Caller's auth cap covers it; policy entry covers it. Validation passes; handler mints a token covering `tree:get` and returns it.

**Both ends grant by one rule (0.8.3.26): floor ∪ the granter's policy entry for that identity.** `authenticate` MAY carry `grant` (§3.8), the initiator's capability for the responder, and the responder's grant to the initiator is the `authenticate` response. The floor is the granter's posture — empty for a peer that serves nothing — so a peer that serves nothing grants a peer it dials nothing because its floor is empty, not because it dialed. A serving peer that dials sends `grant` with at least its floor.

**A handshake mint's lifetime is its policy entry's `[MUST]` (0.8.3.26).** A token the handshake or `renew` mints under a policy entry — `default` included — carries that entry's `ttl_ms` (§5.6's rules, `0` included); with no `ttl_ms`, no `expires_at`. A token minted under a live entry that carries `expires_at` (§6.2 *Mints at a caller's request*) expires no later than the entry. **An entry that is expired, or whose `minted_under` is expired or revoked, still matches and grants nothing (§6.2); a token minted under it carries the entry's `ttl_ms` as above and is not bounded by the entry's `expires_at` (0.8.3.27).** A dead entry keeps its restrictions — it suppresses `default`, and its `ttl_ms` sets the token's lifetime — and loses its allowances: its `grants` contribute nothing, and its `expires_at`, which bounded what it granted, bounds nothing it no longer grants. What the floor alone grants is minted as above.

**`system/protocol/connect:renew` (0.8.3.26).** On an established session only, with no `author` and no `capability` — it is the session's own operation (§4.2a). It returns what the `authenticate` exchange would deliver now, and counts against §4.10(h).

### 4.5 Hello Defaults and Negotiation

If `hash_formats` is absent, defaults to `["ecfv1-sha256"]`. If `key_types` is absent, defaults to `["ed25519"]`.

**`protocols` names §8.4's identifiers, and has no absent arm (normative, 0.8.2.4).** The values intersected are the protocol version identifiers defined in §8.4 — today the single value `entity-core/1.0`. This is the one negotiated field whose vocabulary is not stated at the negotiation site, and a field that is read by nothing cannot reveal a wrong value: a peer advertising an identifier that resembles this document's *section* numbering rather than §8.4's protocol version is well-formed, silently non-interoperable, and undetectable until the intersection is first enforced.

Unlike `hash_formats` and `key_types`, `protocols` is **Required with no default**, so there is no floor to fall back to. A declaration carrying **no `protocols` field, or an empty list, MUST be rejected with `400 invalid_request`** — it is a malformed request, not a version incompatibility. `400 incompatible_protocol` (§4.7) is reserved for a **non-empty** set that does not intersect the responder's: that code tells the caller *"we compared and share nothing,"* and a caller that named no version cannot be told the comparison failed. The remedies differ — send the field versus change the version — and §4.7 exists so the code selects the remedy.

**Negotiation (0.8.3.26)** is computed from the two declarations: the responder's `hello`, in its first frame, and the initiator's `authenticate`. Each array field lists what the peer supports in preference order. The responder evaluates the declarations at `authenticate` (§4.6 step 0) and refuses one it cannot satisfy with the coded error (§4.7).

Two negotiation shapes apply, because the fields differ in whether they are **identity-bound**:

- **Single active value** (`hash_formats`). It is *not* identity-bound — either peer can produce output in any value it supports. The intersection is taken in the **initiator's** preference order and the **first match** becomes the **single active value for the session** (deterministic from the initiator's list). For `hash_formats` this active value is the session's **active `content_hash_format`**: both peers MUST author every entity transmitted on this session under it, and MUST NOT transmit an entity whose `content_hash_format` is outside the negotiated active value (§4.5a). An empty `hash_formats` intersection MUST be rejected with `400 incompatible_hash_format` (§4.7).
- **Accept-set** (`key_types`). A `key_type` **is** identity-bound: each peer signs with the fixed key its identity holds and cannot adopt another. `key_types` therefore advertises the set of `key_type`s a peer can **verify**, not a value to be collapsed to one. The negotiation requirement is **mutual verifiability**: each peer's own identity `key_type` MUST appear in the other peer's advertised `key_types` set. If either peer's own `key_type` is absent from the other's set, the responder MUST reject `authenticate` with `400 unsupported_key_type`. There is no single "session `key_type`"; each peer authors and signs under its own. A peer SHOULD advertise every `key_type` it can verify.

"Single active value" and "accept-set" are normative terms: every negotiated field is one or the other. A field is an accept-set iff it is identity-bound (tied to a fixed property of the peer's keypair that cannot be chosen per-session); otherwise it is a single active value. Future negotiation fields MUST be classified accordingly.

**The session binds the negotiation `[MUST]` (0.8.3.26; 0.8.3.27).** Each declaration is covered by its sender's session proof (§4.6 `declarations`), and whatever the binding itself negotiates is protected by the binding (§4.0 C-4) and bound into the binding value each proof signs (§4.6, §4.7). A negotiated value that bears on the session's confidentiality or integrity is therefore bound by construction, on every binding.

**Unsupported `key_type` reject point.** The responder refuses an unsupported `key_type` — the initiator's own, or a `key_types` accept-set that excludes the responder's — at `authenticate` step 0 (§4.6) with `400 unsupported_key_type`. The initiator, on the responder's first frame, ends the session if it cannot verify the responder's `key_type` (§4.7). Implementations MAY ALSO reject an unsupported `key_type` at a later surface (on `peer_id` decode, or on a `system/peer` entity received) as defense in depth.

| Field | Required | Default | Negotiation |
|-------|----------|---------|-------------|
| `protocols` | Yes | — | Intersection of the §8.4 protocol version identifiers (`entity-core/1.0`), must be non-empty. **Absent or empty is malformed — `400 invalid_request` (0.8.2.4)** |
| `hash_formats` | No | `["ecfv1-sha256"]` | **Single active value** — first match in initiator order; the session's active `content_hash_format` (§4.5a) |
| `key_types` | No | `["ed25519"]` | **Accept-set** — each peer's own `key_type` must be in the other's set (mutual verifiability); each peer signs with its own |

### 4.5a Authoring under the active `content_hash_format` (normative)

The `hash_formats` negotiation (§4.5) selects one **active `content_hash_format`** per connection. For the lifetime of that connection:

1. Every entity a peer authors **on the wire/identity surface** for transmission on this connection — the EXECUTE and EXECUTE_RESPONSE envelope framing, the capabilities it mints for this connection, and signatures — MUST be content-hashed under the active format. This is the surface where identity-equality (`grantee == author`, `signer == author`; §5.2) is evaluated; keeping it single-format per connection is what makes that equality byte-exact.

   **1a. Exception — the `system/peer` identity entity is pinned to the floor (normative, v7.77).** The identity entity a peer presents (§4.6's `peer_entity`) is authored under **ECFv1-SHA-256 (`0x00`) unconditionally** — on every connection, whatever the active format, and whatever the peer's home format. It is the one entity on this surface with **no author-chosen content**: its data is `{public_key, key_type}` (§3.5 — `peer_id` is **not** in the hashable basis), wholly recoverable from the public peer-id, so every consumer *derives* its hash rather than fetching it — a `[derive-to-meet]` value by `SPECIFICATION-FORMAT` §8.4.6 (`entity-system-architecture`)'s test. Pinning it does not weaken this item's purpose, it **over-satisfies** it: the identity hash becomes the same bytes on every connection in the network rather than merely within one, so `signature.signer`, cap `grantee`/`granter`, and the `{peer_id_hex}` path segment are **one value** instead of two that coincide only while the active format happens to be the floor. This is the single exception to §1.2's "a peer's persistent state is uniformly its home format" — a non-floor-home peer stores its own `system/peer` entity at its floor hash, and nothing else changes.

   **1b. The responder's first frame and `authenticate` cross before a format is negotiated, and are encoded under ECFv1-SHA-256 for the same reason (0.8.3.26).**

   **The exception reaches item 2 and §4.5's transmission prohibition as well `[MUST]` (0.8.2.29).** Item 2 and §4.5 forbid transmitting an entity whose `content_hash_format` lies outside the connection's negotiated active value. A floor-authored `system/peer` entity on a non-floor connection is exactly that shape, and the handshake requires sending it — so read without this sentence the pin makes every non-floor connection unestablishable. The identity entity is exempt from the transmission prohibition **on every connection**, and it is the only entity that is. Nothing else in `included` gains an exemption.

   **"Every consumer derives its hash" is a property, NOT a prohibition on fetching `[MUST]` (0.8.2.29).** The clause states why this entity is `[derive-to-meet]` — its content is recoverable, so pinning its format costs nothing — and it does **not** forbid obtaining the entity from `envelope.included` or from the content store. §5.5's verification algorithm resolves `included[current.data.grantee]` and is conformant; §3.5's pre-v7.65 chains remain verifiable as that section says. A verifier that refuses to look up an identity entity because item 1a said *derives* would reject every legacy chain and every conformant envelope that carries one — which the clause neither says nor implies. *(0.8.2.29 — the sentence is rule-shaped and sits in a normative numbered item, so it read as an obligation. What it constrains is the FORMAT the value is derived under, never the ROUTE by which the entity is obtained.)*
2. A peer MUST NOT author a **wire/identity-surface** entity under a format outside the negotiated active value. **Content entities** (handler-produced results, stored data, tree nodes, async-delivery and subscription-notification bodies) are NOT required to be re-authored under the active format — they carry their own home-format (§1.2) `content_hash` and travel self-describing; the receiver validates them by their declared format byte. When the sender's home format differs from the connection active format, such content does not converge with the receiver's same-logical-input content (the §1.2 / §1.5 two-address-space case); this is expected, not an error.
3. **Relay carve-out.** An entity a peer *received earlier* under a different format and is merely *relaying* by reference follows §1.8 fidelity — it is forwarded as its original bytes, never re-authored. Relaying such a reference *across a connection whose active format differs* is the cross-content-address-space case, out of v1 scope per §1.5 (a translator handler's concern, not core's).
4. Consequently, **within a single connection there is exactly one `content_hash_format` in play** for authored traffic, and identity-equality comparisons (`grantee == author`, `signer == author`; §5.2) remain correct as byte-wise hash equality (§5.3). A peer MUST NOT re-derive a *received* identity's `content_hash` under a different (e.g. its own preferred) format in order to construct a reference to that identity — doing so manufactures a second form and breaks the equality (§1.8). **With item 1a in force this holds across connections, not only within one:** an identity reference derived at the floor and one read off the wire are the same bytes, so the prohibition and the derivation can no longer disagree. An implementation that derives an identity hash for a path segment and compares an authored identity hash for an equality check is using **one** function, and that is the conformant shape — two functions is the defect item 1a exists to prevent.
5. **Cap chains do not cross format boundaries in v1.** A cap chain has a self-consistent `content_hash_format` (§5.5 freeze). Combined with item 2, a chain authored under format X cannot be transmitted on a connection whose active format is Y ≠ X. A peer that mints persistent caps under its home format and then connects to a peer that negotiates a *different* active format MUST mint **fresh** chains under the connection's active format for that peer — a persistent-cap cache does not traverse a format downgrade.

Two peers whose `hash_formats` sets are **disjoint** cannot establish a connection (empty intersection → reject, §4.7). A peer that wishes to interoperate broadly SHOULD advertise every format it supports. The active format is a **property of the connection**, not of a peer: a peer that prefers SHA-384 negotiates **down** to SHA-256 with a SHA-256-only peer and authors SHA-256 on that connection.

### 4.6 Session Proofs and Authenticate

**A session proof (0.8.3.26; `channel` and `declarations` 0.8.3.27)** is a `system/protocol/connect/session-proof` entity (§3.8) signed by its peer's identity key over its content hash:

```
proof = Entity {
  type: "system/protocol/connect/session-proof",
  data: { role, peer_id, binding, channel, declarations }
}
; role          "initiator" or "responder"
; binding       the channel's binding value (§4.0)
; channel       the registered name of the binding the session runs on (§4.0a)
; declarations  content_hash of the declaration the proof is sent with:
;               the responder's hello, or the initiator's authenticate params
proof_hash = content_hash(proof)

; peer_id is NOT in system/peer's hashable basis (§3.5), so content_hash(peer_entity)
; is invariant under wire-form peer_id choice (§3.5, §4.5a item 1a).
peer_entity = Entity { type: "system/peer", data: { public_key, key_type } }
peer_hash   = content_hash(peer_entity)

signature_entity = Entity {
  type: "system/signature",
  data: { target: proof_hash, signer: peer_hash,
          signature: sign(private_key, proof_hash) }
}

envelope.included[peer_hash] = peer_entity
envelope.included[proof_hash] = proof
envelope.included[signature_entity.content_hash] = signature_entity
```

A proof cannot be reflected (`role`), replayed on another connection (`binding`), claimed by another key (`peer_id`), carried to another binding (`channel`), or attached to another declaration (`declarations`). **The proof covers the declarations `[MUST]` (0.8.3.27):** `declarations` is computed as the proof's own hash is (§4.5a), so the declarations — `protocols`, `hash_formats`, `key_types`, `skew_ms` and every other member — cannot be altered undetected on any binding, secure or not. `channel` makes the signature name the protocol its binding value came from, so it does not rest on two bindings' values never colliding. **A proof is valid only on the connection whose binding value it signs** — a binding value may be computable from wire bytes, so it is not a secret. **Freshness of the exchange is the binding value** (§4.0, C-0).

**`authenticate`.** Having authenticated the responder (§4.7), the initiator sends `authenticate` — an EXECUTE on `system/protocol/connect` with no `author` and no `capability`, params the `authenticate` entity (§3.8), `included` its `system/peer`, its `session-proof` (`role: "initiator"`) and the signature — and MAY pipeline EXECUTEs behind it. The responder MUST perform these checks in order:

0. **Declarations** — `protocols` absent or empty → **400 `invalid_request`**; none in common → **400 `incompatible_protocol`**; no common hash format → **400 `incompatible_hash_format`**; a key type either side cannot verify, including `authenticate.key_type` itself → **400 `unsupported_key_type`** (§4.5; §4.7 steps 4–7 order them).
1. **Session binding** — `included` carries **exactly one** `session-proof` (0.8.3.27: a verifier that picks one of several has let the sender choose which proof is checked); its `role` is `"initiator"`, its `peer_id` is `authenticate.peer_id`, its `binding` is the responder's own binding value, its `channel` names the binding this session runs on, and its `declarations` is the content hash of the `authenticate` entity carried as the EXECUTE's params (§3.8); else **401 `authentication_failed`**. A proof with no `channel` or no `declarations` fails this step, on every binding (0.8.3.27).
2. **Proof of possession** — a `system/signature` in `included` whose `target` is the proof's content hash, whose `signer` is the content hash of the identity built from `{public_key, key_type}`, and which verifies against `authenticate.public_key` — `signature_verifies` (§5.2): any such signature that verifies satisfies the step (0.8.3.30). An **absent** signature and an **invalid** one are both **401 `authentication_failed`**.
3. **Identity binding.** `authenticate.peer_id` is the peer-id derived from `authenticate.public_key` (per the §1.5 / §7.4 construction, in the `key_type`'s canonical form); else **401 `identity_mismatch`**. (Without this, step 2 proves possession of *some* private key but not the key for the identity the caller claims — grants resolve by `remote_peer_id`, so an unbound proof lets a caller act under another peer's identity.)

   **A `peer_id` in a form §1.5 does not admit never reaches this step `[MUST]` (0.8.3.21).** It is refused `400 unsupported_key_type`, ordered with the key types (§4.7 step 7), and it carries §4.11's frame obligation. This step therefore derives and compares in the one form, and `401 identity_mismatch` means only that the peer-id names different key material.

Success returns the grant (§4.4) and establishes the session.

**The numbering is a normative order (0.8.2.4).** For an input that fails more than one step the responder MUST emit the code of the lowest-numbered failing step. An implementation MAY perform the underlying work in any order — the constraint is on the emitted `(status, code)`, not on the internal sequence.

**Connection-auth is the authentication boundary (status).** Steps 1–3 are **authentication** failures and MUST be reported with status **401**; the responder MUST emit the coded `401` EXECUTE_RESPONSE **before** it closes as §4.2 says (a bare close is indistinguishable from a network fault). After establishment, verification of authenticated EXECUTEs (`verify_request`, §5.2) is **authorization**: a `DENY` is reported with **403**. `401` is also every request-time authentication failure (§5.2 step 2, §5.2a), and `unresolvable_grantee` at the chain (§3.6 / §5.5) (0.8.3.29).

**Hardening (SHOULD).** The responder SHOULD recompute each entity's content hash from its `{type, data}` before using it as a signature target, rather than trusting the wire-supplied `content_hash` (consistent with §5.2 validate-before-trust), and SHOULD validate `public_key` length against `key_type` up front. `timestamp` in either declaration is required (§3.8) and informational: a peer MUST NOT refuse a declaration for its value, including for clock skew, and it is not an anti-replay input. A second `authenticate` on an established session is **409 `connection_already_established`**.

### 4.7 Connection Error Codes

**The initiator authenticates the responder before it identifies itself `[MUST]` (0.8.3.26).** On the responder's first frame the initiator checks, in order: the root is a `hello`; the frame's `included` carries exactly one `session-proof` (0.8.3.27); the proof's `peer_id` is the peer it dialed; some `system/peer` in `included` whose content hash is the floor hash of its own `{public_key, key_type}` (§4.5a item 1a) has `peer_id_of` (§7.4) equal to it and a `key_type` the initiator can verify, and a signature in `included` over the proof, whose `signer` is that entity's content hash, verifies against that entity's key (`signature_verifies`, §5.2) — **the three hold of one candidate, and the frame passes if any candidate satisfies all three** (0.8.3.30); the proof's `role` is `"responder"`, its `binding` is the initiator's own binding value, its `channel` names the binding the initiator dialed, and its `declarations` is the content hash of the `hello` it arrived with (0.8.3.27); the hello's `peer_id` equals the proof's and is canonical (`is_canonical_peer_id`, §5.2), and the hello carries every member §3.8 declares without `optional: true`. **Any failure ends the session with no byte** (§4.2): the initiator is answering no request. **The candidate is the identity entity (0.8.3.30).** A `system/peer` with a further data member derives the same `peer_id` under another content hash and is not the identity entity (§3.5, §4.5a item 1a), so at most one candidate per key satisfies the check, and the session records that one as its peer's identity (§5.2, *what a check verified is what its caller uses*). This constrains which entity counts, never the route by which it is obtained. Two clauses each satisfied by a different candidate do not pass: an identity that derives and a signature that verifies by another entity is not a proof.

**A dial names a peer.** A dial by address alone is a **discovery dial**: it authenticates *a* key, not one the caller chose. An implementation never makes one implicitly; on one, it sends nothing after the exchange until its caller has accepted the received `peer_id` (trust on first use, as SSH's `known_hosts`).

This table is a **normative MUST-emit contract** for the responder's refusal of `authenticate` and of connect operations: clients key error handling off `result.data.code`, so the code and status for each failure are fixed across implementations (an impl that collapses several of these to one code, or returns a different status, is non-conformant).

**Precedence (0.8.2.1).** For connection failures this table is authoritative for the `(status, code)` pair. §4.6's per-step text is authoritative for *which* failure a given input is; §4.2, §5.2a and §6.12 are cross-references and MUST NOT be read as independent registries.

**Refusal order across rows `[MUST]` (0.8.3.5).** An input that fails more than one row is refused by the **first** failure in this order — the order in which the responder can know each fact. Before establishment it applies only to the frame §4.2 answers:

1. **Pre-admission** — every §4.11 cause, including `non_canonical_ecf`; and an entity whose `content_hash` names a format the responder does not support, `400 unsupported_content_hash_format` (§1.2).
1a. **Member types** (§5.2's first step, here too `[MUST]` (0.8.3.29)) — a member of the EXECUTE's `data` that does not have its declared type (§3.2), typed to the depth §5.2 states: `400 invalid_request`. No later step can read a member it cannot type, and every EXECUTE path shares this one rule. An operation name absent or not a text string is refused here. **Before establishment, the `authenticate` §4.2 answers has every member but its `uri` and `operation` judged here, and one refused here is refused as this section refuses an `authenticate`.**
2. **Operation** — a well-formed connect operation the responder does not implement: **`501 unsupported_operation`** (§3.3, §4.2), on an established session. Before establishment §4.2 governs.
3. **Session state** — an implemented operation the state forbids: `409 connection_already_established` (a second `authenticate`). An operation refused by state has the fields of its parameters (step 4) **not evaluated**; the EXECUTE's own members, `params` among them, are typed at step 1a (0.8.3.29).
4. **Structure** — a field the operation's params type declares (§3.8) without `optional: true` absent, or any declared field not of its declared type: `400 invalid_request`. **§3.8's declarations define membership and the members named here are illustrative; the connect handler owes this step at every type-conformance level (§2.11) (0.8.3.22).** Members include `protocols` absent or empty (§4.5), `timestamp` absent or not an unsigned integer, an absent `peer_id`, a `peer_id` that `decode_peer_id` (§7.4) cannot decode — a value that decodes in a form §1.5 does not admit, including a wrong digest length, is step 7 (0.8.3.25) — and an `authenticate` authored under a supported format other than the floor (§4.5a item 1b). **A connect EXECUTE carries none of `author`, `capability`, `audience` and `expires_at` `[MUST]` (0.8.3.29):** any of them is `400 invalid_request` at this step. Each binds a request to an author, and a connect operation has no author and no signature, so on one they are claims nobody signed; honouring one and ignoring it answer one input two ways. Because this step follows steps 2 and 3, an unimplemented operation is still `501` and a second `authenticate` still `409`, whatever these members hold. The sender's half is §4.2a's. A field that decodes but names a value the protocol version does not allocate — a key type, a hash-format identifier — is not structure; it is step 6 or 7.
5. **`protocols`** — a non-empty set that does not intersect: `400 incompatible_protocol`. Every other declared field is defined by the protocol version, so it is evaluated only once a version is shared.
6. **`hash_formats`** — an empty intersection: `400 incompatible_hash_format`.
7. **Key types** — `400 unsupported_key_type`: the key type `authenticate.peer_id` encodes, and the `key_types` accept-set (§4.5 mutual verifiability). A `peer_id` in a form §1.5 does not admit is a key-type fact and is refused here, with the same code (§1.5, 0.8.3.21).

Steps 4–7 are §4.6 step 0; `authenticate` then runs §4.6 steps 1–3. **Steps 6 and 7 are ordered although neither depends on the other (0.8.3.10)**, so that two conformant responders never answer one input with two codes. **A conformance check asserting a negotiation row — rather than this order — MUST present a declaration that fails that dimension only.**

| Failure | result.data.code | Status |
|---------|------------|--------|
| Non-empty `protocols` set that does not intersect the responder's (§4.5) | `incompatible_protocol` | 400 |
| No common hash formats | `incompatible_hash_format` | 400 |
| Unsupported / unknown key type, **including a `key_types` accept-set that excludes the responder's own** (§4.5 mutual verifiability) | `unsupported_key_type` | 400 |
| Unsupported `content_hash_format` — **§1.2 ingest dispatch, not a handshake step** | `unsupported_content_hash_format` | 400 |
| Session binding, or absent or invalid proof signature (§4.6 steps 1–2) | `authentication_failed` | 401 |
| `peer_id` not derived from `public_key` (§4.6 step 3) | `identity_mismatch` | 401 |
| A second `authenticate` on an established session | `connection_already_established` | 409 |
| **Unimplemented connect operation** — a well-formed operation name the responder does not implement, on an established session (§4.2, §3.3 501 row; 0.8.3.10; scoped 0.8.3.27) | `unsupported_operation` | **501** |
| **Non-canonical ECF — bytes that DO decode as CBOR and are not canonical** (0.8.2.27; §1.11 boundary, `ENTITY-CBOR-ENCODING.md` §9.2) | `non_canonical_ecf` | 400 |

The responder MUST emit the coded error EXECUTE_RESPONSE before any close it chooses on any of the above (§4.6 status boundary): on an established session, and before establishment to the frame §4.2 answers. §4.2 governs every other frame before establishment. This orders the response before a close; it obliges no close (0.8.3.42). A refusal on an established session (`409`, `501`) ends nothing.

**Retired (0.8.3.26): `invalid_nonce` and `connection_sequence_error`.** The channel's binding value (§4.0), which each session proof signs, replaces the issued nonce, and what is answered before establishment is §4.2's. Implementations MUST NOT emit either.

**Retired (0.8.3.27): `not_session_author`.** A session carries requests its peer did not author, each verified on its own signature, `audience`, `expires_at` and capability (§4.2a). Implementations MUST NOT emit it; an EXECUTE with no `author` outside the connect path is `401 authentication_failed` at the signature step (§5.2a).

**`non_canonical_ecf` names a CLASS, and the tag-policy rule is one member of it `[MUST]` (0.8.2.27).** §1.11 forbids admitting any byte sequence at the boundary that is not canonical ECF. Every input in that class takes the **same remedy** — *re-encode canonically* — which is why it takes one code, and why minting a second for any member would be the synonym this table forbids. Members include a CBOR major-type-6 item in a data-field position (`ENTITY-CBOR-ENCODING.md` §6.3, which is the detection rule for that member and not the definition of the code), an indefinite-length item, a non-minimal integer encoding, map keys out of §1.3 order, duplicate map keys, invalid UTF-8 in a text string, `undefined`, and an unassigned simple value (0.8.3.24; the line against `invalid_request` is RFC 8949 well-formedness, below).

**The tag member's scope is ANY NESTING DEPTH, and `ENTITY-CBOR-ENCODING.md` §6.3 is its sole authority `[MUST]` (0.8.2.29).** *"In a data-field position"* is §6.3's own shorthand and §6.3's next sentence defines it: **any** major-type-6 item appearing anywhere within an entity's `data` field — top level of `data`, inside nested arrays or maps at any depth, and inside the `data` of any `included` entity. **Tag 55799 is a member like any other**: §6.3 permits it as a file-format marker and forbids it in wire protocol messages, so a frame wrapping a whole `data` value in it is refused. **A tag outside `data` — in the envelope, in an entity wrapper, or wrapping the whole frame — is the same member with the same code (0.8.3.23).** No restatement of this member anywhere may narrow that scope by carrying the shorthand without the definition; where a restatement and §6.3 differ, §6.3 governs. *(0.8.2.29 — every restatement of this member in this document carried the four-word shorthand and none carried the scope, so the narrow reading — a tag only at the top level of `data` — was available to an implementer who read the enumeration rather than the detection rule. This is the same shape as `0.8.2.28`'s missing enumeration row, inverted: there a home omitted a member, here the homes carried the member and dropped its bound.)*

⛔ **The two exclusions ruled in 0.8.2.24 and 0.8.2.26 stand unchanged and are not reopened.** This code is **NOT** conformant on §4.11's **framing arm** — bytes that do not decode into CBOR at all are `400 invalid_request`, because *"your bytes are truncated"* is not *"re-encode."* It is **NOT** conformant for a **mis-keyed `included` entry** (§5.2a) — that encoding is canonical and what is false is the claim the key makes, so it is `400 hash_mismatch`. The three codes partition the input by the remedy each selects: malformed frame → `invalid_request`; decodes but not canonical → `non_canonical_ecf`; canonical but its claim about the content is false → `hash_mismatch`. **"Decodes" is RFC 8949 §3 well-formedness `[MUST]` (0.8.3.24).** Bytes that are not well-formed (RFC 8949 §3; `ENTITY-CBOR-ENCODING.md` §9.2 illustrates) are `invalid_request`. Bytes that are well-formed and not ECF are `non_canonical_ecf`: a tag, an indefinite length, a non-minimal head, a non-shortest float, a non-canonical NaN, keys out of order, **duplicate keys**, **invalid UTF-8 in a text string**, **`undefined`**, and any **unassigned simple value** (`ENTITY-CBOR-ENCODING.md` §9.2 carries the list).

*(0.8.2.27 — this code had **no row in this table at all**, while living in `ENTITY-CBOR-ENCODING` §6.3 and in §4.11's cause table, and this table declares itself the normative MUST-emit contract and the one an implementer reads when the input arrives. Worse, it was ours by one word: 0.8.2.24 and 0.8.2.26 correctly ruled the code off the framing and mis-keyed-`included` arms, and wrote that scope as "§6.3 defines that code for tag-policy violations **specifically**" — narrower than the remedy argument those revisions were themselves built on, and narrow enough to leave the class the code is named for with no code. The exclusions were the ruling; "specifically" was the instrument, and it excluded more than the argument did.)* `invalid_signature` (the pre-v7.61 spelling for the step-2 failure) is superseded by `authentication_failed`; impls emitting `invalid_signature` for a connect-auth signature failure should migrate.

**`invalid_request` — the generic malformed-request code (normative, 0.8.2.4; scope widened 0.8.2.25).** A frame the responder cannot act on as a request is refused **`400 invalid_request`**. Two populations carry it:

- **A well-formed frame whose *content* the responder cannot act on** — a connect operation name that is absent or not a text string, a missing or empty required negotiation field (§4.5), an EXECUTE naming a foreign namespace (§1.4).
- **A frame that never becomes an Envelope at all `[MUST]` (0.8.2.25; scoped 0.8.2.26)** — un-parseable bytes, a truncated frame (the transport ending mid-frame; a frame cut by a `CLOSE` is §4.0's), or a length prefix that never completes — and a frame whose root entity is neither EXECUTE nor EXECUTE_RESPONSE (§3.3). These are **pre-admission refusals** and §4.11 governs their emission. **Bytes that DO decode as CBOR but are not canonical ECF are not this arm**: that is the `400 non_canonical_ecf` refusal rowed above, a pre-admission refusal under its own row of §4.11's table (0.8.2.26; scope corrected to the class 0.8.2.27). A CBOR tag in a data-field position (`ENTITY-CBOR-ENCODING.md` §6.3) is the named member of that class, not its boundary.

It is the complement of the coded failures above: those name *what specifically went wrong* in a handshake the responder understood; this names a request it could not take as one. Extension specifications use this code for the same class and MUST NOT mint a synonym.

*(0.8.2.25 — this paragraph opened "**a well-formed frame**", which excluded the framing population it is now the code for: bytes that do not decode are not a well-formed frame, so the code's own defining home did not reach the arm §4.11 assigns it. The sentence shares no vocabulary with "un-parseable CBOR", so a literal search for the arm returns it nowhere — the widening was found by enumerating the code's homes **by subject**.)*

**A state conflict is 409; an unimplemented operation is 501 (0.8.2.4; code corrected 0.8.3.10).** A second `authenticate` is an operation the responder implements, refused because of session state. An unimplemented connect operation on an established session is not malformed: the connect handler is registered at this path and the named operation is not implemented, which is §3.3's 501 row (§4.2, 0.8.2.30). Before establishment §4.2 governs.

**The `unsupported_content_hash_format` row's surface is ingest, not the handshake.** It is the §1.2 format-dispatch refusal, reachable on any frame carrying an unallocated format code, and listed here because it can be observed on a session. A conformance check MUST NOT treat it as a handshake obligation. **The one format rule on the connect path is §4.5a items 1a and 1b**: the responder's first frame and `authenticate` are authored under the floor, ECFv1-SHA-256 (`0x00`). An `authenticate` in a format the responder does not support is this row at step 1; one in a supported non-floor format is `400 invalid_request` at step 4.

**Retired: `incompatible_key_type`.** The row reading *"no common key types"* described an intersection model §4.5 no longer uses. `key_types` is an **accept-set** governed by mutual verifiability, not a value collapsed by intersection, so there is no "common key type" to fail to find; the failure is that a peer cannot verify the algorithm the other's identity is bound to, which is `unsupported_key_type`. Implementations MUST NOT emit `incompatible_key_type`.

**Implementations MUST NOT emit `connection_required` or `handshake_failed`** — both are minted codes in no spec code set, on the `incompatible_key_type` and `invalid_signature` precedent above.

**Address is evaluated before authentication `[MUST]` (0.8.2.6; 0.8.3.25).** On an established session an EXECUTE's address is evaluated after its members type (§5.2's order) and before `verify_request` (§6.5), so a request that fails both the address and verification is `400`, never `401` or `403`:

| EXECUTE on an established session | `result.data.code` | Status |
|---|---|---|
| `system/protocol/connect` | this table's rows | — |
| **Member types, before the address** — a member of the EXECUTE's `data` that does not have its declared type (§3.2), `uri`, `operation`, `audience` and `deliver_to` included (§5.2's order; 0.8.3.27) | `invalid_request` | 400 |
| **Path that, canonicalized (§1.4), fails `validate_absolute_path` (§5.4)** (0.8.3.24) | **`invalid_path`** | **400** |
| **Foreign namespace**, or `audience` ≠ the local peer (0.8.3.26), or `author` present and `audience` absent (0.8.3.27) | **`invalid_request`** | **400** |
| **Structure** (§5.2's order, after the address) — an unprotected request with no `expires_at` (§4.2a) (0.8.3.27) | `invalid_request` | 400 |
| Own namespace, signature or capability fails | §5.2a | 401 / 403 |

A `401` directs the caller to authenticate and retry, and for an invalid path or a foreign address that retry cannot succeed — so the `401` names a remedy that does not exist. §6.5's address-gate note calls the address refusal *"a gate, not an ordering preference"*, and authentication state cannot change its answer.

### 4.8 Inbound frame processing concurrency

This specification defines the wire protocol and dispatch semantics from the caller's perspective. Without an explicit rule on whether implementations process incoming frames sequentially or concurrently with outbound dispatch initiated from handlers, an implementation may default to synchronous inline dispatch, producing a deadlock class on bidirectional symmetric P2P: each peer's serve task waits for its own handler to complete, the other side's response cannot be read, both sides time out. The fix is a normative concurrency invariant on the inbound-frame-processing layer.

**Implementations MUST support inbound frame processing concurrent with outbound dispatch initiated from handlers.** Specifically: while a handler is processing a frame received on a connection, the implementation MUST be able to read and dispatch additional frames received on that same connection, and the implementation MUST be able to send outbound EXECUTEs (including responses to those additional frames) without waiting for the original handler to complete.

This is a **correctness requirement, not a performance requirement.** It does not mandate any particular dispatch architecture — worker pools, per-frame goroutines, request-response multiplexing, async-task-per-frame are all valid. It does **forbid** architectures where inbound frame processing blocks on outbound dispatch on the same connection.

Implementations MAY bound concurrency via worker pools, semaphores, or back-pressure. Implementations MAY queue dispatched work. The requirement is that inbound frame processing not block on outbound dispatch from the same connection. Implementations MAY apply per-handler timeouts, per-connection concurrency caps, or any other resource-bounding strategy that does not violate the MUST above.

**Store-safety under concurrent dispatch (v7.75).** Because inbound frames may be processed concurrently (above) and handlers may dispatch concurrently (§6.11), a handler's reads and writes against the peer's content store and tree index occur concurrently with those of other in-flight requests. **Implementations MUST make the content store and tree index — including reference counts and any shared per-entity metadata (not only the entity map itself) — safe under concurrent access from per-request dispatch.** A peer whose store data-races under concurrent dispatch (e.g., an unsynchronized map mutated from multiple request threads) is non-conformant — a data race is a crash, and a crash is a §4.9 resilience violation. On a manually-memory-managed substrate this specifically includes the reference count used for content-store lifetime: an unsynchronized refcount decrement from concurrent dispatch is a use-after-free, i.e. the §4.9 no-crash class (0.8.1) — invisible on a GC/ARC substrate, so easy to miss. The synchronization mechanism is impl-defined (serialize behind a single writer, reader-writer lock, sharded locks, single-writer actor/mailbox, or a natively concurrent store); a single-threaded or cooperative-async runtime that never touches the store from two threads satisfies this trivially.

**Composition with other invariants.** This invariant is the connection-level analog of the version-transcription-writer enumeration pattern (EXTENSION-REVISION.md §4.4.4 v3.2) and the cross-peer chain-construction registry (ENTITY-CORE-PROTOCOL.md §5.8 v7.46) — all three close gaps where the protocol's silence on a structural property allowed a buggy choice. The fix shape is identical: state the invariant once, normatively, with clear boundaries on what does and does not count.

### 4.9 Resilience under sustained load (v7.75)

§4.8 makes inbound/outbound concurrency a correctness requirement and lets implementations bound concurrency by any mechanism (worker pools, semaphores, back-pressure, queues). It does not say what MUST happen when offered load exceeds what the peer can serve. That silence lets a peer pass the entire functional conformance suite and still **fall over** under sustained concurrent load. A substrate is something other peers build on *because it stays up*; staying up under load is therefore a normative property of the substrate, not an optimization.

**Under sustained concurrent load and connection churn, a conformant peer MUST:**

- **(a) Stay responsive** — continue to accept, process, and respond to the requests it admits; it MUST NOT deadlock, livelock, or stop making progress.
- **(b) Bound its resource use** — memory, file descriptors, threads/tasks, and connections MUST NOT grow without bound under sustained load or under repeated connect→request→close churn. A per-request or per-connection resource leak is non-conformant.
- **(c) Deliver or signal — never silently drop.** For every request the peer admits, it MUST either complete it and respond, or emit an explicit failure signal (an error response, a back-pressure/refusal status, or a connection close carrying a coded error per §4.7/§6.12). Admitting a request and discarding it with no response and no error is non-conformant. *This is the sharpest single requirement in this section: an always-there substrate that loses work without a trace cannot be retried against, because the caller does not know what was lost.*
- **(d) Not crash** — overload MUST NOT terminate the peer process or leave a handler thread/task panicked-and-unrecovered. A store data race (§4.8) is a crash for the purpose of this clause.
- **(e) Recover** — when offered load subsides, the peer MUST return to normal latency and throughput without operator intervention (no permanent degradation, no wedged state).

**The mechanism is impl-defined and unconstrained**, exactly as in §4.8: an implementation MAY shed load (refuse with a coded error before admitting), apply back-pressure (block or slow the producer), bound a queue (and refuse over the bound), or scale workers — any strategy that produces outcomes (a)–(e). What it MUST NOT do is admit unbounded work, drop admitted work silently, leak per-request resources, or crash.

**This is an outcome contract, not a performance bar.** It says nothing about absolute throughput or latency, which are language- and deployment-dependent. A slow peer that degrades gracefully — slows down, sheds with a coded refusal, recovers when load drops — is conformant; a fast peer that drops silently or crashes is not. Conformance is verified by ratio/invariant probes (no latency runaway, no unbounded resource growth, no silent loss, no crash, recovery after load subsides), per-language-fair, not by cross-language absolute numbers. These outcomes are exercised by GUIDE-CONFORMANCE §7b T2.1 (sustained load) and T2.2 (connection churn), which run under the `concurrency` category — so a conformant §6.11 peer that holds (a)–(e) needs no additional category to be gated against §4.9.

### 4.10 Resource bounds and admission control (v7.75)

§4.9 keeps a peer up under the load it admits; this section governs what it admits. An unbounded substrate is a self-DoS surface — a single oversized envelope can exhaust memory and a deeply-nested capability chain can exhaust CPU on signature verification. The protocol is deliberately silent on *what* the limit values are (language- and deployment-dependent) but **not** on the requirement to *have* and *enforce* finite bounds and to reject over-limit input cleanly. **(a), (b), (d), (e)–(h) and (i) are MUSTs.** Gated by the validate-peer `resource_bounds` category.

- **(a) Maximum inbound envelope/payload size (MUST).** The peer MUST reject an inbound EXECUTE whose wire size exceeds its configured maximum with `413 payload_too_large`, before fully buffering or decoding it where the transport allows. The default maximum MUST be finite (an unbounded/absent default is non-conformant). This is **allocation-safety** — an unbounded payload forcing unbounded allocation is the same no-crash class as §4.9, not merely "DoS hygiene." *Emission shape*: on an established session this is a **pre-admission refusal** and **§4.11 governs it `[MUST]` (0.8.2.25)**; before establishment §4.2 governs. Where §4.11 governs, the peer MUST emit a signed `413` EXECUTE_RESPONSE, which carries no `request` because the frame was never decoded (§3.3; 0.8.3.27), as a **best-effort coded frame**; whether it closes afterwards is its own choice. *(0.8.2.25 — this read "SHOULD … and otherwise **MAY** close the connection after a best-effort coded frame", which made the easiest member of the class the only permissive one: the over-size condition is detected at the length prefix, with the connection intact and nothing spent. It also contradicted this section's own "Rejection is clean, not collapse" paragraph four sentences below, whose "MUST NOT … degrade service to **in-flight requests**" a close on a multiplexed connection violates by definition.)*
- **(b) Maximum capability-chain depth (MUST).** Capability-chain verification (§5.5) costs O(depth) signature verifications; the peer MUST reject a presented chain exceeding its configured maximum depth with **`400 chain_depth_exceeded`** rather than walking an attacker-controlled chain unboundedly. The default maximum MUST be finite. The status is **400, not 403** — a too-deep chain is a client-correctable *structural excess*, not an authorization denial; using 403 would conflate "too deep" with "you lack the capability" and the caller could not distinguish them. **Disambiguation (0.8.1, §4a Ruling 3):** this `chain_depth_exceeded` (400) is the **capability**-chain depth limit and is distinct from the **continuation** causal-depth brake, which suspends with `bounds_exceeded` (429, §5.9 / EXTENSION-CONTINUATION §3.9). Two mechanisms, two reason codes — they MUST NOT share a reason string.
- **(d) Maximum received nesting depth (MUST) (0.8.3.24).** A peer MUST enforce a finite, declared bound on the nesting depth of a received frame, and MUST enforce it **at or before every walk of the received bytes** — the decode, the canonical-form check (§1.11, `ENTITY-CBOR-ENCODING.md` §9.2), and any other — so that no walk's cost or stack depth is chosen by the sender. Depth counts each array, map and tag head, the outermost item being depth 1. A frame exceeding the bound is refused **`400 invalid_request`**: the frame may be well-formed, but the responder cannot act on it as a request (§4.7). On an established session it is a **pre-admission refusal** and §4.11 governs its emission; before establishment §4.2 governs. The frame was not decoded, so the refusal carries no `request` (0.8.3.27) and is a best-effort coded frame. A crash on a deep frame was already non-conformant (§4.9, and *"MUST NOT crash"* below); this item declares the bound that makes the obligation checkable at the boundary where the canonical check walks the raw bytes.
- **(e)–(h) Pre-authentication bounds (MUST, each finite and declared; past each, close with no byte) (0.8.3.26).** (e) concurrent sessions whose initiator is not yet authenticated (SHOULD drop the oldest or a random one as the bound nears); (f) time from accept to the session's first `authenticate` (§4.2; RECOMMENDED 10 s); (g) bytes received before establishment, **counting every byte of the session's input from its first, the channel binding's own exchange included** (0.8.3.27; RECOMMENDED 64 KiB, which covers every registered binding's exchange), so that the bound means the same to a responder under every binding, and counting through the last byte of the session's first `authenticate` and the protection that follows it in the unit its binding reads whole (§4.0), and none of the bytes that unit carries after it (§4.2); (h) handshakes begun per second, SHOULD also per source. `connect:renew` counts against (h) and is refused **429 `rate_limited`** past it. There is no cookie exchange: every registered binding runs over a byte stream whose setup already proves the source address.
- **(i) A dialer's establishment is bounded (MUST) (0.8.3.42).** (f) bounds the responder; this bounds the initiator. The time from starting an establishment to a verified `authenticate` response (§4.7), every transport profile it tries, resolving the counterpart's address, the transport's connect and the channel binding's exchange included, MUST be finite and declared (RECOMMENDED 10 s). Past it the establishment fails, and every dispatch waiting on it fails with it: a dispatch that waited on another's establishment answers as it would had its own dial ended that way.
- **(c) Connection / handshake admission (SHOULD + external-layer carve-out).** A peer SHOULD bound concurrent connections and refuse over-bound connections cleanly (`503 too_many_connections` or a connection close). This is **not a MUST**: connection admission is commonly owned by the layer below the peer (systemd socket limits, a reverse proxy, the OS fd limit), so a peer MAY rely on an external admission layer rather than self-limiting. Per-source rate-limiting is out of scope (firewall/proxy territory). The `resource_bounds` gate scores (c) as a non-failing WARN.

**Values are informative recommended defaults, not normative constants.** The contract is "enforce a finite *declared* bound and reject over-limit cleanly while continuing to serve" — never "pick this number." A deployment MAY raise, lower, or widen the bounds and stay conformant. Naming defaults (16 MiB / 64) serves only generator consistency and gives the gate a concrete over-limit input.

| Bound | Recommended default (non-normative) |
|---|---|
| Max inbound envelope/payload size (a) | 16 MiB |
| Max capability-chain depth (b) | 64 |
| Max received nesting depth (d) | 64 |
| Time to the first `authenticate` (f) | 10 s |
| Bytes before establishment (g) | 64 KiB |
| A dialer's time to a verified `authenticate` response (i) | 10 s |

**Rejection is clean, not collapse:** hitting a bound returns the coded error (or refuses the connection) and the peer keeps serving — it MUST NOT crash or degrade service to in-flight requests (composes with §4.9). The per-request deadline (§6.11(c), `recv_timeout`/503) is the time-domain analog and is already a MUST.

**Error codes (component home for admission control / resource bounds, per §3.3 per-component scoping):**

| `code` | `status` | Trigger |
|---|---|---|
| `payload_too_large` | 413 | Inbound EXECUTE wire size exceeds the configured maximum (§4.10(a)) |
| `chain_depth_exceeded` | 400 | Presented capability chain exceeds the configured maximum depth (§4.10(b), §5.5) — non-authz status by design |
| `too_many_connections` | 503 | Concurrent-connection bound exceeded (§4.10(c), SHOULD); an implementation MAY instead refuse by closing the connection |
| `rate_limited` | 429 | `connect:renew` past the handshake-rate bound (§4.10(h)) (0.8.3.29) |

A frame nested past the bound of (d) takes §4.7's `invalid_request` and mints no code of its own.

### 4.11 Pre-admission refusals (0.8.2.25)

A **pre-admission refusal** is the refusal of an inbound frame **before it becomes an admitted request**. §4.9(c)'s deliver-or-signal rule is scoped to *"every request the peer admits"* and therefore reaches none of them, which is why the obligation is stated here rather than inherited.

**Inside a session (0.8.3.26).** This section's coded-frame obligation applies on an established session, and before establishment to the frame §4.2 answers; §4.2 governs every other frame before establishment. **Every refusal here is signed, as every response is (§3.3, 0.8.3.27). The receive boundary — the whole-frame canonical check, the closed wrapper (§3.1), the entity test, the width rule and every hash binding — refuses with no `request`**, because a frame that fails it has no name its responder can establish; such a refusal ends nothing at the caller (§3.3). **A refusal of a frame that passed the boundary names its envelope by `request`.**

**These refusals answer a request, never a response `[MUST]` (0.8.3.27).** A frame that decodes as CBOR, whose root `type` is `system/protocol/execute/response`, and that fails the boundary is discarded and counted, and nothing is written back (§3.3). Anything that does not decode that far keeps this section.

> **A peer that refuses a frame pre-admission MUST put a coded, signed EXECUTE_RESPONSE on the wire `[MUST]`** — naming the envelope by `request` where §3.3's test establishes the name, and otherwise carrying no `request` (0.8.3.27); it carries the `request_id` the peer read if that is text, and otherwise the empty string (§3.3; 0.8.3.42), and no caller matches on it alone. Where the frame did not decode that far it is a **best-effort coded frame**. **Whether the peer closes the connection afterwards is its own choice.**

**The close is a CHOICE where the frame was consumed whole, and is FORCED where it was not `[MUST]` (0.8.2.26).** A refusal that leaves the byte stream **desynchronized** — a truncated frame, or a length prefix that never completes — admits no continuation: there is no next frame boundary to resume at, so the peer's obligation is discharged by the best-effort coded frame alone and the close that follows is not a choice it made. A refusal on a frame whose length prefix **completed** leaves the stream synchronized, and there the choice is real. *(0.8.2.26 — the unqualified sentence read as permission in both cases, and §9's multiplexed arm read it as an obligation to be *able* to continue, which no peer can meet on a desynchronized stream.)*

**And where the close is a choice, it is bounded by what it costs `[MUST]` (0.8.2.29).** The choice above is a choice about the *connection*, never a licence to end requests the peer has already admitted on it: where **any admitted request is in flight on that connection**, §4.9(c) owes each of them a response and §4.10 forbids degrading service to them, so the peer **MUST NOT** close and MUST continue after emitting the coded frame. This binds every whole-decoded member of this class identically — a forbidden tag, a root-entity-hash failure, a mis-keyed `included` entry — because the property that makes continuation possible is the same one in each case: the length prefix completed, so the stream is synchronized on the next frame boundary and the cause of the refusal says nothing about the peer's ability to read the next frame. **Continuing is therefore the only disposition that is conformant on every connection**, and a peer that closes must first establish that nothing admitted is outstanding. *(0.8.2.29 — the choice sentence was unqualified and the constraint on it lived in this section's Conformance paragraph, which states the multiplexed arm and is four paragraphs away; neither referenced the other. An implementation reading the choice sentence alone can close on a multiplexed connection and believe itself conformant.)*

**A peer MAY bound the number of consecutive pre-admission refusals it answers on one connection before closing, as local policy `[MAY]` (0.8.2.26).** The obligation above is *answer the frame*, not *answer without limit*: a peer that has answered a run of refused frames and then closes has discharged it for each one. **The bound is local policy and is NOT a conformance surface** — a check set MUST NOT assert a particular limit and MUST NOT assert its absence. A peer that sets one SHOULD make it configurable and SHOULD NOT set it below **8**, so that ordinary client error — a caller with a framing bug retrying — is answered rather than disconnected. *(0.8.2.26 — the emission obligation is per-frame and bounded nothing, so a conformant peer answers an indefinite stream of garbage on a connection the sender owns, building, hashing, ECF-encoding and writing a coded response for each. This is not a reflection attack — the sender pays for its own traffic — but it is a CPU and allocation asymmetry on the exact surface §4.10 exists to keep from being a self-DoS. The remedy was already permitted by the sentence above and was unstated.)*

**Two behaviours are non-conformant, and they are distinct failures rather than one:**

- **Dropping the frame** — no response and no close. The caller learns nothing until its own §6.11(c) deadline expires, and the refusal is unobservable to every instrument. This is the fail-closed-and-silent direction, and it is the weaker of the two precisely because nothing surfaces it.
- **Closing with no coded frame.** A bare socket close is **indistinguishable from a network fault** (§4.6), so the caller cannot tell a defect in its own request from a defect in the path — and the two remedies are opposite. On a **multiplexed** connection it additionally destroys unrelated **admitted** requests, which §4.9(c) independently forbids for each of them and §4.10's *"MUST NOT … degrade service to in-flight requests"* forbids again.

**The frame obligation belongs to the class; the CODE belongs to the cause `[MUST]`.** A single code for the class would answer an honest caller under the wrong reason and send them to the wrong layer:

| Pre-admission cause | `status` · `code` | Stated at |
|---|---|---|
| Connect-auth failure (session binding, signature, identity binding) — listed for the frame obligation; **ordered by §4.6, after §4.7's step 7**, not at its step 1 | **401** `authentication_failed` (and §4.7's siblings) | §4.6, §4.7 |
| Inbound envelope exceeds the configured maximum size | **413** `payload_too_large` | §4.10(a) |
| Resolution integrity — an `included` entry whose key is not `content_hash({type, data})` of the entity under it, referenced or not (0.8.3.27) | **400** `hash_mismatch` | §1.8 item 1, §5.2a |
| **Root entity self-consistency — the root's own `content_hash` is not `content_hash({type, data})` of the root** (0.8.2.28) | **400** `hash_mismatch` | §1.8 item 1, §6.5 |
| **Framing — CBOR that never becomes an Envelope: un-parseable bytes, a truncated frame, or a length prefix that never completes.** A truncated frame is one the transport ended mid-frame; a frame cut by a `CLOSE` is §4.0's malformed message and ends the session with no byte (0.8.3.42) | **400** `invalid_request` | §4.7, this section |
| **Root entity is neither EXECUTE nor EXECUTE_RESPONSE** — except the responder's first frame, whose root is its `hello` (§4.1) | **400** `invalid_request` | §3.3, this section |
| **Received nesting depth exceeds the declared bound** (0.8.3.24) | **400** `invalid_request` | §4.10(d) |
| **The wire wrapper is not closed** — a key in the envelope map beside `root` and `included`, a key in an entity map beside `type`, `data` and `content_hash`, or an `included` that is null or has no entries (0.8.3.27; null, 0.8.3.42) | **400** `invalid_request`, no `request` | §3.1 |
| **A root or `included` value that is not an entity** by `core/entity`'s test — no `type`, a `type` that is not text, or no `content_hash` — or a `content_hash` or `included` key that does not decode (0.8.3.27; scoped 0.8.3.42) | **400** `invalid_request`, no `request` | §6.3 `put` step 1 |
| **A `content_hash` or `included` key under a format code the responder does not run**, reserved or unallocated, whatever its length (0.8.3.27) | **400** `unsupported_content_hash_format`, no `request` | §1.2, §6.3 `put` step 1 |
| **Non-canonical ECF — bytes that DO decode as CBOR and are not canonical.** Members include a CBOR major-type-6 item **anywhere in the frame** — within a `data` field at any nesting depth, or in the envelope or an entity wrapper (§6.3; 0.8.3.23) — an indefinite length, a non-minimal integer, map keys out of §1.3 order, duplicate keys, invalid UTF-8, `undefined`, and an unassigned simple value (0.8.3.24). Bytes that are not RFC 8949 well-formed are the framing row above (§4.7) | **400** `non_canonical_ecf` | §4.7; §1.11; `ENTITY-CBOR-ENCODING.md` §9.2, §6.3 |

**One frame, one code: the boundary's causes are judged cause-major `[MUST]` (0.8.3.29).** When a frame fails more than one cause, the first failing cause in this order is emitted: size → framing → nesting depth → non-canonical ECF → the closed wrapper → the entity test, over every entity → hash format, over every `content_hash` and every `included` key (0.8.3.42) → the root's binding → the `included` key bindings. Each cause is judged over every entity or hash it reaches before the next cause is judged, so the answer does not depend on map order, and two conformant responders never answer one input with two codes. **Within hash format, malformed wins:** a hash that does not decode is malformed; one whose format the peer does not run is unsupported, whatever its length; one whose format the peer runs, at the wrong width, is malformed. Across the `content_hash`es and `included` keys of one frame the cause answers **`400 invalid_request`** if any hash is malformed, and **`400 unsupported_content_hash_format`** otherwise. A hash that does not decode is malformed at every peer, whatever formats it runs, so the verdict that wins is the one that does not differ by a peer's format set.

**Which of these carries `request` is §3.3's test, not this table's (0.8.3.27):** every cause at the receive boundary — size, framing, nesting depth, non-canonical ECF, the wrapper, the entity test, a format the responder does not run, and either hash binding — carries none; a cause after it names the envelope.

**The table assigns CODES; it does not define the CLASS `[MUST]` (0.8.2.26).** Membership is decided by the boundary in this section's first sentence — *the refusal of an inbound frame before it becomes an admitted request* — and **every member carries the frame obligation whether or not its cause has a row here.** A cause absent from this table is a cause whose code is assigned by its own section, never a refusal exempt from answering. **Adding a row is how a code is pinned; it is not how a member is admitted.** *(0.8.2.26 — a corrupted root-entity-hash refusal meets the class definition verbatim while appearing in no row, and an omission from an enumeration is indistinguishable from a deliberate scope limit. This section already separated the two obligations in terms — "the frame obligation belongs to the class; the CODE belongs to the cause" — and never said that the table was not a membership list.)*

**`400 non_canonical_ecf` is NOT conformant on the framing arm `[MUST]`, and the framing arm is bytes that DO NOT DECODE `[MUST]` (0.8.2.26).** §4.7 defines that code for **non-canonical ECF** — bytes that decode as CBOR and are not canonical, of which a major-type-6 item in a data-field position (`ENTITY-CBOR-ENCODING.md` §6.3) is one member — and *"your bytes are truncated"* is not *"re-encode."* *(Scope corrected 0.8.2.27: this sentence read "§6.3 defines that code for CBOR tag-policy violations **specifically**", which is narrower than the remedy argument it rests on and left the rest of the class with no code at all. The exclusion this paragraph rules — not the framing arm — is unchanged.)* This is §5.2a's ruling for the adjacent arm, generalized: **the code selects the caller's remedy**, so a code that is merely in the right family is still wrong. **The two rules partition the input and do not overlap:** bytes that do not decode into CBOR at all are this section's framing arm, `400 invalid_request`; bytes that decode and carry a forbidden tag are §6.3's, `400 non_canonical_ecf`, and that refusal is a pre-admission refusal governed by this section's frame obligation like any other member. *(0.8.2.26 — this row read "un-parseable, truncated or **non-canonical** CBOR", and a CBOR tag on a data field satisfies that row and §6.3's MUST simultaneously and incompatibly: it is non-canonical, it is detected at decode time, and it never becomes an Envelope. The row's own justification — the code selects the remedy — is correct for the truncated sub-case and was never true of the tag-policy one, where *re-encode without the tag* is precisely the remedy and §6.3 is the section that says so. The word "non-canonical" reached a rule the argument beneath it did not.)*

**Why this section exists.** Four members of this class were specified independently, each as a local answer to a local incident, and **three of them gave the same reason in nearly the same words while reaching three different strengths** — §4.6 forbidding the bare close outright, §5.2a forbidding both failures, §4.10(a) permitting the close, and §3.3 *requiring* it with no frame at all. A fifth member — the framing arm — was specified nowhere. **Stating the invariant once, generally, is the remedy; patching the instances is what produced the divergence.** Each member's own section restates this rule and names this section as its authority, so the set is a grep rather than a re-derivation.

**Conformance.** Every member is drivable over the wire. §9 declares the requirements; the arm that cannot be inferred from the others is the **multiplexed** one — a pre-admission refusal arriving while an admitted request is in flight on the same connection MUST NOT cost that request its response.

---

## 5. Capability System

### 5.1 Verification

Every authenticated EXECUTE MUST include `author` and `capability` in data, plus a valid signature in the envelope. A request **missing or carrying an unverifiable `author` / signature** is an authentication failure → **401** (auth-class); a request that authenticates but **lacks a covering `capability`** is an authorization failure → **403 `capability_denied`**. **An `author`, a `capability`, or an address inside the chain that decodes under a format the peer does not run, and is not `ZERO_HASH` (§1.2), is neither: it is refused named, `400 unsupported_content_hash_format`, at the step that resolves it, and never looked up, compared or read as a miss** (§1.2, §5.2; 0.8.3.42). The §5.2a enumeration is authoritative for the (status, code) tuple (0.8.1 — this clause previously said a blanket `403`, contradicting the §5.2a discriminator).

**Revocation model — markers are the only revocation authority `[MUST]` (0.8.3.26).** A capability is revoked when a marker exists at `system/capability/revocations/{hex(h)}` for its content hash `h`, or for the content hash of any link in its chain. A capability's storage path is an index, and **as to revocation** a missing or rebound path is evidence of nothing. One path is not an index: the issuance record (below). Every operation that revokes (`revoke`, a handshake mint that replaces a token (§4.2, 0.8.3.38), `EXTENSION-ROLE`'s unassign, `EXTENSION-IDENTITY`'s cascade) writes a marker. **An operation that revokes writes the marker before it removes any index of the token `[MUST]` (0.8.3.34).** A marker that did not land is `500 storage_error`, and the token is then neither unbound nor counted as revoked. A renewal never implies revocation: a token a renewal replaces is revoked by the marker §4.2 obliges the granter to write, and by nothing else (0.8.3.38).

**Issuance records `[MUST]` (0.8.3.34).** Every root whose granter is the local peer, or whose multi-granter includes the local peer as a signer that signed, and which the peer would honor if presented to it, is recorded by binding `system/capability/issued/{hex(h)}` to its content hash `h`. The operation that signs the root writes the record **before the root leaves the peer**. If the write fails, the operation fails (`500 storage_error`, `507 storage_full`) and delivers nothing. The peer writes the record as part of the operation, not under the minting handler's grant (§6.8). The handler grants the peer mints on its own act (§6.8), with no `minted_under`, are roots of this kind; a grant minted at a caller's request is not, because it is refused when presented (§6.2 rule 3). A root the peer's key signs outside any operation of the peer (an operator's or an embedding application's act, a multi-sig co-signature) is recorded by the act that signs it, through a tree write to its record path; until then it is refused here. Children are not recorded: their chain's root is. A record is not authority. A root also needs its signature and chain (§5.5). The record is read at root trust (§5.5), as its own step after revocation (§5.2 step 4b).

**A peer MAY drop a record at any time**, and **SHOULD** drop one after its root's `expires_at` plus `S`. Every presentation of the root's bytes is then refused at this peer (§5.5), and that is not revocation. A peer that bounds its records **SHOULD** drop first those a holder can re-establish by itself, such as a handshake token (§4.2). The same fields are one token with one record, so a peer that means two grants to end separately mints them distinct. A stored entry carrying `minted_under` (§6.2) does not read its root's record. **A record never un-revokes:** a root with a marker on any link of its chain is revoked whether or not its record is bound.

**Across a restart, one of two `[MUST]` (0.8.3.34).** Either every revocation marker the peer wrote survives the restart, or none of the authority a marker can end does: no issuance record, and no stored entry carrying `minted_under` (§6.2). A peer whose store acknowledged a marker before its medium held it, or whose state is restored from an earlier point, takes the second branch unless it can show that no marker it wrote was lost. **On the second branch, every root the peer mints after the start MUST differ from every root it minted before.** Every token a peer mints at runtime, a root or a child it delegates itself, carries a `nonce` of 16 bytes from a cryptographically secure random source `[MUST]` (§3.6), which meets this on any clock. The minter chooses the nonce, never the request `[MUST]`. Authority the peer derives from its own configuration at every start MAY omit it: that act issues it again, under new records, and a revocation of it that must outlive a restart belongs in the configuration. Losing state is then always safe (§1.12 P-12).

Chain verification (§5.5) validates cryptographic integrity from what the request carries: a request's chain — its links, the `system/peer` of each granter, signer and grantee, and the signatures over its links — is read from the request's `included` and from nowhere else, so that the peer's store holding one admits it for no request (§5.8, §6.5; 0.8.3.42). Revocation checking is the orthogonal layer that validates the peer still honors **every link** of the chain.

**`is_revoked` algorithm `[MUST]`.** Every peer checks every link:

```
is_revoked(capability, ctx):
  current = capability
  visited = set()
  loop:
    if current.content_hash in visited: return true            ; cycle (defensive)
    visited.add(current.content_hash)
    if marker_exists(current.content_hash, ctx): return true
    if current.data.parent is null: return false               ; root reached
    parent = resolve(current.data.parent, ctx)                 ; a link of the chain it is given (below)
    if parent is null: return true                             ; unresolvable link
    current = parent

marker_exists(h, ctx):
  return ctx.entity_tree.get("system/capability/revocations/" || hex(h)) is not null
  ; a store failure on this read is 500 storage_error (§3.3), never an
  ; absent marker: an unread marker never reads as not revoked

holds_issuance_record(h, ctx):
  ; §5.5 Root trust, its own step after revocation (§5.2 step 4b; 0.8.3.34).
  ; A store failure on this read is 500 storage_error (§3.3), never an absent record.
  record = ctx.entity_tree.get("system/capability/issued/" || hex(h))
  return record is not null and record.content_hash == h
```

A store failure reading a marker fails the operation with `500 storage_error`; it is never read as a marker that is absent.

**`is_revoked` walks the links of the chain it is given (0.8.3.42):** for a request, the chain §5.2 step 3 collected from the request's `included`; for authority a handler stored, what the handler persisted (§6.5). Its marker reads (`ctx.entity_tree`) are the peer's own facts and read the store. `resolve` itself reads the request's view (`ctx`): the store plus what the request's `included` carries, for that dispatch only (§6.5); for a request every link is in `included` once step 3 has passed, under the hash the store would hold it by, so the store decides nothing there. A negative cache of revocation state is permitted only if every marker write invalidates it synchronously.

**A K-of-N root has a root peer per signer.** Each reads its own markers; a `revoke` at one stops that one honouring the root, and a revoker that wants all of them to stop revokes at each.

**Context requirements for `is_revoked`.** It is called from the verification context (`verify_request`, §5.2) and from handler execution contexts (an extension that re-checks a stored capability, e.g. `EXTENSION-COMPUTE.md` §7.2). Both MUST expose `ctx.entity_tree.get(path)` for the markers, and for `resolve` the links of the chain being checked: in `verify_request`, the chain step 3 collected from the request's `included`; in a handler, what it persisted with the capability (§6.5; 0.8.3.42). The method names are illustrative; the algorithm's decisions MUST NOT depend on representation or naming.

**Conformance.** Revocation checking is MUST-level in `verify_request` (§5.2) and at every reader of a stored capability. An implementation that writes the marker on `revoke` but does not read it at every link fails open on delegated revocation.

Chain verification (§5.5) and revocation checking compose: full verification is `verify_capability_chain(capability, included, local_peer_id) AND NOT is_revoked(capability, ctx)`. Implementations MAY combine them into a single pass, as long as both conditions are checked.

### 5.2 Verification Algorithm

**The order `[MUST]` (0.8.3.27)**, so one bad request gets one code everywhere: **member types** (`400 invalid_request`: a member of the EXECUTE's `data` that does not have its declared type, `uri`, `operation`, `audience` and `deliver_to` included) → address gate (`400`, §6.5) → **structure** (`400 invalid_request`: an unprotected request with no `expires_at`, §4.2a) → signature (`401`: the request's own signature, by its `author`, over its root; an `author` under a format the peer does not run, `400 unsupported_content_hash_format`, §1.2) → **the author's deadline** (`403 request_expired`, §3.2) → **the chain**: every refusal the capability chain makes, whatever its status (`400 chain_depth_exceeded`, §4.10 (b); `400 unsupported_content_hash_format` for the `capability` or an address inside the chain under a format the peer does not run, §1.2; `401 unresolvable_grantee`; linkage, signatures, attenuation and caveats, and a presented link carrying `minted_under`, `403 capability_denied`) → **resource admission** (`400 invalid_path`: the resource's paths, §6.5, §5.4) → **handler resolution** (`404 handler_not_found`, §6.6) → scope (`403 capability_denied`, `check_permission`, §6.5) → validity of every link (`403 capability_not_yet_valid` / `capability_expired`, §5.5) → revocation of every link (`403 capability_revoked`, §5.1) → **the issuance record** (`403 capability_denied`: a root this peer signed whose record it does not hold, §5.1, §5.5; 0.8.3.34) → the handler's grant (`403 permission_denied`, §6.8 item 1) → operation-existence (`501 unsupported_operation`, a handler with no runnable body included) → the handler. This is §6.5's chain, in the same order (0.8.3.29). The issuance record follows revocation so that no earlier step's code depends on whether a record is held, which the caller cannot observe (0.8.3.34). Scope precedes validity for the reason §6.5 puts permission before operation-existence. Handler resolution precedes scope because `check_permission` takes the resolved handler as input (§6.5). Resource admission precedes both because an inadmissible path is a fault in the caller's own bytes: its answer depends on nothing the caller is or holds, so it is the same for every caller and reveals nothing about authority or existence. The constraint is on the emitted `(status, code)`: an implementation MAY do the work in any order, and MUST emit the first failing step's code. **At the chain step the leaf link's `grantee` is compared with `author` by hash before anything is resolved**: a well-formed `grantee` (`ZERO_HASH` is not one, §1.2, §3.9) that is not the author is **403 `capability_denied`**; `401 unresolvable_grantee` remains for one absent, malformed, or the author's and unresolvable. **The chain step runs in one order `[MUST]` (0.8.3.42).** First the leaf's `grantee` tests, which read only the leaf: absent, does not decode, or `ZERO_HASH` → **`401 unresolvable_grantee`**; under a format the peer does not run → **`400 unsupported_content_hash_format`**; otherwise not well-formed (a wrong width for its format) → **`401 unresolvable_grantee`**; not the author → **`403 capability_denied`**. Malformed wins, as at `put` and at the receive boundary (§4.11), and `ZERO_HASH` is recognized by value before any format test (§1.2), so it is `401` at a peer that does not run `0x00` too. Then the chain is collected once, over what the request carries (§5.5): too deep → `400 chain_depth_exceeded`; a `parent` under a format the peer does not run → `400 unsupported_content_hash_format`; a `parent` that does not resolve, or does not decode → `403 capability_denied`; the first failing link from the leaf decides. Then the `minted_under` test, over that collection; then every other link test.

- **Every address `verify_request` resolves is tested for its format where it sits, never only where it is looked up `[MUST]` (0.8.3.42).** Those are `author` (at the signature step), `capability`, and inside the chain each link's `parent` where collection reaches it, a single-sig `granter`, every one of a multi-granter's `signers`, and each `grantee`. **Every listed signer is tested, whatever count the threshold has reached**: §5.5's loops stop early, so a test made only where a signer is looked up would answer one root two ways by the order of its list. A candidate signature's `target` and `signer` are only compared, and a candidate whose `signer` is under a format the peer does not run is ignored, never refused (§1.2). `minted_under` is a presence test, not a resolution. A hash that does not decode is malformed whatever its code (§4.11): member types' `400 invalid_request` for `author` and `capability`, `401 unresolvable_grantee` for the leaf `grantee`, and the chain step's `403 capability_denied` for an address inside the chain.
- **What comes before the order.** The receive boundary (§3.1, §3.3, §4.11: the whole-frame canonical check, the closed wrapper, the entity test, the width rule, every hash binding) refuses with no `request`. On a session that is closing, `503 session_closing` (§4.0) refuses every request that passed the boundary, before anything in it is read. Every refusal from **member types** on names its envelope (§3.3). *Member types come first because no later step can read a member it cannot type: the address gate cannot gate a `uri` that is not text.*
- **How deep member types goes `[MUST]` (0.8.3.29).** Member types judges every member of `execute.data` that §3.2 declares, against its declared type, **through every type that declaration names**: `resource` is a `system/protocol/resource-target` whose `targets` and `exclude` are lists of `system/tree/path`, and `bounds`, `deliver_to` and `audience` are judged the same way. It stops at `params.data`, whose type is the operation's `input_type` and is the handler's to judge (`400 invalid_params`). `params` is an entity whose `content_hash` binds it (§1.8), and a `params` whose hash does not bind is refused here. *This is the requirement, not a floor:* a floor lets `resource: {targets: 5}` be `400 invalid_request` at one peer and something else at another. Typing a path checks that it is text and never calls `validate_absolute_path`, so the `invalid_path` arms stay reachable.
- **Member types judges presence and cardinality** (0.8.3.29). An absent required member is refused here, so a `resource` with no `targets` is `400 invalid_request`. So is a stated minimum: §3.2 states two, `resource.targets` *"MUST contain at least one entry"* and `request_id` is *"any non-empty string"*, so **`targets: []` and `request_id: ""` are each `400 invalid_request`**. The value of a path stays with resource admission (`400 invalid_path`). An empty `targets` list would make `check_resource_scope` vacuous, since it loops over no target and returns `true`, and caller-controlled input that makes an authority check vacuous is refused before authority. `targets: [P], exclude: [P]` is well-typed and narrowed to empty: it is admitted, and it is `400 path_required` (§3.3).
- **Member types judges only the members §3.2 declares `[MUST]` (0.8.3.29).** An extension MAY define an additional member of the EXECUTE. It is inside the signed root, and a peer not running the extension ignores it (§2.10). The extension judges it where it reads it, with its own code, after this order has admitted the request. **A peer MUST NOT refuse an extension's member at core member types**: that would answer one input with a code that differs by which extensions a peer runs, ahead of the signature, deadline and chain every peer emits.
- **The structure step covers every EXECUTE**, the session's own `connect` operations included. *Structure needs no signature to judge, so a request that fails it is refused at the same step everywhere.*
- **The deadline comes after the signature, because `expires_at` is the author's only once the signature says the author wrote it.** Judging it earlier judges a field anyone could have set; a request that is both forged and expired is a forgery first. **And it comes before every part of the chain:** once the author's signature verifies, nothing in the chain is needed to judge it, so an expired request is `403 request_expired` even if its chain would also fail, and `401 unresolvable_grantee`, though its status is `401`, is a chain refusal and comes after it.
- **A check by a named signer is `signature_verifies` `[MUST]` (0.8.3.30).** Every check that a named signer signed a target, where the candidate signatures are drawn from an envelope's `included`, IS this predicate: it holds when ANY candidate with that target and that signer verifies. A check that selects one candidate — by target, by signer, by position, by any key — and then judges it is non-conformant, because `included` is outside the signed root and anyone who can add to it chooses what is selected. The sites in this document are examples, not the boundary: the request's own signature (step 2); each chain link and each multi-sig constituent (§5.5); the writer check (§5.5); the session proof, in both directions (§4.6 step 2, §4.7); a response's signature (§6.5); and any count of verifying constituents.
- **What a check verified is what its caller uses `[MUST]` (0.8.3.30).** A reader downstream of the check — the identity a session records for its peer, the key a later step verifies against, the entity a handler persists — takes the candidate that satisfied the check, and does not select again from `included`. A second reader that re-derives *the* entity by another rule can land on a different candidate than the one that verified.
- **The order is of checks, not of functions.** Where one routine performs several steps — a chain verifier that also checks validity — the peer runs them in this order inside it; judging the deadline on the routine's result places it after the chain, which is wrong.

```
verify_request(envelope, local_peer_id, verify_ctx):
  execute = envelope.root
  included = envelope.included

  ; PRECONDITION -- THE RECEIVE BOUNDARY (§3.1, §3.3, §4.11; 0.8.3.27).
  ; Before this routine runs, the frame was refused 400 with no `request`
  ; unless it is canonical ECF, its wrapper is closed, the root and every
  ; `included` value are entities, every `content_hash` and every `included`
  ; key is under a format the peer runs, and the root's content_hash and EVERY `included` key bind to what
  ; they label (§1.8 item 1). So every lookup below addresses `included`
  ; through a verified key, and the envelope has a name (§3.3). Member
  ; types and the address gate (§6.5) have also run: the order is §5.2's.

  ; 1. Structure (§4.2a) -- needs no signature to judge.
  if execute.data.author is present and execute.data.expires_at is absent
     and unprotected(execute, verify_ctx.session):  ; carried, or a binding
    return INVALID(invalid_request)                 ;   that is not secure

  ; 2. Find and verify signature (target-matching) — authentication-class.
  ; The envelope has no verified signer here; failures are AUTH_DENY (the
  ; request itself cannot be authenticated).
  ; ANY signature over the root by the author that verifies suffices; other
  ; signatures over the root are ignored (0.8.3.29). First-match would let a
  ; third party deny an honest request on a channel that is not secure by
  ; adding any signature over its root, and no guarantee rests on the
  ; channel (§4.0). Still fail-closed: no verifying signature by the author
  ; is AUTH_DENY.
  ; An `author` under a format the peer does not run is refused NAMED here,
  ; never looked up or read as a miss (§1.2; 0.8.3.42).
  if unsupported_format(execute.data.author):
    return INVALID(unsupported_content_hash_format)  ; 400
  author = included[execute.data.author]
  if author is null: return AUTH_DENY
  if not signature_verifies(execute.content_hash, execute.data.author, author, included):
    return AUTH_DENY

  ; 2b. The author's deadline (§3.2) -- judged on the request's own
  ; signature, BEFORE any part of the chain: once step 2 passes,
  ; `expires_at` is the author's. §5.5's predicate: expired at or past
  ; expires_at + S.
  if execute.data.expires_at is present and
     verify_ctx.now >= execute.data.expires_at + verify_ctx.skew:
    return AUTHZ_DENY(request_expired)              ; 403

  ; 3. Verify capability integrity — authorization-class.
  ; Past step 2 the envelope IS authenticated; failures here are AUTHZ_DENY
  ; (authenticated but unauthorized).
  if unsupported_format(execute.data.capability):    ; named (§1.2; 0.8.3.42)
    return INVALID(unsupported_content_hash_format)  ; 400
  capability = included[execute.data.capability]
  if capability is null: return AUTHZ_DENY
  ; The leaf grantee's tests read only the leaf and run before anything is
  ; resolved, in §5.2's order (0.8.3.42). ZERO_HASH is recognized by value
  ; before any format test (§1.2), so it is 401 at a peer that does not run
  ; 0x00 too; a hash that does not decode is malformed whatever its code,
  ; and malformed wins (§4.11).
  grantee = capability.data.grantee
  if grantee is absent or not decodes(grantee) or grantee == ZERO_HASH:
    return AUTHZ_DENY(unresolvable_grantee)          ; 401, the carve-out (below)
  if unsupported_format(grantee):
    return INVALID(unsupported_content_hash_format)  ; 400
  if not width_matches(grantee):                     ; a wrong width for its format (§1.2)
    return AUTHZ_DENY(unresolvable_grantee)          ; 401
  if not hash_equals(grantee, execute.data.author):
    return AUTHZ_DENY                                ; 403 capability_denied
  ; The chain is collected ONCE, over what the request carries, and never
  ; over the store (§5.8, §6.5; 0.8.3.42): a link, identity or signature the
  ; request does not carry is not presented, whatever the store holds. The
  ; minted_under test, step 4's validity and revocation tests and step 4b's
  ; root read this one collection, as verify_capability_chain reads its own.
  links = collect_authority_chain(capability, fn(hash) { included[hash] })
  if is_error(links):                               ; the walk's refusal (§5.5)
    if links.error == ChainTooDeep:
      return INVALID(chain_depth_exceeded)          ; 400 (§4.10 (b))
    if links.error == UnsupportedHashFormat:
      return INVALID(unsupported_content_hash_format)  ; 400, named (§1.2)
    return AUTHZ_DENY                               ; ChainUnreachable: 403 capability_denied
  ; A grant minted at a caller's request is the minting peer's stored
  ; authority, never a bearer credential (§6.2 Mints at a caller's request,
  ; rule 3): a presented chain ANY link of which carries minted_under is
  ; refused, the leaf and every ancestor alike (0.8.3.27).
  for link in links:
    if link.data.minted_under is present: return AUTHZ_DENY   ; 403 capability_denied
  if not verify_capability_chain(capability, included, local_peer_id):
    return AUTHZ_DENY

  ; 4. Validity of every link (§5.5) and revocation of every link (§5.1).
  ; Authorization-class. Their codes are EMITTED after check_permission's
  ; scope verdict (the order above): a request failing scope as well is
  ; 403 capability_denied.
  for link in links:
    ; not_yet_valid: created_at later than now + S, whatever not_before, or
    ; now below start - S (§5.5 Validity; the created_at test 0.8.3.42).
    if not_yet_valid(link, verify_ctx.now, verify_ctx.skew):
      return AUTHZ_DENY(capability_not_yet_valid)
    if expired(link, verify_ctx.now, verify_ctx.skew):
      return AUTHZ_DENY(capability_expired)
  if is_revoked(capability, verify_ctx):            ; walks `links` (§5.1)
    return AUTHZ_DENY(capability_revoked)

  ; 4b. The issuance record (§5.1, §5.5; 0.8.3.34) -- its own step, after
  ; revocation, so no earlier step's code depends on whether a record is
  ; held. Step 3 checked root trust, so the root is this peer's: a
  ; single-sig root it signed, or a multi-sig root it co-signed. Emitted
  ; after scope, as step 4's codes are.
  root = links[len(links) - 1]
  if not holds_issuance_record(root.content_hash, verify_ctx):
    return AUTHZ_DENY(capability_denied)

  ; Permission check (check_permission) is separate — called after
  ; handler resolution in the dispatch chain (§6.5), which provides
  ; the handler pattern needed for handler scope checking.
  return ALLOW

signature_verifies(target_hash, signer_id, signer, included):
  ; Every check that a named signer signed a target IS this predicate (the
  ; rule above, 0.8.3.30); the sites are examples, not the boundary. True when ANY signature in
  ; included with this target AND this signer verifies; signatures by other
  ; signers, and ones by this signer that do not verify, are ignored. A
  ; first-match lookup by target alone lets anyone who can add to included
  ; deny an honest request by adding a signature over the same target, and
  ; included is outside the signed root. Order-independent, and fail-closed:
  ; no verifying signature is false.
  for hash, entity in included:
    if entity.type == "system/signature":
      if hash_equals(entity.data.target, target_hash) and
         hash_equals(entity.data.signer, signer_id) and
         verify_signature(entity, signer):
        return true
  return false

unsupported_format(h):
  ; True when h decodes, is not ZERO_HASH, and names a format code this peer
  ; does not run (0.8.3.42). Such a hash, where a protocol algorithm
  ; resolves it, is refused NAMED, 400 unsupported_content_hash_format, and
  ; is never looked up, compared or read as a miss (§1.2). ZERO_HASH is
  ; recognized by value before any format test (§1.2). A hash that does not
  ; decode is malformed whatever its code, and is judged as malformed at the
  ; step that reads it (§4.11).
  return decodes(h) and h != ZERO_HASH and not runs_format(format_code(h))

matches_scope(value, scope, dimension_type, local_peer_id, pattern_frame):
  ; Scope check for a grant dimension. Returns true if `value` is included
  ; and not excluded by `scope`.
  ;
  ; pattern_frame (0.8.3.32): the granter of the capability that carries
  ; `scope` for the resources dimension (§5.5a); local_peer_id for handlers
  ; (§5.4). It frames the pattern and never the value. Absent, it is
  ; local_peer_id; it matters only on a path-scope dimension, since id-scope
  ; is matched literally and never canonicalized.
  ;
  ; DISPATCHES ON THE DIMENSION'S TYPE (0.8.1; pseudocode corrected
  ; 0.8.2.16; SOURCE of the type corrected 0.8.2.22). This is NOT a uniform
  ; check across dimensions: a path dimension matched literally, or an id
  ; dimension canonicalized, is a conformance defect (§5.2 "Scope types").
  ;
  ; `dimension_type` is supplied BY THE CALL SITE, which knows which dimension
  ; it is checking. It is NOT read from `scope.type` off the received entity.
  ; The type is a property of the DIMENSION -- `handlers`/`resources` are
  ; path-scope, `operations`/`peers` are id-scope -- and that is fixed by this
  ; specification, not by the grant. Consulting a received `scope.type` would
  ; let a mistyped `operations` dimension reach the canonicalizing matcher,
  ; which over-grants on `include` and inverts the intent on `exclude`.
  ; An implementation that DISCARDS the field at decode cannot observe a contradicting one and
  ; is conformant -- no refusal is required here (0.8.2.24 withdraws the
  ; 0.8.2.22 clause that required one; see §5.2 "Scope types").
  ;
  ;   system/capability/path-scope  (handlers, resources) -> canonicalize
  ;   system/capability/id-scope    (operations, peers)   -> literal match
  matched = false
  for pattern in scope.include:
    if scope_value_matches(value, pattern, dimension_type, local_peer_id, pattern_frame):
      matched = true
      break
  if not matched: return false
  if scope.exclude is not null:
    for pattern in scope.exclude:
      ; AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (0.8.2.21). The sentinel's
      ; "matches nothing" is fail-CLOSED in an include (covers nothing → the
      ; grant grants nothing) and fail-OPEN here (carves out nothing → the
      ; grant is SILENTLY WIDER than its author wrote). Same value, same
      ; matcher, opposite safety direction — so the reading is chosen HERE,
      ; where the position is known, and matches_pattern stays uniform over
      ; its operands. A capability carrying such a pattern is invalid (§5.4)
      ; and should never reach this loop; this arm is why that is a net and
      ; not the only gate.
      ;
      ; SCOPED TO PATH-SCOPE (0.8.2.24). NEVER_MATCH is a §5.4 PATH-
      ; canonicalization sentinel and has no meaning on an id-scope
      ; dimension. Testing it outside the type dispatch put an id pattern
      ; through the §5.4 path transforms that scope_value_matches' own
      ; id-scope arm forbids, purely to classify it -- and then DENIED THE
      ; WHOLE DIMENSION on a property unrelated to whether the exclude
      ; carves anything out. An `operations` exclude of `*/apply` (a literal
      ; matching nothing under the id-scope grammar) canonicalized to the
      ; sentinel and denied every operation.
      if dimension_type == "system/capability/path-scope":
        if canonicalize(pattern, pattern_frame) == NEVER_MATCH: return false
      if scope_value_matches(value, pattern, dimension_type, local_peer_id, pattern_frame):
        return false
  return true

scope_value_matches(value, pattern, scope_type, local_peer_id, pattern_frame):
  ; The one place the two scope types differ. Both arms are specified in
  ; §5.2 ("Scope types" and "id-scope pattern grammar"); this transcribes them.
  if scope_type == "system/capability/id-scope":
    ; Literal identifier match. MUST NOT apply the §5.4 path transforms:
    ; no leading-`/` universal-scope reading, no `/*/` interior peer-wildcard,
    ; no peer-relative -> /{local_peer_id}/... qualification. Exactly two
    ; wildcard forms are recognized. These are prohibitions on id-scope; the
    ; path-scope arm below does define an interior peer-wildcard (§5.4).
    if pattern == "*": return true
    if ends_with(pattern, "/*"):
      return starts_with(value, strip_suffix(pattern, "*"))   ; literal segment-prefix
    return value == pattern
  ; path-scope: canonicalize both sides, then pattern-match (§1.4, §5.4).
  ; The value is read locally; the pattern in its frame (0.8.3.32).
  return matches_pattern(canonicalize(value, local_peer_id),
                         canonicalize(pattern, pattern_frame))

is_canonical_peer_id(p):
  ; 0.8.3.21. True when p is a peer-id in the one form §1.5 admits for its
  ; key_type. There is no second spelling of an identity, so equal identities
  ; are equal strings and no comparison needs a public key.
  ; ALLOCATED (0.8.3.24) means listed in §1.5's seed table with a status
  ; other than Reserved, so experimental codes, 0xFE included, are allocated;
  ; a peer that does not implement one still refuses it where it must verify
  ; it -- a peer_id field at hello or authenticate (§4.7 step 7) -- and nowhere
  ; else. This predicate is a function of §1.5's tables and the value, never
  ; of the algorithms the evaluating peer implements (0.8.3.25): two peers
  ; MUST decide one grant's readability identically.
  (key_type, hash_type, digest) = decode_peer_id(p)
  if p does not decode, or key_type is not allocated (§1.5): return false
  return in_declared_form(key_type, hash_type, digest)

in_declared_form(key_type, hash_type, digest):
  ; 0.8.3.24. The one form §1.5's canonical-form table declares for key_type:
  ; its canonical hash_type, and the digest length that hash_type fixes --
  ; the public-key size for identity-multihash (0x00), 32 bytes for
  ; SHA-256-form (0x01). A digest of any other length names no key.
  return hash_type == canonical_hash_type(key_type)
         and len(digest) == declared_digest_length(key_type)

declared_digest_length(key_type):
  ; §1.5's "One form per key_type" (0.8.3.24), as a function (0.8.3.25).
  if canonical_hash_type(key_type) == 0x00: return pubkey_size(key_type)   ; §1.5 table, Pubkey column
  if canonical_hash_type(key_type) == 0x01: return 32                      ; SHA-256-form

has_declared_form(key_type):
  ; 0.8.3.24. True exactly for the codes in §1.5's canonical-form table of
  ; the protocol version implemented -- reserved codes included, since the
  ; table fixes their form in advance. A fact about the protocol version,
  ; not about which algorithms this peer can sign or verify.
  return key_type is listed in §1.5's canonical-form table

scope_readable(scope, is_peers):
  ; 0.8.3.24. A scope is readable when it is a map whose include is an array
  ; of text strings and whose exclude, if present and not null, is too. On
  ; `peers` every value is also "*" or a peer-id (§3.6). An absent scope is
  ; not a map.
  if scope is not a map: return false
  if scope.include is not an array: return false
  if scope.exclude is present and not null and not an array: return false
  for p in scope.include + (scope.exclude or []):
    if p is not a text string: return false
    if is_peers and p != "*" and not is_canonical_peer_id(p): return false
  return true

grant_readable(grant):
  ; 0.8.3.24. A PRECONDITION ON THE GRANT, checked before any dimension is
  ; matched, by every algorithm that decides authority from a grant (§3.6
  ; "A grant the verifier cannot read grants nothing"). A grant that fails
  ; it satisfies nothing, WHICHEVER dimension and WHICHEVER position carries
  ; the defect: an unreadable exclude must not carve out nothing, an
  ; unreadable include must not grant, and a missing required dimension must
  ; not be skipped -- `resources` is consulted only when a resource is
  ; present, so a matcher-level test never sees it on a resource-less
  ; request. A received capability is signed and is not repaired. A present
  ; null on an optional field is absent (§1); on a required dimension it is
  ; unreadable.
  if grant is not a map: return false
  for scope in [grant.handlers, grant.resources, grant.operations]:
    if not scope_readable(scope, false): return false   ; required, no default
  if grant.peers is present and not null:
    if not scope_readable(grant.peers, true): return false
  for m in [grant.constraints, grant.allowances]:
    if m is present and not null and m is not a map: return false
  return true

check_permission(execute, capability, handler_pattern, local_peer_id):
  ; Called after handler resolution (§6.5). Checks whether the capability
  ; grants the requested operation on the resolved handler and resource.
  ; Checks all four grant dimensions: handler, operation, peer, resource.
  ; When resource is present, the same grant must match all four dimensions.
  ; When resource is absent, resource dimension is unchecked at dispatch —
  ; handler may still check internally (§6.3, §6.7).
  ;
  ; THE CONDITION IS THE FIELD, NOT THE DOOR (normative, 0.8.2).
  ; This check binds EVERY dispatch that carries a resource target —
  ; wire entry and handler-to-handler (in-process) sub-dispatch alike.
  ; There is no wire-entry predicate and no is_sub_dispatch flag: the
  ; only test is `execute.data.resource is not null`.
  ; An implementation MUST NOT synthesize an `execute` that omits a
  ; resource target the dispatch holds. Where a child dispatch derives a
  ; resource, THAT value is what the check receives.
  ; See §6.2: `register`/`unregister` derive their install path from
  ; `effective_targets(EXECUTE.resource, local_peer_id)[0]`, and §6.2 assigns their install-path
  ; authorization to THIS check and to no other. A sub-dispatch path that
  ; skips it leaves `register` authorized by nothing.
  ;
  ; THE AUTHORITY IS THREE-VALUED, NOT OPTIONAL (normative, 0.8.2).
  ; Modeling the dispatch authority as an optional capability collapses two
  ; states that MUST stay distinct, and either default is a defect:
  ;   (a) SELF — the peer dispatching as itself at wire entry. The authority
  ;       is the caller capability carried on the envelope and verified by
  ;       verify_request above; it is supplied explicitly, never inferred.
  ;   (b) GRANT — an in-process sub-dispatch. The authority is the executing
  ;       handler's grant (§6.8: gate on the handler grant, never on the
  ;       propagated caller capability — the confused-deputy door).
  ;   (c) ABSENT — a sub-dispatch whose parent holds no handler grant and for
  ;       which no explicit capability was supplied. This MUST deny (403).
  ; An implementation that represents this as `Option<Capability>` has one
  ; spelling for (a) and (c). Defaulting the empty case to allow authorizes
  ; every grantless sub-dispatch; defaulting it to deny breaks entry dispatch.
  ; Carry the third state explicitly.
  ;
  ; A sub-dispatch that names NO resource has NO resource (normative, 0.8.2).
  ; The child MUST NOT inherit the parent's resource targets — neither into
  ; this check nor into the child handler context. Inheritance manufactures a
  ; target the caller never named, and any handler that reads the field acts
  ; on it: a handler sub-dispatching to `register` without naming a resource
  ; would install at whatever path ITS caller happened to name. The absent
  ; case is the documented one above — unchecked here, handler checks
  ; internally — not an invitation to supply a value.
  operation = execute.data.operation
  target_peer = extract_peer(execute.data.uri, local_peer_id)
  resource_target = execute.data.resource                          ; may be null
  ; FRAMES (0.8.3.32). The resources dimension is read in the presented
  ; capability's granter's frame (§5.5a surface 1); handlers, operations and
  ; the peers default are read locally (§5.4, §1.4). The granter resolves
  ; through the request's view, `ctx` (§5.1 `resolve`), as check_path_permission's
  ; does (§6.3).
  frame = frame_of(capability, local_peer_id, ctx)
  if frame is null: return DENY

  for grant in capability.data.grants:           ; absent or not an array: no grants
    if not grant_readable(grant):                 ; §3.6, 0.8.3.24 -- before any dimension
      continue
    if not constraints_declared(grant, handler_pattern, target_peer, local_peer_id):   ; §5.6, 0.8.3.42
      continue
    if not matches_scope(operation, grant.operations, "system/capability/id-scope", local_peer_id, local_peer_id):
      continue
    if not matches_scope(handler_pattern, grant.handlers, "system/capability/path-scope", local_peer_id, local_peer_id):
      continue
    ; `peers` is matched literally under the id-scope grammar, with no §5.4
    ; path transforms. §1.5 admits one form per key_type, so equal identities
    ; are equal strings (0.8.3.21). A scope holding a value that is not a
    ; peer-id has already failed grant_readable (0.8.3.24), and a target that
    ; is not one satisfies nothing (§3.6 rule 2): on §1.4's internal-dispatch
    ; class the target comes from a URI a handler built, which nothing
    ; received and nothing validated.
    peers_scope = grant.peers or {include: [local_peer_id]}
    if not is_canonical_peer_id(target_peer):
      continue
    if not matches_scope(target_peer, peers_scope, "system/capability/id-scope", local_peer_id, local_peer_id):
      continue
    ; Resource check — only when resource is present
    if resource_target is not null:
      if not check_resource_scope(resource_target, grant.resources, local_peer_id, frame):
        continue
    return ALLOW
  return DENY

check_grant_covers(handler_path, operation, resource_target, capability, local_peer_id):
  ; Grant-probe helper for extensions that need to pre-flight-check capability
  ; coverage without constructing a synthetic EXECUTE. Same scope-matching logic
  ; as check_permission — the only difference is the target tuple is supplied
  ; directly rather than extracted from an EXECUTE.
  ;
  ; handler_path is the URI the dispatch would target (e.g., "system/tree" or
  ;   "/{peerB}/local/files") — used both for handler scope matching and to
  ;   extract the target peer for the peer scope check.
  ; resource_target MAY be null — when null, resource dimension is unchecked
  ;   (same semantics as check_permission when execute.resource is absent).
  ;
  ; Callers: extensions pre-flight-checking capability coverage, e.g., compute's
  ; install audit (EXTENSION-COMPUTE.md §3.3). Implementations MAY share the
  ; scope-matching inner loop between check_grant_covers and check_permission.
  ;
  ; capability is whatever the calling extension holds — typically
  ; ctx.caller_capability, which an in-process sub-dispatch can leave absent.
  ; Unlike check_permission, whose capability is the one verify_request
  ; (§5.2) has already verified, nothing upstream guarantees it is present.

  if capability is null or not decodable as a capability:
    return DENY      ; an absent capability has no grants — fail closed (0.8.3.19)
  target_peer = extract_peer(handler_path, local_peer_id)
  handler_pattern = handler_path
  frame = frame_of(capability, local_peer_id, ctx)      ; as check_permission (0.8.3.32)
  if frame is null: return DENY

  for grant in capability.data.grants:           ; absent or not an array: no grants
    if not grant_readable(grant):                 ; §3.6, 0.8.3.24 -- before any dimension
      continue
    ; The target handler is the one handler_path names; a handler this peer
    ; does not hold, a remote one included, declares no constraint_keys
    ; (§5.6, 0.8.3.42).
    if not constraints_declared(grant, handler_pattern, target_peer, local_peer_id):
      continue
    if not matches_scope(operation, grant.operations, "system/capability/id-scope", local_peer_id, local_peer_id):
      continue
    if not matches_scope(handler_pattern, grant.handlers, "system/capability/path-scope", local_peer_id, local_peer_id):
      continue
    ; `peers` is matched literally under the id-scope grammar, with no §5.4
    ; path transforms. §1.5 admits one form per key_type, so equal identities
    ; are equal strings (0.8.3.21). A scope holding a value that is not a
    ; peer-id has already failed grant_readable (0.8.3.24), and a target that
    ; is not one satisfies nothing (§3.6 rule 2): on §1.4's internal-dispatch
    ; class the target comes from a URI a handler built, which nothing
    ; received and nothing validated.
    peers_scope = grant.peers or {include: [local_peer_id]}
    if not is_canonical_peer_id(target_peer):
      continue
    if not matches_scope(target_peer, peers_scope, "system/capability/id-scope", local_peer_id, local_peer_id):
      continue
    if resource_target is not null:
      if not check_resource_scope(resource_target, grant.resources, local_peer_id, frame):
        continue
    return ALLOW
  return DENY

constraints_declared(grant, handler_pattern, target_peer, local_peer_id):
  ; §5.6's skip, in every function that decides from a grant entry for a
  ; handler (0.8.3.42): check_permission, check_grant_covers and
  ; check_path_permission. True when every key of grant.constraints (absent
  ; or null: none) is in the constraint_keys (§3.7; absent: none) of the
  ; target handler, the one handler_pattern names on target_peer. A handler
  ; this peer does not hold -- on another peer, or at no path here --
  ; declares none, so an entry carrying constraints is unreadable for it: a
  ; restriction not understood fails closed (§2.10). The remote peer still
  ; judges the constraint at its own dispatch.
  if target_peer != local_peer_id:
    declared = []
  else:
    declared = constraint_keys of the handler handler_pattern resolves to on
               this peer (§6.6), or [] where it resolves to none
  for key in keys(grant.constraints or {}):
    if key not in declared: return false
  return true

effective_targets(resource_target, local_peer_id):
  ; THE TARGETS A REQUEST ACTUALLY NAMES, after the caller's own exclusions.
  ; THE AUTHORIZER AND THE HANDLER MUST BOTH DERIVE THEIR SUBJECT FROM THIS ONE
  ; FUNCTION (0.8.2.20).
  ;
  ; It is a named function rather than a rule in prose because the defect it
  ; closes is two layers computing the same set independently and drifting:
  ; check_resource_scope skipped caller-excluded targets while every
  ; handler in the corpus indexed resource.targets[0], and WHICH targets
  ; differed was the caller's to choose. A third statement of the rule would
  ; drift the same way; a function has one definition.
  ;
  ; Its parameters are deliberately only values a handler already holds
  ; (ctx.resource, ctx.local_peer_id) — no grant, no capability, no dispatch
  ; state — so that a handler specified in another document can call it.

  ; An absent resource yields the empty list, so a handler needs no separate
  ; null check: "absent" and "present but fully self-excluded" are the same
  ; answer to the same question, and §3.3 gives them the same code.
  if resource_target is null: return []

  ; RETURNS THE RAW SURVIVORS, DECIDES ON THE CANONICAL FORMS (0.8.2.21).
  ; The skip MUST be decided canonically — both layers have to agree on WHICH
  ; targets survive, which is the whole point of the function — but the value
  ; handed back is the target AS THE CALLER WROTE IT. 0.8.2.20 returned `ct`
  ; and contradicted §6.13 in the same revision: that section derives the
  ; install pattern from this function against the `system/handler/` prefix,
  ; and its own worked example target is peer-relative, so under a canonical
  ; return the derivation it states does not fire. Canonicalizing here also
  ; double-qualifies a bare target through a non-idempotent qualify step.
  ; A handler needing the absolute form calls canonicalize itself.
  ; The security property is unchanged: the canonical form of a raw survivor
  ; is a member of the canonical effective set, so subject ⊆ effective_targets
  ; holds under either return.
  caller_exclude = resource_target.exclude or []
  ; AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET (0.8.3.29). FIRST,
  ; before any target is tested: is_covered_by cannot see it, because
  ; matches_pattern is false on NEVER_MATCH, so without this arm the exclude
  ; is ignored and the operation is wider than the request. An inbound
  ; request never reaches here with one (§6.5 admission refuses it);
  ; in-process sub-dispatch can. The set is empty: §3.3's narrowed-to-empty.
  for e in caller_exclude:
    if canonicalize(e, local_peer_id) == NEVER_MATCH: return []
  out = []
  for target in resource_target.targets or []:
    ct = canonicalize(target, local_peer_id)    ; total — may be NEVER_MATCH

    ; Caller targeted it then excluded it — redundant but valid, and NOT a
    ; subject. The skip is correct and is retained: demanding grant coverage
    ; for a path nobody requested would refuse legitimate traffic. The defect
    ; was never the skip; it was that only one layer performed it.
    ; NEVER_MATCH is not skipped here — it cannot be covered by any exclude
    ; (§5.4 matcher rule), so it stays in the list and is refused below.
    if is_covered_by(ct, caller_exclude, local_peer_id):
      continue

    out.append(target)        ; the RAW survivor, not ct (0.8.2.21)
  return out

check_resource_scope(resource_target, grant_resources_scope, local_peer_id, pattern_frame):
  ; pattern_frame (0.8.3.32): the frame the GRANT's patterns are read in --
  ; its capability's granter (§5.5a). The request's targets and the caller's
  ; own excludes are the caller's request to this peer and are read locally.
  ; Full scope check. The effective target scope must be within the effective
  ; grant scope (includes minus grant excludes). Behaviour is unchanged from
  ; 0.8.2.19 except that the effective set is now NAMED rather than computed
  ; inline, and that both validators below consume their verdicts.
  ;
  ; For concrete targets: check grant include coverage + not in grant exclude.
  ; For pattern targets: check grant include coverage + every overlapping
  ; grant exclude must be covered by a caller exclude.

  caller_exclude = resource_target.exclude or []
  grant_include = grant_resources_scope.include
  grant_exclude = grant_resources_scope.exclude or []

  for target in effective_targets(resource_target, local_peer_id):
    ct = canonicalize(target, local_peer_id)
      ; effective_targets returns RAW survivors (0.8.2.21), so this scope check
      ; canonicalizes for its own matching. Re-canonicalizing is not a second
      ; derivation of the effective SET — the set is already decided; this is
      ; the same total function applied to a member of it.

    ; Validate concrete path targets at the protocol boundary.
    ; Pattern targets (ending in *) go through pattern matching, not tree access.
    ; MUST consume the verdict and fail closed (0.8.2.20) — this call
    ; previously discarded its return and enforced nothing.
    if not is_pattern(ct):
      if validate_absolute_path(ct) is error:
        return false

    ; Target must be covered by grant include.
    if not is_covered_by(ct, grant_include, pattern_frame):
      return false

    if is_pattern(ct):
      ; Pattern target: for each grant exclude that overlaps this target,
      ; the caller must have a corresponding exclude that covers it.
      ; Otherwise the effective target includes paths the grant forbids.
      for ge in grant_exclude:
        cge = canonicalize(ge, pattern_frame)
        ; AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (0.8.2.21 ruling (b)) —
        ; see matches_scope and the concrete arm below. THIS ARM IS FIRST:
        ; the overlap test below CONTINUEs on a sentinel, which skips the
        ; coverage test entirely, so a coverage test that is correct in
        ; isolation is never reached. The ruling binds at every
        ; exclude-reading site (§5.4: four); this is one (0.8.2.22).
        if cge == NEVER_MATCH: return false
        if not patterns_overlap(ct, cge):
          continue
        ; This grant exclude carves out paths within our target.
        ; Caller must also exclude them (or a superset).
        if not is_covered_by(cge, caller_exclude, local_peer_id):
          return false
    else:
      ; Concrete target: must not be in grant exclude.
      for ge in grant_exclude:
        cge = canonicalize(ge, pattern_frame)
        ; Unmatchable exclude excludes everything (0.8.2.21) — see
        ; matches_scope. Without this arm a grant exclude the granter
        ; misspelled carves out NOTHING and the grant is wider than written.
        if cge == NEVER_MATCH: return false
        if matches_pattern(ct, cge):
          return false

  return true

is_covered_by(path_or_pattern, pattern_set, frame):
  ; True if some pattern in the set covers the input. `frame` is the frame the
  ; SET is read in: a grant's granter for a grant's patterns, the local peer
  ; for the caller's own excludes (0.8.3.32).
  for p in pattern_set:
    if matches_pattern(path_or_pattern, canonicalize(p, frame)):
      return true
  return false

strip_wildcard(pattern):
  ; Extract the prefix from a pattern for overlap comparison.
  if pattern ends with "/*":
    return pattern[0 : len(pattern) - 2]   ; strip trailing "/*"
  if pattern == "*":
    return ""                               ; match-all has empty prefix
  return pattern                            ; concrete path unchanged

patterns_overlap(a, b):
  ; True if some concrete path could match both. THE ERROR DIRECTION IS PART
  ; OF THE CONTRACT (0.8.3.36): a wrong TRUE refuses more than it must; a
  ; wrong FALSE is an authorization hole, because check_resource_scope's
  ; pattern arm CONTINUES past a grant exclude this function calls disjoint.
  ; An implementation MAY answer true more often than this, and MUST NOT
  ; answer false more often.
  ;
  ; A CONCRETE OPERAND FIRST. A concrete path overlaps a pattern exactly when
  ; the pattern matches it (§5.4), so this answer is exact. Compared as
  ; prefixes, "/{P}/a" and "/{P}/a/*" overlap, yet "/*" gives a subtree no
  ; bare-prefix self-match and the two share no path.
  if not is_pattern(a): return matches_pattern(a, b)
  if not is_pattern(b): return matches_pattern(b, a)
  ;
  ; THE PEER WILDCARD NEXT. "/*/rest" matches any peer's subtree (§5.4), so
  ; when either operand carries it, compare what follows the first segment of
  ; both: the step matches_pattern takes, so the two functions cannot disagree
  ; on what "/*/" means. Compared as characters, "/*/secret" and "/{P}/secret"
  ; share no prefix, and the exclude would be skipped.
  if a starts with "/*/" or b starts with "/*/":
    return patterns_overlap(after_peer(a), after_peer(b))
  ;
  ; Both patterns, neither a peer wildcard: one prefix contains the other.
  ; This answers true for character-prefix siblings ("/{P}/sec/*" against
  ; "/{P}/secret/*"), which share no path: the permitted direction.
  prefix_a = strip_wildcard(a)
  prefix_b = strip_wildcard(b)
  return starts_with(prefix_a, prefix_b) or starts_with(prefix_b, prefix_a)

after_peer(p):
  ; p without its first segment: "/{seg}/rest" -> "rest". Bare "*" matches
  ; everything and is unchanged. "/*" is one segment and a pattern for every
  ; path of every peer, so what follows its peer is every path: "*". Any
  ; other path of one segment has nothing after it: "".
  if p == "*": return "*"
  if p == "/*": return "*"
  second_slash = index_of(p[1:], "/")
  if second_slash < 0: return ""
  return p[second_slash + 2:]

is_pattern(path):
  return path contains "*"

extract_peer(uri, local_peer_id):
  ; The peer a uri targets: the first segment of its dispatch_path (§1.4).
  ; One parser, so this function and the dispatch chain cannot disagree.
  ; A peer-relative uri targets the local peer because canonicalization
  ; qualifies it with local_peer_id. A uri dispatch_path refuses targets
  ; NO peer: an `entity://` authority that is not a peer_id is not a URI
  ; (§1.4 grammar), and it is never read as the local peer (0.8.3.31).
  canonical = dispatch_path(uri, local_peer_id)
  if canonical is error: return NO_PEER
  return split(canonical[1:], "/")[0]
```

**Verification context (`verify_ctx`).** The `verify_request` algorithm takes a `verify_ctx` parameter — a **peer-level verification context** constructed by the dispatch chain at the wire boundary, before handler resolution. It is distinct from the handler execution context (built at §6.5's handler-context step, after the handler is resolved). The verification context contains peer-level services that the peer already exposes:

```
verify_ctx = {
  content_store:       peer.content_store,       ; hash → entity lookup
  entity_tree:         peer.entity_tree,         ; path → entity lookup; also serves
                                                 ; revocation-marker lookups under
                                                 ; system/capability/revocations/{hex}
  included:            envelope.included,        ; this request's view only (§6.5)
  session:             the session the request arrived on, and whether
                                                 ; its binding is secure (§4.2a),
  now:                 the verifier's clock (§5.5),
  skew:                the verifier's declared S (§5.5),
}
```

The same methods exposed on `verify_ctx` are also available on the full handler execution context (which is built later and is a superset — it also includes handler_grant, caller_capability, and handler-specific fields). Extensions like compute that call `is_revoked` from reactive paths use the handler context; its peer-service methods produce the same results as `verify_ctx`. Implementations MAY share a single representation between the two contexts (e.g., a single `peer_ctx` struct that dispatch augments with handler-specific fields in step 7). The distinction is conceptual — what matters is that the methods are available whenever `is_revoked` runs.

**Revocation checking in `verify_request` `[MUST]` (0.8.3.26).** Step 4 invokes `is_revoked` (§5.1) on every request; there is no opt-out. A negative cache is permitted only as §5.1 says.

**Cross-extension coverage.** Integrating `is_revoked` into `verify_request` means every extension benefits automatically:
- Compute's installation grants are checked on every reactive sub-dispatch
- Continuation's stored `dispatch_capability` is checked on every continuation advance
- Inbox's `deliver_token` is checked on re-dispatch
- Subscription's dispatch tokens are checked on every notification
- Any future extension that stores a capability for later use gets the check for free

**Cross-peer capability provenance — the three slots.** A capability presented in an EXECUTE has three independent identity slots, each checked at a different point. Conflating them breaks cross-peer capability verification; this note states how the existing checks above compose (it adds no mechanism):

- **Root** — the peer that owns the resource being acted on. A chain can authorize action on peer X's resource only if it roots at an authority X conferred. Checked by `verify_capability_chain` (§5.5) at X.
- **Grantee (of the leaf)** — the *wielder*: the identity that authors the EXECUTE. `verify_request` step 3 (above) hard-DENYs unless `capability.data.grantee == execute.data.author`. The cap must be granted to whoever presents it.
- **In-chain granters** — every party that attenuated along the way, including any installer/minter that pre-mints a cap for later use. The install-time creator-authority check (`check_creator_authority`, §5.5) requires only that the writer appear as a granter *somewhere* in the chain — **not** that the chain roots at the writer.

In the local / same-peer case all three collapse onto one identity (a peer mints from its own authority and immediately wields it: root == sole in-chain granter == grantee). That collapse is precisely why a model reasoned about only locally silently omits two of the three slots — and why specs/guides validated against the local case have repeatedly needed correction when a cross-peer flow forced the slots apart (e.g. EXTENSION-CONTINUATION.md §3.1a in-chain reconciliation; EXTENSION-CONTINUATION.md §4.2 case 3 grantee). For **any** cross-peer capability-bearing operation, fill all three slots explicitly: **root = the resource owner; grantee = the EXECUTE author; in-chain granters = the attenuators (including any installer).** EXTENSION-SUBSCRIPTION.md §1.2 (subscribe caller cap + deliver_token — the three-cap content is all in EXTENSION-SUBSCRIPTION.md §1.2; there is no §1.3) and EXTENSION-CONTINUATION.md §4.2 case 3 (cross-peer `dispatch_capability`) are instances of this one model, not independent designs.

**Verdict-to-status mapping (normative, v7.73).** `verify_request` returns one of `ALLOW`, `INVALID`, `AUTH_DENY`, or `AUTHZ_DENY`. The dispatcher MUST map:

- `INVALID` → status **400** with code `invalid_request` — the structure step (0.8.3.27), which is not an authorization verdict — or with the code the step names: `unsupported_content_hash_format` for an `author`, a `capability`, a leaf `grantee` or a `parent` the walk reaches under a format the peer does not run (steps 2 and 3, §1.2; 0.8.3.42), and `chain_depth_exceeded` for a chain deeper than the bound (step 3, §4.10 (b), §5.5; 0.8.3.42).
- `AUTH_DENY` → status **401** with code `authentication_failed` (the request-time authentication boundary, parallel to §4.6's connect-time authentication boundary).
- `AUTHZ_DENY` → status **403** with code `capability_denied` by default, or the more-specific code the step names — `request_expired` at step 2b (0.8.3.27) — as §5.2a's table assigns it.

The carve-out `unresolvable_grantee` → **401** (§3.6 / §5.5) remains — it is structurally authz (the grantee is missing) but surfaces as 401 by spec choice (PR-3 carve-out). The §3.3 status table is the single source of truth for the (status, code) tuple; this paragraph maps verdicts to that table. The §5.2a enumeration below pins the per-failure mapping for the load-bearing request-time surfaces.

### 5.2a Verdict-to-status enumeration (normative, v7.73)

The table below enumerates the surfaces a `verify_request` evaluation can DENY on, plus the connect-time §4.6 failures, so the auth/authz discriminator is stated once for both boundaries — with the discriminator `auth-class` (the envelope cannot be authenticated; 401) vs `authz-class` (authenticated but unauthorized; 403). This is the load-bearing extension of the §5.2 mapping — the §3.3 status table remains authoritative for the (status, code) tuple, this enumeration pins which surface routes to which row. **§4.7 remains authoritative for the connect-time `(status, code)` pair; the connect-time rows here are a cross-reference** (0.8.2.1 — this preamble previously said "request-time" while the table's first three rows are connect-time).

**Discriminator**: a request-time failure is **auth-class (401)** when the EXECUTE itself cannot be authenticated (no/bad author, no/bad/missing signature) — the envelope has no verified signer. It is **authz-class (403)** when the EXECUTE *is* authenticated but the verified signer's capability does not authorize the operation. The `verify_request` AUTHZ_DENY → 403 default applies to authz-class only; the auth-class half belongs to §3.5/§4.6 vocabulary.

| Surface | Failure | Status | Code | Class |
|---|---|---|---|---|
| Connect-time (§4.6) | Session binding wrong (`role`, `peer_id`, `binding`, `channel` or `declarations`, or not exactly one proof — 0.8.3.27) | 401 | `authentication_failed` | auth |
| Connect-time (§4.6) | Signature invalid against `authenticate.public_key` | 401 | `authentication_failed` | auth |
| Connect-time (§4.6) | peer_id ↔ public_key binding wrong | 401 | `identity_mismatch` | auth |
| Request-time (§5.2 step 2) | Author absent | **401** | `authentication_failed` | auth |
| Request-time (§5.2 step 2) | Author not in envelope `included` | **401** | `authentication_failed` | auth |
| Request-time (§5.2 step 2) | Signature absent | **401** | `authentication_failed` | auth |
| Request-time (§5.2 step 2) | Signature wrong target | **401** | `authentication_failed` | auth |
| Request-time (§5.2 step 2) | Signer ≠ author | **401** | `authentication_failed` | auth |
| Request-time (§5.2 step 2) | Signature tampered | **401** | `authentication_failed` | auth |
| Request-time (§5.2 step 2b) | The request's own `expires_at` has passed (§3.2) — judged before every chain refusal (0.8.3.27) | 403 | `request_expired` | authz |
| Request-time (§5.2 step 2) | `author` decodes under a format the peer does not run — refused named, never looked up or read as a miss (§1.2; 0.8.3.42) | 400 | `unsupported_content_hash_format` | format (§1.2) |
| Request-time (§5.2 step 3) | `capability`, the leaf `grantee` (`ZERO_HASH` aside, before its comparison with `author`), or an address inside the chain — a `parent` collection reaches, a single-sig `granter`, any listed signer of a multi-granter, a `grantee` — decodes under a format the peer does not run (§1.2; 0.8.3.42) | 400 | `unsupported_content_hash_format` | format (§1.2) |
| Request-time (§5.2 step 3) | Capability absent | 403 | `capability_denied` | authz |
| Request-time (§5.2 step 3) | Capability not in envelope `included` | 403 | `capability_denied` | authz |
| Request-time (§5.2 step 3) | Leaf grantee absent, not decoding, `ZERO_HASH` (whatever formats the peer runs), or the wrong width for its format — tested before anything is resolved, ahead of its comparison with `author` (0.8.3.42) | 401 | `unresolvable_grantee` | authz-carve-out |
| Request-time (§5.2 step 3) | Capability grantee well-formed and ≠ EXECUTE author (compared by hash before resolution) | 403 | `capability_denied` | authz |
| **Receive boundary (§1.8, §4.11)** | **An `included` key not bound to its entity, referenced or not** — the author, the capability, a chain link or a signer included (0.8.3.27) | **400** | **`hash_mismatch`**, no `request` | **pre-admission** |
| Request-time (§5.5) | Forged root capability | 403 | `capability_denied` | authz |
| Request-time (§5.2 step 3) | A link of the presented chain — the leaf or any ancestor — carries `minted_under` (§6.2 *Mints at a caller's request*, rule 3; 0.8.3.27) | 403 | `capability_denied` | authz |
| Request-time (§5.4) | Operation / handler / resource scope denied | 403 | `capability_denied` | authz |
| Request-time (§5.2 step 4) | A link expired, or its interval empty (§5.5) | 403 | `capability_expired` | authz |
| Request-time (§5.2 step 4) | A link not yet valid (§5.5) | 403 | `capability_not_yet_valid` | authz |
| Request-time (§5.2) | Leaf-cap grantee unresolvable in the request's `included` (PR-3; 0.8.3.42) | 401 | `unresolvable_grantee` | authz-carve-out |
| Request-time (§5.2 step 4) | A link revoked (§5.1), including by an extension's cascade | 403 | `capability_revoked` | authz |
| Request-time (§5.2 step 4b) | The chain's root is this peer's and its issuance record is not held (§5.1, §5.5; 0.8.3.34) | 403 | `capability_denied` | authz |
| Request-time (§6.2) | A mint exceeds its caller's capability (`request`, `register`, `configure`, an extension mint) | 403 | `scope_exceeds_authority` | authz |
| **Pre-dispatch (§1.4)** | **Inbound EXECUTE targets a non-local namespace** | **400** | **`invalid_request`** | **pre-authz** |
| **Pre-dispatch (§6.5 address gate)** | **`audience` ≠ the local peer** (0.8.3.26), **or `author` present and `audience` absent** (0.8.3.27) | **400** | **`invalid_request`** | **pre-authz** |
| **Pre-dispatch (§5.2 member types, before the address)** | A member of the EXECUTE's `data` not of its declared type (0.8.3.27) | **400** | **`invalid_request`** | **pre-authz** |
| **Request-time (§5.2 step 1, structure)** | An unprotected request with no `expires_at` (0.8.3.27) | **400** | **`invalid_request`** | **pre-authz** |

**The pre-dispatch row is not an authorization verdict (0.8.2.2).** It fires at §6.5's address gate — before `verify_request`, before handler resolution and before `check_permission` (0.8.3.25) — so it is neither auth-class nor authz-class: there is no verdict to map, because the request is refused before authorization is consulted at all. It is enumerated here because this table is where an implementer looks for "which surface emits which (status, code)", and its absence is what let the refusal be reported as `404 handler_not_found` (§6.2) or `403 capability_denied`. Both are non-conformant: the first claims the peer has no such handler, the second claims an authorization decision was made. **A peer MUST NOT substitute either for this row**, and §6.7's masking option does not license the 404 here — it is scoped to an *authorization-denied* dispatch, and this input never reaches authorization.

**Resolution integrity is decided at the receive boundary, and its one row is that boundary's `[MUST]` (0.8.3.27).** §1.8 item 1 binds every `included` key on accepting the map, so a mis-keyed entry — whichever lookup it would have corrupted, the author's, the capability's, a chain link's or a signer's, and whether or not the request references it — is refused **`400 hash_mismatch`** with no `request` before `verify_request` runs (§3.3, §4.11), and no request-time row of this table is reached through an unverified address. A check set asserts that refusal, and nothing else, on every such input.

Two corollaries. **The refusal is the decode-boundary refusal `[MUST]`** (§3.3; the same code and condition `EXTENSION-CONTENT` §6.3 and `EXTENSION-TREE` Appendix A define for a mis-keyed `included` entry), and it reaches none of the request-time rows. **`400 non_canonical_ecf` is NOT conformant here `[MUST]` (0.8.2.24):** §4.7 defines that code for **non-canonical ECF**, a class whose members include a CBOR tag at any position (0.8.3.23), and a mis-keyed `included` entry is not a member. Its encoding is canonical; what is false is the claim the key makes, and the remedy the code selects (*re-encode*) sends an honest caller to the wrong layer. *(0.8.2.24 — this sentence stated the code in the indicative and carried no `[MUST]`, so it read as a description of one conformant choice rather than as the pin. A code that selects the caller's remedy is cross-peer observable, and two readings of it diverge at the boundary: it is pinned.)*

> **A decode-boundary refusal is a REFUSAL, not silence `[MUST]` (0.8.2.24).** This is a **pre-admission refusal** and **§4.11 is its normative home (0.8.2.25)**; restated here because this is where an implementer reads the resolution-integrity dispositions. A peer that refuses at the decode boundary **MUST** emit a coded, signed response carrying no `request` (§3.3; 0.8.3.27), where §4.11 applies (§4.2 governs before establishment); the close remains its own choice. **Dropping the frame with no response and no close is non-conformant, and so is closing with no coded frame.**
>
> ⚠ **The code above is THIS arm's, not the class's `[MUST]` (0.8.2.25).** `400 hash_mismatch` answers a **resolution-integrity** refusal — a `included` key that does not bind to its entity. It is the wrong answer for bytes that were never hashed: a frame that does not decode into an Envelope at all is **`400 invalid_request`** (§4.7, §4.11). *(0.8.2.25 — this paragraph read "emit **the coded response above**" and cited §4.10(a) as "the emission shape for **the same situation**" while that section was `MAY` and this one `MUST`. The sentence was correctly identifying one class and assigning it one arm's code. Answering `hash_mismatch` to a truncated payload is the same code-under-the-wrong-reason defect this revision corrected when it refused `non_canonical_ecf`, arriving one boundary earlier inside the correction itself.)* The **grantee** arm is the existing `401 unresolvable_grantee` carve-out, unchanged: a grantee that does not resolve is a chain refusal, not a key that failed to bind.

Conformance: `validate-peer`'s `security` and `authz` categories assert these exact (status, code) tuples; conformance vectors `AUTHZ-DELEGATE-GRANT-1`, `AUTHZ-DENY-DEFAULT-1`, `AUTHZ-SCOPE-EXCEEDS-1`, `AUTHZ-GRANTEE-1`, `AUTHZ-REVOKED-1`, `AUTHZ-NO-CATCHALL-1`, `AUTHZ-EXPIRED-1` and `chain_mid_link_expiry_denied` pin the authz rows; the security category pins the auth rows.

### 5.3 Hash Comparison

Hash comparison is byte-wise equality of the full hash bytes:

```
hash_equals(a, b):
  return a == b    ; Byte-wise equality (format code + digest)
```

### 5.4 Pattern Matching

```
NEVER_MATCH = "/never-match"
  ; The unmatchable value (0.8.2.20). A single-segment absolute path whose first
  ; segment cannot be a peer_id (is_peer_id requires >= 46 Base58 characters and
  ; "-" is outside the Base58 alphabet), so it is unreachable as a canonical
  ; path by construction rather than by prohibition. It is star-free, plain
  ; ASCII, and greppable. It violates no §1.4 character rule: a sentinel a
  ; conformant peer's own path validator would classify as malformed input is
  ; indistinguishable in provenance from a rejected caller string.

canonicalize(path, local_peer_id):
  ; TOTAL (0.8.2.20). Return domain is "a canonical path OR NEVER_MATCH".
  ; Malformed input yields NEVER_MATCH rather than an error return, because
  ; every normative call site of this function is a matcher with no error
  ; channel to consume one (R11). The diagnostic belongs at admission (§6.5),
  ; which has a caller to answer.
  ; URI form first (0.8.3.30): entity://{p}/x is /{p}/x. normalize is the
  ; identity on every input that does not start with entity://.
  path = normalize(path)                                   ; §1.4
  ; Reserved — directory-relative paths (§1.4).
  if path starts with "./" or path starts with "../":
    return NEVER_MATCH
  ; Bare peer wildcard — ambiguous without leading /; use /*/rest.
  if path starts with "*/":
    return NEVER_MATCH
  ; Already absolute — pass through.
  if path starts with "/": return path
  ; Peer-relative — resolve to local peer.
  ; Includes bare "*" → /{local_peer_id}/* (local peer, all paths).
  return "/" + local_peer_id + "/" + path

path_rules_hold(path):
  ; §1.4's path rules, the one site (0.8.3.30). Called by
  ; validate_absolute_path (dispatch, storage) and by §6.5 admission on
  ; each normalized resource entry.
  for ch in path:
    if code_point(ch) <= 0x1F or code_point(ch) == 0x7F: return false
  if path contains "//": return false
  return true

validate_absolute_path(path):
  ; MUST be called after canonicalization on all tree paths (dispatch, storage,
  ; entity data path-reference fields). Every absolute path in the system MUST
  ; have a valid peer_id as its first segment — this is structural, not optional.
  ; NOT called on patterns — patterns may have wildcard segments (e.g., /*/*)
  ; which are valid pattern syntax but not valid peer_ids.
  ; NEVER_MATCH fails here by construction and needs no special case: its first
  ; segment is not a peer_id. This is the designed destination for the
  ; diagnostic canonicalize can no longer raise.
  ; EVERY CALLER MUST CONSUME THIS RETURN (0.8.2.20) — see the rule below.
  if not path_rules_hold(path):
    return error("path rules (§1.4)")
  if not starts_with(path, "/"):
    return error("not absolute")
  segments = split(path[1:], "/")   ; skip leading /
  if not is_peer_id(segments[0]):
    return error("invalid peer_id segment")
  ; 0.8.3.21: a segment that decodes as a peer-id in a form §1.5 does not
  ; admit names no peer. 0.8.3.24: decidable only where §1.5 DECLARES the
  ; form. A key_type with no declared form is left to is_peer_id above: the
  ; universal address space addresses identities this peer cannot verify
  ; (§1.4), and refusing them would make an older peer refuse every path
  ; rooted at a future algorithm's peer-ids (§1.5's agility path).
  if decode_peer_id(segments[0]) decodes as (kt, ht, digest)
     and has_declared_form(kt) and not in_declared_form(kt, ht, digest):
    return error("non-canonical peer_id segment")
  return ok

is_peer_id(segment):
  ; Peer IDs are Base58-encoded (§1.5, §7.4): Base58(key_type || hash_type || digest).
  ; For Ed25519 (identity form): 2 prefix bytes + the 32-byte key = 34 bytes → 46 Base58 characters.
  ; Future algorithms (larger keys, longer hashes) produce longer peer IDs.
  ; 46 is the minimum — no supported algorithm produces fewer bytes.
  ; All characters must be in the Base58 alphabet (§8.5).
  ; Implementations MAY raise the minimum based on their supported algorithm set.
  if len(segment) < 46: return false
  for ch in segment:
    if ch not in BASE58_ALPHABET: return false
  return true

matches_pattern(path, pattern):
  ; Both path and pattern MUST be canonicalized (absolute) before calling.
  ; Bare "*" is never a top-level input (canonicalizes to /{local}/*).
  ; The "*" check handles recursive sub-patterns from peer wildcard stripping.
  ; NEVER_MATCH never matches, in either operand (0.8.2.20). This arm is FIRST
  ; and is a matcher rule, not a property of the string: the arm below returns
  ; true for a bare "*" operand, so safety MUST NOT rest on a value merely
  ; looking unmatchable.
  if path == NEVER_MATCH or pattern == NEVER_MATCH: return false
  if pattern == "*": return true

  ; Peer wildcard: /*/rest — match any peer's subtree
  if pattern starts with "/*/":
    remainder = pattern[3:]              ; strip "/*/"
    ; path is /{peer_id}/rest — extract rest after peer segment
    second_slash = index_of(path[1:], "/")
    if second_slash < 0: return false
    path_rest = path[second_slash + 2:]  ; rest after /{peer_id}/
    ; Recurse on sub-path (both unprefixed after peer segment stripped)
    return matches_pattern(path_rest, remainder)

  ; Subtree: pattern/* — prefix match
  if pattern ends with "/*":
    prefix = pattern without trailing "*"
    return path starts with prefix

  ; Exact match
  return path == pattern
```

**`canonicalize` is total, and every consumer of its return domain is ruled `[MUST]` (0.8.2.20).**
`canonicalize` returns *a canonical path or `NEVER_MATCH`*; it does not fail. This replaces two
`error(...)` returns that **no normative call site in this document could consume** — `matches_scope`
ends `return matches_pattern(canonicalize(…), canonicalize(…))`, `check_resource_scope` does
`ct = canonicalize(…)`, and `is_covered_by` canonicalizes inline inside a matcher argument. A declared
failure mode that every caller structurally discards is not a contract.

**A total function only moves the hazard unless each consumer of the sentinel is told what to do with
it. This document defines six, and all six are ruled here (the sixth tabulated 0.8.3.42):**

| Consumer | Rule on `NEVER_MATCH` |
|---|---|
| `matches_pattern` (§5.4) | **MUST return false** for either operand — the arm above, stated first |
| `validate_absolute_path` (§5.4) | **MUST `error`** — it does so by construction (the first segment is not a peer_id), and this is the designed destination for the diagnostic: unlike a matcher, its callers have an error channel |
| `check_resource_scope` (§5.2), **in BOTH target arms** | An unmatchable **grant exclude MUST deny** — `return false` — and the arm MUST be evaluated **before** the arm's own overlap or match test. *(0.8.2.22 — the pattern arm's coverage test is correct in isolation and was unreachable: `patterns_overlap` `continue`s on a sentinel, skipping it. The concrete arm had the rule; the pattern arm had the same rule written one line too late.)* |
| `matches_scope` (§5.2), **its path-scope exclude arm** | An unmatchable **grant exclude MUST deny** — `return false` — evaluated before the exclude is matched; path-scope only, since `NEVER_MATCH` has no meaning on an id-scope dimension *(0.8.2.21; scoped 0.8.2.24)* |
| `effective_targets` (§5.2) | An unmatchable **caller exclude** entry **MUST cover every target** — the effective set is empty — evaluated before any target is tested *(0.8.3.29)* |
| Storage and tree access (§5.4's "all tree paths" MUST) | A path that canonicalizes to `NEVER_MATCH` **MUST NOT** be stored, used as a storage key, or resolved against the tree |

**A sentinel arm is a control-flow obligation, not a line `[MUST]` (0.8.2.22).** Where a consumer
guards against `NEVER_MATCH`, the guard MUST sit on every path that reaches the decision it protects.
Four of this document's exclude-reading sites take the sentinel; stating the rule per site is what
let one of them state it unreachably.

**And every `validate_absolute_path` call site MUST consume its return `[MUST]` (0.8.2.20).** This is
the same defect one function over and it is why the rule is stated as a class rather than patched at
`canonicalize`: both of this document's call sites — §1.4's `resolve_path` and §5.2's
`check_resource_scope` — invoked it for effect and **discarded the result**, one of them under a
comment reading `; MUST — reject malformed peer_id segment`. A validator whose verdict is dropped
enforces nothing. **Failure is fail-closed: refuse the request** — `400 invalid_path` where a caller
is being answered (§6.5), `DENY`/`false` inside an authorization predicate.

**Supersedes the `*/` rejection as an error.** A `*/`-leading pattern in a **request path** now matches
nothing rather than raising a diagnostic nobody receives. Such a request is refused `400 invalid_path` at
§6.5's resource admission; inside an authorization predicate the sentinel matches nothing, which is what
makes a path that reaches one without admission safe (0.8.3.29).

> ⛔ **BUT THE SENTINEL'S SAFETY IS DIRECTIONAL, AND `0.8.2.20` ARGUED IT FROM ONE SIDE ONLY
> `[corrected 0.8.2.21]`.** *Matches nothing* is fail-**closed** in an `include` — covers nothing, so
> the grant grants nothing — and fail-**OPEN** in an `exclude`: carves out nothing, so **the grant is
> silently wider than its author wrote.** The worked case is a plausible spelling, not a contrived
> one: a granter writing `exclude: ["*/secret"]` for *not `secret`, in any peer's namespace* gets an
> exclusion that excludes nothing, with no error anywhere, because the sentinel is designed not to
> raise.

**So a capability carrying an unmatchable PATH-SCOPE pattern is INVALID `[MUST]` (0.8.2.21; scoped to
path-scope 0.8.2.24).** At mint, at delegation, and at chain verification, a capability any of whose
**`handlers` or `resources`** scope patterns canonicalizes to `NEVER_MATCH` MUST be refused —
**`400 invalid_path`** at an authoring surface (§6.2 `request` / `delegate`), and treated as an invalid
capability at verification (§5.5): `verify_capability_chain` refuses the link **`403 capability_denied`**, with
M3's structural checks and before any signature (0.8.3.42).

> **It does NOT reach `operations` or `peers` `[MUST]` (0.8.2.24).** `NEVER_MATCH` is a §5.4 **path**-
> canonicalization sentinel; an id-scope pattern is a literal identifier and is never put through the
> §5.4 transforms (§5.2, *id-scope pattern grammar*). Ranging this rule over every dimension refused a
> legitimate grant at mint on a property that says nothing about it — an `operations` exclude of
> `*/apply` reads as an escaping path to the canonicalizer and as an ordinary literal to the matcher
> that will actually evaluate it. **The hazard the rule exists for — an exclude that carves out
> nothing, leaving a grant silently wider than its author wrote — is real on id-scope too, and this
> sentinel does not detect it:** under the id-scope grammar every non-`*` pattern is a literal, and a
> literal is never structurally unmatchable. Closing that arm needs a vocabulary the matcher does not
> have and is deliberately left open rather than given a second sentinel.

- **This is the admission argument applied to the party who is still present.** A request path is
  admitted and matched; a **grant** is authored once and evaluated thousands of times, and the
  authoring step is the only moment the **granter** — the party the widening harms — can be told.
- **It is a MUST rather than a MAY because the two readings diverge across a peer boundary.** One
  conformant peer refusing the capability and another honouring a grant wider than written are
  **different authorization decisions on the same bytes**, which is the class this specification pins
  rather than leaves open.
- **And the scope check fails closed anyway** — `matches_scope` and `check_resource_scope` treat an
  unmatchable `exclude` entry as covering everything. **Two layers, because a single layer that
  caller-or-author input can make vacuous is the defect this revision family exists to close.**
  `matches_pattern` itself is unchanged and stays uniform over its operands: the position-dependent
  reading belongs where the position is known.

### Path validation is a property of the BOUNDARY, not of the channel `[MUST]` (0.8.2.21)

**Every path that reaches the location index, the content store, or the tree is validated at that
boundary — whatever carried it.** A resource target, a URI suffix, a `params` field, an entry of a
caller-supplied array, or a path the handler built by concatenation are all the same kind of input at
the point of use.

- **A boundary MUST NOT assume its input was validated upstream, and MUST NOT assert on a malformed
  path.** A store or index boundary that panics, aborts, or invokes undefined behaviour on
  caller-derived input is a **remote denial of service**.
- **Fail closed:** a read at an invalid path is **absent**, a write to one is an **error**, and the
  request is answered **`400 invalid_path`**.
- **A comment asserting the input is pre-validated is not an enforcement point.**

> **Why this is stated as a property rather than added to a list of channels.** §5.4's validation MUST
> already says *"all tree paths (dispatch, storage, entity data path-reference fields)"* and §6.7's
> rule already names *"URI, resource targets, params"* — **and a pre-validator keyed to the resource
> target alone still satisfies a reading of it**, because a rule stated over an
> enumeration of channels invites an implementation that enumerates channels. `system/tree:extract`
> (`paths[]`) and `:merge` (`target_prefix`) derive tree paths from `params`, which no
> resource-target pre-validator ever sees. **The shape is a wire-reachable remote denial of
> service**: any authenticated peer holding an ordinary grant can crash the connection task of a peer
> built that way. **This is `0.8.2.20`'s `G6` class one layer down — a declared contract no call site honours —
> with the verdict not merely discarded but converted into a crash.**

Callers MUST canonicalize both the path and the pattern before calling `matches_pattern`. The `check_permission` algorithm (§5.2) canonicalizes **request paths and handler patterns** against the local `peer_id`, and **a grant's resource patterns against the `peer_id` of the granter of the capability that carries it** (§5.5a) (0.8.3.32). Handler path-level checks (§6.3) do the same for data paths and the patterns they are checked against. Two capabilities compared with each other — a child and its parent, a mint and the capability that authorized it — are each canonicalized in their own granter's frame before they are compared (§5.6). Canonicalization ensures all paths and patterns are absolute — `/*/` always has a real peer_id to strip, and peer-relative grant patterns match their absolute equivalents.

**No reverse canonicalization.** There is no operation that removes a peer ID prefix from a path. Canonicalization is one-directional: peer-relative → absolute. If a handler needs a key relative to a known prefix (e.g., for trie binding construction), it MUST trim the full known prefix (`/{known_peer_id}/{known_prefix}`), not strip an arbitrary peer ID. Stripping an arbitrary peer ID loses information in multi-peer scenarios: `/{peerA}/data/file` stripped to `data/file` is indistinguishable from `/{peerB}/data/file` stripped to `data/file`. Trimming a known prefix preserves the invariant that the caller knows exactly which peer's data it is operating on.

Pattern types in entity data (peer-relative, canonicalized to absolute before matching):
- `*` → `/{local_peer_id}/*`: local peer, all paths
- `pattern/*` → `/{local_peer_id}/pattern/*`: local peer, subtree
- `pattern` → `/{local_peer_id}/pattern`: local peer, exact
- `/*/*`: all peers, all paths
- `/*/pattern/*`: all peers, subtree
- `/{P}/pattern/*`: specific peer, subtree

**Structured grants.** Each grant entry has six fields (§3.6):

| Field | Type | Required | Purpose |
|-------|------|----------|---------|
| `handlers` | `system/capability/path-scope` | Yes | Handler scope — which handlers can be called |
| `resources` | `system/capability/path-scope` | Yes | Data path scope — which paths can be accessed (with optional excludes) |
| `operations` | `system/capability/id-scope` | Yes | Operation scope — which operations are authorized |
| `peers` | `system/capability/id-scope` | No | Peer scope — which peers the grant applies to. Default: local peer only (§3.6) |
| `constraints` | `map_of: primitive/any` | No | Domain-specific narrowing fields — handler-interpreted. Keys can't be dropped during delegation (§5.6). |
| `allowances` | `map_of: primitive/any` | No | Domain-specific expanding fields — handler-interpreted. Keys can't be added during delegation (§5.6). |

Each field has exactly one semantic purpose. `handlers` answers *who processes the request*. `resources` answers *what data can be accessed*. `operations` answers *what can be done*. `peers` answers *which peers are in scope*. `constraints` answers *what domain-specific restrictions apply* (narrowing — absence means unconstrained). `allowances` answers *what domain-specific expansions are granted* (expanding — absence means most restricted). Path dimensions use `system/capability/path-scope`; identifier dimensions use `system/capability/id-scope`. Both have `include` (required) and `exclude` (optional) arrays. Domain-specific dimensions use `map_of: primitive/any` — CBOR maps with string keys and handler-interpreted values.

All scope fields support pattern matching (§5.4) including `*` for match-all. `operations: {include: ["*"]}` matches any operation — this enables root/admin grants without enumerating every handler's operations. `operations` and `peers` match by §3.6's id-scope grammar (a bare `*`, and a trailing `/*` by literal segment-prefix); `handlers` and `resources` by §5.4's path matcher. An `exclude` matches by the same rule as its dimension's `include` (0.8.3.42).

`resources` MAY have an empty include array `{include: []}` for handlers that do not access tree paths. The capability handler, for example, processes `request`, `delegate`, and `revoke` operations without reading or writing tree data. An empty `resources.include` signals that the grant authorizes handler access only — `check_permission` passes (handler + operation match) and no path-level scope is granted. `check_path_permission` returns DENY for all paths when no resources match, which is correct — the handler does not need path access.

**Two-level authorization model.** Every request requires both handler scope and path scope authorization:

1. **Dispatch scope** (`check_permission`, §5.2): The capability MUST contain a grant where the `handlers` scope matches the resolved handler pattern, the `operations` scope includes the requested operation, and the `peers` scope includes the target peer. When the EXECUTE includes a `resource` field, the same grant's `resources` scope must also cover the resource. This check happens at dispatch, before the handler runs. All matched dimensions must come from a single grant entry.

2. **Path scope** (handler-specific): Each handler enforces path-level checks against the authority §6.8 selects for the access — for an access that exercises a principal's authority, that principal's capability **and** the handler's serve bound (`check_caller_path`, §6.3); on the handler's own behalf, the handler's grant (0.8.3.1; ceiling 0.8.3.2). The check is `check_path_permission` (§6.3), which uses `matches_scope` against `handlers`, `operations`, and `resources` scopes. Domain handlers implement equivalent checks. When `resource` is absent, handler-level path checks are the sole resource enforcement. Excludes within `resources.exclude` are applied at this level via `matches_scope`.

3. **Both levels MUST pass.** Handler scope alone does not authorize any data access. A matching `resources` entry alone does not authorize reaching the handler.

**The handler-level path check is not secondary `[MUST]` (0.8.2.20).** The dispatch-level
`check_permission` authorizes the request the caller *made*; the handler-level check authorizes the
path the handler is *about to touch*. These differ whenever any part of the subject is derived after
dispatch — a caller exclusion (`effective_targets`), a path resolved at handler time, a listing
expanded per entry, a merge resolving snapshot content into individual writes. **Where the
dispatch-level check can be made vacuous by caller-controlled input it is not a primary check, and the
handler-level check is the enforcement.** Earlier revisions characterized it as *defense-in-depth when
`resource` is present*, on the premise that the dispatch-level check handles the primary resource
check; **a caller exclusion is the case where that premise is false** — a caller supplying an `exclude` covering its
own target reaches `ALLOW` having had nothing checked. A characterization asserting the premise is
wrong on its own terms and **is withdrawn**, here and at §6.3, §6.7, §9.1 and the §8 layer table.

**The subject rule — what a handler may act on `[MUST]` (0.8.2.20).** The subject a handler acts on
**MUST** be drawn from `effective_targets`: `subject ⊆ effective_targets(ctx.resource,
ctx.local_peer_id)`. **A handler MUST NOT act on a target `effective_targets` excluded, and MUST NOT
widen the set.**

- For an operation **requiring exactly one resource**, the subject is `effective[0]` and §3.3's
  cardinality rule selects the error inputs. **Indexing `resource.targets[0]` is non-conformant** even
  where the cardinality check was performed on the effective set — `targets:[P,Q] exclude:[P]` with `Q`
  in-grant has effective `[Q]`, size one, so the arithmetic says *proceed* while `targets[0]` is `P`.
  **The cardinality check is the ambiguity rule and carries none of the authority; the selection does.**
- For an operation whose specification defines a **set-valued** subject, the subject is the whole
  effective list. *(No such operation exists in the corpus at 0.8.2.20 — every specified block requires
  exactly one. The general form is stated here so the first one that is specified does not re-derive
  it, and so the rule is not a special case of its own worked example.)*
- **Where a handler expands a subject into paths** — a pattern target, a prefix — **every path the
  expansion yields is a path derived within the caller's request**: it is checked under §6.8 row 1
  (`check_caller_path`, §6.3), **and a path the request's own `resource.exclude` covers
  (`is_covered_by`) MUST NOT be acted on `[MUST]` (0.8.3.1).** `effective_targets` keeps a pattern
  target that a narrower caller exclude does not cover, and `check_resource_scope`'s pattern arm
  admits it *because* the caller excluded what the grant excludes; this is the consumer that makes
  that exclude bind on the paths the pattern reaches. An excluded member is omitted, as the listing
  filter omits; no code is added.

Where both checks are available, a peer satisfies this rule by deriving its subject from
`effective_targets`; the handler-level path check is what makes the guarantee hold for subjects derived
any other way. **Neither is made redundant by the other** and this document does not mandate two sites:
a peer deriving every subject from `effective_targets` is conformant with one.

4. **Leading slashes required.** All canonicalized paths start with `/` (§1.4). The canonical form is `/{peer_id}/rest/of/path`. Peer-relative paths (`rest/of/path`) are resolved to absolute form by canonicalization (§5.4). Pattern matching operates on absolute paths and absolute patterns.

The initial grants (§4.4) demonstrate structured grants:
```
{ handlers:   {include: ["system/tree"]},
  resources:  {include: ["system/type/*", "system/handler/*"]},
  operations: {include: ["get"]} }
{ handlers:   {include: ["system/capability"]},
  resources:  {include: []},
  operations: {include: ["request"]} }
```

Each grant is self-describing: handler, data paths, and operations are all visible. Path dimensions use `system/capability/path-scope`; identifier dimensions use `system/capability/id-scope`.

**Delegation and attenuation.** Parent grants broad access:

```
; Parent: full files access through tree and files handlers
grants: [
  { handlers:   {include: ["system/tree", "local/files"]},
    resources:  {include: ["local/files/*"]},
    operations: {include: ["get", "put", "read-metadata"]} }
]

; Delegated: read-only, tree handler only, restricted to home subtree
grants: [
  { handlers:   {include: ["system/tree"]},
    resources:  {include: ["local/files/home/*"]},
    operations: {include: ["get"]} }
]
```

Valid attenuation: `{include: ["system/tree"]}` ⊂ `{include: ["system/tree", "local/files"]}`, `{include: ["get"]}` ⊂ `{include: ["get", "put", "read-metadata"]}`, `{include: ["local/files/home/*"]}` ⊂ `{include: ["local/files/*"]}`. All three dimensions narrow.

**Cross-handler data access.** A grant's `handlers` and `resources` scopes are independent — a handler can be authorized to access data paths outside its own namespace:

```
{ handlers:   {include: ["system/tree"]},
  resources:  {include: ["local/files/*", "local/processes/*"]},
  operations: {include: ["get", "put"]} }
```

This authorizes the tree handler to read and write at file and process paths. The handler and the data it accesses are separate dimensions.

### 5.5 Delegation Chain Verification

**Cap-chain format-code freeze (v7.66 normative).** A cap chain's "format-code" is the `content_hash_format` (per §1.2) of the cap entities themselves — i.e., the leading varint of each link's own `content_hash`. A cap chain whose links have `content_hash_format = X` SHALL NOT be extended with links at format `Y ≠ X` unless the chain's effective signer set re-signs the cross-format boundary. Implementations SHALL refuse to verify cap chains crossing format-code boundaries without a continuous signer-set re-signing event. Verification of prior-format entities under prior-format chains remains valid indefinitely. A cap chain's links MAY reference target entities (via `system/hash` fields such as `grantee`, `granter`, `signer`) under a different `content_hash_format` than the chain itself; resolution of those targets uses the §1.2 format-code-in-hash interpretation (NOT this freeze rule). The freeze applies to the chain's own link `content_hash`es, not to signed targets. Today only `0x00` is in production use; the freeze rule is structurally inert and exists to constrain future format-code transitions when proposed.

**Validity `[MUST]` (0.8.3.26).** A time-bounded statement with interval `[start, end)` is valid at a verifier iff **`start < end` and `start − S ≤ now < end + S`**, with `now` the verifier's clock and `S` its skew: at most **300 s** (a protocol constant), RECOMMENDED 30 s, declared in its documentation and its `hello` (`skew_ms`). A capability or link: `start = not_before` if present else `created_at`; `end = expires_at` (absent: no end). Below `start − S` is not yet valid (**403 `capability_not_yet_valid`**); at or past `end + S`, or an empty interval, is expired (**403 `capability_expired`**). Every link of a chain is judged by this one predicate (§5.2 step 4). **A link whose `created_at` is later than `now + S` is 403 `capability_not_yet_valid`, whatever its `not_before` `[MUST]`** (§5.7's rule, at the same step; 0.8.3.42), and this test is decided before the interval test. **Its code is emitted at validity's step:** §5.2's order puts validity after the chain step and after scope, and the order governs the code emitted, never where the work is done. So a link that fails this test and a chain-step test (it also outlives its parent, §5.7) answers the chain step's **403 `capability_denied`**, and one that fails this test and scope answers scope's. At a sender presenting a credential its target minted (§1.4), this test does not apply, as the interval test does not: §5.7's measure there reads the target's `created_at` uncapped, and the target judges the credential on arrival, in its own clock.

**Shared chain-walk primitive.** All authority-chain traversal in the protocol uses a single shared walker. The walker always walks to root — no early return on match or any other condition. Chain reachability is enforced by construction.

```
collect_authority_chain(cap, resolve_fn):
  ; Walks the full authority chain from cap to root (parent = null).
  ; Returns ordered [cap, parent, grandparent, ..., root] or error.
  ; resolve_fn controls where parent entities are looked up.
  ; This is the ONLY place in the protocol where parent-chain
  ; resolution happens.
  chain = []
  current = cap
  depth = 0                      ; counts delegations: a root alone is depth 0
  max_depth = 64                 ; Implementation-defined; 64 SHOULD be default

  while current is not null:
    if depth > max_depth:
      return error(ChainTooDeep)   ; at verify_request: 400 chain_depth_exceeded
                                   ; (§4.10 (b); 0.8.3.42)
    chain.append(current)
    if current.data.parent is null:
      return chain               ; root reached — full chain collected
    if unsupported_format(current.data.parent):   ; §5.2; 0.8.3.42
      return error(UnsupportedHashFormat)   ; 400 unsupported_content_hash_format,
                                            ; never looked up or read as a miss (§1.2)
    current = resolve_fn(current.data.parent)
    if current is null:
      return error(ChainUnreachable)   ; at verify_request: the chain step's linkage
                                       ; refusal, 403 capability_denied (0.8.3.42)
    depth += 1
```

`max_depth` bounds the cost of collecting before validation. Implementations MUST enforce the default of 64 unless they can demonstrate validation cost remains bounded at their chosen limit.

**Dispatch-time chain verification.** `verify_capability_chain` collects the full chain, then validates each level:

```
verify_capability_chain(capability, included, local_peer_id):
  ; PRECONDITION -- RESOLUTION INTEGRITY (0.8.2.23), as §5.2. Stated on this
  ; function and not only on verify_request because §1.4's
  ; presented-authority arm (PD-2) calls this DIRECTLY, with a bundle merged from a
  ; parent envelope's `included`, and deliberately relaxes root-trust -- so it
  ; loses the local-rooted check that incidentally blocked a mis-addressed
  ; granter. A guard placed only in verify_request does not cover this caller.
  ;
  ; `included` is the set of entities admitted to this verification, and the
  ; chain is read from it alone (0.8.3.42): for a request, the request's
  ; `included`; for authority a handler stored, the entities it persisted
  ; (§6.5); for §1.4's presented-authority arm, the merged bundle.
  ;
  ; Evaluation timestamp: sampled ONCE per verdict (v7.76). `t` is a Layer-1
  ; input (§5.10) — the verdict is a function of the chain and `t`, and per-link
  ; re-sampling is forbidden (it would make the verdict depend on wall-clock
  ; drift within a single chain walk). Callers MAY pass `t` in instead of
  ; sampling here.
  t = now()
  chain = collect_authority_chain(capability, fn(hash) { included[hash] })
  if is_error(chain):
    return DENY

  ; M3 structural validity (multi-sig) — checked for every entity BEFORE any
  ; signature verification, so M3 violations surface as 403 capability_denied.
  for entity in chain:
    if entity.data.granter is a multi-granter:
      if entity.data.parent is not null: return DENY          ; multi-sig is root-only
      multi = entity.data.granter
      if len(multi.signers) < 2: return DENY
      if has_duplicates(multi.signers): return DENY
      if multi.threshold < 2 or multi.threshold > len(multi.signers): return DENY
    ; §5.4's rule, with M3's structural checks and before any signature
    ; (0.8.3.42): a link any of whose handlers or resources patterns, include
    ; or exclude, canonicalizes to NEVER_MATCH is an invalid capability, 403
    ; capability_denied. Whether a pattern canonicalizes to NEVER_MATCH does
    ; not depend on the frame it is read in (§5.4 canonicalize).
    for grant in entity.data.grants:              ; absent or not an array: no grants
      if grant is not a map: continue
      for scope in [grant.handlers, grant.resources]:
        if scope is not a map: continue
        for p in (scope.include or []) + (scope.exclude or []):
          if p is a text string and canonicalize(p, local_peer_id) == NEVER_MATCH:
            return DENY                           ; 403 capability_denied

  ; Every address the walk resolves, tested for its format where it sits and
  ; before any is looked up (§5.2; 0.8.3.42): a single-sig granter, EVERY
  ; listed signer of a multi-granter (the loops below stop early, so a test
  ; made only where a signer is looked up would answer one root two ways by
  ; the order of its list), and each grantee. Each is DENY with 400
  ; unsupported_content_hash_format, named (§1.2).
  for entity in chain:
    if entity.data.granter is a hash:
      if unsupported_format(entity.data.granter): return DENY
    else:
      for s in entity.data.granter.signers:
        if unsupported_format(s): return DENY
    if unsupported_format(entity.data.grantee): return DENY

  ; Root check — root granter must be the local peer (M6: generalized for multi-sig)
  root = chain[len(chain) - 1]
  if root.data.granter is a hash:
    ; Single-sig root — unchanged
    root_granter = included[root.data.granter]
    ; A system/peer carries no peer_id field (§3.5, v7.65) — it is DERIVED (§7.4).
    if root_granter is null or peer_id_of(root_granter) != local_peer_id:
      return DENY
  else:
    ; Multi-sig root: the local peer MUST be in the signer set AND have signed.
    ; (Root check runs before the per-link loop; this branch verifies its own
    ;  signature rather than relying on Site 1.) Generalizes "root granter must
    ;  be local peer" to "local peer must have jointly authorized this root."
    multi = root.data.granter
    local_in_validated_signers = false
    for candidate in multi.signers:
      candidate_identity = included[candidate]
      if candidate_identity is null: continue
      if peer_id_of(candidate_identity) != local_peer_id: continue   ; derived, §7.4
      if signature_verifies(root.content_hash, candidate, candidate_identity, included):
        local_in_validated_signers = true             ; any verifying one (0.8.3.29)
        break
    if not local_in_validated_signers: return DENY

  ; Per-level validation
  for i in 0 .. len(chain) - 1:
    current = chain[i]

    ; Signature (M4: branch on granter shape)
    if current.data.granter is a hash:
      ; Single-sig path (unchanged)
      granter = included[current.data.granter]
      if granter is null: return DENY
      if not signature_verifies(current.content_hash, current.data.granter, granter, included):
        return DENY                              ; any verifying one (0.8.3.29)
    else:
      ; Multi-sig path: K valid signatures from the constituent signer set.
      ; The multi-granter is structurally valid here (M3 pass ran above); the
      ; threshold-range guard is defensive. Consults only embedded signer hashes
      ; and signatures — no identity-status/revocation check (that lives in the
      ; identity extension; core multi-sig sees concrete identity hashes only).
      multi = current.data.granter
      if multi.threshold < 2 or multi.threshold > len(multi.signers): return DENY
      seen = empty set
      valid = 0
      for candidate in multi.signers:
        if candidate in seen: continue          ; defensive dedupe
        seen.add(candidate)
        candidate_identity = included[candidate]
        if candidate_identity is null: continue
        if signature_verifies(current.content_hash, candidate, candidate_identity, included):
          valid += 1                            ; any verifying one (0.8.3.29)
          if valid >= multi.threshold: break
      if valid < multi.threshold: return DENY

    ; Grantee resolution (per v7.39 PR-3). grantee MUST resolve to a present
    ; system/peer entity in `included`, the entities admitted to this
    ; verification (above; 0.8.3.42). Lookup table is the same as for granter resolution
    ; (no new envelope field required). Per-link, not just at the leaf —
    ; every cap in the chain has its own grantee, and each MUST resolve.
    ; Self-caps (grantee == granter, e.g., handler grants and root self-caps)
    ; resolve naturally because the granter's identity is already required above.
    ; Caps with unresolvable grantee (ZERO_HASH (§1.2), or any other hash not present)
    ; are rejected with status 401 `unresolvable_grantee` at chain validation.
    grantee_identity = included[current.data.grantee]
    if grantee_identity is null: return DENY    ; 401 unresolvable_grantee

    ; Temporal validity — the §5.5 Validity predicate, `t` sampled once at
    ; function entry (v7.76; NOT re-sampled per link), S the verifier's skew.
    ; On the request path these codes are step 4's, emitted after scope (§5.2).
    start = current.data.not_before if present else current.data.created_at
    end   = current.data.expires_at                       ; null = no end
    if current.data.created_at > t + S: return DENY       ; 403 capability_not_yet_valid (0.8.3.42)
    if end is not null and start >= end: return DENY      ; 403 capability_expired
    if t < start - S: return DENY                         ; 403 capability_not_yet_valid
    if end is not null and t >= end + S: return DENY      ; 403 capability_expired

    ; Delegation (not for root — root has no parent)
    if i < len(chain) - 1:
      parent = chain[i + 1]
      if not hash_equals(parent.data.grantee, current.data.granter): return DENY
      if not is_attenuated(current, parent, local_peer_id): return DENY
      if not check_delegation_caveats(parent, current, i): return DENY

  ; (The root's signature was already verified by the per-link loop above —
  ;  it iterates 0 .. len(chain)-1 inclusive; the i < len(chain)-1 guard only
  ;  skips the root's *delegation* check, not its signature. The former
  ;  redundant root-signature tail block was removed with the M4 multi-sig
  ;  amendment, where it no longer type-checks for multi-granter roots.)

  return ALLOW
```

**Behavioral note — error precedence.** The leaf's `grantee` tests (§5.2) precede the walker. Of the rest, a collection error (`ChainUnreachable`, `ChainTooDeep`, or `UnsupportedHashFormat` for a `parent` under a format the peer does not run) takes precedence over per-level validation (0.8.3.42) — e.g., bad signature at level 0 AND unreachable parent at level 1: the walker errors before validation runs. The annotations on the walker's errors are `verify_request`'s; `check_creator_authority` answers a different question with the same walker, and its callers map its outcomes. Both fail closed; the difference is which error code fires. Implementations with negative tests asserting on specific error codes for compound-failure cases will need updating.

**Root trust.** Root capabilities MUST be granted by the local peer — the granter's identity entity MUST have `peer_id == local_peer_id`. **A root the local peer signed is honored only while the local peer holds its issuance record of it (§5.1, 0.8.3.34).** The record is checked as its own step, after revocation of every link (§5.2 step 4b): with no record, `403 capability_denied`. For a multi-sig root, the local peer holds its record of having signed it. Where root trust is relaxed (the presented-authority arm, §1.4), the check of the record is relaxed with it: it is the issuer's, made where the chain is checked against the issuer. The peer is the sole root authority for its own capabilities. **For a multi-sig root** (granter is a `system/capability/multi-granter`), this invariant generalizes to: the local peer MUST be in the cap's `signers` set AND MUST have signed (M6 above). The K-of-N group jointly authorizes the cap *at issuance*; subsequent use is locally rooted — this primitive is about who jointly authorized the cap, not about who can use it from where. (So joint-account/escrow consumers each hold their *own* multi-sig cap rooted at their own runtime peer, referencing the same logical joint authority; cross-peer use of another participant's cap is not a model this primitive supports — that would need polymorphic grantee, which is out of scope.) The peer issues root capabilities during connection setup (§4.4) and through its capability management logic. All subsequent capabilities trace back to these peer-issued roots through delegation chains. The peer controls what grants it issues and to whom — a connecting peer's identity, group membership, or role can inform the initial grant, but the local peer is always the granter.

**Creator-authorization check.** Extensions that embed capability references in entity data (for later dispatch by a system handler) need to verify that the writer of the entity is in the embedded capability's authority chain. The following helper uses `collect_authority_chain` and returns the collected chain alongside the result, so callers can persist the chain without re-walking:

```
check_creator_authority(cap, writer_identity, ctx):
  ; Collects the full chain, checks reachability, then checks identity.
  ; Three outcomes:
  ;   error(ChainUnreachable) → 404, chain is broken
  ;   (false, chain)          → 403, writer not in chain
  ;   (true, chain)           → chain valid, writer authorized, chain
  ;                             available for persistence
  chain = collect_authority_chain(cap, fn(hash) {
    ctx.included[hash]
    ; WHAT THE REQUEST CARRIES, AND NOTHING ELSE (0.8.3.42). The store is not
    ; read: the writer's request carries the embedded capability's chain
    ; (§5.8, §6.5), and a store arm would answer by whether the peer holds a
    ; chain under a parent the writer named. The `included` address arrives
    ; on the wire; it is covered by the §5.2 / §5.5 resolution-integrity
    ; precondition.
  })
  if is_error(chain):
    return (false, [], chain.error)

  found = false
  for entity in chain:
    if entity.data.granter is a hash:
      if hash_equals(entity.data.granter, writer_identity):
        found = true
        break             ; identity check can stop — chain already fully walked
    else:
      ; Multi-sig granter (M7, strict-with-signature): the writer counts as in
      ; the chain only if they are in the signer set AND actually signed this
      ; link — being listed-but-unsigned does not authorize.
      multi = entity.data.granter
      if writer_identity not in multi.signers: continue
      ; The writer's identity, too, is what the request carries (0.8.3.42).
      writer_identity_entity = ctx.included[writer_identity]
      if writer_identity_entity is null: continue
      if signature_verifies(entity.content_hash, writer_identity, writer_identity_entity, ctx.included):
        found = true                            ; any verifying one (0.8.3.29)
        break

  return (found, chain, nil)
```

Callers map the three outcomes to status codes. On `not found`, the caller MUST NOT persist the collected chain — rejected requests do not contribute to local state.

Status: SHOULD. Implementations SHOULD share one `collect_authority_chain` implementation across all chain-walk use sites. Extensions using `check_creator_authority`: continuation install (EXTENSION-CONTINUATION), subscription subscribe (EXTENSION-SUBSCRIPTION), compute install audit static-literal capability check (EXTENSION-COMPUTE).

#### 5.5a Cap-Resource Canonicalization (normative)

Capability resource patterns canonicalize identically to request paths (per §1.4 / §5.4). The same rule that applies to incoming request paths applies uniformly to the patterns recorded in a cap's `resources` array.

- **No leading `/` (peer-relative form):** the pattern is local-peer-namespace-only. A bare `*` means `/{granter_peer_id}/*` — the granter's own namespace, NOT a universal cross-peer wildcard.
- **Leading `/` (absolute / universal form):** the leading `/` is the signal that the pattern names a peer position explicitly. The first segment after `/` is the peer; the remainder is the path within that peer's namespace. The peer position MUST be either `{specific_peer_id}` (a named peer) or `*` (all peers). Cross-peer authority MUST be expressed in this form.

Examples:
- `*` → `/{granter_peer_id}/*` (peer-local wildcard, current peer only)
- `path/x` → `/{granter_peer_id}/path/x` (peer-local specific path)
- `/{specific_peer_id}/path/x` (specific peer, absolute)
- `/*/path/x` (all peers, specific path)
- `/*/*` (all peers, all paths — open-access)

Open-access caps (e.g., dev-mode connection caps) MUST include `/*/*` plus `peers: ["*"]` for full cross-peer coverage. Capabilities are security-critical; bare `*` MUST NOT be interpreted as universal — the safer "local-namespace-only" reading is the only conformant interpretation. Cross-impl test vector: TV-CAP-RESOURCE-CANONICALIZATION (per VALIDATION-MATRIX-IDENTITY-FOUNDATIONS).

**Cross-peer dispatch caps MUST use explicit resource form (normative).** The §5.5a canonicalization rule above governs how a peer-relative pattern resolves — it canonicalizes against the **granter's** `peer_id`, not the local/verifier `peer_id`. A capability's resource patterns canonicalize against its granter's `peer_id`. Consequently, peer-relative resource patterns (bare `*`, `system/foo`, etc.) on a capability are **granter-local**: they authorize action only within the granter's own namespace.

A capability minted to authorize action against **another peer's** namespace (cross-peer dispatch) MUST express its resources in explicit cross-peer form — either a fully-qualified URI (`entity://{target_peer_id}/...`), an absolute path (`/{target_peer_id}/...`), or a cross-peer wildcard (`/*/...` / `/*/*`). A bare peer-relative resource on a foreign-granted cap does NOT authorize the target peer's namespace; presenting such a cap cross-peer MUST fail at dispatch with **403 `capability_denied`**.

This is the documented consequence of §5.5a's granter-frame canonicalization, not a new rule. The subtlety is that canonicalizing cap resources against the verifier's `local_peer_id` rather than the granter's `peer_id` leaves the bug latent — the two are byte-identical for same-peer capabilities, so only the foreign-granter case (a cap minted by one peer and presented against another) exposes it. The conformance vector `captok_form_dispatch_minted_pl_presented_xpeer` exercises exactly that case.

**Operator-facing consequence**: cross-peer cap minting helpers (test fixtures, integration test scaffolds, role-derived token helpers, multi-sig helpers, **continuation install helpers**) MUST use explicit cross-peer form for cap resources. *(Continuation install helpers are named explicitly because they are the only class on this list reachable in production rather than in test scaffolding: a `dispatch_capability` is minted by one peer, persisted at another, and later wielded by that second peer against its own namespace — the foreign-granter case, by construction, on every install. `EXTENSION-CONTINUATION` §3.5 carries the worked example.)* Helpers that use peer-relative form on foreign-granted caps are non-conformant. Conformance vector: `captok_form_dispatch_minted_pl_presented_xpeer` (V2(a), per GUIDE-CONFORMANCE §9).

**§5.5a applies on four surfaces (normative; the fourth 0.8.3.32).** The granter-frame canonicalization rule above applies wherever a capability's resource patterns are matched against a target path:

1. **Dispatch boundary** — when `verify_request` checks whether a presented capability covers an incoming request's target path. Conformance gate: V2(a) `captok_form_dispatch_minted_pl_presented_xpeer`.
2. **Chain attenuation per-link** — when `verify_capability_chain` walks parent → child links and checks `is_attenuated(child, parent)`, the resource subset-check on each link MUST canonicalize each side against THAT link's own granter `peer_id`. Conflating the per-link frames lets a foreign-granted bare `*` (which should canonicalize to `/{granter}/*`, the granter's own namespace) silently canonicalize to the verifier's `/{verifier}/*` and falsely pass attenuation. Conformance gates: `AUTHZ-ATTENUATION-FOREIGN-GRANTER-1` (V1' standard), `AUTHZ-ATTENUATION-FOREIGN-GRANTER-DEEP` (4-link, two foreign mids — rules out first/last-link special-casing), `AUTHZ-ATTENUATION-FOREIGN-GRANTER-WILDCARD-LEAF` (wildcard-vs-wildcard subset arithmetic).
3. **Handler-internal re-check** — when a handler re-authorizes a params-derived path per §3.2 (confused-deputy) against the caller's capability, the resource pattern MUST canonicalize against the capability's granter `peer_id`. **Gated indirectly by V2(a) in iterate-all-grants architectures** (the common case): any cap whose grant would escalate via params-path re-check also trips V2(a) at dispatch, because the same canonicalization site governs both checks. Impls that ship a **grant-indexed re-check** architecture (where a specific grant is consulted at re-check rather than iterate-all-admits-first-match) MUST canonicalize the re-check resource pattern against the source grant's granter; conformance gating for such architectures is out of scope here.
4. **A mint at a caller's request** (0.8.3.32) — whenever a peer creates or signs authority because a caller asked (§6.2 *Mints at a caller's request*: `request`, `configure`, `register`, and every extension mint on a caller's behalf), the subset check reads **what is minted in the minting peer's frame** and **the presented capability in its granter's frame**: `canon(new, local_peer_id) ⊆ canon(presented, granter(presented))`, resources dimension only; handlers and the `peers` default are local on both sides (§5.4, §1.4). A multi-sig root's frame is the evaluating peer's. **Both single-frame readings are non-conformant**: reading both sides locally admits a mint outside the presented capability and refuses one inside it; reading both sides in the caller's frame admits a mint the caller's granter never wrote. `delegate` is bounded by its parent link under surface 2 and is not a mint under this surface. A peer-relative pattern in a foreign-granted capability is not refused: read in its granter's frame, it names the granter's namespace and grants nothing beyond it.

**Dual-bug-shape footnote (informative).** TWO structurally distinct implementation architectures can exhibit the per-link chain-walk bug class:

- **Canon-against-wrong-frame.** The chain walk canonicalizes resources per-link, but against `local_peer_id` instead of the link's granter.
- **No-canon-before-wildcard-shortcircuit.** The chain walk has a bare-`*` universal-wildcard short-circuit that fires BEFORE per-link canonicalization, so foreign-granted `*` slips through as universal-match without ever being canonicalized.

Both surface as 200 admit on the `AUTHZ-ATTENUATION-FOREIGN-GRANTER-*` vectors; both fix via per-side granter canonicalization before any subset-check or wildcard match. The normative requirement is per-side granter canonicalization regardless of implementation architecture.

### 5.6 Attenuation Rules

Child MUST be <= parent (can only restrict, never amplify). Exclude checking is **per-scope** — each child scope must inherit the excludes of the parent scope that covers it. This prevents a delegating peer from splitting grants to move an exclude onto a grant whose resources don't overlap, bypassing the exclusion:

**Expiration nil-vs-finite rule (normative).** When the parent capability has a finite `expires_at` and the child capability has `expires_at: null`, the child is treated as infinite — which exceeds any finite parent — and `is_attenuated` MUST return `false` (see step 2 of the pseudocode below, line `if child.data.expires_at is null: return false`). The strict reading is the only conformant reading. A child cap that elides `expires_at` while chaining from a finite-expires parent is non-conformant. Implementations that wrap a synthetic capability around a grant-list for an attenuation check (e.g., role's `is_attenuated(synthetic_cap_from(derived_grants), caller_capability)` per `EXTENSION-ROLE.md` §4.3 step 5) MUST construct the synthetic cap's `expires_at` such that this rule does not spuriously fail; the conventional construction is `expires_at = MIN_DEFINED(parent.expires_at, role.ttl, caller_capability.expires_at)` taking only the defined values into the minimum.

**The `MIN_DEFINED` construction (normative — 0.8.1, CAP-6).** This construction is shared by name across §5.6 and §6.2's `request` mint ceiling, and the three rules below are what make it portable. Without them, conformant implementations produce **different `expires_at` values for the same inputs** — and since `expires_at` is a token field, that is a different content hash for the same request, i.e. a wire-observable divergence, not an internal one.

1. **Term shapes — which inputs are timestamps and which are durations.** `parent.expires_at` and `caller_capability.expires_at` are **absolute** wall-clock ms timestamps and enter the minimum directly. `policy_entry.ttl_ms` and `request.ttl_ms` are **relative durations** and MUST be converted with `created_at + ttl_ms` before entering it. An extension supplying a term to this construction MUST state which shape its term has; `role.ttl` is a duration and is converted the same way. Mixing a duration into the minimum unconverted yields a timestamp near the epoch and silently clamps every token to already-expired.
2. **`ttl_ms == 0` means expire immediately, not "no bound."** `0` is a **defined** value: it yields `expires_at = created_at`. The absent/null field is the "no bound" spelling and is the only one — treating `0` as unbounded would give two spellings for no-expiry and none for immediate expiry, and would make the more permissive reading the one an operator reaches by accident.
3. **Overflow contributes no ceiling — the term is DROPPED, never saturated.** A term whose conversion `created_at + ttl_ms` is not representable is treated as **absent** from the minimum, exactly as a null term is. Implementations MUST NOT wrap, and MUST NOT saturate to a representable maximum. The two dispositions are not equivalent and saturation is the worse one on both sides of the wire: it encodes differently from absence, and it manufactures `expires_at == 2^64 − 1` — a finite bound no reader can distinguish from a deliberate one, and the exact value most likely to break an encoder that carries temporal fields as signed integers. An extension whose own construction feeds this minimum (e.g. `EXTENSION-ROLE.md` §5.3's `role.ttl`) MUST drop rather than saturate for the same reason.

**Ingest: an unrepresentable temporal field makes the token malformed (normative — 0.8.1, CAP-6a).** The rules above bind the **minter**; this one binds the **reader**, which is where the fail-open lives. A capability token whose `expires_at`, `not_before`, or `created_at` is not representable as `primitive/uint` — a bignum, a negative integer, or any value outside the range — is **malformed**. A verifier MUST refuse it and **MUST NOT treat the unrepresentable field as absent**, because absent means *no expiry* and the fail-open reading grants an immortal capability to whoever sent the malformed value. Refusal is the `capability_denied` disposition of §5.2, not a decode-layer silent drop. This is a `MUST` rather than a `SHOULD` because the two readings are a §5.10 cross-peer determinism split on a security field: one peer refuses the token and another honors it forever, from the same bytes.

**Expiry is an exclusive upper bound (normative — 0.8.1, CAP-6).** A capability is expired at or past `expires_at + S` (§5.5 Validity). This pairs with rule 2 above: a token minted with `ttl_ms: 0` carries `expires_at == created_at`, an empty interval, and is therefore expired at every instant, rather than being valid for one instant and racing.

```
is_attenuated(child, parent, local_peer_id):
  ; 1. Every child grant must be covered by some parent grant.
  ;    Each side's resources are read in its own granter's frame (§5.5a
  ;    surfaces 2 and 4) BEFORE any subset arithmetic, so excludes -- whose
  ;    test reverses the operands -- never see a frame swapped with its
  ;    pattern (0.8.3.32).
  child_frame  = frame_of(child, local_peer_id, ctx)
  parent_frame = frame_of(parent, local_peer_id, ctx)
  if child_frame is null or parent_frame is null: return false
  for child_grant in child.data.grants:
    if not grant_covered_by(absolute(child_grant, child_frame),
                            [absolute(g, parent_frame) for g in parent.data.grants],
                            local_peer_id):
      return false

  ; 2. Child expiration must not exceed parent's
  ;    null expires_at = no expiration (infinite)
  if parent.data.expires_at is not null:
    if child.data.expires_at is null: return false    ; child infinite, parent finite
    if child.data.expires_at > parent.data.expires_at: return false

  return true

granter_peer_id(cap, ctx):
  ; The peer_id of a single-sig capability's granter (0.8.3.32). `granter` is
  ; the hash of the granter's system/peer; it resolves through the request's
  ; view (§5.1 `resolve`; in chain verification, as `included[hash]` does,
  ; §5.5), and its peer_id is DERIVED (§7.4 peer_id_of), never read. null
  ; when it does not resolve: every caller denies, and none falls back to the
  ; local frame (§6.5).
  peer = resolve(cap.data.granter, ctx)
  if peer is null: return null
  return peer_id_of(peer)

frame_of(cap, local_peer_id, ctx):
  ; The frame cap's resources are read in (§5.5a). A single-sig capability's
  ; granter -- for a capability the local peer granted, or is about to sign,
  ; that is local_peer_id -- and for a multi-sig root, which has no single
  ; granter, the evaluating peer's (0.8.3.32).
  if cap.data.granter is not a hash: return local_peer_id     ; multi-sig root
  return granter_peer_id(cap, ctx)

absolute(grant, frame):
  ; The grant with every resources include and exclude canonicalized against
  ; `frame` (§5.4). handlers, operations and peers are returned unchanged:
  ; handlers and the peers default are read locally (§5.4, §1.4). grant_subset
  ; and scope_subset then receive absolute resource patterns only (0.8.3.32).

grant_covered_by(child_grant, parent_grants, local_peer_id):
  ; A child grant is covered if SOME parent grant authorizes
  ; at least everything the child grant authorizes.
  for parent_grant in parent_grants:
    if grant_subset(child_grant, parent_grant, local_peer_id):
      return true
  return false

grant_subset(child_grant, parent_grant, local_peer_id):
  ; PER GRANT PAIR (0.8.3.24). An unreadable child grant is covered by
  ; nothing, so its link fails; an unreadable parent grant covers nothing,
  ; but a readable sibling parent grant may still cover the child -- the
  ; dispatch rule, applied unchanged (§3.6).
  if not grant_readable(child_grant) or not grant_readable(parent_grant):
    return false
  ; All four scope dimensions must be subsets of the parent's.
  if not scope_subset(child_grant.handlers, parent_grant.handlers, "system/capability/path-scope", local_peer_id):
    return false
  if not scope_subset(child_grant.operations, parent_grant.operations, "system/capability/id-scope", local_peer_id):
    return false
  if not scope_subset(child_grant.resources, parent_grant.resources, "system/capability/path-scope", local_peer_id):
    return false
  child_peers = child_grant.peers or {include: [local_peer_id]}
  parent_peers = parent_grant.peers or {include: [local_peer_id]}
  if not scope_subset(child_peers, parent_peers, "system/capability/id-scope", local_peer_id):
    return false

  ; Constraint attenuation: key retention + byte equality.
  ; Type is map_of (CBOR map). A present null is absent (§1); a non-map
  ; has already failed grant_readable, and the is_map test stays as a net.
  parent_constraints = parent_grant.constraints or {}
  child_constraints = child_grant.constraints or {}
  if not is_map(parent_constraints) or not is_map(child_constraints):
    return false
  for key in keys(parent_constraints):
    if key not in keys(child_constraints):
      return false                  ; Key dropped — escalation
    if not bytes_equal(parent_constraints[key], child_constraints[key]):
      return false                  ; Value changed — deny by default

  ; Allowance attenuation: key containment + byte equality.
  child_allowances = child_grant.allowances or {}
  parent_allowances = parent_grant.allowances or {}
  if not is_map(child_allowances) or not is_map(parent_allowances):
    return false
  for key in keys(child_allowances):
    if key not in keys(parent_allowances):
      return false                  ; Key added — escalation
    if not bytes_equal(child_allowances[key], parent_allowances[key]):
      return false                  ; Value changed — deny by default

  return true

scope_subset(child_scope, parent_scope, dimension_type, local_peer_id):
  ; DISPATCHES ON SCOPE TYPE, exactly as matches_scope does and for the same
  ; reason (§5.2 "Scope types"; pseudocode corrected 0.8.2.16). This function
  ; is called on `operations` and `peers` — both id-scope — as well as on
  ; `handlers` and `resources`. Canonicalizing an id dimension here widens
  ; authority DOWN A DELEGATION CHAIN, which is where nobody re-checks.
  ;
  ; The type is supplied BY THE CALL SITE from the dimension being compared
  ; (0.8.2.22), not read off either wire value. Comparing two received
  ; `scope.type` fields to each other establishes only that the two agree,
  ; which a malformed pair does too.
  st = dimension_type

  ; Every child include pattern must be covered by some parent include
  for child_pattern in child_scope.include:
    if not any(pattern_covers(pp, child_pattern, st, local_peer_id)
               for pp in parent_scope.include):
      return false
  ; Child must inherit all parent excludes
  if parent_scope.exclude is not null:
    for parent_ex in parent_scope.exclude:
      child_has = false
      if child_scope.exclude is not null:
        for child_ex in child_scope.exclude:
          if pattern_covers(child_ex, parent_ex, st, local_peer_id):
            child_has = true
            break
      if not child_has: return false
  return true

pattern_covers(outer, inner, scope_type, local_peer_id):
  ; Does `outer` authorize at least everything `inner` does? Same type split
  ; as scope_value_matches (§5.2), applied to a pattern rather than a value.
  if scope_type == "system/capability/id-scope":
    if outer == "*": return true
    if ends_with(outer, "/*"):
      return starts_with(inner, strip_suffix(outer, "*"))
    return inner == outer          ; literal identifiers; no path transforms
  return matches_pattern(canonicalize(inner, local_peer_id),
                         canonicalize(outer, local_peer_id))
```

**Constraints and allowances.** Grant entries have two domain-specific fields with opposite semantics. **`constraints` is restriction-bearing (§2.10, 0.8.3.26):** every key in it restricts, and an allowance is never added inside it. **A `constraints` key the target handler does not declare (`constraint_keys`, §3.7) makes that grant entry unreadable for that handler:** `check_permission` skips it, as it skips an entry that fails `grant_readable`; if no entry authorizes, **403 `capability_denied`**. The target handler is the dispatched handler at `check_permission`, the tree handler at `check_path_permission` and listings, and the sub-dispatched handler at a §6.8 sub-dispatch. **The skip is in every function that decides from a grant entry for a handler `[MUST]` (0.8.3.42)** — `check_permission`, `check_path_permission` (every listing reaches it through `check_caller_path`) and `check_grant_covers`, which §3.6 item 2 makes a reader of grant entries too — after `grant_readable` (§5.2 `constraints_declared`). **At `check_grant_covers` the target handler is the one its `handler_path` names**, and a handler this peer does not hold, on another peer included, declares no `constraint_keys`: an entry carrying `constraints` is unreadable for it, so a constrained pre-flight against a remote handler denies. It fails closed (§2.10), and the remote peer still judges the constraint at its own dispatch. A handler that declares a key with a structured value understands every field of it; an unknown field inside makes the entry unreadable, as an undeclared key does.

- **Constraints** (`map_of: primitive/any`, optional) narrow access. Each key is a named restriction interpreted by the handler. Absent means unconstrained — the handler applies its widest defaults. Adding a constraint key during delegation is safe (narrows). The core prevents key removal and value changes.

- **Allowances** (`map_of: primitive/any`, optional) expand access. Each key is a named privilege interpreted by the handler. Absent means most restricted — the handler applies its safest defaults. Removing an allowance key during delegation is safe (narrows). The core prevents key addition and value changes.

`bytes_equal` compares the canonical CBOR encoding of two values. This is a structural comparison — the core does not interpret the values, it only checks whether they are identical. The byte equality default is deliberately conservative: constraint and allowance values cannot be changed during delegation. This means unknown value modifications are treated as potential escalation.

Implementations that provide handler-mediated value verification MAY relax the byte equality check for keys where the owning handler has verified that the child value is a valid attenuation of the parent value. The relaxation MUST produce results equal to or stricter than the conformance algorithm. The mechanism for handler-mediated relaxation is implementation-defined; a future specification may standardize a contract between the capability handler and domain handlers for value-level attenuation verification.

**Key naming convention.** Constraint and allowance maps are flat — keys from different handlers share the same map on a grant entry. Handlers SHOULD prefix keys with their handler pattern (`{handler_pattern}/{field_name}`) to avoid conflicts when grants span multiple handlers. Short (unprefixed) keys are acceptable when the handler is the only consumer.

**Split grants during delegation.** A child capability MAY have more grants than its parent, provided every child grant is covered by some parent grant. Each child grant is independently checked against the parent grants — no 1:1 mapping is required.

When the parent scope has excludes, all child scopes covered by that parent scope MUST carry the same excludes (per `scope_subset` above). The child may ADD excludes (further restricting) but must not remove any. Carrying irrelevant excludes has no runtime cost — they simply never match during `matches_scope`.

### 5.7 Delegation Caveats

Delegation caveats constrain how a capability may be further delegated. They are distinct from resource-level constraints (bounds, resource_limits) which constrain request execution.

**`delegation_caveats` is restriction-bearing `[MUST]` (§2.10, 0.8.3.26):** an unknown key in it denies the link, **403 `capability_denied`**; a verifier cannot tell whether an unknown key narrows. **So does a `delegation_caveats` that is present, not null and not a map, and a defined caveat present, not null and not of its declared type** — `no_delegation` a boolean; `max_delegation_depth`, `max_delegation_ttl` `primitive/uint` — **as an unknown key does `[MUST]` (0.8.3.42).** `check_delegation_caveats` says so before it reads any caveat: `no_delegation: 1` is not `true`, and reading it as permission is the one reading that widens. The block contains three defined optional fields:

| Field | Description |
|-------|-------------|
| `no_delegation` | If true, cannot delegate further |
| `max_delegation_depth` | Maximum chain depth from this capability |
| `max_delegation_ttl` | Maximum lifetime (ms) for delegated capabilities |

```
check_delegation_caveats(parent, child, depth):
  caveats = parent.data.delegation_caveats
  if caveats is null:
    return true
  ; Before any caveat is read (0.8.3.42): a value not understood is a
  ; restriction not understood, and denies the link (§2.10).
  if caveats is not a map:
    return false               ; a container that is not a map denies
  if caveats has a key other than the three below:
    return false               ; unknown caveat denies (§2.10)
  if caveats.no_delegation is not null and is not a boolean:
    return false               ; a caveat not of its declared type denies
  if caveats.max_delegation_depth is not null and is not a primitive/uint:
    return false
  if caveats.max_delegation_ttl is not null and is not a primitive/uint:
    return false

  if caveats.no_delegation == true:
    return false
  if caveats.max_delegation_depth is not null:
    if depth >= caveats.max_delegation_depth: return false
  if caveats.max_delegation_ttl is not null:
    if child.data.expires_at is null:
      return false             ; Infinite lifetime exceeds any finite limit
    child_ttl = child.data.expires_at - min(child.data.created_at, now + S)
    ; at a sender presenting a target-minted credential (§1.4): expires_at - created_at
    if child_ttl > caveats.max_delegation_ttl: return false

  return true
```

**A delegate cannot choose its own lifetime `[MUST]` (0.8.3.26).** A link whose `created_at` is later than `now + S` is **403 `capability_not_yet_valid`**, whatever its `not_before`, emitted at validity's step (§5.5 *Validity*, §5.2; 0.8.3.42); a link whose `expires_at` is later than its parent's is refused (two fields, compared exactly); under `max_delegation_ttl` a link with no `expires_at` is refused, and `child_ttl` is measured from `min(created_at, now + S)` so a back-dated `created_at` buys nothing. §5.6's nil-vs-finite rule stands: a link with no `expires_at` under a parent that has one is refused, as one expiring after its parent is. At a sender presenting a credential the target minted (§1.4), the halves of this rule that read the clock are the target's (0.8.3.39).

**Delegation depth example.** `max_delegation_depth` controls how many delegation hops from this capability are permitted. With `max_delegation_depth: 1`, exactly one delegation is allowed:

```
root (local peer) → child (max_delegation_depth: 1) → grandchild
                                                       ^^^^^^^^^
                                                       depth=0: 0 >= 1? No → ALLOW

root → child (max_delegation_depth: 1) → grandchild → great-grandchild
                                                       ^^^^^^^^^^^^^^^
                                                       depth=0: pass
       check at depth=1: 1 >= 1? Yes → DENY (chain too deep from child)
```

`max_delegation_depth: 0` combined with `no_delegation: false` is equivalent to "this capability itself may be used but MUST NOT be delegated further" — any child would be checked at depth=0, and `0 >= 0` is true, so delegation is denied. However, `no_delegation: true` is the preferred way to express this.

Delegation caveats are enforced per-link in the chain walk (§5.5) — each parent's caveats are checked against its direct child at every step. A child MAY set its own delegation caveats (which constrain its delegates), but cannot escape a parent's constraints because the chain verification checks every ancestor. Protocol version negotiation (§4.5) ensures peers agree on the field set.

### 5.8 Chain Inclusion and the Cross-Peer Chain-Construction Registry

When using a delegated capability, the **entire chain** MUST be in the envelope's `included` map. For each capability in the chain: the capability entity, the granter's identity entity, and the signature entity. **This is the sender's obligation, and the receiver reads the chain from nowhere else `[MUST]` (0.8.3.42):** a link, an identity or a signature the request does not carry is refused as one not held — the code the step already gives for a miss — whatever the peer's store holds (§5.1, §6.5).

**Cross-peer chain-construction registry (normative).** A *cross-peer chain-construction site* is any place in this protocol or an extension that constructs a capability authority chain for an EXECUTE that may be dispatched to, and re-verified by, a peer other than the one that built it. The verified set of such sites:

| Site | Constructs |
|---|---|
| §6.5 dispatch chain | the per-EXECUTE capability chain at the wire boundary |
| `EXTENSION-SUBSCRIPTION.md` §1.2 | subscribe caller capability + deliver_token |
| EXTENSION-CONTINUATION.md §4.2 case 3 | the cross-peer `dispatch_capability` |
| `EXTENSION-ROLE.md` §5.6 (`:delegate`) | the member-to-member delegation cap (interior link over the delegator's role-derived root) |
| `EXTENSION-COMPUTE.md` §2.3 N7 (cross-peer `compute/closure` transfer-then-apply) | the chain for the apply'd dispatch when a transferred closure's captured scope carries capability-bearing entities (**wire deferred** per N7 — same-peer is the exercised path today; the **registration + provenance obligation is normative now**, so building the wire is "implement the registered rule," not re-spec it) |

**Explicit non-sites** (look like a site, are not — recording the boundary is part of the registry's value): `EXTENSION-COMPUTE` reactive re-evaluation is *local-only* (`EXTENSION-COMPUTE.md` §7.5 — its cross-peer data flow is the subscription/inbox seam writing into the local tree, already covered by the SUBSCRIPTION/INBOX rows; reactive re-evaluation does not itself construct or dispatch a cross-peer chain). *(Note: cross-peer `compute/closure` transfer-then-apply — the registered site above — is a distinct operation from reactive re-eval; a closure carrying capability-bearing scope across a trust boundary and applied on the receiver IS a chain-construction site. Which identity fills each §5.2 slot for a transferred-closure apply — the confused-deputy question, since the captured cap was granted to the closure's author, not the applying peer — is resolved when the wire is built; registering the site now guarantees that question is answered, not silently defaulted.)*

Every registered site MUST satisfy §5.2 (the three identity slots — root / grantee / in-chain granters), §3.5 (signature discoverability for chain-participating capabilities), and the chain-inclusion rule above (the full chain + per-link signatures travel in `included`). **An extension that introduces a new cross-peer chain-construction site MUST add it to this registry in the same change that introduces it** — registration is a normative requirement, not optional documentation (mirrors the §3.5 discovery-locality clause's "MUST state which strategy it uses").

**Conformance topology (normative).** A registered site's cross-peer provenance is conformant only if it is verified by a party that constructed **no link** in the chain. A verifier that issued a link holds the local identity-collapse (§5.2: root == grantee == in-chain granter in the same-peer case) and therefore cannot witness the cross-peer seam; only a non-issuing third-party verifier exercises the property the registry exists to guarantee. This is why same-peer/local validation can pass while the cross-peer provenance is wrong, and it is the single property that makes the registry self-checking rather than an open-ended audit.

### 5.9 Bounds Propagation

Bounds travel with operations through the system.

**Defaults**: If EXECUTE arrives without `bounds`, the peer applies its own defaults:

| Field | Recommended Default |
|-------|-------------------|
| `ttl` | 512 (= 8 × the continuation `chain_depth` ceiling — de-confounds the two brakes so TTL is a pure resource backstop; 0.8.1 §4a Ruling 2) |
| `budget` | 100000 |
| `chain_id` | generated UUID (a single path segment — §3.11) |
| `visited` | [] |

`ttl` and the continuation `chain_depth` ceiling (recommended **64**, §3.11 / EXTENSION-CONTINUATION §3.9) MUST be **distinct** magnitudes with `chain_depth` ceiling ≤ `ttl` seed, chosen so the deterministic depth brake engages before the TTL backstop under the peer's worst-case sub-dispatch fan-out. **Recommended default ratio: 8×** (seed **512** at the recommended ceiling 64). A deployment MAY choose a different ratio to suit its fan-out and stay conformant — per the §4.10 doctrine (informative recommended defaults, not normative constants). **The conformance requirement is the *property*, not the number:** the depth brake, not TTL, is what terminates a runaway chain, and equal magnitudes (both were 64) violate it by letting TTL mask the deterministic brake — the "9-vs-64" cross-peer bound divergence this pins out (0.8.1).

**Propagation on dispatch**: When a handler issues a derived operation:
- **TTL decrement (normative, 0.8.1 §4a Ruling 1).** TTL is the resource backstop, decremented **once per *dispatch* (including internal sub-dispatches), never double-counted** — a single dispatch MUST NOT be decremented at ingress *and* again on forward. It is fan-out-sensitive (fires on expensive/fan-out steps) and **orthogonal to `chain_depth`**: one dispatch advances `chain_depth` by at most one causal level but may spend several TTL across its sub-dispatches. Not refilled — the only seed is the initial default, applied once at chain origin, then decremented.
- Budget from remaining after handler consumed
- `chain_id` inherited (stable across the flow — correlation, not a bound)
- **`chain_depth` inherited + incremented** per causal advancement (§3.11, the `cascade_depth` precedent); TTL/budget decrement does **not** touch it. A standing continuation firing on a *fresh external trigger* roots it at 0. Exceeding the peer's uniform ceiling suspends with `reason: bounds_exceeded` (429) — **not** `chain_depth_exceeded` (§4.10(b), the capability-chain limit).
- visited appended on remote dispatch

**Bounds error codes**:

| Code | Meaning |
|------|---------|
| `ttl_exhausted` | TTL reached 0 |
| `budget_exhausted` | Budget reached 0 |
| `cycle_detected` | Repeated peer in visited (strict policy) |

### 5.10 Verdict determinism and policy layering (normative)

Capability verification has two architecturally separate layers. Implementations and extensions MUST preserve the distinction.

**Layer 1 — Cap-chain verdict.** The determination of whether a chain is structurally valid: signatures, structural linkage (§5.5), attenuation (§5.6), delegation caveats (§5.7), TTL evaluated against a single **evaluation timestamp `t` sampled once per verdict** (§5.5; v7.76), revocation markers read at a path constructed from each link's content hash (§5.1), and, at the issuer, whether it holds the root's issuance record (§5.1, 0.8.3.34). The verdict on a cross-peer-relevant chain MUST be a function of the chain and these Layer 1 inputs only; the verdict MUST be identical across conformant peers given the same Layer 1 state **and the same evaluation timestamp `t`**.

**Time as a Layer-1 input (normative, v7.76).** `t` is a declared per-verdict input, not hidden local state. It MUST be sampled once per verdict and applied to every link's temporal check (§5.5); per-link re-sampling of `now()` is non-conformant. Two conformant peers evaluating the same chain at materially different `t` near a TTL boundary legitimately reach different verdicts — this is not a Layer-1 leak, because `t` is an enumerated input rather than concealed state. (This makes the cross-peer determinism MUST satisfiable: TTL is a Layer-1 input, but its evaluation is relative to `t`.)

**Revocation as a convergent Layer-1 input (normative, v7.76).** Revocation markers are content-addressed and read at a path constructed from each link's content hash (§5.1), so revocation is a Layer-1 input — but a *convergent* one: observation is asynchronous (a peer may not yet have synced a marker another peer has). Accordingly, the cross-peer determinism MUST holds **given the same Layer 1 state — including the same set of *observed* revocation entries.** This is not arbitrary Layer-2 divergence: revocation markers are designed to converge (unlike local banlists/rate-limits, which never do). Every peer checks markers (§5.1); two peers diverge only on *different* observed Layer-1 state, which is permitted. All other Layer 1 inputs (signatures, linkage, attenuation, caveats, TTL-against-`t`) are instantaneously observable by every conformant peer.

**Revocation-propagation bound (normative, deployment-declared — 0.8.1, W7 Knob 2).** The window between a revocation becoming observable at its authoritative source and a given peer observing it is otherwise unbounded, so a high-threat operator is *told the window matters* (the "sync-latency-bounded" convention canonicalized across `EXTENSION-IDENTITY.md` §9.5 / GROUP / REGISTRY) with no protocol handle to bound it. A peer that participates in cross-peer capability flows MUST declare a finite `revocation_propagation_bound` — the maximum latency (ms) it commits to between a revocation marker becoming observable at its authoritative source and this peer observing it, honored via its sync/subscription cadence. The *value* is a deployment choice; the requirement to **have, declare, and honor** a finite bound is the floor. Given a declared bound `B`, the revocation exposure window for a cap verified at this peer is `min(TTL_granularity, B)` — a reason-about-able quantity. A peer MAY expose `B` in its `system/bounds`-adjacent surface for peers that condition on it. A peer that declares no bound still checks every marker it holds (§5.1) and MUST NOT advertise reason-about-able revocation. This is one core statement of a declared value, as §4.10's bounds are, instead of per-extension re-derivation.

**Layer 2 — Local policy.** Any additional gate a peer applies to a valid chain before honoring a request. MAY use arbitrary local state (local identity-cert bindings, local banlists, local rate limits, deployment-specific allow/deny rules, etc.). Free to diverge across peers — that is what policy is.

**Extension contract (normative).** Extensions MAY install Layer 2 post-gates over Layer 1 verdicts. Extensions MUST NOT introduce a hook into Layer 1 that, on a cross-peer-relevant chain, can yield a different verdict than the bare Layer 1 algorithm would. The `IdentityBindingChecker` (`EXTENSION-IDENTITY.md` §12.3) is the canonical example of a Layer 2 hook that is *adjacent to* Layer 1 in implementation but architecturally separate from it; future extension hooks follow the same contract.

**Implementation guidance (SHOULD).** Implementations SHOULD expose Layer 1 as a distinct entry point (a `verify_chain`-style function that consults no extension state) from the composite authorization path (a `verify_request`/`authorize_dispatch`-style function that composes Layer 1 with installed Layer 2 post-gates). This separation makes Layer 1 determinism auditable by inspection of a single function and prevents accidental scope-widening of Layer 2 hooks into Layer 1 in future refactors. A composed implementation that respects Layer 1 determinism is also conformant.

**Rationale.** Composable cap-based recipes (e.g. the convergent-mirror recipe per `EXTENSION-SUBSCRIPTION.md` §2.2; cross-peer dispatch chains per `EXTENSION-CONTINUATION.md` §4.2; delegated tokens; collected authority chains per §5.8) require Layer 1 verdicts to be deterministic across peers in order to have a cross-impl correctness argument at all. A Layer 1 leak — local-only state silently modulating what looks like the chain verdict — makes such recipes non-debuggable (the reject signal stops meaning what it should) and convergence-breaking (peers reach different states on the same chain). Local policy divergence is fully sanctioned; what is forbidden is local policy masquerading as protocol. The v3.8 / v3.9 history in `EXTENSION-IDENTITY.md §12.3` is the worked failure case.

---

## 6. Handler Model

### 6.1 Registration

Handler manifests are stored as `system/handler` entities at their pattern path (e.g., `system/tree` for the tree handler, `system/capability` for the capability handler). The handler's pattern path is the canonical location — the entity at the path IS the handler.

The `system/handler` handler (§6.2) manages handler lifecycle. Its `register` operation stores the manifest at the pattern path, installs associated type definitions, and creates the handler's capability grant at `system/capability/grants/{pattern}`. A secondary index at `system/handler/{pattern}` provides handler discovery.

Bootstrap handlers (`system/tree`, `system/handler`, `system/type`, `system/protocol/connect`) are pre-loaded during system initialization (§6.9). All other handlers register through the `system/handler` handler.

Implementations MAY maintain an in-memory dispatch index derived from tree state for performance. The tree is the source of truth; the index is a cache. The observable behavior MUST be: handler manifests exist at their pattern paths, and dispatch resolves handlers by longest prefix match against paths containing `system/handler` entities.

**Native vs entity-native execution.** After handler resolution (§6.6), two execution paths exist. When `expression_path` is absent, the implementation provides language-native operation logic (compiled code, runtime closures). The mechanism for associating language-native code with a handler manifest is implementation-defined; SDK-OPERATIONS.md §11.6 specifies the SDK-level contract for this binding.

**No runnable body `[MUST]` (0.8.3.6).** A handler that resolves but cannot be executed here — no language-native body is bound to it and it has no `expression_path`; its `expression_path` names no entity; or its expression is of a kind this peer cannot evaluate — answers **501 `unsupported_operation`** (§3.3), after `check_permission` and the handler-grant validation (§6.5) — so a handler with neither a body nor a valid grant answers `403 permission_denied` (0.8.3.13), except one with no `expression_path`, whose `requested_scope` and `internal_scope` are each absent or empty, and no grant at all, whose absent grant admits nothing (§6.8) and which answers `501` (0.8.3.27; the grant-scope condition 0.8.3.29). A compiled handler with any grant scope whose grant is absent is `403 permission_denied`, as for any other handler. It is never `404 handler_not_found`: a handler is registered, and that code asserts one is not.

When the handler manifest includes `expression_path` (EXTENSION-COMPUTE), dispatch evaluates the compute expression at that path. The handler body is an entity — fully inspectable and transferable. Entity-native dispatch:

1. **Verify handler grant exists.** The grant at `system/capability/grants/{pattern}` MUST be present and MUST pass the §6.8 handler-grant validation (presence · authority · signature · temporal validity · provenance). Missing or invalid grant → **403 `permission_denied`** (§3.3). Without this check, the expression would run with no capability ceiling. **An empty `grants` array is valid here, per §6.8** — it is the ceiling of nothing, and every impure operation in the expression then fails its own per-op capability check. (0.8.1, CAP-1 — was "present and non-empty", which contradicted §6.8's "Empty grants are valid" about the same entity and refused to dispatch the pure-functional entity-native handler §6.8 exists to bless. The ceiling model is satisfied by presence-and-validity; non-emptiness added no safety and removed a legitimate handler class.)
2. **Build evaluation scope** from the request context: `{operation, params, resource, caller_capability}`. The expression accesses these via `compute/lookup/scope` (EXTENSION-COMPUTE.md §2.1).
3. **Set eval context.** `ctx.capability = handler_grant` (the handler grant is the expression's authority). `ctx.subgraph_root = expression_path` (for relative path resolution). `ctx.caller_capability` and `ctx.author` propagate from the outer dispatch context for history.
4. **Invoke the compute evaluator** with the expression, scope, budget, and eval context. The mechanism (dispatch to `system/compute:eval`, direct callback) is implementation-defined.
5. **Unwrap the result.** `compute/result` → extract `value` field. `compute/error` → error response. Bare primitive (number, string, boolean) → wrap as `{type: "primitive/any", data: <primitive>}`. Entity result → return as-is. The wire format requires typed entities in `ExecuteResponse.Result`.

The expression runs under the handler grant — the handler's declared `internal_scope` bounds all of its impure operations. An impure operation the expression performs **on the caller's behalf** is §6.8 row 1: the caller's capability MUST also cover it, and the ceiling is the handler's serve bound, which for an entity-native handler that declares no `max_scope` is this same grant (0.8.3.2). The caller's capability is available in the evaluation scope for that purpose (EXTENSION-COMPUTE.md §4.1, `compute/apply` `capability` field) and is propagated for history attribution. *(This paragraph read "regardless of the caller's capability … for voluntary restriction" — the model `0.8.2.21` withdrew at §6.8.)*

**One handler per path.** A pattern path has one `system/handler` entity. Whether the handler is language-native or entity-native depends on whether `expression_path` is set. Implementations that maintain a dispatch index (§6.6) MUST keep it consistent with the tree — the tree is the source of truth.

### 6.2 System Handlers

System handlers live under `system/*` paths.

**Installation at a `system/*` path is authorized by the same mechanism as any other registration (0.8.2.13).** `register` derives its pattern from `effective_targets(EXECUTE.resource, local_peer_id)[0]`, and the standard dispatch capability check on `resource` (§6.13) decides whether the caller may install a handler at that path. **The protocol places no additional constraint on the `system/*` prefix.**

> **Informative — a consideration, not a requirement.** A handler bound over a bootstrapped one substitutes its behaviour for every subsequent dispatch: a handler at `system/tree` replaces the peer's own store operations. Many deployments will therefore choose not to issue grants covering `system/*` install paths, or to refuse such registrations outright once the peer is composed and running. **Whether to do so is a deployment decision, not a protocol constraint** — it changes no wire form, and a caller observes only a refusal it must already be prepared to handle.

*(0.8.2.13 — this section previously carried "Implementations MUST NOT allow user-installed handlers to register at `system/*` paths", and briefly a variant of it scoped to the dispatch path. **Both are withdrawn.** The rule entered the specification as an unexplained row in a design-revision migration table, in the same revision that introduced the structured grant model, and was never justified in any revision after. It named a party — "user" — that this specification does not define and does not distinguish from an operator, an extension author, or a caller; the refusal an implementation returned quoted that undefined word back to the caller. And it was enforced by a hardcoded prefix match ahead of authorization rather than by the capability system, so it overrode the grant a deployment had deliberately issued. **What replaces it is the check that was always underneath it.** Whether a composed peer should stop accepting further system extensions after startup is a live question for `SYSTEM-COMPOSITION`, and is deliberately not answered here.)*

```
Tree Handler:
  pattern:    "system/tree"
  operations: { get: {...}, put: {...} }

Handlers Handler:
  pattern:    "system/handler"
  operations: {
    register:   {input_type: "system/handler/register-request",
                 output_type: "system/handler/register-result"}
    unregister: {input_type: "system/handler/unregister-request"}
  }

Types Handler:
  pattern:    "system/type"
  operations: {
    validate: {input_type: "system/type/validate-request", output_type: "system/type/validate-result"}
  }

Capability Handler:
  pattern:    "system/capability"
  operations: {
    request:    {input_type: "system/capability/request",          output_type: "system/capability/grant"}
    revoke:     {input_type: "system/capability/revoke-request"}
    configure:  {input_type: "system/capability/policy-entry"}
    delegate:   {input_type: "system/capability/delegate-request", output_type: "system/capability/grant"}
  }

Connection Handler:
  pattern:    "system/protocol/connect"
  operations: { authenticate: {...}, renew: {...} }   ; hello is the responder's first frame, not an operation (§4.1)

Signature Handler:                                    ; [MUST] for a peer that hosts any handler that keeps a signature (0.8.3.31)
  pattern:    "system/signature"
  operations: {
    keep: {input_type:  "system/signature/keep-request",
           output_type: "system/signature/keep-result"}
  }

system/signature/keep-request := {
  fields: {
    signature: {type_ref: "system/signature"}   ; the signature to keep
    identity:  {type_ref: "system/peer"}        ; the identity `signer` names
  }
}

system/signature/keep-result := {
  fields: {
    path:   {type_ref: "primitive/string"}      ; the invariant pointer
    stored: {type_ref: "primitive/bool"}        ; false when a signature that verifies was already there
  }
}
```

Implementations MUST provide the tree, handlers, connection, **and capability** handlers. Capability tokens MAY also be exchanged via connection setup and envelope inclusion (§4.4) without invoking the capability handler — the handler is the runtime entry point for in-band capability management, while §4.4 covers initial-grant delivery. Implementations MUST provide all four operations on the capability handler (`request`, `revoke`, `configure`, `delegate`). Implementations SHOULD provide the types handler. Type data at `system/type/*` paths is accessed through the tree handler (§6.3). The types handler provides the `validate` operation for entity validation against type definitions. The type extension (EXTENSION-TYPE.md) adds further operations (compare, converge, compatible, adopt, reconcile). The signature handler is required of a peer that hosts a handler that keeps a signature, and only of that peer (0.8.3.31).

**The signature handler (0.8.3.31).** **`keep` stores a signature at its invariant pointer, and stores nothing that does not verify `[MUST]` (0.8.3.31).** The fields locate: the pointer and the key are the ones `signer` and `target` name. `signer` is a content hash, so the request carries the identity it names: `identity` is required, and it is that identity only when its `content_hash` equals `signer` and it is exactly `{public_key, key_type}` (§3.5). **Both checks are on `identity` as carried `[MUST]` (0.8.3.31):** its members as received, and the `content_hash` of the `system/peer` entity whose `data` is the map as received. A handler that decodes `identity` into a fixed shape and judges the rebuilt value has judged a different identity. The handler derives `signer_peer_id` from `identity` (§7.4) and verifies `signature` over `target` under its key (§7.3, strict). **The peer's own `keep` and a remote caller's differ `[MUST]` (0.8.3.32).** When the peer keeps a signature as its own effect (§6.5 *Who keeps a signature*), it checks the request, the identity, the key type and the bytes in the order below, and then that it holds T — bound at a path or retained as a declared effect (below); the pointer is the signer's. **When a remote caller asks**, the dispatcher's scope check (§6.1) runs first and applies the `keep` grant to P, so a 403 it returns precedes every answer below; the handler then checks in this order, and answers the first that fails: the request against `keep-request`, including `identity` against `system/peer` → **`400 invalid_params`**; the effective targets of `resource` (§5.2, after the caller's excludes) are exactly one concrete path P → **`400 path_required`**, **`400 ambiguous_resource`** or **`400 malformed_resource`** as §3.3 assigns them; `signature.signer` is the request's `author`, and P is not under a `system/signature/` path → **`400 invalid_params`**; `identity` is the identity `signer` names, in the floor shape → **`400 signature_unverified`**; its `key_type` is one the peer verifies (§7.3) → **`400 unsupported_key_type`** (§1.5); the bytes verify → **`400 signature_unverified`**; a `system/tree:get` of P by this caller would pass `check_caller_path` (§6.3) — the presented capability, its resources read in its granter's frame (§5.5a surface 3; a multi-signature root, and a capability the peer itself granted, in the evaluating peer's frame), and `system/tree`'s serve bound → **`403 capability_denied`**; the entity bound at P is the one `target` names → **`404 target_not_held`**. **`keep` answers *held* only at a path the caller may read `[MUST]`:** every check before the last reads the request, the caller's capability and the serve bound, never the peer's state, so the last answer is exactly the one `get P` would already have given (an instance of §6.8, *A hash the request names*). For a remote caller the `identity` and `key_type` checks cannot fail once the session is accepted — the author's identity and key were verified at the handshake — so they are listed for their place in the order and are exercised by the peer's own `keep`. **For the peer's own `keep`, a target is held** while it is bound at a path in the peer's tree, or retained as an effect a specification declares (an extension's stored authority, a version a history extension retains, the peer's own grants and seed capability, and the authority `register` and `configure` store for later, §6.5). **A retention ends when the authority it serves is no longer bound `[MUST]` (0.8.3.31)**, however that happens: the operation that ends it (`unregister`, a policy entry's removal), a plain removal of the binding, or a write that replaces it (a `register` at the same pattern, a `configure` at the same key). The release follows the write that ends the binding, never precedes it. It is decided per target: a target that an authority still bound relies on stays held, so a replacement that relies on the same link releases nothing of it. **§6.9a.1's canonicalization ends nothing: it moves the entry to its canonical key, and the retention moves with it.** The rewritten entry is the same authority, relying on the same chain, so there is no point at which the chain is not held. **For a remote caller, a target is held only when it is bound at P (0.8.3.32).** Content in the content store for no declared reason is not held: when it is collected is the implementation's choice (§6.3), and `keep` never reads it. **`keep` reads nothing from its envelope's `included`:** a target or an identity carried only by the `keep` request is not held, and nothing the request carries is consulted in place of `identity`. Otherwise it stores the entity at `/{signer_peer_id}/system/signature/{hex(target)}`, unless that pointer already holds an entity that verifies, in which case it changes nothing and answers `stored: false`; in both cases it stores `identity` in its content store. For a remote caller the pointer is the author's: `/{author_peer_id}/system/signature/{hex(target)}`. **A signature pointer is never a held location for a remote caller (0.8.3.32)**, so a kept signature is never itself kept at a remote caller's request. Where the signature came from (an envelope's `included`, a fetch, a sync) confers nothing and is not checked: verification is the whole admission.

**A kept signature lasts as long as the peer holds its target `[MUST]` (0.8.3.31).** It is retained while the peer holds the entity it signs, in the sense above, and becomes collectable when the peer does not; when it is then collected is the implementation's choice. Holding a signature is never a reason to hold its target. No operation removes a kept signature at a keeper's request: two parties that keep one signature keep one entry, and neither can remove it from under the other. **The identity `keep` stored lasts as long as a kept signature names it**; holding an identity is never a reason to hold a signature or a target.

**Authority is on the operation, not on paths.** A caller is authorized for `keep` by a grant naming the handler and the operation, like any other operation (§5.2). The store at the pointer is the peer's own write, made under `keep`'s contract (§6.8, peer-level writes), so no grant over any `system/signature/` path is issued for it, to this handler or to any other. A handler in the peer's own process MAY reach `keep` through its execution context (§6.8); the contract is the same. A peer SHOULD NOT grant tree write under any `system/signature/` path, to its own handlers included: `keep` is how a party other than the peer stores a signature, and a handler of the peer's own keeps one through `keep` as well.

**A peer that hosts the handler at `system/signature` registers `system/signature/keep-request` and `system/signature/keep-result`** at `system/type/*`, as §3.7's handler-op type convention says of every handler it installs. Neither is in the §9.5 floor, which does not move.

**Capability handler operation status codes.** A capability handler that registers but does not implement an operation MUST return status **501 `unsupported_operation`** for that operation. The four status codes the handler emits are distinct:

- **`404 handler_not_found`** — no handler is registered at the dispatch path, **on a path that targets the local peer**. The peer has no notion of the operation at all. *(0.8.2.2 — scope clarification.)* A path targeting a **foreign** namespace is **not** this case: it is refused earlier, at §1.4 canonicalization (§6.5's address gate), with **400 `invalid_request`**, and MUST NOT be reported as `handler_not_found`. The distinction is observable and load-bearing — `404` here asserts *"this peer has no such handler"*, which is false of a peer that has the handler and is refusing the **address**; reporting the refusal as `404` tells a caller to stop asking for a handler that exists.
- **`501 unsupported_operation`** — a handler IS registered at the path, but does not implement the named operation. The caller's authority is irrelevant *to which code this failure carries*; the operation does not exist on this handler. **This sentence is general and is not scoped to the capability handler (0.8.2.6).** It states the rule for *any* handler; §3.3's 501 row is the authority and this is its restatement at the site that motivated it.

   ⛔ **It pins the CODE and does NOT order the check `[MUST]` (0.8.2.30).** *"The caller's authority is irrelevant"* means **do not report this failure as `403`**; it does not mean *test operation-existence before authority*. **`501` is reachable only after `check_permission` has passed** — §6.5's dispatch chain places *Handler processes operation* after *Check permission*, and §6.7 states the consequence outright. ⇒ **A request that is both unauthorized and unimplemented answers `403`, not `501`**, and this row is never the one that reports it. *(0.8.2.30 — the sentence was generalized at `0.8.2.6` to fix a CODE defect, `400 unknown_operation`, and the generalization was then read as an ordering claim. An implementation on the ordering reading answers `501` to an operation the caller's grant does not cover, which lets an unauthorized caller **enumerate a handler's operation set** one probe at a time — the operation-existence leak §6.7 names and refutes, and refutes **on the strength of this ordering**. A fold that pins a code does not license inferring an order from its neighbourhood.)* **`unknown_operation` is a minted synonym and MUST NOT be emitted** — on the `incompatible_key_type` / `invalid_signature` precedent. (The heading above scopes this subsection to the capability handler, and that scope is not the rule's: `400 unknown_operation` from a non-capability handler is a different status *and* a different code for the failure this line governs.)
- **`403 capability_denied`** — a handler is registered and supports the operation, but the caller's capability does not cover the request.
- **`403 scope_exceeds_authority`** — only on a mint (`request`, `configure`, `delegate`) that would issue more than the caller holds or the policy entry allows (§5.2a).

501 here is a deliberate semantic stretch on HTTP 501 ("method not supported by origin server") vs HTTP 405 ("method not allowed for target resource"); 405 is reserved for HTTP-level method routing in transport bridges. Both are real HTTP codes; no new code is minted.

**Cross-cutting timestamp convention.** All `expires_at`, `revoked_at`, `created_at`, and `ttl_ms`-derived expiry timestamps in `system/capability/*` types are wall-clock milliseconds since Unix epoch, set by the handler from server wall-clock at the moment the entity is constructed. A caller-supplied `revoked_at` or `created_at` MUST be ignored by the handler (replay-surface defense). `ttl_ms` is a duration; the handler computes `expires_at = now_ms() + ttl_ms`.

**Cross-clock temporal model (normative — 0.8.3.26).** `expires_at` / `not_before` are wall-clock epoch timestamps stamped by the **issuer's** clock; the temporal check evaluates them against the **verifier's** independently-sampled `t` (§5.10). The two clocks are not synchronized, so a verdict's temporal correctness is accurate only to within the peers' relative clock skew. **The tolerance is the verifier's declared skew `S` (§5.5 Validity)**, applied symmetrically at both ends of the interval; it is a Layer-1 input alongside `t`, and two peers with different declared `S` may permissibly differ at the boundary, the same way different `t` does (§5.10). For ordering that must not depend on wall clocks, use logical or vector clocks.

**Advertisement discipline.** An advertised grant — whether in the §4.4 initial scope or in any operator-configured connection grant set — MUST only reference handlers registered on this peer at connection time. Advertising a grant for an unregistered handler is non-conformant. The cross-peer behavior of an unbacked advertisement is `404 handler_not_found` at the dispatch boundary, which breaks the contract the grant implies.

**`request`/`delegate` result envelope shape.** The `request` and `delegate` operations return inline. `delegate` writes nothing; `request` writes only its token's issuance record (§5.1, 0.8.3.34). The result envelope's `included` map MUST carry:

1. The issued token entity (referenced by `grant.token`).
2. Its signature entity (`system/signature` at the ENTITY-CORE-PROTOCOL.md §3.5 invariant-pointer path).
3. The granter identity entity (`system/peer`).

The `included` map MAY carry the full authority-chain bundle (parent token, parent's signature, parent's granter identity, recursively to the chain root) for cross-peer use; SDKs targeting cross-peer dispatch SHOULD include the full chain by default to avoid forcing the verifier into cross-peer GET roundtrips. (Mirrors the §4.4 authenticate-response precedent.)

The handlers handler manages handler lifecycle. The `register` operation executes the following five normative writes:

1. Stores the handler manifest at the pattern path `{pattern}`.
2. Installs associated types at `system/type/{type_name}` (per `register-request.types`).
3. Creates the handler's capability grant at `system/capability/grants/{pattern}`.
4. **Creates the grant-signature entity at `system/signature/{grant_hash}`** per the ENTITY-CORE-PROTOCOL.md §3.5 invariant-pointer-by-hash convention, where `{grant_hash}` is the `content_hash` of the grant entity created in step 3. The dispatcher MUST verify this signature at this path before treating the grant as authoritative. (This follows the address-space convention used everywhere else — `system/peer/{hash}`, `system/type/{type_name}`, `system/handler/{pattern}`.)
5. Derives a `system/handler/interface` entity stored at `system/handler/{pattern}`.

**A compiled handler the peer installs itself with an empty grant scope receives no grant, so writes 3 and 4 do not occur for it `[MUST]` (0.8.3.27).** *Compiled* means it has no `expression_path`: it runs only code the peer bound itself. Its *grant scope* is `requested_scope` and `internal_scope` (step 3 of the algorithm below), and it is empty when each is absent or empty (0.8.3.29); `max_scope` does not count, because it is the serve bound and confers nothing (§6.8). An entity that authorizes nothing and exists only to be identical to its neighbours is state without a job, and one revocation marker would name all of them. **A `register` at a caller's request always performs all five writes**, empty grant scope or not: that grant's `minted_under` is the only link from the installed handler back to the token that authorized it (*Mints at a caller's request*, rule 3). **A handler with an `expression_path` always receives its grant**, empty or not: it runs code from the tree, and its grant is the only evidence that the code came through `register` (§6.8).

The `unregister` operation unbinds the manifest, the interface and the grant, and **removes no signature** (0.8.3.31). **A path that holds no `system/handler` entity answers `404 not_registered` and nothing is unbound:** `unregister` never removes a revocation marker or a policy entry.

**Behavioral presence is normative** (v7.74 §6.13(a)). A peer claiming `--profile core` (§9.0) MUST execute the five writes above when `register` is invoked at a caller's request; returning `501 unsupported_operation` for `register` or `unregister` is non-conformant. The §9.5 type-floor publication of `register-request` / `register-result` is necessary but not sufficient — the operation's behavioral presence (not just the vocabulary) is the conformance contract.

**Resource carries the install path (§3.2 path-as-resource).** Both `register` and `unregister` derive the pattern from **`effective_targets(EXECUTE.resource, local_peer_id)[0]`** (`system/handler/{pattern}`) — **never from `EXECUTE.resource.targets[0]` `[MUST]` (0.8.2.20, §5.4's subject rule)**. The handler path is the caller's authorization target — the standard dispatch capability check on `resource` validates that the caller may install/remove a handler at that path. The handler MUST require exactly one **effective** resource target: **more than one** is rejected with **400 `ambiguous_resource`**, **zero** — an absent or empty `resource`, **or one target the caller excluded** — with **400 `path_required`**, and a single **pattern** target with **400 `malformed_resource`** (0.8.2.18 pinned the first two, 0.8.2.20 moves the count onto the effective set and adds the pattern arm; per §3.3's 400 row, where the two error inputs have different remedies). Example: `EXECUTE system/handler operation: "register" resource: {targets: ["system/handler/local/files"]} params: <register-request>`.

`unregister` has no params content beyond the resource — the pattern lives entirely in resource. Callers send the empty-params shape per §3.2.

To list registered handlers, use the tree handler: `EXECUTE system/tree operation: "get" resource: {targets: ["system/handler/"]}` — no dedicated list operation is needed because the handler index is tree data.

**Registration capability.** Registering a handler requires a capability with:

```
; For system handler paths
{ handlers:   {include: ["system/handler"]},
  operations: {include: ["register"]},
  resources:  {include: ["system/handler/system/*"]} }

; For domain handler paths
{ handlers:   {include: ["system/handler"]},
  operations: {include: ["register"]},
  resources:  {include: ["system/handler/local/*"]} }
```

The `resources` scope on the handlers handler determines where handlers can be installed: the install path is the resource, `system/handler/{pattern}` (§3.12). System handler registration requires a scope covering `system/handler/system/*`. Domain handler registration requires the appropriate domain scope under `system/handler/`. Bootstrap handlers bypass this — they exist before the capability system (§6.9).

**Handlers handler — write authorization (0.8.3.26).** The `register` operation writes handler manifests (at pattern paths), type definitions (at `system/type/*`), and handler grants (at `system/capability/grants/*`). The caller's capability authorizes calling the handlers handler with the register/unregister operation on that resource; the writes are the operation's semantics, bounded by this section's text — a compiled built-in's direct writes are bounded by its operation, not by its grant. **The grant a `register` mints is bounded by the registrant's presented capability** in scope, time and revocation (*Mints at a caller's request*, below).

**Capability handler — baseline policy surface.** The capability handler consults config entities at `system/capability/policy/{peer_pattern}` to determine what grants to issue for a given caller. Like all paths under `system/...`, this is the local peer's namespace (per §1.4 universal-address-space model); each peer has its own policy table at this path, and `{peer_pattern}` denotes *which remote peer's calls the entry applies to*, not where the entry lives. The path's `{peer_pattern}` is exactly one of three forms:

- A specific peer identity hash — the ENTITY-CORE-PROTOCOL.md §3.5 invariant-pointer hex form: the lowercase hex of the content_hash bytes (1 format-code byte + digest), per §1.2 — the identity hash is authored under ECFv1-SHA-256 on every connection and every home (§4.5a item 1a), so this form is always `00` followed by 64 lowercase hex characters — **66** in all. Example for SHA-256: `system/capability/policy/00abc123...`.
- The literal segment `default` (default-for-unknown-peers): `system/capability/policy/default` (v7.63 F8 — renamed from `*`).
- A **Base58 PeerID** per §1.5 — the **pre-contact affordance** (0.8.1, CAP-7; §6.9a.1's dual form, stated here because §6.2 is the definitional home). A Base58 value in a form §1.5 does not admit is refused at `configure` `400 unsupported_key_type` (§1.5, 0.8.3.24). Use this form when the operator holds only the grantee's peer-id and cannot derive the hex locally: hashed-key peer-ids (`hash_type = 0x01`) do not carry the public key, so before first contact **there is no hex to write**. This form is **transitional** — on first contact, when the handshake reveals the key, the implementation SHOULD rewrite the entry to hex in place. Resolution order is hex, then Base58, then `default`.

**`configure` MUST refuse a `peer_pattern` that is none of the three forms `400 invalid_request` `[MUST]` (0.8.3.24)** — a partial prefix, a value carrying a `/`, the empty string, or a lowercase hex string that is not `00` followed by 64 hex digits (an identity hash is a floor hash on every home, §4.5a item 1a, so any other hex entry could never match). A *partial prefix* is a value ending in `*` (the `00abc*` form below), in either encoding. An entry that can never match is a policy the operator believes is in force when it is not. No other code is defined for these refusals; an implementation MUST NOT mint one.

**Classification order `[MUST]` (0.8.3.25).** `configure` decides which form a `peer_pattern` is in this order, and the first that applies decides the outcome:

1. the literal `default` → the default entry;
2. `is_canonical_peer_id(p)` (§5.2) → the Base58 form;
3. `p` is non-empty and every character is a lowercase hex digit → the hex form if it is `00` followed by 64 hex digits, otherwise `400 invalid_request`;
4. `decode_peer_id(p)` (§7.4) decodes → `400 unsupported_key_type`;
5. anything else → `400 invalid_request`.

A value that is not all lowercase hex takes the same code here as in a `peers` scope (§3.6). A lowercase-hex value is a form only at this path: it is `invalid_request` here and may be `unsupported_key_type` in `peers`, where hex is no form at all. A value carrying a `/` fails step 5, because `/` is neither a hex digit nor a Base58 character.

**Resolution: exact-match-or-`default`-fallback.** An exact match on `{caller_peer_hex}` takes precedence; failing that, an exact match on the caller's Base58 peer-id (the pre-contact form above); otherwise the `default` entry is the fallback; if no `default` entry exists, the caller has no policy entry. **An entry that matches suppresses the fallback even when its `grants` array is empty** — see the withdrawal form below. No other pattern forms are defined — partial-prefix matchers (`00abc*`, `00abcdef*`) are NOT valid **in either encoding**; impls MUST NOT accept them. (Peer IDs are uniform random hashes; partial prefixes have no semantic meaning the operator can reason about and open a typo attack surface.) Note on `*`: the glyph `*` is the core glob/pattern character (resource-target field values, grant-entry patterns); v7.62 used it as a literal fallback segment here, which overloaded the glyph. v7.63 F8 renames the literal segment to `default`. After this rename, any `*` appearing in a policy-namespace reference (e.g., `system/capability/policy/*`) is unambiguously glob — "any entry under the policy subtree" — consistent with the protocol's standard convention everywhere else.

**Namespace disambiguation (0.8.1; narrowed 0.8.1, CAP-7; basis corrected 0.8.2.29).** This policy-path `{peer_pattern}` — a single path segment, closed to the three forms above — is a **distinct namespace** from the capability **`peers:` scope** IdScope patterns (§3.6, §5.2). They collide only in the informal name "peer pattern," and they are closed to *different* sets of forms: this policy path admits the three forms above, while a `peers:` value is a flat canonical peer-id or the bare wildcard `*`. **What MUST NOT be accepted at this policy path is any value carrying a `/`** — a scope pattern is not a policy key, and neither is a path. The partial-prefix closure below (no `00abc*`, in **either** encoding) applies here and MUST NOT be applied to the `peers:` scope patterns; the two namespaces are individually correct. *(0.8.2.29 — this note stated the prohibition as "the path-shaped `peers:` scope form (`/{peer_id}/…`, with slashes)" and illustrated `peers:` with that form. §3.6 now pins `peers:` values as flat, so a prohibition worded against a form the cited dimension cannot take would have protected nothing while reading as though it did. The slash exclusion is what was load-bearing and it is stated directly.)*

> **Narrowed, and why.** This note previously read *"the Base58 scope form MUST NOT be accepted at this policy path,"* justified as keeping the partial-prefix typo-attack closure shut. That conflated two different things: **a complete Base58 peer-id is not a partial prefix.** It is a second complete encoding of a whole identity and opens no typo surface a complete hex string does not already open. As written the closure also contradicted §6.9a.1's dual-form resolution order at the same path, and made the pre-contact entry for a hashed-key peer **unwritable** — leaving the operator only `default`, i.e. granting an unknown peer the fallback scope instead of the intended one. The exclusion that survives is the one §3018's own reasoning supports: partial prefixes, in either encoding.

**Evaluation contract for `request`:** when `system/capability:request` runs, the handler:

1. Resolves the caller's authenticated identity (§5.5; the identity attached to the EXECUTE envelope's signature).
2. Looks up the policy entry at `system/capability/policy/{caller_peer_hex}`; falls back to `system/capability/policy/default` if no specific match (v7.63 F8 — was `policy/*`).
3. Validates the request payload's `grants` (the caller's specific ask) as a subset of BOTH:
   - The caller's presented capability's grants, **each side read in its own frame** (§5.5a surface 4, 0.8.3.32): the ask in this peer's frame, the presented capability in its granter's. The policy entry's grants are this peer's own and are read in its frame.
   - The matched policy entry's grants (per-peer ceiling), if a policy entry exists.
   If no policy entry exists AND the caller's authenticated cap does not cover the request, returns `403 scope_exceeds_authority`. If a policy entry exists but the request exceeds either bound, also returns `403 scope_exceeds_authority`.
4. Mints a token with the request's `grants` (now validated as bounded by both ceilings) and with **`expires_at` bounded by every applicable ceiling (normative — 0.8.1, CAP-5)**:

   ```
   expires_at = MIN_DEFINED(
       caller_capability.expires_at,          ; absolute timestamp
       created_at + policy_entry.ttl_ms,      ; duration, relative to created_at
       created_at + request.ttl_ms)           ; duration, relative to created_at
   ```

   taking only the **defined** values into the minimum (the §5.6 construction). If no value is defined, `expires_at` is null. **A minted token MUST NOT outlive the capability that authorized the request, nor the `ttl_ms` declared by the policy entry that ceilinged it.** The mint **succeeds** — an over-long request from a bounded caller returns `200` with the clamped `expires_at`, **not** an authorization failure; rejecting it is non-conformant. Rationale: `request` mints a **root** token (`parent: null`), so §5.6's parent-child attenuation rule does not reach it — without this bound, temporal attenuation is the one dimension a requester can escape, and the policy author has no handle on the lifetime of what is minted under its own policy. This is also what makes policy withdrawal a bounded operation on the `request` path: the entry's `ttl_ms` is the withdrawal latency for tokens already issued that nobody revokes. The handler writes the token's issuance record (§5.1) before it returns it (0.8.3.34).

   > **Implementation note (non-normative).** Do not obtain this bound by feeding the caller's capability into the step-3 subset check as a whole token. Step 3 validates `grants`; if the attenuation probe is built without the expiry the issued token will actually carry, §5.6's null-child-under-finite-parent rule rejects **every** request from an expiring caller whatever `ttl_ms` it asked. Compute `expires_at` first, build the probe with it, then validate — or keep the subset check to `grants` and clamp separately. Note also that a conformance check asserting only `expires_at ≤ caller_capability.expires_at` cannot distinguish clamping from rejecting; it must assert `200` **and** the exact `MIN_DEFINED` value.

**Subset-validation, not intersection.** §5.2 `matches_scope` is a binary subset predicate; the core protocol defines no `intersect_scope` primitive over 4D grant-entry scopes. Subset-validation lets the caller ask for the narrower scope they want; the handler validates the ask is bounded. The request payload IS the answer. (Future work MAY define `intersect_scope` if a use case surfaces where the caller cannot know the right subset to ask for.)

**Never widens.** Both the caller's authenticated cap and the policy entry are upper bounds. The request can ask for narrower; can never escape either bound. Pure-attenuation flow (caller's cap → narrower child for same peer) works without a policy entry by skipping the policy ceiling — step 3 only enforces bounds that exist.

**Writing policy entries.** Recommended canonical path: `system/capability:configure` with a `system/capability/policy-entry` payload. The handler writes the entity at `system/capability/policy/{peer_pattern}` under its own grant (per the handler-self-authorization model above). Direct `system/tree:put` against `system/capability/policy/*` also works if the operator's cap covers it (capabilities govern all writes; there is no mechanism to forbid raw `tree:put`, and there should not be — same pattern as `system/role:assign` vs raw `tree:put` on role's namespace per EXTENSION-ROLE.md §1.3). The configure op is the **recommended** path for future audit/validation/normalization invariants; raw `tree:put` skips those. **Write authority over `system/capability/policy/` or `system/capability/grants/` is authority over everything an entry there can grant, and over `system/capability/revocations/` is authority to restore anything revoked, and over `system/capability/issued/` is authority to re-admit any unrevoked root this peer signed (0.8.3.34). Grant it as you would grant administration (0.8.3.26).** No content check is added to `tree:put`.

**Mints at a caller's request `[MUST]` (0.8.3.26).** A token grants what it grants, so nothing a peer creates on its holder's behalf grants more; `request` says so above (step 3), and this paragraph says it of every other mint. **Whenever a peer creates or signs authority because a caller asked** — a handler's grant at `register`, a policy entry at `configure`, a token an extension mints on the caller's behalf — it is attenuated from the caller's presented capability:

1. **Scope.** What it grants ⊆ what the presented capability covers, by this section's subset relation for `request`, each side in its own frame (§5.5a surface 4, 0.8.3.32); beyond it, **403 `scope_exceeds_authority`**.
2. **Time.** It carries `expires_at` no later than the presented capability's; the peer sets it, the caller does not. A presented capability with no `expires_at` imposes none. A mint whose `expires_at` would not be later than its `created_at` (the mint time) is refused, **403 `capability_expired`**; a peer never stores a grant that is already empty.
3. **Revocation.** It records the presented capability's content hash as **`minted_under`** (0.8.3.27), and whatever reads it — dispatch reading a handler's grant (§6.8 item 5), a mint reading a policy entry — checks that link's validity and revocation (§5.1, §5.5). Revoking the caller's token revokes what it minted. `minted_under` is not a §5.5 chain link: no linkage is checked across it, and `parent` keeps §5.5's meaning only. **What this rule creates is the minting peer's stored authority, never a bearer credential:** its grantee is the peer itself, so it is never presented, and a presented capability any link of whose chain carries `minted_under` is refused **403 `capability_denied`** (§5.2 step 3).

**The consequence is largest at `configure` (0.8.3.32).** A policy entry is not spent once: every later handshake and `renew` mints a bearer token from it (§4.4). An entry admitted wider than the presented capability is therefore a standing escalation to every peer it names, not a single over-wide token.

The peer's own acts — startup, local configuration, the handlers it registers itself — are not at a caller's request, carry no `minted_under`, and are bounded by what they declare. This constrains nothing about what a token may contain: a caller who holds `*` may have the peer mint `*`. `delegate` is bounded as below by its parent link, and needs no further rule.

**`configure` (0.8.3.26)** obeys 1–3: the entry carries `expires_at` and `minted_under` (§3.6). **An entry that is expired, or whose `minted_under` is expired or revoked, still matches and grants nothing:** it suppresses the fallback (*Resolution* above) exactly as an entry with empty `grants` does, so a restriction never lapses into `default`, and its `ttl_ms` still bounds a token minted under it (§4.4, 0.8.3.27). A mint under a live entry (`request`, the handshake, `renew`) gives its token an `expires_at` no later than the entry's.

**An empty `grants` array is valid and meaningful (normative — 0.8.1, CAP-2).** `configure` MUST accept a `policy-entry` whose `grants` array is empty and MUST write it; implementations MUST NOT reject `grants: []`. An empty entry is the **withdrawal form**: because an exact-match entry suppresses the `default` fallback by existing, an empty entry at `system/capability/policy/{peer}` means *"this peer matches, and is granted nothing."* Its effect differs by trigger point and **both are intended** — at `system/capability:request` the entry is the per-peer **ceiling**, so an empty entry causes every non-empty request to fail subset-validation with `403 scope_exceeds_authority`; at §4.4 authenticate-response the entry is a **union term**, so an empty entry contributes nothing and the peer still receives the §4.4 SHOULD floor. **An empty entry is a withdrawal of policy grants, not a ban** — it does not revoke the SHOULD floor and is not a deny-list.

**Removal is a distinct operation (normative — 0.8.1, CAP-3).** Deleting the entity at `system/capability/policy/{peer}` is **not** equivalent to writing it with empty `grants`. Removal restores fallback: the peer resolves to the `default` entry, or to no policy entry if none exists. The empty write **suppresses** fallback. An operator withdrawing a specific grant while leaving the peer its baseline uses **removal**; an operator withdrawing everything policy-granted, *including* what `default` would give, uses the **empty write**. On a deployment whose `default` entry carries broadly-shared scope, the two differ by exactly that scope, so an implementation that rejects the empty write leaves the operator only the more permissive spelling.

**Withdrawal reaches live connections through `revoke`, not through the policy write (normative — 0.8.1, CAP-4).** Writing or emptying a policy entry governs *future* grants at both trigger points; it does not alter a capability already delivered at §4.4 authenticate-response. Because that capability is recorded per-peer at mint time, an implementation MUST be able to name the capability delivered to a given remote identity, and SHOULD expose it so an operator withdrawing a peer can `revoke` it. By §4.2 there is at most one live; an implementation that delivered others revokes them as it replaces them (0.8.3.38). **A complete withdrawal is the policy write plus `revoke` of outstanding tokens, for immediacy (0.8.3.26).** `revoke` alone withdraws the tokens it names; the next renewal (§4.4) mints from unchanged policy, because policy is the authority and a token is its instance. A token `request` mints is recorded (§5.1) and returned inline. `revoke` ends it, as does dropping its record (0.8.3.34). An entry that grants above the floor SHOULD set `ttl_ms`.

**Bootstrap of the configure cap.** Authority to call `system/capability:configure` is governed by holding a cap that covers it, like every other handler op. How that initial configure-cap reaches the operator is **implementation-defined bootstrap** — deployments MAY embed an operator-identity cap at startup config, derive it from the keypair holder via an install-time convention, or use any other out-of-band mechanism. The spec does not mandate a single bootstrap shape; the contract is "to call configure, hold a cap covering configure" on the entry it writes (*`revoke` and `configure` are authorized on the path they write*, below; 0.8.3.42). (Bootstrap is already implementation-defined elsewhere in the core protocol — initial grants, identity install — and there is no reason to special-case configure.)

**Capability handler — universal revocation entry point.** The `revoke` operation is the universal entry point for marking a single capability token invalid. The handler's behavior is path-agnostic and uniform across all caps:

- The handler writes a revocation marker at `system/capability/revocations/{cap_hash_hex}` — the only revocation authority (§5.1, 0.8.3.26). It unbinds nothing: a marker revokes whatever is bound (§5.1), and a root's issuance record stays until the peer drops it.

The handler does NOT cross-dispatch to `system/role` or any other handler. Role-derived caps are revoked by their markers; the underlying role assignment entity at `system/role/{context}/assignment/{peer_hex}` is unaffected (it is the assignment, not the cap). The operator's mental model is "use the entry point that matches the verb":

- `system/capability:revoke {token}` — this specific cap is dead.
- `system/role:unassign {peer, role}` — this peer's role is removed; cascade re-derives.
- `system/role:exclude {peer, context}` — this peer is banned from this role context (kills all role-derived caps for the peer in that context).

Cross-handler routing is not the spec's job; per-handler verbs that map cleanly to operator intent are.

**Authorization on `revoke`.** The caller MUST hold a cap covering `system/capability:revoke` on the target token. This is the same authz model every other handler write uses (§3.6 grant-entry over `(handlers, resources, operations, peers)`) — no carve-out, no granter-identity check. **`revoke`'s resource is the marker it writes**, `system/capability/revocations/{hex(target)}`, so a grant's `resources` bound what it may revoke as they bound every other write (0.8.3.26). A delegator revokes at the root peer only if the root peer's grant to it covers `revoke`; otherwise it bounds what it delegates by `expires_at` (§5.7). The operator's revoke cap covers caps the operator is authorized to manage. **A refusal is `403 capability_denied`**, the dispatch check's; `scope_exceeds_authority` is the code for a mint that exceeds its caller.

**`revoke` and `configure` are authorized on the path they write `[MUST]` (0.8.3.42).** Before it writes, the capability handler runs `check_grant_covers` (§5.2) for the operation on P — `check_grant_covers("system/capability", operation, {targets: [P]}, caller_capability, local_peer_id)` — with P = `system/capability/revocations/{hex(params.token)}` for `revoke` and `system/capability/policy/{params.peer_pattern}` for `configure`, whatever `EXECUTE.resource` carries; DENY is **`403 capability_denied`**. The dispatcher's check (§6.5) still runs; this one is not replaced by it. The write stays under the handler's own grant. **P's form:** for `configure`, P is `policy/{params.peer_pattern}` as written, once classification has decided its form. `configure` never rewrites a pattern into another form, and before first contact the Base58 form is the only one there is for a hashed-key peer. A grant covering one form does not cover the other, so a grant meant to follow a peer across first contact (§6.9a.1) covers both. **Order:** classification's refusals (*Classification order* above: `400 invalid_request`, `400 unsupported_key_type`) come first, then this `403`, then *Mints at a caller's request*'s `403 scope_exceeds_authority`. A pattern that classification refuses names no path, and it is the caller's own bytes, so §5.2 puts it before authority.

**Self-namespace authorization.** `delegate` returns its token inline and writes nothing. `request` returns its token inline and writes its issuance record (§5.1); that write is the peer's, part of the operation, not one under the handler's grant (0.8.3.34). `revoke` writes (the marker) and `configure` writes (policy entries) are the operations' semantics — the capability handler manages its own namespace (`system/capability/policy/*`, `system/capability/revocations/*`) under its own grant.

**Handler index.** The canonical location for a handler manifest is its pattern path (e.g., `system/tree`, `system/capability`). The `system/handler/*` namespace is a secondary index for discovery:

```
system/handler/                               handler index
  system/tree                                  system/handler/interface entity
  system/type                                 system/handler/interface entity
  system/capability                            system/handler/interface entity
  system/protocol/connect                      system/handler/interface entity
  system/handler                              system/handler/interface entity (self-referential)
  local/files                                  system/handler/interface entity

system/capability/grants/                      handler capability grants
  system/tree                                  tree handler's grant
  system/type                                 types handler's grant
  system/capability                            capability handler's grant
  system/protocol/connect                      connect handler's grant
  system/handler                              handlers handler's own grant
  local/files                                  files handler's grant
```

Handler index entries are `system/handler/interface` entities (§3.7) — the handler's external contract, the single source of truth for pattern, name, and operations. The handlers handler decomposes the manifest into two stored entities during registration:

```
process_registration(request):
  manifest = request.data.manifest
  ; The pattern is the resource's (§3.12; *Resource carries the install path*
  ; above; 0.8.3.42), never a manifest field: authorization ran on the
  ; resource, so the interface, the handler and the grant are stored at the
  ; pattern it names. The count rules above have left exactly one target.
  pattern = the {pattern} of effective_targets(EXECUTE.resource, local_peer_id)[0]
                                                ; = system/handler/{pattern}
  if manifest.data.pattern is present and manifest.data.pattern != pattern:
    return error(400, "manifest_pattern_mismatch")   ; byte inequality (§3.12);
                                                     ; nothing is installed
  interface_path = "system/handler/" + pattern

  ; 1. Interface entity (public contract, single source of truth)
  interface = Entity {
    type: "system/handler/interface",
    data: {
      pattern:    pattern,
      name:       manifest.data.name,
      operations: manifest.data.operations
    }
  }

  ; 2. Handler entity (dispatch target, references interface)
  handler = Entity {
    type: "system/handler",
    data: {
      interface:       interface_path,
      max_scope:       manifest.data.max_scope,
      internal_scope:  manifest.data.internal_scope,
      constraint_keys: manifest.data.constraint_keys,
      expression_path: manifest.data.expression_path
    }
  }

  ; 3. Build and store the grant. No default: a handler receives exactly the
  ; scope it declares (0.8.3.26). The grant scope is requested_scope and
  ; internal_scope; max_scope is the serve bound and never enters it (§6.8).
  ; Two values, stated without truthiness (0.8.3.29). What the grant carries
  ; is requested_scope when present, else internal_scope. requested_scope is
  ; a member of the request (register-request, §3.12), not of the manifest,
  ; which has none (0.8.3.42). Whether the handler HAS a grant scope reads
  ; both: it has none when requested_scope and internal_scope are each absent
  ; or empty, so an empty requested_scope beside a non-empty internal_scope
  ; still has one.
  grant_scope = request.data.requested_scope if present
                else manifest.data.internal_scope if present else []
  no_grant_scope = (request.data.requested_scope is absent or empty)
                   and (manifest.data.internal_scope is absent or empty)
  presented   = request.caller_capability       ; null for the peer's own acts
  if presented is null and no_grant_scope and manifest.data.expression_path is absent:
    ; A COMPILED handler the peer installs itself with an empty grant scope
    ; receives NO grant (0.8.3.27): writes 3 and 4 below do not occur, and the
    ; absent grant admits nothing (§6.8). A handler with an expression_path
    ; always receives its grant, empty or not; a register at a caller's
    ; request always writes one.
    grant = absent
  else:
    if presented is not null:
      if not scope_subset(grant_scope, presented.grants):   ; Mints at a caller's request, rule 1
        return error(403, "scope_exceeds_authority")
      if presented.expires_at is not null and presented.expires_at <= now():
        return error(403, "capability_expired")             ; rule 2: never store an empty grant
    grant = Entity {
      type: "system/capability/token",
      data: {
        granter:      local_peer_identity_hash,
        grantee:      local_peer_identity_hash,     ; peer granting to itself for the handler
        created_at:   now(),
        grants:       grant_scope,                  ; MAY be empty (see the contract below)
        expires_at:   presented.expires_at if presented else absent,     ; rule 2
        minted_under: content_hash(presented) if presented else absent   ; rule 3 — not a §5.5 link
      }
    }
    grant_signature = sign(content_hash(grant), local_peer_keypair)   ; signature entity over grant's content hash

  ; 4. Store (v7.74 §6.13(a) / §3.4 convergence — the five normative writes;
  ; the grant and its signature only where a grant was built above)
  store interface       at {interface_path}                          ; discovery index
  store handler         at {pattern}                                 ; dispatch target
  if grant is not absent:
    store grant           at system/capability/grants/{pattern}      ; authorization
    store grant_signature at system/signature/{content_hash(grant)}  ; §3.5 invariant-pointer (v7.74 convergence)
```

**Grant issuance contract (normative).** The grant entity at `system/capability/grants/{pattern}` MUST set `granter` to the local peer's identity hash and MUST be signed by the local peer's keypair (signature over the grant's content hash). For a `register` at a caller's request, `minted_under` is the caller's presented capability and `expires_at` is no later than its (*Mints at a caller's request*); for the peer's own handlers both are absent — the local peer is the root authority for grants it issues to its own handlers. The `grants` array is built from `requested_scope` (or `internal_scope` when absent). It MAY be empty for a `register` at a caller's request and for a handler with an `expression_path`; a compiled handler the peer installs itself with an empty grant scope receives no grant at all (0.8.3.27, above). A handler with an empty grant, or with none, is a pure-functional handler — it runs, but any impure operation (`compute/lookup/tree`, `compute/apply` handler dispatch, `store`) fails its per-op capability check because nothing in the grant covers the target.

**No default grant `[MUST]` (0.8.3.26).** Every handler, the peer's built-ins included, receives exactly the scope it declares; a handler that declares none is a pure-functional handler, and unless it declares `max_scope` its serve bound admits nothing (§6.8). A handler that writes a follow-mirror at `/{them}/…` declares that path. A grant no one asked for is fail-open; a bootstrap handler that cannot function without authority declares the scope it needs.

**A handler's own grant is what §1.4 PD-2 and §6.8 read it for:** the ceiling on what it sub-dispatches and on what it serves. A compiled built-in's direct writes are its operation's semantics and are bounded by that operation's text, not by its grant. A handler that dispatches under a presented capability declares what it may dispatch; such a grant authorizes nothing by itself, because every such dispatch also presents a capability.

Two locations for each handler: the pattern path (canonical `system/handler`, used by dispatch) and `system/handler/{pattern}` (index `system/handler/interface`, used for discovery). The handler entity's `interface` field structurally links the two — resolve the path to navigate from dispatch target to public contract. Handler capability grants are stored at `system/capability/grants/{pattern}`.

**Handler index entries do not participate in handler dispatch.** Dispatch (§6.6) walks the tree from the URI to find `system/handler` entities at canonical pattern paths. Index entries at `system/handler/{pattern}` have type `system/handler/interface` — the type check (`entity.type == "system/handler"`) structurally excludes them from dispatch.

**Operation name validity:** Capability grant `operations.include` arrays contain operation names that SHOULD be declared by some handler's `operations` map. The standard operation names are: `authenticate`, `renew` (connection handler — `hello` is the responder's first frame, not an operation, §4.1); `get`, `put` (tree handler); `register`, `unregister` (handlers handler); `request`, `revoke`, `configure`, `delegate` (capability handler); `validate` (types handler). Extension operations (e.g., `snapshot`, `diff`, `merge`, `extract`, `create`, `destroy` for the tree extension) are defined in their respective extension specs. Unknown operation names in grants are not errors (forward compatibility) but SHOULD generate warnings during capability validation.

### 6.3 System Tree Handler

The tree handler provides direct access to the entity tree (location index + content store). All tree reads and writes go through this handler via two operations.

**`get`** — Read an entity or list entries.

```
; Entity read
EXECUTE system/tree  operation: "get"
  resource: {targets: ["peer_id/local/files/readme.md"]}
  params: {type: "system/tree/get-request", data: {}}

; Hash-only read
EXECUTE system/tree  operation: "get"
  resource: {targets: ["peer_id/local/files/readme.md"]}
  params: {type: "system/tree/get-request", data: {mode: "hash"}}

; Listing (trailing / on resource target)
EXECUTE system/tree  operation: "get"
  resource: {targets: ["peer_id/local/files/"]}
  params: {type: "system/tree/get-request", data: {}}
```

When the target path does not end with `/`: returns the entity bound at the path (`primitive/any`). When `mode` is `"hash"`, returns only the content hash (`system/hash`): the result is an entity of type `system/hash` whose `data` is the bound hash, a byte string (`ENTITY-NATIVE-TYPE-SYSTEM` §4.5), never a map that carries it (0.8.3.42).

When the target path ends with `/` or is the empty string: returns `system/tree/listing` — one level of entries under the path used as a prefix. `mode` is ignored.

**`put`** — Store an entity (or remove a binding).

```
; Write
EXECUTE system/tree  operation: "put"
  resource: {targets: ["peer_id/local/files/readme.md"]}
  params: {type: "system/tree/put-request", data: {entity: {...}}}

; Remove
EXECUTE system/tree  operation: "put"
  resource: {targets: ["peer_id/local/files/readme.md"]}
  params: {type: "system/tree/put-request", data: {}}
```

When `entity` is present: stores the entity in the content store and binds the path to its content hash in the location index.

When `entity` is absent or null: removes the binding at the path. The entity remains in the content store (garbage collection is implementation-defined).

**The path check comes before anything that reads the tree at the path `[MUST]` (0.8.3.31).** Once §5.2's order has admitted the request, `put` checks in this order: the path check (§5.4), then, for a write, `put` admission (structure, then hash, below), then the `expected_hash` precondition (§3.9), then, for a removal, whether a binding is at the path. A caller the path check refuses gets `403` whatever is bound there, whatever `expected_hash` it sent, and whatever `entity` it sent.

**A removal answers for the binding it names `[MUST]` (0.8.3.31).** When a binding is at the path, it is removed and `put` answers `200`, the same success a write answers. When no binding is at the path, `put` answers **`404 not_found`** and changes nothing. `ZERO_HASH` (§1.2) in `expected_hash`, or a present null there, which §3.9 reads the same way (0.8.3.42), therefore never removes anything: on a bound path it is `409 hash_mismatch`, and on an unbound one `404`.

**`put` admission — structure, then hash (normative, 0.8.2.11).** `put` is a **receipt** path. The submitter authors the entity; the peer validates what it received (§1.8 item 1) and **MUST NOT** author a submitted entity's `content_hash` on the submitter's behalf. Admission has two ordered steps:

1. **Structure.** `put-request.entity` is typed `core/entity` (§3.9; `ENTITY-NATIVE-TYPE-SYSTEM.md` §8.1), whose three fields are all required. The submitted value is an entity when it is a **map** carrying a **non-empty text-string `type`**, a **present `data`** (any CBOR value — `primitive/any` is unconstrained, so null is a legal payload), and a **`content_hash` that is a well-formed `system/hash`** whose total byte length matches its format code (§1.2). A value failing **any** of those clauses — not a map, `type` absent / empty / not a text string, `data` absent, or `content_hash` absent or mis-sized — **is not an entity**, and `put` MUST refuse it **400 `invalid_request`** (`EXTENSION-TREE.md` Appendix A). A `content_hash` that is well-formed but names a format code the peer does not support is the separate §1.2 ingest-dispatch case and is refused **400 `unsupported_content_hash_format`** (§4.7's `unsupported_content_hash_format` row), not this row.
   **A length is checked against a format code the peer runs (0.8.3.27).** A code it does not run, reserved or unallocated, is §1.2's dispatch refusal, **`400 unsupported_content_hash_format`**, whatever the length: a reserved code's width in the §1.2 table is an earmark, not a fact about the code. A `system/hash` that does not decode (a truncated varint, an empty digest) is `400 invalid_request`, whatever its format code: malformed wins, as at the receive boundary (§4.11; 0.8.3.42). This is §1.2's *Reserved* rule, applied before the width, as it is to a `peer_id` (§1.5).
2. **Hash.** The carried `content_hash` is compared against `content_hash({type, data})` (§1.2). A disagreement MUST be refused **400 `hash_mismatch`**.

**Step 1 strictly precedes step 2, and the ordering is a data dependency rather than a choice**: step 2's inputs are exactly what step 1 establishes, so a submission that is **both** malformed and mis-hashed is step 1's and answers `invalid_request`. This is the same lowest-numbered-failing-step discipline §9.1 already pins for the §4.6 proof-of-possession ladder, and it is stated because the two 400 rows are individually satisfiable and jointly ambiguous — **no vector carrying a single fault can discriminate the order**, since each row's own input reaches its own branch either way.

**Structural admission is not semantic validation.** `put` still does not validate `data` against the type named by `type`, and remains the unvalidated kernel primitive `EXTENSION-TREE.md` §2.2 describes. Step 1 asks *is this an entity*, never *is this a well-formed instance of its type*.

**The authoring step exists, and it belongs to the SDK.** `SDK-OPERATIONS.md` §3.2 specifies `put(path, type, data) → hash`: the caller supplies an unhashed payload and the SDK **constructs** the `core/entity` — computing `content_hash` — before anything reaches the wire, which is the only way it can return that hash. An SDK that forwards `{type, data}` to `system/tree:put` has skipped its own construction step; it has not discovered a peer-side authoring arm, and a peer that accepts the two-key form is supplying an authorship the protocol assigns to the submitter.

**Capability model**: The tree handler enforces two-level authorization (§5.4):

1. **Dispatch scope**: The capability MUST contain a grant with `handlers` matching `system/tree`, `operations` including the requested operation, and `resources` covering the resource target scope. This is checked by `check_permission` (§5.2) before the handler runs.
2. **Path scope**: The tree handler performs `check_path_permission` on the path it is about to touch. **This is not a secondary check `[MUST]` (0.8.2.20)** — see §5.2. It is the sole enforcement for requests that omit `resource`. **When `resource` is absent, the path checked is the subject the request ranges over — for a listing, its prefix (§3.3, BROAD-RESULT), which for the empty target is the root — and it is checked by row 1's algorithm (`check_caller_path`, *Row 1 has one algorithm* below) `[MUST]` (0.8.3.29).** A denial is **403 `capability_denied`**, and the listing filter then judges each entry as before. A grant that covers the root as a named target covers it absent, so omitting `resource` is never answered more widely, or less visibly, than naming the prefix would be. It is the enforcement for paths resolved at handler time (e.g., merge resolving snapshot content into individual writes); and where `resource` is present it authorizes a subject the dispatch-level check may never have seen, because the dispatch-level check can be made vacuous by caller-controlled input (§5.4).

Both checks MUST pass. A handler match alone does not authorize any path access. A path match alone does not authorize calling the tree handler. **The path the handler checks and acts on is drawn from `effective_targets` (§5.2), never from `resource.targets` directly.**

```
check_path_permission(operation, path, authority, handler_pattern, local_peer_id):
  ; `authority` is NOT "the capability on the request" (0.8.2.21). It is the
  ; authority that authorized THIS dispatch for THIS path, selected by whether
  ; the access SERVES A LIVE CALLER'S REQUEST (§6.8; discriminator corrected
  ; 0.8.2.22 — derivation is NOT the test):
  ;   in service of the caller's request -- named by the caller, OR derived
  ;   within that request (a listing entry, an extract or snapshot binding,
  ;   a merge expansion, a subscription payload)
  ;                    -> the principal's capability, AND the handler's serve
  ;                       bound as a ceiling. BOTH must pass. ONE CALL OF THIS FUNCTION
  ;                       EVALUATES ONE AUTHORITY, so row 1 is never a single
  ;                       call: it is check_caller_path, below (0.8.3.1).
  ;   on the handler's own behalf, serving no caller request (an autonomous
  ;   write, a continuation's onward leg, the handler's own namespace)
  ;                    -> ctx.handler_grant, and only that
  ;   peer-root dispatch                   -> no check at all
  ; The parameter was called `capability` through 0.8.2.20, a name that admits
  ; filling it from the propagated caller_capability, which is ATTRIBUTION and
  ; can be a token four hops old with unrelated scopes.
  ;
  ; `handler_pattern` is the handler that OWNS the operation being authorized,
  ; NOT the handler running the check (0.8.2.23) -- see the frame rule below.
  ; Called by the tree handler after check_permission (§5.2) passes.
  ; NOT a secondary check (0.8.2.20). It authorizes the path this handler is
  ; ABOUT TO TOUCH, which is not always the request dispatch authorized:
  ; execute.resource absent (sole enforcement); a path resolved at handler
  ; time; or execute.resource present but the dispatch-level check made
  ; vacuous by a caller exclude covering the caller's own target (§5.4).
  ; `path` MUST come from effective_targets (§5.2), never resource.targets[0].
  canonical_path = canonicalize(path, local_peer_id)   ; total — may be NEVER_MATCH
  ; NEVER_MATCH matches no grant (§5.4), so a malformed path falls through
  ; to DENY below rather than being matched against anything.

  if authority is null or not decodable as a capability:
    return DENY      ; an absent authority has no grants — fail closed (0.8.3.17)
  ; grant.resources is read in the capability's GRANTER's frame (§5.5a,
  ; 0.8.3.26): for a capability the local peer granted (the serve bound,
  ; ctx.handler_grant) that is local_peer_id; for a foreign-granted one it is
  ; the granter's peer_id. A granter that does not resolve through the
  ; request's view refuses (§6.5) — never a fallback to the local frame.
  frame = frame_of(authority, local_peer_id, ctx)       ; §5.6 (0.8.3.32)
  if frame is null: return DENY
  for grant in authority.data.grants:            ; absent or not an array: no grants
    if not grant_readable(grant):                 ; §3.6, 0.8.3.24 -- listings inherit it
      continue
    ; §5.6's skip, for the handler that owns the access (0.8.3.42); listings
    ; inherit it.
    if not constraints_declared(grant, handler_pattern, local_peer_id, local_peer_id):
      continue
    if not matches_scope(handler_pattern, grant.handlers, "system/capability/path-scope", local_peer_id, local_peer_id):
      continue
    if not matches_scope(operation, grant.operations, "system/capability/id-scope", local_peer_id, local_peer_id):
      continue
    if not matches_scope(canonical_path, grant.resources, "system/capability/path-scope", local_peer_id, frame):
      continue
    return ALLOW
  return DENY

serve_bound(handler, handler_grant):
  ; §6.8 ROW 1's CEILING — how far a caller may direct this handler (0.8.3.2).
  ; The manifest's max_scope when declared; otherwise the handler's own grant.
  ; Never absent. A bound is not an authority: it is only ever intersected
  ; with a principal's capability, so it is not signed and confers nothing.
  ; Handler pseudocode — here and in the extension specifications — reads the
  ; value this returns for the executing handler as ctx.serve_bound, beside
  ; ctx.handler_grant and ctx.caller_capability (§6.7; 0.8.3.3).
  if handler.data.max_scope is present:
    return {data: {grants: handler.data.max_scope}}
  if handler_grant is absent:                    ; a compiled handler with an empty grant
    return {data: {grants: []}}                  ; scope and no grant (§6.8 item 1):
                                                 ; admits nothing (0.8.3.27; 0.8.3.29)
  return handler_grant

check_caller_path(operation, path, principal_capability, ceiling, handler_pattern, local_peer_id):
  ; §6.8 ROW 1 — an access that exercises a PRINCIPAL'S authority (0.8.3.1;
  ; the ceiling corrected 0.8.3.2). principal_capability is the live caller's
  ; verified capability, or a standing capability a principal armed for this
  ; handler (an installation grant, a continuation's dispatch_capability) —
  ; never a propagated one. ceiling is serve_bound(...). Both calls use the
  ; same frame: handler_pattern names the handler that OWNS the operation,
  ; whichever set is being consulted.
  if check_path_permission(operation, path, principal_capability, handler_pattern, local_peer_id) != ALLOW:
    return DENY
  return check_path_permission(operation, path, ceiling, handler_pattern, local_peer_id)
```

**Row 1 has one algorithm `[MUST]` (0.8.3.1).** A handler-level check on an access that exercises a principal's authority (§6.8 row 1) has the verdict of `check_caller_path`, with `serve_bound` as its ceiling (0.8.3.2). A single `check_path_permission` call on either set alone is **not** row 1: on the principal's capability alone it omits the ceiling, and on the handler's grant alone it is the substitution §6.8 forbids. Row 2 — an access on the handler's own behalf — is one `check_path_permission` call on `ctx.handler_grant`. A peer MAY reach row 1's verdict by another mechanism, such as a view tree scoped to the intersection (`EXTENSION-TREE.md` §8), provided the verdict equals `check_caller_path`'s for every input. `check_path_permission` stays single-authority because row 2 uses it with one authority; a nullable second parameter would be a permissive default, which the frame rule below forbids for `handler_pattern` on the same grounds.

**The handler frame — who supplies `handler_pattern` `[MUST]` (0.8.2.23).** `handler_pattern` is **the handler that OWNS the operation being authorized, never the handler performing the check.** When a handler authorizes an access whose operation belongs to another handler's surface — a tree read, a tree write — it passes **that** handler's pattern. The frame answers *whose authority is being spent*, and the answer is the handler whose namespace the access lands in: a caller granted `system/tree: get` has been granted a tree read, and whether it is reached through the history, compute, subscription or query surface is the caller's route, not a second authority they must separately hold.

`EXTENSION-SUBSCRIPTION` §2.3 already states this rule in the imperative for a non-tree handler — *"the subscribe handler MUST additionally verify the caller's capability covers the tree read — `check_path_permission("get", resource_path, caller_capability, "system/tree", local_peer_id)`"* — and this clause generalizes it rather than introducing it. *(It is quoted here for its **frame**, which is correct. That read serves the caller's request, so its **authority** is §6.8 row 1 and its check is `check_caller_path` — the caller's capability alone is half of it (0.8.3.1).)* Worked examples across the extension corpus: `EXTENSION-HISTORY` §4.2, `EXTENSION-COMPUTE` §7.2 and `EXTENSION-SUBSCRIPTION` §2.3 all authorize tree access and all pass `system/tree`. **Where the owning handler *is* the running handler the two coincide and the frame is that handler's own pattern** — `EXTENSION-CONTENT`'s `get` passes `system/content`, which is conformant; `system/tree` is not the only legal frame.

**`handler_pattern` is REQUIRED and fail-closed `[MUST]`.** An implementation MUST NOT treat an absent, null or empty `handler_pattern` as *"match all handlers"*. The parameter has no permissive default, and a call site that cannot name its frame is a defect at that call site. Where an authority genuinely grants handler access with no path component, §5.2's `{include: []}` construction states that **at the grant**, where it is auditable — not at the call, where it is invisible.

*(Both directions fail. Supplying the **running** handler refuses a conformant caller: a capability split across `{system/subscription: subscribe}` + `{system/tree: get}` has its `get` grant discarded unread, and the check answers DENY with no dimension to attribute the refusal to — the frame runs upstream of every dimension, so a peer with a perfect matcher and the wrong frame is indistinguishable from one with a broken matcher. Supplying **nothing** widens: a grant scoped to any handler at all authorizes a tree read through a compute lookup.)*

**A pattern subject.** `check_path_permission`'s `path` is normally concrete. Where a caller-facing rule routes a **pattern** into it — `EXTENSION-SUBSCRIPTION` §2.3's `include_payload` read check is the worked case — a concrete exclude test is wrong: `matches_pattern` is a literal comparison, so a pattern subject re-spells past a concrete grant exclude it spans. **A pattern subject is authorized exactly as §5.2 authorizes a pattern target**, with the caller-exclude set empty — there is no `resource.exclude` at this call site. Every grant exclude that `patterns_overlap`s the subject is therefore uncovered, and the check **MUST return DENY** `[MUST]` (0.8.2.22). The sentinel rule applies here too: an unmatchable grant exclude denies before the overlap test.

**Listing filter.** When **any handler returns a multi-entry result whose entries are tree paths** — a tree listing, a domain listing, or any bulk enumerator — each entry MUST be individually checked using `check_caller_path` (0.8.3.42). Entries for which `check_caller_path` returns DENY MUST be omitted. The result's `count` field MUST reflect the filtered entry count, not the source tree's total count. **The authority is §6.8 row 1** — the caller's verified capability, with the handler's serve bound as a ceiling; both MUST pass — **and the check is therefore `check_caller_path`, never one `check_path_permission` call (0.8.3.1; ceiling 0.8.3.2).**

*(0.8.2.22 — this rule read "When the **tree handler** returns a listing" while §6.8's discriminator is general over handlers. A domain listing is a set of caller-derived paths whose existence reaches the caller, so it was covered by the rule and not by the sentence.)*

```
filter_listing(listing, operation, prefix, caller_capability, ceiling, handler_pattern, local_peer_id):
  ; Informative — filters listing entries against §6.8 row 1's two sets;
  ; ceiling is serve_bound(handler, handler_grant) (0.8.3.2).
  ; A listing entry is a path derived within the caller's request, so its
  ; authority is always row 1 (0.8.3.1 — this body previously made one
  ; check_path_permission call on one authority, the pre-0.8.2.22 shape).
  filtered_entries = {}
  for (name, entry) in listing.data.entries:
    entry_path = prefix + name
    if check_caller_path(operation, entry_path, caller_capability, ceiling, handler_pattern, local_peer_id) == ALLOW:
      filtered_entries[name] = entry
  return listing with entries = filtered_entries, count = len(filtered_entries)
```

Pagination (`offset`, `limit`) applies to the filtered result set. Implementations MUST first filter entries per the listing filter above, then apply offset and limit to the filtered entries. This prevents callers from observing the existence or count of entries outside their capability scope.

**Security: Two-level authorization.** The tree handler is an instance of the system-wide two-level authorization model (§5.4). The `handlers` scope establishes handler scope. The `resources` scope establishes path scope (with excludes). Both MUST pass. See §5.4 for the full security model.

**Tree-handler access is kernel-level (normative principle).** The `system/tree:get` and `system/tree:put` operations provide direct access to the location index and content store, bypassing every domain handler's validation logic. This is intentional — the tree handler is the lowest-level data primitive — but it means writes via `tree:put` skip the semantic validation that domain handlers perform on their own entity types.

For load-bearing entity types — types whose data carries semantic content that affects later runtime behavior (capability references, dispatch targets, state-machine fields, scoped grants) — the proper creation path is the owning handler's operation. The handler validates and persists under its own grant. Application-level capability grants SHOULD cover the handler's create operation rather than raw `tree:put` to the handler's managed namespace. Direct `tree:put` is permitted (the kernel exposes it by design) but bypasses the handler's semantic validation. Entities created via `tree:put` are not guaranteed to satisfy the invariants the handler's create operation would have enforced (capability embedding, scope coherence, chain-root integrity). Direct `tree:put` is appropriate for system-extension code (handlers writing to their own managed namespaces) and for administrative/bootstrap contexts.

The protocol cannot structurally prevent direct `tree:put` — kernel access exists by design. Extensions and applications operating outside this convention are accepting unvalidated state. This is a *convention*, not a *reservation*: operators relying on the invariants for security or correctness should configure capability grants accordingly. Affected extensions surface this principle locally via "Coherent Capability" sub-sections in their specs.

**Peers vs resources.** The `peers` field on a grant entry specifies network scope — which peers the grant authorizes interaction with. Peer IDs that appear as prefixes in `resources` paths are a different concern: they identify local tree namespace (e.g., cached data stored under a remote peer's ID prefix). These are orthogonal. A grant with `peers` absent (defaulting to local peer only) authorizes operations on the local peer, but may include resource paths like `/{remote_peer_id}/data/*` for cached copies.

**`tree_id` parameter**: All tree operations accept an optional `tree_id` for non-default trees. See EXTENSION-TREE.md for non-default tree operations. Without `tree_id`, operations target the default tree.

**System data paths.** Many `system/*` paths store data entities that are accessed through the tree handler for reads and writes:

| Path | Content | Data access | Domain operations |
|------|---------|-------------|-------------------|
| `system/handler/*` | Handler index (`system/handler/interface` entities) | Tree handler | Handlers handler (`register`, `unregister`) |
| `system/type/*` | Type definitions | Tree handler | Types handler (`validate`) |
| `system/capability/grants/*` | Handler capability grants | Tree handler | Handlers handler (`register`, `unregister`) |
| `system/tree/instances/*` | Non-default tree configs | Tree handler | None |
| `system/subscription/*` | Active subscriptions | Tree handler | Subscription handler (`subscribe`, `unsubscribe`) |
| `system/inbox/*` | Inbox deliveries | Tree handler | `system/inbox` handler (EXTENSION-INBOX.md §3) |
| `system/continuation/suspended/*` | Suspended continuations | Tree handler | `system/continuation` handler (EXTENSION-CONTINUATION.md §3) |
| `system/transport/*` | Transport bindings | Tree handler | None |
| `system/config/*` | Peer configuration | Tree handler | None |
| `system/peer/status/*` | Known peer status | Tree handler | None |
| `system/peer/alias/*` | Peer name aliases | Tree handler | None |
| `system/peer/transport/*` | Remote peer transports | Tree handler | None |
| `system/connection/*` | Active connections | Tree handler | None |

Handler manifests at pattern paths (e.g., `system/tree`, `system/capability`, `system/type`) are also data entities accessible through the tree handler. `EXECUTE system/tree operation: "get" resource: {targets: ["system/capability"]}` returns the capability handler's manifest entity. The dispatch mechanism uses the entity type (`system/handler`) to distinguish handlers from data when resolving dispatch targets (§6.6).

To read a type definition: `EXECUTE system/tree operation: "get" resource: {targets: ["system/type/primitive/string"]}`. To validate an entity against a type: `EXECUTE system/type operation: "validate" resource: {targets: ["system/type/app/user"]} params: {type: "system/type/validate-request", data: {entity: ..., type_name: "app/user"}}`. To list all handlers: `EXECUTE system/tree operation: "get" resource: {targets: ["system/handler/"]}`.

**Handler/tree relationship.** The tree handler provides universal data access for the entity tree. `EXECUTE system/tree operation: "get/put"` goes directly to the location index and content store — it does NOT dispatch through domain handlers. Dedicated handlers exist for domain-specific operations beyond data access: the types handler provides `validate`, the capability handler provides `request`/`delegate`/`revoke`, and so on. Handlers MAY implement their own data access operations when domain logic requires handler involvement — for example, a local files handler that must interact with the host filesystem, or a handler that needs to intercept reads for domain-specific processing. This is a design choice, not the default. When the tree handler already provides the needed data access, there is no reason for a domain handler to re-implement `get`/`put`.

The tree handler, the handlers handler, the connection handler, the capability handler, the types handler, the inbox handler (EXTENSION-INBOX.md), the continuation handler (EXTENSION-CONTINUATION.md), and the subscription handler (EXTENSION-SUBSCRIPTION.md) are system handlers with registered patterns. All other `system/*` paths are data managed by the system and accessed through the tree handler.

### 6.4 Domain Handlers

Domain handlers register at non-system paths and implement domain-specific operations:

```
Files Handler:
  pattern:    "local/files"
  operations: { read-metadata: {...}, watch: {...}, ... }
```

Domain handlers MAY declare `get`, `put`, or any other operation name. These are reached via the handler's own URI, separate from the tree handler:

- `EXECUTE system/tree operation: "get" resource: {targets: ["local/files/readme.md"]}` — tree access (resource target identifies the data path)
- `EXECUTE entity://peer/local/files/readme.md operation: "read-metadata" resource: {targets: ["local/files/readme.md"]}` — handler access (if declared)

The tree handler does not delegate to domain handlers. If a domain handler declares `get`, callers choose which path to use based on whether they want direct tree access or domain-specific behavior.

**URI vs resource separation.** The URI carries handler routing — dispatch resolves the handler by longest prefix match on the URI. The URI's path suffix after the handler pattern is available to the handler for internal routing. The `resource` field carries the authorization target — the data paths being accessed as a `system/protocol/resource-target` with `{targets, exclude}`. The URI and resource targets are often the same, but need not be. For example, a handler at `system/type` receiving URI `system/type/constraints/range` uses the suffix for internal routing; the `resource` may target `system/type/primitive/integer` (the type being validated). The caller doesn't need to know whether `system/type/constraints` is a separate handler or a subpath of `system/type`.

### 6.5 Dispatch Chain

```
Frame received
  |
  ; ⛔ Received nesting depth is bounded AT OR BEFORE EVERY WALK below --
  ;    the decode, the canonical check, any other (§4.10(d), 0.8.3.24).
  ;    Past the bound → 400 invalid_request, coded frame (§4.11).
  ; ⛔ Before establishment, every arm below applies only to the frame
  ;    §4.2 answers, and §4.2 says how every other frame ends the session.
  ;    A byte past that `authenticate` reaches no arm until it is decided
  ;    (§4.2); then it is a frame on the session, or discarded.
  |
  +- Decode CBOR frame → envelope
  |   (FAILS-a1: length prefix complete, contents un-parseable — the frame
  |    never becomes an Envelope; the stream stays SYNCHRONIZED)
  |   → 400 invalid_request, coded frame; MAY then close (§4.11)
  |   (FAILS-a2: truncated — the length prefix never completes, or the
  |    declared length exceeds what arrived, and the transport ended
  |    mid-frame; the stream is DESYNCHRONIZED. A frame cut by a CLOSE is
  |    §4.0's malformed message: no byte, 0.8.3.42)
  |   → 400 invalid_request, best-effort coded frame; close is FORCED,
  |     not chosen — there is no next frame boundary (§4.11, 0.8.2.26)
  |
  +- Reject bytes that are not canonical ECF
  |   (the bytes DID decode; this is encoding, not framing — 0.8.2.26)
  |   ; the class, not one member (0.8.2.27): a CBOR tag at any position, an
  |   ; indefinite length, a non-minimal integer, map keys out of §1.3 order,
  |   ; duplicate keys, invalid UTF-8, `undefined`, an unassigned simple value
  |   ; (0.8.3.24). Not RFC 8949 well-formed is FAILS-a1 above, not this arm
  |   ; (§4.7). Detect by re-encoding to ECF and COMPARING
  |   ; (§5.4 precondition (a)) — a hash check alone does not see it.
  |   → 400 non_canonical_ecf, coded frame; MAY then close
  |     (§4.7, §1.11; ENTITY-CBOR-ENCODING §9.2, §6.3; §4.11)
  |
  +- The wrapper is closed; root and every included value are entities;
  |   every content_hash and every included key is under a format the
  |   peer runs (§3.1, §6.3 put step 1; scoped 0.8.3.42)
  |   → 400 invalid_request / 400 unsupported_content_hash_format, coded
  |     frame; MAY then close (§4.11; 0.8.3.27)
  |   ; Each cause over EVERY entity or hash before the next (§4.11,
  |   ; 0.8.3.29). Within the format cause, malformed wins: any content_hash
  |   ; or included key that does not decode, or is the wrong width for a format the peer runs
  |   ; → invalid_request; otherwise → unsupported_content_hash_format.
  |
  +- Validate root entity hash
  |   → 400 hash_mismatch, coded frame; MAY then close (§4.11, §5.2a)
  |
  +- Validate each included entity hash
  |   (an `included` key that is not content_hash({type, data}) of its entity,
  |    referenced or not — every key is bound here, §1.8 item 1, 0.8.3.27)
  |   → 400 hash_mismatch, coded frame; MAY then close (§4.11, §5.2a, §1.8)
  |
  ; ⛔ Every arm above is the RECEIVE BOUNDARY: its refusal is signed and
  ;    carries NO `request`, and ends nothing at the caller (§3.3). A frame
  ;    whose root type is system/protocol/execute/response and that fails
  ;    any arm above is DISCARDED and counted, never answered (§3.3).
  |
  ; ⛔ Every arm above is a PRE-ADMISSION refusal (§4.11): a coded frame is
  ;    MANDATORY, the close is OPTIONAL EXCEPT on a2 where it is forced, and
  ;    a silent drop is non-conformant. On a multiplexed connection the close
  ;    additionally owes every ADMITTED in-flight request its own response
  ;    (§4.9(c)) — which a2 structurally cannot, and is exempt from.
  ;    This list assigns CODES; it is not the membership list of the class.
  ;    A refusal before admission carries the frame obligation whether or
  ;    not its cause appears here (§4.11, 0.8.2.26).
  |
  +- Session not established?   (§4.2, 0.8.3.26; above root-type dispatch, 0.8.3.42)
  |   +- the frame §4.2 answers                → Connection handler (§4.6)
  |   +- every other frame                      → as §4.2 says
  |
  +- Root is EXECUTE?
  |   |
  |   +- Session closing?   (§4.0 Close (1))
  |   |   → 503 session_closing, named (§3.3); nothing in the request is
  |     judged; it carries the request's request_id, "" where that is
  |     not text (§3.3; 0.8.3.42)
  |   |
  |   +- Member types (§5.2's order, 0.8.3.27): a member of execute.data not
  |   |   of its declared type (`uri`, `operation`, `audience`, `deliver_to`
  |   |   included)                                → 400 invalid_request
  |   |
  |   +- URI = system/protocol/connect?   (established — §4.2)
  |   |   → Connection handler (no auth required), in §4.7's order: an
  |   |     unimplemented operation 501, a second `authenticate` 409, then
  |   |     any of author, capability, audience, expires_at →
  |   |     400 invalid_request (§4.7 step 4, 0.8.3.29)
  |   |
  |   +- The address, in EVERY connection state (§1.4, §4.7 "Address is
  |   |   evaluated before authentication"; established state 0.8.3.25):
  |   |   +- Canonicalize URI path (§1.4, §5.4)
  |   |   +- validate_absolute_path fails (§5.4)     → 400 invalid_path
  |   |   +- peer_id != local_peer_id (§1.4)         → 400 invalid_request
  |   |   +- audience != local_peer_id (§3.2)        → 400 invalid_request
  |   |   +- author present, audience absent (§3.2)  → 400 invalid_request
  |   |   ; Nothing here reads the signature, the capability or the
  |   |   ; connection state, so no value of them changes these answers.
  |   |   ; Canonicalization computes the DISPATCH PATH; it does not rewrite
  |   |   ; execute.data.uri, which the root's content hash covers (§1.8).
  |   |
  |   +- Otherwise (established):
  |       +- Build verify_ctx (peer-level services: content_store, entity_tree,
  |       |   the request's view, session and its binding, now, and skew)
  |       +- Verify request integrity (§5.2 verify_request(envelope, local_peer_id, verify_ctx))
  |       |   (structure — 400; signature — 401; the author's deadline —
  |       |   403 request_expired; capability chain, grantee; validity and
  |       |   revocation of every link, then the root's issuance
  |       |   record, emitted after scope — §5.2 order)
  |       +- Admit the resource's paths (§5.4): each entry of
  |       |   execute.resource.targets AND of execute.resource.exclude,
  |       |   normalized (§1.4) and otherwise as written, breaking §1.4's
  |       |   path rules (path_rules_hold, §5.4), or canonicalizing to
  |       |   NEVER_MATCH → 400 invalid_path
  |       |   (both members and §1.4's rules, 0.8.3.29; normalized, 0.8.3.30)
  |       |   Admission does not call validate_absolute_path and does not
  |       |   test the first segment: an entry may be a pattern (§3.2, §5.4).
  |       |   A concrete entry whose first segment is not a peer-id is
  |       |   admitted and answered by scope — check_resource_scope validates
  |       |   every concrete target (§5.2), so it is 403 capability_denied
  |       |   wherever it is not refused earlier (0.8.3.30)
  |       |   (0.8.2.20 — this is where the diagnostic canonicalize can no longer
  |       |    raise belongs: a step with a caller to answer, unlike a matcher)
  |       |   ⛔ IF this step also NARROWS targets to the effective set, the
  |       |      projection MUST NOT be lossy about its own emptiness (§3.3,
  |       |      0.8.2.25): narrow when narrowing leaves something, RETAIN THE
  |       |      RAW PAIR when it would empty it. Collapsing `[qA] exclude [qA]`
  |       |      to `[]` here deletes the two-empties discriminator before any
  |       |      handler can read it, and the handler's refusal arm becomes dead
  |       |      code that only a WIRE drive can detect. Every narrowing seam --
  |       |      inbound wire AND in-process sub-dispatch -- is exempted alike.
  |       +- Resolve handler from tree (§6.6)
  |       |   (walk path segments, find system/handler entity → no match → 404)
  |       +- Check permission (§5.2 check_permission)
  |       |   (handler + operation + peer + resource → 403 on deny)
  |       +- Resolve handler grant from system/capability/grants/{pattern}
  |       |   (absent: 403 permission_denied, except a compiled handler
  |       |    with an empty grant scope, whose absent grant admits
  |       |    nothing -- §6.8 item 1; present and failing a check: 403
  |       |    permission_denied, for every handler)
  |       +- Test operation-existence (§6.2): the handler does not implement
  |       |   the operation, or has no runnable body → 501 unsupported_operation
  |       |   (inside the handler step, after check_permission — below)
  |       +- Build handler execution context with handler_grant + caller capability
  |       +- Handler processes operation
  |           (handler uses context for scope-aware execution per authority model)
  |
  +- Root is EXECUTE_RESPONSE?   (§3.3, 0.8.3.27)
  |   +- Route by request_id (§6.11 (b)); accept only if signature_verifies
  |   |   holds over the root for the peer asked (§5.2) and `request` names
  |   |   an envelope this caller sent and has not had answered
  |   |   → deliver to the waiting caller
  |   +- otherwise → DISCARD and count; nothing is written back
  |
  +- Other type?
      → 400 invalid_request, coded frame; MAY then close (§3.3, §4.11).
        NOT a bare close — that is indistinguishable from a network fault.
```

Connection pre-authorization is the sole dispatch special case. All other inbound requests follow the same path: canonicalize the URI path (§1.4), refuse an invalid path (**400 `invalid_path`**) and a foreign namespace (**400 `invalid_request`**), then verify integrity, admit the resource's paths, resolve the handler (tree walk), check permission (all four grant dimensions), resolve the handler grant, test operation-existence, build the execution context, and dispatch. **The address precedes verification in every connection state `[MUST]` (0.8.3.25).**

**Operation-existence is tested INSIDE the handler step, after `check_permission` `[MUST]` (0.8.2.30).** The chain above places *Handler processes operation* after *Check permission*, and that order is normative rather than illustrative. An implementation MUST NOT answer **`501 unsupported_operation`** to a request whose operation `check_permission` would refuse: the `operations` dimension is one of the four that step evaluates, so a request naming an operation outside the caller's grant is **`403`**, whether or not the handler implements it. `501` is reached only where permission **passed** and the resolved handler does not implement the named operation.

**The handler grant is validated AFTER `check_permission`, and before the handler step `[MUST]` (0.8.3.13).** The chain above places *Resolve handler grant* between *Check permission* and *Handler processes operation*, and both edges are normative. An implementation MUST NOT answer **`403 permission_denied`** to a request `check_permission` would refuse: a caller with no authorization over a path would otherwise read `permission_denied` against `capability_denied` and learn the state of the operator's grant for that handler — the same oracle this ordering closes for `501`, above. And because the grant is validated before the handler step, a request that fails both is **`permission_denied`**, never `501`.

**What this order lets a caller observe, at each level `[MUST]` (0.8.3.17).** Level-2 path checks (`check_caller_path`, §6.3) run **inside** the handler step, after the grant and the body. So a caller that `check_permission` admits for a handler and operation, but that holds no Level-2 authority over a path, sees `permission_denied`, `501` or `capability_denied` for that path depending on the handler's state. **That is not the `0.8.2.30` oracle.** The state it reveals is the **handler's**, and it is the same on every path, so a caller admitted to the handler observes it on any request it is entitled to make. The property this order guarantees is: **for a path the caller has no authority over, the response is a function of the caller's capability and the handler's state alone, and carries no fact about the path.** An implementation MUST NOT make any of the three answers depend on the path's existence or content before its Level-2 check passes.

**This is a confidentiality property and not a preference.** Testing operation-existence first makes the response a two-valued oracle over the handler's manifest for a caller holding *any* grant on that path: probe an operation, read `501` against `403`, and the handler's whole operation set is enumerable without authorization for it. §6.7's masking discussion names exactly this expansion and dismisses it — *"the tempting operation-existence-via-`501` expansion is refuted: `501` is emitted post `check_permission`, so it leaks nothing"* — so the leak is closed **by this ordering and by nothing else.** A peer that reverses the two re-opens it while every other rule still reads as satisfied. *(0.8.2.30 — the order was drawn in the chain and asserted in §6.7's parenthesis, and §6.2's code pin was independently readable as an ordering claim. Answering `501` on a grant covering one operation of the targeted handler is the leak, and it is reachable from a sentence about codes. Neither of the two homes that had the order right stated it as an obligation.)*

**The address check is a gate, not an ordering preference (0.8.2.2; placed before verification 0.8.3.25).** The peer-ID check precedes verification and handler resolution, so a foreign-namespace URI is refused *as an address* and never becomes an authorization question — nor, since 0.8.3.25, an authentication one. Two consequences implementations MUST observe: an implementation MUST NOT reach the same refusal by stripping the foreign peer ID, resolving the local handler at the remaining path, and relying on §5.2 Dimension 4 to deny — that path returns `403`/`404` for what is specified as `400`, and it **allows** the request outright whenever the presented grant happens to carry a matching `peers` scope, which is a foreign-namespace privilege escalation. And because this step guarantees `target_peer == local_peer_id` downstream on the inbound path, Dimension 4's work is done on §1.4's **internal-dispatch** class, not here (§1.4, §3.6).

**Envelope.included — carrying persists nothing `[MUST]` (0.8.3.26).** What an envelope's `included` carries — signatures, `system/peer` entities, capability links — is verified and visible through the **request's view** (`ctx`: the store plus what this request's `included` carries) for that dispatch alone, so a handler that looks one up finds it. Being carried writes nothing to the store or the tree. A signature persists only as the effect of a party that needs it later (0.8.3.31):

- **a handler that stores authority for later** persists exactly what verifying it later needs — each link, each link's verified signature, and the `system/peer` of each granter and grantee — and nothing else from `included`, decided against durable state, not the request's view (`EXTENSION-CONTINUATION`'s `install`, `EXTENSION-SUBSCRIPTION`'s and `EXTENSION-COMPUTE`'s stored grants; `register` and `configure`, §6.2);
- **on an envelope this peer solicited** (its own request's response, its own subscription's notification) what it keeps is its own decision as the caller.

**Who keeps a signature (0.8.3.31).** A signature is kept by the party that needs it after the request that carried it, as that party's own effect, for as long as what the signature means requires. The core consumes an envelope's signature and a signed response's within the operation, and keeps neither. A peer keeps the signatures over its own handler grants and seed capability (§6.2, §6.9a) at its own invariant pointers; `unregister` removes none of them (§6.2), and each is collectable once its grant is no longer held (§6.2, *the signature handler*). The holder of a capability keeps its links' signatures while it holds the capability, so that it can bundle them when the chain leaves it (§3.5). **The core decides nothing about an extension's signatures:** an extension whose operation relies on a signature after the request says, in its own specification, which signatures it keeps and over which targets, and keeps them through `system/signature:keep` (§6.2). A kept signature lasts as long as the peer holds what it signs. **A caller keeps only signatures it relies on (0.8.3.32):** a signature it received and does not use as evidence for anything it holds is not kept.

**Every consumer resolves a request's entities through the request's view `[MUST]`**, and **a resolution that fails there is a refusal, never a fallback** to the local peer, a default frame, or anything else — including a presented capability's granter where it decides the frame the capability is evaluated in (§5.2, §6.3). A capability link, an identity or a signature a request's chain needs and does not carry is not presented (§5.8; §6.8, *A hash the request names*; 0.8.3.42): a request's chain is verified from what the request carries.

**Signature storage (0.8.3.31).** A peer that stores a signature stores it at the §3.5 invariant pointer `/{signer_peer_id}/system/signature/{hex(target)}`, deriving `signer_peer_id` from the signer's `(public_key, key_type)` (§7.4). A write that names a path is never relocated. The envelope's own signature, whose `target` is the root entity, is consumed by `verify_request` and never persisted.

Request integrity (§5.2 `verify_request`) validates structure, signature, the author's deadline, capability chain, and grantee match; every `content_hash` and every `included` key was bound at the receive boundary before it (§1.8). Permission check (§5.2 `check_permission`) verifies the capability grants the operation on the resolved handler via the `handlers` field, the `operations` field, the `peers` field, and — when `resource` is present — the `resources` field against the resource target scope. All four dimensions must match from a single grant entry. When the resource target contains pattern targets, `check_resource_scope` performs full scope checking: every grant exclude that overlaps a target must be covered by a caller exclude (§5.2). The handler execution context provides the handler with: the handler's own grant (from `system/capability/grants/{pattern}`), its serve bound (§6.3 `serve_bound` — the manifest's `max_scope`, or the own grant when none is declared; 0.8.3.2), the caller's verified capability, the EXECUTE entity, the matched pattern, the URI suffix, and the resource target. The handler dispatches sub-requests with its own grant through standard EXECUTE dispatch; the caller's capability is available as context information (§6.8). Handler-level path authorization (§6.3 `check_path_permission`) is **not a secondary check** (§5.2, 0.8.2.20): it is sole enforcement when `resource` is absent, and when `resource` is present it authorizes the path the handler is about to touch — which is not always the request dispatch authorized. The subject is drawn from `effective_targets` (§5.2).

### 6.6 Path Dispatch

Handler dispatch resolves handlers by walking backward from the canonicalized path through path segments, checking each prefix in the tree for a `system/handler` entity. The first match is the longest prefix — depth gives priority naturally:

```
resolve_handler(path):
  ; Walk backward through path segments to find a handler.
  ; The input is a path (peer_id/rest) from dispatch_path (§1.4).
  ; The first system/handler entity found is the longest prefix match.

  segments = split(path, "/")
  for i = len(segments) down to 1:
    prefix = join(segments[0..i], "/")
    entity = tree_get(prefix)
    if entity is not null and entity.type == "system/handler":
      suffix = path[len(prefix)..]
      return {handler: entity, pattern: prefix, suffix: suffix}
  return null                    ; no match → 404

  ; Implementations MAY use a pre-built dispatch index for performance.
  ; The index MUST produce equivalent results to the tree walk.
```

The `pattern` returned is the handler's tree location (e.g., `/{peer_id}/system/tree`). The `suffix` is the remainder after the handler's location (e.g., `/instances/backup`).

The tree walk checks `entity.type == "system/handler"` at each path. This is a type-directed filter during path-directed dispatch. The tree may have entities at intermediate paths that aren't handlers — those are data. Only `system/handler` entities are dispatch targets. A type definition at `system/type/primitive/string` is not a handler — it has type `system/type`. The types handler at `system/type` is — it has type `system/handler`. Same tree, different types, different roles.

Examples with handler manifests at: `/{P}/system/tree`, `/{P}/system/handler`, `/{P}/system/type`, `/{P}/system/capability`, `/{P}/system/protocol/connect`, `/{P}/local/files` (where `{P}` is the local peer ID):

```
resolve_handler("/{P}/system/tree"):
  Check "/{P}/system/tree" → system/handler entity. Found.
  → tree handler, pattern="/{P}/system/tree", suffix=""

resolve_handler("/{P}/system/tree/instances/backup"):
  Check "/{P}/system/tree/instances/backup" → no entity (or not system/handler)
  Check "/{P}/system/tree/instances" → no entity
  Check "/{P}/system/tree" → system/handler entity. Found.
  → tree handler, pattern="/{P}/system/tree", suffix="/instances/backup"

resolve_handler("/{P}/system/type/primitive/string"):
  Check "/{P}/system/type/primitive/string" → entity exists, type is system/type. Not a handler.
  Check "/{P}/system/type/primitive" → no entity.
  Check "/{P}/system/type" → system/handler entity. Found.
  → types handler, pattern="/{P}/system/type", suffix="/primitive/string"

resolve_handler("/{P}/local/files/readme.md"):
  Check "/{P}/local/files/readme.md" → no entity.
  Check "/{P}/local/files" → system/handler entity. Found.
  → files handler, pattern="/{P}/local/files", suffix="/readme.md"

resolve_handler("/{P}/local/processes/shell"):
  Check "/{P}/local/processes/shell" → no entity.
  Check "/{P}/local/processes" → no entity (or not system/handler).
  Check "/{P}/local" → no entity.
  Check "/{P}" → no entity (or not system/handler).
  → null (no match → 404)
```

**Performance.** The tree walk does at most `depth` tree reads (typically 3-6 for entity URIs). Each tree read is an O(1) hash-map lookup on the location index. Total: O(depth), which is O(1) for practical URI depths. Implementations that maintain a dispatch index can resolve handlers in O(log n) or O(1) with a trie. The index is a cache derived from tree state — it MUST be rebuilt or updated when handler manifests are added or removed. The spec describes the tree-walk semantics; implementations choose the mechanism.

**Scope of the contract.** §6.6 applies to every dispatch invocation, regardless of how the request entered the implementation. Wire-receive dispatch (inbound EXECUTE envelopes), handler-internal sub-dispatch (via the handler context's Execute callback), and SDK in-process dispatch (helpers exposed to applications embedded in the same process) MUST all resolve handlers through the tree-walk semantics above, or through a cache that produces observably identical results. An in-memory handler registry that contains only compiled implementations is not by itself a conforming cache: it misses entity-native handlers (§3.7 `expression_path`), which exist only as tree entities. An SDK that bypasses tree-walk for local dispatch and consults only such a registry is non-conformant; entity-native handlers registered via `system/handler:register` (§6.2) would be invisible to its callers even though they are reachable over the wire from another peer. The equivalence requirement is over handler resolution outcomes — language-native and entity-native alike — not over the mechanism used to reach them.

**Uniformity across handler shape.** §6.6 dispatch semantics MUST be uniform across handler shape. A handler resolved via tree-walk may be backed by a compiled implementation or an entity-native expression (§3.7 `expression_path`); the dispatcher MUST treat both identically at every dispatch boundary — synchronous request/response, `deliver_to` async delivery, capability and grant validation (§6.8 item 1's absent-grant rule excepted, invariant 2 below), bounds inheritance, async-spawn semantics, and any subsequent flow that hooks the handler invocation. Implementations MUST NOT branch their dispatch wrappers (e.g., async-delivery, retry, durability) on whether the resolved handler is compiled or entity-native. The contract is over dispatch outcomes; the mechanism that invokes the handler body is an implementation detail.

**Dispatch uniformity at the caller-visible boundary (v7.74 B3 ruling, normative).** The dispatch chain (§6.5) and the longest-prefix tree-walk dispatch above MUST NOT special-case on a handler's **caller-visible identity**: whether the handler's body is a compiled-in native callable, an SDK-registered runtime callable bound via §6.2 / §6.13(a), or (in extension-equipped peers) a compute / entity-native handler whose body is a tree expression — the resolve → permission-check → invoke path is identical from the caller's perspective. Implementations MUST NOT branch the dispatch chain on `handler.is_compute()` / `handler.is_native()` / equivalent shape interrogation.

**Substrate fork at resolution time (clarifying carve-out, normative).** Implementations MAY (and inherently must) branch at **resolution time** on whether a body is an in-process callable or a stored-expression body needing evaluation — this branch decides **which evaluator** to invoke (in-process trait/interface dispatch, or the compute expression evaluator), not **which authorization model** applies. The fail-closed → 403 no-eval invariant + status/body split apply equally to both branches; the cap-check happens before the resolution branch fires. The pre-dispatch caller cannot observe which branch was taken; the response shape is identical.

Three invariants apply uniformly across both branches:

1. **Longest-prefix resolution.** The tree-walk decides which handler entity governs the path; no shape branch.
2. **Fail-closed on missing grant.** A handler whose **own grant** is missing or fails §6.8 validation is refused **`403 permission_denied`** (§6.8), and a request whose **caller's capability** does not cover it is refused `403 capability_denied` (or the more-specific defined authz code per v7.71 / v7.73 §PR-8) — in §6.5's order, and in both cases **without invoking the handler body**, regardless of which evaluator the resolution branch would have invoked. **One exception, and it also fails closed (0.8.3.27):** a compiled handler whose `requested_scope` and `internal_scope` are each absent or empty and whose grant is absent is dispatched with no authority of its own, because its absent grant admits nothing (§6.8 item 1). It reads the stored `expression_path` and grant scope, which the dispatcher holds before any evaluator is chosen, and it is the one place a handler's shape enters authorization (the grant-scope condition 0.8.3.29). (0.8.3.17 — this item named one code for both failures, which `0.8.3.6`/`0.8.3.13` separated; read alone it assigned the caller's code to a missing handler grant.)
3. **Status / body split.** Eval-time permission errors during handler execution surface as `200` responses with a `compute/error` body (or the impl's equivalent); request-level / dispatch-level denials surface as `4xx`. This matches the §5.2a verdict-to-status mapping and the v7.71 / v7.73 authz contracts. Applies to both branches.

Rationale: a community installing custom handlers via §6.13(a), or eventually installing a compute extension, MUST get identical dispatch semantics for their handlers as they do for the bootstrap and core handlers. The substrate is uniform at the caller-visible boundary; the resolution-time branch is impl-internal plumbing for which evaluator handles the body, which the spec explicitly permits.

**Registration paths vs spec-advertised patterns** (informative cross-reference). The tree-walk above visits each canonical path segment in sequence; the literal `*` is not a path segment that occurs in any canonical dispatch path. Handler manifests **MAY** carry advertisement-only glob notation in their `pattern` field (e.g., `"system/type/constraint/*"`), but the dispatcher does not interpret this field — the **registration path** at which the `system/handler` entity is bound is the literal prefix (e.g., `system/type/constraint`, without trailing `/*`). Every handler resolves via prefix containment. See `GUIDE-EXTENSION-DEVELOPMENT.md` §4.9 for the normative convention, the examples in the corpus, and the recurring authoring pitfall this resolves.

### 6.7 Security Layers

| Layer | Scope | Responsibility |
|-------|-------|---------------|
| 0: Wire | Envelope structure | Reject malformed messages |
| Session | Every frame on a connection | Mutual authentication (§4.6), which requests must protect themselves (§4.2a), and over a secure channel binding confidentiality, integrity and no replay (§4.0; §1.12 P-1…P-5) |
| 1: Capability | System-level auth | Check handler + operation + peer + resource (when present) |
| 2: Handler | Domain semantics + path-level auth | Validate params, path checks on the subject drawn from `effective_targets` (§5.2) |

**Structural enforcement**: The tree extension (EXTENSION-TREE.md §8) provides view trees — capability-scoped projections of the entity tree. When view trees are implemented, handlers receive a filtered tree view scoped to the intersection of the request's capability grants and the handler's serve bound — §6.8 row 1's two sets (0.8.3.1; ceiling 0.8.3.2). Path-level tree access becomes structurally enforced: handlers cannot access paths outside the grants, providing defense in depth alongside handler-level domain security. Handlers remain capability-aware for domain-specific constraints. The content extension provides complementary scoping for the content store. Implementations targeting production multi-peer environments SHOULD implement view trees.

**Handler-level scoping**: The serve bound (§3.7 `max_scope`; the handler's own grant when none is declared) is what constrains partially-trusted handler code independently of request authorization — the handler cannot exceed either bound (0.8.3.2 — this note made the bound conditional on declaring `max_scope`). See EXTENSION-TREE.md §8 for intersection semantics.

**Resolution-first dispatch and the information-leak trade-off (informative).** The dispatch chain (§6.5) resolves the handler before checking permission: an unauthorized request to a handler that is not registered returns **404 `handler_not_found`**, not **403 `capability_denied`**. This is intentional and conformant — §5.2 `check_permission` requires the resolved handler pattern as input and so MUST run after resolution. The trade-off is that 404 reveals non-existence: a caller whose chain verifies can probe which handler patterns are installed on a peer by sending EXECUTE requests and reading the status code. In deployments where handler-existence is itself sensitive (e.g., bridge nodes exposing internal handlers only on private interfaces), implementations MAY layer a network boundary or a deployment-wide cap-check before the dispatch chain. The default spec contract is resolution-first because handler scope is part of the cap-check input; deployments that need masking ship it at a layer above §6.5.

**Masking option `[MAY]` (0.8.1; normative 0.8.3.42).** A peer **MAY** return **`404 handler_not_found`** (rather than `403 capability_denied`) for an authorization-denied dispatch to a path the caller is not authorized to know exists, to avoid leaking handler-pattern existence to an unauthorized peer. **A caller whose presented capability covers the handler for another operation knows that the handler exists, so under that capability its denied operation is `403 capability_denied` `[MUST]`** (§5.2's order, §5.2a). A peer that masks MUST be **consistent for each caller and presented capability** — the same path is always `404` to that caller under that capability (an inconsistent 404/403 re-leaks existence). A peer sees only the capability presented, so one caller may be answered `404` under one capability and `403` under another. This stays a MAY: some deployments *want* discoverability; the point is that existence-hiding was otherwise impossible to do conformantly. (The tempting *operation*-existence-via-`501` expansion is refuted — `501` is emitted post `check_permission`, so it leaks nothing.)

### 6.8 Handler Authority Model

Every handler — system or domain — operates within the capability model. Key properties:

- **A handler's authority is its grant.** Every handler, including system handlers, SHOULD receive only the capability grants it needs; a compiled handler the peer installs itself with an empty grant scope receives none, and has no authority of its own (§6.2, 0.8.3.27). No handler has inherent authority beyond its grants.
- **Handler grants are created during registration.** The `system/handler` handler creates handler grants during the `register` operation and stores them at `system/capability/grants/{pattern}`. The grant is derived from the peer's root capability, attenuated to the handler's declared scope. The `internal_scope` field on the handler manifest (§3.7) declares the handler's internal needs (e.g., tree paths for configuration and type definitions). The handlers handler translates this declaration into an actual capability grant, subject to the operator's configured policy.
- **Handler tree access goes through capability enforcement.** The default enforcement mechanism is full EXECUTE dispatch — a handler's tree access is an EXECUTE to the tree handler, subject to the same dispatch chain (§6.5) as any external request. View trees (EXTENSION-TREE.md §8) provide structural enforcement as an optimization of this model — same security outcome, less dispatch overhead.
- **Authority only narrows.** A handler's own authority attenuates operator → peer root → handler grant; the authority of an access it makes **for a principal** is that principal's capability narrowed by the handler's serve bound (row 1 below), never widened by the handler grant; sub-requests narrow further. Every step uses the same monotonic attenuation as cross-peer delegation (§5.6). *(0.8.3.2 — this read operator → peer root → handler grant → request effective, which makes the own grant the envelope of every caller-serving access; that is the identification the row-1 ceiling paragraph below withdraws.)*
- **Cross-peer requests use separate grants.** A handler's internal grant authorizes operations within the local peer. Remote peer capabilities are separate grants obtained through connection setup or capability exchange. The remote peer enforces its own capability model independently.

At dispatch time, the system resolves the handler's grant from `system/capability/grants/{pattern}` and provides it to the handler alongside the caller's verified capability and the EXECUTE entity.

**Dispatch-time grant validation (normative).** Before invoking a handler, the dispatcher MUST verify the handler's grant entity:

1. **Presence.** The grant entity exists at `system/capability/grants/{pattern}`. If absent → **403 `permission_denied`** (§3.3), **except for a compiled handler — one with no `expression_path` — whose `requested_scope` and `internal_scope` are each absent or empty: its absent grant admits nothing `[MUST]` (0.8.3.27; the grant-scope condition 0.8.3.29):** it is dispatched with no authority of its own, and its serve bound is its `max_scope` when declared and otherwise admits nothing (`serve_bound`, §6.3). **A compiled handler with any grant scope whose grant is absent is refused 403 `permission_denied`** (0.8.3.29): the refusal is what reports a broken install. The peer installs its own compiled handlers with an empty grant scope without a grant (§6.2); a compiled handler with an empty grant scope written into the tree directly has no body bound to it and answers `501` (§6.1 *No runnable body*), so its missing grant opens nothing. **An entity-native handler — one with an `expression_path` — whose grant is absent is `403 permission_denied`:** it runs code from the tree, and its grant is the only evidence that the code came through `register`, so without the refusal a party holding tree write at a path, and not `register`, could make tree-supplied code dispatchable there.
2. **Authority.** The `granter` field equals the local peer's identity hash (direct equality). Handler grants are self-issued — the local peer is the root authority for grants it issues to its own handlers. Chain-walking via `parent` is not required. A grant whose `granter` is not the local peer MUST be rejected — cross-peer grant copy is a category error.
3. **Signature.** The signature verifies against the local peer's public key.
4. **Temporal validity.** `not_before` and `expires_at` (if present) are within range.
5. **Provenance (0.8.3.42).** A grant carrying `minted_under` is checked as §6.2 *Mints at a caller's request* rule 3 says: the capability it names is valid and unrevoked (§5.1, §5.5). **The chain is the one the minting peer kept:** `register` and `configure` persist every link, its verified signature and its identities (§6.5, *a handler that stores authority for later*), and the check verifies from what was persisted (§5.1). A chain that is no longer held is not valid. **What the check re-reads** are the facts about that chain that can change after the mint: that it is still held, every link's revocation (§5.1 `is_revoked`), every link's validity interval (§5.5 *Validity*), and the root's issuance record (§5.5 *Root trust*). Its signatures and linkage were verified when it was persisted and cannot change, since every link is named by its content hash; a peer MAY verify them again and is not required to.

A grant that is present and fails any check is refused **403 `permission_denied`** (§3.3), for every handler (0.8.3.29). The signature over a peer's own grant is protected by how the peer scopes write capabilities over its own `system/signature/`: a party granted a write there can replace it, and the handler then fails closed. It cannot make a grant verify that the peer did not sign. The same holds for the seed capability (§6.9a). The dispatcher MUST NOT fall back to the caller's capability when the handler grant is missing or invalid — that would invert the ceiling model (the handler would run with the caller's authority instead of its own bounded grant).

**Empty grants are valid.** A grant with an empty `grants` array (no scope entries) is a valid, signed grant for a pure-functional handler — the form a `register` at a caller's request and an entity-native handler take; a compiled handler the peer installs itself with an empty grant scope has none (§6.2, 0.8.3.27). The handler is registered, the grant is present and verified, but the handler has no impure authority. Any impure operation in the handler's expression or code fails its per-op capability check because nothing in the grant covers the target. This is correct — pure-functional handlers need no impure authority.

The handler dispatches sub-requests using its own grant — sub-requests are standard EXECUTE operations, subject to the same dispatch chain (§6.5) as any external request, with the handler acting as the local peer. The caller's capability is context information: handlers MAY inspect it for scope decisions, constraint enforcement, audit, or to further restrict sub-requests. How a peer exposes these inputs to handlers and what convenience mechanisms it provides (e.g., caller-restricted execution, view trees) is implementation-defined. The handler execution context structure is implementation-defined — the spec defines what information is available (handler grant, serve bound, caller capability, execute entity, pattern, suffix, resource target, peer identities, request correlation), not how it is represented. Bootstrap handler grants are installed during system initialization (§6.9). Post-bootstrap handler grants are created by the `register` operation.

**Write authorization.** A handler's tree writes are authorized by the capability appropriate to the write target. This is a domain-level decision — the handler knows at design time which mode applies to each write.

- **Caller-specified paths.** When a handler **reads or writes at** a path determined by the caller's request (URI, resource targets, params), the handler MUST verify the caller's capability covers that path using `check_caller_path` (§6.3), which also applies the handler's serve bound as the ceiling (row 1 below; 0.8.3.1, ceiling 0.8.3.2). The caller's capability is the authorization for that access. If the caller's capability does not cover the path, **the access MUST fail — the handler MUST NOT substitute its own grant.** *(0.8.2.20 — this rule was scoped to **writes**, and the harm reaches a `get`: a read can disclose a peer's own seed-policy entity to a caller whose grant does not cover it. Reading an entity the caller's capability does not cover is the same defect with the same cause and a different verb; the failure mode is disclosure rather than mutation.)* **There is no read carve-out, ruled closed `[0.8.2.21]`** — `0.8.2.20` left this open as a caution, and the region searched is now named so the negative is reviewable: §6.3, §6.7, §6.9a and the listing-filter paragraph. **The listing filter already checks every returned entry individually against row 1's two authorities**, which is the read path at its highest volume — so a performance rationale for exempting reads would have had to exempt that too, and does not. No cached-read, snapshot or projection carve-out appears anywhere. **The authority this check runs against is selected by the table below — by whether the access serves a live caller's request; neither who named the path nor who initiated the chain is the test (0.8.3.1 — this sentence still carried the discriminator `0.8.2.22` corrected).**
- **The subject is the effective set.** A handler MUST NOT act on a target `effective_targets` (§5.2) excluded, and MUST NOT widen the set. Where both the dispatch-level and handler-level checks are available, deriving the subject from `effective_targets` satisfies this rule; the handler-level path check is what makes the guarantee hold for subjects derived any other way.

- **Handler-managed paths.** When a handler writes to paths within its own managed namespace (paths covered by the handler's grant but not by the caller's request), the handler's own grant authorizes the write. These are writes the handler would make regardless of which caller triggered the operation — metadata updates, state management, infrastructure writes.

- **Autonomous writes.** When a handler writes without an external caller (subscription delivery, background sync, scheduled operations), the handler is both the author (local peer identity) and the authority (handler grant).

- **Peer-level writes.** Code that writes to the entity tree outside the handler dispatch chain (administrative operations, application integration, post-construction setup) bypasses capability verification — no dispatch check, no `check_path_permission`. The peer is operating as the tree owner. Implementations that bypass dispatch SHOULD still provide execution context (peer identity as author, peer root capability or administrative grant as capability) so that the emit pathway can record attribution. However, the recorded capability was not verified through the dispatch chain — it is informational, not a security assertion. Implementations that require verified authorization on all writes SHOULD route all writes through the dispatch chain.

A single handler operation MAY produce writes in both caller-authorized and handler-authorized modes. The `chain_id` from bounds context correlates writes across a handler chain regardless of which capability authorized individual writes.

Extensions that record execution context (e.g., EXTENSION-HISTORY) record the capability that authorized each specific write, not a blanket "caller capability" or "handler grant" for the entire operation. Extensions SHOULD include a write authorization section documenting the authorization mode for each operation's writes.

**Context propagation.** When a handler dispatches an internal sub-request, the child handler execution context SHOULD inherit:

- **Author**: The original external caller's identity, propagated through the chain. This is the entity that initiated the request chain.
- **Caller capability**: The original external caller's capability, propagated through the chain. Available as context information for: (a) handlers that need to check caller authorization on caller-specified paths, and (b) the emit pathway, which records it as `caller_capability` in history transitions (EXTENSION-HISTORY.md §2.1).
- **Handler grant**: Freshly resolved for the child handler from `system/capability/grants/{pattern}`. Each handler in the chain gets its own grant.
- **chain_id**: From bounds context, correlating all writes in the chain regardless of which capability authorized individual writes.

For autonomous operations (no external caller), the author is the local peer identity and the caller capability is absent. The handler grant is the sole authority.

**Propagated caller capability is not a dispatch gate (normative).** The authorization decision for an internal sub-request is made on the **executing handler's grant** (§6.5), never on the propagated caller capability. The propagated `caller_capability` exists for exactly two purposes: (a) the caller-specified-path authorization check a handler performs **`[MUST]`** when it acts on a path the caller named (§6.7 — *0.8.2.21 strikes "voluntarily": 0.8.2.20 promoted that check from defense-in-depth to the enforcement and made it act-neutral, and did not sweep this restatement of it*), and (b) history attribution via the emit pathway (EXTENSION-HISTORY.md §2.1).

> **WHICH authority the handler-level check runs against is selected by WHETHER THE ACCESS SERVES A LIVE CALLER'S REQUEST, never by who initiated the chain and never by who derived the path `[MUST]` (0.8.2.21; the discriminator corrected 0.8.2.22).** The two are the same value on the wire and different values everywhere else, and §6.3's parameter — named only `capability` — cannot tell them apart. On a continuation's standing leg the value arriving at `system/tree:put` is the **inbox deliver token** (`handlers:[system/inbox]`, `operations:[receive]`), four hops after the delivery that minted it, because `caller_capability` propagates unchanged **for attribution**, so the ambiguity is structural rather than local.
>
> **Derivation is not the discriminator.** A path the handler derived is still the caller's access when its existence, its content, or its effect reaches the caller.
>
> | the handler is about to touch | the authority is |
> |---|---|
> | a path **in service of the caller's request** — one the caller **named** (resource target, URI suffix, a `params` path), **or one the handler derived within that request**: a listing entry, an extract or snapshot binding, a merge expansion, a subscription payload | **the capability of the principal the access serves** — the caller's verified capability (§6.7), or a **standing** capability a principal armed for this handler to exercise (an installation grant; a continuation's `dispatch_capability`), **never a propagated one** — **and** the handler's **serve bound** as the ceiling. **Both MUST pass `[MUST]`** |
> | a path the handler touches **on its own behalf**, exercising no principal's authority — an autonomous bookkeeping write, a write to the handler's own managed namespace, the continuation handler's own dispatch of an advance (whose **path accesses** exercise `dispatch_capability` and are row 1, `EXTENSION-CONTINUATION.md` §3.6b) | **the executing handler's own grant**, and only that `[MUST]` |
> | a **peer-root** dispatch — the peer acting as tree owner | **no check.** The capability is informational, and checking it would make the handler-level check stricter than the dispatch-level one for the same dispatch |
>
> **The two rules are duals and both are live.** Row 2 is the confused-deputy rule: a handler MUST NOT substitute the propagated caller capability for its own grant on a path it touches on its own behalf. Row 1 is its converse: **a handler MUST NOT substitute its own grant for the caller's capability on a path whose result reaches the caller.** *(0.8.2.22 — an exclusive three-row table can state only one of them, and the landed model is not exclusive: "Authority only narrows" below, and `EXTENSION-TREE` §8.1/§8.5 authorize a path only if the request capability **and** the handler's `max_scope` both allow it. Flattening the intersection made a handler grant — broad by construction — the authority for listing entries and merge expansions, which makes the listing filter vacuous and lets a narrow caller merge anywhere the tree handler can reach.)*
>
> ⛔ **Row 1's ceiling is the handler's SERVE BOUND, and it is never absent `[MUST]` (0.8.2.24; corrected 0.8.3.2).** The serve bound is the manifest's `max_scope` when declared (§3.7) and **the handler's own grant when it is not** — `serve_bound`, §6.3. **A handler grant is mandatory at every dispatch, except for a compiled handler the peer installed itself with an empty grant scope, whose absence admits nothing (0.8.3.27)** (dispatch-time grant validation: otherwise absent or invalid is `permission_denied`, with no fallback to the caller's capability), so the default is always present — for that compiled handler it is the empty bound — and *"Both MUST pass"* always binds. **A handler whose caller-serving reach exceeds its own grant MUST declare `max_scope` `[MUST]`:** its own grant is the authority it spends **for itself** (row 2) and is kept to its own work; the serve bound is how far a caller may **direct** it, and confers nothing. **The two are one object only when a handler's own work and its reach for callers coincide**, which is the default. **A handler whose own grant is empty and that declares no `max_scope` has a serve bound that admits nothing, so it serves no caller-directed path; a handler that must serve one declares `max_scope` (§6.3) (0.8.3.26).** `EXTENSION-TREE` §8.5's reduction does not reach this row. A view tree is one *mechanism* for enforcing the intersection structurally (§8.1); it is not the condition under which the intersection applies. **The algorithm is `check_caller_path` (§6.3).** *(0.8.3.2 — `0.8.2.24` identified the ceiling with the own grant. A handler that serves callers beyond its own work then had two options, both defective: an own grant wide enough to serve, spent by row 2 with no principal in the loop; or a narrow one, under which row 1 refused every access it existed to perform.)*
>
> **The ceiling is also what bounds a misclassification (0.8.3.1).** Where the serve bound is the default — the handler's own grant — row 1 requires strictly more than row 2, so an access wrongly placed in row 1 can only be refused, never over-authorized. A peer that omits the ceiling loses that property: a discriminator error — keying on who initiated the chain, which the table above names as not the test — then authorizes on the caller's capability a path the executing handler's own grant does not cover, which is the substitution this section forbids. Omitting the ceiling and misreading the discriminator are each a defect alone; together they are an escalation. **A declared `max_scope` gives the property up on the paths it adds beyond the own grant, and only there** — a misfiled own-behalf access on such a path is authorized by a principal's capability. That is the cost of declaring a reach, and why it is a declaration rather than a default (0.8.3.2). *(0.8.2.24 — `0.8.2.22` derived this row from §8.1/§8.5's dual-check and generalized `max_scope` to *the executing handler's own grant*. The generalization carried the conjunction and correctly left the reduction behind, because the thing it generalized to cannot be absent — but it did not say so, and independent readers carried §8.5's reduction across with the rest of the derivation and concluded the ceiling was not owed. A generalization that changes which object a qualifier attaches to has to say what happened to the qualifier.)*
>
> **A deputy's Level-2 authority has a source, and §6.7's context summary names it:** the handler execution context provides *"the handler's own grant (from `system/capability/grants/{pattern}`)"* **and** the caller's verified capability. **A handler whose context carries only the propagated caller capability cannot implement this section at all** — that is an implementation gap, not a gap in this document. A handler that substitutes the propagated caller capability for its own grant on a **derived** path has performed the confused-deputy substitution this section forbids, in the one direction an oracle cannot see: **the defect is wire-invisible, because both readings produce a well-formed response and differ only in which authority was consulted.** An implementation MUST NOT fall back to the propagated caller capability to authorize a sub-dispatch that the executing handler's own grant does not permit — doing so is a confused-deputy escalation. This is the dual of "No silent escalation" below: that rule forbids a handler substituting *its own* grant for a caller's failed write; this rule forbids substituting the *caller's* (often broader) capability for the handler's own dispatch authorization.

**A hash the request names is authority to nothing `[MUST]` (0.8.3.35).** The table above is stated for paths; this is the same rule for hashes. **A content hash is a name, and names are public**: hashes appear in listings, references, signatures and other parties' records, so holding one is never a read grant. When a handler, in service of a request, **binds** an entity at a path, **serves** its bytes, **follows** a reference from it, or **answers whether it is held**, and it reaches that entity by a hash the request names — directly, or inside an entity, trie, envelope, version or capability the request supplied or named — the entity is admitted only when one of these holds for the request's principal:

1. **Supplied.** Its bytes arrived in this operation, from the principal or from the source the operation names under a read the principal is authorized for there, and the peer computed its hash. An entity the peer computes from admitted entities (a merged record, a trie node over admitted bindings) is admitted.
2. **Readable.** The principal may already read it: it is bound at a path the operation names, and a `get` of that path by the principal would pass `check_caller_path` (§6.3) in the frame of the handler that owns the read; or it is reachable from such a binding by the structure the operation reads. **Structure admits only the hops whose admission was guaranteed when they were written**: a trie under a binding, and, for a versioned prefix, the versions reachable from the references its history keeps, as the history's extension states. Any other hash inside an entity admits nothing by itself: `put` follows no reference, so a hash an entity carries is its author's claim, not an admission.

**Every node an operation reads is admitted like a leaf.** A supplied root's interior nodes are each supplied or readable; nodes an envelope omits because they are unchanged at the target are nodes of a trie the principal reads there, so they are readable. **Nothing else admits an entity.** In particular, **that the content store holds it admits it for no one**: the store holds entities for every principal at once, and dedups across them.

**The path is the one the operation names; the peer never searches for one `[MUST]`.** *Readable* is decided against a path the request names, or the operation's own declared anchor (a sync's prefix, a content namespace, a version's history), never by looking for some path at which the hash happens to be bound. An operation that names no path admits by *supplied* alone. **The rule fixes the answer, not the method:** a peer may decide reachability from the anchor by walking from it, or from an index it keeps, provided the index gives the answer the walk would give now.

**An inadmissible hash is answered as a hash not held `[MUST]`**: the same status, code and body, at the same step of the operation, so that the check tells no caller what the peer holds. **The operation does no work on anyone's behalf for it `[MUST]`**: a local-miss path, a substitute source, a fetch, a dial, or any other act off the peer that the operation would cause for a hash not held is not reached for a hash the principal may neither supply nor read. *Re-checking whatever such work returns is not equivalent: the refusal's timing then says whether the work found the entity, and the peer is made to emit requests for a party with no authority over what they name.* The signature handler's *held* rule (§6.2) and §6.5's *a capability named only by hash is not presented* are instances of this rule.

A peer-root dispatch (row 3 above) is not judged by it. For an access a handler makes on its own behalf (row 2), every *readable* in this rule is judged under the executing handler's own grant: admitting any blob the store holds is wider than that grant, and admitting nothing is narrower. **A hash a principal placed is never made a peer's own act by being followed later under a handler's grant**: a handler that follows a reference out of an entity a caller wrote follows it for that caller.

**Write authority over a handler's managed namespace is authority over what that handler follows from it `[MUST]` (0.8.3.35).** A direct `tree:put` there is the administrative road (§6.2 *tree-handler access is kernel-level*), and a binding it writes is indistinguishable from one the handler wrote. So a grant of `put` over a handler's managed namespace carries everything that handler's own grant can reach by following what is written there, and a peer that shows a person their grants shows it that way.

**Capability validity.** Whenever a capability is checked — at dispatch, at a handler-level permission check, at a sub-dispatch — it MUST be valid (not expired, not revoked). **A credential a sender presents to another peer on an outbound sub-dispatch is the exception (§1.4, 0.8.3.37):** its validity is the target's to judge, on arrival, and the sender MUST NOT refuse on it, nor on any chain check that reads its clock (§1.4, 0.8.3.39). A revoked capability never passes a check, even if the same capability passed a check earlier in the same operation. Handlers are not required to add extra re-verification of already-checked capabilities between writes within a single operation. The dispatch check (§6.5) and the handler's per-path checks (`check_path_permission`) are the normal verification points. Handlers MAY re-verify capabilities before writes in long-running operations that span significant time between check points — this is domain-specific.

**No silent escalation.** When a handler receives a caller's capability that does not cover a specific write, the handler MUST NOT silently substitute its own grant to make the write succeed on the caller's behalf. The handler uses its own grant only for writes to its managed namespace — paths that the handler would write to regardless of the caller's request. If a caller-authorized write fails capability checking, the operation fails.

### 6.9 Bootstrap

Three handlers MUST exist from system initialization, before any handler registration can occur:

| Handler | Pattern | Role |
|---------|---------|------|
| Tree | `system/tree` | Tree access — the foundation |
| Handlers | `system/handler` | Handler lifecycle management |
| Connect | `system/protocol/connect` | Connection establishment — pre-authorized |

The types handler (`system/type`) SHOULD be bootstrapped if the implementation supports type validation (§2.11 Level 2+). Type *definitions* at `system/type/*` are required regardless — they are data entities accessed through the tree handler. The types handler adds the `validate` operation.

Bootstrap handlers are special: they exist before the `system/handler` handler can register anything. Their manifests, types, and grants are installed during system initialization. The spec describes the observable state after initialization: bootstrap handler manifests exist at their pattern paths, their types exist at `system/type/*`, their grants exist at `system/capability/grants/{pattern}` — except a compiled bootstrap handler with an empty grant scope, which has none (§6.2, 0.8.3.27; `system/tree`, which declares `max_scope` alone, is one) — interface entities exist at `system/handler/*`, and dispatch resolves them.

All other handlers — system extension handlers (`system/capability`, `system/compute`, `system/content/*`, `system/inbox`, `system/continuation`, `system/subscription`) and domain handlers (`local/files`, `local/processes`, etc.) — register through the `system/handler` handler after the system is initialized. The subscription extension registers a handler at `system/subscription` for subscription lifecycle (`subscribe`, `unsubscribe`). Subscription entities are stored at `system/subscription/*` and are also accessible as data through the tree handler.

**Bootstrap sequence** (informative — implementations MAY vary the order):

```
System initialization:
  1. Create empty tree (location index + content store)
  2. Install primitive types at system/type/primitive/*
  3. Install system types at system/type/system/*
  4. Install bootstrap handler manifests at pattern paths:
       system/tree, system/handler, system/protocol/connect
       (and system/type if type validation is provided)
  5. Derive and install interface entities at system/handler/* index
  6. Create capability grants at system/capability/grants/* (none for a
       compiled handler with an empty grant scope, §6.2)
  7. Build dispatch index from tree state (if maintaining an index)
  8. System is live — further handlers register through system/handler
```

Steps 1-7 are implementation-internal. The observable state after initialization is normative.

**Self-reference.** Two bootstrap handlers are self-referential:

- `system/tree`: The tree handler's manifest is stored in the tree, readable through itself. `EXECUTE system/tree operation: "get" resource: {targets: ["system/tree"]}` returns the tree handler's manifest. The handler reads itself — no circularity because the handler exists as running code and the manifest is data about it.
- `system/handler`: The handlers handler manages all handler registration, including (conceptually) its own. But it doesn't register itself — it's bootstrap. Its self-reference is informational: it appears in its own index at `system/handler/system/handler`.

### 6.9a Peer Authority Bootstrap (v7.74 Phase 2, normative)

> Cross-referenced from §6.9 (Bootstrap). The peer authority bootstrap is the substrate that makes B1's V2.0/L1 cap-check ("cap-check the register act at the same dispatch boundary as every other op") work in practice — the peer-owner cap exists at peer-init, satisfies the cap-check vacuously for peer-owner-initiated registration, and is the root from which all other grants attenuate.

A conformant peer MUST establish, at initialization, **operable owner authority** over its own namespace `/{peer_id}/*` as a root capability (the **peer-owner capability**; artifact shape per §6.9a.0 — detached-signature or tree-as-trust-root). This peer-owner capability is the namespace-root authority from which all other grants attenuate.

A peer MUST derive authenticate-time grants from a **declared identity → capability seed policy** that the peer reads at startup and consults during §4.6 authenticate. Hardcoded fork logic between `initialGrants()` / `openGrants()` (or an equivalent hardcoded wildcard that bypasses the seed-policy lookup) is non-conformant. **A declared wide policy is conformant and a hardcoded one is not (0.8.3.31):** the requirement is that the authority is derived from a declared policy entry, never that the entry is narrow (§6.9a.0, §6.9a.4).

#### 6.9a.0 Owner-cap artifact shape (normative — both forms floor-conformant)

The peer-owner capability and seed policy entries MAY take **either** of two artifact shapes, both floor-conformant for L0 self-issued entries. The shape distinction reflects two structurally-different (and both sound) trust anchors:

1. **Detached-signature shape.** The seed cap is a `system/capability/token` entity written at `system/capability/policy/{key}` (per §6.9a.1 dual-form), self-signed per §5.5, with the detached signature stored at `system/signature/{cap_hash}` per §3.5 invariant-pointer-by-hash convention. The signature is the trust anchor — the cap is attestable apart from where it lives. **Required** if the cap will ever be relayed cross-peer (e.g., a granter-not-equal-verifier flow); required for any cap whose authority extends beyond the issuing peer's local namespace.

2. **Tree-as-trust-root shape.** The seed cap is a `policy-entry`-typed entity (impl-defined type label per §9.4; e.g., `TYPE_CAP_POLICY_ENTRY`) written directly at `system/capability/policy/{key}`, carrying `(grantee, scope, bounds)`. No detached signature. The local tree's L0 write authority IS the trust anchor — the entry is authoritative because it was written by the peer about itself at L0, into a tree only the peer's key-holder can author. Live-read at authenticate (v7.62 §8 union-with-discovery-floor); the dispatcher treats the entry as a granted cap by inspection.

Both shapes are correct expressions of operable owner authority for entries the peer issues to itself at L0. For cross-peer relay, the detached-signature shape is required (a remote verifier cannot consult the issuer's local tree); for self-issued bootstrap entries, the tree-as-trust-root shape is sound. A peer MAY use one shape exclusively or mix shapes per entry (`self`-owner as tree-root, `operator` cap as signed token).

**Conformance gate**: the operational outcome — `authenticate(remote_identity)` returns a grant carrying the seed policy's authority for `remote_identity`, AND the dispatcher accepts a request authorized by that grant on a target within scope — is the test. Artifact shape (signed-token-with-detached-sig vs. tree-root-policy-entry) is **impl-private per §9.4**. The validator harness MUST NOT enumerate artifact paths; it MUST exercise the wire round-trip and observe operational acceptance. This mirrors §10.1's behavioral-gate principle and is the inverse of §6.2 / §3.4's permissive→convergent ruling — there the artifact pattern was uniform across invariant-pointers; here two structurally-distinct trust anchors are both correct.

**In-process / embedded peers** (normative clarification). A peer that hosts the key-holder in-process and accepts no inbound authenticate (e.g., a WASM frontend, a CLI tool that owns its own namespace, an embedded peer with no listening socket) MUST still materialize the `self`-owner seed entry at peer-init. The bootstrap is the supply; wire `authenticate` is not the only path to operable authority. This case must be normatively distinguished because the dominant SDK consumer shape (browser/WASM, embedded) takes none of the wire-authenticate path for its own namespace.

**The seed policy** is a declared mapping of `(grantee_identity, scope, bounds)` entries, with a `default` entry for identities not explicitly named. The minimum required entries:

- **`self` entry**: grantee = the peer's own identity; scope = full over `/{peer_id}/*` (the owner capability). Materialized eagerly at peer-init; entity-native and queryable.
- **`default` entry**: grantee = any other authenticated identity not explicitly named; scope SHOULD default to the §4.4 discovery floor (`system/type/*` + `system/handler/*` read; `system/capability:request` invoke). A `default → *` wildcard scope is permitted but corresponds to `debug_open_grants`, and is a deliberately wide policy. **It is conformant (0.8.3.31):** the floor requirement (§9.1, §6.9a) is that the authority is derived from a declared policy entry, not that the entry is narrow. A peer that reaches the same authority by hardcoded fork logic rather than by policy lookup is non-conformant however narrow its result.

Additional entries MAY name specific operator / admin / reader identities with declared scope.

**Bootstrap L0 write-set (extended).** Per §6.9, bootstrap writes happen at L0 (pre-capability). The L0 write-set MUST include:

1. The peer's own identity entity (§1.5).
2. The 4 bootstrap handler manifests (§6.9).
3. The core type entities (§9.5 floor).
4. **The seed capability entities** materialized from the seed policy, including the `self`-owner entry. Each seed entry is a root capability authored in one of the two §6.9a.0 shapes, stored at `system/capability/policy/{key}` per the v7.64 dual-form discipline (hex form or Base58 form per §6.9a.1 below; `self`-owner entry is always hex form). Each is written with its issuance record (§5.1, 0.8.3.34).

All four are L0 bootstrap writes; everything after bootstrap flows through L1 dispatch under the seed capabilities.

**Authenticate-time derivation (the wiring; v7.62 §8 substrate + v7.64 dual-form lookup).** §4.6 authenticate establishes the remote identity. The peer then consults the seed policy via the v7.64 dual-form lookup, composing with v7.62 §8 union/subset semantics:

```
on authenticate(remote_identity):           ; §4.6 — identity established (401-class on failure)
  identity_hash_hex := hex(content_hash(remote_identity_entity))
  peer_id_b58       := base58_form(remote_peer_id)

  ; v7.64 dual-form lookup (hex → Base58 → default)
  policy_entry := tree.read("system/capability/policy/" + identity_hash_hex)
                ?? tree.read("system/capability/policy/" + peer_id_b58)
                ?? tree.read("system/capability/policy/default")

  ; v7.64 §2.3 first-contact canonicalization (SHOULD; idempotent / self-healing)
  ; Canonicalization timing is impl-defined — illustrated inline here, deferred to
  ; first cap-match at request-time is equally conformant.
  if policy_entry matched the Base58 form:
    tree.write("system/capability/policy/" + identity_hash_hex, policy_entry)
    tree.delete("system/capability/policy/" + peer_id_b58)

  grant := UNION(discovery_floor, policy_entry.grant)   ; v7.62 §8 union at authenticate
  include grant in authenticate response.included
```

Subsequent `capability:request` operations resolve via SUBSET (the requested grant ⊆ the authenticated grants) per v7.62 §8.

Authentication establishes *who*; the policy lookup mints *what*; §5.2 dispatch later enforces *this request*. Three concerns, three machinery.

#### 6.9a.1 Seed capability storage path (normative — applies v7.64 dual-form discipline)

The seed policy table is keyed by the grantee's address per the v7.64 dual-form policy discipline. The dual-form discipline remains the canonical resolution discipline for `system/capability/policy/*` paths. **No new path mechanism is introduced** — §6.9a adds the bootstrap-write of seed entries on top of the existing dual-form substrate.

**Two key forms** (per v7.64 §2.1 / §2.2):

1. **Hex form (canonical):** `system/capability/policy/{identity_content_hash_hex}` — the lowercase hex of the grantee's `system/peer` entity content_hash bytes (1 format-code byte + digest, §3.5 invariant-pointer-by-hash convention). The grantee's identity entity is a floor-format entity on every home (§4.5a item 1a), so this form is always `00` followed by 64 hex characters. Use this form when the writer has the grantee's public key / `system/peer` entity. Always available for the local peer's own `self`-owner entry.

2. **Base58 form (pre-contact affordance):** `system/capability/policy/{peer_id_base58}` — the grantee's Base58 PeerID per §1.5 (~46 Base58 chars for Ed25519). Use this form when the operator has only the grantee's peer-id and cannot derive hex locally — hashed-key peer-ids (`hash_type = 0x01`) don't carry the public key in the peer-id.

**Resolution at authenticate-time** (per v7.64 §2.2):

1. Try **hex form** first. If present, that's the match.
2. If absent, try **Base58 form**. If present, that's the match.
3. If both absent, fall through to `system/capability/policy/default`.

**First-contact canonicalization** (per v7.64 §2.3, SHOULD): when a Base58-form policy entry matches, the peer SHOULD canonicalize — write an equivalent hex-form entry at the identity-hash path carrying the same `(scope, bounds)`, then delete the Base58-form entry. Independently idempotent per v7.64 §2.3.

**Canonicalization timing is impl-defined** per v7.64 §2.3 (SHOULD, no when-clause). The pseudocode in §6.9a illustrates canonicalization inline at authenticate-time; impls MAY defer canonicalization to first cap-match at request-time. Both timings satisfy v7.64 §2.3. Conformance tests the eventual canonicalized state, not the precise timing.

**The `self`-owner seed entry** is always written in **hex form** — the local peer always has its own public key at peer-init.

**`default` entry**: stored at the literal path `system/capability/policy/default` (v7.64 §2.1 / §2.2 — not a form, a sentinel; v7.63 F8 — renamed from `*`).

**Seed-cap signatures — applies to the detached-signature shape only**: when a seed capability uses the detached-signature shape (§6.9a.0 shape 1), the cap is self-signed per §5.5 and the signature is stored at `system/signature/{cap_hash}` per §3.5 invariant-pointer-by-hash convention (the same convention §6.2 / §3.4 pinned for grant signatures). The signature path is INDEPENDENT of the policy path — storing the cap entity at `system/capability/policy/{key}` does NOT also store its signature at that path. The dispatcher MUST verify the seed cap's signature at `system/signature/{cap_hash}` before treating the cap as authoritative. For the tree-as-trust-root shape (§6.9a.0 shape 2), no detached signature exists — the dispatcher MAY treat the policy-entry as authoritative by L0-write-authority inspection, no signature verification step.

(Informative — a direction for the identity extension, not a resolution rule of this path: `system/capability/policy/*` resolves on the caller's `system/peer` hash only, §6.2.) **Identity-keying scales beyond single-key**: under the hex-form canonical path, quorum, controller, and operator identities key uniformly by their identity-entity content_hash. The Base58 form is peer-id-keyed by definition; quorum / controller / operator identities work in hex form only. Consistent with the substrate-stack split's promise: principal authority is identity-rooted, not peer-rooted.

#### 6.9a.2 Authenticate response carries the policy-derived grant (normative)

Per §4.4 (Initial Capability Delivery), the authenticate response — and `connect:renew`'s (0.8.3.26) — carries an `included` map of granted capability entities. Under §6.9a, the included map MUST contain the capability derived from the seed-policy lookup for the authenticated identity (UNION'd with the §4.4 discovery floor per v7.62 §8). This is the path by which a remote peer receives authority over the local peer's namespace.

**In-process peers**: per §6.9a, the `self`-owner entry materializes at peer-init regardless of wire authenticate. An in-process key-holder owns its namespace via the L0-materialized seed entry directly; no `authenticate` round-trip is required.

#### 6.9a.3 Conformance scope is peer-as-shipped (normative)

The §9.1 floor MUSTs for §6.9a (principal-level owner cap; policy-derived authenticate grant) are satisfied by **the peer as shipped to operators**. Implementations that supply the owner cap at the SDK binding layer MAY satisfy the MUST via the binding layer when the binding is part of the conformance-tested peer. The validate-peer harness tests the peer-as-shipped, not the core peer in isolation. This makes (4) — SDK consumers materializing the owner cap at the binding layer — explicitly conformant rather than a gap that the spec ignores.

#### 6.9a.4 Relationship to per-handler self-grants (informative)

Core implementations ship per-handler self-grants at peer-init. These per-handler self-grants are the existing mechanism by which the peer-itself invokes its own handlers internally via the dispatch chain.

The principal-level `self`-owner seed entry introduced by §6.9a is a **NEW write at L0 in ADDITION** to the existing per-handler self-grants. The two serve different roles and need not be merged:

- **Principal-level `self`-owner seed entry (§6.9a)**: scope `/{peer_id}/*` for the peer's own identity; the wire-time authority that lets the key-holder operator administer the peer's namespace (install handlers, configure policy, etc.) over the wire.
- **Per-handler self-grants (existing)**: per-handler scope for peer-internal dispatch — the mechanism by which the peer-itself can invoke its own handlers without each handler needing to be explicitly granted to "self" at runtime.

Implementations that wish to consolidate the two (replace per-handler self-grants with attenuated views of the principal-level `self`-owner cap) MAY do so as an internal refactor; the conformance contract is presence of the principal-level entry at L0.

**`debug_open_grants` and the declared wide policy (0.8.3.31).** `--debug-grants` / `--debug-open-grants` is conventionally the flag by which a host installs the degenerate seed policy `default → *`. **The flag is not the subject of a conformance rule; the derivation is.** Where it installs a declared policy entry and the peer's authority is derived from that entry by §6.9a.2's lookup, the peer is conformant and its posture is wide. Where it selects hardcoded `initialGrants()` / `openGrants()` branch logic that bypasses the lookup, the peer is non-conformant (§9.1). SDK builders ship `with_seed_policy(...)` and `with_owner_identity(...)` for embedder trust-bootstrap cases; these are the affordance for *expressing* a policy, not a migration away from a deprecated one.

### 6.10 Emit Pathway

A tree write produces events — the notifications that state has changed. The emit pathway is the mechanism by which these events reach extension consumers.

**Primitive.** Emit is the atomic state crossing: a mutation executes up to two steps — **Store** (write the entity to the content store) and **Bind** (update the tree binding at the target path). Each step fires an event when it does real work. The Store step fires a **content-store event** (carrying `(hash, entity)`) when the entity is new to the store; no event fires on re-put of an existing hash. The Bind step fires a **tree-change event** when the binding at the path changes; no event fires on re-bind to the current hash. A `tree_put` executes both steps in sequence (either, both, or neither event fires depending on state). A direct `content_store.put` executes only the Store step.

**Tree-change event shape (normative, v7.74 §6.13(c) / B2 ruling).** The tree-change event carries the field inventory:

| Field | Type | Semantics |
|---|---|---|
| `event_type` | `primitive/string` | One of `"created"`, `"modified"`, `"deleted"` — derived per the rule below |
| `path` | `system/tree/path` | The absolute peer-rooted path whose binding changed |
| `new_hash` | `system/hash` \| null | The hash of the entity newly bound at `path`. `null` if the path is being unbound (operational delete) |
| `previous_hash` | `system/hash` \| null | The hash previously bound at `path`, or `null` if the path was previously unbound |
| `context` | impl-defined | The execution context — see §5.2 *Verification context* (core fields) and SYSTEM-COMPOSITION.md §1.4 for full composition-layer structure |

**`event_type` derivation (normative):**

- `"created"` if `previous_hash` is null/absent.
- `"deleted"` if `new_hash` is null/absent (operational unbind — `system/tree:put` with `entity` absent or null (§3.9), or impl equivalent).
- `"modified"` otherwise.

**Bind to a `system/deletion-marker` entity fires `"modified"`, NOT `"deleted"`.** The marker's deletion-presentation role is a tree-handler listing-visibility convention (§6.3 listing filter) — NOT an emit semantic. The two mechanisms are decoupled: operational unbind fires `deleted` at emit; marker-bind makes the path appear absent in listings without firing a delete event. Impls that want marker-binds to fire `"deleted"` events implement a future bridge ruling explicitly bridging the listing-visibility and emit semantics; the emit semantic stays operational/null-based.

**Field-name vocabulary** is impl-defined; the spec contract is field semantics. Vocabulary varies across implementations (e.g., `ChangeType`/`Modified`, `change_type`/`Modified`, `kind`/`"updated"`). The semantic — created/modified/deleted derived per the rule above — is the conformance contract.

**Content-store event shape (normative).** The content-store event (Store step) carries `(hash, entity)` — the content-addressed pair just written. It does **NOT** carry execution context (execution context is a tree-change-event concept). Impl-private extra fields (e.g., `is_new: bool` indicating first-store-of-hash) are MAY.

**tree.put is atomic at the binding level only.** The location-index binding update is atomic; readers observe either the pre-write or post-write binding, never a partial state. The tree layer does NOT provide transactional semantics across the emit cascade: consumer processing occurs post-commit, and a Phase 1 consumer's error signal does not reverse the binding update. See SYSTEM-COMPOSITION.md §2.7 for cascade-halt semantics and error propagation.

**A registered Phase 1 consumer can signal a halt `[MUST]` (0.8.3.34).** The registration primitive carries the consumer's failure back to the write. The write then answers `207` (§3.3) with the binding present. A consumer's failure after the commit is a halt, never a refusal of the write. Which consumer halted is carried by the composition's response envelope (SYSTEM-COMPOSITION.md §2.7A); the core requires the status.

**Consumers.** Extensions register as emit pathway consumers. System extensions that consume events include: query index maintenance (EXTENSION-QUERY), clock advancement (EXTENSION-CLOCK), history recording (EXTENSION-HISTORY), subscription notification (EXTENSION-SUBSCRIPTION), and compute re-evaluation (EXTENSION-COMPUTE). Domain handlers and application code MAY also register as consumers.

**Composition.** The consumer model — synchronous versus asynchronous delivery, consumer ordering, cascade depth tracking, execution context threading, convergence behavior — is specified in SYSTEM-COMPOSITION.md. Peers implementing multiple system extensions MUST follow the composition requirements in that document.

**Core protocol without extensions.** A peer implementing only the core protocol (no system extensions) has a trivial emit pathway: tree writes produce events with no consumers. The emit pathway adds no overhead and no requirements to core-only peers.

### 6.11 Transport Reentry Contract

Receive handlers MAY initiate cross-peer EXECUTE dispatch (via the injected `hctx.Execute` closure or its equivalent in each implementation) from inside their handler body, including dispatches that target the same peer whose inbound EXECUTE the handler is currently processing.

**Transports MUST support this reentrant dispatch pattern without serializing on inbound transport state.** Specifically:

**(a)** An implementation that pools connections per peer-pair MUST NOT hold per-connection serialization across the send+recv cycle of an outbound EXECUTE. Multiple outbound EXECUTE calls on the same pooled connection MUST be able to proceed concurrently.

**(a′) Frame-write atomicity (0.8.1; 0.8.3.26).** While outbound dispatch on a shared/pooled connection proceeds concurrently (a), each wire frame (§3.3) MUST be written to the connection **atomically with respect to other frames**, and **each write to the channel is atomic and in the channel's order** (§4.0; 0.8.3.27 — a binding states what that is for its own messages, §4.0a) — the bytes of two distinct frames MUST NOT interleave on the connection. Concurrency lives at the dispatch/await layer; the byte-level write of a single frame is serialized (a per-connection write lock, an internal writer queue, or equivalent). This does **not** reintroduce the (a) prohibition on holding serialization across the send+recv cycle — the write serialization is held only for the duration of one frame's bytes, never across the await. (A yielding write primitive that interleaves two frames' bytes corrupts the receiver's decode.)

**(b)** Response routing MUST tolerate out-of-order replies on a single connection. The `request_id` field on each `EXECUTE_RESPONSE` (§3 wire format) is the demultiplexing key; responses MUST be routed to the awaiting caller by `request_id`, irrespective of receive order on the wire, and **accepted only by `request`** — the name of the envelope answered, under the responder's signature (§3.3; 0.8.3.27). Two authors on one session may choose the same `request_id`, and `request` tells them apart; a response that fails §3.3's tests is discarded and the request stays outstanding. (In peer-as-client-and-server setups, the routing side is whichever end originated the outbound EXECUTE and now awaits the response — i.e., the client of this request.)

**(c)** Per-request deadlines MUST be enforced at the request layer, not via connection-wide deadline primitives (e.g., `net.Conn.SetDeadline` or equivalent) that would race across concurrent in-flight requests on the same connection. After `connection_broken` the outcome is unknown (§4.0 *What a caller learns*): a caller learns it from the operation's result, and resends only as a new request.

Implementations MAY satisfy this contract via:
- **Reader-task / reader-goroutine demultiplexing** — a single reader per connection routes inbound frames to per-request response channels
- **Dial-per-dispatch** — no pooling; each EXECUTE gets its own connection (more expensive but trivially conformant)
- **Any other mechanism** that produces equivalent concurrent-dispatch semantics

The mechanism is impl-private and unobservable at the spec layer. The contract is purely behavioral. This parallels the §1.11 boundary-conformance / internal-divergence principle (transports are part of the implementation surface; the wire contract is what the spec binds).

**Rationale.** Receive handlers commonly dispatch outbound RPC back to the source peer — for example, the closure-completion fetch pattern in SDK-EXTENSION-OPERATIONS §11 (`EnsureClosure` + `AtPeer` from inside a subscription delivery handler). Transports that serialize per-connection deadlock under bidirectional symmetric load: the outbound subscription delivery holds the pooled connection while waiting for the receiver's response; the receiver's handler reenters via the same pooled connection in the reverse direction and contends on the lock its own outbound dispatch holds. The deadlock cycle forms deterministically at N=2 concurrent symmetric writers (mesh topologies with N≥3 sidesteps it via timing skew, but only probabilistically).

**Connection-teardown contract** (informative). On connection teardown, in-flight requests SHOULD be resolved (either with their response or with a connection-broken error) before the connection is removed from the pool, so callers are not left hanging indefinitely. The mechanism is impl-private — e.g., dropping all pending response senders on reader-task exit immediately resolves all awaiters with a connection-broken error.

**Request-id scope** (informative; 0.8.3.27). `request_id` is chosen by the author (§3.2), and a response is accepted by `request`, never by `request_id` alone (§3.3), so a `request_id` collision — across connections, or between two authors on one session — never matches a response to the wrong request. A caller's pending-response map MAY key on `request_id` per connection. **One rule binds the choice:** a resend is a new request, under a new `request_id` (§4.2a).

**Profile applicability (v7.74, normative).** §6.11's reentrant-dispatch contract applies to all conformance profiles. A peer claiming `--profile core` (§9.0) MUST satisfy §6.11(a)–(c) AND MUST expose to handlers a path to initiate outbound EXECUTE dispatch routed through this contract (§6.13(b)). The fact that no *core* handler is specified to originate outbound EXECUTE does **not** relax the contract: the substrate hosts the seam because handlers registered via §6.2 / §6.13(a) may originate. The validate-peer oracle's `origination` category being excluded from `--profile core` is a single-peer-mode test limit (can't catch origination-side bugs without a `-reference-peer`), NOT a capability-scope ruling.

Companion to `EXTENSION-CONTINUATION.md` v1.19 §3.10 (chain-error marker convention; cites §6.12 below for per-request transport codes).

### 6.12 Per-request transport error codes

The per-request transport layer (ENTITY-CORE-PROTOCOL.md §3.3 wire framing + §6.11 reentry contract) emits failures when no wire `EXECUTE_RESPONSE` is received for an outbound EXECUTE. Per §3.3 (*Error codes are scoped per handler*), error codes are scoped per component; this section is the canonical home for per-request transport codes (sibling to §4.7 Connection Error Codes, which covers connection-establishment-layer codes only).

The transport layer constructs a `system/protocol/error` shape (§3.3) with the relevant `code` and `status` when one of these conditions fires; the description is what downstream consumers (e.g., EXTENSION-CONTINUATION.md §3.10 chain-error markers) record.

| `code` | `status` | Trigger |
|---|---|---|
| `recv_timeout` | 503 | Per-request deadline (§6.11(c)) fired before any **valid** response received — a response that fails §3.3's tests (signature, `request`, closed wrapper) is discarded and does not stop this deadline (0.8.3.27). The deadline is the request-layer timer required by §6.11(c); connection-wide deadline primitives that would race across concurrent in-flight requests MUST NOT be used. |
| `connection_broken` | 503 | Transport closed before response. Includes: peer closed the connection, local close due to error, reader-task exit while pending responses awaited resolution (per §6.11 informative teardown contract). |
| `protocol_error` | 502 | Response received, accepted by §3.3's tests, and malformed. Includes: missing required fields per §3.3; **AND**: an error response (`status >= 400`) without a required `code` field — that is a protocol violation by the responding handler and surfaces here at the transport layer because the consumer has no other code to record. A response that fails §3.3's tests — its wrapper, its signature, its `request` — is not this row: it is discarded, and the request ends as `recv_timeout` if nothing valid arrives (0.8.3.27). |

Additional per-request transport codes MAY be reserved by future spec amendments. Impls MAY emit non-reserved codes for impl-specific transport-layer conditions (e.g., TLS handshake mid-stream failures); consumers MUST treat unknown codes as informational (no reactive behavior beyond what the consuming layer specifies).

**Path-safety.** Codes used downstream as path segments (e.g., EXTENSION-CONTINUATION.md §3.10.5 `{reason}`) MUST conform to ENTITY-CORE-PROTOCOL.md §1.4 path-segment rules. All codes in the table above are path-safe.

**Code scoping cross-reference.** §3.3 (*Error codes are scoped per handler*) establishes that error codes are scoped per emitting component. Component code-namespace homes today:

- Connection (handshake / connect-establishment) — §4.7
- Per-request transport — §6.12 (this section)
- Admission control / resource bounds — §4.10 (v7.75: `payload_too_large`/413, `chain_depth_exceeded`/400, `too_many_connections`/503-SHOULD)
- Tree handler — `EXTENSION-TREE.md` Appendix A
- Continuation engine — `EXTENSION-CONTINUATION.md` Appendix A
- Domain handlers — each handler's own appendix (per §3.3)

### 6.13 Extensibility Hook Presence (v7.74, normative)

A conformant peer MUST keep three extensibility hooks present and reachable, **even when no consumer or caller invokes them**. The hooks are core protocol's contract with anything layered above it; they MUST NOT be stubbed. v7.74 pins the substrate as a behavioral MUST so a conformance check can verify it.

**(a) Handler registration.** The handlers handler (§6.2) MUST implement `register` and `unregister` operations behaviorally — the operations execute the five normative writes specified in §6.2 (manifest at pattern path, types at `system/type/{type_name}`, grant at `system/capability/grants/{pattern}`, grant-signature at `system/signature/{grant_hash}` per §3.5 invariant-pointer, interface at `system/handler/{pattern}`) — all five for a `register` at a caller's request, and without the grant and its signature for a compiled handler the peer installs itself with an empty grant scope (§6.2, 0.8.3.27) — and `unregister` unbinds the manifest, the interface and the grant and removes no signature (§6.2, 0.8.3.26). A `501 unsupported_operation` response on `register` or `unregister` from a peer claiming `--profile core` is non-conformant. The §9.5 type-floor publication of `register-request` / `register-result` is necessary but not sufficient: the operation's **behavioral presence** — not just the vocabulary — is the conformance contract.

**(b) Handler-initiated outbound dispatch.** The runtime MUST expose to handlers a way to initiate outbound EXECUTE dispatch (e.g., a `hctx.Execute(target, EXECUTE) → EXECUTE_RESPONSE` closure, or the language-idiomatic equivalent), routing through the §6.11 transport reentry contract (reader-task / pending-response correlation), **even when no core handler originates outbound EXECUTEs.** The seam (reader-task + `request_id` correlation map + handler-reachable execute closure) is required of every peer because the substrate MUST support handler-driven outbound dispatch the moment any handler is registered that needs it — including handlers registered at runtime via §6.13(a). A peer that stubs the outbound seam ("we don't ship handlers that originate, so we didn't build it") foreclosed extensibility.

**(c) Emit pathway.** §6.10 already specifies the emit pathway. The hook MUST be live: tree writes produce tree-change events with the field inventory and `event_type` derivation pinned in §6.10. Even with zero consumers, the events are produced (and discarded); the consumer-registration primitive (§6.10) MUST be reachable, and able to carry a consumer's halt (§6.10, 0.8.3.34), so a future extension can register one without the peer being rebuilt. Cited here as the precedent and the model for (a) and (b).

**Mechanism is impl-defined per §9.4.** §9.4 already places handler-context representation, sub-request dispatch mechanism, dispatch index maintenance, and bootstrap initialization order in the implementation-defined column. §6.13 adds no new mechanism prescription — it pins **behavioral presence**, not architecture. One-thread-per-connection, async-task-per-frame, native registry binding, FFI binding into an SDK-supplied callable, eio effects, Lwt promises — all valid. The mechanism is impl-private; the hook being live is normative.

**Conformance gate.** Three additions to `validate-peer --profile core` exercise (a) and (b) behaviorally — a core-tier dynamic-register check (register-and-dispatch round-trip), a core-tier minimal-origination check, and machine-linking of `coreProfileCategories` to §9.0/§9.1/§9.5. The behavioral round-trip verifies what static manifest introspection cannot.

## 7. Algorithms

Algorithms are classified by normative status:

| Status | Meaning |
|--------|---------|
| **NORMATIVE** | Deterministic. All implementations MUST produce identical output for identical input. Interoperability depends on exact reproduction. |
| **CONFORMANCE** | Same outcome required. Implementations MAY use different logic but MUST produce the same verdict for every input and, on a refusal, the same `(status, code)` that §5.2's order and §5.2a's table assign (0.8.3.42). Verifiable by conformance test suite. |
| **REFERENCE** | Illustrative. Describes expected behavior but implementations may vary in approach. Outcome matters, exact steps do not. |

Algorithms in §5 (verification, permission checking, pattern matching, chain verification, attenuation, delegation caveats) are **CONFORMANCE** — different implementations are acceptable if they produce identical security decisions.

### 7.1 Content Hash Computation — NORMATIVE

```
content_hash(entity):
  ; The digest is dispatched from the format code, by §1.2's table (0.8.3.42):
  ; the code is the content_hash_format the entity is authored under (§4.5a).
  ; A code the peer does not run is §1.2's refusal.
  code = the content_hash_format the entity is authored under   ; §4.5a
  hashable = {type: entity.type, data: entity.data}
  encoded = ecf_encode(hashable)
  digest = digest_of(code, encoded)  ; §1.2's table: 0x00 SHA-256, 0x01 SHA-384, ...
  return varint(code) + digest       ; format code + digest (33 bytes under 0x00)
```

### 7.2 Content Hash Validation — NORMATIVE

```
validate_hash(received_entity):
  ; Recomputed under the received hash's own format code (§1.2; 0.8.3.42).
  ; A code the peer does not run is §1.2's refusal, 400
  ; unsupported_content_hash_format.
  code = format_code(received_entity.content_hash)
  if not runs_format(code): REJECT     ; §1.2's refusal
  hashable = {type: received_entity.type, data: received_entity.data}
  expected = varint(code) + digest_of(code, ecf_encode(hashable))
  if not hash_equals(expected, received_entity.content_hash):
    REJECT
  ; After validation, content_hash is TRUSTED
```

### 7.3 Signature Computation — NORMATIVE

```
sign_entity(entity, private_key):
  message = entity.content_hash         ; Sign full hash bytes (format code + digest)
  ; The algorithm is the signer's key_type's (§1.5), never fixed here
  ; (0.8.3.42); Ed25519 signs per *Deterministic signing* below.
  signature = sign_by(key_type_of(private_key), private_key, message)
  return signature

verify_entity_signature(entity, public_key, signature_bytes):
  message = entity.content_hash         ; Full hash bytes
  ; Dispatched from the signer's key_type (§1.5), the key_type its identity
  ; carries beside public_key (§3.5), and verified exactly as *Verification*
  ; below states for it (0.8.3.42). A key_type whose verification this section
  ; does not state is §1.5's refusal, 400 unsupported_key_type.
  return verify_by(key_type_of(public_key), public_key, message, signature_bytes)
```

Signatures are computed over the full `system/hash` bytes (format code + digest). This binds the signature to the hash format — a signature made under ECFv1-SHA-256 is distinct from one under any other format.

**A peer's identity key signs only (a) the content hash of an ECF entity it has decoded and decided to sign, and (b) the domain-tagged inputs a specification names, each beginning with an ASCII tag `[MUST]` (0.8.3.26).** It never signs a bare hash a caller supplies. Domain separation between entities is by type, which is inside the hashed bytes; format codes `0x20`–`0x7E` are reserved and never allocated (§1.2), so a tagged input is never a content hash. Every operation a peer declares that signs caller-supplied material refuses a bare hash.

**This section is the single normative home for the signature message `[MUST]` (0.8.2.26).** `ENTITY-NATIVE-TYPE-SYSTEM.md` §10.2, §4.6's authenticate pseudocode, §3.5's invariant-pointer path width, and `ENTITY-CBOR-ENCODING.md` Appendix E's `signature` category all restate or compose this rule, and each names this section as its authority; **none of them may state it differently.** The message is the target entity's `content_hash` **in full** — never the bare digest, and never the entity's canonical-ECF bytes. Two consequences follow, and they are why the full form is the one that binds: a verifier reaching a signature through the §3.5 invariant pointer `/{signer}/system/signature/{target_hex}` holds the hash and **may hold no copy of the signed entity at all**, so a message defined over the entity's bytes is unverifiable for exactly the forwarding case §3.5 exists to serve; and the leading format code is the **domain separator**, without which one signature validates for one entity under every hash format §1.2 allocates. *(0.8.2.26 — the corpus carried three readings of this rule simultaneously across five homes: this section, §4.6 and §3.5 said the full hash; `ENTITY-NATIVE-TYPE-SYSTEM` §10.2 said the bare digest while citing this section as its authority; and `ENTITY-CBOR-ENCODING` Appendix E's normative fixture signed the ECF bytes. The fixture was the only executable home, so it was the only reading anybody could measure, and executing it is what surfaced the split.)*

Ed25519 is the production signing algorithm. As of v7.67 the §1.5 `key_type` seed table also **validates** Ed448 (`0x02`, cross-impl byte-equal) and allocates ML-DSA-65 (`0x03`) plus a reserved candidate set; the §1.2 `content_hash_format` seed table validates SHA-384 (`0x01`) alongside production SHA-256 (`0x00`). Algorithm selection is not negotiated metadata — a signature's verifier is dispatched from the signer's `key_type` (§1.5), and a `content_hash`'s digest function from its leading format code (§1.2). Which algorithms every peer supports is the floor (§1.2a); which `key_type`s a peer may verify is the last item below.

**Verification `[MUST]` (0.8.3.31).**

- **Strict verification.** Ed25519 verification is RFC 8032 §5.1.7 with exactly these refusals, at every verification of a signature this protocol defines: `S ≥ L`; an encoding of the public key `A` or of `R` that is not canonical (its `y` is not below `p`, or `x = 0` with the sign bit set) or that decodes to no point on the curve; `A` or `R` of small order (`[8]P` is the identity); and a signature for which the cofactorless equation `[S]B = R + [k]A` does not hold. **Two peers must agree on whether the same bytes verify, so the set is exact:** a verifier that refuses more or fewer is non-conformant. A lenient verifier accepts `S + L`, which anyone can compute from public bytes; two libraries that differ on small-order or mixed-order points split on bytes a third party can write. **A mixed-order point is not refused for its order:** the cofactorless equation decides. A mixed-order `A` whose signature satisfies it verifies, and a verifier that also tests prime-order subgroup membership refuses more than this set. Only the holder of `A`'s key can make such a signature. **Ed448** (§1.5) is pure Ed448 with an empty context (RFC 8032 §5.2, not Ed448ph), verified per RFC 8032 §5.2.7 with the same four refusals, each stated for Ed448: `S ≥ L`; an encoding of `A` or of `R` that is not canonical (its last octet has any of its low seven bits set, its `y` is not below `p`, or `x = 0` with the sign bit set) or that decodes to no point on the curve; `A` or `R` of small order, which for Ed448's cofactor of 4 is `[4]P` the identity, the four points `(0, 1)`, `(0, −1)`, `(1, 0)`, `(−1, 0)`; and a signature for which the cofactorless equation `[S]B = R + [k]A` does not hold. **The mixed-order rule above holds for Ed448 unchanged:** an `A` with a torsion component that is not small-order is not refused for its order, and a verifier that tests prime-order subgroup membership refuses more than this set. **`S = 0` is not a refusal of its own:** the set refuses it where `A` or `R` is small-order, and elsewhere the equation decides. The set is exact for Ed448 as for Ed25519. **Scope:** a signature internal to a transport's own handshake (TLS 1.3's `CertificateVerify`, inside a channel binding) is the transport's and is verified by its library; this rule governs every signature a `system/signature`, a request, a response or a capability carries.
- **Deterministic signing.** A peer signs Ed25519 per RFC 8032 §5.1.6. A verifier holding one signature cannot tell whether the signer complied. Two different signatures by one signer over one target that both verify show that it did not, because only the keyholder can make either. Such a signature is valid and is the signer's own, and nothing in this protocol treats it differently. **No conformance row:** the MUST is not observable on the wire. It keeps honest peers' copies equal.
- **Located by signer and target.** A signature is located by its signer and target (the invariant pointer, or its `target` and `signer` fields in `included`, §3.5), never by its own `content_hash`.
- **A key type is verifiable only once its verification is exact.** A peer verifies a `key_type` only when this specification states its exact verification, as the first item does for Ed25519 and Ed448. It does not advertise any other in `key_types` (§4.5), and refuses one wherever it must verify with `400 unsupported_key_type` (§1.5). An allocated `key_type` whose verification is not yet stated (ML-DSA-65) can address and be addressed (§1.4), and nothing verifies a signature under it. Two conforming ML-DSA libraries may differ in pure or pre-hash mode and in the context string, so admitting one before that is stated would let two peers split on the same bytes.

**One encoding `[MUST]` (0.8.3.26).** An encoder emits the minimal encoding of a varint and a decoder refuses any other. A varint of more than one byte whose final byte is `0x00`, or of more than nine bytes, is malformed: at a `peer_id` field or as a `content_hash`, **400 `invalid_request`**; in a scope, an unreadable value.

**Multicodec-style varint encoding (normative).** All format-code fields in this protocol — hash format codes (§1.2), peer-ID `key_type` and `hash_type` (§1.5) — are encoded as multicodec-style LEB128 varints. Encoding rules: codes 0–127 (`0x00`–`0x7F`) encode as a single byte with no continuation bit set; codes 128–16383 encode as 2 bytes (continuation bit set on the first byte); etc. The currently allocated code values are all < 128 and encode byte-for-byte identically to a 1-byte fixed-width field; future code allocations beyond `0x7F` extend to 2-byte varints naturally without a wire-format break for existing values.

This format is a strict subset of multicodec encoding (used by IPFS / libp2p / Filecoin), with our private code subset rather than the official multicodec table. Tools that decode multicodec varints decode our codes without modification (they see "code N of unknown codec," but the decoding succeeds). DID-ecosystem interop — if pursued — uses the DID Bridge pattern (DID Document Multikey encoding lives inside verification methods, not in the DID itself); the bridge handles encoding without any further internal format change.

### 7.4 Peer ID Derivation — NORMATIVE

See §1.5 canonical-form per `key_type` table — this algorithm defers to that table for the choice of `hash_type` and digest construction.

```
derive_peer_id(public_key, key_type):
  hash_type = canonical_hash_type(key_type)         ; per §1.5 canonical-form table
                                                    ;   Ed25519 (0x01) → 0x00 identity-multihash
                                                    ;   Ed448, ML-DSA-*, FALCON, etc. → 0x01 SHA-256-form
  digest = compute_digest(hash_type, public_key)    ; 0x00 → public_key (raw bytes)
                                                    ; 0x01 → SHA-256(canonical_pubkey_encoding)
  data = varint(key_type) || varint(hash_type) || digest
  return base58_encode(data)                        ; Bitcoin alphabet
```

```
decode_peer_id(p):
  ; The inverse of the encoding above (0.8.3.21 -- called since 0.8.2.29 and
  ; not defined). Returns (key_type, hash_type, digest), or "does not decode".
  ; It does NOT check the form: is_canonical_peer_id (§5.2) does that.
  bytes = base58_decode(p)                          ; Bitcoin alphabet
  if bytes is invalid: return does-not-decode
  (key_type, rest) = read_varint(bytes)
  (hash_type, digest) = read_varint(rest)
  if either varint is malformed, or digest is empty: return does-not-decode
  return (key_type, hash_type, digest)
```

```
peer_id_of(peer):
  ; The peer_id of a resolved system/peer entity. §3.5's type is
  ; {public_key, key_type} and carries NO peer_id field (v7.65), so every
  ; consumer derives it here and never reads a field (0.8.3.1).
  code = key_type_code(peer.data.key_type)   ; §1.5 string → code table
  if code is null: return null               ; unallocated key_type — no peer_id
  return derive_peer_id(peer.data.public_key, code)
```

**A `system/peer`'s `peer_id` is derived, never read `[MUST]` (0.8.3.1).** Every algorithm that needs the identity of a resolved `system/peer` — §5.5's root checks, §6.5's signature storage — calls `peer_id_of`. `key_type_code` is §1.5's mapping from the `system/peer.data.key_type` string to its code; an unallocated string maps to null, and each call site treats a null `peer_id` as it treats an unresolvable entity (a root check denies; ingestion does not bind). An implementation MUST derive with the same `key_type` table it verifies signatures with: a recovery narrower than that table does not fail — it binds a signature at a different path, and the later lookup misses.

For Ed25519 (`key_type=0x01`, `hash_type=0x00` identity-multihash), `data` is byte-for-byte `bytes([0x01, 0x00]) || public_key` — the digest IS the raw public_key (v7.64; see §1.5). For algorithms with SHA-256-form canonical (Ed448, ML-DSA-65, etc.), `digest = SHA-256(canonical_pubkey_encoding)` per the §1.5 table.

A `hash_type` other than the `key_type`'s canonical one — including the pre-v7.64 SHA-256 form for Ed25519 — is not a peer-id (§1.5). Implementations MUST construct using the canonical `hash_type` per the §1.5 table and MUST refuse any other form on decode. The varint reframing is wire-compatible with the prior fixed-width encoding for all current single-byte values and provides forward-compatibility for future code allocations beyond `0x7F`.

### 7.5 Type Resolution — REFERENCE

```
resolve_type(type_path, type_store, visited={}):
  if type_path in visited: ERROR "circular inheritance"
  visited = visited + {type_path}

  type_def = type_store.lookup("system/type/" + type_path)
  if type_def is null: ERROR "unknown type"

  if type_def.data.extends is null:
    return type_def

  parent = resolve_type(type_def.data.extends, type_store, visited)
  merged_fields = parent.fields + type_def.fields
  if overlap(parent.fields, type_def.fields): ERROR "field redefinition"

  return {fields: merged_fields}
```

Resolution depth SHOULD be limited to 64 levels. Cycles MUST be detected.

### 7.6 Type Validation — REFERENCE

```
validate_entity(entity, resolved_type):
  errors = []

  ; Stage 1: Validate data fields
  for (name, field_spec) in resolved_type.fields:
    value = entity.data[name]
    if value is absent:
      if field_spec.default is not null:
        continue
      if not field_spec.optional: errors.add("missing required field: " + name)
    else:
      errors.addAll(validate_value(value, field_spec))

  ; Stage 2: Unknown fields — NOT errors (open types)

  return errors
```

---

## 8. Constants

### 8.1 Key Types

Quick reference for the active tier; the full allocation + canonical-form seed table is authoritative in §1.5.

| Value | Algorithm | String | Key Size | Signature Size | Status |
|-------|-----------|--------|----------|----------------|--------|
| 0x01 | Ed25519 | `"ed25519"` | 32 bytes | 64 bytes | **Production** |
| 0x02 | Ed448 | `"ed448"` | 57 bytes | 114 bytes | **Validated** (v7.67 Phase 1) |
| 0x03 | ML-DSA-65 | `"ml-dsa-65"` | 1952 bytes | 3309 bytes | Allocated; validation deferred (Phase 3b) |

### 8.2 Hash Formats

Quick reference for the active tier; the full allocation seed table is authoritative in §1.2.

| Value | Algorithm | Digest Size | Hello String | Status |
|-------|-----------|-------------|--------------|--------|
| 0x00 | ECFv1-SHA-256 | 32 bytes | `"ecfv1-sha256"` | **Production** |
| 0x01 | ECFv1-SHA-384 | 48 bytes | `"ecfv1-sha384"` | **Validated** (v7.67 Phase 1) |
| 0x02 | ECFv1-SHA-512 | 64 bytes | `"ecfv1-sha512"` | Reserved |
| 0x03 | ECFv1-BLAKE3-256 | 32 bytes | `"ecfv1-blake3"` | Allocated; validation deferred (Phase 3a) |

### 8.3 Status Codes

| Code | Meaning |
|------|---------|
| 200 | Success |
| 202 | Accepted |
| 207 | Partial success (binding committed, cascade halted) |
| 303 | Redirect |
| 400 | Bad request — default `code` `invalid_request` (§3.3 is authoritative for the full 400 code set) |
| 401 | Authentication failed |
| 403 | Forbidden |
| 404 | Not found |
| 409 | Conflict |
| 413 | Payload too large |
| 429 | Rate limited |
| 500 | Internal error |
| 501 | Not supported |
| 502 | Bad gateway |
| 503 | Service unavailable |
| 507 | Insufficient storage |

**The connection handshake is the authentication boundary.** `401` is the **authentication** code: it covers all `system/protocol/connect` proof-of-possession failures (§4.6 — session binding, signature, identity binding), every request-time authentication failure (§5.2 step 2, §5.2a), and `unresolvable_grantee` at the chain (0.8.3.29). `403` is the **authorization** code: a `verify_request` `DENY` on an authenticated EXECUTE (§5.2). Connect-auth failures MUST emit the coded `401` before closing the connection (a bare close is non-conformant — §4.6).

### 8.4 Protocol Version

`"entity-core/1.0"`

### 8.5 Base58 Alphabet (Bitcoin)

```
123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz
```

---

## 9. Conformance

**Three kinds of requirement (0.8.3.31).** A requirement in this document is one of three kinds. **Correctness:** a peer that breaks it gives wrong answers, or fails with a peer that made every choice it made. **Security:** a peer that breaks it lets a party it did not authorize act on it. **Reach:** a peer that breaks it still works with the peers that share its choices, and cannot reach the rest. A **conformant** peer meets every correctness and security requirement. A **floor-conformant** peer also meets every reach requirement, and is marked here `[MUST · reach]`. Two floor-conformant peers can always talk.

**Substrate principle (v7.74, normative-adjacent).** A conformant core peer is an **extensible substrate**: it provides the hooks (register, dispatch, emit, capability, connect — see §6.13) and does not constrain what a builder layers on top. A community can install custom handlers, build cross-peer messaging, ship their own subscription / history / revision / compute / query semantics — all without installing any architecture-supplied extension and without adopting SYSTEM-COMPOSITION's multi-extension cascade choreography. Architecture-supplied extensions (EXTENSION-SUBSCRIPTION, EXTENSION-HISTORY, EXTENSION-COMPUTE, EXTENSION-REVISION, EXTENSION-QUERY, etc.) and SYSTEM-COMPOSITION (the cross-extension emergent-properties guide) are *one set of choices*; nothing at the core layer privileges them over a community's alternative composition.

Core protocol is the substrate, not the system. The conformance discussion that follows (§9.0–§9.5) specifies the substrate; it deliberately does not specify what an extension-set or composition must do for a peer to be "useful." The hook-presence MUSTs in §9.1 (and §6.13's behavioral-presence pins) draw the line: **core = the live hooks; everything above = optional and replaceable.**

### 9.0 Conformance Profiles (v7.72)

A peer claims a **conformance profile** when it presents itself to a conformance oracle. Two profiles are defined:

- **`core`** — The peer implements the core protocol only. It publishes the §9.5 Core Type Floor (54 types) and SHOULD NOT publish others (§9.5); it registers the core handlers (`system/tree`, `system/handler`, `system/capability`, `system/protocol/connect`, and SHOULD `system/type`); it implements only the core operations on each (no EXTENSION-TREE.md §9 ops; no EXTENSION-ROLE delegation cascades; no EXTENSION-SUBSCRIPTION handlers; etc.). A core peer is the minimal substrate.
- **`full`** — The peer implements the core protocol plus an arbitrary set of installed extensions. It publishes the §9.5 floor plus each installed extension's types; it registers core handlers plus extension handlers; it implements each extension's normative surface.

**The profile is a publication contract, not an impl-architecture mandate.** A peer is `core` if it publishes 54 types and registers no extension handlers; a peer is `full` if it ships any extension. A peer that registers extension types in its core registration function is conformant for full-peer deployments; per-extension type-provider seams are optional.

**Oracle-side contract.** A conformance oracle scoring a peer under `--profile core` (or equivalent):

- Runs the core-profile category set: `connectivity`, `encoding`, `universal_address_space`, `peer_canonicalization`, `format_agility`, `crypto_agility`, `negotiation`, `session_layer`, `multisig`, `type_system`, `handlers`, `tree_operations`, `capability`, `authz`, `security`, `concurrency`, `resource_bounds`. (Other categories are extension-only and skipped under `--profile core` with diagnostic.)
- Scores `type_system` against the §9.5 54-type floor. Types outside the floor are matched-if-present, not-a-FAIL-if-absent (same precedent as `isProvisionalType` for `system/substitute/*`).
- Scores `tree_operations` against §9.5a (the `CORE-TREE-*` vector set) and §1.4 path rules. EXTENSION-TREE.md §9 ops (`snapshot`, `diff`, `merge`, `extract`, `tracked`) are skipped under `--profile core`.
- Scores `handlers` against the core handler set (`system/tree`, `system/handler`, `system/capability`, `system/protocol/connect`, `system/type`). Extension handlers (`subscription`, `continuation`, `inbox`, `revision`, …) are matched-if-present, not-a-FAIL-if-absent. For the `tree` handler entry, the expected op-set under `--profile core` is `{"get", "put"}`; the EXTENSION-TREE.md §9 ops are matched-if-present.
- Scores `security` and `authz` with three per-check carve-outs: any check that routes through an extension-specific handler (`system/subscription`, `system/role`) or expects an extension-specific code (ROLE §5.5 `capability_revoked`/401) is skipped under `--profile core` with diagnostic; the equivalent core-handler-routed check is run instead.

**Profile-claim signaling.** How a peer signals its profile to the oracle is implementation-defined — a runtime flag, a manifest entity, an out-of-band protocol message, or operator-supplied configuration are all valid. The spec contract is the *publication* shape; the *claim* mechanism is the oracle's concern.

**§9.1 floor applies under both profiles.** Every peer (core or full) MUST clear §9.1 (the universal MUST-implement floor). `--profile core` adds the publication/registration constraints; it does not relax §9.1.

**Outbound-dispatch seam under `--profile core` (v7.74).** §4.8 (inbound concurrent with outbound-from-handlers) and §6.11 (transport reentry contract) are part of the §9.1 floor under **both** profiles. The validate-peer oracle's `origination` category is excluded from `--profile core` because single-peer mode cannot catch origination-side bugs without a `-reference-peer`; that category-skip is a **test-harness limit**, NOT a capability-scope ruling. Every peer hosts handlers that may originate (via §6.13(a) registration); the substrate must support them. See §6.13(b) for the behavioral-presence MUST.

**Non-functional floor under `--profile core` (v7.75).** §4.8 store-safety, §4.9 (resilience under sustained load), and §4.10's MUSTs ((a), (b), (d), (e)–(h)) (resource bounds) are part of the §9.1 floor under **both** profiles. The `concurrency` category (added to the set above this cycle — it previously ran as an oracle carve-out) exercises §4.8/§6.11 correctness *and*, via its T2.1/T2.2 checks (GUIDE-CONFORMANCE §7b), the §4.9 resilience outcomes; no separate `resilience` category is required. The `resource_bounds` category gates §4.10: over-`max_payload` → `413 payload_too_large` + keeps-serving (MUST); over-`max_chain_depth` → `400 chain_depth_exceeded` + keeps-serving (MUST); connection flood → SHOULD, scored as a non-failing WARN (external-layer carve-out, §4.10(c)). These gates check clean coded rejection + keeps-serving, NOT absolute throughput or a particular limit value.

### 9.1 MUST Implement

> **A row here that restates a rule stated elsewhere NAMES that section as its normative home `[MUST]` (0.8.2.31).** Many rows below are restatements — the floor is a list an implementer builds from, so it carries the rule in short form — and **a restatement and its authority are two artifacts with one meaning.** When the authority moves and the row does not, the row keeps publishing the superseded rule **positively**, in the one document a peer is built to. This has now happened three times: the §1.4 PD-2 row drifted twice in two revisions, and the §6.8 authority-selection row published a discriminator §6.8 had corrected **eight revisions earlier**. **Naming the home is what makes the pair machine-watchable**; a row that restates without saying so is invisible to every instrument there is.
>
> ⚠ **This is a rule about the ROW, not about the reader.** On any disagreement the named section governs and **the row is the defect** — so a fold that changes a rule edits every row naming it, in the same commit.
>
> ⭐ **The rule is satisfied across this section as of `0.8.2.32`**, which is a later fold than the one that landed it: `0.8.2.31` stated the rule and applied it to the two rows it was investigating, leaving the other twenty-five it governs untouched. **A sweep corrects the instances it was looking at** — the identical shape `0.8.2.31` itself diagnosed one revision earlier.
>
> ⚠ **A row that CITES a section is not thereby a restatement, and two rows here are not.** The `0.8.2.13` withdrawal note cites §6.2 and §6.13 for where install authorization now lives, but **the withdrawal itself is recorded nowhere else** — this list is its home, and pointing a reader elsewhere for it would be the defect. Deciding which a row is **requires opening the cited section**, which is why no gate rules on this.

- Wire framing (§1.6)
- ECF encoding for content hashing (§1.2, §1.3)
- Content hash validation on receipt (§1.8, §7.2)
- Entity fidelity, including unknown-field and unknown-format-code preservation (§1.8, §2.10). **One row, one strength (0.8.2.10)** — this list previously carried the rule twice, at the two strengths those sections then disagreed on. The mechanism and its two conformant forms live in `ENTITY-CBOR-ENCODING.md` §5.4, gated by that document's Appendix E
- Two wire message types: EXECUTE and EXECUTE_RESPONSE (§3.2, §3.3)
- Response correlation (§3.2, §3.3, §6.11 (b); 0.8.3.27) — a caller routes a response by `request_id` and accepts it only by `request`; **no response is matched by `request_id` alone**. A check set drives two authors on one session using the same `request_id` → each response reaches its own request, by `request`. **§3.3 is the normative home and this row is a restatement.**
- Envelope structure with per-entity hash validation and a **closed wire wrapper** (§3.1; 0.8.3.27). A check set drives an honest request R and copies of it with ① an extra key in the envelope map, ② an extra key in the root's entity map, ③ an extra key in one `included` entity's map → each copy gets a signed `400 invalid_request` with **no `request`**, which ends nothing, and R's own answer is the one accepted; ④ R's root alone with `included: {}` → the same refusal, no `request`; a response with an extra key in its wrapper → the caller discards it and writes nothing; and an EXECUTE with no `included` entries from the peer under test is written `{root}`. **§3.1 is the normative home and this row is a restatement.**
- The channel and the session layer (§4.0, §4.0a; 0.8.3.27) — every connection over a registered channel binding named by its address, never negotiated and never a fallback; **the `ecs` binding (`ENTITY-CHANNEL-ECS.md`), which every peer implements** `[MUST · reach]`, at least one published address naming it; the transport messages and the two-direction close, with what a `CLOSE` proves on each kind of binding. **Satisfaction mode (0.8.3.42):** a peer made to close is a **host-seam** check (`GUIDE-CONFORMANCE` §7, *host-seam check*), since no core operation makes a peer close; a `CLOSE` the peer under test receives as a caller, forged ones included, is driven over the wire through its outbound seam (§6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`). **§4.0 and §4.0a are the normative homes and this row is a restatement.**
- Connection handler with `authenticate` and `renew` operations, the responder's first frame, and mutual authentication by session proof — exactly one per frame, naming its binding (`channel`) and covering its declarations (`declarations`), on every binding (§4.1, §4.6, §4.7; 0.8.3.27)
- What a session carries (§4.2a; 0.8.3.27) — an EXECUTE whose `author` is not the session's peer is verified on its own signature, `audience`, `expires_at` and capability chain, whoever sent it. A check set drives: a request authored by a third party, sent on a session, with a valid signature, `audience` and `expires_at` → it executes, and its response carries `request` and a responder signature; the same with no `expires_at` → `400 invalid_request`; past its `expires_at` → `403 request_expired`; with `audience` naming another peer → `400 invalid_request` at the address gate; a request on its author's own session over a secure binding with no `expires_at` → it executes; **over a binding that is not secure, the same request with no `expires_at`** → `400 invalid_request`, and with `expires_at`, presenting the session's own grant → it runs; a carried request whose session peer holds a grant covering it, and whose own `capability` does not → refused, the carrier's authority never lent; and **a replayed carried request, within its `expires_at`, executes again**, never refused for repeating one already answered (0.8.3.42) — the check asserts §1.12's *Not provided* row, so that no peer claims more than the core provides. **§4.2a is the normative home and this row is a restatement.**
- A resend is a new request (§4.2a; 0.8.3.27) — a caller that receives a signed `503 session_closing` resends under a new `request_id`; a kept copy of the first `503`, written onto the resend's session, is discarded, because its `request` names nothing outstanding. The peer under test is the caller, so the drive reaches it through its outbound seam (§6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`; 0.8.3.42). **§4.2a is the normative home and this row is a restatement.**
- Every response signed, naming its request (§3.3; 0.8.3.27) — on every registered binding, `plain` included. A check set drives: every response a peer sends carries `request`, the envelope's name, where §3.3 establishes it, and a signature whose `target` is its root and that verifies under the peer's identity key; a response whose signature is absent, invalid, or by another key → discarded, and the request stays outstanding and ends `recv_timeout` if nothing valid arrives; a validly signed response whose `request` names a request the caller did not send, or one already answered → discarded the same way; a signed `200` with no `request` → discarded; a response that carries `request` carries the answered EXECUTE's `request_id`, and a refusal with no `request` carries the `request_id` it read if that is text and otherwise `""` (0.8.3.42); a refusal with a `request_id` and no `request` → ends nothing; a response carrying a grant token's signature and none over its root → discarded; a response that fails these tests or the receive boundary → discarded and nothing written back. **The broken copy:** on a session over `plain`, a caller sends R, and a copy of R's envelope with the author's signature altered is written onto the session ahead of it → the responder's signed `401` names the copy's envelope, the caller discards it, and R's own answer is the one accepted; the same with a capability-chain signature removed from the copy's `included` → the responder's signed **`403 capability_denied`** (§5.2's chain step) names the copy, whether or not the responder holds that signature (§5.8; 0.8.3.42), and R's own answer is the one accepted; a caller that matches on the root's hash accepts the `401` and fails the check. **The carried case:** a carrier presents a copy with an entry removed and forwards its refusal → the author discards it. **§3.3 is the normative home and this row is a restatement.**
- The envelope's name (`ENTITY-CBOR-ENCODING.md` §5.3; 0.8.3.27) — for a fixed envelope, `request` equals SHA-256 over the ECF array of the root's `content_hash` and the `included` keys, as a `system/hash` under `0x00`: a known-answer vector, pinned once two implementations have exchanged it. A request that cannot be named gets a signed refusal with **no `request`**: a root failing its hash or a mis-keyed `included` entry → `400 hash_mismatch`; a root with no `type`, a `type` that is not text, or no `content_hash` → `400 invalid_request`; a `content_hash` under a format the responder does not run (a reserved code) → `400 unsupported_content_hash_format`; an envelope that is not canonical (keys out of order, a non-minimal head, a tag in `data`) → `400 non_canonical_ecf`. A root with an integer `operation` → a signed `400 invalid_request` **naming** the envelope. **`ENTITY-CBOR-ENCODING.md` §5.3 is the normative home for the construction; this row is a restatement.**
- The request order (§5.2; 0.8.3.27) — an expired request with a bad signature → `401`; an expired, validly signed request outside its capability → `403 request_expired`; an expired request whose leaf grantee does not resolve → `403 request_expired`; the same with a chain longer than the peer's maximum → `403 request_expired`; an EXECUTE whose `uri` is not text → `400 invalid_request`, named, on an open session, and `503 session_closing` on a closing one (a closing peer is a host-seam drive, `GUIDE-CONFORMANCE` §7; 0.8.3.42). **§5.2 is the normative home and this row is a restatement.**
- `audience` on every EXECUTE that carries `author`, refused `400 invalid_request` at the address gate when it is absent or not the local peer (§3.2, §6.5)
- Pre-authorization rules (§4.2)
- Peer ID derivation (§7.4; canonical `hash_type`/digest form per the §1.5 table — §7.4 defers to §1.5, cite §1.5 for the form)
- Ed25519 signatures (§7.3) — verified with exactly §7.3's strict refusal set, as is Ed448 where a peer verifies it; a `key_type` is verified only once §7.3 states its exact verification (0.8.3.31). Every peer verifies Ed25519 `[MUST · reach]` (§1.2a). **§7.3 is the normative home for verification and §1.2a for the floor; this row is a restatement of both.**
- `system/hash` as flat byte string (§1.2)
- Hash comparison by byte equality (§5.3)
- Signature target-matching verification (§5.2)
- Capability verification algorithm (§5.2)
- **Outbound sub-dispatch authorization (§1.4 — PD-2, 0.8.2.19).** ⚠ **This row RESTATES §1.4's PD-2 block, which is the authority; on any disagreement §1.4 wins and this row is the defect.** *(Stated because it drifted twice in two revisions — `0.8.2.19` corrected §1.4 and left this row publishing the superseded rule both times, once on the two-arm framing and once on the multi-signature conditional. **A fold that changes the PD-2 block edits this row in the same commit.**)*  `check_permission` runs before a locally-originated sub-dispatch leaves the peer, all four dimensions applied, `target_peer = extract_peer(uri, local_peer_id)`. **ONE gate and ONE exemption:** the **executing handler's grant** decides all four dimensions (§6.8), and a capability **minted by the target peer naming this peer as `grantee`** relaxes **Dimension 4 (`peers`) and only Dimension 4**, to the target (0.8.3.37). **The target answers *where*; the handler's grant answers *what*.** A credential is **not** a grant — with no handler grant there is nothing to supply Dimensions 1-3 and the sub-dispatch is refused. The credential MUST be verified — its chain verified, a single-signature chain-**ROOT** whose `granter` = target, **leaf** `grantee` = local; its validity and what it covers are the target's, and the sender MUST NOT refuse on them — of the chain's checks it keeps those the bytes fix and drops every one that reads its clock, the `now + S` bound on `child_ttl` included (0.8.3.39); one that fails any of these relaxes nothing and the handler grant gates unrelaxed. A check set drives a target-minted credential that is revoked, expired, not covering the request, or carries a single grant whose `peers` or `constraints` is unreadable: each is **sent** and refused at the target; so is a leaf whose `not_before` is in the future, and a delegated link whose `created_at` is later than `now + S` while `expires_at - created_at` fits the parent's `max_delegation_ttl`, each beside a control the target accepts, while a link outliving its parent or over that cap is refused at the sender (0.8.3.39); a delivery to `system/inbox/{name}` under a credential naming `system/inbox` is delivered; and a delegated credential whose child link carries an unreadable grant is not presented authority. **A check set MUST discriminate a COMPOSE from a BYPASS:** the two obvious vectors — both sources agree → allow, no source → refuse — are exactly the two that pass a peer whose credential path bypasses the grant. The discriminating vector is a **valid credential presented to a handler whose own grant does not cover the request → MUST refuse**. **The bindings the gate needs:** the credential's chain verified in the **target's** frame and the handler's grant in the **local** frame; Dimension 1's handler pattern the target uri's **peer-relative path**; a **multi-signature root NEVER relaxing Dimension 4** — *minted by the target* means the target **solely** minted it, and a K-of-N root is a group's authority; and scope decided by **authority provenance** — every dispatch that spends a handler's grant, autonomous origination included, and not one that spends the peer's own root authority
- Pattern matching and scope checking via `matches_scope` (§5.2, §5.4)
- **Grant readability (§3.6, §5.2 `grant_readable` — 0.8.3.24).** **§3.6 is the normative home and this row is a restatement.** An unreadable grant — a required dimension missing or null, a scope that is not a map of text-string arrays, a `peers` value that is not `*` or a peer-id, a non-map `constraints`/`allowances` — satisfies no authority check, in any dimension and either position, and is refused at mint `400 invalid_request` before the subset bound, or `400 unsupported_key_type` when the only defect is a `peers` value that decodes as a peer-id in a form §1.5 does not admit (§3.6 item 1; 0.8.3.42)
- **Dispatch-level resource authorization via `check_resource_scope` when `resource` is present (§5.2)** — full scope checking: the effective target scope within the effective grant scope (includes minus grant excludes). ⚠ **The effective target scope is `effective_targets` (§5.2), which is the authority; this row MUST NOT restate its derivation.** *(0.8.2.20 — this row derived it a third time, in prose, as "targets minus caller excludes", in the section a new implementation builds from. Two layers deriving one set independently drift; a floor row that derives it again is the same defect in the document that diagnoses it.)*
- **The subject a handler acts on is drawn from `effective_targets` (§5.2), never `resource.targets[0]`** — `subject ⊆ effective_targets`, and for a resource-requiring operation `effective[0]` with §3.3's cardinality rule selecting `path_required` / `ambiguous_resource` / `malformed_resource`. Implementing the cardinality check alone leaves the bypass open (0.8.2.20) **§5.2 is the normative home for the derivation and §3.3's 400 row for the cardinality selection; this row is a restatement of both (0.8.2.32).**
- **`canonicalize` is total and every consumer of `NEVER_MATCH` is ruled (§5.4)** — `matches_pattern` returns false on either operand; `validate_absolute_path` errors; such a path is never stored or resolved. **Every `validate_absolute_path` call site consumes its verdict and fails closed** (0.8.2.20) **§5.4 is the normative home and this row is a restatement (0.8.2.32).**
- **An unmatchable pattern in an `exclude` array excludes EVERYTHING, and a capability carrying one is INVALID (0.8.2.21; the bound added 0.8.2.31).** **§5.4 is the normative home and this row is a restatement**; where they differ, §5.4 governs. The sentinel is fail-closed in an `include` and fail-**open** in an `exclude`; both the refusal at authoring and the deny at evaluation are required, because a single layer author input can make vacuous is not a gate. At chain verification such a capability is refused **`403 capability_denied`**, with M3's structural checks and before any signature (§5.5 `verify_capability_chain`; 0.8.3.42). ⛔ **And the deny is ORDERED (0.8.2.22): in `check_resource_scope`, in BOTH target arms, the unmatchable-exclude arm MUST be evaluated BEFORE the arm's own overlap or match test.** *(0.8.2.31 — this row carried the rule and not its bound, which is the half a peer did not already have: the pattern arm's coverage test is correct in isolation and was **unreachable**, because `patterns_overlap` `continue`s on a sentinel and skips it. A row that states a rule whose reachable form is a later revision's ordering states the part that was never the defect.)*
- **A pattern target is refused over every grant exclude it overlaps, and overlap reads the peer wildcard as matching does (§5.2 `patterns_overlap`, 0.8.3.36).** **§5.2 is the normative home and this row is a restatement.** A concrete operand overlaps a pattern exactly when the pattern matches it; where either operand begins `/*/`, overlap is decided on what follows the first segment of both, and what follows `/*` is every path. An implementation MAY answer *overlaps* more often than §5.2 does and MUST NOT answer *disjoint* more often. A check set drives, under a grant including `/*/*`:
  - excluding `/*/secret/*`: the targets `/{P}/secret/*`, its peer-relative spelling `secret/*`, and `/{P}/*` are refused `403 capability_denied`, and `/{P}/public/*` and `/*/public/*` are admitted;
  - excluding `/{P}/secret/*`: the targets `/*/secret/*` and `/*/*` are refused, `/*/secret/*` carrying the caller exclude `/{P}/secret/*` is admitted, and so is `/{P}/secret/*` under an exclude of `/{Q}/secret/*` for another peer Q;
  - under a grant including `/{P}/*` and excluding the node `/{P}/data`, the target `/{P}/data/*` is admitted;
  - under a grant including `/*` and excluding `/*/secret/*`, the target `/*` is refused, and admitted with the caller exclude `/*/secret/*`;
  - where the target is a subscription's pattern with `include_payload` (§6.3 *A pattern subject*), the refusal is at subscribe, and nothing bound under the excluded subtree is delivered.
- **A path is absolute iff it begins with `/` (§1.4 *Peer-relative paths*, 0.8.3.32; rowed 0.8.3.33).** A path with no leading `/` is peer-relative **whatever its first segment**, other than the reserved `./` and `../` prefixes and the bare peer wildcard `*/` (§5.4; 0.8.3.42): `{X}/a` is `/{local_peer_id}/{X}/a` even when `X` is a peer_id, and no segment is decoded to decide. **§1.4 is the normative home and §5.4 `canonicalize` its procedure; this row is a restatement.**
- **Path validation is a property of the BOUNDARY, not of the channel (§5.4 — 0.8.2.21).** Every path reaching the index, store or tree is validated there, whatever carried it — resource target, URI, **`params`**, array entry, or handler-constructed. **A boundary MUST NOT assert on a malformed path**: reads absent, writes error, `400 invalid_path` **§5.4's subsection of this name is the normative home and this row is a restatement (0.8.2.32).**
- **The handler-level check's authority is selected by WHETHER THE ACCESS SERVES A LIVE CALLER'S REQUEST (0.8.2.22; this row corrected 0.8.2.31).** **§6.8 is the normative home and this row is a restatement, not a second statement of the rule**; where they differ, §6.8 governs. In service of the caller's request — a path the caller **named**, *or one the handler **derived** within that request* (a listing entry, an extract or snapshot binding, a merge expansion, a subscription payload) — → **the principal's capability (the caller's verified capability, or a standing capability a principal armed) AND the handler's serve bound — `max_scope` when declared, else its own grant — and BOTH MUST pass** — `check_caller_path` with `serve_bound` (§6.3), never one `check_path_permission` call (0.8.3.1; ceiling 0.8.3.2). **A handler whose caller-serving reach exceeds its own grant declares `max_scope`.** On the handler's own behalf, serving no caller request (an autonomous write, a continuation's onward leg, the handler's own managed namespace) → **the executing handler's own grant, and only that**. A peer-root dispatch → **no check**. **The propagated `caller_capability` is attribution and is never a dispatch gate.** *(0.8.2.31 — this row read "selected by WHO NAMED THE PATH … handler-derived → the executing handler's own grant … never the authority for a derived path". That is the discriminator §6.8 corrected at 0.8.2.22, which now says "never by who derived the path" and "derivation is not the discriminator" in those words, so the floor row published the superseded rule positively for eight revisions in the list an implementer builds from. A peer built to it flattens the intersection §6.8 requires — making the §6.3 listing filter vacuous and letting a narrow caller merge anywhere the tree handler can reach, which is the hole 0.8.2.22 closed. The fold that closed it enumerated its homes as §6.3's three sites and §6.8's table, under the heading "three homes, one document, two answers"; there were four, and the fourth is this list.)*
- **`effective_targets` returns the RAW survivors and decides the skip on canonical forms (§5.2 — 0.8.2.21).** A canonical return contradicts §6.13's own derivation and worked example
- **Resolution integrity on any entity used for an authority decision (0.8.2.23; rowed 0.8.2.31; one mechanism 0.8.3.27).** **§1.8 item 1 is the normative home and this row is a restatement**; where they differ, §1.8 governs. Validating an entity against its own `content_hash` is **half** the obligation: an implementation MUST NOT resolve an entity used for any authority decision through an address it has not verified against that entity's content, and does so by **binding every `included` key at the receive boundary** on accepting the map. A mis-keyed entry, **referenced or not**, is refused **`400 hash_mismatch`** with no `request` (§3.3), and a check set asserts that refusal on both inputs. Discarding wire-supplied keys instead is not conformant.
- **`included` keying is normative in BOTH directions (0.8.2.23; rowed 0.8.2.31).** **§3.1 is the normative home and this row is a restatement.** The receiver half is the per-entity validation row above. **The sender half is separately drivable and is this row: a sender MUST key each `included` entry by the content hash of the entity it holds.** A peer that emits a mis-keyed envelope is non-conformant whatever its own receive path does
- **The resolution-integrity disposition (§5.2a — 0.8.2.23; rowed 0.8.2.31; one row 0.8.3.27).** **§5.2a's enumeration is the normative home and this row is a restatement.** An `included` key not bound to its entity — whichever lookup it would have served, the author's, the capability's, a chain link's or a signer's — is refused at the receive boundary **`400 hash_mismatch`**, no `request`, before `verify_request` runs; no request-time row is reached through an unverified address.
- **The handler frame: `handler_pattern` names the handler that OWNS the operation, and it is REQUIRED and fail-closed (§6.3 — 0.8.2.23; rowed 0.8.2.31).** **§6.3's frame rule is the normative home and this row is a restatement.** The frame answers *whose authority is being spent*, so a handler authorizing an access whose operation belongs to another handler's surface passes **that** handler's pattern, never its own. **An absent, null or empty `handler_pattern` MUST NOT be treated as *match all handlers*** — the parameter has no permissive default, and a call site that cannot name its frame is a defect at that call site. Where an authority genuinely grants handler access with no path component, §5.2's `{include: []}` construction states that **at the grant**, where it is auditable
- Structured grant attenuation: handlers, operations, resources, peers scope subset checks; constraint key retention + byte equality; allowance key containment + byte equality (§5.6)
- Delegation chain verification (§5.5)
- Delegation caveat checking (§5.7)
- System tree handler with `get` and `put` operations (§6.3) — `resource` field carries target scope as `system/protocol/resource-target`
- Two-level capability check for tree operations (§6.3) — dispatch scope via `check_permission`, **path scope via `check_path_permission`, which is not a secondary check** (§5.2, 0.8.2.20): it is the enforcement wherever the subject is derived after dispatch, and the dispatch-level check can be made vacuous by caller-controlled input
- *(0.8.2.13 — **"System path reservation — user handlers MUST NOT register at `system/*`" is WITHDRAWN and is no longer a conformance requirement.** Install authorization at any path, `system/*` included, is the standard dispatch capability check on `resource` (§6.2, §6.13). A peer that refuses `system/*` registrations is applying deployment policy and remains conformant; so does one that permits them.)*
- Handler manifests at pattern paths as `system/handler` entities (§6.1)
- Handlers handler with `register` and `unregister` operations (§6.2)
- Bootstrap handler initialization: `system/tree`, `system/handler`, `system/protocol/connect` (§6.9); `system/type` if type validation is provided
- Handler grant storage at `system/capability/grants/{pattern}` (§6.8); a grant missing or failing §6.8 validation refuses dispatch with **403 `permission_denied`**, never the caller's `capability_denied` — evaluated **after** `check_permission` and before the handler step, so a caller `check_permission` refuses never observes it and a request that also has no runnable body is `permission_denied`, not `501` (§6.5; 0.8.3.13). This applies to every entity-native handler, to every handler whose grant is present and invalid, and to every compiled handler with a grant scope: such a grant is never passed over. **A compiled handler whose `requested_scope` and `internal_scope` are each absent or empty and whose grant is absent admits nothing and is dispatched with no authority of its own** (§6.8 item 1, 0.8.3.27; the grant-scope condition 0.8.3.29). **The pre-authorized connect path is the one exception** (§4.2, §6.5 — it runs neither `check_permission` nor grant resolution); its grant, where its grant scope is not empty, is still installed at initialization (§6.9) (0.8.3.14). **§6.8 is the normative home for the refusal, §6.5 for its order and §3.3's 403 row for the code; this row is a restatement of all three (0.8.3.6; 0.8.3.13).**
- Handler index at `system/handler/*` with `system/handler/interface` entities (§6.2)
- `system/handler/interface` type recognition (§3.7)
- Type index at `system/type/*` (§7.5)
- Tree listing entry filtering against §6.8 row 1's two authorities (§6.3) — listing entries for paths that the caller's capability or the handler's serve bound does not cover MUST be omitted (`check_caller_path`; 0.8.3.1 — this row read *against request capability*, the single-authority form; ceiling 0.8.3.2). **§6.3's `Listing filter` paragraph is the normative home and this row is a restatement; §6.8 owns the discriminator it was widened to match (0.8.2.32).**
- **`system/tree:put` admission** (§6.3, §1.8 item 1) — the submitted `entity` is structurally admitted as a `core/entity` **before** its hash is checked: a non-map, an absent / empty / non-string `type`, an absent `data`, or an absent / mis-sized `content_hash` emits **400 `invalid_request`** — the width checked only against a code the peer runs, a code it does not run being **400 `unsupported_content_hash_format`** at any width (0.8.3.27), and a `content_hash` that does not decode being `400 invalid_request` whatever its code (0.8.3.42); a well-formed entity whose carried hash disagrees with `content_hash({type, data})` emits **400 `hash_mismatch`**; the CAS-precondition loss is the distinct **409 `hash_mismatch`** (`EXTENSION-TREE.md` Appendix A). A peer MUST NOT compute a missing `content_hash` on the submitter's behalf — that is the SDK's construction step (`SDK-OPERATIONS.md` §3.2), not a peer-side authoring arm. Drivable over the wire; the discriminating input for the ordering carries **both** faults at once (0.8.2.11) **§6.3's `put` admission block is the normative home and this row is a restatement (0.8.2.32).**
- Validate total hash byte length matches format code (§1.2), checked only against a code the peer runs (§6.3 `put` step 1; 0.8.3.27): a reserved code at a width other than the §1.2 table's (`0x02` carried at the length of a different code) → `400 unsupported_content_hash_format`, and a `content_hash` of the format byte alone (`h'00'`, or a reserved code such as `h'02'`) → `400 invalid_request`, each with no `request` on a frame; an `included` key under a format the responder does not run → `400 unsupported_content_hash_format`, no `request`
- Refuse a **Reserved** `content_hash_format` or `key_type` code in an address — a hash, a key, a `peer_id` — with the table's unsupported code, and never emit or advertise one; a reserved identifier in a received hello's offer list does not intersect and is not refused; an *address* is a value the protocol dispatches on or dereferences, so an opaque `system/hash` in application `data` is refused only where something resolves it, and a value only compared with an expected one and dropped when it does not match — a candidate signature's `target` and `signer` — is not resolved (0.8.3.42); a `peer_id` whose `hash_type` is unallocated or unimplemented is **400 `unsupported_key_type`** — at a `peer_id` field (§1.5 *Where this binds*) (0.8.3.16). **§1.2's `Status` paragraph is the normative home and this row is a restatement (0.8.3.8; 0.8.3.12; 0.8.3.16).**
- Path validation (§1.4) — no control characters (U+0000–U+001F, U+007F), no empty segments. The absolute form is §1.4's normal form and passes (§5.4; 0.8.3.42)
- Dispatch routing (§1.4) — reject an inbound EXECUTE targeting a non-self peer_id with **400 `invalid_request`** (0.8.2.2 names the code; the status was already pinned). The refusal runs at canonicalization, **before** handler resolution and before `check_permission` (§6.5's address gate, ahead of `verify_request`), so it is pre-authorization: it MUST NOT be reported as `404 handler_not_found` (§6.2) or `403 capability_denied`, and MUST NOT be reached by resolving a local handler for the foreign path and letting §5.2 decide. Enumerated in the §5.2a pre-dispatch row; driven by `dispatch_inbound_foreign_namespace_refused` **§1.4's `Inbound dispatch (wire listener)` is the normative home and this row is a restatement (0.8.2.32).**
- **Unimplemented operation on a registered handler** (§3.3 501 row, §6.2) — dispatching an operation absent from a registered handler's manifest, **or to a handler that resolves with no runnable body (§6.1, 0.8.3.6)**, emits **501 `unsupported_operation`**. The code slot at 501 carries no synonym **of this row**: `unknown_operation`, `not_implemented`, `not_supported` and `not_available` are all non-conformant spellings of it (0.8.2.7). Distinct from 404, where no handler is registered, and from 403, where the caller's authority is the failing input — **and where both are true, 403 wins, because `check_permission` runs first (§6.5, §6.7; 0.8.2.30); likewise a handler whose own grant is missing or invalid answers `403 permission_denied` before this row is reached (§6.5; 0.8.3.13). A check set MUST drive this row with a grant that COVERS the probed operation**, or it measures the ordering instead of the row and scores a conformant peer against a requirement it does not name. **A domain code defined for a different failure that also answers 501 is not a synonym and is not blacklisted (0.8.2.8)** — `unsupported_mode` (`EXTENSION-REGISTRY` §6a.9.2, live registration under a stored but unenforceable `domain-control` policy) is the worked case: the handler is registered and the operation *is* implemented, so it is not this row at all. The test is the failure named, never the status shared **§3.3's 501 row is the normative home and this row is a restatement; §6.2's statement is itself a restatement of §3.3 and says so (0.8.2.32).**
- **No handler at the dispatch path** (§3.3 404 row, §6.2) — dispatching to a path with no registered handler, **on a path targeting the local peer**, emits **404 `handler_not_found`** (0.8.2.7). A 404 raised inside a registered handler for an absent entity, binding or hash is a domain outcome and is not this row; a path targeting a foreign namespace is refused earlier with **400 `invalid_request`** (§5.2a) **§6.2 is the normative home and this row is a restatement; §3.3's 404 row is itself a restatement of §6.2 and says so — the two codes point OPPOSITE ways between these sections (0.8.2.32).**
- Pre-establishment admission (§4.2) — what a responder answers before establishment, and how every other frame ends the session.
- Protocol negotiation (§4.5) — a declaration whose non-empty `protocols` set does not intersect the responder's emits **400 `incompatible_protocol`**; `protocols` **absent or empty** emits **400 `invalid_request`**. The identifiers intersected are §8.4's. **§4.5 is the normative home for the negotiation and §4.7 for the codes; this row is a restatement of both.**
- **`hash_formats` negotiation (§4.5; 0.8.3.31)** — an empty `hash_formats` intersection MUST be rejected with **`400 incompatible_hash_format`**. Binds every peer, single-format included: the rejection is required, the multi-format *support* is not. **§4.5 is the normative home and this row is a restatement.**
- **`key_types` mutual verifiability (§4.5; 0.8.3.31)** — the responder MUST reject `authenticate` with **`400 unsupported_key_type`** when either peer's own identity `key_type` is absent from the other's advertised `key_types` set: its own absent from the initiator's, or the initiator's absent from its own (§4.6 step 0; both halves 0.8.3.42). **§4.5 is the normative home and this row is a restatement.**
- **Authoring under the active `content_hash_format` (§4.5a items 1, 2; 0.8.3.31)** — wire/identity-surface entities (envelope framing, capabilities minted for the connection, signatures) MUST be content-hashed under the connection's active format, and MUST NOT be authored outside it. Content entities travel self-describing under their home format and are excluded (§4.5a item 2). **§4.5a is the normative home and this row is a restatement.**
- **Received-identity references are not re-derived (§4.5a item 4; 0.8.3.31)** — a peer MUST NOT re-derive a received identity's `content_hash` under a different format to construct a reference to that identity. One derivation function, not two (§1.8, §5.2, §5.3). **§4.5a is the normative home and this row is a restatement.**
- Connect operation validity (§4.7) — a second `authenticate` on an established session emits **409 `connection_already_established`**; a well-formed operation the responder does not implement emits **501 `unsupported_operation`** on an established session, and before establishment as §4.2 says. The response precedes any close the responder chooses, and a refusal on an established session ends nothing (0.8.3.42). **§4.7 is the normative home and this row is a restatement.**
- Connect refusal order (§4.7) — an input failing more than one row is refused by the first in pre-admission · member types (step 1a, 0.8.3.29) · operation · session state · structure, which refuses `author`, `capability`, `audience` and `expires_at` on a connect EXECUTE (0.8.3.29) · `protocols` · `hash_formats` · key types, then §4.6's steps 1–3 in order; an operation refused by state has the fields of its parameters not evaluated; the responder's first frame and `authenticate` are authored under ECFv1-SHA-256 (`0x00`). **§4.7 is the normative home and this row is a restatement.**
- `authenticate` step order (§4.6) — for an input failing more than one numbered step, the emitted code is the **lowest-numbered** failing step's. **§4.6 is the normative home and this row is a restatement.**
- Session uniqueness (§4.2) — on an established session a second `authenticate` is **409 `connection_already_established`**, and an implemented keepalive is served. **§4.2 is the normative home and this row is a restatement; the codes are §4.7's.**
- Connect-time authentication (§4.6) — session binding and proof signature (401 `authentication_failed`), and peer_id↔public_key identity binding (401 `identity_mismatch`), a `peer_id` in a form §1.5 does not admit being refused **400 `unsupported_key_type`** before that step (0.8.3.21). **§4.6 is the normative home and this row is a restatement.**
- Auth boundary status (§4.6, §5.2, §8.3) — connect-auth failures emit coded 401 *before* close; request-time `verify_request` DENY maps to 403 (except `unresolvable_grantee` → 401). **§8.3's authentication-boundary paragraph is the normative home and this row is a restatement (0.8.2.32).**
- Connection error-code contract (§4.7) — emit the pinned `result.data.code`/status for each connect failure (clients key off the code). **§4.7 is the normative home and this row is a restatement (0.8.2.32).**
- The initiator authenticates the responder (§4.7, 0.8.3.26) — on the responder's first frame the initiator runs §4.7's checks in order and ends the session with no byte on any failure; a discovery dial sends nothing until its caller accepts the received `peer_id`. **§4.7 is the normative home and this row is a restatement.**
- Auth field requirement (§5.1) — author and capability required on all authenticated EXECUTE
- Revocation at every link (§5.1, 0.8.3.26) — `is_revoked` walks every link and reads only markers; a renewal never implies revocation, and a handshake mint revokes the token it replaces (§4.2, 0.8.3.38); `revoke` writes the marker, its resource is the marker path, it is authorized on that path whatever `EXECUTE.resource` carries (§6.2, `check_grant_covers`; 0.8.3.42), and a refusal is `403 capability_denied`. **§5.1 is the normative home and this row is a restatement.**
- One validity predicate (§5.5, 0.8.3.26) — `start − S ≤ now < end + S` with `start < end`; `403 capability_not_yet_valid` / `403 capability_expired`; §5.7's delegate-lifetime rule, a `created_at` later than `now + S` being `capability_not_yet_valid` whatever `not_before`, emitted at validity's step (0.8.3.42). **§5.5 is the normative home and this row is a restatement.**
- Restrictions fail closed (§2.10, §5.6, §5.7, 0.8.3.26) — an unknown `delegation_caveats` key denies the link, and so does a `delegation_caveats` that is not a map or a defined caveat not of its declared type (0.8.3.42); an undeclared `constraints` key makes that grant entry unreadable for the target handler, at every function that decides from a grant entry for a handler, `check_grant_covers` included (0.8.3.42).
- Mints at a caller's request (§6.2, 0.8.3.26) — `request`, `register`, `configure` and every extension mint bounded by the caller's presented capability in scope, time and revocation, the last recorded as `minted_under`; **scope reads each side in its own frame** — what is minted in the minting peer's frame, the presented capability's resources in its granter's, handlers and the `peers` default locally on both sides (§5.5a surface 4, 0.8.3.32; this row corrected 0.8.3.33). A peer reading both sides locally, or both in the caller's frame, admits a mint wider than anything in the caller's chain; a presented capability any link of which carries `minted_under` → **403 `capability_denied`** (§5.2 step 3, 0.8.3.27); no default grant for any handler, and none at all for a compiled handler the peer installs itself with an empty grant scope (0.8.3.27). `configure` is authorized on the entry it writes, `policy/{peer_pattern}`, after classification and before the subset bound (§6.2; 0.8.3.42); `register` reads `requested_scope` from the request and installs at the resource's pattern, a differing `manifest.pattern` being `400 manifest_pattern_mismatch` (§3.12, §6.2; 0.8.3.42); a dispatched handler's grant carrying `minted_under` is checked for the chain it names (§6.8 item 5; 0.8.3.42). **§6.2 is the normative home and this row is a restatement.**
- **`keep` answers *held* only at a path the caller may read (§6.2 *the signature handler*, 0.8.3.32; rowed 0.8.3.33).** For a remote caller the dispatcher's scope check runs first; the effective targets of `resource` are exactly one concrete path P; `signature.signer` is the request's `author` and P is not under a `system/signature/` path, else **400 `invalid_params`**; a `system/tree:get` of P by this caller would pass `check_caller_path` (§6.3), else **403 `capability_denied`**; the entity bound at P is the one `target` names, else **404 `target_not_held`**. A signature pointer is never a held location for a remote caller. **§6.2 is the normative home and this row is a restatement.**
- Carrying persists nothing (§6.5, 0.8.3.26) — being carried in `included` stores nothing, and a signature persists only as the effect of a party that needs it later (0.8.3.31); a resolution that fails in the request's view refuses. What a signature means is decided by verifying it, never by where it is stored, and nothing is permanent at an invariant pointer (§3.5, 0.8.3.31). **§6.5 is the normative home for carriage and §3.5 for the pointer; this row is a restatement of both.**
- An identity key signs only what its holder decided (§7.3, 0.8.3.26), and one encoding per varint (§7.3).
- Root capability trust (§5.5) — root capability granter must be local peer (or, for a multi-sig root, local peer in `signers` AND signed — §5.5 M6), and the local peer holds the root's issuance record (§5.1, 0.8.3.34)
- **A hash the request names is authority to nothing (§6.8, 0.8.3.35).** A principal that names a hash it was never given and cannot read, at every operation that takes one, gets the answer a hash not held gets, byte-identical and at the same step, and gains no binding, no bytes and no answer. Where a hash not held would reach a substitute source, an unauthorized request for one the peer does not hold reaches none: observed at the source, not at the caller. **§6.8 is the normative home and this row is a restatement.**
- **Issuance records and the restart rule (§5.1, §5.5; 0.8.3.34).** A check set drives:
  - a root presented with no record is refused `403 capability_denied`;
  - a root with a marker is refused `403 capability_revoked`, with its record re-bound and with its record dropped, including when the request is also out of the root's scope (the two-condition row);
  - an expired root is refused `403 capability_expired`, with its record held and with it dropped;
  - a root out of scope is refused with scope's code, with its record held and with it dropped;
  - a restart that keeps the key and loses the tree refuses every root issued before it, and every child delegated from one before it, also after the same holder has been issued a root again;
  - a peer presenting its own handler grant to itself is admitted;
  - a root the peer's key signed outside any operation of the peer is refused until its record is written, then admitted;
  - a failed record write fails the mint and delivers nothing;
  - a Phase 1 consumer's halt answers `207` with the binding present.
  **§5.1 and §5.5 are the normative homes and this row is a restatement.**
- Multi-signature granter verification (§3.6, §5.5) — when a cap's `granter` is a `system/capability/multi-granter`: enforce M3 validity (root-only, N≥2, no dup signers, K∈[2,N]) before signature; verify K-of-N signatures from the `signers` set; normalize M3 violations to `403 capability_denied`. Single-sig caps verify identically.
- **Pre-admission refusal emission** (§4.11, 0.8.2.25) — every refusal of an inbound frame *before it becomes an admitted request* puts a **coded, signed EXECUTE_RESPONSE** on the wire — on a session, and before establishment to the frame §4.2 answers (§4.2 governs every other); never in answer to a frame whose root is an EXECUTE_RESPONSE, which is discarded and counted (0.8.3.27) — naming the envelope by `request` where §3.3 establishes the name, and otherwise with no `request`, which ends nothing at the caller (0.8.3.27); best-effort where the frame did not decode; the close is optional. **A silent drop and a bare close are each non-conformant, separately.** Drivable arms, each carrying its own cause's code: (1a) **framing, whole but undecodable** — length prefix complete, contents un-parseable → `400 invalid_request`, close optional; (1b) **framing, truncated** — length prefix never completes, the transport ending mid-frame (a frame cut by a `CLOSE` is §4.0's malformed message: no byte; 0.8.3.42) → `400 invalid_request` best-effort, **close forced** (0.8.2.26); (2) **wrong root type** — neither EXECUTE nor EXECUTE_RESPONSE, other than the responder's first frame (§3.3, §4.1) → `400 invalid_request`; (3) **oversize** (§4.10(a)) → `413 payload_too_large`; (3a) **nested past the declared depth bound** (§4.10(d), 0.8.3.24) → `400 invalid_request`, and a following request on the same peer succeeds — every arm but (5) driven on an established session, and (5) before establishment, on the `authenticate` §4.2 answers; (4) **content-claim refusals**, each with its cause's code, in §4.11's cause-major order (0.8.3.29) — (4a) and (4b) are `400 hash_mismatch`, enumerated separately because a check can drive each on its own (0.8.2.28): **(4a) resolution integrity** — an `included` entry whose key does not bind the entity under it, referenced or not (§5.2a, §1.8; 0.8.3.27); **(4b) root self-consistency** — the root's own `content_hash` is not that of its `{type, data}` (§1.8 item 1, §6.5); (4c) **the wrapper is not closed** — an extra key in the envelope map, the root's entity map or an `included` entity's map, or an `included` that is null or has no entries (§3.1; null, 0.8.3.42) → `400 invalid_request`, no `request` (0.8.3.27); (4d) **a root or `included` value that is not an entity**, or a `content_hash` or `included` key that does not decode (a hash in `params` is judged where its operation reads it, and named) → `400 invalid_request`, no `request`; a `content_hash` or `included` key under a format the responder does not run, at any width → `400 unsupported_content_hash_format`, no `request` (§6.3 `put` step 1; 0.8.3.27), unless another hash in the frame is malformed, which makes the cause `400 invalid_request` (§4.11, 0.8.3.29); (5) **connect-auth** (§4.6) → coded `401` before close; (5a) **non-canonical ECF** — bytes that are RFC 8949 well-formed and not canonical (0.8.3.24), a CBOR tag in a data-field position being one member (`ENTITY-CBOR-ENCODING` §6.3, §9.2; §4.7's class row) → `400 non_canonical_ecf` (0.8.2.26; widened from the tag-policy member to the class 0.8.2.27). ⭐ **Arm (6) cannot be inferred from the others and MUST be driven on its own**: a pre-admission refusal arriving on a **multiplexed** connection while an admitted request is in flight MUST NOT cost that request its response (§4.9(c)) — **and it binds only the arms whose frame was consumed whole, never (1b)**, whose stream has no next boundary for that response to travel in (0.8.2.26), and never (5), which arises only before establishment, where no request has been admitted. ⛔ **§4.11's cause table assigns codes and does not define the class (0.8.2.26)**: a refusal before admission carries the frame obligation whether or not its cause has a row. *(0.8.2.25 — this row read "close connection on messages that are neither EXECUTE nor EXECUTE_RESPONSE", so the inventory asserted the bare close that §4.6 and §5.2a each independently forbid. A requirement that gates the defect is worse than an absent one.)* **§4.11 is the normative home and this row is a restatement (0.8.2.32).**
- Pattern canonicalization (§5.4) — canonicalize both path and pattern before calling matches_pattern
- **Behavioral presence of `register` / `unregister` on the handlers handler** (§6.2 five-write contract, §6.13(a)) — a `501 unsupported_operation` response on these operations from a peer claiming `--profile core` is non-conformant; the five normative writes (manifest, types, grant, grant-signature at `system/signature/{grant_hash}`, interface) MUST execute for a `register` at a caller's request (v7.74 §6.13(a)); a compiled handler the peer installs itself with an empty grant scope receives no grant (§6.2, 0.8.3.27); `unregister` unbinds the manifest, the interface and the grant and removes no signature (§6.2, 0.8.3.26). **§6.13(a) is the normative home and this row is a restatement; the five writes are §6.2's (0.8.2.32).**
- **Handler-reachable outbound dispatch closure** (§6.13(b)) — the runtime exposes to handlers a path to initiate cross-peer EXECUTE dispatch routed through the §6.11 transport reentry contract; the mechanism is impl-private. A peer that stubs the outbound seam ("we don't ship handlers that originate") is non-conformant (v7.74 §6.13(b)). **§6.13(b) is the normative home and this row is a restatement (0.8.2.32).**
- **Emit pathway live with normative event shape** (§6.10, §6.13(c)) — tree writes produce tree-change events with the field inventory `{event_type, path, new_hash, previous_hash, context}` and the `event_type` derivation pinned in §6.10; bind-to-`system/deletion-marker` fires `"modified"`, NOT `"deleted"` (v7.74 §6.13(c) / B2 ruling). **§6.10 is the normative home for the event shape and §6.13(c) for the presence obligation; this row is a restatement of both (0.8.2.32).**
- **Peer-owner capability at L0** (§6.9a) — at peer-init, the peer materializes operable owner authority over `/{peer_id}/*` as a root capability (artifact shape per §6.9a.0 — detached-signature or tree-as-trust-root; BOTH floor-conformant), stored at `system/capability/policy/{self_identity_hash_hex}` (hex form per v7.64 §2.1). A peer that ships without this entry (relying instead on hardcoded `initialGrants()` / `openGrants()` fork logic) is non-conformant; a declared `default → *` entry is a wide policy and does not take the place of this one (0.8.3.31). **Conformance scope is peer-as-shipped** (§6.9a.3); SDK binding-layer materialization counts (v7.74 Phase 2 §6.9a). **§6.9a is the normative home and this row is a restatement (0.8.2.32).**
- **Policy-derived authenticate grant** (§6.9a / §6.9a.2) — the §4.6 authenticate response carries an `included` map containing the grant derived from the seed-policy lookup for the authenticated identity (UNION'd with the §4.4 discovery floor per v7.62 §8), per the v7.64 dual-form discipline (hex → Base58 → default resolution); hardcoded `initialGrants()` / `openGrants()` fork logic is non-conformant (v7.74 Phase 2 §6.9a). **§6.9a.2 is the normative home and this row is a restatement (0.8.2.32).**
- **Store-safety under concurrent dispatch** (§4.8) — the content store and tree index MUST be safe under concurrent access from per-request dispatch; an unsynchronized store that data-races under concurrent dispatch is non-conformant (a data race is a crash). Mechanism impl-defined; single-threaded/cooperative-async runtimes satisfy it trivially (v7.75 §4.8). **§4.8 is the normative home and this row is a restatement (0.8.2.32).**
- **Resilience floor under sustained load** (§4.9) — under sustained concurrent load and connection churn a peer MUST stay responsive (no deadlock/livelock), bound its resource use (no per-request/per-connection leak), **deliver-or-signal (never silently drop an admitted request)**, not crash, and recover when load subsides. Outcome contract (mechanism unconstrained), gated by GUIDE-CONFORMANCE §7b T2.1/T2.2 via the `concurrency` category (v7.75 §4.9). **§4.9 is the normative home and this row is a restatement (0.8.2.32).**
- **Resource-bounds enforcement** (§4.10) — the peer MUST enforce a finite maximum inbound envelope/payload size (reject over-limit with `413 payload_too_large`), a finite maximum capability-chain depth (reject with `400 chain_depth_exceeded` — non-authz status), a finite maximum received nesting depth at or before every walk of the received bytes (reject with `400 invalid_request` — §4.10(d), 0.8.3.24) — the size and depth refusals coded on an established session, and before establishment as §4.2 says — and the pre-authentication bounds — unauthenticated sessions, time to the first `authenticate` (§4.10(f)), bytes before establishment counting the channel binding's own exchange, and handshakes begun per second — each finite and declared, closing with no byte past each except `connect:renew` past (h), refused `429 rate_limited` (§4.10(h)) (§4.10(e)–(h), 0.8.3.26; 0.8.3.27; the exception 0.8.3.42), and a dialer's establishment, every transport profile it tries and resolving the counterpart's address included, finite and declared, every dispatch waiting on it failing with it and answering as its own dial would have (§4.10(i), 0.8.3.42), rejecting over-limit input cleanly while continuing to serve. Limit *values* are impl/deployment-defined with safe defaults (recommended 16 MiB / 64 / 64 / 10 s / 64 KiB / 10 s, non-normative); *enforcement* is the floor. Gated by the validate-peer `resource_bounds` category. Connection admission (§4.10(c)) is a SHOULD with an external-layer carve-out, not part of this MUST (v7.75 §4.10). **§4.10 is the normative home and this row is a restatement (0.8.2.32).**

### 9.2 SHOULD Implement

- A negative cache of revocation state, if kept, is invalidated synchronously by every marker write (§5.1).
- Revocation checking in `verify_request` is a MUST (§5.1, §5.2 step 4); this SHOULD list carries no opt-out (0.8.3.26).
- `check_grant_covers` helper (§5.2) — implementations SHOULD expose this alongside `check_permission` and `check_path_permission` so extensions have a canonical grant-probe primitive for pre-flight checks.
- `budget_consumed` field on EXECUTE_RESPONSE (§3.3) — implementations in trusted peer groups SHOULD include this metadata for cross-peer budget coordination. Implementations outside trusted groups MAY omit it.
- **Connection / handshake admission (§4.10(c); 0.8.3.31)** — a peer SHOULD bound concurrent connections and refuse over-bound connections cleanly (`503 too_many_connections` or a connection close). A peer MAY rely on an external admission layer rather than self-limiting; the `resource_bounds` gate scores this as a non-failing WARN. **§4.10(c) is the normative home and this row is a restatement.**
- Type system Level 1
- Bounds defaults when EXECUTE arrives without bounds
- Tree listing pagination
- Tree extension (EXTENSION-TREE.md) — bulk operations, non-default trees, view trees for structural capability enforcement
- Operational state types (§3.13) — populate `system/transport/*`, `system/config/*`, `system/peer/status/*`, `system/peer/alias/*`, `system/connection/{peer_id}/{session}` entities for entity-native self-description and subscribability. Include operational state types in bootstrap type index.

### 9.3 MAY Implement

- Type system Level 2 (validation)
- Additional hash formats beyond SHA-256 — the **Validated** and **Allocated** rows of §1.2 (never a Reserved one). **§1.2's `Status` paragraph is the normative home and this row is a restatement (0.8.3.9).**
- Additional key types beyond Ed25519 — the **Validated** and **Allocated** rows of §1.5 (never a Reserved one), verified only once §7.3 states the key type's exact verification (0.8.3.31). **§1.2's `Status` paragraph is the normative home and this row is a restatement (0.8.3.9).**
- Capability resource_limits enforcement
- The `tls13` channel binding (`ENTITY-CHANNEL-TLS13.md`) and the `plain` channel binding (`ENTITY-CHANNEL-PLAIN.md`) — a peer that implements either implements its document whole, as each document's Conformance section states (`ENTITY-CHANNEL-TLS13.md` §6, `ENTITY-CHANNEL-PLAIN.md` §7; 0.8.3.42)
- Visited list strict policy (cycle detection)
- System extensions (inbox, subscription, content, tree extended operations)
- Standard library handlers (files, processes, shell)
- User-defined extensions and handlers

### 9.4 Implementation-Defined

- Conformance-profile claim mechanism (§9.0) — how a peer signals `core` vs `full` to a conformance oracle: runtime flag, manifest entity, out-of-band, operator config. The publication shape is the spec contract; the claim mechanism is oracle-defined.
- Storage backend
- Dispatch index maintenance strategy (§6.6) — implementations MAY use an in-memory dispatch index for performance; the tree walk semantics are normative, the index mechanism is implementation-defined
- Bootstrap initialization order (§6.9) — the observable state after initialization is normative, the initialization sequence is implementation-defined
- Remote capability management (§6.8) — how the peer stores and selects grants received from remote peers for outbound requests
- Handler execution context representation and sub-request dispatch mechanism (§6.8) — the spec defines what information is available to handlers; implementations choose how to expose it and what convenience mechanisms to provide
- Concurrent request handling
- Connection pooling
- Caching strategies
- Bounds default values
- Visited list enforcement policy
- Request ID format
- Duplicate in-flight `request_id` handling — a duplicate while the first is in flight on the same session (0.8.3.42). A request that repeats one already answered is never refused for repeating (§4.2a)

### 9.5 Core Type Floor Manifest (v7.72)

A peer claiming **`--profile core`** (§9.0) MUST publish exactly the following 54 types at `system/type/*` and SHOULD NOT publish any others. Types are listed by their canonical name; the entity shape is defined in the cited section of this spec.

**Primitives (8)** — §2.4:
```
primitive/any              primitive/bool             primitive/bytes
primitive/float            primitive/int              primitive/null
primitive/string           primitive/uint
```

**Structural roots / envelopes (5)** — §1.1, §3.1:
```
entity                     core/entity                core/envelope
system/envelope            system/protocol/envelope
```

**Identity / hash / signature (4)** — §1.2, §1.5, §3.5:
```
system/hash                system/peer
system/peer-id             system/signature
```

**Protocol surface (7)** — §3.1, §3.2, §3.3, §3.8:
```
system/protocol/connect/authenticate    system/protocol/connect/hello
system/protocol/connect/session-proof   system/protocol/error
system/protocol/execute                 system/protocol/execute/response
system/protocol/resource-target
```

**Capability (12)** — §3.6, §6.2:
```
system/capability/grant                 system/capability/grant-entry
system/capability/id-scope              system/capability/path-scope
system/capability/request               system/capability/revocation
system/capability/revoke-request        system/capability/delegate-request
system/capability/delegation-caveats    system/capability/policy-entry
system/capability/token                 system/capability/multi-granter
```

**Handler machinery (6)** — §3.7, §3.12, §6.1:
```
system/handler                          system/handler/interface
system/handler/manifest                 system/handler/operation-spec
system/handler/register-request         system/handler/register-result
```

**Tree (5)** — §3.9, §6.3:
```
system/tree/get-request                 system/tree/put-request
system/tree/listing                     system/tree/listing-entry
system/tree/path
```

**Type-system bootstrap (3)** — §2.1, §2.2, §2.7:
```
system/type                             system/type/field-spec
system/type/name
```

**Operational (4)** — §1.2a, §3.11, §3.13:
```
system/bounds                           system/resource-limits
system/delivery-spec                    system/deletion-marker
```

**Total: 54 types.**

**Blurry-edge rulings (v7.72 §3.2):**

- `system/delivery-spec` is **CORE** — referenced by `system/protocol/execute`'s `ExecuteData` shape. Subscription/continuation extensions also reference it; that does not move it out of core.
- `system/capability/{delegate-request, revoke-request, policy-entry}` are **CORE** — the capability handler is core (§6.2: *Implementations MUST provide the tree, handlers, connection, and capability handlers*), its `delegate`/`revoke`/`configure` operations are core, and the operation-input types are the operation contract.
- `system/deletion-marker` is **CORE** — deletion is core (§1.2a; ENTITY-NATIVE-TYPE-SYSTEM.md §4.9). Format-relative behavior per v7.70 §1.2 erratum.

**Full-peer publication.** A peer claiming `--profile full` publishes the 54 types above plus the types of each installed extension, per each extension's own type list. A peer that registers every extension type alongside core in one registration function is conformant for `--profile full`. A deployment shipping `--profile core` either registers only the 54 or runs with no extensions installed (publication is what matters; absence of extension handlers under §9.0 means absence of their types under the contract).

**Oracle scoring.** Under `--profile core`, `type_system` matches the 54; any type outside the floor is matched-if-present, not-a-FAIL-if-absent.

**Publication semantics.** "Publish" means **tree-bound `system/type` entities at `system/type/{name}`**, visible via `system/tree:get`. The `system/type` *handler* (§6.2) provides the `validate` operation on top of the published entities and is SHOULD-implement per §9.2; the publication contract itself does not depend on the handler being installed. Type entities are bound during handler registration per §6.2 `process_registration` step 3 ("installs associated types at `system/type/{type_name}`"); a core peer that ships only the four MUST-implement handlers (`system/tree`, `system/handler`, `system/capability`, `system/protocol/connect`) still publishes the 54 core type entities at their `system/type/*` paths because the bootstrap handlers' `register` calls bind them — independent of whether the `system/type` handler is installed.

### 9.5a Core Tree Operations Vector Set (v7.72)

A peer claiming **`--profile core`** MUST pass the following tree-operations vectors. These are normative for the core profile; the validate-peer reference oracle exposes them under `tree_operations` when `--profile core` is active.

| Vector | Asserts | Reference |
|---|---|---|
| `CORE-TREE-PUT-1` | `system/tree:put` on a fresh path returns 200; subsequent `system/tree:get` returns the put entity (byte-identical). | §6.3 |
| `CORE-TREE-PUT-CAS-1` | A `system/tree:put` write with `expected_hash` = `ZERO_HASH` (§1.2; the §3.9 CAS-create marker, v7.50): on a bound path → 409 `hash_mismatch`; on an unbound path → 200 (CAS-create). | §3.9, v7.50 |
| `CORE-TREE-PUT-CAS-2` | `system/tree:put` with a well-formed `expected_hash` other than `ZERO_HASH` (§1.2) matching the current binding → 200; non-matching → 409 `hash_mismatch`. | §3.9 |
| `CORE-TREE-DELETE-1` | `system/tree:put` of `system/deletion-marker` at a bound path → 200; subsequent `get` returns the marker (not the prior entity); listing omits the path under the §6.3 filter convention. | §1.2a, ENTITY-NATIVE-TYPE-SYSTEM.md §4.9 |
| `CORE-TREE-LISTING-1` | `system/tree:get` on a prefix path returns a `system/tree/listing` entity whose `entries` enumerate exactly the bound paths under the prefix that `check_caller_path` admits: the caller's capability, with the tree handler's serve bound as the ceiling (§6.3 *Listing filter*, §6.8 row 1); listing entries for paths it does not admit are omitted (0.8.3.42). | §6.3, §9.1 |
| `CORE-TREE-PATH-FLEX-1` | Path validation per §1.4: reject a control character — null byte, `a\x01b`, `a\x7fb` — at admission and at a tree write (400 `invalid_path`), and accept `a\u0085b` and `a b` (0.8.3.30); reject `./` and `../` (400 `invalid_path` **at §6.5 admission** — 0.8.2.20 moved the diagnostic there; `canonicalize` is total and yields `NEVER_MATCH`; one answer, 0.8.3.29); accept multi-segment paths and Unicode segments; the existing `path_reject_empty_segment` pin is part of this vector. | §1.4, §5.4 |
| `CORE-RESOURCE-EFFECTIVE-1` | **The subject is the effective set (§5.2, §3.3 — 0.8.2.20).** Five arms, and the first three are security vectors: **(a)** `targets:[P] exclude:[P]`, `P` outside the caller's grant → **400 `path_required`**; **(b)** `targets:[P,Q] exclude:[P]`, `Q` in-grant, `P` not → proceed **on `Q`** — **decided by a witness field, never by the status**, since both answers are `200` and only the returned entity identifies which target was read (`GUIDE-CONFORMANCE` §2.4c); **(c)** the antecedent control: same `P`, **no** `exclude` → **403 `capability_denied`**; **(d)** two targets, no exclusion → **400 `ambiguous_resource`**; **(e)** a single pattern target on a resource-requiring op → **400 `malformed_resource`**. ⚠ **The target peer MUST be running under a grant that does not cover `P`** — under an open seed policy nothing is out of grant and this composition has nothing to bypass, so a run in that configuration reports the guard holding for a reason unrelated to the guard. | §3.3, §5.2, §6.3 |
| `CORE-EXCLUDE-UNMATCHABLE-1` | ⭐ **The sentinel's fail-OPEN direction (§5.2, §5.4 — 0.8.2.21). Wire-observable, and it is a security vector.** Mint a capability with `resources: {include: ["/*/*"], exclude: ["*/secret"]}` and request `/{peer}/secret` → **MUST deny**. A peer on the `0.8.2.20` rule **allows** it, because `*/`-leading canonicalizes to `NEVER_MATCH` and an exclude that matches nothing carves out nothing. **The discriminating control is a well-formed `exclude: ["/*/secret"]` beside it** — without that arm the row cannot tell a working exclusion from a peer that denies everything. Second arm: minting or delegating such a capability **MUST be refused** (`400 invalid_path`). | §5.2, §5.4, §6.2 |
| `CORE-PARAMS-PATH-TOTAL-1` | ⭐ **A malformed path carried by `params` (§5.4 — 0.8.2.21).** EXECUTE `system/tree:extract` with a **valid** resource target and `paths: ["\x01x"]` → **MUST answer 4xx and MUST NOT crash the connection task.** **It cannot be a false pass:** a peer that pre-validates only the resource target answers `200` or dies; a peer that validates at the boundary answers `400`. The same shape applies to `:merge`'s `target_prefix`. | §5.4, §6.3 |
| `CORE-CANONICALIZE-TOTAL-1` | **`R11` (§5.4 — 0.8.2.20).** A `*/`-leading pattern in a grant matches nothing and does not error; `matches_pattern` returns false when either operand is `NEVER_MATCH`, **including against a bare `*` or `/*/*` pattern**; `validate_absolute_path` errors on it and **every call site consumes that verdict** — the discriminating arm is a malformed target reaching `check_resource_scope`, which MUST return `false` rather than proceeding on a discarded verdict. | §1.4, §5.4, §5.2 |
| `CORE-PREADMISSION-REFUSAL-1` | ⭐ **A refused frame is answered, not dropped and not bare-closed (§4.11 — 0.8.2.25). Wire-observable; six arms.** **(a1)** a **whole but undecodable** CBOR frame — length prefix complete, contents un-parseable → **`400 invalid_request`** coded frame (contents that decode and are not canonical are §4.11's non-canonical row, `400 non_canonical_ecf`; 0.8.3.23), stream remains synchronized, **the close afterwards is the peer's own choice**; **(a2)** a **truncated** frame — the length prefix never completes, or the declared length exceeds the bytes that arrived, and the transport ends mid-frame (a frame cut by a `CLOSE` is §4.0's malformed message, closed with no byte; 0.8.3.42) → **`400 invalid_request`** best-effort coded frame, **and the close is FORCED, not chosen** (there is no next frame boundary, so continuing to serve the connection is not available); **(b)** a frame whose root entity is a third type → **`400 invalid_request`**; **(c)** an over-`max_payload` envelope → **`413 payload_too_large`** *(this arm was `MAY`-closable before 0.8.2.25)*; **(d)** a mis-keyed `included` entry → **`400 hash_mismatch`**; **(e)** a connect-auth signature failure → coded **`401`** before close. ⛔ **Every arm fails on a silent drop AND on a bare close, and the two MUST be scored separately** — they are different defects with different caller consequences (a drop blocks the caller to its own §6.11(c) deadline; a close is indistinguishable from a network fault). ⭐ **(f)** is the arm nothing else implies, and it binds **only the members whose frame was consumed whole — (a1), (b), (c), (d)**: run one of those on a **multiplexed** connection carrying an admitted in-flight request → **that request still receives its response** (§4.9(c)). ⛔ **(a2) is EXEMPT from (f) and the exemption is structural, not a concession** — a desynchronized stream has no next frame boundary, so the admitted request's response has no frame to travel in, and a check set MUST NOT assert (f) over (a2). ⚠ **A peer answering the right code for the wrong reason passes (a1)–(e) by accident**: `hash_mismatch` on arm (a1) is non-conformant — nothing was hashed. *(0.8.2.26 — arm (a) bundled two frames with opposite dispositions, and arm (f) as written obliged the impossible on the truncated half: a peer reading it literally failed a requirement by being correct.)* Every arm but (e) is driven on an established session; arm (e) before establishment, on the `authenticate` §4.2 answers, since on an established session the same frame is §4.7 step 3's. (f) does not bind (e): before establishment no request has been admitted. | §3.3, §4.6, §4.10(a), §4.11, §5.2a |
| `CORE-RESOURCE-TWO-EMPTIES-1` | **An absent `resource` and a self-excluded one are different requests (§3.3 — 0.8.2.24, scoped 0.8.2.25).** For a **broad-result** resource-optional operation: **(a)** no `resource`, `/`-terminated URI → the operation's absent-case answer, **and the assertion is stated PER RESULT TYPE, because the property is one and its expression is not (0.8.2.26)** — for a **listing or envelope** result (`get`, `extract`) the assertion **MUST be that the result CONTAINS a seeded binding**, since a prefix with nothing under it returns `count: 0`, which a peer that never reached the branch also produces; for a **digest** result (`snapshot`, whose entire payload is one content hash and in which no seeded path can appear at any conformance level) the assertion **MUST be that the absent-case root of a SEEDED prefix DIFFERS from the root of an EMPTY one**. Both drive the same property — *the absent case ranged over content the narrowed case would not have reached* — and both exclude the same failure; **a check set MUST assert the form its result type admits and MUST NOT require the CONTAINS form of an operation that returns a digest.** **(b)** `targets:[P] exclude:[P]` → **`400 path_required`**. For an **optional-filter** operation: **(c)** the same input → the **empty result at 200**, never `path_required`. ⛔ **Arm (c) is DECLARED-NOT-YET-DRIVABLE and has no subject in the corpus (0.8.2.26):** zero operations in any tier declare `OPTIONAL-FILTER`, and under §3.3's undeclared default every undeclared operation is broad-result — so a check set **MUST report (c) as not-applicable with that condition named**, MUST NOT report it as passing, and MUST NOT silently omit it. It becomes drivable when the first operation declares. *(0.8.2.26 — arm (a) was written at the width of `get` and `extract` and was unsatisfiable by a conformant peer at `snapshot`; arm (c) shipped with no member of the class it scores.)* ⛔ **Drive it at EVERY broad-result operation, not only at `get`** — `snapshot` and `extract` return the whole tree and an envelope of every bound entity under it, so they are the wider leaks, and a guard keyed on *"the handler reads the field"* does not reach a handler that falls back to a `params` path. ⚠ **The drive MUST cross a socket.** An in-tree test that builds the handler context directly cannot see a dispatch-boundary narrowing that collapses the two empties before the handler runs — the failure this vector exists for is **dead code behind a green unit test**, and only the wire shows it. **Widen every dimension of the caller's grant except the one under test**, or arm (a) answers `403` at the handlers dimension and says nothing about the empties. | §3.3, §5.2, §5.4, §6.5 |

These vectors are also required reading for any conformance oracle implementing `--profile core` — they are the spec-derived behavioral pins the oracle scores against. EXTENSION-TREE.md §9 operations (`snapshot`, `diff`, `merge`, `extract`, `tracked`) are NOT part of this vector set and are skipped under `--profile core`. **An arm that names one of them is driven only where that operation is installed (0.8.3.42):** under `--profile core`, `CORE-PARAMS-PATH-TOTAL-1` has no subject, and `CORE-RESOURCE-TWO-EMPTIES-1` is driven through `get`.

---

## 10. Related Specifications

| Document | Scope |
|----------|-------|
| ENTITY-CBOR-ENCODING.md | Wire encoding (ECF, deterministic CBOR, framing) |
| EXTENSION-TREE.md | Extended tree operations: snapshots, diffs, merges, extract, non-default trees |
| EXTENSION-INBOX.md | Async inbox delivery (system extension) |
| EXTENSION-CONTINUATION.md | Continuation execution chaining (system extension) |
| EXTENSION-SUBSCRIPTION.md | Change subscriptions via inbox delivery (system extension) |
| EXTENSION-COMPUTE.md | Entity-native computation model (system extension) |
| EXTENSION-CONTENT.md | Content chunking and transfer (system extension) |
| EXTENSION-NETWORK.md | Connection lifecycle, reconnection, subscription restoration (system extension) |
| EXTENSION-TYPE.md | Type constraints and validation operations (planned) |
| MIGRATION-HISTORY.md | Version negotiation and change history (V2 → V3 → V4 → V7) |
