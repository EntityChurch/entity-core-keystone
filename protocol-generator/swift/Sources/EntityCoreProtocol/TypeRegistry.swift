// TypeRegistry.swift — §9.5 Core Type Floor render-from-model (S4, A-SW-009 resolved).
//
// THE RENDER SEAM (the cross-peer ruling — memory: type-registry-render-design):
// a peer renders its `system/type/{name}` entities NATIVELY from an in-code
// declaration (the single source of truth — the FSpec/TypeDef builder below)
// through the byte-green S2 codec — NOT by ingesting reference bytes. The
// resulting content_hash is the S8 drift target (byte-identical to the Go
// reference type-registry vectors). C# `CoreTypeRegistry`, TS `core-type-registry`,
// OCaml `type_defs_data`, Zig `type_defs` all follow this exact shape; Swift
// renders the same 54 floor types as value-type declarations.
//
// SCOPE — core + operational + type-system bootstrap ONLY: the 54 types of the
// §9.5 floor. Extension vocabularies (compute/*, content/*, subscription/*, …)
// are NOT published by a core peer (refined G4 / F17). The oracle's `type_system`
// category matches the 54 floor as a hard FAIL gate and WARNs (matched-if-present)
// on the non-floor types it also probes. Beside the floor, the Signature Handler's two op types
// are published (C DRAFT 7 item 3c; `signatureHandlerTypes`) — the floor stays 54.
//
// OMIT-EMPTY semantics: an absent/false/zero field drops its key, so the rendered
// ECF map is byte-identical to the Go reference encoder. The S2 codec sorts map
// keys canonically (RFC 8949 §4.2.1 / ENTITY-CBOR §2.2), so declaration order
// here is irrelevant to the bytes — only the present key/value set matters.

// MARK: - FSpec — a field spec inside a TypeDef (system/type/field-spec shape)
//
// Exactly one structural carrier is set per field: a `type_ref`, an `array_of`,
// a `map_of`, or a `union_of`. Rendered omit-empty into the field-spec ECF map.

struct FSpec: Sendable {
    var typeRef: String? = nil
    var optional: Bool = false
    var arrayOf: FSpecBox? = nil
    var mapOf: FSpecBox? = nil
    var unionOf: [FSpec]? = nil
    var keyType: String? = nil
    var byteSize: UInt64? = nil

    /// Render this spec to an ECF data map (omit-empty).
    func toData() -> CBORValue {
        var pairs: [(String, CBORValue)] = []
        if let t = typeRef { pairs.append(("type_ref", .text(t))) }
        if optional { pairs.append(("optional", .bool(true))) }
        if let inner = arrayOf { pairs.append(("array_of", inner.value.toData())) }
        if let inner = mapOf { pairs.append(("map_of", inner.value.toData())) }
        if let variants = unionOf {
            pairs.append(("union_of", .array(variants.map { $0.toData() })))
        }
        if let kt = keyType { pairs.append(("key_type", .text(kt))) }
        if let bs = byteSize { pairs.append(("byte_size", .uint(bs))) }
        return .textMap(pairs)
    }
}

/// Indirection box so an `FSpec` can hold a nested `FSpec` (value-type recursion).
/// Immutable (`let value`) → `Sendable`-safe for the static type table.
final class FSpecBox: Sendable {
    let value: FSpec
    init(_ value: FSpec) { self.value = value }
}

// Field-spec builder helpers (mirror Zig fref/opt/sized/farray/fmap).
private func ref(_ typeRef: String) -> FSpec { FSpec(typeRef: typeRef) }
private func opt(_ s: FSpec) -> FSpec { var c = s; c.optional = true; return c }
private func sized(_ s: FSpec, _ n: UInt64) -> FSpec { var c = s; c.byteSize = n; return c }
private func arrayOf(_ elem: FSpec) -> FSpec { FSpec(arrayOf: FSpecBox(elem)) }
private func mapOf(_ value: FSpec, key keyType: String? = nil) -> FSpec {
    FSpec(mapOf: FSpecBox(value), keyType: keyType)
}
private func union(_ variants: [FSpec]) -> FSpec { FSpec(unionOf: variants) }

// MARK: - TypeDef — a core type definition (system/type entity data)

struct TypeDef: Sendable {
    let name: String
    var ext: String? = nil          // "extends"
    var fields: [(String, FSpec)] = []
    var layout: [String] = []
    /// The block writes `fields`, even when empty: a type publishes `fields` exactly as its block
    /// writes it (`-C` Am. 5 row 57; F354: deletion-marker's `"fields": {}`).
    /// BEFORE (until 2026-12-09): an empty fields map was omitted.
    var writesFields: Bool = false

    /// Render the `system/type` data map (omit-empty). Declaration order of fields
    /// is preserved within the `fields` sub-map; the codec re-sorts keys canonically.
    func toData() -> CBORValue {
        var pairs: [(String, CBORValue)] = [("name", .text(name))]
        if let e = ext { pairs.append(("extends", .text(e))) }
        if writesFields || !fields.isEmpty {
            let fieldPairs = fields.map { ($0.0, $0.1.toData()) }
            pairs.append(("fields", .textMap(fieldPairs)))
        }
        if !layout.isEmpty {
            pairs.append(("layout", .array(layout.map { .text($0) })))
        }
        return .textMap(pairs)
    }

    func toEntity() throws(CodecError) -> BuiltEntity {
        try Model.make(type: "system/type", data: toData())
    }
}

public enum TypeRegistry {
    // Reused nested specs (mirror the Zig const sp_* set).
    private static let spString = ref("primitive/string")
    private static let spAny = ref("primitive/any")
    private static let spBytes = ref("primitive/bytes")
    private static let spHash = ref("system/hash")
    private static let spCoreEntity = ref("core/entity")
    private static let spTreePath = ref("system/tree/path")
    private static let spTypeName = ref("system/type/name")
    private static let spGrantEntry = ref("system/capability/grant-entry")
    private static let spFieldSpec = ref("system/type/field-spec")
    private static let spOpSpec = ref("system/handler/operation-spec")
    private static let spListingEntry = ref("system/tree/listing-entry")
    private static let spType = ref("system/type")
    private static let spMultiGranter = ref("system/capability/multi-granter")

    // MARK: the 54 core type definitions
    //
    // Faithful port of the cross-blessed C#/TS/OCaml/Zig registry (byte-identical
    // to the Go oracle vectors). Spec home: §9.5 Core Type Floor Manifest.

    static let allTypes: [TypeDef] = [
        // primitives (8)
        TypeDef(name: "primitive/any"),
        TypeDef(name: "primitive/bool"),
        TypeDef(name: "primitive/bytes"),
        TypeDef(name: "primitive/float"),
        TypeDef(name: "primitive/int"),
        TypeDef(name: "primitive/null"),
        TypeDef(name: "primitive/string"),
        TypeDef(name: "primitive/uint"),

        // structural roots + envelopes (5)
        TypeDef(name: "entity", fields: [
            ("type", ref("primitive/string")),
            ("data", ref("primitive/any")),
        ]),
        TypeDef(name: "core/entity", fields: [
            ("type", ref("primitive/string")),
            ("data", ref("primitive/any")),
            ("content_hash", ref("system/hash")),
        ]),
        TypeDef(name: "core/envelope", fields: [
            ("root", ref("core/entity")),
            ("included", opt(mapOf(spCoreEntity, key: "system/hash"))),
        ]),
        TypeDef(name: "system/envelope", ext: "core/envelope"),
        TypeDef(name: "system/protocol/envelope", ext: "core/envelope"),

        // identity / hash / signature (4)
        TypeDef(name: "system/hash", ext: "primitive/bytes", fields: [
            ("format_code", sized(ref("primitive/uint"), 1)),
            ("digest", ref("primitive/bytes")),
        ], layout: ["format_code", "digest"]),
        // NATIVE §10.1: "`peer_id` is NOT a field on this type [MUST]" (core §3.5); ruled
        // cohort-wrong in arch -27-a §3.2. BEFORE (until 2026-11-27): the descriptor published
        // `peer_id: system/peer-id`, which no identity entity of ours ever carried.
        TypeDef(name: "system/peer", fields: [
            ("key_type", ref("primitive/string")),
            ("public_key", ref("primitive/bytes")),
        ]),
        TypeDef(name: "system/peer-id", ext: "primitive/string"),
        // post-0.8.3.30 C DRAFT 5 item 7a: `algorithm` REMOVED (BEFORE: a fourth field,
        // `algorithm: primitive/string`). Ahead of the corpus — TypeRegistryTests.aheadOfCorpus.
        TypeDef(name: "system/signature", fields: [
            ("signature", ref("primitive/bytes")),
            ("signer", ref("system/hash")),
            ("target", ref("system/hash")),
        ]),

        // protocol surface (7)
        // The three connect types are ENTITY-NATIVE-TYPE-SYSTEM 4.7 §9.2–§9.3 / Appendix B
        // (core 0.8.3.26 §3.8): this peer's own render, not a corpus vector (see
        // TypeRegistryTests.aheadOfCorpus).
        TypeDef(name: "system/protocol/connect/authenticate", fields: [
            ("peer_id", ref("system/peer-id")),
            ("public_key", ref("primitive/bytes")),
            ("key_type", ref("primitive/string")),
            ("protocols", arrayOf(spString)),
            ("timestamp", ref("primitive/uint")),
            ("hash_formats", opt(arrayOf(spString))),
            ("key_types", opt(arrayOf(spString))),
            ("grant", opt(ref("system/capability/grant"))),
            // 0.8.3.40 (`once` leaves the core; TYPE-SYSTEM 4.12 §9.2, §9.3): no `once_max_ms`.
            // It was declared here from K-29-1 AL-7 until 2026-12-01.
        ]),
        TypeDef(name: "system/protocol/connect/hello", fields: [
            ("peer_id", ref("system/peer-id")),
            ("protocols", arrayOf(spString)),
            ("timestamp", ref("primitive/uint")),
            ("hash_formats", opt(arrayOf(spString))),
            ("key_types", opt(arrayOf(spString))),
            ("skew_ms", opt(ref("primitive/uint"))),
            // 0.8.3.40: `once_max_ms` removed, as on `authenticate`.
        ]),
        TypeDef(name: "system/protocol/connect/session-proof", fields: [
            ("role", ref("primitive/string")),
            ("peer_id", ref("system/peer-id")),
            // §3.8 (0.8.3.27) declares `channel` and `declarations` WITHOUT `optional: true`, and
            // every verifier here refuses a proof lacking either (§4.6 step 1, §4.7). Served
            // REQUIRED, as §3.8 declares and as go, haskell and ocaml serve it (K-30 reconciliation,
            // review item R-1): 251c1e50… → 2a6b5a26…. BEFORE: both `opt(...)`, held at the
            // pinned oracle render until go rendered the folded §3.8 (R-3).
            ("channel", ref("primitive/string")),
            ("declarations", ref("system/hash")),
            ("binding", ref("primitive/bytes")),
        ]),
        // Core §3.3's block is `{code, message?}` (arch -26-i R2: an extension's additive fields
        // belong in an instance, not in the core definition). BEFORE (initial release until
        // 2026-11-27): + `rejected_marker` (system/hash, optional), an EXTENSION-CONTINUATION
        // §3.10 instance field this peer never emitted.
        TypeDef(name: "system/protocol/error", fields: [
            ("code", ref("primitive/string")),
            ("message", opt(ref("primitive/string"))),
        ]),
        TypeDef(name: "system/protocol/execute", fields: [
            ("operation", ref("primitive/string")),
            ("params", ref("core/entity")),
            ("request_id", ref("primitive/string")),
            ("uri", ref("system/tree/path")),
            ("author", opt(ref("system/hash"))),
            ("bounds", opt(ref("system/bounds"))),
            ("capability", opt(ref("system/hash"))),
            ("deliver_to", opt(ref("system/delivery-spec"))),
            ("deliver_token", opt(ref("system/hash"))),
            ("resource", opt(ref("system/protocol/resource-target"))),
            // Carried-request §3, §6 (post-0.8.3.26 proposal A, DRAFT 7): the author's signed
            // deadline (ms since the epoch). `once` (primitive/bool, optional) was DELETED at
            // 0.8.3.40, when it left the core, and the EXECUTE type hash moved with it.
            ("expires_at", opt(ref("primitive/uint"))),
            // §3.2 (0.8.3.26): the peer the request is for — REQUIRED with `author`, judged at the
            // address gate, and until K-29-1 AL-7 absent from the served declaration. The type is
            // the candidate oracle's render (`system/peer-id`, optional), not the brief's
            // `primitive/string`: those shapes are the spec's type definitions.
            ("audience", opt(ref("system/peer-id"))),
        ]),
        TypeDef(name: "system/protocol/execute/response", fields: [
            ("request_id", ref("primitive/string")),
            ("result", ref("core/entity")),
            ("status", ref("primitive/uint")),
            // Carried-request §3a (DRAFT 6/7): the NAME of the envelope answered. Optional in
            // the type: a refusal at or before the receive boundary names nothing.
            ("request", opt(ref("system/hash"))),
            // Core §3.3: the type carries the optional field and a peer MAY emit it. This peer
            // emits none, and still publishes the field (arch -27-a §3.2: a published type
            // without it is a different type). BEFORE (until 2026-11-27): absent.
            ("budget_consumed", opt(ref("primitive/uint"))),
        ]),
        TypeDef(name: "system/protocol/resource-target", fields: [
            ("targets", arrayOf(spTreePath)),
            ("exclude", opt(arrayOf(spTreePath))),
        ]),

        // capability (12)
        TypeDef(name: "system/capability/grant", fields: [
            ("token", ref("system/hash")),
        ]),
        TypeDef(name: "system/capability/grant-entry", fields: [
            ("handlers", ref("system/capability/path-scope")),
            ("operations", ref("system/capability/id-scope")),
            ("resources", ref("system/capability/path-scope")),
            ("allowances", opt(mapOf(spAny))),
            ("constraints", opt(mapOf(spAny))),
            ("peers", opt(ref("system/capability/id-scope"))),
        ]),
        TypeDef(name: "system/capability/id-scope", fields: [
            ("include", arrayOf(spString)),
            ("exclude", opt(arrayOf(spString))),
        ]),
        TypeDef(name: "system/capability/path-scope", fields: [
            ("include", arrayOf(spTreePath)),
            ("exclude", opt(arrayOf(spTreePath))),
        ]),
        TypeDef(name: "system/capability/request", fields: [
            ("grants", arrayOf(spGrantEntry)),
            ("ttl_ms", opt(ref("primitive/uint"))),
        ]),
        // The LANDED 0.8.3.25 shape, byte-identical to the corpus (rev-14 M1 round, X1:
        // revision 13 §0.4 withdraws rev 12 S-7's optional `expires_at`).
        TypeDef(name: "system/capability/revocation", fields: [
            ("token", ref("system/hash")),
            ("revoked_at", ref("primitive/uint")),
            ("reason", opt(ref("primitive/string"))),
        ]),
        TypeDef(name: "system/capability/revoke-request", fields: [
            ("token", ref("system/hash")),
            ("reason", opt(ref("primitive/string"))),
        ]),
        TypeDef(name: "system/capability/delegate-request", fields: [
            ("grants", arrayOf(spGrantEntry)),
            ("parent", ref("system/hash")),
            ("ttl_ms", opt(ref("primitive/uint"))),
        ]),
        TypeDef(name: "system/capability/delegation-caveats", fields: [
            ("max_delegation_depth", opt(ref("primitive/uint"))),
            ("max_delegation_ttl", opt(ref("primitive/uint"))),
            ("no_delegation", opt(ref("primitive/bool"))),
        ]),
        // Revision 14 S-15 adds `expires_at` (timestamp, optional) and `parent` (`system/hash`,
        // optional), set by `configure` from the caller's presented capability and absent on
        // an entry the peer writes itself. AHEAD of the harvested corpus, which carries the
        // landed 0.8.3.25 shape; this peer's render is pinned in TypeRegistryTests.
        TypeDef(name: "system/capability/policy-entry", fields: [
            ("grants", arrayOf(spGrantEntry)),
            ("peer_pattern", ref("primitive/string")),
            ("notes", opt(ref("primitive/string"))),
            ("ttl_ms", opt(ref("primitive/uint"))),
            ("expires_at", opt(ref("primitive/uint"))),
            ("minted_under", opt(ref("system/hash"))),  // B C-10: was `parent`
        ]),
        TypeDef(name: "system/capability/token", fields: [
            ("created_at", ref("primitive/uint")),
            ("grantee", ref("system/hash")),
            ("granter", union([spHash, spMultiGranter])),
            ("grants", arrayOf(spGrantEntry)),
            ("delegation_caveats", opt(ref("system/capability/delegation-caveats"))),
            ("expires_at", opt(ref("primitive/uint"))),
            ("not_before", opt(ref("primitive/uint"))),
            ("parent", opt(ref("system/hash"))),
            ("minted_under", opt(ref("system/hash"))),  // B C-10: S-15 rule 3's link
            // 0.8.3.34 (§3.6, §5.1): 16 random bytes on every token minted at runtime.
            ("nonce", opt(ref("primitive/bytes"))),
            ("resource_limits", opt(ref("system/resource-limits"))),
        ]),
        // The landed 0.8.3.25 shape (rev-12 M1 round: rev 6's `audience` is withdrawn).
        TypeDef(name: "system/capability/multi-granter", fields: [
            ("signers", arrayOf(spHash)),
            ("threshold", ref("primitive/uint")),
        ]),

        // handler machinery (6)
        // -E E2a: §3.7's blocks are the home, and a block determines its published entity.
        // BEFORE (until 2026-12-07): both omitted `constraint_keys`, and the manifest extended
        // system/handler/interface with a required `pattern`.
        // core 0.8.4.13 -J (§3.7): + `expression` (system/hash, optional) — the content hash of
        // the expression bound at `expression_path` when `register` ran. Was ff85b74c…1719.
        TypeDef(name: "system/handler", fields: [
            ("interface", ref("system/tree/path")),
            ("expression_path", opt(ref("system/tree/path"))),
            ("expression", opt(ref("system/hash"))),
            ("internal_scope", opt(arrayOf(spGrantEntry))),
            ("max_scope", opt(arrayOf(spGrantEntry))),
            ("constraint_keys", opt(arrayOf(ref("primitive/string")))),
        ]),
        TypeDef(name: "system/handler/interface", fields: [
            ("name", ref("primitive/string")),
            ("operations", mapOf(spOpSpec)),
            ("pattern", ref("system/tree/path")),
        ]),
        TypeDef(name: "system/handler/manifest", fields: [
            ("pattern", opt(ref("system/tree/path"))),
            ("name", ref("primitive/string")),
            ("operations", mapOf(spOpSpec)),
            ("max_scope", opt(arrayOf(spGrantEntry))),
            ("internal_scope", opt(arrayOf(spGrantEntry))),
            ("constraint_keys", opt(arrayOf(ref("primitive/string")))),
            ("expression_path", opt(ref("system/tree/path"))),
        ]),
        TypeDef(name: "system/handler/operation-spec", fields: [
            ("input_type", opt(ref("system/type/name"))),
            ("output_type", opt(ref("system/type/name"))),
        ]),
        TypeDef(name: "system/handler/register-request", fields: [
            ("manifest", ref("system/handler/manifest")),
            ("requested_scope", opt(arrayOf(spGrantEntry))),
            ("types", opt(mapOf(spType))),
        ]),
        TypeDef(name: "system/handler/register-result", fields: [
            ("grant", ref("system/capability/token")),
            ("pattern", ref("system/tree/path")),
        ]),

        // tree (5)
        TypeDef(name: "system/tree/get-request", fields: [
            ("limit", opt(ref("primitive/uint"))),
            ("mode", opt(ref("primitive/string"))),
            ("offset", opt(ref("primitive/uint"))),
            ("tree_id", opt(ref("primitive/string"))),
        ]),
        TypeDef(name: "system/tree/put-request", fields: [
            ("entity", opt(ref("core/entity"))),
            ("expected_hash", opt(ref("system/hash"))),
            ("tree_id", opt(ref("primitive/string"))),
        ]),
        TypeDef(name: "system/tree/listing", fields: [
            ("count", ref("primitive/uint")),
            ("entries", mapOf(spListingEntry)),
            ("offset", ref("primitive/uint")),
            ("path", ref("system/tree/path")),
            ("next_page", opt(ref("system/hash"))),
        ]),
        TypeDef(name: "system/tree/listing-entry", fields: [
            ("has_children", ref("primitive/bool")),
            ("hash", opt(ref("system/hash"))),
        ]),
        TypeDef(name: "system/tree/path", ext: "primitive/string"),

        // type-system bootstrap (3)
        TypeDef(name: "system/type", fields: [
            ("name", ref("system/type/name")),
            ("extends", opt(ref("system/type/name"))),
            ("fields", opt(mapOf(spFieldSpec))),
            ("layout", opt(arrayOf(spString))),
            ("type_args", opt(mapOf(spTypeName))),
            ("type_params", opt(arrayOf(spString))),
        ]),
        TypeDef(name: "system/type/field-spec", fields: [
            ("type_ref", opt(ref("system/type/name"))),
            ("optional", opt(ref("primitive/bool"))),
            ("array_of", opt(ref("system/type/field-spec"))),
            ("map_of", opt(ref("system/type/field-spec"))),
            ("union_of", opt(arrayOf(spFieldSpec))),
            ("key_type", opt(ref("system/type/name"))),
            ("byte_size", opt(ref("primitive/uint"))),
            ("type_param", opt(ref("primitive/string"))),
            ("type_args", opt(mapOf(spTypeName))),
            ("default", opt(ref("primitive/any"))),
            ("constraints", opt(arrayOf(spCoreEntity))),
        ]),
        TypeDef(name: "system/type/name", ext: "primitive/string"),

        // operational (4)
        TypeDef(name: "system/bounds", fields: [
            ("budget", opt(ref("primitive/uint"))),
            ("cascade_depth", opt(ref("primitive/uint"))),
            // 0.8.4.11 §3.x `system/bounds` (K-08r-1): published as the block writes it.
            // BEFORE (until 2026-12-08): `chain_depth` was absent from the definition.
            ("chain_depth", opt(ref("primitive/uint"))),
            ("chain_id", opt(ref("primitive/string"))),
            ("parent_chain_id", opt(ref("primitive/string"))),
            ("ttl", opt(ref("primitive/uint"))),
            ("visited", opt(arrayOf(spTreePath))),
        ]),
        TypeDef(name: "system/resource-limits", fields: [
            ("max_budget", opt(ref("primitive/uint"))),
            ("max_ttl", opt(ref("primitive/uint"))),
            ("max_visited_length", opt(ref("primitive/uint"))),
        ]),
        // Core §3.11 / NATIVE §10.7: `operation` is optional and defaults to `receive` (arch
        // -27-a §3.2). BEFORE (until 2026-11-27): required in the descriptor.
        TypeDef(name: "system/delivery-spec", fields: [
            ("operation", opt(ref("primitive/string"))),
            ("uri", ref("system/tree/path")),
        ]),
        TypeDef(name: "system/deletion-marker", writesFields: true),
    ]

    /// The 54 core-type names (§9.5) — derived from the declarations (single source).
    public static var coreTypeNames: [String] { allTypes.map { $0.name } }

    /// Number of core types published (54).
    public static var coreTypeCount: Int { allTypes.count }

    /// The Signature Handler's op types (C DRAFT 7 item 3c: "A peer that hosts the handler at
    /// system/signature registers system/signature/keep-request and system/signature/keep-result
    /// at system/type/*, as §3's handler-op type convention says of every handler it installs.
    /// Neither is in the §9.5 floor, which does not move.")
    static let signatureHandlerTypes: [TypeDef] = [
        TypeDef(name: "system/signature/keep-request", fields: [
            ("signature", ref("system/signature")),
            ("identity", ref("system/peer")),
        ]),
        TypeDef(name: "system/signature/keep-result", fields: [
            ("path", ref("primitive/string")),
            ("stored", ref("primitive/bool")),
        ]),
    ]

    /// §9.5's conditional class, *Type handler (3), when `system/type` is registered* — §3.10's
    /// three blocks, each `S` its field-spec map as written. This peer always registers
    /// `system/type` (bootstrap), so it always publishes them. Not floor types: the floor stays 54.
    /// BEFORE (until 2026-12-08, K-08l-1, core 0.8.4.11): not published.
    static let typeHandlerTypes: [TypeDef] = [
        TypeDef(name: "system/type/validate-request", fields: [
            ("entity", ref("core/entity")),
            ("type_name", opt(ref("system/type/name"))),
        ]),
        TypeDef(name: "system/type/validate-result", fields: [
            ("valid", ref("primitive/bool")),
            ("violations", opt(arrayOf(ref("system/type/violation")))),
            ("unevaluated_fields", opt(arrayOf(ref("primitive/string")))),
        ]),
        TypeDef(name: "system/type/violation", fields: [
            ("field", ref("primitive/string")),
            ("kind", ref("primitive/string")),
            ("constraint", opt(ref("system/type/name"))),
            ("reason", ref("primitive/string")),
        ]),
    ]

    /// Render every core type entity and publish at /{peer}/system/type/{name}, and beside the
    /// floor the conditional class of the two handlers this peer registers (§9.5): the Signature
    /// Handler's two op types and the Type handler's three (not floor types: 54 + 2 + 3 bound).
    /// BEFORE (2026-10-25, DRAFT 5 decision 3): the keep types were NOT published — the M1 peers
    /// agreed not to while the text was silent (A-K40-8). DRAFT 7 rules: publish them. The type
    /// handler's three were added 2026-12-08 (K-08l-1).
    public static func publish(into store: Store, localPeerID: String) async throws {
        for td in allTypes + signatureHandlerTypes + typeHandlerTypes {
            let e = try td.toEntity()
            await store.bind(path: "/" + localPeerID + "/system/type/" + td.name, e.entity)
        }
    }

    /// Render the (name, 32-byte SHA-256 digest) for every core type — the byte-diff
    /// surface against the Go `type-registry-vectors.cbor` set (S8 drift target).
    static func renderedDigests() throws(CodecError) -> [(String, [UInt8])] {
        var out: [(String, [UInt8])] = []
        for td in allTypes {
            let e = try td.toEntity()
            // e.hash is 33 bytes: 0x00 format byte ‖ 32-byte SHA-256 digest.
            out.append((td.name, Array(e.hash.dropFirst())))
        }
        return out
    }
}
