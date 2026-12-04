// Wire.swift — L2 interaction: framing, the two message types, envelope, errors.
//
// V7 §3.3: ONLY two wire message types — EXECUTE (system/protocol/execute) and
// EXECUTE_RESPONSE (system/protocol/execute/response). Any other root type is
// invalid → close the connection. `hello`/`authenticate` are OPERATIONS on the
// system/protocol/connect handler (§4.1), NOT message types (3 EXECUTE + 3
// EXECUTE_RESPONSE handshake).
//
// §1.6 wire frame: 4-byte BIG-ENDIAN length prefix + the CBOR envelope bytes.
// `[idiom].explicit_endianness` — we convert via explicit bigEndian, never host
// order. The envelope (§3.1) is {root, included?} where `included` is a CBOR
// map keyed by content-hash BYTE STRINGS (bstr keys), carrying capabilities,
// identities, signatures, and any entity referenced by root data fields.

// MARK: - Envelope (§3.1)

/// A decoded wire envelope. `root` is the primary entity (EXECUTE or
/// EXECUTE_RESPONSE). `included` maps content_hash bytes → entity (N5: this map
/// MUST survive every dispatch surface, request- and result-side). We retain
/// each included entity's ORIGINAL wire bytes for N4 fidelity-safe forwarding.
public struct Envelope: Sendable {
    public let root: Entity
    /// content_hash bytes → included entity. Keyed by HashKey for byte identity.
    public let included: [HashKey: Entity]

    public init(root: Entity, included: [HashKey: Entity] = [:]) {
        self.root = root
        self.included = included
    }

    /// Look up an included entity by content_hash bytes.
    public func included(_ hash: [UInt8]) -> Entity? { included[HashKey(hash)] }
}

public enum Wire {
    public static let executeType = "system/protocol/execute"
    public static let responseType = "system/protocol/execute/response"

    // MARK: framing (§1.6)

    /// §4.10(a)'s finite maximum inbound payload. NAMED rather than the bare
    /// `64 * 1024 * 1024` literal it replaces: a size literal at the read site is one
    /// nobody has compared to anything, and this bound is now cited by
    /// `preAdmissionRefusal`'s 413 arm as well as by the read. The VALUE is unchanged —
    /// the sweep names it, it does not re-tune it. §1.6's 16 MiB figure is informative
    /// and a SHOULD; §4.10(a) requires only that the maximum be finite.
    public static let maxFrame = 64 * 1024 * 1024

    /// Frame an envelope's CBOR bytes: 4-byte big-endian length || bytes.
    public static func frame(_ envelopeBytes: [UInt8]) -> [UInt8] {
        let n = UInt32(envelopeBytes.count).bigEndian
        var out: [UInt8] = withUnsafeBytes(of: n) { Array($0) }
        out.append(contentsOf: envelopeBytes)
        return out
    }

    /// Parse a 4-byte big-endian length prefix into a payload length.
    public static func frameLength(_ prefix: [UInt8]) throws(CodecError) -> Int {
        guard prefix.count == 4 else { throw .truncated }
        let n = (UInt32(prefix[0]) << 24) | (UInt32(prefix[1]) << 16)
            | (UInt32(prefix[2]) << 8) | UInt32(prefix[3])
        return Int(n)
    }

    // MARK: envelope encode/decode

    /// Encode an envelope to canonical ECF. `root` and each `included` entity are
    /// materialized (carry content_hash). The `included` map keys are the entities'
    /// content_hash byte strings (§3.1 — bstr keys, MUST match the value's hash).
    public static func encodeEnvelope(root: BuiltEntity, included: [BuiltEntity] = []) throws(CodecError) -> [UInt8] {
        var pairs: [(key: CBORValue, value: CBORValue)] = [
            (.text("root"), try decodedValue(root.bytes)),
        ]
        if !included.isEmpty {
            // The codec re-sorts map keys canonically on encode, so any order in
            // works; the encoder produces the canonical byte order. (for-loop, not
            // .map, so the typed `throws(CodecError)` propagates correctly.)
            var inc: [(key: CBORValue, value: CBORValue)] = []
            for e in included {
                inc.append((.bytes(e.hash), try decodedValue(e.bytes)))
            }
            pairs.append((.text("included"), .map(inc)))
        }
        return try CBOR.encode(.map(pairs))
    }

    /// Recover ONLY the `request_id` from a frame the strict decoder rejected, so the
    /// rejection can be delivered as a correlated coded response (§4.11) instead of an
    /// uncorrelated one. `CBOR.decodeAllowingTags` is `decode`'s well-formedness pass: it
    /// reads every non-canonical member liberally and looks THROUGH a tag at every step of
    /// the path (the whole frame, the root, its data, the request_id itself) — a tag
    /// anywhere is a refusal since 0.8.3.23, and the id it wraps still survives. Bytes
    /// that do not decode at all have no id to salvage. Until the 0.8.3.23 sweep this
    /// skipped tags only, so every other member (non-minimal, indefinite, duplicate key)
    /// answered UNCORRELATED.
    ///
    /// The frame stays rejected. Nothing else is read out of it: no entity is built,
    /// nothing is stored, the offending item is never interpreted.
    public static func salvageRequestID(_ bytes: [UInt8]) -> String? {
        guard let v = try? CBOR.decodeAllowingTags(bytes),
              let root = v.mapValue("root"),
              let data = root.mapValue("data"),
              let rid = data.textAt("request_id")
        else { return nil }
        return rid
    }

    public static func decodeEnvelope(_ bytes: [UInt8]) throws(CodecError) -> Envelope {
        let value = try CBOR.decode(bytes)
        guard case .map = value, let rootVal = value.mapValue("root") else {
            throw .malformed("envelope missing root")
        }
        // Decode envelope bytes into `Envelope`. The root entity and each included entity
        // are decoded; every non-canonical member is refused by the codec (`CBOR.decode`).
        let root = try entityFromValue(rootVal)
        _ = try admitReceived(root)
        var included: [HashKey: Entity] = [:]
        if let inc = value.mapValue("included"), case let .map(pairs) = inc {
            for pair in pairs {
                guard case let .bytes(key) = pair.key else { throw .malformed("included key not bytes") }
                let e = try entityFromValue(pair.value)
                let computed = try admitReceived(e)
                // §3.1 key != content_hash — §1.8's resolution-integrity obligation,
                // mechanism (a) "bind the key": refuse the entry whose key is not
                // content_hash({type, data}) of the entity under it, which fails the
                // envelope closed at ONE site. §5.2a's code for this arm is
                // `hash_mismatch`, not the structural `invalid_request` beside it.
                //
                // THE KEY IS BOUND TO THE RECOMPUTED HASH, NOT TO THE CARRIED ONE. Until
                // 2026-10-01 this compared the key with the entity's CARRIED
                // `content_hash` and never recomputed either, so an entry whose key and
                // carried hash agreed with each other but not with its `{type, data}`
                // was admitted — and the chain verifier finds a link's signature BY that
                // carried hash, so a genuine signature over a real capability vouched
                // for edited `grants`. `HashFormatTests` drives it.
                if !computed.elementsEqual(key) {
                    throw .hashMismatch("included map key != content_hash({type, data})")
                }
                included[HashKey(key)] = e
            }
        }
        return Envelope(root: root, included: included)
    }

    /// §1.8 item 1, "validate on receipt", for an entity received AS AN ENTITY (the
    /// root, every `included` entry). Answers the recomputed `content_hash({type, data})`.
    ///
    /// Order, and why (§1.2, 0.8.3.8/.12 — R-e):
    ///
    /// 1. A carried `content_hash` whose FORMAT is a well-formed varint naming any code
    ///    other than `0x00` is `.unsupportedHashFormat` → 400
    ///    `unsupported_content_hash_format`. *"What is emitted and refused is a CODE in
    ///    an address"*: nothing was mis-hashed — the address names an algorithm this
    ///    peer does not recompute at ingest — so `hash_mismatch` would send the caller
    ///    to the wrong remedy. `0x00` is the only code recomputed here; `0x01` is
    ///    Validated ("MAY support") and is refused with the defined code rather than
    ///    mis-reported. Decided BEFORE the recompute.
    /// 2. The format is a VARINT (§1.2), decoded with the codec — never "the first
    ///    byte". A malformed one (`0x80`, truncated) is not "a code we do not run"; it
    ///    cannot bind, and falls through to the mismatch below.
    /// 3. A supported format whose digest is wrong is `.hashMismatch` → 400
    ///    `hash_mismatch` (§1.8's table: MUST, both surfaces).
    ///
    /// An entity carrying NO `content_hash` is not checked here: an `included` entry is
    /// then bound by its KEY (the caller compares the key with the value answered), and
    /// the root keeps `verify_request` step 1's handling. The precedence of these
    /// refusals against OTHER failures is §4.7's refusal order, held with R-f; the
    /// code for the single-failure input is not held.
    static func admitReceived(_ e: Entity) throws(CodecError) -> [UInt8] {
        let computed = try ContentHash.contentHash(formatCode: 0x00, type: e.type, data: e.data)
        guard let carried = e.contentHash else { return computed }
        if let (code, _) = try? Varint.decode(carried, at: 0), code != 0x00 {
            throw .unsupportedHashFormat(code)
        }
        guard carried.elementsEqual(computed) else {
            throw .hashMismatch("content_hash != content_hash({type, data})")
        }
        return computed
    }

    /// Map a pre-admission failure to the (status, code) §4.11 (0.8.2.25) assigns its
    /// CAUSE. *"The frame obligation belongs to the class; the CODE belongs to the cause
    /// `[MUST]`"* — a single code for the whole class answers an honest caller under the
    /// wrong reason and sends them to the wrong layer.
    ///
    ///     connect-auth proof-of-possession    401 authentication_failed  (§4.6/§4.7 — the
    ///                                                                     connect handler's,
    ///                                                                     not this function's)
    ///     envelope over the configured max    413 payload_too_large      (§4.10(a), N14)
    ///     resolution integrity (mis-keyed,
    ///       or carried hash != recomputed)    400 hash_mismatch          (§5.2a, §1.8)
    ///     carried hash names an unsupported
    ///       format code                       400 unsupported_content_hash_format (§1.2)
    ///     framing / never becomes an Envelope 400 invalid_request        (§4.7, §4.11)
    ///     root neither EXECUTE nor
    ///       EXECUTE_RESPONSE                  400 invalid_request        (§3.3, §4.11 — in
    ///                                                                     dispatch, not here)
    ///
    ///     non-canonical ECF — bytes that
    ///       DO decode as CBOR and are not
    ///       canonical, any member, anywhere   400 non_canonical_ecf    (§1.11, §4.7, §4.11;
    ///                                                                   ECF §6.3, §9.2)
    ///
    /// The last row is a CLASS (0.8.2.27): a tag at any position (0.8.3.23 widened it from
    /// `data` to the envelope, entity wrappers and the whole frame), a non-minimal integer
    /// or length, an indefinite length, keys out of order, a duplicate key, a non-shortest
    /// or non-canonical float, a simple value ECF does not have. `CBOR.decode` throws one
    /// of `.tagRejected` / `.duplicateKey` / `.nonCanonicalECF` for every member and
    /// leaves bytes that do not decode — the framing arm — in the other cases. Until the
    /// 0.8.3.23 sweep only the tag reached this code; every other member answered
    /// `invalid_request`, and key order and float width were admitted.
    public static func preAdmissionRefusal(_ e: CodecError) -> (status: UInt64, code: String) {
        switch e {
        case .frameTooLarge: return (413, "payload_too_large")
        case .hashMismatch: return (400, "hash_mismatch")
        // §1.2 (0.8.3.8/.12): a code in an address this peer does not recompute.
        case .unsupportedHashFormat: return (400, "unsupported_content_hash_format")
        case .tagRejected, .duplicateKey, .nonCanonicalECF: return (400, "non_canonical_ecf")
        default: return (400, "invalid_request")
        }
    }

    /// Whether a `readFrame` failure is a REFUSAL owed a coded frame (§4.11) rather than
    /// an ordinary end of connection. A closed or reset socket is not a refusal of
    /// anything and there is nobody left to answer.
    public static func isFramingRefusal(_ e: CodecError) -> Bool {
        switch e {
        case .frameTooLarge, .truncatedFrame: return true
        default: return false
        }
    }

    // MARK: EXECUTE / EXECUTE_RESPONSE builders

    /// Build an EXECUTE entity (§3.2). `params` is a materialized entity. `author`
    /// and `capability` are content hashes (omitted for connect-path requests).
    /// `resource` carries `{targets, exclude?}` (§3.2 path-as-resource). `audience` is the
    /// peer-id of the peer the request is for — required with `author` (§3.2 0.8.3.26).
    public static func buildExecute(
        requestID: String, uri: String, operation: String,
        params: BuiltEntity, author: [UInt8]? = nil, capability: [UInt8]? = nil,
        resourceTargets: [String]? = nil, audience: String? = nil
    ) throws(CodecError) -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("request_id", .text(requestID)),
            ("uri", .text(uri)),
            ("operation", .text(operation)),
            ("params", try decodedValue(params.bytes)),
        ]
        if let t = resourceTargets {
            fields.append(("resource", .textMap([("targets", .array(t.map { .text($0) }))])))
        }
        if let a = author { fields.append(("author", .bytes(a))) }
        if let c = capability { fields.append(("capability", .bytes(c))) }
        if let a = audience { fields.append(("audience", .text(a))) }
        return try Model.make(type: executeType, data: orderedExecuteData(fields))
    }

    /// Build an EXECUTE_RESPONSE entity (§3.3): {request_id, status, result}.
    public static func buildResponse(requestID: String, status: UInt64, result: BuiltEntity) throws(CodecError) -> BuiltEntity {
        try Model.make(type: responseType, data: .textMap([
            ("request_id", .text(requestID)),
            ("status", .uint(status)),
            ("result", try decodedValue(result.bytes)),
        ]))
    }

    /// Build a `system/protocol/error` result entity (§3.3): {code, message?}.
    public static func errorEntity(code: String, message: String? = nil) throws(CodecError) -> BuiltEntity {
        var fields: [(String, CBORValue)] = [("code", .text(code))]
        if let m = message { fields.append(("message", .text(m))) }
        return try Model.make(type: "system/protocol/error", fields: fields)
    }

    // MARK: signature lookup (§3.5 / §5.2)

    /// Scan `included` for a `system/signature` whose `data.target` equals
    /// `targetHash` (§5.2 find_signature).
    public static func findSignature(target: [UInt8], in included: [HashKey: Entity]) -> Entity? {
        for (_, e) in included where e.type == "system/signature" {
            if let t = e.data.bytesAt("target"), t.elementsEqual(target) { return e }
        }
        return nil
    }

    /// Multi-sig variant (§5.2 find_signature_by_signer): match BOTH target and signer.
    public static func findSignature(target: [UInt8], signer: [UInt8], in included: [HashKey: Entity]) -> Entity? {
        for (_, e) in included where e.type == "system/signature" {
            if let t = e.data.bytesAt("target"), t.elementsEqual(target),
               let s = e.data.bytesAt("signer"), s.elementsEqual(signer) { return e }
        }
        return nil
    }

    // MARK: internals

    /// Decode bytes back to a CBORValue (used when nesting one entity's bytes
    /// inside another structure for encode — re-encoding the decoded form is
    /// canonical because the bytes were canonical).
    static func decodedValue(_ bytes: [UInt8]) throws(CodecError) -> CBORValue {
        try CBOR.decode(bytes)
    }

    /// Decode a CBORValue into an `Entity` (carrying its claimed content_hash).
    static func entityFromValue(_ value: CBORValue) throws(CodecError) -> Entity {
        guard case .map = value, let typeVal = value.mapValue("type"), case let .text(type) = typeVal else {
            throw .malformed("entity is not a {type,data} map")
        }
        let data = value.mapValue("data") ?? .null
        let ch = value.bytesAt("content_hash")
        return Entity(type: type, data: data, contentHash: ch)
    }

    /// EXECUTE data is built from an ordered field list; the codec canonically
    /// re-sorts map keys, so order in is irrelevant to the bytes.
    static func orderedExecuteData(_ fields: [(String, CBORValue)]) -> CBORValue {
        .map(fields.map { (key: CBORValue.text($0.0), value: $0.1) })
    }
}
