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

import Crypto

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

    /// The envelope's NAME (carried-request DRAFT 6/7 §3a, `Wire.requestName`). Meaningful
    /// only for an envelope `Wire.decodeEnvelope` accepted, where every listed hash binds and
    /// the wrapper carries nothing else — then one name is one envelope.
    public var name: [UInt8] {
        Wire.requestName(rootHash: root.contentHash ?? [], includedKeys: included.keys.map { $0.bytes })
    }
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
    ///
    /// 2026-12-01: the RECOMMENDED value, 16 MiB (§1.6, §4.10's table), and it is the LARGEST
    /// ADMITTED payload M — the CBOR payload the length prefix counts — so a prefix of M + 1 is
    /// refused (`len <= maxFrame` at the read). This peer has no wire declaration of M (-38-C is
    /// unfolded), so a check set can only probe the recommended value; at 64 MiB, refused from
    /// exactly 64 MiB, a 16 MiB + 1 prefix was a frame within bound and the peer correctly waited
    /// for its body, which the probe read as no answer (go 934d066e r1_payload_over_limit). The
    /// rest of the cohort (rust, haskell, lean) sits at 16 MiB. BEFORE: 64 MiB, `len < maxFrame`.
    public static let maxFrame = 16 * 1024 * 1024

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

    /// The receive boundary's envelope parse (§3.1; carried-request DRAFT 7 §3.1, §3a, §6.3
    /// `put` step 1). Every failure here is refused BEFORE admission, and its refusal names NO
    /// `request` (§3a: each can be made from an honest request by anyone on the path). In order:
    ///
    /// 1. **Decode** (`CBOR.decode`): bytes that do not decode → 400 `invalid_request`; that do
    ///    and are not canonical, any member at any depth → 400 `non_canonical_ecf`.
    /// 2. **The wire wrapper is closed (F121).** The envelope map holds `root` and, when it has
    ///    entries, `included`, and nothing else; every entity map DIRECTLY in it (the root, each
    ///    `included` value) holds exactly `type`, `data`, `content_hash`. Keys are matched on
    ///    their ENCODED form — a byte string or integer spelling `root` is not `root`. A key
    ///    count on map heads, never applied below the wrapper: a value held in `data` is
    ///    content, open as content. `included: {}` is refused (DRAFT 7: `included` is present
    ///    only when it has entries). → 400 `invalid_request`.
    /// 3. **Each is a `core/entity`** (put step 1): a NON-EMPTY text `type`, and a byte-string
    ///    `content_hash` (F119: a root with no `content_hash` is not an entity, never run).
    ///    → 400 `invalid_request`.
    /// 4. **The hash's format — the DRAFT 7 width rule** (`hashForm`), for every
    ///    `content_hash` and every `included` key.
    /// 5. **Binding**: a `content_hash` that is not the hash recomputed over `{type, data}`, or
    ///    an `included` key that is not its entity's hash → 400 `hash_mismatch`.
    ///
    /// Only an envelope that passes all five is NAMED (`Envelope.name`, `Wire.requestName`).
    /// The root's `type` of a frame the strict decoder rejected, read liberally (as
    /// `salvageRequestID` reads the id) — so a caller can DISCARD a response that fails the
    /// receive boundary instead of answering it. Nothing else is read out of the frame.
    /// -41-B G1: is a frame the strict decoder REFUSED an `authenticate` by its `uri` and
    /// `operation` (§4.7 step 1a), read liberally as `salvageRequestID` reads its id? Before
    /// establishment only such a frame gets a coded refusal. Nothing else is read out of it.
    public static func salvageIsAuthenticate(_ bytes: [UInt8]) -> Bool {
        guard let v = try? CBOR.decodeAllowingTags(bytes),
              let data = v.mapValue("root")?.mapValue("data"),
              let uri = data.textAt("uri"), let op = data.textAt("operation") else { return false }
        return Peer.isConnectURI(uri) && op == "authenticate"
    }

    public static func salvageRootType(_ bytes: [UInt8]) -> String? {
        guard let v = try? CBOR.decodeAllowingTags(bytes) else { return nil }
        return v.mapValue("root")?.mapValue("type")?.textValue
    }

    public static func decodeEnvelope(_ bytes: [UInt8]) throws(CodecError) -> Envelope {
        let value = try CBOR.decode(bytes)
        // 2. the closed wrapper (F121), checked whole before anything is read out of it.
        guard case let .map(top) = value else { throw .malformed("envelope is not a map") }
        var rootVal: CBORValue?
        var incPairs: [(key: CBORValue, value: CBORValue)] = []
        for pair in top {
            switch pair.key {
            case .text("root"): rootVal = pair.value
            case .text("included"):
                guard case let .map(ip) = pair.value else { throw .malformed("envelope: included is not a map") }
                guard !ip.isEmpty else { throw .malformed("envelope: included present with no entries (DRAFT 7)") }
                incPairs = ip
            default: throw .malformed("envelope: a key the wire wrapper does not define (F121)")
            }
        }
        guard let rootV = rootVal else { throw .malformed("envelope missing root") }
        try closedEntityShape(rootV)
        var incKeys: [[UInt8]] = []
        for pair in incPairs {
            try closedEntityShape(pair.value)
            guard case let .bytes(key) = pair.key else { throw .malformed("included key not bytes") }
            incKeys.append(key)
        }
        // D-4 (amendment DRAFT 2): the receive boundary's causes are judged CAUSE-MAJOR — each
        // cause over EVERY entity and EVERY hash before the next cause is asked of any of them —
        // so the code emitted is the first failing CAUSE's, never the first failing ENTRY's.
        // The order: … closed wrapper (above) → entity test over every entity → hash format over
        // every hash → root binding → `included` key bindings. BEFORE: the passes ran
        // entry-major (root, then each `included` entry through all of 3–5), so a not-entity
        // entry and a mis-keyed one together answered `hash_mismatch` or `invalid_request` by
        // which key sorted first.
        // 3. the entity test, every entity.
        let root = try entityShape(rootV)
        var entries: [Entity] = []
        for pair in incPairs { entries.append(try entityShape(pair.value)) }
        // 4. the hash format, every hash: each `content_hash` and each `included` key.
        try hashFormCause([root.contentHash ?? []] + entries.map { $0.contentHash ?? [] } + incKeys)
        // 5. the root's binding, then every `included` entry's (its carried hash, then its key).
        _ = try admitReceived(root)
        var included: [HashKey: Entity] = [:]
        for (key, e) in zip(incKeys, entries) {
            _ = try admitReceived(e)
            // §3.1 key != content_hash — §1.8's resolution-integrity obligation, mechanism (a)
            // "bind the key": the entry whose key is not content_hash({type, data}) of the entity
            // under it fails the envelope closed at ONE site, `hash_mismatch` (§5.2a). The key is
            // compared with the RECOMPUTED hash (`admitReceived` bound the carried one to it), so
            // an entry whose key and carried hash agree with each other but not with its
            // `{type, data}` is refused — `HashFormatTests` drives it.
            guard let bound = e.contentHash, bound.elementsEqual(key) else {
                throw .hashMismatch("included map key != content_hash({type, data})")
            }
            included[HashKey(key)] = e
        }
        return Envelope(root: root, included: included)
    }

    /// Put step 1's `core/entity` test on one wire entity, after `closedEntityShape`: a NON-EMPTY
    /// text `type` and a byte-string `content_hash`. Nothing is hashed here (D-4: the format and
    /// the binding are later causes, each asked of every entity in turn).
    static func entityShape(_ v: CBORValue) throws(CodecError) -> Entity {
        guard let t = v.mapValue("type")?.textValue, !t.isEmpty else {
            throw .malformed("entity: type absent, not text, or empty")
        }
        guard let ch = v.mapValue("content_hash")?.bytesValue else {
            throw .malformed("entity: content_hash absent or not a byte string (F119)")
        }
        return Entity(type: t, data: v.mapValue("data") ?? .null, contentHash: ch)
    }

    /// F121's entity half: a map holding exactly the three text keys `type`, `data`,
    /// `content_hash` — counted on the map head, never a pass over `data`. A missing
    /// `content_hash` fails here too (F119), and so does any fourth key.
    static func closedEntityShape(_ v: CBORValue) throws(CodecError) {
        guard case let .map(pairs) = v else { throw .malformed("envelope: an entity is not a map") }
        var seen = Set<String>()
        for pair in pairs {
            guard case let .text(k) = pair.key, k == "type" || k == "data" || k == "content_hash" else {
                throw .malformed("envelope: an entity map holds a key beside type, data, content_hash (F121)")
            }
            seen.insert(k)
        }
        guard seen.count == 3 else {
            throw .malformed("envelope: an entity map lacks type, data or content_hash (F119)")
        }
    }

    /// D-12 (amendment DRAFT 3, F154): D-4's hash-format cause over ALL the hashes of one
    /// envelope, MALFORMED BEFORE UNSUPPORTED and order-independent — `400 invalid_request` if
    /// ANY hash is malformed (does not decode, or a format this peer runs at the wrong width),
    /// otherwise `400 unsupported_content_hash_format` if any names a format this peer does not
    /// run. BEFORE: `hashForm` was thrown positionally, so an unsupported-format key sorting
    /// ahead of a truncated one answered `unsupported_content_hash_format`, and the reverse
    /// order `invalid_request` — one input, two codes, by `included`'s key order.
    static func hashFormCause(_ hashes: [[UInt8]]) throws(CodecError) {
        var unsupported: CodecError?
        for h in hashes {
            do { try hashForm(h) } catch {
                if case .unsupportedHashFormat = error {
                    if unsupported == nil { unsupported = error }
                } else {
                    throw error
                }
            }
        }
        if let u = unsupported { throw u }
    }

    /// The DRAFT 7 width rule (§6.3 `put` step 1, §1.2) on one `system/hash`. A length is
    /// checked only against a code this peer RUNS:
    ///
    /// * does not decode — empty, a truncated varint, a NON-MINIMAL varint (`0x80 0x00`), or
    ///   a format code with an empty digest → `.malformed` → 400 `invalid_request`;
    /// * a code this peer does not run (anything but `0x00`, reserved or unallocated),
    ///   WHATEVER ITS LENGTH → 400 `unsupported_content_hash_format` (a reserved code's width
    ///   in the §1.2 table is an earmark, not a fact about the code);
    /// * `0x00` at a total length other than 33 → 400 `invalid_request`.
    static func hashForm(_ h: [UInt8]) throws(CodecError) {
        let decoded: (value: UInt64, next: Int)
        do { decoded = try Varint.decode(h, at: 0) } catch {
            throw .malformed("hash: does not decode (empty, truncated or non-minimal varint)")
        }
        guard decoded.next < h.count else { throw .malformed("hash: empty digest") }
        guard decoded.value == 0x00 else { throw .unsupportedHashFormat(decoded.value) }
        guard h.count == 33 else { throw .malformed("hash: wrong length for ecfv1-sha256") }
    }

    /// Carried-request DRAFT 6/7 §3a — a request's NAME, carried as `request` by every response
    /// to it that passed the receive boundary, and matched by the caller:
    ///
    ///     0x00 ‖ SHA-256( ECF( [ root.content_hash, k_1, …, k_n ] ) )
    ///
    /// an ECF definite-length array of byte strings: the root's `content_hash` as carried
    /// (which `decodeEnvelope` proved equal to the recomputed hash), then every `included` key
    /// in ECF §1.3 order — by ENCODED length first, then bytewise on the encoded bytes. It
    /// reuses the hashes the envelope carries: one SHA-256 over a few dozen bytes per entity,
    /// never a second pass over content. ONE function, shared by the caller and the responder.
    public static func requestName(rootHash: [UInt8], includedKeys: [[UInt8]]) -> [UInt8] {
        [0x00] + Array(SHA256.hash(data: requestNamePreimage(rootHash: rootHash, includedKeys: includedKeys)))
    }

    /// The ECF array `requestName` hashes (exposed for the known-answer test).
    static func requestNamePreimage(rootHash: [UInt8], includedKeys: [[UInt8]]) -> [UInt8] {
        let keyed: [(enc: [UInt8], key: [UInt8])] = includedKeys.map { k in ((try? CBOR.encode(.bytes(k))) ?? k, k) }
        let sorted = keyed.sorted { a, b in
            if a.enc.count != b.enc.count { return a.enc.count < b.enc.count }
            return a.enc.lexicographicallyPrecedes(b.enc)
        }
        let arr: CBORValue = .array([.bytes(rootHash)] + sorted.map { .bytes($0.key) })
        return (try? CBOR.encode(arr)) ?? []
    }

    /// §5.2's first step, MEMBER TYPES (0.8.3.27; F126): a member of the EXECUTE's `data`
    /// (§3.2) present without its declared type, `uri`, `operation`, `audience` and `deliver_to`
    /// included. After `503 session_closing` and before the address gate; the envelope has
    /// passed the receive boundary, so its refusal (400 `invalid_request`) NAMES it. An ABSENT
    /// REQUIRED member (`request_id`, `uri`, `operation`, `params`) is refused here too (core
    /// 0.8.4.13 §5.2); an absent optional one is not judged. Members §3.2 does
    /// not declare are open content (§2.10) and never judged — there is no `deliver_token` on
    /// an EXECUTE; that field is SUBSCRIPTION's. BEFORE (DRAFT 7): `deliver_token` was typed
    /// here as bytes and `deliver_to` not at all.
    ///
    /// **D-2 (amendment DRAFT 2): the EXECUTE's declared types IN FULL, and `params` binds.**
    /// Every member is judged against its §3.2 type THROUGH EVERY TYPE THAT DECLARATION NAMES:
    /// `resource` is a `system/protocol/resource-target` (`targets` a list of `system/tree/path`,
    /// `exclude` an optional one), `bounds` a `system/bounds`, `deliver_to` a
    /// `system/delivery-spec`, `audience` a `system/peer-id`. It stops at `params.data`, which is
    /// the operation's `input_type` and the handler's to judge. `params` is a `core/entity` (NTS
    /// §8.1: `type`, `data`, `content_hash`, all three required) whose `content_hash` BINDS it
    /// (§1.8): a false hash is the caller's fault and `400` here, never a store's `500`. A path is
    /// typed as a string ONLY (§2.6) — `validate_absolute_path` is never called here, so every
    /// `invalid_path` arm stays reachable. BEFORE (0.8.3.28 reading): every struct-typed member
    /// was typed as "a map" and no deeper, so `resource: {targets: 5}` reached
    /// `check_permission`, which skipped the resource dimension for it (`ResourceTarget`).
    public static func executeMistyped(_ root: Entity) -> Bool {
        memberTypesRefusal(root) == "invalid_request"
    }

    /// §5.2's member-types step as ONE verdict (core -L, 0.8.4.14): `nil` (every member has its
    /// declared type and `params` binds), `"invalid_request"` (a member mistyped, absent where
    /// required, or a `params` whose hash does not bind), or `"unsupported_content_hash_format"`
    /// — a `params` whose `content_hash` is under a format this peer does not run (its OWN set,
    /// `runs_format` §7.2, never what a session advertised), which cannot be bound. MALFORMED
    /// WINS: that last answer is given only when every other member is well-typed, a
    /// `content_hash` that does not decode included. All 400. BEFORE (until 2026-12-10): such a
    /// `params` was a hash that did not bind, `400 invalid_request`.
    public static func memberTypesRefusal(_ root: Entity) -> String? {
        if executeMistypedBody(root) { return "invalid_request" }
        if root.type == executeType, let ch = root.data.mapValue("params")?.mapValue("content_hash")?.bytesValue,
           Capability.hashRead(ch) == .unrun {
            return "unsupported_content_hash_format"
        }
        return nil
    }

    /// Every member's type; a `params` under an unrun format counts as well-typed here (its
    /// verdict is `memberTypesRefusal`'s, after this). `false` for a root that is not an EXECUTE.
    private static func executeMistypedBody(_ root: Entity) -> Bool {
        guard root.type == executeType else { return false }
        let d = root.data
        guard case .map = d else { return true }
        // core 0.8.4.13 §5.2 / §3.2 (member types judges PRESENCE): `request_id`, `uri`,
        // `operation` and `params` are not optional, so an EXECUTE missing any of them is
        // `400 invalid_request` here, the order's first step, ahead of the address gate, the
        // signature and `501`. BEFORE (until 2026-12-09): an absent member was not judged here
        // ("dispatch refuses what its absence breaks"), so a missing `request_id` or `params` was
        // served 200, a missing `uri` answered 404 and a missing `operation` 501.
        for k in ["request_id", "uri", "operation", "params"] where d.mapValue(k) == nil { return true }
        // primitive/string, system/tree/path, system/peer-id: text.
        for k in ["request_id", "uri", "operation", "audience"] {
            if let v = d.mapValue(k), v.textValue == nil { return true }
        }
        // D-11 (amendment DRAFT 3, F152): a STATED MINIMUM is member types — `request_id` is
        // "any non-empty string" (§3.2), so `""` is mistyped here, ahead of signature and
        // authority. (`""` is the value D-8 reserves for a refusal that read none.)
        if d.mapValue("request_id")?.textValue == "" { return true }
        // system/hash: a byte string that DECODES (-41-B G4 DRAFT 6, §5.2's first step: member
        // types judges a `system/hash` by whether it decodes — malformed wins). One that decodes
        // under a format this peer does not run passes here, and is the signature or chain
        // step's named 400 (G4). BEFORE (until 2026-12-01): bytes only, so `author: h'02'` was a
        // lookup miss, 401.
        // core -C Am. 9 row 66: `deliver_token` is a member §3.2 DECLARES (system/hash, its meaning
        // an extension's; since 0.8.4.11, -E), so it is typed here like `author`: a mistyped one is
        // 400 invalid_request, ahead of the signature. §5.2's "MUST NOT refuse an extension's
        // member" is about members §3.2 does NOT declare. BEFORE (until 2026-12-21): untyped (D-9).
        // PLANT P-D9: drop "deliver_token" -> the D-9 / F126 deliver_token rows red.
        for k in ["author", "capability", "deliver_token"] {
            if let v = d.mapValue(k) {
                guard let h = v.bytesValue, Capability.hashRead(h) != .malformed else { return true }
            }
        }
        if let v = d.mapValue("params"), !isBoundCoreEntity(v), !isUnrunFormatCoreEntity(v) { return true }
        if let v = d.mapValue("resource"), !isResourceTarget(v) { return true }
        if let v = d.mapValue("bounds"), !isBounds(v) { return true }
        if let v = d.mapValue("deliver_to"), !isDeliverySpec(v) { return true }
        if let v = d.mapValue("expires_at"), v.uintValue == nil { return true }
        // (`once`, typed primitive/bool here until 0.8.3.40, is no longer a member: `once: 5` is
        // an unknown member and is ignored, §2.10.)
        return false
    }

    private static func isMap(_ v: CBORValue) -> Bool {
        if case .map = v { return true }
        return false
    }

    /// `array_of {type_ref: system/tree/path}` — a list whose every element is text.
    static func isTextList(_ v: CBORValue) -> Bool {
        guard let a = v.arrayValue else { return false }
        return a.allSatisfy { $0.textValue != nil }
    }

    /// `core/entity` (NTS §8.1) whose `content_hash` is the hash recomputed over `{type, data}`.
    static func isBoundCoreEntity(_ v: CBORValue) -> Bool {
        guard isMap(v), let t = v.mapValue("type")?.textValue, let data = v.mapValue("data"),
              let ch = v.mapValue("content_hash")?.bytesValue,
              let computed = try? ContentHash.contentHash(formatCode: 0x00, type: t, data: data) else { return false }
        return ch.elementsEqual(computed)
    }

    /// A `core/entity` whose members are all at their types and whose `content_hash` DECODES under
    /// a format this peer does not run (core -L): it cannot be bound here, and it is not
    /// malformed — `memberTypesRefusal` answers it `unsupported_content_hash_format`.
    static func isUnrunFormatCoreEntity(_ v: CBORValue) -> Bool {
        guard isMap(v), v.mapValue("type")?.textValue != nil, v.mapValue("data") != nil,
              let ch = v.mapValue("content_hash")?.bytesValue else { return false }
        return Capability.hashRead(ch) == .unrun
    }

    /// `system/protocol/resource-target` (§3.2): `targets` required, `exclude` optional.
    ///
    /// D-11 (amendment DRAFT 3, F152): `targets` "MUST contain at least one entry" (§3.2, NTS
    /// §9.4a) — cardinality is structure, so `targets: []` is mistyped here. BEFORE: it was
    /// admitted and answered `400 path_required` by the handler's two-empties table, after
    /// `check_resource_scope` had looped over nothing and answered `true`.
    static func isResourceTarget(_ v: CBORValue) -> Bool {
        guard isMap(v), let t = v.mapValue("targets"), isTextList(t), !(t.arrayValue ?? []).isEmpty else { return false }
        if let e = v.mapValue("exclude"), !isTextList(e) { return false }
        return true
    }

    /// `system/bounds` (§5.9): every member optional, each at its type.
    static func isBounds(_ v: CBORValue) -> Bool {
        guard isMap(v) else { return false }
        for k in ["budget", "cascade_depth", "ttl"] { if let x = v.mapValue(k), x.uintValue == nil { return false } }
        for k in ["chain_id", "parent_chain_id"] { if let x = v.mapValue(k), x.textValue == nil { return false } }
        if let x = v.mapValue("visited"), !isTextList(x) { return false }
        return true
    }

    /// `system/delivery-spec`: `uri` (a path, required) and `operation` (text, OPTIONAL — core
    /// §3.11 / NATIVE §10.7, defaults to `receive`; the descriptor follows it since 2026-11-27).
    /// BEFORE (until 2026-11-27): `operation` required here, so a `deliver_to` without it was
    /// refused at member types although the type declares it optional.
    static func isDeliverySpec(_ v: CBORValue) -> Bool {
        guard isMap(v), v.mapValue("uri")?.textValue != nil else { return false }
        if let op = v.mapValue("operation"), op.textValue == nil { return false }
        return true
    }

    /// §1.8 item 1, "validate on receipt", for an entity received AS AN ENTITY (the
    /// root, every `included` entry). Answers the recomputed `content_hash({type, data})`.
    ///
    /// Reached on the wire only after `hashForm` has admitted the carried hash's FORMAT (a
    /// code this peer does not run is refused there, whatever its length — DRAFT 7), so what
    /// remains is the binding: a supported format whose digest is wrong is `.hashMismatch`
    /// → 400 `hash_mismatch` (§1.8's table: MUST, both surfaces). The code check below is a
    /// backstop for a direct caller.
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

    // MARK: §3a — every response signed and named (carried-request DRAFT 2–7)

    /// Seal an EXECUTE_RESPONSE for the wire (§3a): `request` (the NAME of the envelope it
    /// answers, `nil` for a refusal at or before the receive boundary, which names nothing) is
    /// written into the root's data, and a `system/signature` by `signer` over the resulting
    /// root's content hash is appended to `included`. Every response this peer sends goes
    /// through here: handler results, `authenticate`'s and `renew`'s, every refusal,
    /// `503 session_closing`.
    public static func sealResponse(root: BuiltEntity, included: [BuiltEntity], request: [UInt8]?,
                                    signer: Identity) throws(CodecError) -> [UInt8] {
        var sealed = root
        if let r = request, case let .map(pairs) = root.data {
            var p = pairs.filter { if case .text("request") = $0.key { return false } else { return true } }
            p.append((key: .text("request"), value: .bytes(r)))
            sealed = try Model.make(type: root.type, data: .map(p))
        }
        let sig = try signer.signatureEntity(target: sealed.hash)
        return try encodeEnvelope(root: sealed, included: included + [sig])
    }

    /// §3a, the caller's half — does `env` carry a signature over its root by the holder of
    /// `publicKey` (whose identity hash is `signerHash`) that verifies? A `system/signature` in
    /// `included` whose `target` is the root's content hash, whose `signer` is `signerHash`,
    /// and whose bytes verify under the key.
    public static func responseSigned(_ env: Envelope, signerHash: [UInt8], publicKey: [UInt8]) -> Bool {
        // F160 item 4 (post-0.8.3.29 DRAFT 2): §6.5's EXECUTE_RESPONSE arm accepts only if
        // `signature_verifies` holds over the root for the peer asked — one predicate.
        guard let rh = env.root.contentHash else { return false }
        return Capability.signatureVerifies(target: rh, signerID: signerHash, publicKey: publicKey,
                                            included: env.included)
    }

    /// A fresh `request_id`: 16 random bytes, hex (F108, carried-request DRAFT 3 §4.2a — a
    /// resend is a new request). Every allocator in this peer, client and outbound, calls
    /// this; none keeps a per-connection counter, which restarts with each connection and so
    /// repeats an id across a reconnect.
    public static func freshRequestID() -> String {
        var g = SystemRandomNumberGenerator()
        return Hex.encode((0..<16).map { _ in UInt8.random(in: 0...255, using: &g) })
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
        resourceTargets: [String]? = nil, audience: String? = nil,
        expiresAt: UInt64? = nil, once: Bool? = nil
    ) throws(CodecError) -> BuiltEntity {
        // D-8's sender half (amendment DRAFT 2): `""` is what a refusal that read no
        // `request_id` carries, so a sender MUST NOT write it — refused at the one builder
        // every EXECUTE this peer originates goes through.
        guard !requestID.isEmpty else { throw .malformed("EXECUTE: an empty request_id is never sent (D-8)") }
        var fields: [(String, CBORValue)] = [
            ("request_id", .text(requestID)),
            ("uri", .text(uri)),
            ("operation", .text(operation)),
            ("params", try decodedValue(params.bytes)),
        ]
        if let t = resourceTargets {
            fields.append(("resource", .textMap([("targets", .array(t.map { .text($0) }))])))
        }
        // D-6's sender half (§4.2a as amended, MUST): a connect EXECUTE is SENT with no `author`
        // and no `capability` — BY CONSTRUCTION, here, for every caller (the client's general
        // `execute`, the outbound sub-dispatch, the interop driver), not only the
        // `authenticate`/`renew` helpers. `audience` names the peer an AUTHORED request is for,
        // so it goes with them. BEFORE: a general-path caller naming the connect path authored it.
        //
        // D-13 (amendment DRAFT 3, F155 a): the sender rule is "a connect EXECUTE is sent with
        // none of `author`, `capability`, `audience` and `expires_at`" — `expires_at` binds a
        // request to an author's deadline, and a connect operation has no author, so it goes
        // with the other three. BEFORE: `expires_at` was written on a connect EXECUTE too.
        let connect = Peer.isConnectURI(Capability.normalizeURI(uri))
        if !connect {
            if let a = author { fields.append(("author", .bytes(a))) }
            if let c = capability { fields.append(("capability", .bytes(c))) }
            if let a = audience { fields.append(("audience", .text(a))) }
            // Carried-request §3 / §6: the author's deadline.
            if let e = expiresAt { fields.append(("expires_at", .uint(e))) }
        }
        // `once` left the core at 0.8.3.40: it is an UNKNOWN member, written only by tests that
        // show a receiver ignores it (§2.10). This peer never sends it.
        if let o = once { fields.append(("once", .bool(o))) }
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
    //
    // F160 item 5 (post-0.8.3.29 DRAFT 2): `find_signature` and `find_signature_by_signer` are
    // REMOVED from this peer. A helper that returns ONE candidate is the shape of the
    // select-then-judge defect F160 closes; every verification is `Capability.signatureVerifies`.
    // BEFORE: `Wire.findSignature(target:in:)` and `Wire.findSignature(target:signer:in:)` (no
    // caller left after D-5) and `Wire.hasVerifyingSignature` (D-5's predicate, now that one).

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
