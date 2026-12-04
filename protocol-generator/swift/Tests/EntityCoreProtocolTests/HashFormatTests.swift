// HashFormatTests.swift — R-e of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13: a Reserved code is
// refused AS A CODE IN AN ADDRESS (§1.2, 0.8.3.8/.12). A received entity's carried
// `content_hash` whose FORMAT this peer does not recompute is 400
// `unsupported_content_hash_format`, decided before any recompute; a supported format
// with a wrong digest stays 400 `hash_mismatch`; a hello OFFER naming a reserved
// identifier alongside a supported one is not refused for it.
//
// THE RECIPE'S SWIFT CLAIM WAS RIGHT, AND UNDERSTATED. `Wire.decodeEnvelope` neither
// format-checked nor recomputed an `included` entity: it compared the map key with the
// entity's CARRIED hash and stopped. So the ingest row had no code to change — there was
// no refusal at all — and the §1.8 item 1 MUST ("validate on receipt ... reject on
// mismatch") was unmet for `included`. Because the chain verifier finds a link's
// signature by that carried hash, a capability with edited `grants`, its original hash
// and key, and its ORIGINAL signature was admitted. `testEditedIncludedCapabilityIsRefused`
// is that input.
//
// The precedence of these refusals against other failures is §4.7's refusal order, held
// with R-f. The code for the single-failure input is not held.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class HashFormatTests: XCTestCase {

    let local = try! Identity(seed: Array(repeating: UInt8(0x51), count: 32))
    let client = try! Identity(seed: Array(repeating: UInt8(0x52), count: 32))

    let entity = try! Model.make(type: "primitive/any", fields: [("v", .uint(1))])

    func carrying(_ e: BuiltEntity, _ hash: [UInt8]) -> CBORValue {
        .textMap([("type", .text(e.type)), ("data", e.data), ("content_hash", .bytes(hash))])
    }

    func rootValue() throws -> CBORValue {
        try CBOR.decode(try Model.make(type: Wire.executeType, data: .textMap([("request_id", .text("re"))])).bytes)
    }

    /// An envelope whose `included` carries `e` under `hash`, keyed by `key` (default:
    /// the same bytes — so only the format/digest can be what is refused).
    func envelope(_ e: BuiltEntity, hash: [UInt8], key: [UInt8]? = nil) throws -> [UInt8] {
        try CBOR.encode(.textMap([
            ("root", try rootValue()),
            ("included", .map([(key: .bytes(key ?? hash), value: carrying(e, hash))])),
        ]))
    }

    func decodeError(_ bytes: [UInt8]) -> CodecError? {
        do { _ = try Wire.decodeEnvelope(bytes); return nil } catch { return error }
    }

    func reHash(_ format: UInt8, _ n: Int) -> [UInt8] { [format] + [UInt8](repeating: 0xAB, count: n) }

    // (2) a Reserved format (0x02, SHA-512 length) in an `included` address.
    // PLANT: drop the format test in `Wire.admitReceived` (it then reads hash_mismatch);
    // or drop the `.unsupportedHashFormat` arm of `preAdmissionRefusal`.
    func testReservedFormatInIncludedIsUnsupportedNotMismatch() throws {
        let err = decodeError(try envelope(entity, hash: reHash(0x02, 64)))
        XCTAssertEqual(err, .unsupportedHashFormat(0x02), "0x02 content_hash in included: got \(String(describing: err))")
        let r = Wire.preAdmissionRefusal(.unsupportedHashFormat(0x02))
        XCTAssertEqual(r.status, 400); XCTAssertEqual(r.code, "unsupported_content_hash_format")
    }

    // The same code in the ROOT's address. PLANT: as above.
    func testReservedFormatInRootIsUnsupported() throws {
        let root = try Model.make(type: Wire.executeType, data: .textMap([("request_id", .text("re-root"))]))
        let bytes = try CBOR.encode(.textMap([("root", carrying(root, reHash(0x02, 64)))]))
        XCTAssertEqual(decodeError(bytes), .unsupportedHashFormat(0x02))
    }

    // 0x01 is Validated ("MAY support"); this peer does not recompute it at ingest, so it
    // is refused WITH THE DEFINED CODE — a correct SHA-384 hash is not "mismatched".
    // PLANT: as above.
    func testUnrecomputedValidatedFormatIsUnsupportedNotMismatch() throws {
        let h = try ContentHash.contentHash(formatCode: 0x01, type: entity.type, data: entity.data)
        XCTAssertEqual(decodeError(try envelope(entity, hash: h)), .unsupportedHashFormat(0x01))
    }

    // Antecedent: a SUPPORTED format with a wrong digest is still hash_mismatch.
    // PLANT: classify every carried hash that does not bind as "unsupported".
    func testWrongDigestStaysHashMismatch() throws {
        var wrong = entity.hash; wrong[wrong.count - 1] ^= 0xFF
        guard case .hashMismatch = decodeError(try envelope(entity, hash: wrong)) else {
            return XCTFail("0x00 with a wrong digest must be hash_mismatch")
        }
    }

    // The ROOT's own digest is checked at admission. Added by the coordinator after
    // the plant "admitReceived does not compare the digest" SURVIVED every other row:
    // an `included` entry is also checked by its map key against the recomputed hash,
    // which masks the digest comparison — the root has no key, so this is the only row
    // where admitReceived's comparison is the sole guard.
    // PLANT: skip the digest comparison in admitReceived.
    func testRootWithWrongDigestIsHashMismatch() throws {
        let root = try Model.make(type: Wire.executeType, data: .textMap([("request_id", .text("re-root-digest"))]))
        var wrong = root.hash; wrong[wrong.count - 1] ^= 0xFF
        let bytes = try CBOR.encode(.textMap([("root", carrying(root, wrong))]))
        guard case .hashMismatch = decodeError(bytes) else {
            return XCTFail("a root whose 0x00 digest does not bind was admitted (or refused under the wrong cause)")
        }
    }

    // Antecedent: a malformed format VARINT is not "a code we do not run" — it cannot
    // bind, and keeps the mismatch answer. PLANT: read the first byte as the code
    // instead of decoding the varint.
    func testMalformedFormatVarintIsNotUnsupported() throws {
        let err = decodeError(try envelope(entity, hash: [0x80]))
        if case .unsupportedHashFormat = err { XCTFail("a truncated format varint was classified as an unsupported format") }
        XCTAssertNotNil(err, "a one-byte truncated varint was admitted as a hash")
    }

    // Antecedent of everything above: the honest envelope decodes.
    func testHonestIncludedEntityIsAdmitted() throws {
        XCTAssertNil(decodeError(try envelope(entity, hash: entity.hash)))
    }

    // §1.8 item 1 for `included`: an entry whose carried hash and key AGREE but do not
    // hash its `{type, data}`. The input is a real capability, really signed, with its
    // `grants` widened after signing. PLANT: bind the key to the CARRIED hash instead of
    // recomputing (this peer's shape until 2026-10-01).
    func testEditedIncludedCapabilityIsRefused() throws {
        let narrow = SeedGrant(handlers: ["system/tree"], resources: ["public/*"], operations: ["get"]).toValue()
        let wide = SeedGrant(handlers: ["*"], resources: ["*"], operations: ["*"]).toValue()
        let cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([narrow])), ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(client.identityHash)), ("created_at", .uint(1)),
        ]))
        let edited = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([wide])), ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(client.identityHash)), ("created_at", .uint(1)),
        ]))
        XCTAssertNil(decodeError(try envelope(cap, hash: cap.hash)), "ANTECEDENT: the real capability is admitted")
        guard case .hashMismatch = decodeError(try envelope(edited, hash: cap.hash)) else {
            return XCTFail("an included capability whose grants were edited under its original hash was admitted")
        }
    }

    // The same input END TO END, stated as the property rather than the mechanism: an
    // edited capability under its original hash and signature does not read outside
    // its signed scope. Driven 2026-10-01 against the pre-R-e source: 200, reading
    // `private/secret` with a `public/*` capability. Either refusal site is acceptable
    // (§1.8 blesses both mechanisms); admitting it and serving is not.
    // PLANT: as above (bind the key to the carried hash, no recompute).
    func testEditedCapabilityDoesNotReadOutsideItsSignedScope() async throws {
        let seed = Array(repeating: UInt8(0x51), count: 32)
        let peer = try await Peer(seed: seed)
        func tok(_ g: SeedGrant) throws -> BuiltEntity {
            try Model.make(type: "system/capability/token", data: .textMap([
                ("grants", .array([g.toValue()])), ("granter", .bytes(local.identityHash)),
                ("grantee", .bytes(client.identityHash)), ("created_at", .uint(1))]))
        }
        let cap = try tok(SeedGrant(handlers: ["system/tree"], resources: ["public/*"], operations: ["get"]))
        let wide = try tok(SeedGrant(handlers: ["system/tree"], resources: ["*"], operations: ["get"]))
        let secret = try Model.make(type: "primitive/string", data: .text("re-secret"))
        await peer.store.bind(path: "/" + local.peerID + "/private/secret", secret.entity)
        func get(_ presented: BuiltEntity) async throws -> UInt64? {
            let exec = try Wire.buildExecute(requestID: "re-e2e", uri: "/" + local.peerID + "/system/tree", operation: "get",
                                             params: try Model.make(type: "system/tree/get-request", fields: []),
                                             author: client.identityHash, capability: cap.hash,
                                             resourceTargets: ["private/secret"])
            let bytes = try Wire.encodeEnvelope(root: exec, included: [
                try client.signatureEntity(target: exec.hash), client.peerEntity, presented,
                try local.signatureEntity(target: cap.hash), local.peerEntity])
            guard let env = try? Wire.decodeEnvelope(bytes) else { return nil }   // refused at ingest
            return try await peer.dispatchEstablished(env, as: client).response.entity.data.uintAt("status")
        }
        let honest = try await get(cap)
        XCTAssertEqual(honest, 403, "ANTECEDENT: the honest public/* capability is refused private/secret")
        let edited = Entity(type: wide.type, data: wide.data, contentHash: cap.hash)
        let forged = BuiltEntity(entity: edited, hash: cap.hash, bytes: try edited.encode())
        let status = try await get(forged)
        XCTAssertNotEqual(status, 200, "an edited capability under its original hash read outside its signed scope")
    }

    // MARK: regression rows (already true by source read; kept so a change cannot undo them)

    // (1) tree `put` of an entity under 0x02 → unsupported; control under 0x00 → admitted.
    func testPutReservedFormatIsUnsupported() async throws {
        let peer = try await Peer(seed: Array(repeating: 0x53, count: 32))
        guard case let .refused(code, _) = await peer.admitPut(carrying(entity, reHash(0x02, 64))) else {
            return XCTFail("put admitted a 0x02 content_hash")
        }
        XCTAssertEqual(code, "unsupported_content_hash_format")
        guard case .admitted = await peer.admitPut(carrying(entity, entity.hash)) else {
            return XCTFail("ANTECEDENT: put refused an honest 0x00 entity")
        }
    }

    func hello(_ peer: Peer, connID: Int, peerID: String, hashFormats: [String]) async throws -> (UInt64?, String?) {
        let h = try Model.make(type: "system/protocol/connect/hello", fields: [
            ("peer_id", .text(peerID)),
            ("nonce", .bytes([UInt8](repeating: 7, count: 32))),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("hash_formats", .array(hashFormats.map { .text($0) })),
            ("key_types", .array([.text("ed25519")])),
            ("timestamp", .uint(1)),
        ])
        let exec = try Wire.buildExecute(requestID: "re-hello-\(connID)", uri: "system/protocol/connect",
                                         operation: "hello", params: h)
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec))
        let resp = await peer.dispatch(env, connID: connID, outbound: nil).response
        return (resp.entity.data.uintAt("status"), resp.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    // (3) a hello OFFERING a reserved identifier alongside a supported one is not refused
    // for it — it simply does not intersect. PLANT: refuse the hello when hash_formats
    // names any identifier this peer does not support.
    func testReservedIdentifierInOfferListDoesNotRefuse() async throws {
        let peer = try await Peer(seed: Array(repeating: 0x54, count: 32))
        let r = try await hello(peer, connID: 1, peerID: client.peerID, hashFormats: ["ecfv1-sha512", "ecfv1-sha256"])
        XCTAssertEqual(r.0, 200, "hello offering [sha512, sha256] answered \(r.0.map(String.init) ?? "nil") \(r.1 ?? "")")
    }

    // (4) a hello whose peer_id ENCODES a Reserved key type (0x04) — a code in an
    // address — is refused with the key table's unsupported code. Antecedent: the same
    // digest under 0x01 is accepted. PLANT: drop the hello's peer_id key-type check.
    func testHelloPeerIDWithReservedKeyTypeIsRefused() async throws {
        let peer = try await Peer(seed: Array(repeating: 0x55, count: 32))
        let reserved = PeerID(keyType: 0x04, hashType: 0x00, digest: client.publicKey).format()
        let ok = try await hello(peer, connID: 1, peerID: client.peerID, hashFormats: ["ecfv1-sha256"])
        XCTAssertEqual(ok.0, 200, "ANTECEDENT: an ed25519 peer_id hello")
        let r = try await hello(peer, connID: 2, peerID: reserved, hashFormats: ["ecfv1-sha256"])
        XCTAssertEqual(r.0, 400); XCTAssertEqual(r.1, "unsupported_key_type")
    }
}
