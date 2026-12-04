// PolicyPatternTests.swift — Q-8 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.md
// (post-0.8.3.23 proposal P-8, draft rev 1): `configure`'s `peer_pattern` is exactly one of
// §6.2's three forms (`default`, the 66-hex identity-hash form, a Base58 peer-id). A Base58
// value that decodes but is not `is_canonical_peer_id` → 400 unsupported_key_type; anything
// that is none of the three forms → 400 invalid_request. `invalid_peer_pattern` is never
// emitted. Driven over the wire (a real Server, a handshaken PeerClient whose seed policy
// grants `configure`).
//
// BEFORE: a decoding non-canonical Base58 value was STORED (200) — a policy that can never
// match — and every other non-form answered 400 `invalid_peer_pattern` (defined in no spec).
//
// PLANTS (each must redden a named row):
//   P8a accept a decoding non-canonical form → the SHA-256-form and 0x00-fixture rows go 200
//   P8b the old code (`invalid_peer_pattern`) → the invalid_request rows

import XCTest
import Foundation
import Crypto
@testable import EntityCoreProtocol

final class PolicyPatternTests: XCTestCase {

    let seed = Array(repeating: UInt8(0xC7), count: 32)
    let x = try! Identity(seed: Array(repeating: UInt8(0xC8), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xC9), count: 32))

    var rows: [(String, String, UInt64, String?)] {
        let sha = PeerID(keyType: 0x01, hashType: 0x01, digest: Array(SHA256.hash(data: other.publicKey))).format()
        return [
            ("canonical Ed25519", other.peerID, 200, nil),
            ("Ed25519 SHA-256 form", sha, 400, "unsupported_key_type"),
            ("go fixture 0x00/0x38 (decodes)", "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z", 400, "unsupported_key_type"),
            // post-0.8.3.24 rev 1 X-5: a declared-form 0xFE id is a peer-id on every peer, so
            // it is STORED (was 400 unsupported_key_type, "not allocated here").
            ("0xFE/0x01 32 B (declared form — X-5)", PeerID(keyType: 0xFE, hashType: 0x01,
                                                             digest: [UInt8](repeating: 7, count: 32)).format(), 200, nil),
            ("partial prefix 00abc*", "00abc*", 400, "invalid_request"),
            ("a/b", "a/b", 400, "invalid_request"),
            ("empty string", "", 400, "invalid_request"),
            ("Base58 that does not decode (truncated varint)", Base58.encode([0x80]), 400, "invalid_request"),
            ("Base58 that does not decode (empty digest)", Base58.encode([0x01, 0x00]), 400, "invalid_request"),
            // A SHORT Base58 value decoding as 0x01/0x00 with a 2-byte digest: post-0.8.3.24
            // rev 1 X-7 step 4 (decodes, not canonical) → 400 unsupported_key_type; is_peer_id's
            // 46 floor is not asked at configure. Q-R R5 (2026-10-03) had pinned
            // invalid_request here (the floor); the first port had unsupported_key_type.
            ("short Base58 decoding as 0x01/0x00 (2-byte digest)", Base58.encode([0x01, 0x00, 0xAA, 0xBB]), 400, "unsupported_key_type"),
            ("default", "default", 200, nil),
            ("66-hex identity-hash form (00 + 64 hex)", Hex.encode(other.identityHash), 200, nil),
            ("hex, uppercase (none of the forms)", Hex.encode(other.identityHash).uppercased(), 400, "invalid_request"),
        ]
    }

    // PLANTS P8a, P8b.
    func testQ8ConfigurePeerPatternForms() async throws {
        let responder = try await Peer(seed: seed, seedPolicy: .of([SeedEntry(grantee: "default", grants: [
            SeedGrant(handlers: ["system/capability"], resources: ["*", "/*/*"], operations: ["configure"], peers: ["*"]),
            // S-15 (rev-11 M1 round, B1): `configure`'s entry grants ⊆ the caller's presented
            // capability, so the caller must hold what the entry below grants (tree get).
            SeedGrant(handlers: ["system/tree"], resources: ["*", "/*/*"], operations: ["get"], peers: ["*"]),
        ])]))
        let server = try Server(peer: responder, port: 0)
        await server.start()
        let port = await server.port
        let me = x
        let client = try await bounded(10, "handshake") { try await PeerClient.connect(to: port, expecting: await responder.localPeerID, identity: me) }
        var failures: [String] = []
        for (what, pattern, st, code) in rows {
            let params = try Model.make(type: "system/capability/policy-entry", fields: [
                ("peer_pattern", .text(pattern)),
                // A READABLE grant-entry (Q-R R2: handlers/operations/resources are required;
                // the `operations`-only grant this row carried is now itself 400).
                ("grants", .array([.textMap([
                    ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
                    ("operations", .textMap([("include", .array([.text("get")]))])),
                    ("resources", .textMap([("include", .array([.text("public/*")]))])),
                ])])),
            ])
            let r = try await bounded(10, what) {
                try await client.execute(uri: "system/capability", operation: "configure", params: params)
            }
            let got = r.root.data.mapValue("result")?.mapValue("data")?.textAt("code")
            print("Q8-ROW | \(what) | \(r.root.data.uintAt("status") ?? 0) \(got ?? "")")
            if r.root.data.uintAt("status") != st || (code != nil && got != code) {
                failures.append("\(what): \(r.root.data.uintAt("status") ?? 0) \(got ?? "") — want \(st) \(code ?? "")")
            }
            XCTAssertNotEqual(got, "invalid_peer_pattern", "\(what): a code no spec defines")
        }
        await client.close()
        await server.stop()
        XCTAssertTrue(failures.isEmpty, "rows answered wrong:\n" + failures.joined(separator: "\n"))
    }
}
