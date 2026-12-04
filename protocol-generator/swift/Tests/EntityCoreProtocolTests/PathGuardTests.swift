// PathGuardTests.swift — Q-3 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.md
// (post-0.8.3.23 proposal P-3, draft rev 1): §5.4 `validate_absolute_path`'s `.21` arm
// fires only when the first segment decodes AND its key_type has a DECLARED canonical
// form (§1.5's table: 0x01–0x0A, 0xFE) AND the hash_type is another one. A key_type with
// no declared form is left to `is_peer_id` (Base58, ≥ 46). `is_canonical_peer_id` does not
// change (allocated = 0x01/0x02/0x03) and the path guard does not call it.
//
// EVIDENCE rows (absolute path, first segment):
//   (a) go's fixture 1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z (0x00/0x38) → passes
//       (dispatched: the foreign-namespace 400 invalid_request, not invalid_path)
//   (b) Ed25519 SHA-256 form                → invalid_path
//   (c) 0x04 (Reserved, declared identity) with hash_type 0x01 → invalid_path
//   (d) 0x0B with any hash_type, ≥ 46 chars → passes
//   (e) 0xFE with 0x00 → invalid_path; 0xFE with 0x01 → passes
//   (f) canonical Ed25519 → passes (control)
// Each row is asked of `validateAbsolutePath`, of `pathFlexOK` (a resource target) and over
// the wire (a real Server, a handshaken PeerClient).
//
// PLANTS (each must redden a named row):
//   Q3a the literal guard (`!isCanonicalPeerID`)       → (a), (d), (e-pass)
//   Q3b no guard                                       → (b), (c)
//   Q3c declared set = allocated only (0x01–0x03)      → (c), (e-refuse)

import XCTest
import Foundation
import Crypto
@testable import EntityCoreProtocol

final class PathGuardTests: XCTestCase {

    let seed = Array(repeating: UInt8(0xA3), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xA3), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xA4), count: 32))

    static let goFixture = "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z"

    func id(_ kt: UInt64, _ ht: UInt64) -> String {
        PeerID(keyType: kt, hashType: ht, digest: [UInt8](repeating: 0x5c, count: 32)).format()
    }

    /// (row, first segment, passes validate_absolute_path?)
    var rows: [(String, String, Bool)] {
        [
            ("(a) go fixture 0x00/0x38", Self.goFixture, true),
            ("(b) Ed25519 SHA-256 form", PeerID(keyType: 0x01, hashType: 0x01,
                                               digest: Array(SHA256.hash(data: x.publicKey))).format(), false),
            ("(c) 0x04/0x01 (Reserved, declared identity)", id(0x04, 0x01), false),
            ("(c') 0x08/0x00 (Reserved, declared SHA-256)", id(0x08, 0x00), false),
            ("(d) 0x0B/0x00", id(0x0B, 0x00), true),
            ("(d) 0x0B/0x01", id(0x0B, 0x01), true),
            ("(d) 0x0B/0x07", id(0x0B, 0x07), true),
            ("(d') 0xF0/0x00 (experimental range, no declared form)", id(0xF0, 0x00), true),
            ("(e-refuse) 0xFE/0x00", id(0xFE, 0x00), false),
            ("(e-pass) 0xFE/0x01", id(0xFE, 0x01), true),
            ("(f) canonical Ed25519 (control)", x.peerID, true),
            ("(f') 0x02/0x01 canonical Ed448 form", id(0x02, 0x01), true),
        ]
    }

    func testQ3RowInputsAreWhatTheyClaim() throws {
        let f = try PeerID.parse(Self.goFixture)
        XCTAssertEqual(f.keyType, 0x00)
        XCTAssertEqual(f.hashType, 0x38)
        for (what, seg, _) in rows {
            XCTAssertGreaterThanOrEqual(seg.count, 46, "\(what): shorter than is_peer_id's floor")
            XCTAssertTrue(Capability.isPeerID(seg), "\(what): not is_peer_id")
        }
    }

    // PLANTS Q3a, Q3b, Q3c.
    func testQ3ValidateAbsolutePathReadsTheDeclaredForm() async throws {
        let p = try await Peer(seed: seed)
        var failures: [String] = []
        for (what, seg, passes) in rows {
            let path = "/" + seg + "/app/x"
            if Capability.validateAbsolutePath(path) != passes { failures.append("validate_absolute_path \(what)") }
            let flex = await p.pathFlexOK(path)
            if flex != passes { failures.append("pathFlexOK \(what)") }
        }
        XCTAssertTrue(failures.isEmpty, "rows answered wrong:\n" + failures.joined(separator: "\n"))
    }

    // PLANTS Q3a, Q3b, Q3c — the dispatch arm. A passing segment names a foreign namespace
    // (§1.4's 400 invalid_request); a refused one is 400 invalid_path; the local peer's
    // own canonical id dispatches (control).
    func testQ3WireDispatchReadsTheDeclaredForm() async throws {
        let responder = try await Peer(seed: seed)
        let server = try Server(peer: responder, port: 0)
        await server.start()
        let port = await server.port
        let me = x
        let client = try await bounded(10, "handshake") { try await PeerClient.connect(to: port, expecting: await responder.localPeerID, identity: me) }
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        var failures: [String] = []
        for (what, seg, passes) in rows {
            let r = try await bounded(10, what) {
                try await client.execute(uri: "/" + seg + "/system/tree", operation: "get", params: params)
            }
            let code = r.root.data.mapValue("result")?.mapValue("data")?.textAt("code")
            let want = passes ? "invalid_request" : "invalid_path"
            print("Q3-ROW | \(what) | \(r.root.data.uintAt("status") ?? 0) \(code ?? "")")
            if r.root.data.uintAt("status") != 400 || code != want { failures.append("\(what): \(code ?? "-"), want \(want)") }
        }
        let ownURI = "/" + local.peerID + "/system/tree"
        let own = try await bounded(10, "local") {
            try await client.execute(uri: ownURI, operation: "get", params: params)
        }
        XCTAssertNotEqual(own.root.data.uintAt("status"), 400, "control: the local namespace was refused 400")
        XCTAssertTrue(failures.isEmpty, "wire rows answered wrong:\n" + failures.joined(separator: "\n"))
        await client.close()
        await server.stop()
    }

    // `is_canonical_peer_id` did not change at Q-3 (allocated = 0x01/0x02/0x03 then). The
    // post-0.8.3.24 proposal rev 1 (X-5) widened ALLOCATED to §1.5's table — 0xF0–0xFE — so a
    // declared-form 0xFE/0x01 32 B id IS canonical now (this row asserted false until then).
    func testQ3IsCanonicalPeerIDIsUnchanged() {
        XCTAssertTrue(Capability.isCanonicalPeerID(x.peerID))
        XCTAssertTrue(Capability.isCanonicalPeerID(id(0x02, 0x01)))
        XCTAssertTrue(Capability.isCanonicalPeerID(id(0x03, 0x01)))
        XCTAssertTrue(Capability.isCanonicalPeerID(id(0xFE, 0x01)), "X-5: a declared-form 0xFE id is a peer-id")
        for (what, s) in [("0x04/0x00", id(0x04, 0x00)),
                          ("go fixture", Self.goFixture), ("0x0B/0x00", id(0x0B, 0x00))] {
            XCTAssertFalse(Capability.isCanonicalPeerID(s), "\(what) became a peer-id")
        }
    }
}
