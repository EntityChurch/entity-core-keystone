// InvalidPathPreAuthTests.swift — Q-5 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.md
// (post-0.8.3.23 proposal P-5, draft rev 1; operator accepted 2026-10-03). A
// PRE-ESTABLISHMENT non-connect EXECUTE whose canonicalized path fails
// validate_absolute_path is 400 invalid_path, evaluated before authentication and before
// the foreign-namespace row. On an ESTABLISHED connection this file pinned verify_request
// first (401 stays 401), then invalid_path — REVERSED by post-0.8.3.24 proposal rev 1 X-2:
// the address gate precedes verify_request in every state, so an invalid path is 400
// invalid_path whatever the signature or authority (testQ5Established now asserts that).
// X-3's row (X3a) is testQ5PreEstablishment's "own namespace, relative (control)" → 401.
//
// Pre-establishment rows are written raw on a dialed socket with no handshake (a real
// Server); established rows go through a handshaken PeerClient.
//
// BEFORE (this peer, the M1 reconciliation's answer): every pre-establishment invalid
// path answered 401 authentication_failed.
//
// PLANTS (each must redden a named row):
//   P5a the invalid-path test below the verdict on pre-est → testQ5PreEstablishment ( `/foo/…` row 401)
//   P5b (retired by X-2: the arm now applies in every state; X2p in AddressFloorTests is its plant)

import XCTest
import Foundation
import Crypto
@testable import EntityCoreProtocol

final class InvalidPathPreAuthTests: XCTestCase {

    let seed = Array(repeating: UInt8(0xE5), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xE5), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xE6), count: 32))

    func sha(_ id: Identity) -> String {
        PeerID(keyType: 0x01, hashType: 0x01, digest: Array(SHA256.hash(data: id.publicKey))).format()
    }

    func execute(_ rid: String, _ uri: String) throws -> [UInt8] {
        try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: rid, uri: uri, operation: "get",
            params: try Model.make(type: "system/tree/get-request", fields: [])))
    }

    // PLANT P5a.
    func testQ5PreEstablishment() async throws {
        let p = try await Peer(seed: seed)
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        let rows: [(String, String, UInt64, String)] = [
            ("/foo/system/tree", "/foo/system/tree", 400, "invalid_path"),
            ("./system/tree", "./system/tree", 400, "invalid_path"),
            ("*/system/tree", "*/system/tree", 400, "invalid_path"),
            ("Ed25519 SHA-256-form first segment (the local key)", "/" + sha(local) + "/system/tree", 400, "invalid_path"),
            ("Ed25519 SHA-256-form first segment (a foreign key)", "/" + sha(x) + "/system/tree", 400, "invalid_path"),
            ("own namespace (control: authentication)", "/" + local.peerID + "/system/tree", 401, "authentication_failed"),
            ("own namespace, relative (control)", "system/tree", 401, "authentication_failed"),
            ("canonical foreign namespace (control: address)", "/" + x.peerID + "/system/tree", 400, "invalid_request"),
        ]
        var failures: [String] = []
        let s = try Listener.dial(port: port)
        defer { s.close() }
        for (i, (what, uri, st, code)) in rows.enumerated() {
            let rid = "q5-\(i)"
            let frame = try execute(rid, uri)
            _ = await onBlockingThread { s.writeFrame(frame) }
            let a = try? await readRemote(s, within: 10, what)
            print("Q5-ROW | pre-est | \(what) | \(a?.status ?? 0) \(a?.code ?? "") rid=\(a?.requestID ?? "")")
            if a?.status != st || a?.code != code || a?.requestID != rid {
                failures.append("pre-est \(what): \(a?.status ?? 0) \(a?.code ?? "") — want \(st) \(code)")
            }
        }
        await server.stop()
        XCTAssertTrue(failures.isEmpty, failures.joined(separator: "\n"))
    }

    // PLANT P5b.
    func testQ5Established() async throws {
        let p = try await Peer(seed: seed)
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        let me = x
        let client = try await bounded(10, "handshake") { try await PeerClient.connect(to: port, identity: me) }
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        var failures: [String] = []
        func code(_ e: Envelope) -> String { e.root.data.mapValue("result")?.mapValue("data")?.textAt("code") ?? "" }
        for uri in ["/foo/system/tree", "/" + sha(local) + "/system/tree"] {
            // Established, a BAD SIGNATURE (over another target), invalid path → 400
            // invalid_path (X-2; was 401).
            let rid = "q5-badsig-\(uri.count)"
            let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: "get", params: params,
                                             author: x.identityHash, capability: client.capabilityHash)
            let wrongSig = try x.signatureEntity(target: params.hash)
            var inc: [BuiltEntity] = [wrongSig, x.peerEntity]
            for (_, e) in client.capabilityIncluded {
                inc.append(BuiltEntity(entity: e, hash: e.contentHash ?? [], bytes: (try? e.encode()) ?? []))
            }
            let env = try Wire.encodeEnvelope(root: exec, included: inc)
            let conn = client.connection
            let bad = try await bounded(10, "bad signature \(uri)") { try await conn.execute(env, requestID: rid) }
            print("Q5-ROW | established | bad signature, \(uri) | \(bad.root.data.uintAt("status") ?? 0) \(code(bad))")
            if bad.root.data.uintAt("status") != 400 || code(bad) != "invalid_path" { failures.append("established bad signature \(uri): \(code(bad))") }
            // Established, unauthenticated (no author/capability) → 400 invalid_path (X-2; was 401).
            let un = try await bounded(10, "unauthenticated \(uri)") {
                try await client.execute(uri: uri, operation: "get", params: params, includeAuthority: false)
            }
            if un.root.data.uintAt("status") != 400 || code(un) != "invalid_path" { failures.append("established unauthenticated \(uri): \(code(un))") }
            // Established, valid → 400 invalid_path.
            let ok = try await bounded(10, "valid \(uri)") {
                try await client.execute(uri: uri, operation: "get", params: params)
            }
            print("Q5-ROW | established | valid, \(uri) | \(ok.root.data.uintAt("status") ?? 0) \(code(ok))")
            if ok.root.data.uintAt("status") != 400 || code(ok) != "invalid_path" {
                failures.append("established valid \(uri): \(code(ok))")
            }
        }
        await client.close()
        await server.stop()
        XCTAssertTrue(failures.isEmpty, failures.joined(separator: "\n"))
    }
}
