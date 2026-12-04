// AddressFloorTests.swift — SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1.md (core
// PROPOSAL-POST-0.8.3.24-THE-ADDRESS-IS-READ-BEFORE-THE-SIGNATURE-IN-EVERY-STATE-AND-AN-IDENTITY-KEY-IS-ALWAYS-THE-FLOOR,
// revision 1, 2026-10-05). Build items X-1, X-5, X-6, X-7, X-10 and verify rows X-2, X-3, X-9
// here; X-4 (the initiator) is in InitiatorHelloTests (it reuses that file's raw responder).
// No oracle check drives any row below; this file and run-s2.sh's floor are the gate.
//
// Every row prints `X-ROW | <id> | <what> | <answer>` so a run is its own measurement.
// BEFORE (this peer, 2026-10-05, read off the pre-change predicates the plants restore):
//   X1b `01`+64 hex peer_pattern was STORED (any 66 lowercase hex was the hex form).
//   X5a/X5c/X5d/X5f a declared-form 0xFE id was not `is_canonical_peer_id` (allocated was
//      0x01–0x03): mint 400 unsupported_key_type, peer_pattern 400, a received exclude of
//      it voided the grant (403).
//   X6a/X6b a wrong-length Ed25519 hello.peer_id was step 4, 400 invalid_request.
//   X7a `"ab"×49` was 400 unsupported_key_type (decoded before the hex test); X7b (44 chars)
//      was 400 invalid_request (is_peer_id's 46 floor).
//   X2c an established invalid path with a bad signature (or no authority) was 401 — the
//      address gate's invalid_path arm ran after verify_request on an established
//      connection (X2a/X2b were already green: the foreign-namespace row was first).
//   X3a, X9a–X9d green before the change (rows only); X-10 no generic emission to respell.
//
// PLANTS (each must redden named rows; the working tree is never planted):
//   X1p  accept any 66-char lowercase hex as the hex form            → X1b
//   X5p1 drop 0xFE from the allocated set                             → X5a, X5c, X5d, X5f
//   X5p2 step 7 at hello asks is_canonical_peer_id only               → X5e
//   X6p  restore the Ed25519 length test inside the step-4 decode     → X6a (X6c stays green)
//   X7p1 the decode test before the hex test                          → X7a
//   X7p2 is_peer_id's 46 floor ahead of step 4                        → X7b
//   X2p  the address gate after verification (established)            → X2a
//   (X4p is in InitiatorHelloTests.)

import XCTest
import Foundation
import Crypto
@testable import EntityCoreProtocol

final class AddressFloorTests: XCTestCase {

    let seed = Array(repeating: UInt8(0xD4), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xD4), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xD5), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xD6), count: 32))

    func pid(_ kt: UInt64, _ ht: UInt64, _ n: Int) -> String {
        PeerID(keyType: kt, hashType: ht, digest: [UInt8](repeating: 0x5c, count: n)).format()
    }
    /// `Base58(fe 01 ‖ 01 ‖ 32 B)` — 0xFE in its declared form (§1.5: SHA-256-form, 32 B).
    var fe: String { pid(0xFE, 0x01, 32) }
    var ed25519Long: String { pid(0x01, 0x00, 33) }
    var ed25519Short: String { pid(0x01, 0x00, 31) }
    func sha(_ id: Identity) -> String {
        PeerID(keyType: 0x01, hashType: 0x01, digest: Array(SHA256.hash(data: id.publicKey))).format()
    }

    var policy: SeedPolicy {
        .of([SeedEntry(grantee: "default", grants: [
            SeedGrant(handlers: ["system/capability"], resources: ["*", "/*/*"],
                      operations: ["request", "configure", "delegate"], peers: ["*"]),
        ])])
    }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }
    func put(_ g: CBORValue, _ k: String, _ v: CBORValue?) -> CBORValue {
        guard case let .map(pairs) = g else { return g }
        var out = pairs.filter { $0.key != .text(k) }
        if let v { out.append((key: .text(k), value: v)) }
        return .map(out)
    }
    var mintGrant: CBORValue {
        .textMap([("handlers", scope(["system/capability"])), ("operations", scope(["request"])),
                  ("resources", scope(["*"])), ("peers", scope(["*"]))])
    }
    var echoGrant: CBORValue {
        .textMap([("handlers", scope(["system/validate/echo"])), ("operations", scope(["echo"])),
                  ("resources", scope(["/*/*"])), ("peers", scope(["*"]))])
    }

    func code(_ e: Envelope) -> String { e.root.data.mapValue("result")?.mapValue("data")?.textAt("code") ?? "" }
    func status(_ e: Envelope) -> UInt64 { e.root.data.uintAt("status") ?? 0 }
    func answer(_ e: Envelope) -> (UInt64, String) { (status(e), status(e) == 200 ? "" : code(e)) }

    func check(_ f: inout [String], _ id: String, _ what: String, _ got: (UInt64, String), _ want: (UInt64, String)) {
        print("X-ROW | \(id) | \(what) | \(got.0) \(got.1)")
        if got.0 != want.0 || got.1 != want.1 { f.append("\(id) \(what): \(got.0) \(got.1) — want \(want.0) \(want.1)") }
    }
    func check(_ f: inout [String], _ id: String, _ what: String, _ got: Bool, _ want: Bool) {
        print("X-ROW | \(id) | \(what) | \(got)")
        if got != want { f.append("\(id) \(what): \(got), want \(want)") }
    }

    // MARK: fixtures — a real Server and a handshaken PeerClient as `x`

    let signer = PeerBox()

    func withClient(_ body: (PeerClient) async throws -> Void) async throws {
        let responder = try await Peer(seed: seed, seedPolicy: policy, conformanceHandlers: true)
        let server = try Server(peer: responder, port: 0)
        await server.start()
        let port = await server.port
        let me = x
        signer.peer = responder   // -K §3.2: this test's signing act records what it signs
        let client = try await bounded(10, "handshake") { try await PeerClient.connect(to: port, expecting: await responder.localPeerID, identity: me) }
        try await body(client)
        await client.close()
        await server.stop()
    }

    func mint(_ client: PeerClient, _ op: String, _ grants: [CBORValue], pattern: String? = nil) async throws -> (UInt64, String) {
        var fields: [(String, CBORValue)] = []
        if op == "configure" { fields.append(("peer_pattern", .text(pattern ?? Hex.encode(other.identityHash)))) }
        fields.append(("grants", .array(grants)))
        let type = op == "configure" ? "system/capability/policy-entry" : "system/capability/request"
        let params = try Model.make(type: type, data: .textMap(fields))
        let r = try await bounded(10, op) { try await client.execute(uri: "system/capability", operation: op, params: params) }
        return answer(r)
    }

    /// A signed echo EXECUTE as `x` at `uri`, presenting a capability `local → x` carrying
    /// `grants`; `badSignature` signs another target instead of the EXECUTE.
    func echo(_ client: PeerClient, _ rid: String, uri: String? = nil, _ grants: [CBORValue],
              badSignature: Bool = false) async throws -> (UInt64, String) {
        let c = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array(grants)),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ]))
        let params = try Model.make(type: "primitive/any", fields: [("v", .uint(1))])
        let exec = try Wire.buildExecute(
            requestID: rid, uri: uri ?? "/" + local.peerID + "/system/validate/echo", operation: "echo",
            params: params, author: x.identityHash, capability: c.hash, audience: local.peerID)
        let sig = try x.signatureEntity(target: badSignature ? params.hash : exec.hash)
        let inc: [BuiltEntity] = [sig, x.peerEntity, c, local.peerEntity, try local.signatureEntity(target: c.hash)]
        let env = try Wire.encodeEnvelope(root: exec, included: inc)
        let conn = client.connection
        await signer.record(envelope: env)
        let r = try await bounded(10, rid) { try await conn.execute(env, requestID: rid) }
        return answer(r)
    }

    func treeGet(_ client: PeerClient, _ seg: String) async throws -> (UInt64, String) {
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        let r = try await bounded(10, seg) { try await client.execute(uri: "/" + seg + "/system/tree", operation: "get", params: params) }
        return answer(r)
    }

    // MARK: fixtures — §4.7 connect through Peer.dispatch on one session

    final class Conn {
        let peer: Peer
        let connID = 21
        let binding = [UInt8](repeating: 0x4D, count: 32)
        init(_ peer: Peer) { self.peer = peer }
    }

    func conn() async throws -> Conn {
        let c = Conn(try await Peer(seed: seed))
        await c.peer.openSession(c.connID, binding: c.binding, role: .responder)
        return c
    }

    func connect(_ c: Conn, _ op: String, _ params: BuiltEntity, included: [BuiltEntity] = []) async throws -> (UInt64, String) {
        let exec = try Wire.buildExecute(requestID: "x-\(op)", uri: "system/protocol/connect", operation: op, params: params)
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: included))
        let res = await c.peer.dispatchRecorded(env, connID: c.connID, outbound: nil)
        if res.endSession { return (0, "session ended, no frame") }
        let r = res.response
        let st = r.entity.data.uintAt("status") ?? 0
        return (st, st == 200 ? "" : (r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code") ?? ""))
    }

    /// An authenticate by `x` with `peer_id` replaced — its proof names that peer_id and is
    /// signed by `x` when `signed`, absent otherwise.
    func authenticate(_ c: Conn, peerID: String, signed: Bool = true) async throws -> (UInt64, String) {
        let params = try authenticateParams(x, extra: [("peer_id", .text(peerID))])
        let env = try Wire.decodeEnvelope(try authenticateEnvelope(x, binding: c.binding, requestID: "x-authenticate",
                                                                   params: params, proofPeerID: peerID,
                                                                   includeSignature: signed, includeProof: signed))
        let res = await c.peer.dispatchRecorded(env, connID: c.connID, outbound: nil)
        let r = res.response
        let st = r.entity.data.uintAt("status") ?? 0
        return (st, st == 200 ? "" : (r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code") ?? ""))
    }

    // MARK: - X-1 — a hex peer_pattern is `00` + 64 lowercase hex, on every home

    // PLANT X1p (X1b).
    func testX1HexPeerPatternIsTheFloorWidth() async throws {
        var f: [String] = []
        let h64 = String(repeating: "ab", count: 32)
        try await withClient { client in
            check(&f, "X1a", "\"00\"+64 hex (control)", try await mint(client, "configure", [mintGrant], pattern: "00" + h64), (200, ""))
            check(&f, "X1a", "own identity hash hex (control)", try await mint(client, "configure", [mintGrant], pattern: Hex.encode(other.identityHash)), (200, ""))
            check(&f, "X1b", "\"01\"+64 hex (66 chars, not 00)", try await mint(client, "configure", [mintGrant], pattern: "01" + h64), (400, "invalid_request"))
            check(&f, "X1c", "\"00\"+96 hex (98 chars)", try await mint(client, "configure", [mintGrant], pattern: "00" + String(repeating: "ab", count: 48)), (400, "invalid_request"))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - X-5 — is_canonical_peer_id reads §1.5's tables, never local support

    // PLANT X5p1 (X5a).
    func testX5aIsCanonicalPeerIDReadsTheTable() throws {
        var f: [String] = []
        XCTAssertEqual(Array(try Base58.decode(fe).prefix(3)), [0xfe, 0x01, 0x01], "FE's varint(0xFE) is fe 01")
        check(&f, "X5a", "FE = Base58(fe 01 ‖ 01 ‖ 32 B)", Capability.isCanonicalPeerID(fe), true)
        check(&f, "X5b", "FE with a 31 B digest", Capability.isCanonicalPeerID(pid(0xFE, 0x01, 31)), false)
        check(&f, "X5b", "FE with a 33 B digest", Capability.isCanonicalPeerID(pid(0xFE, 0x01, 33)), false)
        check(&f, "X5b", "0xFE/0x00 32 B (not its canonical hash_type)", Capability.isCanonicalPeerID(pid(0xFE, 0x00, 32)), false)
        check(&f, "X5h", "0xF0/0x01 32 B (allocated, no declared form)", Capability.isCanonicalPeerID(pid(0xF0, 0x01, 32)), false)
        check(&f, "X5h", "0xFD/0x01 32 B (allocated, no declared form)", Capability.isCanonicalPeerID(pid(0xFD, 0x01, 32)), false)
        check(&f, "X5a", "0x04/0x00 32 B (Reserved: declared form, not allocated)", Capability.isCanonicalPeerID(pid(0x04, 0x00, 32)), false)
        check(&f, "X5a", "0xFF/0x01 32 B (Reserved for protocol use)", Capability.isCanonicalPeerID(pid(0xFF, 0x01, 32)), false)
        check(&f, "X5a", "own Ed25519 id (control)", Capability.isCanonicalPeerID(local.peerID), true)
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // PLANT X5p1 (X5c, X5f).
    func testX5MintAndPeerPatternAdmitADeclaredFormFE() async throws {
        var f: [String] = []
        let f0 = pid(0xF0, 0x01, 32)
        XCTAssertEqual(Array(try Base58.decode(f0).prefix(2)), [0xf0, 0x01])
        try await withClient { client in
            for op in ["configure", "request"] {    // delegate: 501 on this peer, no mint column
                check(&f, "X5c", "\(op) peers include [FE]", try await mint(client, op, [put(mintGrant, "peers", scope([fe]))]), (200, ""))
                check(&f, "X5c", "\(op) peers {include:[*], exclude:[FE]}",
                      try await mint(client, op, [put(mintGrant, "peers", .textMap([("include", .array([.text("*")])), ("exclude", .array([.text(fe)]))]))]),
                      (200, ""))
                check(&f, "X5h", "\(op) peers include [Base58(f0 01 ‖ 01 ‖ 32 B)]", try await mint(client, op, [put(mintGrant, "peers", scope([f0]))]), (400, "unsupported_key_type"))
            }
            check(&f, "X5f", "peer_pattern FE", try await mint(client, "configure", [mintGrant], pattern: fe), (200, ""))
            check(&f, "X5f", "peer_pattern 0xF0/0x01 32 B (no declared form)", try await mint(client, "configure", [mintGrant], pattern: f0), (400, "unsupported_key_type"))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // PLANT X5p1 (X5d).
    func testX5dReceivedExcludeOfFEIsReadable() async throws {
        var f: [String] = []
        func excl(_ p: String) -> CBORValue { .textMap([("include", .array([.text("*")])), ("exclude", .array([.text(p)]))]) }
        try await withClient { client in
            check(&f, "X5d", "dispatch peers {include:[*], exclude:[FE]}, caller x", try await echo(client, "x5d", [put(echoGrant, "peers", excl(fe))]), (200, ""))
            // Control. The recipe's control names the CALLER; but `peers` is tested against the
            // peer under test, `extract_peer(execute.uri, local_peer_id)` (§3.6 `peers` row,
            // §5.2) — the LOCAL peer on inbound dispatch — so excluding the caller excludes
            // nothing (200, recorded as a recipe finding) and the refusing control excludes the
            // local peer.
            check(&f, "X5d", "dispatch peers {include:[*], exclude:[local]} (control)", try await echo(client, "x5d-ctl", [put(echoGrant, "peers", excl(local.peerID))]), (403, "capability_denied"))
            check(&f, "X5d", "dispatch peers {include:[*], exclude:[caller x]} (recipe's control, not the peer under test)", try await echo(client, "x5d-caller", [put(echoGrant, "peers", excl(x.peerID))]), (200, ""))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // PLANT X5p2 (X5e). This peer does NOT implement 0xFE (Ed25519 only). (0.8.3.26: there is
    // no `hello` request; the initiator's peer_id rides only in `authenticate`.)
    func testX5eAuthenticateStillRefusesFE() async throws {
        var f: [String] = []
        let c = try await conn()
        check(&f, "X5e", "signed authenticate.peer_id = FE", try await authenticate(c, peerID: fe), (400, "unsupported_key_type"))
        let c2 = try await conn()
        check(&f, "X5e", "signed authenticate canonical (antecedent)", try await authenticate(c2, peerID: x.peerID), (200, ""))
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    func testX5gFEFirstSegmentIsAValidPath() async throws {
        var f: [String] = []
        check(&f, "X5g", "validate_absolute_path /FE/app/x", Capability.validateAbsolutePath("/" + fe + "/app/x"), true)
        try await withClient { client in
            // A valid path naming a foreign namespace: §1.4's 400 invalid_request, not invalid_path.
            check(&f, "X5g", "wire /FE/system/tree", try await treeGet(client, fe), (400, "invalid_request"))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - X-6 — a wrong-length peer_id decodes; at authenticate it is step 7

    // PLANT X6p (X6a red; X6c stays green).
    func testX6WrongLengthPeerIDAtAuthenticateIsStepSeven() async throws {
        var f: [String] = []
        let rows: [(String, String, String, (UInt64, String))] = [
            ("X6a", "Base58(01 00 ‖ 33 B)", ed25519Long, (400, "unsupported_key_type")),
            ("X6b", "Base58(01 00 ‖ 31 B)", ed25519Short, (400, "unsupported_key_type")),
            ("X6c", "not Base58 (contains 0)", "0" + String(x.peerID.dropFirst()), (400, "invalid_request")),
            ("X6d", "truncated varint Base58([0x81])", Base58.encode([0x81]), (400, "invalid_request")),
            ("X6d", "empty digest Base58([01 00])", Base58.encode([0x01, 0x00]), (400, "invalid_request")),
            ("X6", "canonical (control)", x.peerID, (200, "")),
        ]
        for (id, what, p, want) in rows {
            let c = try await conn()
            check(&f, id, "authenticate.peer_id \(what)", try await authenticate(c, peerID: p), want)
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // A form §1.5 does not admit is ordered with the key types (§4.7 step 7, 0.8.3.26), so it
    // is refused AHEAD of §4.6 steps 1–3: an authenticate with no proof and no signature is
    // still 400 unsupported_key_type (never 401 authentication_failed, never identity_mismatch).
    func testX6eAuthenticateWrongLengthIsUnsupportedKeyType() async throws {
        var f: [String] = []
        for (what, p) in [("Base58(01 00 ‖ 33 B)", ed25519Long), ("Base58(01 00 ‖ 31 B)", ed25519Short)] {
            let c = try await conn()
            check(&f, "X6e", "unsigned authenticate.peer_id \(what)", try await authenticate(c, peerID: p, signed: false), (400, "unsupported_key_type"))
        }
        let c = try await conn()
        check(&f, "X6e", "unsigned authenticate canonical (control: step 1)", try await authenticate(c, peerID: x.peerID, signed: false), (401, "authentication_failed"))
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - X-7 — configure classifies a peer_pattern in one stated order

    // PLANTS X7p1 (X7a), X7p2 (X7b).
    func testX7ConfigureClassificationOrder() async throws {
        var f: [String] = []
        let ab49 = String(repeating: "ab", count: 49)
        XCTAssertEqual(ab49.count, 98)
        XCTAssertNotNil(try? PeerID.parse(ab49), "X7a's input must also decode as Base58, or the row asks nothing")
        XCTAssertLessThan(ed25519Short.count, 46, "X7b's input must sit under is_peer_id's floor")
        let rows: [(String, String, String, (UInt64, String))] = [
            ("X7a", "\"ab\"×49 (98 lowercase hex, also decodes)", ab49, (400, "invalid_request")),
            ("X7b", "Base58(01 00 ‖ 31 B) (\(ed25519Short.count) chars)", ed25519Short, (400, "unsupported_key_type")),
            ("X7c", "Base58(01 00 ‖ 33 B)", ed25519Long, (400, "unsupported_key_type")),
            ("X7d", "own canonical id", local.peerID, (200, "")),
            ("X7d", "\"00\"+64 hex", "00" + String(repeating: "cd", count: 32), (200, "")),
            ("X7d", "default", "default", (200, "")),
            ("X7e", "a/b", "a/b", (400, "invalid_request")),
            ("X7e", "empty string", "", (400, "invalid_request")),
            ("X7e", "00abc*", "00abc*", (400, "invalid_request")),
            ("X7e", "*", "*", (400, "invalid_request")),
            ("X7f", "Base58(01 01 ‖ 32 B) (Ed25519 SHA-256-form)", sha(other), (400, "unsupported_key_type")),
        ]
        try await withClient { client in
            for (id, what, p, want) in rows {
                check(&f, id, "peer_pattern \(what)", try await mint(client, "configure", [mintGrant], pattern: p), want)
            }
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - X-2 (verify) — the address before verify_request, in every state

    // PLANT X2p (X2a). X2c was RED on this peer before this sweep (401) and is fixed here.
    func testX2AddressBeforeVerificationWhenEstablished() async throws {
        var f: [String] = []
        let foreign = "/" + other.peerID + "/system/validate/echo"
        try await withClient { client in
            check(&f, "X2a", "foreign namespace, bad signature", try await echo(client, "x2a", uri: foreign, [echoGrant], badSignature: true), (400, "invalid_request"))
            check(&f, "X2b", "foreign namespace, capability with an unreadable grant (peers [garbage])",
                  try await echo(client, "x2b", uri: foreign, [put(echoGrant, "peers", scope(["garbage"]))]), (400, "invalid_request"))
            check(&f, "X2c", "/foo/system/validate/echo, bad signature", try await echo(client, "x2c", uri: "/foo/system/validate/echo", [echoGrant], badSignature: true), (400, "invalid_path"))
            check(&f, "X2c", "Ed25519 SHA-256-form first segment, bad signature",
                  try await echo(client, "x2c-sha", uri: "/" + sha(local) + "/system/validate/echo", [echoGrant], badSignature: true), (400, "invalid_path"))
            // Controls: own namespace with a bad signature is auth-class (X-10's generic 401
            // spelling); own namespace verified is served.
            check(&f, "X2", "own namespace, bad signature (control; X-10 generic 401)", try await echo(client, "x2-own-bad", [echoGrant], badSignature: true), (401, "authentication_failed"))
            check(&f, "X2", "own namespace, unreadable grant (control: authz)", try await echo(client, "x2-own-unr", [put(echoGrant, "peers", scope(["garbage"]))]), (403, "capability_denied"))
            check(&f, "X2", "own namespace, verified (control)", try await echo(client, "x2-own", [echoGrant]), (200, ""))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - X-3 and X-10 — before establishment; the connect state refusals

    // 0.8.3.26 §4.2: before establishment anything but `authenticate` ends the session with no
    // frame (X3a answered 401 authentication_failed until this round). After establishment a
    // `hello` is an unimplemented connect operation (501, §4.7 step 2) and a second
    // `authenticate` is 409 connection_already_established (step 3).
    func testX3aRelativeOwnNamespaceBeforeHandshakeAndX10Spellings() async throws {
        var f: [String] = []
        let c = try await conn()
        let exec = try Wire.buildExecute(requestID: "x3a", uri: "system/tree", operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []))
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec))
        let res = await c.peer.dispatchRecorded(env, connID: c.connID, outbound: nil)
        check(&f, "X3a", "pre-establishment RELATIVE own-namespace EXECUTE ends the session, no frame", res.endSession, true)
        check(&f, "X10", "authenticate (antecedent)", try await authenticate(c, peerID: x.peerID), (200, ""))
        check(&f, "X10", "hello after establishment (501, step 2)", try await connect(c, "hello", try Model.emptyParams()), (501, "unsupported_operation"))
        check(&f, "X10", "second authenticate (409, step 3)", try await authenticate(c, peerID: x.peerID), (409, "connection_already_established"))
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - X-9 (verify) — ECF: which code each malformation takes, at the decoder

    func testX9DecoderCodes() {
        var f: [String] = []
        let rows: [(String, String, [UInt8], String)] = [
            ("X9a", "stray break ff", [0xff], "invalid_request"),
            ("X9b", "ai 31 on major 0 (1f)", [0x1f], "invalid_request"),
            ("X9b", "ai 31 on major 1 (3f)", [0x3f], "invalid_request"),
            ("X9b", "ai 31 on major 6 (df 05)", [0xdf, 0x05], "invalid_request"),
            ("X9c", "f8 00", [0xf8, 0x00], "invalid_request"),
            ("X9d", "f8 20 (control: well-formed, unassigned)", [0xf8, 0x20], "non_canonical_ecf"),
        ]
        for (id, what, b, want) in rows {
            var got = "decoded"
            do { _ = try CBOR.decode(b) } catch { got = Wire.preAdmissionRefusal(error).code }
            check(&f, id, what, (400, got), (400, want))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }
}
