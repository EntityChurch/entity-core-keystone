// LoopbackSupport.swift — shared fixtures for the transport-level rows (R-h DeadlineTests,
// R-j BoundedCloseTests): a `Connection` on one end of a socketpair, the test playing
// the remote on the other end with raw frames, and a BOUND on every call that could
// hang — preconditions included. An unbounded precondition on the go vanguard turned
// two plants into a whole-binary timeout instead of a named failure.

import XCTest
import Foundation
#if canImport(Glibc)
import Glibc
#endif
@testable import EntityCoreProtocol

struct BoundExceeded: Error, CustomStringConvertible {
    let what: String
    var description: String { "no outcome within the bound: \(what)" }
}

/// One-shot claim, so exactly one of (operation, timer) resumes the bounded wait.
final class OnceFlag: @unchecked Sendable {
    private var done = false
    private let lock = NSLock()
    func claim() -> Bool { lock.lock(); defer { lock.unlock() }; if done { return false }; done = true; return true }
}

/// Run `op`, failing with `BoundExceeded` after `seconds`. The operation is NOT
/// structured under the wait — a hung operation is abandoned (its socket is closed by
/// the test's teardown), so the test fails by name instead of hanging the suite.
func bounded<T: Sendable>(_ seconds: Double, _ what: String,
                          _ op: @escaping @Sendable () async throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { (cont: CheckedContinuation<T, Error>) in
        let once = OnceFlag()
        Task {
            do { let v = try await op(); if once.claim() { cont.resume(returning: v) } }
            catch { if once.claim() { cont.resume(throwing: error) } }
        }
        Task {
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            if once.claim() { cont.resume(throwing: BoundExceeded(what: what)) }
        }
    }
}

/// A connected AF_UNIX stream pair wrapped as the peer's own `Socket`s.
func socketPair() -> (Socket, Socket) {
    // A write to a socket the other end closed must fail with EPIPE, not kill the test
    // process — several plants close a connection the test is still writing to.
    signal(SIGPIPE, SIG_IGN)
    var fds: [Int32] = [0, 0]
    precondition(socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, &fds) == 0)
    return (Socket(fd: fds[0]), Socket(fd: fds[1]))
}

/// The remote's view of one frame, decoded.
struct RemoteFrame: Sendable {
    let type: String
    let requestID: String
    let status: UInt64?
    let code: String?
}

/// Read one frame from the raw remote end, bounded. `nil` is the connection closing.
func readRemote(_ s: Socket, within seconds: Double, _ what: String) async throws -> RemoteFrame? {
    try await bounded(seconds, what) {
        let r = await onBlockingThread { s.readFrame() }
        guard case let .frame(bytes) = r else { return nil }
        let env = try Wire.decodeEnvelope(bytes)
        return RemoteFrame(type: env.root.type,
                           requestID: env.root.data.textAt("request_id") ?? "",
                           status: env.root.data.uintAt("status"),
                           code: env.root.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }
}

/// An EXECUTE_RESPONSE for `requestID`, encoded.
func responseBytes(_ requestID: String, status: UInt64 = 200) throws -> [UInt8] {
    try Wire.encodeEnvelope(root: try Wire.buildResponse(requestID: requestID, status: status,
                                                          result: try Model.emptyParams()))
}

/// A bare EXECUTE (no author) — enough for `Connection.originate` to correlate, and
/// answered 401 by a peer's dispatch, which is a response all the same.
func bareExecute(_ requestID: String) throws -> [UInt8] {
    try Wire.encodeEnvelope(root: try Wire.buildExecute(
        requestID: requestID, uri: "system/validate/echo", operation: "echo",
        params: try Model.make(type: "primitive/any", fields: [("v", .uint(1))])))
}

/// A peer (with the §7a scaffolding) behind a `Connection` on one end of a socketpair,
/// and a CLIENT identity the remote end speaks as. `requestDispatchOutbound` builds a
/// signed dispatch-outbound EXECUTE the peer will authorize: the peer grants the client
/// `dispatch` on the handler, and the client mints the in-band reentry credential that
/// relaxes PD-2's Dimension 4 to itself (the smoke runner's shape). The peer then
/// ORIGINATES `<id>-reentry` back over the connection, and the remote decides whether
/// and when to answer it — the never-answering target R-h and R-j need.
final class ReentryFixture: @unchecked Sendable {
    let local = try! Identity(seed: Array(repeating: UInt8(0xC1), count: 32))
    let client = try! Identity(seed: Array(repeating: UInt8(0xC2), count: 32))
    let peer: Peer
    let conn: Connection
    let remote: Socket

    init() async throws {
        peer = try await Peer(seed: Array(repeating: 0xC1, count: 32), conformanceHandlers: true)
        let (a, b) = socketPair()
        conn = Connection(socket: a, peer: peer, connID: 900)
        remote = b
        await conn.start()
        // Q-R R8 (2026-10-03): the client completes the handshake first, as a real caller
        // does — a signed dispatch-outbound on a never-handshaken connection is now 401.
        let st = try await rawHandshake(remote, as: client)
        XCTAssertEqual(st, 200, "precondition: the fixture client's handshake")
    }

    func close() async { await conn.close(); remote.close() }

    func requestDispatchOutbound(_ id: String, deadlineMs: CBORValue? = nil) throws -> [UInt8] {
        let cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([SeedGrant(handlers: ["system/validate/dispatch-outbound"], resources: [],
                                         operations: ["dispatch"]).toValue()])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(client.identityHash)),
            ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ]))
        let reentryCap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/validate/echo")]))])),
                ("resources", .textMap([("include", .array([.text("/" + client.peerID + "/*")]))])),
                ("operations", .textMap([("include", .array([.text("echo")]))])),
            ])])),
            ("granter", .bytes(client.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("created_at", .uint(1)),
        ]))
        func entVal(_ b: BuiltEntity) -> CBORValue { .textMap([("type", .text(b.type)), ("data", b.data)]) }
        var fields: [(String, CBORValue)] = [
            ("target", .text("system/validate/echo")), ("operation", .text("echo")),
            ("value", .textMap([("v", .uint(42))])),
            ("reentry_capability", entVal(reentryCap)),
            ("reentry_granter", entVal(client.peerEntity)),
            ("reentry_cap_signature", entVal(try client.signatureEntity(target: reentryCap.hash))),
        ]
        if let d = deadlineMs { fields.append(("deadline_ms", d)) }
        let exec = try Wire.buildExecute(requestID: id, uri: "/" + local.peerID + "/system/validate/dispatch-outbound",
                                         operation: "dispatch",
                                         params: try Model.make(type: "primitive/any", data: .textMap(fields)),
                                         author: client.identityHash, capability: cap.hash)
        return try Wire.encodeEnvelope(root: exec, included: [
            try client.signatureEntity(target: exec.hash), client.peerEntity, cap,
            try local.signatureEntity(target: cap.hash), local.peerEntity])
    }

    /// Write raw bytes to the remote end on a blocking thread, bounded.
    func send(_ bytes: [UInt8], _ what: String) async throws {
        let s = remote
        let ok = try await bounded(10, what) { await onBlockingThread { s.writeFrame(bytes) } }
        XCTAssertTrue(ok, "write failed: \(what)")
    }
}

/// §4.1 legs 1–2 written RAW on a dialed socket (or the remote end of a socketpair): hello,
/// then authenticate signed by `id`. Returns the authenticate status (0: no answer). The
/// Q-R R8 rule (a non-connect EXECUTE before the handshake is 401) makes this the
/// precondition of every raw-socket test that sends a signed request and expects it served.
func rawHandshake(_ s: Socket, as id: Identity) async throws -> UInt64 {
    func roundTrip(_ bytes: [UInt8], _ what: String) async throws -> Envelope? {
        _ = await onBlockingThread { s.writeFrame(bytes) }
        return try await bounded(10, what) {
            let r = await onBlockingThread { s.readFrame() }
            guard case let .frame(b) = r else { return nil }
            return try Wire.decodeEnvelope(b)
        }
    }
    let hello = try Model.make(type: "system/protocol/connect/hello", fields: [
        ("peer_id", .text(id.peerID)),
        ("nonce", .bytes([UInt8](repeating: 5, count: 32))),
        ("protocols", .array([.text("entity-core/1.0")])),
        ("timestamp", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ("hash_formats", .array([.text("ecfv1-sha256")])),
        ("key_types", .array([.text("ed25519")])),
    ])
    let hx = try Wire.buildExecute(requestID: "raw-hello", uri: "system/protocol/connect", operation: "hello", params: hello)
    guard let hr = try await roundTrip(try Wire.encodeEnvelope(root: hx), "raw hello"),
          let nonce = hr.root.data.mapValue("result")?.mapValue("data")?.bytesAt("nonce") else { return 0 }
    let auth = try Model.make(type: "system/protocol/connect/authenticate", fields: [
        ("peer_id", .text(id.peerID)), ("public_key", .bytes(id.publicKey)),
        ("key_type", .text("ed25519")), ("nonce", .bytes(nonce)),
    ])
    let ax = try Wire.buildExecute(requestID: "raw-auth", uri: "system/protocol/connect", operation: "authenticate", params: auth)
    let ar = try await roundTrip(try Wire.encodeEnvelope(root: ax, included: [
        try id.signatureEntity(target: auth.hash), id.peerEntity]), "raw authenticate")
    return ar?.root.data.uintAt("status") ?? 0
}

extension Peer {
    /// `dispatch` on a connection that has completed §4.1 legs 1–2 as `id` — the
    /// handshake is run through `dispatch` itself, once per connection. Q-R R8
    /// (2026-10-03) refuses a non-connect EXECUTE on a never-handshaken connection 401;
    /// every in-process row below that dispatched a signed request on a bare `connID`
    /// and expected it AUTHORIZED was asserting that defect as a precondition. They now
    /// establish first, as a real caller does; what each one measures is unchanged.
    func dispatchEstablished(_ env: Envelope, connID: Int = 1, as id: Identity) async throws -> DispatchResult {
        if !session(connID).established {
            let hello = try Model.make(type: "system/protocol/connect/hello", fields: [
                ("peer_id", .text(id.peerID)), ("nonce", .bytes([UInt8](repeating: 9, count: 32))),
                ("protocols", .array([.text("entity-core/1.0")])),
                ("timestamp", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
                ("hash_formats", .array([.text("ecfv1-sha256")])), ("key_types", .array([.text("ed25519")])),
            ])
            let hx = try Wire.buildExecute(requestID: "est-hello", uri: "system/protocol/connect", operation: "hello", params: hello)
            let hr = await dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: hx)), connID: connID, outbound: nil)
            guard let nonce = hr.response.entity.data.mapValue("result")?.mapValue("data")?.bytesAt("nonce") else {
                XCTFail("precondition: hello as \(id.peerID) was not answered with a nonce"); return hr
            }
            let auth = try Model.make(type: "system/protocol/connect/authenticate", fields: [
                ("peer_id", .text(id.peerID)), ("public_key", .bytes(id.publicKey)),
                ("key_type", .text("ed25519")), ("nonce", .bytes(nonce)),
            ])
            let ax = try Wire.buildExecute(requestID: "est-auth", uri: "system/protocol/connect", operation: "authenticate", params: auth)
            let ar = await dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: ax, included: [
                try id.signatureEntity(target: auth.hash), id.peerEntity])), connID: connID, outbound: nil)
            XCTAssertEqual(ar.response.entity.data.uintAt("status"), 200, "precondition: the handshake as \(id.peerID)")
        }
        return await dispatch(env, connID: connID, outbound: nil)
    }
}

/// A READABLE grant-entry naming every handler, operation and local-store resource, with
/// `peers` ABSENT (its default). The credential fixtures whose subject is something other
/// than the grant (PD-2's relaxation, the §1.4 clauses) used `{}` — under Q-R R2
/// (2026-10-03) a grant missing its REQUIRED dimensions is unreadable and satisfies (and
/// relaxes) nothing, so `{}` would make every "relaxes nothing" row hold for that adjacent
/// reason and every antecedent fail.
let readableAnyGrant: CBORValue = .textMap([
    ("handlers", .textMap([("include", .array([.text("*")]))])),
    ("operations", .textMap([("include", .array([.text("*")]))])),
    ("resources", .textMap([("include", .array([.text("/*/*")]))])),
])
