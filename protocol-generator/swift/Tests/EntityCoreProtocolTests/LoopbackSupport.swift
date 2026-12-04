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

/// The remote's view of one frame, decoded. `name` is the envelope's §3.3 name, which a
/// response to it must carry as `request`.
struct RemoteFrame: Sendable {
    let type: String
    let requestID: String
    let status: UInt64?
    let code: String?
    var name: [UInt8] = []
}

/// Read one frame from the remote end of a session, bounded. `nil` is the session ending
/// (CLOSE, the transport's end, or a failure).
func readRemote(_ s: SessionChannel, within seconds: Double, _ what: String) async throws -> RemoteFrame? {
    try await bounded(seconds, what) {
        let r = await onBlockingThread { s.readFrame() }
        guard case let .frame(bytes) = r else { return nil }
        let env = try Wire.decodeEnvelope(bytes)
        return RemoteFrame(type: env.root.type,
                           requestID: env.root.data.textAt("request_id") ?? "",
                           status: env.root.data.uintAt("status"),
                           code: env.root.data.mapValue("result")?.mapValue("data")?.textAt("code"),
                           name: env.name)
    }
}

/// The identity a `markEstablishedForTesting(remote:)` session's far end answers as.
let testRemote = try! Identity(seed: Array(repeating: UInt8(0xEE), count: 32))

/// An EXECUTE_RESPONSE for `requestID`, encoded — SIGNED over its root by `signer` and NAMING
/// the envelope it answers (§3.3, 0.8.3.27: a caller discards anything else, on every
/// binding). `name` defaults to the name of `bareExecute(requestID)`, the request most rows
/// answer. `signer: nil` writes the unsigned, unnamed response the fold made a discard.
func responseBytes(_ requestID: String, status: UInt64 = 200, name: [UInt8]? = nil,
                   signer: Identity? = testRemote) throws -> [UInt8] {
    let root = try Wire.buildResponse(requestID: requestID, status: status, result: try Model.emptyParams())
    guard let signer else { return try Wire.encodeEnvelope(root: root) }
    let n = try name ?? Wire.decodeEnvelope(try bareExecute(requestID)).name
    return try Wire.sealResponse(root: root, included: [], request: n, signer: signer)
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
    let remote: SessionChannel
    /// The client's capability for `dispatch`, a root signed with the peer's key by this
    /// fixture — so the fixture records it (-K §3.2, `recordOffProtocolRoots`).
    let cap: BuiltEntity

    init() async throws {
        peer = try await Peer(seed: Array(repeating: 0xC1, count: 32), conformanceHandlers: true)
        cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([SeedGrant(handlers: ["system/validate/dispatch-outbound"], resources: [],
                                         operations: ["dispatch"]).toValue()])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(client.identityHash)),
            ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ]))
        await peer.recordOffProtocolRoots([cap])
        let (c, r) = try await responderSession(peer: peer, connID: 900)
        conn = c
        remote = r
        let st = try await rawAuthenticate(remote, as: client)
        XCTAssertEqual(st, 200, "precondition: the fixture client's authenticate")
    }

    func close() async { await conn.abort(); remote.close() }

    func requestDispatchOutbound(_ id: String, deadlineMs: CBORValue? = nil) throws -> [UInt8] {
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
                                         author: client.identityHash, capability: cap.hash,
                                         audience: local.peerID)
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

/// One frame read on a session channel, BOUNDED: a read the code under test never satisfies
/// fails the test by name instead of hanging the suite.
func readFrameBounded(_ ch: SessionChannel, _ what: String, within seconds: Double = 10) async throws -> ChannelRead {
    try await bounded(seconds, what) { await onBlockingThread { ch.readFrame() } }
}

/// The key exchange over a socketpair: the responder's side on `a`, the initiator's on `b`,
/// run concurrently. Both channels are returned with the transport ciphers in place.
func sessionPair(entropy: SessionEntropy = .system) async throws -> (responder: SessionChannel, initiator: SessionChannel) {
    let (a, b) = socketPair()
    async let r: SessionChannel? = onBlockingThread { SessionChannel.respond(a, budget: ByteBudget(), entropy: entropy) }
    let i = try await onBlockingThread { () -> Result<SessionChannel, Error> in
        Result { try SessionChannel.initiate(b, entropy: entropy) }
    }.get()
    guard let resp = await r else { throw SessionError.handshakeFailed("responder") }
    return (resp, i)
}

/// A peer's RESPONDER session on one end of a socketpair, exactly as `Server.serve` runs it —
/// key exchange, `openSession`, the first frame, then the `Connection` — and the test's
/// INITIATOR channel on the other end, with the first frame already read and checked (§4.7).
func responderSession(peer: Peer, connID: Int) async throws -> (Connection, SessionChannel) {
    let (resp, ini) = try await sessionPair()
    await peer.openSession(connID, binding: resp.binding, role: .responder)
    let first = try await peer.responderFirstFrame(binding: resp.binding)
    XCTAssertTrue(resp.writeFrame(first), "precondition: the first frame was written")
    let conn = Connection(channel: resp, peer: peer, connID: connID, role: .responder)
    await conn.start()
    guard case let .frame(fb) = await onBlockingThread({ ini.readFrame() }) else {
        throw SessionError.handshakeFailed("no first frame")
    }
    let env = try Wire.decodeEnvelope(fb)
    let pid = await peer.localPeerID
    XCTAssertNil(PeerClient.firstFrameDefect(env, expecting: pid, binding: ini.binding),
                 "precondition: the responder's first frame authenticates")
    return (conn, ini)
}

/// The INITIATOR's `authenticate` params for `id` (§3.8), every declared member present.
func authenticateParams(_ id: Identity, extra: [(String, CBORValue)] = [],
                        drop: Set<String> = []) throws -> BuiltEntity {
    var fields: [(String, CBORValue)] = [
        ("peer_id", .text(id.peerID)), ("public_key", .bytes(id.publicKey)),
        ("key_type", .text("ed25519")), ("protocols", .array([.text("entity-core/1.0")])),
        ("timestamp", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ("hash_formats", .array([.text("ecfv1-sha256")])), ("key_types", .array([.text("ed25519")])),
    ].filter { !drop.contains($0.0) }
    for (k, v) in extra {
        fields.removeAll { $0.0 == k }
        fields.append((k, v))
    }
    return try Model.make(type: "system/protocol/connect/authenticate", fields: fields)
}

/// An `authenticate` envelope (§4.6): no author, no capability; `included` the signer's
/// `system/peer`, its `session-proof` and the signature over the proof. Every part can be
/// varied by a test.
func authenticateEnvelope(_ id: Identity, binding: [UInt8], requestID: String = "raw-auth",
                          params: BuiltEntity? = nil, role: String = "initiator", proofPeerID: String? = nil,
                          signer: Identity? = nil, includeSignature: Bool = true,
                          includeProof: Bool = true, extra: [BuiltEntity] = [],
                          proofChannel: String? = ChannelBinding.ecs.rawValue,
                          proofDeclarations: [UInt8]? = nil, omitDeclarations: Bool = false) throws -> [UInt8] {
    let p = try params ?? authenticateParams(id)
    // §4.6 (0.8.3.27): the proof names the binding and covers these params (their hash) unless
    // a row varies either; both are required, so a row omitting one is a refusal row.
    let proof = try Peer.sessionProof(role: role, peerID: proofPeerID ?? id.peerID, binding: binding,
                                      declarations: omitDeclarations ? nil : (proofDeclarations ?? p.hash),
                                      channel: proofChannel)
    var inc: [BuiltEntity] = [id.peerEntity]
    if includeProof { inc.append(proof) }
    if includeSignature { inc.append(try (signer ?? id).signatureEntity(target: proof.hash)) }
    if let s = signer, !s.peerEntity.hash.elementsEqual(id.peerEntity.hash) { inc.append(s.peerEntity) }
    var seen = Set<HashKey>()
    inc = (inc + extra).filter { seen.insert(HashKey($0.hash)).inserted }
    let x = try Wire.buildExecute(requestID: requestID, uri: "system/protocol/connect", operation: "authenticate", params: p)
    return try Wire.encodeEnvelope(root: x, included: inc)
}

/// §4.6 written RAW on the initiator's channel: `authenticate` as `id`, bound to the
/// channel's own `h`. Returns the response status (0: no answer).
func rawAuthenticate(_ s: SessionChannel, as id: Identity) async throws -> UInt64 {
    let bytes = try authenticateEnvelope(id, binding: s.binding)
    _ = await onBlockingThread { s.writeFrame(bytes) }
    let r = try await readRemote(s, within: 10, "raw authenticate")
    return r?.status ?? 0
}

/// Dial a `Server` and run the key exchange, then read and check the first frame (§4.7) — the
/// session is NOT established: nothing has authenticated the initiator.
func dialUnauthenticated(port: UInt16, expecting peerID: String) async throws -> SessionChannel {
    let sock = try Listener.tcpConnect(port: port)
    let ch = try await onBlockingThread { () -> Result<SessionChannel, Error> in
        Result { try SessionChannel.initiate(sock) }
    }.get()
    let first = try await bounded(10, "first frame") { await onBlockingThread { ch.readFrame() } }
    guard case let .frame(fb) = first else { throw SessionError.handshakeFailed("no first frame") }
    XCTAssertNil(PeerClient.firstFrameDefect(try Wire.decodeEnvelope(fb), expecting: peerID, binding: ch.binding))
    return ch
}

/// Dial a `Server` and establish a session as `id`, RAW: key exchange, first frame (§4.7),
/// `authenticate` (§4.6). The returned channel is the initiator's, established.
func dialSession(port: UInt16, as id: Identity, expecting peerID: String) async throws -> SessionChannel {
    let sock = try Listener.tcpConnect(port: port)
    let ch = try await onBlockingThread { () -> Result<SessionChannel, Error> in
        Result { try SessionChannel.initiate(sock) }
    }.get()
    let first = try await bounded(10, "first frame") { await onBlockingThread { ch.readFrame() } }
    guard case let .frame(fb) = first else { throw SessionError.handshakeFailed("no first frame") }
    XCTAssertNil(PeerClient.firstFrameDefect(try Wire.decodeEnvelope(fb), expecting: peerID, binding: ch.binding))
    let st = try await rawAuthenticate(ch, as: id)
    XCTAssertEqual(st, 200, "precondition: authenticate as \(id.peerID)")
    return ch
}

/// The peer a socket fixture serves, held so a test that signs a root with that peer's key can
/// record it before the envelope goes on the wire (`recordOffProtocolRoots(envelope:)`).
final class PeerBox: @unchecked Sendable {
    var peer: Peer?
    func record(envelope bytes: [UInt8]) async { await peer?.recordOffProtocolRoots(envelope: bytes) }
}

extension Peer {
    /// -K DRAFT 2 §3.2, *a root signed outside any operation of the peer's own*: "Such a root
    /// is recorded by the act that signs it, through a tree write to its record path … Until
    /// it is recorded, it is refused here." Fixtures in this suite sign capability ROOTS with
    /// the peer's own key in-process — exactly that act — so a fixture that means its root to
    /// be honoured records it, through here. Every root (`parent` absent) among `entities`
    /// whose single `granter` is this peer, or whose multi-granter lists it as a signer, gets
    /// its record bound at `system/capability/issued/{hex(h)}`. A record authorizes nothing by
    /// itself (signature and chain are still checked), so recording a root the peer never
    /// signed changes no verdict.
    ///
    /// The -K rows themselves (`KDraft2Tests`) never come through here: they write or omit the
    /// record explicitly.
    func recordOffProtocolRoots(_ entities: [Entity]) async {
        let local = identity.identityHash
        for e in entities where e.type == "system/capability/token" && e.data.mapValue("parent") == nil {
            let mine: Bool
            if let g = e.data.bytesAt("granter") {
                mine = g.elementsEqual(local)
            } else if let mg = Capability.multiGranter(of: e) {
                mine = mg.signers.contains { $0.elementsEqual(local) }
            } else {
                mine = false
            }
            guard mine, let h = e.contentHash ?? (try? e.computeContentHash()) else { continue }
            await store.bind(path: issuanceRecordPath(h), Entity(type: e.type, data: e.data, contentHash: h))
        }
    }

    func recordOffProtocolRoots(_ built: [BuiltEntity]) async {
        await recordOffProtocolRoots(built.map { Entity(type: $0.type, data: $0.data, contentHash: $0.hash) })
    }

    func recordOffProtocolRoots(_ env: Envelope) async {
        await recordOffProtocolRoots(Array(env.included.values))
    }

    /// The same, for an envelope a test is about to put on the wire.
    func recordOffProtocolRoots(envelope bytes: [UInt8]) async {
        if let env = try? Wire.decodeEnvelope(bytes) { await recordOffProtocolRoots(env) }
    }

    /// `dispatch`, after the fixture's signing act has recorded the roots it signed with this
    /// peer's key (`recordOffProtocolRoots`).
    func dispatchRecorded(_ env: Envelope, connID: Int, outbound: OutboundDispatch?) async -> DispatchResult {
        await recordOffProtocolRoots(env)
        return await dispatch(env, connID: connID, outbound: outbound)
    }

    /// Open session `connID` with a fresh binding (as a key exchange would) and run
    /// `authenticate` as `id` through `dispatch` (`extra` rides in its `included`).
    func authenticateSession(_ connID: Int, as id: Identity, extra: [BuiltEntity] = [],
                             params: BuiltEntity? = nil) async throws -> DispatchResult {
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        openSession(connID, binding: h, role: .responder)
        return await dispatch(try Wire.decodeEnvelope(try authenticateEnvelope(id, binding: h, requestID: "est-auth",
                                                                                params: params, extra: extra)),
                              connID: connID, outbound: nil)
    }

    /// `dispatch` on a session that has completed §4.1 as `id`: a session is opened with a
    /// fresh binding (as a key exchange would), and `authenticate` is run through `dispatch`
    /// itself, once per session. What each in-process row measures is unchanged.
    func dispatchEstablished(_ env: Envelope, connID: Int = 1, as id: Identity) async throws -> DispatchResult {
        if !session(connID).established {
            let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
            openSession(connID, binding: h, role: .responder)
            let ar = await dispatch(try Wire.decodeEnvelope(try authenticateEnvelope(id, binding: h, requestID: "est-auth")),
                                    connID: connID, outbound: nil)
            XCTAssertEqual(ar.response.entity.data.uintAt("status"), 200, "precondition: authenticate as \(id.peerID)")
        }
        return await dispatchRecorded(env, connID: connID, outbound: nil)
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
