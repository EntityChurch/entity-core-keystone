// PeerClient.swift — the initiator side of a connection (§4.1 handshake + execute).
//
// A client-style initiator (§4.1 legs 1–2; client does not serve inbound — leg 3
// is reachability-gated and not sent). It dials, runs hello → authenticate, holds
// the session's initial capability (§4.4), and issues authenticated EXECUTEs. For
// the §6.13b reentry self-check the client ALSO runs a Connection reader so it can
// answer the target's reentrant EXECUTE (B-role on the same connection, §7a.2a).

import struct Foundation.Data

/// An established outbound session to a remote peer.
public final class PeerClient: @unchecked Sendable {
    public let identity: Identity
    public let connection: Connection
    private let socket: Socket
    /// Remote peer_id learned at hello.
    public private(set) var remotePeerID: String = ""
    /// The initial capability token hash delivered at authenticate (§4.4).
    public private(set) var capabilityHash: [UInt8]?
    /// The full included set from the authenticate response (token, granter, sig).
    public private(set) var capabilityIncluded: [HashKey: Entity] = [:]
    private var seq: UInt64 = 0
    private let seqLock = NSLockBox()

    /// Dial + handshake. `servePeer` (optional) makes this initiator ALSO answer
    /// inbound EXECUTEs on the connection (B-role for the §6.13b reentry self-check).
    public static func connect(to port: UInt16, identity: Identity, servePeer: Peer? = nil) async throws -> PeerClient {
        let socket = try Listener.dial(port: port)
        // The Connection's `peer` answers any inbound EXECUTE (reentry B-role). For a
        // pure client with no serve peer, supply `identity`'s own peer so an
        // unexpected inbound EXECUTE is handled rather than crashing; a client that
        // never receives one (legs 1–2) simply never uses it.
        let backingPeer: Peer
        if let sp = servePeer { backingPeer = sp } else { backingPeer = try await Peer(seed: identity.seed) }
        let connID = await backingPeer.allocateInitiatorConnID()
        let conn = Connection(socket: socket, peer: backingPeer, connID: connID)
        let client = PeerClient(identity: identity, connection: conn, socket: socket)
        await conn.start()
        try await client.handshake()
        // Q-R R8: the dialer's side of the connection is established now — the responder's
        // reentrant EXECUTE on it must be served, not refused as pre-handshake.
        await backingPeer.markInitiatorEstablished(connID, remotePeerID: client.remotePeerID)
        return client
    }

    init(identity: Identity, connection: Connection, socket: Socket) {
        self.identity = identity
        self.connection = connection
        self.socket = socket
    }

    func nextRequestID() -> String {
        seqLock.withLock { seq += 1; return "c-\(seq)" }
    }

    /// §4.1 legs 1–2: hello → authenticate.
    func handshake() async throws {
        // Leg 1: hello (EXECUTE on system/protocol/connect, no auth fields).
        // Every declared hello field (§4.4/§4.5): a responder running §4.7's step 4
        // (R-f′, 0.8.3.14) refuses a hello without `nonce` as 400 invalid_request.
        var helloNonce = [UInt8](repeating: 0, count: 32)
        for i in 0..<32 { helloNonce[i] = UInt8.random(in: 0...255) }
        let helloParams = try Model.make(type: "system/protocol/connect/hello", fields: [
            ("peer_id", .text(identity.peerID)),
            ("nonce", .bytes(helloNonce)),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("timestamp", .uint(nowMillis())),
            ("hash_formats", .array([.text("ecfv1-sha256")])),
            ("key_types", .array([.text("ed25519")])),
        ])
        let helloReqID = nextRequestID()
        let helloExec = try Wire.buildExecute(
            requestID: helloReqID, uri: "system/protocol/connect", operation: "hello", params: helloParams)
        let helloEnv = try Wire.encodeEnvelope(root: helloExec)
        let helloResp = try await connection.execute(helloEnv, requestID: helloReqID)
        // §4.7 step 4, the INITIATOR's half (post-0.8.3.23 proposal P-4, draft rev 1): both
        // legs of `hello` are `hello` entities and §3.8 binds each. A response hello that
        // fails §3.8's declarations — `timestamp` absent is the driven case — means the
        // handshake has FAILED: close, send no coded frame (it answers no request), and
        // surface the failure to the caller of the dial. Until this sweep the initiator read
        // `nonce` and `peer_id` and nothing else, so a responder omitting `timestamp` was
        // authenticated against — two permissive peers agreeing on a defect (rust §1.1).
        let helloResult = helloResp.root.data.mapValue("result") ?? .null
        let defect = helloResp.root.data.uintAt("status") == 200
            ? PeerClient.helloResponseDefect(helloResult) : "hello response status is not 200"
        guard defect == nil, let helloData = helloResult.mapValue("data"),
              let nonce = helloData.bytesAt("nonce") else {
            await connection.close()
            throw HandshakeError.helloResponseRejected(defect ?? "hello response carries no nonce")
        }
        remotePeerID = helloData.textAt("peer_id") ?? ""

        // Leg 2: authenticate. Build the authenticate entity, sign it, include the
        // peer + signature (§4.6).
        let authEntity = try Model.make(type: "system/protocol/connect/authenticate", fields: [
            ("peer_id", .text(identity.peerID)),
            ("public_key", .bytes(identity.publicKey)),
            ("key_type", .text("ed25519")),
            ("nonce", .bytes(nonce)),
        ])
        let sig = try identity.signatureEntity(target: authEntity.hash)
        let authReqID = nextRequestID()
        let authParams = try Model.make(type: "system/protocol/connect/authenticate", fields: [
            ("peer_id", .text(identity.peerID)),
            ("public_key", .bytes(identity.publicKey)),
            ("key_type", .text("ed25519")),
            ("nonce", .bytes(nonce)),
        ])
        let authExec = try Wire.buildExecute(
            requestID: authReqID, uri: "system/protocol/connect", operation: "authenticate", params: authParams)
        // included carries the signature over the authenticate entity + our peer.
        let authEnv = try Wire.encodeEnvelope(root: authExec, included: [sig, identity.peerEntity])
        let authResp = try await connection.execute(authEnv, requestID: authReqID)
        guard authResp.root.data.uintAt("status") == 200 else { throw SocketError.cannotConnect }
        // §4.4: result is system/capability/grant; token + granter + sig in included.
        capabilityHash = authResp.root.data.mapValue("result")?.mapValue("data")?.bytesAt("token")
        capabilityIncluded = authResp.included
    }

    /// Issue an authenticated EXECUTE. Builds + signs the EXECUTE, bundles author +
    /// capability + chain into `included`, awaits the response.
    public func execute(uri: String, operation: String, params: BuiltEntity,
                        resourceTargets: [String]? = nil, includeAuthority: Bool = true) async throws -> Envelope {
        let reqID = nextRequestID()
        let author = identity.identityHash
        let exec = try Wire.buildExecute(
            requestID: reqID, uri: uri, operation: operation, params: params,
            author: includeAuthority ? author : nil,
            capability: includeAuthority ? capabilityHash : nil,
            resourceTargets: resourceTargets)
        let sig = try identity.signatureEntity(target: exec.hash)
        var included: [BuiltEntity] = [sig, identity.peerEntity]
        if includeAuthority {
            // Bundle the capability chain (token + granter peer + token sig) from
            // the authenticate response's included (§5.8 full chain in included).
            for (_, e) in capabilityIncluded {
                included.append(BuiltEntity(entity: e, hash: e.contentHash ?? [], bytes: (try? e.encode()) ?? []))
            }
        }
        let env = try Wire.encodeEnvelope(root: exec, included: included)
        return try await connection.execute(env, requestID: reqID)
    }

    public func close() async { await connection.close() }

    /// §3.8's `system/protocol/connect/hello` declarations, asked of the RESPONSE leg (P-4):
    /// the result is a `hello` entity whose data carries `peer_id` (text that is a canonical
    /// peer-id, §5.2 / §1.5 — X-4), `nonce` (bytes), `protocols` (a non-empty text array) and `timestamp`
    /// (`primitive/uint` — REQUIRED, its value never judged), and whose optional lists
    /// (`hash_formats`, `key_types`, `compression`, `encryption`) are absent or text
    /// arrays. The same membership the responder's step 4 holds a request hello to.
    /// `nil`: conforms; otherwise the first defect, named.
    static func helloResponseDefect(_ result: CBORValue) -> String? {
        guard result.textAt("type") == "system/protocol/connect/hello" else { return "result is not a hello entity" }
        guard let d = result.mapValue("data"), case .map = d else { return "hello data is not a map" }
        // `peer_id` is a `peer_id` field, so §1.5's form rule binds it too (post-0.8.3.24
        // proposal rev 1, X-4): a value `is_canonical_peer_id` rejects — a wrong digest length,
        // the SHA-256 spelling of an Ed25519 key — fails the handshake. Until this sweep any
        // value that merely DECODED (§7.4) was accepted and recorded as the remote identity.
        guard let pid = d.textAt("peer_id") else { return "peer_id absent" }
        guard (try? PeerID.parse(pid)) != nil else { return "peer_id does not decode" }
        guard PeerID.isCanonical(pid) else { return "peer_id is not a canonical peer-id" }
        guard d.bytesAt("nonce") != nil else { return "nonce absent or not bytes" }
        guard let protos = d.arrayAt("protocols"), !protos.isEmpty, protos.allSatisfy({ $0.textValue != nil }) else {
            return "protocols absent, empty or not a text array"
        }
        guard d.uintAt("timestamp") != nil else { return "timestamp absent or not a uint" }
        for k in ["hash_formats", "key_types", "compression", "encryption"] {
            if let v = d.mapValue(k), !(v.arrayValue?.allSatisfy({ $0.textValue != nil }) ?? false) {
                return "\(k) present and not a text array"
            }
        }
        return nil
    }
}

/// An initiator-side handshake failure (P-4): the dial is surfaced as failed and the
/// connection is closed with no coded frame.
public enum HandshakeError: Error, Equatable {
    case helloResponseRejected(String)
}
