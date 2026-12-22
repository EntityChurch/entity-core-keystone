// PeerClient.swift — the INITIATOR side of a session (§4.0, §4.1, §4.6, §4.7).
//
// A dial names a peer (§4.7 *A dial names a peer*): `connect` takes the peer-id the caller
// chose, runs the key exchange, authenticates the responder from its first frame by §4.7's
// checks in order — any failure ends the session with no frame — and only then identifies
// itself with `authenticate`. This peer makes no discovery dial.
//
// The session is symmetric (§4.1): the client runs a `Connection` reader, so an EXECUTE the
// responder sends once the session is established is served by `servePeer` (§6.13b reentry).

import struct Foundation.Data

/// An established outbound session to a remote peer.
public final class PeerClient: @unchecked Sendable {
    public let identity: Identity
    public let connection: Connection
    let channel: SessionChannel
    /// The peer this client dialed — the authenticated responder.
    public let remotePeerID: String
    /// The responder's `hello` (§3.8) from its first frame, its content hash, and the
    /// responder's session proof (§4.6) — what §4.7 checked.
    public let remoteHello: CBORValue
    public private(set) var remoteHelloHash: [UInt8] = []
    public private(set) var remoteProof: Entity?
    /// The registered binding this session runs (§4.0a).
    public var channelBinding: ChannelBinding { channel.channel }
    /// The initial capability token hash delivered at authenticate (§4.4).
    public private(set) var capabilityHash: [UInt8]?
    /// The full included set from the authenticate response (token, granter, sig).
    public private(set) var capabilityIncluded: [HashKey: Entity] = [:]
    /// The `authenticate` exchange as it crossed: the response this client accepted, and the
    /// name of the envelope it sent (§3.3) — what the interop check re-verifies.
    public private(set) var authenticateResponse: Envelope?
    public private(set) var authenticateRequestName: [UInt8]?

    /// Dial `port`, expecting `peerID`, and establish the session. `servePeer` (optional) makes
    /// this initiator ALSO serve the EXECUTEs the responder sends on the session, and sends the
    /// responder a `grant` (§4.4: "a serving peer that dials sends `grant` with at least its
    /// floor"). Without it the client serves nothing and grants nothing.
    ///
    /// `binding` is the registered binding the ADDRESS names (§4.0a): nothing is negotiated, and
    /// a dial that fails is never redialed over another binding (PLAIN §4 rule 2).
    ///
    /// -41-B G14 (§4.10(i), DRAFT 10): the establishment is BOUNDED from its start to a verified
    /// `authenticate` response — the TCP connect and the binding's exchange included — by the
    /// declared `dialBoundMs` (10 s, the RECOMMENDED value). Past it the dial fails, and so does
    /// everything waiting on it: this peer shares no dial between callers, so each establishment
    /// has exactly one waiter, the caller of `connect`, and it tries one address under one
    /// binding, so there is no profile walk to bound. BEFORE (until 2026-12-01): nothing bounded
    /// the initiator — a counterpart that accepted and never wrote held the dial forever.
    public static func connect(to port: UInt16, host: String = "127.0.0.1", binding: ChannelBinding = .ecs,
                               expecting peerID: String, identity: Identity,
                               servePeer: Peer? = nil, boundMs: UInt64 = dialBoundMs) async throws -> PeerClient {
        try await bounded(boundMs) { socket in
            let channel = try await openChannel(socket: socket, binding: binding)
            return try await establish(channel: channel, expecting: peerID, identity: identity, servePeer: servePeer)
        } connect: { leftMs in
            try Listener.tcpConnect(host: host, port: port, timeoutMs: leftMs)
        }
    }

    /// §4.10(i)'s declared dial bound: from starting a dial to a verified `authenticate` response.
    public static let dialBoundMs: UInt64 = 10_000

    /// Run one establishment under the dial bound. The clock starts BEFORE the TCP connect: the
    /// connect is given what is left of the bound (`connect`'s argument, in ms), and the watchdog
    /// then sleeps only what the connect left. A watchdog ends the stream at the deadline
    /// (`shutdownBoth`), which fails every blocked read and the pending `authenticate`; the
    /// caller then sees `dialDeadline`. A dial that finishes first disarms it under one lock, so
    /// the watchdog never touches a session that was established. BEFORE (until 2026-12-01, found
    /// reading the cohort against DRAFT 10): the connect ran first with its own full bound and the
    /// watchdog was armed after it with another, so a slow connect and a silent counterpart held
    /// the dial for up to twice `boundMs`.
    static func bounded(_ boundMs: UInt64, _ body: (Socket) async throws -> PeerClient,
                        connect: (Int32) throws -> Socket) async throws -> PeerClient {
        let deadline = monotonicNanos() + boundMs * 1_000_000
        func leftNs() -> UInt64 {
            let now = monotonicNanos()
            return now < deadline ? deadline - now : 0
        }
        let state = DialState()
        let socket = try connect(Int32(clamping: max(1, leftNs() / 1_000_000)))
        let remaining = leftNs()
        guard remaining > 0 else {
            socket.close()
            throw HandshakeError.dialDeadline(boundMs)
        }
        let watchdog = Task.detached {
            try? await Task.sleep(nanoseconds: remaining)
            if state.fire() { socket.shutdownBoth() }
        }
        defer { watchdog.cancel() }
        do {
            let client = try await body(socket)
            if state.finish() { return client }
            await client.connection.abort()
            throw HandshakeError.dialDeadline(boundMs)
        } catch {
            if state.fired { throw HandshakeError.dialDeadline(boundMs) }
            throw error
        }
    }

    /// The dial's one race: the deadline or the establishment, whichever claims it first.
    final class DialState: @unchecked Sendable {
        private let lock = NSLockBox()
        private var done = false
        private var didFire = false
        func fire() -> Bool { lock.withLock { if done { return false }; done = true; didFire = true; return true } }
        func finish() -> Bool { lock.withLock { if done { return false }; done = true; return true } }
        var fired: Bool { lock.withLock { didFire } }
    }

    /// A DISCOVERY dial (§4.7 *A dial names a peer*): authenticates *a* key, not one the caller
    /// chose. Never made implicitly — only a caller that has accepted trust on first use asks
    /// for it (the interop host's `-check`, which dials an address and learns who is there).
    /// The responder's proof `peer_id` becomes the dialed peer, and every §4.7 check then runs
    /// against it unchanged.
    public static func discover(host: String, port: UInt16, binding: ChannelBinding,
                                identity: Identity, boundMs: UInt64 = dialBoundMs) async throws -> PeerClient {
        try await bounded(boundMs) { socket in
            let channel = try await openChannel(socket: socket, binding: binding)
            let first = await onBlockingThread { channel.readFrame() }
            guard case let .frame(bytes) = first, let env = try? Wire.decodeEnvelope(bytes),
                  let proof = env.included.values.first(where: { $0.type == "system/protocol/connect/session-proof" }),
                  let pid = proof.data.textAt("peer_id") else {
                channel.close()
                throw HandshakeError.responderRejected("no first frame with a session proof")
            }
            return try await establish(channel: channel, firstFrame: env, expecting: pid, identity: identity, servePeer: nil)
        } connect: { leftMs in
            try Listener.tcpConnect(host: host, port: port, timeoutMs: leftMs)
        }
    }

    /// The binding's exchange over a connected TCP stream.
    static func openChannel(socket: Socket, binding: ChannelBinding) async throws -> SessionChannel {
        do {
            return try await onBlockingThread { () -> Result<SessionChannel, Error> in
                Result { try SessionChannel.initiate(socket, binding: binding) }
            }.get()
        } catch {
            socket.close()
            throw error
        }
    }

    /// The initiator's half of §4.1 on a channel whose key exchange is complete: read the
    /// responder's first frame, authenticate it (§4.7), then send `authenticate` (§4.6).
    static func establish(channel: SessionChannel, firstFrame: Envelope? = nil, expecting peerID: String,
                          identity: Identity, servePeer: Peer?) async throws -> PeerClient {
        let env: Envelope
        if let f = firstFrame {
            env = f
        } else {
            let first = await onBlockingThread { channel.readFrame() }
            guard case let .frame(bytes) = first, let e = try? Wire.decodeEnvelope(bytes) else {
                channel.close()
                throw HandshakeError.responderRejected("no first frame")
            }
            env = e
        }
        // F160 item 6 (post-0.8.3.29 DRAFT 2): the identity this session records is THE CANDIDATE
        // THAT SATISFIED §4.7's check, never a second selection from `included`.
        let remotePeer: Entity
        switch PeerClient.authenticateFirstFrame(env, expecting: peerID, binding: channel.binding,
                                                 channel: channel.channel) {
        case let .defect(defect):
            // Any failure ends the session with no frame: the initiator answers no request.
            channel.close()
            throw HandshakeError.responderRejected(defect)
        case let .authenticated(responder):
            remotePeer = responder
        }
        let backingPeer: Peer
        if let sp = servePeer { backingPeer = sp } else { backingPeer = try await Peer(seed: identity.seed) }
        let connID = await backingPeer.allocateInitiatorConnID()
        await backingPeer.openSession(connID, binding: channel.binding, role: .initiator,
                                      address: channel.socket.peerAddress(),
                                      channel: channel.channel, suite: channel.suite)
        let conn = Connection(channel: channel, peer: backingPeer, connID: connID, role: .initiator)
        let client = PeerClient(identity: identity, connection: conn, channel: channel,
                                remotePeerID: peerID, remoteHello: env.root.data)
        client.remoteHelloHash = env.root.contentHash ?? []
        client.remoteProof = env.included.values.first { $0.type == "system/protocol/connect/session-proof" }
        await conn.start()
        do {
            try await client.authenticate(remoteIdentityHash: remotePeer.contentHash ?? [],
                                          grantFrom: servePeer)
        } catch {
            let why = await conn.endReason
            await conn.abort()
            if let e = error as? SocketError, e == .cannotConnect, !why.isEmpty {
                throw HandshakeError.responderRejected("authenticate: the session ended (\(why))")
            }
            throw error
        }
        return client
    }

    init(identity: Identity, connection: Connection, channel: SessionChannel,
         remotePeerID: String, remoteHello: CBORValue) {
        self.identity = identity
        self.connection = connection
        self.channel = channel
        self.remotePeerID = remotePeerID
        self.remoteHello = remoteHello
    }

    /// A fresh `request_id` per call: 16 random bytes, hex (F108, `Wire.freshRequestID`). A
    /// resend is a new request, so an id never repeats — across concurrent calls and across a
    /// reconnect. BEFORE: a per-client counter (`c-1`, `c-2`, …) that restarted with each new
    /// client, so a resend on a new connection reused its first send's id.
    func nextRequestID() -> String { Wire.freshRequestID() }

    /// EVERY `system/peer` in `included` whose `peer_id_of` (§7.4) is `peerID` — §4.7's
    /// candidates. F160 items 3/6: BEFORE this was `responderPeer`, the FIRST such entity in
    /// hash-table order, read twice (by the check and again by `establish`).
    static func responderCandidates(_ env: Envelope, peerID: String) -> [Entity] {
        env.included.values.filter { $0.type == "system/peer" && Capability.peerIDOf($0) == peerID }
    }

    /// §4.7's eight checks on the responder's first frame, in order. `nil` = authenticated;
    /// otherwise the first failure, named. `channel` is the binding the initiator DIALED.
    static func firstFrameDefect(_ env: Envelope, expecting dialed: String, binding h: [UInt8],
                                 channel: ChannelBinding = .ecs) -> String? {
        switch authenticateFirstFrame(env, expecting: dialed, binding: h, channel: channel) {
        case .authenticated: return nil
        case let .defect(d): return d
        }
    }

    /// What §4.7's check of the responder's first frame decided: the `system/peer` that
    /// satisfied the identity-and-signature condition, or the first failure, named.
    enum FirstFrameOutcome {
        case authenticated(responder: Entity)
        case defect(String)
    }

    /// §4.7's eight checks, returning THE CANDIDATE THAT SATISFIED THEM (post-0.8.3.29 DRAFT 2
    /// F160 items 3 and 6). Checks 3, 4 and 6 are ONE condition on ONE candidate: some
    /// `system/peer` in `included` has `peer_id_of` equal to the dialed peer and a `key_type` the
    /// initiator can verify, AND a signature over the proof whose `signer` is THAT entity's
    /// content hash verifies against THAT entity's key; the frame passes if any candidate
    /// satisfies all three. BEFORE: "the included system/peer" was the FIRST in `included`'s
    /// (hash-table) order whose peer_id_of matched, and `establish` re-selected it the same way —
    /// a decoy `system/peer` (same key, an extra data member: same peer_id, another hash) seen
    /// first ended the handshake, and on the accept path the recorded identity hash could be the
    /// decoy's. Two `system/peer` entities in the frame are not refused (§4.4's "exactly one" is
    /// the session-proof's). DRAFT 3 (F170): the candidate is THE IDENTITY ENTITY — a
    /// `system/peer` whose content hash is the floor hash of its own `{public_key, key_type}`
    /// (§4.5a item 1a). A `system/peer` with any further data member derives the same peer_id
    /// under another hash and is NOT the identity entity, even when its own signature over the
    /// proof verifies. So at most one candidate per key satisfies, and there is no tie-break.
    /// BEFORE (DRAFT 2 build): any same-key `system/peer` whose signature verified satisfied, and
    /// of two satisfying candidates the one with the LOWEST content hash was kept — so a decoy
    /// carrying its own verifying signature and a hash sorting below the honest one was the
    /// entity the session recorded.
    static func authenticateFirstFrame(_ env: Envelope, expecting dialed: String, binding h: [UInt8],
                                       channel: ChannelBinding = .ecs) -> FirstFrameOutcome {
        func fail(_ s: String) -> FirstFrameOutcome { .defect(s) }
        let root = env.root
        // 1. the root is a `hello`.
        guard root.type == "system/protocol/connect/hello" else { return fail("root is not a hello") }
        let proofs = env.included.values.filter { $0.type == "system/protocol/connect/session-proof" }
        guard proofs.count == 1, let proof = proofs.first else { return fail("not exactly one session-proof") }
        // 2. the proof's peer_id is the peer it dialed.
        guard proof.data.textAt("peer_id") == dialed else { return fail("proof peer_id is not the dialed peer") }
        // 3. + 4. the CANDIDATES: every `system/peer` in `included` whose peer_id_of is the dialed
        //    peer and whose key_type the initiator can verify. Each is a candidate, none is "the".
        let byPeerID = responderCandidates(env, peerID: dialed)
        guard !byPeerID.isEmpty else { return fail("no system/peer whose peer_id_of is the dialed peer") }
        let verifiable = byPeerID.filter { c in
            c.data.textAt("key_type") == "ed25519" && (c.data.bytesAt("public_key")?.count ?? 0) == 32
        }
        guard !verifiable.isEmpty else { return fail("key_type the initiator cannot verify") }
        // 5. the proof's role is "responder" and its binding is the initiator's own h.
        guard proof.data.textAt("role") == "responder" else { return fail("proof role is not responder") }
        guard let b = proof.data.bytesAt("binding"), b.elementsEqual(h) else { return fail("proof binding is not this session's h") }
        // 5a. (0.8.3.27) the proof's `channel` names the binding the initiator dialed and its
        //     `declarations` is this hello's content hash. Absent is a failure, on every binding.
        guard let helloHash = try? Entity(type: root.type, data: root.data).computeContentHash(),
              Peer.proofBindsChannelAndDeclarations(proof.data, declared: helloHash, channel: channel) else {
            return fail("proof does not name the dialed binding or cover this hello (4.7)")
        }
        // 6. ON THE SAME CANDIDATE: a signature over the proof whose `signer` is that candidate's
        //    content hash (recomputed, never read off the wire) verifies against that candidate's
        //    key — `signature_verifies` (§5.2). Any candidate satisfying 3, 4 and 6 passes.
        guard let proofHash = try? Entity(type: proof.type, data: proof.data).computeContentHash() else {
            return fail("proof or peer does not hash")
        }
        var satisfied: [(hash: [UInt8], entity: Entity)] = []
        for c in verifiable {
            guard let ch = try? Entity(type: c.type, data: c.data).computeContentHash(),
                  let pk = c.data.bytesAt("public_key"), let kt = c.data.textAt("key_type") else { continue }
            // F170 (DRAFT 3): THE IDENTITY ENTITY — its hash is the floor hash of its OWN
            // `{public_key, key_type}` (§4.5a item 1a), rebuilt here from this candidate's key.
            guard let floor = try? Model.make(type: "system/peer", fields: [
                ("public_key", .bytes(pk)), ("key_type", .text(kt)),
            ]), floor.hash.elementsEqual(ch) else { continue }
            if Capability.signatureVerifies(target: proofHash, signerID: ch, publicKey: pk, included: env.included) {
                satisfied.append((ch, c))
            }
        }
        // At most one: `included` is keyed by content hash and the floor hash is a function of
        // the key. No tie-break and no fallback — none satisfying fails the frame.
        guard let chosen = satisfied.first else {
            return fail("no signature by the responder over its proof")
        }
        // 7. the hello's peer_id equals the proof's, and is canonical (§5.2).
        guard let hp = root.data.textAt("peer_id"), hp == dialed else { return fail("hello peer_id is not the proof's") }
        guard PeerID.isCanonical(hp) else { return fail("hello peer_id is not canonical") }
        // 8. the hello carries every member §3.8 declares without `optional: true`, each of its
        //    declared type, and every optional member it carries is of its type.
        guard case .map = root.data else { return fail("hello data is not a map") }
        guard let protos = root.data.arrayAt("protocols"), protos.allSatisfy({ $0.textValue != nil }) else {
            return fail("protocols absent or not a text array")
        }
        guard root.data.uintAt("timestamp") != nil else { return fail("timestamp absent or not a uint") }
        for k in ["hash_formats", "key_types"] {
            if let v = root.data.mapValue(k), !(v.arrayValue?.allSatisfy({ $0.textValue != nil }) ?? false) {
                return fail("\(k) present and not a text array")
            }
        }
        if let v = root.data.mapValue("skew_ms"), v.uintValue == nil { return fail("skew_ms present and not a uint") }
        // The candidate that satisfied the check, carrying its RECOMPUTED content hash.
        return .authenticated(responder: Entity(type: chosen.entity.type, data: chosen.entity.data,
                                                contentHash: chosen.hash))
    }

    /// §4.6: `authenticate` — no `author`, no `capability`; `included` our `system/peer`, our
    /// `session-proof` (`role: "initiator"`, `binding: h`) and the signature over it.
    func authenticate(remoteIdentityHash: [UInt8], grantFrom servePeer: Peer?) async throws {
        var fields: [(String, CBORValue)] = [
            ("peer_id", .text(identity.peerID)),
            ("public_key", .bytes(identity.publicKey)),
            ("key_type", .text("ed25519")),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("timestamp", .uint(nowMillis())),
            ("hash_formats", .array([.text("ecfv1-sha256")])),
            ("key_types", .array([.text("ed25519")])),
        ]
        var grantIncluded: [BuiltEntity] = []
        if let sp = servePeer {
            // -K K3: a failed record write fails the mint, and the authenticate then carries no
            // grant — an unrecorded token is never delivered.
            let minted = (try? await sp.mintGrant(remoteIdentityHash: remoteIdentityHash, remotePeerID: remotePeerID)) ?? nil
            if let m = minted {
                fields.append(("grant", .textMap([("token", .bytes(m.token.hash))])))
                // The granter is this peer, whose `system/peer` is already carried.
                grantIncluded = [m.token, m.signature]
                if !m.granter.hash.elementsEqual(identity.peerEntity.hash) { grantIncluded.append(m.granter) }
            }
        }
        let params = try Model.make(type: "system/protocol/connect/authenticate", fields: fields)
        let proof = try Peer.sessionProof(role: "initiator", peerID: identity.peerID, binding: channel.binding,
                                          declarations: params.hash, channel: channel.channel.rawValue)
        let sig = try identity.signatureEntity(target: proof.hash)
        let reqID = nextRequestID()
        let exec = try Wire.buildExecute(requestID: reqID, uri: "system/protocol/connect",
                                         operation: "authenticate", params: params)
        let env = try Wire.encodeEnvelope(root: exec, included: [identity.peerEntity, proof, sig] + grantIncluded)
        await connection.expectAuthenticate(requestID: reqID, remotePeerID: remotePeerID,
                                            remoteIdentityHash: remoteIdentityHash)
        let resp = try await connection.execute(env, requestID: reqID)
        authenticateResponse = resp
        authenticateRequestName = (try? Wire.decodeEnvelope(env))?.name
        guard resp.root.data.uintAt("status") == 200 else {
            let code = resp.root.data.mapValue("result")?.mapValue("data")?.textAt("code") ?? "?"
            throw HandshakeError.authenticateRefused(resp.root.data.uintAt("status") ?? 0, code)
        }
        // §4.4: result is system/capability/grant; token + granter + sig in included.
        capabilityHash = resp.root.data.mapValue("result")?.mapValue("data")?.bytesAt("token")
        capabilityIncluded = resp.included
    }

    /// `system/protocol/connect:renew` (§4.4): the grant the responder would deliver now.
    public func renew() async throws -> Envelope {
        let reqID = nextRequestID()
        let exec = try Wire.buildExecute(requestID: reqID, uri: "system/protocol/connect",
                                         operation: "renew", params: try Model.emptyParams())
        let resp = try await connection.execute(try Wire.encodeEnvelope(root: exec), requestID: reqID)
        if resp.root.data.uintAt("status") == 200 {
            capabilityHash = resp.root.data.mapValue("result")?.mapValue("data")?.bytesAt("token")
            capabilityIncluded = resp.included
        }
        return resp
    }

    /// Issue an authenticated EXECUTE: signed, `author` = us, `audience` = the peer this
    /// session is with (§3.2), the capability chain in `included`.
    public func execute(uri: String, operation: String, params: BuiltEntity,
                        resourceTargets: [String]? = nil, includeAuthority: Bool = true) async throws -> Envelope {
        let reqID = nextRequestID()
        let author = identity.identityHash
        // D-6's sender half: a connect EXECUTE carries no authority (`Wire.buildExecute` drops
        // `author`/`capability` for it by construction; nothing of the chain is carried either).
        let includeAuthority = includeAuthority && !Peer.isConnectURI(Capability.normalizeURI(uri))
        let exec = try Wire.buildExecute(
            requestID: reqID, uri: uri, operation: operation, params: params,
            author: includeAuthority ? author : nil,
            capability: includeAuthority ? capabilityHash : nil,
            resourceTargets: resourceTargets,
            audience: includeAuthority ? remotePeerID : nil,
            // K-09c-3 (core §4.2a): an authored request over a binding that is not secure carries
            // `expires_at`. BEFORE (until 2026-12-10): never written, so every authored request
            // this client sent over `plain` was refused 400 invalid_request.
            expiresAt: includeAuthority && !channel.channel.secure
                ? nowMillis() + Peer.unprotectedRequestLifetimeMs : nil)
        let sig = try identity.signatureEntity(target: exec.hash)
        var included: [BuiltEntity] = [sig, identity.peerEntity]
        if includeAuthority {
            for (_, e) in capabilityIncluded {
                included.append(BuiltEntity(entity: e, hash: e.contentHash ?? [], bytes: (try? e.encode()) ?? []))
            }
        }
        let env = try Wire.encodeEnvelope(root: exec, included: included)
        return try await connection.execute(env, requestID: reqID)
    }

    /// Send pre-encoded envelope bytes on the session and await the response to `requestID`,
    /// within `deadlineMs` when given (§6.11 (c); `OutboundError.recvTimeout` past it).
    public func send(_ envBytes: [UInt8], requestID: String, deadlineMs: UInt64? = nil) async throws -> Envelope {
        try await connection.execute(envBytes, requestID: requestID, deadlineMs: deadlineMs)
    }

    /// Close the session (§4.0 *Close*): stop admitting, CLOSE once nothing admitted is
    /// unanswered; the transport ends on the responder's CLOSE.
    public func close() async { await connection.close() }
}

/// An initiator-side handshake failure: the dial is surfaced as failed and the session ended
/// with no frame (§4.7), or the responder refused `authenticate` (§4.6).
public enum HandshakeError: Error, Equatable {
    case responderRejected(String)
    case authenticateRefused(UInt64, String)
    /// §4.10(i): the dial did not reach a verified `authenticate` response within its bound (ms).
    case dialDeadline(UInt64)
}
