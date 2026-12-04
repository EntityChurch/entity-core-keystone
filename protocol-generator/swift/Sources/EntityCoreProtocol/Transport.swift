// Transport.swift — L4: the session listener, the per-session `Connection` actor with reentrant
// demux (§6.11), inbound-concurrent-with-outbound (§4.8), request_id correlation per session
// (§4.2a, §6.11 (b)), establishment (§4.1/§4.2), symmetry (either end sends an EXECUTE once
// established, §4.1) and close in both directions (§4.0 *Close*).
//
// Every connection is a session (§4.0 0.8.3.26): the `Server` runs the responder's key exchange
// on each accepted stream and sends its first frame; `PeerClient` runs the initiator's. A
// `Connection` only ever reads and writes frames through its `SessionChannel`.
//
// CONCURRENCY MODEL. Each session is a `Connection` actor owning the pending-response table
// (request_id → continuation) and the admission state. A single reader does BLOCKING reads on a
// dedicated thread:
//   - EXECUTE_RESPONSE → resume the awaiting call by request_id (§6.11(b)); one answering
//     nothing outstanding on this session is discarded (§4.2a).
//   - EXECUTE → admitted and dispatched CONCURRENTLY on a child Task (§4.8). A handler may
//     originate back over THIS session (§6.13b reentry) and await the correlated reply.
// Writes go through the channel's one lock (§6.11 (a′)). Deadlines are per request (§6.11(c)).

import struct Foundation.Data

/// A live session: reader-demux + reentrant outbound, as initiator or responder.
public actor Connection {
    public enum Role: Sendable { case initiator, responder }

    let channel: SessionChannel
    private let peer: Peer
    private let connID: Int
    public let role: Role
    /// One outbound call awaiting its EXECUTE_RESPONSE. `token` is unique per CALL (R-h).
    /// `name` is the NAME of the envelope it wrote (carried-request DRAFT 6/7 §3a,
    /// `Envelope.name`): a response is routed here by `request_id` and then accepted only if its
    /// `request` equals this. `nil` only for bytes that are not an envelope this peer could
    /// decode, which nothing named can then answer.
    private struct PendingCall {
        let cont: CheckedContinuation<Envelope, Error>
        let token: UInt64
        let name: [UInt8]?
    }
    /// request_id → the call awaiting an EXECUTE_RESPONSE on THIS session (§4.2a: request_id is
    /// per session). WHOEVER REMOVES AN ENTRY RESUMES IT, and only they do.
    private var pending: [String: PendingCall] = [:]
    private var nextToken: UInt64 = 0
    /// ADMITTED inbound requests not yet answered (§4.9(c), §4.11, §4.0 *Close* (2)).
    private var inflight = 0
    private var readerTask: Task<Void, Never>?
    private var finished = false

    /// §4.2: established once the responder accepts `authenticate`.
    private var established = false
    /// The initiator's own `authenticate` in flight: its request id and who it authenticated.
    private var initiatorAuth: (requestID: String, remotePeerID: String, remoteIdentityHash: [UInt8])?
    /// Called once, when the session is established (the server's §4.10(e) bookkeeping).
    private let onEstablished: (@Sendable () -> Void)?

    // §3a, the caller's half (carried-request DRAFT 2–7).
    /// The session's peer as a response is verified under it: its identity hash (the `signer`
    /// a response's signature must name) and its Ed25519 key. Set by the initiator before its
    /// `authenticate` goes out, and by the responder at establishment.
    private var remoteKey: (identityHash: [UInt8], publicKey: [UInt8])?
    /// THE FOLD TRIGGER (F113, *emit first, enforce second*). `false` (the default on `dev`):
    /// on this secure binding (`ecs`) a response carrying NEITHER a signature over its root NOR
    /// `request` — a seat that has not built §3a — is still heard, matched by `request_id` as
    /// before. A response carrying either is held to BOTH, always. `true` (the fold): every
    /// response must be signed by the session's peer and named, or it is discarded.
    static let enforceSignedResponsesDefault = false
    private var enforceSignedResponses = Connection.enforceSignedResponsesDefault
    /// Responses discarded by §3a (unsigned under enforcement, a bad signature, a `request`
    /// naming nothing outstanding, a wrapper that is not closed). §3a: "A caller SHOULD count
    /// the responses it discards."
    private(set) var discardedResponses = 0

    // §4.0 *Close — both directions*.
    /// (1) Stopped admitting: a later EXECUTE is `503 session_closing`.
    private var closing = false
    /// (2) Our `CLOSE` is sent; inbound EXECUTEs are read and discarded.
    private var closeSent = false
    /// (3) The other end's `CLOSE` arrived.
    private var closeReceived = false
    private var drainTimer: Task<Void, Never>?

    /// Liveness flag readable WITHOUT entering the actor (the server's churn prune).
    private let active = AtomicFlag(true)
    public nonisolated var readerActive: Bool { active.value }

    init(channel: SessionChannel, peer: Peer, connID: Int, role: Role,
         onEstablished: (@Sendable () -> Void)? = nil) {
        self.channel = channel
        self.peer = peer
        self.connID = connID
        self.role = role
        self.onEstablished = onEstablished
    }

    /// Start the reader loop. Returns immediately.
    func start() {
        readerTask = Task { [weak self] in
            await self?.readLoop()
        }
    }

    /// Block until the reader loop finishes.
    public func wait() async {
        await readerTask?.value
    }

    public var isEstablished: Bool { established }

    /// Mark the session established (the responder after `authenticate` is accepted; the
    /// initiator when its `authenticate` answers 200). Disarms the pre-establishment bounds.
    private func markEstablished() {
        guard !established else { return }
        established = true
        channel.budget.disarm()
        onEstablished?()
    }

    /// The INITIATOR registers its `authenticate` before sending it, so the reader marks the
    /// session established the moment the 200 arrives — before any EXECUTE the responder
    /// sends behind it is read (§4.1: either end may send once established).
    func expectAuthenticate(requestID: String, remotePeerID: String, remoteIdentityHash: [UInt8]) {
        initiatorAuth = (requestID, remotePeerID, remoteIdentityHash)
        if let pk = Peer.ed25519Key(ofPeerID: remotePeerID) { remoteKey = (remoteIdentityHash, pk) }
    }

    /// Set the fold trigger on this session (tests; the default is
    /// `enforceSignedResponsesDefault`).
    func setEnforceSignedResponses(_ on: Bool) { enforceSignedResponses = on }

    /// Seal one EXECUTE_RESPONSE (§3a): `request` = the envelope's name, or `nil` for a refusal
    /// at or before the receive boundary; signed by this peer. EVERY response this session
    /// writes is built here.
    private func seal(_ root: BuiltEntity, included: [BuiltEntity] = [], request: [UInt8]?) -> [UInt8]? {
        try? Wire.sealResponse(root: root, included: included, request: request, signer: peer.identity)
    }

    /// Put the coded EXECUTE_RESPONSE §4.11 requires on the wire for a frame refused BEFORE it
    /// becomes an admitted request — correlated by `request_id` where the id is available, and
    /// otherwise as the best-effort uncorrelated frame (an empty `request_id`). Inside a
    /// session only (§4.11 0.8.3.26). Signed (§3a). `request` is the envelope's name for a
    /// refusal made AFTER the receive boundary (`503 session_closing`, a mistyped EXECUTE, a
    /// third root type), and `nil` for one made at or before it, which names nothing and ends
    /// nothing at the caller (DRAFT 6/7); it MAY still carry a salvaged `request_id`.
    private func refusePreAdmission(requestID: String, status: UInt64, code: String, request: [UInt8]?) async {
        guard let err = try? Wire.errorEntity(code: code, message: nil),
              let root = try? Wire.buildResponse(requestID: requestID, status: status, result: err),
              let bytes = seal(root, request: request) else { return }
        await send(bytes)
    }

    private func readLoop() async {
        while !finished {
            let outcome = await onBlockingThread { [channel] in channel.readFrame() }
            switch outcome {
            case .failed:
                // §4.0: a message that fails to decrypt or is malformed ends the session with
                // no byte sent. So does an exceeded pre-establishment bound (§4.10 (e)–(h)).
                await finish()
                return
            case .ended:
                // The transport ended without CLOSE: truncated (§4.0 (4)); outstanding
                // requests fail as connection_broken (§6.12).
                await finish()
                return
            case .endedMidFrame:
                // 0.8.3.26 CORE-PREADMISSION-REFUSAL-1 (a2), keystone's reading (routed, ruled
                // at carried-request DRAFT 5 §12b): on a session §4.0 governs, so a CLOSE off a
                // frame boundary ends it with no byte (`.failed`). (a2)'s best-effort
                // `400 invalid_request` is reachable only HERE — the transport ended mid-frame,
                // with no CLOSE, while our write side may still be open. Signed, no `request`
                // (nothing decoded, so nothing is named), then the transport ends.
                if established {
                    await refusePreAdmission(requestID: "", status: 400, code: "invalid_request", request: nil)
                }
                await finish()
                return
            case .closeReceived:
                await remoteClosed()
                return
            case .refused(let e, let declared):
                // §4.10(a) at the length prefix. Before establishment nothing is answered
                // but `authenticate`: the session ends with no frame (§4.2).
                guard established else { await finish(); return }
                let r = Wire.preAdmissionRefusal(e)
                await refusePreAdmission(requestID: "", status: r.status, code: r.code, request: nil)
                // The prefix completed, so the stream is resynchronizable: with an admitted
                // request in flight the peer MUST NOT close (§4.11 0.8.2.29) — discard exactly
                // the declared length and keep serving. Idle, the close is our choice.
                if inflight > 0 {
                    let drained = await onBlockingThread { [channel] in channel.discard(declared) }
                    if drained { continue }
                    await finish()
                    return
                }
                // Idle: nothing admitted is owed, so CLOSE goes out now; the declared body that
                // follows is not read (the drain is cut off here rather than at the deadline).
                beginClose()
                await finish()
                return
            case .frame(let frame):
                await handleRaw(frame)
            }
        }
    }

    private func handleRaw(_ frame: [UInt8]) async {
        let env: Envelope
        do {
            env = try Wire.decodeEnvelope(frame)
        } catch let error as CodecError {
            // §3.1 (DRAFT 7): "a caller discards a response whose wrapper is not this shape" —
            // and every other boundary failure of a RESPONSE (non-canonical, a hash that does
            // not bind) is the same: it is discarded and counted, never answered (a response
            // is not a request, and a refusal of it would answer nothing).
            if Wire.salvageRootType(frame) == Wire.responseType {
                discardedResponses += 1
                return
            }
            // A complete frame the decoder refused. THE CODE IS THE CAUSE'S (§4.11, §5.2a).
            // Refused at the receive boundary, so it names NO `request` (DRAFT 6/7 §3a).
            let r = Wire.preAdmissionRefusal(error)
            await refusePreAdmission(requestID: Wire.salvageRequestID(frame) ?? "",
                                     status: r.status, code: r.code, request: nil)
            // Before establishment the obligation reaches only `authenticate` (§4.11
            // 0.8.3.26), and a refused `authenticate` is followed by drain-and-close (§4.2).
            if !established { refuseAuthenticateAndClose() }
            return
        } catch {
            await finish()
            return
        }
        if !established && closing {
            // A refused `authenticate`'s pipeline: discarded, never admitted (§4.2).
            if env.root.type == Wire.responseType { await routeResponse(env) }
            return
        }
        if established {
            await handleEstablished(env)
        } else {
            await handlePreEstablishment(env)
        }
    }

    /// §4.2 (0.8.3.26): before establishment the responder accepts only `authenticate` and what
    /// is pipelined behind it; anything else ends the session with no frame. The initiator,
    /// before its `authenticate` is answered, accepts only that answer.
    private func handlePreEstablishment(_ env: Envelope) async {
        let root = env.root
        switch role {
        case .initiator:
            guard root.type == Wire.responseType else { await finish(); return }
            await routeResponse(env)
        case .responder:
            guard root.type == Wire.executeType else { await finish(); return }
            // `authenticate`'s place, its fields mistyped: refused before admission, named by
            // its envelope (it passed the receive boundary — DRAFT 6/7 §3a), then drain and close.
            if Peer.isAuthenticate(env), Wire.executeMistyped(root) {
                await refusePreAdmission(requestID: root.data.textAt("request_id") ?? "",
                                         status: 400, code: "invalid_request", request: env.name)
                refuseAuthenticateAndClose()
                return
            }
            // The `authenticate` is dispatched INLINE: what is pipelined behind it is read only
            // once it is decided, so it is either served on the established session or
            // discarded, never admitted, behind a refusal.
            let result = await peer.dispatch(env, connID: connID, outbound: makeOutbound())
            if result.endSession { await finish(); return }
            if let bytes = seal(result.response, included: result.included, request: env.name) {
                await send(bytes)
            }
            if await peer.isEstablished(connID) {
                remoteKey = await peer.sessionRemoteKey(connID)
                markEstablished()
            } else {
                refuseAuthenticateAndClose()
            }
        }
    }

    /// A refused `authenticate` is answered (already written), then the responder drains and
    /// closes (§4.2, §4.6): nothing is admitted, so CLOSE goes out now, and every frame after it
    /// is read and discarded until the other end's CLOSE, the transport's end, or the deadline.
    private func refuseAuthenticateAndClose() {
        beginClose()
    }

    private func handleEstablished(_ env: Envelope) async {
        let rootType = env.root.type
        if rootType == Wire.responseType {
            await routeResponse(env)
        } else if rootType == Wire.executeType {
            if closeSent {
                // §4.0 *Close* (2): after our CLOSE, read and discard every EXECUTE.
                return
            }
            let reqID = env.root.data.textAt("request_id") ?? ""
            if closing {
                // §4.0 *Close* (1): stopped admitting — refused, not admitted. The envelope
                // passed the boundary, so the refusal names it (§3a; F108's kept-503 row).
                await refusePreAdmission(requestID: reqID, status: 503, code: "session_closing", request: env.name)
                return
            }
            // Carried-request §3 / §3a (F110; DRAFT 6/7): structure before the signature. A root
            // whose fields do not type as an EXECUTE is refused before admission; its envelope
            // passed the boundary, so the refusal names it.
            if Wire.executeMistyped(env.root) {
                await refusePreAdmission(requestID: reqID, status: 400, code: "invalid_request", request: env.name)
                return
            }
            let connID = self.connID
            let outbound = self.makeOutbound()
            inflight += 1   // counted before the task exists
            Task { [weak self, peer] in
                let result = await peer.dispatch(env, connID: connID, outbound: outbound)
                guard let self else { return }
                if let bytes = await self.seal(result.response, included: result.included, request: env.name) {
                    await self.send(bytes)
                }
                await self.requestAnswered()
            }
        } else {
            // §6.5's "Other type?" arm: a pre-admission refusal, 400 invalid_request, coded
            // (§3.3, §4.11). Not a bare close. A third root type passed the boundary, so its
            // refusal names the envelope.
            await refusePreAdmission(requestID: env.root.data.textAt("request_id") ?? "",
                                     status: 400, code: "invalid_request", request: env.name)
        }
    }

    /// An EXECUTE_RESPONSE answers a request sent on this session (§3a): routed by
    /// `request_id`, then accepted only by `acceptsResponse`. Anything else is DISCARDED and
    /// counted, and the call it claims to answer waits on to its deadline — a forged response
    /// must not end a wait it could not answer.
    private func routeResponse(_ env: Envelope) async {
        let reqID = env.root.data.textAt("request_id") ?? ""
        guard acceptsResponse(env, requestID: reqID) else {
            discardedResponses += 1
            return
        }
        if let auth = initiatorAuth, auth.requestID == reqID {
            initiatorAuth = nil
            if env.root.data.uintAt("status") == 200 {
                // The peer's session view is established before the caller resumes and before
                // the next frame is read (the read loop awaits this).
                await peer.establishInitiatorSession(connID, remotePeerID: auth.remotePeerID,
                                                     remoteIdentityHash: auth.remoteIdentityHash)
                markEstablished()
            }
        }
        if let call = pending.removeValue(forKey: reqID) {
            call.cont.resume(returning: env)
        }
    }

    /// §3a, the caller's test, with F113's fold trigger:
    ///
    /// * a response carrying NEITHER a signature over its root NOR `request` is a seat that has
    ///   not built §3a: heard (routed by `request_id`, as before) while the trigger is off,
    ///   discarded once it is on;
    /// * a response carrying EITHER is held to BOTH, always: a `system/signature` over its root
    ///   by the session's peer that verifies under its identity key, AND a `request` naming the
    ///   envelope this caller wrote under that `request_id` and has not had answered (an
    ///   answered call has left `pending`, so a second answer names nothing outstanding).
    ///
    /// A signed response with no `request` is a no-name refusal: information only, ending
    /// nothing (DRAFT 6; go's reading of DRAFT 6's emit-first row, confirmed at DRAFT 7).
    func acceptsResponse(_ env: Envelope, requestID: String) -> Bool {
        let requestField = env.root.data.mapValue("request")
        if requestField == nil && !Wire.carriesRootSignature(env) {
            return !enforceSignedResponses
        }
        guard let named = requestField?.bytesValue, let key = remoteKey,
              Wire.responseSigned(env, signerHash: key.identityHash, publicKey: key.publicKey),
              let call = pending[requestID], let sent = call.name else { return false }
        return sent.elementsEqual(named)
    }

    /// The §6.13b outbound-dispatch seam: send an EXECUTE over THIS session and await the
    /// correlated EXECUTE_RESPONSE.
    private func makeOutbound() -> OutboundDispatch {
        return { [weak self] envBytes, deadlineMs in
            guard let self else { throw SocketError.cannotConnect }
            return try await self.originate(envBytes, deadlineMs: deadlineMs)
        }
    }

    private func requestAnswered() {
        inflight -= 1
        if closing { maybeSendClose() }
    }

    /// Admitted inbound requests in flight. Read by tests.
    var inflightCount: Int { inflight }

    /// Outbound calls awaiting a reply. Read by tests.
    var pendingCount: Int { pending.count }

    /// Originate an outbound EXECUTE (handler reentry, or the initiator's own requests) and
    /// await its response. `deadlineMs` is a PER-REQUEST deadline (§6.11(c)).
    func originate(_ envBytes: [UInt8], deadlineMs: UInt64? = nil) async throws -> Envelope {
        let env = try Wire.decodeEnvelope(envBytes)
        let reqID = env.root.data.textAt("request_id") ?? Wire.freshRequestID()
        return try await awaitReply(envBytes, requestID: reqID, name: env.name, deadlineMs: deadlineMs)
    }

    /// Send an outbound EXECUTE and await the correlated EXECUTE_RESPONSE.
    public func execute(_ envBytes: [UInt8], requestID: String) async throws -> Envelope {
        try await awaitReply(envBytes, requestID: requestID,
                             name: (try? Wire.decodeEnvelope(envBytes))?.name, deadlineMs: nil)
    }

    /// The one place a pending call is registered (registered synchronously on this actor
    /// before the call can suspend, so a deadline always finds the entry or finds it resolved).
    private func awaitReply(_ envBytes: [UInt8], requestID: String, name: [UInt8]?,
                            deadlineMs: UInt64?) async throws -> Envelope {
        nextToken += 1
        let token = nextToken
        var timer: Task<Void, Never>?
        if let ms = deadlineMs {
            timer = Task {
                if ms > 0 {
                    guard (try? await Task.sleep(nanoseconds: Connection.deadlineNanoseconds(ms))) != nil else { return }
                }
                self.expire(requestID, token: token)
            }
        }
        defer { timer?.cancel() }
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Envelope, Error>) in
            if finished || closeReceived { cont.resume(throwing: SocketError.cannotConnect); return }
            if closing { cont.resume(throwing: OutboundError.sessionClosing); return }
            pending[requestID] = PendingCall(cont: cont, token: token, name: name)
            if !channel.writeFrame(envBytes) {
                pending.removeValue(forKey: requestID)
                cont.resume(throwing: SocketError.cannotConnect)
            }
        }
    }

    /// A deadline in milliseconds as nanoseconds, SATURATING (R-h′).
    static func deadlineNanoseconds(_ ms: UInt64) -> UInt64 {
        let (ns, overflow) = ms.multipliedReportingOverflow(by: 1_000_000)
        return overflow ? UInt64.max : ns
    }

    private func expire(_ requestID: String, token: UInt64) {
        guard let call = pending[requestID], call.token == token else { return }
        pending.removeValue(forKey: requestID)
        call.cont.resume(throwing: OutboundError.recvTimeout)
    }

    /// Serialized send of one frame (no awaiter). Encrypt-and-write under the channel's lock.
    func send(_ bytes: [UInt8]) async {
        _ = channel.writeFrame(bytes)
    }


    // MARK: - close (§4.0 *Close — both directions*)

    /// (1) Stop admitting, then (2) send CLOSE once nothing admitted is unanswered. The drain
    /// is cut off at `SessionBounds.drainDeadlineMs`.
    func beginClose() {
        guard !closing, !finished else { return }
        closing = true
        drainTimer = Task { [weak self] in
            guard (try? await Task.sleep(nanoseconds: SessionBounds.drainDeadlineMs * 1_000_000)) != nil else { return }
            await self?.finish()
        }
        maybeSendClose()
    }

    private func maybeSendClose() {
        guard closing, !closeSent, !finished, inflight == 0 else { return }
        closeSent = true
        channel.writeClose()
        // (4) The transport ends after a peer has sent and received CLOSE.
        if closeReceived { Task { await self.finish() } }
    }

    /// (3) The other end's CLOSE: each of our outstanding requests on this session was NOT
    /// admitted. Answer what we admitted, then send our own CLOSE; the transport then ends.
    private func remoteClosed() async {
        closeReceived = true
        for (_, call) in pending { call.cont.resume(throwing: OutboundError.notAdmitted) }
        pending.removeAll()
        if closeSent { await finish(); return }
        if !closing {
            closing = true
            drainTimer = Task { [weak self] in
                guard (try? await Task.sleep(nanoseconds: SessionBounds.drainDeadlineMs * 1_000_000)) != nil else { return }
                await self?.finish()
            }
        }
        maybeSendClose()
    }

    /// End the transport. Every call still outstanding fails as `connection_broken` (§6.12,
    /// §6.11's teardown contract): the session ended before its response.
    func finish() async {
        if finished { return }
        finished = true
        active.value = false
        drainTimer?.cancel()
        for (_, call) in pending { call.cont.resume(throwing: SocketError.cannotConnect) }
        pending.removeAll()
        channel.close()
        await peer.dropSession(connID)
    }

    #if DEBUG
    /// Test-only: treat the session as established without running `authenticate` (a
    /// transport-level row whose subject is not establishment).
    func markEstablishedForTesting() { markEstablished() }
    #endif

    /// Close the session gracefully (§4.0 *Close*): stop admitting, send CLOSE once nothing
    /// admitted is unanswered; the reader ends the transport on the other end's CLOSE.
    public func close() async { beginClose() }

    /// End the transport now, with no CLOSE (used where nothing may be sent).
    public func abort() async { await finish() }
}

/// The server: accept loop; each accepted stream runs the responder's key exchange, then gets
/// its own `Connection`.
public actor Server {
    let listener: Listener
    let peer: Peer
    private var nextConnID = 0
    private var connections: [Connection] = []
    /// Accepted streams whose initiator is not yet authenticated, oldest first (§4.10(e)).
    private var unauthenticated: [(id: Int, socket: Socket)] = []
    private var acceptTask: Task<Void, Never>?

    public var port: UInt16 { listener.port }

    public init(peer: Peer, port: UInt16) throws {
        self.peer = peer
        self.listener = try Listener(port: port)
    }

    public func start() {
        acceptTask = Task { [weak self] in
            await self?.acceptLoop()
        }
    }

    private func acceptLoop() async {
        while true {
            let sockOpt = await onBlockingThread { [listener] in listener.accept() }
            guard let sock = sockOpt else { break }
            let id = nextConnID; nextConnID += 1
            // §4.10(h): handshakes begun per second. Past it, close with no byte.
            guard await peer.admitHandshake() else { sock.close(); continue }
            // §4.10(e): as the bound is reached, drop the OLDEST unauthenticated session.
            if unauthenticated.count >= SessionBounds.maxUnauthenticatedSessions {
                let oldest = unauthenticated.removeFirst()
                oldest.socket.close()
            }
            unauthenticated.append((id, sock))
            connections = connections.filter { $0.readerActive }
            let peer = self.peer
            Task { [weak self] in
                await self?.serve(sock, id: id, peer: peer)
            }
        }
    }

    private func authenticated(_ id: Int) {
        unauthenticated.removeAll { $0.id == id }
    }

    private func register(_ c: Connection) { connections.append(c) }

    /// One accepted stream: the key exchange, the responder's first frame, then the session.
    private func serve(_ sock: Socket, id: Int, peer: Peer) async {
        // §4.10(f): accept → verified `authenticate` within the deadline, or close with no byte.
        let deadline = Task { [weak self] in
            guard (try? await Task.sleep(nanoseconds: SessionBounds.authenticateDeadlineMs * 1_000_000)) != nil else { return }
            if let self, await self.isUnauthenticated(id) { sock.close() }
        }
        let budget = ByteBudget()
        guard let channel = await onBlockingThread({ SessionChannel.respond(sock, budget: budget) }) else {
            sock.close()
            authenticated(id)
            deadline.cancel()
            return
        }
        await peer.openSession(id, binding: channel.binding, role: .responder, address: sock.peerAddress())
        // §4.1: immediately after M2, the responder's first frame.
        guard let first = try? await peer.responderFirstFrame(binding: channel.binding),
              channel.writeFrame(first) else {
            channel.close()
            authenticated(id)
            deadline.cancel()
            await peer.dropSession(id)
            return
        }
        let conn = Connection(channel: channel, peer: peer, connID: id, role: .responder,
                              onEstablished: { [weak self] in
                                  Task { await self?.authenticated(id); deadline.cancel() } })
        register(conn)
        await conn.start()
        await conn.wait()
        authenticated(id)
        deadline.cancel()
    }

    private func isUnauthenticated(_ id: Int) -> Bool { unauthenticated.contains { $0.id == id } }

    public func stop() async {
        acceptTask?.cancel()
        listener.close()
        for c in connections { await c.abort() }
        for u in unauthenticated { u.socket.close() }
        connections.removeAll()
        unauthenticated.removeAll()
    }
}

/// A mutex-guarded Bool readable from any isolation domain.
final class AtomicFlag: @unchecked Sendable {
    private var flag: Bool
    private let lock = NSLockBox()
    init(_ initial: Bool) { self.flag = initial }
    var value: Bool {
        get { lock.withLock { flag } }
        set { lock.withLock { flag = newValue } }
    }
}

/// An outbound call's own failure, as distinct from the transport's.
public enum OutboundError: Error, Equatable {
    /// The per-request `deadline_ms` passed with no reply (§6.11(c)) — `503 recv_timeout`.
    case recvTimeout
    /// Outstanding at the other end's CLOSE, or refused because this end is closing: the
    /// request was NOT admitted (§4.0 *What a caller learns*) — `503 session_closing`.
    case notAdmitted
    /// This session stopped admitting before the call was sent (§4.0 *Close* (1)).
    case sessionClosing
}
