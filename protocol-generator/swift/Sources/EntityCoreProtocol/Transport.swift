// Transport.swift — L4: the session listener, the per-session `Connection` actor with reentrant
// demux (§6.11), inbound-concurrent-with-outbound (§4.8), request_id correlation per session
// (§4.2a, §6.11 (b)), establishment (§4.1/§4.2), symmetry (either end sends an EXECUTE once
// established, §4.1) and close in both directions (§4.0 *Close*).
//
// Every connection runs over a channel (§4.0, §4.0a 0.8.3.27): the `Server` runs the
// responder's side of the binding the opening names (of those its operator enabled) on each
// accepted stream and sends its first frame; `PeerClient` runs the initiator's side of the
// binding the address names. A `Connection` only ever reads and writes frames through its
// `SessionChannel`, and reads which binding it runs in §4.0's three places only.
//
// CONCURRENCY MODEL. Each session is a `Connection` actor owning the pending-response table
// (request_id → continuation) and the admission state. A single reader does BLOCKING reads on a
// dedicated thread:
//   - EXECUTE_RESPONSE → routed by request_id (§6.11(b)) and accepted only by §3.3's tests
//     (signed over its root by the session's peer, `request` naming an outstanding envelope);
//     anything else is discarded and counted, never answered (§3.3, 0.8.3.27).
//   - EXECUTE → admitted and dispatched CONCURRENTLY on a child Task (§4.8). A handler may
//     originate back over THIS session (§6.13b reentry) and await the correlated reply.
// Writes go through the channel's one lock (§6.11 (a′)). Deadlines are per request (§6.11(c)).

import struct Foundation.Data
#if canImport(Glibc)
import Glibc
#endif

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
    /// request_id → the calls awaiting an EXECUTE_RESPONSE on THIS session. A LIST, because two
    /// authors on one session may choose the same `request_id` and `request` tells them apart
    /// (§3.2 *Scope*, §3.3 *Correlation*, 0.8.3.27): a response is routed by `request_id` and
    /// accepted by the call whose envelope its `request` names. WHOEVER REMOVES A CALL RESUMES
    /// IT, and only they do.
    private var pending: [String: [PendingCall]] = [:]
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
    /// Called when a refused `authenticate` is DECIDED, before its refusal is written: the server
    /// stops §4.10(f)'s clock, since the drain deadline — running from that decision — bounds the
    /// two writes and the drain (§4.2, DRAFT 5, K-02b-4; DRAFT 6, K-02d-1).
    private let onRefused: (@Sendable () -> Void)?

    // §3.3, the caller's half (0.8.3.27).
    /// The session's peer as a response is verified under it: its identity hash (the `signer`
    /// a response's signature must name) and its Ed25519 key. Set by the initiator before its
    /// `authenticate` goes out, and by the responder at establishment.
    private var remoteKey: (identityHash: [UInt8], publicKey: [UInt8])?
    /// Responses discarded by §3.3 (unsigned, a bad signature, no `request`, a `request` naming
    /// nothing outstanding, a wrapper that is not closed, a frame failing the receive boundary).
    /// §3.3: "A caller SHOULD count the responses it discards." (The fold trigger F113 that let
    /// an unsigned, unnamed response through on `dev` is DELETED with its off arm: the fold is
    /// the one event for §3a, K-1 and K-2.)
    private(set) var discardedResponses = 0

    /// A RESPONSE TAP (the interop host's `-check`, CHECKS.md §2.2): sees every EXECUTE_RESPONSE
    /// this end's read loop decodes, before it is routed or discarded — the only way to read a
    /// refusal that carries no `request` (§3.3: it ends nothing, so the caller discards it).
    /// Observes only; routing is unchanged. `nil` (the default) taps nothing.
    private var responseTap: (@Sendable (Envelope) -> Void)?
    public func setResponseTap(_ tap: (@Sendable (Envelope) -> Void)?) { responseTap = tap }

    // §4.0 *Close — both directions*.
    /// (1) Stopped admitting: a later EXECUTE is `503 session_closing`.
    private var closing = false
    /// (2) Our `CLOSE` is sent; inbound EXECUTEs are read and discarded.
    private var closeSent = false
    /// (3) The other end's `CLOSE` arrived.
    private var closeReceived = false
    private var drainTimer: Task<Void, Never>?
    /// The declared drain deadline, `SessionBounds.drainDeadlineMs` (a test shortens it).
    private var drainDeadlineMs = SessionBounds.drainDeadlineMs

    /// Liveness flag readable WITHOUT entering the actor (the server's churn prune).
    private let active = AtomicFlag(true)
    public nonisolated var readerActive: Bool { active.value }

    init(channel: SessionChannel, peer: Peer, connID: Int, role: Role,
         onEstablished: (@Sendable () -> Void)? = nil, onRefused: (@Sendable () -> Void)? = nil) {
        self.channel = channel
        self.peer = peer
        self.connID = connID
        self.role = role
        self.onEstablished = onEstablished
        self.onRefused = onRefused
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
    private func refusePreAdmission(requestID: String, status: UInt64, code: String, request: [UInt8]?,
                                    included: [BuiltEntity] = []) async {
        guard let err = try? Wire.errorEntity(code: code, message: nil),
              let root = try? Wire.buildResponse(requestID: requestID, status: status, result: err),
              let bytes = seal(root, included: included, request: request) else { return }
        await send(bytes)
    }

    /// core 0.8.4.20 §3.3 *The responder's identity* (-M): a response that carries `request` and
    /// answers a request whose `author` is not the session's peer carries the responder's identity
    /// entity (`system/peer`) in `included` — the answer, and every refusal from member types on.
    /// A refusal judged before member types (the drain's `503 session_closing`) is the session
    /// peer's own and is not given it. The responder decides from its own state: a request with
    /// no readable `author`, or a session with no peer yet, is not another author's.
    private func withResponderIdentity(_ env: Envelope, _ included: [BuiltEntity]) -> [BuiltEntity] {
        guard let author = env.root.data.bytesAt("author"), let remote = remoteKey,
              author != remote.identityHash else { return included }
        let me = peer.identity.peerEntity
        if included.contains(where: { $0.hash == me.hash }) { return included }
        return included + [me]
    }

    private func readLoop() async {
        while !finished {
            // A refused `authenticate`'s drain (§4.2, PROPOSAL-POST-0.8.3.42-A DRAFT 5, K-02b-4):
            // "the drain discards what it reads and holds none of it, so §4.10(g) does not end it:
            // it ends at the initiator's `CLOSE`, at the transport's end, or at the drain deadline
            // (§4.0)". So it reads transport messages and assembles no frame: nothing is answered
            // (§4.2: only the session's first `authenticate` is), nothing held, and no frame's
            // size or bytes can end it. The drain deadline (`armDrainDeadline`, from the decision —
            // `refusalDecided`) ends the transport under it. BEFORE (until 2026-12-02): the drain
            // read FRAMES, holding each whole, and ended with input unread at a prefix past
            // §4.10(a) or at a frame that did not decode.
            // DRAFT 6 (K-02c-3) closes the list: the responder's CLOSE goes first (`beginClose`,
            // §4.0 *Close* (2)), and the drain ends at the initiator's CLOSE, the transport's end,
            // a message §4.0 ends a session on (`.failed`), the drain deadline
            // (`SessionBounds.drainDeadlineMs`, 30 s), or §4.10(e)'s eviction (a draining session
            // stays in `Server.unauthenticated`), "and at nothing else" — not (g) (stopped at the
            // first frame's end), not (f) (`onRefused`: met at the decision), not a frame size.
            if role == .responder && !established && closing {
                let r = await onBlockingThread { [channel] in channel.drain() }
                if case .closeReceived = r { await remoteClosed() } else { await finish("the drain ended: \(r)") }
                return
            }
            let outcome = await onBlockingThread { [channel] in channel.readFrame() }
            switch outcome {
            case .failed(let e):
                // §4.0: a message that fails to decrypt or is malformed ends the session with
                // no byte sent. So does an exceeded pre-establishment bound (§4.10 (e)–(h)).
                await finish("the channel failed: \(e)")
                return
            case .ended:
                // The transport ended without CLOSE: truncated (§4.0 (4)); outstanding
                // requests fail as connection_broken (§6.12).
                await finish("the transport ended without CLOSE")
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
                // §4.2 (PROPOSAL-POST-0.8.3.42-A DRAFT 6, P7): "Every other frame before
                // establishment, and a `CLOSE` received before the `authenticate`, ends the session
                // with no byte (§4.0)" — and §4.0's *no byte* is "no transport message is sent,
                // neither a `CLOSE` nor a frame". A responder before establishment reaches here
                // only before the `authenticate` is decided (a refused one's drain reads the CLOSE
                // in `channel.drain()` above), so the transport ends, unanswered. BEFORE (until
                // 2026-12-02): `remoteClosed` answered it with our CLOSE, per §4.0 *Close* (3).
                if role == .responder && !established {
                    await finish("pre-establishment: a CLOSE before the authenticate")
                    return
                }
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
                // -41-B G1: at a responder before establishment, a response root ends the
                // session with no byte, as every frame but `authenticate` does.
                if !established && role == .responder {
                    await finish("pre-establishment: a response root")
                    return
                }
                discardedResponses += 1
                return
            }
            // -41-B G1 (DRAFT 5/6): BEFORE ESTABLISHMENT only a frame that is an `authenticate`
            // BY ITS `uri` AND `operation` (§4.7 step 1a, read liberally out of the refused bytes)
            // gets §4.7 step 1's coded refusal. Every other refused frame — bytes that do not
            // decode, a `renew`, anything whose `uri` and `operation` cannot be read — ends the
            // session with NO BYTE (no CLOSE either: `finish` sends none). And a frame refused
            // for its nesting depth (§4.10(d)) ends it with no byte WHATEVER the frame: the bound
            // is judged before its `uri` and `operation` can be read. BEFORE (until 2026-12-01):
            // every refused frame here was answered with its cause's code, then a CLOSE.
            if !established {
                if case .limitExceeded = error { await finish("pre-establishment: past the depth bound"); return }
                guard Wire.salvageIsAuthenticate(frame) else {
                    await finish("pre-establishment: a refused frame that is not authenticate")
                    return
                }
            }
            // A complete frame the decoder refused. THE CODE IS THE CAUSE'S (§4.11, §5.2a).
            // Refused at the receive boundary, so it names NO `request` (DRAFT 6/7 §3a).
            let r = Wire.preAdmissionRefusal(error)
            if !established { refusalDecided() }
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
        if env.root.type == Wire.responseType { responseTap?(env) }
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
            guard root.type == Wire.responseType else { await finish("pre-establishment: a frame that is not a response"); return }
            await routeResponse(env)
        case .responder:
            guard root.type == Wire.executeType else { await finish("pre-establishment: a frame that is not an EXECUTE"); return }
            // `authenticate`'s place, its fields mistyped: refused before admission, named by
            // its envelope (it passed the receive boundary — DRAFT 6/7 §3a), then drain and close.
            if Peer.isAuthenticate(env), let code = Wire.memberTypesRefusal(root) {
                refusalDecided()
                await refusePreAdmission(requestID: root.data.textAt("request_id") ?? "",
                                         status: 400, code: code, request: env.name)
                refuseAuthenticateAndClose()
                return
            }
            // The `authenticate` is dispatched INLINE: what is pipelined behind it is read only
            // once it is decided, so it is either served on the established session or
            // discarded, never admitted, behind a refusal.
            let result = await peer.dispatch(env, connID: connID, outbound: makeOutbound())
            if result.endSession { await finish("pre-establishment: not authenticate"); return }
            // The decision is in (`dispatch` established the session or did not): a refusal is
            // decided HERE, before its answer is written.
            let accepted = await peer.isEstablished(connID)
            if !accepted { refusalDecided() }
            if let bytes = seal(result.response, included: result.included, request: env.name) {
                await send(bytes)
            }
            if accepted {
                remoteKey = await peer.sessionRemoteKey(connID)
                markEstablished()
            } else {
                refuseAuthenticateAndClose()
            }
        }
    }

    /// The responder has DECIDED to refuse the session's first `authenticate`; its coded refusal
    /// is not yet written. §4.10(f) is met at the decision, so its clock stops here. And the drain
    /// deadline starts here — keystone's reading of PROPOSAL-POST-0.8.3.42-A DRAFT 6 §4.2: the
    /// drain deadline runs from the decision (K-02d-1, 2026-12-02). One budget,
    /// `SessionBounds.drainDeadlineMs` (30 s), bounds writing the refusal, writing our CLOSE and the
    /// drain; `beginClose` does not restart it. BEFORE (until 2026-12-02): from the drain's start —
    /// armed in `beginClose`, after the refusal was written, so neither write was under a deadline;
    /// and (f) stopped only after the refusal was written.
    private func refusalDecided() {
        onRefused?()
        armDrainDeadline()
    }

    /// A refused `authenticate` is answered (already written), then the responder closes as §4.0
    /// closes a session (§4.2, PROPOSAL-POST-0.8.3.42-A DRAFT 6): nothing is admitted, so CLOSE
    /// goes out now, then the drain (`readLoop`) discards every transport message until one of
    /// its five ends. The drain deadline is already running, from the decision (`refusalDecided`).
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
            // core -L (0.8.4.14): a `params` under a format this peer does not run, once every
            // member is well-typed, is `400 unsupported_content_hash_format` here — `connect:renew`
            // included (§4.7 step 1a).
            if let code = Wire.memberTypesRefusal(env.root) {
                await refusePreAdmission(requestID: reqID, status: 400, code: code, request: env.name,
                                         included: withResponderIdentity(env, []))
                return
            }
            let connID = self.connID
            let outbound = self.makeOutbound()
            inflight += 1   // counted before the task exists
            Task { [weak self, peer] in
                let result = await peer.dispatch(env, connID: connID, outbound: outbound)
                guard let self else { return }
                let included = await self.withResponderIdentity(env, result.included)
                if let bytes = await self.seal(result.response, included: included, request: env.name) {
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
        if let call = takeCall(reqID, named: env.root.data.bytesAt("request")) {
            call.cont.resume(returning: env)
        }
    }

    /// The outstanding call under `requestID` whose envelope `name` names, removed.
    private func takeCall(_ requestID: String, named name: [UInt8]?) -> PendingCall? {
        guard let name, var calls = pending[requestID],
              let i = calls.firstIndex(where: { $0.name.map { $0.elementsEqual(name) } ?? false }) else { return nil }
        let call = calls.remove(at: i)
        pending[requestID] = calls.isEmpty ? nil : calls
        return call
    }

    /// §3.3, the caller's test (0.8.3.27), on every binding: accepted only when its signature —
    /// one whose `target` is the RESPONSE ROOT (F127; any other signature in `included`, a grant
    /// token's, decides nothing) — verifies under the identity key of the session's peer, AND its
    /// `request` names an envelope this caller wrote under that `request_id` and has not had
    /// answered (an answered call has left `pending`, so a second answer names nothing
    /// outstanding). The wrapper's closure was decided at decode. Anything else is discarded:
    /// an unsigned response and one with no `request` included. A signed refusal with no
    /// `request` is information only and ends nothing.
    func acceptsResponse(_ env: Envelope, requestID: String) -> Bool {
        guard let named = env.root.data.bytesAt("request"), let key = remoteKey,
              Wire.responseSigned(env, signerHash: key.identityHash, publicKey: key.publicKey),
              let calls = pending[requestID] else { return false }
        return calls.contains { $0.name.map { $0.elementsEqual(named) } ?? false }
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
    var pendingCount: Int { pending.values.reduce(0) { $0 + $1.count } }

    /// Originate an outbound EXECUTE (handler reentry, or the initiator's own requests) and
    /// await its response. `deadlineMs` is a PER-REQUEST deadline (§6.11(c)).
    func originate(_ envBytes: [UInt8], deadlineMs: UInt64? = nil) async throws -> Envelope {
        let env = try Wire.decodeEnvelope(envBytes)
        let reqID = env.root.data.textAt("request_id") ?? Wire.freshRequestID()
        return try await awaitReply(envBytes, requestID: reqID, name: env.name, deadlineMs: deadlineMs)
    }

    /// Send an outbound EXECUTE and await the correlated EXECUTE_RESPONSE, within `deadlineMs`
    /// when given.
    public func execute(_ envBytes: [UInt8], requestID: String, deadlineMs: UInt64? = nil) async throws -> Envelope {
        try await awaitReply(envBytes, requestID: requestID,
                             name: (try? Wire.decodeEnvelope(envBytes))?.name, deadlineMs: deadlineMs)
    }

    /// The one place a pending call is registered (registered synchronously on this actor
    /// before the call can suspend, so a deadline always finds the entry or finds it resolved).
    private func awaitReply(_ envBytes: [UInt8], requestID: String, name: [UInt8]?,
                            deadlineMs: UInt64?) async throws -> Envelope {
        // D-8's sender half: `""` is the refusal-that-read-no-id value, never a request's — a
        // call registered under it would be answered by any such refusal's routing. Refused at
        // the one registration point, before anything is written.
        guard !requestID.isEmpty,
              (try? Wire.decodeEnvelope(envBytes))?.root.data.textAt("request_id")?.isEmpty != true else {
            throw OutboundError.emptyRequestID
        }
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
            pending[requestID, default: []].append(PendingCall(cont: cont, token: token, name: name))
            if !channel.writeFrame(envBytes) {
                if let call = removeCall(requestID, token: token) {
                    call.cont.resume(throwing: SocketError.cannotConnect)
                }
            }
        }
    }

    /// A deadline in milliseconds as nanoseconds, SATURATING (R-h′).
    static func deadlineNanoseconds(_ ms: UInt64) -> UInt64 {
        let (ns, overflow) = ms.multipliedReportingOverflow(by: 1_000_000)
        return overflow ? UInt64.max : ns
    }

    private func expire(_ requestID: String, token: UInt64) {
        guard let call = removeCall(requestID, token: token) else { return }
        call.cont.resume(throwing: OutboundError.recvTimeout)
    }

    /// The call `token` under `requestID`, removed (`nil` if it already left).
    private func removeCall(_ requestID: String, token: UInt64) -> PendingCall? {
        guard var calls = pending[requestID], let i = calls.firstIndex(where: { $0.token == token }) else { return nil }
        let call = calls.remove(at: i)
        pending[requestID] = calls.isEmpty ? nil : calls
        return call
    }

    /// Serialized send of one frame (no awaiter). Encrypt-and-write under the channel's lock.
    func send(_ bytes: [UInt8]) async {
        #if DEBUG
        if role == .responder && !established { stallForTesting(.refusal) }
        #endif
        _ = channel.writeFrame(bytes)
    }


    // MARK: - close (§4.0 *Close — both directions*)

    /// (1) Stop admitting, then (2) send CLOSE once nothing admitted is unanswered. The drain
    /// is cut off at `SessionBounds.drainDeadlineMs` — from here, or from a refused
    /// `authenticate`'s decision when one armed it first (`refusalDecided`).
    func beginClose() {
        guard !closing, !finished else { return }
        closing = true
        armDrainDeadline()
        maybeSendClose()
    }

    /// Arm the drain deadline once; a deadline already running is not restarted. On expiry the
    /// transport is shut down FIRST, from outside this actor — a write blocked on an initiator
    /// that never reads holds the actor, and `finish` cannot enter it until that write returns —
    /// then the session ends.
    private func armDrainDeadline() {
        guard drainTimer == nil, !finished else { return }
        let ms = drainDeadlineMs
        let socket = channel.socket
        drainTimer = Task { [weak self] in
            guard (try? await Task.sleep(nanoseconds: ms * 1_000_000)) != nil else { return }
            socket.shutdownBoth()
            await self?.finish("the drain deadline")
        }
    }

    private func maybeSendClose() {
        guard closing, !closeSent, !finished, inflight == 0 else { return }
        closeSent = true
        #if DEBUG
        stallForTesting(.close)
        #endif
        channel.writeClose()
        // (4) The transport ends after a peer has sent and received CLOSE.
        if closeReceived { Task { await self.finish() } }
    }

    /// (3) The other end's CLOSE. WHAT IT PROVES DEPENDS ON THE BINDING (0.8.3.27, one of §4.0's
    /// three places): over a secure binding it was sent by the other end (C-2), so each of our
    /// outstanding requests was NOT admitted; over `plain` anyone on the path can write one, so
    /// it ends the direction and proves nothing more — outstanding requests have an UNKNOWN
    /// outcome, as after `connection_broken` (PLAIN §5). On either, answer what we admitted,
    /// then send our own CLOSE; the transport then ends.
    private func remoteClosed() async {
        closeReceived = true
        let secure = channel.channel.secure
        for (_, calls) in pending {
            for call in calls {
                call.cont.resume(throwing: secure ? OutboundError.notAdmitted : SocketError.cannotConnect)
            }
        }
        pending.removeAll()
        if closeSent { await finish(); return }
        if !closing {
            closing = true
            armDrainDeadline()
        }
        maybeSendClose()
    }

    /// End the transport. Every call still outstanding fails as `connection_broken` (§6.12,
    /// §6.11's teardown contract): the session ended before its response.
    /// Why the session ended (diagnostics only): the first reason `finish` was given.
    public private(set) var endReason = ""

    func finish(_ reason: String = "ended locally") async {
        if finished { return }
        finished = true
        endReason = reason
        active.value = false
        drainTimer?.cancel()
        for (_, calls) in pending { for call in calls { call.cont.resume(throwing: SocketError.cannotConnect) } }
        pending.removeAll()
        channel.close()
        await peer.dropSession(connID)
    }

    #if DEBUG
    /// Test-only: treat the session as established without running `authenticate` (a
    /// transport-level row whose subject is not establishment). `remote` is the identity its
    /// responses are verified under (§3.3); nil leaves none, so every response is discarded.
    func markEstablishedForTesting(remote: Identity? = nil) {
        if let r = remote { remoteKey = (r.identityHash, r.publicKey) }
        markEstablished()
    }

    /// Test-only: a write that stalls, as one to an initiator that never reads does — it blocks
    /// this session's executor until the transport is shut down under it (or `capMs` passes).
    enum WriteStallForTesting: Sendable, Equatable {
        /// The responder's first write after a refused `authenticate`'s decision: the refusal.
        case refusal
        /// The responder's `CLOSE`.
        case close
    }
    private var writeStall: (point: WriteStallForTesting, capMs: UInt64)?

    /// Test-only: a shorter drain deadline, and one stalled write.
    func setTestHooks(drainDeadlineMs ms: UInt64?, writeStall stall: (point: WriteStallForTesting, capMs: UInt64)?) {
        if let ms { drainDeadlineMs = ms }
        writeStall = stall
    }

    private func stallForTesting(_ p: WriteStallForTesting) {
        guard let s = writeStall, s.point == p else { return }
        writeStall = nil
        let until = monotonicNanos() + s.capMs * 1_000_000
        while !channel.socket.isShutForTesting && monotonicNanos() < until { usleep(10_000) }
    }
    #endif

    /// Close the session gracefully (§4.0 *Close*): stop admitting, send CLOSE once nothing
    /// admitted is unanswered; the reader ends the transport on the other end's CLOSE.
    public func close() async { beginClose() }

    /// End the transport now, with no CLOSE (used where nothing may be sent).
    public func abort() async { await finish() }
}

/// The server: accept loop; each accepted stream runs the responder's side of the binding its
/// opening names — among `bindings`, the set the operator enabled (§4.0a; `plain` only by
/// configuration, PLAIN §4 rule 3) — then gets its own `Connection`.
public actor Server {
    let listener: Listener
    let peer: Peer
    /// The bindings this listener serves, and the TLS context when `tls13` is among them.
    public nonisolated let bindings: Set<ChannelBinding>
    let tls: TLSContext?
    private var nextConnID = 0
    private var connections: [Connection] = []
    /// Accepted streams whose initiator is not yet authenticated, oldest first (§4.10(e)).
    private var unauthenticated: [(id: Int, socket: Socket)] = []
    private var acceptTask: Task<Void, Never>?
    /// §4.10(f)'s deadline, the declared `SessionBounds.authenticateDeadlineMs` (a test shortens it).
    private var authenticateDeadlineMs = SessionBounds.authenticateDeadlineMs

    public var port: UInt16 { listener.port }

    #if DEBUG
    /// TEST HOOK: a shorter §4.10(f) deadline, for a row that must outlive it.
    func setAuthenticateDeadlineForTesting(_ ms: UInt64) { authenticateDeadlineMs = ms }
    /// TEST HOOKS for the next accepted sessions: a shorter drain deadline, and one stalled write.
    private var connectionDrainDeadlineMs: UInt64?
    private var connectionWriteStall: (point: Connection.WriteStallForTesting, capMs: UInt64)?
    func setConnectionHooksForTesting(drainDeadlineMs: UInt64?,
                                      writeStall: (point: Connection.WriteStallForTesting, capMs: UInt64)?) {
        connectionDrainDeadlineMs = drainDeadlineMs
        connectionWriteStall = writeStall
    }
    #endif

    public init(peer: Peer, port: UInt16, bindings: Set<ChannelBinding> = [.ecs]) throws {
        self.peer = peer
        self.listener = try Listener(port: port)
        self.bindings = bindings
        self.tls = bindings.contains(.tls13) ? try TLSContext.make(server: true) : nil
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
        let deadlineMs = authenticateDeadlineMs
        let deadline = Task { [weak self] in
            guard (try? await Task.sleep(nanoseconds: deadlineMs * 1_000_000)) != nil else { return }
            if let self, await self.isUnauthenticated(id) { sock.close() }
        }
        let budget = ByteBudget()
        let (serving, tls) = (bindings, self.tls)
        guard let channel = await onBlockingThread({ SessionChannel.respond(sock, budget: budget, serving: serving, tls: tls) }) else {
            sock.close()
            authenticated(id)
            deadline.cancel()
            return
        }
        await peer.openSession(id, binding: channel.binding, role: .responder, address: sock.peerAddress(),
                               channel: channel.channel, suite: channel.suite)
        // §4.1: as soon as the channel is established, the responder's first frame.
        guard let first = try? await peer.responderFirstFrame(binding: channel.binding, channel: channel.channel),
              channel.writeFrame(first) else {
            channel.close()
            authenticated(id)
            deadline.cancel()
            await peer.dropSession(id)
            return
        }
        let conn = Connection(channel: channel, peer: peer, connID: id, role: .responder,
                              onEstablished: { [weak self] in
                                  Task { await self?.authenticated(id); deadline.cancel() } },
                              // §4.10(f) (DRAFT 6) is "time from accept to the responder's decision
                              // on the session's first `authenticate`"; it is met when the accepted
                              // one establishes (above) or the refused one is decided, before its
                              // refusal is written (here; before 2026-12-02, once it was answered). Once
                              // one is refused and answered, the session is in its drain, which
                              // §4.2 (PROPOSAL-POST-0.8.3.42-A DRAFT 5, K-02b-4) ends only at the
                              // initiator's CLOSE, the transport's end or the drain deadline. It
                              // stays an unauthenticated session for (e). BEFORE (until
                              // 2026-12-02): (f) closed the socket mid-drain, input unread.
                              onRefused: { deadline.cancel() })
        #if DEBUG
        await conn.setTestHooks(drainDeadlineMs: connectionDrainDeadlineMs, writeStall: connectionWriteStall)
        #endif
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
    /// An EXECUTE whose `request_id` is `""` — never sent (D-8: that value is a refusal's).
    case emptyRequestID
}
