// Transport.swift — L4: TCP listener/dialer + per-connection actor with reentrant
// demux (§6.11), inbound-concurrent-with-outbound (§4.8), request_id correlation
// (N7), and the §6.13b handler-outbound reentry seam.
//
// CONCURRENCY MODEL. Each connection is a `Connection` actor owning the pending-
// response table (request_id → continuation) and the outbound request_id counter.
// A single reader runs in a detached Task doing BLOCKING frame reads (on the
// concurrency pool, so it doesn't stall cooperative tasks):
//   - EXECUTE_RESPONSE → resume the awaiting continuation by request_id (§6.11(b)
//     out-of-order tolerant; N7 demux). NOT serialized on the reader.
//   - EXECUTE         → dispatch CONCURRENTLY on a child Task (§4.8 — inbound
//     processing never blocks on outbound, and the reader keeps reading). The
//     handler gets the §6.13b `outbound` closure that originates back over THIS
//     same connection (reentry) and awaits the correlated reply.
// Writes are serialized by the Socket's mutex. Per-request deadlines are at the
// request layer (§6.11(c)), not connection-wide. This actor/structured-concurrency
// model is distinct from all six prior peers (threads/event-loops/BEAM).

import struct Foundation.Data

/// A live connection: reader-demux + reentrant outbound. Bridges blocking socket
/// I/O to the async Peer actor.
public actor Connection {
    private let socket: Socket
    private let peer: Peer
    private let connID: Int
    private var nextRequestSeq: UInt64 = 0
    /// One outbound call awaiting its EXECUTE_RESPONSE. `token` is unique per CALL, not
    /// per request_id: a per-call deadline (R-h) expires the call that armed it and no
    /// other, even if a later call reuses the request_id.
    private struct PendingCall {
        let cont: CheckedContinuation<Envelope, Error>
        let token: UInt64
    }
    /// request_id → the call awaiting an EXECUTE_RESPONSE (§6.11 demux). WHOEVER REMOVES
    /// AN ENTRY RESUMES IT, and only they do — reply, deadline and teardown all go
    /// through `removeValue`, on this actor — which is what makes the resume exactly once.
    private var pending: [String: PendingCall] = [:]
    private var nextToken: UInt64 = 0
    /// ADMITTED inbound requests not yet answered (R-j, §4.11 0.8.2.29): "where any
    /// admitted request is in flight on that connection ... the peer MUST NOT close".
    /// Incremented on the actor BEFORE the request's task starts, so there is no window
    /// in which a dispatched request is uncounted; decremented after its response is
    /// written.
    private var inflight = 0
    private var readerTask: Task<Void, Never>?
    private var closed = false
    /// Liveness flag readable WITHOUT entering the actor (for the server's churn
    /// prune). Set false once the reader loop has torn down.
    private let active = AtomicFlag(true)
    public nonisolated var readerActive: Bool { active.value }

    public init(socket: Socket, peer: Peer, connID: Int) {
        self.socket = socket
        self.peer = peer
        self.connID = connID
    }

    /// Start the reader loop. Returns immediately; the loop runs until EOF/close. Registers
    /// this connection's closer with the peer first (S-9: binding a revocation ends every
    /// session with that key).
    public func start() async {
        await peer.registerConnectionCloser(connID) { [weak self] in await self?.close() }
        readerTask = Task { [weak self] in
            await self?.readLoop()
        }
    }

    /// Block until the reader loop finishes (used by the server-side serve task).
    public func wait() async {
        await readerTask?.value
    }

    /// Put the coded EXECUTE_RESPONSE §4.11 (0.8.2.25) requires on the wire for a frame
    /// refused BEFORE it becomes an admitted request.
    ///
    /// > "A peer that refuses a frame pre-admission MUST put a coded EXECUTE_RESPONSE on
    /// > the wire `[MUST]` — correlated by `request_id` where the id is available, and
    /// > otherwise as a best-effort coded frame carrying no correlation."
    ///
    /// §4.9(c)'s deliver-or-signal rule is scoped to *"every request the peer ADMITS"*
    /// and therefore reaches NONE of these, which is why §4.11 exists. The two
    /// non-conformant behaviours it names are SEPARATE failures and this peer had one of
    /// each: DROPPING the frame (the un-salvageable arm below fell through to silence —
    /// *"the weaker of the two precisely because nothing surfaces it"*) and CLOSING with
    /// no coded frame (the oversize/truncated arm, which broke out of the read loop, and
    /// the non-EXECUTE root, which called `teardown()` directly).
    ///
    /// An EMPTY `requestID` IS the best-effort form, not a bug: it is what the section
    /// prescribes where no id can be recovered.
    private func refusePreAdmission(requestID: String, status: UInt64, code: String) async {
        guard let err = try? Wire.errorEntity(code: code, message: nil),
              let root = try? Wire.buildResponse(requestID: requestID, status: status, result: err),
              let bytes = try? Wire.encodeEnvelope(root: root) else { return }
        await send(bytes)
    }

    private func readLoop() async {
        // Blocking reads happen on a detached task so the actor isn't pinned; each
        // frame is handed back onto the actor for demux.
        while !closed {
            // Blocking read on a DEDICATED OS thread (§7b): a blocking read parked on
            // the small cooperative pool starves accepts/other readers under churn
            // (t2_2 i/o-timeout). A fresh thread per read keeps the pool free.
            let (outcome, declared) = await onBlockingThread { [socket] in
                socket.readFrameDeclared()
            }
            let frame: [UInt8]
            switch outcome {
            case .closed:
                // An ordinary hangup at a frame boundary. Not a refusal of anything and
                // nobody left to answer (§4.11).
                await teardown()
                return
            case .refused(let e):
                // §4.11 makes the coded frame mandatory on both framing arms.
                let r = Wire.preAdmissionRefusal(e)
                await refusePreAdmission(requestID: "", status: r.status, code: r.code)
                // OVERSIZE (R-j, §4.11 0.8.2.29): the length prefix COMPLETED, so the
                // stream is resynchronizable — and "where the close is a choice, it is
                // bounded by what it costs": with an admitted request in flight the peer
                // MUST NOT close. Discard exactly the declared length, streamed and never
                // buffered (§4.10(a) still binds), and keep serving. With nothing in
                // flight the close stays our choice and we take it: an idle connection
                // announcing a huge body costs one close, not a drain (the coordinator's
                // option (b)). This closed unconditionally until 2026-10-01.
                //
                // The TRUNCATED arm never resynchronizes — the body never arrived — and
                // always ends the loop.
                if case .frameTooLarge = e, inflight > 0 {
                    let drained = await onBlockingThread { [socket] in socket.discard(declared) }
                    if drained { continue }
                }
                await teardown()
                return
            case .frame(let f):
                frame = f
            }
            do {
                let env = try Wire.decodeEnvelope(frame)
                await handleFrame(env)
            } catch let error as CodecError {
                // A COMPLETE frame the decoder refused. The framing is intact, so we
                // answer and KEEP SERVING — this used to tear the connection down, then
                // (once that was fixed) still dropped the frame whenever the request_id
                // was unrecoverable, which left the sender blocked until its own §6.11(c)
                // deadline and made a refusal indistinguishable from a dead peer.
                //
                // THE CODE IS THE CAUSE'S (§4.11, §5.2a). This answered
                // `non_canonical_ecf` for EVERY cause until 0.8.2.24/.25 pinned them
                // apart: a mis-keyed `included` entry is 400 `hash_mismatch` (its encoding
                // is canonical — what is false is the claim the key makes), a tag-policy
                // violation keeps `non_canonical_ecf`, and everything else that never
                // becomes an Envelope is 400 `invalid_request`.
                //
                // The frame is still REJECTED — we only salvage enough to correlate the
                // response, and an unrecoverable id yields the uncorrelated best-effort
                // frame rather than silence.
                let r = Wire.preAdmissionRefusal(error)
                await refusePreAdmission(requestID: Wire.salvageRequestID(frame) ?? "",
                                         status: r.status, code: r.code)
            }
        }
        await teardown()
    }

    private func handleFrame(_ env: Envelope) async {
        let rootType = env.root.type
        if rootType == Wire.responseType {
            // EXECUTE_RESPONSE → demux to the awaiting caller by request_id (N7).
            let reqID = env.root.data.textAt("request_id") ?? ""
            if let call = pending.removeValue(forKey: reqID) {
                call.cont.resume(returning: env)
            }
            // (an unmatched response is dropped — no awaiter)
        } else if rootType == Wire.executeType {
            // EXECUTE → dispatch CONCURRENTLY (§4.8). The reader keeps reading; the
            // handler may originate outbound over this same connection (reentry).
            let connID = self.connID
            let outbound = self.makeOutbound()
            inflight += 1   // R-j: counted before the task exists
            Task { [weak self, peer] in
                let result = await peer.dispatch(env, connID: connID, outbound: outbound)
                guard let self else { return }
                if let bytes = try? Wire.encodeEnvelope(root: result.response, included: result.included) {
                    await self.send(bytes)
                }
                await self.requestAnswered()
            }
        } else {
            // §6.5's "Other type?" arm, as rewritten at 0.8.2.25 (N12/N17): "400
            // invalid_request, coded frame; MAY then close (§3.3, §4.11). NOT a bare
            // close — that is indistinguishable from a network fault."
            //
            // §3.3 read "the connection MUST be closed", assigning no code and requiring
            // no frame, and §9.1's floor row MANDATED it; N18 replaced that row. This
            // peer did exactly the bare close, which §4.11 names as non-conformant and
            // which on a multiplexed connection costs every ADMITTED in-flight request
            // its response.
            //
            // This is a PRE-ADMISSION refusal: the root is not an EXECUTE, so nothing was
            // ever admitted and §4.9(c) — scoped to "every request the peer ADMITS" —
            // does not reach it. `request_id` is read best-effort: an arbitrary root type
            // is under no obligation to carry one, and §4.11 licenses the uncorrelated
            // frame exactly there. We do NOT close; §4.11 leaves that to us.
            //
            // The peer layer's own arm for this (`dispatchInner`'s non-EXECUTE guard) is
            // unreachable from here by construction — the transport decides which roots
            // reach dispatch — so the code is fixed HERE, where the wire observes it.
            // Both sites now answer `invalid_request` rather than diverging.
            await refusePreAdmission(requestID: env.root.data.textAt("request_id") ?? "",
                                     status: 400, code: "invalid_request")
        }
    }

    /// The §6.13b outbound-dispatch seam: send an EXECUTE over THIS connection and
    /// await the correlated EXECUTE_RESPONSE (reentry to the caller). The caller's
    /// request_id is taken from the EXECUTE envelope (the handler set it).
    private func makeOutbound() -> OutboundDispatch {
        return { [weak self] envBytes, deadlineMs in
            guard let self else { throw SocketError.cannotConnect }
            return try await self.originate(envBytes, deadlineMs: deadlineMs)
        }
    }

    private func requestAnswered() { inflight -= 1 }

    /// Admitted inbound requests in flight (R-j). Read by tests.
    var inflightCount: Int { inflight }

    /// Outbound calls awaiting a reply. Read by tests: an expired call MUST leave none.
    var pendingCount: Int { pending.count }

    /// Originate an outbound EXECUTE (handler reentry) and await its response.
    ///
    /// `deadlineMs` (R-h, GUIDE-CONFORMANCE §7a.1b; core §6.11(c)) is a PER-REQUEST
    /// deadline, enforced HERE at the request layer: a timer owned by THIS CALL that, on
    /// expiry, removes this call's pending entry and resumes its continuation with
    /// `OutboundError.recvTimeout`. Never a connection-wide primitive — a socket timeout
    /// or one shared timer "would race across concurrent in-flight requests on the same
    /// connection" (§6.11(c)). A late reply then finds no entry and is dropped, never
    /// mis-routed. `nil` is today's behaviour: wait for a reply or the close.
    func originate(_ envBytes: [UInt8], deadlineMs: UInt64? = nil) async throws -> Envelope {
        // Decode to recover the request_id used for correlation.
        let env = try Wire.decodeEnvelope(envBytes)
        let reqID = env.root.data.textAt("request_id") ?? freshRequestID()
        return try await awaitReply(envBytes, requestID: reqID, deadlineMs: deadlineMs)
    }

    /// Send an outbound EXECUTE and await the correlated EXECUTE_RESPONSE. Used by
    /// the client side (handshake + post-handshake requests). N7 demux.
    public func execute(_ envBytes: [UInt8], requestID: String) async throws -> Envelope {
        try await awaitReply(envBytes, requestID: requestID, deadlineMs: nil)
    }

    /// The one place a pending call is registered.
    ///
    /// THE RACE, AND WHY IT IS A TIMER TASK RATHER THAN A TASK GROUP. The recipe names
    /// `withThrowingTaskGroup` racing `Task.sleep`; that shape puts the continuation in a
    /// CHILD task, which registers asynchronously — so a short deadline can fire before
    /// the entry exists, find nothing to expire, and leave the call waiting forever.
    /// Here the entry is registered synchronously inside the continuation body, on this
    /// actor, before the call can suspend, and the timer can only act by hopping onto the
    /// same actor — so it always finds the entry or finds it already resolved. The timer
    /// is owned by the call (cancelled when the call returns) and armed with the call's
    /// token, so it can never expire a different call that reuses the request_id.
    private func awaitReply(_ envBytes: [UInt8], requestID: String, deadlineMs: UInt64?) async throws -> Envelope {
        nextToken += 1
        let token = nextToken
        var timer: Task<Void, Never>?
        if let ms = deadlineMs {
            // The timer is ISOLATED TO THIS ACTOR (it captures `self` strongly, so the
            // task inherits the actor context; `expire` is called synchronously, which
            // only compiles because it is). Its first job is therefore enqueued HERE,
            // before the call suspends, and runs on the actor right after it (R-h′). It
            // holds the connection only until its sleep ends or is cancelled on return.
            timer = Task {
                // `try?`: a cancelled sleep (the reply won) must not expire anything. A 0 ms
                // deadline (in-process only — the wire's parse refuses 0) does not sleep at
                // all: the expiry is then the first job on this actor after the call
                // suspends, which is what lets a test discriminate the registration order
                // (R-h′ — any registration that is not synchronous loses to it).
                if ms > 0 {
                    guard (try? await Task.sleep(nanoseconds: Connection.deadlineNanoseconds(ms))) != nil else { return }
                }
                self.expire(requestID, token: token)
            }
        }
        defer { timer?.cancel() }
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Envelope, Error>) in
            if closed { cont.resume(throwing: SocketError.cannotConnect); return }
            pending[requestID] = PendingCall(cont: cont, token: token)
            if !socket.writeFrame(envBytes) {
                pending.removeValue(forKey: requestID)
                cont.resume(throwing: SocketError.cannotConnect)
            }
        }
    }

    /// A deadline in milliseconds as the timer's nanoseconds, SATURATING: a value whose
    /// product overflows UInt64 (above ~1.8e13 ms, ~584 years) sleeps the longest
    /// representable interval rather than wrapping to a short one (R-h′). `&*` wrapped
    /// silently until 2026-10-01 — unreachable from the wire (the 600 000 ms ceiling at
    /// the parse), latent for any in-process caller of `originate`.
    static func deadlineNanoseconds(_ ms: UInt64) -> UInt64 {
        let (ns, overflow) = ms.multipliedReportingOverflow(by: 1_000_000)
        return overflow ? UInt64.max : ns
    }

    /// A call's deadline passed: remove ITS entry (only if it is still this call's) and
    /// resume it with `recvTimeout`. Removal before resume is the exactly-once guarantee.
    private func expire(_ requestID: String, token: UInt64) {
        guard let call = pending[requestID], call.token == token else { return }
        pending.removeValue(forKey: requestID)
        call.cont.resume(throwing: OutboundError.recvTimeout)
    }

    /// Serialized send of a response frame (no awaiter).
    func send(_ bytes: [UInt8]) async {
        _ = socket.writeFrame(bytes)
    }

    func freshRequestID() -> String {
        nextRequestSeq += 1
        return "req-\(connID)-\(nextRequestSeq)"
    }

    func teardown() async {
        if closed { return }
        closed = true
        active.value = false
        // Resolve all in-flight requests with a connection-broken error (§6.11
        // informative teardown contract) so callers aren't left hanging.
        for (_, call) in pending { call.cont.resume(throwing: SocketError.cannotConnect) }
        pending.removeAll()
        socket.close()
        await peer.dropSession(connID)
    }

    public func close() async { await teardown() }
}

/// The server: accept loop, one Connection per inbound socket.
public actor Server {
    let listener: Listener
    let peer: Peer
    private var nextConnID = 0
    private var connections: [Connection] = []
    private var acceptTask: Task<Void, Never>?

    public var port: UInt16 { listener.port }

    public init(peer: Peer, port: UInt16) throws {
        self.peer = peer
        self.listener = try Listener(port: port)
    }

    /// Start accepting. Each accepted socket gets its own Connection actor whose
    /// reader runs concurrently (one reader per connection — §4.8/§6.11).
    public func start() {
        acceptTask = Task { [weak self] in
            await self?.acceptLoop()
        }
    }

    private func acceptLoop() async {
        while true {
            // Blocking accept on a dedicated OS thread (§7b — same rationale as the
            // per-connection reader: never park the accept on the cooperative pool).
            let sockOpt = await onBlockingThread { [listener] in
                listener.accept()
            }
            guard let sock = sockOpt else { break }
            let id = nextConnID; nextConnID += 1
            let conn = Connection(socket: sock, peer: peer, connID: id)
            // Prune connections that have finished (churn would otherwise grow this
            // unboundedly); cheap since a closed reader Task self-completes.
            connections = connections.filter { $0.readerActive }
            connections.append(conn)
            await conn.start()
        }
    }

    public func stop() async {
        acceptTask?.cancel()
        listener.close()
        for c in connections { await c.close() }
        connections.removeAll()
    }
}

/// A mutex-guarded Bool readable from any isolation domain (the churn-prune liveness
/// flag). A pthread mutex keeps it in Glibc — no Foundation/atomics dependency.
final class AtomicFlag: @unchecked Sendable {
    private var flag: Bool
    private let lock = NSLockBox()
    init(_ initial: Bool) { self.flag = initial }
    var value: Bool {
        get { lock.withLock { flag } }
        set { lock.withLock { flag = newValue } }
    }
}

/// An outbound call's own failure, as distinct from the connection's (R-h).
public enum OutboundError: Error, Equatable {
    /// The per-request `deadline_ms` passed with no reply (§6.11(c)) — surfaced by
    /// dispatch-outbound as `503 recv_timeout` (GUIDE-CONFORMANCE §7a.1b).
    case recvTimeout
}
