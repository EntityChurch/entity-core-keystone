// SessionConnectTests.swift — S2, S4, S5 and S6 of the 0.8.3.26 session round, on the wire
// wherever the wire can see it:
//   S2 the connect exchange (§4.1, §4.2, §4.4–§4.7): the responder's first frame; a refused
//      `authenticate` coded before drain-and-close, its pipeline discarded; a pipelined
//      request behind an accepted one served; `connect:renew` (§4.4) — the grant, its §4.10(h)
//      count, and M1's reading of a DEAD matched entry.
//   S4 what a session carries (§4.2a) and symmetry (§4.1): `not_session_author`, `audience`,
//      §4.7's address-table order; an unmatched EXECUTE_RESPONSE discarded; either end may send
//      an EXECUTE.
//   S5 close (§4.0 *Close*): 503 session_closing, CLOSE once drained, discard after CLOSE; the
//      other end's CLOSE means not admitted; a truncated transport is connection_broken;
//      encrypt-and-write in nonce order under concurrency (§6.11 (a′)).
//   S6 connection state keyed by session (§3.13).
//
// PLANTS (each must redden a named test):
//   C1 answer a refused authenticate's pipeline           → testRefusedAuthenticateIsCodedThenClosed
//   C2 drop the not_session_author check                  → testNotSessionAuthorAndTheAddressTableOrder
//   C3 check author before the address gate               → testNotSessionAuthorAndTheAddressTableOrder
//   C4 accept an absent audience with an author           → testAudience
//   C5 renew skips the (h) limiter                         → testRenewIsRateLimited
//   C6 send CLOSE with an admitted request unanswered      → testCloseStopsAdmittingAndClosesWhenDrained
//   C7 resolve outstanding calls as connection_broken at the other end's CLOSE → testRemoteCloseMeansNotAdmitted
//   C8 write a frame outside the channel lock              → testConcurrentWritesStayInNonceOrder
//   C9 key session state by peer instead of by session    → testConnectionStateIsKeyedBySession

import XCTest
import Foundation
#if canImport(Glibc)
import Glibc
#endif
@testable import EntityCoreProtocol

final class SessionConnectTests: XCTestCase {

    let client = try! Identity(seed: Array(repeating: UInt8(0xE7), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xE8), count: 32))
    let localSeed = Array(repeating: UInt8(0xE6), count: 32)
    var local: Identity { try! Identity(seed: localSeed) }

    func serve() async throws -> (Peer, Server, UInt16, String) {
        let p = try await Peer(seed: localSeed, conformanceHandlers: true)
        let server = try Server(peer: p, port: 0)
        await server.start()
        return (p, server, await server.port, await p.localPeerID)
    }

    func renewBytes(_ rid: String) throws -> [UInt8] {
        try Wire.encodeEnvelope(root: try Wire.buildExecute(requestID: rid, uri: "system/protocol/connect",
                                                             operation: "renew", params: try Model.emptyParams()))
    }

    // MARK: - S2

    /// The responder's first frame (§4.1, §4.4): root `hello` with `skew_ms`; `included` its
    /// `system/peer`, a `session-proof` with role responder and binding `h`, and the signature.
    func testFirstFrameIsTheRespondersHelloAndProof() async throws {
        let p = try await Peer(seed: localSeed)
        let h = [UInt8](repeating: 0x61, count: 32)
        let env = try Wire.decodeEnvelope(try await p.responderFirstFrame(binding: h))
        XCTAssertNil(PeerClient.firstFrameDefect(env, expecting: local.peerID, binding: h))
        XCTAssertEqual(Set(env.included.values.map { $0.type }),
                       ["system/peer", "system/protocol/connect/session-proof", "system/signature"])
        let proof = try XCTUnwrap(env.included.values.first { $0.type == "system/protocol/connect/session-proof" })
        XCTAssertEqual(proof.data.textAt("role"), "responder")
        XCTAssertEqual(proof.data.bytesAt("binding"), h)
        XCTAssertEqual(env.root.data.uintAt("skew_ms"), Capability.SKEW_S_MS)
        // And on the wire, right after M2 (dialUnauthenticated checks it by §4.7's eight checks).
        let (_, server, port, pid) = try await serve()
        let s = try await dialUnauthenticated(port: port, expecting: pid)
        s.close()
        await server.stop()
    }

    /// PLANT C1. A refused `authenticate` is answered with its coded 401 BEFORE the drain and
    /// close; the request pipelined behind it is discarded, never answered; then CLOSE.
    func testRefusedAuthenticateIsCodedThenClosed() async throws {
        let (_, server, port, pid) = try await serve()
        let s = try await dialUnauthenticated(port: port, expecting: pid)
        let bad = try authenticateEnvelope(client, binding: [UInt8](repeating: 0, count: 32), requestID: "c1-auth")
        let piped = try renewBytes("c1-piped")
        let both = await onBlockingThread { s.writeFrame(bad) && s.writeFrame(piped) }
        XCTAssertTrue(both)
        let a = try await readRemote(s, within: 10, "the refusal")
        XCTAssertEqual(a?.requestID, "c1-auth")
        XCTAssertEqual(a?.status, 401)
        XCTAssertEqual(a?.code, "authentication_failed")
        let next = try await readRemote(s, within: 10, "after the refusal")
        XCTAssertNil(next, "the pipelined request was answered: \(String(describing: next))")
        XCTAssertTrue(s.sawCloseForTesting, "the responder ended without CLOSE")
        s.close()
        await server.stop()
    }

    /// Pipelining behind an ACCEPTED `authenticate`: served, in order, on the established session.
    func testPipelinedBehindAcceptedAuthenticateIsServed() async throws {
        let (_, server, port, pid) = try await serve()
        let s = try await dialUnauthenticated(port: port, expecting: pid)
        let auth = try authenticateEnvelope(client, binding: s.binding, requestID: "c2-auth")
        let piped = try renewBytes("c2-piped")
        let both = await onBlockingThread { s.writeFrame(auth) && s.writeFrame(piped) }
        XCTAssertTrue(both)
        let a = try await readRemote(s, within: 10, "authenticate")
        XCTAssertEqual(a?.requestID, "c2-auth"); XCTAssertEqual(a?.status, 200)
        let b = try await readRemote(s, within: 10, "the pipelined renew")
        XCTAssertEqual(b?.requestID, "c2-piped"); XCTAssertEqual(b?.status, 200)
        s.close()
        await server.stop()
    }

    /// Before establishment, an EXECUTE_RESPONSE (or any non-authenticate root) ends the
    /// session with no frame.
    func testPreEstablishmentResponseEndsTheSession() async throws {
        let (_, server, port, pid) = try await serve()
        let s = try await dialUnauthenticated(port: port, expecting: pid)
        let wrote = await onBlockingThread { s.writeFrame((try? responseBytes("stray")) ?? []) }
        XCTAssertTrue(wrote)
        let a = try await readRemote(s, within: 10, "after a stray response")
        XCTAssertNil(a)
        XCTAssertFalse(s.sawCloseForTesting, "\"no frame\": the session ended without even a CLOSE")
        s.close()
        await server.stop()
    }

    /// `connect:renew` (§4.4): the current grant on the live session; before establishment it
    /// is "anything else" and ends the session.
    func testRenewDeliversTheCurrentGrant() async throws {
        let p = try await Peer(seed: localSeed)
        let pre = await p.dispatchRecorded(try Wire.decodeEnvelope(try renewBytes("r0")), connID: 41, outbound: nil)
        XCTAssertTrue(pre.endSession, "renew before establishment was served")
        let est = try await p.authenticateSession(42, as: client)
        XCTAssertEqual(est.response.entity.data.uintAt("status"), 200)
        let r = await p.dispatchRecorded(try Wire.decodeEnvelope(try renewBytes("r1")), connID: 42, outbound: nil)
        XCTAssertEqual(r.response.entity.data.uintAt("status"), 200)
        XCTAssertEqual(r.response.entity.data.mapValue("result")?.textAt("type"), "system/capability/grant")
        let tok = try XCTUnwrap(r.included.first { $0.entity.type == "system/capability/token" })
        XCTAssertEqual(tok.entity.data.bytesAt("grantee"), client.identityHash, "renew granted someone else")
        XCTAssertNotNil(r.included.first { $0.entity.type == "system/signature" })
    }

    /// M1's reading of a DEAD matched entry, at the handshake and at renew alike: no grants from
    /// it (the floor only), its `ttl_ms` term kept, its `expires_at` not applied (§4.4, §6.2).
    func testRenewMintsADeadEntryAsTheHandshakeDoes() async throws {
        let p = try await Peer(seed: localSeed)
        let entry = try Model.make(type: "system/capability/policy-entry", fields: [
            ("peer_pattern", .text(client.peerID)),
            ("grants", .array([SeedGrant(handlers: ["system/tree"], resources: ["app/*"], operations: ["put"]).toValue()])),
            ("ttl_ms", .uint(60_000)), ("expires_at", .uint(nowMillis() - 120_000)),
        ])
        await p.store.bind(path: "/" + local.peerID + "/system/capability/policy/" + client.peerID, entry.entity)
        let floor = try SeedPolicy.discoveryFloor.map { try CBOR.encode($0.toValue()) }
        func check(_ r: Peer.DispatchResult, _ what: String) throws {
            XCTAssertEqual(r.response.entity.data.uintAt("status"), 200, what)
            let tok = try XCTUnwrap(r.included.first { $0.entity.type == "system/capability/token" }?.entity, what)
            let grants = try (tok.data.arrayAt("grants") ?? []).map { try CBOR.encode($0) }
            XCTAssertEqual(grants, floor, "\(what): the dead entry contributed grants")
            let created = try XCTUnwrap(tok.data.uintAt("created_at"))
            XCTAssertEqual(tok.data.uintAt("expires_at"), created + 60_000, "\(what): the ttl_ms term was not kept, or expires_at applied")
        }
        try check(try await p.authenticateSession(43, as: client), "handshake")
        try check(await p.dispatchRecorded(try Wire.decodeEnvelope(try renewBytes("r2")), connID: 43, outbound: nil), "renew")
    }

    /// PLANT C5. renew counts against §4.10(h): past it, 429 rate_limited.
    func testRenewIsRateLimited() async throws {
        let p = try await Peer(seed: localSeed)
        _ = try await p.authenticateSession(44, as: client)
        await p.setHandshakeRateLimit(1)
        let a = await p.dispatchRecorded(try Wire.decodeEnvelope(try renewBytes("r3")), connID: 44, outbound: nil)
        XCTAssertEqual(a.response.entity.data.uintAt("status"), 200)
        let b = await p.dispatchRecorded(try Wire.decodeEnvelope(try renewBytes("r4")), connID: 44, outbound: nil)
        XCTAssertEqual(b.response.entity.data.uintAt("status"), 429)
        XCTAssertEqual(b.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"), "rate_limited")
    }

    // MARK: - S4

    /// An authenticated request on the established session, as `author`, presenting the
    /// session's own grant (from `authenticateSession`), with `audience` as given.
    func treeGet(_ p: Peer, conn: Int, grant: Peer.DispatchResult, author: Identity, audience: String?,
                 uri: String? = nil, badSignature: Bool = false, expiresAt: UInt64? = nil,
                 capability: BuiltEntity? = nil, extra: [BuiltEntity] = []) async throws -> (UInt64?, String?) {
        let tok = try capability ?? XCTUnwrap(grant.included.first { $0.entity.type == "system/capability/token" })
        let exec = try Wire.buildExecute(requestID: "s4", uri: uri ?? ("/" + local.peerID + "/system/tree"), operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: author.identityHash, capability: tok.hash,
                                         resourceTargets: ["system/type/system/peer"], audience: audience,
                                         expiresAt: expiresAt)
        let sig = try author.signatureEntity(target: badSignature ? tok.hash : exec.hash)
        var seen = Set<HashKey>()
        let inc = ([sig, author.peerEntity] + grant.included + extra).filter { seen.insert(HashKey($0.hash)).inserted }
        let r = await p.dispatchRecorded(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc)),
                                 connID: conn, outbound: nil).response.entity.data
        return (r.uintAt("status"), r.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    /// PLANTS C2, C3 (rewritten K-29-1, carried-request DRAFT 7 §4.2a replaced:
    /// `not_session_author` is DELETED). `author` ≠ the session's peer is a CARRIED request: with
    /// no `expires_at` it is unprotected and refused 400 invalid_request at the STRUCTURE step —
    /// after the address gate (invalid_path, then foreign namespace / audience), before the
    /// signature (a bad signature changes nothing).
    func testNotSessionAuthorAndTheAddressTableOrder() async throws {
        let p = try await Peer(seed: localSeed)
        let g = try await p.authenticateSession(45, as: client)
        let lp = local.peerID
        var r = try await treeGet(p, conn: 45, grant: g, author: client, audience: lp)
        XCTAssertEqual(r.0, 200, "antecedent: the session's own author is served (\(r.1 ?? ""))")
        r = try await treeGet(p, conn: 45, grant: g, author: other, audience: lp)
        XCTAssertEqual(r.0, 400); XCTAssertEqual(r.1, "invalid_request", "a carried request with no expires_at")
        r = try await treeGet(p, conn: 45, grant: g, author: other, audience: lp, badSignature: true)
        XCTAssertEqual(r.1, "invalid_request", "structure before the signature check")
        r = try await treeGet(p, conn: 45, grant: g, author: other, audience: lp, uri: "/foo/system/tree")
        XCTAssertEqual(r.0, 400); XCTAssertEqual(r.1, "invalid_path", "invalid_path precedes the structure step")
        r = try await treeGet(p, conn: 45, grant: g, author: other, audience: lp, uri: "/" + other.peerID + "/system/tree")
        XCTAssertEqual(r.0, 400); XCTAssertEqual(r.1, "invalid_request", "a foreign namespace precedes the structure step")
        r = try await treeGet(p, conn: 45, grant: g, author: other, audience: other.peerID)
        XCTAssertEqual(r.0, 400); XCTAssertEqual(r.1, "invalid_request", "audience ≠ local precedes the structure step")
        r = try await treeGet(p, conn: 45, grant: g, author: client, audience: lp, badSignature: true)
        XCTAssertEqual(r.0, 401); XCTAssertEqual(r.1, "authentication_failed", "the session's author, a bad signature: §5.2a")
    }

    /// PLANT C4. `audience` is required with `author` and must be the local peer (§3.2).
    func testAudience() async throws {
        let p = try await Peer(seed: localSeed)
        let g = try await p.authenticateSession(46, as: client)
        var r = try await treeGet(p, conn: 46, grant: g, author: client, audience: nil)
        XCTAssertEqual(r.0, 400); XCTAssertEqual(r.1, "invalid_request", "author with no audience")
        r = try await treeGet(p, conn: 46, grant: g, author: client, audience: other.peerID)
        XCTAssertEqual(r.0, 400); XCTAssertEqual(r.1, "invalid_request", "audience another peer")
        r = try await treeGet(p, conn: 46, grant: g, author: client, audience: local.peerID)
        XCTAssertEqual(r.0, 200, "antecedent: audience the local peer (\(r.1 ?? ""))")
    }

    /// An EXECUTE_RESPONSE answering nothing outstanding on the session is discarded, and the
    /// session keeps serving.
    func testUnmatchedResponseIsDiscarded() async throws {
        let f = try await ReentryFixture()
        defer { Task { await f.close() } }
        try await f.send(try responseBytes("nobody-asked"), "an unmatched response")
        try await f.send(try bareExecute("after-stray"), "a request")
        let a = try await readRemote(f.remote, within: 10, "the request's answer")
        XCTAssertEqual(a?.requestID, "after-stray", "the stray response was answered, or the session died")
    }

    /// §4.1 symmetry: once established, the RESPONDER sends an EXECUTE to the initiator over the
    /// same session and the correlated reply resolves it.
    func testTheResponderMaySendAnExecute() async throws {
        let f = try await ReentryFixture()
        defer { Task { await f.close() } }
        let conn = f.conn
        async let reply = bounded(10, "originate") { try await conn.originate(try bareExecute("sym-1")) }
        let x = try await readRemote(f.remote, within: 10, "the responder's EXECUTE")
        XCTAssertEqual(x?.type, Wire.executeType)
        XCTAssertEqual(x?.requestID, "sym-1")
        try await f.send(try responseBytes("sym-1", status: 200, signer: f.client), "answer it")
        let r = try await reply
        XCTAssertEqual(r.root.data.uintAt("status"), 200)
    }

    /// §4.1 symmetry, the other way: the INITIATOR (a `PeerClient` with a serve peer) serves an
    /// EXECUTE the responder sends, and applies §4.2a to it.
    func testTheInitiatorServesTheRespondersExecute() async throws {
        let responderID = local
        let initiatorPID = client.peerID
        let listener = try Listener(port: 0)
        let port = listener.port
        let raw = Task.detached { () -> [RemoteFrame?] in
            guard let s = await onBlockingThread({ listener.accept() }),
                  let ch = await onBlockingThread({ SessionChannel.respond(s, budget: ByteBudget()) }) else { return [] }
            defer { ch.close() }
            let p = try await Peer(seed: Array(repeating: 0xE6, count: 32))
            _ = ch.writeFrame(try await p.responderFirstFrame(binding: ch.binding))
            guard case let .frame(ab) = try await readFrameBounded(ch, "read") else { return [] }
            let aenv = try Wire.decodeEnvelope(ab)
            let rid = aenv.root.data.textAt("request_id") ?? ""
            _ = ch.writeFrame(try responseBytes(rid, status: 200, name: aenv.name,
                                                signer: try Identity(seed: Array(repeating: 0xE6, count: 32))))
            // An EXECUTE with no author (§5.2a's 401), then one authored by another identity
            // with no `expires_at` (carried, unprotected: 400 invalid_request — K-29-1; BEFORE:
            // §4.2a's 401 not_session_author).
            _ = ch.writeFrame(try bareExecute("to-initiator-1"))
            let a = try await readRemote(ch, within: 10, "the initiator's answer")
            let stranger = try Identity(seed: Array(repeating: 0xEF, count: 32))
            let x = try Wire.buildExecute(requestID: "to-initiator-2", uri: "system/validate/echo", operation: "echo",
                                          params: try Model.emptyParams(), author: stranger.identityHash,
                                          capability: [0x00] + [UInt8](repeating: 1, count: 32),
                                          audience: initiatorPID)
            _ = ch.writeFrame(try Wire.encodeEnvelope(root: x, included: [try stranger.signatureEntity(target: x.hash), stranger.peerEntity]))
            let b = try await readRemote(ch, within: 10, "the initiator's second answer")
            return [a, b]
        }
        let me = client
        let serve = try await Peer(seed: Array(repeating: 0xE7, count: 32), conformanceHandlers: true)
        let c = try await bounded(10, "dial") { try await PeerClient.connect(to: port, expecting: responderID.peerID, identity: me, servePeer: serve) }
        let got = try await bounded(20, "raw responder") { try await raw.value }
        listener.close()
        await c.connection.abort()
        XCTAssertEqual(got.count, 2)
        XCTAssertEqual(got.first??.requestID, "to-initiator-1")
        XCTAssertEqual(got.first??.status, 401, "the initiator did not serve (or answered wrong)")
        // Addressed to the initiator, authored by a stranger, no expires_at: a carried request
        // that does not protect itself (carried-request §4.2a replaced).
        XCTAssertEqual(got.last??.requestID, "to-initiator-2")
        XCTAssertEqual(got.last??.status, 400)
        XCTAssertEqual(got.last??.code, "invalid_request")
    }

    // MARK: - S5

    /// PLANT C6. (1) Closing stops admitting: a later EXECUTE is 503 session_closing. (2) CLOSE
    /// goes out only once the admitted request is answered; after it, EXECUTEs are discarded.
    func testCloseStopsAdmittingAndClosesWhenDrained() async throws {
        let f = try await ReentryFixture()
        defer { Task { await f.close() } }
        try await f.send(try f.requestDispatchOutbound("cl-1"), "send dispatch-outbound")
        let reentry = try await readRemote(f.remote, within: 5, "the reentry EXECUTE")
        let reentryID = try XCTUnwrap(reentry?.requestID)
        await f.conn.close()
        try await f.send(try bareExecute("cl-late"), "a request after close began")
        let late = try await readRemote(f.remote, within: 10, "the late request's refusal")
        XCTAssertEqual(late?.requestID, "cl-late")
        XCTAssertEqual(late?.status, 503); XCTAssertEqual(late?.code, "session_closing")
        XCTAssertFalse(f.remote.sawCloseForTesting, "CLOSE was sent with an admitted request unanswered")
        try await f.send(try responseBytes(reentryID, name: reentry?.name, signer: f.client), "answer the reentry")
        let resp = try await readRemote(f.remote, within: 10, "the admitted request's response")
        XCTAssertEqual(resp?.requestID, "cl-1", "the admitted request lost its response")
        let end = try await readRemote(f.remote, within: 10, "the CLOSE")
        XCTAssertNil(end)
        XCTAssertTrue(f.remote.sawCloseForTesting, "no CLOSE once drained")
        // After its CLOSE the peer reads and discards EXECUTEs; on our CLOSE the transport ends.
        _ = await onBlockingThread { f.remote.writeFrame((try? bareExecute("cl-after")) ?? []) }
        f.remote.writeClose()
        let ended = try await bounded(10, "the transport's end") { await onBlockingThread { f.remote.socket.readExact(1) } }
        XCTAssertNil(ended.bytes, "the peer wrote after its CLOSE")
        XCTAssertEqual(ended.bytesRead, 0)
    }

    /// PLANT C7. (3) On the other end's CLOSE, each outstanding request on the session was NOT
    /// admitted; the peer answers with its own CLOSE.
    func testRemoteCloseMeansNotAdmitted() async throws {
        let f = try await ReentryFixture()
        defer { Task { await f.close() } }
        let conn = f.conn
        let call = Task { () -> Error? in
            do { _ = try await conn.originate(try bareExecute("rc-1")); return nil } catch { return error }
        }
        _ = try await readRemote(f.remote, within: 10, "the outstanding EXECUTE")
        f.remote.writeClose()
        let err = try await bounded(10, "the outstanding call") { await call.value }
        XCTAssertEqual(err as? OutboundError, .notAdmitted, "\(String(describing: err))")
        let end = try await readRemote(f.remote, within: 10, "the peer's CLOSE")
        XCTAssertNil(end)
        XCTAssertTrue(f.remote.sawCloseForTesting, "the peer did not answer CLOSE with CLOSE")
    }

    /// (4) A transport that ends without CLOSE was truncated: outstanding requests fail as
    /// connection_broken (§6.12) — here `SocketError.cannotConnect`, which dispatch-outbound
    /// surfaces as 503 connection_broken.
    func testTruncatedTransportIsConnectionBroken() async throws {
        let f = try await ReentryFixture()
        let conn = f.conn
        let call = Task { () -> Error? in
            do { _ = try await conn.originate(try bareExecute("tr-1")); return nil } catch { return error }
        }
        _ = try await readRemote(f.remote, within: 10, "the outstanding EXECUTE")
        f.remote.close()
        let err = try await bounded(10, "the outstanding call") { await call.value }
        XCTAssertEqual(err as? SocketError, .cannotConnect, "\(String(describing: err))")
        await f.close()
    }

    /// PLANT C8. Encrypt-and-write is one step under one lock, in nonce order (§6.11 (a′)): 64
    /// concurrent outbound EXECUTEs all decrypt at the receiver, and every reply correlates.
    func testConcurrentWritesStayInNonceOrder() async throws {
        let f = try await ReentryFixture()
        defer { Task { await f.close() } }
        let conn = f.conn
        let n = 64
        let remote = f.remote
        let echo = Task.detached { () -> Int in
            var seen = 0
            while seen < n, case let .frame(b) = remote.readFrame() {
                guard let env = try? Wire.decodeEnvelope(b) else { continue }
                _ = remote.writeFrame((try? responseBytes(env.root.data.textAt("request_id") ?? "", name: env.name, signer: f.client)) ?? [])
                seen += 1
            }
            return seen
        }
        let ok = await withTaskGroup(of: Bool.self) { g in
            for i in 0..<n {
                g.addTask { (try? await conn.originate(try bareExecute("nw-\(i)")))?.root.data.textAt("request_id") == "nw-\(i)" }
            }
            var all = 0
            for await r in g where r { all += 1 }
            return all
        }
        let seen = try await bounded(30, "the echo loop") { await echo.value }
        XCTAssertEqual(seen, n, "the receiver failed to open a message — two frames' writes interleaved or reordered")
        XCTAssertEqual(ok, n)
    }

    /// The drain deadline is declared and finite (§4.0: RECOMMENDED 30 s), as are §4.10's (e)–(h).
    func testDeclaredBounds() {
        XCTAssertEqual(SessionBounds.drainDeadlineMs, 30_000)
        XCTAssertEqual(SessionBounds.authenticateDeadlineMs, 10_000)
        XCTAssertEqual(SessionBounds.maxPreEstablishmentBytes, 64 * 1024)
        XCTAssertGreaterThan(SessionBounds.maxUnauthenticatedSessions, 0)
        XCTAssertGreaterThan(SessionBounds.maxHandshakesPerSecond, 0)
    }

    // MARK: - S6

    /// PLANT C9. Connection state is keyed by SESSION (§3.13): one identity, two sessions to one
    /// peer, each independent — ending one leaves the other serving.
    func testConnectionStateIsKeyedBySession() async throws {
        let (_, server, port, pid) = try await serve()
        let me = client
        let a = try await bounded(10, "dial a") { try await PeerClient.connect(to: port, expecting: pid, identity: me) }
        let b = try await bounded(10, "dial b") { try await PeerClient.connect(to: port, expecting: pid, identity: me) }
        await a.connection.abort()
        let r = try await bounded(10, "renew on b") { try await b.renew() }
        XCTAssertEqual(r.root.data.uintAt("status"), 200, "ending one session ended the other")
        await b.close()
        await server.stop()
    }
}
