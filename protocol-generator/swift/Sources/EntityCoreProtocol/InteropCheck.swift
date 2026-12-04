// InteropCheck.swift — the host's `-check ADDR` client: the twelve rows of the M1 interop
// harness, by the same row names the go host prints (protocol-generator/go/src/cmd/host/
// check.go), each expectation RE-DERIVED from the vendored 0.8.3.28 text rather than copied:
//
//   k1k2_responder_proof          §4.6/§4.7: the responder's proof names the dialed binding
//                                 (`channel`) and covers its hello (`declarations`)
//   authenticate_response_signed  §3.3: signed over its root by the responder, `request` = the
//                                 authenticate envelope's name
//   renew_response_signed         §4.4 + §3.3: 200, signed and named
//   own_no_expiry                 §4.2a: an own request needs no `expires_at` on a SECURE
//                                 binding (not 400); on `plain` it is unprotected → 400
//                                 invalid_request
//   own_with_expiry               200, signed and named
//   expired                       §3.2/§5.2: 403 request_expired
//   once_no_expiry                §4.2b item 1: 400 invalid_request
//   once_unsupported              §4.2b items 2/4/7, by the responder's `once_max_ms`: absent →
//                                 501 once_unsupported; < 60 000 → 400; otherwise 200
//   carried_runs                  §4.2a: B's request, under B's own grant, carried on A's
//                                 session → 200, signed and named
//   carried_no_expiry             §4.2a: carried = unprotected → 400 invalid_request
//   carried_carrier_grant         §4.2a + §5.2's chain step: under the CARRIER's grant → 403
//                                 capability_denied (the leaf grantee is compared with `author`
//                                 by hash before anything resolves; go's row asserts 403 only)
//   two_authors_one_request_id    §3.2 *Scope*/§3.3 *Correlation*: two authors, one
//                                 `request_id`, one session → each 200, each named its own
//
// Output: `check: PASS|FAIL <row> <detail>` per row, then `check: done N pass, M fail`; the
// exit status is 0 only if every row passed. A setup failure is one FAIL row (`setup`).
//
// The dial is a DISCOVERY dial (§4.7 *A dial names a peer*): this tool is told an address and
// learns who is there, which is trust on first use, chosen here explicitly.

import Foundation

public enum InteropCheck {

    final class Tally: @unchecked Sendable {
        var pass = 0
        var fail = 0
        func row(_ name: String, _ ok: Bool, _ detail: String) {
            if ok { pass += 1 } else { fail += 1 }
            InteropCheck.emit("check: \(ok ? "PASS" : "FAIL") \(name) \(detail)")
        }
    }

    /// One unbuffered line on stdout (a harness reads it as it comes; Swift 6 forbids the global
    /// `stdout` here).
    static func emit(_ line: String) {
        FileHandle.standardOutput.write(Data((line + "\n").utf8))
    }

    static func freshIdentity() throws -> Identity {
        var g = SystemRandomNumberGenerator()
        return try Identity(seed: (0..<32).map { _ in UInt8.random(in: 0...255, using: &g) })
    }

    static func nowMs() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    /// One verified answer: status, code, and whether it is signed over its root by the
    /// responder AND names the envelope sent (re-checked here, independently of the client's
    /// own acceptance, which already required both).
    struct Answer { let status: UInt64; let code: String; let verified: Bool }

    final class Ctx: @unchecked Sendable {
        let client: PeerClient
        let responder: String
        let responderHash: [UInt8]
        let responderKey: [UInt8]
        init(client: PeerClient) throws {
            self.client = client
            responder = client.remotePeerID
            guard let pk = Peer.ed25519Key(ofPeerID: responder) else { throw HandshakeError.responderRejected("key") }
            responderKey = pk
            responderHash = try Model.make(type: "system/peer", fields: [
                ("public_key", .bytes(pk)), ("key_type", .text("ed25519"))]).hash
        }

        func verifies(_ env: Envelope, name: [UInt8]?) -> Bool {
            guard let name, let req = env.root.data.bytesAt("request"), req.elementsEqual(name) else { return false }
            return Wire.responseSigned(env, signerHash: responderHash, publicKey: responderKey)
        }

        func answer(_ env: Envelope, name: [UInt8]?) -> Answer {
            let st = env.root.data.uintAt("status") ?? 0
            let code = st == 200 ? "" : (env.root.data.mapValue("result")?.mapValue("data")?.textAt("code") ?? "")
            return Answer(status: st, code: code, verified: verifies(env, name: name))
        }

        /// `system/tree:get` on `system/type/system/peer`, authored by `by` under `cap`.
        func get(by: Identity, cap: (hash: [UInt8]?, included: [HashKey: Entity]), expiresAt: UInt64?,
                 once: Bool? = nil, requestID: String = Wire.freshRequestID()) async -> Answer? {
            guard let bytes = try? Self.envelope(by: by, cap: cap, responder: responder, expiresAt: expiresAt,
                                                 once: once, requestID: requestID),
                  let env = try? Wire.decodeEnvelope(bytes) else { return nil }
            guard let resp = try? await client.send(bytes, requestID: requestID, deadlineMs: 10_000) else { return nil }
            return answer(resp, name: env.name)
        }

        static func envelope(by: Identity, cap: (hash: [UInt8]?, included: [HashKey: Entity]), responder: String,
                             expiresAt: UInt64?, once: Bool?, requestID: String) throws -> [UInt8] {
            let exec = try Wire.buildExecute(
                requestID: requestID, uri: "/" + responder + "/system/tree", operation: "get",
                params: try Model.emptyParams(), author: by.identityHash, capability: cap.hash,
                resourceTargets: ["system/type/system/peer"], audience: responder,
                expiresAt: expiresAt, once: once)
            var inc: [BuiltEntity] = [try by.signatureEntity(target: exec.hash), by.peerEntity]
            var seen = Set(inc.map { HashKey($0.hash) })
            for (_, e) in cap.included {
                let b = BuiltEntity(entity: e, hash: e.contentHash ?? [], bytes: (try? e.encode()) ?? [])
                if seen.insert(HashKey(b.hash)).inserted { inc.append(b) }
            }
            return try Wire.encodeEnvelope(root: exec, included: inc)
        }
    }

    static func describe(_ a: Answer?) -> String {
        guard let a else { return "no verified response" }
        return "\(a.status) \(a.code) signed=\(a.verified)".replacingOccurrences(of: "  ", with: " ")
    }

    /// Run the twelve rows against `address` (`tls13://h:p`, `plain://h:p`, `ecs://h:p` or a
    /// bare `h:p`). Returns the process exit status.
    public static func run(address: String) async -> Int32 {
        let t = Tally()
        func fatal(_ why: String) -> Int32 {
            emit("check: FAIL setup \(why)")
            emit("check: done \(t.pass) pass, \(t.fail + 1) fail")
            return 1
        }
        guard let (binding, host, port) = ChannelBinding.parse(address: address) else { return fatal("address: \(address)") }
        let me: Identity
        let client: PeerClient
        do {
            me = try freshIdentity()
            client = try await PeerClient.discover(host: host, port: port, binding: binding, identity: me)
        } catch {
            return fatal("dial/handshake: \(error)")
        }
        let ctx: Ctx
        do { ctx = try Ctx(client: client) } catch { return fatal("responder key: \(error)") }
        let secure = binding.secure

        // k1k2_responder_proof
        let proof = client.remoteProof
        let pch = proof?.data.textAt("channel") ?? ""
        let decl = proof?.data.bytesAt("declarations").map { $0.elementsEqual(client.remoteHelloHash) } ?? false
        t.row("k1k2_responder_proof", pch == binding.rawValue && decl, "channel=\"\(pch)\" declarations=hello:\(decl)")

        // authenticate_response_signed
        let aOK = client.authenticateResponse.map { ctx.verifies($0, name: client.authenticateRequestName) } ?? false
        t.row("authenticate_response_signed", aOK, "")

        // renew_response_signed
        do {
            let rid = Wire.freshRequestID()
            let renew = try Wire.encodeEnvelope(root: try Wire.buildExecute(
                requestID: rid, uri: "system/protocol/connect", operation: "renew", params: try Model.emptyParams()))
            let name = try Wire.decodeEnvelope(renew).name
            if let resp = try? await client.send(renew, requestID: rid, deadlineMs: 10_000) {
                let a = ctx.answer(resp, name: name)
                t.row("renew_response_signed", a.status == 200 && a.verified, "status=\(a.status)")
            } else {
                t.row("renew_response_signed", false, "no verified response")
            }
        } catch {
            t.row("renew_response_signed", false, "build: \(error)")
        }

        let mine = (hash: client.capabilityHash, included: client.capabilityIncluded)
        let now = nowMs()
        let later = now + 60_000
        let past = now - 10 * 30_000 - 60_000

        var a = await ctx.get(by: me, cap: mine, expiresAt: nil)
        if secure {
            t.row("own_no_expiry", a.map { $0.status != 400 && $0.status != 0 && $0.verified } ?? false,
                  "\(binding.rawValue): \(describe(a)) (want not 400)")
        } else {
            t.row("own_no_expiry", a.map { $0.status == 400 && $0.code == "invalid_request" && $0.verified } ?? false,
                  "\(binding.rawValue): \(describe(a)) (want 400 invalid_request)")
        }
        a = await ctx.get(by: me, cap: mine, expiresAt: later)
        t.row("own_with_expiry", a.map { $0.status == 200 && $0.verified } ?? false, describe(a))
        a = await ctx.get(by: me, cap: mine, expiresAt: past)
        t.row("expired", a.map { $0.status == 403 && $0.code == "request_expired" && $0.verified } ?? false, describe(a))
        a = await ctx.get(by: me, cap: mine, expiresAt: nil, once: true)
        t.row("once_no_expiry", a.map { $0.status == 400 && $0.code == "invalid_request" && $0.verified } ?? false, describe(a))
        a = await ctx.get(by: me, cap: mine, expiresAt: later, once: true)
        if let max = client.remoteHello.uintAt("once_max_ms"), max < 60_000 {
            t.row("once_unsupported", a.map { $0.status == 400 && $0.code == "invalid_request" && $0.verified } ?? false,
                  "\(describe(a)) (once_max_ms \(max) < 60000: want 400 invalid_request)")
        } else if let max = client.remoteHello.uintAt("once_max_ms") {
            t.row("once_unsupported", a.map { $0.status == 200 && $0.verified } ?? false,
                  "\(describe(a)) (once_max_ms \(max): want 200, executed once)")
        } else {
            t.row("once_unsupported", a.map { $0.status == 501 && $0.code == "once_unsupported" && $0.verified } ?? false,
                  "\(describe(a)) (no once_max_ms: want 501 once_unsupported)")
        }

        // A second identity B takes its own grant on its own session, and closes.
        let carriedRows = ["carried_runs", "carried_no_expiry", "carried_carrier_grant", "two_authors_one_request_id"]
        let b: Identity
        let clientB: PeerClient
        do {
            b = try freshIdentity()
            clientB = try await PeerClient.connect(to: port, host: host, binding: binding, expecting: ctx.responder, identity: b)
        } catch {
            for n in carriedRows { t.row(n, false, "B's own session: \(error)") }
            return await finish(t, client)
        }
        let bs = (hash: clientB.capabilityHash, included: clientB.capabilityIncluded)
        await clientB.close()
        await waitClosed(clientB)

        a = await ctx.get(by: b, cap: bs, expiresAt: later)
        t.row("carried_runs", a.map { $0.status == 200 && $0.verified } ?? false, describe(a))
        a = await ctx.get(by: b, cap: bs, expiresAt: nil)
        t.row("carried_no_expiry", a.map { $0.status == 400 && $0.code == "invalid_request" && $0.verified } ?? false, describe(a))
        a = await ctx.get(by: b, cap: mine, expiresAt: later)
        t.row("carried_carrier_grant", a.map { $0.status == 403 && $0.code == "capability_denied" && $0.verified } ?? false, describe(a))

        async let ra = ctx.get(by: me, cap: mine, expiresAt: later, requestID: "same-id")
        async let rb = ctx.get(by: b, cap: bs, expiresAt: later, requestID: "same-id")
        let (xa, xb) = await (ra, rb)
        func shape(_ x: Answer?) -> String { x.map { "\($0.status)/own=\($0.verified)" } ?? "none" }
        t.row("two_authors_one_request_id", shape(xa) == "200/own=true" && shape(xb) == "200/own=true",
              "A=\(shape(xa)) B=\(shape(xb))")

        return await finish(t, client)
    }

    static func waitClosed(_ c: PeerClient) async {
        // Bounded: the close completes on the responder's CLOSE, or is abandoned.
        for _ in 0..<100 {
            if !c.connection.readerActive { return }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        await c.connection.abort()
    }

    static func finish(_ t: Tally, _ c: PeerClient) async -> Int32 {
        await c.close()
        await waitClosed(c)
        emit("check: done \(t.pass) pass, \(t.fail) fail")
        return t.fail == 0 ? 0 : 1
    }
}
