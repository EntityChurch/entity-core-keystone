// InteropCheck.swift — the host's `-check ADDR` client: the 24 rows of the channel-interop list
// (protocol-generator/shared/channel-interop/CHECKS.md §2), by the same row names every host
// prints, each expectation RE-DERIVED from the vendored 0.8.3.28 text rather than copied:
//
//   k1k2_responder_proof          §4.6/§4.7: the responder's proof names the dialed binding
//                                 (`channel`) and covers its hello (`declarations`)
//   authenticate_response_signed  §3.3: signed over its root by the responder, `request` = the
//                                 authenticate envelope's name
//   renew_response_signed         §4.4 + §3.3: 200, signed and named
//   own_no_expiry                 §4.2a: an own request on a SECURE binding needs no
//                                 `expires_at` and runs (200 — the responder runs
//                                 --debug-open-grants); on `plain` it is unprotected → 400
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
//                                 by hash before anything resolves)
//   two_authors_one_request_id    §3.2 *Scope*/§3.3 *Correlation*: two authors, one
//                                 `request_id`, one session → each 200, each named its own
//   expired_before_chain          §5.2's order: as carried_carrier_grant, `expires_at` past →
//                                 403 request_expired (the deadline before every chain refusal)
//   once_unimplemented_operation  §5.2's order, §4.2b item 3: `frobnicate` + once → 501
//                                 unsupported_operation (operation-existence before the `once`
//                                 step). READING (reported against CHECKS.md, which lists 501
//                                 unconditionally): at a responder whose `once_max_ms` < 60 000
//                                 the STRUCTURE step (§5.2: "at a peer that offers `once`, an
//                                 `expires_at` past its declared lifetime") comes first → 400
//                                 invalid_request. No responder in the cohort declares that arm.
//   once_unimplemented_no_record  §5.2 ("… is not recorded"): the same author and request_id
//                                 with `get` → the once arm, never 409 duplicate_request_id
//   once_false_is_absent          §3.2, §5.2: `once: false` is the same request as no `once` → 200
//   renew_once_no_author          §5.2's structure step covers `connect`; §4.2b item 1 → 400
//                                 invalid_request, signed and named
//   member_types_before_address   §5.2's order: a mistyped `audience` (uint) on a path failing
//                                 validate_absolute_path → 400 invalid_request
//   address_gate_invalid_path     its control, well-typed → 400 invalid_path (§4.7, §6.5)
//   response_not_answered         §3.3 *A response is never answered*: a signed response to an
//                                 id the responder never sent → nothing back in 1.5 s; renew 200
//   bad_response_not_answered     as above with an open wrapper (§3.1) → nothing back; renew 200
//   unreferenced_miskeyed_entry   §1.8 item 1, §5.2a: an unreferenced mis-keyed `included`
//                                 entry → 400 hash_mismatch, signed, NO `request`
//   included_unsupported_format   §4.11's table, §1.2: an `included` key under code 0x7f →
//                                 400 unsupported_content_hash_format, signed, no `request`
//   included_empty                §3.1: `included: {}` is not the closed wrapper → 400
//                                 invalid_request, signed, no `request`
//
// Rows 22–24 are refused at the receive boundary with no `request`, so the client discards them
// (§3.3); they are read off a RESPONSE TAP (`Connection.setResponseTap`), matched by
// `request_id` or as the next uncorrelated response, each on a SESSION OF ITS OWN (the
// responder MAY close after such a refusal, §4.11). Rows 20–21 count every response the tap
// sees in their window.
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

    /// Every EXECUTE_RESPONSE a session's read loop decoded, in arrival order (CHECKS.md §2.2).
    final class Tap: @unchecked Sendable {
        private let lock = NSLock()
        private var seen: [Envelope] = []
        func record(_ e: Envelope) { lock.lock(); seen.append(e); lock.unlock() }
        func mark() -> Int { lock.lock(); defer { lock.unlock() }; return seen.count }
        func since(_ m: Int) -> [Envelope] { lock.lock(); defer { lock.unlock() }; return Array(seen[m...]) }
        /// Up to `seconds` for a response after `mark` with `request_id` = `rid`, or with none
        /// (the uncorrelated refusal §4.11 permits).
        func await(_ m: Int, rid: String, seconds: Double) async -> Envelope? {
            let end = Date().addingTimeInterval(seconds)
            while true {
                if let e = since(m).first(where: { let id = $0.root.data.textAt("request_id") ?? ""; return id == rid || id.isEmpty }) {
                    return e
                }
                if Date() > end { return nil }
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
        }
        func install(on c: PeerClient) async { await c.connection.setResponseTap { [self] in self.record($0) } }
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

    static func code(_ e: Envelope) -> String {
        e.root.data.mapValue("result")?.mapValue("data")?.textAt("code") ?? ""
    }

    /// One verified answer: status, code, and whether it is signed over its root by the
    /// responder AND names the envelope sent (re-checked here, independently of the client's
    /// own acceptance, which already required both).
    struct Answer { let status: UInt64; let code: String; let verified: Bool }

    typealias Cap = (hash: [UInt8]?, included: [HashKey: Entity])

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

        func signed(_ env: Envelope) -> Bool {
            Wire.responseSigned(env, signerHash: responderHash, publicKey: responderKey)
        }

        func verifies(_ env: Envelope, name: [UInt8]?) -> Bool {
            guard let name, let req = env.root.data.bytesAt("request"), req.elementsEqual(name) else { return false }
            return signed(env)
        }

        func answer(_ env: Envelope, name: [UInt8]?) -> Answer {
            let st = env.root.data.uintAt("status") ?? 0
            return Answer(status: st, code: st == 200 ? "" : InteropCheck.code(env), verified: verifies(env, name: name))
        }

        /// Send pre-encoded envelope bytes on `on` (default: the main session) and verify.
        func exchange(_ bytes: [UInt8], requestID: String, on: PeerClient? = nil) async -> Answer? {
            guard let env = try? Wire.decodeEnvelope(bytes),
                  let resp = try? await (on ?? client).send(bytes, requestID: requestID, deadlineMs: 10_000) else { return nil }
            return answer(resp, name: env.name)
        }

        /// `system/tree:<op>` on `system/type/system/peer`, authored by `by` under `cap`.
        func get(by: Identity, cap: Cap, expiresAt: UInt64?, once: Bool? = nil, op: String = "get",
                 requestID: String = Wire.freshRequestID()) async -> Answer? {
            guard let bytes = try? Self.envelope(by: by, cap: cap, responder: responder, expiresAt: expiresAt,
                                                 once: once, op: op, requestID: requestID) else { return nil }
            return await exchange(bytes, requestID: requestID)
        }

        static func envelope(by: Identity, cap: Cap, responder: String, expiresAt: UInt64?, once: Bool?,
                             op: String = "get", requestID: String) throws -> [UInt8] {
            let exec = try Wire.buildExecute(
                requestID: requestID, uri: "/" + responder + "/system/tree", operation: op,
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

    /// `bytes` (an encoded envelope) with its top-level map edited by `edit`; re-encoded
    /// canonically (the encoder re-sorts keys).
    static func reencode(_ bytes: [UInt8], _ edit: (inout [(key: CBORValue, value: CBORValue)]) -> Void) throws -> [UInt8] {
        guard case var .map(top) = try CBOR.decode(bytes) else { throw CodecError.malformed("envelope is not a map") }
        edit(&top)
        return try CBOR.encode(.map(top))
    }

    /// Run every row against `address` (`tls13://h:p`, `plain://h:p`, `ecs://h:p` or a bare
    /// `h:p`). Returns the process exit status.
    public static func run(address: String) async -> Int32 {
        await runCounted(address: address).status
    }

    /// As `run`, with the tally (the unit test B1 asserts every row PASSED, not only the exit).
    static func runCounted(address: String) async -> (status: Int32, pass: Int, fail: Int) {
        let t = Tally()
        func fatal(_ why: String) -> (Int32, Int, Int) {
            emit("check: FAIL setup \(why)")
            emit("check: done \(t.pass) pass, \(t.fail + 1) fail")
            return (1, t.pass, t.fail + 1)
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
        let tap = Tap()
        await tap.install(on: client)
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
        func renew(once: Bool? = nil) async -> Answer? {
            let rid = Wire.freshRequestID()
            guard let bytes = try? Wire.encodeEnvelope(root: try Wire.buildExecute(
                requestID: rid, uri: "system/protocol/connect", operation: "renew",
                params: try Model.emptyParams(), once: once)) else { return nil }
            return await ctx.exchange(bytes, requestID: rid)
        }
        // The token this renew delivers is the one the client wields from here: §4.2 (0.8.3.38,
        // -P) — a fresh handshake mint revokes the token it replaces, so the authenticate token
        // is revoked once renew answers 200. BEFORE (until 2026-11-27): the rows below presented
        // the authenticate token, which a -P responder answers 403 capability_revoked.
        var wielded: Cap = (hash: client.capabilityHash, included: client.capabilityIncluded)
        var a: Answer?
        do {
            let rid = Wire.freshRequestID()
            if let bytes = try? Wire.encodeEnvelope(root: try Wire.buildExecute(
                   requestID: rid, uri: "system/protocol/connect", operation: "renew", params: try Model.emptyParams())),
               let env = try? Wire.decodeEnvelope(bytes),
               let resp = try? await client.send(bytes, requestID: rid, deadlineMs: 10_000) {
                a = ctx.answer(resp, name: env.name)
                if resp.root.data.uintAt("status") == 200,
                   let tok = resp.root.data.mapValue("result")?.mapValue("data")?.bytesAt("token") {
                    wielded = (hash: tok, included: resp.included)
                }
            }
        }
        t.row("renew_response_signed", a.map { $0.status == 200 && $0.verified } ?? false,
              a.map { "status=\($0.status)" } ?? "no verified response")

        let mine: Cap = wielded
        let now = nowMs()
        let later = now + 60_000
        let past = now - 10 * 30_000 - 60_000

        a = await ctx.get(by: me, cap: mine, expiresAt: nil)
        if secure {
            t.row("own_no_expiry", a.map { $0.status == 200 && $0.verified } ?? false,
                  "\(binding.rawValue): \(describe(a)) (want 200)")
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

        // §2.1's once arm, decided by the responder's hello (§4.2b item 7).
        let onceMax = client.remoteHello.uintAt("once_max_ms")
        func onceArm(_ a: Answer?) -> (Bool, String) {
            if let max = onceMax, max < 60_000 {
                return (a.map { $0.status == 400 && $0.code == "invalid_request" && $0.verified } ?? false,
                        "\(describe(a)) (once_max_ms \(max) < 60000: want 400 invalid_request)")
            } else if let max = onceMax {
                return (a.map { $0.status == 200 && $0.verified } ?? false, "\(describe(a)) (once_max_ms \(max): want 200)")
            }
            return (a.map { $0.status == 501 && $0.code == "once_unsupported" && $0.verified } ?? false,
                    "\(describe(a)) (no once_max_ms: want 501 once_unsupported)")
        }
        a = await ctx.get(by: me, cap: mine, expiresAt: later, once: true)
        var (ok, detail) = onceArm(a)
        t.row("once_unsupported", ok, detail)

        // A second identity B takes its own grant on its own session, and closes.
        let carriedRows = ["carried_runs", "carried_no_expiry", "carried_carrier_grant", "two_authors_one_request_id",
                           "expired_before_chain"]
        var bSession: (Identity, PeerClient)?
        do {
            let b = try freshIdentity()
            bSession = (b, try await PeerClient.connect(to: port, host: host, binding: binding, expecting: ctx.responder, identity: b))
        } catch {
            for n in carriedRows { t.row(n, false, "B's own session: \(error)") }
        }
        if let (b, clientB) = bSession {
            let bs: Cap = (hash: clientB.capabilityHash, included: clientB.capabilityIncluded)
            await clientB.close()
            await waitClosed(clientB)

            a = await ctx.get(by: b, cap: bs, expiresAt: later)
            t.row("carried_runs", a.map { $0.status == 200 && $0.verified } ?? false, describe(a))
            a = await ctx.get(by: b, cap: bs, expiresAt: nil)
            t.row("carried_no_expiry", a.map { $0.status == 400 && $0.code == "invalid_request" && $0.verified } ?? false, describe(a))
            a = await ctx.get(by: b, cap: mine, expiresAt: later)
            t.row("carried_carrier_grant", a.map { $0.status == 403 && $0.code == "capability_denied" && $0.verified } ?? false,
                  "\(describe(a)) (want 403 capability_denied)")

            let sameID = "same-id-" + Wire.freshRequestID()
            async let ra = ctx.get(by: me, cap: mine, expiresAt: later, requestID: sameID)
            async let rb = ctx.get(by: b, cap: bs, expiresAt: later, requestID: sameID)
            let (xa, xb) = await (ra, rb)
            func shape(_ x: Answer?) -> String { x.map { "\($0.status)/own=\($0.verified)" } ?? "none" }
            t.row("two_authors_one_request_id", shape(xa) == "200/own=true" && shape(xb) == "200/own=true",
                  "A=\(shape(xa)) B=\(shape(xb))")

            // expired_before_chain (§5.2's order): the author's deadline is judged right after the
            // request's own signature and before every chain refusal; carried_carrier_grant is
            // its control (the same request in time is 403 capability_denied).
            a = await ctx.get(by: b, cap: mine, expiresAt: past)
            t.row("expired_before_chain", a.map { $0.status == 403 && $0.code == "request_expired" && $0.verified } ?? false,
                  "\(describe(a)) (want 403 request_expired)")
        }

        // once_unimplemented_operation (§5.2's order; §4.2b item 3): operation-existence comes
        // before the `once` step — but the STRUCTURE step (an `expires_at` past a declared
        // `once_max_ms`) comes before both.
        let onceRID = "once-" + Wire.freshRequestID()
        a = await ctx.get(by: me, cap: mine, expiresAt: later, once: true, op: "frobnicate", requestID: onceRID)
        if let max = onceMax, max < 60_000 {
            t.row("once_unimplemented_operation", a.map { $0.status == 400 && $0.code == "invalid_request" && $0.verified } ?? false,
                  "\(describe(a)) (once_max_ms \(max) < 60000: the structure step first, want 400 invalid_request)")
        } else {
            t.row("once_unimplemented_operation", a.map { $0.status == 501 && $0.code == "unsupported_operation" && $0.verified } ?? false,
                  "\(describe(a)) (want 501 unsupported_operation)")
        }
        // once_unimplemented_no_record: the same (author, request_id) with an implemented
        // operation gets the once arm — never 409 duplicate_request_id.
        a = await ctx.get(by: me, cap: mine, expiresAt: later, once: true, requestID: onceRID)
        (ok, detail) = onceArm(a)
        t.row("once_unimplemented_no_record", ok && a?.status != 409, "\(detail); never 409")

        // once_false_is_absent (§3.2, §5.2).
        a = await ctx.get(by: me, cap: mine, expiresAt: later, once: false)
        t.row("once_false_is_absent", a.map { $0.status == 200 && $0.verified } ?? false, "\(describe(a)) (want 200)")

        // renew_once_no_author (§5.2's structure step covers every EXECUTE; §4.2b item 1).
        a = await renew(once: true)
        t.row("renew_once_no_author", a.map { $0.status == 400 && $0.code == "invalid_request" && $0.verified } ?? false,
              "\(describe(a)) (want 400 invalid_request)")

        // member_types_before_address / address_gate_invalid_path (§5.2's order; §4.7's table).
        for (name, want, audience) in [("member_types_before_address", "invalid_request", CBORValue.uint(1)),
                                       ("address_gate_invalid_path", "invalid_path", CBORValue.text(ctx.responder))] {
            let rid = "mt-" + Wire.freshRequestID()
            guard let root = try? Model.make(type: Wire.executeType, fields: [
                      ("request_id", .text(rid)), ("uri", .text("/foo/system/tree")), ("operation", .text("get")),
                      ("params", try CBOR.decode(try Model.emptyParams().bytes)), ("audience", audience)]),
                  let bytes = try? Wire.encodeEnvelope(root: root) else {
                t.row(name, false, "build"); continue
            }
            a = await ctx.exchange(bytes, requestID: rid)
            t.row(name, a.map { $0.status == 400 && $0.code == want && $0.verified } ?? false, "\(describe(a)) (want 400 \(want))")
        }

        // response_not_answered / bad_response_not_answered (§3.3 *A response is never
        // answered*; §4.11): nothing comes back, and the session still serves.
        func notAnswered(_ name: String, _ payload: [UInt8]?) async {
            guard let payload else { t.row(name, false, "build"); return }
            let m = tap.mark()
            guard client.channel.writeFrame(payload) else { t.row(name, false, "write"); return }
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            let back = tap.since(m).count
            let r = await renew()
            let alive = r.map { $0.status == 200 && $0.verified } ?? false
            t.row(name, back == 0 && alive, "frames back=\(back), session serves=\(alive) (want 0, true)")
        }
        let unsolicited: [UInt8]? = try? Wire.sealResponse(
            root: try Wire.buildResponse(requestID: "unsolicited-" + Wire.freshRequestID(), status: 200, result: try Model.emptyParams()),
            included: [], request: nil, signer: me)
        await notAnswered("response_not_answered", unsolicited)
        await notAnswered("bad_response_not_answered", unsolicited.flatMap { u in
            try? reencode(u) { $0.append((key: .text("extra"), value: .uint(1))) } })

        // The receive boundary (§3.1, §1.8 item 1, §4.11): a signed refusal with NO `request`,
        // read off the tap; each on a session of its own.
        let stray = try? Model.make(type: "test/stray", fields: [("n", .uint(1))])
        func boundary(_ name: String, _ want: String, _ edit: @escaping (inout CBORValue) -> Void) async {
            let own: PeerClient
            do {
                own = try await PeerClient.connect(to: port, host: host, binding: binding, expecting: ctx.responder, identity: me)
            } catch {
                t.row(name, false, "own session: \(error)"); return
            }
            let ownTap = Tap()
            await ownTap.install(on: own)
            defer { Task { await own.connection.abort() } }
            let rid = name + "-" + Wire.freshRequestID()
            guard let bytes = try? Ctx.envelope(by: me, cap: (own.capabilityHash, own.capabilityIncluded), responder: ctx.responder,
                                                expiresAt: later, once: nil, requestID: rid),
                  let payload = try? reencode(bytes, { top in
                      for i in top.indices where top[i].key == .text("included") { edit(&top[i].value) }
                  }) else {
                t.row(name, false, "encode"); return
            }
            let m = ownTap.mark()
            guard own.channel.writeFrame(payload) else { t.row(name, false, "write"); return }
            guard let e = await ownTap.await(m, rid: rid, seconds: 10) else {
                t.row(name, false, "no response (want a signed 400 \(want))"); return
            }
            let st = e.root.data.uintAt("status") ?? 0, c = code(e)
            let named = e.root.data.mapValue("request") != nil
            let sig = ctx.signed(e)
            t.row(name, st == 400 && c == want && !named && sig,
                  "\(st) \(c) request=\(named) signed=\(sig) (want 400 \(want), no request, signed)")
        }
        func addEntry(_ key: [UInt8]) -> (inout CBORValue) -> Void {
            { inc in
                guard case var .map(p) = inc, let s = stray, let v = try? CBOR.decode(s.bytes) else { return }
                p.append((key: .bytes(key), value: v))
                inc = .map(p)
            }
        }
        var miskeyed = stray?.hash ?? []
        if !miskeyed.isEmpty { miskeyed[miskeyed.count - 1] ^= 0xff }
        await boundary("unreferenced_miskeyed_entry", "hash_mismatch", addEntry(miskeyed))
        await boundary("included_unsupported_format", "unsupported_content_hash_format",
                       addEntry([0x7f] + [UInt8](repeating: 0, count: 32)))
        await boundary("included_empty", "invalid_request") { $0 = .map([]) }

        let status = await finish(t, client)
        return (status, t.pass, t.fail)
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
