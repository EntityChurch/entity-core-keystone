// Core08413Tests.swift — the M1 re-pin core 0.8.4.11 → 0.8.4.13 (2026-12-09), one row per item of
// the builder brief, each derived from the 0.8.4.13 text (ENTITY-CORE-PROTOCOL 0.8.4.13,
// `edb318f8…`), never from the oracle's source:
//
//   K1   §5.7 `delegation_caveats`: an unknown key or a malformed caveat denies every link DELEGATED
//        FROM its carrier; the carrier itself is not denied for its own caveats.
//   K2   §5.2 *The order* / §5.5's passes: pass 1 (type, M3, NEVER_MATCH; 403) over every link
//        precedes pass 2 (every address's format; 400) — then root trust, then link by link.
//   J    §3.7 / §6.1 step 2 / §6.2 `process_registration` / §6.8 item 1: `system/handler.expression`
//        records the expression `register` saw; dispatch runs only it (else 403 permission_denied,
//        no evaluator); an unbound `expression_path` stays 501.
//   I    §6.8 `open_connection_only` / §6.12 `no_open_connection` (0.8.4.12), through the
//        dispatch-outbound scaffold (`open_connection_only: true` in its params).
//   SEED §6.9a item 4: a detached-signature seed entry is written with its issuance record; this
//        peer writes no tree-as-trust-root seed entry.
//   MT   §5.2 member types: an EXECUTE missing `request_id`, `uri`, `operation` or `params` is 400
//        invalid_request.
//   RZ   §1.2 / §5.2 / §6.2 `revoke`: `h''`, `h'00'`, 32 and 34 zero bytes are malformed
//        `system/hash`es — 400 invalid_params; `ZERO_HASH` itself is 400 invalid_params (`-C` Am. 5 row 59).
//   NM   §1.4 / §5.4 at mint: a requested grant with a handlers/resources pattern canonicalizing to
//        NEVER_MATCH is 400 invalid_path (request and delegate); `/*/x` in an exclude is 200.
//   VC   §7.3 *One encoding*: a nine-byte minimal varint is a format not run; a ten-byte or a
//        non-minimal one is malformed — at an `included` key, the `capability` member, a `parent`.
//
// PLANTS (run 2026-12-09: each break applied to the green tree, this class run red on exactly the
// rows named, the green files restored from a saved copy, the whole suite re-run green):
//   P-K1  `checkDelegationCaveats` drops its `delegationCaveatsReadable(parent)` test → K1's
//         with-a-child rows go `.allow`.
//   P-K2  the pass-1 M3 loop in `verifyChainDetailed` removed → K2 answers `.unsupportedFormat`.
//   P-J   `expressionAdmission` always `.proceed` → the mismatch / recorded-none rows go 501.
//   P-I   the `open_connection_only` param ignored → the no-session and other-session rows are
//         sent over the inbound seam, not 503 / not over the target's session.
//   P-I2  a failed send under the mark answered `no_open_connection` → the failed-send row is red.
//   P-I3  the inbound context read a wire member `open_connection_only` → the never-on-the-wire row
//         answers 503.
//   P-SEED the named seed entries' `recordIssuance` skipped → SEED goes red.
//   P-MT  the presence loop in `Wire.executeMistyped` removed → the four absent-member rows serve.
//   P-RZ  the `hashRead` switch in `capabilityRevoke` removed → the four spellings are 200/unexpected_params.
//   P-NM  `mintUnmatchablePatternRefusal` answers nil → `*/x` rows are 403 / 200.
//   P-VC  `Varint.maxBytes` 9 → 10 → the ten-byte rows read as a format (400 unsupported / parent 400).

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Core08413Tests: XCTestCase {

    let seed = Array(repeating: UInt8(0x91), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x91), count: 32))
    let client = try! Identity(seed: Array(repeating: UInt8(0x92), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0x93), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0x94), count: 32))
    let z = try! Identity(seed: Array(repeating: UInt8(0x95), count: 32))
    let third = try! Identity(seed: Array(repeating: UInt8(0x96), count: 32))
    let fourth = try! Identity(seed: Array(repeating: UInt8(0x97), count: 32))

    var lp: String { "/" + local.peerID + "/" }
    func now() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }
    func scope(_ v: [String], exclude e: [String]) -> CBORValue {
        .textMap([("include", .array(v.map { .text($0) })), ("exclude", .array(e.map { .text($0) }))])
    }

    typealias Answer = (status: UInt64?, code: String?)
    func answer(_ r: BuiltEntity) -> Answer {
        (r.entity.data.uintAt("status"), r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }
    func expect(_ a: Answer, _ status: UInt64, _ code: String?, _ what: String,
                file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(a.status, status, "\(what): answered \(a.status.map(String.init) ?? "nil") \(a.code ?? "")",
                       file: file, line: line)
        if let code { XCTAssertEqual(a.code, code, "\(what): code", file: file, line: line) }
    }

    // MARK: - chain fixtures (K1, K2)

    var wideGrant: CBORValue {
        .textMap([("handlers", scope(["*"])), ("operations", scope(["*"])),
                  ("resources", scope([lp + "*"])), ("peers", scope(["*"]))])
    }

    func link(granter: CBORValue, grantee: [UInt8], parent: [UInt8]?, caveats: CBORValue? = nil) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [("granter", granter), ("grantee", .bytes(grantee)),
                                        ("grants", .array([wideGrant])), ("created_at", .uint(1))]
        if let p = parent { f.append(("parent", .bytes(p))) }
        if let c = caveats { f.append(("delegation_caveats", c)) }
        return try Model.make(type: "system/capability/token", fields: f)
    }

    func outcome(_ leaf: BuiltEntity, _ entities: [BuiltEntity]) -> Capability.ChainOutcome {
        var inc: [HashKey: Entity] = [:]
        for e in entities + [local.peerEntity, x.peerEntity, y.peerEntity, z.peerEntity] { inc[HashKey(e.hash)] = e.entity }
        return Capability.verifyChainDetailed(
            leaf.entity, included: inc, localPeerID: local.peerID, now: now(), resolve: { inc[HashKey($0)] },
            granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } })
    }

    func sig(_ by: Identity, _ e: BuiltEntity) throws -> BuiltEntity { try by.signatureEntity(target: e.hash) }

    // MARK: - K1 (§5.7 as corrected by -K K1; oracle row security.restriction_caveat_carrier_admitted)

    /// CAV-CARRIER-1/2: a link whose caveats carry an unknown key, are not a map, or carry
    /// `no_delegation: 1` is ADMITTED presented alone (as a root, and as a delegated link that is
    /// the leaf); the same link with a child delegated beneath it is `403 capability_denied`.
    func testK1CarrierAdmittedAloneDeniedWithAChild() throws {
        let caveatSets: [(CBORValue, String)] = [
            (.textMap([("max_hops_by_region", .uint(1))]), "an unknown key"),
            (.text("no_delegation"), "delegation_caveats not a map"),
            (.textMap([("no_delegation", .uint(1))]), "no_delegation: 1"),
        ]
        for (cav, what) in caveatSets {
            // A root carrier, presented alone.
            let root = try link(granter: .bytes(local.identityHash), grantee: x.identityHash, parent: nil, caveats: cav)
            XCTAssertEqual(outcome(root, [root, try sig(local, root)]).verdict, .allow,
                           "K1 (\(what)): a root carrier presented alone is admitted")
            // The same root with a child delegated from it.
            let child = try link(granter: .bytes(x.identityHash), grantee: y.identityHash, parent: root.hash)
            XCTAssertEqual(outcome(child, [root, child, try sig(local, root), try sig(x, child)]).verdict,
                           .authzDeny(code: "capability_denied"), "K1 (\(what)): a child of the carrier is denied")
            // A delegated carrier (the leaf), presented alone, beneath a clean root.
            let clean = try link(granter: .bytes(local.identityHash), grantee: x.identityHash, parent: nil)
            let mid = try link(granter: .bytes(x.identityHash), grantee: y.identityHash, parent: clean.hash, caveats: cav)
            XCTAssertEqual(outcome(mid, [clean, mid, try sig(local, clean), try sig(x, mid)]).verdict, .allow,
                           "K1 (\(what)): a delegated carrier presented as the leaf is admitted")
            let below = try link(granter: .bytes(y.identityHash), grantee: z.identityHash, parent: mid.hash)
            XCTAssertEqual(outcome(below, [clean, mid, below, try sig(local, clean), try sig(x, mid), try sig(y, below)]).verdict,
                           .authzDeny(code: "capability_denied"), "K1 (\(what)): a link beneath a delegated carrier is denied")
        }
    }

    // MARK: - K2 (§5.2 *The order*, §5.5's passes; oracle row security.chain_structural_pass_precedes_format_pass)

    /// CHAIN-PASS-1: a leaf whose single-sig granter is under `0x02`, beneath a multi-granter root
    /// with threshold 1 (an M3 violation), is `403 capability_denied` — the structural pass over
    /// every link precedes the format pass. CONTROL: the root made valid (threshold 2) is `400
    /// unsupported_content_hash_format`. A second shape: an OFF-ROOT multi-granter (M3) above a
    /// root whose grantee is under `0x02` is 403 too.
    func testK2StructuralPassPrecedesFormatPass() throws {
        let unrun: [UInt8] = [0x02] + [UInt8](repeating: 0xAB, count: 32)
        func multi(_ threshold: UInt64) -> CBORValue {
            .textMap([("signers", .array([.bytes(local.identityHash), .bytes(x.identityHash)])),
                      ("threshold", .uint(threshold))])
        }
        for (threshold, want, what) in [(UInt64(1), Verdict.authzDeny(code: "capability_denied"), "threshold 1 (M3)"),
                                        (UInt64(2), Verdict.unsupportedFormat, "CONTROL: threshold 2")] {
            let root = try link(granter: multi(threshold), grantee: y.identityHash, parent: nil)
            let leaf = try link(granter: .bytes(unrun), grantee: z.identityHash, parent: root.hash)
            XCTAssertEqual(outcome(leaf, [root, leaf]).verdict, want, "K2 CHAIN-PASS-1, \(what)")
        }
        // Off-root multi-granter (M3: root-only) above a root whose grantee is unrun.
        let root = try link(granter: .bytes(local.identityHash), grantee: unrun, parent: nil)
        let offRoot = try link(granter: multi(2), grantee: z.identityHash, parent: root.hash)
        XCTAssertEqual(outcome(offRoot, [root, offRoot]).verdict, .authzDeny(code: "capability_denied"),
                       "K2: an off-root multi-granter is pass 1's, ahead of the unrun grantee")
    }

    // MARK: - dispatch fixtures

    func peer(_ policy: SeedPolicy = .standard()) async throws -> Peer {
        try await Peer(seed: seed, seedPolicy: policy, conformanceHandlers: true)
    }

    func cap(_ grants: [CBORValue], grantee: Identity? = nil) throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array(grants)), ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes((grantee ?? client).identityHash)), ("created_at", .uint(now())),
        ]))
    }

    func cap(_ handlers: [String], _ ops: [String], resources: [String] = []) throws -> BuiltEntity {
        try cap([SeedGrant(handlers: handlers, resources: resources, operations: ops).toValue()])
    }

    /// A signed EXECUTE from `client` under `capability`, dispatched on an established session.
    func send(_ p: Peer, _ exec: BuiltEntity, _ capability: BuiltEntity, outbound: OutboundDispatch? = nil,
              connID: Int = 1) async throws -> Answer {
        let included = [try client.signatureEntity(target: exec.hash), client.peerEntity, capability,
                        try local.signatureEntity(target: capability.hash), local.peerEntity]
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: included))
        if !(await p.isEstablished(connID)) {
            let a = try await p.authenticateSession(connID, as: client)
            XCTAssertEqual(a.response.entity.data.uintAt("status"), 200, "precondition: authenticate")
        }
        return answer(await p.dispatchRecorded(env, connID: connID, outbound: outbound).response)
    }

    func execute(_ rid: String, _ rel: String, _ op: String, params: BuiltEntity, _ capability: BuiltEntity) throws -> BuiltEntity {
        try Wire.buildExecute(requestID: rid, uri: lp + rel, operation: op, params: params,
                              author: client.identityHash, capability: capability.hash, audience: local.peerID)
    }

    /// `e` with its `data` member `key` removed (`nil`) or replaced.
    func with(_ e: BuiltEntity, _ key: String, _ v: CBORValue?) throws -> BuiltEntity {
        guard case let .map(pairs) = e.data else { return e }
        var out = pairs.filter { $0.key != .text(key) }
        if let v { out.append((key: .text(key), value: v)) }
        return try Model.make(type: e.type, data: .map(out))
    }

    // MARK: - J (§6.1 step 2, §6.2 process_registration, §6.8 item 1)

    func registerEntityNative(_ p: Peer, _ rel: String, expressionPath: String) async throws {
        let manifest: CBORValue = .textMap([
            ("name", .text(rel)), ("operations", .textMap([("run", .map([]))])),
            ("expression_path", .text(expressionPath)),
            ("internal_scope", .array([SeedGrant(handlers: ["system/tree"], resources: [rel + "/*"],
                                                 operations: ["get"]).toValue()])),
        ])
        try await p.registerHandler(pattern: rel, request: .textMap([("manifest", manifest)]), authority: .ownAct)
    }

    func run(_ p: Peer, _ rel: String, _ rid: String, covered: Bool = true) async throws -> Answer {
        let c = covered ? try cap([rel], ["run"]) : try cap(["system/tree"], ["get"])
        return try await send(p, try execute(rid, rel, "run", params: try Model.emptyParams(), c), c)
    }

    /// `register` records the hash of the expression bound at `expression_path` (absent when none
    /// is bound); dispatch runs only that expression: a binding with another hash, or one where
    /// `register` recorded none, is 403 permission_denied (no evaluator); unbound stays 501; the
    /// recorded one reaches this peer's 501 (it has no evaluator). `check_permission` precedes.
    func testJExpressionRecordedAndOnlyItRuns() async throws {
        let p = try await peer()
        let e1 = try Model.make(type: "primitive/string", data: .text("expr-1"))
        let e2 = try Model.make(type: "primitive/string", data: .text("expr-2"))
        await p.store.bind(path: lp + "app/j-expr", e1.entity)
        try await registerEntityNative(p, "app/j-h", expressionPath: "app/j-expr")
        try await registerEntityNative(p, "app/j-unbound", expressionPath: "app/j-nothing")
        let h = await p.store.getAt(path: lp + "app/j-h")
        XCTAssertEqual(h?.data.bytesAt("expression"), e1.hash, "J: register records bound_hash(expression_path)")
        let u = await p.store.getAt(path: lp + "app/j-unbound")
        XCTAssertNotNil(u?.data.mapValue("expression_path"), "antecedent: the unbound handler carries expression_path")
        XCTAssertNil(u?.data.mapValue("expression"), "J: absent when nothing was bound at register")

        expect(try await run(p, "app/j-h", "j-1"), 501, "unsupported_operation",
               "J: the recorded expression (no evaluator here) — 501, never 403")
        expect(try await run(p, "app/j-unbound", "j-2"), 501, "unsupported_operation", "J: unbound expression_path — 501")
        await p.store.bind(path: lp + "app/j-expr", e2.entity)
        expect(try await run(p, "app/j-h", "j-3"), 403, "permission_denied", "J: a binding with another hash")
        expect(try await run(p, "app/j-h", "j-4", covered: false), 403, "capability_denied",
               "J: check_permission precedes the expression test")
        await p.store.bind(path: lp + "app/j-nothing", e1.entity)
        expect(try await run(p, "app/j-unbound", "j-5"), 403, "permission_denied", "J: a binding where register recorded none")
        await p.store.bind(path: lp + "app/j-expr", e1.entity)
        expect(try await run(p, "app/j-h", "j-6"), 501, "unsupported_operation", "J: the recorded expression bound again")
    }

    // MARK: - I (§6.8 open_connection_only, §6.12 no_open_connection; through dispatch-outbound)

    final class Seam: @unchecked Sendable {
        enum Mode { case answer, broken, timeout }
        let mode: Mode
        private let lock = NSLock()
        private var _sent: [[UInt8]] = []
        init(_ mode: Mode = .answer) { self.mode = mode }
        var sent: [[UInt8]] { lock.lock(); defer { lock.unlock() }; return _sent }
        private func record(_ b: [UInt8]) { lock.lock(); _sent.append(b); lock.unlock() }
        var dispatch: OutboundDispatch {
            { bytes, _ in
                self.record(bytes)
                switch self.mode {
                case .broken: throw SocketError.cannotConnect
                case .timeout: throw OutboundError.recvTimeout
                case .answer:
                    let rid = (try Wire.decodeEnvelope(bytes)).root.data.textAt("request_id") ?? "x"
                    let root = try Wire.buildResponse(requestID: rid, status: 200, result: try Model.emptyParams())
                    return try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: root))
                }
            }
        }
    }

    /// A dispatch-outbound EXECUTE from `client` targeting `target` (an absolute path in `to`'s
    /// namespace, or peer-relative when `to` is nil — the caller), carrying a credential minted by
    /// the target peer (PD-2), and `open_connection_only` when given. `rootExtra` is a member added
    /// to the EXECUTE's own data.
    func outboundRequest(_ rid: String, to: Identity?, oco: CBORValue?, rootExtra: (String, CBORValue)? = nil)
        throws -> (BuiltEntity, BuiltEntity) {
        let targetPeer = to ?? client
        let reentry = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([.textMap([
                ("handlers", scope(["system/validate/echo"])), ("operations", scope(["echo"])),
                ("resources", scope(["/" + targetPeer.peerID + "/*"])),
            ])])),
            ("granter", .bytes(targetPeer.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("created_at", .uint(1)),
        ]))
        func ent(_ b: BuiltEntity) -> CBORValue { .textMap([("type", .text(b.type)), ("data", b.data)]) }
        var fields: [(String, CBORValue)] = [
            ("target", .text(to.map { "/" + $0.peerID + "/system/validate/echo" } ?? "system/validate/echo")),
            ("operation", .text("echo")), ("value", .textMap([("v", .uint(42))])),
            ("reentry_capability", ent(reentry)), ("reentry_granter", ent(targetPeer.peerEntity)),
            ("reentry_cap_signature", ent(try targetPeer.signatureEntity(target: reentry.hash))),
        ]
        if let o = oco { fields.append(("open_connection_only", o)) }
        let c = try cap(["system/validate/dispatch-outbound"], ["dispatch"])
        var exec = try execute(rid, "system/validate/dispatch-outbound", "dispatch",
                               params: try Model.make(type: "primitive/any", data: .textMap(fields)), c)
        if let (k, v) = rootExtra { exec = try with(exec, k, v) }
        return (exec, c)
    }

    /// Establish a session with `who` on `connID` whose seam is `seam` (the responder's half).
    func establish(_ p: Peer, _ who: Identity, connID: Int, seam: Seam) async throws {
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        await p.openSession(connID, binding: h, role: .responder)
        let r = await p.dispatch(try Wire.decodeEnvelope(try authenticateEnvelope(who, binding: h, requestID: "i-auth-\(connID)")),
                                 connID: connID, outbound: seam.dispatch)
        XCTAssertEqual(r.response.entity.data.uintAt("status"), 200, "precondition: \(who.peerID) establishes")
    }

    func sentAudience(_ s: Seam) -> String? {
        s.sent.last.flatMap { try? Wire.decodeEnvelope($0) }?.root.data.textAt("audience")
    }

    func testINoOpenSessionDialsNothing() async throws {
        let p = try await peer()
        let inbound = Seam()
        let (e, c) = try outboundRequest("i-1", to: third, oco: .bool(true))
        expect(try await send(p, e, c, outbound: inbound.dispatch), 503, "no_open_connection",
               "I: marked, no session with the target")
        XCTAssertEqual(inbound.sent.count, 0, "I: no frame was sent")
        // CONTROL — the same request unmarked is sent (over the §6.13b seam, as before).
        let (e2, c2) = try outboundRequest("i-1c", to: third, oco: nil)
        expect(try await send(p, e2, c2, outbound: inbound.dispatch), 200, nil, "I CONTROL: unmarked")
        XCTAssertEqual(inbound.sent.count, 1, "I CONTROL: the unmarked request went out")
        // A non-boolean mark is the params' fault, before anything is sent.
        let (e3, c3) = try outboundRequest("i-1n", to: third, oco: .uint(1))
        expect(try await send(p, e3, c3, outbound: inbound.dispatch), 400, "invalid_params", "I: open_connection_only: 1")
        XCTAssertEqual(inbound.sent.count, 1, "I: the refused request sent nothing")
    }

    func testIOpenSessionCarriesInEitherDirection() async throws {
        let p = try await peer()
        let inbound = Seam(), toThird = Seam(), toFourth = Seam()
        // The inbound session: the caller is the target (a peer-relative target).
        let (e1, c1) = try outboundRequest("i-2", to: nil, oco: .bool(true))
        expect(try await send(p, e1, c1, outbound: inbound.dispatch), 200, nil, "I: the inbound session carries")
        XCTAssertEqual(inbound.sent.count, 1)
        // Another session, accepted from the target (responder side).
        try await establish(p, third, connID: 2, seam: toThird)
        let (e2, c2) = try outboundRequest("i-3", to: third, oco: .bool(true))
        expect(try await send(p, e2, c2, outbound: inbound.dispatch), 200, nil, "I: an accepted session with the target carries")
        XCTAssertEqual(toThird.sent.count, 1, "I: it rode the target's session")
        XCTAssertEqual(inbound.sent.count, 1, "I: not the inbound one")
        XCTAssertEqual(sentAudience(toThird), third.peerID, "I: addressed to the target")
        // A session this peer began (initiator side).
        await p.openSession(3, binding: (0..<32).map { _ in UInt8.random(in: 0...255) }, role: .initiator)
        await p.establishInitiatorSession(3, remotePeerID: fourth.peerID, remoteIdentityHash: fourth.identityHash,
                                          outbound: toFourth.dispatch)
        let (e3, c3) = try outboundRequest("i-4", to: fourth, oco: .bool(true))
        expect(try await send(p, e3, c3, outbound: inbound.dispatch), 200, nil, "I: a dialed session with the target carries")
        XCTAssertEqual(toFourth.sent.count, 1)
        // A dropped session carries nothing.
        await p.dropSession(2)
        let (e4, c4) = try outboundRequest("i-5", to: third, oco: .bool(true))
        expect(try await send(p, e4, c4, outbound: inbound.dispatch), 503, "no_open_connection", "I: the session ended")
        XCTAssertEqual(toThird.sent.count, 1, "I: nothing more over the ended session")
    }

    func testIFailedSendAnswersTheTransportsCode() async throws {
        let p = try await peer()
        for (mode, code) in [(Seam.Mode.broken, "connection_broken"), (Seam.Mode.timeout, "recv_timeout")] {
            let s = Seam(mode)
            let (e, c) = try outboundRequest("i-6-\(code)", to: nil, oco: .bool(true))
            expect(try await send(p, e, c, outbound: s.dispatch), 503, code, "I: a failed send over an open session")
            XCTAssertEqual(s.sent.count, 1, "I: sent once, never resent")
        }
    }

    func testIMarkIsNeverOnTheWire() async throws {
        let p = try await peer()
        let inbound = Seam()
        let (e, c) = try outboundRequest("i-7", to: nil, oco: .bool(true))
        expect(try await send(p, e, c, outbound: inbound.dispatch), 200, nil, "antecedent")
        let out = try Wire.decodeEnvelope(try XCTUnwrap(inbound.sent.last)).root.data
        XCTAssertNil(out.mapValue("open_connection_only"), "I: not a member of the outbound EXECUTE")
        XCTAssertNil(out.mapValue("params")?.mapValue("data")?.mapValue("open_connection_only"), "I: nor of its params")
        // An inbound EXECUTE carrying the field as a member starts an UNMARKED context.
        let (e2, c2) = try outboundRequest("i-8", to: third, oco: nil, rootExtra: ("open_connection_only", .bool(true)))
        expect(try await send(p, e2, c2, outbound: inbound.dispatch), 200, nil, "I: a wire member marks nothing")
        XCTAssertEqual(inbound.sent.count, 2)
    }

    // MARK: - SEED (§6.9a item 4 as amended at 0.8.4.13)

    func testSeedDetachedEntriesRecordedNoTreeRootEntry() async throws {
        let named = SeedEntry(grantee: Hex.encode(x.identityHash),
                              grants: [SeedGrant(handlers: ["system/tree"], resources: ["app/*"], operations: ["get"])])
        let p = try await peer(.of([SeedEntry(grantee: "default", grants: []), named]))
        let entries = await p.store.listing(prefix: lp + "system/capability/policy/")
        XCTAssertEqual(entries.count, 3, "antecedent: self, default and the named entry")
        for e in entries {
            let bound = await p.store.getAt(path: lp + "system/capability/policy/" + e.segment)
            let b = try XCTUnwrap(bound)
            XCTAssertEqual(b.type, "system/capability/token",
                           "SEED: \(e.segment) is a detached-signature root, never a tree-as-trust-root entry")
            let held = await p.holdsIssuanceRecord(try XCTUnwrap(e.hash))
            XCTAssertTrue(held, "SEED: \(e.segment) was written with its issuance record")
        }
    }

    // MARK: - MT (§5.2 member types; oracle row session_layer.session_member_types_absent_required_member_invalid_request)

    func testMTAbsentRequiredMemberIsInvalidRequest() async throws {
        let p = try await peer()
        let c = try cap(["system/validate/echo"], ["echo"])
        let full = try execute("mt-full", "system/validate/echo", "echo",
                               params: try Model.make(type: "primitive/any", fields: [("v", .uint(1))]), c)
        expect(try await send(p, full, c), 200, nil, "MT CONTROL: every member")
        for k in ["request_id", "uri", "operation", "params"] {
            let e = try with(full, k, nil)
            XCTAssertTrue(Wire.executeMistyped(e.entity), "MT: no \(k) is mistyped")
            expect(try await send(p, e, c), 400, "invalid_request", "MT: no \(k)")
        }
    }

    // MARK: - RZ (oracle row capability.revoke_token_other_zero_spellings_400_invalid_params)

    func testRZOtherZeroSpellingsAreInvalidParams() async throws {
        let p = try await peer()
        let c = try cap([SeedGrant(handlers: ["system/capability"], resources: ["system/capability/revocations/*"],
                                   operations: ["revoke"]).toValue()])
        func revoke(_ t: [UInt8], _ rid: String) async throws -> Answer {
            let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(t))])
            return try await send(p, try execute(rid, "system/capability", "revoke", params: params, c), c)
        }
        let spellings: [([UInt8], String)] = [
            ([], "h''"), ([0x00], "h'00'"),
            ([UInt8](repeating: 0, count: 32), "0x00 + 31 zero bytes"), ([UInt8](repeating: 0, count: 34), "0x00 + 33 zero bytes"),
        ]
        for (i, (t, what)) in spellings.enumerated() {
            expect(try await revoke(t, "rz-\(i)"), 400, "invalid_params", "RZ: \(what)")
        }
        expect(try await revoke(Capability.zeroHash, "rz-zero"), 400, "invalid_params",
               "RZ: ZERO_HASH itself (-C Am. 5 row 59)")
        let none = [UInt8(0x00)] + [UInt8](repeating: 0x5A, count: 32)
        expect(try await revoke(none, "rz-ok"), 200, nil, "RZ CONTROL: a well-formed token naming no capability")
    }

    // MARK: - NM (oracle row capability.request_never_match_pattern_400_invalid_path)

    func mint(_ p: Peer, _ op: String, _ grants: [CBORValue], caller: Identity) async throws -> Answer {
        let params = op == "request"
            ? try Model.make(type: "system/capability/request", fields: [("grants", .array(grants))])
            : try Model.make(type: "system/capability/delegate-request", fields: [("grants", .array(grants))])
        let callerCap = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(caller.identityHash)),
            ("grants", .array([.textMap([("handlers", scope(["*"])), ("operations", scope(["*"])),
                                         ("resources", scope(["*", "/*/*"])), ("peers", scope(["*"]))])])),
        ])
        let exec = try Wire.buildExecute(requestID: "nm-\(op)", uri: "system/capability", operation: op,
                                         params: params, author: caller.identityHash, capability: callerCap.hash)
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/capability", suffix: "",
                                 resourceTarget: nil, callerIdentityHash: caller.identityHash,
                                 callerCapability: callerCap.entity, serveBound: nil, outbound: nil)
        return answer(try await p.capabilityHandler(operation: op, requestID: "nm-\(op)", ctx: ctx))
    }

    func testNMNeverMatchPatternAtMintIsInvalidPath() async throws {
        let p = try await peer(.debugOpen())
        func g(handlers: CBORValue = .textMap([("include", .array([.text("system/tree")]))]),
               ops: CBORValue = .textMap([("include", .array([.text("get")]))]),
               resources: CBORValue) -> CBORValue {
            .textMap([("handlers", handlers), ("operations", ops), ("resources", resources)])
        }
        let rows: [(CBORValue, UInt64, String?, String)] = [
            (g(resources: scope(["*/x"])), 400, "invalid_path", "resources include */x"),
            (g(resources: scope(["app/*"], exclude: ["*/x"])), 400, "invalid_path", "*/x appended to the resources exclude"),
            (g(handlers: scope(["*/x"]), resources: scope(["app/*"])), 400, "invalid_path", "handlers include */x"),
            (g(resources: scope(["app/*"], exclude: ["/*/x"])), 200, nil, "CONTROL: /*/x appended to the exclude"),
            (g(ops: scope(["*/x"]), resources: scope(["app/*"])), 200, nil, "CONTROL: */x in operations (id-scope, not §5.4's)"),
        ]
        for (grant, st, code, what) in rows {
            expect(try await mint(p, "request", [grant], caller: client), st, code, "NM request: \(what)")
        }
        // `delegate` is an authoring surface too (§5.4): refused at the same step, ahead of its
        // `parent` test (this request carries none: CONTROL 400 invalid_request).
        expect(try await mint(p, "delegate", [g(resources: scope(["*/x"]))], caller: local), 400, "invalid_path",
               "NM delegate: resources include */x")
        expect(try await mint(p, "delegate", [g(resources: scope(["app/*"]))], caller: local), 400, "invalid_request",
               "NM delegate CONTROL: no parent")
    }

    // MARK: - VC (oracle row format_agility.varint_format_code_one_encoding_at_three_sites)

    func testVCVarintOneEncodingAtThreeSites() async throws {
        let digest = [UInt8](repeating: 0x33, count: 32)
        let nine: [UInt8] = [UInt8](repeating: 0x80, count: 8) + [0x01]          // minimal, 2^56
        let ten1: [UInt8] = [UInt8](repeating: 0x80, count: 9) + [0x01]          // ten bytes
        let ten2: [UInt8] = [UInt8](repeating: 0x80, count: 9) + [0x02]          // ten bytes (overflowed to 0x00)
        let nonMin: [UInt8] = [0x80, 0x00]
        // The codec: nine bytes decode; ten do not; non-minimal does not.
        XCTAssertEqual(try Varint.decode(nine, at: 0).value, UInt64(1) << 56)
        XCTAssertThrowsError(try Varint.decode(ten1, at: 0), "VC: a ten-byte varint is malformed")
        XCTAssertThrowsError(try Varint.decode(ten2, at: 0), "VC: a ten-byte varint is malformed")
        XCTAssertThrowsError(try Varint.decode(nonMin, at: 0))
        let cases: [([UInt8], Bool, String)] = [
            (nine + digest, true, "80×8 01 (nine bytes)"), (ten1 + digest, false, "80×9 01 (ten bytes)"),
            (ten2 + digest, false, "80×9 02 (ten bytes)"),
            (ten2 + [UInt8](repeating: 0x33, count: 23), false, "80×9 02 at a 33-byte total"),
            (nonMin + digest, false, "80 00 (not minimal)"),
        ]
        for (h, runsAsFormat, what) in cases {
            // Site 1: an `included` key (the receive boundary).
            let e = try Model.make(type: "primitive/string", data: .text("vc"))
            let root = try Wire.buildExecute(requestID: "vc", uri: "system/validate/echo", operation: "echo",
                                             params: try Model.emptyParams())
            let env: CBORValue = .textMap([
                ("root", .textMap([("type", .text(root.type)), ("data", root.data), ("content_hash", .bytes(root.hash))])),
                ("included", .map([(key: .bytes(h), value: .textMap([("type", .text(e.type)), ("data", e.data),
                                                                       ("content_hash", .bytes(e.hash))]))])),
            ])
            do {
                _ = try Wire.decodeEnvelope(try CBOR.encode(env))
                XCTFail("VC \(what): the envelope was admitted")
            } catch {
                if runsAsFormat {
                    guard case .unsupportedHashFormat = error else { XCTFail("VC \(what) as an included key: \(error)"); continue }
                } else if case .unsupportedHashFormat = error {
                    XCTFail("VC \(what) as an included key: read as a format, want malformed (invalid_request)")
                }
            }
            // Site 2: the EXECUTE's `capability` (member types).
            let exec = try Wire.buildExecute(requestID: "vc", uri: "system/validate/echo", operation: "echo",
                                             params: try Model.emptyParams(), author: client.identityHash,
                                             capability: h, audience: local.peerID)
            XCTAssertEqual(Wire.executeMistyped(exec.entity), !runsAsFormat, "VC \(what) as the capability")
            XCTAssertEqual(Capability.hashRead(h), runsAsFormat ? .unrun : .malformed, "VC \(what): hashRead")
            // Site 3: a carried link's `parent` — unrun 400, malformed 403.
            let leaf = try link(granter: .bytes(x.identityHash), grantee: client.identityHash, parent: h)
            switch Capability.collectCarried(leaf.entity, included: [:]) {
            case .unsupportedFormat: XCTAssertTrue(runsAsFormat, "VC \(what) as a parent: read as a format")
            case .unreachable: XCTAssertFalse(runsAsFormat, "VC \(what) as a parent: read as malformed")
            default: XCTFail("VC \(what) as a parent")
            }
        }
    }
}
