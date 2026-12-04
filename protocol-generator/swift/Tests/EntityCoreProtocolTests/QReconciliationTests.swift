// QReconciliationTests.swift — Q-R of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.md
// (the reconciliation after the first port of the post-0.8.3.23 proposal, draft rev 1;
// 2026-10-03). One reading for all five M1 peers, on the `.23` grant type (§3.6): on
// `system/capability/grant-entry`, `handlers`, `resources`, `operations` are REQUIRED and
// `peers`, `constraints`, `allowances` OPTIONAL; on a scope, `include` is required and
// `exclude` optional; §1 makes a present `null` on an OPTIONAL field absent.
//
// Every row prints `QR-ROW | <id> | <what> | <answer>` so a run is its own measurement.
// BEFORE (driven on the unchanged peer, 2026-10-03, this file run against HEAD):
//   R1 `peers: null` → mint 400 invalid_request (configure + request), dispatch 403.
//   R2 a MISSING `operations`/`handlers`/`resources` → mint 200 at configure and request
//      (read as an empty include, which is ⊆ anything); dispatch with `resources` missing
//      and no resource target → 200; a chain child with `operations` missing → .allow.
//      (`null` → 400 / 403 already.)
//   R3 `grants` absent / not an array → `request` 400 `bad_request` (in no spec),
//      `configure` 200 (stored); `grants: [7]` → 400 invalid_request already.
//   R4 400 invalid_request already (readability runs before the peers-form test).
//   R5 a short canonical Base58 `peer_pattern` → 400 unsupported_key_type.
//   R6 go's input → 403 already at dispatch; a grant whose `peers` holds a non-peer-id
//      admitted at check_path_permission (a site that never consults `peers`).
//   R7 child carrying a non-map grant → .allow (read as a grant with empty includes);
//      child carrying a grant with an unreadable dimension → deny already.
//   R8 a SIGNED non-connect EXECUTE on a never-handshaken connection → 200 (served).
//
// PLANTS (each must redden named rows; the working tree is never planted):
//   R1p null `peers` read as unreadable         → testR1NullPeersIsAbsent
//   R2p a missing required dimension read empty  → testR2MissingOrNullRequiredDimension, testR7ChainUnreadableGrantFailsTheLink
//   R6p readability checked only inside matching → testR6UnreadableDimensionNeverConsulted
//   R7p drop-and-continue in the chain           → testR7ChainUnreadableGrantFailsTheLink
//   R8p serve a signed pre-handshake EXECUTE     → testR8SignedPreHandshakeExecuteIs401

import XCTest
import Foundation
import Crypto
@testable import EntityCoreProtocol

final class QReconciliationTests: XCTestCase {

    let seed = Array(repeating: UInt8(0xD4), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xD4), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xD5), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xD6), count: 32))

    var policy: SeedPolicy {
        .of([SeedEntry(grantee: "default", grants: [
            SeedGrant(handlers: ["system/capability"], resources: ["*", "/*/*"],
                      operations: ["request", "configure", "delegate"], peers: ["*"]),
        ])])
    }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    /// `fields` with `dim` replaced, added (`v` non-nil) or REMOVED (`v` nil).
    func with(_ fields: [(String, CBORValue)], _ dim: String?, _ v: CBORValue?) -> CBORValue {
        var f = fields
        if let dim {
            if let i = f.firstIndex(where: { $0.0 == dim }) {
                if let v { f[i].1 = v } else { f.remove(at: i) }
            } else if let v { f.append((dim, v)) }
        }
        return .textMap(f)
    }

    /// A requested grant inside the seed policy's authority.
    func mintGrant(_ dim: String? = nil, _ v: CBORValue? = nil) -> CBORValue {
        with([("handlers", scope(["system/capability"])), ("operations", scope(["request"])),
              ("resources", scope(["*"])), ("peers", scope(["*"]))], dim, v)
    }

    /// A dispatch grant authorizing `system/validate/echo` (no resource target).
    func echoGrant(_ dim: String? = nil, _ v: CBORValue? = nil) -> CBORValue {
        with([("handlers", scope(["system/validate/echo"])), ("operations", scope(["echo"])),
              ("resources", scope(["/*/*"])), ("peers", scope(["*"]))], dim, v)
    }

    var sha256FormPeer: String {
        PeerID(keyType: 0x01, hashType: 0x01, digest: Array(SHA256.hash(data: other.publicKey))).format()
    }

    func code(_ e: Envelope) -> String { e.root.data.mapValue("result")?.mapValue("data")?.textAt("code") ?? "" }
    func status(_ e: Envelope) -> UInt64 { e.root.data.uintAt("status") ?? 0 }

    // MARK: fixtures

    let signer = PeerBox()

    func withClient(_ body: (Peer, PeerClient) async throws -> Void) async throws {
        let responder = try await Peer(seed: seed, seedPolicy: policy, conformanceHandlers: true)
        let server = try Server(peer: responder, port: 0)
        await server.start()
        let port = await server.port
        let me = x
        signer.peer = responder   // -K §3.2: this test's signing act records what it signs
        let client = try await bounded(10, "handshake") { try await PeerClient.connect(to: port, expecting: await responder.localPeerID, identity: me) }
        try await body(responder, client)
        await client.close()
        await server.stop()
    }

    /// `params` with `grants` set to `grants` (nil: the key ABSENT).
    func mintParams(_ op: String, _ grants: CBORValue?, pattern: String? = nil) throws -> BuiltEntity {
        var fields: [(String, CBORValue)] = []
        if op == "configure" { fields.append(("peer_pattern", .text(pattern ?? Hex.encode(other.identityHash)))) }
        if let grants { fields.append(("grants", grants)) }
        let type = op == "configure" ? "system/capability/policy-entry" : "system/capability/request"
        return try Model.make(type: type, data: .textMap(fields))
    }

    func mint(_ client: PeerClient, _ op: String, _ grants: CBORValue?, pattern: String? = nil) async throws -> (UInt64, String) {
        let params = try mintParams(op, grants, pattern: pattern)
        let r = try await bounded(10, op) {
            try await client.execute(uri: "system/capability", operation: op, params: params)
        }
        return (status(r), status(r) == 200 ? "" : code(r))
    }

    /// A signed capability minted by the responder (`local`) for `x`, carrying `grants`.
    func cap(_ grants: [CBORValue]) throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array(grants)),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ]))
    }

    /// A signed echo EXECUTE as `x` presenting `c` (+ `extra` chain entities).
    func echoEnvelope(_ rid: String, cap c: BuiltEntity, uri: String? = nil, extra: [BuiltEntity] = []) throws -> [UInt8] {
        let exec = try Wire.buildExecute(
            requestID: rid, uri: uri ?? ("/" + local.peerID + "/system/validate/echo"), operation: "echo",
            params: try Model.make(type: "primitive/any", fields: [("v", .uint(1))]),
            author: x.identityHash, capability: c.hash, audience: local.peerID)
        var inc: [BuiltEntity] = [try x.signatureEntity(target: exec.hash), x.peerEntity, c, local.peerEntity]
        if extra.isEmpty { inc.append(try local.signatureEntity(target: c.hash)) } else { inc += extra }
        return try Wire.encodeEnvelope(root: exec, included: inc)
    }

    func dispatchEcho(_ client: PeerClient, _ rid: String, _ grants: [CBORValue]) async throws -> (UInt64, String) {
        let env = try echoEnvelope(rid, cap: try cap(grants))
        let conn = client.connection
        await signer.record(envelope: env)
        let r = try await bounded(10, rid) { try await conn.execute(env, requestID: rid) }
        return (status(r), status(r) == 200 ? "" : code(r))
    }

    func check(_ failures: inout [String], _ id: String, _ what: String, _ got: (UInt64, String), _ want: (UInt64, String)) {
        print("QR-ROW | \(id) | \(what) | \(got.0) \(got.1)")
        if got.0 != want.0 || got.1 != want.1 { failures.append("\(id) \(what): \(got.0) \(got.1) — want \(want.0) \(want.1)") }
    }

    // MARK: - R1 — `peers: null` (and `exclude: null`) is ABSENT

    // PLANT R1p.
    func testR1NullPeersIsAbsent() async throws {
        var f: [String] = []
        try await withClient { _, client in
            for op in ["configure", "request"] {
                check(&f, "R1", "\(op) peers: null", try await mint(client, op, .array([mintGrant("peers", .null)])), (200, ""))
                check(&f, "R1", "\(op) peers absent (control)", try await mint(client, op, .array([mintGrant("peers", nil)])), (200, ""))
                check(&f, "R1", "\(op) peers exclude: null",
                      try await mint(client, op, .array([mintGrant("peers", .textMap([("include", .array([.text("*")])), ("exclude", .null)]))])), (200, ""))
                for d in ["handlers", "operations", "resources"] {
                    let v: CBORValue = .textMap([("include", (mintGrant().mapValue(d)?.mapValue("include"))!), ("exclude", .null)])
                    check(&f, "R1", "\(op) \(d) exclude: null", try await mint(client, op, .array([mintGrant(d, v)])), (200, ""))
                }
            }
            // Dispatch: `peers: null` reads the default `{include: [local]}` — the local echo is served.
            check(&f, "R1", "dispatch peers: null, local target", try await dispatchEcho(client, "r1-null", [echoGrant("peers", .null)]), (200, ""))
            check(&f, "R1", "dispatch peers absent (control)", try await dispatchEcho(client, "r1-absent", [echoGrant("peers", nil)]), (200, ""))
        }
        // …and the default is LOCAL ONLY: a foreign target is not covered by a null `peers`.
        func permits(_ peers: CBORValue?, _ target: String) -> Bool {
            Capability.checkPermission(operation: "echo", handlerPattern: "system/validate/echo", targetPeer: target,
                                       resourceTarget: nil, grants: [Capability.GrantEntry.from(echoGrant("peers", peers))],
                                       localPeerID: local.peerID, granterFrame: local.peerID)
        }
        let localOK = permits(.null, local.peerID), foreignOK = permits(.null, x.peerID)
        print("QR-ROW | R1 | check_permission peers: null | local \(localOK) foreign \(foreignOK)")
        if !localOK { f.append("R1 check_permission peers: null did not cover the local peer") }
        if foreignOK { f.append("R1 check_permission peers: null covered a FOREIGN peer (the default is local only)") }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - R2 — a required dimension null or MISSING is unreadable

    // PLANT R2p.
    func testR2MissingOrNullRequiredDimension() async throws {
        var f: [String] = []
        try await withClient { _, client in
            for op in ["configure", "request"] {
                check(&f, "R2", "\(op) well-typed (control)", try await mint(client, op, .array([mintGrant()])), (200, ""))
                for d in ["handlers", "operations", "resources"] {
                    check(&f, "R2", "\(op) \(d) missing", try await mint(client, op, .array([mintGrant(d, nil)])), (400, "invalid_request"))
                    check(&f, "R2", "\(op) \(d): null", try await mint(client, op, .array([mintGrant(d, .null)])), (400, "invalid_request"))
                }
                // A scope whose `include` is null: required, so unreadable.
                check(&f, "R2", "\(op) operations include: null",
                      try await mint(client, op, .array([mintGrant("operations", .textMap([("include", .null)]))])), (400, "invalid_request"))
            }
            check(&f, "R2", "dispatch well-typed (control)", try await dispatchEcho(client, "r2-ok", [echoGrant()]), (200, ""))
            for d in ["handlers", "operations", "resources"] {
                check(&f, "R2", "dispatch \(d) missing", try await dispatchEcho(client, "r2-m-\(d)", [echoGrant(d, nil)]), (403, "capability_denied"))
                check(&f, "R2", "dispatch \(d): null", try await dispatchEcho(client, "r2-n-\(d)", [echoGrant(d, .null)]), (403, "capability_denied"))
            }
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - R3 — `grants` absent / not an array / an element not a map

    func testR3GrantsShapeIsInvalidRequest() async throws {
        var f: [String] = []
        try await withClient { _, client in
            for op in ["configure", "request"] {
                check(&f, "R3", "\(op) grants absent", try await mint(client, op, nil), (400, "invalid_request"))
                check(&f, "R3", "\(op) grants: 7", try await mint(client, op, .uint(7)), (400, "invalid_request"))
                check(&f, "R3", "\(op) grants: {}", try await mint(client, op, .textMap([])), (400, "invalid_request"))
                check(&f, "R3", "\(op) grants: [7]", try await mint(client, op, .array([.uint(7)])), (400, "invalid_request"))
                check(&f, "R3", "\(op) grants: [] (control — the withdrawal form)", try await mint(client, op, .array([])), (200, ""))
            }
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - R4 — readability first, then the `peers` form test, then the bound

    func testR4ReadabilityBeforeThePeersForm() async throws {
        var f: [String] = []
        try await withClient { _, client in
            let shaPeers = scope([sha256FormPeer])
            for op in ["configure", "request"] {
                check(&f, "R4", "\(op) SHA-256 peers alone (control)",
                      try await mint(client, op, .array([mintGrant("peers", shaPeers)])), (400, "unsupported_key_type"))
                let both = with([("handlers", scope(["system/capability"])), ("operations", .uint(7)),
                                 ("resources", scope(["*"])), ("peers", shaPeers)], nil, nil)
                check(&f, "R4", "\(op) unreadable operations + SHA-256 peers, one grant", try await mint(client, op, .array([both])), (400, "invalid_request"))
                check(&f, "R4", "\(op) SHA-256 peers grant, then an unreadable grant",
                      try await mint(client, op, .array([mintGrant("peers", shaPeers), mintGrant("resources", .uint(7))])), (400, "invalid_request"))
                check(&f, "R4", "\(op) missing handlers + SHA-256 peers, one grant",
                      try await mint(client, op, .array([with([("operations", scope(["request"])), ("resources", scope(["*"])),
                                                                 ("peers", shaPeers)], nil, nil)])), (400, "invalid_request"))
            }
            // …and before the subset bound: unreadable AND exceeding is 400, well-typed excess 403.
            check(&f, "R4", "request well-typed excess (control)",
                  try await mint(client, "request", .array([mintGrant("operations", scope(["delete"]))])), (403, "scope_exceeds_authority"))
            check(&f, "R4", "request SHA-256 peers + excess",
                  try await mint(client, "request", .array([with([("handlers", scope(["system/tree"])), ("operations", scope(["delete"])),
                                                                  ("resources", scope(["*"])), ("peers", shaPeers)], nil, nil)])),
                  (400, "unsupported_key_type"))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - R5 — a short Base58 `peer_pattern`
    // post-0.8.3.24 proposal rev 1 X-7 REVERSES R5: configure's classification order does not
    // ask is_peer_id's 46 floor, so a short value that decodes in a non-admitted form is step
    // 4, 400 unsupported_key_type (R5 had it invalid_request). X-1: a 66-char lowercase-hex
    // value not starting `00` is step 3, 400 invalid_request (R5 had "a"×66 stored).

    func testR5ShortBase58PeerPatternIsInvalidRequest() async throws {
        var f: [String] = []
        try await withClient { _, client in
            let g: CBORValue = .array([mintGrant()])
            let rows: [(String, String, (UInt64, String))] = [
                ("short Base58 decoding as 0x01/0x00, 2-byte digest (X-7 step 4)", Base58.encode([0x01, 0x00, 0xAA, 0xBB]), (400, "unsupported_key_type")),
                ("short Base58 decoding as 0x01/0x01, 2-byte digest (X-7 step 4)", Base58.encode([0x01, 0x01, 0xAA, 0xBB]), (400, "unsupported_key_type")),
                ("canonical Ed25519 peer-id (control)", other.peerID, (200, "")),
                ("SHA-256 form, full length (control)", sha256FormPeer, (400, "unsupported_key_type")),
                ("66 chars valid as hex AND Base58, not 00-prefixed (X-1, step 3)", String(repeating: "a", count: 66), (400, "invalid_request")),
                ("00 + 64 hex (X-1, the floor identity hash)", "00" + String(repeating: "a", count: 64), (200, "")),
            ]
            for (what, pattern, want) in rows {
                check(&f, "R5", what, try await mint(client, "configure", g, pattern: pattern), want)
            }
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - R6 — an unreadable dimension the dispatch never consults still disqualifies

    // PLANT R6p.
    func testR6UnreadableDimensionNeverConsulted() async throws {
        var f: [String] = []
        let goInput: CBORValue = .textMap([("handlers", scope(["*"])), ("operations", scope(["*"])), ("resources", .uint(7))])
        try await withClient { _, client in
            check(&f, "R6", "go input (resources: 7), EXECUTE with no resource",
                  try await dispatchEcho(client, "r6-go", [goInput]), (403, "capability_denied"))
            check(&f, "R6", "same, resources well-typed (control)",
                  try await dispatchEcho(client, "r6-ok", [with([("handlers", scope(["*"])), ("operations", scope(["*"])),
                                                                 ("resources", scope(["/*/*"])), ("peers", scope(["*"]))], nil, nil)]), (200, ""))
        }
        // check_path_permission never consults `peers`; an unreadable `peers` still disqualifies.
        func pathOK(_ peers: CBORValue?) -> Bool {
            let g = with([("handlers", scope(["*"])), ("operations", scope(["*"])), ("resources", scope(["/*/*"]))],
                         "peers", peers)
            return Capability.checkPathPermission(operation: "get", path: "/" + local.peerID + "/app/x",
                                                  handlerPattern: "system/tree", grants: [Capability.GrantEntry.from(g)],
                                                  localPeerID: local.peerID)
        }
        let rows: [(String, CBORValue?, Bool)] = [
            ("peers absent (control)", nil, true),
            ("peers {include:[*]} (control)", scope(["*"]), true),
            ("peers {include:[\"notapeer\"]}", scope(["notapeer"]), false),
            ("peers {include:[SHA-256 form]}", scope([sha256FormPeer]), false),
            ("peers: 7", .uint(7), false),
            ("peers exclude [7]", .textMap([("include", .array([.text("*")])), ("exclude", .array([.uint(7)]))]), false),
        ]
        for (what, v, want) in rows {
            let got = pathOK(v)
            print("QR-ROW | R6 | check_path_permission \(what) | \(got)")
            if got != want { f.append("R6 check_path_permission \(what): \(got), want \(want)") }
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - R7 — an unreadable grant on either link fails scope_subset; never dropped

    /// Root `local → local` carrying `parentGrants`; child `local → x` carrying `childGrants`.
    func verify(parent parentGrants: [CBORValue], child childGrants: [CBORValue]) throws -> Verdict {
        let root = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array(parentGrants)),
        ])
        let child = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array(childGrants)), ("parent", .bytes(root.hash)),
        ])
        var inc: [HashKey: Entity] = [:]
        for p in [local, x] { inc[HashKey(p.identityHash)] = p.peerEntity.entity }
        for e in [root, child, try local.signatureEntity(target: root.hash), try local.signatureEntity(target: child.hash)] {
            inc[HashKey(e.hash)] = e.entity
        }
        return Capability.verifyChain(child.entity, included: inc, localPeerID: local.peerID, now: 0,
                                      resolve: { inc[HashKey($0)] },
                                      granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } })
    }

    // PLANTS R7p, R2p.
    func testR7ChainUnreadableGrantFailsTheLink() async throws {
        var f: [String] = []
        let good = echoGrant(), denied = Verdict.authzDeny(code: "capability_denied")
        let rows: [(String, [CBORValue], [CBORValue], Verdict)] = [
            ("antecedent: parent [good], child [good]", [good], [good], .allow),
            ("child [good, resources: 7]", [good], [good, echoGrant("resources", .uint(7))], denied),
            ("child [good, operations exclude \"x\"]", [good],
             [good, echoGrant("operations", .textMap([("include", .array([.text("echo")])), ("exclude", .text("x"))]))], denied),
            ("child [good, 7] (an element not a map)", [good], [good, .uint(7)], denied),
            ("child [good, operations missing]", [good], [good, echoGrant("operations", nil)], denied),
            ("child [good, peers {include:[notapeer]}]", [good], [good, echoGrant("peers", scope(["notapeer"]))], denied),
            ("parent [resources: 7], child [good]", [echoGrant("resources", .uint(7))], [good], denied),
            ("parent [operations missing], child [good]", [echoGrant("operations", nil)], [good], denied),
            // Pairwise §5.6 grant_covered_by: the unreadable parent grant covers nothing, the
            // readable one still covers. Reported as UNSURE (see SITES): the row's "parent link
            // carries an unreadable grant → the chain does not verify" read literally would deny.
            ("parent [good, resources: 7], child [good] (pairwise: covered by the readable grant)",
             [good, echoGrant("resources", .uint(7))], [good], .allow),
        ]
        for (what, p, c, want) in rows {
            let got = try verify(parent: p, child: c)
            print("QR-ROW | R7 | verifyChain \(what) | \(got)")
            if got != want { f.append("R7 \(what): \(got), want \(want)") }
        }
        // Over the wire: a presented two-link chain (root local → x, child x → x, self-delegated by
        // x) whose child carries [good, resources: 7] is refused; the child carrying [good] is served.
        try await withClient { _, client in
            let root = try cap([good])
            func chain(_ childGrants: [CBORValue], _ rid: String) async throws -> (UInt64, String) {
                let child = try Model.make(type: "system/capability/token", data: .textMap([
                    ("grants", .array(childGrants)),
                    ("granter", .bytes(x.identityHash)), ("grantee", .bytes(x.identityHash)),
                    ("parent", .bytes(root.hash)),
                    ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
                ]))
                let env = try echoEnvelope(rid, cap: child, extra: [
                    try x.signatureEntity(target: child.hash), root, try local.signatureEntity(target: root.hash)])
                let conn = client.connection
                await signer.record(envelope: env)
        let r = try await bounded(10, rid) { try await conn.execute(env, requestID: rid) }
                return (status(r), status(r) == 200 ? "" : code(r))
            }
            check(&f, "R7", "wire chain, child [good] (control)", try await chain([good], "r7-ok"), (200, ""))
            check(&f, "R7", "wire chain, child [good, resources: 7]", try await chain([good, echoGrant("resources", .uint(7))], "r7-bad"), (403, "capability_denied"))
            check(&f, "R7", "wire chain, child [good, 7]", try await chain([good, .uint(7)], "r7-nonmap"), (403, "capability_denied"))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - R8 — a signed non-connect EXECUTE before establishment

    // 0.8.3.26 §4.2: before establishment the responder accepts only `authenticate`; anything
    // else ends the session with NO frame (each row answered 401 authentication_failed, or the
    // address code, until this round). Each row on its own fresh session.
    // PLANT R8p: dispatch a non-authenticate EXECUTE on a session not established.
    func testR8SignedPreHandshakeExecuteIs401() async throws {
        var f: [String] = []
        let responder = try await Peer(seed: seed, seedPolicy: policy, conformanceHandlers: true)
        let server = try Server(peer: responder, port: 0)
        await server.start()
        let port = await server.port
        let pid = await responder.localPeerID
        let c = try cap([echoGrant()])
        await responder.recordOffProtocolRoots([c])   // -K §3.2: the signing act records it
        func send(_ s: SessionChannel, _ rid: String, _ bytes: [UInt8]) async throws -> (UInt64, String) {
            _ = await onBlockingThread { s.writeFrame(bytes) }
            guard let a = try await readRemote(s, within: 10, rid) else { return (0, "no frame") }
            if a.requestID != rid { f.append("R8 \(rid): uncorrelated (\(a.requestID))") }
            return (a.status ?? 0, a.status == 200 ? "" : (a.code ?? ""))
        }
        let rows: [(String, String, [UInt8])] = [
            ("pre-establishment, signed echo (own namespace)", "r8-1", try echoEnvelope("r8-1", cap: c)),
            ("pre-establishment, signed echo (relative uri)", "r8-2", try echoEnvelope("r8-2", cap: c, uri: "system/validate/echo")),
            ("pre-establishment, signed, /foo/…", "r8-3", try echoEnvelope("r8-3", cap: c, uri: "/foo/system/validate/echo")),
            ("pre-establishment, signed, foreign namespace", "r8-4",
             try echoEnvelope("r8-4", cap: c, uri: "/" + other.peerID + "/system/validate/echo")),
        ]
        for (what, rid, bytes) in rows {
            let s = try await dialUnauthenticated(port: port, expecting: pid)
            check(&f, "R8", what + " — the session ends, no frame", try await send(s, rid, bytes), (0, "no frame"))
            s.close()
        }
        // Antecedent: a session that authenticates first serves the same signed request.
        let s = try await dialUnauthenticated(port: port, expecting: pid)
        let hs = try await rawAuthenticate(s, as: x)
        print("QR-ROW | R8 | authenticate on the session | \(hs)")
        if hs != 200 { f.append("R8 precondition: authenticate answered \(hs)") }
        check(&f, "R8", "after authenticate, signed echo (control)", try await send(s, "r8-5", try echoEnvelope("r8-5", cap: c)), (200, ""))
        s.close()
        await server.stop()
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }
}
