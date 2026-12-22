// FoldReadabilityTests.swift — V-1…V-5 of SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24.md
// (the post-0.8.3.23 proposal, revision 2, folded as ENTITY-CORE-PROTOCOL 0.8.3.24; 2026-10-05).
// No oracle check drives any row below; this file and run-s2.sh's floor are the gate.
//
// Every row prints `V-ROW | <id> | <what> | <answer>` so a run is its own measurement.
// BEFORE (driven 2026-10-05 as plants V1p1 and V2p, each of which restores the pre-change
// predicate exactly — `isCanonical`/the path guard compared hash_type only; `wellFormed`
// lacked the constraints/allowances clause):
//   V1a/V1b/V1g a wrong-length Ed25519 id was `is_canonical_peer_id` — mint 200 at
//      configure/request, peer_pattern stored 200.
//   V1c a received grant whose `peers.exclude` held it was readable → dispatch 200.
//   V1d/V1e′ a wrong-length declared-form first segment passed the path guard (the
//      foreign-namespace 400 invalid_request, not invalid_path).
//   V2a/V2b/V2d/V2e `constraints: 7` / `allowances: "x"` was refused at mint and in
//      grant_subset only — dispatch 200, listing allowed, PD-2 allowed (handler grant AND a
//      target-minted credential's grant: the relaxation's single-link verifyChain runs no
//      subset test, so a credential with `allowances: "x"` relaxed Dimension 4).
//   V3, V4, V5 green before the change (rows only).
// `delegate` is not a column: this peer answers it 501 (no delegate mint).
//
// PLANTS (each must redden named rows; the working tree is never planted):
//   V1p1 drop the length test from in_declared_form          → V1a, V1c, V1d, V1g
//   V1p2 the length test for hash_type 0x00 only             → V1e′
//   V2p  drop the constraints/allowances clause from wellFormed → V2a, V2b, V2d, V2e (V2c green)
//   V3p  skip the `peers` test at checkPathPermission only    → V3a
//   V4p  the relaxation consulted before readability (PD-2)  → V4a
//   V5p  accept every allocated format's hex length (66, 98) → V5a

import XCTest
import Foundation
import Crypto
@testable import EntityCoreProtocol

final class FoldReadabilityTests: XCTestCase {

    let seed = Array(repeating: UInt8(0xE4), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xE4), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xE5), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xE6), count: 32))

    /// `key_type ‖ hash_type ‖ digest` with a `n`-byte digest, through the peer's own encoder.
    func pid(_ kt: UInt64, _ ht: UInt64, _ n: Int) -> String {
        PeerID(keyType: kt, hashType: ht, digest: [UInt8](repeating: 0x5c, count: n)).format()
    }
    var ed25519Long: String { pid(0x01, 0x00, 33) }    // 47 chars
    var ed25519Short: String { pid(0x01, 0x00, 31) }   // 44 chars, under is_peer_id's floor
    var ed448Short: String { pid(0x02, 0x01, 31) }     // 44 chars — the recipe's V1e input
    var ed448Long: String { pid(0x02, 0x01, 33) }      // 47 chars — V1e′, clears the floor
    /// oracle crypto-agility vector key-type-ed448.2.peer_id (canonical Ed448, SHA-256 form).
    static let ed448Vector = "3dR1gAppfHXSGMvPRuAfYkkt4P2C1fvnFYpxPBSQP8RLs4"

    var policy: SeedPolicy {
        .of([SeedEntry(grantee: "default", grants: [
            SeedGrant(handlers: ["system/capability"], resources: ["*", "/*/*"],
                      operations: ["request", "configure", "delegate"], peers: ["*"]),
        ])])
    }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    /// `g` (a map) with key `k` set to `v`, or removed when `v` is nil.
    func put(_ g: CBORValue, _ k: String, _ v: CBORValue?) -> CBORValue {
        guard case let .map(pairs) = g else { return g }
        var out = pairs.filter { $0.key != .text(k) }
        if let v { out.append((key: .text(k), value: v)) }
        return .map(out)
    }

    var mintGrant: CBORValue {
        .textMap([("handlers", scope(["system/capability"])), ("operations", scope(["request"])),
                  ("resources", scope(["*"])), ("peers", scope(["*"]))])
    }
    var echoGrant: CBORValue {
        .textMap([("handlers", scope(["system/validate/echo"])), ("operations", scope(["echo"])),
                  ("resources", scope(["/*/*"])), ("peers", scope(["*"]))])
    }

    func code(_ e: Envelope) -> String { e.root.data.mapValue("result")?.mapValue("data")?.textAt("code") ?? "" }
    func status(_ e: Envelope) -> UInt64 { e.root.data.uintAt("status") ?? 0 }

    func check(_ f: inout [String], _ id: String, _ what: String, _ got: (UInt64, String), _ want: (UInt64, String)) {
        print("V-ROW | \(id) | \(what) | \(got.0) \(got.1)")
        if got.0 != want.0 || got.1 != want.1 { f.append("\(id) \(what): \(got.0) \(got.1) — want \(want.0) \(want.1)") }
    }
    func check(_ f: inout [String], _ id: String, _ what: String, _ got: Bool, _ want: Bool) {
        print("V-ROW | \(id) | \(what) | \(got)")
        if got != want { f.append("\(id) \(what): \(got), want \(want)") }
    }

    // MARK: fixtures

    let signer = PeerBox()

    func withClient(_ body: (PeerClient) async throws -> Void) async throws {
        let responder = try await Peer(seed: seed, seedPolicy: policy, conformanceHandlers: true)
        let server = try Server(peer: responder, port: 0)
        await server.start()
        let port = await server.port
        let me = x
        signer.peer = responder   // -K §3.2: this test's signing act records what it signs
        let client = try await bounded(10, "handshake") { try await PeerClient.connect(to: port, expecting: await responder.localPeerID, identity: me) }
        try await body(client)
        await client.close()
        await server.stop()
    }

    func mint(_ client: PeerClient, _ op: String, _ grants: [CBORValue], pattern: String? = nil) async throws -> (UInt64, String) {
        var fields: [(String, CBORValue)] = []
        if op == "configure" { fields.append(("peer_pattern", .text(pattern ?? Hex.encode(other.identityHash)))) }
        fields.append(("grants", .array(grants)))
        let type = op == "configure" ? "system/capability/policy-entry" : "system/capability/request"
        let params = try Model.make(type: type, data: .textMap(fields))
        let r = try await bounded(10, op) { try await client.execute(uri: "system/capability", operation: op, params: params) }
        return (status(r), status(r) == 200 ? "" : code(r))
    }

    /// A signed echo EXECUTE as `x` presenting a capability `local → x` carrying `grants`.
    func dispatchEcho(_ client: PeerClient, _ rid: String, _ grants: [CBORValue]) async throws -> (UInt64, String) {
        let c = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array(grants)),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ]))
        let exec = try Wire.buildExecute(
            requestID: rid, uri: "/" + local.peerID + "/system/validate/echo", operation: "echo",
            params: try Model.make(type: "primitive/any", fields: [("v", .uint(1))]),
            author: x.identityHash, capability: c.hash, audience: local.peerID)
        let inc: [BuiltEntity] = [try x.signatureEntity(target: exec.hash), x.peerEntity, c, local.peerEntity,
                                  try local.signatureEntity(target: c.hash)]
        let env = try Wire.encodeEnvelope(root: exec, included: inc)
        let conn = client.connection
        await signer.record(envelope: env)
        let r = try await bounded(10, rid) { try await conn.execute(env, requestID: rid) }
        return (status(r), status(r) == 200 ? "" : code(r))
    }

    func treeGet(_ client: PeerClient, _ seg: String) async throws -> (UInt64, String) {
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        let r = try await bounded(10, seg) { try await client.execute(uri: "/" + seg + "/system/tree", operation: "get", params: params) }
        return (status(r), status(r) == 200 ? "" : code(r))
    }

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

    func pathOK(_ g: CBORValue) -> Bool {
        Capability.checkPathPermission(operation: "get", path: "/" + local.peerID + "/app/x",
                                       handlerPattern: "system/tree", grants: [Capability.GrantEntry.from(g)],
                                       localPeerID: local.peerID)
    }
    var listGrant: CBORValue {
        .textMap([("handlers", scope(["*"])), ("operations", scope(["*"])), ("resources", scope(["/*/*"]))])
    }

    /// §1.4 PD-2 gate: `local` sub-dispatches echo to `target`, its handler grant carrying
    /// `handlerGrants`, presenting a credential minted by `target` for `local` carrying `credGrants`
    /// (nil: no credential, the ambient arm).
    func pd2(handlerGrants: [CBORValue], credGrants: [CBORValue]?) throws -> Bool {
        let target = other
        let hg = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)), ("grants", .array(handlerGrants)),
        ])
        var inc: [HashKey: Entity] = [:]
        for p in [local, target] { inc[HashKey(p.identityHash)] = p.peerEntity.entity }
        var cred: Entity? = nil
        if let credGrants {
            let c = try Model.make(type: "system/capability/token", fields: [
                ("granter", .bytes(target.identityHash)), ("grantee", .bytes(local.identityHash)), ("grants", .array(credGrants)),
            ])
            let s = try target.signatureEntity(target: c.hash)
            inc[HashKey(c.hash)] = c.entity; inc[HashKey(s.hash)] = s.entity
            cred = c.entity
        }
        let snapshot = inc
        return Capability.checkOutboundSubDispatch(
            localPeerID: local.peerID, targetPeerID: target.peerID,
            handlerPattern: "system/validate/echo", operation: "echo", handlerGrant: hg.entity,
            resource: Capability.ResourceTarget(targets: ["system/handler/system/validate/echo"], exclude: []),
            cred: cred, included: snapshot, now: 0, resolve: { snapshot[HashKey($0)] },
            granterPeerID: { c in c.data.bytesAt("granter").flatMap { snapshot[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } })
    }

    // MARK: - V-1 — a peer-id has the digest length its form fixes

    func testV1RowInputsAreWhatTheyClaim() throws {
        XCTAssertGreaterThanOrEqual(ed25519Long.count, 46)
        XCTAssertGreaterThanOrEqual(ed448Long.count, 46)
        XCTAssertLessThan(ed25519Short.count, 46)
        XCTAssertLessThan(ed448Short.count, 46, "V1e as written is under is_peer_id's floor — hence V1e′")
        XCTAssertEqual(try PeerID.parse(ed25519Long).digest.count, 33)
        XCTAssertEqual(try PeerID.parse(Self.ed448Vector).keyType, 0x02)
    }

    // V1i — positive control: every canonical id the peer already uses stays canonical.
    func testV1iCanonicalIDsStayCanonical() throws {
        var f: [String] = []
        for (what, s) in [("own id", local.peerID), ("x", x.peerID), ("other", other.peerID),
                          ("Ed448 vector key-type-ed448.2", Self.ed448Vector), ("Ed448 0x02/0x01 32 B", pid(0x02, 0x01, 32)),
                          ("ML-DSA-65 0x03/0x01 32 B", pid(0x03, 0x01, 32))] {
            check(&f, "V1i", what, Capability.isCanonicalPeerID(s), true)
        }
        for (what, s) in [("Ed25519 33 B", ed25519Long), ("Ed25519 31 B", ed25519Short),
                          ("Ed448 31 B", ed448Short), ("Ed448 33 B", ed448Long)] {
            check(&f, "V1i", "\(what) is not a peer-id", Capability.isCanonicalPeerID(s), false)
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // PLANT V1p1 (V1a, V1g).
    func testV1MintAndPeerPatternRefuseAWrongLength() async throws {
        var f: [String] = []
        try await withClient { client in
            for op in ["configure", "request"] {
                check(&f, "V1a", "\(op) peers include Ed25519 33 B", try await mint(client, op, [put(mintGrant, "peers", scope([ed25519Long]))]), (400, "unsupported_key_type"))
                check(&f, "V1b", "\(op) peers include Ed25519 31 B", try await mint(client, op, [put(mintGrant, "peers", scope([ed25519Short]))]), (400, "unsupported_key_type"))
                check(&f, "V1a", "\(op) peers exclude Ed25519 33 B",
                      try await mint(client, op, [put(mintGrant, "peers", .textMap([("include", .array([.text("*")])), ("exclude", .array([.text(ed25519Long)]))]))]),
                      (400, "unsupported_key_type"))
                check(&f, "V1a", "\(op) peers include canonical id (control)", try await mint(client, op, [put(mintGrant, "peers", scope([other.peerID]))]), (200, ""))
            }
            check(&f, "V1g", "peer_pattern Ed25519 33 B", try await mint(client, "configure", [mintGrant], pattern: ed25519Long), (400, "unsupported_key_type"))
            check(&f, "V1g", "peer_pattern canonical id (control)", try await mint(client, "configure", [mintGrant], pattern: other.peerID), (200, ""))
            // V1h: the short value at peer_pattern. Was invalid_request (is_peer_id's floor, R5);
            // post-0.8.3.24 rev 1 X-7 step 4 makes it unsupported_key_type, the same code as in
            // `peers` (V1b above) — the split this row reported is closed (= X7b).
            check(&f, "V1h", "peer_pattern Ed25519 31 B (44 chars)", try await mint(client, "configure", [mintGrant], pattern: ed25519Short), (400, "unsupported_key_type"))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // PLANT V1p1 (V1c).
    func testV1cReceivedGrantWithAWrongLengthSatisfiesNothing() async throws {
        var f: [String] = []
        let bad: CBORValue = .textMap([("include", .array([.text("*")])), ("exclude", .array([.text(ed25519Long)]))])
        let ok: CBORValue = .textMap([("include", .array([.text("*")])), ("exclude", .array([.text(other.peerID)]))])
        try await withClient { client in
            check(&f, "V1c", "dispatch peers exclude [Ed25519 33 B]", try await dispatchEcho(client, "v1c-bad", [put(echoGrant, "peers", bad)]), (403, "capability_denied"))
            check(&f, "V1c", "dispatch peers exclude [canonical] (control)", try await dispatchEcho(client, "v1c-ok", [put(echoGrant, "peers", ok)]), (200, ""))
        }
        check(&f, "V1c", "chain child peers include [Ed25519 33 B]",
              try verify(parent: [echoGrant], child: [put(echoGrant, "peers", scope([ed25519Long]))]) == .allow, false)
        check(&f, "V1c", "chain child peers include [canonical] (control)",
              try verify(parent: [echoGrant], child: [put(echoGrant, "peers", scope([other.peerID]))]) == .allow, true)
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // PLANTS V1p1 (V1d), V1p2 (V1e′).
    func testV1PathGuardReadsTheDigestLength() async throws {
        var f: [String] = []
        // (row, first segment, passes validate_absolute_path?)
        let rows: [(String, String, String, Bool)] = [
            ("V1d", "Ed25519 0x01/0x00 33 B", ed25519Long, false),
            ("V1e", "Ed448 0x02/0x01 31 B (44 chars — also under the floor)", ed448Short, false),
            ("V1e′", "Ed448 0x02/0x01 33 B (47 chars)", ed448Long, false),
            ("V1d", "secp256k1 0x09/0x00 32 B (declared 33)", pid(0x09, 0x00, 32) + "", false),
            ("V1f", "0x0B/0x00 40 B (no declared form)", pid(0x0B, 0x00, 40), true),
            ("V1f", "0x0B/0x00 33 B (no declared form)", pid(0x0B, 0x00, 33), true),
            ("V1i", "secp256k1 0x09/0x00 33 B (declared, right length)", pid(0x09, 0x00, 33), true),
            ("V1i", "canonical Ed25519 (control)", x.peerID, true),
            ("V1i", "Ed448 vector (control)", Self.ed448Vector, true),
        ]
        try await withClient { client in
            for (id, what, seg, passes) in rows {
                check(&f, id, "validate_absolute_path \(what)", Capability.validateAbsolutePath("/" + seg + "/app/x"), passes)
                // A passing segment names a foreign namespace (400 invalid_request); a refused one is 400 invalid_path.
                check(&f, id, "wire \(what)", try await treeGet(client, seg), (400, passes ? "invalid_request" : "invalid_path"))
            }
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - V-2 — a non-map constraints/allowances makes the grant unreadable everywhere

    // PLANT V2p (V2a, V2b; V2c stays green).
    func testV2DispatchRefusesNonMapExtras() async throws {
        var f: [String] = []
        try await withClient { client in
            check(&f, "V2a", "dispatch constraints: 7", try await dispatchEcho(client, "v2a", [put(echoGrant, "constraints", .uint(7))]), (403, "capability_denied"))
            check(&f, "V2b", "dispatch allowances: \"x\"", try await dispatchEcho(client, "v2b", [put(echoGrant, "allowances", .text("x"))]), (403, "capability_denied"))
            check(&f, "V2c", "dispatch constraints: null (absent)", try await dispatchEcho(client, "v2c", [put(echoGrant, "constraints", .null)]), (200, ""))
            check(&f, "V2a", "dispatch constraints: {} (control)", try await dispatchEcho(client, "v2-map", [put(echoGrant, "constraints", .textMap([]))]), (200, ""))
            check(&f, "V2a", "dispatch no constraints (control)", try await dispatchEcho(client, "v2-ok", [echoGrant]), (200, ""))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // PLANT V2p (V2d, V2e).
    func testV2ListingAndPD2RefuseNonMapExtras() throws {
        var f: [String] = []
        check(&f, "V2d", "check_path_permission constraints: 7", pathOK(put(listGrant, "constraints", .uint(7))), false)
        check(&f, "V2d", "check_path_permission allowances: \"x\"", pathOK(put(listGrant, "allowances", .text("x"))), false)
        check(&f, "V2d", "check_path_permission constraints: null", pathOK(put(listGrant, "constraints", .null)), true)
        check(&f, "V2d", "check_path_permission (control)", pathOK(listGrant), true)
        let own = Peer.ownGrants(for: "system/validate/dispatch-outbound")
        check(&f, "V2e", "PD-2 handler grant constraints: 7", try pd2(handlerGrants: own.map { put($0, "constraints", .uint(7)) }, credGrants: [readableAnyGrant]), false)
        // -I DRAFT 1 (I1, §6): the CREDENTIAL's grants are the target's to read — sent. BEFORE: false.
        check(&f, "V2e", "PD-2 credential grant allowances: \"x\" (-I: sent)", try pd2(handlerGrants: own, credGrants: [put(readableAnyGrant, "allowances", .text("x"))]), true)
        check(&f, "V2e", "PD-2 handler + credential readable (control)", try pd2(handlerGrants: own, credGrants: [readableAnyGrant]), true)
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - V-3 — one grant_readable at every grant loop

    // PLANT V3p (V3a).
    func testV3ListingAndSubsetCallTheOnePredicate() throws {
        var f: [String] = []
        check(&f, "V3a", "check_path_permission peers {include:[garbage]}", pathOK(put(listGrant, "peers", scope(["garbage"]))), false)
        // -G G1 (2026-12-07): `check_path_permission` now MATCHES `peers` against the local peer,
        // so a readable scope naming only another peer denies; the control keeps a canonical
        // foreign id (readability is what V3a asks) beside the local one. BEFORE: `[other]` alone,
        // allowed because the function never read `peers` — the fixture, not G1, was wrong.
        check(&f, "V3a", "check_path_permission peers {include:[canonical other, local]} (control)", pathOK(put(listGrant, "peers", scope([other.peerID, local.peerID]))), true)
        check(&f, "V3a", "check_path_permission peers {include:[canonical other]} (-G G1: scoped away)", pathOK(put(listGrant, "peers", scope([other.peerID]))), false)
        let parent = put(echoGrant, "peers", scope(["*"]))
        check(&f, "V3b", "chain parent [*], child peers {include:[garbage]}",
              try verify(parent: [parent], child: [put(echoGrant, "peers", scope(["garbage"]))]) == .allow, false)
        check(&f, "V3b", "chain parent [*], child peers {include:[canonical]} (control)",
              try verify(parent: [parent], child: [put(echoGrant, "peers", scope([other.peerID]))]) == .allow, true)
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - V-4 — no rescue of an unreadable grant through the PD-2 relaxation

    // PLANT V4p (V4a).
    func testV4aRelaxationNeverRescuesAnUnreadableGrant() throws {
        var f: [String] = []
        let own = Peer.ownGrants(for: "system/validate/dispatch-outbound")
        check(&f, "V4a", "handler grant peers {include:[garbage]} + valid target-minted credential",
              try pd2(handlerGrants: own.map { put($0, "peers", scope(["garbage"])) }, credGrants: [readableAnyGrant]), false)
        check(&f, "V4a", "handler grant peers {include:[Ed25519 33 B]} + valid credential",
              try pd2(handlerGrants: own.map { put($0, "peers", scope([ed25519Long])) }, credGrants: [readableAnyGrant]), false)
        // -I DRAFT 1 (I1, §6 "a single grant whose `peers` … is unreadable … sent; refused at the
        // target"). The handler-grant rows above are unchanged: the handler's grant still gates.
        // BEFORE: false.
        check(&f, "V4a", "credential grant peers {include:[garbage]} (-I: sent)",
              try pd2(handlerGrants: own, credGrants: [put(readableAnyGrant, "peers", scope(["garbage"]))]), true)
        check(&f, "V4a", "handler readable + credential readable (control)", try pd2(handlerGrants: own, credGrants: [readableAnyGrant]), true)
        check(&f, "V4a", "handler readable, no credential (ambient, foreign target)", try pd2(handlerGrants: own, credGrants: nil), false)
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }

    // MARK: - V-5 — a hex peer_pattern is the ACTIVE content_hash_format's length
    // (SUPERSEDED by post-0.8.3.24 proposal rev 1 X-1: the hex form is `00` + 64 hex on every
    // home, never sized by the active format. Both rows still hold on this SHA-256-only peer;
    // AddressFloorTests X1a–X1c carry the rule now.)

    // PLANT V5p (V5a).
    func testV5HexPeerPatternIsTheActiveLength() async throws {
        var f: [String] = []
        let sha384ish = "02" + String(repeating: "0a", count: 48)    // 98 lowercase hex chars
        XCTAssertEqual(sha384ish.count, 98)
        try await withClient { client in
            check(&f, "V5a", "98-char lowercase hex", try await mint(client, "configure", [mintGrant], pattern: sha384ish), (400, "invalid_request"))
            check(&f, "V5b", "66-char hex, the active ecfv1-sha256 length (control)",
                  try await mint(client, "configure", [mintGrant], pattern: Hex.encode(other.identityHash)), (200, ""))
        }
        XCTAssertTrue(f.isEmpty, f.joined(separator: "\n"))
    }
}
