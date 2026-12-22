// Fold0839Tests.swift — core 0.8.3.39 (-37-A, spec-data v0.8.3.39): at a sender presenting a
// target-minted credential, the chain checks the credential's bytes fix are kept and every check
// that reads the sender's clock is the target's, the `now + S` bound on `child_ttl` included (§1.4,
// §5.7). Plus GUIDE-CONFORMANCE §7a.1's `reentry_ancestors`, the carrier that puts a two-link chain
// on the wire. Mirrors go's fold_0839_test.go.
//
// The dating is derived from the .39 text, not from any check set's row: a delegated link whose
// created_at C is later than now + S, with E − C under the parent's max_delegation_ttl and
// E − (now + S) over it. A sender that reads its clock in EITHER half of §5.7 refuses it
// (created_at > now + S; child_ttl from min(C, now + S)); a sender built to .39 relaxes it.
//
// PLANTS (2026-11-27), each restored byte-for-byte and checked with `git diff`:
//   P1 the -37-A sender bound removed (`checkDelegationCaveats` ignores `asSender`) →
//      testFold39SenderKeepsTheBytesAndDropsTheClock (A-b refused),
//      testFold39TheTargetStillReadsItsClock (the asSender: true assertion) and
//      testFold39AncestorsCompleteTheChainAndTravel (403) red.
//   P2 `asSender` keyed true at the target too → testFold39TheTargetStillReadsItsClock red (allow).
//   P3 the ancestors left out of the verification bundle → testFold39AncestorsCompleteTheChainAndTravel
//      and testFold39AncestorsAreThePresentedArms' control red (403 capability_denied).
//   P4 the ancestors left out of the outbound `included` → testFold39AncestorsCompleteTheChainAndTravel
//      red (the parent did not travel).
//   P5 `reentry_ancestors` without the triple accepted → testFold39AncestorsAreThePresentedArms red
//      (403 capability_denied for 400 invalid_params).

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Fold0839Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xF1), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xF1), count: 32))
    let remote = try! Identity(seed: Array(repeating: UInt8(0xF2), count: 32))   // the target
    let x = try! Identity(seed: Array(repeating: UInt8(0x39), count: 32))        // the delegate

    static let cap: UInt64 = 10 * 60 * 1000   // the root's max_delegation_ttl, 10 min
    static let min: UInt64 = 60 * 1000, hour: UInt64 = 60 * 60 * 1000

    struct Chain {
        let root: BuiltEntity, leaf: BuiltEntity
        let rootSig: BuiltEntity, leafSig: BuiltEntity
        let inc: [HashKey: Entity]
    }

    /// At `remote`, a root to `x` with max_delegation_ttl = `cap` expiring at `rootExp`, and x's
    /// delegation of it to `local` dated (c, e).
    func build(rootExp: UInt64, c: UInt64, e: UInt64) throws -> Chain {
        // An ABSOLUTE resource pattern: §5.5a canonicalizes each link in its granter's frame, so a
        // bare `*` at x is not within the target's `*` and the control would fail closed.
        let any: CBORValue = .textMap([("include", .array([.text("*")]))])
        let grants: CBORValue = .array([.textMap([
            ("handlers", any), ("operations", any),
            ("resources", .textMap([("include", .array([.text("/" + remote.peerID + "/*")]))])),
        ])])
        let now = nowMillis()
        let root = try Model.make(type: "system/capability/token", data: .textMap([
            ("granter", .bytes(remote.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", grants), ("created_at", .uint(now)), ("expires_at", .uint(rootExp)),
            ("delegation_caveats", .textMap([("max_delegation_ttl", .uint(Self.cap))])),
            ("nonce", Peer.mintNonce()),
        ]))
        let leaf = try Model.make(type: "system/capability/token", data: .textMap([
            ("granter", .bytes(x.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("grants", grants), ("created_at", .uint(c)), ("expires_at", .uint(e)),
            ("parent", .bytes(root.hash)), ("nonce", Peer.mintNonce()),
        ]))
        let rs = try remote.signatureEntity(target: root.hash), ls = try x.signatureEntity(target: leaf.hash)
        var inc: [HashKey: Entity] = [:]
        for b in [root, leaf, rs, ls, remote.peerEntity, x.peerEntity, local.peerEntity] { inc[HashKey(b.hash)] = b.entity }
        return Chain(root: root, leaf: leaf, rootSig: rs, leafSig: ls, inc: inc)
    }

    func relaxes(_ ch: Chain) -> Bool {
        let inc = ch.inc
        return Capability.targetMintedPeersRelaxation(
            ch.leaf.entity, included: inc, localPeerID: local.peerID, targetPeerID: remote.peerID,
            now: nowMillis(), resolve: { inc[HashKey($0)] },
            granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } }) != nil
    }

    /// The four rows of -37-A's §4 at the sender, each beside the control it differs from only in
    /// the delegated link's dates.
    func testFold39SenderKeepsTheBytesAndDropsTheClock() throws {
        let now = nowMillis()
        let rootExp = now + 3 * Self.hour
        let rows: [(String, UInt64, UInt64, Bool)] = [
            ("control: an ordinary link", now, now + 5 * Self.min, true),
            ("A-b: forward-dated an hour, E − C 5 min under a 10 min cap", now + Self.hour, now + Self.hour + 5 * Self.min, true),
            ("A-c: the link expires an hour after its parent", now, rootExp + Self.hour, false),
            ("A-d: E − C is 60 min over a 10 min cap", now, now + 70 * Self.min, false),
        ]
        for (name, c, e, want) in rows {
            XCTAssertEqual(relaxes(try build(rootExp: rootExp, c: c, e: e)), want, name)
        }
    }

    /// The target keeps every clock check: the same forward-dated link, verified where its root was
    /// minted, is not allowed — §5.7's now + S bound and created_at > now + S both still bind.
    func testFold39TheTargetStillReadsItsClock() throws {
        let now = nowMillis()
        let ch = try build(rootExp: now + 3 * Self.hour, c: now + Self.hour, e: now + Self.hour + 5 * Self.min)
        let inc = ch.inc
        let o = Capability.verifyChainDetailed(
            ch.leaf.entity, included: inc, localPeerID: remote.peerID, now: now, resolve: { inc[HashKey($0)] },
            granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } })
        XCTAssertNotEqual(o.verdict, .allow, "the target allowed a link dated an hour ahead")
        XCTAssertFalse(Capability.checkDelegationCaveats(parent: ch.root.entity, child: ch.leaf.entity, depth: 0, now: now),
                       "at the target, E − (now + S) is over the cap and must refuse")
        XCTAssertTrue(Capability.checkDelegationCaveats(parent: ch.root.entity, child: ch.leaf.entity, depth: 0, now: now,
                                                        asSender: true),
                      "at the sender, E − C is under the cap and must pass")
    }

    final class Seam: @unchecked Sendable { var sent: [[UInt8]] = [] }

    func ev(_ b: BuiltEntity) -> CBORValue { .textMap([("type", .text(b.entity.type)), ("data", b.entity.data)]) }

    func triple(_ ch: Chain) -> [(String, CBORValue)] {
        [("reentry_capability", ev(ch.leaf)),
         ("reentry_granters", .array([ev(remote.peerEntity), ev(x.peerEntity)])),
         ("reentry_cap_signatures", .array([ev(ch.rootSig), ev(ch.leafSig)]))]
    }

    /// `system/validate/dispatch-outbound` at `local`, echo at `remote`, with `extra` params.
    /// Answers (status, code) and every envelope the seam was handed.
    func call(_ extra: [(String, CBORValue)]) async throws -> (UInt64?, String?, [[UInt8]]) {
        let p = try await Peer(seed: localSeed, conformanceHandlers: true)
        let own = await p.validateOwnGrant(pattern: "system/validate/dispatch-outbound")
        let grant = try XCTUnwrap(own, "precondition: dispatch-outbound's own grant validates")
        let fields: [(String, CBORValue)] = [
            ("target", .text("/" + remote.peerID + "/system/validate/echo")), ("operation", .text("echo")),
            ("value", .textMap([("x", .uint(1))])),
        ] + extra
        let exec = try Wire.buildExecute(requestID: "f39", uri: "system/validate/dispatch-outbound", operation: "dispatch",
                                         params: try Model.make(type: "primitive/any", data: .textMap(fields)))
        let seam = Seam()
        let out: OutboundDispatch = { bytes, _ in
            seam.sent.append(bytes)
            return try Wire.decodeEnvelope(try responseBytes("f39-reentry"))
        }
        let ctx = HandlerContext(execute: exec.entity, included: [HashKey(local.identityHash): local.peerEntity.entity],
                                 pattern: "system/validate/dispatch-outbound", suffix: "", resourceTarget: nil,
                                 callerIdentityHash: nil, callerCapability: nil, handlerGrant: grant,
                                 serveBound: nil, outbound: out,
                                 // The session's peer is the target (the caller minted the
                                 // credential), so the echo is the §6.11 reentry. Since 2026-12-10
                                 // a target naming any other peer is DIALED (Core08415Tests D).
                                 sessionPeerID: remote.peerID)
        let r = try await p.dispatchOutboundHandler(operation: "dispatch", requestID: "f39", ctx: ctx)
        return (r.entity.data.uintAt("status"), r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"), seam.sent)
    }

    /// §7a.1: `reentry_ancestors` belongs to the presented arm. Without the triple it is 400
    /// invalid_params, and so is a value that is not an array of entities. Nothing is sent.
    func testFold39AncestorsAreThePresentedArms() async throws {
        let now = nowMillis()
        let ch = try build(rootExp: now + 3 * Self.hour, c: now, e: now + 5 * Self.min)
        let rows: [(String, [(String, CBORValue)])] = [
            ("without the triple", [("reentry_ancestors", .array([ev(ch.root)]))]),
            ("not an array", triple(ch) + [("reentry_ancestors", ev(ch.root))]),
            ("an array whose member is not an entity", triple(ch) + [("reentry_ancestors", .array([.uint(7)]))]),
        ]
        for (name, extra) in rows {
            let (st, code, sent) = try await call(extra)
            XCTAssertEqual(st, 400, "reentry_ancestors \(name): status (\(code ?? "-"))")
            XCTAssertEqual(code, "invalid_params", "reentry_ancestors \(name)")
            XCTAssertTrue(sent.isEmpty, "reentry_ancestors \(name): the request was sent")
        }
        let (st, code, sent) = try await call(triple(ch) + [("reentry_ancestors", .array([ev(ch.root)]))])
        XCTAssertEqual(st, 200, "control: the triple with its ancestors (\(code ?? "-"))")
        XCTAssertEqual(sent.count, 1)
    }

    /// With the triple, the ancestors complete the chain at the sender (the A-b link is sent) and
    /// ride to the target in `included`, which is the only way it can walk the chain.
    func testFold39AncestorsCompleteTheChainAndTravel() async throws {
        let now = nowMillis()
        let ch = try build(rootExp: now + 3 * Self.hour, c: now + Self.hour, e: now + Self.hour + 5 * Self.min)
        let (st, code, sent) = try await call(triple(ch) + [("reentry_ancestors", .array([ev(ch.root)]))])
        XCTAssertEqual(st, 200, "A-b over dispatch-outbound (\(code ?? "-"))")
        let env = try Wire.decodeEnvelope(try XCTUnwrap(sent.first, "A-b over dispatch-outbound: nothing was sent"))
        XCTAssertNotNil(env.included(ch.root.hash), "the parent link did not travel in the outbound envelope's included")
        XCTAssertEqual(env.root.data.bytesAt("capability"), ch.leaf.hash, "the leaf is the presented capability")
        // The same call without the ancestors: the leaf's parent resolves nowhere.
        let (st2, code2, sent2) = try await call(triple(ch))
        XCTAssertEqual(st2, 403, "without reentry_ancestors the chain cannot resolve (\(code2 ?? "-"))")
        XCTAssertTrue(sent2.isEmpty, "without reentry_ancestors nothing is sent")
    }
}
