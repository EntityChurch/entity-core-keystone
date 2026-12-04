// Post29Draft2Tests.swift — K-33-1 / K-34 / K-35-1: the vendored 0.8.3.29 text (F156, F157, F159)
// and PROPOSAL-POST-0.8.3.29-A-SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-VERIFIES-AND-A-SCHEME-IS-
// NOT-A-SEGMENT, DRAFT 2 (2026-10-19), built ahead of its fold. One test (or group) per ruling, each
// refused input paired with an admitted one (GUIDE-CONFORMANCE §2.4a, F165):
//
//   F156          effective_targets: an unmatchable caller exclude → []      (ScopeAlgebraTests)
//   F157          admission: every `targets` AND `exclude` entry, §1.4's rules + NEVER_MATCH → 400
//   F159 / F160.1 signature_verifies at every named-signer check: request, chain link, multi-sig
//                 constituent, §4.6 session proof, §4.7 session proof, response (F160.4)
//   F160.3        §4.7: the identity, the key and the signature hold of ONE candidate
//   F160.6        the identity the session records is the candidate that satisfied the check
//   D-15          `entity://{p}/x` is `/{p}/x` at admission and at the handler
//   D-16          path_rules_hold: U+0000–U+001F, U+007F, `//` refused — admission, write, dispatch
//   F164          admission does not test the first segment
//   D-17          (SignatureSlotTests: 400 signature_path_conflict, binds nowhere)
//
// ORDER. `included` is a Swift Dictionary, whose iteration order is per-process-seeded and
// differs with the key set. A first-match lookup therefore passes or fails BY ORDER, so every
// decoy test here runs `trials` fresh decoy sets and ASSERTS THAT BOTH ORDERS WERE SEEN (decoy
// examined first, and honest examined first) — a select-then-judge plant goes red in some trial
// with probability 1 − 2^-trials, and the test says so if the orders were never mixed.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Post29Draft2Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xB1), count: 32)
    var local: Identity { try! Identity(seed: localSeed) }
    let client = try! Identity(seed: Array(repeating: UInt8(0xB2), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xB3), count: 32))
    let foreign = try! Identity(seed: Array(repeating: UInt8(0xB4), count: 32))
    let trials = 24

    func now() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    func st(_ r: Peer.DispatchResult) -> (UInt64?, String?) {
        let d = r.response.entity.data
        return (d.uintAt("status"), d.mapValue("result")?.mapValue("data")?.textAt("code"))
    }
    func assertAnswer(_ r: (UInt64?, String?), _ status: UInt64, _ code: String?, _ why: String,
                      file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(r.0, status, "\(why): answered \(r.0.map(String.init) ?? "nil") \(r.1 ?? "")", file: file, line: line)
        if let c = code { XCTAssertEqual(r.1, c, why, file: file, line: line) }
    }

    /// A `system/signature` over `target` naming `signer` whose bytes are random — it never
    /// verifies, and each one is a distinct entity (a distinct key in `included`).
    func junkSig(_ target: [UInt8], by signer: Identity) throws -> BuiltEntity {
        try Model.make(type: "system/signature", fields: [
            ("target", .bytes(target)), ("signer", .bytes(signer.identityHash)),
            ("algorithm", .text("ed25519")),
            ("signature", .bytes((0..<64).map { _ in UInt8.random(in: 0...255) })),
        ])
    }

    /// Records which candidate `included`'s iteration examines first, across trials.
    final class OrderSeen {
        var decoyFirst = 0, honestFirst = 0
        func note(_ included: [HashKey: Entity], candidate: (Entity) -> Bool, isDecoy: (Entity) -> Bool) {
            guard let f = included.values.first(where: candidate) else { return }
            if isDecoy(f) { decoyFirst += 1 } else { honestFirst += 1 }
        }
        func assertBoth(_ what: String, file: StaticString = #filePath, line: UInt = #line) {
            XCTAssertGreaterThan(decoyFirst, 0, "\(what): no trial examined the decoy first — the test asked nothing", file: file, line: line)
            XCTAssertGreaterThan(honestFirst, 0, "\(what): no trial examined the honest candidate first", file: file, line: line)
        }
    }
    func sigOver(_ target: [UInt8], by signer: Identity) -> (Entity) -> Bool {
        { $0.type == "system/signature" && ($0.data.bytesAt("target")?.elementsEqual(target) ?? false)
            && ($0.data.bytesAt("signer")?.elementsEqual(signer.identityHash) ?? false) }
    }
    func isJunk(_ honest: BuiltEntity) -> (Entity) -> Bool {
        { !($0.contentHash?.elementsEqual(honest.hash) ?? false) }
    }

    /// A token the local peer issues to `grantee`: `handlers`/`operations`, `resources`.
    func token(to grantee: Identity, resources: [String] = ["/*/*"], operations: [String] = ["*"]) throws -> (BuiltEntity, [BuiltEntity]) {
        let cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("*")]))])),
                ("operations", .textMap([("include", .array(operations.map { .text($0) }))])),
                ("resources", .textMap([("include", .array(resources.map { .text($0) }))])),
            ])])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(grantee.identityHash)),
            ("created_at", .uint(now() - 600_000)),
        ]))
        return (cap, [try local.signatureEntity(target: cap.hash), local.peerEntity])
    }

    /// An EXECUTE built RAW, signed by `author` when given (plus `extraSigs(execHash)`).
    func raw(_ fields: [(String, CBORValue)], author: Identity? = nil, inc: [BuiltEntity] = [],
             honestSig: Bool = true, extraSigs: ([UInt8]) throws -> [BuiltEntity] = { _ in [] }) throws -> Envelope {
        let exec = try Model.make(type: Wire.executeType, data: .textMap(fields))
        var all: [BuiltEntity] = []
        if let a = author {
            if honestSig { all.append(try a.signatureEntity(target: exec.hash)) }
            all.append(a.peerEntity)
        }
        all += try extraSigs(exec.hash)
        all += inc
        var seen = Set<HashKey>()
        all = all.filter { seen.insert(HashKey($0.hash)).inserted }
        return try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: all))
    }

    func treeGet(_ rid: String, cap: BuiltEntity, resource: CBORValue?) throws -> [(String, CBORValue)] {
        var f: [(String, CBORValue)] = [
            ("request_id", .text(rid)), ("uri", .text("/" + local.peerID + "/system/tree")), ("operation", .text("get")),
            ("params", try CBOR.decode(try Model.make(type: "system/tree/get-request", fields: []).bytes)),
            ("author", .bytes(client.identityHash)), ("capability", .bytes(cap.hash)), ("audience", .text(local.peerID)),
        ]
        if let r = resource { f.append(("resource", r)) }
        return f
    }
    func treePut(_ rid: String, cap: BuiltEntity, target: String, entity: BuiltEntity) throws -> [(String, CBORValue)] {
        let params = try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(entity.bytes))])
        return [
            ("request_id", .text(rid)), ("uri", .text("/" + local.peerID + "/system/tree")), ("operation", .text("put")),
            ("params", try CBOR.decode(params.bytes)), ("resource", targets([target])),
            ("author", .bytes(client.identityHash)), ("capability", .bytes(cap.hash)), ("audience", .text(local.peerID)),
        ]
    }
    func targets(_ t: [String], exclude: [String]? = nil) -> CBORValue {
        var m: [(String, CBORValue)] = [("targets", .array(t.map { .text($0) }))]
        if let e = exclude { m.append(("exclude", .array(e.map { .text($0) }))) }
        return .textMap(m)
    }

    func established(_ p: Peer, _ connID: Int) async throws {
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        await p.openSession(connID, binding: h, role: .responder)
        let env = try Wire.decodeEnvelope(try authenticateEnvelope(client, binding: h, requestID: "p29-auth"))
        let r = await p.dispatch(env, connID: connID, outbound: nil)
        XCTAssertEqual(r.response.entity.data.uintAt("status"), 200, "precondition: authenticate")
    }

    /// A get from `client` under `cap` (+ its chain) with `resource`, on an established session.
    func get(_ p: Peer, _ rid: String, _ cap: (BuiltEntity, [BuiltEntity]), _ resource: CBORValue?) async throws -> (UInt64?, String?) {
        st(await p.dispatch(try raw(try treeGet(rid, cap: cap.0, resource: resource), author: client, inc: [cap.0] + cap.1),
                            connID: 1, outbound: nil))
    }

    // MARK: - F159 / F160 item 1 — every named-signer check is signature_verifies

    /// §5.2 step 2: ANY signature over the root by the author that verifies suffices. A decoy by
    /// the author that does not verify, examined first or last, changes nothing; with ONLY the
    /// decoy the request is 401 (fail-closed).
    func testF159RequestSignatureAcceptsAnyCandidateThatVerifies() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1)
        let cap = try token(to: client)
        let seen = OrderSeen()
        for i in 0..<trials {
            var execHash: [UInt8] = []
            let env = try raw(try treeGet("f159-r\(i)", cap: cap.0, resource: targets(["system/type/system/peer"])),
                              author: client, inc: [cap.0] + cap.1,
                              extraSigs: { h in execHash = h; return [try self.junkSig(h, by: self.client)] })
            let honest = try client.signatureEntity(target: execHash)
            seen.note(env.included, candidate: sigOver(execHash, by: client), isDecoy: isJunk(honest))
            assertAnswer(st(await p.dispatch(env, connID: 1, outbound: nil)), 200, nil, "F159: decoy beside the author's signature (trial \(i))")
        }
        seen.assertBoth("F159 request signature")
        let only = try raw(try treeGet("f159-only", cap: cap.0, resource: targets(["system/type/system/peer"])),
                           author: client, inc: [cap.0] + cap.1, honestSig: false,
                           extraSigs: { h in [try self.junkSig(h, by: self.client)] })
        assertAnswer(st(await p.dispatch(only, connID: 1, outbound: nil)), 401, "authentication_failed",
                     "paired refusal: only a signature that does not verify")
    }

    /// The single-sig chain link (§5.5): ANY signature over the link by its granter that verifies.
    func testF159ChainLinkAcceptsAnyCandidateThatVerifies() throws {
        let localID = local
        func allows(_ cap: BuiltEntity, _ inc: [HashKey: Entity]) -> Bool {
            let resolve: Capability.Resolver = { h in inc[HashKey(h)] }
            return Capability.verifyChain(cap.entity, included: inc, localPeerID: localID.peerID, now: now(),
                                          resolve: resolve,
                                          granterPeerID: { c in c.data.bytesAt("granter").flatMap { resolve($0) }.flatMap { Capability.peerIDOf($0) } }) == .allow
        }
        let seen = OrderSeen()
        for i in 0..<trials {
            let (cap, _) = try token(to: client, resources: ["t\(i)/*"])
            let honest = try local.signatureEntity(target: cap.hash)
            var inc: [HashKey: Entity] = [:]
            for e in [cap, honest, try junkSig(cap.hash, by: local), local.peerEntity, client.peerEntity] { inc[HashKey(e.hash)] = e.entity }
            seen.note(inc, candidate: sigOver(cap.hash, by: local), isDecoy: isJunk(honest))
            XCTAssertTrue(allows(cap, inc), "F159: a decoy beside the granter's signature (trial \(i))")
            inc.removeValue(forKey: HashKey(honest.hash))
            XCTAssertFalse(allows(cap, inc), "paired refusal: only the decoy (trial \(i))")
        }
        seen.assertBoth("F159 chain link")
    }

    /// Each multi-sig constituent (§5.5 M4): counted when ANY of its candidates verifies.
    func testF159MultiSigConstituentAcceptsAnyCandidateThatVerifies() throws {
        let id1 = local, id2 = client, id3 = other
        let seen = OrderSeen()
        for i in 0..<trials {
            let cap = try Model.make(type: "system/capability/token", fields: [
                ("granter", .textMap([("signers", .array([id1, id2, id3].map { .bytes($0.identityHash) })), ("threshold", .uint(2))])),
                ("grantee", .bytes(id1.identityHash)), ("grants", .array([])), ("created_at", .uint(now() - 1000 - UInt64(i))),
            ])
            let s1 = try id1.signatureEntity(target: cap.hash), s2 = try id2.signatureEntity(target: cap.hash)
            var inc: [HashKey: Entity] = [:]
            for e in [id1.peerEntity, id2.peerEntity, id3.peerEntity, s1, s2, try junkSig(cap.hash, by: id2)] { inc[HashKey(e.hash)] = e.entity }
            seen.note(inc, candidate: sigOver(cap.hash, by: id2), isDecoy: isJunk(s2))
            let resolve: Capability.Resolver = { h in inc[HashKey(h)] }
            XCTAssertEqual(Capability.evaluateMultiSigRoot(cap.entity, granter: Capability.multiGranter(of: cap.entity)!,
                                                           included: inc, localPeerID: id1.peerID, resolve: resolve),
                           .valid, "F159: a decoy by a constituent beside its signature (trial \(i))")
            inc.removeValue(forKey: HashKey(s2.hash))
            let resolve2: Capability.Resolver = { h in inc[HashKey(h)] }
            XCTAssertEqual(Capability.evaluateMultiSigRoot(cap.entity, granter: Capability.multiGranter(of: cap.entity)!,
                                                           included: inc, localPeerID: id1.peerID, resolve: resolve2),
                           .invalid, "paired refusal: the constituent's only candidate does not verify (trial \(i))")
        }
        seen.assertBoth("F159 multi-sig constituent")
    }

    /// F160 item 4: §6.5's EXECUTE_RESPONSE arm — `signature_verifies` over the root for the peer asked.
    func testF160ResponseSignatureAcceptsAnyCandidateThatVerifies() throws {
        let seen = OrderSeen()
        for i in 0..<trials {
            let root = try Wire.buildResponse(requestID: "f160-4-\(i)", status: 200, result: try Model.emptyParams())
            // The sealed root (with `request`) is what is signed; rebuild it to aim the decoy.
            let name = (0..<32).map { _ in UInt8.random(in: 0...255) }
            let bytes0 = try Wire.sealResponse(root: root, included: [], request: name, signer: local)
            let sealed = try Wire.decodeEnvelope(bytes0)
            let rh = sealed.root.contentHash!
            let honest = try local.signatureEntity(target: rh)
            let bytes = try Wire.sealResponse(root: root, included: [try junkSig(rh, by: local)], request: name, signer: local)
            let env = try Wire.decodeEnvelope(bytes)
            seen.note(env.included, candidate: sigOver(rh, by: local), isDecoy: isJunk(honest))
            XCTAssertTrue(Wire.responseSigned(env, signerHash: local.identityHash, publicKey: local.publicKey),
                          "F160.4: a decoy beside the responder's signature (trial \(i))")
            var only = env.included
            only.removeValue(forKey: HashKey(honest.hash))
            let onlyEnv = Envelope(root: env.root, included: only)
            XCTAssertFalse(Wire.responseSigned(onlyEnv, signerHash: local.identityHash, publicKey: local.publicKey),
                           "paired refusal: only the decoy (trial \(i))")
        }
        seen.assertBoth("F160.4 response signature")
    }

    /// F160 item 2, §4.6 step 2 (the responder judging the initiator): any signature over the
    /// proof by the identity `authenticate` names that verifies satisfies the step.
    func testF160SessionProofResponderSideAcceptsAnyCandidate() async throws {
        let seen = OrderSeen()
        for i in 0..<trials {
            let p = try await Peer(seed: localSeed)
            let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
            await p.openSession(1, binding: h, role: .responder)
            let params = try authenticateParams(client)
            let proof = try Peer.sessionProof(role: "initiator", peerID: client.peerID, binding: h, declarations: params.hash)
            let honest = try client.signatureEntity(target: proof.hash)
            let env = try Wire.decodeEnvelope(try authenticateEnvelope(client, binding: h, requestID: "f160-2-\(i)", params: params,
                                                                       extra: [try junkSig(proof.hash, by: client)]))
            seen.note(env.included, candidate: sigOver(proof.hash, by: client), isDecoy: isJunk(honest))
            assertAnswer(st(await p.dispatch(env, connID: 1, outbound: nil)), 200, nil, "F160.2: decoy beside the initiator's proof signature (trial \(i))")
            // Paired refusal: only the decoy.
            await p.openSession(2, binding: h, role: .responder)
            let onlyEnv = try Wire.decodeEnvelope(try authenticateEnvelope(client, binding: h, requestID: "f160-2o-\(i)", params: params,
                                                                           includeSignature: false,
                                                                           extra: [try junkSig(proof.hash, by: client)]))
            assertAnswer(st(await p.dispatch(onlyEnv, connID: 2, outbound: nil)), 401, "authentication_failed",
                         "paired refusal: only a proof signature that does not verify (trial \(i))")
        }
        seen.assertBoth("F160.2 session proof, responder side")
    }

    // MARK: - F160 items 3 and 6 — §4.7, one candidate

    /// The responder's `system/peer` with one extra data member: same key, same peer_id, another hash.
    func decoyPeer(_ id: Identity) throws -> BuiltEntity { try Self.decoyPeer(id) }
    static func decoyPeer(_ id: Identity) throws -> BuiltEntity {
        try Model.make(type: "system/peer", fields: [
            ("public_key", .bytes(id.publicKey)), ("key_type", .text("ed25519")),
            ("decoy", .bytes((0..<16).map { _ in UInt8.random(in: 0...255) })),
        ])
    }

    /// A signature over `target` whose `signer` is `signerEntity`'s hash, made with `key` — it
    /// VERIFIES whenever `signerEntity` carries `key`'s public key.
    static func sigNaming(_ signerEntity: BuiltEntity, over target: [UInt8], key: Identity) throws -> BuiltEntity {
        try Model.make(type: "system/signature", fields: [
            ("target", .bytes(target)), ("signer", .bytes(signerEntity.hash)),
            ("algorithm", .text("ed25519")), ("signature", .bytes(try key.sign(contentHash: target))),
        ])
    }

    /// F170's decoy: EVERY property but the one under test. Same key and key_type as the
    /// responder's identity, one extra data member (so another content hash, the same peer_id),
    /// and ITS OWN signature over the proof (signer = the decoy's hash), which verifies. The only
    /// thing it lacks is being the floor identity entity of its `{public_key, key_type}`.
    static func signingDecoy(_ id: Identity) -> (BuiltEntity) throws -> [BuiltEntity] {
        { proof in
            let d = try decoyPeer(id)
            return [d, try sigNaming(d, over: proof.hash, key: id)]
        }
    }

    /// A first frame from `responder`; `extra` beside its peer, proof and signature, and
    /// `extraFor(proof)` — entities built over the proof (a decoy's own signature).
    func firstFrame(_ responder: Identity, binding h: [UInt8], extra: [BuiltEntity] = [],
                    extraFor: ((BuiltEntity) throws -> [BuiltEntity])? = nil, omitHonest: Bool = false,
                    peerEntity: BuiltEntity? = nil, signer: (BuiltEntity, Identity)? = nil) throws -> (bytes: [UInt8], proof: BuiltEntity) {
        try Self.firstFrame(responder, binding: h, extra: extra, extraFor: extraFor, omitHonest: omitHonest,
                            peerEntity: peerEntity, signer: signer)
    }
    static func firstFrame(_ responder: Identity, binding h: [UInt8], extra: [BuiltEntity] = [],
                           extraFor: ((BuiltEntity) throws -> [BuiltEntity])? = nil, omitHonest: Bool = false,
                           peerEntity: BuiltEntity? = nil, signer: (BuiltEntity, Identity)? = nil) throws -> (bytes: [UInt8], proof: BuiltEntity) {
        let now = UInt64(Date().timeIntervalSince1970 * 1000)
        let hello = try Model.make(type: "system/protocol/connect/hello", fields: [
            ("peer_id", .text(responder.peerID)), ("protocols", .array([.text("entity-core/1.0")])),
            ("timestamp", .uint(now)), ("hash_formats", .array([.text("ecfv1-sha256")])),
            ("key_types", .array([.text("ed25519")])), ("skew_ms", .uint(30_000)),
        ])
        let proof = try Peer.sessionProof(role: "responder", peerID: responder.peerID, binding: h, declarations: hello.hash)
        var inc: [BuiltEntity] = [peerEntity ?? responder.peerEntity, proof]
        if omitHonest {
            inc = [proof]
        } else if let (signerEntity, key) = signer {
            inc.append(try Model.make(type: "system/signature", fields: [
                ("target", .bytes(proof.hash)), ("signer", .bytes(signerEntity.hash)),
                ("algorithm", .text("ed25519")), ("signature", .bytes(try key.sign(contentHash: proof.hash))),
            ]))
            if !signerEntity.hash.elementsEqual((peerEntity ?? responder.peerEntity).hash) { inc.append(signerEntity) }
        } else {
            inc.append(try responder.signatureEntity(target: proof.hash))
        }
        let built = try extraFor?(proof) ?? []
        return (try Wire.encodeEnvelope(root: hello, included: inc + extra + built), proof)
    }

    /// F160 item 3 + DRAFT 3 (F170): a decoy `system/peer` carrying EVERY property but the one under
    /// test — the responder's key and key_type, an extra data member (same peer_id, another content
    /// hash) and its OWN signature over the proof (signer = the decoy's hash), which verifies —
    /// placed beside the honest identity entity must not end the handshake, and the entity kept is
    /// THE HONEST ONE, the floor hash of `{public_key, key_type}`. The decoy is planted with its hash
    /// sorting BEFORE the honest one (the case a lowest-hash tie-break keeps the decoy) and AFTER
    /// it, and with `included`'s iteration examining each first; the test asserts all four were
    /// observed. Two `system/peer` entities are NOT refused.
    func testF160Item3DecoySystemPeerDoesNotEndTheHandshake() throws {
        let responder = local
        let honest = responder.peerEntity.hash
        let h = [UInt8](repeating: 0x5C, count: 32)
        let seen = OrderSeen()
        var sortedBefore = 0, sortedAfter = 0
        var i = 0
        // At least `trials`, and keep going (bounded) until both hash orders have been planted
        // AND both iteration orders observed — the loop must wait on every order it asserts
        // below, or the assertion fails on a run whose first `trials` happened not to mix
        // (seen once on the merged tree, 2026-10-21, under the full suite).
        while i < trials || ((sortedBefore == 0 || sortedAfter == 0
                              || seen.decoyFirst == 0 || seen.honestFirst == 0) && i < 256) {
            let (bytes, _) = try firstFrame(responder, binding: h, extraFor: Self.signingDecoy(responder))
            let decoded = try Wire.decodeEnvelope(bytes)
            // Re-home `included` at a capacity that varies by trial. Hashing is seeded per
            // process, so at one capacity the honest key can sit in bucket 0 for the whole run,
            // and then no decoy is ever iterated before it; the bucket layout moves with capacity.
            var rehomed = [HashKey: Entity](minimumCapacity: 8 << (i % 6))
            for (k, v) in decoded.included { rehomed[k] = v }
            let env = Envelope(root: decoded.root, included: rehomed)
            let peers = env.included.values.filter { $0.type == "system/peer" && Capability.peerIDOf($0) == responder.peerID }
            XCTAssertEqual(peers.count, 2, "the frame carries the honest entity and the decoy (trial \(i))")
            guard let decoy = peers.first(where: { !($0.contentHash?.elementsEqual(honest) ?? false) }),
                  let dh = decoy.contentHash else { XCTFail("no decoy planted (trial \(i))"); i += 1; continue }
            // The decoy's own signature is present and VERIFIES — every property but the floor hash.
            XCTAssertTrue(Capability.signatureVerifies(target: env.included.values.first { $0.type == "system/protocol/connect/session-proof" }!.contentHash!,
                                                       signerID: dh, publicKey: responder.publicKey, included: env.included),
                          "the decoy's own signature over the proof verifies (trial \(i))")
            if dh.lexicographicallyPrecedes(honest) { sortedBefore += 1 } else { sortedAfter += 1 }
            seen.note(env.included, candidate: { $0.type == "system/peer" && Capability.peerIDOf($0) == responder.peerID },
                      isDecoy: isJunk(responder.peerEntity))
            switch PeerClient.authenticateFirstFrame(env, expecting: responder.peerID, binding: h) {
            case let .authenticated(r):
                XCTAssertEqual(r.contentHash, honest,
                               "F170: the kept entity is the floor identity entity, not the decoy (trial \(i); decoy sorted \(dh.lexicographicallyPrecedes(honest) ? "before" : "after"))")
            case let .defect(d):
                XCTFail("F160.3: a decoy system/peer ended the handshake (trial \(i)): \(d)")
            }
            i += 1
        }
        XCTAssertGreaterThan(sortedBefore, 0, "F170: no trial planted a decoy whose hash sorts before the honest one — the test asked nothing")
        XCTAssertGreaterThan(sortedAfter, 0, "F170: no trial planted a decoy whose hash sorts after the honest one")
        seen.assertBoth("F160.3 decoy system/peer")
        // Admitted control: no decoy → completes, keeping the honest entity.
        let (plain, _) = try firstFrame(responder, binding: h)
        guard case let .authenticated(r) = PeerClient.authenticateFirstFrame(try Wire.decodeEnvelope(plain), expecting: responder.peerID, binding: h) else {
            return XCTFail("control: an honest first frame with no decoy was refused")
        }
        XCTAssertEqual(r.contentHash, honest, "control: the honest entity is kept")
    }

    /// F160 item 3's paired refusals: the three clauses must hold of ONE candidate. An identity
    /// that derives (the honest key, no signature of its own) beside a signature that verifies by
    /// a DIFFERENT entity (another key, which derives another peer_id) satisfies each clause
    /// separately and is refused. DRAFT 3 (F170): a same-key `system/peer` with an extra member is
    /// NOT the identity entity, so a frame whose only verifying signature names it is refused
    /// (DRAFT 2's build ACCEPTED it and returned the decoy) — and so is a frame carrying the decoy
    /// and its signature alone, with the honest entity absent. No fallback.
    func testF160Item3TheThreeClausesHoldOfOneCandidate() throws {
        let responder = local
        let h = [UInt8](repeating: 0x5D, count: 32)
        let (split, _) = try firstFrame(responder, binding: h, signer: (other.peerEntity, other))
        guard case let .defect(d) = PeerClient.authenticateFirstFrame(try Wire.decodeEnvelope(split), expecting: responder.peerID, binding: h) else {
            return XCTFail("identity by one entity, signature by another: accepted")
        }
        XCTAssertEqual(d, "no signature by the responder over its proof")
        // F170 refusal: the signature names the decoy (same key, extra member); the honest entity
        // is carried but signs nothing. The decoy is not the identity entity → refused.
        let decoy = try decoyPeer(responder)
        let (byDecoy, _) = try firstFrame(responder, binding: h, signer: (decoy, responder))   // carries both peers
        guard case let .defect(d2) = PeerClient.authenticateFirstFrame(try Wire.decodeEnvelope(byDecoy), expecting: responder.peerID, binding: h) else {
            return XCTFail("F170: a signature naming a non-floor system/peer satisfied §4.7")
        }
        XCTAssertEqual(d2, "no signature by the responder over its proof")
        // F170 refusal: only the decoy and its own verifying signature — no honest entity at all.
        let (decoyOnly, _) = try firstFrame(responder, binding: h, extraFor: Self.signingDecoy(responder), omitHonest: true)
        guard case .defect = PeerClient.authenticateFirstFrame(try Wire.decodeEnvelope(decoyOnly), expecting: responder.peerID, binding: h) else {
            return XCTFail("F170: a decoy alone, signing for itself, satisfied §4.7")
        }
        // Admitted pair: the honest identity entity and its signature.
        let (honestFrame, _) = try firstFrame(responder, binding: h, signer: (responder.peerEntity, responder))
        guard case let .authenticated(r) = PeerClient.authenticateFirstFrame(try Wire.decodeEnvelope(honestFrame), expecting: responder.peerID, binding: h) else {
            return XCTFail("the floor identity entity with its own signature was refused")
        }
        XCTAssertEqual(r.contentHash, responder.peerEntity.hash, "the candidate that satisfied the check is the one returned")
    }

    /// F160 item 6, end to end: a real initiator dials a raw responder whose first frame carries a
    /// decoy `system/peer`; the responder then answers `authenticate` with a response signed by its
    /// honest identity. The initiator verifies that response against the identity it RECORDED, so
    /// it completes only if it recorded the candidate that satisfied §4.7 — never a re-selection.
    func testF160Item6TheSessionRecordsTheVerifiedCandidate() async throws {
        let responderSeed = localSeed
        for i in 0..<10 {
            let listener = try Listener(port: 0)
            let port = listener.port
            let raw = Task.detached { () -> Bool in
                guard let s = await onBlockingThread({ listener.accept() }),
                      let ch = await onBlockingThread({ SessionChannel.respond(s, budget: ByteBudget()) }) else { return false }
                defer { ch.close() }
                let me = try Identity(seed: responderSeed)
                // F170: the decoy signs the proof for itself, so a peer that keeps the decoy
                // (lowest hash, or first seen) records it — and then discards the response below,
                // which is signed under the honest hash.
                let (bytes, _) = try Post29Draft2Tests.firstFrame(me, binding: ch.binding,
                                                                 extraFor: Post29Draft2Tests.signingDecoy(me))
                _ = ch.writeFrame(bytes)
                guard case let .frame(ab) = try await readFrameBounded(ch, "authenticate") else { return false }
                let aenv = try Wire.decodeEnvelope(ab)
                let rid = aenv.root.data.textAt("request_id") ?? ""
                _ = ch.writeFrame(try responseBytes(rid, status: 200, name: aenv.name, signer: me))
                _ = await onBlockingThread { ch.readFrame() }
                return true
            }
            let me = client, expect = local.peerID
            do {
                let c = try await bounded(5, "dial \(i)") { try await PeerClient.connect(to: port, expecting: expect, identity: me) }
                await c.connection.abort()
            } catch {
                XCTFail("F160.6: the initiator did not complete against a decoy-carrying first frame (trial \(i)): \(error)")
            }
            listener.close()
            _ = try? await bounded(5, "raw \(i)") { try await raw.value }
        }
    }

    // MARK: - F157 / F164 — admission's three causes, and nothing else

    func testF157AdmissionJudgesTargetsAndExcludeAndF164NotTheFirstSegment() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1)
        let cap = try token(to: client)
        let t = "system/type/system/peer"
        // F157: an `exclude` entry with an empty segment → 400 invalid_path; F164 pair: a pattern
        // exclude whose first segment is not a peer-id is admitted.
        assertAnswer(try await get(p, "f157-a", cap, targets([t], exclude: ["/a//secret"])), 400, "invalid_path", "F157: exclude /a//secret")
        assertAnswer(try await get(p, "f157-b", cap, targets([t], exclude: ["/*/secret"])), 200, nil, "F164: exclude /*/secret is admitted")
        // F157: an exclude with a control character, beside one with C1.
        assertAnswer(try await get(p, "f157-c", cap, targets([t], exclude: ["x\u{1}y"])), 400, "invalid_path", "F157: exclude with U+0001")
        assertAnswer(try await get(p, "f157-d", cap, targets([t], exclude: ["x\u{85}y"])), 200, nil, "exclude with U+0085 is admitted")
        // F157: a target canonicalizing to NEVER_MATCH, an exclude too.
        assertAnswer(try await get(p, "f157-e", cap, targets(["../x"])), 400, "invalid_path", "target ../x")
        assertAnswer(try await get(p, "f157-f", cap, targets([t], exclude: ["*/x"])), 400, "invalid_path", "exclude */x")
        // F164: `targets: ["//x"]` → 400; `targets: ["/not-a-peer-id/x"]` is answered BY SCOPE.
        assertAnswer(try await get(p, "f164-a", cap, targets(["//x"])), 400, "invalid_path", "targets //x")
        let notPeer = try await get(p, "f164-b", cap, targets(["/not-a-peer-id/x"]))
        XCTAssertNotEqual(notPeer.1, "invalid_path", "F164: a first segment that is not a peer-id is not admission's: \(notPeer)")
        assertAnswer(notPeer, 403, "capability_denied", "F164: answered by scope")
        // Unit form.
        let lp = local.peerID
        func adm(_ t: [String], _ e: [String] = []) -> Bool {
            Peer.resourceAdmissible(Capability.ResourceTarget(targets: t, exclude: e), localPeerID: lp)
        }
        XCTAssertFalse(adm(["a"], ["/a//secret"])); XCTAssertTrue(adm(["a"], ["/*/secret"]))
        XCTAssertFalse(adm(["//x"])); XCTAssertTrue(adm(["/not-a-peer-id/x"]))
        XCTAssertFalse(adm(["a/"], ["../x"])); XCTAssertTrue(adm(["a/"], ["b"]))
    }

    // MARK: - D-15 — the scheme is not a segment

    func testD15SchemeIsNotASegment() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1)
        let cap = try token(to: client)
        let lp = local.peerID, fp = foreign.peerID
        let rest = "system/type/system/peer"
        let plain = try await get(p, "d15-a", cap, targets(["/" + lp + "/" + rest]))
        let schemed = try await get(p, "d15-b", cap, targets(["entity://" + lp + "/" + rest]))
        assertAnswer(plain, 200, nil, "antecedent: /{local}/x")
        XCTAssertEqual(schemed.0, plain.0, "D-15: entity://{local}/x answers exactly as /{local}/x"); XCTAssertEqual(schemed.1, plain.1)
        let fPlain = try await get(p, "d15-c", cap, targets(["/" + fp + "/x"]))
        let fSchemed = try await get(p, "d15-d", cap, targets(["entity://" + fp + "/x"]))
        XCTAssertNotEqual(fSchemed.1, "invalid_path", "D-15: a foreign peer's entity:// form is admitted")
        XCTAssertEqual(fSchemed.0, fPlain.0, "D-15: entity://{foreign}/x answers exactly as /{foreign}/x"); XCTAssertEqual(fSchemed.1, fPlain.1)
        assertAnswer(try await get(p, "d15-e", cap, targets(["entity://" + lp + "//x"])), 400, "invalid_path", "entity://{local}//x")
        assertAnswer(try await get(p, "d15-f", cap, targets(["entity://" + fp + "//x"])), 400, "invalid_path", "entity://{foreign}//x")
        assertAnswer(try await get(p, "d15-g", cap, targets(["entity:///x"])), 400, "invalid_path", "entity:///x")
        let bare = try await get(p, "d15-h", cap, targets(["entity://"]))
        XCTAssertNotEqual(bare.1, "invalid_path", "D-15: `entity://` normalizes to `/` and is admitted, answered by scope: \(bare)")
        // The handler's own path test normalizes too (it is where the raw scheme was a segment).
        let hOK = await p.pathFlexOK("entity://" + lp + "/" + rest)
        let hBad = await p.pathFlexOK("entity://" + lp + "//x")
        XCTAssertTrue(hOK, "the handler admits entity://{local}/x")
        XCTAssertFalse(hBad, "the handler refuses entity://{local}//x")
        // canonicalize's first step is normalize.
        XCTAssertEqual(Capability.canonicalize("entity://" + fp + "/x", frame: lp), "/" + fp + "/x")
    }

    // MARK: - D-16 — control characters, one predicate

    func testD16PathRulesHoldIsTheOnePredicate() async throws {
        for bad in ["a\u{0}b", "a\u{1}b", "a\u{1F}b", "a\u{7F}b", "a\nb", "a\tb", "a//b", "//x"] {
            XCTAssertFalse(Capability.pathRulesHold(bad), "D-16 refuses \(bad.debugDescription)")
        }
        for good in ["a\u{85}b", "a b", "a\u{80}b", "a\u{9F}b", "é/ü", "a/b/", "", "/*/secret"] {
            XCTAssertTrue(Capability.pathRulesHold(good), "D-16 admits \(good.debugDescription)")
        }
        let lp = local.peerID
        XCTAssertFalse(Capability.validateAbsolutePath("/" + lp + "/a\u{1}b"), "validate_absolute_path calls path_rules_hold first")
        XCTAssertFalse(Capability.validateAbsolutePath("/" + lp + "/a\u{7F}b"))
        XCTAssertTrue(Capability.validateAbsolutePath("/" + lp + "/a b"))
        let p = try await Peer(seed: localSeed)
        let w1 = await p.pathFlexOK("d16/a\u{1}b"), w2 = await p.pathFlexOK("d16/a\u{7F}b")
        let w3 = await p.pathFlexOK("d16/a\u{85}b"), w4 = await p.pathFlexOK("d16/a b")
        XCTAssertFalse(w1, "the tree write refuses U+0001")
        XCTAssertFalse(w2, "the tree write refuses U+007F")
        XCTAssertTrue(w3, "the tree write admits U+0085"); XCTAssertTrue(w4, "the tree write admits SPACE")
    }

    func testD16ControlCharactersAreRefusedAtAdmissionEvenWhereScopeWouldDeny() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1)
        let wide = try token(to: client)
        assertAnswer(try await get(p, "d16-a", wide, targets(["a\u{1}b"])), 400, "invalid_path", "U+0001 in scope")
        assertAnswer(try await get(p, "d16-b", wide, targets(["a\u{7F}b"])), 400, "invalid_path", "U+007F in scope")
        assertAnswer(try await get(p, "d16-c", wide, targets(["a\u{85}b"])), 404, "not_found", "U+0085 admitted (unbound)")
        assertAnswer(try await get(p, "d16-d", wide, targets(["a b"])), 404, "not_found", "SPACE admitted (unbound)")
        // A child whose operations exclude `get`: the refused entry is still 400 (admission precedes
        // scope); the control entry is 403.
        let noGet = try token(to: client, operations: ["put"])
        assertAnswer(try await get(p, "d16-e", noGet, targets(["a\u{1}b"])), 400, "invalid_path", "U+0001 where scope would deny")
        assertAnswer(try await get(p, "d16-f", noGet, targets(["a\u{7F}b"])), 400, "invalid_path", "U+007F where scope would deny")
        assertAnswer(try await get(p, "d16-g", noGet, targets(["ab"])), 403, "capability_denied", "control: the same request, well-formed")
        // A tree write: refused with the control character, round-trips with C1 and SPACE.
        let v = try Model.make(type: "primitive/any", fields: [("d16", .text("v"))])
        for (path, ok) in [("d16/a\u{1}b", false), ("d16/a\u{7F}b", false), ("d16/a\u{85}b", true), ("d16/a b", true)] {
            let put = st(await p.dispatch(try raw(try treePut("d16-p-\(path)", cap: wide.0, target: path, entity: v), author: client,
                                                  inc: [wide.0] + wide.1), connID: 1, outbound: nil))
            if ok {
                assertAnswer(put, 200, nil, "put \(path.debugDescription)")
                assertAnswer(try await get(p, "d16-r-\(path)", wide, targets([path])), 200, nil, "round-trip \(path.debugDescription)")
            } else {
                assertAnswer(put, 400, "invalid_path", "put \(path.debugDescription)")
            }
        }
    }
}
