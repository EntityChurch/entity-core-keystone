// PeerIDOfTests.swift — R-b of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13: `peer_id_of` (§7.4,
// 0.8.3.1). A `system/peer`'s peer_id is DERIVED from `(public_key, key_type)` through
// the table this peer verifies with — `{"ed25519" → 0x01}` — and any other key_type has
// none: a root check denies, ingestion does not bind.
//
// The discriminating fixture carries a REAL Ed25519 key under `key_type: "ed448"`: every
// signature over it still verifies (the key IS an Ed25519 key), so the only thing that can
// refuse it is the key_type rule. The proposal's other discriminator — a non-Ed25519
// signer whose signature is bound and found at one path — is NOT APPLICABLE: this peer
// verifies Ed25519 only, so there is no non-Ed25519 signature to bind. Stated, not faked.
//
// Each refusal row is paired with the same input under "ed25519". Where that antecedent
// is the LOCAL key it is byte-identical to the local identity entity and short-circuits
// on the identity hash, so the foreign-key pair is the one that runs `peerIDOf` in both
// arms.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class PeerIDOfTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x71), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x71), count: 32))
    let foreign = try! Identity(seed: Array(repeating: UInt8(0x72), count: 32))

    func peerEntity(_ pk: [UInt8], _ keyType: String) -> BuiltEntity {
        try! Model.make(type: "system/peer", fields: [("public_key", .bytes(pk)), ("key_type", .text(keyType))])
    }

    /// A signature by `key`'s seed over `target`, attributed to `signer` (an entity hash).
    func sign(_ key: Identity, _ target: [UInt8], as signer: BuiltEntity) throws -> BuiltEntity {
        try Model.make(type: "system/signature", fields: [
            ("target", .bytes(target)), ("signer", .bytes(signer.hash)),
            ("signature", .bytes(try key.sign(contentHash: target))),
        ])
    }

    /// A root capability granted by `granter` (signed with `key`) to the local identity.
    func chain(_ key: Identity, granter: BuiltEntity) throws -> (Entity, [HashKey: Entity]) {
        let tok = try Model.make(type: "system/capability/token", data: .textMap([
            ("granter", .bytes(granter.hash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array([SeedGrant(handlers: ["system/tree"], resources: ["app/*"], operations: ["get"]).toValue()])),
            ("created_at", .uint(1)),
        ]))
        var inc: [HashKey: Entity] = [:]
        for e in [tok, granter, try sign(key, tok.hash, as: granter), local.peerEntity] { inc[HashKey(e.hash)] = e.entity }
        return (tok.entity, inc)
    }

    func verify(_ peer: Peer, _ cap: Entity, _ inc: [HashKey: Entity], root: String? = nil) -> Verdict {
        Capability.verifyChain(cap, included: inc, localPeerID: local.peerID, now: 2,
                               resolve: { inc[HashKey($0)] },
                               granterPeerID: { peer.granterPeerIDFrom($0, snapshot: inc) }, rootPeerID: root)
    }

    // PLANT (the rule): `peerIDOf` ignores key_type. Reddens every refusal row below.
    func testPeerIDOfUsesTheKeyTypeTable() {
        XCTAssertEqual(Capability.peerIDOf(peerEntity(foreign.publicKey, "ed25519").entity), foreign.peerID)
        XCTAssertNil(Capability.peerIDOf(peerEntity(foreign.publicKey, "ed448").entity))
        let noKeyType = try! Model.make(type: "system/peer", fields: [("public_key", .bytes(foreign.publicKey))])
        XCTAssertNil(Capability.peerIDOf(noKeyType.entity), "an ABSENT key_type has no peer_id")
    }

    // (a) the LOCAL key under an unsupported key_type is not the local root.
    // PLANT: revert `granterPeerIDFrom` to deriving Ed25519 from public_key alone.
    func testUnsupportedKeyTypeLocalRootDenies() async throws {
        let peer = try await Peer(seed: seed)
        let (ok, okInc) = try chain(local, granter: peerEntity(local.publicKey, "ed25519"))
        XCTAssertEqual(verify(peer, ok, okInc), .allow, "ANTECEDENT: an ed25519 root carrying the local key")
        let (cap, inc) = try chain(local, granter: peerEntity(local.publicKey, "ed448"))
        XCTAssertNotEqual(verify(peer, cap, inc), .allow,
                          "a root whose system/peer says ed448 verified as the local root — derived without key_type")
    }

    // The same pair with a FOREIGN root (the §1.4 target-minted frame), where both arms
    // run peerIDOf. PLANT: as above.
    func testUnsupportedKeyTypeForeignRootDenies() async throws {
        let peer = try await Peer(seed: seed)
        let (ok, okInc) = try chain(foreign, granter: peerEntity(foreign.publicKey, "ed25519"))
        XCTAssertEqual(verify(peer, ok, okInc, root: foreign.peerID), .allow, "ANTECEDENT: ed25519 foreign root")
        let (cap, inc) = try chain(foreign, granter: peerEntity(foreign.publicKey, "ed448"))
        XCTAssertNotEqual(verify(peer, cap, inc, root: foreign.peerID), .allow)
    }

    // The granter frame dispatch reads (`granterFrame(of:view:)`, rev-11 M1 round D8: resolved
    // through the REQUEST'S VIEW, not the content store; `nil` is a refusal at dispatch).
    // PLANT: revert `granterPeerIDFrom` to deriving from public_key alone.
    func testStoreGranterPeerIDUsesKeyType() async throws {
        let peer = try await Peer(seed: seed)
        func capFrom(_ g: BuiltEntity) throws -> Entity {
            try Model.make(type: "system/capability/token", fields: [("granter", .bytes(g.hash))]).entity
        }
        let ed25519 = peerEntity(foreign.publicKey, "ed25519"), ed448 = peerEntity(foreign.publicKey, "ed448")
        let view = [HashKey(ed25519.hash): ed25519.entity, HashKey(ed448.hash): ed448.entity]
        let a = await peer.granterFrame(of: try capFrom(ed25519), view: view)
        XCTAssertEqual(a, foreign.peerID, "ANTECEDENT")
        let b = await peer.granterFrame(of: try capFrom(ed448), view: view)
        XCTAssertNil(b, "an ed448 granter resolved to a peer_id")
    }

    // §5.5 M6: the local peer must be a quorum member — the local key filed under ed448
    // is not the local peer. Antecedent: the same quorum with the ed25519 entity.
    // PLANT: as testPeerIDOfUsesTheKeyTypeTable.
    func testUnsupportedKeyTypeIsNotTheLocalQuorumMember() async throws {
        func quorum(_ me: BuiltEntity) throws -> Verdict {
            let fe = foreign.peerEntity
            let tok = try Model.make(type: "system/capability/token", fields: [
                ("granter", .textMap([("signers", .array([.bytes(me.hash), .bytes(fe.hash)])), ("threshold", .uint(2))])),   // landed shape
                ("grantee", .bytes(local.identityHash)), ("grants", .array([readableAnyGrant])),
            ])
            var inc: [HashKey: Entity] = [:]
            for e in [tok, me, fe, local.peerEntity, try sign(local, tok.hash, as: me), try sign(foreign, tok.hash, as: fe)] {
                inc[HashKey(e.hash)] = e.entity
            }
            return Capability.verifyChain(tok.entity, included: inc, localPeerID: local.peerID, now: 0,
                                          resolve: { inc[HashKey($0)] }, granterPeerID: { _ in nil })
        }
        XCTAssertEqual(try quorum(peerEntity(local.publicKey, "ed25519")), .allow, "ANTECEDENT")
        XCTAssertNotEqual(try quorum(peerEntity(local.publicKey, "ed448")), .allow)
    }

    // (b) a signature a handler keeps for later (§6.5's surviving bullet, `persistAuthority`) is
    // stored under its signer's peer_id; antecedent first. post-0.8.3.30 C DRAFT 2 §2 item 3:
    // carrying persists nothing, so the one path that stores a received signature is the
    // handler that stores authority for later. BEFORE (rev-11 D8 → 2026-10-25): driven through
    // `bindCarriedSignatures` (tree:put's carried-signature binding, deleted).
    func ingest(_ keyType: String, key: Identity) async throws -> Bool {
        let peer = try await Peer(seed: seed)
        let signer = peerEntity(key.publicKey, keyType)
        let link = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(signer.hash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array([])), ("created_at", .uint(1)),
        ])
        let sig = try sign(key, link.hash, as: signer)
        await peer.persistAuthorityOwned(link.entity, view: [HashKey(signer.hash): signer.entity, HashKey(sig.hash): sig.entity])
        return await peer.store.isBound(path: "/" + key.peerID + "/system/signature/" + Hex.encode(link.hash))
    }

    // PLANT: `Store.signaturePointer` derives the pointer's peer_id from public_key alone.
    func testUnsupportedKeyTypeSignerIsNotBound() async throws {
        let bound25519 = try await ingest("ed25519", key: foreign)
        XCTAssertTrue(bound25519, "ANTECEDENT: an ed25519 signer's signature is kept under its peer_id")
        let bound448 = try await ingest("ed448", key: foreign)
        XCTAssertFalse(bound448, "an ed448 signer's signature was kept — a signer with no peer_id here has no pointer")
        XCTAssertNil(Store.signaturePointer(signer: peerEntity(foreign.publicKey, "ed448").entity, target: [0x00, 0x01]))
    }

    // §1.4's grantee clause: a target-minted credential relaxes Dimension 4 only when its
    // LEAF grantee is the local peer. The local key under ed448 is not. Antecedent is
    // PD2Tests.testSingleSigTargetMintedCredentialDoesRelax's shape.
    // PLANT: as testPeerIDOfUsesTheKeyTypeTable.
    func testUnsupportedKeyTypeGranteeRelaxesNothing() throws {
        func relax(_ grantee: BuiltEntity) throws -> Capability.Scope? {
            let cap = try Model.make(type: "system/capability/token", fields: [
                ("granter", .bytes(foreign.identityHash)), ("grantee", .bytes(grantee.hash)), ("grants", .array([readableAnyGrant])),
            ])
            var inc: [HashKey: Entity] = [:]
            for e in [cap, grantee, foreign.peerEntity, local.peerEntity, try foreign.signatureEntity(target: cap.hash)] {
                inc[HashKey(e.hash)] = e.entity
            }
            return Capability.targetMintedPeersRelaxation(
                cap.entity, included: inc, localPeerID: local.peerID, targetPeerID: foreign.peerID, now: 0,
                resolve: { inc[HashKey($0)] },
                granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap(Capability.peerIDOf) },
                isRevoked: { _ in false })
        }
        XCTAssertNotNil(try relax(local.peerEntity), "ANTECEDENT: the ed25519 local grantee relaxes")
        XCTAssertNil(try relax(peerEntity(local.publicKey, "ed448")))
    }
}
