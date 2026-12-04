// BindingTests.swift — R-i of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13, as REVERSED by R-u of
// SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 (§1.5 one form per key_type, 0.8.3.21). §4.6 step 3
// derives and compares in the ONE form: a SHA-256-form peer_id for the presented key
// never reaches it — 400 unsupported_key_type at step 3's place — and 401
// identity_mismatch means only different key material. At 0.8.2.29–0.8.3.20 the SHA-256
// form BOUND and was canonicalized on acceptance; `testSha256FormBindsAndIsCanonicalized`
// and `testHelloAndAuthenticateCompareCanonically` asserted that and are INVERTED here
// (now `testSha256FormIsRefusedNotBound`, `testHelloAndAuthenticateCompareAsStrings`),
// and the SHA-256 arms of the two mismatch rows likewise.
//
// Driven through `Peer.dispatch` (authenticate on a session with a binding), so
// the STORED remote id — the half the wire cannot see — is asserted directly from the
// session. Each row names its PLANT.

import XCTest
import Foundation
import Crypto
@testable import EntityCoreProtocol

final class BindingTests: XCTestCase {

    let me = try! Identity(seed: Array(repeating: UInt8(0x91), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0x92), count: 32))

    func sha(_ id: Identity) -> String {
        PeerID(keyType: 0x01, hashType: 0x01, digest: Array(SHA256.hash(data: id.publicKey))).format()
    }

    struct Outcome { let status: UInt64?; let code: String?; let stored: String?; let boundAtCanonical: Bool }

    /// `authenticate` as `authID` carrying `signer`'s public key, its session proof naming
    /// `proofID` (default `authID`) and signed with `signer`'s key, on a session with a binding.
    func handshake(signer: Identity, authID: String, proofID: String? = nil) async throws -> Outcome {
        let p = try await Peer(seed: Array(repeating: 0x90, count: 32))
        let connID = 7
        let h = [UInt8](repeating: 0x5B, count: 32)
        await p.openSession(connID, binding: h, role: .responder)
        let params = try authenticateParams(signer, extra: [("peer_id", .text(authID))])
        let env = try Wire.decodeEnvelope(try authenticateEnvelope(signer, binding: h, params: params,
                                                                   proofPeerID: proofID ?? authID))
        let ar = await p.dispatch(env, connID: connID, outbound: nil)
        let st = ar.response.entity.data.uintAt("status")
        let code = ar.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code")
        let stored = await p.session(connID).remotePeerID
        let bound = await p.store.isBound(path: "/" + signer.peerID + "/system/peer/" + Hex.encode(signer.identityHash))
        return Outcome(status: st, code: code, stored: stored, boundAtCanonical: bound)
    }

    // Precondition: the SHA-256 spelling really is a different string, and it does not
    // bind (one form per identity).
    func testTheSpellingsDiffer() {
        XCTAssertNotEqual(sha(me), me.peerID)
        XCTAssertFalse(Capability.bindsPeerID(sha(me), publicKey: me.publicKey))
        XCTAssertTrue(Capability.bindsPeerID(me.peerID, publicKey: me.publicKey))
        XCTAssertFalse(Capability.bindsPeerID(other.peerID, publicKey: me.publicKey))
    }

    // Antecedent: the canonical handshake succeeds and keeps the presented (canonical) id
    // IN THE SESSION. It binds nothing in the tree (fix-up F3: connection-time state is
    // private; this row asserted the `/{remote}/system/peer/{hex}` binding until 2026-10-11).
    func testCanonicalHandshakeStillBinds() async throws {
        let o = try await handshake(signer: me, authID: me.peerID)
        XCTAssertEqual(o.status, 200, "canonical handshake: \(o.code ?? "")")
        XCTAssertEqual(o.stored, me.peerID)
        XCTAssertFalse(o.boundAtCanonical, "a connection binds nothing in the tree")
    }

    // (1) INVERTED: a SHA-256-form authenticate peer_id for the presented key is refused
    // 400 unsupported_key_type, and the stored remote id is NOT rewritten.
    // PLANT I1: bind it (the 0.8.2.29 code — derive in the presented hash_type).
    func testSha256FormIsRefusedNotBound() async throws {
        let o = try await handshake(signer: me, authID: sha(me))
        XCTAssertEqual(o.status, 400, "SHA-256-form authenticate peer_id: \(o.code ?? "")")
        XCTAssertEqual(o.code, "unsupported_key_type")
        XCTAssertNil(o.stored, "a refused authenticate recorded a remote id")
        XCTAssertFalse(o.boundAtCanonical, "a refused authenticate bound the remote's system/peer")
    }

    // (2) attack row: a canonical peer_id for ANOTHER key is identity_mismatch; the other
    // key's SHA-256 form is not a peer-id and never reaches step 3.
    // PLANT I3: compare only the key-type, or accept any well-formed id.
    func testOtherKeyIsIdentityMismatch() async throws {
        let o = try await handshake(signer: me, authID: other.peerID)
        XCTAssertEqual(o.status, 401, "peer_id for another key")
        XCTAssertEqual(o.code, "identity_mismatch")
        let s = try await handshake(signer: me, authID: sha(other))
        XCTAssertEqual(s.status, 400, "SHA-256 form of another key")
        XCTAssertEqual(s.code, "unsupported_key_type")
    }

    // A peer_id that does not PARSE is STRUCTURE, §4.7 step 4 (R-f′, 0.8.3.14):
    // `400 invalid_request`, ahead of every §4.6 step. A parse failure is not a "form"
    // and not a mismatch. PLANT I6: let an unparseable peer_id reach step 3.
    func testUnparseablePeerIDIsStructure() async throws {
        let o = try await handshake(signer: me, authID: "0OIl-not-base58")
        XCTAssertEqual(o.status, 400)
        XCTAssertEqual(o.code, "invalid_request")
    }

    // (3) REPLACED (0.8.3.26 — there is no `hello` request): §4.6 step 1, the session
    // binding — a proof whose `peer_id` is not `authenticate.peer_id` is 401
    // authentication_failed, even signed by the authenticating key.
    // PLANT I5: skip the proof's peer_id comparison.
    func testProofForAnotherPeerIDIsAuthenticationFailed() async throws {
        let o = try await handshake(signer: me, authID: me.peerID, proofID: other.peerID)
        XCTAssertEqual(o.status, 401, "a proof naming another identity")
        XCTAssertEqual(o.code, "authentication_failed")
    }
}
