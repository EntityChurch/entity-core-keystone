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
// Driven through `Peer.dispatch` (hello, then authenticate, on one connection id), so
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

    /// hello as `helloID`, then authenticate as `authID` signed with `signer`'s key.
    func handshake(signer: Identity, helloID: String, authID: String) async throws -> Outcome {
        let p = try await Peer(seed: Array(repeating: 0x90, count: 32))
        let connID = 7
        func status(_ r: BuiltEntity) -> (UInt64?, String?) {
            (r.entity.data.uintAt("status"), r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
        }
        let hello = try Model.make(type: "system/protocol/connect/hello", fields: [
            ("peer_id", .text(helloID)),
            ("nonce", .bytes([UInt8](repeating: 3, count: 32))),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("hash_formats", .array([.text("ecfv1-sha256")])),
            ("key_types", .array([.text("ed25519")])),
            ("timestamp", .uint(1)),
        ])
        let hx = try Wire.buildExecute(requestID: "ri-h", uri: "system/protocol/connect", operation: "hello", params: hello)
        let hr = await p.dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: hx)), connID: connID, outbound: nil)
        guard status(hr.response).0 == 200,
              let nonce = hr.response.entity.data.mapValue("result")?.mapValue("data")?.bytesAt("nonce") else {
            XCTFail("precondition: hello as \(helloID) answered \(String(describing: status(hr.response)))")
            return Outcome(status: nil, code: nil, stored: nil, boundAtCanonical: false)
        }
        let fields: [(String, CBORValue)] = [
            ("peer_id", .text(authID)), ("public_key", .bytes(signer.publicKey)),
            ("key_type", .text("ed25519")), ("nonce", .bytes(nonce)),
        ]
        let auth = try Model.make(type: "system/protocol/connect/authenticate", fields: fields)
        let ax = try Wire.buildExecute(requestID: "ri-a", uri: "system/protocol/connect", operation: "authenticate", params: auth)
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: ax, included: [
            try signer.signatureEntity(target: auth.hash), signer.peerEntity]))
        let ar = await p.dispatch(env, connID: connID, outbound: nil)
        let (st, code) = status(ar.response)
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
        let o = try await handshake(signer: me, helloID: me.peerID, authID: me.peerID)
        XCTAssertEqual(o.status, 200, "canonical handshake: \(o.code ?? "")")
        XCTAssertEqual(o.stored, me.peerID)
        XCTAssertFalse(o.boundAtCanonical, "a connection binds nothing in the tree")
    }

    // (1) INVERTED: a SHA-256-form authenticate peer_id for the presented key is refused
    // 400 unsupported_key_type, and the stored remote id is NOT rewritten.
    // PLANT I1: bind it (the 0.8.2.29 code — derive in the presented hash_type).
    func testSha256FormIsRefusedNotBound() async throws {
        let o = try await handshake(signer: me, helloID: me.peerID, authID: sha(me))
        XCTAssertEqual(o.status, 400, "SHA-256-form authenticate peer_id: \(o.code ?? "")")
        XCTAssertEqual(o.code, "unsupported_key_type")
        XCTAssertEqual(o.stored, me.peerID, "the stored remote id was rewritten — there is no canonicalize-on-acceptance")
        XCTAssertFalse(o.boundAtCanonical, "a refused authenticate bound the remote's system/peer")
    }

    // (2) attack row: a canonical peer_id for ANOTHER key is identity_mismatch; the other
    // key's SHA-256 form is not a peer-id and never reaches step 3.
    // PLANT I3: compare only the key-type, or accept any well-formed id.
    func testOtherKeyIsIdentityMismatch() async throws {
        let o = try await handshake(signer: me, helloID: other.peerID, authID: other.peerID)
        XCTAssertEqual(o.status, 401, "peer_id for another key")
        XCTAssertEqual(o.code, "identity_mismatch")
        let s = try await handshake(signer: me, helloID: me.peerID, authID: sha(other))
        XCTAssertEqual(s.status, 400, "SHA-256 form of another key")
        XCTAssertEqual(s.code, "unsupported_key_type")
    }

    // A peer_id that does not PARSE is STRUCTURE, §4.7 step 4 (R-f′, 0.8.3.14):
    // `400 invalid_request`, ahead of every §4.6 step. A parse failure is not a "form"
    // and not a mismatch. PLANT I6: let an unparseable peer_id reach step 3.
    func testUnparseablePeerIDIsStructure() async throws {
        let o = try await handshake(signer: me, helloID: me.peerID, authID: "0OIl-not-base58")
        XCTAssertEqual(o.status, 400)
        XCTAssertEqual(o.code, "invalid_request")
    }

    // (3) INVERTED: hello and authenticate ids are compared as STRINGS — one form per
    // identity. Hello naming another (canonical) identity mismatches even though the
    // authenticate binds. PLANT I5: skip the hello comparison.
    func testHelloAndAuthenticateCompareAsStrings() async throws {
        let o = try await handshake(signer: me, helloID: other.peerID, authID: me.peerID)
        XCTAssertEqual(o.status, 401, "hello as another identity")
        XCTAssertEqual(o.code, "identity_mismatch")
    }
}
