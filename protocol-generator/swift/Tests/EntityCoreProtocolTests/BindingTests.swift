// BindingTests.swift — R-i of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13: §4.6 step 3 tests the
// BINDING, not the FORM (0.8.2.29; CONFORMANCE-MATRIX fn ¹⁴(c)). A well-formed
// non-canonical peer_id that decodes to the presented key binds and is CANONICALIZED ON
// ACCEPTANCE; `401 identity_mismatch` is for different key material only; hello and
// authenticate ids are compared canonically.
//
// Driven through `Peer.dispatch` (hello, then authenticate, on one connection id), so
// the STORED remote id — the half the wire cannot see — is asserted directly from the
// session. Each row names its PLANT.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class BindingTests: XCTestCase {

    let me = try! Identity(seed: Array(repeating: UInt8(0x91), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0x92), count: 32))

    func sha(_ id: Identity) -> String { Capability.sha256FormPeerID(publicKey: id.publicKey) }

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

    // Precondition: the SHA-256 spelling really is a different string.
    func testTheSpellingsDiffer() {
        XCTAssertNotEqual(sha(me), me.peerID)
        XCTAssertEqual(Capability.bindsPeerID(sha(me), publicKey: me.publicKey), me.peerID)
        XCTAssertNil(Capability.bindsPeerID(sha(other), publicKey: me.publicKey))
    }

    // Antecedent: the canonical handshake still succeeds and stores the canonical id.
    func testCanonicalHandshakeStillBinds() async throws {
        let o = try await handshake(signer: me, helloID: me.peerID, authID: me.peerID)
        XCTAssertEqual(o.status, 200, "canonical handshake: \(o.code ?? "")")
        XCTAssertEqual(o.stored, me.peerID)
    }

    // (1) a SHA-256-form peer_id for the presented key BINDS, and the stored remote id
    // (and the path its system/peer is bound at) is CANONICAL.
    // PLANT I1: compare the presented string to the canonical derivation (pre-fix code).
    // PLANT I2: store the PRESENTED spelling (`session.remotePeerID = peerIDClaim`).
    func testSha256FormBindsAndIsCanonicalized() async throws {
        let o = try await handshake(signer: me, helloID: sha(me), authID: sha(me))
        XCTAssertEqual(o.status, 200, "SHA-256-form peer_id for the presented key refused: \(o.code ?? "")")
        XCTAssertEqual(o.stored, me.peerID, "stored remote id is not canonical — canonicalize on acceptance")
        XCTAssertTrue(o.boundAtCanonical, "the remote's system/peer is not bound under its CANONICAL peer_id")
    }

    // (2) attack row / antecedent: a peer_id for ANOTHER key, in either form, is
    // identity_mismatch. PLANT I3: compare only the key-type, or accept any well-formed id.
    func testOtherKeyIsIdentityMismatch() async throws {
        for id in [other.peerID, sha(other)] {
            let o = try await handshake(signer: me, helloID: id, authID: id)
            XCTAssertEqual(o.status, 401, "peer_id \(id) for another key")
            XCTAssertEqual(o.code, "identity_mismatch", "peer_id \(id) for another key")
        }
    }

    // A peer_id that does not PARSE is STRUCTURE, §4.7 step 4 (R-f′, 0.8.3.14):
    // `400 invalid_request`, ahead of every §4.6 step. A parse failure is not a "form"
    // and not a mismatch. (Until R-f′ this row pinned 401 identity_mismatch; §4.7 now
    // lists "a `peer_id` that does not decode as a peer-id" among the structure members.)
    // PLANT I6: let an unparseable peer_id reach step 3 (401 identity_mismatch).
    func testUnparseablePeerIDIsStructure() async throws {
        let o = try await handshake(signer: me, helloID: me.peerID, authID: "0OIl-not-base58")
        XCTAssertEqual(o.status, 400)
        XCTAssertEqual(o.code, "invalid_request")
    }

    // (3) hello canonical, authenticate SHA-256 form, same key → one identity; and the
    // reverse. PLANT I4: compare the hello and authenticate ids as strings.
    func testHelloAndAuthenticateCompareCanonically() async throws {
        let a = try await handshake(signer: me, helloID: me.peerID, authID: sha(me))
        XCTAssertEqual(a.status, 200, "hello canonical + authenticate SHA-256 form: \(a.code ?? "")")
        let b = try await handshake(signer: me, helloID: sha(me), authID: me.peerID)
        XCTAssertEqual(b.status, 200, "hello SHA-256 form + authenticate canonical: \(b.code ?? "")")
        XCTAssertEqual(b.stored, me.peerID)
    }

    // (3′) antecedent: a hello naming a DIFFERENT identity still mismatches, in either
    // form. PLANT I5: skip the hello comparison.
    func testHelloForAnotherKeyMismatches() async throws {
        for id in [other.peerID, sha(other)] {
            let o = try await handshake(signer: me, helloID: id, authID: me.peerID)
            XCTAssertEqual(o.status, 401, "hello as \(id)")
            XCTAssertEqual(o.code, "identity_mismatch", "hello as \(id)")
        }
    }
}
