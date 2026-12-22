//! Ed25519 sign/verify (RFC 8032; V7 §1.4 / system/signature).
//!
//! Deterministic signing by construction (no RNG to sign) via `ed25519-dalek`.
//! A signature over an entity is the Ed25519 signature over the canonical-ECF
//! encoding of that entity (the same bytes content_hash consumes). A fixed seed
//! over a fixed message therefore produces a fixed 64-byte signature — what the
//! `signature.*` corpus vectors pin.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::cbor;
use crate::error::{CodecError, Result};
use crate::value::Value;

/// Sign the canonical-ECF encoding of `entity` with the 32-byte Ed25519 `seed`.
/// Returns the 64-byte signature.
pub fn sign_entity(seed: &[u8; 32], entity: &Value) -> [u8; 64] {
    let key = SigningKey::from_bytes(seed);
    let msg = cbor::encode(entity);
    key.sign(&msg).to_bytes()
}

/// Verify a 64-byte signature over the canonical-ECF encoding of `entity`
/// against a 32-byte Ed25519 public key.
pub fn verify_entity(public: &[u8; 32], entity: &Value, sig: &[u8; 64]) -> Result<()> {
    let vk = VerifyingKey::from_bytes(public).map_err(|_| CodecError::Malformed)?;
    let signature = Signature::from_bytes(sig);
    let msg = cbor::encode(entity);
    vk.verify(&msg, &signature)
        .map_err(|_| CodecError::NonCanonicalEcf)
}

/// Derive the 32-byte Ed25519 public key from a 32-byte seed.
pub fn public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Whether a 32-byte Edwards25519 encoding is CANONICAL (core §7.3): its `y` (the low
/// 255 bits, little-endian) is below p = 2²⁵⁵ − 19, and it is not `x = 0` with the sign
/// bit set (`x = 0` exactly when `y = ±1`).
fn canonical_point_encoding(enc: &[u8; 32]) -> bool {
    let mut y = *enc;
    let sign = y[31] >> 7;
    y[31] &= 0x7F;
    // y < p: p = 0x7FFF…FFED little-endian is [0xED, 0xFF × 30, 0x7F].
    let mut p = [0xFFu8; 32];
    p[0] = 0xED;
    p[31] = 0x7F;
    let mut below = false;
    for i in (0..32).rev() {
        if y[i] != p[i] {
            below = y[i] < p[i];
            break;
        }
    }
    if !below {
        return false;
    }
    if sign == 1 {
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut p_minus_one = p;
        p_minus_one[0] = 0xEC;
        if y == one || y == p_minus_one {
            return false;
        }
    }
    true
}

/// Ed25519 STRICT verification (core 0.8.4.11 §7.3 *Strict verification*): RFC 8032
/// §5.1.7 with exactly these refusals — `S ≥ L`; an encoding of `A` or `R` that is not
/// canonical or decodes to no point; `A` or `R` of small order (`[8]P` the identity);
/// and the cofactorless equation `[S]B = R + [k]A` failing. A mixed-order `A` is NOT
/// refused for its order. The set is exact, so it is run here in front of the library
/// rather than inherited from it: `ed25519-dalek`'s `verify` admits small-order points,
/// and its `verify_strict` admits a non-canonical `A` (it decodes `y ≥ p` by reduction).
/// `verify_strict` supplies the S-range check, the small-order tests and the cofactorless
/// equation (its computed `R` is compared to the signature's `R` BYTES, so a
/// non-canonical `R` cannot pass it either).
pub fn verify_ed25519_strict(public: &[u8], message: &[u8], sig: &[u8]) -> bool {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    let (Ok(a), Ok(sg)) = (<[u8; 32]>::try_from(public), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    let mut r = [0u8; 32];
    r.copy_from_slice(&sg[..32]);
    for enc in [&a, &r] {
        if !canonical_point_encoding(enc) {
            return false;
        }
        match CompressedEdwardsY(*enc).decompress() {
            Some(p) if !p.is_small_order() => {}
            _ => return false,
        }
    }
    let Ok(vk) = VerifyingKey::from_bytes(&a) else {
        return false;
    };
    vk.verify_strict(message, &Signature::from_bytes(&sg)).is_ok()
}

#[cfg(test)]
mod strict_tests {
    //! Core §7.3's exact refusal set, against the keystone corpora — every vector's
    //! verdict. A missing corpus FAILS (a skip is a failure).
    use super::verify_ed25519_strict;
    use crate::peer::json;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn corpus(name: &str) -> Vec<json::Json> {
        let path = format!(
            "{}/../shared/test-vectors/{name}/{name}-vectors.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{path} must be present"));
        match json::parse(&text).unwrap().get("vectors") {
            Some(json::Json::Array(v)) => v.clone(),
            _ => panic!("{name}: no vectors"),
        }
    }

    fn s<'a>(v: &'a json::Json, k: &str) -> &'a str {
        match v.get(k) {
            Some(json::Json::Str(x)) => x,
            other => panic!("{k}: {other:?}"),
        }
    }

    #[test]
    fn ed25519_strict_corpus_every_verdict() {
        let vectors = corpus("ed25519-strict");
        assert!(!vectors.is_empty());
        let mut wrong = Vec::new();
        for v in &vectors {
            let got = verify_ed25519_strict(
                &unhex(s(v, "public_key")),
                &unhex(s(v, "message")),
                &unhex(s(v, "signature")),
            );
            let want = s(v, "expect") == "accept";
            if got != want {
                wrong.push(s(v, "name").to_string());
            }
        }
        eprintln!("ed25519-strict: {}/{} verdicts as expected", vectors.len() - wrong.len(), vectors.len());
        assert!(wrong.is_empty(), "verdicts differ from the exact set: {wrong:?}");
    }

    /// This peer does not run Ed448 (it advertises `key_types: ["ed25519"]` only). §7.3:
    /// a key type whose verification a peer does not run is refused wherever it must
    /// verify. So every Ed448 vector — `accept` ones included — is refused by this
    /// peer's verifier, which is the refusal path the corpus checks here; the
    /// `accept` verdicts are not this peer's to give.
    #[test]
    fn ed448_strict_corpus_is_refused_whole() {
        let vectors = corpus("ed448-strict");
        assert!(!vectors.is_empty());
        for v in &vectors {
            let pk = unhex(s(v, "public_key"));
            assert_eq!(pk.len(), 57, "ed448 public keys are 57 bytes");
            assert!(
                !verify_ed25519_strict(&pk, &unhex(s(v, "message")), &unhex(s(v, "signature"))),
                "an Ed448 vector must not verify here: {}",
                s(v, "name")
            );
        }
        eprintln!("ed448-strict: {}/{} refused (key type not run)", vectors.len(), vectors.len());
    }
}
