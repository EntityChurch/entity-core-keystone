//! Session surface of the Entity Codec C-ABI — §4.7, **DRAFT** (targets ABI 1.3).
//!
//! Suite: `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256`.
//!
//! Derived from: Noise Protocol Framework rev 34 (§5 CipherState / SymmetricState /
//! HandshakeState, §11.3 Rekey, §12.3 ChaChaPoly nonce), `noise_hfs.md` rev 1 (the `e1` /
//! `ekem1` tokens), the keystone pinning in `ENTITY-CODEC-C-ABI-V1.md` §4.7 (`e1` →
//! EncryptAndHash(ek), which with no key is MixHash(ek); `ekem1` → EncryptAndHash(ct) THEN
//! MixKey(ss)), and the core proposal post-0.8.3.25 rev 4 S-1 (transport record format;
//! rekey is SIGNALLED: sealing a REKEY (0x03) runs Rekey() on the send state right after
//! encrypting it, opening one runs Rekey() on the receive state after decrypting it; the
//! nonce continues; a key protects at most 2^16 messages, the last of which is a REKEY;
//! a CLOSE ends its direction). There is no automatic and no bare Rekey().
//!
//! The prototypes are exactly those of `spec/entitycore_session_draft.h`. The two
//! `EC_TEST_SEEDS` symbols are compiled only with the `test-seeds` cargo feature.
//!
//! Message layout:
//! ```text
//!   M1 = e.pub (32) ‖ ek (1184)                                     = 1216
//!   M2 = e.pub (32) ‖ ENC(ct 1088) + tag (1104) ‖ ENC(empty) tag (16) = 1152
//! ```

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use ml_kem::array::Array;
use ml_kem::{Decapsulate, KeyExport};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::{EC_DECODE_ERROR, EC_ENCODE_ERROR, EC_INTERNAL_ERROR, EC_INVALID_ARGUMENT, EC_OK,
            EC_OUT_OF_SPACE};

// ───────────────────────────── constants (header) ─────────────────────────────

pub const EC_SESSION_FAILED: i32 = -10;
pub const EC_SESSION_INITIATOR: i32 = 1;
pub const EC_SESSION_RESPONDER: i32 = 2;
pub const EC_SESSION_SEND: i32 = 1;
pub const EC_SESSION_RECV: i32 = 2;

pub const EC_SESSION_SUITE: &str = "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256";
pub const EC_SESSION_M1_LEN: usize = 1216;
pub const EC_SESSION_M2_LEN: usize = 1152;
pub const EC_SESSION_HASH_LEN: usize = 32;
pub const EC_SESSION_MAX_CT: usize = 65535;
pub const EC_SESSION_TAG_LEN: usize = 16;
/// Per key, the last of which must be a REKEY (§4.7, rev 4).
pub const EC_SESSION_KEY_MAX_MESSAGES: u64 = 65536;

pub const EC_SESSION_DATA: u8 = 1;
pub const EC_SESSION_CLOSE: u8 = 2;
pub const EC_SESSION_REKEY: u8 = 3;

const DHLEN: usize = 32;
const EK_LEN: usize = 1184; // ML-KEM-768 encapsulation key
const CT_LEN: usize = 1088; // ML-KEM-768 ciphertext
const EK_T_LEN: usize = 1152; // 384·k, the ByteEncode12'd t̂ part of ek (k = 3)
const Q: u16 = 3329;

// ───────────────────────────── Noise primitives ─────────────────────────────

type HmacSha256 = Hmac<Sha256>;

fn hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    // HMAC accepts keys of any length; new_from_slice cannot fail for HMAC.
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    Zeroizing::new(m.finalize().into_bytes().into())
}

/// Noise §4.3 HKDF(chaining_key, input_key_material, 2).
fn hkdf2(ck: &[u8; 32], ikm: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let temp_key = hmac(ck, &[ikm]);
    let o1 = hmac(&*temp_key, &[&[0x01]]);
    let o2 = hmac(&*temp_key, &[&*o1, &[0x02]]);
    (o1, o2)
}

/// ChaChaPoly nonce (Noise §12.3): 32 bits of zeros ‖ little-endian 64-bit n.
fn nonce(n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..].copy_from_slice(&n.to_le_bytes());
    out
}

fn aead_encrypt(k: &[u8; 32], n: u64, ad: &[u8], pt: &[u8]) -> Vec<u8> {
    let c = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(k));
    c.encrypt(chacha20poly1305::Nonce::from_slice(&nonce(n)), Payload { msg: pt, aad: ad })
        .expect("ChaCha20-Poly1305 encryption does not fail for in-range lengths")
}

fn aead_decrypt(k: &[u8; 32], n: u64, ad: &[u8], ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let c = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(k));
    c.decrypt(chacha20poly1305::Nonce::from_slice(&nonce(n)), Payload { msg: ct, aad: ad }).ok().map(Zeroizing::new)
}

/// Noise §4.2 default REKEY(k): first 32 bytes of ENCRYPT(k, 2^64−1, zerolen, zeros32).
fn rekey_key(k: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut ct = aead_encrypt(k, u64::MAX, &[], &[0u8; 32]);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&ct[..32]);
    ct.zeroize();
    out
}

/// Noise §5.1 CipherState. `k == None` is Noise's `empty`.
struct CipherState {
    k: Option<Zeroizing<[u8; 32]>>,
    n: u64,
}

impl CipherState {
    fn empty() -> Self {
        CipherState { k: None, n: 0 }
    }
    fn with_key(k: Zeroizing<[u8; 32]>) -> Self {
        CipherState { k: Some(k), n: 0 }
    }
    /// EncryptWithAd. Fails only on nonce exhaustion (n == 2^64−1 is reserved, §5.1).
    fn encrypt_with_ad(&mut self, ad: &[u8], pt: &[u8]) -> Option<Vec<u8>> {
        match &self.k {
            None => Some(pt.to_vec()),
            Some(k) => {
                if self.n == u64::MAX {
                    return None;
                }
                let ct = aead_encrypt(k, self.n, ad, pt);
                self.n += 1;
                Some(ct)
            }
        }
    }
    /// DecryptWithAd. On authentication failure n is not incremented (§5.1).
    fn decrypt_with_ad(&mut self, ad: &[u8], ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        match &self.k {
            None => Some(Zeroizing::new(ct.to_vec())),
            Some(k) => {
                if self.n == u64::MAX {
                    return None;
                }
                let pt = aead_decrypt(k, self.n, ad, ct)?;
                self.n += 1;
                Some(pt)
            }
        }
    }
}

/// Noise §5.2 SymmetricState.
struct SymmetricState {
    cs: CipherState,
    ck: Zeroizing<[u8; 32]>,
    h: [u8; 32],
}

impl SymmetricState {
    fn initialize(protocol_name: &[u8]) -> Self {
        let mut h = [0u8; 32];
        if protocol_name.len() <= 32 {
            h[..protocol_name.len()].copy_from_slice(protocol_name);
        } else {
            h = hash(&[protocol_name]);
        }
        SymmetricState { cs: CipherState::empty(), ck: Zeroizing::new(h), h }
    }
    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, temp_k) = hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.cs = CipherState::with_key(temp_k);
    }
    fn mix_hash(&mut self, data: &[u8]) {
        self.h = hash(&[&self.h, data]);
    }
    fn encrypt_and_hash(&mut self, pt: &[u8]) -> Option<Vec<u8>> {
        let h = self.h;
        let ct = self.cs.encrypt_with_ad(&h, pt)?;
        self.mix_hash(&ct);
        Some(ct)
    }
    fn decrypt_and_hash(&mut self, ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let h = self.h;
        let pt = self.cs.decrypt_with_ad(&h, ct)?;
        self.mix_hash(ct);
        Some(pt)
    }
    fn split(&self) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        hkdf2(&self.ck, &[])
    }
}

/// FIPS 203 §7.2 modulus check: ByteEncode12(ByteDecode12(ek[0:384k])) == ek[0:384k], i.e.
/// every 12-bit coefficient is < q. Applied here explicitly AND by ml-kem 0.3.2's
/// `EncapsulationKey::new` (verified in its source) — this copy keeps the MUST independent
/// of a future crate re-pin.
fn ek_modulus_ok(ek: &[u8]) -> bool {
    if ek.len() != EK_LEN {
        return false;
    }
    ek[..EK_T_LEN].chunks_exact(3).all(|b| {
        let c0 = (b[0] as u16) | (((b[1] & 0x0F) as u16) << 8);
        let c1 = ((b[1] >> 4) as u16) | ((b[2] as u16) << 4);
        c0 < Q && c1 < Q
    })
}

// ───────────────────────────── the session ─────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    /// Initiator, M1 not yet written.
    InitStart,
    /// Initiator, M1 written, awaiting M2.
    InitAwaitM2,
    /// Responder, awaiting M1.
    RespAwaitM1,
    /// Responder, M1 read and every check passed; M2 ready to write.
    RespWriteM2,
    Established,
    /// Terminal: only `ec_session_free` is meaningful.
    Dead,
}

/// One transport direction: a CipherState whose `n` is also the carried-message count
/// (it continues across Rekey()), the number of messages the CURRENT key has protected,
/// and whether a CLOSE has ended the direction.
struct Transport {
    cs: CipherState,
    uses: u64,
    closed: bool,
}

impl Transport {
    fn new(k: Zeroizing<[u8; 32]>) -> Self {
        Transport { cs: CipherState::with_key(k), uses: 0, closed: false }
    }
    fn key(&self) -> &[u8; 32] {
        self.cs.k.as_ref().expect("transport cipher states always have a key")
    }
    /// A key's 2^16-th message — the last it may protect — must be a REKEY.
    fn at_key_limit(&self) -> bool {
        self.uses == EC_SESSION_KEY_MAX_MESSAGES - 1
    }
    /// One message of type `ty` was carried: advance the nonce and the key's use count,
    /// then apply what the type means for this direction (Rekey() for REKEY, end for CLOSE).
    fn commit(&mut self, ty: u8) {
        self.cs.n += 1;
        self.uses += 1;
        match ty {
            EC_SESSION_REKEY => {
                // Noise §11.3: k <- REKEY(k); n is NOT reset.
                let k = rekey_key(self.key());
                self.cs.k = Some(k);
                self.uses = 0;
            }
            EC_SESSION_CLOSE => self.closed = true,
            _ => {}
        }
    }
}

pub struct Session {
    initiator: bool,
    phase: Phase,
    ss: SymmetricState,
    e: StaticSecret,
    // initiator: the ML-KEM decapsulation key (zeroized on drop by ml-kem's `zeroize`).
    dk: Option<ml_kem::DecapsulationKey768>,
    // responder: encapsulation randomness m, and what read M1 precomputed for write M2.
    coins: Zeroizing<[u8; 32]>,
    re: Option<[u8; 32]>,
    dh_ee: Zeroizing<[u8; 32]>,
    kem_ct: Option<Vec<u8>>,
    kem_ss: Zeroizing<[u8; 32]>,
    send: Option<Transport>,
    recv: Option<Transport>,
    hs_hash: [u8; 32],
    #[cfg(feature = "test-seeds")]
    split_keys: Option<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)>,
    #[cfg(feature = "test-seeds")]
    h_after_m1: [u8; 32],
}

/// Session-level failure. `Dead` is terminal for the handle.
#[derive(Debug, PartialEq, Eq)]
pub enum SessErr {
    InvalidArgument,
    OutOfSpace(usize),
    Failed,
    Internal,
}

impl SessErr {
    fn code(&self) -> i32 {
        match self {
            SessErr::InvalidArgument => EC_INVALID_ARGUMENT,
            SessErr::OutOfSpace(_) => EC_OUT_OF_SPACE,
            SessErr::Failed => EC_SESSION_FAILED,
            SessErr::Internal => EC_INTERNAL_ERROR,
        }
    }
}

impl Session {
    /// Shared constructor: the seeded path and the CSPRNG path are the same code; the
    /// only difference is where the 32/64/32 bytes come from.
    fn build(initiator: bool, prologue: &[u8], x25519_priv: &[u8; 32], mlkem_seed: Option<&[u8; 64]>,
             coins: Option<&[u8; 32]>) -> Session {
        let mut ss = SymmetricState::initialize(EC_SESSION_SUITE.as_bytes());
        ss.mix_hash(prologue);
        // NN has no pre-messages.
        let dk = mlkem_seed.map(|s| {
            let seed: ml_kem::Seed = Array::from(*s);
            ml_kem::DecapsulationKey768::from_seed(seed)
        });
        Session {
            initiator,
            phase: if initiator { Phase::InitStart } else { Phase::RespAwaitM1 },
            ss,
            e: StaticSecret::from(*x25519_priv),
            dk,
            coins: Zeroizing::new(coins.copied().unwrap_or([0u8; 32])),
            re: None,
            dh_ee: Zeroizing::new([0u8; 32]),
            kem_ct: None,
            kem_ss: Zeroizing::new([0u8; 32]),
            send: None,
            recv: None,
            hs_hash: [0u8; 32],
            #[cfg(feature = "test-seeds")]
            split_keys: None,
            #[cfg(feature = "test-seeds")]
            h_after_m1: [0u8; 32],
        }
    }

    pub fn new_random(initiator: bool, prologue: &[u8]) -> Result<Session, SessErr> {
        let mut x = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut *x).map_err(|_| SessErr::Internal)?;
        if initiator {
            let mut seed = Zeroizing::new([0u8; 64]);
            OsRng.try_fill_bytes(&mut *seed).map_err(|_| SessErr::Internal)?;
            Ok(Session::build(true, prologue, &x, Some(&seed), None))
        } else {
            let mut m = Zeroizing::new([0u8; 32]);
            OsRng.try_fill_bytes(&mut *m).map_err(|_| SessErr::Internal)?;
            Ok(Session::build(false, prologue, &x, None, Some(&m)))
        }
    }

    pub fn new_seeded(initiator: bool, prologue: &[u8], x25519_priv: &[u8; 32], mlkem_seed: &[u8; 64],
                      coins: &[u8; 32]) -> Session {
        if initiator {
            Session::build(true, prologue, x25519_priv, Some(mlkem_seed), None)
        } else {
            Session::build(false, prologue, x25519_priv, None, Some(coins))
        }
    }

    fn die(&mut self) -> SessErr {
        self.phase = Phase::Dead;
        // Drop every secret now rather than at free.
        self.dk = None;
        self.coins.zeroize();
        self.dh_ee.zeroize();
        self.kem_ss.zeroize();
        self.kem_ct = None;
        self.send = None;
        self.recv = None;
        self.ss.ck.zeroize();
        self.ss.cs = CipherState::empty();
        #[cfg(feature = "test-seeds")]
        {
            self.split_keys = None;
        }
        SessErr::Failed
    }

    fn finish(&mut self) {
        let (k1, k2) = self.ss.split();
        #[cfg(feature = "test-seeds")]
        {
            self.split_keys = Some((Zeroizing::new(*k1), Zeroizing::new(*k2)));
        }
        let (c1, c2) = (Transport::new(k1), Transport::new(k2));
        if self.initiator {
            self.send = Some(c1);
            self.recv = Some(c2);
        } else {
            self.send = Some(c2);
            self.recv = Some(c1);
        }
        self.hs_hash = self.ss.h;
        // The handshake's symmetric state is spent.
        self.ss.ck.zeroize();
        self.ss.cs = CipherState::empty();
        self.dk = None;
        self.coins.zeroize();
        self.dh_ee.zeroize();
        self.kem_ss.zeroize();
        self.kem_ct = None;
        self.phase = Phase::Established;
    }

    pub fn is_established(&self) -> bool {
        self.phase == Phase::Established
    }

    pub fn is_dead(&self) -> bool {
        self.phase == Phase::Dead
    }

    /// The required output length of the next handshake message, or an error if no
    /// handshake message is due from this side.
    fn handshake_out_len(&self) -> Result<usize, SessErr> {
        match self.phase {
            Phase::InitStart => Ok(EC_SESSION_M1_LEN),
            Phase::RespWriteM2 => Ok(EC_SESSION_M2_LEN),
            Phase::Dead => Err(SessErr::Failed),
            _ => Err(SessErr::InvalidArgument),
        }
    }

    /// Write M1 (initiator) or M2 (responder). Deterministic given the state, so an
    /// OUT_OF_SPACE answer changes nothing and a retry produces the same bytes.
    pub fn write_handshake(&mut self, out_cap: usize) -> Result<Vec<u8>, SessErr> {
        let need = self.handshake_out_len()?;
        if out_cap < need {
            return Err(SessErr::OutOfSpace(need));
        }
        let mut msg = Vec::with_capacity(need);
        match self.phase {
            Phase::InitStart => {
                // -> e
                let epub = PublicKey::from(&self.e);
                msg.extend_from_slice(epub.as_bytes());
                self.ss.mix_hash(epub.as_bytes());
                // -> e1 : EncryptAndHash(ek); no key yet, so plaintext + MixHash(ek).
                let ek = self.dk.as_ref().ok_or(SessErr::Internal)?.encapsulation_key().to_bytes();
                let c = self.ss.encrypt_and_hash(ek.as_slice()).ok_or(SessErr::Internal)?;
                msg.extend_from_slice(&c);
                // payload: EncryptAndHash(empty) — still a MixHash(empty) with no key.
                let c = self.ss.encrypt_and_hash(&[]).ok_or(SessErr::Internal)?;
                msg.extend_from_slice(&c);
                #[cfg(feature = "test-seeds")]
                {
                    self.h_after_m1 = self.ss.h;
                }
                self.phase = Phase::InitAwaitM2;
            }
            Phase::RespWriteM2 => {
                // <- e
                let epub = PublicKey::from(&self.e);
                msg.extend_from_slice(epub.as_bytes());
                self.ss.mix_hash(epub.as_bytes());
                // <- ee (computed and zero-checked when M1 was read)
                let dh = self.dh_ee.clone();
                self.ss.mix_key(&*dh);
                // <- ekem1 : EncryptAndHash(ct), THEN MixKey(ss)
                let ct = self.kem_ct.take().ok_or(SessErr::Internal)?;
                let c = self.ss.encrypt_and_hash(&ct).ok_or(SessErr::Internal)?;
                msg.extend_from_slice(&c);
                let kss = self.kem_ss.clone();
                self.ss.mix_key(&*kss);
                // payload: empty, carries a 16-byte tag
                let c = self.ss.encrypt_and_hash(&[]).ok_or(SessErr::Internal)?;
                msg.extend_from_slice(&c);
                self.finish();
            }
            _ => unreachable!("handshake_out_len gated the phase"),
        }
        if msg.len() != need {
            return Err(self.die_internal());
        }
        Ok(msg)
    }

    fn die_internal(&mut self) -> SessErr {
        self.die();
        SessErr::Internal
    }

    pub fn read_handshake(&mut self, input: &[u8]) -> Result<(), SessErr> {
        match self.phase {
            Phase::RespAwaitM1 => self.read_m1(input).map_err(|_| self.die()),
            Phase::InitAwaitM2 => self.read_m2(input).map_err(|_| self.die()),
            Phase::Dead => Err(SessErr::Failed),
            _ => Err(SessErr::InvalidArgument),
        }
    }

    fn read_m1(&mut self, m: &[u8]) -> Result<(), ()> {
        if m.len() != EC_SESSION_M1_LEN {
            return Err(());
        }
        // -> e
        let mut re = [0u8; 32];
        re.copy_from_slice(&m[..DHLEN]);
        self.ss.mix_hash(&re);
        // -> e1 : DecryptAndHash(ek) — no key, so ek is the plaintext.
        let ek_bytes = self.ss.decrypt_and_hash(&m[DHLEN..DHLEN + EK_LEN]).ok_or(())?;
        // payload: DecryptAndHash(remaining = empty)
        let p = self.ss.decrypt_and_hash(&m[DHLEN + EK_LEN..]).ok_or(())?;
        if !p.is_empty() {
            return Err(());
        }
        // FIPS 203 §7.2 encapsulation-key check, before any encapsulation.
        if !ek_modulus_ok(&ek_bytes) {
            return Err(());
        }
        let ek_arr = Array::try_from(&ek_bytes[..]).map_err(|_| ())?;
        let ek = ml_kem::EncapsulationKey768::new(&ek_arr).map_err(|_| ())?;
        // ee for M2, zero-checked now (all-zero X25519 output aborts).
        let shared = self.e.diffie_hellman(&PublicKey::from(re));
        if !shared.was_contributory() {
            return Err(());
        }
        self.dh_ee = Zeroizing::new(*shared.as_bytes());
        // ekem1 for M2: Encaps_internal(ek, m).
        let m_arr: ml_kem::B32 = Array::from(*self.coins);
        let (ct, kss) = ek.encapsulate_deterministic(&m_arr);
        self.kem_ct = Some(ct.as_slice().to_vec());
        self.kem_ss = Zeroizing::new(kss.into());
        self.coins.zeroize();
        self.re = Some(re);
        self.phase = Phase::RespWriteM2;
        Ok(())
    }

    fn read_m2(&mut self, m: &[u8]) -> Result<(), ()> {
        if m.len() != EC_SESSION_M2_LEN {
            return Err(());
        }
        // <- e
        let mut re = [0u8; 32];
        re.copy_from_slice(&m[..DHLEN]);
        self.ss.mix_hash(&re);
        // <- ee
        let shared = self.e.diffie_hellman(&PublicKey::from(re));
        if !shared.was_contributory() {
            return Err(());
        }
        self.ss.mix_key(shared.as_bytes());
        drop(shared);
        // <- ekem1 : DecryptAndHash(ct), decapsulate, THEN MixKey(ss)
        let off = DHLEN + CT_LEN + EC_SESSION_TAG_LEN;
        let ct = self.ss.decrypt_and_hash(&m[DHLEN..off]).ok_or(())?;
        let ct_arr: ml_kem::Ciphertext<ml_kem::MlKem768> = Array::try_from(&ct[..]).map_err(|_| ())?;
        let kss = Zeroizing::new(<[u8; 32]>::from(self.dk.as_ref().ok_or(())?.decapsulate(&ct_arr)));
        self.ss.mix_key(&*kss);
        // payload: must authenticate and be empty
        let p = self.ss.decrypt_and_hash(&m[off..]).ok_or(())?;
        if !p.is_empty() {
            return Err(());
        }
        self.re = Some(re);
        self.finish();
        Ok(())
    }

    pub fn handshake_hash(&self) -> Result<[u8; 32], SessErr> {
        match self.phase {
            Phase::Established => Ok(self.hs_hash),
            Phase::Dead => Err(SessErr::Failed),
            _ => Err(SessErr::InvalidArgument),
        }
    }

    fn established(&self) -> Result<(), SessErr> {
        match self.phase {
            Phase::Established => Ok(()),
            Phase::Dead => Err(SessErr::Failed),
            _ => Err(SessErr::InvalidArgument),
        }
    }

    /// One transport message: returns `len16be ‖ ciphertext`. Caller errors (a type
    /// outside 1–3, a REKEY/CLOSE with a body, a seal after CLOSE, a non-REKEY at the key
    /// limit, too long, too small a buffer) change no state and leave the session alive.
    pub fn seal(&mut self, ty: u8, body: &[u8], pad: usize, out_cap: usize) -> Result<Vec<u8>, SessErr> {
        self.established()?;
        if !(EC_SESSION_DATA..=EC_SESSION_REKEY).contains(&ty) {
            return Err(SessErr::InvalidArgument);
        }
        if ty != EC_SESSION_DATA && !body.is_empty() {
            return Err(SessErr::InvalidArgument);
        }
        {
            let tr = self.send.as_ref().ok_or(SessErr::Internal)?;
            if tr.closed {
                return Err(SessErr::InvalidArgument);
            }
            if tr.at_key_limit() && ty != EC_SESSION_REKEY {
                return Err(SessErr::InvalidArgument);
            }
        }
        let pt_len = body.len().checked_add(1).and_then(|v| v.checked_add(pad)).ok_or(SessErr::InvalidArgument)?;
        let ct_len = pt_len.checked_add(EC_SESSION_TAG_LEN).ok_or(SessErr::InvalidArgument)?;
        if ct_len > EC_SESSION_MAX_CT {
            return Err(SessErr::InvalidArgument);
        }
        let need = 2 + ct_len;
        if out_cap < need {
            return Err(SessErr::OutOfSpace(need));
        }
        if self.send.as_ref().ok_or(SessErr::Internal)?.cs.n == u64::MAX {
            // Nonce exhausted: Noise §5.1 — the session must end.
            return Err(self.die());
        }
        let tr = self.send.as_mut().ok_or(SessErr::Internal)?;
        let mut pt = Zeroizing::new(Vec::with_capacity(pt_len));
        pt.extend_from_slice(body);
        pt.push(ty);
        pt.resize(pt_len, 0);
        let ct = aead_encrypt(tr.key(), tr.cs.n, &[], &pt);
        // Encrypting and the REKEY's Rekey() are one step (§4.7): the caller cannot rekey
        // without telling the other end.
        tr.commit(ty);
        let mut out = Vec::with_capacity(need);
        out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt one ciphertext (no length prefix). Every malformed message is terminal.
    /// OUT_OF_SPACE on the body changes no state (no nonce consumed, no Rekey() applied),
    /// so a retry with a larger buffer succeeds.
    pub fn open(&mut self, ct: &[u8], body_cap: usize) -> Result<(u8, Zeroizing<Vec<u8>>), SessErr> {
        self.established()?;
        let tr = self.recv.as_ref().ok_or(SessErr::Internal)?;
        let (closed, n, at_limit) = (tr.closed, tr.cs.n, tr.at_key_limit());
        if closed {
            return Err(self.die()); // anything after a CLOSE in this direction
        }
        if ct.len() < EC_SESSION_TAG_LEN + 1 || ct.len() > EC_SESSION_MAX_CT {
            return Err(self.die());
        }
        if n == u64::MAX {
            return Err(self.die());
        }
        let decrypted = aead_decrypt(self.recv.as_ref().ok_or(SessErr::Internal)?.key(), n, &[], ct);
        let pt = match decrypted {
            Some(p) => p,
            None => return Err(self.die()),
        };
        let last = match pt.iter().rposition(|&b| b != 0) {
            Some(i) => i,
            None => return Err(self.die()), // all-zero plaintext is malformed
        };
        let ty = pt[last];
        let malformed = !(EC_SESSION_DATA..=EC_SESSION_REKEY).contains(&ty) // unknown type
            || (ty != EC_SESSION_DATA && last != 0)                          // REKEY/CLOSE with a body
            || (at_limit && ty != EC_SESSION_REKEY); // a key's 2^16-th message must be a REKEY
        if malformed {
            return Err(self.die());
        }
        if last > body_cap {
            return Err(SessErr::OutOfSpace(last));
        }
        let body = Zeroizing::new(pt[..last].to_vec());
        self.recv.as_mut().ok_or(SessErr::Internal)?.commit(ty);
        Ok((ty, body))
    }

    fn transport(&self, direction: i32) -> Option<Option<&Transport>> {
        match direction {
            EC_SESSION_SEND => Some(self.send.as_ref()),
            EC_SESSION_RECV => Some(self.recv.as_ref()),
            _ => None,
        }
    }

    /// The nonce in that direction (continues across Rekey()); `None` for a bad direction.
    pub fn counter(&self, direction: i32) -> Option<u64> {
        Some(self.transport(direction)?.map(|t| t.cs.n).unwrap_or(0))
    }

    /// Messages the current key in that direction has protected (`0` after the handshake
    /// and after each Rekey()); `None` for a bad direction.
    pub fn key_uses(&self, direction: i32) -> Option<u64> {
        Some(self.transport(direction)?.map(|t| t.uses).unwrap_or(0))
    }

    #[cfg(feature = "test-seeds")]
    pub fn test_split_keys(&self) -> Option<([u8; 32], [u8; 32])> {
        self.split_keys.as_ref().map(|(a, b)| (**a, **b))
    }

    #[cfg(feature = "test-seeds")]
    pub fn test_h_after_m1(&self) -> [u8; 32] {
        self.h_after_m1
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // StaticSecret and DecapsulationKey zeroize themselves on drop (zeroize features);
        // Zeroizing<> fields likewise. Clear the remaining plain arrays.
        self.hs_hash.zeroize();
        self.ss.h.zeroize();
        if let Some(re) = self.re.as_mut() {
            re.zeroize();
        }
        if let Some(ct) = self.kem_ct.as_mut() {
            ct.zeroize();
        }
    }
}

// ───────────────────────────── the offer ─────────────────────────────

const OFFER_PREFIX: &[u8; 4] = b"ECS\x01";

fn name_ok(name: &[u8]) -> bool {
    // 0x21–0x7E (core rev 5, Q-24: no space, so no reader trims one), length 1–64.
    (1..=64).contains(&name.len()) && name.iter().all(|&b| (0x21..=0x7E).contains(&b))
}

pub fn offer_encode(names: &[&[u8]]) -> Option<Vec<u8>> {
    if !(1..=16).contains(&names.len()) {
        return None;
    }
    for (i, n) in names.iter().enumerate() {
        if !name_ok(n) || names[..i].iter().any(|p| p == n) {
            return None;
        }
    }
    let mut out = Vec::with_capacity(5 + names.iter().map(|n| 1 + n.len()).sum::<usize>());
    out.extend_from_slice(OFFER_PREFIX);
    out.push(names.len() as u8);
    for n in names {
        out.push(n.len() as u8);
        out.extend_from_slice(n);
    }
    Some(out)
}

/// Returns (n, consumed). Bytes after the offer (e.g. M1) are not examined.
pub fn offer_parse(input: &[u8]) -> Option<(usize, usize)> {
    if input.len() < 5 || &input[..4] != OFFER_PREFIX {
        return None;
    }
    let n = input[4] as usize;
    if !(1..=16).contains(&n) {
        return None;
    }
    let mut pos = 5;
    let mut seen: Vec<&[u8]> = Vec::with_capacity(n);
    for _ in 0..n {
        let len = *input.get(pos)? as usize;
        pos += 1;
        let name = input.get(pos..pos + len)?;
        if !name_ok(name) || seen.contains(&name) {
            return None;
        }
        seen.push(name);
        pos += len;
    }
    Some((n, pos))
}

// ───────────────────────────── C-ABI exports ─────────────────────────────

pub type EcSession = Session;

unsafe fn slice_or_empty<'a>(p: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if p.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(p, len))
    }
}

/// Run `f` on the session; a panic is reported as EC_INTERNAL_ERROR and kills the handle
/// (its state is no longer known to be consistent).
unsafe fn with_session<F>(s: *mut Session, f: F) -> i32
where
    F: FnOnce(&mut Session) -> i32,
{
    if s.is_null() {
        return EC_INVALID_ARGUMENT;
    }
    let r = catch_unwind(AssertUnwindSafe(|| f(&mut *s)));
    match r {
        Ok(code) => code,
        Err(_) => {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                (*s).die();
            }));
            EC_INTERNAL_ERROR
        }
    }
}

unsafe fn new_common(role: i32, prologue: *const u8, prologue_len: usize, out_session: *mut *mut Session,
                     mk: impl FnOnce(bool, &[u8]) -> Result<Session, SessErr>) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_session.is_null() {
            return EC_INVALID_ARGUMENT;
        }
        *out_session = ptr::null_mut();
        let initiator = match role {
            EC_SESSION_INITIATOR => true,
            EC_SESSION_RESPONDER => false,
            _ => return EC_INVALID_ARGUMENT,
        };
        let prologue = match slice_or_empty(prologue, prologue_len) {
            Some(p) => p,
            None => return EC_INVALID_ARGUMENT,
        };
        match mk(initiator, prologue) {
            Ok(s) => {
                *out_session = Box::into_raw(Box::new(s));
                EC_OK
            }
            Err(e) => e.code(),
        }
    }))
    .unwrap_or(EC_INTERNAL_ERROR)
}

#[no_mangle]
pub unsafe extern "C" fn ec_session_new(role: i32, prologue: *const u8, prologue_len: usize,
                                        out_session: *mut *mut Session) -> i32 {
    new_common(role, prologue, prologue_len, out_session, Session::new_random)
}

#[cfg(feature = "test-seeds")]
#[no_mangle]
pub unsafe extern "C" fn ec_session_new_seeded(role: i32, prologue: *const u8, prologue_len: usize,
                                               x25519_ephemeral32: *const u8, mlkem_seed64: *const u8,
                                               encaps_coins32: *const u8,
                                               out_session: *mut *mut Session) -> i32 {
    new_common(role, prologue, prologue_len, out_session, |initiator, p| {
        if x25519_ephemeral32.is_null() {
            return Err(SessErr::InvalidArgument);
        }
        let mut x = [0u8; 32];
        x.copy_from_slice(std::slice::from_raw_parts(x25519_ephemeral32, 32));
        let x = Zeroizing::new(x);
        let mut seed = Zeroizing::new([0u8; 64]);
        let mut coins = Zeroizing::new([0u8; 32]);
        if initiator {
            if mlkem_seed64.is_null() {
                return Err(SessErr::InvalidArgument);
            }
            seed.copy_from_slice(std::slice::from_raw_parts(mlkem_seed64, 64));
        } else {
            if encaps_coins32.is_null() {
                return Err(SessErr::InvalidArgument);
            }
            coins.copy_from_slice(std::slice::from_raw_parts(encaps_coins32, 32));
        }
        Ok(Session::new_seeded(initiator, p, &x, &seed, &coins))
    })
}

#[cfg(feature = "test-seeds")]
#[no_mangle]
pub unsafe extern "C" fn ec_session_test_split_keys(session: *const Session, k1_32: *mut u8,
                                                    k2_32: *mut u8) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if session.is_null() || k1_32.is_null() || k2_32.is_null() {
            return EC_INVALID_ARGUMENT;
        }
        let s = &*session;
        if s.is_dead() {
            return EC_SESSION_FAILED;
        }
        match s.test_split_keys() {
            Some((k1, k2)) => {
                ptr::copy_nonoverlapping(k1.as_ptr(), k1_32, 32);
                ptr::copy_nonoverlapping(k2.as_ptr(), k2_32, 32);
                EC_OK
            }
            None => EC_INVALID_ARGUMENT,
        }
    }))
    .unwrap_or(EC_INTERNAL_ERROR)
}

#[no_mangle]
pub unsafe extern "C" fn ec_session_free(session: *mut Session) {
    if session.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Box::from_raw(session));
    }));
}

#[no_mangle]
pub unsafe extern "C" fn ec_session_write_handshake(session: *mut Session, out: *mut u8, out_cap: usize,
                                                    out_len: *mut usize) -> i32 {
    with_session(session, |s| {
        if out_len.is_null() {
            return EC_INVALID_ARGUMENT;
        }
        let cap = if out.is_null() { 0 } else { out_cap };
        match s.write_handshake(cap) {
            Ok(msg) => {
                *out_len = msg.len();
                ptr::copy_nonoverlapping(msg.as_ptr(), out, msg.len());
                EC_OK
            }
            Err(SessErr::OutOfSpace(need)) => {
                *out_len = need;
                EC_OUT_OF_SPACE
            }
            Err(e) => e.code(),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn ec_session_read_handshake(session: *mut Session, input: *const u8,
                                                   in_len: usize) -> i32 {
    with_session(session, |s| {
        let m = match slice_or_empty(input, in_len) {
            Some(m) => m,
            None => return EC_INVALID_ARGUMENT,
        };
        match s.read_handshake(m) {
            Ok(()) => EC_OK,
            Err(e) => e.code(),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn ec_session_is_established(session: *const Session) -> i32 {
    if session.is_null() {
        return 0;
    }
    catch_unwind(AssertUnwindSafe(|| (*session).is_established() as i32)).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn ec_session_handshake_hash(session: *const Session, out32: *mut u8) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if session.is_null() || out32.is_null() {
            return EC_INVALID_ARGUMENT;
        }
        match (*session).handshake_hash() {
            Ok(h) => {
                ptr::copy_nonoverlapping(h.as_ptr(), out32, 32);
                EC_OK
            }
            Err(e) => e.code(),
        }
    }))
    .unwrap_or(EC_INTERNAL_ERROR)
}

#[no_mangle]
pub unsafe extern "C" fn ec_session_seal(session: *mut Session, ty: u8, body: *const u8, body_len: usize,
                                         pad_len: usize, out: *mut u8, out_cap: usize,
                                         out_len: *mut usize) -> i32 {
    with_session(session, |s| {
        if out_len.is_null() {
            return EC_INVALID_ARGUMENT;
        }
        let body = match slice_or_empty(body, body_len) {
            Some(b) => b,
            None => return EC_INVALID_ARGUMENT,
        };
        let cap = if out.is_null() { 0 } else { out_cap };
        match s.seal(ty, body, pad_len, cap) {
            Ok(t) => {
                *out_len = t.len();
                ptr::copy_nonoverlapping(t.as_ptr(), out, t.len());
                EC_OK
            }
            Err(SessErr::OutOfSpace(need)) => {
                *out_len = need;
                EC_OUT_OF_SPACE
            }
            Err(e) => e.code(),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn ec_session_open(session: *mut Session, ct: *const u8, ct_len: usize,
                                         out_type: *mut u8, body: *mut u8, body_cap: usize,
                                         body_len: *mut usize) -> i32 {
    with_session(session, |s| {
        if out_type.is_null() || body_len.is_null() {
            return EC_INVALID_ARGUMENT;
        }
        let ct = match slice_or_empty(ct, ct_len) {
            Some(c) => c,
            None => return EC_INVALID_ARGUMENT,
        };
        let cap = if body.is_null() { 0 } else { body_cap };
        match s.open(ct, cap) {
            Ok((ty, b)) => {
                *out_type = ty;
                *body_len = b.len();
                if !b.is_empty() {
                    ptr::copy_nonoverlapping(b.as_ptr(), body, b.len());
                }
                EC_OK
            }
            Err(SessErr::OutOfSpace(need)) => {
                *body_len = need;
                EC_OUT_OF_SPACE
            }
            Err(e) => e.code(),
        }
    })
}

/// Returns UINT64_MAX for a NULL session or an unknown direction (no error channel; a
/// key's use count never exceeds 2^16, so the value cannot be mistaken for a real one).
#[no_mangle]
pub unsafe extern "C" fn ec_session_key_uses(session: *const Session, direction: i32) -> u64 {
    if session.is_null() {
        return u64::MAX;
    }
    catch_unwind(AssertUnwindSafe(|| (*session).key_uses(direction).unwrap_or(u64::MAX))).unwrap_or(u64::MAX)
}

/// Returns UINT64_MAX for a NULL session or an unknown direction: the header gives this
/// function no error channel, and 2^64−1 is a count no live direction can reach (the
/// nonce stops at 2^64−2), so it reads as "past the bound" to a host enforcing it.
#[no_mangle]
pub unsafe extern "C" fn ec_session_counter(session: *const Session, direction: i32) -> u64 {
    if session.is_null() {
        return u64::MAX;
    }
    catch_unwind(AssertUnwindSafe(|| (*session).counter(direction).unwrap_or(u64::MAX))).unwrap_or(u64::MAX)
}

#[no_mangle]
pub unsafe extern "C" fn ec_offer_encode(names: *const *const u8, name_lens: *const usize, n: usize,
                                         out: *mut u8, out_cap: usize, out_len: *mut usize) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_len.is_null() || (n > 0 && (names.is_null() || name_lens.is_null())) {
            return EC_INVALID_ARGUMENT;
        }
        if n > 16 || n == 0 {
            return EC_ENCODE_ERROR;
        }
        let mut v: Vec<&[u8]> = Vec::with_capacity(n);
        for i in 0..n {
            let p = *names.add(i);
            let l = *name_lens.add(i);
            match slice_or_empty(p, l) {
                Some(s) => v.push(s),
                None => return EC_INVALID_ARGUMENT,
            }
        }
        match offer_encode(&v) {
            Some(bytes) => crate::write_out(&bytes, out, out_cap, out_len),
            None => EC_ENCODE_ERROR,
        }
    }))
    .unwrap_or(EC_INTERNAL_ERROR)
}

#[no_mangle]
pub unsafe extern "C" fn ec_offer_parse(input: *const u8, in_len: usize, out_n: *mut usize,
                                        out_consumed: *mut usize) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_n.is_null() || out_consumed.is_null() {
            return EC_INVALID_ARGUMENT;
        }
        let input = match slice_or_empty(input, in_len) {
            Some(i) => i,
            None => return EC_INVALID_ARGUMENT,
        };
        match offer_parse(input) {
            Some((n, used)) => {
                *out_n = n;
                *out_consumed = used;
                EC_OK
            }
            None => EC_DECODE_ERROR,
        }
    }))
    .unwrap_or(EC_INTERNAL_ERROR)
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn modulus_check_matches_crate() {
        // A fresh key passes both; coefficient 0 set to q fails both.
        let dk = ml_kem::DecapsulationKey768::from_seed(Array::from([7u8; 64]));
        let mut ek = dk.encapsulation_key().to_bytes().as_slice().to_vec();
        assert!(ek_modulus_ok(&ek));
        assert!(ml_kem::EncapsulationKey768::new(&Array::try_from(&ek[..]).unwrap()).is_ok());
        ek[0] = 0x01;
        ek[1] = (ek[1] & 0xF0) | 0x0D;
        assert!(!ek_modulus_ok(&ek));
        assert!(ml_kem::EncapsulationKey768::new(&Array::try_from(&ek[..]).unwrap()).is_err(),
                "ml-kem 0.3.2 EncapsulationKey::new must refuse an unreduced ek (FIPS 203 §7.2)");
        // the second coefficient of a triple
        let mut ek2 = dk.encapsulation_key().to_bytes().as_slice().to_vec();
        ek2[1] = (ek2[1] & 0x0F) | 0x10; // c1 low nibble = 1
        ek2[2] = 0xD0; // c1 = 0xD01
        assert!(!ek_modulus_ok(&ek2));
        assert!(ml_kem::EncapsulationKey768::new(&Array::try_from(&ek2[..]).unwrap()).is_err());
    }

    #[test]
    fn name_hashing_rule() {
        assert_eq!(EC_SESSION_SUITE.len(), 44);
        let ss = SymmetricState::initialize(EC_SESSION_SUITE.as_bytes());
        assert_eq!(ss.h, hash(&[EC_SESSION_SUITE.as_bytes()]));
        assert_eq!(*ss.ck, ss.h);
    }

    #[test]
    fn offer_rules() {
        let s = EC_SESSION_SUITE.as_bytes();
        let o = offer_encode(&[s]).unwrap();
        assert_eq!(&o[..6], b"ECS\x01\x01\x2c");
        assert_eq!(offer_parse(&o), Some((1, o.len())));
        let mut with_tail = o.clone();
        with_tail.extend_from_slice(&[9; 10]);
        assert_eq!(offer_parse(&with_tail), Some((1, o.len())));
        assert!(offer_encode(&[]).is_none());
        assert!(offer_encode(&[s, s]).is_none());
        assert!(offer_encode(&[b""]).is_none());
        assert!(offer_encode(&[&[b'a'; 65]]).is_none());
        assert!(offer_encode(&[&[b'a'; 64]]).is_some());
        assert!(offer_encode(&[b"a\x7f"]).is_none());
        // rev 5 Q-24: suite-name bytes are 0x21–0x7E — no space, so no reader trims one.
        assert!(offer_encode(&[b"a b"]).is_none());
        assert!(offer_encode(&[b"!~"]).is_some());
        assert!(offer_parse(b"ECS\x01\x01\x03a b").is_none());
        let many: Vec<Vec<u8>> = (0..17).map(|i| format!("s{i}").into_bytes()).collect();
        let r: Vec<&[u8]> = many.iter().map(|v| &v[..]).collect();
        assert!(offer_encode(&r[..16]).is_some());
        assert!(offer_encode(&r).is_none());
        assert!(offer_parse(b"ECS\x02\x01\x01a").is_none());
        assert!(offer_parse(b"ECS\x01\x00").is_none());
        assert!(offer_parse(b"ECS\x01\x11").is_none());
        assert!(offer_parse(b"ECS\x01\x01\x02a").is_none()); // truncated
        assert!(offer_parse(b"ECS\x01\x02\x01a\x01a").is_none()); // duplicate
        assert!(offer_parse(b"ECS\x01\x01\x00").is_none()); // empty name
        assert!(offer_parse(b"ECS\x01\x01\x01\x1f").is_none()); // non-printable
    }
}
