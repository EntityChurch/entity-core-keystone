//! The `ecs` channel binding (ENTITY-CHANNEL-ECS 1.3) and the transport messages of
//! ENTITY-CORE-PROTOCOL 0.8.4.11 §4.0.
//!
//! Layers, bottom up:
//!
//! * [`Handshake`] — Noise (revision 34) `NNhfs` with the KEM tokens `e1` / `ekem1`
//!   exactly as ECS §2 defines them (that document is the authority for the KEM
//!   tokens):
//!
//!   ```text
//!   -> e, e1            M1 = e.pub ‖ ek                          (32 + 1,184)
//!   <- e, ee, ekem1     M2 = e.pub ‖ Enc(ct) ‖ Enc(empty)        (32 + 1,088+16 + 16)
//!   ```
//!
//!   Every message ends with an empty payload processed by `EncryptAndHash`. The final
//!   `h` is the channel's binding value (§4.0 C-0, C-3).
//! * [`CipherState`] — one direction of transport messages (ECS §3):
//!   `T = len16 ‖ ChaCha20-Poly1305(k, n, "", type ‖ body)`, nonce = the count of
//!   messages in that direction. A `CLOSE` ends that direction (§4.0).
//! * [`EcsReader`] / [`EcsWriter`] — the two halves of an established channel. The
//!   reader is a byte stream over the `DATA` bodies (`std::io::Read`), so the §1.6 frame
//!   reader runs on it unchanged and a frame MAY span transport messages (§4.0 C-5); the
//!   writer seals each write as `DATA` messages under one lock, in nonce order (ECS §3,
//!   §6.11 (a′)).
//!
//! Every failure of the exchange is [`SessionFailed`]: the session ends with **no
//! byte** (§4.0 *"No byte"*; ECS §2 *"closed with no byte"*).
//!
//! Crypto: X25519 (`x25519-dalek`), ML-KEM-768 (`ml-kem`, FIPS 203, keygen from
//! `(d, z)` and Encaps from `m` so the live path feeds OS randomness and the
//! known-answer replay feeds the corpus seeds), ChaCha20-Poly1305 (`chacha20poly1305`),
//! SHA-256 (`sha2`) with a hand-rolled HMAC (Noise's HKDF is two HMAC calls).

use std::io::{self, Read, Write};
use std::net::TcpStream;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ml_kem::kem::Decapsulate;
use ml_kem::{EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem768};
use sha2::{Digest, Sha256};

/// ECS §2 *The suite* — the 44 ASCII bytes of the protocol name.
pub const SUITE: &[u8] = b"Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256";
/// ECS §2 — `"ECS" 0x01` names this protocol and session-layer version.
pub const OFFER_PREFIX: &[u8] = b"ECS\x01";
/// ECS §2 *prologue* `P = "entity-core-session/1" ‖ offer`.
pub const PROLOGUE_LABEL: &[u8] = b"entity-core-session/1";
/// The binding's registered name (core §4.0a).
pub const CHANNEL: &str = "ecs";

const DHLEN: usize = 32;
const TAGLEN: usize = 16;
const MLKEM_EK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;
const MLKEM_Q: u16 = 3329;
/// ECS §2 *Lengths*.
pub const M1_LEN: usize = DHLEN + MLKEM_EK_LEN; // 1,216
pub const M2_LEN: usize = DHLEN + MLKEM_CT_LEN + TAGLEN + TAGLEN; // 1,152
/// ECS §3 — `17 ≤ ciphertext length ≤ 65,535`, tag included.
const MIN_CT: usize = 1 + TAGLEN;
const MAX_CT: usize = 0xFFFF;
/// ECS §1 *Largest DATA body* — 65,535 less the tag and the type byte.
pub const MAX_BODY: usize = MAX_CT - MIN_CT; // 65,518
/// Sealing or opening at nonce 2⁶⁴ − 1 fails (ECS §3).
const NONCE_MAX: u64 = u64::MAX;

/// Core §4.0 *Transport messages*.
pub const DATA: u8 = 0x01;
pub const CLOSE: u8 = 0x02;

const OFFER_MAX_N: usize = 16;
const OFFER_MAX_NAME: usize = 64;

/// The session is dead: end it with no byte (core §4.0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFailed(pub &'static str);

impl std::fmt::Display for SessionFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ecs session failed: {}", self.0)
    }
}

/// Fill `buf` from the OS CSPRNG. Ephemerals are never drawn from anything weaker: a
/// read failure fails the handshake (no fallback, unlike a request nonce).
pub fn os_random(buf: &mut [u8]) -> Result<(), SessionFailed> {
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .map_err(|_| SessionFailed("no OS randomness"))
}

// ── the flight-1 offer (ECS §2) ───────────────────────────────────────────────

/// Encode an offer of `names` (1–16 names, each 1–64 bytes of 0x21–0x7E, distinct).
pub fn encode_offer(names: &[&[u8]]) -> Option<Vec<u8>> {
    if names.is_empty() || names.len() > OFFER_MAX_N {
        return None;
    }
    let mut out = OFFER_PREFIX.to_vec();
    out.push(names.len() as u8);
    for (i, nm) in names.iter().enumerate() {
        if nm.is_empty()
            || nm.len() > OFFER_MAX_NAME
            || nm.iter().any(|&b| !(0x21..=0x7E).contains(&b))
            || names[..i].contains(nm)
        {
            return None;
        }
        out.push(nm.len() as u8);
        out.extend_from_slice(nm);
    }
    Some(out)
}

// ── HMAC-SHA-256 and Noise's HKDF ─────────────────────────────────────────────

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    k[..32].copy_from_slice(key);
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner: [u8; 32] = inner.finalize().into();
    sha256(&[&opad, &inner])
}

/// Noise HKDF with two outputs (HMAC-SHA-256).
fn hkdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac_sha256(ck, &[ikm]);
    let o1 = hmac_sha256(&temp, &[&[0x01]]);
    let o2 = hmac_sha256(&temp, &[&o1, &[0x02]]);
    (o1, o2)
}

/// Noise ChaChaPoly nonce: 32 zero bits, then the 64-bit counter little-endian.
fn nonce12(n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..].copy_from_slice(&n.to_le_bytes());
    out
}

fn aead_seal(k: &[u8; 32], n: u64, ad: &[u8], pt: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(k));
    cipher
        .encrypt(Nonce::from_slice(&nonce12(n)), Payload { msg: pt, aad: ad })
        .expect("ChaCha20-Poly1305 seal of an in-memory buffer cannot fail")
}

fn aead_open(k: &[u8; 32], n: u64, ad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(k));
    cipher
        .decrypt(Nonce::from_slice(&nonce12(n)), Payload { msg: ct, aad: ad })
        .ok()
}

struct Symmetric {
    h: [u8; 32],
    ck: [u8; 32],
    k: Option<[u8; 32]>,
    n: u64,
}

impl Symmetric {
    fn new(prologue: &[u8]) -> Symmetric {
        // InitializeSymmetric: the name is longer than HASHLEN, so h = HASH(name).
        let h = sha256(&[SUITE]);
        let mut s = Symmetric { h, ck: h, k: None, n: 0 };
        // Initialize(): MixHash(prologue). NN has no pre-messages.
        s.mix_hash(prologue);
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = sha256(&[&self.h, data]);
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, k) = hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.k = Some(k);
        self.n = 0;
    }

    fn encrypt_and_hash(&mut self, pt: &[u8]) -> Vec<u8> {
        let out = match self.k {
            None => pt.to_vec(),
            Some(k) => {
                let ct = aead_seal(&k, self.n, &self.h, pt);
                self.n += 1;
                ct
            }
        };
        self.mix_hash(&out);
        out
    }

    fn decrypt_and_hash(&mut self, ct: &[u8]) -> Result<Vec<u8>, SessionFailed> {
        let pt = match self.k {
            None => ct.to_vec(),
            Some(k) => {
                let pt = aead_open(&k, self.n, &self.h, ct).ok_or(SessionFailed("handshake tag"))?;
                self.n += 1;
                pt
            }
        };
        self.mix_hash(ct);
        Ok(pt)
    }

    fn split(&self) -> ([u8; 32], [u8; 32]) {
        hkdf2(&self.ck, &[])
    }
}

/// FIPS 203 §7.2's encapsulation-key check, as ECS §2 *ekem1* states it: `ek` is 1,184
/// bytes and `ByteEncode₁₂(ByteDecode₁₂(ek[0:1152])) = ek[0:1152]` — every 12-bit
/// coefficient below q. Run here, not trusted to the library's import (which does not
/// check it), so the rule the binding names is the rule this peer runs.
pub fn mlkem_ek_modulus_ok(ek: &[u8]) -> bool {
    if ek.len() != MLKEM_EK_LEN {
        return false;
    }
    ek[..1152].chunks_exact(3).all(|c| {
        let a = (c[0] as u16) | (((c[1] & 0x0F) as u16) << 8);
        let b = ((c[1] >> 4) as u16) | ((c[2] as u16) << 4);
        a < MLKEM_Q && b < MLKEM_Q
    })
}

/// X25519 with ECS §2's abort on an all-zero output.
fn dh(private: &[u8; 32], public: &[u8]) -> Result<[u8; 32], SessionFailed> {
    let mut p = [0u8; 32];
    p.copy_from_slice(public);
    let secret = x25519_dalek::StaticSecret::from(*private);
    let out = secret
        .diffie_hellman(&x25519_dalek::PublicKey::from(p))
        .to_bytes();
    if out == [0u8; 32] {
        return Err(SessionFailed("x25519 all-zero output"));
    }
    Ok(out)
}

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

type DecapsKey = <MlKem768 as KemCore>::DecapsulationKey;
type EncapsKey = <MlKem768 as KemCore>::EncapsulationKey;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Initiator,
    Responder,
}

/// The seeds a handshake draws its ephemerals from. [`Seeds::fresh`] for every live
/// handshake (ECS §2 *single-use*); fixed values exist for the known-answer replay only.
#[derive(Clone)]
pub struct Seeds {
    pub x25519_private: [u8; 32],
    /// FIPS 203 `ML-KEM.KeyGen_internal(d, z)` — the initiator's key pair.
    pub mlkem_d: [u8; 32],
    pub mlkem_z: [u8; 32],
    /// FIPS 203 `ML-KEM.Encaps_internal(ek, m)` — the responder's encapsulation.
    pub encaps_m: [u8; 32],
}

impl Seeds {
    pub fn fresh() -> Result<Seeds, SessionFailed> {
        let mut s = Seeds {
            x25519_private: [0; 32],
            mlkem_d: [0; 32],
            mlkem_z: [0; 32],
            encaps_m: [0; 32],
        };
        os_random(&mut s.x25519_private)?;
        os_random(&mut s.mlkem_d)?;
        os_random(&mut s.mlkem_z)?;
        os_random(&mut s.encaps_m)?;
        Ok(s)
    }
}

/// One `NNhfs` handshake.
pub struct Handshake {
    role: Role,
    ss: Symmetric,
    seeds: Seeds,
    dk: Option<DecapsKey>,
    re: Option<[u8; 32]>,
    rek: Option<Vec<u8>>,
    pub h_after_m1: Option<[u8; 32]>,
    /// The final handshake hash — the channel's binding value.
    pub binding: Option<[u8; 32]>,
    /// initiator → responder.
    pub k1: Option<[u8; 32]>,
    /// responder → initiator.
    pub k2: Option<[u8; 32]>,
}

impl Handshake {
    pub fn new(role: Role, prologue: &[u8], seeds: Seeds) -> Handshake {
        Handshake {
            role,
            ss: Symmetric::new(prologue),
            seeds,
            dk: None,
            re: None,
            rek: None,
            h_after_m1: None,
            binding: None,
            k1: None,
            k2: None,
        }
    }

    fn finish(&mut self) {
        self.binding = Some(self.ss.h);
        let (k1, k2) = self.ss.split();
        self.k1 = Some(k1);
        self.k2 = Some(k2);
    }

    // initiator ------------------------------------------------------------

    pub fn write_m1(&mut self) -> Result<Vec<u8>, SessionFailed> {
        debug_assert_eq!(self.role, Role::Initiator);
        let e_pub = x25519_public(&self.seeds.x25519_private);
        self.ss.mix_hash(&e_pub); // e
        let (dk, ek) = MlKem768::generate_deterministic(
            &self.seeds.mlkem_d.into(),
            &self.seeds.mlkem_z.into(),
        );
        let ek_bytes = ek.as_bytes();
        let mut out = e_pub.to_vec();
        out.extend(self.ss.encrypt_and_hash(ek_bytes.as_slice())); // e1 (no key: clear)
        out.extend(self.ss.encrypt_and_hash(&[])); // empty payload
        if out.len() != M1_LEN {
            return Err(SessionFailed("m1 length"));
        }
        self.dk = Some(dk);
        self.h_after_m1 = Some(self.ss.h);
        Ok(out)
    }

    pub fn read_m2(&mut self, m2: &[u8]) -> Result<(), SessionFailed> {
        debug_assert_eq!(self.role, Role::Initiator);
        if m2.len() != M2_LEN {
            return Err(SessionFailed("m2 length"));
        }
        let re = &m2[..DHLEN];
        self.ss.mix_hash(re); // e
        let shared = dh(&self.seeds.x25519_private, re)?;
        self.ss.mix_key(&shared); // ee
        let ct = self
            .ss
            .decrypt_and_hash(&m2[DHLEN..DHLEN + MLKEM_CT_LEN + TAGLEN])?; // ekem1
        let ct: ml_kem::Ciphertext<MlKem768> =
            ct.as_slice().try_into().map_err(|_| SessionFailed("ct length"))?;
        let dk = self.dk.as_ref().ok_or(SessionFailed("m2 before m1"))?;
        let ss = dk.decapsulate(&ct).map_err(|_| SessionFailed("decaps"))?;
        self.ss.mix_key(ss.as_slice());
        self.ss
            .decrypt_and_hash(&m2[DHLEN + MLKEM_CT_LEN + TAGLEN..])?; // payload: a tag
        self.finish();
        Ok(())
    }

    // responder ------------------------------------------------------------

    pub fn read_m1(&mut self, m1: &[u8]) -> Result<(), SessionFailed> {
        debug_assert_eq!(self.role, Role::Responder);
        if m1.len() != M1_LEN {
            return Err(SessionFailed("m1 length"));
        }
        let mut re = [0u8; 32];
        re.copy_from_slice(&m1[..DHLEN]);
        self.ss.mix_hash(&re); // e
        let rek = self.ss.decrypt_and_hash(&m1[DHLEN..])?; // e1 (no key: clear)
        if !mlkem_ek_modulus_ok(&rek) {
            return Err(SessionFailed("ek modulus"));
        }
        self.ss.decrypt_and_hash(&[])?; // empty payload, no key
        self.re = Some(re);
        self.rek = Some(rek);
        self.h_after_m1 = Some(self.ss.h);
        Ok(())
    }

    pub fn write_m2(&mut self) -> Result<Vec<u8>, SessionFailed> {
        debug_assert_eq!(self.role, Role::Responder);
        let re = self.re.ok_or(SessionFailed("m2 before m1"))?;
        let rek = self.rek.clone().ok_or(SessionFailed("m2 before m1"))?;
        let e_pub = x25519_public(&self.seeds.x25519_private);
        self.ss.mix_hash(&e_pub); // e
        let shared = dh(&self.seeds.x25519_private, &re)?;
        self.ss.mix_key(&shared); // ee
        let ek_arr: ml_kem::Encoded<EncapsKey> =
            rek.as_slice().try_into().map_err(|_| SessionFailed("ek length"))?;
        let ek = EncapsKey::from_bytes(&ek_arr);
        let (ct, ss) = ek
            .encapsulate_deterministic(&self.seeds.encaps_m.into())
            .map_err(|_| SessionFailed("encaps"))?; // ekem1
        let mut out = e_pub.to_vec();
        out.extend(self.ss.encrypt_and_hash(ct.as_slice()));
        self.ss.mix_key(ss.as_slice()); // THEN MixKey(ss)
        out.extend(self.ss.encrypt_and_hash(&[])); // empty payload
        if out.len() != M2_LEN {
            return Err(SessionFailed("m2 length"));
        }
        self.finish();
        Ok(out)
    }
}

/// One direction of transport messages (ECS §3, core §4.0).
pub struct CipherState {
    key: [u8; 32],
    pub n: u64,
    pub closed: bool,
}

impl CipherState {
    pub fn new(key: [u8; 32]) -> CipherState {
        CipherState { key, n: 0, closed: false }
    }

    /// Seal one transport message: `len16 ‖ ciphertext`.
    pub fn seal(&mut self, typ: u8, body: &[u8]) -> Result<Vec<u8>, SessionFailed> {
        if self.closed
            || !(typ == DATA || typ == CLOSE)
            || (typ == CLOSE && !body.is_empty())
            || body.len() > MAX_BODY
        {
            return Err(SessionFailed("seal: misuse"));
        }
        if self.n >= NONCE_MAX {
            return Err(SessionFailed("nonce exhausted"));
        }
        let mut pt = Vec::with_capacity(1 + body.len());
        pt.push(typ);
        pt.extend_from_slice(body);
        let ct = aead_seal(&self.key, self.n, &[], &pt);
        self.n += 1;
        if typ == CLOSE {
            self.closed = true;
        }
        let mut out = (ct.len() as u16).to_be_bytes().to_vec();
        out.extend(ct);
        Ok(out)
    }

    /// Open one message's ciphertext (its `len16` already read). Anything after a
    /// `CLOSE`, a length outside 17–65,535, a tag failure, an unknown type and a
    /// `CLOSE` with a body all end the session with no byte (§4.0).
    pub fn open(&mut self, ct: &[u8]) -> Result<(u8, Vec<u8>), SessionFailed> {
        if self.closed || ct.len() < MIN_CT || ct.len() > MAX_CT || self.n >= NONCE_MAX {
            return Err(SessionFailed("open: malformed"));
        }
        let pt = aead_open(&self.key, self.n, &[], ct).ok_or(SessionFailed("open: tag"))?;
        let typ = pt[0];
        if !(typ == DATA || typ == CLOSE) || (typ == CLOSE && pt.len() > 1) {
            return Err(SessionFailed("open: malformed message"));
        }
        self.n += 1;
        if typ == CLOSE {
            self.closed = true;
        }
        Ok((typ, pt[1..].to_vec()))
    }
}

// ── the channel over a TCP stream ─────────────────────────────────────────────

/// Raw reads from the socket, every byte counted from the first (the binding's own
/// exchange included); with `limit` set, a read that would pass it fails the session
/// (core §4.10 (g), before establishment).
struct Counted {
    stream: TcpStream,
    in_bytes: u64,
    limit: Option<u64>,
}

enum RawErr {
    /// The transport ended (`n` bytes of the unit had arrived).
    Eof,
    Failed(SessionFailed),
}

impl Counted {
    fn exact(&mut self, n: usize) -> Result<Vec<u8>, RawErr> {
        let mut buf = vec![0u8; n];
        let mut off = 0;
        while off < n {
            let mut want = n - off;
            if let Some(lim) = self.limit {
                // Read only up to the bound; one byte past it is the failure.
                let room = lim.saturating_sub(self.in_bytes) + 1;
                want = want.min(room as usize);
            }
            match self.stream.read(&mut buf[off..off + want]) {
                Ok(0) => return Err(RawErr::Eof),
                Ok(k) => {
                    off += k;
                    self.in_bytes += k as u64;
                    if self.limit.is_some_and(|lim| self.in_bytes > lim) {
                        return Err(RawErr::Failed(SessionFailed(
                            "pre-establishment byte bound (4.10 g)",
                        )));
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(RawErr::Failed(SessionFailed("transport read"))),
            }
        }
        Ok(buf)
    }

    /// For the exchange: the transport ending is a failure.
    fn raw(&mut self, n: usize) -> Result<Vec<u8>, SessionFailed> {
        self.exact(n).map_err(|e| match e {
            RawErr::Eof => SessionFailed("transport ended during the exchange"),
            RawErr::Failed(f) => f,
        })
    }

    fn byte(&mut self) -> Result<u8, SessionFailed> {
        Ok(self.raw(1)?[0])
    }

    fn len16(&mut self) -> Result<usize, SessionFailed> {
        let b = self.raw(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]) as usize)
    }
}

fn write_raw(stream: &mut TcpStream, b: &[u8]) -> Result<(), SessionFailed> {
    stream
        .write_all(b)
        .and_then(|_| stream.flush())
        .map_err(|_| SessionFailed("transport write"))
}

/// An established channel's read half: a byte stream over the `DATA` bodies.
///
/// `read` delivers plaintext only as each transport message's tag verifies — never a
/// byte of a message before its tag (ECS §1 *Read whole*) — and reads the socket one
/// message at a time, so nothing past the unit carrying the last byte asked for is held
/// (core §4.2). It returns `Ok(0)` at a received `CLOSE` ([`EcsReader::close_received`])
/// or at the transport's end ([`EcsReader::truncated`]), and an error once the
/// binding's protection fails ([`EcsReader::failed`]) — every one of which ends the
/// session with no byte from the caller's side.
pub struct EcsReader {
    raw: Counted,
    recv: CipherState,
    buf: Vec<u8>,
    pos: usize,
    pub close_received: bool,
    pub truncated: bool,
    pub failed: Option<SessionFailed>,
}

impl EcsReader {
    /// Bytes read from the socket from the first, the binding's exchange included.
    pub fn in_bytes(&self) -> u64 {
        self.raw.in_bytes
    }

    /// Delivered plaintext not yet consumed by the frame reader.
    pub fn buffered(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Set (or clear, with `None`) the §4.10 (g) pre-establishment byte bound.
    pub fn set_limit(&mut self, limit: Option<u64>) {
        self.raw.limit = limit;
    }

    pub fn stream(&self) -> &TcpStream {
        &self.raw.stream
    }

    /// One whole transport message, or `Ok(None)` when the transport ends (cleanly at a
    /// message boundary or not — either way nothing more arrives). The pre-establishment
    /// bound, if set, is judged BEFORE the message: a whole transport message is the unit
    /// read before judging, never more.
    pub fn read_message(&mut self) -> Result<Option<(u8, Vec<u8>)>, SessionFailed> {
        if let Some(lim) = self.raw.limit {
            if self.raw.in_bytes > lim {
                return Err(SessionFailed("pre-establishment byte bound (4.10 g)"));
            }
        }
        let limit = self.raw.limit.take();
        let r = self.read_message_whole();
        self.raw.limit = limit;
        r
    }

    fn read_message_whole(&mut self) -> Result<Option<(u8, Vec<u8>)>, SessionFailed> {
        let hdr = match self.raw.exact(2) {
            Ok(h) => h,
            Err(RawErr::Eof) => return Ok(None),
            Err(RawErr::Failed(f)) => return Err(f),
        };
        let ln = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
        if ln < MIN_CT {
            return Err(SessionFailed("message length"));
        }
        let ct = match self.raw.exact(ln) {
            Ok(c) => c,
            Err(RawErr::Eof) => return Ok(None),
            Err(RawErr::Failed(f)) => return Err(f),
        };
        self.recv.open(&ct).map(Some)
    }
}

impl Read for EcsReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.buf.len() {
            if self.close_received || self.truncated {
                return Ok(0);
            }
            if let Some(f) = &self.failed {
                return Err(io::Error::other(f.to_string()));
            }
            match self.read_message() {
                Ok(None) => {
                    self.truncated = true;
                    return Ok(0);
                }
                Ok(Some((CLOSE, _))) => {
                    self.close_received = true;
                    return Ok(0);
                }
                Ok(Some((_, body))) => {
                    // an empty DATA body is well-formed; loop for more
                    self.buf = body;
                    self.pos = 0;
                }
                Err(f) => {
                    let msg = f.to_string();
                    self.failed = Some(f);
                    return Err(io::Error::other(msg));
                }
            }
        }
        let n = out.len().min(self.buf.len() - self.pos);
        out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// An established channel's write half. Callers hold it under one lock: each
/// [`EcsWriter::write_frame_bytes`] seals and writes a frame's messages contiguously
/// and in nonce order (ECS §3; core §6.11 (a′)).
pub struct EcsWriter {
    stream: TcpStream,
    send: CipherState,
}

impl EcsWriter {
    /// Write `data` as consecutive `DATA` messages of at most 65,518 bytes.
    pub fn send_data(&mut self, data: &[u8]) -> io::Result<()> {
        if self.send.closed {
            return Err(io::Error::other("session direction closed"));
        }
        let mut out = Vec::with_capacity(data.len() + 32);
        let mut chunks = data.chunks(MAX_BODY).peekable();
        if chunks.peek().is_none() {
            out.extend(self.send.seal(DATA, &[]).map_err(|e| io::Error::other(e.to_string()))?);
        }
        for c in chunks {
            out.extend(self.send.seal(DATA, c).map_err(|e| io::Error::other(e.to_string()))?);
        }
        self.stream.write_all(&out)?;
        self.stream.flush()
    }

    /// Send `CLOSE` (ends this direction; idempotent).
    pub fn send_close(&mut self) {
        if self.send.closed {
            return;
        }
        if let Ok(m) = self.send.seal(CLOSE, &[]) {
            let _ = write_raw(&mut self.stream, &m);
        }
    }

    pub fn send_closed(&self) -> bool {
        self.send.closed
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }
}

/// The established channel: both halves and the binding value `h`.
pub struct Established {
    pub reader: EcsReader,
    pub writer: EcsWriter,
    pub binding: [u8; 32],
}

fn established(raw: Counted, hs: &Handshake, initiator: bool) -> Result<Established, SessionFailed> {
    let (k1, k2) = (hs.k1.unwrap(), hs.k2.unwrap());
    let write_stream = raw
        .stream
        .try_clone()
        .map_err(|_| SessionFailed("stream clone"))?;
    Ok(Established {
        binding: hs.binding.unwrap(),
        writer: EcsWriter {
            stream: write_stream,
            send: CipherState::new(if initiator { k1 } else { k2 }),
        },
        reader: EcsReader {
            raw,
            recv: CipherState::new(if initiator { k2 } else { k1 }),
            buf: Vec::new(),
            pos: 0,
            close_received: false,
            truncated: false,
            failed: None,
        },
    })
}

/// The responder's half of the exchange. `in_limit` is the §4.10 (g) bound, counting
/// from the first byte; the caller clears it once the session is established.
pub fn accept(stream: TcpStream, in_limit: Option<u64>) -> Result<Established, SessionFailed> {
    let mut raw = Counted { stream, in_bytes: 0, limit: in_limit };
    // The offer, checked byte by byte: a stream that is not this protocol is refused at
    // the first byte that differs from "ECS" 0x01.
    for &want in OFFER_PREFIX {
        if raw.byte()? != want {
            return Err(SessionFailed("not ECS 0x01"));
        }
    }
    let n = raw.byte()? as usize;
    if n == 0 || n > OFFER_MAX_N {
        return Err(SessionFailed("offer n"));
    }
    let mut offer = OFFER_PREFIX.to_vec();
    offer.push(n as u8);
    let mut names: Vec<Vec<u8>> = Vec::with_capacity(n);
    for _ in 0..n {
        let ln = raw.byte()? as usize;
        if ln == 0 || ln > OFFER_MAX_NAME {
            return Err(SessionFailed("offer name length"));
        }
        let nm = raw.raw(ln)?;
        if nm.iter().any(|&b| !(0x21..=0x7E).contains(&b)) || names.contains(&nm) {
            return Err(SessionFailed("offer name"));
        }
        offer.push(ln as u8);
        offer.extend_from_slice(&nm);
        names.push(nm);
    }
    let mut prologue = PROLOGUE_LABEL.to_vec();
    prologue.extend_from_slice(&offer);
    if names[0] != SUITE {
        // Unsupported offer[0]: skip M1 by its len16, then retry under the first offered
        // suite we support, or 0xFF and close.
        let skip = raw.len16()?;
        raw.raw(skip)?;
        match names.iter().position(|nm| nm == SUITE) {
            None => {
                let _ = write_raw(&mut raw.stream, &[0xFF]);
                return Err(SessionFailed("no offered suite is supported"));
            }
            Some(k) => {
                write_raw(&mut raw.stream, &[k as u8])?;
                prologue.push(k as u8);
            }
        }
    }
    if raw.len16()? != M1_LEN {
        return Err(SessionFailed("m1 length"));
    }
    let mut hs = Handshake::new(Role::Responder, &prologue, Seeds::fresh()?);
    let m1 = raw.raw(M1_LEN)?;
    hs.read_m1(&m1)?;
    let m2 = hs.write_m2()?;
    let mut flight = vec![0x00];
    flight.extend_from_slice(&(m2.len() as u16).to_be_bytes());
    flight.extend_from_slice(&m2);
    write_raw(&mut raw.stream, &flight)?;
    established(raw, &hs, false)
}

/// The initiator's half of the exchange: one suite offered, never narrowed.
pub fn connect(stream: TcpStream) -> Result<Established, SessionFailed> {
    let mut raw = Counted { stream, in_bytes: 0, limit: None };
    let offer = encode_offer(&[SUITE]).expect("one well-formed suite name");
    let mut prologue = PROLOGUE_LABEL.to_vec();
    prologue.extend_from_slice(&offer);
    let mut hs = Handshake::new(Role::Initiator, &prologue, Seeds::fresh()?);
    let m1 = hs.write_m1()?;
    let mut flight = offer;
    flight.extend_from_slice(&(m1.len() as u16).to_be_bytes());
    flight.extend_from_slice(&m1);
    write_raw(&mut raw.stream, &flight)?;
    // A retry to a k we did not offer (we offer one suite), 0xFF, or any other byte:
    // abort.
    if raw.byte()? != 0x00 {
        return Err(SessionFailed("responder refused or retried"));
    }
    if raw.len16()? != M2_LEN {
        return Err(SessionFailed("m2 length"));
    }
    let m2 = raw.raw(M2_LEN)?;
    hs.read_m2(&m2)?;
    established(raw, &hs, true)
}

#[cfg(test)]
mod tests;
