//! Session surface (C-ABI §4.7, DRAFT) — driven through the exported `extern "C"` symbols.
//!
//!   cargo test --release --locked                       # random-ephemeral handshake + transport
//!   cargo test --release --locked --features test-seeds # + seeded vectors (writes
//!                                                       #   output/scratch/session-vectors/rust{,-rev14}.json)
//!                                                       #   + every negative row

use entitycore_codec::session::*;
use entitycore_codec::{EC_INVALID_ARGUMENT, EC_OK, EC_OUT_OF_SPACE};
use std::ptr;

#[cfg_attr(not(feature = "test-seeds"), allow(dead_code))]
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct S(*mut Session);
impl Drop for S {
    fn drop(&mut self) {
        unsafe { ec_session_free(self.0) }
    }
}

fn new_random(role: i32, prologue: &[u8]) -> S {
    let mut p = ptr::null_mut();
    assert_eq!(unsafe { ec_session_new(role, prologue.as_ptr(), prologue.len(), &mut p) }, EC_OK);
    assert!(!p.is_null());
    S(p)
}

fn write_hs(s: &S) -> Result<Vec<u8>, i32> {
    let mut out = vec![0u8; 2048];
    let mut n = 0usize;
    let rc = unsafe { ec_session_write_handshake(s.0, out.as_mut_ptr(), out.len(), &mut n) };
    if rc != EC_OK {
        return Err(rc);
    }
    out.truncate(n);
    Ok(out)
}

fn read_hs(s: &S, m: &[u8]) -> i32 {
    unsafe { ec_session_read_handshake(s.0, m.as_ptr(), m.len()) }
}

fn seal(s: &S, ty: u8, body: &[u8]) -> Result<Vec<u8>, i32> {
    let mut out = vec![0u8; 70000];
    let mut n = 0usize;
    let rc = unsafe { ec_session_seal(s.0, ty, body.as_ptr(), body.len(), out.as_mut_ptr(), out.len(), &mut n) };
    if rc != EC_OK {
        return Err(rc);
    }
    out.truncate(n);
    Ok(out)
}

/// `t` is the full len16be ‖ ciphertext; checks the prefix and opens the ciphertext.
fn open(s: &S, t: &[u8]) -> Result<(u8, Vec<u8>), i32> {
    assert_eq!(u16::from_be_bytes([t[0], t[1]]) as usize, t.len() - 2);
    open_ct(s, &t[2..])
}

fn open_ct(s: &S, ct: &[u8]) -> Result<(u8, Vec<u8>), i32> {
    let mut body = vec![0u8; 70000];
    let (mut ty, mut n) = (0u8, 0usize);
    let rc = unsafe { ec_session_open(s.0, ct.as_ptr(), ct.len(), &mut ty, body.as_mut_ptr(), body.len(), &mut n) };
    if rc != EC_OK {
        return Err(rc);
    }
    body.truncate(n);
    Ok((ty, body))
}

fn hh(s: &S) -> [u8; 32] {
    let mut h = [0u8; 32];
    assert_eq!(unsafe { ec_session_handshake_hash(s.0, h.as_mut_ptr()) }, EC_OK);
    h
}

fn prologue() -> Vec<u8> {
    let suite = EC_SESSION_SUITE.as_bytes();
    let names = [suite.as_ptr()];
    let lens = [suite.len()];
    let mut offer = vec![0u8; 64];
    let mut n = 0usize;
    assert_eq!(unsafe { ec_offer_encode(names.as_ptr(), lens.as_ptr(), 1, offer.as_mut_ptr(), offer.len(), &mut n) },
               EC_OK);
    offer.truncate(n);
    let mut expect = b"ECS\x01\x01\x2c".to_vec();
    expect.extend_from_slice(suite);
    assert_eq!(offer, expect, "offer = \"ECS\" 0x01 ‖ 0x01 ‖ 0x2C ‖ suite");
    let mut p = b"entity-core-session/1".to_vec();
    p.extend_from_slice(&offer);
    p
}

#[test]
fn random_handshake_and_transport() {
    let p = prologue();
    let i = new_random(EC_SESSION_INITIATOR, &p);
    let r = new_random(EC_SESSION_RESPONDER, &p);

    // State misuse is refused without killing the handle.
    assert_eq!(write_hs(&r), Err(EC_INVALID_ARGUMENT));
    assert_eq!(seal(&i, 1, b"x"), Err(EC_INVALID_ARGUMENT));

    // OUT_OF_SPACE reports the size and changes nothing.
    let mut n = 0usize;
    let mut small = [0u8; 10];
    assert_eq!(unsafe { ec_session_write_handshake(i.0, small.as_mut_ptr(), small.len(), &mut n) }, EC_OUT_OF_SPACE);
    assert_eq!(n, EC_SESSION_M1_LEN);

    let m1 = write_hs(&i).unwrap();
    assert_eq!(m1.len(), EC_SESSION_M1_LEN);
    assert_eq!(read_hs(&r, &m1), EC_OK);
    assert_eq!(unsafe { ec_session_is_established(r.0) }, 0);
    let m2 = write_hs(&r).unwrap();
    assert_eq!(m2.len(), EC_SESSION_M2_LEN);
    assert_eq!(unsafe { ec_session_is_established(r.0) }, 1);
    assert_eq!(read_hs(&i, &m2), EC_OK);
    assert_eq!(unsafe { ec_session_is_established(i.0) }, 1);
    assert_eq!(hh(&i), hh(&r));

    // A few transport messages each way (bodies of zeros and empty bodies included).
    for k in 0..5u8 {
        let body = vec![k; k as usize * 7];
        let t = seal(&i, EC_SESSION_DATA, &body).unwrap();
        assert_eq!(t.len(), 2 + 17 + body.len());
        assert_eq!(open(&r, &t).unwrap(), (1, body.clone()));
        let t = seal(&r, EC_SESSION_DATA, &body).unwrap();
        assert_eq!(open(&i, &t).unwrap(), (1, body));
    }
    assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 5);
    assert_eq!(unsafe { ec_session_counter(r.0, EC_SESSION_RECV) }, 5);
    assert_eq!(unsafe { ec_session_counter(i.0, 9) }, u64::MAX);
    assert_eq!(unsafe { ec_session_counter(ptr::null(), EC_SESSION_SEND) }, u64::MAX);

    // Seal argument errors are not terminal.
    assert_eq!(seal(&i, 0, b""), Err(EC_INVALID_ARGUMENT));
    assert_eq!(seal(&i, 3, b""), Err(EC_INVALID_ARGUMENT), "rev 4's REKEY is no longer a type");
    assert_eq!(seal(&i, 1, &vec![1u8; 65535 - 17 + 1]), Err(EC_INVALID_ARGUMENT));
    let max = seal(&i, 1, &vec![1u8; 65535 - 17]).unwrap();
    assert_eq!(max.len(), 2 + 65535);
    assert_eq!(open(&r, &max).unwrap().1.len(), 65535 - 17);

    // Open with too small a body buffer: OUT_OF_SPACE, nonce not consumed, retry works.
    let t = seal(&i, 1, b"hello").unwrap();
    let mut b = [0u8; 2];
    let (mut ty, mut bl) = (0u8, 0usize);
    let rc = unsafe { ec_session_open(r.0, t[2..].as_ptr(), t.len() - 2, &mut ty, b.as_mut_ptr(), b.len(), &mut bl) };
    assert_eq!((rc, bl), (EC_OUT_OF_SPACE, 5));
    assert_eq!(open(&r, &t).unwrap(), (1, b"hello".to_vec()));

    // A replayed message fails and kills the receiving handle.
    assert_eq!(open(&r, &t), Err(EC_SESSION_FAILED));
    assert_eq!(seal(&r, 1, b""), Err(EC_SESSION_FAILED));
    assert_eq!(unsafe { ec_session_is_established(r.0) }, 0);
}

#[test]
fn short_ciphertext_and_offer_abi() {
    let p = prologue();
    let i = new_random(EC_SESSION_INITIATOR, &p);
    let r = new_random(EC_SESSION_RESPONDER, &p);
    let m1 = write_hs(&i).unwrap();
    assert_eq!(read_hs(&r, &m1), EC_OK);
    let m2 = write_hs(&r).unwrap();
    assert_eq!(read_hs(&i, &m2), EC_OK);
    assert_eq!(open_ct(&r, &[0u8; 16]), Err(EC_SESSION_FAILED));

    let off = &p[21..];
    let mut tail = off.to_vec();
    tail.extend_from_slice(&m1);
    let (mut n, mut used) = (0usize, 0usize);
    assert_eq!(unsafe { ec_offer_parse(tail.as_ptr(), tail.len(), &mut n, &mut used) }, EC_OK);
    assert_eq!((n, used), (1, off.len()));
    assert_eq!(unsafe { ec_offer_parse(tail.as_ptr(), off.len() - 1, &mut n, &mut used) },
               entitycore_codec::EC_DECODE_ERROR);
}

#[cfg(feature = "test-seeds")]
mod seeded {
    use super::*;
    use entitycore_codec::ec_impl_info;

    const X_I: [u8; 32] = [0x11; 32];
    const X_R: [u8; 32] = [0x22; 32];
    const M: [u8; 32] = [0x44; 32];

    fn mlkem_seed() -> [u8; 64] {
        let mut s = [0x33u8; 64];
        s[32..].fill(0x34);
        s
    }

    fn new_seeded(role: i32, prologue: &[u8]) -> S {
        let mut p = ptr::null_mut();
        let seed = mlkem_seed();
        let rc = unsafe {
            ec_session_new_seeded(role, prologue.as_ptr(), prologue.len(),
                                  if role == EC_SESSION_INITIATOR { X_I.as_ptr() } else { X_R.as_ptr() },
                                  seed.as_ptr(), M.as_ptr(), &mut p)
        };
        assert_eq!(rc, EC_OK);
        S(p)
    }

    fn split_keys(s: &S) -> ([u8; 32], [u8; 32]) {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        assert_eq!(unsafe { ec_session_test_split_keys(s.0, a.as_mut_ptr(), b.as_mut_ptr()) }, EC_OK);
        (a, b)
    }

    /// Seeded pair, through the handshake; returns (i, r, m1, m2, h_after_m1).
    fn pair(p_i: &[u8], p_r: &[u8]) -> (S, S, Vec<u8>, Vec<u8>, [u8; 32]) {
        let i = new_seeded(EC_SESSION_INITIATOR, p_i);
        let r = new_seeded(EC_SESSION_RESPONDER, p_r);
        let m1 = write_hs(&i).unwrap();
        let h1 = unsafe { (*i.0).test_h_after_m1() };
        // C-ABI §4.7: the public call answers the running h before establishment.
        assert_eq!(hh(&i), h1, "ec_session_handshake_hash after M1 is h_after_m1");
        assert_eq!(read_hs(&r, &m1), EC_OK);
        if p_i == p_r {
            assert_eq!(hh(&r), h1, "the responder's h after reading M1 equals the initiator's");
        }
        let m2 = write_hs(&r).unwrap();
        (i, r, m1, m2, h1)
    }

    fn established_pair() -> (S, S) {
        let p = prologue();
        let (i, r, _, m2, _) = pair(&p, &p);
        assert_eq!(read_hs(&i, &m2), EC_OK);
        (i, r)
    }

    /// Same handshake twice → same bytes (the seeded path is fully deterministic).
    #[test]
    fn seeded_is_deterministic() {
        let p = prologue();
        let (_, _, a1, a2, _) = pair(&p, &p);
        let (_, _, b1, b2, _) = pair(&p, &p);
        assert_eq!((a1, a2), (b1, b2));
    }

    /// A ciphertext (no length prefix) of plaintext `pt` under key `k` at nonce `n`
    /// (Noise ChaChaPoly, ad empty) — wire input the seal refuses to make.
    pub(super) fn craft(k: &[u8; 32], n: u64, pt: &[u8]) -> Vec<u8> {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let c = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(k));
        let mut nn = [0u8; 12];
        nn[4..].copy_from_slice(&n.to_le_bytes());
        c.encrypt(chacha20poly1305::Nonce::from_slice(&nn), Payload { msg: pt, aad: &[] }).unwrap()
    }

    fn alive(s: &S) -> bool {
        unsafe { ec_session_is_established(s.0) == 1 }
    }

    /// `pt` crafted under k1 at nonce 0, opened at a fresh responder: (code, alive after).
    fn open_crafted(pt: &[u8]) -> (i32, bool) {
        let (i, r) = established_pair();
        let (k1, _) = split_keys(&i);
        let rc = open_ct(&r, &craft(&k1, 0, pt)).err().unwrap_or(EC_OK);
        (rc, alive(&r))
    }

    fn negatives() -> Vec<(&'static str, i32)> {
        let p = prologue();
        let mut out = Vec::new();
        let rc_of = |r: Result<(u8, Vec<u8>), i32>| r.err().unwrap_or(EC_OK);

        // ek_not_reduced — first 12-bit coefficient of ek (M1 bytes 32..34) set to 0xD01.
        let i = new_seeded(EC_SESSION_INITIATOR, &p);
        let r = new_seeded(EC_SESSION_RESPONDER, &p);
        let mut m1 = write_hs(&i).unwrap();
        m1[32] = 0x01;
        m1[33] = (m1[33] & 0xF0) | 0x0D;
        let rc = read_hs(&r, &m1);
        assert_eq!(write_hs(&r), Err(EC_SESSION_FAILED), "terminal after ek_not_reduced");
        out.push(("ek_not_reduced", rc));

        // m1_short
        let i = new_seeded(EC_SESSION_INITIATOR, &p);
        let r = new_seeded(EC_SESSION_RESPONDER, &p);
        let m1 = write_hs(&i).unwrap();
        let rc = read_hs(&r, &m1[..m1.len() - 1]);
        assert_eq!(read_hs(&r, &m1), EC_SESSION_FAILED, "terminal after m1_short");
        out.push(("m1_short", rc));

        // m2_bad_tag — last byte of M2 flipped.
        let (i, _r, _, mut m2, _) = pair(&p, &p);
        *m2.last_mut().unwrap() ^= 0x01;
        let rc = read_hs(&i, &m2);
        assert!(!alive(&i));
        assert_eq!(seal(&i, 1, b""), Err(EC_SESSION_FAILED));
        out.push(("m2_bad_tag", rc));

        // m2_ekem1_flip — first byte of the encrypted ekem1 (M2 offset 32) flipped.
        let (i, _r, _, mut m2, _) = pair(&p, &p);
        m2[32] ^= 0x01;
        out.push(("m2_ekem1_flip", read_hs(&i, &m2)));

        // prologue_differs — responder used prologue ‖ 0x00.
        let mut p2 = p.clone();
        p2.push(0x00);
        let (i, _r, _, m2, _) = pair(&p, &p2);
        out.push(("prologue_differs", read_hs(&i, &m2)));

        // Controls for the crafted rows: the same construction without the defect opens.
        assert_eq!(open_crafted(b"\x01a"), (EC_OK, true), "control: 01 61 (DATA \"a\")");
        assert_eq!(open_crafted(b"\x01"), (EC_OK, true), "control: 01 (DATA, empty body)");
        assert_eq!(open_crafted(b"\x02"), (EC_OK, true), "control: 02 (CLOSE)");

        // ciphertext_short — 16 bytes: a tag and no type byte.
        let (i, r) = established_pair();
        let (k1, _) = split_keys(&i);
        out.push(("ciphertext_short", rc_of(open_ct(&r, &craft(&k1, 0, b"\x01")[..16]))));
        assert!(!alive(&r));

        // ciphertext_long — 65,536 bytes.
        let (_i, r) = established_pair();
        out.push(("ciphertext_long", rc_of(open_ct(&r, &vec![0u8; 65536]))));
        assert!(!alive(&r));

        // transport_bad_tag — a crafted DATA "a" with its last byte flipped.
        let (i, r) = established_pair();
        let (k1, _) = split_keys(&i);
        let mut ct = craft(&k1, 0, b"\x01a");
        *ct.last_mut().unwrap() ^= 0x01;
        out.push(("transport_bad_tag", rc_of(open_ct(&r, &ct))));
        assert!(!alive(&r));

        // replayed — the same DATA opened twice.
        let (i, r) = established_pair();
        let (k1, _) = split_keys(&i);
        let ct = craft(&k1, 0, b"\x01a");
        assert_eq!(open_ct(&r, &ct), Ok((1, b"a".to_vec())));
        out.push(("replayed", rc_of(open_ct(&r, &ct))));
        assert!(!alive(&r));

        // type_zero (plaintext 00), unknown_type (03 — rev 4's REKEY), rev4_layout (61 01 —
        // rev 4's DATA "a", which is type 0x61 now), close_with_body (02 61).
        for (name, pt) in [("type_zero", &b"\x00"[..]), ("unknown_type", b"\x03"), ("rev4_layout", b"a\x01"),
                           ("close_with_body", b"\x02a")] {
            let (rc, live) = open_crafted(pt);
            assert!(!live, "{name} is terminal");
            out.push((name, rc));
        }

        // open_after_close — the receiver opened a CLOSE; the next message is a valid DATA.
        let (i, r) = established_pair();
        let t = seal(&i, EC_SESSION_CLOSE, b"").unwrap();
        assert_eq!(open(&r, &t), Ok((EC_SESSION_CLOSE, Vec::new())));
        let (k1, _) = split_keys(&i);
        out.push(("open_after_close", rc_of(open_ct(&r, &craft(&k1, 1, b"\x01a")))));
        assert!(!alive(&r));

        // Seal-side caller errors: EC_INVALID_ARGUMENT, not terminal, no nonce consumed.
        let (i, _r) = established_pair();
        out.push(("seal_unknown_type", seal(&i, 3, b"").err().unwrap_or(EC_OK)));
        out.push(("seal_close_with_body", seal(&i, EC_SESSION_CLOSE, b"a").err().unwrap_or(EC_OK)));
        out.push(("seal_too_long", seal(&i, EC_SESSION_DATA, &vec![0u8; 65535 - 16]).err().unwrap_or(EC_OK)));
        assert!(alive(&i));
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 0);

        // seal_after_close — the sender sealed CLOSE, then seals DATA.
        let (i, _r) = established_pair();
        seal(&i, EC_SESSION_CLOSE, b"").unwrap();
        out.push(("seal_after_close", seal(&i, EC_SESSION_DATA, b"a").err().unwrap_or(EC_OK)));
        assert!(alive(&i), "seal after CLOSE is not terminal");
        out
    }

    /// The C-ABI-SESSION-VECTORS-DRAFT.md negative rows, in its order, with the codes §4.7 fixes:
    /// a caller error at seal is EC_INVALID_ARGUMENT (session alive), every wire or crypto
    /// failure is EC_SESSION_FAILED (terminal).
    #[test]
    fn every_negative_row_has_its_code() {
        let f = EC_SESSION_FAILED;
        let a = EC_INVALID_ARGUMENT;
        let want = [("ek_not_reduced", f), ("m1_short", f), ("m2_bad_tag", f), ("m2_ekem1_flip", f),
                    ("prologue_differs", f), ("ciphertext_short", f), ("ciphertext_long", f),
                    ("transport_bad_tag", f), ("replayed", f), ("type_zero", f), ("unknown_type", f),
                    ("rev4_layout", f), ("close_with_body", f), ("open_after_close", f),
                    ("seal_unknown_type", a), ("seal_close_with_body", a), ("seal_too_long", a),
                    ("seal_after_close", a)];
        assert_eq!(negatives(), want.to_vec());
    }

    fn hs_json(ind: &str, p: &[u8], m1: &[u8], m2: &[u8], h1: &[u8], h: &[u8], k1: &[u8], k2: &[u8]) -> String {
        [("prologue", p), ("m1", m1), ("m2", m2), ("h_after_m1", h1), ("h", h), ("k1", k1), ("k2", k2)]
            .iter()
            .map(|(k, v)| format!("{ind}\"{k}\": \"{}\"", hex(v)))
            .collect::<Vec<_>>()
            .join(",\n")
    }

    /// A full seeded handshake under prologue `p` at both ends; asserts both ends agree.
    fn handshake_fields(p: &[u8]) -> (S, S, Vec<u8>, Vec<u8>, [u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        let (i, r, m1, m2, h_after_m1) = pair(p, p);
        assert_eq!(m1.len(), 1216);
        assert_eq!(m2.len(), 1152);
        assert_eq!(read_hs(&i, &m2), EC_OK);
        let h = hh(&i);
        assert_eq!(h, hh(&r), "initiator and responder h must agree");
        let (k1, k2) = split_keys(&i);
        assert_eq!(split_keys(&r), (k1, k2), "both sides' Split() keys must agree");
        (i, r, m1, m2, h_after_m1, h, k1, k2)
    }

    #[test]
    fn vectors_json() {
        let p = prologue();
        let (i, r, m1, m2, h_after_m1, h, k1, k2) = handshake_fields(&p);

        // retry_k1: P' = P ‖ 0x01, same seeds — the derivation only.
        let mut rp = p.clone();
        rp.push(0x01);
        let (_ri, _rr, rm1, rm2, rh1, rh, rk1, rk2) = handshake_fields(&rp);
        assert_eq!((&rm1, rk1, rk2), (&m1, k1, k2), "the prologue enters h only: M1 and Split() unchanged");
        assert_ne!(rh, h);
        assert_ne!(rm2, m2, "M2's tags are over h");

        // transport: in order; every row opened; each recomputed from k1/k2 by definition.
        let mut tr = Vec::new();
        let rows: [(&str, u8, &[u8]); 7] = [
            ("i2r", 1, b"a"), ("i2r", 1, b"bb"), ("r2i", 1, b""), ("r2i", 1, b"d"), ("i2r", 1, b"ccc"),
            ("r2i", 2, b""), ("i2r", 2, b"")];
        let (mut n_i2r, mut n_r2i) = (0u64, 0u64);
        for (dir, ty, body) in rows {
            let (snd, rcv) = if dir == "i2r" { (&i, &r) } else { (&r, &i) };
            let t = seal(snd, ty, body).unwrap();
            assert_eq!(open(rcv, &t).unwrap(), (ty, body.to_vec()));
            let (k, n) = if dir == "i2r" { (&k1, &mut n_i2r) } else { (&k2, &mut n_r2i) };
            let mut pt = vec![ty];
            pt.extend_from_slice(body);
            let mut want = ((pt.len() + 16) as u16).to_be_bytes().to_vec();
            want.extend_from_slice(&craft(k, *n, &pt));
            assert_eq!(t, want, "row {dir} {ty} = len16 ‖ ENCRYPT(k, {n}, \"\", type ‖ body)");
            *n += 1;
            tr.push(format!("    {{\"dir\": \"{dir}\", \"type\": {ty}, \"body\": \"{}\", \"t\": \"{}\"}}",
                            hex(body), hex(&t)));
        }
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 4);
        assert_eq!(unsafe { ec_session_counter(r.0, EC_SESSION_SEND) }, 3);

        let neg: Vec<String> = negatives().into_iter().map(|(k, v)| format!("    \"{k}\": {v}")).collect();
        let impl_info = unsafe { std::ffi::CStr::from_ptr(ec_impl_info()) }.to_str().unwrap().to_string();

        let json = format!(
            "{{\n  \"impl\": \"{impl_info}\",\n{},\n  \"retry_k1\": {{\n{}\n  }},\n  \"transport\": [\n{}\n  ],\n  \
             \"negative\": {{\n{}\n  }}\n}}\n",
            hs_json("  ", &p, &m1, &m2, &h_after_m1, &h, &k1, &k2),
            hs_json("    ", &rp, &rm1, &rm2, &rh1, &rh, &rk1, &rk2),
            tr.join(",\n"), neg.join(",\n"));
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../output/scratch/session-vectors");
        std::fs::create_dir_all(&dir).unwrap();
        // rust-rev14.json is the revision-14 set by name; rust.json is the path the gate reads.
        std::fs::write(dir.join("rust-rev14.json"), &json).unwrap();
        std::fs::write(dir.join("rust.json"), &json).unwrap();
        println!("{json}");
    }
}

/// Revision 14: plaintext type ‖ body, DATA and CLOSE only, no REKEY, no padding, no key
/// limit, CLOSE ends a direction. Every test here drives only the exported symbols.
#[cfg(feature = "test-seeds")]
mod rev14 {
    use super::seeded::craft;
    use super::*;

    fn seeded(role: i32, p: &[u8]) -> S {
        let mut s = [0x33u8; 64];
        s[32..].fill(0x34);
        let mut out = ptr::null_mut();
        let x = if role == EC_SESSION_INITIATOR { [0x11u8; 32] } else { [0x22u8; 32] };
        assert_eq!(unsafe {
            ec_session_new_seeded(role, p.as_ptr(), p.len(), x.as_ptr(), s.as_ptr(), [0x44u8; 32].as_ptr(), &mut out)
        }, EC_OK);
        S(out)
    }

    /// Established seeded pair and the Split() keys (k1 i→r, k2 r→i).
    fn pair() -> (S, S, [u8; 32], [u8; 32]) {
        let p = prologue();
        let i = seeded(EC_SESSION_INITIATOR, &p);
        let r = seeded(EC_SESSION_RESPONDER, &p);
        assert_eq!(read_hs(&r, &write_hs(&i).unwrap()), EC_OK);
        assert_eq!(read_hs(&i, &write_hs(&r).unwrap()), EC_OK);
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        assert_eq!(unsafe { ec_session_test_split_keys(i.0, a.as_mut_ptr(), b.as_mut_ptr()) }, EC_OK);
        (i, r, a, b)
    }

    fn alive(s: &S) -> bool {
        unsafe { ec_session_is_established(s.0) == 1 }
    }

    #[test]
    fn the_type_byte_comes_first_and_nothing_is_padded() {
        let (i, r, k1, _) = pair();
        let t0 = seal(&i, EC_SESSION_DATA, b"a").unwrap();
        assert_eq!(&t0[..2], &[0, 18]);
        assert_eq!(&t0[2..], &craft(&k1, 0, b"\x01a")[..]);
        assert_eq!(open(&r, &t0).unwrap(), (1, b"a".to_vec()));
        let t1 = seal(&i, EC_SESSION_DATA, b"").unwrap();
        assert_eq!(&t1[2..], &craft(&k1, 1, b"\x01")[..], "an empty DATA is the 17-byte minimum");
        assert_eq!(open(&r, &t1).unwrap(), (1, Vec::new()));
        // A body ending in zeros is not stripped.
        let t2 = seal(&i, EC_SESSION_DATA, b"\x00\x00").unwrap();
        assert_eq!(open(&r, &t2).unwrap(), (1, vec![0, 0]));
    }

    #[test]
    fn no_key_limit_and_no_rekey() {
        // Rev 4 required a REKEY as the key's 65,536th message; rev 14 has none: message
        // 65,537 (nonce 65536) is still under k1.
        let (i, r, k1, _) = pair();
        for n in 0..=65536u64 {
            let t = seal(&i, 1, b"z").unwrap();
            if n == 65536 {
                assert_eq!(&t[2..], &craft(&k1, n, b"\x01z")[..]);
            }
            assert_eq!(open(&r, &t).unwrap(), (1, b"z".to_vec()), "message {n}");
        }
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 65537);
    }

    #[test]
    fn seal_type_other_than_data_or_close_is_invalid_argument_and_not_terminal() {
        let (i, r, _, _) = pair();
        for ty in [0u8, 3, 4, 0x80, 0xFF] {
            assert_eq!(seal(&i, ty, b"x"), Err(EC_INVALID_ARGUMENT), "type {ty}");
        }
        assert_eq!(seal(&i, EC_SESSION_CLOSE, b"x"), Err(EC_INVALID_ARGUMENT));
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 0, "no nonce consumed");
        let t = seal(&i, 1, b"x").unwrap();
        assert_eq!(open(&r, &t).unwrap(), (1, b"x".to_vec()));
    }

    #[test]
    fn open_unknown_type_fails_terminally() {
        for pt in [&b"\x00"[..], b"\x03", b"\x04a", b"\x80", b"\xff\x00", b"a\x01"] {
            let (_i, r, k1, _) = pair();
            assert_eq!(open_ct(&r, &craft(&k1, 0, pt)), Err(EC_SESSION_FAILED), "plaintext {pt:?}");
            assert!(!alive(&r));
        }
    }

    #[test]
    fn open_close_with_a_body_fails_terminally() {
        let (_i, r, k1, _) = pair();
        assert_eq!(open_ct(&r, &craft(&k1, 0, b"\x02\x00")), Err(EC_SESSION_FAILED));
        assert!(!alive(&r));
    }

    #[test]
    fn close_ends_the_send_direction_only() {
        let (i, r, _, _) = pair();
        let t = seal(&i, EC_SESSION_CLOSE, b"").unwrap();
        assert_eq!(t.len(), 2 + 17);
        assert_eq!(open(&r, &t).unwrap(), (2, Vec::new()));
        for ty in [EC_SESSION_DATA, EC_SESSION_CLOSE] {
            assert_eq!(seal(&i, ty, b""), Err(EC_INVALID_ARGUMENT), "seal type {ty} after CLOSE");
        }
        assert!(alive(&i), "a seal after CLOSE is a caller error, not terminal");
        // The other direction still runs, and closes.
        let t = seal(&r, 1, b"still").unwrap();
        assert_eq!(open(&i, &t).unwrap(), (1, b"still".to_vec()));
        let t = seal(&r, EC_SESSION_CLOSE, b"").unwrap();
        assert_eq!(open(&i, &t).unwrap(), (2, Vec::new()));
    }

    #[test]
    fn anything_opened_after_close_fails_terminally() {
        for next in [&b"\x01a"[..], b"\x01", b"\x02"] {
            let (_i, r, k1, _) = pair();
            assert_eq!(open_ct(&r, &craft(&k1, 0, b"\x02")), Ok((2, Vec::new())));
            assert_eq!(open_ct(&r, &craft(&k1, 1, next)), Err(EC_SESSION_FAILED));
            assert!(!alive(&r));
        }
    }

    #[test]
    fn out_of_space_consumes_no_nonce() {
        let (i, r, k1, _) = pair();
        let mut small = [0u8; 4];
        let mut n = 0usize;
        let rc = unsafe { ec_session_seal(i.0, EC_SESSION_CLOSE, ptr::null(), 0, small.as_mut_ptr(), small.len(), &mut n) };
        assert_eq!((rc, n), (EC_OUT_OF_SPACE, 2 + 17));
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 0);
        let t = seal(&i, EC_SESSION_CLOSE, b"").unwrap();
        assert_eq!(&t[2..], &craft(&k1, 0, b"\x02")[..], "the retry is the nonce-0 CLOSE");
        assert_eq!(open(&r, &t).unwrap(), (2, Vec::new()));
    }
}
