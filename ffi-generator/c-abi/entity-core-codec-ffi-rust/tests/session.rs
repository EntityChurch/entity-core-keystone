//! Session surface (C-ABI §4.7, DRAFT) — driven through the exported `extern "C"` symbols.
//!
//!   cargo test --release --locked                       # random-ephemeral handshake + transport
//!   cargo test --release --locked --features test-seeds # + seeded vectors (writes
//!                                                       #   output/scratch/session-vectors/rust{,-rev4}.json)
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

fn seal(s: &S, ty: u8, body: &[u8], pad: usize) -> Result<Vec<u8>, i32> {
    let mut out = vec![0u8; 70000];
    let mut n = 0usize;
    let rc = unsafe { ec_session_seal(s.0, ty, body.as_ptr(), body.len(), pad, out.as_mut_ptr(), out.len(), &mut n) };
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
    assert_eq!(seal(&i, 1, b"x", 0), Err(EC_INVALID_ARGUMENT));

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

    // A few transport messages each way, with padding and a signalled REKEY each way.
    let uses = |s: &S, d| unsafe { ec_session_key_uses(s.0, d) };
    for d in [EC_SESSION_SEND, EC_SESSION_RECV] {
        assert_eq!((uses(&i, d), uses(&r, d)), (0, 0), "a fresh key after the handshake");
    }
    for k in 0..5u8 {
        let body = vec![k + 1; k as usize * 7];
        let t = seal(&i, EC_SESSION_DATA, &body, k as usize).unwrap();
        assert_eq!(open(&r, &t).unwrap(), (1, body.clone()));
        let t = seal(&r, EC_SESSION_DATA, &body, 0).unwrap();
        assert_eq!(open(&i, &t).unwrap(), (1, body));
        if k == 2 {
            assert_eq!((uses(&i, EC_SESSION_SEND), uses(&r, EC_SESSION_RECV)), (3, 3));
            for (a, b) in [(&i, &r), (&r, &i)] {
                let t = seal(a, EC_SESSION_REKEY, b"", 1).unwrap();
                assert_eq!(uses(a, EC_SESSION_SEND), 0, "Rekey() on the send state after sealing REKEY");
                assert_eq!(open(b, &t).unwrap(), (EC_SESSION_REKEY, Vec::new()));
                assert_eq!(uses(b, EC_SESSION_RECV), 0, "Rekey() on the receive state after opening REKEY");
            }
        }
    }
    // The nonce continues across Rekey(); the key's use count restarted at it.
    assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 6);
    assert_eq!(unsafe { ec_session_counter(r.0, EC_SESSION_RECV) }, 6);
    assert_eq!(uses(&i, EC_SESSION_SEND), 2);
    assert_eq!(uses(&r, EC_SESSION_RECV), 2);
    assert_eq!(unsafe { ec_session_counter(i.0, 9) }, u64::MAX);
    assert_eq!(uses(&i, 9), u64::MAX);
    assert_eq!(uses(&i, 0), u64::MAX);
    assert_eq!(unsafe { ec_session_key_uses(ptr::null(), EC_SESSION_SEND) }, u64::MAX);

    // Seal argument errors are not terminal.
    assert_eq!(seal(&i, 0, b"", 0), Err(EC_INVALID_ARGUMENT));
    assert_eq!(seal(&i, 1, &vec![1u8; 65535 - 17 + 1], 0), Err(EC_INVALID_ARGUMENT));
    let max = seal(&i, 1, &vec![1u8; 65535 - 17], 0).unwrap();
    assert_eq!(max.len(), 2 + 65535);
    assert_eq!(open(&r, &max).unwrap().1.len(), 65535 - 17);

    // Open with too small a body buffer: OUT_OF_SPACE, nonce not consumed, retry works.
    let t = seal(&i, 1, b"hello", 3).unwrap();
    let mut b = [0u8; 2];
    let (mut ty, mut bl) = (0u8, 0usize);
    let rc = unsafe { ec_session_open(r.0, t[2..].as_ptr(), t.len() - 2, &mut ty, b.as_mut_ptr(), b.len(), &mut bl) };
    assert_eq!((rc, bl), (EC_OUT_OF_SPACE, 5));
    assert_eq!(open(&r, &t).unwrap(), (1, b"hello".to_vec()));

    // A replayed message fails and kills the receiving handle.
    assert_eq!(open(&r, &t), Err(EC_SESSION_FAILED));
    assert_eq!(seal(&r, 1, b"", 0), Err(EC_SESSION_FAILED));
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
        assert_eq!(read_hs(&r, &m1), EC_OK);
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

    fn negatives() -> Vec<(&'static str, i32)> {
        let p = prologue();
        let mut out = Vec::new();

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
        assert_eq!(unsafe { ec_session_is_established(i.0) }, 0);
        assert_eq!(seal(&i, 1, b"", 0), Err(EC_SESSION_FAILED));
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

        // zero_plaintext — an all-zero plaintext sealed with the test split key k1 at
        // nonce 0 (Noise ChaChaPoly, ad = empty), opened by the responder.
        let (i, r) = established_pair();
        let (k1, _) = split_keys(&i);
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let c = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&k1));
        let ct = c.encrypt(chacha20poly1305::Nonce::from_slice(&[0u8; 12]), Payload { msg: &[0u8; 4], aad: &[] })
                  .unwrap();
        // sanity: the same construction with a non-zero type opens fine on a twin pair.
        let (i2, r2) = established_pair();
        let ok = c.encrypt(chacha20poly1305::Nonce::from_slice(&[0u8; 12]), Payload { msg: &[0x61, 0x01, 0, 0], aad: &[] })
                  .unwrap();
        assert_eq!(open_ct(&r2, &ok), Ok((1, b"a".to_vec())));
        drop((i2, i));
        out.push(("zero_plaintext", open_ct(&r, &ct).err().unwrap_or(EC_OK)));

        // A ciphertext of `pt` under the test split key k1 at nonce n (Noise ChaChaPoly, ad empty).
        let craft = |k1: &[u8; 32], n: u64, pt: &[u8]| {
            let c = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(k1));
            let mut nn = [0u8; 12];
            nn[4..].copy_from_slice(&n.to_le_bytes());
            c.encrypt(chacha20poly1305::Nonce::from_slice(&nn), Payload { msg: pt, aad: &[] }).unwrap()
        };
        let rc_of = |r: Result<(u8, Vec<u8>), i32>| r.err().unwrap_or(EC_OK);

        // seal_data_at_key_limit / open_data_at_key_limit — i2r key has protected 65,535.
        let (i, r) = established_pair();
        let (k1, _) = split_keys(&i);
        for _ in 0..65535u32 {
            let t = seal(&i, EC_SESSION_DATA, b"z", 0).unwrap();
            open(&r, &t).unwrap();
        }
        assert_eq!(unsafe { ec_session_key_uses(i.0, EC_SESSION_SEND) }, 65535);
        assert_eq!(unsafe { ec_session_key_uses(r.0, EC_SESSION_RECV) }, 65535);
        let rc = seal(&i, EC_SESSION_DATA, b"z", 0).err().unwrap_or(EC_OK);
        assert_eq!(unsafe { ec_session_is_established(i.0) }, 1, "seal at the key limit is not terminal");
        out.push(("seal_data_at_key_limit", rc));
        let rc = rc_of(open_ct(&r, &craft(&k1, 65535, b"z\x01")));
        assert_eq!(unsafe { ec_session_is_established(r.0) }, 0, "open at the key limit is terminal");
        out.push(("open_data_at_key_limit", rc));

        // rekey_with_body — a REKEY whose body is "a", at nonce 0.
        let (i, r) = established_pair();
        let (k1, _) = split_keys(&i);
        out.push(("rekey_with_body", rc_of(open_ct(&r, &craft(&k1, 0, b"a\x03")))));
        assert_eq!(unsafe { ec_session_is_established(r.0) }, 0);

        // unknown_type — a type-4 message (empty body), at nonce 0.
        let (i, r) = established_pair();
        let (k1, _) = split_keys(&i);
        out.push(("unknown_type", rc_of(open_ct(&r, &craft(&k1, 0, b"\x04")))));
        assert_eq!(unsafe { ec_session_is_established(r.0) }, 0);

        // seal_after_close — the sender sealed CLOSE, then seals DATA.
        let (i, _r) = established_pair();
        seal(&i, EC_SESSION_CLOSE, b"", 0).unwrap();
        out.push(("seal_after_close", seal(&i, EC_SESSION_DATA, b"a", 0).err().unwrap_or(EC_OK)));
        assert_eq!(unsafe { ec_session_is_established(i.0) }, 1, "seal after CLOSE is not terminal");

        // open_after_close — the receiver opened a CLOSE; the next message is a valid DATA.
        let (i, r) = established_pair();
        let t = seal(&i, EC_SESSION_CLOSE, b"", 0).unwrap();
        assert_eq!(open(&r, &t), Ok((EC_SESSION_CLOSE, Vec::new())));
        let (k1, _) = split_keys(&i);
        out.push(("open_after_close", rc_of(open_ct(&r, &craft(&k1, 1, b"a\x01")))));
        assert_eq!(unsafe { ec_session_is_established(r.0) }, 0);
        out
    }

    /// The SESSION-VECTORS-DRAFT.md negative rows, in its order, with the codes §4.7 fixes:
    /// a caller error at seal is EC_INVALID_ARGUMENT (session alive), every wire or crypto
    /// failure is EC_SESSION_FAILED (terminal).
    #[test]
    fn every_negative_row_has_its_code() {
        let want = [("ek_not_reduced", EC_SESSION_FAILED), ("m1_short", EC_SESSION_FAILED),
                    ("m2_bad_tag", EC_SESSION_FAILED), ("m2_ekem1_flip", EC_SESSION_FAILED),
                    ("prologue_differs", EC_SESSION_FAILED), ("zero_plaintext", EC_SESSION_FAILED),
                    ("seal_data_at_key_limit", EC_INVALID_ARGUMENT), ("open_data_at_key_limit", EC_SESSION_FAILED),
                    ("rekey_with_body", EC_SESSION_FAILED), ("unknown_type", EC_SESSION_FAILED),
                    ("seal_after_close", EC_INVALID_ARGUMENT), ("open_after_close", EC_SESSION_FAILED)];
        assert_eq!(negatives(), want.to_vec());
    }

    #[test]
    fn vectors_json() {
        let p = prologue();
        let (i, r, m1, m2, h_after_m1) = pair(&p, &p);
        assert_eq!(m1.len(), 1216);
        assert_eq!(m2.len(), 1152);
        assert_eq!(read_hs(&i, &m2), EC_OK);
        let h = hh(&i);
        assert_eq!(h, hh(&r), "initiator and responder h must agree");
        let (k1, k2) = split_keys(&i);
        assert_eq!(split_keys(&r), (k1, k2), "both sides' Split() keys must agree");

        // transport: in order, across a REKEY in each direction; every row opened.
        let mut tr = Vec::new();
        let rows: [(&str, u8, &[u8], usize); 8] = [
            ("i2r", 1, b"a", 0), ("i2r", 1, b"bb", 3), ("r2i", 1, b"", 0), ("i2r", 3, b"", 0),
            ("i2r", 1, b"ccc", 0), ("r2i", 3, b"", 2), ("r2i", 1, b"dd", 0), ("r2i", 2, b"", 0)];
        for (dir, ty, body, pad) in rows {
            let (snd, rcv) = if dir == "i2r" { (&i, &r) } else { (&r, &i) };
            let t = seal(snd, ty, body, pad).unwrap();
            assert_eq!(open(rcv, &t).unwrap(), (ty, body.to_vec()));
            tr.push(format!("    {{\"dir\": \"{dir}\", \"type\": {ty}, \"body\": \"{}\", \"pad\": {pad}, \"t\": \"{}\"}}",
                            hex(body), hex(&t)));
        }
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 4);
        assert_eq!(unsafe { ec_session_key_uses(i.0, EC_SESSION_SEND) }, 1);
        assert_eq!(unsafe { ec_session_counter(r.0, EC_SESSION_SEND) }, 4);
        assert_eq!(unsafe { ec_session_key_uses(r.0, EC_SESSION_SEND) }, 2, "dd and the CLOSE, under the new key");

        // key_limit: fresh pair from the same seeds; i2r only; every message opened.
        let (ai, ar) = established_pair();
        let (mut t65534, mut t65535, mut t65536) = (Vec::new(), Vec::new(), Vec::new());
        for n in 0..=65536u64 {
            let (ty, body): (u8, &[u8]) = if n == 65535 { (EC_SESSION_REKEY, b"") } else { (EC_SESSION_DATA, b"z") };
            let t = seal(&ai, ty, body, 0).unwrap();
            assert_eq!(open(&ar, &t).unwrap(), (ty, body.to_vec()), "message {n}");
            match n {
                65534 => t65534 = t,
                65535 => t65535 = t,
                65536 => t65536 = t,
                _ => {}
            }
        }
        assert_eq!(unsafe { ec_session_counter(ai.0, EC_SESSION_SEND) }, 65537);
        assert_eq!(unsafe { ec_session_counter(ar.0, EC_SESSION_RECV) }, 65537);
        assert_eq!(unsafe { ec_session_key_uses(ai.0, EC_SESSION_SEND) }, 1);
        assert_eq!(unsafe { ec_session_key_uses(ar.0, EC_SESSION_RECV) }, 1);

        let neg: Vec<String> = negatives().into_iter().map(|(k, v)| format!("    \"{k}\": {v}")).collect();
        let impl_info = unsafe { std::ffi::CStr::from_ptr(ec_impl_info()) }.to_str().unwrap().to_string();

        let json = format!(
            "{{\n  \"impl\": \"{impl_info}\",\n  \"prologue\": \"{}\",\n  \"m1\": \"{}\",\n  \"m2\": \"{}\",\n  \
             \"h_after_m1\": \"{}\",\n  \"h\": \"{}\",\n  \"k1\": \"{}\",\n  \"k2\": \"{}\",\n  \"transport\": [\n{}\n  ],\n  \
             \"key_limit\": {{\n    \"t_65534\": \"{}\",\n    \"t_65535\": \"{}\",\n    \"t_65536\": \"{}\"\n  }},\n  \"negative\": {{\n{}\n  }}\n}}\n",
            hex(&p), hex(&m1), hex(&m2), hex(&h_after_m1), hex(&h), hex(&k1), hex(&k2), tr.join(",\n"),
            hex(&t65534), hex(&t65535), hex(&t65536), neg.join(",\n"));
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../output/scratch/session-vectors");
        std::fs::create_dir_all(&dir).unwrap();
        // rust-rev4.json is the revision-4 set by name; rust.json is the path the gate reads.
        std::fs::write(dir.join("rust-rev4.json"), &json).unwrap();
        std::fs::write(dir.join("rust.json"), &json).unwrap();
        println!("{json}");
    }
}

/// Revision 4: signalled rekey, types 1–3, empty REKEY/CLOSE bodies, the 2^16 key bound,
/// CLOSE ends a direction. Every test here drives only the exported symbols.
#[cfg(feature = "test-seeds")]
mod rev4 {
    use super::*;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};

    const KEY_MAX: u64 = 65536;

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

    fn nonce(n: u64) -> [u8; 12] {
        let mut o = [0u8; 12];
        o[4..].copy_from_slice(&n.to_le_bytes());
        o
    }

    /// Noise §11.3 Rekey(), written out here independently of the library.
    fn noise_rekey(k: &[u8; 32]) -> [u8; 32] {
        let c = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(k));
        let ct = c.encrypt(chacha20poly1305::Nonce::from_slice(&nonce(u64::MAX)), Payload { msg: &[0u8; 32], aad: &[] })
                  .unwrap();
        ct[..32].try_into().unwrap()
    }

    /// A ciphertext (no length prefix) of plaintext `pt` under key `k` at nonce `n`.
    fn craft(k: &[u8; 32], n: u64, pt: &[u8]) -> Vec<u8> {
        let c = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(k));
        c.encrypt(chacha20poly1305::Nonce::from_slice(&nonce(n)), Payload { msg: pt, aad: &[] }).unwrap()
    }

    fn alive(s: &S) -> bool {
        unsafe { ec_session_is_established(s.0) == 1 }
    }

    #[test]
    fn sealing_rekey_runs_rekey_after_encrypting_on_both_ends() {
        let (i, r, k1, _) = pair();
        let t0 = seal(&i, EC_SESSION_DATA, b"a", 0).unwrap();
        assert_eq!(&t0[2..], &craft(&k1, 0, b"a\x01")[..]);
        assert_eq!(open(&r, &t0).unwrap(), (1, b"a".to_vec()));
        // The REKEY itself is encrypted under the OLD key, with padding allowed.
        let t1 = seal(&i, EC_SESSION_REKEY, b"", 2).unwrap();
        assert_eq!(&t1[2..], &craft(&k1, 1, b"\x03\x00\x00")[..]);
        assert_eq!(open(&r, &t1).unwrap(), (3, Vec::new()));
        // The next message is under Rekey(k1), at the CONTINUING nonce 2.
        let k1b = noise_rekey(&k1);
        let t2 = seal(&i, EC_SESSION_DATA, b"ccc", 0).unwrap();
        assert_eq!(&t2[2..], &craft(&k1b, 2, b"ccc\x01")[..]);
        assert_eq!(open(&r, &t2).unwrap(), (1, b"ccc".to_vec()));
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 3);
        assert_eq!(unsafe { ec_session_counter(r.0, EC_SESSION_RECV) }, 3);
    }

    #[test]
    fn no_automatic_rekey_at_65536() {
        // Rev 3 rekeyed silently before nonce 65536; rev 4 never does. Two signalled
        // REKEYs (nonces 0 and 1), then DATA through nonce 65536: the key at 65536 is
        // Rekey(Rekey(k1)) — exactly the two signalled ones and no counted third.
        let (i, r, k1, _) = pair();
        for _ in 0..2 {
            let t = seal(&i, EC_SESSION_REKEY, b"", 0).unwrap();
            assert_eq!(open(&r, &t).unwrap(), (3, Vec::new()));
        }
        let k = noise_rekey(&noise_rekey(&k1));
        for n in 2..=KEY_MAX {
            let t = seal(&i, 1, b"z", 0).unwrap();
            if n == KEY_MAX {
                assert_eq!(&t[2..], &craft(&k, n, b"z\x01")[..], "no counted rekey at nonce 65536");
            }
            assert_eq!(open(&r, &t).unwrap(), (1, b"z".to_vec()), "message {n}");
        }
    }

    #[test]
    fn seal_type_outside_1_to_3_is_invalid_argument_and_not_terminal() {
        let (i, r, _, _) = pair();
        for ty in [0u8, 4, 5, 0x80, 0xFF] {
            assert_eq!(seal(&i, ty, b"x", 0), Err(EC_INVALID_ARGUMENT), "type {ty}");
        }
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 0, "no nonce consumed");
        let t = seal(&i, 1, b"x", 0).unwrap();
        assert_eq!(open(&r, &t).unwrap(), (1, b"x".to_vec()));
    }

    #[test]
    fn seal_rekey_or_close_with_a_body_is_invalid_argument() {
        let (i, r, _, _) = pair();
        assert_eq!(seal(&i, EC_SESSION_REKEY, b"x", 0), Err(EC_INVALID_ARGUMENT));
        assert_eq!(seal(&i, EC_SESSION_CLOSE, b"x", 0), Err(EC_INVALID_ARGUMENT));
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 0);
        let t = seal(&i, 1, b"x", 0).unwrap();
        assert_eq!(open(&r, &t).unwrap(), (1, b"x".to_vec()));
    }

    #[test]
    fn open_unknown_type_fails_terminally() {
        for ty in [4u8, 0x80, 0xFF] {
            let (_i, r, k1, _) = pair();
            assert_eq!(open_ct(&r, &craft(&k1, 0, &[ty])), Err(EC_SESSION_FAILED), "type {ty}");
            assert!(!alive(&r));
        }
    }

    #[test]
    fn open_rekey_or_close_with_a_body_fails_terminally() {
        for ty in [EC_SESSION_REKEY, EC_SESSION_CLOSE] {
            let (_i, r, k1, _) = pair();
            assert_eq!(open_ct(&r, &craft(&k1, 0, &[0x61, ty])), Err(EC_SESSION_FAILED), "type {ty}");
            assert!(!alive(&r));
        }
    }

    #[test]
    fn close_ends_the_send_direction_only() {
        let (i, r, _, _) = pair();
        let t = seal(&i, EC_SESSION_CLOSE, b"", 0).unwrap();
        assert_eq!(open(&r, &t).unwrap(), (2, Vec::new()));
        for ty in [EC_SESSION_DATA, EC_SESSION_CLOSE, EC_SESSION_REKEY] {
            assert_eq!(seal(&i, ty, b"", 0), Err(EC_INVALID_ARGUMENT), "seal type {ty} after CLOSE");
        }
        assert!(alive(&i), "a seal after CLOSE is a caller error, not terminal");
        // The other direction still runs.
        let t = seal(&r, 1, b"still", 0).unwrap();
        assert_eq!(open(&i, &t).unwrap(), (1, b"still".to_vec()));
    }

    #[test]
    fn anything_opened_after_close_fails_terminally() {
        for next in [&b"a\x01"[..], b"\x03", b"\x02"] {
            let (_i, r, k1, _) = pair();
            assert_eq!(open_ct(&r, &craft(&k1, 0, b"\x02")), Ok((2, Vec::new())));
            assert_eq!(open_ct(&r, &craft(&k1, 1, next)), Err(EC_SESSION_FAILED));
            assert!(!alive(&r));
        }
    }

    #[test]
    fn seal_at_the_key_limit_must_be_rekey() {
        let (i, r, _, _) = pair();
        for _ in 0..KEY_MAX - 1 {
            let t = seal(&i, 1, b"z", 0).unwrap();
            open(&r, &t).unwrap();
        }
        assert_eq!(seal(&i, EC_SESSION_DATA, b"z", 0), Err(EC_INVALID_ARGUMENT));
        assert_eq!(seal(&i, EC_SESSION_CLOSE, b"", 0), Err(EC_INVALID_ARGUMENT));
        assert!(alive(&i), "the session lives; send REKEY");
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, KEY_MAX - 1, "no nonce consumed");
        let t = seal(&i, EC_SESSION_REKEY, b"", 0).unwrap();
        assert_eq!(open(&r, &t).unwrap(), (3, Vec::new()));
        // A fresh key: another 65,535 non-REKEY messages are allowed.
        for _ in 0..KEY_MAX - 1 {
            let t = seal(&i, 1, b"y", 0).unwrap();
            assert_eq!(open(&r, &t).unwrap(), (1, b"y".to_vec()));
        }
        assert_eq!(seal(&i, EC_SESSION_DATA, b"z", 0), Err(EC_INVALID_ARGUMENT));
    }

    #[test]
    fn open_at_the_key_limit_must_be_rekey() {
        for ty in [EC_SESSION_DATA, EC_SESSION_CLOSE] {
            let (i, r, k1, _) = pair();
            for _ in 0..KEY_MAX - 1 {
                let t = seal(&i, 1, b"z", 0).unwrap();
                open(&r, &t).unwrap();
            }
            let pt = if ty == EC_SESSION_DATA { vec![0x7a, ty] } else { vec![ty] };
            assert_eq!(open_ct(&r, &craft(&k1, KEY_MAX - 1, &pt)), Err(EC_SESSION_FAILED), "type {ty}");
            assert!(!alive(&r));
        }
    }

    #[test]
    fn out_of_space_on_a_rekey_consumes_no_nonce_and_applies_no_rekey() {
        let (i, r, k1, _) = pair();
        let mut small = [0u8; 4];
        let mut n = 0usize;
        let rc = unsafe { ec_session_seal(i.0, EC_SESSION_REKEY, ptr::null(), 0, 0, small.as_mut_ptr(), small.len(), &mut n) };
        assert_eq!((rc, n), (EC_OUT_OF_SPACE, 2 + 17));
        assert_eq!(unsafe { ec_session_counter(i.0, EC_SESSION_SEND) }, 0);
        let t = seal(&i, EC_SESSION_REKEY, b"", 0).unwrap();
        assert_eq!(&t[2..], &craft(&k1, 0, b"\x03")[..], "the retry is the same REKEY, under k1");
        assert_eq!(open(&r, &t).unwrap(), (3, Vec::new()));
        let t = seal(&i, 1, b"q", 0).unwrap();
        assert_eq!(&t[2..], &craft(&noise_rekey(&k1), 1, b"q\x01")[..], "Rekey() applied once");
        assert_eq!(open(&r, &t).unwrap(), (1, b"q".to_vec()));
    }
}
