//! The `ecs` known-answer replay (ENTITY-CHANNEL-ECS §7): the keystone `session` corpus,
//! replayed from BOTH ends, every value compared byte for byte. The corpus's seeds are
//! FIPS 203's internal inputs, `(d, z)` for KeyGen and `m` for Encaps, which `ml-kem`'s
//! `deterministic` feature takes directly — no injected `(ct, ss)`.
//!
//! A missing corpus FAILS (a skip is a failure).

use super::*;
use crate::peer::json::{self, Json};

fn corpus() -> Json {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../shared/test-vectors/session/session-vectors.json"
    );
    let text = std::fs::read_to_string(path).expect("session corpus must be present");
    json::parse(&text).expect("session corpus parses")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hexs(j: &Json, k: &str) -> Vec<u8> {
    match j.get(k) {
        Some(Json::Str(s)) => unhex(s),
        other => panic!("corpus field {k}: {other:?}"),
    }
}

fn arr32(v: &[u8]) -> [u8; 32] {
    v.try_into().unwrap()
}

fn seeds(inputs: &Json, initiator: bool) -> Seeds {
    let dz = hexs(inputs, "initiator_mlkem768_seed_d_z");
    Seeds {
        x25519_private: arr32(&hexs(
            inputs,
            if initiator { "initiator_x25519_private" } else { "responder_x25519_private" },
        )),
        mlkem_d: arr32(&dz[..32]),
        mlkem_z: arr32(&dz[32..]),
        encaps_m: arr32(&hexs(inputs, "responder_encaps_m")),
    }
}

fn replay(c: &Json, case: &Json) -> ([u8; 32], [u8; 32]) {
    let inputs = c.get("inputs").unwrap();
    let prologue = hexs(case, "prologue");
    let mut ini = Handshake::new(Role::Initiator, &prologue, seeds(inputs, true));
    let mut res = Handshake::new(Role::Responder, &prologue, seeds(inputs, false));
    let m1 = ini.write_m1().unwrap();
    assert_eq!(m1, hexs(case, "m1"), "m1");
    assert_eq!(ini.h_after_m1.unwrap().to_vec(), hexs(case, "h_after_m1"));
    res.read_m1(&m1).unwrap();
    assert_eq!(res.h_after_m1.unwrap().to_vec(), hexs(case, "h_after_m1"));
    let m2 = res.write_m2().unwrap();
    assert_eq!(m2, hexs(case, "m2"), "m2");
    ini.read_m2(&m2).unwrap();
    for hs in [&ini, &res] {
        assert_eq!(hs.binding.unwrap().to_vec(), hexs(case, "h"), "h");
        assert_eq!(hs.k1.unwrap().to_vec(), hexs(case, "k1"), "k1");
        assert_eq!(hs.k2.unwrap().to_vec(), hexs(case, "k2"), "k2");
    }
    (ini.k1.unwrap(), ini.k2.unwrap())
}

#[test]
fn offer_matches_the_corpus() {
    let c = corpus();
    let inputs = c.get("inputs").unwrap();
    assert_eq!(encode_offer(&[SUITE]).unwrap(), hexs(inputs, "offer"));
    let mut p = PROLOGUE_LABEL.to_vec();
    p.extend(hexs(inputs, "offer"));
    assert_eq!(p, hexs(c.get("handshake").unwrap(), "prologue"));
}

#[test]
fn handshake_replays_from_both_ends() {
    let c = corpus();
    replay(&c, c.get("handshake").unwrap());
}

#[test]
fn retry_handshake_replays_from_both_ends() {
    let c = corpus();
    replay(&c, c.get("retry_k1").unwrap());
}

#[test]
fn transport_messages_replay_byte_exact() {
    let c = corpus();
    let (k1, k2) = replay(&c, c.get("handshake").unwrap());
    // sender and receiver state per direction
    let (mut i_send, mut r_recv) = (CipherState::new(k1), CipherState::new(k1));
    let (mut r_send, mut i_recv) = (CipherState::new(k2), CipherState::new(k2));
    let Some(Json::Array(rows)) = c.get("transport") else { panic!("transport rows") };
    assert!(!rows.is_empty());
    for row in rows {
        let dir = match row.get("dir") {
            Some(Json::Str(s)) => s.clone(),
            _ => panic!("dir"),
        };
        let typ = match row.get("type") {
            Some(Json::UInt(n)) => *n as u8,
            _ => panic!("type"),
        };
        let body = hexs(row, "body");
        let t = hexs(row, "t");
        let (send, recv) = if dir == "i2r" {
            (&mut i_send, &mut r_recv)
        } else {
            (&mut r_send, &mut i_recv)
        };
        assert_eq!(send.seal(typ, &body).unwrap(), t, "seal {dir}");
        assert_eq!(recv.open(&t[2..]).unwrap(), (typ, body), "open {dir}");
    }
    // after CLOSE, nothing more in that direction
    assert!(i_send.seal(DATA, b"x").is_err());
    assert!(r_recv.open(&[0u8; 17]).is_err());
}

#[test]
fn transport_refusals_end_the_session() {
    let mut s = CipherState::new([7; 32]);
    let mut r = CipherState::new([7; 32]);
    let m = s.seal(DATA, b"hello").unwrap();
    let mut bad = m[2..].to_vec();
    bad[0] ^= 1;
    assert!(r.open(&bad).is_err(), "a tag failure");
    assert!(r.open(&[0u8; 16]).is_err(), "below 17 bytes");
    // a CLOSE with a body, and an unknown type, are refused at the opener
    let mut s2 = CipherState::new([9; 32]);
    let mut r2 = CipherState::new([9; 32]);
    let pt_close_body = aead_seal(&[9; 32], 0, &[], &[CLOSE, 1]);
    assert!(r2.open(&pt_close_body).is_err());
    let pt_unknown = aead_seal(&[9; 32], 0, &[], &[0x03]);
    let mut r3 = CipherState::new([9; 32]);
    assert!(r3.open(&pt_unknown).is_err());
    assert!(s2.seal(CLOSE, b"x").is_err(), "a CLOSE carries no body");
}

#[test]
fn ek_modulus_check_refuses_a_coefficient_at_q() {
    let mut ek = vec![0u8; MLKEM_EK_LEN];
    assert!(mlkem_ek_modulus_ok(&ek));
    // first coefficient = 3329 = 0xD01
    ek[0] = 0x01;
    ek[1] = 0x0D;
    assert!(!mlkem_ek_modulus_ok(&ek));
    assert!(!mlkem_ek_modulus_ok(&ek[..1183]));
}

#[test]
fn offer_encoding_refuses_malformed_names() {
    assert!(encode_offer(&[]).is_none());
    assert!(encode_offer(&[b"a b"]).is_none());
    assert!(encode_offer(&[SUITE, SUITE]).is_none());
    assert!(encode_offer(&[&[b'a'; 65]]).is_none());
}
