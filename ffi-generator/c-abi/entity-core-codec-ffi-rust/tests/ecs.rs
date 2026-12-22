//! The `ecs` channel framing (C-ABI §4.8, DRAFT) — driven through the exported `extern "C"`
//! symbols, as a consumer of the library calls them.
//!
//!   cargo test --release --locked --test ecs                       # in-memory pair, CLOSE, caller errors
//!   cargo test --release --locked --features test-seeds --test ecs # + known answers, byte-at-a-time,
//!                                                                  #   retry/0xFF, every malformed rule

use entitycore_codec::ecs::*;
use entitycore_codec::session::*;
use entitycore_codec::{EC_INVALID_ARGUMENT, EC_OK};
use std::ptr;

struct E(*mut EcEcs);
impl Drop for E {
    fn drop(&mut self) {
        unsafe { ec_ecs_free(self.0) }
    }
}

fn new(role: i32) -> E {
    let mut p = ptr::null_mut();
    assert_eq!(unsafe { ec_ecs_new(role, &mut p) }, EC_OK);
    E(p)
}

fn st(e: &E) -> i32 {
    unsafe { ec_ecs_state(e.0) }
}
fn pending(e: &E) -> usize {
    unsafe { ec_ecs_pending(e.0) }
}
fn want(e: &E) -> usize {
    unsafe { ec_ecs_want(e.0) }
}
fn fed(e: &E) -> u64 {
    unsafe { ec_ecs_fed(e.0) }
}
fn mark(e: &E) -> u64 {
    unsafe { ec_ecs_read_mark(e.0) }
}

fn take(e: &E) -> Vec<u8> {
    let mut v = vec![0u8; pending(e)];
    let mut n = 0usize;
    assert_eq!(unsafe { ec_ecs_take_output(e.0, v.as_mut_ptr(), v.len(), &mut n) }, EC_OK);
    v.truncate(n);
    v
}

/// Feed `b` in chunks of `chunk` (0 = one call). Returns (last rc, total consumed).
fn feed(e: &E, b: &[u8], chunk: usize) -> (i32, usize) {
    let chunk = if chunk == 0 { b.len().max(1) } else { chunk };
    let mut total = 0usize;
    for c in b.chunks(chunk) {
        let mut used = 0usize;
        let rc = unsafe { ec_ecs_feed(e.0, c.as_ptr(), c.len(), &mut used) };
        total += used;
        if rc != EC_OK {
            return (rc, total);
        }
    }
    (EC_OK, total)
}

fn write(e: &E, d: &[u8]) -> i32 {
    unsafe { ec_ecs_write(e.0, d.as_ptr(), d.len()) }
}
fn close(e: &E) -> i32 {
    unsafe { ec_ecs_close(e.0) }
}
fn read(e: &E, cap: usize) -> Result<Vec<u8>, i32> {
    let mut v = vec![0u8; cap];
    let mut n = 0usize;
    let rc = unsafe { ec_ecs_read(e.0, v.as_mut_ptr(), cap, &mut n) };
    if rc != EC_OK {
        return Err(rc);
    }
    v.truncate(n);
    Ok(v)
}
fn binding(e: &E) -> Result<[u8; 32], i32> {
    let mut h = [0u8; 32];
    match unsafe { ec_ecs_binding(e.0, h.as_mut_ptr()) } {
        EC_OK => Ok(h),
        rc => Err(rc),
    }
}

fn pump(a: &E, b: &E, chunk: usize) -> i32 {
    let o = take(a);
    feed(b, &o, chunk).0
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut f = (payload.len() as u32).to_be_bytes().to_vec();
    f.extend_from_slice(payload);
    f
}

fn offer(names: &[&[u8]]) -> Vec<u8> {
    let mut o = b"ECS\x01".to_vec();
    o.push(names.len() as u8);
    for n in names {
        o.push(n.len() as u8);
        o.extend_from_slice(n);
    }
    o
}

const SUITE: &[u8] = EC_SESSION_SUITE.as_bytes();

#[test]
fn in_memory_pair_frames_and_close() {
    let i = new(EC_SESSION_INITIATOR);
    let r = new(EC_SESSION_RESPONDER);
    assert_eq!(pending(&i), 1268, "flight 1: offer 50 + len16 + M1 1216");
    assert_eq!(pending(&r), 0);
    assert_eq!((st(&i), st(&r)), (0, 0));
    assert_eq!(write(&i, b"x"), EC_INVALID_ARGUMENT);
    assert_eq!(close(&i), EC_INVALID_ARGUMENT);
    assert_eq!(read(&i, 4), Err(EC_INVALID_ARGUMENT));
    assert_eq!(binding(&i), Err(EC_INVALID_ARGUMENT));
    assert_eq!(st(&i), 0, "caller errors leave the handle alive");

    assert_eq!(pump(&i, &r, 0), EC_OK);
    assert_eq!(st(&r), EC_ECS_ESTABLISHED);
    assert_eq!(pending(&r), 3 + 1152);
    assert_eq!((fed(&r), mark(&r)), (1268, 1268));
    assert_eq!(pump(&r, &i, 0), EC_OK);
    assert_eq!(st(&i), EC_ECS_ESTABLISHED);
    assert_eq!(binding(&i).unwrap(), binding(&r).unwrap());

    // 200,004 bytes: four DATA messages, fed in two halves then 1,000-byte chunks.
    let payload: Vec<u8> = (0..200_000u32).map(|k| (k * 7 + 3) as u8).collect();
    let f = frame(&payload);
    assert_eq!(write(&i, &f), EC_OK);
    assert_eq!(pending(&i), f.len() + 4 * 19);
    let o = take(&i);
    let half = o.len() / 2;
    assert_eq!(feed(&r, &o[..half], 0), (EC_OK, half));
    assert_ne!(st(&r) & EC_ECS_RX_MID_FRAME, 0);
    assert!(want(&r) > 0);
    assert_eq!(feed(&r, &o[half..], 1000).0, EC_OK);
    assert_eq!(st(&r) & EC_ECS_RX_MID_FRAME, 0);
    let mut back = Vec::new();
    loop {
        let k = read(&r, 7777).unwrap();
        if k.is_empty() {
            break;
        }
        back.extend(k);
    }
    assert_eq!(back, f, "one byte stream across messages (C-5)");

    assert_eq!(close(&i), EC_OK);
    assert_eq!(pending(&i), 19);
    assert_eq!((close(&i), write(&i, b"y")), (EC_INVALID_ARGUMENT, EC_INVALID_ARGUMENT));
    assert_eq!(pump(&i, &r, 0), EC_OK);
    assert_ne!(st(&r) & EC_ECS_CLOSE_RECEIVED, 0);
    assert_eq!(want(&r), 0);
    let ok = frame(b"ok");
    assert_eq!(write(&r, &ok), EC_OK);
    assert_eq!(pump(&r, &i, 0), EC_OK);
    assert_eq!(read(&i, 64).unwrap(), ok, "the other direction still delivers");
    assert_eq!(close(&r), EC_OK);
    assert_eq!(pump(&r, &i, 0), EC_OK);
    let both = EC_ECS_ESTABLISHED | EC_ECS_CLOSE_SENT | EC_ECS_CLOSE_RECEIVED;
    assert_eq!((st(&i), st(&r)), (both, both));
    assert_eq!(feed(&r, &[0], 0), (EC_SESSION_FAILED, 1), "anything after CLOSE fails at that byte");
    assert_ne!(st(&r) & EC_ECS_FAILED, 0);
    assert_eq!((write(&r, &ok), read(&r, 1).err(), pending(&r)), (EC_SESSION_FAILED, Some(EC_SESSION_FAILED), 0));
}

#[test]
fn close_mid_frame_is_a_caller_error() {
    let i = new(EC_SESSION_INITIATOR);
    let r = new(EC_SESSION_RESPONDER);
    pump(&i, &r, 0);
    pump(&r, &i, 0);
    assert_eq!(write(&i, &[0, 0, 0, 10, b'a', b'b', b'c']), EC_OK);
    assert_eq!(close(&i), EC_INVALID_ARGUMENT);
    assert_eq!(write(&i, b"defghij"), EC_OK);
    assert_eq!(close(&i), EC_OK);
    assert_eq!(pump(&i, &r, 0), EC_OK);
    assert_ne!(st(&r) & EC_ECS_CLOSE_RECEIVED, 0);
    assert_eq!(unsafe { ec_ecs_readable(r.0) }, 14);
}

#[test]
fn read_mark_is_the_section_4_10_g_count() {
    let i = new(EC_SESSION_INITIATOR);
    let r = new(EC_SESSION_RESPONDER);
    pump(&i, &r, 0);
    pump(&r, &i, 0);
    let base = fed(&r);
    let a = frame(&[0x11; 100]); // message A: 2 + 17 + 104 = 123
    let b = frame(&[0x22; 50]); // message B: 2 + 17 + 54 = 73
    write(&i, &a);
    write(&i, &b);
    pump(&i, &r, 0);
    assert_eq!((fed(&r), mark(&r)), (base + 196, base));
    read(&r, 50).unwrap();
    assert_eq!(mark(&r), base + 123 - 54);
    read(&r, 54).unwrap();
    assert_eq!(mark(&r), base + 123);
    read(&r, 10).unwrap();
    assert_eq!(mark(&r), base + 196 - 44);
    read(&r, 200).unwrap();
    let base2 = fed(&r);
    let mut ab = a.clone();
    ab.extend_from_slice(&b);
    write(&i, &ab); // one message: 2 + 17 + 158 = 177
    pump(&i, &r, 0);
    read(&r, 104).unwrap();
    assert_eq!(mark(&r), base2 + 177 - 54, "through the message and its tag, none of B");
    read(&r, 200).unwrap();
    // fed_whole: a message still arriving does not count; it moves at the message's last byte
    let f0 = fed(&r);
    let whole = |e: &E| unsafe { ec_ecs_fed_whole(e.0) };
    assert_eq!(whole(&r), f0);
    write(&i, &a);
    let m = take(&i);
    for (k, b) in m.iter().enumerate() {
        assert_eq!(feed(&r, &[*b], 0).0, EC_OK);
        let expect = if k + 1 < m.len() { f0 } else { f0 + 123 };
        assert_eq!(whole(&r), expect, "byte {k}");
    }
    read(&r, 200).unwrap();
    let mk = mark(&r);
    write(&i, &[]);
    write(&i, &[]);
    pump(&i, &r, 0);
    assert_eq!((whole(&r), mark(&r)), (f0 + 123 + 38, mk), "empty DATA moves fed_whole, not the mark");
    assert_eq!(unsafe { ec_ecs_fed_whole(ptr::null()) }, u64::MAX);
}

#[test]
fn caller_errors_and_null_queries() {
    let mut p = ptr::null_mut();
    assert_eq!(unsafe { ec_ecs_new(0, &mut p) }, EC_INVALID_ARGUMENT);
    assert!(p.is_null());
    assert_eq!(unsafe { ec_ecs_new(EC_SESSION_INITIATOR, ptr::null_mut()) }, EC_INVALID_ARGUMENT);
    let r = new(EC_SESSION_RESPONDER);
    let mut used = 7usize;
    assert_eq!(unsafe { ec_ecs_feed(ptr::null_mut(), b"E".as_ptr(), 1, &mut used) }, EC_INVALID_ARGUMENT);
    assert_eq!(used, 0);
    assert_eq!(unsafe { ec_ecs_feed(r.0, ptr::null(), 1, &mut used) }, EC_INVALID_ARGUMENT);
    assert_eq!(unsafe { ec_ecs_feed(r.0, b"E".as_ptr(), 1, ptr::null_mut()) }, EC_INVALID_ARGUMENT);
    assert_eq!(unsafe { ec_ecs_feed(r.0, ptr::null(), 0, &mut used) }, EC_OK);
    assert_eq!((used, st(&r), fed(&r)), (0, 0, 0));
    unsafe {
        assert_eq!(ec_ecs_state(ptr::null()), EC_INVALID_ARGUMENT);
        assert_eq!((ec_ecs_fed(ptr::null()), ec_ecs_read_mark(ptr::null())), (u64::MAX, u64::MAX));
        assert_eq!((ec_ecs_want(ptr::null()), ec_ecs_pending(ptr::null()), ec_ecs_readable(ptr::null())), (0, 0, 0));
        assert_eq!(ec_ecs_take_output(r.0, ptr::null_mut(), 5, &mut used), EC_INVALID_ARGUMENT);
        assert_eq!(ec_ecs_take_output(ptr::null_mut(), ptr::null_mut(), 0, &mut used), EC_INVALID_ARGUMENT);
        assert_eq!(ec_ecs_take_output(r.0, ptr::null_mut(), 0, &mut used), EC_OK);
        ec_ecs_free(ptr::null_mut());
    }
}

#[test]
fn malformed_flight_1_fails_at_the_byte_its_rule_names() {
    let mut cases: Vec<(&str, Vec<u8>, usize)> = vec![
        ("an HTTP request line", b"GET /".to_vec(), 1),
        ("EC then X", b"ECX\x01\x01".to_vec(), 3),
        ("version 0x02", b"ECS\x02\x01".to_vec(), 4),
        ("n = 0", b"ECS\x01\x00\x01a".to_vec(), 5),
        ("n = 17", b"ECS\x01\x11\x01a".to_vec(), 5),
        ("a name of length 0", b"ECS\x01\x01\x00a".to_vec(), 6),
        ("a name of length 65", b"ECS\x01\x01\x41a".to_vec(), 6),
        ("a space in a name", b"ECS\x01\x01\x03a b".to_vec(), 8),
        ("0x7F in a name", b"ECS\x01\x01\x03\x7fab".to_vec(), 7),
        ("a duplicate name", b"ECS\x01\x02\x02xy\x02xy\x00".to_vec(), 11),
    ];
    let base = offer(&[SUITE]);
    for len in [1215u16, 1217, 0] {
        let mut c = base.clone();
        c.extend(len.to_be_bytes());
        c.push(0xAA);
        cases.push(("a wrong M1 len16 under a supported offer[0]", c, base.len() + 2));
    }
    for (name, input, at) in &cases {
        for chunk in [0, 1] {
            let r = new(EC_SESSION_RESPONDER);
            assert_eq!(feed(&r, input, chunk), (EC_SESSION_FAILED, *at), "{name} (chunk {chunk})");
            assert_eq!((pending(&r), st(&r), want(&r)), (0, EC_ECS_FAILED, 0), "{name}: no byte out");
        }
    }
    // a truncated offer is no failure: the caller sees the transport end
    let r = new(EC_SESSION_RESPONDER);
    assert_eq!(feed(&r, &base[..20], 0), (EC_OK, 20));
    assert_eq!((pending(&r), st(&r), want(&r)), (0, 0, base.len() - 20));
}

#[test]
fn flight_2_refusals_at_the_initiator() {
    for s in [0x01u8, 0x0F, 0xFF, 0x7E] {
        let i = new(EC_SESSION_INITIATOR);
        assert_eq!(feed(&i, &[s, 0x04, 0x80], 0), (EC_SESSION_FAILED, 1), "status 0x{s:02X}");
        assert_eq!(pending(&i), 0, "the untaken flight 1 is discarded");
    }
    let i = new(EC_SESSION_INITIATOR);
    assert_eq!(feed(&i, &[0x00, 0x04, 0x7F, 0x00], 0), (EC_SESSION_FAILED, 3), "M2 len16 1151");
    let i = new(EC_SESSION_INITIATOR);
    let r = new(EC_SESSION_RESPONDER);
    pump(&i, &r, 0);
    let mut f2 = take(&r);
    f2[3 + 100] ^= 1;
    assert_eq!(feed(&i, &f2, 0), (EC_SESSION_FAILED, f2.len()), "a tampered M2 fails at its last byte");
}

#[cfg(feature = "test-seeds")]
mod seeded {
    use super::*;

    struct Corpus {
        offer: Vec<u8>,
        xi: [u8; 32],
        xr: [u8; 32],
        kem: [u8; 64],
        m: [u8; 32],
        m1: Vec<u8>,
        m2: Vec<u8>,
        h: Vec<u8>,
        rows: Vec<(bool, u8, Vec<u8>, Vec<u8>)>, // (i2r, type, body, t)
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    /// The string value after `"key"` at or after `from`; returns (value, index after it).
    fn field<'a>(doc: &'a str, from: usize, key: &str) -> (&'a str, usize) {
        let k = doc[from..].find(&format!("\"{key}\"")).unwrap() + from + key.len() + 2;
        let q = doc[k..].find('"').unwrap() + k + 1;
        let e = doc[q..].find('"').unwrap() + q;
        (&doc[q..e], e + 1)
    }

    fn corpus() -> Corpus {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../protocol-generator/shared/test-vectors/session/session-vectors.json");
        let doc = std::fs::read_to_string(path).expect("session corpus");
        let arr = |key: &str| unhex(field(&doc, 0, key).0);
        let hs = doc.find("\"handshake\"").unwrap();
        let mut rows = Vec::new();
        let mut at = doc.find("\"transport\"").unwrap();
        while let Some(d) = doc[at..].find("\"dir\"") {
            let (dir, a) = field(&doc, at + d, "dir");
            let tpos = doc[a..].find("\"type\"").unwrap() + a + 7;
            let ty: u8 = doc[tpos..].trim_start().split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap();
            let (body, a) = field(&doc, a, "body");
            let (t, a) = field(&doc, a, "t");
            rows.push((dir == "i2r", ty, unhex(body), unhex(t)));
            at = a;
        }
        let hpos = doc[hs..].find("\"h\"").unwrap() + hs;
        Corpus {
            offer: arr("offer"),
            xi: arr("initiator_x25519_private").try_into().unwrap(),
            xr: arr("responder_x25519_private").try_into().unwrap(),
            kem: arr("initiator_mlkem768_seed_d_z").try_into().unwrap(),
            m: arr("responder_encaps_m").try_into().unwrap(),
            m1: unhex(field(&doc, hs, "m1").0),
            m2: unhex(field(&doc, hs, "m2").0),
            h: unhex(field(&doc, hpos, "h").0),
            rows,
        }
    }

    fn seeded(role: i32, c: &Corpus) -> E {
        let mut p = ptr::null_mut();
        let rc = unsafe {
            if role == EC_SESSION_INITIATOR {
                ec_ecs_new_seeded(role, c.xi.as_ptr(), c.kem.as_ptr(), ptr::null(), &mut p)
            } else {
                ec_ecs_new_seeded(role, c.xr.as_ptr(), ptr::null(), c.m.as_ptr(), &mut p)
            }
        };
        assert_eq!(rc, EC_OK);
        E(p)
    }

    fn seeded_pair(c: &Corpus, chunk: usize) -> (E, E) {
        let i = seeded(EC_SESSION_INITIATOR, c);
        let r = seeded(EC_SESSION_RESPONDER, c);
        assert_eq!(pump(&i, &r, chunk), EC_OK);
        assert_eq!(pump(&r, &i, chunk), EC_OK);
        (i, r)
    }

    #[test]
    fn known_answers_replay() {
        let c = corpus();
        assert_eq!(c.rows.len(), 7);
        let i = seeded(EC_SESSION_INITIATOR, &c);
        let r = seeded(EC_SESSION_RESPONDER, &c);
        let f1 = take(&i);
        let mut want1 = c.offer.clone();
        want1.extend([0x04, 0xC0]);
        want1.extend_from_slice(&c.m1);
        assert_eq!(f1, want1, "flight 1 = offer ‖ 0x04C0 ‖ M1");
        assert_eq!(feed(&r, &f1, 0).0, EC_OK);
        let f2 = take(&r);
        let mut want2 = vec![0x00, 0x04, 0x80];
        want2.extend_from_slice(&c.m2);
        assert_eq!(f2, want2, "the responder's output = 0x00 ‖ 0x0480 ‖ M2");
        assert_eq!(feed(&i, &f2, 0).0, EC_OK);
        assert_eq!(binding(&i).unwrap().to_vec(), c.h);
        assert_eq!(binding(&r).unwrap().to_vec(), c.h);
        // Every DATA row before the first CLOSE: sealed by write, opened by feed, byte for byte.
        let mut data_rows = 0;
        for (i2r, ty, body, t) in &c.rows {
            let (snd, rcv) = if *i2r { (&i, &r) } else { (&r, &i) };
            if *ty == EC_SESSION_DATA {
                assert_eq!(write(snd, body), EC_OK);
                assert_eq!(&take(snd), t, "DATA row sealed");
                assert_eq!(feed(rcv, t, 0), (EC_OK, t.len()));
                assert_eq!(&read(rcv, 64).unwrap(), body, "DATA row opened");
                data_rows += 1;
            } else {
                // The corpus's DATA bodies are not a §1.6 frame stream, so its CLOSE rows fall
                // mid-frame (§4.0): the sender refuses to make one, the receiver fails on it.
                assert_eq!(close(snd), EC_INVALID_ARGUMENT);
                assert_eq!(feed(rcv, t, 0), (EC_SESSION_FAILED, t.len()));
                break;
            }
        }
        assert_eq!(data_rows, 5);
    }

    #[test]
    fn byte_at_a_time_equals_one_feed() {
        let c = corpus();
        let (i1, r1) = seeded_pair(&c, 0);
        let i2 = seeded(EC_SESSION_INITIATOR, &c);
        let r2 = seeded(EC_SESSION_RESPONDER, &c);
        let f1 = take(&i2);
        for (k, b) in f1.iter().enumerate() {
            assert_eq!(feed(&r2, &[*b], 0), (EC_OK, 1));
            if k + 1 < f1.len() {
                assert_eq!((pending(&r2), st(&r2)), (0, 0), "nothing before flight 1's last byte");
                assert!(want(&r2) > 0);
            }
        }
        let f2 = take(&r2);
        for b in &f2 {
            assert_eq!(feed(&i2, &[*b], 0), (EC_OK, 1));
        }
        assert_eq!(binding(&i2).unwrap(), binding(&r1).unwrap());
        let mut fr = frame(&(0..296u32).map(|k| k as u8).collect::<Vec<_>>());
        fr.truncate(300);
        for e in [&i1, &i2] {
            write(e, &fr[..10]);
            write(e, &fr[10..210]);
            write(e, &fr[210..]);
            close(e);
        }
        let (t1, t2) = (take(&i1), take(&i2));
        assert_eq!(t1, t2, "same seeds: the same records");
        for b in &t2 {
            assert_eq!(feed(&r2, &[*b], 0).0, EC_OK);
        }
        assert_eq!(read(&r2, 400).unwrap(), fr);
        assert_ne!(st(&r2) & EC_ECS_CLOSE_RECEIVED, 0);
    }

    #[test]
    fn retry_and_0xff() {
        let c = corpus();
        let x1: &[u8] = b"Noise_XX_bogus";
        let x2: &[u8] = b"Noise_YY_bogus";
        for (names, skip, chunk) in [
            (vec![x1, SUITE], 10usize, 0usize),
            (vec![x1, x2, SUITE], 10, 0),
            (vec![x1, SUITE], 0, 0),
            (vec![x1, SUITE], 10, 1),
        ] {
            let o = offer(&names);
            let mut f1 = o.clone();
            f1.extend((skip as u16).to_be_bytes());
            f1.extend(std::iter::repeat(0xAB).take(skip));
            let r = seeded(EC_SESSION_RESPONDER, &c);
            assert_eq!(feed(&r, &f1, chunk), (EC_OK, f1.len()));
            let k = (names.len() - 1) as u8;
            assert_eq!((take(&r), st(&r)), (vec![k], 0), "retry k = {k}");
            // M1' from a raw §4.7 initiator under P ‖ k
            let mut pro = b"entity-core-session/1".to_vec();
            pro.extend_from_slice(&o);
            pro.push(k);
            let mut s = ptr::null_mut();
            let mut m1 = vec![0x04, 0xC0];
            m1.resize(2 + 1216, 0);
            let mut n = 0usize;
            unsafe {
                assert_eq!(ec_session_new_seeded(EC_SESSION_INITIATOR, pro.as_ptr(), pro.len(), c.xi.as_ptr(),
                                                 c.kem.as_ptr(), ptr::null(), &mut s), EC_OK);
                assert_eq!(ec_session_write_handshake(s, m1[2..].as_mut_ptr(), 1216, &mut n), EC_OK);
            }
            assert_eq!(feed(&r, &m1, chunk).0, EC_OK);
            let f2 = take(&r);
            assert_eq!((f2.len(), f2[0], f2[1], f2[2]), (1155, 0, 0x04, 0x80));
            let mut h = [0u8; 32];
            unsafe {
                assert_eq!(ec_session_read_handshake(s, f2[3..].as_ptr(), 1152), EC_OK);
                assert_eq!(ec_session_handshake_hash(s, h.as_mut_ptr()), EC_OK);
                ec_session_free(s);
            }
            assert_eq!(binding(&r).unwrap(), h, "one binding under P ‖ k");
        }
        // a wrong M1' length after a retry; the untaken k is discarded
        let mut f = offer(&[x1, SUITE]);
        f.extend([0, 0, 0x04, 0xBF]);
        let r = new(EC_SESSION_RESPONDER);
        assert_eq!(feed(&r, &f, 0), (EC_SESSION_FAILED, f.len()));
        assert_eq!(pending(&r), 0);
        // none supported: 0xFF after the skipped M1, then failed; the byte after it is not taken
        for chunk in [0, 1] {
            let f = b"ECS\x01\x01\x05abcde\x00\x03\x09\x09\x09\x77";
            let r = new(EC_SESSION_RESPONDER);
            assert_eq!(feed(&r, f, chunk), (EC_SESSION_FAILED, 16));
            assert_eq!(st(&r), EC_ECS_FAILED);
            assert_eq!(take(&r), vec![0xFF]);
        }
    }

    #[test]
    fn transport_refusals_beside_a_control() {
        let c = corpus();
        // the i->r key of the seeded pair, from a raw §4.7 pair with the same seeds and prologue
        let mut pro = b"entity-core-session/1".to_vec();
        pro.extend_from_slice(&offer(&[SUITE]));
        let (mut si, mut sr) = (ptr::null_mut(), ptr::null_mut());
        let (mut m1, mut m2) = (vec![0u8; 1216], vec![0u8; 1152]);
        let mut n = 0usize;
        let (mut k1, mut k2) = ([0u8; 32], [0u8; 32]);
        unsafe {
            ec_session_new_seeded(EC_SESSION_INITIATOR, pro.as_ptr(), pro.len(), c.xi.as_ptr(), c.kem.as_ptr(), ptr::null(), &mut si);
            ec_session_new_seeded(EC_SESSION_RESPONDER, pro.as_ptr(), pro.len(), c.xr.as_ptr(), ptr::null(), c.m.as_ptr(), &mut sr);
            ec_session_write_handshake(si, m1.as_mut_ptr(), 1216, &mut n);
            ec_session_read_handshake(sr, m1.as_ptr(), 1216);
            ec_session_write_handshake(sr, m2.as_mut_ptr(), 1152, &mut n);
            ec_session_read_handshake(si, m2.as_ptr(), 1152);
            assert_eq!(ec_session_test_split_keys(si, k1.as_mut_ptr(), k2.as_mut_ptr()), EC_OK);
            ec_session_free(si);
            ec_session_free(sr);
        }
        let rec = |nonce: u64, pt: &[u8]| {
            use chacha20poly1305::aead::{Aead, KeyInit, Payload};
            let a = chacha20poly1305::ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&k1));
            let mut nn = [0u8; 12];
            nn[4..].copy_from_slice(&nonce.to_le_bytes());
            let ct = a.encrypt(chacha20poly1305::Nonce::from_slice(&nn), Payload { msg: pt, aad: &[] }).unwrap();
            let mut t = (ct.len() as u16).to_be_bytes().to_vec();
            t.extend(ct);
            t
        };
        // control: a crafted frame and a CLOSE at its boundary are accepted
        let (_i, r) = seeded_pair(&c, 0);
        assert_eq!(feed(&r, &rec(0, &[1, 0, 0, 0, 2, b'o', b'k']), 0).0, EC_OK);
        assert_eq!(read(&r, 8).unwrap().len(), 6);
        assert_eq!(feed(&r, &rec(1, &[2]), 0).0, EC_OK);
        assert_ne!(st(&r) & EC_ECS_CLOSE_RECEIVED, 0);

        let mut tampered = rec(0, &[1, b'a']);
        *tampered.last_mut().unwrap() ^= 0x80;
        let cases: Vec<(&str, Vec<u8>, Vec<u8>, usize)> = vec![
            ("a len16 of 16", vec![], vec![0, 16, 0], 2),
            ("a failing tag", vec![], tampered.clone(), tampered.len()),
            ("unknown type 0x03", vec![], rec(0, &[3]), 19),
            ("unknown type 0x00", vec![], rec(0, &[0, b'z']), 20),
            ("CLOSE with a body", vec![], rec(0, &[2, 0]), 20),
            ("CLOSE mid-frame", rec(0, &[1, 0, 0, 0, 5, b'a', b'b']), rec(1, &[2]), 19),
        ];
        for (name, before, t, at) in cases {
            let (_i, r) = seeded_pair(&c, 0);
            if !before.is_empty() {
                assert_eq!(feed(&r, &before, 0).0, EC_OK);
            }
            assert_eq!(feed(&r, &t, 0), (EC_SESSION_FAILED, at), "{name}");
            assert_eq!(st(&r), EC_ECS_ESTABLISHED | EC_ECS_FAILED, "{name}");
            assert_eq!(unsafe { ec_ecs_readable(r.0) }, 0, "{name}: nothing readable");
        }
    }

    #[test]
    fn ek_check_and_want() {
        let c = corpus();
        let i = new(EC_SESSION_INITIATOR);
        let r = new(EC_SESSION_RESPONDER);
        let mut f1 = take(&i);
        let ek0 = 50 + 2 + 32;
        f1[ek0] = 0x01;
        f1[ek0 + 1] = (f1[ek0 + 1] & 0xF0) | 0x0D; // coefficient 0 = q
        assert_eq!(feed(&r, &f1, 0), (EC_SESSION_FAILED, f1.len()));
        assert_eq!(pending(&r), 0);

        let i = seeded(EC_SESSION_INITIATOR, &c);
        let r = seeded(EC_SESSION_RESPONDER, &c);
        assert_eq!((want(&r), want(&i)), (1, 1));
        let f1 = take(&i);
        let mut at = 0;
        for (n, expect_after) in [(6usize, 44usize), (44, 2), (2, 1216), (1000, 216), (216, 2)] {
            feed(&r, &f1[at..at + n], 0);
            at += n;
            assert_eq!(want(&r), expect_after);
        }
    }
}
