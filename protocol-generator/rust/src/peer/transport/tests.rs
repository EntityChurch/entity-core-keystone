//! The transport over a real `ecs` session (core 0.8.4.11 §4.0–§4.11), driven over a
//! socket rather than against the classifiers, because a mapping that is correct and
//! never reached is exactly the never-executed-guard shape.
//!
//! [`RawClient`] is a hand-driven initiator: the channel exchange, the §4.7 check of the
//! responder's first frame, `authenticate`, and then raw frames — so a test can put on
//! the wire what no conformant session writer would, and read back every frame raw
//! (refusals that carry no `request` included, which a real caller discards).

use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use super::Io;
use crate::peer::core::{CreateOptions, Peer};
use crate::peer::ecs::{self, EcsReader, EcsWriter};
use crate::peer::model::{Entity, Envelope};
use crate::peer::session;
use crate::peer::wire::{self, empty_params, make_response, read_frame};
use crate::value::{Key, Value};

/// Serve one connection on a background thread; return the port.
fn serve_one(seed: u8) -> (Arc<Peer>, u16) {
    serve_one_peer(Arc::new(Peer::create(CreateOptions {
        seed: [seed; 32],
        open_grants: true,
        conformance: false,
    })))
}

fn serve_one_peer(peer: Arc<Peer>) -> (Arc<Peer>, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let p = peer.clone();
    thread::spawn(move || {
        if let Ok((s, _)) = listener.accept() {
            super::serve_connection(p, s);
        }
    });
    (peer, port)
}

struct RawClient {
    reader: EcsReader,
    writer: EcsWriter,
    binding: [u8; 32],
    responder: Arc<Peer>,
}

impl RawClient {
    /// The channel, and the responder's first frame checked (§4.7).
    fn open(seed: u8) -> RawClient {
        RawClient::open_to(serve_one(seed))
    }

    fn open_to((responder, port): (Arc<Peer>, u16)) -> RawClient {
        let s = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let est = ecs::connect(s).expect("ecs exchange");
        let mut c = RawClient {
            reader: est.reader,
            writer: est.writer,
            binding: est.binding,
            responder,
        };
        let first = read_frame(&mut c.reader).expect("the responder's first frame");
        let env = wire::decode_frame(&first).expect("first frame decodes");
        session::check_responder_first_frame(
            &env,
            &c.binding,
            ecs::CHANNEL,
            Some(&c.responder.local_peer),
        )
        .expect("the responder authenticates (§4.7)");
        assert!(env.root.uint_field("skew_ms").is_some(), "hello publishes skew_ms (F348)");
        c
    }

    fn send(&mut self, payload: &[u8]) {
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(payload);
        self.writer.send_data(&frame).expect("write");
    }

    fn authenticate_env(&self, local: &Peer) -> Envelope {
        let id = &local.identity;
        let auth = session::authenticate_params(id);
        let (proof, sig) = session::session_proof(id, "initiator", &self.binding, ecs::CHANNEL, &auth);
        let exec = wire::make_execute(wire::ExecuteFields {
            request_id: "a-1",
            uri: "system/protocol/connect",
            operation: "authenticate",
            params: auth,
            resource: None,
            author: None,
            capability: None,
            audience: None,
            expires_at: None,
        });
        Envelope::with_included(exec, vec![id.peer_entity.clone(), proof, sig])
    }

    /// The whole handshake: returns the authenticate response.
    fn established(seed: u8) -> (RawClient, Envelope) {
        RawClient::established_to(serve_one(seed), seed)
    }

    fn established_to(served: (Arc<Peer>, u16), seed: u8) -> (RawClient, Envelope) {
        let mut c = RawClient::open_to(served);
        let local = Peer::create(CreateOptions { seed: [seed ^ 0xFF; 32], ..Default::default() });
        let env = c.authenticate_env(&local);
        c.send(&env.encode());
        let resp = c.read_response();
        assert_eq!(resp.root.uint_field("status"), Some(200), "authenticate accepted");
        assert_eq!(resp.root.bytes_field("request"), Some(env.name().as_slice()), "names the envelope");
        (c, resp)
    }

    fn read_response(&mut self) -> Envelope {
        let payload = read_frame(&mut self.reader).expect("a coded EXECUTE_RESPONSE, not silence or a bare close");
        let env = wire::decode_frame(&payload).expect("the response frame decodes");
        assert_eq!(env.root.typ, "system/protocol/execute/response");
        // §3.3: every response is signed by its responder over its root.
        let signed = env.included.values().any(|s| {
            s.typ == "system/signature"
                && s.bytes_field("target") == Some(env.root.hash.as_slice())
                && crate::peer::identity::verify_signature(s, &self.responder.identity.peer_entity)
        });
        assert!(signed, "every response is signed (§3.3)");
        env
    }

    fn read_refusal(&mut self) -> (u64, String, String, bool) {
        let env = self.read_response();
        let status = env.root.uint_field("status").expect("status");
        let code = env
            .root
            .entity_field("result")
            .and_then(|r| r.text_field("code").map(String::from))
            .unwrap_or_default();
        let rid = env.root.text_field("request_id").unwrap_or("").to_string();
        (status, code, rid, env.root.field("request").is_some())
    }

    /// Whether the responder ended the session with no byte.
    fn ended_with_no_byte(&mut self) -> bool {
        let mut b = [0u8; 1];
        use std::io::Read as _;
        matches!(self.reader.read(&mut b), Ok(0) | Err(_)) && !self.reader.close_received
    }
}

#[test]
fn concurrent_writers_frame_boundary_integrity() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let acceptor = thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        ecs::accept(s, None).expect("responder exchange")
    });
    let client = ecs::connect(TcpStream::connect(addr).unwrap()).expect("initiator exchange");
    let mut server = acceptor.join().unwrap();
    assert_eq!(client.binding, server.binding, "both ends compute one binding value");

    let io = Io::new(client.writer, Peer::create(CreateOptions::default()).identity);
    const N: usize = 16;
    let writers: Vec<_> = (0..N)
        .map(|i| {
            let io = io.clone();
            thread::spawn(move || {
                let request_id = format!("rq-{:04}", i);
                let env = Envelope::new(make_response(&request_id, i as u64, &empty_params()));
                io.write_framed(&env).expect("write_framed");
            })
        })
        .collect();
    let mut seen = std::collections::HashSet::with_capacity(N);
    for i in 0..N {
        let payload = read_frame(&mut server.reader).unwrap_or_else(|e| panic!("read_frame({i}): {e:?}"));
        let env = wire::decode_frame(&payload).unwrap_or_else(|e| panic!("frame {i} torn: {e:?}"));
        let rid = env.root.text_field("request_id").unwrap().to_string();
        let st = env.root.uint_field("status").unwrap();
        assert_eq!(rid, format!("rq-{st:04}"), "a frame whose fields no writer produced together");
        assert!(seen.insert(rid));
    }
    for w in writers {
        w.join().unwrap();
    }
}

/// §4.2: before establishment, a frame that is not the `authenticate` ends the session
/// with no byte.
#[test]
fn a_non_authenticate_first_frame_ends_with_no_byte() {
    let mut c = RawClient::open(0x40);
    let exec = wire::make_execute(wire::ExecuteFields {
        request_id: "x",
        uri: "system/tree",
        operation: "get",
        params: empty_params(),
        resource: None,
        author: None,
        capability: None,
        audience: None,
        expires_at: None,
    });
    c.send(&Envelope::new(exec).encode());
    assert!(c.ended_with_no_byte());
}

/// §4.6 step 1: a proof bound to another channel is `401 authentication_failed`, the
/// coded refusal, then CLOSE (§4.2).
#[test]
fn a_proof_for_another_binding_is_refused_401() {
    let mut c = RawClient::open(0x46);
    let local = Peer::create(CreateOptions { seed: [0x99; 32], ..Default::default() });
    c.binding = [0u8; 32];
    let env = c.authenticate_env(&local);
    c.send(&env.encode());
    let (status, code, _, named) = c.read_refusal();
    assert_eq!((status, code.as_str()), (401, "authentication_failed"));
    assert!(named, "a refusal past the boundary names the envelope");
    let mut b = [0u8; 1];
    use std::io::Read as _;
    let _ = c.reader.read(&mut b);
    assert!(c.reader.close_received, "the refused session closes with CLOSE (§4.2)");
}

/// An oversize length prefix — §4.10(a): answered `413` with no `request`, before any of
/// the body is buffered. (What follows the refusal is the next test's.)
#[test]
fn oversize_prefix_is_answered_413() {
    let (mut c, _) = RawClient::established(0x41);
    c.writer.send_data(&0x0200_0000u32.to_be_bytes()).expect("write prefix");
    let (status, code, rid, named) = c.read_refusal();
    assert_eq!((status, code.as_str()), (413, "payload_too_large"));
    assert_eq!(rid, "", "an unreadable id is the empty string (§3.3)");
    assert!(!named, "a boundary refusal carries no request");
}

/// A frame cut by a CLOSE ends the session with no byte (§4.0).
#[test]
fn a_frame_cut_by_close_ends_with_no_byte() {
    let (mut c, _) = RawClient::established(0x42);
    c.writer.send_data(&[0x00, 0x00, 0x10, 0x00, 0xa1]).expect("partial frame");
    c.writer.send_close();
    assert!(c.ended_with_no_byte());
}

/// A mis-keyed `included` entry is `400 hash_mismatch` with no `request`; the frame is
/// COMPLETE, so the peer answers and KEEPS SERVING.
#[test]
fn miskeyed_included_is_answered_400_hash_mismatch_and_the_connection_survives() {
    let (mut c, _) = RawClient::established(0x44);
    let good = Entity::make("primitive/any", Value::Map(vec![]));
    let root = Entity::make(
        "system/protocol/execute",
        Value::Map(vec![
            (Key::Text("request_id".into()), Value::Text("mk-1".into())),
            (Key::Text("uri".into()), Value::Text("system/tree".into())),
            (Key::Text("operation".into()), Value::Text("get".into())),
        ]),
    );
    let frame = crate::cbor::encode(&Value::Map(vec![
        (Key::Text("root".into()), root.to_cbor()),
        (
            Key::Text("included".into()),
            Value::Map(vec![(Key::Bytes(vec![0x00; 33]), good.to_cbor())]),
        ),
    ]));
    c.send(&frame);
    let (status, code, rid, named) = c.read_refusal();
    assert_eq!((status, code.as_str(), rid.as_str(), named), (400, "hash_mismatch", "mk-1", false));
    c.send(&frame);
    let (status2, code2, _, _) = c.read_refusal();
    assert_eq!((status2, code2.as_str()), (400, "hash_mismatch"));
}

/// An empty `included` is not the closed wrapper (§3.1): `400 invalid_request`.
#[test]
fn an_empty_included_is_refused_400() {
    let (mut c, _) = RawClient::established(0x47);
    let root = Entity::make(
        "system/protocol/execute",
        Value::Map(vec![(Key::Text("request_id".into()), Value::Text("e-1".into()))]),
    );
    let frame = crate::cbor::encode(&Value::Map(vec![
        (Key::Text("root".into()), root.to_cbor()),
        (Key::Text("included".into()), Value::Map(vec![])),
    ]));
    c.send(&frame);
    let (status, code, rid, _) = c.read_refusal();
    assert_eq!((status, code.as_str(), rid.as_str()), (400, "invalid_request", "e-1"));
}

/// A root that is neither EXECUTE nor EXECUTE_RESPONSE: `400 invalid_request`, naming
/// the envelope (it passed the boundary).
#[test]
fn non_execute_root_is_answered_400_invalid_request() {
    let (mut c, _) = RawClient::established(0x45);
    let root = Entity::make(
        "primitive/any",
        Value::Map(vec![(Key::Text("request_id".into()), Value::Text("x-1".into()))]),
    );
    c.send(&Envelope::new(root).encode());
    let (status, code, rid, named) = c.read_refusal();
    assert_eq!((status, code.as_str(), rid.as_str(), named), (400, "invalid_request", "x-1", true));
}

// ════════════════════════════════════════════════════════════════════════════
// 0.8.4.11 §4.11 (2026-12-10): an oversize prefix on an ESTABLISHED session leaves the
// stream synchronized — answer 413, discard exactly the declared body, keep serving.
// Shown red with the fix removed (the session then ended after the 413).
// ════════════════════════════════════════════════════════════════════════════

#[test]
fn oversize_prefix_is_answered_discarded_and_the_session_continues() {
    let small = Arc::new(Peer::create_with(
        CreateOptions { seed: [0x48; 32], open_grants: true, conformance: false },
        crate::peer::PeerConfig::default().max_frame_bytes(2048),
    ));
    let (mut c, _) = RawClient::established_to(serve_one_peer(small), 0x48);
    // A prefix declaring 8192 bytes (over the 2048 budget), then exactly those bytes.
    c.writer.send_data(&8192u32.to_be_bytes()).expect("prefix");
    let (status, code, _, named) = c.read_refusal();
    assert_eq!((status, code.as_str(), named), (413, "payload_too_large", false));
    for _ in 0..8 {
        c.writer.send_data(&[0xA5; 1024]).expect("body");
    }
    // The next frame is read at the next boundary and answered: the session kept serving.
    let root = Entity::make("primitive/any", Value::Map(vec![(Key::Text("request_id".into()), Value::Text("after".into()))]));
    c.send(&Envelope::new(root).encode());
    let (status, code, rid, named) = c.read_refusal();
    assert_eq!((status, code.as_str(), rid.as_str(), named), (400, "invalid_request", "after", true));
}

#[test]
fn discard_exact_reads_exactly_n_and_reports_a_stream_that_ends_early() {
    let mut r = std::io::Cursor::new(vec![1u8; 100]);
    assert!(wire::discard_exact(&mut r, 70));
    assert_eq!(r.position(), 70, "exactly the declared body, not a byte more");
    assert!(!wire::discard_exact(&mut r, 31), "the stream ended first");
    // More than one chunk, ending mid-chunk: the next frame's bytes are left unread.
    let mut big = std::io::Cursor::new(vec![0u8; 200 * 1024]);
    assert!(wire::discard_exact(&mut big, 64 * 1024 + 10), "more than one chunk");
    assert_eq!(big.position(), 64 * 1024 + 10, "the last chunk stops at the body's end");
}

// ════════════════════════════════════════════════════════════════════════════
// 0.8.4.15 §4.7 (2026-12-10): `dispatch-outbound` whose target names a THIRD peer dials it
// through its transport profiles, expecting that peer; an impostor is refused with no
// byte; the dialer sends `grant` (§4.4); the dialed session is kept open; the outbound
// EXECUTE carries no `resource`. Each shown red with its fix removed.
// ════════════════════════════════════════════════════════════════════════════

use crate::peer::model;

fn profile(url: &str, extra: Vec<(&str, Value)>) -> Entity {
    let mut f = vec![
        ("peer_id", model::text("x")),
        ("transport_type", model::text("tcp")),
        ("endpoint", model::map(vec![("url", model::text(url))])),
        ("supported_ops", model::text_array(&["EXECUTE"])),
        ("freshness", model::text("live")),
        ("nonce_required", Value::Bool(true)),
        ("cap_flow", model::text("both")),
    ];
    for (k, v) in extra {
        f.retain(|(n, _)| *n != k);
        f.push((k, v));
    }
    Entity::make("system/peer/transport/tcp", model::map(f))
}

fn profile_base(on: &Peer, of: &Peer) -> String {
    format!("/{}/system/peer/transport/{}", on.local_peer, model::hex(&of.identity.identity_hash))
}

#[test]
fn transport_profiles_of_reads_orders_and_rejects() {
    let a = Peer::create(CreateOptions { seed: [0x44; 32], ..Default::default() });
    let b = Peer::create(CreateOptions { seed: [0x55; 32], ..Default::default() });
    let base = profile_base(&a, &b);
    let mismatch = profile("tcp://127.0.0.1:2", vec![("transport_type", model::text("ws"))]);
    let rows = [
        ("zz", profile("tcp://127.0.0.1:7", vec![("priority", Value::UInt(7))])),
        ("primary", profile("tcp://127.0.0.1:1", vec![])),
        ("b", profile("tcp://127.0.0.1:3", vec![])),
        ("mismatch", mismatch),
        ("plain", profile("tcp://127.0.0.1:9", vec![("channel", model::text("plain"))])),
        ("no-cap-flow", Entity::make("system/peer/transport/tcp", {
            let mut d = profile("tcp://127.0.0.1:4", vec![]).data;
            if let Value::Map(kvs) = &mut d {
                kvs.retain(|(k, _)| !matches!(k, Key::Text(t) if t == "cap_flow"));
            }
            d
        })),
        ("ws", Entity::make("system/peer/transport/websocket", profile("ws://h:1", vec![("transport_type", model::text("websocket"))]).data)),
    ];
    for (seg, e) in &rows {
        a.store.bind(&format!("{base}/{seg}"), e);
    }
    let got: Vec<(String, u64, u16)> = a.transport_profiles_of(&b.local_peer).into_iter().map(|(s, p, _, port)| (s, p, port)).collect();
    assert_eq!(
        got,
        vec![("primary".into(), 0, 1), ("zz".into(), 7, 7), ("b".into(), 100, 3)],
        "priority ascending (primary defaults to 0, others 100), then profile-id; malformed rows rejected"
    );
    assert!(a.transport_profiles_of(&a.local_peer).is_empty(), "nothing on file for it");
}

/// Accept every connection, each served on its own thread; return the port.
fn serve_forever(peer: Arc<Peer>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let p = peer.clone();
            thread::spawn(move || super::serve_connection(p, s));
        }
    });
    port
}

fn conformance_peer(seed: u8) -> Arc<Peer> {
    Arc::new(Peer::create(CreateOptions { seed: [seed; 32], open_grants: true, conformance: true }))
}

struct ThirdPeerRig {
    a: Arc<Peer>,
    c: Arc<Peer>,
    session: super::Session,
}

impl ThirdPeerRig {
    /// A serves; the caller B holds a session to A; C (the third peer) serves; an impostor
    /// serves under another identity. `profiles` are bound on A for C: (segment, port-of).
    fn new(seed: u8, profiles: &[(&str, bool, u64)]) -> ThirdPeerRig {
        let a = conformance_peer(seed);
        let c = conformance_peer(seed + 1);
        let impostor = conformance_peer(seed + 2);
        let b = Arc::new(Peer::create(CreateOptions { seed: [seed + 3; 32], ..Default::default() }));
        let (a_port, c_port, i_port) = (serve_forever(a.clone()), serve_forever(c.clone()), serve_forever(impostor));
        let base = profile_base(&a, &c);
        for (seg, real, prio) in profiles {
            let url = format!("tcp://127.0.0.1:{}", if *real { c_port } else { i_port });
            a.store.bind(&format!("{base}/{seg}"), &profile(&url, vec![("priority", Value::UInt(*prio))]));
        }
        let session = super::dial(b, "127.0.0.1", a_port, Some(&a.local_peer)).expect("B reaches A");
        ThirdPeerRig { a, c, session }
    }

    /// `dispatch-outbound` at A, target C's echo, under a credential C minted for A whose
    /// `resources` do NOT cover `system/handler/...` — so a `resource` on the outbound
    /// EXECUTE would be refused at C.
    fn dispatch_to_c(&mut self) -> (u64, Option<String>, Option<u64>) {
        let s = |v: &str| model::map(vec![("include", model::text_array(&[v]))]);
        let grants = vec![model::map(vec![
            ("handlers", s("system/validate/echo")),
            ("operations", s("echo")),
            ("resources", s("app/*")),
        ])];
        let minted = self.c.mint(&self.a.identity.identity_hash, grants, None, crate::peer::core::now_ms(), None, true);
        let params = Entity::make(
            "primitive/any",
            model::map(vec![
                ("target", model::text(&format!("/{}/system/validate/echo", self.c.local_peer))),
                ("operation", model::text("echo")),
                ("value", model::map(vec![("ping", Value::UInt(42))])),
                ("reentry_capability", minted.token.to_cbor()),
                ("reentry_granters", Value::Array(vec![self.c.identity.peer_entity.to_cbor()])),
                ("reentry_cap_signatures", Value::Array(vec![minted.signature.to_cbor()])),
            ]),
        );
        let uri = format!("/{}/system/validate/dispatch-outbound", self.a.local_peer);
        let resp = self.session.execute(&uri, "dispatch", params, None).expect("A answers");
        let status = resp.root.uint_field("status").unwrap_or(0);
        let result = resp.root.entity_field("result");
        let code = result.as_ref().and_then(|r| r.text_field("code").map(String::from));
        let inner = result.as_ref().and_then(|r| r.uint_field("status"));
        (status, code, inner)
    }

    /// The roots A issued whose grantee is C: the `grant` its `authenticate` carried (§4.4).
    fn a_granted_c(&self) -> usize {
        let prefix = format!("/{}/system/capability/issued", self.a.local_peer);
        self.a
            .store
            .listing(&prefix)
            .iter()
            .filter_map(|r| self.a.store.get_at(&format!("{prefix}/{}", r.seg)))
            .filter(|e| e.bytes_field("grantee") == Some(self.c.identity.identity_hash.as_slice()))
            .count()
    }
}

#[test]
fn a_dial_that_names_a_third_peer_reaches_it_and_stays_open() {
    let mut rig = ThirdPeerRig::new(0x60, &[("primary", true, 0)]);
    let (status, code, inner) = rig.dispatch_to_c();
    assert_eq!((status, code, inner), (200, None, Some(200)), "C answered A's dial, no resource on the EXECUTE");
    assert_eq!(rig.a_granted_c(), 1, "the dialer's authenticate carried grant (4.4), recorded before it left");
    assert_eq!(rig.a.dialed.lock().unwrap().len(), 1, "the dialed session is kept, not dropped");
    let records = rig.c.store.listing(&format!("/{}/system/connection/{}", rig.c.local_peer, rig.a.local_peer));
    assert_eq!(records.len(), 1, "C still holds the session open after the answer (3.13 record)");
}

#[test]
fn a_dial_that_names_a_peer_refuses_a_listener_answering_as_another() {
    let mut rig = ThirdPeerRig::new(0x70, &[("primary", false, 0)]);
    let (status, code, _) = rig.dispatch_to_c();
    assert_eq!((status, code.as_deref()), (503, Some("service_unavailable")));
    assert!(rig.a.dialed.lock().unwrap().is_empty(), "no session with the impostor");
    // In dial order the impostor (priority 0) is refused and the next profile is dialed.
    let mut rig = ThirdPeerRig::new(0x78, &[("primary", false, 0), ("backup", true, 5)]);
    assert_eq!(rig.dispatch_to_c(), (200, None, Some(200)));
}

#[test]
fn a_third_peer_with_no_usable_profile_is_503() {
    let mut rig = ThirdPeerRig::new(0x68, &[]);
    let (status, code, _) = rig.dispatch_to_c();
    assert_eq!((status, code.as_deref()), (503, Some("service_unavailable")));
}
