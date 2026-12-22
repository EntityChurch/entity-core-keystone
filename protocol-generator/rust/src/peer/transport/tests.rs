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
    let peer = Arc::new(Peer::create(CreateOptions {
        seed: [seed; 32],
        open_grants: true,
        conformance: false,
    }));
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
        let (responder, port) = serve_one(seed);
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
        let mut c = RawClient::open(seed);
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

/// An oversize length prefix — §4.10(a). The body is never drained, so the framing is
/// lost and the peer closes afterwards; the close is IN ADDITION TO the frame.
#[test]
fn oversize_prefix_is_answered_413_before_it_closes() {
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
