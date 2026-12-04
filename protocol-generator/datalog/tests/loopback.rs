//! S3 smoke gate (in-tree, deterministic) — two `entity-core-protocol-datalog` peers
//! talk over real loopback TCP through the full dispatch chain + the Ascent authority
//! interior:
//!   - the §4.1 handshake BOTH legs (initiator hello → authenticate, answered by the
//!     responder over real frames),
//!   - an AUTHORIZED EXECUTE (the seed cap flows through `authority::authorize` →
//!     ALLOW) to an unregistered path → 404 (the §6.6 Ascent longest-prefix resolver
//!     finds no handler),
//!   - 8-way `request_id` demux of concurrently-issued replies (N7 / §6.11),
//!   - **the §6.11 reentry round trip through §1.4's PD-2 gate** (R15): the responder
//!     dispatches an `echo` back to the initiator, authorized by the credential the
//!     initiator — the TARGET of that sub-dispatch — minted for it,
//!   - clean teardown.
//!
//! ⛔ THE REENTRY LEG IS HERE BECAUSE A UNIT SUITE IS NOT A MEASUREMENT. A peer in this
//! cohort passed 96 of its own PD-2 cases and 29 of 29 planted defects and still crashed on
//! the wire. `src/dispatch.rs`'s `spec0831` module measures the RULE; this measures that the
//! peer can still complete the round trip with that rule enforced.
//!
//! This proves the peer talks to the network at the wire level in BOTH roles and that
//! the authored §5/§6.6 rules are load-bearing end-to-end over a socket. The
//! cross-impl interop leg (dialing the Go `entity-peer`) lives in `run-s3.sh`.

use std::net::TcpStream;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use entity_core_protocol_datalog::cbor_host::{self, Key, Value};
use entity_core_protocol_datalog::dispatch::{Conn, CreateOptions, Peer};
use entity_core_protocol_datalog::host::{self, Io};
use entity_core_protocol_datalog::model::{Entity, Envelope};

fn scope(include: &[&str]) -> Value {
    cbor_host::map(vec![("include", cbor_host::text_array(include))])
}

/// R15 — THE CREDENTIAL THE **TARGET** MINTED, which is the whole of this rule.
///
/// §1.4's Presented arm is *"a distinct capability minted **by the target peer**, naming
/// **this peer** as `grantee`"*. ⛔ **THE SESSION CAPABILITY IS THE WRONG CREDENTIAL**: its
/// `granter` is the responder rather than the target, so under R9 it relaxes nothing and the
/// gate refuses. Two peers in the cohort had been passing the session capability all along —
/// it had always been the wrong credential and nothing checked until PD-2 landed.
///
/// NARROW, and with **no `peers` scope**, so R9's absent-`peers` default resolves to the
/// granter and means "you may dispatch back to me."
fn mint_reentry_credential(target: &Peer, grantee_hash: &[u8]) -> (Entity, Entity) {
    let created_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let grants = Value::Array(vec![cbor_host::map(vec![
        ("handlers", scope(&["system/validate/echo"])),
        (
            "resources",
            scope(&["system/handler/system/validate/echo"]),
        ),
        ("operations", scope(&["echo"])),
    ])]);
    let token = Entity::make(
        "system/capability/token",
        Value::Map(vec![
            (
                Key::Text("granter".into()),
                cbor_host::bytes(&target.identity.identity_hash),
            ),
            (Key::Text("grantee".into()), cbor_host::bytes(grantee_hash)),
            (Key::Text("grants".into()), grants),
            (Key::Text("created_at".into()), Value::UInt(created_at)),
        ]),
    );
    let signature = target.identity.sign_entity(&token);
    (token, signature)
}

fn spawn_responder(seed: [u8; 32]) -> (u16, Arc<Peer>) {
    let peer = Arc::new(Peer::create(CreateOptions {
        seed,
        open_grants: true,
        conformance: true,
    }));
    let listener = host::listen(0).unwrap();
    let port = listener.local_addr().unwrap().port();
    let p = peer.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    let p = p.clone();
                    thread::spawn(move || host::serve_connection(p, s));
                }
                Err(_) => break,
            }
        }
    });
    (port, peer)
}

#[test]
fn two_peer_loopback_over_real_tcp() {
    // Responder (open seed policy so the seed cap AUTHORIZES → 404 is reachable).
    let (port, responder) = spawn_responder([1u8; 32]);

    // Initiator dials over real TCP. `conformance` is on so it can SERVE the §6.11 reentry
    // `echo` the responder dispatches back to it below — on that leg the initiator is the
    // TARGET, and a target that cannot serve the call cannot measure the gate.
    let initiator = Arc::new(Peer::create(CreateOptions {
        seed: [2u8; 32],
        conformance: true,
        ..Default::default()
    }));
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    host::set_no_delay(&stream);
    let read_stream = stream.try_clone().unwrap();
    let io = Io::new(stream).unwrap();
    let conn = Arc::new(Mutex::new(Conn::new()));

    // reader loop for the initiator side (routes responses by request_id).
    {
        let peer = initiator.clone();
        let conn = conn.clone();
        let io = io.clone();
        thread::spawn(move || host::read_loop(peer, conn, io, read_stream));
    }

    // §4.1 handshake — BOTH legs (hello + authenticate) answered by the responder.
    let mut session = host::initiate(initiator.clone(), io.clone(), conn.clone())
        .expect("handshake (hello + authenticate) must succeed");

    // AUTHORIZED EXECUTE to an unregistered path → 404 (authority ALLOWs, resolver
    // finds no handler). Proves the §5.2 verdict + §6.6 resolution end-to-end.
    let resp = session
        .execute(
            "system/nonexistent/handler",
            "get",
            host::empty_params(),
            None,
        )
        .expect("reply must arrive");
    assert_eq!(
        resp.root.uint_field("status"),
        Some(404),
        "authorized request to unregistered path must be 404 (not 403/401)"
    );

    // N7 — 8-way concurrent request_id demux over the SAME connection. Replies may
    // arrive out of order; each thread must receive the reply for ITS request_id.
    let session = Arc::new(session);
    let mut handles = Vec::new();
    for i in 0..8u32 {
        let session = session.clone();
        handles.push(thread::spawn(move || {
            let rid = format!("demux-{i}");
            let env: Envelope = session.build_execute(
                &rid,
                "system/nonexistent/handler",
                "get",
                host::empty_params(),
                None,
            );
            let reply = session.io().outbound(env).expect("demux reply");
            let got = reply
                .root
                .text_field("request_id")
                .unwrap_or("")
                .to_string();
            assert_eq!(got, rid, "reply correlated to the wrong request_id");
            reply.root.uint_field("status").unwrap_or(0)
        }));
    }
    for h in handles {
        assert_eq!(h.join().unwrap(), 404);
    }

    // ── §6.11 REENTRY through §1.4's PD-2 gate (R15) ──────────────────────────
    //
    // Direction matters and is the thing most easily got backwards: the INITIATOR asks the
    // RESPONDER to dispatch onward, so the responder is the dispatcher and **the initiator
    // is the TARGET**. The credential therefore has to be minted BY THE INITIATOR, naming
    // the responder as `grantee`.
    //
    // On the responder's side this drives the whole arc end to end: R1's plural carriers,
    // R2's all-or-none count, R3's peer-relative normalization, R4/R5's own-grant read,
    // R6's merged bundle, R7/R9's target-frame verification, R10's four-dimension gate and
    // R14's narrow scaffold grant — all of which must COMPOSE to an allow here. A 403 on
    // this leg is the gate refusing its own legitimate probe, which is R14's empty-grant
    // failure mode, and it is LOUD on purpose.
    let (cred, cred_sig) =
        mint_reentry_credential(&initiator, &responder.identity.identity_hash);
    let reentry_params = Entity::make(
        "primitive/any",
        cbor_host::map(vec![
            (
                "target",
                cbor_host::text(&format!(
                    "entity://{}/system/validate/echo",
                    initiator.local_peer
                )),
            ),
            ("operation", cbor_host::text("echo")),
            ("value", cbor_host::map(vec![("ping", Value::UInt(1))])),
            ("reentry_capability", cred.to_cbor()),
            (
                "reentry_granters",
                Value::Array(vec![initiator.identity.peer_entity.to_cbor()]),
            ),
            (
                "reentry_cap_signatures",
                Value::Array(vec![cred_sig.to_cbor()]),
            ),
        ]),
    );
    let reentry = session.build_execute(
        "reentry-probe",
        "system/validate/dispatch-outbound",
        "dispatch",
        reentry_params,
        None,
    );
    // ⚠ BOUNDED, BECAUSE `Io::outbound` HAS NO DEADLINE. If the target fails to serve the
    // inbound leg, the responder blocks inside its own `outbound` and never answers this
    // request — a HANG rather than a failure, which stalls a CI run instead of reddening it.
    let probe_session = session.clone();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(probe_session.io().outbound(reentry));
    });
    let reply = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the §6.11 reentry probe HUNG — the target never served the inbound echo")
        .expect("reentry reply must arrive");
    assert_eq!(
        reply.root.uint_field("status"),
        Some(200),
        "the PD-2 gate must ALLOW a target-minted reentry credential; 403 here means the \
         handler's own grant did not cover the request (R14), 400 means the plural carriers \
         were not read (R1)"
    );
    // The downstream status the target answered, carried back verbatim (§7a).
    let inner = reply
        .root
        .entity_field("result")
        .expect("result entity")
        .uint_field("status");
    assert_eq!(
        inner,
        Some(200),
        "the TARGET must have authorized the reentry EXECUTE on the credential it minted"
    );

    // teardown.
    io.close();
}
