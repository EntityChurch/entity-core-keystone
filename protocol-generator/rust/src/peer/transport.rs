//! Transport (L4) — the `ecs` session over TCP (core 0.8.4.11 §4.0–§4.11), on
//! `std::thread` (the profile's `[concurrency].style = threaded`; no tokio).
//!
//! Every accepted connection is an `ecs` responder (§4.0a: a listening peer accepts `ecs`
//! over TCP), and every dial is an `ecs` initiator. Above the channel:
//!
//! * **Before establishment (§4.2)** the responder sends its first frame (its `hello`
//!   and session proof, §4.1) and answers ONE frame, the session's first `authenticate`.
//!   Every other frame, and a `CLOSE`, ends the session with no byte. A refused
//!   `authenticate` is answered with its coded refusal, then `CLOSE`, then a drain to a
//!   declared deadline. §4.10 (f) bounds the time to the decision and (g) the bytes.
//! * **After establishment** one READER thread per connection runs the receive boundary
//!   (§4.11) on every frame and demuxes (§6.11): an EXECUTE_RESPONSE is checked against
//!   §3.3's caller test and routed to its waiting caller; an inbound EXECUTE is typed
//!   (§5.2's member-types step) and dispatched on its OWN thread (§4.8), so a handler
//!   that originates an outbound EXECUTE and awaits its reply does not block the reader.
//! * **Every response this end writes is sealed** (§3.3): signed over its root, and
//!   naming the envelope it answers by `request` wherever the receive boundary
//!   established that name.
//! * **Close (§4.0)**: a received `CLOSE` ends the reading; the peer answers what it
//!   admitted, then sends its own `CLOSE`. A binding failure ends with no byte.

use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::core::{Conn, OutboundFn, Peer};
use super::ecs::{self, EcsReader, EcsWriter};
use super::identity::{self, Identity};
use super::member_types;
use super::model::{Entity, Envelope};
use super::session;
use super::wf;
use super::wire::{self, WireError};

const EXECUTE: &str = "system/protocol/execute";
const RESPONSE: &str = "system/protocol/execute/response";

/// §4.10 (g) — bytes received before establishment, the binding's exchange included.
pub const PRE_ESTABLISHMENT_BYTES: u64 = 64 * 1024;
/// §4.10 (f) — time from accept to the decision on the session's first `authenticate`.
pub const AUTHENTICATE_DEADLINE: Duration = Duration::from_secs(10);
/// §4.2 — the declared deadline that ends a refused session's drain, counted from the
/// decision on the `authenticate`, the refusal's write and the `CLOSE` included.
pub const REFUSED_DRAIN_DEADLINE: Duration = Duration::from_secs(10);
/// §4.0 *Close* — how long an ending session waits to answer what it admitted.
pub const CLOSE_DRAIN: Duration = Duration::from_secs(30);
/// §4.10 (i) — a dialer's time to a verified `authenticate` response, the transport's
/// connect and the channel's exchange included, as ONE absolute deadline.
pub const DIAL_DEADLINE: Duration = Duration::from_secs(10);
/// §6.11 (c) — the per-request deadline on an outbound EXECUTE.
pub const OUTBOUND_DEADLINE: Duration = Duration::from_secs(30);

/// Disable Nagle on a connection (§7b). Best-effort.
pub fn set_no_delay(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
}

/// Bind a loopback TCP listener on `port` (0 = auto-assign).
pub fn listen(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port))
}

/// This peer's connect handler in any §1.4 spelling.
pub fn is_connect_uri(local_peer: &str, uri: &str) -> bool {
    use super::capability as cap;
    uri == "system/protocol/connect"
        || cap::canonicalize(local_peer, &cap::normalize_uri(uri)).as_deref()
            == Some(format!("/{local_peer}/system/protocol/connect").as_str())
}

// ── per-connection IO (shared by responder and initiator) ──────────────────────

struct Waiter {
    /// §3.3: the name of the envelope this end wrote; the response must carry it.
    name: Vec<u8>,
    response: Option<Envelope>,
}

struct Shared {
    pending: HashMap<String, Waiter>,
    closed: bool,
    /// Admitted EXECUTEs not yet answered (§4.0 *Close*: answer what was admitted).
    inflight: usize,
}

/// A per-connection IO endpoint: the channel's write half under one lock, the identity
/// that signs every response this end writes, and the §6.11 demux.
pub struct Io {
    writer: Mutex<EcsWriter>,
    signer: Identity,
    /// The session's peer (§4.6 / §4.7) — whose signature a response must carry (§3.3).
    remote: Mutex<Option<Entity>>,
    shared: Mutex<Shared>,
    cond: Condvar,
    /// §3.3: responses discarded by the caller test (counted, never answered).
    pub discarded: AtomicU64,
    /// The session ended on a rule that sends no byte (§4.0).
    no_byte: AtomicBool,
}

impl Io {
    pub fn new(writer: EcsWriter, signer: Identity) -> Arc<Io> {
        Arc::new(Io {
            writer: Mutex::new(writer),
            signer,
            remote: Mutex::new(None),
            shared: Mutex::new(Shared {
                pending: HashMap::new(),
                closed: false,
                inflight: 0,
            }),
            cond: Condvar::new(),
            discarded: AtomicU64::new(0),
            no_byte: AtomicBool::new(false),
        })
    }

    pub fn set_remote(&self, remote: Option<Entity>) {
        *self.remote.lock().unwrap() = remote;
    }

    /// One frame, its `DATA` messages contiguous under the write lock.
    pub fn write_framed(&self, env: &Envelope) -> Result<(), WireError> {
        let payload = env.encode();
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        let mut w = self.writer.lock().unwrap();
        w.send_data(&frame).map_err(WireError::Io)
    }

    /// Seal (sign; name the request when it passed the boundary) and write one
    /// EXECUTE_RESPONSE (§3.3).
    pub fn write_response(&self, env: &Envelope, request_name: Option<&[u8]>) -> Result<(), WireError> {
        self.write_framed(&wire::seal_response(env, request_name, &self.signer))
    }

    /// §4.11's coded, signed refusal.
    fn refuse(&self, request_id: &str, status: u64, code: &str, message: &str, name: Option<&[u8]>) {
        let result = wire::error_result(code, Some(message));
        let _ = self.write_response(&wire::response_envelope(request_id, status, &result), name);
    }

    /// §3.3's caller test, then route. A response is accepted only when its signature —
    /// the one whose `target` is its root — verifies under the session peer's key and its
    /// `request` names an envelope this end sent and has not had answered. Anything else
    /// is discarded and counted; the request stays outstanding.
    fn route_response(&self, env: Envelope) {
        let rid = env.root.text_field("request_id").unwrap_or("").to_string();
        let named = env.root.bytes_field("request").map(|b| b.to_vec());
        let signed = self.remote.lock().unwrap().as_ref().is_some_and(|remote| {
            env.included.values().any(|s| {
                s.typ == "system/signature"
                    && s.bytes_field("target") == Some(env.root.hash.as_slice())
                    && s.bytes_field("signer") == Some(remote.hash.as_slice())
                    && identity::verify_signature(s, remote)
            })
        });
        let mut sh = self.shared.lock().unwrap();
        match sh.pending.get_mut(&rid) {
            Some(w) if signed && named.as_deref() == Some(w.name.as_slice()) && w.response.is_none() => {
                w.response = Some(env);
                self.cond.notify_all();
            }
            _ => {
                self.discarded.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// §6.13(b) outbound: send a request envelope, await its correlated reply until the
    /// per-request deadline (§6.11 (c)). `None` when the connection closes or the deadline
    /// passes.
    pub fn outbound(&self, request: Envelope) -> Option<Envelope> {
        self.outbound_until(request, Instant::now() + OUTBOUND_DEADLINE)
    }

    fn outbound_until(&self, request: Envelope, deadline: Instant) -> Option<Envelope> {
        let rid = request.root.text_field("request_id").unwrap_or("").to_string();
        {
            let mut sh = self.shared.lock().unwrap();
            if sh.closed || sh.pending.contains_key(&rid) {
                return None;
            }
            sh.pending.insert(rid.clone(), Waiter { name: request.name(), response: None });
        }
        if self.write_framed(&request).is_err() {
            self.shared.lock().unwrap().pending.remove(&rid);
            return None;
        }
        let mut sh = self.shared.lock().unwrap();
        loop {
            if sh.pending.get(&rid).is_some_and(|w| w.response.is_some()) || sh.closed {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            sh = self.cond.wait_timeout(sh, deadline - now).unwrap().0;
        }
        sh.pending.remove(&rid).and_then(|w| w.response)
    }

    /// Mark the connection closed and wake every waiter.
    pub fn close(&self) {
        self.shared.lock().unwrap().closed = true;
        self.cond.notify_all();
    }

    /// Send `CLOSE` (ends this direction).
    pub fn send_close(&self) {
        self.writer.lock().unwrap().send_close();
    }

    /// End the transport (both directions of the socket).
    pub fn shutdown(&self) {
        let _ = self.writer.lock().unwrap().stream().shutdown(std::net::Shutdown::Both);
    }

    fn admit(&self) {
        self.shared.lock().unwrap().inflight += 1;
    }

    fn answered(&self) {
        let mut sh = self.shared.lock().unwrap();
        sh.inflight -= 1;
        self.cond.notify_all();
    }

    /// Wait (bounded) until every admitted request has been answered.
    fn wait_idle(&self, timeout: Duration) {
        let end = Instant::now() + timeout;
        let mut sh = self.shared.lock().unwrap();
        while sh.inflight > 0 {
            let now = Instant::now();
            if now >= end {
                return;
            }
            sh = self.cond.wait_timeout(sh, end - now).unwrap().0;
        }
    }
}

// ── the established session's reader (§4.11, §6.11) ────────────────────────────

/// The reader loop on an established session: the receive boundary on every frame, then
/// EXECUTE_RESPONSE → the caller test and route; EXECUTE → member types, then dispatch
/// on its own thread (§4.8); anything else → `400 invalid_request`. Runs until the
/// direction ends.
pub fn read_loop(peer: Arc<Peer>, conn: Arc<Conn>, io: Arc<Io>, mut reader: EcsReader) {
    let budget = conn.max_frame_bytes;
    loop {
        let payload = match wire::read_frame_limit(&mut reader, budget) {
            Ok(p) => p,
            Err(e) => {
                // §4.0: a failure of the binding's protection, and a frame cut by a
                // CLOSE, end the session with NO byte.
                if reader.failed.is_some()
                    || (matches!(e, WireError::Truncated) && reader.close_received)
                {
                    io.no_byte.store(true, Ordering::SeqCst);
                    break;
                }
                // §4.11 (0.8.4.11): an OVERSIZE frame's prefix COMPLETED, so the stream is
                // still synchronized: the coded frame, then its declared body is discarded
                // (bounded memory) and the session keeps serving — "Continuing is therefore
                // the only disposition that is conformant on every connection" (with an
                // admitted request in flight the peer MUST NOT close). A TRUNCATED frame
                // leaves no next boundary: the coded frame, then the loop ends. BEFORE
                // (until 2026-12-10): both ended the loop.
                if wire::framing_refusal(&e) {
                    let (status, code, message) = wire::pre_admission_refusal(&e);
                    io.refuse("", status, code, message, None);
                    if let WireError::PayloadTooLarge(declared) = e {
                        if wire::discard_exact(&mut reader, declared) {
                            continue;
                        }
                    }
                }
                break;
            }
        };
        let env = match wire::decode_frame(&payload) {
            Ok(env) => env,
            Err(cause) => {
                let p = wf::peek(&payload);
                // §3.3: a response is never answered.
                if p.root_type == RESPONSE {
                    io.discarded.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let (status, code, message) = wire::decode_refusal(&cause);
                io.refuse(&p.request_id, status, code, message, None);
                continue;
            }
        };
        let name = env.name();
        let rid = env.root.text_field("request_id").unwrap_or("").to_string();
        match env.root.typ.as_str() {
            RESPONSE => io.route_response(env),
            EXECUTE => {
                if let Some(code) = member_types::member_types_refusal(&env.root) {
                    let mut resp = wire::response_envelope(&rid, 400, &wire::error_result(code, Some("member types")));
                    add_responder_identity(&mut resp, &env.root, conn.remote_peer.as_ref(), &peer.identity.peer_entity);
                    let _ = io.write_response(&resp, Some(&name));
                    continue;
                }
                io.admit();
                let (peer, conn, io) = (peer.clone(), conn.clone(), io.clone());
                thread::spawn(move || {
                    // per-request isolation (§4.9 no-crash; every EXECUTE gets a response).
                    let mut resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        peer.dispatch(&conn, &env)
                    }))
                    .unwrap_or_else(|_| {
                        wire::response_envelope(
                            &rid,
                            500,
                            &wire::error_result("internal_error", None),
                        )
                    });
                    add_responder_identity(&mut resp, &env.root, conn.remote_peer.as_ref(), &peer.identity.peer_entity);
                    let _ = io.write_response(&resp, Some(&name));
                    io.answered();
                });
            }
            _ => io.refuse(
                &rid,
                400,
                "invalid_request",
                "root entity is neither EXECUTE nor EXECUTE_RESPONSE",
                Some(&name),
            ),
        }
    }
    io.close();
}

/// After the reader ends: §4.0 *Close* — answer what was admitted, then our own `CLOSE`
/// (unless the session ended on a no-byte rule), then end the transport.
fn finish(io: &Io) {
    if !io.no_byte.load(Ordering::SeqCst) {
        io.wait_idle(CLOSE_DRAIN);
        io.send_close();
    }
    io.shutdown();
}

// ── the responder (§4.0–§4.2, §4.10 (f)–(g)) ───────────────────────────────────

/// §4.10 (f): ends the transport if the decision on the first `authenticate` has not
/// been made by the deadline.
struct Deadline {
    state: Arc<(Mutex<u8>, Condvar)>, // 0 pending · 1 decided · 2 expired
}

impl Deadline {
    fn start(stream: Option<TcpStream>, after: Duration) -> Deadline {
        let state = Arc::new((Mutex::new(0u8), Condvar::new()));
        let st = state.clone();
        thread::spawn(move || {
            let (m, c) = &*st;
            let end = Instant::now() + after;
            let mut s = m.lock().unwrap();
            while *s == 0 {
                let now = Instant::now();
                if now >= end {
                    *s = 2;
                    if let Some(stream) = &stream {
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                    }
                    return;
                }
                s = c.wait_timeout(s, end - now).unwrap().0;
            }
        });
        Deadline { state }
    }

    /// Record the decision; `false` when the deadline already expired.
    fn decide(&self) -> bool {
        let (m, c) = &*self.state;
        let mut s = m.lock().unwrap();
        if *s == 2 {
            return false;
        }
        *s = 1;
        c.notify_all();
        true
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        let (m, c) = &*self.state;
        let mut s = m.lock().unwrap();
        if *s == 0 {
            *s = 1;
        }
        c.notify_all();
    }
}

static SESSION_SEQ: AtomicU64 = AtomicU64::new(0);

/// Serve one accepted connection to completion on the calling thread (the responder
/// side spawns this per accept).
pub fn serve_connection(peer: Arc<Peer>, stream: TcpStream) {
    peer.remember_self();
    set_no_delay(&stream);
    let addr = stream.peer_addr().ok();
    let deadline = Deadline::start(stream.try_clone().ok(), AUTHENTICATE_DEADLINE);
    let Ok(est) = ecs::accept(stream, Some(PRE_ESTABLISHMENT_BYTES)) else {
        return; // closed with no byte
    };
    let ecs::Established { mut reader, writer, binding } = est;
    let io = Io::new(writer, peer.identity.clone());
    let mut conn = Conn {
        on_session: true,
        binding: binding.to_vec(),
        channel: ecs::CHANNEL.to_string(),
        max_frame_bytes: peer.max_frame_bytes(),
        ..Conn::default()
    };

    // §4.1: as soon as the channel is established, the responder's first frame.
    let first = session::responder_first_frame(&peer.identity, &binding, ecs::CHANNEL);
    if io.write_framed(&first).is_err() {
        return;
    }

    // §4.2: before establishment the responder answers ONE frame, the session's first
    // `authenticate`; every other frame, and a CLOSE, ends with no byte. A frame refused
    // for its size ends the session with no byte, whatever it is.
    let Ok(payload) = wire::read_frame_limit(&mut reader, conn.max_frame_bytes) else {
        return;
    };
    // §4.10 (g): count through the transport message carrying the frame's last byte,
    // less the bytes of later frames that message carries.
    if reader.in_bytes() - reader.buffered() as u64 > PRE_ESTABLISHMENT_BYTES {
        return;
    }
    let (resp, name) = match wire::decode_frame(&payload) {
        // Nesting past the bound is judged before uri and operation can be read.
        Err(wire::Boundary::Nesting) => return,
        Err(cause) => {
            // A refused `authenticate` is answered with its cause's code and no
            // `request`; anything that is not one ends with no byte.
            let p = wf::peek(&payload);
            if p.root_type != EXECUTE
                || !is_connect_uri(&peer.local_peer, &p.uri)
                || p.operation != "authenticate"
            {
                return;
            }
            let (status, code, message) = wire::decode_refusal(&cause);
            let result = wire::error_result(code, Some(message));
            (wire::response_envelope(&p.request_id, status, &result), None)
        }
        Ok(env) => {
            let root = &env.root;
            let uri_ok = root
                .text_field("uri")
                .is_some_and(|u| is_connect_uri(&peer.local_peer, u));
            if root.typ != EXECUTE || !uri_ok || root.text_field("operation") != Some("authenticate") {
                return;
            }
            let rid = root.text_field("request_id").unwrap_or("").to_string();
            let resp = if let Some(code) = member_types::member_types_refusal(root) {
                let result = wire::error_result(code, Some("member types"));
                wire::response_envelope(&rid, 400, &result)
            } else {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    peer.authenticate(&mut conn, &env)
                }))
                .unwrap_or_else(|_| {
                    wire::response_envelope(&rid, 500, &wire::error_result("internal_error", None))
                })
            };
            (resp, Some(env.name()))
        }
    };
    if !deadline.decide() {
        return;
    }

    if conn.established {
        reader.set_limit(None);
        io.set_remote(conn.remote_peer.clone());
        let seam_io = io.clone();
        let outbound: Arc<OutboundFn> = Arc::new(move |req: Envelope| seam_io.outbound(req));
        conn.outbound = Some(outbound);
        let conn = Arc::new(conn);
        let record = record_session(&peer, &conn, addr);
        if io.write_response(&resp, name.as_deref()).is_ok() {
            read_loop(peer.clone(), conn, io.clone(), reader);
            finish(&io);
        } else {
            io.shutdown();
        }
        if let Some(path) = record {
            peer.store.unbind(&path);
        }
        return;
    }

    // A refused `authenticate`: the coded refusal, then CLOSE, then drain — by transport
    // message, assembling no frame — to a declared deadline (§4.2).
    let end = Instant::now() + REFUSED_DRAIN_DEADLINE;
    if io.write_response(&resp, name.as_deref()).is_err() {
        return;
    }
    reader.set_limit(None);
    io.send_close();
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || reader.stream().set_read_timeout(Some(left)).is_err() {
            break;
        }
        match reader.read_message() {
            Ok(Some((ecs::DATA, _))) => continue,
            _ => break, // CLOSE, the transport's end, a protection failure, the deadline
        }
    }
    io.shutdown();
}

/// §3.13: a `system/connection` record lives exactly as long as its session, and carries
/// `parameters.channel`.
fn record_session(peer: &Peer, conn: &Conn, addr: Option<SocketAddr>) -> Option<String> {
    use super::model;
    use crate::value::Value;
    if conn.remote_peer_id.is_empty() {
        return None;
    }
    let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let path = format!(
        "/{}/system/connection/{}/s{seq}",
        peer.local_peer, conn.remote_peer_id
    );
    let rec = Entity::make(
        "system/connection",
        model::map(vec![
            ("peer_id", model::text(&conn.remote_peer_id)),
            ("transport", model::text("tcp")),
            ("address", model::text(&addr.map(|a| a.to_string()).unwrap_or_default())),
            ("status", model::text("active")),
            ("established_at", Value::UInt(super::core::now_ms())),
            (
                "parameters",
                model::map(vec![
                    ("channel", model::text(&conn.channel)),
                    ("suite", model::text(std::str::from_utf8(ecs::SUITE).unwrap())),
                    ("protocol_version", model::text(session::PROTOCOL)),
                    ("hash_format", model::text(session::HASH_FORMAT)),
                ]),
            ),
        ]),
    );
    peer.store.bind(&path, &rec);
    Some(path)
}

// ── the initiator (§4.1, §4.6, §4.7, §4.10 (i)) ────────────────────────────────

/// Why a dial did not produce a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialError {
    pub step: &'static str,
    pub status: u64,
    pub code: String,
}

impl DialError {
    fn at(step: &'static str, code: &str) -> DialError {
        DialError { step, status: 0, code: code.to_string() }
    }
}

/// An authenticated initiator session over `ecs` (§4.4 / §5.8). Owns the capability
/// chain entities it re-presents on every request. The local peer also SERVES on it:
/// the session is symmetric (§4.1), so an EXECUTE the responder sends is dispatched here.
pub struct Session {
    io: Arc<Io>,
    local: Arc<Peer>,
    pub conn: Arc<Conn>,
    pub remote_peer_id: String,
    pub remote_peer: Entity,
    pub capability: Entity,
    pub granter_peer: Entity,
    pub cap_signature: Entity,
    stream: TcpStream,
    req_counter: AtomicU64,
}

/// Dial `host:port` over `ecs`, authenticate the responder from its first frame (§4.7),
/// then `authenticate` (§4.6). With `expect` the responder must prove that identity;
/// without it the dial is a discovery dial and the caller accepts the received peer.
pub fn dial(local: Arc<Peer>, host: &str, port: u16, expect: Option<&str>) -> Result<Session, DialError> {
    dial_inner(local, host, port, expect, false)
}

/// [`dial`] by a SERVING peer: its `authenticate` carries `grant` (§4.4 *"A serving peer
/// that dials sends `grant` with at least its floor"*), the token this peer mints for the
/// responder under the one rule both ends grant by — floor ∪ its policy entry for that
/// identity — recorded before it leaves (§5.1), token and signature in `included`.
pub fn dial_serving(local: Arc<Peer>, host: &str, port: u16, expect: &str) -> Result<Session, DialError> {
    dial_inner(local, host, port, Some(expect), true)
}

fn dial_inner(
    local: Arc<Peer>,
    host: &str,
    port: u16,
    expect: Option<&str>,
    send_grant: bool,
) -> Result<Session, DialError> {
    local.remember_self();
    let start = Instant::now();
    let deadline = start + DIAL_DEADLINE;
    let addr = (host, port)
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .ok_or(DialError::at("resolve", "connection_broken"))?;
    let stream = TcpStream::connect_timeout(&addr, DIAL_DEADLINE)
        .map_err(|_| DialError::at("connect", "connection_broken"))?;
    set_no_delay(&stream);
    let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(10));
    let _ = stream.set_read_timeout(Some(left));
    let keep = stream.try_clone().map_err(|_| DialError::at("connect", "connection_broken"))?;
    let est = ecs::connect(stream).map_err(|_| DialError::at("channel", "connection_broken"))?;
    let ecs::Established { mut reader, writer, binding } = est;
    let first = wire::read_frame_limit(&mut reader, local.max_frame_bytes())
        .map_err(|_| DialError::at("first_frame", "connection_broken"))?;
    let hello_env = wire::decode_frame(&first)
        .map_err(|_| DialError::at("first_frame", "authentication_failed"))?;
    let remote_peer = session::check_responder_first_frame(&hello_env, &binding, ecs::CHANNEL, expect)
        .map_err(|_| DialError::at("first_frame", "authentication_failed"))?;
    let remote_peer_id = hello_env.root.text_field("peer_id").unwrap_or("").to_string();
    // The reader thread must never inherit the dial deadline.
    let _ = keep.set_read_timeout(None);

    let io = Io::new(writer, local.identity.clone());
    io.set_remote(Some(remote_peer.clone()));
    let seam_io = io.clone();
    let outbound: Arc<OutboundFn> = Arc::new(move |req: Envelope| seam_io.outbound(req));
    let conn = Arc::new(Conn {
        established: true,
        on_session: true,
        binding: binding.to_vec(),
        channel: ecs::CHANNEL.to_string(),
        remote_peer_id: remote_peer_id.clone(),
        remote_peer: Some(remote_peer.clone()),
        outbound: Some(outbound),
        max_frame_bytes: local.max_frame_bytes(),
        ..Conn::default()
    });
    {
        let (p, c, i) = (local.clone(), conn.clone(), io.clone());
        thread::spawn(move || {
            read_loop(p, c, i.clone(), reader);
            finish(&i);
        });
    }

    let id = &local.identity;
    let grant = send_grant.then(|| local.mint_handshake_token(&remote_peer, &remote_peer_id));
    let auth = session::authenticate_params_granting(id, grant.as_ref().map(|g| g.token.hash.as_slice()));
    let (proof, proof_sig) = session::session_proof(id, "initiator", &binding, ecs::CHANNEL, &auth);
    let exec = wire::make_execute(wire::ExecuteFields {
        request_id: "req-0",
        uri: "system/protocol/connect",
        operation: "authenticate",
        params: auth,
        resource: None,
        author: None,
        capability: None,
        audience: None,
        expires_at: None,
    });
    let mut carried = vec![id.peer_entity.clone(), proof, proof_sig];
    if let Some(g) = grant {
        carried.push(g.token);
        carried.push(g.signature);
    }
    let env = Envelope::with_included(exec, carried);
    let fail = |io: &Io, d: DialError| {
        io.shutdown();
        d
    };
    let resp = io
        .outbound_until(env, deadline)
        .ok_or_else(|| fail(&io, DialError::at("authenticate", "connection_broken")))?;
    let status = resp.root.uint_field("status").unwrap_or(0);
    let grant = resp.root.entity_field("result");
    if status != 200 {
        let code = grant
            .as_ref()
            .and_then(|g| g.text_field("code"))
            .unwrap_or("")
            .to_string();
        return Err(fail(&io, DialError { step: "authenticate", status, code }));
    }
    let token = grant
        .as_ref()
        .and_then(|g| g.bytes_field("token"))
        .and_then(|h| resp.included_get(h).cloned());
    let granter_peer = token
        .as_ref()
        .and_then(|t| t.bytes_field("granter"))
        .and_then(|h| resp.included_get(h).cloned());
    let cap_sig = token.as_ref().and_then(|t| find_signature(&resp, &t.hash));
    let (Some(token), Some(granter_peer), Some(cap_sig)) = (token, granter_peer, cap_sig) else {
        return Err(fail(&io, DialError::at("authenticate", "missing_grant_authority")));
    };
    Ok(Session {
        io,
        local,
        conn,
        remote_peer_id,
        remote_peer,
        capability: token,
        granter_peer,
        cap_signature: cap_sig,
        stream: keep,
        req_counter: AtomicU64::new(0),
    })
}

impl Session {
    fn next_request_id(&self) -> String {
        format!("req-{}", self.req_counter.fetch_add(1, Ordering::Relaxed) + 1)
    }

    /// Build, sign, and send an authenticated EXECUTE under the session's grant; await the
    /// correlated, verified reply (§5.8 chain inclusion). Returns the response envelope.
    pub fn execute(
        &mut self,
        uri: &str,
        operation: &str,
        params: Entity,
        resource: Option<crate::value::Value>,
    ) -> Option<Envelope> {
        let rid = self.next_request_id();
        let exec = wire::make_execute(wire::ExecuteFields {
            request_id: &rid,
            uri,
            operation,
            params,
            resource,
            author: Some(&self.local.identity.identity_hash),
            capability: Some(&self.capability.hash),
            audience: Some(&self.remote_peer_id),
            expires_at: None,
        });
        let exec_sig = self.local.identity.sign_entity(&exec);
        let env = Envelope::with_included(
            exec,
            vec![
                self.capability.clone(),
                self.granter_peer.clone(),
                self.local.identity.peer_entity.clone(),
                self.cap_signature.clone(),
                exec_sig,
            ],
        );
        self.io.outbound(env)
    }

    /// Send an already-built envelope and await its verified response.
    pub fn execute_raw(&self, env: Envelope) -> Option<Envelope> {
        self.io.outbound(env)
    }

    /// Write raw frame bytes onto the session (tests drive malformed frames).
    pub fn send_raw_frame(&self, payload: &[u8]) -> std::io::Result<()> {
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(payload);
        self.io.writer.lock().unwrap().send_data(&frame)
    }

    /// Responses this end discarded under §3.3's caller test.
    pub fn discarded(&self) -> u64 {
        self.io.discarded.load(Ordering::Relaxed)
    }

    /// Close: send `CLOSE`, then end the transport.
    pub fn close(&self) {
        self.io.send_close();
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        self.io.close();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

// ── §4.7 a dial that names a peer: dispatch-outbound to a THIRD peer ─────────────
//
// The contract the five M1 peers share (keystone, 2026-12-10): a target naming a peer P
// that is neither this peer nor the caller is reached by DIALING P through P's transport
// profiles in THIS peer's tree, `system/peer/transport/{h}/` ({h}: lowercase hex of P's
// identity entity's content hash, §3.13's table), ordered (`priority` ascending, then
// profile-id), each dialed expecting P until one establishes; §4.7's initiator checks run in
// the dial, so a listener answering as another peer is refused with no byte. None usable,
// or none established: `503 service_unavailable`. The dialed session is SERVED by this
// peer (it answers EXECUTEs arriving on it, signed) and stays open after the answer.

/// The members a transport profile carries without `optional` (EXTENSION-NETWORK §6.5.1a,
/// as the M1 peers read it).
const PROFILE_REQUIRED: &[&str] = &[
    "peer_id",
    "transport_type",
    "endpoint",
    "supported_ops",
    "freshness",
    "nonce_required",
    "cap_flow",
];

/// One dialable profile: `(profile-id, priority, host, port)`.
pub type TransportProfile = (String, u64, String, u16);

impl Peer {
    /// The `tcp` profiles this peer can dial for `peer_id`, in dial order.
    pub fn transport_profiles_of(&self, peer_id: &str) -> Vec<TransportProfile> {
        let Ok(parts) = crate::peer_id::parse(peer_id) else { return vec![] };
        if parts.key_type != 0x01 || parts.hash_type != 0x00 || parts.digest.len() != 32 {
            return vec![];
        }
        let h = super::model::hex(&identity::peer_entity_of_pubkey(&parts.digest).hash);
        let base = format!("/{}/system/peer/transport/{h}", self.local_peer);
        let mut out = vec![];
        for row in self.store.listing(&base) {
            if row.hash.is_none() {
                continue;
            }
            let Some(e) = self.store.get_at(&format!("{base}/{}", row.seg)) else { continue };
            let Some(suffix) = e.typ.strip_prefix("system/peer/transport/") else { continue };
            // A profile missing a required member, or whose transport_type is not its type's
            // suffix, is rejected (§6.5.1a D5).
            if PROFILE_REQUIRED.iter().any(|k| e.field(k).is_none())
                || e.text_field("transport_type") != Some(suffix)
            {
                continue;
            }
            // The one transport and binding this peer dials.
            let channel_ok = match e.field("channel") {
                None => true,
                Some(v) => matches!(v, crate::value::Value::Text(c) if c == ecs::CHANNEL),
            };
            if suffix != "tcp" || !channel_ok {
                continue;
            }
            let url = e.field("endpoint").and_then(|ep| super::model::map_get(ep, "url"));
            let Some(crate::value::Value::Text(url)) = url else { continue };
            let Some((host, port)) = url.strip_prefix("tcp://").and_then(|r| r.rsplit_once(':')) else {
                continue;
            };
            let Ok(port) = port.parse::<u16>() else { continue };
            if host.is_empty() {
                continue;
            }
            let priority = match e.field("priority") {
                None => if row.seg == "primary" { 0 } else { 100 },
                Some(crate::value::Value::UInt(p)) => *p,
                Some(_) => continue,
            };
            out.push((row.seg.clone(), priority, host.to_string(), port));
        }
        out.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
        out
    }

    /// Establish a SERVED session with `peer_id` through its profiles, or say why not.
    pub(crate) fn dial_named_peer(&self, peer_id: &str) -> Result<Arc<Conn>, String> {
        let Some(me) = self.self_ref.read().unwrap().upgrade() else {
            return Err("this peer is not serving: it has no session to dial from".into());
        };
        let profiles = self.transport_profiles_of(peer_id);
        if profiles.is_empty() {
            return Err(format!("no usable transport profile for {peer_id} under system/peer/transport/"));
        }
        let mut why = vec![];
        for (pid, _, host, port) in profiles {
            match dial_serving(me.clone(), &host, port, peer_id) {
                Ok(session) => {
                    let conn = session.conn.clone();
                    self.dialed.lock().unwrap().push(session);
                    return Ok(conn);
                }
                Err(e) => why.push(format!("{pid}: {} {}", e.step, e.code)),
            }
        }
        Err(format!("no session with {peer_id} established ({})", why.join("; ")))
    }
}

fn find_signature(env: &Envelope, target: &[u8]) -> Option<Entity> {
    env.included
        .values()
        .find(|e| e.typ == "system/signature" && e.bytes_field("target") == Some(target))
        .cloned()
}

#[cfg(test)]
mod tests;

/// core 0.8.4.20 §3.3 *The responder's identity* (`-M`): a response that carries `request` and answers
/// a request whose `author` is not the session's peer carries the responder's identity entity in
/// `included` — the `202`, and every refusal from member types on. A refusal judged before member
/// types is the session peer's own and is not bound. The responder decides from its own state: a
/// request with no readable `author`, or a session with no peer yet, is not another author's.
pub(crate) fn add_responder_identity(resp: &mut Envelope, root: &Entity, session_peer: Option<&Entity>, me: &Entity) {
    let foreign = match (root.bytes_field("author"), session_peer) {
        (Some(a), Some(s)) => a != s.hash.as_slice(),
        _ => false,
    };
    if foreign {
        resp.included.insert(me.hash.clone(), me.clone());
    }
}

