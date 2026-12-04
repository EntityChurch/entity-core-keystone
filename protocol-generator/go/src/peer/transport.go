package peer

// transport.go — Transport (L4): TCP listener + per-connection reader goroutine
// (§1.6 framing, §4.8 inbound concurrency, §6.11 reentry). Plus the CLIENT
// dialer/handshake that drives the two-peer loopback.
//
// CONCURRENCY MODEL (profile [concurrency].style = goroutines): one reader
// goroutine per connection demuxes inbound frames (§6.11). An EXECUTE_RESPONSE
// routes to its awaiting outbound caller by request_id through a per-conn
// response-channel map; an inbound EXECUTE is dispatched on ITS OWN goroutine
// (§4.8) so a handler that originates an outbound EXECUTE (§6.13(b)) and awaits
// its response does NOT block the reader. Writes are serialized by a mutex.
//
// TCP_NODELAY (profile [concurrency].tcp_nodelay = true): SetNoDelay(true) on
// EVERY accepted/dialed connection from day one — Nagle + delayed-ACK on small
// req/resp frames was THE §7b throughput killer across the cohort. We never hold
// the store lock across I/O (the store copies out under its lock; writes happen
// outside it).

import (
	stdio "io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// transportIO is a per-connection IO endpoint shared by server + client.
type transportIO struct {
	conn      net.Conn
	writeLock sync.Mutex

	pendingMu sync.Mutex
	pending   map[string]chan Envelope // request_id -> response channel
	closed    bool

	// inflight counts ADMITTED inbound requests not yet answered (R-j, §4.11):
	// "where any admitted request is in flight on that connection … the peer MUST
	// NOT close". Incremented on the read loop BEFORE the request's goroutine
	// starts, so there is no window in which a dispatched request is uncounted.
	inflight atomic.Int64
}

func newTransportIO(c net.Conn) *transportIO {
	// TCP_NODELAY from day one (§7b).
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &transportIO{conn: c, pending: make(map[string]chan Envelope)}
}

func (io *transportIO) writeFramed(env Envelope) error {
	payload, err := FrameOfEnvelope(env)
	if err != nil {
		return err
	}
	io.writeLock.Lock()
	defer io.writeLock.Unlock()
	return WriteFrame(io.conn, payload)
}

// routeResponse delivers an EXECUTE_RESPONSE to its awaiting caller (§6.11 demux).
func (io *transportIO) routeResponse(env Envelope) {
	requestID, _ := env.Root.Text("request_id")
	io.pendingMu.Lock()
	ch := io.pending[requestID]
	io.pendingMu.Unlock()
	if ch != nil {
		select {
		case ch <- env:
		default:
		}
	}
}

// outbound (§6.13(b)) sends a request envelope and awaits its correlated
// EXECUTE_RESPONSE. Returns ok=false if the connection closes first.
func (io *transportIO) outbound(req Envelope) (Envelope, bool) {
	requestID, _ := req.Root.Text("request_id")
	ch := make(chan Envelope, 1)
	io.pendingMu.Lock()
	if io.closed {
		io.pendingMu.Unlock()
		return Envelope{}, false
	}
	io.pending[requestID] = ch
	io.pendingMu.Unlock()

	defer func() {
		io.pendingMu.Lock()
		delete(io.pending, requestID)
		io.pendingMu.Unlock()
	}()

	if err := io.writeFramed(req); err != nil {
		return Envelope{}, false
	}
	env, ok := <-ch
	return env, ok
}

// outboundWithin is outbound with a PER-REQUEST deadline (R-h; §6.11(c): "Per-request
// deadlines MUST be enforced at the request layer, not via connection-wide deadline
// primitives … that would race across concurrent in-flight requests on the same
// connection"). The timer belongs to THIS call only — a select against its own
// response channel, never SetDeadline on the shared socket. On expiry the pending
// entry is removed (by outbound's own cleanup, below) so a late reply is dropped by
// routeResponse rather than delivered to nobody or mis-routed. d <= 0 means no
// deadline: identical to outbound.
func (io *transportIO) outboundWithin(req Envelope, d time.Duration) (Envelope, bool, bool) {
	if d <= 0 {
		env, ok := io.outbound(req)
		return env, ok, false
	}
	requestID, _ := req.Root.Text("request_id")
	ch := make(chan Envelope, 1)
	io.pendingMu.Lock()
	if io.closed {
		io.pendingMu.Unlock()
		return Envelope{}, false, false
	}
	io.pending[requestID] = ch
	io.pendingMu.Unlock()
	defer func() {
		io.pendingMu.Lock()
		delete(io.pending, requestID)
		io.pendingMu.Unlock()
	}()
	if err := io.writeFramed(req); err != nil {
		return Envelope{}, false, false
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case env, ok := <-ch:
		return env, ok, false
	case <-timer.C:
		return Envelope{}, false, true
	}
}

// closeIO marks the connection closed and wakes all awaiting callers.
func (io *transportIO) closeIO() {
	io.pendingMu.Lock()
	if io.closed {
		io.pendingMu.Unlock()
		return
	}
	io.closed = true
	for _, ch := range io.pending {
		close(ch)
	}
	io.pendingMu.Unlock()
	_ = io.conn.Close()
}

// refusePreAdmission puts the coded EXECUTE_RESPONSE §4.11 (0.8.2.25) requires on
// the wire for a frame refused BEFORE it becomes an admitted request.
//
// "A peer that refuses a frame pre-admission MUST put a coded EXECUTE_RESPONSE on
// the wire [MUST] — correlated by request_id where the id is available, and
// otherwise as a best-effort coded frame carrying no correlation."
//
// §4.9(c)'s deliver-or-signal rule is scoped to "every request the peer ADMITS"
// and therefore reaches none of these, which is why §4.11 exists. The two
// non-conformant behaviours it names are SEPARATE failures and this peer had one
// of each: DROPPING the frame (the un-salvageable arm below used to fall through
// to silence — "the weaker of the two precisely because nothing surfaces it"), and
// CLOSING with no coded frame (the oversize arm, which returned straight out of
// the read loop). A bare close is indistinguishable from a network fault (§4.6),
// and on a multiplexed connection it destroys unrelated ADMITTED requests.
//
// An empty requestID IS the best-effort form, not a bug: it is what the section
// prescribes where no id can be recovered.
func (io *transportIO) refusePreAdmission(requestID string, status uint64, code string) {
	_ = io.writeFramed(NewEnvelope(MakeResponse(requestID, status, ErrorResult(code, ""))))
}

// readLoop (§6.11 demux): EXECUTE_RESPONSE -> route; EXECUTE -> dispatch on its
// own goroutine (§4.8). onExecute handles one inbound EXECUTE + writes its reply.
func (io *transportIO) readLoop(onExecute func(Envelope)) {
	for {
		payload, declared, err := readFrameDeclared(io.conn)
		if err != nil {
			if framingRefusal(err) {
				status, code := preAdmissionRefusal(err)
				io.refusePreAdmission("", status, code)
			}
			// OVERSIZE (R-j, §4.11 0.8.2.29): the length prefix COMPLETED, so the
			// stream is resynchronizable — and "where the close is a choice, it is
			// bounded by what it costs": with an admitted request in flight the
			// peer MUST NOT close. Stream-discard exactly the declared length (never
			// buffer it — §4.10(a) still binds) and keep serving. With nothing in
			// flight the close stays our choice, and we take it: an idle
			// connection announcing a 4 GiB body costs one close, not a drain.
			// The TRUNCATED arm never resynchronizes and always ends the loop.
			if err == ErrFrameTooLarge && io.inflight.Load() > 0 {
				if _, derr := stdio.CopyN(stdio.Discard, io.conn, int64(declared)); derr == nil {
					continue
				}
			}
			return
		}
		env, err := EnvelopeOfFrame(payload)
		if err != nil {
			// A COMPLETE frame the decoder refused. The framing is intact, so we
			// answer and keep serving — this used to `continue` with no response
			// at all, which left the sender blocked until its own §6.11(c)
			// deadline and made a refusal indistinguishable from a dead peer.
			//
			// THE CODE IS THE CAUSE'S (§4.11, §5.2a). This answered
			// non_canonical_ecf for every cause until 0.8.2.24/.25 pinned them
			// apart: a mis-keyed `included` entry is `400 hash_mismatch` (its
			// encoding is canonical — what is false is the claim the key makes),
			// a tag-policy violation keeps `non_canonical_ecf`, and everything
			// else that never becomes an Envelope is `400 invalid_request`.
			//
			// The frame is still REJECTED — we only salvage enough to correlate
			// the response, and an unrecoverable id yields the uncorrelated
			// best-effort frame rather than silence.
			status, code := preAdmissionRefusal(err)
			reqID, _ := salvageRequestID(payload)
			io.refusePreAdmission(reqID, status, code)
			continue
		}
		if env.Root.Type == "system/protocol/execute/response" {
			io.routeResponse(env)
		} else {
			io.inflight.Add(1)
			go func() { // §4.8 inbound on its own goroutine
				defer io.inflight.Add(-1)
				onExecute(env)
			}()
		}
	}
}

// ── server ──────────────────────────────────────────────────────────────────

// Listener is a running TCP listener for a peer.
type Listener struct {
	peer *Peer
	ln   net.Listener
}

// Listen binds 127.0.0.1:port (0 = auto-assign) and starts accepting. Returns the
// Listener (with Addr() for the bound port).
func (p *Peer) Listen(port int) (*Listener, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		return nil, err
	}
	l := &Listener{peer: p, ln: ln}
	go l.acceptLoop()
	return l, nil
}

// Addr returns the listener's bound address.
func (l *Listener) Addr() net.Addr { return l.ln.Addr() }

// Port returns the bound TCP port.
func (l *Listener) Port() int { return l.ln.Addr().(*net.TCPAddr).Port }

// Close stops accepting new connections.
func (l *Listener) Close() error { return l.ln.Close() }

func (l *Listener) acceptLoop() {
	for {
		c, err := l.ln.Accept()
		if err != nil {
			return
		}
		go l.serveConnection(c)
	}
}

func (l *Listener) serveConnection(c net.Conn) {
	tio := newTransportIO(c)
	cn := &conn{}
	// wire the §6.13(b) outbound seam to this connection's io (§6.11 reentry).
	cn.outbound = tio.outbound
	cn.outboundWithin = tio.outboundWithin
	// S-9: binding a revocation of the key this session authenticated as ends it.
	cn.closeFn = tio.closeIO
	defer l.peer.untrackConn(cn)
	onExecute := func(env Envelope) {
		// per-request isolation: a panic on one adversarial request must NOT tear
		// down the connection (§4.9 no-crash; §3.3 every EXECUTE gets a response).
		defer func() {
			if r := recover(); r != nil {
				requestID, _ := env.Root.Text("request_id")
				_ = tio.writeFramed(NewEnvelope(MakeResponse(requestID, 500, ErrorResult("internal_error", ""))))
			}
		}()
		resp, ok := l.peer.dispatch(cn, env)
		if ok {
			_ = tio.writeFramed(resp)
		}
	}
	tio.readLoop(onExecute)
	tio.closeIO()
}

// ══════════════════════════════════════════════════════════════════════════════
// Client side — the dialer + initiator handshake (drives the two-peer loopback)
// ══════════════════════════════════════════════════════════════════════════════

// ClientConnection is an authenticated initiator-side session.
type ClientConnection struct {
	io         *transportIO
	reqCounter atomic.Int64

	// populated by Handshake (the §4.4 authenticated session):
	remotePeerID string
	capability   Entity
	granterPeer  Entity
	capSignature Entity
}

// RemotePeerID returns the responder's peer_id learned during the handshake.
func (cc *ClientConnection) RemotePeerID() string { return cc.remotePeerID }

// Capability returns the §4.4 capability token the responder minted.
func (cc *ClientConnection) Capability() (Entity, bool) {
	return cc.capability, cc.capability.Hash != nil
}

// nextRequestID allocates a connection-unique request_id. ATOMIC because Execute is
// called concurrently (the smoke's 8-way demux): an unsynchronized `++` let two
// goroutines take the same id, the second registration replaced the first's
// pending channel, and the first Execute waited forever — run-s3 hung ~1 run in
// 300 at the pre-sweep tip (§6.11(b): ids are unique per connection).
func (cc *ClientConnection) nextRequestID() string {
	return "req-" + itoa(int(cc.reqCounter.Add(1)))
}

// Dial opens a client connection and starts its reader goroutine. The client
// reader routes EXECUTE_RESPONSEs (a core responder sends no inbound EXECUTEs).
func Dial(host string, port int) (*ClientConnection, error) {
	c, err := net.Dial("tcp", net.JoinHostPort(host, itoa(port)))
	if err != nil {
		return nil, err
	}
	tio := newTransportIO(c)
	cc := &ClientConnection{io: tio}
	go tio.readLoop(func(Envelope) {})
	return cc, nil
}

// send sends a request envelope and awaits its correlated EXECUTE_RESPONSE.
func (cc *ClientConnection) send(req Envelope) (Envelope, bool) { return cc.io.outbound(req) }

// Close tears down the client connection.
func (cc *ClientConnection) Close() { cc.io.closeIO() }

// ── initiator handshake (§4.1 forward leg: hello -> authenticate) ───────────

// HandshakeError reports a non-200 handshake step.
type HandshakeError struct {
	Step   string
	Status uint64
	Code   string
}

func (e *HandshakeError) Error() string {
	return e.Step + " failed: status " + itoa(int(e.Status)) + " " + e.Code
}

func requireOK(env Envelope, step string) error {
	status, _ := env.Root.Uint("status")
	if status == 200 {
		return nil
	}
	code := ""
	if res, ok := responseResult(env); ok {
		code, _ = res.Text("code")
	}
	return &HandshakeError{Step: step, Status: status, Code: code}
}

// Handshake drives the §4.1 forward handshake as initiator (hello then
// authenticate). On success, populates cc with the §4.4 capability the responder
// minted. local is our identity.
func (cc *ClientConnection) Handshake(local Identity) error {
	// ── hello ──
	hello := mustEntity("system/protocol/connect/hello", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(local.PeerID())),
		cbor.Entry("nonce", cbor.Bytes(randomBytes(32))),
		cbor.Entry("protocols", strList("entity-core/1.0")),
		cbor.Entry("timestamp", cbor.Uint(nowMillis())),
		cbor.Entry("hash_formats", strList("ecfv1-sha256")),
		cbor.Entry("key_types", strList("ed25519")),
	))
	r1, ok := cc.send(NewEnvelope(MakeExecute(cc.nextRequestID(), "system/protocol/connect", "hello", hello)))
	if !ok {
		return &HandshakeError{Step: "hello", Status: 0, Code: "connection_broken"}
	}
	if err := requireOK(r1, "hello"); err != nil {
		return err
	}
	remoteHello, ok := responseResult(r1)
	if !ok {
		return &HandshakeError{Step: "hello", Code: "bad_response"}
	}
	// The post-0.8.3.23 proposal's P-4 (§4.7 step 4, appended): "Both legs of hello
	// are hello entities and §3.8 binds each. An initiator that receives a hello
	// response failing §3.8's declarations MUST treat the handshake as failed and
	// close. No coded frame is owed: it is answering no request." BEFORE (2026-10-03):
	// this initiator read only `peer_id` and `nonce` and went on to authenticate.
	if field, ok := helloMeetsDeclarations(remoteHello); !ok {
		cc.Close()
		return &HandshakeError{Step: "hello", Code: "response_hello_fails_declarations: " + field}
	}
	cc.remotePeerID, _ = remoteHello.Text("peer_id")
	remoteNonce, _ := remoteHello.Bytes("nonce")

	// ── authenticate ──
	auth := mustEntity("system/protocol/connect/authenticate", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(local.PeerID())),
		cbor.Entry("public_key", cbor.Bytes(local.PublicKey())),
		cbor.Entry("key_type", cbor.Text("ed25519")),
		cbor.Entry("nonce", cbor.Bytes(remoteNonce)),
	))
	authSig := local.SignEntity(auth)
	r2, ok := cc.send(NewEnvelope(
		MakeExecute(cc.nextRequestID(), "system/protocol/connect", "authenticate", auth),
		local.PeerEntity(),
		authSig,
	))
	if !ok {
		return &HandshakeError{Step: "authenticate", Code: "connection_broken"}
	}
	if err := requireOK(r2, "authenticate"); err != nil {
		return err
	}
	// parse the §4.4 initial capability grant
	grant, ok := responseResult(r2)
	if !ok {
		return &HandshakeError{Step: "authenticate", Code: "bad_grant"}
	}
	tokenH, _ := grant.Bytes("token")
	token, ok := r2.Included.Get(tokenH)
	if !ok {
		return &HandshakeError{Step: "authenticate", Code: "missing_token"}
	}
	granterH, _ := token.Bytes("granter")
	granterPeer, gok := r2.Included.Get(granterH)
	capSig, sok := findSignature(token.Hash, r2.Included)
	if !gok || !sok {
		return &HandshakeError{Step: "authenticate", Code: "missing_grant_authority"}
	}
	cc.capability = token
	cc.granterPeer = granterPeer
	cc.capSignature = capSig
	return nil
}

// helloMeetsDeclarations is §3.8's hello declaration applied to a RECEIVED response
// hello — the same membership the responder's step 4 enforces on a request hello: the
// entity type; `peer_id` a text that is a canonical peer-id (X-4); `nonce` bytes; `protocols` a non-empty
// text array; `timestamp` a primitive/uint (required, value never refused); and each
// optional list (`hash_formats`, `key_types`, `compression`, `encryption`) a text
// array where present. It returns the first field that fails.
func helloMeetsDeclarations(h Entity) (string, bool) {
	if h.Type != "system/protocol/connect/hello" {
		return "type", false
	}
	if pid, ok := h.Text("peer_id"); !ok {
		return "peer_id", false
	} else if !isCanonicalPeerID(pid) {
		// §4.7 + §1.5's form rule (post-0.8.3.24 proposal rev 1, X-4): the response's
		// peer_id is a `peer_id` field, so one that is_canonical_peer_id rejects fails
		// the handshake — a wrong digest length, the SHA-256 form of an Ed25519 key.
		// BEFORE (2026-10-05): only "decodes" was asked, so Base58(01 00 ‖ 33 B) was
		// recorded as the remote identity.
		return "peer_id", false
	}
	if _, ok := h.Bytes("nonce"); !ok {
		return "nonce", false
	}
	if present, typed := isTextArray(h, "protocols"); !present || !typed {
		return "protocols", false
	}
	if v, _ := h.Field("protocols"); len(asList(v)) == 0 {
		return "protocols", false
	}
	if _, ok := h.Uint("timestamp"); !ok {
		return "timestamp", false
	}
	for _, k := range []string{"hash_formats", "key_types", "compression", "encryption"} {
		if _, typed := isTextArray(h, k); !typed {
			return k, false
		}
	}
	return "", true
}

func responseResult(env Envelope) (Entity, bool) {
	rc, ok := env.Root.Field("result")
	if !ok || rc.Kind != cbor.KindMap {
		return Entity{}, false
	}
	e, err := EntityOfCbor(rc)
	if err != nil {
		return Entity{}, false
	}
	return e, true
}

// ResponseStatus returns the status of an EXECUTE_RESPONSE envelope.
func ResponseStatus(env Envelope) uint64 {
	s, _ := env.Root.Uint("status")
	return s
}

// ResponseResult decodes the result entity from an EXECUTE_RESPONSE envelope.
func ResponseResult(env Envelope) (Entity, bool) { return responseResult(env) }

// ── authenticated EXECUTE (§5.8 full authority chain in `included`) ─────────

// Execute builds, signs, and sends an authenticated EXECUTE; awaits the
// correlated EXECUTE_RESPONSE. The full authority chain travels in `included`.
func (cc *ClientConnection) Execute(local Identity, uri, operation string, params Entity, resource ...cbor.Value) (Envelope, bool) {
	opts := []execOpt{
		withAuthor(local.IdentityHash()),
		withCapability(cc.capability.Hash),
	}
	if len(resource) > 0 {
		opts = append(opts, withResource(resource[0]))
	}
	exec := MakeExecute(cc.nextRequestID(), uri, operation, params, opts...)
	execSig := local.SignEntity(exec)
	env := NewEnvelope(exec,
		cc.capability,
		cc.granterPeer,
		local.PeerEntity(),
		cc.capSignature,
		execSig)
	return cc.send(env)
}
