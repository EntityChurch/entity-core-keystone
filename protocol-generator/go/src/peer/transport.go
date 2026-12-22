package peer

// transport.go — the session transport (§4.0, §4.1, §4.2, §4.8, §4.10 (e)–(h), §4.11,
// §6.11, §6.12; core 0.8.3.27). Every connection runs over a channel provided by a
// registered binding (§4.0a): `ecs` (ENTITY-CHANNEL-ECS), `tls13` (ENTITY-CHANNEL-TLS13)
// or `plain` (ENTITY-CHANNEL-PLAIN, not secure: the operator's opt-in, never a default) —
// named by the dial address and by the listener's configuration, never by bytes;
// everything below reads a session.Channel and nothing of any binding's internals.
//
// CONCURRENCY MODEL (profile [concurrency].style = goroutines): one reader goroutine per
// session demultiplexes inbound frames by root type (§4.1 symmetry). An EXECUTE_RESPONSE
// routes to its awaiting outbound caller by request_id through a per-session channel map
// (§6.11 (b)); an inbound EXECUTE is dispatched on ITS OWN goroutine (§4.8). Every
// frame is written by session.Channel.WriteData — one atomic write, under one lock, in
// the channel's order (§6.11 (a′)). TCP_NODELAY is set on every connection (§7b).

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	stdio "io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// The declared bounds of §4.10 (e)–(h) (0.8.3.26; past each, close with no byte) and
// §4.0's drain deadline. They are finite and declared here and in the README.
const (
	// (e) concurrent sessions whose initiator is not yet authenticated. Past it the
	// OLDEST such session is closed (§4.10 (e) SHOULD drop the oldest).
	MaxUnauthenticatedSessions = 256
	// (g) bytes received before establishment (RECOMMENDED 64 KiB).
	PreEstablishmentBytes = 64 * 1024
	// (h) handshakes begun per second, across the peer; `connect:renew` counts too.
	HandshakesPerSecond = 1000
	// §4.0 *Close*: a drain is cut off after this (RECOMMENDED 30 s). A drain cut off
	// ends the transport WITHOUT CLOSE, so the other end reads it as truncated
	// (connection_broken, outcome unknown) rather than as "not admitted".
	DrainDeadline = 30 * time.Second
)

// AuthenticateDeadline is §4.10 (f): time from accept to the responder's decision on the
// session's first `authenticate` (RECOMMENDED 10 s; PROPOSAL-POST-0.8.3.42-A DRAFT 6).
// Past it, with no decision taken, the session is closed with no byte; once decided it
// ends nothing (serveSession). BEFORE (until 2026-12-02): "to a verified `authenticate`".
// A variable only so a test can shorten it; nothing in the peer writes it.
var AuthenticateDeadline = 10 * time.Second

// drainDeadline is what bounds a refused `authenticate`'s drain (§4.2, §4.0): the
// declared DrainDeadline. A variable only so a test can shorten it; nothing in the peer
// writes it.
// It runs from the decision on the refused `authenticate` (startDrainDeadline).
var drainDeadline = DrainDeadline

// afterAuthenticateDecided, when set, runs at the responder between its decision on the
// session's first `authenticate` and the answer's write. A test seam only (it lets a test
// hold the decided-but-unanswered window open past §4.10(f)); nothing in the peer sets it.
var afterAuthenticateDecided func()

// DialEstablishDeadline is -41-B G14's §4.10 (i), this peer's declared value: the time
// from starting a dial to a verified `authenticate` response — the TCP connect and the
// channel binding's exchange included — is finite (RECOMMENDED 10 s). Past it the dial
// fails. This peer has no dispatch that dials (no EXTENSION-NETWORK; §7a's
// dispatch-outbound answers on the inbound connection), so no dial is shared and no
// dispatch waits on one: every dial here has exactly one waiter, its caller, which the
// failure reaches. A variable only so a test can shorten it.
// BEFORE (until 2026-12-01): the TCP connect had no bound, and the deadline covered the
// binding's exchange and the responder's first frame only — it was cleared before
// `authenticate` was sent, so a counterpart that never answered it hung the dial.
var DialEstablishDeadline = 10 * time.Second

// ── per-session IO ─────────────────────────────────────────────────────────

type transportIO struct {
	sc session.Channel
	c  *conn // the session's dispatch state (bookkeeping: shutdown, tests)

	pendingMu sync.Mutex
	// request_id -> the awaiting calls (§6.11 (b)). More than one only when two authors
	// on one session chose the same request_id; `request` tells them apart (§3a).
	pending map[string][]pendingCall

	// signer signs every EXECUTE_RESPONSE this end sends (SPIKE plain §3, carried-request
	// DRAFT 2 §3a). nil only on a connection that cannot answer (none on the wire).
	signer *Identity
	closed    bool
	ended     chan struct{} // closed by closeIO: the transport has ended

	// inflight counts ADMITTED inbound requests not yet answered: §4.0 *Close* sends
	// CLOSE only when it is zero, and §4.11 forbids closing past one. Incremented on
	// the read loop BEFORE the request's goroutine starts.
	inflight atomic.Int64
	// closing: this end intends to close and stops admitting (§4.0 (1), 503
	// session_closing).
	closing atomic.Bool
	// peerClosed: the other end's CLOSE arrived (§4.0 (3)).
	peerClosed atomic.Bool
	// decide, at a responder before establishment, records the decision on the session's
	// first `authenticate` — accepted or refused — and so discharges §4.10 (f): it reports
	// false when (f) expired first (the transport is then already ended, with no byte),
	// and once it has reported true the (f) timer ends nothing. nil elsewhere.
	decide func() bool
}

// pendingCall is one outstanding outbound request: where its response goes, and the
// name of the envelope it wrote, which its response's `request` must carry (§3a).
type pendingCall struct {
	ch  chan Envelope
	req []byte
	// answered: this call has accepted its answer; any later one is not "an envelope
	// the caller sent and has not had answered" (§3.3) and is discarded.
	answered *atomic.Bool
}

// SignResponses and VerifyResponses are the §3a bench toggles (SPIKE plain §3). Both
// are true in every conformance run; only the host's -bench flags clear them, to
// measure what signing every response costs.
var (
	SignResponses   = true
	VerifyResponses = true
)

func newTransportIO(sc session.Channel) *transportIO {
	if tc, ok := sc.Raw().(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	return &transportIO{sc: sc, pending: make(map[string][]pendingCall), ended: make(chan struct{})}
}

// sealResponse is §3a at the responder: the response names the envelope it answers
// (`request`, Envelope.Name; nil for every refusal at or before the receive boundary,
// which ends nothing) and carries the responder's signature over its root in `included`.
func (io *transportIO) sealResponse(env Envelope, reqHash []byte) Envelope {
	root := env.Root
	if reqHash != nil && root.Type == "system/protocol/execute/response" {
		pairs := append([]cbor.Pair(nil), root.Data.Map...)
		kept := pairs[:0]
		for _, pr := range pairs {
			if pr.Key.Kind == cbor.KindText && pr.Key.Text == "request" {
				continue
			}
			kept = append(kept, pr)
		}
		kept = append(kept, cbor.Entry("request", cbor.Bytes(reqHash)))
		root = mustEntity(root.Type, cbor.NewMap(kept...))
	}
	out := Envelope{Root: root, Included: make(Included, len(env.Included)+1)}
	for k, e := range env.Included {
		out.Included[k] = e
	}
	if io.signer != nil && SignResponses {
		out.Included.Add(io.signer.SignEntity(root))
	}
	return out
}

// writeResponse seals and writes one EXECUTE_RESPONSE (§3a).
func (io *transportIO) writeResponse(env Envelope, reqHash []byte) error {
	return io.writeFramed(io.sealResponse(env, reqHash))
}

// responseHolds is §3a at the caller: the response's signature verifies under the
// identity key of the session's peer, and its `request` is the name of the envelope
// it is routed to (DRAFT 6 §3a). A response failing either is discarded and the request
// stays outstanding.
func (io *transportIO) responseHolds(env Envelope, want []byte) bool {
	if !VerifyResponses {
		return true
	}
	if io.c == nil || io.c.remotePeer.Hash == nil {
		return false
	}
	got, ok := env.Root.Bytes("request")
	if !ok || !bytesEqual(got, want) {
		return false
	}
	return io.signedBySessionPeer(env)
}

// signedBySessionPeer: the response's root carries a signature by the session's peer
// that verifies under its identity key (§3a).
func (io *transportIO) signedBySessionPeer(env Envelope) bool {
	if !VerifyResponses {
		return true
	}
	if io.c == nil || io.c.remotePeer.Hash == nil {
		return false
	}
	_, ok := signatureVerifies(env.Root.Hash, io.c.remotePeer.Hash, io.c.remotePeer, env.Included) // F160 item 4
	return ok
}

// DiscardedResponses counts responses a caller discarded under §3a (tests, -check).
var DiscardedResponses atomic.Int64

// ResponseTap, when set, sees every EXECUTE_RESPONSE a read loop decodes, before it is
// routed or discarded. SPIKE only: the K-29 attack (-attack) reads what a responder
// named for a frame the caller never registered. Nil in every conformance run.
var ResponseTap func(Envelope)

// WriteRawFrame writes payload as one §1.6 frame on this session, unexamined. SPIKE
// only: the K-29 attack sends envelopes this peer would never encode.
func (cc *ClientConnection) WriteRawFrame(payload []byte) error {
	frame := make([]byte, 4+len(payload))
	frame[0], frame[1], frame[2], frame[3] = byte(len(payload)>>24), byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload))
	copy(frame[4:], payload)
	return cc.io.sc.WriteData(frame)
}

// Ended reports whether this session's read loop has ended.
func (cc *ClientConnection) Ended() bool {
	select {
	case <-cc.io.ended:
		return true
	default:
		return false
	}
}

// writeFramed writes one §1.6 frame inside the session: [4-byte length][payload],
// sealed as DATA (§4.0 "body = bytes of the §1.6 frame stream").
func (io *transportIO) writeFramed(env Envelope) error {
	payload, err := FrameOfEnvelope(env)
	if err != nil {
		return err
	}
	frame := make([]byte, 4+len(payload))
	frame[0], frame[1], frame[2], frame[3] = byte(len(payload)>>24), byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload))
	copy(frame[4:], payload)
	return io.sc.WriteData(frame)
}

// routeResponse delivers an EXECUTE_RESPONSE to its awaiting caller (§3.3, §6.11 (b);
// core 0.8.3.27). It is routed by request_id and accepted only by §3.3's tests: signed
// by the session's peer with a signature whose `target` is the response's root, and a
// `request` naming an envelope this end sent on this session and has not had answered.
// Anything else — a response to nothing outstanding included — is discarded and
// counted (§3.3 "A caller SHOULD count the responses it discards"), nothing is written
// back (§3.3 "A response is never answered"), and the request it claims stays
// outstanding. This holds on every binding.
// BEFORE (2026-10-16, FoldTrigger OFF): over a secure binding a response with neither a
// signature nor `request` was heard by its request_id alone; and one answering nothing
// outstanding was dropped without being counted.
func (io *transportIO) routeResponse(env Envelope) {
	requestID, _ := env.Root.Text("request_id")
	io.pendingMu.Lock()
	calls := append([]pendingCall(nil), io.pending[requestID]...)
	io.pendingMu.Unlock()
	for _, pc := range calls {
		// A call already answered is not "an envelope the caller sent and has not had
		// answered" (§3.3): a second answer to it is discarded.
		if io.responseHolds(env, pc.req) && pc.answered.CompareAndSwap(false, true) {
			select {
			case pc.ch <- env:
			default:
			}
			return
		}
	}
	DiscardedResponses.Add(1)
}

// outbound (§6.13(b)) sends a request on this session and awaits its correlated
// EXECUTE_RESPONSE. ok=false: the session ended first (§6.12 connection_broken). A
// request outstanding at the other end's CLOSE is answered here with a synthesized
// 503 session_closing: it was NOT admitted (§4.0 *What a caller learns*).
func (io *transportIO) outbound(req Envelope) (Envelope, bool) {
	env, ok, _ := io.outboundWithin(req, 0)
	return env, ok
}

// outboundWithin is outbound with a PER-REQUEST deadline (§6.11 (c)): a timer that
// belongs to this call only, never a deadline on the shared socket. d <= 0: none.
//
// D-8's sender half (DRAFT 2): "a sender MUST NOT write the empty string as a
// `request_id`" — the empty string is what a refusal that read no `request_id` carries.
// This is the one point every outbound EXECUTE of this peer is registered and written,
// so an EXECUTE whose `request_id` is absent, not text, or "" is never sent: the call
// fails as a send that could not be made (ok=false), and nothing reaches the wire.
func (io *transportIO) outboundWithin(req Envelope, d time.Duration) (Envelope, bool, bool) {
	requestID, ridOK := req.Root.Text("request_id")
	if !ridOK || requestID == "" {
		return Envelope{}, false, false
	}
	if io.peerClosed.Load() || io.sc.SentClose() {
		return notAdmitted(requestID), true, false
	}
	ch := make(chan Envelope, 1)
	io.pendingMu.Lock()
	if io.closed {
		io.pendingMu.Unlock()
		return Envelope{}, false, false
	}
	io.pending[requestID] = append(io.pending[requestID], pendingCall{ch: ch, req: req.Name(), answered: new(atomic.Bool)})
	io.pendingMu.Unlock()
	defer func() {
		io.pendingMu.Lock()
		calls := io.pending[requestID]
		for i, pc := range calls {
			if pc.ch == ch {
				calls = append(calls[:i:i], calls[i+1:]...)
				break
			}
		}
		if len(calls) == 0 {
			delete(io.pending, requestID)
		} else {
			io.pending[requestID] = calls
		}
		io.pendingMu.Unlock()
	}()
	if err := io.writeFramed(req); err != nil {
		if errors.Is(err, session.ErrClosedLocally) {
			return notAdmitted(requestID), true, false
		}
		return Envelope{}, false, false
	}
	var timeout <-chan time.Time
	if d > 0 {
		timer := time.NewTimer(d)
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case env, ok := <-ch:
		return env, ok, false
	case <-timeout:
		return Envelope{}, false, true
	}
}

func notAdmitted(requestID string) Envelope {
	return NewEnvelope(MakeResponse(requestID, 503, ErrorResult("session_closing", "not admitted: the session is closing")))
}

// resolveNotAdmitted answers every outstanding outbound request as not admitted: the
// other end sent CLOSE while holding no admitted, unanswered request (§4.0 (3)).
func (io *transportIO) resolveNotAdmitted() {
	io.pendingMu.Lock()
	defer io.pendingMu.Unlock()
	for id, calls := range io.pending {
		for _, pc := range calls {
			select {
			case pc.ch <- notAdmitted(id):
			default:
			}
		}
	}
}

// resolveUnknown ends every outstanding outbound request OUTCOME-UNKNOWN, exactly as
// connection_broken does: a CLOSE received on a binding that is not secure proves only
// that the direction ended (channel DRAFT 3 §3) — anyone on the path can write one.
func (io *transportIO) resolveUnknown() {
	io.pendingMu.Lock()
	defer io.pendingMu.Unlock()
	for id, calls := range io.pending {
		for _, pc := range calls {
			close(pc.ch)
		}
		delete(io.pending, id)
	}
}

// closeIO ends the transport. Every still-awaiting caller wakes with ok=false, which it
// surfaces as connection_broken (§6.12): the transport ended without the CLOSE exchange
// — truncated, outcome unknown (§4.0 (4)).
func (io *transportIO) closeIO() {
	io.pendingMu.Lock()
	if io.closed {
		io.pendingMu.Unlock()
		return
	}
	io.closed = true
	for id, calls := range io.pending {
		for _, pc := range calls {
			close(pc.ch)
		}
		delete(io.pending, id)
	}
	io.pendingMu.Unlock()
	_ = io.sc.Close()
	close(io.ended)
}

// rootReadsAsResponse is AL-3's liberal read of a frame the strict decoder refused: it
// decodes as CBOR (non-canonical members and tags read through) and its root map's
// `type` is the text "system/protocol/execute/response". Nothing else is read out of it.
func rootReadsAsResponse(payload []byte) bool {
	v, err := cbor.DecodeSalvage(payload)
	if err != nil {
		return false
	}
	if v = untag(v); v.Kind != cbor.KindMap {
		return false
	}
	root, ok := MapField(v, "root")
	if root = untag(root); !ok || root.Kind != cbor.KindMap {
		return false
	}
	typ, ok := MapField(root, "type")
	typ = untag(typ)
	return ok && typ.Kind == cbor.KindText && typ.Text == "system/protocol/execute/response"
}

// refusePreAdmission puts §4.11's coded EXECUTE_RESPONSE on the wire for a frame refused
// before it became an admitted request — correlated where the id is available, else
// the uncorrelated best-effort frame (an empty request_id; it carries no `request`).
// reqHash is the envelope's name for a refusal made after the receive boundary
// (DRAFT 6 §3a), and nil for one made at or before it: those carry no `request`.
func (io *transportIO) refusePreAdmission(requestID string, reqHash []byte, status uint64, code string) {
	_ = io.writeResponse(NewEnvelope(MakeResponse(requestID, status, ErrorResult(code, ""))), reqHash)
}

// waitIdle waits until no admitted request is unanswered, or until the deadline.
func (io *transportIO) waitIdle(deadline time.Duration) bool {
	end := time.Now().Add(deadline)
	for io.inflight.Load() > 0 {
		if time.Now().After(end) {
			return false
		}
		time.Sleep(2 * time.Millisecond)
	}
	return true
}

// finishAfterPeerClose is §4.0 *Close* (3) at the end that RECEIVED CLOSE: its
// outstanding requests were not admitted; it answers what it admitted, then sends its
// own CLOSE. A drain past DrainDeadline ends the transport without CLOSE.
func (io *transportIO) finishAfterPeerClose() {
	io.peerClosed.Store(true)
	io.closing.Store(true)
	if session.Secure(io.sc.ChannelName()) {
		io.resolveNotAdmitted()
	} else {
		io.resolveUnknown()
	}
	if io.sc.SentClose() {
		return // both directions closed: the transport ends
	}
	if io.waitIdle(DrainDeadline) {
		_ = io.sc.SendClose()
	}
}

// Shutdown is §4.0 *Close* (1)–(2) at the end that intends to close: stop admitting
// (later EXECUTEs are 503 session_closing), and when nothing admitted is unanswered,
// send CLOSE; the reader then discards EXECUTEs and ends the transport on the other
// end's CLOSE. Past DrainDeadline the transport ends without CLOSE (truncated).
func (io *transportIO) Shutdown() {
	io.closing.Store(true)
	if !io.waitIdle(DrainDeadline) {
		io.closeIO()
		return
	}
	_ = io.sc.SendClose()
	time.AfterFunc(DrainDeadline, io.closeIO)
}

// readLoop serves an established session until it ends: §4.1's demultiplexer. A root
// EXECUTE_RESPONSE routes to its caller; a root EXECUTE is admitted on its own goroutine
// (§4.8) — unless this end is closing (503 session_closing, or discarded once CLOSE
// is sent); any other root is §4.11's 400 invalid_request. A frame refused before
// admission is answered and the session continues (§4.11: the length prefix
// completed, so the stream is synchronized). A frame the transport ended mid-frame is
// §4.11's truncated frame: a best-effort 400 invalid_request, and the session ends (the
// close is forced: no next frame boundary). A malformed message — a frame cut by a CLOSE
// included — or the transport ending on a frame boundary ends the session with no byte
// (§4.0).
func (io *transportIO) readLoop(onExecute func(Envelope)) {
	for {
		io.sc.BeginFrame()
		payload, declared, err := readFrameDeclared(io.sc)
		if err != nil {
			switch {
			case err == ErrFrameTooLarge:
				// §4.10 (a) / §4.11: answer 413 at the prefix. With an admitted request
				// in flight the peer MUST NOT close (§4.11 0.8.2.29): discard exactly the
				// declared length, never buffering it, and keep serving. With nothing in
				// flight the close is our choice and we take it — by §4.0 *Close*, so
				// the other end learns its later requests were not admitted.
				io.refusePreAdmission("", nil, 413, "payload_too_large")
				if io.inflight.Load() > 0 {
					if _, derr := stdio.CopyN(stdio.Discard, io.sc, int64(declared)); derr == nil {
						continue
					}
				} else {
					_ = io.sc.SendClose()
				}
			case err == ErrTruncatedFrame:
				// K-08r-1 (core 0.8.4.11 §4.11's framing row, FAILS-a2): the transport
				// ended mid-frame. The refusal is owed as a best-effort coded frame with no
				// `request` (the frame never passed the receive boundary) and the empty
				// request_id; the stream is desynchronized, so the session then ends. A
				// frame cut by a CLOSE never reaches here (readFrameDeclared hands back
				// session.ErrFailed): §4.0's malformed message, no byte.
				// BEFORE (until 2026-12-08): every mid-frame end returned here with no byte.
				io.refusePreAdmission("", nil, 400, "invalid_request")
			case errors.Is(err, session.ErrPeerClosed):
				io.finishAfterPeerClose()
			}
			return
		}
		env, err := EnvelopeOfFrame(payload)
		if err != nil {
			// K-29-1 AL-3 (§3.1 "a caller discards a response whose wrapper is not this
			// shape"): a frame whose root reads as an EXECUTE_RESPONSE and fails the
			// receive boundary is discarded and counted, and nothing is written back — a
			// response is not a request, and a refusal of it answers nothing.
			// BEFORE (2026-10-16): it was answered §4.11's 400 like a request.
			if rootReadsAsResponse(payload) {
				DiscardedResponses.Add(1)
				continue
			}
			status, code := preAdmissionRefusal(err)
			reqID, _ := salvageRequestID(payload)
			io.refusePreAdmission(reqID, nil, status, code)
			continue
		}
		switch env.Root.Type {
		case "system/protocol/execute/response":
			if ResponseTap != nil {
				ResponseTap(env)
			}
			io.routeResponse(env)
		case "system/protocol/execute":
			if io.sc.SentClose() {
				continue // §4.0 (2): after CLOSE, read and discard, never admit
			}
			if io.closing.Load() {
				requestID, _ := env.Root.Text("request_id")
				io.refusePreAdmission(requestID, env.Name(), 503, "session_closing")
				continue
			}
			// F110 (carried §3): structure before signature. An EXECUTE whose fields do
			// not type passed the receive boundary, so its signed 400 names the envelope
			// (DRAFT 6 §3a) as well as carrying its request_id.
			if !executeFieldsTyped(env.Root) {
				requestID, _ := env.Root.Text("request_id")
				io.refusePreAdmission(requestID, env.Name(), 400, "invalid_request")
				continue
			}
			io.inflight.Add(1)
			go func() { // §4.8 inbound on its own goroutine
				defer io.inflight.Add(-1)
				onExecute(env)
			}()
		default: // a third root type passed the boundary, so its refusal names the envelope
			requestID, _ := env.Root.Text("request_id")
			io.refusePreAdmission(requestID, env.Name(), 400, "invalid_request")
		}
	}
}

// executeServer answers one inbound EXECUTE through peer p's dispatch chain. A panic on
// one request answers 500 and never tears the session down (§4.9 (d)).
func executeServer(p *Peer, c *conn, tio *transportIO) func(Envelope) {
	return func(env Envelope) {
		defer func() {
			if r := recover(); r != nil {
				requestID, _ := env.Root.Text("request_id")
				_ = tio.writeResponse(NewEnvelope(MakeResponse(requestID, 500, ErrorResult("internal_error", ""))), env.Name())
			}
		}()
		resp, ok := p.dispatch(c, env)
		if ok {
			_ = tio.writeResponse(resp, env.Name())
		}
	}
}

// ── peer-level session bookkeeping ─────────────────────────────────────────

// netState holds what the peer's sessions share: the §4.10 (e) and (h) bounds, the
// §3.13 session counter, and the live sessions a shutdown closes.
type netState struct {
	mu       sync.Mutex
	unauth   []net.Conn // (e) oldest first
	bucket   float64    // (h) token bucket
	bucketAt time.Time
	sessionN atomic.Uint64
	live     map[*transportIO]struct{}
	// dialed are the established sessions this peer DIALED (Peer.Dial). Shutdown does not
	// read it; openSessionWith does, because §6.8's `open_connection_only` rides a session
	// established with the target "in either direction".
	dialed map[*transportIO]struct{}
}

func (p *Peer) sessions() *netState {
	p.netOnce.Do(func() {
		p.netSt = &netState{bucket: HandshakesPerSecond, bucketAt: time.Now(), live: map[*transportIO]struct{}{}, dialed: map[*transportIO]struct{}{}}
	})
	return p.netSt
}

// takeHandshake is §4.10 (h): one token per handshake begun (and per renew).
func (p *Peer) takeHandshake() bool {
	n := p.sessions()
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	n.bucket += now.Sub(n.bucketAt).Seconds() * HandshakesPerSecond
	if n.bucket > HandshakesPerSecond {
		n.bucket = HandshakesPerSecond
	}
	n.bucketAt = now
	if n.bucket < 1 {
		return false
	}
	n.bucket--
	return true
}

// admitUnauthenticated is §4.10 (e): past the bound the oldest unauthenticated session
// is closed (no byte).
func (p *Peer) admitUnauthenticated(raw net.Conn) {
	n := p.sessions()
	n.mu.Lock()
	n.unauth = append(n.unauth, raw)
	var drop net.Conn
	if len(n.unauth) > MaxUnauthenticatedSessions {
		drop = n.unauth[0]
		n.unauth = n.unauth[1:]
	}
	n.mu.Unlock()
	if drop != nil {
		_ = drop.Close()
	}
}

func (p *Peer) leaveUnauthenticated(raw net.Conn) {
	n := p.sessions()
	n.mu.Lock()
	defer n.mu.Unlock()
	for i, c := range n.unauth {
		if c == raw {
			n.unauth = append(n.unauth[:i], n.unauth[i+1:]...)
			return
		}
	}
}

func (p *Peer) trackLive(tio *transportIO, on bool) {
	n := p.sessions()
	n.mu.Lock()
	defer n.mu.Unlock()
	if on {
		n.live[tio] = struct{}{}
	} else {
		delete(n.live, tio)
	}
}

// trackDialed records (on) or forgets an established session this peer dialed.
func (p *Peer) trackDialed(tio *transportIO, on bool) {
	n := p.sessions()
	n.mu.Lock()
	defer n.mu.Unlock()
	if on {
		n.dialed[tio] = struct{}{}
	} else {
		delete(n.dialed, tio)
	}
}

// ended reports whether the transport has ended (closeIO ran).
func (io *transportIO) hasEnded() bool {
	select {
	case <-io.ended:
		return true
	default:
		return false
	}
}

// openSessionWith is §6.8 `open_connection_only`'s carrier (core 0.8.4.12 -I): a session
// ALREADY ESTABLISHED with targetPeer, in either direction — the session the dispatch's
// own request arrived on (via) when its remote is the target, else any live session this
// peer accepted from the target or dialed to it. nil when there is none: the caller then
// fails 503 no_open_connection, and nothing is dialed and no session begun. It begins
// nothing itself.
func (p *Peer) openSessionWith(via *conn, targetPeer string) *conn {
	if targetPeer == "" || targetPeer == p.localPeer {
		return nil // a session is with another peer; there is none with oneself
	}
	if via != nil && via.remotePeerID == targetPeer && via.outbound != nil {
		return via
	}
	n := p.sessions()
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, set := range []map[*transportIO]struct{}{n.live, n.dialed} {
		for tio := range set {
			c := tio.c
			if c == nil || !c.established || c.remotePeerID != targetPeer || c.outbound == nil || tio.hasEnded() {
				continue
			}
			return c
		}
	}
	return nil
}

// Shutdown closes every live session by §4.0 *Close* and waits (bounded) for them.
func (p *Peer) Shutdown() {
	n := p.sessions()
	n.mu.Lock()
	all := make([]*transportIO, 0, len(n.live))
	for t := range n.live {
		all = append(all, t)
	}
	n.mu.Unlock()
	var wg sync.WaitGroup
	for _, t := range all {
		wg.Add(1)
		go func(t *transportIO) { defer wg.Done(); t.Shutdown() }(t)
	}
	wg.Wait()
}

// recordSession writes §3.13's system/connection/{peer_id}/{session} through the emit
// pathway on establishment (status "active") and returns its path.
func (p *Peer) recordSession(c *conn, remoteAddr string) string {
	c.sessionID = "s" + itoa(int(p.sessions().sessionN.Add(1)))
	path := "/" + p.localPeer + "/system/connection/" + c.remotePeerID + "/" + c.sessionID
	c.establishedAt = nowMillis()
	p.store.Bind(path, p.connectionEntity(c, remoteAddr, "active"))
	return path
}

func (p *Peer) connectionEntity(c *conn, remoteAddr, status string) Entity {
	return mustEntity("system/connection", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(c.remotePeerID)),
		cbor.Entry("transport", cbor.Text("tcp")),
		cbor.Entry("address", cbor.Text(remoteAddr)),
		cbor.Entry("status", cbor.Text(status)),
		cbor.Entry("established_at", cbor.Uint(c.establishedAt)),
		cbor.Entry("parameters", cbor.NewMap(
			cbor.Entry("protocol_version", cbor.Text("entity-core/1.0")),
			cbor.Entry("hash_format", cbor.Text("ecfv1-sha256")),
			cbor.Entry("suite", cbor.Text(c.suite)),
			// channel DRAFT 3 §4.3 (py CH-PY-3): the binding, on every record, ecs too.
			cbor.Entry("channel", cbor.Text(c.channel)),
		)),
	))
}

// removeSessionRecord unbinds the session's §3.13 record when the session ends, by
// close or by failure: the entity lives exactly as long as its session and no closed
// entry is kept (post-0.8.3.25 close-out B, C-2 — a stranger's handshake causes no
// state that outlives it). The store is in-memory only, so a peer holds no
// system/connection entry at boot by construction.
// BEFORE (2026-10-13): the record was rebound with status "closed" and the newest 64
// closed records were kept.
func (p *Peer) removeSessionRecord(path string) {
	h := p.store.HashAt(path)
	p.store.Unbind(path)
	p.store.forget(h)
}

// ── server ──────────────────────────────────────────────────────────────────

// Listener is a running TCP listener for a peer. It serves ONE channel binding.
type Listener struct {
	peer    *Peer
	ln      net.Listener
	channel string
	cert    tls.Certificate // tls13: the self-signed certificate made at listen time
}

// Listen binds 127.0.0.1:port (0 = auto-assign) and starts accepting `ecs` sessions.
func (p *Peer) Listen(port int) (*Listener, error) {
	return p.ListenChannel(port, session.ChannelECS)
}

// ListenChannel is Listen serving the named binding (spike §4: a listener serves one
// binding; no bytes choose between bindings). A tls13 listener presents a fresh
// self-signed certificate, generated here; it is never an input to identity.
func (p *Peer) ListenChannel(port int, channel string) (*Listener, error) {
	l := &Listener{peer: p, channel: channel}
	switch channel {
	case session.ChannelECS, session.ChannelPlain:
	case session.ChannelTLS13:
		cert, err := session.NewTLS13Certificate()
		if err != nil {
			return nil, err
		}
		l.cert = cert
	default:
		return nil, errors.New("peer: unknown channel binding " + channel)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", itoa(port)))
	if err != nil {
		return nil, err
	}
	l.ln = ln
	go l.acceptLoop()
	return l, nil
}

// Channel is the binding this listener serves.
func (l *Listener) Channel() string { return l.channel }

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
		go l.peer.serveSession(c, l)
	}
}

// serveSession is the responder: the binding's exchange (§4.0a), the first frame (§4.1, §4.4), the
// pre-establishment phase (§4.2), then the established session.
func (p *Peer) serveSession(raw net.Conn, l *Listener) {
	if !p.takeHandshake() { // (h)
		_ = raw.Close()
		return
	}
	p.admitUnauthenticated(raw) // (e)
	// (f) is "time from accept to the responder's decision on the session's first
	// `authenticate`" (PROPOSAL-POST-0.8.3.42-A DRAFT 6, §4.10(f); K-02c-3): the timer and
	// the decision race for one state, and whichever takes it first wins — an (f) that
	// expires ends the session with no byte; a decision taken first is answered, and the
	// timer ends nothing after it, neither the answer's write nor a refusal's drain nor
	// the accepted session.
	// BEFORE (until 2026-12-02): the timer closed any session not yet ESTABLISHED, so a
	// decision taken inside (f) whose answer was still being written when (f) expired
	// lost its answer (accepted: the 200; refused: the coded refusal and its CLOSE).
	const fAwaiting, fDecided, fExpired = 0, 1, 2
	var fState atomic.Int32
	deadline := time.AfterFunc(AuthenticateDeadline, func() { // (f)
		if fState.CompareAndSwap(fAwaiting, fExpired) {
			_ = raw.Close()
		}
	})
	defer deadline.Stop()
	defer p.leaveUnauthenticated(raw)

	var sc session.Channel
	var err error
	switch l.channel { // (g) counted from the first byte, every binding
	case session.ChannelTLS13:
		sc, err = session.AcceptTLS13(raw, l.cert, PreEstablishmentBytes)
	case session.ChannelPlain:
		sc, err = session.AcceptPlain(raw, PreEstablishmentBytes)
	default:
		sc, err = session.Accept(raw, PreEstablishmentBytes)
	}
	if err != nil {
		_ = raw.Close() // malformed flight 1, or a failed TLS check: closed with no byte
		return
	}
	tio := newTransportIO(sc)
	tio.decide = func() bool {
		deadline.Stop()
		return fState.CompareAndSwap(fAwaiting, fDecided)
	}
	c := &conn{onSession: true, binding: sc.Binding(), channel: sc.ChannelName(), suite: sc.Suite()}
	tio.c = c
	tio.signer = &p.identity
	c.outbound = tio.outbound
	c.outboundWithin = tio.outboundWithin

	// As soon as the channel is established, the responder's first frame (§4.1, §4.4).
	if err := tio.writeFramed(p.responderFirstFrame(sc.ChannelName(), sc.Binding())); err != nil {
		tio.closeIO()
		return
	}
	if !p.preEstablishment(tio, c) {
		tio.closeIO()
		return
	}
	sc.Established()
	p.leaveUnauthenticated(raw)

	addr := raw.RemoteAddr().String()
	recPath := p.recordSession(c, addr)
	p.trackLive(tio, true)
	tio.readLoop(executeServer(p, c, tio))
	p.trackLive(tio, false)
	tio.closeIO()
	p.removeSessionRecord(recPath)
}

// responderFirstFrame is §4.4's first frame: root the responder's `hello` (with
// `skew_ms`, §5.5), `included` its system/peer, its session-proof (role "responder",
// the channel's name and binding value) and the signature over that proof — all under
// ECFv1-SHA-256 (§4.5a 1b).
func (p *Peer) responderFirstFrame(channel string, h []byte) Envelope {
	return p.ResponderFirstFrameAt(channel, h, uint64(nowMillis()))
}

// ResponderFirstFrameAt is responderFirstFrame with its hello's timestamp given, so the
// frame is a function of its inputs (the tls13 exporter vector, spike/tls13-vector).
func (p *Peer) ResponderFirstFrameAt(channel string, h []byte, timestamp uint64) Envelope {
	hello := mustEntity("system/protocol/connect/hello", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(p.localPeer)),
		cbor.Entry("protocols", strList("entity-core/1.0")),
		cbor.Entry("timestamp", cbor.Uint(timestamp)),
		cbor.Entry("hash_formats", strList("ecfv1-sha256")),
		cbor.Entry("key_types", strList("ed25519")),
		cbor.Entry("skew_ms", cbor.Uint(VALIDITY_SKEW_MS)),
	))
	proof := sessionProof(channel, "responder", p.localPeer, h, hello.Hash)
	return NewEnvelope(hello, p.identity.PeerEntity(), proof, p.identity.SignEntity(proof))
}

// sessionProof is §4.6's proof entity: {role, peer_id, binding, channel, declarations}.
// K-1 (spike tls13 §1): `channel` names the binding the value came from, so the
// signature names the protocol its value came from — on `ecs` too. K-2 (SPIKE plain §1):
// `declarations` is the content hash of the declaration entity the proof is sent with,
// so no binding can alter the declarations.
func sessionProof(channel, role, peerID string, h, declarations []byte) Entity {
	return mustEntity("system/protocol/connect/session-proof", cbor.NewMap(
		cbor.Entry("role", cbor.Text(role)),
		cbor.Entry("peer_id", cbor.Text(peerID)),
		cbor.Entry("binding", cbor.Bytes(h)),
		cbor.Entry("channel", cbor.Text(channel)),
		cbor.Entry("declarations", cbor.Bytes(declarations)),
	))
}

// proofNamesThis is §4.6 step 1's `channel` and `declarations` at the responder, and
// §4.7's at the initiator (core 0.8.3.27): the proof names the binding this session
// runs on (§4.0a) and the content hash of the declaration it arrived with. A proof with
// no `channel` or no `declarations` fails, on every binding.
// BEFORE (2026-10-16): FoldTrigger, OFF, accepted their absence over ecs and tls13 (go
// A-79's "emit first, enforce second"); the fold was that switch's one event.
func proofNamesThis(proof Entity, channel string, declared []byte) bool {
	ch, ok := proof.Field("channel")
	if !ok || ch.Kind != cbor.KindText || ch.Text != channel {
		return false
	}
	d, ok := proof.Field("declarations")
	return ok && d.Kind == cbor.KindBytes && bytesEqual(d.Bytes, declared)
}

// preEstablishment is §4.2's first rule at the responder: accept only `authenticate`
// (and, after it is accepted, what is pipelined behind it — readLoop serves those).
// Every other frame, and a CLOSE received before the `authenticate` (P7: Read returns
// ErrPeerClosed and nothing is written), ends the session with no byte — no transport
// message (§4.0, DRAFT 6). The `authenticate` refused — by the handler or at the receive
// boundary — is answered, then closed CLOSE-first (drainAndClose). The decision, either
// way, discharges §4.10(f) (tio.decide). Returns true when the session is established.
func (p *Peer) preEstablishment(tio *transportIO, c *conn) bool {
	tio.sc.BeginFrame()
	payload, _, err := readFrameDeclared(tio.sc)
	if err != nil {
		// -41-B G1 (DRAFT 6): a frame refused before establishment for its SIZE (§4.10(a),
		// (g)) ends the session with NO BYTE — no coded refusal, no CLOSE — whatever the
		// frame: it is judged before its `uri` and `operation` can be read.
		// BEFORE (until 2026-12-01): 413 payload_too_large, then the drain and CLOSE.
		return false
	}
	// PROPOSAL-POST-0.8.3.42-A P4: (g) is judged HERE, at the end of the first frame —
	// every byte of input from the first, the binding's exchange included, through the
	// END of the transport message carrying this frame's last byte (ecs: its tag; tls13:
	// its record's inner type and tag), less the later frames' bytes it carries (DRAFT 5,
	// K-02b-2: InputThrough) — and nothing behind it is read past that message, counted
	// or acted on until it is decided (K-02b-3; PipelineSlack only keeps a long frame's
	// reads finite). A frame whose count is past (g) ends the session with no byte.
	// BEFORE (DRAFT 3, until 2026-12-02): counted to the frame's last byte, so P4-c (last
	// byte at 65,534, message ending at 65,550) was answered 200.
	// BEFORE (until 2026-12-02): the bound cut the raw reads, so an `authenticate`
	// sharing a transport message with bytes past (g) was never read, and the session
	// ended without its answer.
	if tio.sc.InputThrough() > PreEstablishmentBytes {
		return false
	}
	env, err := EnvelopeOfFrame(payload)
	if err != nil {
		// -41-B G1: so does one refused for its NESTING DEPTH (§4.10(d)).
		// BEFORE (until 2026-12-01): 400 invalid_request, then the drain and CLOSE.
		if errors.Is(err, cbor.ErrTooDeep) {
			return false
		}
		if rootReadsAsResponse(payload) {
			// AL-3: a response failing the boundary is discarded and counted; before
			// establishment it is "anything else" (§4.2), which ends the session, no frame.
			DiscardedResponses.Add(1)
			return false
		}
		// -41-B G1 (DRAFT 5): what is answered before establishment is exactly an
		// `authenticate` — a frame whose `uri` and `operation` say so (§4.7 step 1a).
		// Every other refused frame (bytes that do not decode, a root that is not an
		// EXECUTE, any other operation with the same defect) ends the session with no
		// byte. BEFORE (until 2026-12-01): every boundary refusal was coded and CLOSEd.
		if !p.salvageIsAuthenticate(payload) {
			return false
		}
		status, code := preAdmissionRefusal(err)
		if !tio.decide() {
			return false // (f) expired before the decision: no byte
		}
		startDrainDeadline(tio) // refused: the drain deadline runs from here
		if afterAuthenticateDecided != nil {
			afterAuthenticateDecided()
		}
		reqID, _ := salvageRequestID(payload)
		tio.refusePreAdmission(reqID, nil, status, code)
		p.drainAndClose(tio)
		return false
	}
	// D-1 (DRAFT 2): before establishment a frame is an `authenticate` when its `uri` and
	// `operation` say so — read as text; a frame whose `uri` or `operation` is not text is
	// "anything else" and ends the session, no frame (§4.2). Every other member is judged
	// by member types (§4.7 step 1a), and an `authenticate` refused there is refused as
	// §4.7 refuses an `authenticate`: 400 invalid_request, then the drain and CLOSE.
	// An `author`/`capability` is §4.7 step 4's (D-6), in the connect handler. (`once`
	// is not refused anywhere since 0.8.3.40: D-7 is withdrawn.)
	// BEFORE (2026-10-18): nothing typed an `authenticate` (`audience: 1` established the
	// session), and AL-2's `once` refusal ran here ahead of the handler.
	exec := env.Root
	uri, _ := exec.Text("uri")
	op, _ := exec.Text("operation")
	if exec.Type != "system/protocol/execute" || !p.isConnectURI(uri) || op != "authenticate" {
		return false // §4.2 / §6.5: anything else ends the session, no frame
	}
	var oc outcome
	if !executeFieldsTyped(exec) {
		oc = errOutcome(400, "invalid_request", "member types")
	} else {
		oc = connectHandler{p}.authenticate(&dispatchCtx{exec: exec, conn: c, included: env.Included})
	}
	if !tio.decide() {
		return false // (f) expired before the decision: no byte
	}
	if oc.status != 200 {
		startDrainDeadline(tio) // refused: the drain deadline runs from here
	}
	if afterAuthenticateDecided != nil {
		afterAuthenticateDecided()
	}
	requestID, _ := exec.Text("request_id")
	if err := tio.writeResponse(NewEnvelope(MakeResponse(requestID, oc.status, oc.result), oc.included...), env.Name()); err != nil {
		return false
	}
	if oc.status != 200 {
		p.drainAndClose(tio)
		return false
	}
	return true
}

// salvageIsAuthenticate reads, from a frame the strict boundary refused, only whether its
// root is an EXECUTE whose `uri` (text) names this peer's connect handler and whose
// `operation` (text) is "authenticate" (-41-B G1). Nothing else is read out of it.
func (p *Peer) salvageIsAuthenticate(payload []byte) bool {
	v, err := cbor.DecodeSalvage(payload)
	if err != nil {
		return false
	}
	v = untag(v)
	if v.Kind != cbor.KindMap {
		return false
	}
	rootV, ok := MapField(v, "root")
	if rootV = untag(rootV); !ok || rootV.Kind != cbor.KindMap {
		return false
	}
	if t, ok := MapField(rootV, "type"); !ok || untag(t).Kind != cbor.KindText || untag(t).Text != "system/protocol/execute" {
		return false
	}
	dataV, ok := MapField(rootV, "data")
	if dataV = untag(dataV); !ok || dataV.Kind != cbor.KindMap {
		return false
	}
	uriV, ok := MapField(dataV, "uri")
	if uriV = untag(uriV); !ok || uriV.Kind != cbor.KindText || !p.isConnectURI(uriV.Text) {
		return false
	}
	opV, ok := MapField(dataV, "operation")
	opV = untag(opV)
	return ok && opV.Kind == cbor.KindText && opV.Text == "authenticate"
}

// isConnectURI reports whether uri addresses this peer's connect handler in any of
// §1.4's spellings: peer-relative (§4.3's setup form), absolute, or scheme-absolute
// (an initiator knows the peer it dialed, §4.7). A connect path naming another peer
// is not this peer's connect handler.
func (p *Peer) isConnectURI(uri string) bool {
	if uri == "system/protocol/connect" {
		return true
	}
	c, ok := canonicalize(p.localPeer, normalizeURI(uri))
	return ok && c == "/"+p.localPeer+"/system/protocol/connect"
}

// startDrainDeadline starts the declared drain deadline of a refused first `authenticate`
// AT THE DECISION — keystone's reading of PROPOSAL-POST-0.8.3.42-A DRAFT 6 §4.2: the drain
// deadline runs from the decision (K-02d-1, 2026-12-02; the peer declares the deadline, so
// when it starts is ours to declare). It is ONE budget, set on the transport for reads and
// writes alike, bounding writing the coded refusal, writing the responder's CLOSE, and the
// drain; drainAndClose does not restart it. Called after tio.decide, so (f) still ends at
// the decision; never on an accepted `authenticate`.
// BEFORE (until 2026-12-02): from the drain's start — a read deadline set in
// drainAndClose after the refusal was written, so the two writes ran under no deadline.
func startDrainDeadline(tio *transportIO) {
	_ = tio.sc.Raw().SetDeadline(time.Now().Add(drainDeadline))
}

// drainAndClose follows a refused `authenticate` (§4.2): nothing was admitted, so the
// responder closes as §4.0 *Close* (2) closes a session — CLOSE first, then the drain.
//
// PROPOSAL-POST-0.8.3.42-A DRAFT 6 (§4.2; K-02c-3): "it sends `CLOSE`, then drains,
// discarding each transport message as it reads it and assembling no frame. The drain
// holds nothing, so §4.10(g) does not end it, and §4.10(f) was met when the
// `authenticate` was decided; it ends at the initiator's `CLOSE`, at the transport's
// end, at a message §4.0 ends a session on, at the drain deadline (§4.0), or when
// §4.10(e) drops the session, and at nothing else." So: (g) is lifted (Established lifts
// it: the session is not established, and nothing read here is ever acted on); (f) was
// already discharged by tio.decide at the decision; the deadline is the declared
// DrainDeadline (iv), running from the decision (startDrainDeadline), not restarted here;
// and each Read takes at most the rest of ONE transport message's
// body (tls13: of one record) and discards it. BeginFrame before every Read means no
// frame boundary is ever assumed, so a CLOSE is the initiator's CLOSE wherever it falls
// (ErrPeerClosed, (i)), a malformed message — failed protection, an unknown type, a CLOSE
// with a body — is ErrFailed (iii), the transport's end is ErrTruncated (ii), and an
// eviction under (e) closes the socket under the read (v; the session stays on the
// unauthenticated list until serveSession returns). No frame length is read, so neither
// an oversize nor an undecodable frame ends it. After any end the transport is closed by
// the caller; at (i) nothing the initiator sent is left unread.
// BEFORE (until 2026-12-02, DRAFT 5): it skipped frames by their declared 4-byte length,
// so a CLOSE that arrived inside a declared frame was read as a malformed message (a
// CLOSE "not on a frame boundary") rather than as the initiator's CLOSE — it still ended
// the drain, but on tls13 without the close_notify that follows two crossed CLOSEs; and
// it stopped the (f) timer here, after the refusal had been written, not at the decision.
func (p *Peer) drainAndClose(tio *transportIO) {
	tio.sc.Established()
	if err := tio.sc.SendClose(); err != nil {
		return
	}
	var discard [16 * 1024]byte
	for {
		tio.sc.BeginFrame()
		if _, err := tio.sc.Read(discard[:]); err != nil {
			return // (i) ErrPeerClosed · (ii) ErrTruncated · (iii) ErrFailed · (iv) deadline · (v) evicted
		}
	}
}

// ══════════════════════════════════════════════════════════════════════════════
// Initiator — a dial names the peer it dials (§4.7)
// ══════════════════════════════════════════════════════════════════════════════

// ClientConnection is an initiator-side session.
type ClientConnection struct {
	raw        net.Conn
	channel    string // the binding the dial address named
	expectPeer string
	// discover: no peer was named; the responder's proven peer_id is taken (the dial
	// probe only — §4.7 has no discovery dial).
	discover   bool
	serve      *Peer // nil: serves nothing (an EXECUTE from the responder is refused 404)
	io         *transportIO
	c          *conn
	// establishBy is -41-B G14's deadline: the dial's start + DialEstablishDeadline.
	establishBy time.Time

	// populated by Handshake (§4.4):
	remotePeerID string
	// SPIKE plain (-check): the responder's proof and hello, and the authenticate
	// exchange, as they arrived.
	responderProof Entity
	helloHash      []byte
	remoteHello    Entity
	authRequest    []byte
	authResponse   Envelope
	capability   Entity
	granterPeer  Entity
	capSignature Entity
}

// (RemoteOnceMaxMs, which read the responder hello's once_max_ms, went with `once` at
// 0.8.3.40: once_max_ms is no longer a hello member.)

// RemotePeerID returns the authenticated responder's peer_id.
func (cc *ClientConnection) RemotePeerID() string { return cc.remotePeerID }

// Binding returns the session's binding value.
func (cc *ClientConnection) Binding() []byte { return cc.io.sc.Binding() }

// Channel returns the binding this connection runs.
func (cc *ClientConnection) Channel() string { return cc.channel }

// channelAddress is the address this connection dialed, naming its binding.
func (cc *ClientConnection) channelAddress() string {
	hp := cc.raw.RemoteAddr().String()
	if cc.channel == session.ChannelECS {
		return hp
	}
	return cc.channel + "://" + hp
}

// Capability returns the §4.4 capability token the responder minted.
func (cc *ClientConnection) Capability() (Entity, bool) {
	return cc.capability, cc.capability.Hash != nil
}

// nextRequestID allocates a session-unique request_id, atomically (§6.11 (b)).
func (cc *ClientConnection) nextRequestID() string { return newRequestID() }

// newRequestID mints a request_id: 16 random bytes, hex. A resend is a new request
// (F108, carried DRAFT 4 §4.2a): an author that sends a request again sends it under a
// new request_id. Both allocators were counters that restarted with each connection,
// so a resend after a reconnect got its first send's id, and over a binding that adds
// no default expires_at its first send's bytes; a kept answer to the first then
// verifies on the second (go found the same in its caller, go 6506c3e).
func newRequestID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("peer: no randomness for a request_id: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// Dial opens a TCP connection to the peer named peerID; Handshake runs the session.
// There is no discovery dial: a dial by address alone authenticates *a* key, not one
// the caller chose (§4.7), so peerID is required.
func Dial(host string, port int, peerID string) (*ClientConnection, error) {
	if peerID == "" {
		return nil, errors.New("peer: a dial names the peer it dials (§4.7); no discovery dial")
	}
	return dialChannel(session.ChannelECS, net.JoinHostPort(host, itoa(port)), peerID)
}

// DialAddress dials an address that names its binding (spike §4): "tls13://host:port"
// runs tls13; "ecs://host:port" or a bare "host:port" runs ecs.
func DialAddress(address, peerID string) (*ClientConnection, error) {
	if peerID == "" {
		return nil, errors.New("peer: a dial names the peer it dials (§4.7); no discovery dial")
	}
	channel, hostport, ok := session.ParseAddress(address)
	if !ok {
		return nil, errors.New("peer: unparseable address " + address)
	}
	return dialChannel(channel, hostport, peerID)
}

// DialProbe dials address WITHOUT naming the peer: the responder's own proof names it,
// and every other §4.7 check applies. It is the dial probe's alone (spike §5).
func DialProbe(address string) (*ClientConnection, error) {
	channel, hostport, ok := session.ParseAddress(address)
	if !ok {
		return nil, errors.New("unparseable address " + address)
	}
	cc, err := dialChannel(channel, hostport, "")
	if err != nil {
		return nil, err
	}
	cc.discover = true
	return cc, nil
}

func dialChannel(channel, hostport, peerID string) (*ClientConnection, error) {
	by := time.Now().Add(DialEstablishDeadline) // G14: bounded from the start of the dial
	c, err := net.DialTimeout("tcp", hostport, DialEstablishDeadline)
	if err != nil {
		return nil, err
	}
	return &ClientConnection{raw: c, channel: channel, expectPeer: peerID, establishBy: by}, nil
}

// Dial is the peer's own dial: its session serves the responder's EXECUTEs through
// this peer's dispatch chain (§4.1 symmetry), and its `authenticate` carries `grant`,
// this peer's floor ∪ policy entry for the responder (§4.4 "a serving peer that dials
// sends grant with at least its floor").
func (p *Peer) Dial(host string, port int, peerID string) (*ClientConnection, error) {
	cc, err := Dial(host, port, peerID)
	if err != nil {
		return nil, err
	}
	cc.serve = p
	return cc, nil
}

// send sends a request envelope and awaits its correlated EXECUTE_RESPONSE.
func (cc *ClientConnection) send(req Envelope) (Envelope, bool) { return cc.io.outbound(req) }

// SendWithin sends a request envelope and awaits its response for at most d. timedOut
// reports §6.12's recv_timeout: no response that verified arrived in time (§3a: a
// response that fails verification is discarded, and the request waits on).
func (cc *ClientConnection) SendWithin(req Envelope, d time.Duration) (env Envelope, ok, timedOut bool) {
	return cc.io.outboundWithin(req, d)
}

// Renew sends `system/protocol/connect:renew` (§4.4) — the session's own operation, no
// author and no capability — and awaits its response.
func (cc *ClientConnection) Renew() (Envelope, bool) {
	return cc.send(NewEnvelope(MakeExecute(cc.nextRequestID(), "system/protocol/connect", "renew", EmptyParams())))
}

// Close ends the session by §4.0 *Close*: CLOSE when nothing admitted is unanswered,
// then the transport once the other end's CLOSE arrives (bounded).
func (cc *ClientConnection) Close() {
	if cc.io == nil {
		_ = cc.raw.Close()
		return
	}
	cc.io.Shutdown()
}

// CloseAndWait is Close, then waits up to d for the transport to end. It reports
// whether the close was clean: CLOSE sent and the other end's CLOSE received before
// the transport ended (on tls13, close_notify follows both).
func (cc *ClientConnection) CloseAndWait(d time.Duration) bool {
	cc.Close()
	if cc.io == nil {
		return false
	}
	select {
	case <-cc.io.ended:
	case <-time.After(d):
		cc.io.closeIO()
		return false
	}
	return cc.io.peerClosed.Load() && cc.io.sc.SentClose()
}

// Abort ends the transport with no CLOSE (the other end reads it as truncated).
func (cc *ClientConnection) Abort() {
	if cc.io == nil {
		_ = cc.raw.Close()
		return
	}
	cc.io.closeIO()
}

// HandshakeError reports a failed handshake step.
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

// Handshake runs the initiator: the binding's exchange (§4.0a), §4.7's authentication of the
// responder's first frame (any failure ends the session with no frame), then
// `authenticate` (§4.6) and the §4.4 grant in its response.
func (cc *ClientConnection) Handshake(local Identity) error {
	// -41-B G14: one deadline from the dial's start to the verified `authenticate`
	// response; it stays set while the authenticate exchange runs, so a counterpart that
	// accepts and never answers fails the dial (the read loop's read times out and the
	// pending authenticate fails with it). Cleared only once established.
	by := cc.establishBy
	if by.IsZero() {
		by = time.Now().Add(DialEstablishDeadline)
	}
	_ = cc.raw.SetDeadline(by)
	var sc session.Channel
	var err error
	switch cc.channel {
	case session.ChannelTLS13:
		sc, err = session.InitiateTLS13(cc.raw, PreEstablishmentBytes)
	case session.ChannelPlain:
		sc, err = session.InitiatePlain(cc.raw, PreEstablishmentBytes)
	default:
		cc.channel = session.ChannelECS
		sc, err = session.Initiate(cc.raw, PreEstablishmentBytes)
	}
	if err != nil {
		_ = cc.raw.Close()
		return &HandshakeError{Step: "session", Code: err.Error()}
	}
	sc.BeginFrame()
	payload, _, err := readFrameDeclared(sc)
	if err != nil {
		_ = sc.Close()
		return &HandshakeError{Step: "first-frame", Code: "unreadable"}
	}
	first, err := EnvelopeOfFrame(payload)
	if err != nil {
		_ = sc.Close()
		return &HandshakeError{Step: "first-frame", Code: "undecodable"}
	}
	if cc.discover {
		cc.expectPeer = proofPeerOf(first)
	}
	responder, why := authenticateResponder(first, cc.expectPeer, sc.ChannelName(), sc.Binding())
	if why != "" {
		_ = sc.Close() // ends the session with no frame (§4.7)
		return &HandshakeError{Step: "first-frame", Code: why}
	}
	cc.helloHash = first.Root.Hash
	cc.remoteHello = first.Root
	for _, e := range first.Included {
		if e.Type == "system/protocol/connect/session-proof" {
			cc.responderProof = e
		}
	}

	tio := newTransportIO(sc)
	cc.io = tio
	c := &conn{onSession: true, binding: sc.Binding(), channel: sc.ChannelName(), suite: sc.Suite(), remotePeerID: cc.expectPeer, remotePeer: responder}
	c.outbound = tio.outbound
	c.outboundWithin = tio.outboundWithin
	cc.c = c
	tio.c = c
	if cc.serve != nil {
		tio.signer = &cc.serve.identity
	} else {
		signer := local
		tio.signer = &signer
	}
	go func() {
		if cc.serve != nil {
			tio.readLoop(executeServer(cc.serve, c, tio))
			cc.serve.trackDialed(tio, false)
		} else {
			tio.readLoop(func(env Envelope) {
				// A peer that serves nothing refuses like any other (§4.1): no handler.
				requestID, _ := env.Root.Text("request_id")
				_ = tio.writeResponse(NewEnvelope(MakeResponse(requestID, 404, ErrorResult("handler_not_found", ""))), env.Name())
			})
		}
		tio.closeIO()
	}()

	params := []cbor.Pair{
		cbor.Entry("peer_id", cbor.Text(local.PeerID())),
		cbor.Entry("public_key", cbor.Bytes(local.PublicKey())),
		cbor.Entry("key_type", cbor.Text("ed25519")),
		cbor.Entry("protocols", strList("entity-core/1.0")),
		cbor.Entry("timestamp", cbor.Uint(nowMillis())),
		cbor.Entry("hash_formats", strList("ecfv1-sha256")),
		cbor.Entry("key_types", strList("ed25519")),
	}
	var included []Entity
	if cc.serve != nil {
		// -K DRAFT 2 K3: the reciprocal grant is a root this key signs, recorded before
		// it leaves; a failed record write aborts the handshake before anything is sent.
		token, sig, err := cc.serve.mintHandshakeToken(responder, cc.expectPeer)
		if err != nil {
			return &HandshakeError{Step: "authenticate", Code: "storage_error"}
		}
		// A bare value record, never an entity envelope (NTS §2.8): the member's type_ref
		// names `system/capability/grant`, not `core/entity`.
		params = append(params, cbor.Entry("grant", cbor.NewMap(cbor.Entry("token", cbor.Bytes(token.Hash)))))
		included = append(included, token, sig)
	}
	auth := mustEntity("system/protocol/connect/authenticate", cbor.NewMap(params...))
	// K-2: the proof covers the declarations it is sent with — the authenticate params.
	proof := sessionProof(sc.ChannelName(), "initiator", local.PeerID(), sc.Binding(), auth.Hash)
	included = append(included, local.PeerEntity(), proof, local.SignEntity(proof))
	authEnv := NewEnvelope(MakeExecute(cc.nextRequestID(), "system/protocol/connect", "authenticate", auth), included...)
	r, ok := cc.send(authEnv)
	if !ok {
		return &HandshakeError{Step: "authenticate", Code: "connection_broken"}
	}
	cc.authRequest, cc.authResponse = authEnv.Name(), r
	if err := requireOK(r, "authenticate"); err != nil {
		return err
	}
	token, granterPeer, capSig, code := acceptDeliveredGrant(r)
	if code != "" {
		return &HandshakeError{Step: "authenticate", Code: code}
	}
	_ = cc.raw.SetDeadline(time.Time{}) // G14: established; the bound is lifted
	sc.Established()
	c.established = true
	cc.remotePeerID = cc.expectPeer
	if cc.serve != nil && !tio.hasEnded() {
		cc.serve.trackDialed(tio, true) // §6.8 open_connection_only reads it (openSessionWith)
	}
	cc.capability = token
	cc.granterPeer = granterPeer
	cc.capSignature = capSig
	return nil
}

// AdoptDeliveredGrant takes the grant a `connect:renew` response delivers as this client's
// credential (§4.4: renew delivers what the authenticate exchange would deliver now). It
// answers false, adopting nothing, when the response delivers no acceptable grant.
//
// A client that renews presents what renew delivered: it is the current grant (§4.2). Core
// -F (2026-12-07) withdrew 0.8.3.38's replace-revoke, so the earlier token also stays live
// until it expires or is revoked; adopting the newer one is a choice, not a necessity.
// BEFORE (until 2026-12-07): under 0.8.3.38 §4.2 a granter that minted fresh at renew
// revoked the token it replaced, so a client that kept presenting it was refused
// `403 capability_revoked`. Before 2026-11-27 no such path existed.
func (cc *ClientConnection) AdoptDeliveredGrant(r Envelope) bool {
	token, granterPeer, capSig, code := acceptDeliveredGrant(r)
	if code != "" {
		return false
	}
	cc.capability, cc.granterPeer, cc.capSignature = token, granterPeer, capSig
	return true
}

// acceptDeliveredGrant is the initiator's acceptance of the grant an `authenticate`
// response delivers (§6.9a.2): the token its result names, carried in `included`, its
// granter's system/peer, and a signature by that granter over the token.
//
// F160 item 1 (post-0.8.3.29 DRAFT 2): this is a check that a named signer (the token's
// granter) signed a target (the token) with candidates drawn from `included`, so it IS
// signature_verifies — any verifying candidate by the granter suffices. Item 6: the
// signature returned, which Grant() later presents as the grant's link signature, is the
// one that satisfied the check, never one re-selected from `included`.
// BEFORE (2026-10-20): findSignature(token, included) took the FIRST signature over the
// token in map order, by anyone, and verified nothing — a third party's or a forged
// signature could be kept and later presented as the grant's link signature.
// code != "": the handshake step's failure code.
func acceptDeliveredGrant(r Envelope) (token, granterPeer, capSig Entity, code string) {
	grant, ok := responseResult(r)
	if !ok {
		return Entity{}, Entity{}, Entity{}, "bad_grant"
	}
	tokenH, _ := grant.Bytes("token")
	token, ok = r.Included.Get(tokenH)
	if !ok {
		return Entity{}, Entity{}, Entity{}, "missing_token"
	}
	granterH, _ := token.Bytes("granter")
	granterPeer, gok := r.Included.Get(granterH)
	if !gok || granterPeer.Type != "system/peer" {
		return Entity{}, Entity{}, Entity{}, "missing_grant_authority"
	}
	capSig, sok := signatureVerifies(token.Hash, granterH, granterPeer, r.Included)
	if !sok {
		return Entity{}, Entity{}, Entity{}, "missing_grant_authority"
	}
	return token, granterPeer, capSig, ""
}

// proofPeerOf is the peer_id of the one session-proof in a first frame ("" if not
// exactly one) — what a dial that named no peer takes as the peer it dialed.
func proofPeerOf(env Envelope) string {
	pid, n := "", 0
	for _, e := range env.Included {
		if e.Type == "system/protocol/connect/session-proof" {
			pid, _ = e.Text("peer_id")
			n++
		}
	}
	if n != 1 {
		return ""
	}
	return pid
}

// authenticateResponder is §4.7's eight checks on the responder's first frame, in
// order: the root is a `hello`; the proof's peer_id is the peer dialed; peer_id_of the
// included system/peer equals it; its key_type is one we verify; the proof's role is
// "responder", its binding our binding value and (K-1) its channel the binding this
// session runs; the signature's signer is that system/peer's
// content hash and it verifies against its key; the hello's peer_id equals the proof's
// and is canonical; the hello carries every member §3.8 declares without
// `optional: true`, each of its declared type. It returns the responder's system/peer,
// or the first failing check.
// VerifyResponderFirstFrame is §4.7's eight checks (authenticateResponder) on a
// responder's first frame, exported for the tls13 exporter vector: "" when it holds.
func VerifyResponderFirstFrame(env Envelope, dialed, channel string, h []byte) string {
	_, why := authenticateResponder(env, dialed, channel, h)
	return why
}

func authenticateResponder(env Envelope, dialed, channel string, h []byte) (Entity, string) {
	hello := env.Root
	if hello.Type != "system/protocol/connect/hello" {
		return Entity{}, "root is not a hello"
	}
	var proof Entity
	nProofs := 0
	for _, e := range env.Included {
		if e.Type == "system/protocol/connect/session-proof" {
			proof = e
			nProofs++
		}
	}
	if nProofs != 1 {
		return Entity{}, "not exactly one session-proof"
	}
	proofPeer, _ := proof.Text("peer_id")
	if proofPeer != dialed {
		return Entity{}, "proof peer_id is not the peer dialed"
	}
	// F160 item 3 (post-0.8.3.29 DRAFT 2): "some system/peer in included has peer_id_of
	// equal to it and a key_type the initiator can verify, and a signature in included
	// over the proof, whose signer is that entity's content hash, verifies against that
	// entity's key. The three hold of one candidate; the frame passes if any candidate
	// satisfies all three." The first pass only names which clause no candidate meets
	// (the reason string); the decision is the last loop, over every candidate. Two
	// system/peer entities are never refused (§4.4's "exactly one" is the proof's).
	// Item 6: the identity returned — what the session records as its peer and the key
	// every response is later verified against — is the candidate that satisfied all
	// three.
	// DRAFT 3 (F170): the candidate is the identity entity — "some system/peer in
	// included whose content hash is the floor hash of its own {public_key, key_type}
	// (§4.5a item 1a), with peer_id_of …". So at most one candidate per key satisfies the
	// clause, and item 6's reader has one entity to take (isFloorIdentityEntity).
	// BEFORE DRAFT 3 (2026-10-21): the decision loop kept the FIRST candidate, in map
	// order, with a matching peer_id_of, key_type ed25519 and a verifying proof signature
	// by its own hash — so a decoy with the same key, an extra data member and its OWN
	// verifying signature over the proof was recorded as the session's peer whenever map
	// order put it first, and every later response (signed under the honest hash) was
	// then discarded.
	// BEFORE DRAFT 2 (2026-10-20): the FIRST system/peer whose peer_id_of matched
	// (`break`) was THE peer, and its key_type and the signature were judged on it alone,
	// so such a decoy ended the handshake whenever map order put it first.
	derives, verifiable := false, false
	for _, e := range env.Included {
		if e.Type != "system/peer" {
			continue
		}
		if pid, ok := peerIDOf(e); ok && pid == dialed {
			derives = true
			if kt, _ := e.Text("key_type"); kt == "ed25519" {
				verifiable = true
			}
		}
	}
	if !derives {
		return Entity{}, "no system/peer whose peer_id_of is the peer dialed"
	}
	if !verifiable {
		return Entity{}, "key_type not verifiable"
	}
	role, _ := proof.Text("role")
	binding, _ := proof.Bytes("binding")
	if role != "responder" || !bytesEqual(binding, h) {
		return Entity{}, "proof role or binding"
	}
	if !proofNamesThis(proof, channel, hello.Hash) {
		return Entity{}, "proof channel or declarations (K-1/K-2)"
	}
	var peer Entity
	found := false
	for _, e := range env.Included {
		if e.Type != "system/peer" {
			continue
		}
		if pid, ok := peerIDOf(e); !ok || pid != dialed {
			continue
		}
		if kt, _ := e.Text("key_type"); kt != "ed25519" {
			continue
		}
		if !isFloorIdentityEntity(e) { // F170: the candidate is the identity entity
			continue
		}
		if _, ok := signatureVerifies(proof.Hash, e.Hash, e, env.Included); ok {
			peer, found = e, true
			break
		}
	}
	if !found {
		return Entity{}, "proof signature"
	}
	if hp, ok := hello.Text("peer_id"); !ok || hp != proofPeer || !isCanonicalPeerID(hp) {
		return Entity{}, "hello peer_id"
	}
	if field, ok := helloMeetsDeclarations(hello); !ok {
		return Entity{}, "hello fails §3.8: " + field
	}
	return peer, ""
}

// helloMeetsDeclarations is §3.8's hello declaration on a received hello: `peer_id` a
// text; `protocols` a non-empty text array (§4.5: absent or empty is malformed);
// `timestamp` a primitive/uint (required; its value is never refused); `hash_formats`
// and `key_types` text arrays where present; `skew_ms` a primitive/uint where present.
func helloMeetsDeclarations(h Entity) (string, bool) {
	if _, ok := h.Text("peer_id"); !ok {
		return "peer_id", false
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
	for _, k := range []string{"hash_formats", "key_types"} {
		if _, typed := isTextArray(h, k); !typed {
			return k, false
		}
	}
	if _, present := h.Field("skew_ms"); present {
		if _, ok := h.Uint("skew_ms"); !ok {
			return "skew_ms", false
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

// ResponseSignedByPeer reports whether a response carries a signature whose target is
// its root, by this session's peer, that verifies (§3.3) — whether or not it names a
// request. For a refusal that carries no `request` (the receive boundary, §4.11).
func (cc *ClientConnection) ResponseSignedByPeer(env Envelope) bool {
	return cc.io.signedBySessionPeer(env)
}

// ResponseStatus returns the status of an EXECUTE_RESPONSE envelope.
func ResponseStatus(env Envelope) uint64 {
	s, _ := env.Root.Uint("status")
	return s
}

// ResponseResult decodes the result entity from an EXECUTE_RESPONSE envelope.
func ResponseResult(env Envelope) (Entity, bool) { return responseResult(env) }

// ── authenticated EXECUTE (§5.8 full authority chain in `included`) ─────────

// Execute builds, signs, and sends an authenticated EXECUTE — `author` and `audience`
// (the responder, §3.2) — and awaits the correlated EXECUTE_RESPONSE.
//
// SPIKE plain: on a binding that is not secure every authored request is carried
// (carried-request DRAFT 2 §4.2a), so Execute signs its author's deadline into it,
// DefaultRequestLifetime ahead.
func (cc *ClientConnection) Execute(local Identity, uri, operation string, params Entity, resource ...cbor.Value) (Envelope, bool) {
	o := ExecOptions{}
	if len(resource) > 0 {
		o.Resource, o.HasResource = resource[0], true
	}
	return cc.send(cc.BuildExecute(local, uri, operation, params, o))
}

// DefaultRequestLifetime is the deadline Execute signs into a request that the channel
// cannot protect.
const DefaultRequestLifetime = 60 * time.Second

// ExecOptions shapes an authored EXECUTE beyond Execute's defaults (the -check rows,
// the attack driver and the bench).
type ExecOptions struct {
	Resource    cbor.Value
	HasResource bool
	// ExpiresAt: 0 → Execute's default (a deadline only on a binding that is not
	// secure); NoExpiry → none, whatever the binding; otherwise the value.
	ExpiresAt uint64
	// Once writes `once: true` — an unknown member since 0.8.3.40 (§2.10), kept so a
	// check can send one and see it ignored.
	Once      bool
	RequestID string
	// Capability, CapabilityChain: present a capability other than the session grant
	// (a carried request under its author's own grant). Nil → the session grant.
	Capability      *Entity
	CapabilityChain []Entity
	// Extra: members appended to the EXECUTE's data before it is signed — a check's
	// way to send what this peer never writes on its own (`once: false`, §3.2). A key
	// BuildExecute also writes makes the entity unencodable.
	Extra []cbor.Pair
}

// NoExpiry asks BuildExecute for a request with no `expires_at`.
const NoExpiry = ^uint64(0)

// BuildExecute builds and signs an authored EXECUTE as local, for this session's peer.
//
// D-6's sender half (DRAFT 2): a connect path is the session's own operation, sent with
// no `author` and no `capability` — so it is built bare, `{root}`, with neither a
// signature nor a credential in `included` (MakeExecute enforces the same).
func (cc *ClientConnection) BuildExecute(local Identity, uri, operation string, params Entity, o ExecOptions) Envelope {
	if isConnectPath(uri) {
		rid := o.RequestID
		if rid == "" {
			rid = cc.nextRequestID()
		}
		return NewEnvelope(MakeExecute(rid, uri, operation, params))
	}
	capability := cc.capability
	chain := []Entity{cc.granterPeer, cc.capSignature}
	if o.Capability != nil {
		capability, chain = *o.Capability, o.CapabilityChain
	}
	opts := []execOpt{
		withAuthor(local.IdentityHash()),
		withAudience(cc.remotePeerID),
		withCapability(capability.Hash),
	}
	if o.HasResource {
		opts = append(opts, withResource(o.Resource))
	}
	switch {
	case o.ExpiresAt == NoExpiry:
	case o.ExpiresAt != 0:
		opts = append(opts, withExpiresAt(o.ExpiresAt))
	case !session.Secure(cc.channel):
		opts = append(opts, withExpiresAt(nowMillis()+uint64(DefaultRequestLifetime/time.Millisecond)))
	}
	if o.Once {
		opts = append(opts, withOnce())
	}
	if len(o.Extra) > 0 {
		opts = append(opts, withExtra(o.Extra))
	}
	rid := o.RequestID
	if rid == "" {
		rid = cc.nextRequestID()
	}
	exec := MakeExecute(rid, uri, operation, params, opts...)
	inc := append([]Entity{exec, capability, local.PeerEntity(), local.SignEntity(exec)}, chain...)
	return NewEnvelope(inc[0], inc[1:]...)
}

// ResponderProof is the responder's session-proof and the content hash of the hello it
// arrived with (K-1, K-2).
func (cc *ClientConnection) ResponderProof() (proof Entity, helloHash []byte) {
	return cc.responderProof, cc.helloHash
}

// AuthenticateExchange is the authenticate request's content hash and its response.
func (cc *ClientConnection) AuthenticateExchange() ([]byte, Envelope) {
	return cc.authRequest, cc.authResponse
}

// ResponseVerifies is §3a's caller test, stated on its own: resp names reqHash and
// carries a signature by the session's peer that verifies.
func (cc *ClientConnection) ResponseVerifies(resp Envelope, reqHash []byte) bool {
	got, ok := resp.Root.Bytes("request")
	if !ok || !bytesEqual(got, reqHash) || cc.c == nil {
		return false
	}
	_, ok = signatureVerifies(resp.Root.Hash, cc.c.remotePeer.Hash, cc.c.remotePeer, resp.Included) // F160 item 4
	return ok
}

// ConnectEnvelope is a session operation (no author, no capability) on this session.
func (cc *ClientConnection) ConnectEnvelope(op string) Envelope {
	return NewEnvelope(MakeExecute(cc.nextRequestID(), "system/protocol/connect", op, EmptyParams()))
}

// Grant is the session grant the responder delivered at authenticate, with the
// entities that verify it (a carried request presents it as its own capability).
func (cc *ClientConnection) Grant() (token Entity, chain []Entity) {
	return cc.capability, []Entity{cc.granterPeer, cc.capSignature}
}

// Send sends a prepared request envelope and awaits its response (no deadline).
func (cc *ClientConnection) Send(req Envelope) (Envelope, bool) { return cc.send(req) }
