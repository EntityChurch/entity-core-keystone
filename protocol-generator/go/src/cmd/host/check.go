package main

// -check: the channel-interop check list, run as a client against a responder over the
// binding its address names, one line per row. Every row is derived from the vendored
// ENTITY-CORE-PROTOCOL 0.8.3.28 text (the 0.8.3.27 fold plus a restatement fix that moves
// no rule) and the three channel documents; the language-neutral list, with each row's
// request, expectation per binding and section, is
// protocol-generator/shared/channel-interop/CHECKS.md. Keep the two in step: other peers'
// hosts port the list from that document, and the harness matches rows BY NAME.
//
// The responder is expected to run with --debug-open-grants (the harness's server argv),
// so a check_permission refusal never masks the row being asked.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/peer"
)

func freshIdentity() (peer.Identity, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return peer.Identity{}, err
	}
	return peer.MakeIdentity(seed)
}

func randomID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

// checkRun is one -check run's tally.
type checkRun struct{ pass, fail int }

func (r *checkRun) row(name string, ok bool, detail string) {
	v := "PASS"
	if ok {
		r.pass++
	} else {
		v = "FAIL"
		r.fail++
	}
	fmt.Printf("check: %s %s %s\n", v, name, detail)
}

func statusCode(env peer.Envelope) (uint64, string) {
	s := peer.ResponseStatus(env)
	code := ""
	if res, ok := peer.ResponseResult(env); ok && s != 200 {
		code, _ = res.Text("code")
	}
	return s, code
}

// tap sees every EXECUTE_RESPONSE the client's read loop decodes, before it is routed
// or discarded: the only way to read a refusal that carries no `request` (§3.3: it ends
// nothing, so the caller discards it).
type tap struct {
	mu   sync.Mutex
	seen []peer.Envelope
}

func (t *tap) install() {
	peer.ResponseTap = func(e peer.Envelope) {
		t.mu.Lock()
		t.seen = append(t.seen, e)
		t.mu.Unlock()
	}
}

func (t *tap) mark() int { t.mu.Lock(); defer t.mu.Unlock(); return len(t.seen) }

// since returns the responses tapped after mark.
func (t *tap) since(mark int) []peer.Envelope {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]peer.Envelope(nil), t.seen[mark:]...)
}

// await waits up to d for a tapped response with request_id rid — or none, the
// uncorrelated refusal §4.11 permits — after mark.
func (t *tap) await(mark int, rid string, d time.Duration) (peer.Envelope, bool) {
	end := time.Now().Add(d)
	for {
		for _, e := range t.since(mark) {
			if id, _ := e.Root.Text("request_id"); id == rid || id == "" {
				return e, true
			}
		}
		if time.Now().After(end) {
			return peer.Envelope{}, false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// encodeWith re-encodes env with its `included` map edited by edit (keys may be changed
// to ones that do not bind; the encoder re-sorts).
func encodeWith(env peer.Envelope, edit func(inc *cbor.Value)) ([]byte, error) {
	v := env.ToCbor()
	for i := range v.Map {
		if v.Map[i].Key.Kind == cbor.KindText && v.Map[i].Key.Text == "included" {
			inc := v.Map[i].Val
			edit(&inc)
			v.Map[i].Val = inc
		}
	}
	return cbor.Encode(v)
}

func runCheck(address string) int {
	r := &checkRun{}
	fatal := func(why string) int {
		fmt.Printf("check: FAIL setup %s\n", why)
		fmt.Printf("check: done %d pass, %d fail\n", r.pass, r.fail+1)
		return 1
	}
	me, err := freshIdentity()
	if err != nil {
		return fatal(err.Error())
	}
	tp := &tap{}
	tp.install()
	cc, err := peer.DialProbe(address)
	if err != nil {
		return fatal("dial: " + err.Error())
	}
	if err := cc.Handshake(me); err != nil {
		cc.Abort()
		return fatal("handshake: " + err.Error())
	}
	defer cc.CloseAndWait(10 * time.Second)
	ch := cc.Channel()
	secure := ch != "plain"
	responder := cc.RemotePeerID()

	// k1k2_responder_proof (§4.7, §4.6: the proof names the binding and the hello)
	proof, helloHash := cc.ResponderProof()
	pch, _ := proof.Text("channel")
	decl, _ := proof.Bytes("declarations")
	r.row("k1k2_responder_proof", pch == ch && bytes.Equal(decl, helloHash),
		fmt.Sprintf("channel=%q declarations=hello:%v", pch, bytes.Equal(decl, helloHash)))

	// authenticate_response_signed (§3.3)
	areq, aresp := cc.AuthenticateExchange()
	r.row("authenticate_response_signed", cc.ResponseVerifies(aresp, areq), "")

	// renew_response_signed (§3.3, §4.4)
	renew := cc.ConnectEnvelope("renew")
	if resp, ok, _ := cc.SendWithin(renew, 10*time.Second); ok {
		s, _ := statusCode(resp)
		r.row("renew_response_signed", s == 200 && cc.ResponseVerifies(resp, renew.Name()), fmt.Sprintf("status=%d", s))
		// 0.8.3.38 §4.2: a granter that mints fresh revokes the authenticate token, so every
		// later row presents the token renew delivered (CHECKS.md row 3).
		if s == 200 && cc.ResponseVerifies(resp, renew.Name()) {
			cc.AdoptDeliveredGrant(resp)
		}
	} else {
		r.row("renew_response_signed", false, "no verified response")
	}

	tree := "/" + responder + "/system/tree"
	target := peer.ResourceTarget("system/type/system/peer")
	sendOp := func(by peer.Identity, op string, o peer.ExecOptions) (uint64, string, bool) {
		o.Resource, o.HasResource = target, true
		env := cc.BuildExecute(by, tree, op, peer.EmptyParams(), o)
		resp, ok, _ := cc.SendWithin(env, 10*time.Second)
		if !ok {
			return 0, "no verified response", false
		}
		s, c := statusCode(resp)
		return s, c, cc.ResponseVerifies(resp, env.Name())
	}
	send := func(by peer.Identity, o peer.ExecOptions) (uint64, string, bool) { return sendOp(by, "get", o) }
	now := uint64(time.Now().UnixMilli())
	later := now + 60000
	past := now - 10*30000 - 60000

	// own_no_expiry (§4.2a): on a secure binding an own request needs no expires_at and
	// runs; on plain every authored request is unprotected and is refused without one.
	s, c, v := send(me, peer.ExecOptions{ExpiresAt: peer.NoExpiry})
	if secure {
		r.row("own_no_expiry", s == 200 && v, fmt.Sprintf("%s: %d %s (want 200)", ch, s, c))
	} else {
		r.row("own_no_expiry", s == 400 && c == "invalid_request" && v, fmt.Sprintf("%s: %d %s (want 400 invalid_request)", ch, s, c))
	}
	s, c, v = send(me, peer.ExecOptions{ExpiresAt: later})
	r.row("own_with_expiry", s == 200 && v, fmt.Sprintf("%d %s signed=%v", s, c, v))
	s, c, v = send(me, peer.ExecOptions{ExpiresAt: past})
	r.row("expired", s == 403 && c == "request_expired" && v, fmt.Sprintf("%d %s", s, c))
	s, c, v = send(me, peer.ExecOptions{ExpiresAt: peer.NoExpiry, Once: true})
	r.row("once_no_expiry", s == 400 && c == "invalid_request" && v, fmt.Sprintf("%d %s", s, c))

	// once_unsupported (§4.2b items 2, 4, 7): the arm is the hello's. A responder that
	// declares once_max_ms offers `once`; a 60 s expires_at past its longest lifetime is
	// 400, and within it the request runs. One that declares none refuses it 501
	// once_unsupported — `get` is implemented, so the `once` step is reached.
	onceMax, offers := cc.RemoteOnceMaxMs()
	onceArm := func(s uint64, c string, v bool) (bool, string) {
		switch {
		case offers && onceMax < 60000:
			return s == 400 && c == "invalid_request" && v, fmt.Sprintf("once_max_ms %d < 60000: want 400 invalid_request", onceMax)
		case offers:
			return s == 200 && v, fmt.Sprintf("once_max_ms %d: want 200", onceMax)
		default:
			return s == 501 && c == "once_unsupported" && v, "no once_max_ms: want 501 once_unsupported"
		}
	}
	s, c, v = send(me, peer.ExecOptions{ExpiresAt: later, Once: true})
	ok, want := onceArm(s, c, v)
	r.row("once_unsupported", ok, fmt.Sprintf("%d %s (%s)", s, c, want))

	// A second identity B takes its own grant on its own session, and closes.
	b, _ := freshIdentity()
	ccB, err := peer.DialAddress(address, responder)
	if err == nil {
		err = ccB.Handshake(b)
	}
	if err != nil {
		for _, n := range []string{"carried_runs", "carried_no_expiry", "carried_carrier_grant", "two_authors_one_request_id", "expired_before_chain"} {
			r.row(n, false, "B's own session: "+err.Error())
		}
	} else {
		tokB, chainB := ccB.Grant()
		ccB.CloseAndWait(10 * time.Second)
		carrierTok, carrierChain := cc.Grant()
		s, c, v = send(b, peer.ExecOptions{ExpiresAt: later, Capability: &tokB, CapabilityChain: chainB})
		r.row("carried_runs", s == 200 && v, fmt.Sprintf("%d %s signed=%v", s, c, v))
		s, c, v = send(b, peer.ExecOptions{ExpiresAt: peer.NoExpiry, Capability: &tokB, CapabilityChain: chainB})
		r.row("carried_no_expiry", s == 400 && c == "invalid_request" && v, fmt.Sprintf("%d %s", s, c))
		// §4.2a: a carried request runs under its own capability only; the carrier's
		// grant names the carrier, so the leaf grantee is not the author (§5.2).
		s, c, v = send(b, peer.ExecOptions{ExpiresAt: later, Capability: &carrierTok, CapabilityChain: carrierChain})
		r.row("carried_carrier_grant", s == 403 && c == "capability_denied" && v, fmt.Sprintf("%d %s (want 403 capability_denied)", s, c))

		var wg sync.WaitGroup
		got := make([]string, 2)
		sameID := randomID("same-id")
		for i, by := range []peer.Identity{me, b} {
			o := peer.ExecOptions{ExpiresAt: later, RequestID: sameID, Resource: target, HasResource: true}
			if i == 1 {
				o.Capability, o.CapabilityChain = &tokB, chainB
			}
			env := cc.BuildExecute(by, tree, "get", peer.EmptyParams(), o)
			wg.Add(1)
			go func(i int, env peer.Envelope) {
				defer wg.Done()
				resp, ok, _ := cc.SendWithin(env, 10*time.Second)
				if !ok {
					got[i] = "none"
					return
				}
				s, _ := statusCode(resp)
				got[i] = fmt.Sprintf("%d/own=%v", s, cc.ResponseVerifies(resp, env.Name()))
			}(i, env)
		}
		wg.Wait()
		r.row("two_authors_one_request_id", got[0] == "200/own=true" && got[1] == "200/own=true", fmt.Sprintf("A=%s B=%s", got[0], got[1]))

		// expired_before_chain (§5.2's order, F123): the author's deadline is judged right
		// after the request's own signature and before every chain refusal. The control
		// is carried_carrier_grant: the same request in time is 403 capability_denied.
		s, c, v = send(b, peer.ExecOptions{ExpiresAt: past, Capability: &carrierTok, CapabilityChain: carrierChain})
		r.row("expired_before_chain", s == 403 && c == "request_expired" && v, fmt.Sprintf("%d %s (want 403 request_expired)", s, c))
	}

	// once_unimplemented_operation (§5.2's order; §4.2b item 3): operation-existence comes
	// before the `once` step, so `once` on an operation the handler does not implement is
	// 501 unsupported_operation, and it is not recorded.
	onceRID := randomID("once")
	s, c, v = sendOp(me, "frobnicate", peer.ExecOptions{ExpiresAt: later, Once: true, RequestID: onceRID})
	// At a peer that offers `once` with a lifetime under 60 s, §5.2's structure step
	// (before operation-existence) refuses the expires_at first: 400 invalid_request.
	if offers && onceMax < 60000 {
		r.row("once_unimplemented_operation", s == 400 && c == "invalid_request" && v, fmt.Sprintf("%d %s (once_max_ms %d < 60000: want 400 invalid_request)", s, c, onceMax))
	} else {
		r.row("once_unimplemented_operation", s == 501 && c == "unsupported_operation" && v, fmt.Sprintf("%d %s (want 501 unsupported_operation)", s, c))
	}
	// once_unimplemented_no_record: the same (author, request_id) with an implemented
	// operation gets once_unsupported's answer — never 409 duplicate_request_id.
	s, c, v = send(me, peer.ExecOptions{ExpiresAt: later, Once: true, RequestID: onceRID})
	ok, want = onceArm(s, c, v)
	r.row("once_unimplemented_no_record", ok && s != 409, fmt.Sprintf("%d %s (%s; never 409)", s, c, want))

	// once_false_is_absent (§3.2, §5.2): `once: false` is the same request as no `once`.
	s, c, v = send(me, peer.ExecOptions{ExpiresAt: later, Extra: []cbor.Pair{cbor.Entry("once", cbor.Bool(false))}})
	r.row("once_false_is_absent", s == 200 && v, fmt.Sprintf("%d %s (want 200)", s, c))

	// renew_once_no_author (§5.2 "the structure step covers every EXECUTE, the session's
	// own connect operations included"; §4.2b item 1; F124): 400 invalid_request.
	if e, err := peer.MakeEntity("system/protocol/execute", cbor.NewMap(
		cbor.Entry("request_id", cbor.Text(randomID("renew-once"))),
		cbor.Entry("uri", cbor.Text("system/protocol/connect")),
		cbor.Entry("operation", cbor.Text("renew")),
		cbor.Entry("params", peer.EmptyParams().ToCbor()),
		cbor.Entry("once", cbor.Bool(true)))); err == nil {
		env := peer.NewEnvelope(e)
		if resp, ok, _ := cc.SendWithin(env, 10*time.Second); ok {
			s, c := statusCode(resp)
			r.row("renew_once_no_author", s == 400 && c == "invalid_request" && cc.ResponseVerifies(resp, env.Name()), fmt.Sprintf("%d %s (want 400 invalid_request)", s, c))
		} else {
			r.row("renew_once_no_author", false, "no verified response")
		}
	} else {
		r.row("renew_once_no_author", false, err.Error())
	}

	// member_types_before_address (§5.2's order; §4.7's address table; F126): a mistyped
	// `audience` on a request whose path fails validate_absolute_path is 400
	// invalid_request — member types come first. address_gate_invalid_path is its
	// control: the same request well-typed is 400 invalid_path.
	for _, row := range []struct {
		name, want string
		audience   cbor.Value
	}{
		{"member_types_before_address", "invalid_request", cbor.Uint(1)},
		{"address_gate_invalid_path", "invalid_path", cbor.Text(responder)},
	} {
		e, err := peer.MakeEntity("system/protocol/execute", cbor.NewMap(
			cbor.Entry("request_id", cbor.Text(randomID("mt"))),
			cbor.Entry("uri", cbor.Text("/foo/system/tree")),
			cbor.Entry("operation", cbor.Text("get")),
			cbor.Entry("params", peer.EmptyParams().ToCbor()),
			cbor.Entry("audience", row.audience)))
		if err != nil {
			r.row(row.name, false, err.Error())
			continue
		}
		env := peer.NewEnvelope(e)
		if resp, ok, _ := cc.SendWithin(env, 10*time.Second); ok {
			s, c := statusCode(resp)
			r.row(row.name, s == 400 && c == row.want && cc.ResponseVerifies(resp, env.Name()), fmt.Sprintf("%d %s (want 400 %s)", s, c, row.want))
		} else {
			r.row(row.name, false, "no verified response")
		}
	}

	// response_not_answered / bad_response_not_answered (§3.3 "A response is never
	// answered"; §4.11; §6.5): a response this end writes is discarded at the responder
	// and nothing comes back; the session still serves.
	notAnswered := func(name string, payload []byte) {
		m := tp.mark()
		if err := cc.WriteRawFrame(payload); err != nil {
			r.row(name, false, "write: "+err.Error())
			return
		}
		time.Sleep(1500 * time.Millisecond)
		back := len(tp.since(m))
		renew := cc.ConnectEnvelope("renew")
		resp, ok, _ := cc.SendWithin(renew, 10*time.Second)
		alive := ok && cc.ResponseVerifies(resp, renew.Name())
		if alive {
			cc.AdoptDeliveredGrant(resp) // as row 3: rows 22–24 present the live token
		}
		// The control: the renew's own answer must reach the tap, or a tap that records
		// nothing would make "nothing came back" pass.
		live := len(tp.since(m)) > back
		r.row(name, back == 0 && alive && live, fmt.Sprintf("frames back=%d, session serves=%v, tap live=%v (want 0, true, true)", back, alive, live))
	}
	// Signed by this end over its root, answering a request_id the responder never sent.
	resp := peer.MakeResponse(randomID("unsolicited"), 200, peer.EmptyParams())
	respEnv := peer.NewEnvelope(resp, me.SignEntity(resp))
	if b, err := peer.FrameOfEnvelope(respEnv); err == nil {
		notAnswered("response_not_answered", b)
	} else {
		r.row("response_not_answered", false, err.Error())
	}
	bad := respEnv.ToCbor()
	bad.Map = append(bad.Map, cbor.Entry("extra", cbor.Uint(1)))
	if b, err := cbor.Encode(bad); err == nil {
		notAnswered("bad_response_not_answered", b)
	} else {
		r.row("bad_response_not_answered", false, err.Error())
	}

	// The receive boundary (§3.1, §1.8 item 1, §4.11): refused with a signed response
	// that carries NO `request`, read off the tap (the caller discards it, §3.3).
	// Each on a session of its own: after a boundary refusal with nothing admitted in
	// flight, the close is the responder's choice (§4.11), so no later row may depend on
	// the session surviving it.
	boundary := func(name string, edit func(inc *cbor.Value), wantCode string) {
		cc, err := peer.DialAddress(address, responder)
		if err == nil {
			err = cc.Handshake(me)
		}
		if err != nil {
			r.row(name, false, "own session: "+err.Error())
			return
		}
		defer cc.Abort()
		env := cc.BuildExecute(me, tree, "get", peer.EmptyParams(),
			peer.ExecOptions{ExpiresAt: later, Resource: target, HasResource: true, RequestID: randomID(name)})
		rid, _ := env.Root.Text("request_id")
		payload, err := encodeWith(env, edit)
		if err != nil {
			r.row(name, false, "encode: "+err.Error())
			return
		}
		m := tp.mark()
		if err := cc.WriteRawFrame(payload); err != nil {
			r.row(name, false, "write: "+err.Error())
			return
		}
		e, ok := tp.await(m, rid, 10*time.Second) // or the uncorrelated frame: request_id is a MAY (§4.11)
		if !ok {
			r.row(name, false, "no response (want a signed 400 "+wantCode+")")
			return
		}
		s, c := statusCode(e)
		_, named := e.Root.Field("request")
		r.row(name, s == 400 && c == wantCode && !named && cc.ResponseSignedByPeer(e),
			fmt.Sprintf("%d %s request=%v signed=%v (want 400 %s, no request, signed)", s, c, named, cc.ResponseSignedByPeer(e), wantCode))
	}
	stray, _ := peer.MakeEntity("test/stray", cbor.NewMap(cbor.Entry("n", cbor.Uint(1))))
	// unreferenced_miskeyed_entry (§1.8 item 1, §5.2a, SA-PY-95): an entry nothing
	// references, under a key that is not its hash.
	boundary("unreferenced_miskeyed_entry", func(inc *cbor.Value) {
		k := append([]byte(nil), stray.Hash...)
		k[len(k)-1] ^= 0xff
		inc.Map = append(inc.Map, cbor.Pair{Key: cbor.Bytes(k), Val: stray.ToCbor()})
	}, "hash_mismatch")
	// included_unsupported_format (§4.11's row; §1.2): a key under a format code the
	// responder does not run (0x7f, reserved).
	boundary("included_unsupported_format", func(inc *cbor.Value) {
		k := append([]byte{0x7f}, make([]byte, 32)...)
		inc.Map = append(inc.Map, cbor.Pair{Key: cbor.Bytes(k), Val: stray.ToCbor()})
	}, "unsupported_content_hash_format")
	// included_empty (§3.1: an `included` with no entries is a wrapper that is not
	// closed; §4.11): 400 invalid_request, no request.
	boundary("included_empty", func(inc *cbor.Value) { inc.Map = nil }, "invalid_request")

	fmt.Printf("check: done %d pass, %d fail\n", r.pass, r.fail)
	if r.fail > 0 {
		return 1
	}
	return 0
}
