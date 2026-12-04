package main

// SPIKE plain — the client modes of the spike file
// (SPIKE-2026-10-15-plain-and-signed-responses-what-the-spike-builds §5): -check runs
// the layer A/S and draft rows against a responder over the binding its address names,
// one line per row.

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"sync"
	"time"

	"github.com/entity-core/entity-core-protocol-go/peer"
)

func freshIdentity() (peer.Identity, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return peer.Identity{}, err
	}
	return peer.MakeIdentity(seed)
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

	// k1k2_responder_proof
	proof, helloHash := cc.ResponderProof()
	pch, _ := proof.Text("channel")
	decl, _ := proof.Bytes("declarations")
	r.row("k1k2_responder_proof", pch == ch && bytes.Equal(decl, helloHash),
		fmt.Sprintf("channel=%q declarations=hello:%v", pch, bytes.Equal(decl, helloHash)))

	// authenticate_response_signed
	areq, aresp := cc.AuthenticateExchange()
	r.row("authenticate_response_signed", cc.ResponseVerifies(aresp, areq), "")

	// renew_response_signed
	renew := cc.ConnectEnvelope("renew")
	if resp, ok, _ := cc.SendWithin(renew, 10*time.Second); ok {
		s, _ := statusCode(resp)
		r.row("renew_response_signed", s == 200 && cc.ResponseVerifies(resp, renew.Root.Hash), fmt.Sprintf("status=%d", s))
	} else {
		r.row("renew_response_signed", false, "no verified response")
	}

	tree := "/" + responder + "/system/tree"
	target := peer.ResourceTarget("system/type/system/peer")
	send := func(by peer.Identity, o peer.ExecOptions) (uint64, string, bool) {
		o.Resource, o.HasResource = target, true
		env := cc.BuildExecute(by, tree, "get", peer.EmptyParams(), o)
		resp, ok, _ := cc.SendWithin(env, 10*time.Second)
		if !ok {
			return 0, "no verified response", false
		}
		s, c := statusCode(resp)
		return s, c, cc.ResponseVerifies(resp, env.Root.Hash)
	}
	now := uint64(time.Now().UnixMilli())
	later := now + 60000
	past := now - 10*30000 - 60000

	s, c, v := send(me, peer.ExecOptions{ExpiresAt: peer.NoExpiry})
	if secure {
		r.row("own_no_expiry", s != 400 && s != 0 && v, fmt.Sprintf("%s: %d %s (want not 400)", ch, s, c))
	} else {
		r.row("own_no_expiry", s == 400 && c == "invalid_request" && v, fmt.Sprintf("%s: %d %s (want 400 invalid_request)", ch, s, c))
	}
	s, c, v = send(me, peer.ExecOptions{ExpiresAt: later})
	r.row("own_with_expiry", s == 200 && v, fmt.Sprintf("%d %s signed=%v", s, c, v))
	s, c, v = send(me, peer.ExecOptions{ExpiresAt: past})
	r.row("expired", s == 403 && c == "request_expired" && v, fmt.Sprintf("%d %s", s, c))
	s, c, v = send(me, peer.ExecOptions{ExpiresAt: peer.NoExpiry, Once: true})
	r.row("once_no_expiry", s == 400 && c == "invalid_request" && v, fmt.Sprintf("%d %s", s, c))
	// K-27-1 (arch -15-b §5): the row's arm is the hello's. A responder that declares
	// once_max_ms offers `once`, and a 60 s expires_at past its longest lifetime is 400;
	// one that does not declares no `once` and refuses it 501, never executing it.
	s, c, v = send(me, peer.ExecOptions{ExpiresAt: later, Once: true})
	if max, ok := cc.RemoteOnceMaxMs(); ok && max < 60000 {
		r.row("once_unsupported", s == 400 && c == "invalid_request" && v, fmt.Sprintf("%d %s (once_max_ms %d < 60000: want 400 invalid_request)", s, c, max))
	} else if ok {
		r.row("once_unsupported", s == 200 && v, fmt.Sprintf("%d %s (once_max_ms %d: want 200, executed once)", s, c, max))
	} else {
		r.row("once_unsupported", s == 501 && c == "once_unsupported" && v, fmt.Sprintf("%d %s (no once_max_ms: want 501 once_unsupported)", s, c))
	}

	// A second identity B takes its own grant on its own session, and closes.
	b, _ := freshIdentity()
	ccB, err := peer.DialAddress(address, responder)
	if err == nil {
		err = ccB.Handshake(b)
	}
	if err != nil {
		for _, n := range []string{"carried_runs", "carried_no_expiry", "carried_carrier_grant", "two_authors_one_request_id"} {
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
		s, c, v = send(b, peer.ExecOptions{ExpiresAt: later, Capability: &carrierTok, CapabilityChain: carrierChain})
		r.row("carried_carrier_grant", s == 403 && v, fmt.Sprintf("%d %s", s, c))

		var wg sync.WaitGroup
		got := make([]string, 2)
		for i, by := range []peer.Identity{me, b} {
			o := peer.ExecOptions{ExpiresAt: later, RequestID: "same-id", Resource: target, HasResource: true}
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
				got[i] = fmt.Sprintf("%d/own=%v", s, cc.ResponseVerifies(resp, env.Root.Hash))
			}(i, env)
		}
		wg.Wait()
		r.row("two_authors_one_request_id", got[0] == "200/own=true" && got[1] == "200/own=true", fmt.Sprintf("A=%s B=%s", got[0], got[1]))
	}
	fmt.Printf("check: done %d pass, %d fail\n", r.pass, r.fail)
	if r.fail > 0 {
		return 1
	}
	return 0
}
