package main

// SPIKE plain §6.2 — what signing every response costs (K-26-3). One session, `c`
// requests in flight on it, `n` requests in all, each a fully signed authored EXECUTE
// as a real caller sends it. The cost under test is §3a: the responder's signature
// (server -sign-responses) and the caller's verification (-verify-responses). The
// request's own signature is paid in every cell.

import (
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/entity-core/entity-core-protocol-go/peer"
)

func runBench(address, op string, n, c int) int {
	fail := func(why string) int { fmt.Printf("bench: FAIL %s\n", why); return 1 }
	if c < 1 || n < c {
		return fail("need n >= c >= 1")
	}
	me, err := freshIdentity()
	if err != nil {
		return fail(err.Error())
	}
	cc, err := peer.DialProbe(address)
	if err != nil {
		return fail("dial: " + err.Error())
	}
	if err := cc.Handshake(me); err != nil {
		cc.Abort()
		return fail("handshake: " + err.Error())
	}
	defer cc.CloseAndWait(10 * time.Second)
	uri := "/" + cc.RemotePeerID() + "/system/tree"
	var target string
	switch op {
	case "get":
		target = "system/handler/system/tree" // one small entity
	case "list":
		target = "bench/" // the server's -bench-seed directory
	default:
		return fail("op must be get or list")
	}
	o := peer.ExecOptions{Resource: peer.ResourceTarget(target), HasResource: true}
	one := func() (time.Duration, bool) {
		start := time.Now()
		env := cc.BuildExecute(me, uri, "get", peer.EmptyParams(), o)
		r, ok, _ := cc.SendWithin(env, 30*time.Second)
		return time.Since(start), ok && peer.ResponseStatus(r) == 200
	}
	// Warm up, confirm the op is served, and read whether the server signs (§3a).
	probe := cc.BuildExecute(me, uri, "get", peer.EmptyParams(), o)
	pr, ok, _ := cc.SendWithin(probe, 30*time.Second)
	if !ok || peer.ResponseStatus(pr) != 200 {
		return fail("probe request not answered 200 (is the server seeded / open?)")
	}
	signed := cc.ResponseVerifies(pr, probe.Root.Hash)
	entries := uint64(1)
	if res, ok := peer.ResponseResult(pr); ok && op == "list" {
		entries, _ = res.Uint("count")
	}
	for i := 0; i < 50; i++ {
		if _, ok := one(); !ok {
			return fail("warm-up request not answered 200")
		}
	}
	lat := make([]time.Duration, n)
	var next atomic.Int64
	var bad atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < c; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := next.Add(1) - 1
				if i >= int64(n) {
					return
				}
				d, ok := one()
				lat[i] = d
				if !ok {
					bad.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	el := time.Since(start)
	if bad.Load() > 0 {
		return fail(fmt.Sprintf("%d of %d requests not answered 200", bad.Load(), n))
	}
	sort.Slice(lat, func(a, b int) bool { return lat[a] < lat[b] })
	pct := func(p float64) int64 { return lat[int(p*float64(n-1))].Microseconds() }
	yn := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	fmt.Printf("bench: channel=%s op=%s n=%d c=%d rps=%.0f p50_us=%d p99_us=%d signed=%s verified=%s entries=%d bytes=%d\n",
		cc.Channel(), op, n, c, float64(n)/el.Seconds(), pct(0.50), pct(0.99), yn(signed), yn(peer.VerifyResponses), entries, frameLen(pr))
	return 0
}

func frameLen(env peer.Envelope) int {
	b, err := peer.FrameOfEnvelope(env)
	if err != nil {
		return -1
	}
	return len(b)
}
