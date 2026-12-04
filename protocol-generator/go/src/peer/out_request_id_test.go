package peer

// §6.11(b): concurrent outbound sub-dispatches on one connection never share a
// request_id. PLANT C1: put back `outCounter++` and a separate read (with a plain int
// field). Under GOMAXPROCS>1 that loses and duplicates increments; the plant is
// caught probabilistically, see the commit.

import (
	"sync"
	"testing"
)

func TestOutRequestIDsAreDistinctUnderConcurrency(t *testing.T) {
	c := &conn{}
	const goroutines, each = 64, 500
	var mu sync.Mutex
	seen := make(map[string]bool, goroutines*each)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]string, 0, each)
			for i := 0; i < each; i++ {
				local = append(local, c.nextOutRequestID())
			}
			mu.Lock()
			for _, id := range local {
				seen[id] = true
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(seen) != goroutines*each {
		t.Fatalf("%d distinct request_ids from %d allocations — two concurrent calls shared one", len(seen), goroutines*each)
	}
}

// The same property on the DIALER (ClientConnection.Execute, which the smoke's
// 8-way demux calls concurrently). F92 fixed the peer's own allocator and left this
// one a plain `reqCounter++`: a duplicated id replaced the first caller's pending
// channel and that Execute waited forever — run-s3 hung roughly once in 300 runs at
// the pre-sweep tip. PLANT C2: put back the plain int and `++` (probabilistic, as C1).
func TestClientRequestIDsAreDistinctUnderConcurrency(t *testing.T) {
	cc := &ClientConnection{}
	const goroutines, each = 64, 500
	var mu sync.Mutex
	seen := make(map[string]bool, goroutines*each)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]string, 0, each)
			for i := 0; i < each; i++ {
				local = append(local, cc.nextRequestID())
			}
			mu.Lock()
			for _, id := range local {
				seen[id] = true
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(seen) != goroutines*each {
		t.Fatalf("%d distinct request_ids from %d allocations — two concurrent Executes shared one", len(seen), goroutines*each)
	}
}

// F108 (carried DRAFT 4 §4.2a): a resend is a new request, so ids never repeat across
// connections. Both allocators were counters that restarted with each connection: the
// first request on every connection was req-1 (client) or out-1 (peer outbound), and a
// resend after a reconnect was byte-identical over ecs and tls13. PLANT C3: put back
// either counter.
func TestResendOnANewConnectionIsANewRequestID(t *testing.T) {
	if a, b := (&ClientConnection{}).nextRequestID(), (&ClientConnection{}).nextRequestID(); a == b {
		t.Errorf("client: two connections' first request_id is %q both times", a)
	}
	if a, b := (&conn{}).nextOutRequestID(), (&conn{}).nextOutRequestID(); a == b {
		t.Errorf("peer outbound: two connections' first request_id is %q both times", a)
	}
}
