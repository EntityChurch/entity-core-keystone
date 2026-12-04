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
