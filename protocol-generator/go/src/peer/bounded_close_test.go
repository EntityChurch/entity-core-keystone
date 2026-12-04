package peer

// R-j of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — §4.11 (0.8.2.29; CONFORMANCE-MATRIX
// fn ¹⁴(d)): "where the close is a choice, it is bounded by what it costs" — with an
// admitted request in flight, an OVERSIZE refusal MUST NOT close the connection.
// Driven on a live loopback connection. Each test names its PLANT.
//
// Not driven here: the TRUNCATED arm, which is unchanged and still always closes —
// provoking it needs a half-closed socket, which closes the connection anyway.

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

type slowHandler struct {
	started chan struct{}
	release chan struct{}
	once    *sync.Once
}

func (h slowHandler) handleOp(op string, ctx *dispatchCtx) outcome {
	h.once.Do(func() { close(h.started) })
	<-h.release
	return okOutcome(mustEntity("primitive/any", cbor.NewMap(cbor.Entry("slow", cbor.Bool(true)))))
}

func installSlow(f rdFixture) slowHandler {
	h := slowHandler{started: make(chan struct{}), release: make(chan struct{}), once: &sync.Once{}}
	f.p.handlers["app/slow"] = h
	f.p.bootstrapHandlerEntities(bootstrapSpec{pattern: "app/slow", name: "slow", ops: []opSpec{{"wait", "", ""}}})
	return h
}

// Write an oversize frame inside the client's session: the prefix, then the body,
// each sealed as DATA (§4.0: the DATA body is bytes of the §1.6 frame stream).
func sendOversize(t *testing.T, f rdFixture, withBody bool) {
	t.Helper()
	n := uint32(MaxFrame + 1)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], n)
	if err := f.cc.io.sc.WriteData(hdr[:]); err != nil {
		t.Fatalf("write prefix: %v", err)
	}
	if withBody {
		chunk := make([]byte, 1<<20)
		for left := int(n); left > 0; left -= len(chunk) {
			if left < len(chunk) {
				chunk = chunk[:left]
			}
			if err := f.cc.io.sc.WriteData(chunk); err != nil {
				t.Fatalf("write body: %v", err)
			}
		}
	}
}

type execResult struct {
	status uint64
	ok     bool
}

func executeAsync(f rdFixture, rel, op string) chan execResult {
	ch := make(chan execResult, 1)
	go func() {
		env, ok := f.cc.Execute(f.me, "/"+f.p.localPeer+"/"+rel, op, mustEntity("primitive/any", emptyMap()))
		ch <- execResult{status: ResponseStatus(env), ok: ok}
	}()
	return ch
}

func await(t *testing.T, ch chan execResult, what string) execResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: no outcome within 10s", what)
	}
	return execResult{}
}

// An oversize frame arriving WHILE a request is in flight: the in-flight request
// still gets its response, and the connection keeps serving.
// PLANT: restore the unconditional close after the 413 (drop the drain arm).
func TestRjOversizeWithRequestInFlightDoesNotClose(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	slow := installSlow(f)
	pending := executeAsync(f, "app/slow", "wait")
	select {
	case <-slow.started:
	case <-time.After(10 * time.Second):
		t.Fatal("precondition: the slow request never reached its handler")
	}
	sendOversize(t, f, true)
	close(slow.release)
	if r := await(t, pending, "in-flight request"); !r.ok || r.status != 200 {
		t.Fatalf("the in-flight request lost its response (ok=%v status=%d) — the oversize refusal closed the connection", r.ok, r.status)
	}
	if r := await(t, executeAsync(f, "system/validate/echo", "echo"), "follow-up"); !r.ok || r.status != 200 {
		t.Fatalf("connection did not keep serving after the drained refusal (ok=%v status=%d)", r.ok, r.status)
	}
}

// Antecedent: with NOTHING in flight the close is a choice, and this peer takes it —
// by §4.0 *Close*: a later request is not admitted (503 session_closing, or the
// session already gone).
// PLANT: always drain-and-continue (the counter is then dead code).
func TestRjOversizeOnIdleConnectionCloses(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	sendOversize(t, f, false)
	time.Sleep(200 * time.Millisecond)
	if r := await(t, executeAsync(f, "system/validate/echo", "echo"), "after idle oversize"); r.ok && r.status != 503 {
		t.Fatalf("idle session stayed open after an oversize prefix (status %d)", r.status)
	}
}
