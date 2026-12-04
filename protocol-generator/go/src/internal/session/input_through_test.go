package session

// PROPOSAL-POST-0.8.3.42-A P4 at the channel layer: a responder's reads run up to one
// transport message past the §4.10 (g) bound once the exchange is done (PipelineSlack),
// and InputThrough counts the input through the END of the transport message carrying
// the last frame-stream byte delivered (ecs: its tag; tls13: its record's inner type,
// padding and tag) less that message's bytes not yet delivered — the exchange included
// (DRAFT 5, K-02b-2). Until the decision a responder reads nothing past that message
// (DRAFT 5, K-02b-3). The peer judges (g) on it at the end of the first frame
// (peer/p4_pipelined_bound_test.go drives that over the wire).
//
// PLANTS (each must redden a named test):
//   H1 put the read-ahead back (ecs/plain: a bufio under the counter from the first byte;
//      tls13: no record cap in limitConn)
//        → TestP4HoldsNothingPastTheCarryingMessage
//   H2 count to the delivered byte again (DRAFT 3's InputThrough)
//        → TestP4InputThroughCountsToTheMessageEnd

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

const p4Limit = 64 * 1024

// p4Pair is (initiator, responder) on the named binding, the responder bounded as the
// listener bounds it.
func p4Pair(t *testing.T, ch string) (Channel, Channel) {
	t.Helper()
	ini, res, _ := p4PairCounted(t, ch)
	return ini, res
}

// readCounter counts the bytes the responder takes off its socket.
type readCounter struct {
	net.Conn
	n atomic.Int64
}

func (r *readCounter) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.n.Add(int64(n))
	return n, err
}

// p4PairCounted is p4Pair with the responder's socket reads counted.
func p4PairCounted(t *testing.T, ch string) (Channel, Channel, *readCounter) {
	t.Helper()
	a, raw := pair(t)
	b := &readCounter{Conn: raw}
	_ = a.SetDeadline(time.Now().Add(10 * time.Second))
	_ = b.SetDeadline(time.Now().Add(10 * time.Second))
	type res struct {
		c   Channel
		err error
	}
	got := make(chan res, 1)
	go func() {
		var c Channel
		var err error
		switch ch {
		case ChannelTLS13:
			c, err = AcceptTLS13(b, tlsCert(t), p4Limit)
		case ChannelPlain:
			c, err = AcceptPlain(b, p4Limit)
		default:
			c, err = Accept(b, p4Limit)
		}
		got <- res{c, err}
	}()
	var ini Channel
	var err error
	switch ch {
	case ChannelTLS13:
		ini, err = InitiateTLS13(a, -1)
	case ChannelPlain:
		ini, err = InitiatePlain(a, -1)
	default:
		ini, err = Initiate(a, -1)
	}
	if err != nil {
		t.Fatal("initiate:", err)
	}
	r := <-got
	if r.err != nil {
		t.Fatal("accept:", r.err)
	}
	return ini, r.c, b
}

// InputThrough is the exchange, then the transport message carrying the delivered byte
// through its end, less that message's bytes not yet delivered: ecs counts the message's
// 16-byte tag, tls13 the record's inner content type and tag, plain has no trailer. A
// byte later in the stream is counted at least at its plaintext offset and never past
// what was read. Inverted in place (DRAFT 5, K-02b-2), not added: at DRAFT 3 it was
// TestP4InputThroughCountsToTheDeliveredByte and wanted x0+3+10 on ecs and x0+5+3+10 on
// tls13.
func TestP4InputThroughCountsToTheMessageEnd(t *testing.T) {
	for _, ch := range []string{ChannelECS, ChannelPlain, ChannelTLS13} {
		t.Run(ch, func(t *testing.T) {
			ini, res := p4Pair(t, ch)
			x0 := res.InputThrough()
			if x0 <= 0 {
				t.Fatalf("before any message: %d, want the exchange's bytes", x0)
			}
			body := bytes.Repeat([]byte{0x5a}, 60000)
			go ini.WriteData(append(append([]byte(nil), body...), body...))
			buf := make([]byte, 10)
			if _, err := io.ReadFull(res, buf); err != nil {
				t.Fatal(err)
			}
			first := res.InputThrough()
			want := map[string]int64{
				ChannelECS:   x0 + 3 + 10 + 16,     // len16 ‖ type ‖ 10 delivered ‖ the tag
				ChannelPlain: x0 + 3 + 10,          // len16 ‖ type ‖ 10 delivered
				ChannelTLS13: x0 + 5 + 3 + 10 + 17, // record header ‖ len16 ‖ type ‖ 10 ‖ inner type + tag
			}[ch]
			if first != want {
				t.Fatalf("10 bytes in: %d, want %d", first, want)
			}
			rest := make([]byte, 60000-10)
			if _, err := io.ReadFull(res, rest); err != nil {
				t.Fatal(err)
			}
			at := res.InputThrough()
			if at < x0+3+60000 {
				t.Fatalf("60000 bytes in: %d, below the bytes delivered", at)
			}
			if ch == ChannelECS && at != x0+3+60000+16 {
				t.Fatalf("60000 bytes in: %d, want %d", at, x0+3+60000+16)
			}
			if ch == ChannelPlain && at != x0+3+60000 {
				t.Fatalf("60000 bytes in: %d, want %d", at, x0+3+60000)
			}
			if tc, ok := res.(*TLSConn); ok && at > tc.lc.n {
				t.Fatalf("60000 bytes in: %d, past the %d read", at, tc.lc.n)
			}
		})
	}
}

// K-02b-3: until the first frame is decided a responder holds no input past the
// transport message (tls13: the record) carrying the byte it has delivered — whatever is
// already waiting on its socket. Three messages are written and left to arrive; the
// responder reads the first one's 100 body bytes; the bytes taken off the socket must be
// the exchange and that one message, exactly. Then an in-TLS message spanning several
// records: reading its first bytes takes ONE record off the socket, not the message.
func TestP4HoldsNothingPastTheCarryingMessage(t *testing.T) {
	for _, ch := range []string{ChannelECS, ChannelPlain, ChannelTLS13} {
		t.Run(ch, func(t *testing.T) {
			ini, res, rc := p4PairCounted(t, ch)
			x0 := rc.n.Load()
			if res.InputThrough() != x0 {
				t.Fatalf("after the exchange: counted %d, read %d", res.InputThrough(), x0)
			}
			for _, n := range []int{100, 3000, 20000} {
				if err := ini.WriteData(bytes.Repeat([]byte{0x5a}, n)); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(150 * time.Millisecond) // all of it is on the responder's socket
			if _, err := io.ReadFull(res, make([]byte, 100)); err != nil {
				t.Fatal(err)
			}
			msg := map[string]int64{
				ChannelECS:   2 + 1 + 100 + 16,     // len16 ‖ AEAD(type ‖ body) ‖ tag
				ChannelPlain: 2 + 1 + 100,          // len16 ‖ type ‖ body
				ChannelTLS13: 5 + 2 + 1 + 100 + 17, // one record: header ‖ M ‖ inner type ‖ tag
			}[ch]
			if got := rc.n.Load() - x0; got != msg {
				t.Fatalf("100 body bytes delivered: %d bytes taken off the socket, want the carrying message's %d and nothing past it", got, msg)
			}
			if got := res.InputThrough(); got != x0+msg {
				t.Fatalf("100 body bytes delivered: counted %d, want %d", got, x0+msg)
			}
			if ch != ChannelTLS13 {
				return
			}
			// the rest of the stream is read as it is needed; then one 60,000-byte in-TLS
			// message, which crypto/tls splits into records of at most 16 KiB of plaintext
			if _, err := io.ReadFull(res, make([]byte, 23000)); err != nil {
				t.Fatal(err)
			}
			if err := ini.WriteData(bytes.Repeat([]byte{0x5a}, 60000)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(150 * time.Millisecond)
			before := rc.n.Load()
			if _, err := io.ReadFull(res, make([]byte, 10)); err != nil {
				t.Fatal(err)
			}
			if got := rc.n.Load() - before; got > 5+16384+256 {
				t.Fatalf("10 bytes of a 60,000-byte message: %d bytes taken off the socket, more than its first record", got)
			}
			if got, want := res.InputThrough(), before+5+3+10+17; got != want {
				t.Fatalf("10 bytes of a 60,000-byte message: counted %d, want %d", got, want)
			}
		})
	}
}

// After the exchange a responder reads a whole transport message that crosses the bound
// (the one carrying an `authenticate`'s tail), and no further than PipelineSlack past it.
func TestP4ReadsRunOneMessagePastTheBound(t *testing.T) {
	for _, ch := range []string{ChannelECS, ChannelPlain, ChannelTLS13} {
		t.Run(ch, func(t *testing.T) {
			ini, res := p4Pair(t, ch)
			go ini.WriteData(bytes.Repeat([]byte{0x5a}, 4*p4Limit))
			got, err := io.ReadFull(res, make([]byte, 4*p4Limit))
			if res.InputThrough() <= p4Limit {
				t.Fatalf("read %d bytes (input %d) before %v, want the message crossing the bound read whole", got, res.InputThrough(), err)
			}
			if !errors.Is(err, ErrBound) || res.InputThrough() > p4Limit+PipelineSlack {
				t.Fatalf("read %d bytes (input %d), then %v: want ErrBound within %d", got, res.InputThrough(), err, p4Limit+PipelineSlack)
			}
		})
	}
}
