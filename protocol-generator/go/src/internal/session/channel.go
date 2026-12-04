package session

import (
	"net"
	"strings"
)

// The channel as a contract with registered bindings (core §4.0, the contract; §4.0a,
// the registry; core 0.8.3.27): ecs (ENTITY-CHANNEL-ECS), tls13 (ENTITY-CHANNEL-TLS13)
// and plain (ENTITY-CHANNEL-PLAIN). Layers A and S (the session proof, authenticate, the frame stream, close)
// read a Channel and nothing else: the binding value, the frame stream in DATA bodies,
// and CLOSE. Which binding a connection runs is named by the address, never by bytes.

// The registered binding names: the value of session-proof's `channel` (K-1).
const (
	ChannelECS   = "ecs"
	ChannelTLS13 = "tls13"
)

// Channel is an established secure channel carrying the §1.6 frame stream.
type Channel interface {
	// ChannelName is the binding this channel runs: ChannelECS or ChannelTLS13.
	ChannelName() string
	// Binding is the binding value (C-3), the only value layer A reads.
	Binding() []byte
	// Suite names what the binding negotiated inside itself (ecs: the suite name;
	// tls13: the TLS 1.3 cipher suite).
	Suite() string
	// Raw is the underlying transport.
	Raw() net.Conn
	// Read is the frame stream: DATA bodies concatenated in order. ErrPeerClosed on a
	// CLOSE at a frame boundary, ErrFailed on a malformed message, ErrTruncated when the
	// transport ends without a received CLOSE.
	Read(p []byte) (int, error)
	// BeginFrame marks the next byte read as the start of a §1.6 frame.
	BeginFrame()
	// WriteData writes b as DATA messages, atomically and in the channel's order.
	WriteData(b []byte) error
	// SendClose writes CLOSE; nothing more may be written after it.
	SendClose() error
	// SentClose reports whether this end has sent CLOSE.
	SentClose() bool
	// Established lifts the §4.10 (g) pre-establishment byte bound.
	Established()
	// InputThrough is §4.10 (g)'s count at the frame stream's read position: every byte
	// of the session's input from its first, the binding's exchange included, through the
	// END of the transport message (tls13: the TLS record) carrying the last frame-stream
	// byte Read has delivered, its framing and tag included, less that message's bytes
	// not yet delivered — at the end of the first frame, the later frames' bytes
	// (PROPOSAL-POST-0.8.3.42-A DRAFT 5, K-02b-2). A bounded responder reads nothing past
	// that message (K-02b-3). The responder reads it at the end of its first frame. The
	// reading goroutine only. BEFORE (until 2026-12-02, DRAFT 3): through the delivered
	// byte, the message's trailer uncounted.
	InputThrough() int64
	// Close ends the transport (and wipes keys). On tls13 it sends close_notify only
	// when CLOSE has been both sent and received.
	Close() error
}

// ChannelName is this binding's name, "ecs".
func (c *Conn) ChannelName() string { return ChannelECS }

var _ Channel = (*Conn)(nil)

// ParseAddress splits a dial address into the binding it names and host:port. Core
// §4.0a: "a textual form a tool accepts, such as `tls13://host:port`, is that tool's
// convention and not the protocol's" — this is ours: "tls13://host:port" → tls13;
// "plain://host:port" → plain;
// "ecs://host:port" or a bare "host:port" → ecs. Any other scheme is refused, never
// defaulted, and a dial that fails on one binding is never retried on another.
func ParseAddress(addr string) (channel, hostport string, ok bool) {
	if i := strings.Index(addr, "://"); i >= 0 {
		switch addr[:i] {
		case ChannelTLS13:
			channel = ChannelTLS13
		case ChannelECS:
			channel = ChannelECS
		case ChannelPlain:
			channel = ChannelPlain
		default:
			return "", "", false
		}
		hostport = addr[i+3:]
	} else {
		channel, hostport = ChannelECS, addr
	}
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		return "", "", false
	}
	return channel, hostport, true
}
