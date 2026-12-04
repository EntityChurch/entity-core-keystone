package session

import (
	"net"
	"strings"
)

// The secure channel as a contract with registered bindings (SPIKE, post-0.8.3.26
// proposal "the session is a core contract and the secure channel under it is a
// binding", DRAFT 1 §3–§4; spike file SPIKE-2026-10-13-tls13-binding-what-the-spike-
// builds). Layers A and S (the session proof, authenticate, the frame stream, close)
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
	// Close ends the transport (and wipes keys). On tls13 it sends close_notify only
	// when CLOSE has been both sent and received.
	Close() error
}

// ChannelName is this binding's name, "ecs".
func (c *Conn) ChannelName() string { return ChannelECS }

var _ Channel = (*Conn)(nil)

// ParseAddress splits a dial address into the binding it names and host:port (spike
// §4): "tls13://host:port" → tls13; "plain://host:port" → plain (SPIKE plain §2);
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
