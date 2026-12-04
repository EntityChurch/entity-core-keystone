// Package session is the channel layer under ENTITY-CORE-PROTOCOL §4.0 (the channel
// contract) and §4.0a (the registry, core 0.8.3.27). This file is the `ecs` binding
// (ENTITY-CHANNEL-ECS 1.0): the key exchange under
// Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256 (§2) and the transport messages that
// follow it (§3). tls13.go is ENTITY-CHANNEL-TLS13 1.0, plain.go ENTITY-CHANNEL-PLAIN 1.0.
//
// The cryptography is the codec C-ABI's session surface (entitycore_session_draft.h,
// ENTITY-CODEC-C-ABI-V1.md §4.7), compiled in place from the C implementation over
// libsodium and linked statically: Go 1.25's standard library has no public
// ChaCha20-Poly1305 and no seeded ML-KEM encapsulation, so a native suite could not
// replay the known-answer corpus from the responder's side. This file is the cgo
// boundary; flights.go and conn.go are the protocol around it, in Go.
package session

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../../ffi-generator/c-abi/spec -O2
#cgo LDFLAGS: -l:libsodium.a
#include <stdlib.h>
#include "entitycore_codec.h"
#include "entitycore_session_draft.h"
*/
import "C"

import (
	"errors"
	"runtime"
	"sync"
	"unsafe"
)

// Role is the handshake role (ENTITY-CHANNEL-ECS §2).
type Role int32

const (
	Initiator Role = C.EC_SESSION_INITIATOR
	Responder Role = C.EC_SESSION_RESPONDER
)

// Transport message types (core §4.0 *Transport messages*): plaintext = type ‖ body.
const (
	TypeData  byte = C.EC_SESSION_DATA
	TypeClose byte = C.EC_SESSION_CLOSE
)

// Suite and the fixed lengths of ENTITY-CHANNEL-ECS §2 (*The suite*, *Lengths*).
const (
	Suite   = C.EC_SESSION_SUITE
	M1Len   = C.EC_SESSION_M1_LEN // 32 + 1,184
	M2Len   = C.EC_SESSION_M2_LEN // 32 + 1,088 + 16 + 16
	HashLen = C.EC_SESSION_HASH_LEN
	MinCT   = C.EC_SESSION_MIN_CT // the type byte and the tag
	MaxCT   = C.EC_SESSION_MAX_CT
	TagLen  = C.EC_SESSION_TAG_LEN
	// MaxBody is the largest body one transport message carries (65,535 − 17).
	MaxBody = MaxCT - MinCT
)

// ErrFailed is any handshake or transport failure: the session is dead and the caller
// ends it with no byte sent (§4.0 "ends the session with no byte sent").
var ErrFailed = errors.New("session: failed")

// errBadArg is a misuse of the C surface (wrong state, oversize body) — a programming
// error on our side, not a wire event; it is surfaced as ErrFailed by callers.
var errBadArg = errors.New("session: invalid argument")

func rc(code C.int32_t) error {
	switch code {
	case C.EC_OK:
		return nil
	case C.EC_SESSION_FAILED:
		return ErrFailed
	default:
		return errBadArg
	}
}

func ptr(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// Noise is one handshake-and-cipher state (an ec_session_t). Every call into it is
// serialized by mu: the C object holds both directions and wipes itself whole on any
// failure, so a seal and an open must never run on it at once.
type Noise struct {
	mu sync.Mutex
	s  *C.ec_session_t
}

func wrap(s *C.ec_session_t) *Noise {
	n := &Noise{s: s}
	runtime.SetFinalizer(n, (*Noise).Free)
	return n
}

// NewNoise starts a handshake in role with prologue P (ENTITY-CHANNEL-ECS §2: "entity-core-session/1" ‖
// offer, then ‖ k after a retry). Ephemerals are fresh from the OS CSPRNG on every call.
func NewNoise(role Role, prologue []byte) (*Noise, error) {
	var s *C.ec_session_t
	if err := rc(C.ec_session_new(C.int32_t(role), ptr(prologue), C.size_t(len(prologue)), &s)); err != nil {
		return nil, err
	}
	return wrap(s), nil
}

// Free releases and wipes the state. Idempotent.
func (n *Noise) Free() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.s != nil {
		C.ec_session_free(n.s)
		n.s = nil
	}
}

func (n *Noise) live() bool { return n.s != nil }

// WriteHandshake produces this role's next handshake message (M1 or M2).
func (n *Noise) WriteHandshake() ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.live() {
		return nil, ErrFailed
	}
	out := make([]byte, M1Len) // the larger of the two
	var l C.size_t
	if err := rc(C.ec_session_write_handshake(n.s, ptr(out), C.size_t(len(out)), &l)); err != nil {
		return nil, err
	}
	return out[:l], nil
}

// ReadHandshake consumes the peer's handshake message; any failure kills the session.
func (n *Noise) ReadHandshake(m []byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.live() {
		return ErrFailed
	}
	return rc(C.ec_session_read_handshake(n.s, ptr(m), C.size_t(len(m))))
}

// Established reports whether Split() has run.
func (n *Noise) Established() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.live() && C.ec_session_is_established(n.s) == 1
}

// HandshakeHash is the running h; once established it is the session's binding value
// (ENTITY-CHANNEL-ECS §2 *Keys*; core §4.0 C-0, C-3).
func (n *Noise) HandshakeHash() ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.live() {
		return nil, ErrFailed
	}
	out := make([]byte, HashLen)
	if err := rc(C.ec_session_handshake_hash(n.s, ptr(out))); err != nil {
		return nil, err
	}
	return out, nil
}

// Seal encrypts one transport message: the result is len16 ‖ ciphertext (ENTITY-CHANNEL-ECS §3).
// Sealing at nonce 2⁶⁴ − 1 fails and kills the session.
func (n *Noise) Seal(typ byte, body []byte) ([]byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.live() {
		return nil, ErrFailed
	}
	if len(body) > MaxBody {
		return nil, errBadArg
	}
	out := make([]byte, 2+1+len(body)+TagLen)
	var l C.size_t
	if err := rc(C.ec_session_seal(n.s, C.uint8_t(typ), ptr(body), C.size_t(len(body)), ptr(out), C.size_t(len(out)), &l)); err != nil {
		return nil, err
	}
	return out[:l], nil
}

// Open decrypts one transport message's ciphertext (without its len16). A tag failure,
// an unknown type, a CLOSE with a body, anything after a CLOSE in that direction, a
// length outside 17..65,535 and nonce 2⁶⁴ − 1 are all ErrFailed: the session is dead.
func (n *Noise) Open(ct []byte) (byte, []byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.live() {
		return 0, nil, ErrFailed
	}
	body := make([]byte, len(ct)+1)
	var typ C.uint8_t
	var l C.size_t
	if err := rc(C.ec_session_open(n.s, ptr(ct), C.size_t(len(ct)), &typ, ptr(body), C.size_t(len(body)), &l)); err != nil {
		return 0, nil, err
	}
	return byte(typ), body[:l], nil
}

// Counter is the nonce in a direction: messages carried so far.
func (n *Noise) Counter(send bool) uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.live() {
		return ^uint64(0)
	}
	d := C.int32_t(C.EC_SESSION_RECV)
	if send {
		d = C.EC_SESSION_SEND
	}
	return uint64(C.ec_session_counter(n.s, d))
}

// EncodeOffer is flight 1's offer: "ECS" 0x01 ‖ n ‖ n × (len ‖ name) (ENTITY-CHANNEL-ECS §2).
func EncodeOffer(names []string) ([]byte, error) {
	if len(names) == 0 {
		return nil, errBadArg
	}
	cnames := make([]*C.uint8_t, len(names))
	lens := make([]C.size_t, len(names))
	for i, s := range names {
		if s == "" {
			return nil, errBadArg
		}
		p := C.CBytes([]byte(s))
		defer C.free(p)
		cnames[i] = (*C.uint8_t)(p)
		lens[i] = C.size_t(len(s))
	}
	// The pointer array is C memory: cgo forbids passing Go memory holding Go pointers.
	arr := (**C.uint8_t)(C.malloc(C.size_t(len(names)) * C.size_t(unsafe.Sizeof(uintptr(0)))))
	defer C.free(unsafe.Pointer(arr))
	sl := unsafe.Slice(arr, len(names))
	copy(sl, cnames)
	out := make([]byte, 5+len(names)*65)
	var l C.size_t
	if err := rc(C.ec_offer_encode(arr, (*C.size_t)(unsafe.Pointer(&lens[0])), C.size_t(len(names)), ptr(out), C.size_t(len(out)), &l)); err != nil {
		return nil, err
	}
	return out[:l], nil
}

// ParseOffer validates a complete offer by ENTITY-CHANNEL-ECS §2's malformed-flight rules (prefix, n in
// 1–16, names of 1–64 bytes in 0x21–0x7E, no duplicate) and returns its names.
func ParseOffer(b []byte) ([]string, error) {
	var n, consumed C.size_t
	if C.ec_offer_parse(ptr(b), C.size_t(len(b)), &n, &consumed) != C.EC_OK || int(consumed) != len(b) {
		return nil, ErrFailed
	}
	names := make([]string, 0, int(n))
	off := 5
	for i := 0; i < int(n); i++ {
		l := int(b[off])
		names = append(names, string(b[off+1:off+1+l]))
		off += 1 + l
	}
	return names, nil
}
