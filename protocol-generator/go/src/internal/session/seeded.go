//go:build ecseeds

package session

// Test-only (built with -tags ecseeds, which also compiles csession_seeded.c): the
// seeded constructor and the split-key accessor the known-answer test needs. A peer
// binary is built without the tag, so neither symbol exists in it.

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../../ffi-generator/c-abi/spec
#define EC_TEST_SEEDS 1
#include "entitycore_codec.h"
#include "entitycore_session_draft.h"
void gotest_set_nonces(ec_session_t *s, uint64_t send_n, uint64_t recv_n);
size_t gotest_seal_any(ec_session_t *s, uint8_t type, const uint8_t *body, size_t blen, uint8_t *out);
*/
import "C"

// SeedsCompiled reports that this is the seeded test build.
const SeedsCompiled = true

// NewSeeded is NewNoise with every ephemeral supplied: the X25519 private key, the
// initiator's ML-KEM-768 seed d ‖ z (FIPS 203 KeyGen_internal) and the responder's
// encapsulation randomness m (Encaps_internal). The role ignores the one it has no use for.
func NewSeeded(role Role, prologue, x25519 []byte, mlkemSeed, encapsM []byte) (*Noise, error) {
	var s *C.ec_session_t
	if err := rc(C.ec_session_new_seeded(C.int32_t(role), ptr(prologue), C.size_t(len(prologue)),
		ptr(x25519), ptr(mlkemSeed), ptr(encapsM), &s)); err != nil {
		return nil, err
	}
	return wrap(s), nil
}

// SplitKeys returns Split()'s k1 (initiator → responder) and k2.
func (n *Noise) SplitKeys() ([]byte, []byte, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.live() {
		return nil, nil, ErrFailed
	}
	k1, k2 := make([]byte, 32), make([]byte, 32)
	if err := rc(C.ec_session_test_split_keys(n.s, ptr(k1), ptr(k2))); err != nil {
		return nil, nil, err
	}
	return k1, k2, nil
}

// SetNonces moves both cipher states' nonces (test only).
func (n *Noise) SetNonces(send, recv uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	C.gotest_set_nonces(n.s, C.uint64_t(send), C.uint64_t(recv))
}

// SealAny seals a message of any type under the send key, bypassing every check a
// conformant sender makes (test only).
func (n *Noise) SealAny(typ byte, body []byte) []byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]byte, 2+1+len(body)+TagLen)
	l := C.gotest_seal_any(n.s, C.uint8_t(typ), ptr(body), C.size_t(len(body)), ptr(out))
	return out[:l]
}

// Noise exposes a Conn's cipher state to tests.
func (c *Conn) Noise() *Noise { return c.noise }
