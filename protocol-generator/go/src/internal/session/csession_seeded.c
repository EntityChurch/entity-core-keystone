//go:build ecseeds

/* Test build only (go test -tags ecseeds): the same source WITH EC_TEST_SEEDS, so the
 * known-answer test can inject the seeded ephemerals. A binary built without the tag
 * cannot reach ec_session_new_seeded: it is not compiled. */
#define EC_TEST_SEEDS 1
#include "../../../../../ffi-generator/c-abi/entity-core-codec-ffi-c/src/session.c"

/* Test-only helpers, in this translation unit because they need session.c's private
 * state: drive a cipher state's nonce to the edge (§4.0: sealing or opening at
 * 2^64 - 1 fails), and seal a message of ANY type with the session's send key, so a
 * test can put on the wire what a conformant sender never would (an unknown type, a
 * CLOSE with a body, a message after CLOSE). */
void gotest_set_nonces(ec_session_t *s, uint64_t send_n, uint64_t recv_n) {
    s->send.n = send_n;
    s->recv.n = recv_n;
}

size_t gotest_seal_any(ec_session_t *s, uint8_t type, const uint8_t *body, size_t blen, uint8_t *out) {
    uint8_t *p = out + 2;
    if (blen) memmove(p + 1, body, blen);
    p[0] = type;
    aead_enc(s->send.k, s->send.n, NULL, 0, p, 1 + blen, p);
    size_t ct = 1 + blen + EC_SESSION_TAG_LEN;
    out[0] = (uint8_t)(ct >> 8);
    out[1] = (uint8_t)(ct & 0xFF);
    s->send.n++;
    return 2 + ct;
}
