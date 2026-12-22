/*
 * ecs.h — the `ecs` channel binding (ENTITY-CHANNEL-ECS 1.3) and the transport messages
 * of ENTITY-CORE-PROTOCOL §4.0 (0.8.4.11), over a socket. Every byte rule — the two
 * flights (the offer, retry and 0xFF; M1; M2), len16 || ct delimiting, the byte stream of
 * DATA bodies where a frame MAY span transport messages (§4.0 C-5), CLOSE — is the codec
 * C-ABI's sans-IO framing (ENTITY-CODEC-C-ABI-V1.md §4.8, ec_ecs_*, compiled in place by
 * src/ecs_session.c). This layer moves bytes between it and the socket and owns the
 * deadlines, the §4.10(g) bound's value and the locks.
 *
 * Every failure is "the session is dead, end it with no byte" (§4.0 "No byte").
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef EC_ECS_H
#define EC_ECS_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define ECS_CHANNEL   "ecs"
#define ECS_SUITE     "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"

typedef struct ecs_chan ecs_chan;

/* The responder's half of the exchange over a connected fd (not owned). `in_limit` (0 =
 * none) is §4.10(g)'s pre-establishment byte bound, counted from the first byte;
 * `deadline_ms` (0 = none) an absolute ec_mono_ms() deadline on every raw read (§4.10(f)).
 * Returns 0 and *out on success; -1 on any failure (close with no byte). */
int ecs_accept(int fd, uint64_t in_limit, uint64_t deadline_ms, ecs_chan **out);

/* The initiator's half: one suite offered, never narrowed (ECS §2). */
int ecs_connect(int fd, uint64_t deadline_ms, ecs_chan **out);

void ecs_free(ecs_chan *ch);

const uint8_t *ecs_binding(const ecs_chan *ch);   /* 32 bytes: the final handshake hash */

/* Bytes fed to the channel from the socket, the exchange included. */
uint64_t ecs_in_bytes(const ecs_chan *ch);
/* §4.10(g)'s count at the read position: bytes through the transport message the last
 * byte read came from, less that message's unread body (ec_ecs_read_mark). */
uint64_t ecs_pre_bytes(const ecs_chan *ch);
/* Delivered plaintext not yet consumed by the frame reader. */
size_t ecs_buffered(const ecs_chan *ch);
void ecs_set_in_limit(ecs_chan *ch, uint64_t in_limit);
void ecs_set_deadline(ecs_chan *ch, uint64_t deadline_ms);

/* Read and discard until the peer's CLOSE (1), the transport's end (0) or a failure or
 * the deadline (-1), assembling no frame (§4.2's drain after a refused authenticate). */
int ecs_drain(ecs_chan *ch);

/* The byte-stream face. >0 bytes delivered; 0 = the direction ended (ecs_close_received
 * tells CLOSE from a truncation); -1 = the session failed. */
ssize_t ecs_recv(ecs_chan *ch, uint8_t *dst, size_t n);
bool ecs_close_received(const ecs_chan *ch);
bool ecs_failed(const ecs_chan *ch);

/* Write `n` bytes as consecutive DATA messages under one hold of the write lock (a
 * frame's messages are contiguous). `pre`/`pre_len` is written first (the frame's
 * length prefix) in the same hold. 0 ok, -1 dead or closed direction. */
int ecs_send(ecs_chan *ch, const uint8_t *pre, size_t pre_len, const uint8_t *data, size_t n);
/* Send CLOSE (ends this direction; idempotent). */
void ecs_send_close(ecs_chan *ch);

/* A monotonic clock in milliseconds (deadlines). */
uint64_t ec_mono_ms(void);

#endif /* EC_ECS_H */
