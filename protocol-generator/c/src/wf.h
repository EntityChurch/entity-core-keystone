/*
 * wf.h — the lenient RFC 8949 §3 well-formedness walk (§4.2, §4.10(d), §4.11). See wf.c.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef EC_WF_H
#define EC_WF_H

#include "entity_core/protocol.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* §4.10(d): the received nesting depth this peer declares (outermost item = depth 1). */
#define EC_MAX_NESTING 64

/* 0 ok, 1 malformed (not one well-formed item, or trailing bytes), 2 nesting past
 * EC_MAX_NESTING. Canonical form is not required. */
int ec_wf_check(const uint8_t *payload, size_t len);

/* (root type, uri, operation, request_id) read from any WELL-FORMED frame, canonical or
 * not; NULL for a member that cannot be read or is not text. Each is malloc'd. */
void ec_peek_frame(const uint8_t *payload, size_t len, char **rtype, char **uri, char **op,
                   char **rid);

bool ec_utf8_valid(const uint8_t *s, size_t n);

#endif /* EC_WF_H */
