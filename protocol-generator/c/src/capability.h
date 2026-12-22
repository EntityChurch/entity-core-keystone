/*
 * capability.h — the §5 capability system (ENTITY-CORE-PROTOCOL 0.8.4.11), ported whole
 * from the python peer's capability.py (itself translated from the M1 go peer's
 * capability.go / peer_scope.go). See capability.c.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef EC_CAPABILITY_H
#define EC_CAPABILITY_H

#include "peer_internal.h"

/* §4.10(b) finite max capability-chain depth. */
#define EC_MAX_CHAIN_DEPTH 64
/* §5.5: S, this peer's declared skew (RECOMMENDED 30 s). */
#define EC_VALIDITY_SKEW_MS 30000u
/* R, the discard record, held constant: this peer discards nothing. */
#define EC_DISCARD_RECORD_MS 1791417600000ull

/* §5.2 / §5.10 verdicts. The dispatcher maps:
 *   AUTHN_FAIL -> 401 authentication_failed
 *   AUTHOR_UNSUPPORTED -> 400 unsupported_content_hash_format (before the deadline)
 *   UNRESOLVABLE -> 401 unresolvable_grantee;  AUTHZ_DENY -> 403 capability_denied
 *   CHAIN_TOO_DEEP -> 400 chain_depth_exceeded; UNSUPPORTED_FORMAT -> 400 unsupported_...
 *   EXPIRED / NOT_YET_VALID / REVOKED / NO_ISSUANCE -> DEFERRED 403s, answered only after
 *   scope passes. */
typedef enum ec_req_verdict {
    EC_REQ_ALLOW = 0,
    EC_REQ_AUTHN_FAIL,
    EC_REQ_AUTHZ_DENY,
    EC_REQ_CHAIN_TOO_DEEP,
    EC_REQ_UNRESOLVABLE,
    EC_REQ_EXPIRED,
    EC_REQ_NOT_YET_VALID,
    EC_REQ_REVOKED,
    EC_REQ_NO_ISSUANCE,
    EC_REQ_UNSUPPORTED_FORMAT,
    EC_REQ_AUTHOR_UNSUPPORTED,
    /* core -L (0.8.4.14, §1.5 *Where this binds*, §5.2): a single-sig granter (named at its
     * link, pass 4) or the author (the signature step, before the deadline) whose
     * `key_type` this peer does not verify -> 400 unsupported_key_type. */
    EC_REQ_UNSUPPORTED_KEY_TYPE,
    EC_REQ_AUTHOR_UNSUPPORTED_KEY_TYPE
} ec_req_verdict;

/* §5.2 verifies_key_type: a `system/peer` whose `key_type` this peer verifies (ed25519
 * alone, §7.3). A non-peer entity is not a key-type question: it fails as a signature
 * that does not verify. */
bool ec_cap_verifies_key_type(const ec_entity *peer);

uint64_t ec_now_ms(void);

/* ── how a system/hash reads (§1.2; §4.11 "within hash format, malformed wins") ── */
typedef enum ec_hash_class {
    EC_HASH_OK = 0,
    EC_HASH_MALFORMED,     /* does not decode: empty, truncated varint, empty digest */
    EC_HASH_UNRUN,         /* decodes, under a format this peer does not run */
    EC_HASH_WRONG_WIDTH    /* a format this peer runs, at the wrong length */
} ec_hash_class;
ec_hash_class ec_classify_hash(const uint8_t *h, size_t n);
ec_hash_class ec_classify_hash_value(const ec_value *v);   /* non-bytes -> MALFORMED */

/* ── §1.4 / §5.4 paths ──────────────────────────────────────────────────────── */
#define EC_NEVER_MATCH "/never-match"
bool ec_startswith(const char *prefix, const char *s);
/* entity://x -> /x ; else unchanged. *out malloc'd. */
ec_status ec_normalize_uri(const char *uri, char **out);
/* §5.4 canonicalize (after normalize). Reserved forms -> EC_ERR_BAD_INPUT. */
ec_status ec_canonicalize(const char *local_peer, const char *path, char **out);
/* canonicalize, TOTAL: the canonical path or EC_NEVER_MATCH (malloc'd; NULL on OOM). */
char *ec_canon(const char *frame, const char *path);
bool ec_matches_pattern(const char *path, const char *pattern);
bool ec_is_peer_id(const char *seg);
bool ec_is_canonical_peer_id(const char *s);
bool ec_peer_id_decodes(const char *s);
bool ec_path_rules_hold(const char *path);
/* an absolute path whose first segment decodes under a listed key type, not in its form */
bool ec_non_canonical_peer_segment(const char *path);
bool ec_valid_absolute_path(const char *path);
/* §1.4 dispatch_path: normalize, canonicalize, validate. NULL = 400 invalid_path. */
char *ec_dispatch_path(const char *local_peer, const char *uri);
/* The peer named by a uri's address, or "<no-peer>" when dispatch_path refuses it. */
ec_status ec_extract_peer(const char *local_peer, const char *uri, char **out);
#define EC_NO_PEER "<no-peer>"
char *ec_first_segment(const char *uri);
bool ec_patterns_overlap(const char *a, const char *b);

/* A text value as a C string; a text carrying an embedded NUL reads as "\x01" (a control
 * character: it fails the path rules and equals no legitimate name). NULL if not text. */
const char *ec_text_of(const ec_value *v);

/* ── grants and scopes ──────────────────────────────────────────────────────── */
/* §5.4 (0.8.4.11): the first `handlers`/`resources` include or exclude pattern of any grant
 * that canonicalizes to NEVER_MATCH (borrowed text), or NULL. A capability carrying one is
 * invalid, refused 400 invalid_path at an authoring surface (§6.2 request / delegate). */
const char *ec_cap_grants_never_match(const char *local_peer, const ec_value *grants);
bool ec_cap_grant_readable(const ec_value *grant);
bool ec_cap_peers_scope_readable(const ec_value *scope);
/* a scope map with an `include` text array and an `exclude` text array, null or absent */
bool ec_cap_scope_readable(const ec_value *scope);
bool ec_cap_matches_scope(const char *local_peer, const char *value, const ec_value *scope,
                          bool path_kind);
bool ec_cap_peers_match(const char *local_peer, const char *target_peer, const ec_value *scope);
/* §5.6: child grant ⊆ parent grant (raw grant maps). */
bool ec_cap_grant_subset(const char *local_peer, const char *child_peer,
                         const char *parent_peer,
                         const ec_value *child_grant, const ec_value *parent_grant);
/* §5.2 check_resource_scope over effective_targets for one grant's resources scope. */
bool ec_cap_check_resource_scope(const char *local_peer, const char *granter_peer,
                                 const ec_value *resource_map, const ec_value *res_scope);

/* §5.2 effective targets: the survivors, normalized, each malloc'd. */
typedef struct ec_tgt { const char *s; size_t len; } ec_tgt;
typedef struct ec_effective {
    ec_tgt *items;       /* items[i].s malloc'd; free with ec_cap_effective_free */
    size_t len;
    bool had_resource;   /* a `resource` map carrying `targets` was present */
} ec_effective;
ec_status ec_cap_effective_targets(const char *local_peer, const ec_entity *exec,
                                   ec_effective *out);
void ec_cap_effective_free(ec_effective *e);

/* The FIRST grant entry of `token` passing all four dimensions (borrowed), or NULL.
 * `declared` is a text array of the handler's declared constraint keys, or NULL. */
const ec_value *ec_cap_grants_cover_match(const char *local_peer, const char *granter_peer,
                                          const char *operation, const char *handler_pattern,
                                          const char *target_peer, const ec_value *resource,
                                          bool has_resource, const ec_entity *token,
                                          const ec_value *declared);
const ec_value *ec_cap_check_permission_match(const char *local_peer, const char *granter_peer,
                                              const ec_entity *exec, const ec_entity *token,
                                              const char *handler_pattern,
                                              const ec_value *declared);
bool ec_cap_check_permission(const char *local_peer, const char *granter_peer,
                             const ec_entity *exec, const ec_entity *token,
                             const char *handler_pattern, const ec_value *declared);
/* §6.3's path check on ONE grant: handlers, operations, peers (local), resources in
 * `grant_frame` (NULL = local). */
bool ec_cap_check_path_permission_framed(const char *local_peer, const char *operation,
                                         const char *path, const ec_entity *token,
                                         const char *handler_pattern, const char *grant_frame);
bool ec_cap_check_path_permission(const char *local_peer, const char *operation,
                                  const char *path, const ec_entity *token,
                                  const char *handler_pattern);

/* ── signatures and identities ──────────────────────────────────────────────── */
/* A system/signature in included whose target == `target` (no verification). */
const ec_entity *ec_cap_find_signature(const uint8_t target[33], const ec_envelope *env);
/* §7.4 peer_id_of: derived from (public_key, ed25519). malloc'd or NULL. */
char *ec_cap_peer_id_of(const ec_entity *peer);
/* §5.2 signature_verifies: ANY candidate that verifies (borrowed) or NULL. */
const ec_entity *ec_cap_signature_verifies(const uint8_t *target, const uint8_t *signer_id,
                                           size_t signer_len, const ec_entity *signer,
                                           const ec_envelope *env);
/* the granter's peer_id of `cap` resolved included-first then store (malloc'd or NULL) */
char *ec_cap_resolve_granter_peer_id(const ec_envelope *env, ec_store *store,
                                     const ec_entity *cap);
/* included-first, then store. +1 ref or NULL. */
ec_entity *ec_cap_resolve(const ec_envelope *env, ec_store *store, const uint8_t *h, size_t n);

/* ── chains ─────────────────────────────────────────────────────────────────── */
ec_req_verdict ec_cap_validity_verdict(const ec_entity *e, uint64_t f);
bool ec_cap_temporal_fields_representable(const ec_entity *cap);
bool ec_cap_delegation_caveats_readable(const ec_entity *link);
bool ec_cap_m3_valid(const ec_entity *token);
/* §5.2 the chain step's FIRST pass over every link (core -K K2): the type, M3, NEVER_MATCH.
 * `links` is leaf..root. Exposed for the unit gate. */
bool ec_cap_chain_structurally_valid(const char *local_peer, ec_entity *const *links, size_t n);
/* §5.5 per-link verification (passes 3 and 4) over a collected chain leaf..root, resolving
 * only from `env` when `store` is NULL. Exposed for the unit gate. */
ec_req_verdict ec_cap_verify_collected_chain(const char *local_peer, const char *root_peer,
                                             ec_entity *const *links, size_t n,
                                             const ec_envelope *env, ec_store *store);
/* §5.7 mint_caveats (core 0.8.4.18, -N): what a mint in the leaf's child's place is denied and
 * carries. `links` leaf..root. */
typedef struct ec_mint_carry {
    bool denied;
    bool has_ttl;   /* the least max_delegation_ttl in force: clamps the lifetime, never carried */
    uint64_t ttl;
    bool has_depth; /* the max_delegation_depth a token minted under the chain carries */
    uint64_t depth;
} ec_mint_carry;
ec_status ec_cap_mint_caveats(ec_entity *const *links, size_t n, uint64_t created_at, ec_mint_carry *out);
/* Walk cap to its root via parent hashes (included-first, then store). +1 refs in a
 * malloc'd array; EC_ERR_BAD_INPUT on over-depth or an unreachable parent. */
ec_status ec_cap_collect_chain(const ec_entity *cap, const ec_envelope *env, ec_store *store,
                               ec_entity ***links, size_t *n);
ec_req_verdict ec_cap_verify_chain_rooted_at(const char *local_peer, const char *root_peer,
                                             ec_store *store, const ec_entity *cap,
                                             const ec_envelope *env);
ec_req_verdict ec_cap_verify_chain(const char *local_peer, ec_store *store,
                                   const ec_entity *cap, const ec_envelope *env);
/* §5.2 verify-request over the request envelope. */
ec_req_verdict ec_cap_verify_request(const char *local_peer, ec_store *store,
                                     const ec_envelope *env);

/* ── revocation and issuance records (§5.1) ────────────────────────────────── */
char *ec_cap_revocation_marker_path(const char *local_peer, const uint8_t h[33]);
bool ec_cap_revocation_marker_exists(const char *local_peer, ec_store *store, const uint8_t h[33]);
char *ec_cap_issued_path(const char *local_peer, const uint8_t h[33]);
bool ec_cap_holds_issuance_record(const char *local_peer, ec_store *store, const uint8_t h[33]);
bool ec_cap_is_revoked(const char *local_peer, ec_store *store, const ec_entity *cap,
                       const ec_envelope *env);

/* ── §1.4 PD-2: outbound sub-dispatch authorization ─────────────────────────── */
ec_status ec_cap_peer_relative_of(const char *uri, char **out);
ec_status ec_cap_grant_path_for(const char *local_peer, const char *pattern, char **out);
bool ec_cap_check_outbound_sub_dispatch(const char *local_peer, const char *target_peer,
                                        const char *handler_pattern, const char *operation,
                                        ec_store *store, const ec_entity *handler_grant,
                                        const ec_value *resource, const ec_entity *cred,
                                        const ec_envelope *env);

#endif /* EC_CAPABILITY_H */
