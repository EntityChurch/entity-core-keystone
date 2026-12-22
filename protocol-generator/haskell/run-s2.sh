#!/usr/bin/env bash
# S2 codec conformance — entity-core-protocol-haskell. Container-bound,
# sealed-offline (--network=none), driven from the HOST like its 22 cohort
# siblings.
#
# This peer had no run-s2.sh until 2026-09-02, and that absence is the whole
# reason its gate rotted unnoticed: the S2 axis is swept by looking for
# `run-s2.sh`, so a peer without one is not measured and not reported missing
# either. Its S2 report claimed "offline ... verified GREEN" on the strength of
# a warm store in a gitignored `.cabal-home` that only one machine ever had, and
# that store had never been warmed for the TEST-suite closure — so the documented
# reproduce command could not run at all. The dependency closure now ships in
# the image (containers/ghc-toolchain/Containerfile), derived from this peer's
# own cabal.project.freeze, so this script needs no host state.
#
#   ./run-s2.sh          # full gate: the hspec `conformance` suite
#   ./run-s2.sh build    # build only
#
# The suite covers: the 71-vector ECF corpus, the crypto-agility corpus
# (including the §2.4a construct_reject negative half), the type-registry
# byte-diff, the uncovered-range selftests and the QuickCheck properties.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
# GHC_IMAGE: a differently-tagged build of containers/ghc-toolchain (spike/tls13
# builds its changed closure as :spike-tls13 so the shared :latest is untouched).
IMAGE="${GHC_IMAGE:-entity-core-keystone/ghc-toolchain:latest}"
WORKDIR="/work/protocol-generator/haskell"

# `-f dev` turns on -Werror. The distributed build deliberately keeps -Wall
# WITHOUT -Werror (a downstream GHC bump must not break a consumer); the gate is
# where warnings-as-errors belongs.
run() {
  podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
    -v "$REPO_ROOT":/work -w "$WORKDIR" "$IMAGE" \
    sh -c "$1"
}

# THE COUNT IS ASSERTED, NOT JUST PRINTED (R-W of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13,
# added 2026-10-01). A suite whose examples were deleted still exits 0, and the
# 0.8.3.x rules have NO oracle check — these hspec examples are the only thing that
# measures them. The floor is hspec's own `N examples, 0 failures` line; any
# `pending` example fails the gate (a skip counts as a failure). Raise the floor in
# the same change that adds examples.
#   224 = the suite on 2026-10-01 including the eight R-c serve-bound examples;
#   231 = + the seven R-a check_caller_path examples;
#   247 = + the sixteen R-d dispatch-time grant-validation examples;
#   254 = + the seven R-e hash-format examples;
#   260 = + the six R-b peer_id_of examples;
#   272 = + the twelve R-g resolve_peer_scope examples (PeerScopeSpec);
#   279 = + the seven R-i binding-not-form examples (BindingSpec);
#   285 = + the six R-k / R-l tag-depth and 403-before-501 examples (TagAndOrderSpec);
#   295 = + the ten R-j bounded-close and R-h deadline_ms examples (LiveSpec).
#   309 = + the fourteen R-T target canonical_peer_id examples (PeerScopeSpec).
#   321 = + the twelve R-f′ §4.7 total-refusal-order examples (ConnectOrderSpec).
#   329 = + the eight R-m/R-n/R-o/R-l′ examples (HashTypeSpec 4, Level2Spec 2,
#         OwnSignatureSpec 1, GrantDispatchSpec 1).
#   330 = + OutRequestIdSpec: concurrent outbound request_ids are distinct (the §6.11(b) cross-talk race).
#   361 = the 0.8.3.23 sweep (SWEEP-RECIPE-0.8.3.20-to-0.8.3.23), net +31:
#         − 26 PeerScopeSpec (R-g 12 + R-T 14) DELETED — withdrawn by 0.8.3.21;
#         + 43 OneFormSpec (R-u, incl. the non-text `peers` member row), + 1
#         BindingSpec (R-i rows inverted, one split);
#         + 8 HelloTimestampSpec (R-v), + 4 NonCanonicalSpec (R-x: wire table,
#         codec partition, named members, Rule 4a encoder), + 1 TrancheASpec (28 L2
#         cells / 48 arms in one example).
#   378 = + the seventeen 0.8.3.23 cohort-reconciliation examples (IllTypedScopeSpec:
#         R1 1, R2 12 per-site-per-dimension + 1 through dispatch + 1 relaxation, R3 2).
#   389 = + the eleven attenuation-typing examples (AttenuationTypedSpec: 4 parent-ill-typed
#         + 4 child-ill-typed per dimension, 1 array-exclude antecedent, 2 mint).
#   399 = + the ten §5.5a constraint/allowance attenuation examples
#         (ConstraintAttenuationSpec: 5 row groups × {chain walk, mint bound}).
#   462 = 2026-10-03, the post-0.8.3.23 proposal rev 1 (SWEEP-RECIPE-0.8.3.23-to-
#         proposal-post-23-rev1), Q-7 Q-3 Q-2 Q-5 Q-6 Q-8 (Q-4 not built: no
#         initiator), net +63: DepthBoundSpec 5 (Q-7), DeclaredFormSpec 19 (Q-3),
#         MintReadableSpec 4 (Q-2 + the P-1 re-confirmation), PreEstPathSpec 9 (Q-5),
#         WellFormedSpec 24 (Q-6), PolicyPatternSpec 2 (Q-8); amended in place:
#         IllTypedScopeSpec R1 (P-5), AttenuationTypedSpec + ConstraintAttenuationSpec
#         mint rows (P-2), NonCanonicalSpec invalid-UTF-8 rows (P-6).
#   482 = 2026-10-03, Q-R (the post-first-port reconciliation of the same recipe,
#         R1-R8), +20 ReconcileSpec examples, all over the wire (R1 4, R2 4, R3 3,
#         R4 3, R5 1, R6 2, R7 1, R8 2); re-pointed, not inverted: LiveSpec's
#         live rows now handshake first and carry a reentry credential (they had
#         asserted serving a signed pre-handshake EXECUTE — R8's defect), PeerHarness
#         gains an established hAuthConn, PD2Spec / IllTypedScopeSpec credential
#         fixtures carry the three required dimensions (R2).
#   488 = 2026-10-03, Q-R R7 CORRECTED to per grant pair (§5.6 grant_subset; the first
#         build read it per LINK), +6: ReconcileSpec's one R7 row split into 4 wire rows
#         (child DENY; parent [unreadable, good] -> 200, RE-POINTED from 403; the ALLOW
#         row; the only-unreadable-parent DENY row) and AttenuationTypedSpec +3
#         in-process rows (ALLOW, only-unreadable-parent DENY, child [7, good] DENY).
#   509 = 2026-10-05, 0.8.3.24 (SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24), V-1 V-2
#         V-5 built, V-3 V-4 confirmed by rows, +21 Fold24Spec examples (V-1 13, V-2 3,
#         V-3 3, V-4 1, V-5 1); re-pointed, not added: OneFormSpec's 40-byte Ed25519
#         derive row (now not a peer-id), PolicyPatternSpec row (9) (98-char hex 200 ->
#         400), ConstraintAttenuationSpec's caller-side non-map mint rows (403
#         scope_exceeds_authority -> 403 capability_denied: the caller's cap is unreadable).
#   535 = 2026-10-05, the post-0.8.3.24 proposal rev 1 (SWEEP-RECIPE-0.8.3.24-to-proposal-
#         post-24-rev1), X-1 X-5 X-6 X-7 built, X-10 respelled (503 no_outbound_seam split
#         into service_unavailable (no seam) and connection_broken (closed before the
#         reply), +1 LiveSpec (X10) transport row), X-2 FIXED (established invalid_path ahead of verify_request),
#         X-3 X-9 confirmed by rows, X-4 n.a. (no initiator), +26: Post24Spec 22 (X-1 1,
#         X-5 7, X-6 3, X-7 5, X-2 3, X-3 1, fixtures 1) + WellFormedSpec 3 (X9b ai 31 on
#         major types 0/1/6) + LiveSpec 1 (X10); re-pointed, not added: OneFormSpec + DeclaredFormSpec 0xFE
#         (False -> True), HashTypeSpec (4) (invalid_request -> unsupported_key_type),
#         IllTypedScopeSpec R1 + PreEstPathSpec (5)/(5′) (401 -> 400 invalid_path),
#         PolicyPatternSpec (11′), ReconcileSpec R5, Fold24Spec V1h (X-7 order),
#         GrantDispatchSpec R13 (X-10 spelling).
#   547 = 2026-10-06, post-0.8.3.25 rev 3 S-7 (revocation at every link, grow-only
#         markers, a granter revokes its own link), +12 RevocationEveryLinkSpec
#         examples (5 rows, the 6-row granterMayRevoke table, 1 dispatch row).
#   557 = 2026-10-06, post-0.8.3.25 rev 3 S-13 (delegation_caveats fail closed: an
#         unknown, ill-typed or non-map caveat denies, on every link), +10
#         RestrictionFailClosedSpec examples (5 antecedents, 5 deny rows).
#   579 = 2026-10-07, post-0.8.3.25 rev 4 (S-7 case (b) carried as the target,
#         multi-granter withdrawals and the unwithdrawn count, M6 local-signed, the
#         per-revoker quota, grow-only withdrawals; S-13 undeclared constraint keys
#         skip the entry), +22 RevocationRev4Spec examples (16 red first, 6 guards);
#         re-pointed, not added: RevocationEveryLinkSpec's granterMayRevoke table ->
#         caseBRevoke and its dispatch row (the granter presents the target);
#         ConstraintAttenuationSpec's mint caller gains a dispatch-only entry.
#   581 = 2026-10-07, + RevocationRev4Spec (8): system/handler unregister naming a
#         pattern under system/capability/{revocations,withdrawals}/ is 403
#         permission_denied and the marker / withdrawal survives (both red first:
#         unregister answered 200, unbound the marker, the revoked chain served 200).
#   594 = 2026-10-07, post-0.8.3.25 rev 4 S-10 (verify-before-bind at the store's one
#         bind, Store.bindWhenQuota), +13 SignatureSlotSpec examples (8 red first:
#         tree put x6, ingest, Store.bind; 2 guards; 3 pure verdict rows);
#         re-pointed, not added: GrantDispatchSpec (6d) (its forged-over-genuine
#         bind is now refused, so it asserts the refusal both ways).
#   595 = 2026-10-07, the self-held revoke is CASE (A) (M1 aligns with go-the-reference;
#         our Q-31 reading): a case-(b)-shaped revoke whose predicate fails falls through
#         to ordinary verification + check_permission. RevocationRev4Spec's one
#         "GRANTEE is not a granter: 403" row split in two: token granting revoke on
#         itself -> 200 + marker (red first: 403), token without revoke scope -> 403.
#   634 = 2026-10-08, post-0.8.3.25 revisions 5 + 6 (go validator 7f10079), +39 Rev56Spec
#         examples: S-6/S-8/L-18 validity codes 8 (incl. rev 5's absent-under-finite
#         link); rev 5 unregister keeps signatures 2; the withdrawal record by tree:get 1;
#         the marker 2; S-9 peer key revocation 14; rev 6 audience 5; root-grantee quota,
#         held group and restart rebuild 6; the K-of-N count over included 1.
#         Re-pointed, not added: MultiSigSpec / PD2Spec / PeerIdOfSpec / RevocationRev4Spec
#         group roots gain the rev-6 audience; RevocationRev4Spec's withdrawal-killed and
#         revoked rows 403 capability_denied -> capability_revoked; SignatureSlotSpec (10)
#         unregister now leaves its own grant's signature bound.
#   642 = 2026-10-08, the rev 5 + 6 fix-up after the first census (go 7f10079), +8
#         Rev56Spec: the rev-6 audience held behind Cap.multiGranterAudienceRev6 (OFF;
#         the audience / held-group / K-of-N rows now run with it ON), +1 switch-off
#         row; S-8 §5.7 delegation edits +6 (no parent-created_at comparison, created_at
#         > F + S refused, within-S admitted, expires_at <= parent's, absent-under-finite
#         outside the caveat, max_delegation_ttl from min(created_at, F + S)); +1 go's
#         authz_expired_1 in process (403 capability_expired).
#   645 = 2026-10-08, S-5's ONE order for every M1 peer (chain, scope, expiry, revocation):
#         expiry / not-yet-valid deferred past check_permission, +3 Rev56Spec: expired AND
#         out-of-scope -> capability_denied, not-yet-valid AND out-of-scope -> capability_denied,
#         (D)'s `/*/*` in-scope variant -> capability_expired; re-pointed, not added: (D)'s
#         bare-`*` child (out of scope by §5.5a) capability_expired -> capability_denied.
#   638 = 2026-10-11, the M1 round (keystone's revision-11 analysis: landed
#         0.8.3.24/.25 plus what it keeps of post-0.8.3.25 S-7/S-9/S-10/S-15), net −7.
#         A removal deletes its tests: RevocationEveryLinkSpec 12 -> 5 (the 6-row
#         caseBRevoke table and the subtree-predicate row deleted — case (b), the
#         reservation), RevocationRev4Spec 25 -> 13 (case (b)'s upstream / expired /
#         re-revoke rows, the withdrawal rows of (2) (3) (6) (8), the quota (5)),
#         Rev56Spec 50 -> 44 (−10: the withdrawal record, the bounded cache, the
#         audience switch, all six of (7) quota + held group; +4: an unresolved-target
#         marker, a revocation carried in its own authenticate, a bound-statement
#         retention row, scope-before-validity for a future-dated link); ADDED
#         M1Rev11Spec 18 (B1 register 4 + configure 4, B2 5, B5 3, D8 2). Re-pointed,
#         not added: the S-9 rows to B3's one-sentence retention, every Rev56Spec
#         revoke to an authorized one, ServeBoundSpec's register-default row (EMPTY),
#         SignatureSlotSpec (3) / OwnSignatureSpec / PeerIdOfSpec (b) to D8's bind
#         route, TypeRegistrySpec's multi-granter row (ahead of the corpus, pinned).
#   646 = 2026-10-11, the M1 fix-up (rev11-fixup-brief F1 + F2), +8: M1Rev11Spec F1 7
#         (capability:request bounded by the matched policy entry — exact hex,
#         Base58, default, ttl_ms cap incl. 0, overflow drops the term, no entry
#         unchanged, empty entry refuses), Rev56Spec F2 1 (a live session is a
#         dependency: kept, session ended, next authenticate 401 peer_revoked).
#         Re-pointed, not added: Rev56Spec's not-kept rows close the key's session
#         first; the mint fixtures of OneFormSpec / IllTypedScopeSpec /
#         AttenuationTypedSpec / ConstraintAttenuationSpec / MintReadableSpec /
#         ReconcileSpec / Fold24Spec drop the policy entries (their subject is the
#         caller's bound, not the policy ceiling).
#   645 = 2026-10-11, proposal revision 12 (S-9, revoked_by and the multi-granter
#         audience WITHDRAWN; revoke's refusal capability_denied), net −1. A
#         removal deletes its tests: Rev56Spec (5)'s fifteen S-9 rows and (6)'s five
#         audience rows DELETED; ADDED Rev56Spec (5) 7 rows showing S-9 gone (a
#         carried self-revocation, a deny entity, a put under system/peer/… — all
#         ordinary) and (6) 4 landed-M6 rows; Rev12Spec 8 (C1 revoke 403
#         capability_denied 3, C3 handshake ttl_ms 0 -> capability_expired 2, C4
#         delegate parent 3). Re-pointed, not added: revoked_by asserted ABSENT
#         (Rev56Spec (4), RevocationEveryLinkSpec, RevocationRev4Spec); every group
#         root fixture drops the audience (MultiSigSpec, PD2Spec, PeerIdOfSpec,
#         RevocationRev4Spec); TypeRegistrySpec's multi-granter back on the corpus,
#         the revocation marker's render pinned ahead of it.
#   672 = 2026-10-12, proposal revisions 13 + 14 (the authority items: X1 X2 X3
#         deleted, B1-B9 built), net +27. A removal deletes its tests: Rev56Spec (4)'s
#         three marker-expires_at rows (X1) and ServeBoundSpec's two default-self-
#         grant rows (X3) DELETED; ADDED Rev14Spec 31 (X1 1, B1 5, B2 3, B3 3, B4 7,
#         B5 2, B7 2, B8 2, B9 4, confirms 2) and ServeBoundSpec 1 (the tree's empty
#         grant + declared max_scope). Re-pointed, not added: Rev56Spec's two
#         absent-under-finite rows 200 -> 403 capability_denied (X2) and two expiry
#         fixtures (leaf bounded too); RevocationEveryLinkSpec's marker (no
#         expires_at); RevocationRev4Spec (8) unregister of a marker 200 -> 403
#         capability_denied (B1: the handlers handler's own grant); ServeBoundSpec's
#         no-grant row onto a registered handler; TypeRegistrySpec's ahead-of-corpus
#         entry revocation -> policy-entry.
#   692 = 2026-10-13, landed 0.8.3.26 (§6.2 Mints at a caller's request, §6.8, §6.2
#         unregister), net +20: ADDED Rev15Spec 22 (R1 dead entry still matches 6,
#         R2 handler grant failures are permission_denied 4, R3 unregister 404
#         not_registered 4, R4 no empty grant 3, R5 delegate subset 2, R6 a persisted
#         token is not a presented capability 1, R7 parent is not a chain link 2);
#         Rev14Spec B4's two handler-grant code rows DELETED (moved to R2 with the
#         0.8.3.26 code). Re-pointed, not added: RevocationRev4Spec (8) unregister of
#         a marker 403 capability_denied -> 404 not_registered.
#   693 = 2026-10-13, §4.4 (0.8.3.26) a dead entry's ttl_ms still sets the floor
#         token's lifetime (its expires_at does not), +1 Rev15Spec R1 row.
#   767 = 2026-10-13, the §4.0 session (0.8.3.26): +39 SessionSpec (the session
#         layer, the known-answer replay from both roles), +23 SessionPeerSpec
#         (§4.2a session author, audience, §4.7's eight checks, admission, §3.13),
#         +9 LiveSessionSpec, +1 LiveSpec close row, +1 ServeBoundSpec S0 row, +1
#         type-registry row (session-proof); ConnectOrderSpec rewritten for
#         authenticate on the session; the hello/nonce rows DELETED with the
#         plaintext exchange (PreEstPathSpec's five pre-establishment rows folded
#         into one NO-frame row, the hello rows of HashTypeSpec, HelloTimestampSpec,
#         OneFormSpec and BindingSpec).
#   775 = 2026-10-13, the M1 session alignment (0.8.3.26), +8 SessionPeerSpec: exactly
#         one session proof, §4.6 step 1 / §4.7 (P1-P4); §4.2a governs an unauthored
#         non-connect EXECUTE, 401 not_session_author after the address gate (N1-N3);
#         §3.13 closed entries bounded at closedConnectionsMax = 64 (C2). Re-pointed,
#         not added: (C1) a closed session's entry is UPDATED to "closed", not removed.
#   780 = 2026-10-13, post-0.8.3.25 close-out B (C-2, C-5, C-14, B-2), +5 GrantDispatchSpec
#         B-2 rows (B2a-B2e: a no-scope built-in has no grant; its absence is
#         accepted only for a compiled no-scope handler and admits nothing; a
#         register-minted grant is always written). Re-pointed, not added:
#         SessionPeerSpec (C1) the entry is REMOVED at close, (C2) the 64-closed
#         bound row replaced by "none at boot" (C-2), (N1) 401 not_session_author
#         -> 401 authentication_failed (C-14); GrantDispatchSpec's echo grant rows
#         and Rev14Spec B1/B2/B4 onto the tree (echo no longer has a grant).
#   833 = spike/plain (2026-10-15; carried onto dev by K-29-1): +28 PlainSpec (K-2 both ends x 3
#         bindings 6, plain exchange 5, §3a discards 6, CLOSE per binding 2, expires_at /
#         once order 9), +2 ConnectOrderSpec K-2 rows, +3 Tls13Spec rows (the K-1 and
#         loopback loops gain plain). Re-pointed, not added: SessionPeerSpec (A1) and the
#         smoke's row 10 401 not_session_author -> 400 invalid_request (carried, no
#         expiry); TypeRegistrySpec pins execute, execute/response and session-proof
#         ahead of the corpus; LiveSpec's scripted remotes sign their responses (§3a).
#   839 = spike/plain K-27-1 (carried-request DRAFT 3 §3a, F114): +6 PlainSpec (U1 a mistyped
#         root refused before the signature, signed, request_id and no request, x 3
#         bindings; U2-U4 the caller's request_id-only match of a refusal).
#   842 = spike/plain K-28-1 (carried-request DRAFT 4 §3a, F117): +3 F117Spec (H1 a root
#         whose hash does not bind is named by its recomputed hash; H2-H3 a typeless root,
#         with and without content_hash, is named by its request_id alone). U1 inverted
#         in place: the mistyped root is now named by its hash.
#   843 = + OutRequestIdSpec F108 row (two connections' first request_ids differ).
#   863 = spike/plain K-29-2 (carried-request DRAFT 7): F117Spec's 3 rows withdrawn with
#         DRAFT 4's predicate; +20 Draft7Spec (N1-N4 the name's vector, order, no-included
#         form, encoder; R1-R2, B1 the responder names the envelope, the broken copy;
#         W1-W4 the closed wrapper; F119, H1-H5, L1-L3 the no-name refusals and the
#         width rule); +3 PlainSpec (U5 root-hash name discarded, U6 open response
#         wrapper discarded, U7 its antecedent). U2 inverted in place: no id-only match.
#   877 = K-29-1, the M1 carry: spike/plain merged onto dev (dev's SessionPeerSpec K0-K2 kept), +5
#         PlainSpec T1-T5 (the fold trigger, F113: emit first, enforce second; plants FT1-FT3).
#         Absence rows inverted in place on ecs/tls13: ConnectOrderSpec (K-2) absent -> 200,
#         PlainSpec K2-R / K2-I by 'enforced'.
#   890 = K-29-1 alignment (align-brief AL-1..AL-7), +13 Align291Spec: AL-1 3 (A1a expired over an
#         unresolvable grantee, A1b over an over-deep chain -> 403 request_expired; A1c bad
#         signature -> 401), AL-2 1 (A2 renew/ping once:true no author -> 400), AL-3 2 (A3 a
#         boundary-failing response: no frame back, counted; A3′ non-CBOR still 400), AL-4 2 (A4
#         another request_id -> discarded; A4′ antecedent), AL-5 3 (A5a-c the legacy arm by
#         signature target), AL-6 2 (A6a closing before mistyped; A6b mistyped before the address
#         gate). AL-7 re-pointed, not added: TypeRegistrySpec's execute / hello / authenticate pins
#         are now the oracle's render digests.
#   904 = the 0.8.3.27 fold, built to 0.8.3.28 (arch §2.1 items 1-7), net +14: ExporterVectorSpec
#         4 (F104: V0 the vector's digest, V1 the exporter replayed through the patched tls,
#         V2 the replayed handshake byte for byte, V3 32 bytes); Align291Spec FD-1..FD-5 11 (D1a-c
#         once after operation-existence, D2a-b once:false / no author, D3a-b member types incl.
#         deliver_to / not deliver_token, D4a-b the unreferenced mis-keyed entry, D5a-b the
#         nine-byte varint); PlainSpec T1-T5 (the switch, 5) REPLACED by T1 ecs/plain, T3, T5 (4)
#         on every binding. AL-5's three rows re-aimed at F127 in place; the absence rows
#         (ConnectOrderSpec K-2, PlainSpec K2-R / K2-I, SessionPeerSpec K1 / K2) now refuse.
#   906 = the post-fold review's two build fixes, +2: SessionPeerSpec (C3) system/connection's
#         parameters.channel on every record; Align291Spec FD-7 (D7a) the tls13 handshake's own
#         bytes count against §4.10 (g).
#   908 = + SessionPeerSpec (V8′) and (V9): the hello's member checks with the proof RE-SIGNED over
#         the altered hello (since K-2 the unchanged proof masked them), and once_max_ms typed.
#   913 = the M1 reconciliation round, +5 LiveSpec §6.12 rows: (PE1)-(PE3) an accepted
#         response with a codeless error, no status, no result -> dispatch-outbound 502
#         protocol_error (they were relayed); (PE4) a coded error is relayed; (PE5) the predicate.
#   914 = + ConnectOrderSpec (4g): authenticate.grant is the bare record {token} (NTS §2.8),
#         admitted and held; (4)'s table gains the envelope / no-token / not-a-hash rows.
#         (The channel-interop run: a swift server refused every haskell client's envelope.)
#   948 = K-31-1, amendment DRAFT 2 (PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-
#         CONTRADICTS-ITSELF), +34 Amend2Spec: F128 3, D-1 4, D-2 5, D-4 3, D-5 3, D-6 4,
#         D-7 2, D-8 3, D-9 2, F135 1, Part B 3, the zero grant.token 1. Re-pointed, not
#         added: Align291Spec (A2)'s ping row 400 -> 501 unsupported_operation (D-7).
#   967 = K-32-1, amendment DRAFT 3, +19 Amend3Spec: D-10 3, D-11 4, D-12 3, D-13 6, D-14 3.
#         Re-pointed, not added: ReconcileSpec R6 and Fold24Spec V2d/V3a (a root listing
#         under no covering readable grant: 200 count 0 -> 403, D-10); Align291Spec (A2)'s
#         expires_at arms (the client now refuses them unsent, D-13).
#   996 = K-33-1 / K-34 / K-35-1, 0.8.3.29 + post-0.8.3.29 DRAFT 2, +29 Post29Spec: F156 2,
#         F157 3, F159 3, F160 item 1 4, items 3/6 2, item 4 1, D-15 3, D-16 5, F164 2, D-17 4.
#         Re-pointed, not added: ScopeAlgebraSpec's caller-exclude row (fail-OPEN -> ([], True),
#         F156); SignatureSlotSpec's refused puts (403 permission_denied -> 400
#         signature_path_conflict, D-17); OneFormSpec (7)'s SHA-256-form resource target (400
#         invalid_path -> 403 capability_denied, answered by scope, F164).
#   997 = + the CRS example (K-33 follow-up: check_resource_scope is §5.2's pseudocode whole).
#   1020 = 2026-10-24, + the twenty-three PT (pseudocode transcription) examples (PTSpec): one
#         row per §5.2 arm of signature_verifies (SV1-SV8), effective_targets (ET2 ET4 ET6
#         ET7; ET1 ET3 ET5 already covered) and check_resource_scope (CRS1-CRS11).
#   1022 = 2026-10-24, + PT CRS12 (empty effective set under a NEVER_MATCH grant exclude -> true)
#         and CRS13 (empty/absent targets -> true): check_resource_scope no longer hoists the
#         unmatchable-grant-exclude test or refuses an empty targets list (§5.2 pseudocode).
#   1023 = 2026-10-25, post-0.8.3.30 C DRAFT 2 (a signature means what its math says), net
#         +1: SignatureSlotSpec's 13 S-10 rows, Post29Spec's 4 D-17 rows and PeerIdOfSpec (b)
#         (the tree:put bind route) RETIRED; + 19 PostCSpec (NW 3 no write rule, CP 3
#         carrying persists nothing, RR 4 the read recipe at every reader, HP 1, AL 3
#         algorithm ignored, ST 4 strict Ed25519, UN 1). Re-pointed, not added:
#         GrantDispatchSpec (6d) (a forged signature over the genuine one now REPLACES it:
#         200 -> 403 permission_denied).
#   1043 = 2026-10-25, post-0.8.3.30 C DRAFT 5, +20 PostCSpec: SX 13 (the corpus load, the
#         eleven ed25519-strict vectors through Sig.ed25519Verify, the measured crypton
#         diagnostic), AL0 1 (algorithm removed), KP 6 (system/signature:keep). Re-pointed,
#         not added: RR1 / RR3 / RR4 (a relabel at a pointer is now FOUND: no field is
#         compared); TypeRegistrySpec's system/signature row is pinned AHEAD of the corpus.
#   1046 = 2026-10-25, M1 DRAFT 5 agreement, +3 PostCSpec: KP6 (decision 1: an entity of
#         another type at the pointer whose bytes verify is found; keep leaves it), KP7
#         (decision 2: a signature lacking signer / target / signature -> invalid_params),
#         KP8 (decision 3: keep-request / keep-result not published; exactly 54 types).
#   1049 = 2026-10-26, C DRAFTs 6 and 7, +3 PostCSpec: KP9 (an unverifiable key_type ->
#         400 unsupported_key_type), KP10 (held is a binding or a declared retention),
#         TR1 (§6.3 tree:put with entity absent / null removes; refused since v0.8.0).
#         KP10 and TR1 planted red. Inverted in place: KP8 (the keep types ARE published,
#         56 bound); Rev14Spec B1 scopes and B5 (links retained, granters only).
#   1062 = 2026-11-01, post-0.8.3.30 D DRAFT 2, +11 DDraft2Spec, +2 LiveSpec: EP1-EP5
#         (extract_peer through dispatch_path; NO_PEER; check_permission DENY), PO1-PO6
#         (put order path -> expected_hash -> binding test, both unwritable shapes), DX1-DX2
#         (dispatch-outbound: a refused target is 400 invalid_path, nothing dispatched).
#         Seven plants, each red on its named rows only.
#   1071 = 2026-11-03, K-C-15 (post-0.8.3.30 C DRAFT 10, D DRAFT 3; core eed0a1d), +9
#         KC15Spec: RT1-RT6 (a core retention ends when the grant / entry it serves is
#         unbound or replaced, per target, with controls), PO1-PO2 (put: path ->
#         admission -> expected_hash), RP1 (register / unregister read the pattern from
#         the effective target, canonicalized). Five plants, each red on its named rows.
#   1077 = 2026-11-09, core 0.8.3.32 (X-12, X-2), +6 Core32Spec: X12 request / configure /
#         register / delegate (a mint reads the presented capability, or delegate's parent,
#         in its granter's frame), X2 the remote keep's order (one row, every rung), FL keep
#         not in the floor. Re-pointed, not added: PostCSpec KP1-KP3, KP5, KP6, KP9, KP10 ask
#         the peer's OWN keep (ownKeep); KP3's carried-target row and KP4 the remote road
#         (KP4: keep grant alone 200 -> 403, keep + get P -> 200). Seven plants, each red.
#   1117 = 2026-11-19, core post-0.8.3.33 -I DRAFT 1 (amended) and -K DRAFT 2 + 11.1, +28
#         KDraft2Spec (issuance records at every site, the marker pin, store failures as
#         500/507 never absence, the 11.1 listing, K7's 207, K8's unbind, the restart, the
#         sweep) and +12 IDraft1Spec (the -I section-6 rows through the PD-2 gate).
#         Re-pointed to -I: IllTypedScopeSpec R2-relaxation, Fold24Spec V4a. Plant: the
#         marker pin removed -> K2c and K2e red.
#   1140 = 2026-11-27, core 0.8.3.34-.39 (spec-data v0.8.3.38 and v0.8.3.39), +13 Fold0838Spec
#         (RS1-RS3 the record is section 5.2 step 4b, after scope, validity and revocation;
#         NC1-NC2 the token nonce; MK1-MK2 a marker that does not land is 500/507; P1-P4 -P's
#         revoke-on-replace at authenticate and renew; M1-M2 -M's patterns_overlap) and +10
#         Fold0839Spec (A0, A-b, A-c, A-d -37-A at the sender; T1-T2 the target keeps its
#         clock; R1-R4 reentry_ancestors). Re-pointed: M1Rev11Spec's step-back row (the
#         nonce makes a same-millisecond mint a different root); TypeRegistrySpec pins
#         system/peer, protocol/error and delivery-spec AHEAD of the corpus and moves
#         token and execute/response. Ten plants, each red on its named rows.
#   1147 = 2026-12-02, core 0.8.4 §4.10(i) (-41-B DRAFT 11): resolving the counterpart's
#         address is inside the dial's one bound, +1 DialBoundSpec (a resolver that does not
#         answer; red at 25 s with the lookup put back ahead of the clock). The floor also
#         takes up the six examples added since 1140 without a raise.
#   1153 = 2026-12-02, K-02d-1 (keystone's reading of -42-A DRAFT 6 §4.2: the drain deadline
#         runs from the decision), +6 Draft6Spec (K-02d-1 a/b per binding; red x6 before).
#   1215 = 2026-12-07, core -F DRAFT 1 + Amendment 1, -E DRAFT 2 Am. 2, -A R8 (the go pilot
#         7f51b4f3 ported, plus F6 at both minted_under readers and F3 widened), net +9 on
#         the 1206 the suite held: + FoldFSpec 10 (F1a-F1d, F3a-F3c, F6, F-7, F-8), +
#         RoundESpec 4 (E3, E7a, E7b, E2b); - Fold0838Spec P1-P5 (-P's rule, withdrawn;
#         inverted as F1a-F1d). Inverted in place: Rev15Spec (F9r), M1Rev11Spec's ttl_ms 0
#         row (R8); re-pointed: KDraft2Spec (W3); TypeRegistrySpec pins system/handler and
#         system/handler/manifest ahead of the corpus (E2a).
#   1226 = 2026-12-07, core -G G1 + -F Amendment 2 (F7 row, F9): + FoldGSpec 11 (G-4 x2, G-1,
#         G-2 x2, G-3 x2, F-10, F9 fail-closed, F-9 + its control); plants: G1 out -> 7 G rows
#         red, F9 skip back -> F-10 and F9 fail-closed red.
#   1255 = 2026-12-07, pass 2 K-07f-1 (-H DRAFT 1, -F Amendment 3 F10-F13, -G Amendment 1
#         G4, drifts 1 and 3): + K07fSpec 17 (H-1, H-2, H-3, H2-covers, F-11, F-12,
#         F12-shapes, K5 x4, K6, G-5, K8 x3, K9); the floor also takes up AlignM1Spec's 12
#         (A1-A4), added at 1238 without a raise. Re-pointed: GrantDispatchSpec (4) and
#         (B2d), AlignM1Spec (A4) (403 -> 501, drift 1), FoldFSpec (F3a) (the expired root
#         is named, F10). Eleven plants, each red on its named rows.
#   1270 = 2026-12-07, K-07i-1 alignment: formalization FM-07d-1 F-14 (c); a null minted_under root is a root; AL-D.
#   1267 = 2026-12-07, pass 3 K-07i (-F Amendment 5 F14-F17, Amendment 4's F-13 row, -H
#         Amendment 1's H-4): + K07iSpec 12 (F-17, F17-null, F17-behalf, F17-seat,
#         F17-own-no-grant, F-14a/b/c, F-15, F-16, H-4, F-13). Re-pointed (F14 replaces
#         F9's fail-closed with an incomplete naming): FoldFSpec (F3b), FoldGSpec (F9 ->
#         F14), AlignM1Spec (A2-naming), K07fSpec (K5-naming). Seven plants, each red on
#         its named rows.
#   1273 = 2026-12-08, F-14 (d) (core 0.8.4.10 §6.2 Withdrawal, "its `data` not a map
#         included"): + K07iSpec 3 (F-14 (d) grants, F-14 (d) policy, F-14 (d) control);
#         the two non-map rows red before ('dataIsMap' at both authority homes).
#   1277 = 2026-12-08, E6 created_at first (core 0.8.4 / 0.8.4.10 §5.5 Validity, "this
#         test is decided before the interval test"): + Rev56Spec 4 (future created_at
#         with an expired / an empty interval, two controls); the two future rows red
#         before (capability_expired, the created_at test read only on a Valid interval).
#   1295 = 2026-12-08, K-08l-1 (core 0.8.4.11, arch -08-l §3): + K08lSpec 18 — the
#         created_at test at every link, the root included (request path, single and
#         multi-signer, and the stored-authority walker: own grant, its minted_under
#         root, a policy entry's root), §3.10's three types published (§9.5's conditional
#         class), and leaf-first validity rows (green before: this peer never combined).
#         Re-pointed: PostCSpec (KP8) 56 -> 59 bound. Six plants, each red on its named rows.
#   1331 = 2026-12-09, the M1 re-pin core 0.8.4.11 -> 0.8.4.13: + Repin0813Spec 30 (-K K1
#         carrier admitted, -K K2 structural pass incl. M3 and link-by-link order, -J the
#         recorded expression, -I the open-session index, §6.9a seed records, member
#         types' presence, revoke's other zero spellings, NEVER_MATCH at mint, §7.3 one
#         encoding at three sites, the author's deadline before every chain refusal),
#         + LiveSpec 4 (-I through dispatch-outbound), + RestrictionFailClosedSpec 2 (K1
#         carriers); re-pointed in place: LiveSpec R-j (2) (idle oversize now continues),
#         RestrictionFailClosedSpec's presented-carrier row (Deny -> Allow), the system/
#         handler floor pin, and five member-types fixtures that omitted params.
#   1347 = 2026-12-10, the M1 re-pin core 0.8.4.13 -> 0.8.4.15, net +16: + Repin0815Spec 17
#         (-L: the author's key_type KA1-KA5 + control, a single-sig granter's KG1-KG3 +
#         control, a multi-granter's uncounted signer KM1 + control, params under an unrun
#         format at member types PF1-PF3 + control, pre-admission PA) and + LiveSpec 4
#         (dispatch-outbound to a third peer, keystone decision 2026-12-10: D1 right peer,
#         D2 an impostor at the address, D3 no profile, D4 profile order and field rules);
#         - 5 DELETED with -I (core -O removes it at 0.8.4.15): LiveSpec (I1)-(I4),
#         Repin0813Spec (I6).
#   1349 = + LiveSpec 2 (the lead's addendum, 2026-12-10: D5 the dialed session stays open
#         and serves a renew; R1 the reentry EXECUTE carries no resource; D1 re-pointed to
#         assert no resource on the dial path).
#   1366 = core 0.8.4.15 → 0.8.4.18 (-N), 2026-12-21: + M1NSpec (12 U rows, the R and G
#         examples), ported from ocaml's m1_n.ml; six plants each red. Also takes up three
#         rows 66/69 examples (2026-12-11) that ran above a floor left at 1349.
#   1367 = + M1NSpec "N H" (rule 4's stored chain follows minted_under at every hop; decided
#         2026-12-21), P-N-HOP red.
#   1368 = + M1NSpec "N V" (rule 3's provenance read follows minted_under at every hop;
#         decided 2026-12-21), P-V-HOP red.
FLOOR="${HS_TEST_FLOOR:-1368}"

case "${1:-test}" in
  build) run 'cabal build --offline -f dev' ;;
  *)
    # No pipe: `cmd | tee` reports the exit status of tee. Capture, then read rc.
    rc=0
    out="$(run 'cabal test conformance --offline -f dev --test-show-details=direct' 2>&1)" || rc=$?
    printf '%s\n' "$out"
    if [ "$rc" -ne 0 ]; then
      echo "run-s2: cabal test FAILED (rc=$rc)" >&2; exit 1
    fi
    summary="$(printf '%s\n' "$out" | grep -E '^[0-9]+ examples, 0 failures' | tail -n 1 || true)"
    if [ -z "$summary" ]; then
      echo "run-s2: no '<N> examples, 0 failures' line — the suite did not report" >&2; exit 1
    fi
    case "$summary" in
      *pending*) echo "run-s2: $summary — a pending example counts as a failure" >&2; exit 1 ;;
    esac
    ran="${summary%% examples*}"
    if [ "$ran" -lt "$FLOOR" ]; then
      echo "run-s2: $ran examples, floor is $FLOOR — the suite SHRANK" >&2; exit 1
    fi
    echo "run-s2: OK — $ran examples, 0 failures, 0 pending (floor $FLOOR)"
    ;;
esac
