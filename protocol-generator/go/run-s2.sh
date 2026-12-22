#!/usr/bin/env bash
# S2 codec conformance — entity-core-protocol-go. Container-bound, sealed-offline.
#
# Added 2026-09-02 with the rest of the S2 sweep coverage. The module lives in
# `src/`, not at the peer root, so a naive `go test ./...` from here reports
# "directory prefix . does not contain main module" — which reads as a broken
# checkout rather than a wrong working directory.
#
#   ./run-s2.sh          # go test ./... (codec + peer unit suites)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"

# THE COUNT IS ASSERTED, NOT JUST PRINTED (R-W of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13,
# added 2026-10-01). `go test` exits 0 for a package whose tests were deleted, and the
# 0.8.3.x rules have NO oracle check — their unit tests are the only thing that
# measures them. Counted on TOP-LEVEL `--- PASS` lines (subtests are not counted, so a
# table that shrinks does not hide behind its rows). Any `--- SKIP` fails: a skip
# counts as a failure. Raise the floor in the same commit as the tests.
#   32 = the suite on 2026-10-01 including the seven R-c serve-bound tests.
#   38 = + six R-a check_caller_path tests (caller_path_test.go).
#   49 = + eleven R-d dispatch grant-validation tests (grant_dispatch_test.go).
#   54 = + five R-e reserved-code tests (hash_format_test.go).
#   58 = + four R-b peer_id_of tests (peer_id_of_test.go).
#   66 = + eight R-g resolve_peer_scope tests (peer_scope_test.go).
#   70 = + four R-i binding-not-form tests (binding_test.go).
#   75 = + five R-k/R-l regression pins (tag_and_order_test.go).
#   77 = + two R-j bounded-close tests (bounded_close_test.go).
#   83 = + six R-h deadline_ms tests (deadline_test.go).
#   90 = + seven R-T target-canonicalization tests (target_canonical_test.go, 0.8.3.20).
#  102 = + twelve R-f′ refusal-order tests (connect_order_test.go, §4.7 at 0.8.3.14).
#  103 = + one R-l′ row (grant_dispatch_test.go): uncovered caller at a bodiless handler is 403.
#  105 = + two R-n Level-2 pins (level2_test.go, 0.8.3.17).
#  106 = + one R-o own-signature test (own_signature_test.go, 0.8.3.18).
#  110 = + four R-m hash_type tests (hash_type_test.go, 0.8.3.16).
#  111 = + one concurrent request_id test (out_request_id_test.go): the §6.11(b) cross-talk race.
#  119 = 0.8.3.23 sweep: − seven R-T (target_canonical_test.go) and − eight R-g
#        (peer_scope_test.go), both WITHDRAWN by 0.8.3.21; + thirteen R-u
#        (one_form_test.go), + eight R-v (hello_timestamp_test.go), + two R-x
#        (non_canonical_ecf_test.go). binding_test.go's four are inverted, not removed.
#  120 = + one dialer request_id test (out_request_id_test.go): ClientConnection's
#        `reqCounter++` race, which hung run-s3's 8-way demux ~1 run in 300.
#  121 = + one Tranche A table test (tranche_a_test.go): the 28 L2 check_path_permission
#        cells, 50 arms, as ONE top-level test — its rows are table rows, not tests, so a
#        shrinking table is caught by the test's own 28-cell/50-arm count, not here.
#  125 = cohort reconciliation 2026-10-02: + two R1 dispatch_path wire tests
#        (dispatch_path_test.go), + two R2/R3 ill-typed-scope tests (ill_typed_scope_test.go).
#  126 = + one §5.5a subset-typing test (peers_subset_test.go, 2026-10-02): `peers` and
#        `operations` are covered under the id-scope grammar, not §5.4 path transforms.
#  128 = + two §5.5a constraint/allowance attenuation tests (grant_attenuation_test.go,
#        2026-10-02): grant_subset's constraint-retention and allowance-containment
#        loops and the non-map refusal, on chain verification and the request/delegate mint.
#  143 = post-0.8.3.23 proposal rev 1 (SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1,
#        2026-10-03): + six Q-7 received-depth tests (received_depth_test.go,
#        cbor_test.go TestMaxDepthBoundsEveryWalk), + two Q-3 declared-form path-guard
#        tests (path_guard_declared_test.go), + two Q-1/Q-2 mint-readability tests
#        (mint_readability_test.go), + one Q-5 pre-establishment invalid_path test
#        (preest_invalid_path_test.go), + two Q-6 well-formedness-line tests
#        (wellformed_line_test.go), + one Q-8 policy peer_pattern test
#        (policy_pattern_test.go), + one Q-4 initiator response-hello test
#        (initiator_hello_test.go).
#  151 = Q-R reconciliation after the first port (SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1,
#        2026-10-03): + eight R1–R8 wire tests (qr_reconcile_test.go): null optional = absent,
#        missing required dimension unreadable, grants shape, readability before the peers
#        form, short Base58 peer_pattern, up-front grant readability, unreadable chain link,
#        signed pre-handshake EXECUTE → 401.
#  162 = 0.8.3.24 fold (SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24, 2026-10-05):
#        + eleven V-1…V-5 tests (fold_0824_test.go): V-1 in_declared_form's digest
#        length (unit, mint, received grant, path guard, peer_pattern), V-2 non-map
#        constraints/allowances unreadable (dispatch, listing, PD-2), V-3 grant_readable
#        at check_path_permission and grant_subset, V-4 no relaxation from an unreadable
#        credential grant, V-5 hex peer_pattern at the active length.
#  174 = post-0.8.3.24 proposal rev 1 (SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1,
#        2026-10-05): + twelve tests (fold_post24_test.go): X-1 hex peer_pattern is
#        00 + 64 hex; X-5 0xFE allocated (unit, mint, received grant, hello/authenticate
#        still 400, policy + path); X-6 wrong-length peer_id is step 7; X-7 configure's
#        classification order; X-4 initiator form check; X-10 generic 503; verify rows
#        X-2 (address before verify_request, established) and X-9. Re-pointed in place,
#        not added: TestRmWrongDigestLengthIs{Structure→StepSeven},
#        TestReconWireUnauthenticatedInvalidPath{Keeps401→Is400}, Q-5's established
#        bad-signature rows, Q-8/R-5/V1h policy rows, Q-3's 0xFE row.
#  187 = post-0.8.3.25 proposal rev 4 (2026-10-07): the rev-3 S-7/S-13 tests (179 at
#        that tip — the floor was not raised with them) + eight in s7_rev4_test.go:
#        case (b) carried as the target, multi-granter withdrawal and count (+ landed
#        M6 local-signed), the per-revoker quota (sequential and concurrent), the
#        withdrawals subtree grow-only via tree put AND handlers/unregister, and the
#        S-13 constraints half (skip, not deny; constraint_keys carried).
#  194 = post-0.8.3.25 rev 4 S-10 (2026-10-07): + seven in s10_verify_before_bind_test.go —
#        verify-before-bind at Store.bindWhen (the one choke point): K-28 junk→genuine→junk
#        through tree:put at the local slot and at the caller's own slot, through envelope
#        ingest; the F-1 wrong-signer slot; target/signer/algorithm-as-entity-type; never
#        displaced and junk reclaimed; register/unregister's grant signature (Q-33 pin).
#  207 = post-0.8.3.25 revisions 5 + 6 (2026-10-08): + twelve in rev56_test.go — S-6/S-8
#        validity codes with skew S, capability_revoked after scope and expiry, the
#        marker's earliest expires_at and charged_to, the withdrawal record, rev-6
#        multi-granter audience, a withdrawal-killed root revoked (first use from
#        included), pre-threshold withdrawals and the held group, the root-grantee
#        quota, S-9 retention / every-link enforcement / grow-only subtree / the wire
#        (authenticate 401 peer_revoked, a live session ended) — + one in
#        rev56_restart_test.go (the quota count survives a restart). Inverted in place,
#        not added: TestS10RegisterBindsVerifiedGrantSignatureAnd{UnregisterRemovesIt →
#        UnregisterKeepsIt} (rev 5: unregister removes no signature).
#  214 = rev 5 + 6 fix-up (2026-10-08): + seven in rev56_fixup_test.go — the rev-6
#        audience rule HELD off by default (one test; the two audience tests run with
#        it on), S-8's §5.7 delegation edits (no-expiry child accepted outside the
#        max_delegation_ttl caveat, refused under it, child_ttl from min(created_at,
#        F + S), future-dated created_at refused, parent created_at not compared), and
#        go's authz_expired_1 reproduced.
#  217 = rev-11 fix-up (2026-10-11): + two in rev11_fixup_test.go — F1 `request` bounded
#        by the matched policy entry (grants and ttl_ms), F2 a live session is an S-9
#        retention dependency. (215 before it: the floor had not been raised to the
#        rev-11 round's count.) TestRev56PeerRevocationWire inverted in place.
#  219 = proposal revision 12 (2026-10-11): − eight tests of what it withdraws (S-9:
#        TestRev11CarriedRevocationDeniesOnlyItsRequest, TestRev11RevocationPersisted-
#        WhileDependedOn, TestRev11FixupLiveSessionIsADependency, TestRev56Forged-
#        PeerRevocationIgnored, TestRev56PeerRevocationEnforcedOnEveryLink,
#        TestRev56PeerRevocationWire; the multi-granter audience: TestRev11Audience-
#        AlwaysRequired, TestRev56MultiGranterAudience); + ten in rev12_test.go (X1–X3
#        absence pins, C1 revoke's capability_denied, C3 ttl_ms 0 expired, C4 delegate's
#        unresolved parent). TestRev11MarkerRevokedByAndResolvedExpiry renamed
#        TestRev11MarkerResolvedExpiry.
#  231 = proposal revisions 13 + 14 (2026-10-12): − seven tests of what they withdraw
#        (the marker's expires_at: TestRev56MarkerEarliestExpiry, TestRev11Marker-
#        ResolvedExpiry; rev 12's S-8 acceptance arm: TestRev56DelegationNoExpiryUnder-
#        FiniteParentAccepted; the default self-grant: TestRcBootstrapTreeTakesThe-
#        DefaultSelfGrant, TestRcDefaultSelfGrantShape, TestRcRegisterWithNoScopeTakes-
#        TheDefault; the delegate unresolved-parent mint: TestRev12DelegateUnresolved-
#        ParentIsNoFailOpen); + nineteen in rev14_test.go (X1–X3, B1–B9, K-37/K-38 with
#        admit twins, the raw-write confirm). Inverted in place, not added:
#        TestRdExpiredGrantIs{PermissionDenied → CapabilityExpired}.
#  240 = landed 0.8.3.26 (2026-10-13): + nine in rev15_test.go — a dead policy entry
#        (revoked parent, expired) still matches and grants nothing, default suppressed
#        at request and handshake; a handler grant with an unresolvable parent is
#        permission_denied; unregister at a non-handler path is 404 not_registered;
#        register/configure under an in-skew token is capability_expired; delegate's ⊆
#        admits equal; a persisted token is no presented capability; a policy entry's
#        parent is not linkage. Inverted in place, not added: TestRdExpiredGrantIs-
#        {CapabilityExpired → PermissionDenied}, TestRev14{RevokingTheRegistrantToken-
#        RevokesTheHandler, AnExpiredRegistrantTokenExpiresTheHandler} → …DeniesTheHandler,
#        and the unregister arms of TestRev11FormerlyReservedPathsAreOrdinary and
#        TestRev14RawWritesAndMarkerUnbindRestores (200 → 404 not_registered).
#  242 = + two §4.4 (0.8.3.26) rows in rev15_test.go: a dead matched entry's ttl_ms still
#        bounds the handshake floor token; its expires_at does not.
#  272 = the encrypted session (core 0.8.3.26 §4.0): internal/session (offer, flights,
#        transport, the 30-field known-answer replay from both roles), the peer's session
#        transport (session_peer_test.go, first_frame_test.go), the connect handler
#        rewritten for authenticate/renew (connect_order_test.go), and S0's two
#        empty-own-grant rows. Deleted with the plaintext connection: the hello-request,
#        nonce and half-open rows.
#  274 = M1 session alignment (273 at that tip — the floor was not raised with it): + one
#        §4.6 step 1 / §4.7 test (connect_order_test.go TestRfExactlyOneSessionProof:
#        two session-proofs, one valid → 401). Rows, not tests: the initiator's zero/two
#        proofs (first_frame_test.go), §4.2a's no-author non-connect EXECUTE → 401
#        not_session_author after the address gate (session_peer_test.go, inverted from
#        authentication_failed in place).
#  279 = re-pin at go 03e8b27: + TestC10PresentedMintedUnderIsRefused, TestK1K2Responder,
#        TestK1K2Initiator, TestK1K2Emitted (278 before c10; 274 the session floor).
#  288 = SPIKE tls13 (branch spike/tls13, carried onto dev by K-29-1; 275 at its base — the floor was one
#        behind): + eight in internal/session/tls13_test.go (the binding: loopback and
#        exporter, close order, hybrid group only, ALPN, no resumption, close_notify
#        without CLOSE is truncated, malformed messages, address naming) and five in
#        peer/channel_binding_test.go (both-binding loopback, K-1 at the responder and
#        at the initiator, truncation at the peer, one binding per listener).
#  300 = SPIKE plain (branch spike/plain, carried onto dev by K-29-1): + five in internal/session/plain_test.go
#        (loopback, binding value and messages; refusals close with no byte; truncation
#        by CLOSE alone; malformed messages; address naming) and seven in
#        peer/plain_test.go (three-binding loopback with parameters.channel; K-2 at the
#        responder; every response signed and naming its request; the caller discards
#        an unverified response; CLOSE proves not-admitted only on a secure binding;
#        the carried request, expires_at and once; an ecs listener refuses "ECP").
#        Inverted in place, not added: TestSessWhatASessionCarries (not_session_author
#        → 400 carried-without-expiry / 403 the carrier's grant); TestFirstFrameChecks
#        gains three K-2 rows.
#  305 = spike/plain K-28-1 (carried-request DRAFT 4 §3a, F117), as measured (300 was 3 under
#        the suite): + two in peer/k27_test.go
#        (a root whose hash does not bind is named by its recomputed hash; a typeless
#        root, with and without content_hash, by its request_id alone). Renamed in
#        place: TestUndecodedRootRefusedWithRequestIDOnly → TestRootNotAnExecuteNamedByItsHash.
#  306 = + TestResendOnANewConnectionIsANewRequestID (out_request_id_test.go; F108, both
#        allocators were per-connection counters).
#  314 = K-29-1, the M1 carry: spike/plain (308 at 2ed27aec) merged onto dev (+ C-10 and the
#        three TestK1K2*), + TestFoldTriggerResponse, TestFoldTriggerProof (FoldTrigger, F113:
#        emit first, enforce second; plants FT1-FT3). Absence rows inverted in place on ecs/tls13.
#  321 = K-29-1 alignment (align-brief AL-1…AL-7): + seven in peer/k291_align_test.go —
#        AL-1 the deadline before unresolvable_grantee and chain_depth_exceeded, AL-2 `once`
#        with no author is 400 on connect too, AL-3 a response failing the receive boundary
#        is discarded with no frame back, AL-4 routing by request_id AND request, AL-5 the
#        legacy arm's signature is over the root, AL-6 audience/deliver_token typed before
#        the address gate, AL-7 audience and once_max_ms declared. Re-pinned in place, not
#        added: three digests in type_registry_test.go (execute, hello, authenticate).
#  327 = the fold (core 0.8.3.27, built at the vendored 0.8.3.28; arch ROUTING-2026-10-16-d
#        §2.1): − TestFoldTriggerResponse, TestFoldTriggerProof (the switch is gone, and
#        FT1–FT3 with it) and − TestAL5LegacyArmSignatureOverTheRoot (the legacy arm is
#        gone); + nine in peer/fold_0827_test.go (responses held on every binding, proof
#        fields on every binding, `once` after operation-existence — compiled and
#        entity-native —, `once: false` ≡ absent, `once` with no author after the address,
#        the unreferenced mis-keyed entry, the response's signature over its root, a
#        response to nothing counted). Inverted in place, not added: the K1K2 absence rows,
#        TestK2ResponderRefusesOtherDeclarations' absent row, TestK1ResponderRefuses…'s
#        no-channel row, AL-6's deliver_token row (+ deliver_to, resource, bounds rows), and
#        one digest in type_registry_test.go (session-proof's two fields required).
#  329 = the fold's post-merge review (arch -16-d §2.3): + TestFoldSecondAnswerIsDiscarded
#        (fold_0827_test.go: §3.3 "has not had answered") and
#        + TestFoldAcceptedMalformedResponseIsProtocolError (deadline_test.go: §6.12).
#  330 = the M1 reconciliation round: + TestTLS13HandshakeCountsAgainstBudget (tls13_test.go:
#        §4.10 (g) on tls13; the peer already counted, and nothing asked — plant T5).
#  343 = amendment DRAFT 2 (K-31-1, PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-
#        CONTRADICTS-ITSELF): + thirteen in peer/draft2_test.go, one per ruling (F128, D-1,
#        D-2, D-4, D-5, D-6 receiver and sender, D-7, D-8, D-9, F135, Part B, the zero
#        grant.token), each planted red. Inverted in place, not added: AL-2's ping row
#        (400 → 501, D-7) and TestRfAuthenticateEstablishes' grant token (zero → non-zero).
#  344 = K-31-1 follow-up: + TestDraft2F128ValidityAfterHandlerResolution (draft2_test.go:
#        F128's order puts handler resolution (404) before validity — an expired or
#        not-yet-valid capability at a path with no handler is 404 handler_not_found;
#        amend-probe row f128_expired_cap_no_handler), planted red.
#  350 = amendment DRAFT 3 (K-32-1): + six in peer/draft3_test.go — D-10 (absent resource
#        checked on its prefix), D-11 (stated minimums at member types), D-12 (malformed
#        hash wins), D-13 receiver and sender (a connect EXECUTE carries no authoring
#        member), D-14 (exclude admitted) — each planted red.
#  362 = 0.8.3.29 + post-0.8.3.29 DRAFT 2 (K-33-1, K-34, K-35-1): + twelve in
#        peer/post29_test.go — F159, F160 item 1 (session proof, responder side; the
#        delivered grant), item 3 (+ item 6), item 4, item 5, F156, F157+F164, D-15, D-16,
#        D-17, C-5 — eleven plants each red. Inverted in place, not added: the S-10 slot
#        refusals (403 permission_denied → 400 signature_path_conflict, D-17).
#  363 = + TestPost29CheckResourceScopeIsThePseudocode (K-33 follow-up: effective_targets subject, the pattern arm).
#  364 = + TestPT (2026-10-24, pt_test.go): §5.2 pseudocode transcription — 19 rows, one per arm
#        of signature_verifies / effective_targets / check_resource_scope not already covered
#        (SV2–SV8, ET1 ET2 ET6 ET7, CRS2 CRS3 CRS5–CRS10); the floor counts top-level tests.
#  364 (unchanged, 2026-10-24): + PT CRS12 CRS13 as SUBTESTS of TestPT (checkResourceScope fixed
#        to the pseudocode: no hoisted grant-exclude test, no empty-targets refusal) — subtests
#        do not move a top-level floor, so it is NOT raised.
#  363 = proposal C DRAFT 2 (post-0.8.3.30, a signature means what its math says, 2026-10-25):
#        − six S-10 write-rule / auto-binding tests (s10_verify_before_bind_test.go) and
#        − TestPost29D17SignaturePathConflict (400 signature_path_conflict leaves §3.3);
#        + six in peer/c_test.go (no write rule, carrying persists nothing, stored
#        authority keeps only the link's signers, `algorithm` ignored, strict S < L, the
#        §3.5 read recipe at the §6.8 / §6.9a readers), each planted red. Inverted in place,
#        not added: TestRev11PutBinds{SignaturesOverThatEntityOnly → NoCarriedSignature},
#        TestRb{Ed25519SignerIsBound → Ed25519SignerVerifies},
#        TestRb{UnsupportedKeyTypeSignerIsNotBound → UnsupportedKeyTypeSignerDoesNotVerify}.
#  370 = proposal C DRAFT 5 (2026-10-25): + TestStrictNonCanonicalEncodingRefused
#        (ed25519strict_test.go: the y ≥ p / sign-bit decoder refusals, unobservable
#        through the corpus alone) and six in peer/c5_test.go — TestCStrictVectors (the
#        11-vector ed25519-strict corpus through VerifySignature, exact set: small-order and
#        non-canonical A/R pre-checks added over crypto/ed25519), TestCKeepInstalled,
#        TestCKeepStoresWhatVerifies, TestCKeepRepairsJunkLeavesGenuine,
#        TestCKeepDecidedByTheRequest, TestCKeepAuthorizedByTheOperation (system/signature:keep).
#        Rewritten in place, not added: TestCReadRecipeNotFoundHere →
#        TestCReadRecipeFieldsLocateMathJudges (item 2: no field compared at a pointer — a
#        relabel IS the signer's signature). Re-pinned: system/signature's type digest
#        (`algorithm` removed, item 7a).
#  372 = M1 DRAFT 5 agreement (2026-10-25): + TestCPointerComparesNoTypeField (decision 1:
#        no `type` compared at a pointer) and TestCKeepSignatureShapeIsInvalidParams
#        (decision 2: a shapeless `signature` member is 400 invalid_params).
#        TestCKeepInstalled inverted in place (decision 3: keep-request / keep-result NOT
#        published; the published type set is exactly the 54-type floor).
#  374 = C DRAFTs 6 and 7 (2026-10-26): + TestCKeepHeldIsVisibleRetention (held is a binding
#        or a declared retention) + TestTreePutWithoutEntityRemovesTheBinding (§6.3 removal,
#        refused since v0.8.0). Both planted red.
#  380 = D DRAFT 2 (post-0.8.3.30, 2026-11-01): + six in peer/kc13_test.go —
#        TestKC13ExtractPeer, TestKC13GrantCoversDeniesNoPeer,
#        TestKC13OutboundRefusedTargetIsInvalidPath (item 1, §5.2 extract_peer through
#        dispatch_path, NO_PEER), TestKC13RemovalRows, TestKC13PutPathBeforeCASAtTheHandler,
#        TestKC13PutPreconditionBeforeBindingTest (item 2, §6.3 put order). Five plants, each red.
#  415 = core 0.8.3.39 (2026-11-27): + four in peer/fold_0839_test.go (-37-A at the sender,
#        and reentry_ancestors). Three plants, each red. The floor had stood at 380 since
#        2026-11-01 while the suite grew to 411, because nothing raised it: 380 -> 415 in
#        one step, measured, not reconstructed.
#  416 = core 0.8.3.41 (2026-12-01): + TestFold41FailedReplacementMarkerUnbindsTheFreshRecord
#        (fold_0841_test.go, B1; planted red). Nine `once` tests re-derived from §2.10 in
#        place (0.8.3.40), none removed.
#  421 = the release drafts -41-A DRAFT 6, -41-B DRAFT 9, -41-C DRAFT 7 (2026-12-01): + five
#        in post41_test.go for the rows no oracle check drives (F4, F9's record re-read,
#        Z6's listing window and mode set, G14's dial bound), each planted red.
#        Re-derived in place, not added: TestDraft2ZeroGrantToken (Z-h: ZERO_HASH
#        establishes), TestSessFirstFramePreAdmissionRefusal (G1: no byte).
#  426 = PROPOSAL-POST-0.8.3.42-A DRAFT 3 P4 (2026-12-02): + three in p4_pipelined_bound_test.go
#        (what is pipelined behind an `authenticate` is judged after it; the two pipelined
#        rows red on the code before, the no-byte control planted red) and + two in
#        internal/session/input_through_test.go (InputThrough, PipelineSlack).
#  431 = PROPOSAL-POST-0.8.3.42-A DRAFT 5 (2026-12-02): + four in p4_draft5_test.go (P4-c's
#        count through the carrying message, K-02b-2; the drain not ended by (g) and bounded
#        by the drain deadline, not (f), K-02b-4 — each red before, and planted; only the
#        first authenticate answered, a pin) and + TestP4HoldsNothingPastTheCarryingMessage
#        (input_through_test.go, K-02b-3, red before). Inverted in place, not added:
#        TestP4InputThroughCountsToTheDeliveredByte → …CountsToTheMessageEnd.
#  437 = PROPOSAL-POST-0.8.3.42-A DRAFT 6 (2026-12-02): + six in p4_draft6_test.go (the unit's
#        later bytes given back, the drain's ends (i)/(iii)/(v), (f) met at the decision, P7-a).
#  438 = K-02d-1 (2026-12-02, keystone's reading of -42-A DRAFT 6 §4.2): + TestD6DrainDeadlineRunsFromTheDecision
#        (p4_draft6_test.go: the drain deadline runs from the decision, one budget for the refusal's write,
#        the CLOSE and the drain), red before on all three bindings.
#  446 = core -F Amendment 1 (2026-12-07): + five in fold_f_test.go — F3 widened (names the
#        root a stored `minted_under` entry rests on; fails closed on stored entries), F6 (both
#        minted_under readers agree on a dropped root record), F-7, F-8 — each planted red.
#        The floor was not raised with core -F DRAFT 1's four (441 at that tip, by subtraction).
#  452 = core -G G1 and -F Amendment 2 (2026-12-07): + four in fold_g_test.go (G-4 row 2 and
#        the serve bound; G-1 through runChain; G-2/G-3 at the tree handler's entry) and + two
#        in fold_f_test.go (F-10, F-9) — G1 and F9 each planted red. Inverted in place, not
#        added: TestF3WidenedFailsClosedOnStoredEntries' unresolvable-chain tail (skip → error).
#  457 = the M1 alignment round (2026-12-07): + five in align_m1_test.go — A1 (revoke and
#        configure call check_grant_covers on P; + its one disagreeing input, a non-token
#        presented as the capability), A2 (a non-bytes stored minted_under does not decode),
#        A3 (max_scope confers no grant: system/tree now has none), A4 (the no-scope predicate
#        sees only installed handlers) — each planted red.
#  469 = K-07f-1 (2026-12-07; core -H DRAFT 1, -F Am. 3, -G Am. 1, keystone drifts 1 and 3): + twelve
#        in k07f_test.go — H-1, H-2, H-3, H2's two readers (K1), F-11 (K2), the token-shaped
#        policy home (K3), F-12 (K4), null minted_under (K5), F13's null capability (K6), G-5
#        (K7), drift 1's 501 (K8), drift 3's no-grant own register (K9) — each planted red.
#        Rewritten in place, not added: grant_dispatch row 4 (403 → a scoped handler), the S0
#        end-to-end (system/tree rebound → an installed body), fold_f's two expiry rows, and
#        five own registers that needed a grant (now entity-native or scoped).
#  470 = K-07f-1 alignment: + TestAL3PolicyEntryDecodeIsTypeLevelAndAL2DeadTTL (AL2, AL3).
#  477 = core -F Am. 4/5 (F-13, F14-F17) and -H Am. 1 (H-4), 2026-12-07: + seven in
#        k07i_test.go — F-17 and its null-not-own-act row, F-14 (a)(b)(c), F-15, F-16, H-4,
#        F-13 — the F17, F14, F15 and H-4 rows each planted red. Rewritten in place, not
#        added: TestF3IssuedRootsForFailsClosed, TestF3WidenedFailsClosedOnStoredEntries (an
#        error and no roots → incomplete, judged roots named); five own registers re-pointed
#        to peerActHandlers (a null capability is no authority at register, F17).
#  479 = K-07i-1 alignment, 2026-12-07: + formalization FM-07d-1 F-14 (c) (planted red) and a null
#        minted_under root is a root (green from the start: go already read it so).
#  480 = + AL-D (an undecodable entry is listed and its root named; green at go from the build).
#  481 = 0.8.4.10 §6.2 *Withdrawal*, 2026-12-08: + F-14 (d) (k07i_test.go) — a token whose
#        `data` is not a map, at the grants or policy home, is listed unjudged (red before).
#  482 = 0.8.4 §5.5 *Validity*, 2026-12-08: + E6 created_at first (e6_created_at_first_test.go) —
#        a future created_at is not_yet_valid before an expired or empty interval (red before).
#  483 = 0.8.4.11 §5.5, 2026-12-08: + K-08l-1 the stored-authority walker applies created_at at every
#        link, entry and root included (k08l_test.go) — a past not_before no longer hides it (red before).
#  496 = M1 re-pin 0.8.4.11 → 0.8.4.13, 2026-12-09: + thirteen rows (m1_08413_test.go) — -K K1/K2,
#        -J (two), -I (three; removed at 0.8.4.15), the §6.9a seed records, member types'
#        required members (two), revoke's other zero spellings, */x at mint, §7.3's varint
#        One encoding at three sites; each planted red. TestS13's carrier row inverted (K1).
#  504 = M1 re-pin 0.8.4.13 → 0.8.4.15, 2026-12-10: − the three -I rows (m1_08413_test.go:
#        TestM1IOpenConnectionOnly{NoSessionDialsNothing, OpenSessionCarries,
#        FailedSendAnswersTheTransportsCode} — core -O removed the rule); + eleven in
#        repin_08415_test.go — -L (author and granter key_type, the multi-granter count,
#        params under an unrun format at member types, an included value's hash
#        pre-admission), dispatch-outbound dialing a third peer (five), K-09c-3 expires_at
#        on plain; each planted red.
#  510 = core 0.8.4.15 → 0.8.4.18 (-N), 2026-12-21: + three in m1_n_test.go (TestNMintCaveats 12
#        rows, TestNRequest 6, TestNRegister 5), ported from ocaml's m1_n.ml; six plants each red.
#        Also takes up three rows 66/69 tests (2026-12-11) that ran above a floor left at 504.
#  511 = + TestNOwnBehalfHops (rule 4's stored chain follows minted_under at every hop; decided
#        2026-12-21), P-N-HOP red.
#  512 = + TestNProvenanceThroughOwnBehalfHops (rule 3's provenance read follows minted_under at
#        every hop; decided 2026-12-21), P-V-HOP red (the H2 and H3 rows, nothing else).
FLOOR="${GO_TEST_FLOOR:-512}"

# GOWORK=off: cmd/ is its own module with a local replace; without this the
# workspace forces -mod=mod errors. CGO_ENABLED=1: the session's cryptography is the
# codec C-ABI's session.c over libsodium (static), compiled by cgo. -tags ecseeds
# compiles the TEST build of it (seeded ephemerals for the known-answer test); the
# release check below proves the peer binary, built without the tag, has none of it.
# No pipe: `cmd | tee` reports the exit status of tee.
out="$(podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
  -v "$REPO_ROOT":/work -w /work/protocol-generator/go/src \
  entity-core-keystone/go:latest \
  bash -lc 'CGO_ENABLED=1 GOWORK=off go test -tags ecseeds -v -count=1 ./... && CGO_ENABLED=1 GOWORK=off go build -o /tmp/go-host ./cmd/host && n=$(go tool nm /tmp/go-host | grep -c "ec_session_new_seeded\|ec_session_test_split_keys\|gotest_" || true) && echo "release-seeded-symbols: $n" && [ "$n" -eq 0 ]' 2>&1)" || {
  echo "$out"; echo "run-s2: go test FAILED" >&2; exit 1; }
echo "$out" | grep -E '^(ok|FAIL|---)' || true

skipped="$(printf '%s\n' "$out" | grep -c '^ *--- SKIP' || true)"
if [ "$skipped" -ne 0 ]; then
  echo "run-s2: $skipped test(s) SKIPPED — a skip counts as a failure" >&2
  exit 1
fi
ran="$(printf '%s\n' "$out" | grep -c '^--- PASS' || true)"
if [ "$ran" -lt "$FLOOR" ]; then
  echo "run-s2: $ran top-level tests passed, floor is $FLOOR — the suite SHRANK" >&2
  exit 1
fi
echo "run-s2: OK — $ran top-level tests passed, 0 skipped (floor $FLOOR)"
