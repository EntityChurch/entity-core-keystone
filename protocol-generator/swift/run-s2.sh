#!/usr/bin/env bash
# S2 codec conformance — entity-core-protocol-swift. Container-bound, sealed-offline.
#
# Added 2026-09-02 with the rest of the S2 sweep coverage.
#
# --security-opt label=disable is required, not cosmetic: swift-crypto's
# BoringSSL sources `#include` .cc.inc files out of .build/checkouts, and under
# the default SELinux label the compiler gets "Permission denied" on them —
# which surfaces as a BoringSSL compile error plus an llbuild SQLite assertion
# failure, neither of which points at the label.
#
# THE COUNT IS ASSERTED, NOT JUST PRINTED. `swift test` exits 0 for a suite that
# ran 69 cases and for one that ran none — a dropped test file, a mis-declared
# target, or a filter that matches nothing all leave this gate green. That is the
# gate-that-examined-zero-things shape the charter names, and the enforcement it
# asks for is one line: require the executed count to be at or above the floor.
#
# About the "0 tests in 0 suites" line at the end of the output: that is the
# swift-testing runner, which Swift 6 runs alongside XCTest. This package has no
# `@Test` functions — every test file is XCTestCase — so it correctly reports
# an empty run. It is not a broken target and not a silent skip; the 69 XCTest
# cases below it are the suite. If swift-testing cases are ever added, that line
# changes and the XCTest floor here still holds.
#
#   ./run-s2.sh          # swift test + count assertion
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"

# RAISED 713 -> 714 (2026-12-21, core -C Am. 9 rows 66 and 69): Core08415Tests.testRow69…, an author / a
# delegating granter naming no key_type string (absent, an integer) -> 401 / 403, rot13 the named 400 (in process
# and on dispatch). Changed in place: AmendDraft2Tests.testD9… and AlignK30Tests F5 (deliver_token is declared,
# row 66: 400 invalid_request; the open-member arms use x_extension_member).
# RAISED 706 -> 713 (2026-12-10, the M1 re-pin core 0.8.4.13 -> 0.8.4.15): Core08415Tests, 10 cases — -L
# (author key_type not verified 400 unsupported_key_type x3 arms + 401 control; single-sig granter 400, root 403,
# on dispatch; a multi-granter's unverifiable signer not counted; params under an unrun format 400
# unsupported_content_hash_format at member types, malformed wins, and on connect:renew over a session;
# pre-admission's three hash sites), the dispatch-outbound third-peer dial (right peer 200, priority order,
# transport_type mismatch and no profile 503 service_unavailable, the wrong peer at the address reads no frame),
# K-09c-3 (`expires_at` over plain: reentry, dial, PeerClient.execute). REMOVED 3 (-O removes -I):
# Core08413Tests.testINoOpenSessionDialsNothing, testIOpenSessionCarriesInEitherDirection,
# testIMarkIsNeverOnTheWire; testIFailedSendAnswersTheTransportsCode renamed testFailedReentrySend…, unmarked.
# Changed in place: Rev11Tests.testD8… (an ed448 granter: 403 -> 400 unsupported_key_type, -L),
# Fold0839Tests.call (the context names its session peer — the caller — so the echo stays the reentry).
# Plants in Core08415Tests' header.
# RAISED 694 -> 706 (2026-12-09, the M1 re-pin core 0.8.4.11 -> 0.8.4.13): Core08413Tests, 12 cases — -K K1
# (a carrier is not denied for its own caveats; a link delegated from it is), -K K2 (pass 1 — type, M3,
# NEVER_MATCH — precedes pass 2's formats), -J (`expression` recorded at register; only it runs: 403
# permission_denied, unbound 501), -I x4 (the dispatch mark core -O removed at 0.8.4.15; three of its rows
# deleted then, the failed-send row kept unmarked), §6.9a seed records, member-type presence, revoke's other zero spellings 400 invalid_params, `*/x`
# at mint 400 invalid_path, the nine-byte varint bound. Changed in place: RestrictionFailClosedTests (the
# presented token's own unknown caveat moved from deny to antecedent, -K K1), TypeRegistryTests (system/handler
# ff85b74c… -> 580b25a3…, -J). Plants in Core08413Tests' header.
# RAISED 680 -> 694 (2026-12-08, K-08l-1, core 0.8.4.11: §5.5's four tests at every link, the root and stored
# authority included; §3.10's three types published; `validate` 501): K08lTests, 14 cases — the root's created_at
# test (single-signer, chain root, K-of-N root), the own grant / minted-under entry / persisted-chain root / seed
# entry / policy entry over a future-dated root, the three types bound as the blocks render, validate 501 after
# check_permission, leaf-first (two rows). Changed in place: SignatureKeepTests' published count 56 -> 59.
# RAISED 676 -> 680 (2026-12-08, E6, core 0.8.4 §5.5 Validity: a link's created_at test is decided before its interval test): Rev56Tests,
# 4 cases — testE6CreatedAtFirst* (future created_at + expired / empty interval -> 403 capability_not_yet_valid;
# controls: an ordinary created_at + expired -> capability_expired, future created_at + outlives parent -> capability_denied).
# RAISED 675 -> 676 (2026-12-08, F-14 (d), core 0.8.4.10 §6.2: a non-map token at an authority home is unjudged).
# RAISED 672 -> 675 (2026-12-07, K-07i-1 alignment: formalization FM-07d-1 F-14 (c); a null minted_under root is a root; AL-D).
# RAISED 663 -> 672 (2026-12-07, K-07g-1 / K-07i: -F Amendment 4 F-13 and Amendment 5 F14-F17, -H Amendment 1
# H-4): K07iTests, 9 cases — F-17 (own behalf beyond its grant -> 403 scope_exceeds_authority; within -> minted
# under it; not covering register -> 403 capability_denied; a null capability, not the own act -> 403
# capability_denied), F-14 (a)/(b)/(c), F-15 (authenticate + request ceiling), F-16 with its exact control,
# H-4, F-13. Changed in place: the naming answers `IssuedRoots` (FoldFTests.testF3IssuedRootsForFailsClosed,
# M1AlignTests, K07fTests.testK5 now assert INCOMPLETE where they caught a throw), every peer-own
# `registerHandler` call names `.ownAct`, ServeBoundTests registers under the owner capability. Plants in
# K07iTests' header.
# RAISED 646 -> 663 (2026-12-07, K-07f-1 pass 2: core -H DRAFT 1, -F Amendment 3 F10-F13, -G Amendment 1
# G4, keystone drifts 1 and 3; 651 ran before it): K07fTests, 12 cases — H-1, H-2, H-3, check_grant_covers'
# type test, F-11, F-12, K5 x2 (null minted_under absent: stored readers + naming; presented chain), K6 (F13:
# a null caller capability is no authority), G-5 (the matched entry), K8 (tree-written compiled empty-scope
# handler -> 501), K9 (the peer's own register of one writes no grant). Changed in place: FoldFTests.testF3
# (F10: an expired root IS named), GrantDispatchTests (B2 registered row -> 501, row 4 / 4' / R-l' re-pointed
# to a declared scope), M1AlignTests.testA4 (-> 501), Rev14Tests.testX3 (no grant), and the rows that read a
# peer-own register's grant now declare a scope (KDraft2, Fold0838, Rev56, Rev12, SignatureMath, ServeBound).
# Plants in K07fTests' header.
# RAISED 640 -> 646 (2026-12-07, core -G DRAFT 1 G1 + -F Amendment 2 F7/F9): FoldGTests, 6 cases — G-1
# (listing, through dispatch), G-2/G-3 (at the tree handler: no omitted-resource route reaches a path
# here), G-4 (row 2), F-9, F-10. Changed in place: FoldFTests.testF3IssuedRootsForFailsClosed (F9:
# a refused entry is no longer skipped — inverted to an error). Plants in FoldGTests' header.
# RAISED 633 -> 640 (2026-12-07, core -F DRAFT 1 + Amendment 1, -E DRAFT 2 Am. 2, -A R8, ported from the
# go pilot): FoldFTests, 10 cases — F1 x2 (a mint revokes nothing; the inversions of Fold0838Tests' .38/.41
# rows, which are REMOVED: -3), F3 x2 (every root named; fail closed), F3 widened (the roots stored
# authority rests on, the record dropped), F6 (both minted_under readers agree), F-7, F-8, E3, E7.
# Changed in place: Release41Tests.testF9… (inverted: a dropped record leaves the handler served),
# Rev11Tests.testF1EntryTTLCaps… (R8: ttl_ms 0 → 403 capability_expired, nothing recorded),
# TypeRegistryTests (E2a: system/handler ff85b74c…, system/handler/manifest c4b837b7…).
# RAISED 631 -> 633 (2026-12-02, K-02d-1, keystone's reading of -42-A DRAFT 6 §4.2: the drain deadline
# runs from the decision): DrainFromDecisionTests, 2 cases — DD1/DD2, a stalled refusal / CLOSE write ends
# within the drain deadline measured from the refused authenticate (every binding).
# RAISED 627 -> 631 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 6): Draft6Tests, 4 cases — K1a/K1b
# (K-02c-2: a later message's len16 ‖ type, or a whole CLOSE, in the tls13 record carrying the first
# frame's end is given back; control one byte past), P7a (a CLOSE before the authenticate ends the
# session with no byte, every binding), D3 (K-02c-3 (i): the drain ends AT the initiator's CLOSE).
# RAISED 618 -> 627 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 5, K-02b-3/-4): HoldAndDrainTests, 5
# cases — H1 the hold (tls13: the record carrying the first frame's end, nothing past it), D1/D2 the
# drain (not ended by (g), a size cap, an undecodable frame or §4.10(f)), O4 no byte on the other
# pre-establishment exits, O5 only the first authenticate answered. 622 ran before them.
# RAISED 612 -> 617 (2026-12-01, the release drafts -41-A DRAFT 6, -41-B DRAFT 9, -41-C DRAFT 7):
# Release41Tests, 5 cases — the rows no oracle check drives: -C F9 (the minting chain's root record
# re-read at dispatch), F4 (manifest_pattern_mismatch), F3 (requested_scope from the request), -B G3 (a
# repeat is served) and G14 (the dial bound). Changed in place: AmendDraft2Tests.testZero… (Z-h/Z-i),
# BoundedCloseTests (the 16 MiB bound is the largest ADMITTED payload).
# RAISED 611 -> 612 (2026-12-01, core 0.8.3.40–.41): Fold0838Tests.testFold41…, 1 case — B1, a failed
# replacement marker unbinds the fresh issuance record (plant P5 in the file header). Re-derived in
# place, from §2.10 (`once` leaves the core): AlignK29Tests.testAL2…, AlignK30Tests.testF1…/testF2…,
# AmendDraft2Tests.testD7…, CarriedRequestDraft7Tests.testS2…/testO1…/testO2…, and the three type
# renders in TypeRegistryTests (authenticate c3b51a03…, hello 71cc75da…, execute 002dedb6…).
# RAISED 598 -> 611 (2026-11-27, core 0.8.3.34–.39 + arch -27-a's four type rows): Fold0838Tests, 8
# cases — the record is §5.2 step 4b after scope/validity/revocation, `nonce` on every runtime mint, a
# failed marker is 500, -M's patterns_overlap, -P's revoke-on-replace and its failed marker; Fold0839Tests,
# 4 cases — -37-A's sender bound (A-a…A-d), the target still reading its clock, and §7a.1's
# reentry_ancestors (presented arm only; in the bundle; in the outbound included);
# TypeRegistryTests.testCoreBlocksAreTheSpecBlocks, 1. Changed in place: KDraft2Tests.testK5…,
# Rev14Tests.testB4…, CarriedRequestDraft7Tests.testS1… (-P revokes a replaced handshake token),
# AmendDraft2Tests.testD2… (delivery-spec.operation optional). Plants in each new file's header.
# RAISED 581 -> 598 (2026-11-19, post-0.8.3.33 -I DRAFT 1 + -K DRAFT 2 §11.1): KDraft2Tests, 13
# cases — the -K §8 rows against injected store faults and an injected restart (dropped record →
# capability_denied; marked root, record re-bound or dropped → capability_revoked; off-protocol root
# denied then recorded; failed record write at authenticate/request/register → 500, no token; restart
# under the same key → every earlier root denied; the record sweep; 207 on a consumer halt; 500 on a
# failed unbind). IDraft1Tests, 4 cases — the -I §6 rows. Plant (marker pin removed) in KDraft2Tests'
# header.
# RAISED 576 -> 581 (2026-11-09, core 0.8.3.32 X-12 + X-2): X12MintFrameTests, 3 cases — request,
# configure and register read the mint in this peer's frame and the presented capability in its
# granter's (§5.5a surface 4), delegate the parent link in its granter's; X2RemoteKeepTests, 2 cases
# — a remote caller's keep walks §6.2's order (P named, signer = author, get P, held = bound at P),
# and keep is not in the discovery floor. Plants in each test header.
# RAISED 571 -> 576 (2026-11-03, post-0.8.3.30 C DRAFT 10 item 3c + D DRAFT 3 item 2, K-C-15):
# KC15Tests, 5 cases — a register/configure retention ends when its grant or entry is no longer
# bound (unregister, removal, replacement without L; control: replacement with L keeps it), put's
# admission between the path check and the precondition (wire and handler arms), and register's
# pattern read from the canonicalized effective target. Plants P1-P6 in the test header.
# RAISED 564 -> 571 (2026-11-01, post-0.8.3.30 D DRAFT 2, K-C-13): DDraft2Tests, 7 cases —
# extract_peer through dispatch_path (NO_PEER), check_grant_covers on NO_PEER, dispatch-outbound's
# refused target (400 invalid_path, nothing sent), and §6.3 put's order (403 before 409 before 404,
# zero-hash and guessed-hash rows, wire and handler arms). Each named plant reddens its rows.
# RAISED 561 -> 564 (2026-10-26, post-0.8.3.30 C DRAFTs 6 and 7): SignatureKeepTests + three —
# testKeepHeldIsVisibleRetention (held is a binding or a declared retention),
# testKeepUnverifiableKeyTypeIsUnsupportedKeyType (ml-dsa-65, slh-dsa-sha2-128s, ed448, unknown →
# 400 unsupported_key_type), testTreePutWithoutEntityRemovesTheBinding (§6.3 removal, refused since
# v0.8.0). testKeepTypesAreNotPublishedAndTheFloorStays54 inverted in place (A-K40-8: published,
# 56 bound). Plants (held reads the content store; removal refused; step c answers
# signature_unverified) reddened exactly those three.
# RAISED 558 -> 561 (2026-10-25, M1 DRAFT 5 agreement): SignatureKeepTests + three —
# testKeepTypesAreNotPublishedAndTheFloorStays54 (decision 3), testPointerComparesNoTypeField
# (decision 1), testKeepShapelessSignatureIsInvalidParams (decision 2).
# RAISED 530 -> 558 (2026-10-25, post-0.8.3.30 C DRAFT 5): SignatureKeepTests (11 cases — the
# `system/signature:keep` §6 rows, the ed25519-strict corpus through Signing.verify, the library
# measured alone, the byte-level pre-checks, algorithm removed) and PT RR8/RR9; the floor had sat at
# 530 through DRAFT 2's +15, so it is set to the executed count.
# UNCHANGED at 506 (2026-10-21, post-0.8.3.29 DRAFT 3 F170): three Post29Draft2Tests changed in
# place — the §4.7 decoy now signs the proof for itself (signer = its own hash), is planted sorted
# before and after the honest entity (both asserted seen), and the kept entity must be the floor
# identity entity; a signature naming a non-floor `system/peer` is now REFUSED. Plants (no floor
# guard + lowest hash; no floor guard + first seen) each reddened all three.
# RAISED 528 -> 530 (2026-10-24, PT CRS12/CRS13): checkResourceScope's NEVER_MATCH grant-exclude
# test moved from above the target loop into both arms of it, as §5.2 places it; no empty-targets
# refusal. Plants (re-hoist; add an empty-targets guard) reddened CRS12 and CRS13 respectively.
# RAISED 506 -> 528 (2026-10-24, PT: §5.2 pseudocode transcription at v0.8.3.29). +22
# PseudocodeTranscriptionTests, one row per arm of signature_verifies (SV1-SV8),
# effective_targets (ET2/4/6/7) and check_resource_scope (CRS1-CRS10); ET1/3/5 and CRS11 were
# already exact in ScopeAlgebraTests. Plants (signer equality; caller-exclude skip; pattern-arm
# coverage verdict) and the rows each reddened are in that file's header.
# RAISED 491 -> 505 (2026-10-20, K-33-1/K-34/K-35-1: 0.8.3.29 + post-0.8.3.29 DRAFT 2), then 506 (the K-33 follow-up: checkResourceScope derives its subject from effectiveTargets, §5.2). +12
# Post29Draft2Tests (F157+F164 admission; F159 request / chain link / multi-sig constituent,
# F160.4 response, F160.2 the §4.6 proof — each with a non-verifying decoy, 24 trials, both
# iteration orders asserted seen; F160.3 decoy system/peer and the one-candidate pair; F160.6 a
# real dial that completes only if the recorded identity is the verified candidate; D-15; D-16 x2)
# +2 SignatureSlotTests (D-17: refused, binds nowhere, never relocated; ingestion skips). Changed
# in place: SignatureSlotTests' six slot refusals 403 permission_denied -> 400
# signature_path_conflict (D-17); ScopeAlgebraTests' fail-open caller exclude -> F156's [].
# RAISED 484 -> 491 (2026-10-18, K-32-1: amendment DRAFT 3, Part D's D-10..D-14). +7
# AmendDraft3Tests: D-10 (a `get` with no `resource` checked on its prefix, 403; absent ==
# `targets: [""]` under a catch-all), D-11 x2 (`targets: []` and `request_id: ""` at member
# types; the wire refusal's own `request_id`), D-12 (malformed before unsupported, both sort
# orders x16), D-13 x2 (connect + audience/expires_at -> 400 at step 4 after 501/409; the
# builder sends a bare connect EXECUTE), D-14 (every `exclude` entry admitted, 400 invalid_path).
# Each row's plant (revert that fix) reddened it; the log is the K-32-1 report.
#
# RAISED 468 -> 484 (2026-10-18, K-31-1: amendment
# PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF DRAFT 2). +16
# AmendDraft2Tests, one per ruling: F128 (resource admission 400 invalid_path before handler
# resolution and scope; 404 before validity), D-1 (member types at §4.7 step 1a), D-2 x2 (the
# declared types in full, `params` binds; the permission path REFUSES an unreadable `resource`
# — keystone's own skip), D-4 (cause-major boundary), D-5 (any verifying author signature),
# D-6 x2 (connect + author/capability -> 400 at step 4; the builder never authors a connect
# EXECUTE), D-7 (`once` on connect at step 4: 501/409/400), D-8 x2 (`""` on a refusal that read
# no id; the sender never writes `""`), D-9, F135, Part B x2, the zero `grant.token`. Each row's
# plant (revert that fix) reddened it; the log is the K-31-1 report.
# RAISED 466 -> 468 (2026-10-16, K-30 reconciliation round: the five M1 peers made uniform).
# +1 CarriedRequestDraft7Tests.testK4AcceptedButMalformedIsProtocolError (§6.12: a response the
# caller ACCEPTS but that is malformed — an error with no `code`, no `status`, no `result`, a
# status that is not a uint — ends as 502 protocol_error, not relayed; a well-formed error is
# relayed). +1 ChannelBindingTests.testT8TheTLSResponderChargesEveryInputByteFromTheFirst
# (§4.10 (g), TLS13 §1: the tls13 responder's budget equals a relay's count of what it was sent,
# after the handshake and after a pre-establishment frame; a budget under one handshake ends it —
# red before the fix by 22 bytes, one record's header and tag). Changed in place: B1 runs the 24
# CHECKS.md rows and asserts 24 PASS per binding (was: exit status only, 12 rows);
# TypeRegistryTests pins session-proof at 2a6b5a26… (`channel`/`declarations` required, R-1).
# RAISED 443 -> 466 (2026-10-16, K-30-1: the fold, core 0.8.3.27 built to 0.8.3.28, and the
# `tls13` and `plain` bindings). +9 AlignK30Tests (F1 the `once` step after operation-existence:
# `frob`+once -> 501 unsupported_operation, never once_unsupported, permission still first; F2
# once:false is absent; F3 every authored request on `plain` is unprotected; F4 an UNREFERENCED
# mis-keyed `included` entry -> 400 hash_mismatch, signed, no `request`; F5 member types type
# `deliver_to`, never `deliver_token`; F6 parameters.channel on every session record, suite per
# binding; F7 a CLOSE over plain proves nothing (connection_broken), over ecs not-admitted; F8 a
# response altered over plain is discarded; F9 the operation-existence table is the handlers'
# own). +14 ChannelBindingTests (PLAIN P1-P6, TLS13 T1-T7 incl. §6's refusals and the exporter
# against the shared vector and the stack's own key log; B1 the 12 interop check rows against
# this host on all three bindings). Changed in place, the switch flipped: CarriedRequestDraft7's
# K1/K2 (the trigger's off/on arms -> the fold's discard and the bare-proof refusal), AlignK29's
# AL-5 (F127: only a root signature counts, now a discard row), every test response signed and
# named (LoopbackSupport.responseBytes), the authenticate helper sends channel+declarations.
# RAISED 436 -> 443 (2026-10-16, K-29-1 alignment round — one cohort reading per split point):
# +7 AlignK29Tests: testAL1DeadlineBeforeTheChainStep (403 request_expired before 401
# unresolvable_grantee x2 and 400 chain_depth_exceeded; a bad signature still 401),
# testAL2OnceWithNoAuthorOnRenew (renew + once:true -> 400, signed and named; once:false absent),
# testAL3BoundaryFailingResponseIsDiscarded (7 boundary failures of a signed, named response:
# no frame back, timeout, counted), testAL4RoutedByRequestIDAndName, testAL5OnlyARootSignatureCounts,
# testAL6MistypedOnAClosingSession (503 first), testAL6MistypedBeforeTheAddressGate (400
# invalid_request, not invalid_path). AL-1..AL-6 green from the start; plants Q1-Q6b (listed in
# the file's header) each reddened its row. AL-7 changed in place: TypeRegistryTests pins
# execute (+audience, system/peer-id?), hello and authenticate (+once_max_ms) at the candidate
# oracle's render — red before the TypeRegistry.swift change.
# RAISED 408 -> 436 (2026-10-16, K-29-1: the carried-request proposal at DRAFT 7, `ecs` only).
# The suite was 413 before the carry. +20 CarriedRequestDraft7Tests (the name KAT and the
# length-first order; F121's closed wrapper, the width rule, F119/F118 and the binding — each
# refused with no `request`; every response signed and named past the boundary, 503
# session_closing included; the broken copy; §5.2's new order and `once` last; the carried
# request on its own capability; the caller and F113's fold trigger, OFF and ON; the F122
# encoder; (a2)'s mid-frame end). +2 RequestIDTests (F108: a resend on a new connection, and
# dispatch-outbound's id fresh rather than derived; the server-id row rewritten onto
# Wire.freshRequestID). +1 TypeRegistryTests (execute / execute/response pinned, byte-identical
# to the go and haskell spike renders). Changed in place: SessionConnectTests' two
# not_session_author rows (now 400 invalid_request, a carried request with no expires_at),
# DepthBoundTests' envelope-level positive control (moved into `included` — an unknown envelope
# key is refused by F121), ScopeAlgebraTests' three truncation rows (`.endedMidFrame`).
# RAISED 398 -> 408 (2026-10-13, M1 session alignment — three cohort readings of 0.8.3.26):
# +10 SessionAlignTests. A1 exactly one session proof (§4.6 step 1, §4.7): two proofs, one valid
# -> 401 authentication_failed; zero -> 401; one -> established; the initiator refuses a first
# frame with two or zero. A2 §4.2a governs a no-author non-connect EXECUTE: 401
# not_session_author after the address gate (foreign -> 400 invalid_request, bad path -> 400
# invalid_path); author = session peer proceeds. A3 §3.13 system/connection/{peer_id}/{session}
# written active at establishment (responder and initiator), updated to closed (not unbound),
# closed entries bounded at Peer.maxClosedConnections = 64. Red first: 5 tests, 12 failures
# (A1 two-proof, A2 no-author, A3 x3); 5 green from the start (zero proof, one proof, initiator
# first frame, address-first, author proceeds). Changed in place: Rev11 F3 and Rev12 X1's
# "nothing about W is bound" set aside the §3.13 session entry.
# RAISED 355 -> 398 (2026-10-13, core 0.8.3.26 §4: the encrypted session replaces the plaintext
# connection). +40 NEW: SessionKATTests 5 (session-vectors.json replayed from both roles, 37/37
# fields), SessionLayerTests 17 (offer, flights, retry, malformed flight 1, aborts, lengths,
# fresh ephemerals, §7.2 key check, transport, malformed messages, nonce 2^64-1, replay, (g)),
# SessionConnectTests 18 (first frame, refused authenticate coded then closed, pipelining,
# renew incl. the dead-entry mint and (h), not_session_author and the address table, audience,
# symmetry both ways, close in both directions, truncation, nonce-order writes, declared bounds,
# state keyed by session). +1 CallerPathTests.testHandlerDeclaringNothingServesNothing (S0: an
# empty own grant serves nothing; green from the start — this peer was not fail-open). +1
# TypeRegistryTests.testConnectTypesAreThe0_8_3_26Shapes (floor 54). REWRITTEN with the hello
# request and the nonce gone: ConnectOrderTests 16 -> 17, HelloTimestampTests 8 -> 6 (DELETED
# testRvOptionalListsAreTyped, testRvHalfOpenPingIs501), InitiatorHelloTests 6 -> 8; changed in
# place: BindingTests, AddressFloorTests X3/X5e/X6/X10, OneFormTests (1)/(1b), HashFormatTests'
# declaration rows, QReconciliation R8, InvalidPathPreAuth Q5 pre-est (inverted: no frame),
# NonCanonicalECF/WellFormedness/DepthBound (driven on an established session, probe = renew),
# ScopeAlgebra's read-site rows (inside the session).
# RAISED 347 -> 355 (2026-10-13, landed 0.8.3.26's §6.2/§6.8 rulings): +9 Rev15Tests (R1 x2 a dead
# policy entry still matches and grants nothing; R2 x2 a handler grant whose parent fails is
# 403 permission_denied; R3 unregister at a non-handler path is 404 not_registered; R4 a mint
# whose expires_at is not later than created_at is 403 capability_expired; R5 delegate's
# subset is <=; R6 a persisted token is not a presented capability; R7 parent is not a chain
# link). -1 DELETED: Rev14Tests.testB4AnExpiringTokenExpiresTheHandler (its fixture, a token
# valid only by the skew, is now R4's refusal; R2's expiry row replaces it). Changed in place:
# Rev14 B4/B5 (permission_denied), Rev11 D6's unregister row (404 not_registered). Red first:
# R1-R4 (6 tests, 27 failures) against the rev-14 tree; R5-R7 green from the start (confirms).
# RAISED 346 -> 347 (2026-10-12, capability_not_in_included regression): the presented
# capability is read from `included` only (landed 5.8, rev 14 S-10). StoreHeldCapabilityTests:
# testStoreHeldNarrowCapReadsInScope (asserted the store route ACCEPTED) is flipped in place to
# testStoreHeldCapNotInIncludedIsRefusedInScope (403); +1 testPersistedAuthorityIsNotAPresentedCapability.
# Both red first (404 — authorized, reached the handler) against the rev-14 HEAD.
# RAISED 336 -> 346 (2026-10-12, the rev-14 M1 round: core proposal revisions 13 and 14 —
# S-15 returns, the default self-grant is deleted, landed 5.6's nil-vs-finite rule stands).
# -6 DELETED with the code they tested: Rev56Tests 2 (testMarkerExpiresAtIsEarliestOnTheChain,
# testS8NilChildExpiryUnderFiniteParentIsAccepted), Rev11Tests 1
# (testB4MarkerPermanentWhenTheChainDoesNotResolve), ServeBoundTests 3
# (testBootstrapTreeTakesTheDefaultSelfGrant, testDefaultSelfGrantShape,
# testRegisterWithNoScopeTakesTheDefault). +16: Rev14Tests 15 (X2, X3, B1 x2, B2, B3, B4 x3, B5,
# B6, B7, B8, B9, the raw-write confirm) and TypeRegistryTests +1 (policy-entry's rev-14 render).
# Red first against HEAD 9a04c6a6: 17 tests red (13 Rev14, Rev12 X2 changed in place, 3
# TypeRegistry); B8 and the raw-write confirm green from the start (confirmations). Changed in
# place: Rev12 X2 (the marker is the landed shape), TypeRegistry's revocation row (the corpus
# vector), Rev11 D6's unregister row (403: the handlers handler's declared scope does not reach
# a marker), ServeBound's no-own-grant row (system/type: the tree now declares max_scope),
# CallerPath's bound fixture (the tree's max_scope).
# LOWERED 339 -> 336 (2026-10-11, the rev-12 M1 round: proposal revision 12 withdraws S-9,
# `revoked_by` and the multi-granter `audience`). -12 DELETED with the code they tested:
# Rev56Tests 8 (testS9RevocationNotSignedByTheKeyIsIgnored, testS9DurableAuthorityBindsTheRevocation,
# testS9RevokedAuthorsRequestIsPeerRevoked, testS9ChainThroughARevokedKeyIsRevoked,
# testS9RevokedConstituentStopsCounting, testS9DenyEntry, testS9BindingEndsLiveSession,
# testRev6AudienceRequiredInSignersAndLocal); Rev11Tests 4 (testB3ACarriedRevocationDeniesOnlyTheRequestThatCarriedIt,
# testB3KeptWhileSomethingHereDependsOnTheKey, testB3PeerRevocationsPutIsAnOrdinaryVerifiedWrite,
# testF2CarriedRevocationOfAKeyWithALiveSessionIsBound). +9: Rev12Tests 8 (X1 x2, X2, X3, C1, C2,
# C3, C4) and TypeRegistryTests +1 (the audience row became the landed-shape row; the rev-12
# revocation-shape row is new). Red first: X1 x2, X2, X3 and both type rows against HEAD
# e2ca1dfe (6 tests, 21 failures); C4 against the post-deletion tree (1 failure); C1-C3 were
# green from the start (confirmations). Changed in place: Rev11 B4 and Rev56's marker row
# assert NO revoked_by; RevocationEveryLink's repeat-revoke row sleeps 5 ms so the two markers
# differ by revoked_at; every K-of-N fixture is the landed {signers, threshold}.
# RAISED 334 -> 339 (2026-10-11, the rev-11 fix-up F1-F3): Rev11Tests +5 —
# testF1EntryNarrowerThanTheCallersTokenBoundsTheRequest, testF1EntryTTLCapsTheMintedLifetime,
# testF1NoEntryUnchangedEmptyEntryRefuses (request applies the matched policy entry, landed
# section 6.2 steps 2-4), testF2CarriedRevocationOfAKeyWithALiveSessionIsBound (a live
# session is an S-9 dependency), testF3AuthenticateWritesNothingAboutTheRemote. Red first:
# 14 failures in 5 tests. Changed in place: BindingTests' canonical-handshake row (no tree
# binding), testB3A (F2 makes its authored-request half kept), OneForm Ru and
# ConstraintAllowance mint rows run with no policy entry (the caller cap the only bound).
# LOWERED 337 -> 334 (2026-10-11, the rev-11 M1 round: landed 0.8.3.25 plus what keystone's
# revision-11 analysis keeps). -20 DELETED with the code they tested (a removal deletes its
# tests): Rev56Tests 9 (testS6WithdrawalKilledRootIsCapabilityRevoked,
# testS9CarriedRevocationRefusesAuthenticate, testS9PeerRevocationsAreGrowOnly,
# testS9CacheIsBounded, testS9ChainNamedRevocationIsChargedToTheRootGrantee,
# testAudienceRuleOffDoesNotReadAudience, testRev5CaseBChargedToTheRootGrantee,
# testRev6PreThresholdWithdrawalNeedsTheHeldGroup, testRev6QuotaCountSurvivesRestart);
# RevocationRev4Tests 10 (every case-(b), withdrawal, quota and grow-only row);
# RevocationEveryLinkTests 1 (testS7GranterRevokesOwnLink). +17: Rev11Tests 16 (D2, D3, D6,
# D8 x2 incl. the granter-frame fallback row, B1 x2, B2 x3, B3 x3, B4, B5, B6) and
# TypeRegistryTests +1 (multi-granter declares `audience`). Red first, against HEAD 1a61392b in a
# scratch copy: Rev11Tests 15 of 15 red (the seed-loader row cannot compile there), Rev56Tests 3
# changed rows red (audience always on, G-2's code, S-9 retention), OwnSignatureTests red —
# 37 tests, 54 failures. Changed in place: SignatureSlotTests' ingest row became the put-carriage
# row, PeerIDOfTests' ingest and store-frame rows moved to the request view, PolicyPatternTests'
# caller now holds what its entry grants (S-15), TypeRegistryTests declares the one type ahead of
# the harvested corpus.
# RAISED 331 -> 337 (2026-10-08, M1 fix-up after the go 7f10079 census): Rev56Tests +6 —
# testAudienceRuleOffDoesNotReadAudience (A: rev 6's audience rule HELD behind
# Capability.MULTI_GRANTER_AUDIENCE_REV6 = false; testRev6AudienceRequiredInSignersAndLocal
# now runs with it on), testS8FutureDatedLinkIsRefused, testS8NilChildExpiryUnderFiniteParentIsAccepted,
# testS8ChildCreatedBeforeParentIsNotRefused, testS8MaxDelegationTTL (B: S-8's section 5.7 edits),
# testAuthzExpired1 (D: go's row, traced). C: revoke answers the empty params entity again;
# testRevokeAnswersTheRecordItBound became testRevokeAnswersEmptyAndTreeGetReadsTheBoundRecord.
# Red first: 8 failures in 4 tests (A-off 4 with the switch forced on, B future-dated 2,
# B nil-child 1, D 1); the created_at and max_delegation_ttl rows were green before (pins).
# RAISED 307 -> 331 (2026-10-08): Rev56Tests 24 — core post-0.8.3.25 REVISIONS 5 + 6 on M1:
# S-6/S-8 validity codes with skew S (capability_expired / capability_not_yet_valid /
# capability_revoked, S-5's chain->scope->expiry->revocation order), unregister removes no
# signature, the withdrawal record (its revoke-response half reverted 2026-10-08), the marker's earliest expires_at and
# charged_to, S-9 peer key revocation (intake from any included, tiers, bounded cache,
# authenticate 401 / request 403 peer_revoked, chain + K-of-N count, deny entries, session
# end, grow-only), rev 6 multi-granter audience, root-grantee quota + held group +
# pre-threshold withdrawal + restart rebuild, K-of-N count over included. Red first: 22 of 24
# failing, 64 assertions (the 2 green: item 8's confirmation and a bad-signature control).
# Fixtures in MultiSig/PD2/PeerIDOf/RevocationRev4 gained `audience`; SignatureSlotTests'
# unregister row now asserts rev 5 (no signature removed).
# RAISED 306 -> 307 (2026-10-07): RevocationRev4Tests +1, testSelfHeldRevokeIsCaseA — a target-carried
# revoke whose case-(b) predicate fails is CASE (A) (go 9695805, Q-31): Z presenting its own
# revoke-capable l2 -> 200 + marker; Z's own tree:get-only token -> 403. Red first: 2 failures (403,
# no marker). The old "Z presenting l2 -> 403" row in testCaseBIsDecidedByTheTargetPredicate removed.
# RAISED 298 -> 306 (2026-10-07): SignatureSlotTests 8 — post-0.8.3.25 rev 4 S-10, verify-before-bind
# at the one choke point (Store.bind): junk -> genuine -> junk through tree:put (403 permission_denied)
# and through envelope ingest, the slot keyed by SIGNER (another signer's slot, the local slot),
# algorithm = key_type, target mismatch, non-signature at a slot, every local signature binding
# verifying at its slot (the F-1 gate), and unregister removing only its own grant signature.
# Red first: 6 of 8, 20 failures. GrantDispatchTests rows 6d/6e/6f now plant via the internal
# test seam (Store.bind refuses them) and also assert the refusal.
# RAISED 296 -> 298 (2026-10-07): RevocationRev4Tests +2 — two defects found in go, both present
# here. testUnregisterCannotUnbindGrowOnly: system/handler unregister refuses a pattern under the
# grow-only revocations/ or withdrawals/ (403 permission_denied, entry intact; RED: 200 and both
# entries unbound). testM6LocalInSignersButUnsignedIsDenied: landed section 5.5 M6 "local peer in
# signers AND signed" on the NORMAL path (RED: a 2-of-3 root signed only by the other two read 404).
# RAISED 283 -> 296 (2026-10-07): RevocationRev4Tests 13 — post-0.8.3.25 REVISION 4 on M1: S-7 case
# (b) carried as the target (decided in verify_request by signature and root + author-as-granter,
# no expiry, no revocation; the rev-3 fallback after a check_permission deny removed), K-of-N
# withdrawal + the unwithdrawn-signature count, the per-revoker quota (1024, 429 rate_limited;
# end-to-end at the real constant, plus a store-level concurrency row), grow-only withdrawals/,
# and S-13's constraints half (an undeclared key skips the entry). Red first: 29 failures.
# RAISED 282 -> 283 (2026-10-06): RevocationEveryLinkTests +1, testS7BindIfAbsentKeepsTheFirstBinding —
# S-7 grow-only under concurrency: revoke binds its marker via Store.bindIfAbsent (one actor step,
# ported from go b0554cae); a second call on a bound path reports false and the first binding survives.
# RAISED 280 -> 282 (2026-10-06): RestrictionFailClosedTests 2 — post-0.8.3.25 rev 3 S-13, the
# delegation_caveats half (ported from go b2321ec3, same 10 rows): 5 antecedents allow, 5
# unreadable-caveat rows deny (unknown key on parent / on the presented token, ill-typed
# depth, ill-typed no_delegation, non-map). Red first: all five deny rows verified allow.
# RAISED 276 -> 280 (2026-10-06): RevocationEveryLinkTests 4 — post-0.8.3.25 rev 3 S-7 (K-23):
# revocation at every link (unresolvable = revoked), grow-only markers + the revocations/ subtree
# predicate, and S-7 (b) granterMayRevoke's 6-row table. Plants R1 R3 R4 in its header.
# RAISED 275 -> 276 (2026-10-05): testClosedSeamSurfacesAsConnectionBroken — §6.12 503
# connection_broken for a reentry connection closed before the response (was 500 internal_error).
# RAISED 261 -> 275 (2026-10-05): SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1 (post-0.8.3.24
# proposal rev 1), X-1 X-5 X-6 X-7 X-4 X-10 built, X-2 X-3 X-9 verified (X-2's invalid_path arm
# FIXED: it ran after verify_request on an established connection), +14: AddressFloorTests 12
# (X1, X5a, X5c/f/h, X5d, X5e, X5g, X6a-d, X6e, X7a-f, X2a-c, X3a + X-10, X9a-d) and
# InitiatorHelloTests +2 (X4a/X4b, X4c). Plants X1p X5p1 X5p2 X6p X7p1 X7p2 X2p X4p in their
# headers. Rows inverted by the proposal (same counts): ConnectOrderTests M3 row, PathGuard Q3,
# OneForm Ru 0xFE, PolicyPattern Q8, QReconciliation R5, FoldReadability V1h, Q5Established, R1 P2.
# RAISED 251 -> 261 (2026-10-05): SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24 (the fold,
# 0.8.3.24), V-1..V-5, +10: FoldReadabilityTests 10 (V-1 digest length in in_declared_form at mint,
# peer_pattern, received peers, path guard + positive control + input check; V-2 non-map
# constraints/allowances unreadable at dispatch, listing, PD-2; V-3 one predicate at listing and
# subset; V-4 no PD-2 rescue; V-5 hex peer_pattern active length). Plants V1p1 V1p2 V2p V3p V4p V5p
# in its header.
# RAISED 243 -> 251 (2026-10-03): the post-0.8.3.23 proposal's Q-R reconciliation (R1-R8), +8:
# QReconciliationTests 8 (R1 null peers absent, R2 missing/null required dimension, R3 grants
# shape, R4 readability first, R5 short Base58 peer_pattern, R6 unreadable-never-consulted,
# R7 chain unreadable grant, R8 signed pre-handshake EXECUTE 401). Plants R1p R2p R6p R7p R8p
# in its header. Existing in-process/raw-socket rows now handshake first (R8).
# RAISED 221 -> 243 (2026-10-03): the post-0.8.3.23 proposal (draft rev 1) sweep, Q-7 Q-3 Q-2
# Q-5 Q-6 Q-8 Q-4 (+22): DepthBoundTests 5 (Q-7, P-7 received-depth bound), PathGuardTests 4
# (Q-3, P-3 declared-form path guard), MintReadabilityTests 4 (Q-2 + Q-1 re-confirm),
# InvalidPathPreAuthTests 2 (Q-5), WellFormednessLineTests 2 (Q-6), PolicyPatternTests 1 (Q-8),
# InitiatorHelloTests 4 (Q-4). Plants N1-N3, Q3a-c, M1-M3, P5a-b, E1/E2a/E3, P8a-b, I1 in headers.
# RAISED 218 -> 221 (2026-10-02): ConstraintAllowanceTests 3 — §5.6 grant_subset's constraint
# retention / allowance containment (byte-equal) and its non-map refusal, each row driven through
# the chain walk AND the §6.2 `request` mint check. Plants C1–C4 in its header.
# RAISED 214 -> 218 (2026-10-02): AttenuationTests 4 — an ill-typed scope on EITHER side of a
# delegation link fails the §5.6 subset test (scopeSubset; chain walk and §6.2 mint check), per
# dimension, plus the well-typed exclude-inheritance antecedent. Plants A1–A4 in its header.
# RAISED 206 -> 214 (2026-10-02): the M1 cohort reconciliation of the 0.8.3.23 sweep —
# ReconciliationTests 8: R1 (dispatch_path's WHOLE validate_absolute_path after verify, 2 wire
# cases), R2 (an ill-typed scope in any dimension satisfies no dispatch, 5), R3 (an ill-typed
# `peers` at mint is 400 invalid_request, 1). Plants P1–P8 in its header.
# RAISED 195 -> 206 (2026-10-02): the 0.8.3.23 sweep (R-u, R-v, R-x, Tranche A). +31 / -20:
# OneFormTests 17 (R-u), HelloTimestampTests 8 (R-v), NonCanonicalECFTests 3 (R-x),
# TrancheATests 1 (28 cells / 50 arms in one table), RequestIDTests 2 (request_id atomicity
# pinned); DELETED as withdrawn by 0.8.3.21: PeerScopeTests 12 (R-g) and
# TargetCanonicalTests 7 (R-T); BindingTests 7 -> 6 (R-i inverted, two rows merged). Plants
# for each in the files' headers.
# RAISED 185 -> 195 (2026-10-01): R-m, R-n, R-o, R-l′, R-h′ of the 0.8.3.19 sweep, 10 cases —
# ConnectOrderTests 4 (R-m), CallerPathTests 2 (R-n), OwnSignatureTests 1 (R-o), GrantDispatchTests 1
# (R-l′), DeadlineTests 2 (R-h′); R-f′'s F4b row extends testHashFormatsBeforeKeyTypes (no new case).
# RAISED 173 -> 185 (2026-10-01): ConnectOrderTests (R-f′, §4.7's total refusal order, 0.8.3.14) — 12 cases,
# one per step, one per adjacent double failure, and the consumed-nonce sequence; plants F1–F7 in its header.
# RAISED 166 -> 173 (2026-10-01): TargetCanonicalTests (R-T, 0.8.3.20, register F91) — the target peer is
# form-canonicalized before the `peers` match; five proposal cases + case 5's antecedent + case 6, each at both sites.
# RAISED 165 -> 166 (2026-10-01): HangupTests (R-S1 of the 0.8.3.13-to-0.8.3.19 recipe) — a write to
# a hung-up client must not SIGPIPE the host. It runs under SIG_DFL, so the plant reddens by killing the run.
# RAISED 131 -> 165 (2026-10-01) with the 0.8.3.13 sweep's remaining non-held rules, 34 cases:
# PeerScopeTests 12 (R-g), BindingTests 7 (R-i), TagAndOrderTests 5 (R-k 3, R-l 2),
# BoundedCloseTests 2 (R-j), DeadlineTests 8 (R-h). As above, no oracle check gates any of
# them; each names the plant that reddens it.
# RAISED 617 -> 618 (2026-12-01): Release41Tests.testG14TheConnectSpendsTheSameBound, -41-B G14
# DRAFT 10's one bound over the connect and the exchange. Plant: the watchdog given a full bound
# of its own after the connect -> 1.80 s against a 1 s bound, red.
# RAISED 130 -> 131 (2026-10-01): HashFormatTests.testRootWithWrongDigestIsHashMismatch, the row the
# coordinator added when a plant on admitReceived's digest comparison survived.
# RAISED 80 -> 130 (2026-10-01) with the 0.8.3.13 sweep's first five rules, 50 cases:
# ServeBoundTests 9 (R-c), CallerPathTests 7 (R-a), GrantDispatchTests 16 (R-d),
# HashFormatTests 11 (R-e), PeerIDOfTests 7 (R-b). No oracle check gates any of them;
# this floor and the suite's exit code are the only gate they have (recipe R-W).
# RAISED 76 -> 80 (2026-10-01) with StoreHeldCapabilityTests (4 cases, S-1).
# Earlier: 69 -> 76 with the PD-2 suite (the comment below predates it).
# RAISED 35 -> 69 with the 0.8.2.20/.21/.24/.25 scope-algebra suite
# (Tests/EntityCoreProtocolTests/ScopeAlgebraTests.swift, 34 cases). A floor left at
# the old number would pass a tree that silently dropped the whole new file, which is
# the one thing this line exists to catch.
# RAISED 714 -> 717, core 0.8.4.15 -> 0.8.4.18 (-N), 2026-12-21: + M1NTests (three cases:
# testNUMintCaveats 12 rows, testNRRequest, testNGRegister), ported from ocaml's m1_n.ml; six
# plants each red.
# RAISED 717 -> 718: + testNHOwnBehalfHops (rule 4's stored chain follows minted_under at every
# hop; decided 2026-12-21), P-N-HOP red.
# RAISED 718 -> 719: + testNVProvenanceThroughOwnBehalfHops (rule 3's provenance read follows
# minted_under at every hop; decided 2026-12-21), P-V-HOP red (the H2 and H3 rows).
FLOOR="${SWIFT_TEST_FLOOR:-719}"

# No pipe: `cmd | tee` reports the EXIT STATUS OF TEE, which is how a failing gate
# reads as green (written down twice in AGENTS.md, re-created twice anyway).
out="$(podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
  -v "$REPO_ROOT":/work -w /work/protocol-generator/swift \
  entity-core-keystone/swift-toolchain:latest \
  bash -lc 'swift test' 2>&1)" || { echo "$out"; echo "run-s2: swift test FAILED" >&2; exit 1; }
echo "$out"

ran="$(printf '%s\n' "$out" |
  sed -n "s/.*Executed \([0-9]\{1,\}\) tests\{0,1\}, with 0 failures.*/\1/p" | tail -1)"
if [ -z "$ran" ]; then
  echo "run-s2: could not find an 'Executed N tests, with 0 failures' line — not green" >&2
  exit 1
fi
if [ "$ran" -lt "$FLOOR" ]; then
  echo "run-s2: executed $ran XCTest cases, floor is $FLOOR — the suite SHRANK" >&2
  exit 1
fi
echo "run-s2: OK — $ran XCTest cases executed, 0 failures (floor $FLOOR)"
