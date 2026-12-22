#!/bin/sh
# Run the verdict-core selftest and ASSERT ITS COUNT — the one place the floor lives,
# sourced by run-s2.sh and run-s3.sh (R-W of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13,
# added 2026-10-01). Runs INSIDE the lean-toolchain container, from this directory.
#
# WHY A COUNT AND NOT JUST THE EXIT CODE. The 0.8.3.x rules have NO oracle check —
# these selftest rows are the only thing that measures them — and a selftest whose
# rows were DELETED exits 0. So two things are asserted, neither alone:
#   * the exit code, read directly (captured, never through a pipe): catches a BREAK;
#   * the marker `verdict-core selftest: N pass · F fail (of T)`: F must be 0, N must
#     equal T (this suite has no skip arm; were one added, a skip counts as a
#     failure), and N must be >= the floor: catches a DELETION.
# Raise the floor in the same commit that adds rows.
#   76  = the suite before the sweep (2026-10-01 baseline).
#   125 = + R-c 7 · R-a 10 · R-d 15 · R-e 9 · R-b 8.
#   170 = + R-g 14 · R-i 9 · R-k 3 · R-l 2 · R-h 12 · R-j 5.
#   184 = + R-T 14 (0.8.3.20, F91: 6 cases + 1 antecedent, each at check_permission and PD-2).
#   214 = + R-f′ 30 (§4.7 total refusal order, 0.8.3.14: 1 antecedent + 29; R-i's
#         unparseable-peer_id row re-pinned 401 → 400, not counted).
#   223 = + 9 of the 0.8.3.19 sweep: R-m 4 (0.8.3.16 hash_type), R-n 2 (0.8.3.17,
#         audit), R-o 1 (0.8.3.18), R-l′ 1, R-f′ 1 (the 6+7 double's peer_id arm).
#
#   usage: sh selftest-floor.sh <selftest command...>
#   224 = + 1 concurrent outbound request_id row (outIdCases): the §6.11(b) cross-talk race.
#   379 = the 0.8.3.23 sweep (SWEEP-RECIPE-0.8.3.20-to-0.8.3.23), 2026-10-02:
#         − 28 R-g/R-T rows (withdrawn by 0.8.3.21) − 1 R-i row (9 → 8, five inverted)
#         + R-x 57 (1 antecedent + 26 wire rows over a socket + 30 codec partition rows)
#         + R-u 56 + R-v 20 + Tranche A 51 (1 shape row + 50 arms over the 28 L2 cells).
#   465 = + RZ 86, the cohort reconciliation (2026-10-02): R1 15 (dispatch_path's full
#         validate_absolute_path: 7 bad paths -> 400 invalid_path, 3 unsigned keep 401,
#         3 local spellings 200, 2 foreign-namespace 400 invalid_request) · R2 53 (ill-typed
#         scope in any dimension: 4 dims x 4 shapes x 3 sites + 2 antecedents + 3 real
#         dispatch rows) · R3 18 (mint peers shape, 3 ops x (5 refusals + 1 antecedent)).
#   501 = + RZA 36, the attenuation reconciliation (2026-10-02): an ill-typed scope on
#         EITHER side of a delegation link fails `grantSubset` (1 antecedent + 4 dims x
#         (3 shapes x parent/child + 2 real-array-exclude antecedents) + 3 wire rows).
#   540 = + CA 39, §5.5a constraint/allowance attenuation (0.8.3.23 text, 2026-10-02):
#         12 rows (8 refusals + 4 antecedents) x (chain walk, request mint, delegate mint)
#         + 3 wire rows (1 antecedent + leaf drops a constraint + leaf adds an allowance).
#   549 = + 9 CA null rows (2026-10-02, cohort rule shared with go/ocaml/swift): a PRESENT
#         CBOR null constraints/allowances reads as ABSENT ({}) — §5.5a's `x or {}`, §1's
#         "SHOULD treat as equivalent to absent"; any other non-map still fails. 3 rows
#         (both-null accept · parent-null/child-none accept · parent c1/child-null refuse)
#         x (chain walk, request mint, delegate mint).
#   725 = + 176, the post-0.8.3.23 proposal, draft rev 1 (2026-10-03,
#         SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1): Q-7 18 (12 codec depth rows +
#         6 wire rows incl. the 1 000 000-deep frame that aborted the unchanged host) ·
#         Q-3 39 (declared-form path guard: 5 predicate rows + 11 segments x
#         validate_absolute_path/pathFlexOk + 11 wire + 1 antecedent) · Q-2 44 (3 ops x 13
#         readability/null/key-type rows + 2 subset controls + 3 real-dispatch rows) + P-1
#         re-confirm 5 · Q-5 20 (pre-est / established over a socket) · Q-6 36 (18 wire +
#         18 codec) · Q-8 14 (configure peer_pattern). Q-4 not built (no initiator).
#         Re-pinned, not counted: CA 4 mint rows (403 -> 400, P-2), RZ R1 3 unsigned
#         pre-est rows (401 -> 400 invalid_path, P-5), the R-x invalid-UTF-8 wire + codec
#         rows (invalid_request -> non_canonical_ecf, P-6).
#   840 = + 115, Q-R — the reconciliation after the first port (2026-10-03, same recipe;
#         one reading for all five M1 peers): R1 21 (peers null / exclude null ABSENT: mint
#         x3 ops, the three dispatch sites + PD-2 foreign, wire, chain) · R2 31 (a REQUIRED
#         dimension missing or null is unreadable: 18 mint + 6 dispatch + 4 wire + 3 chain)
#         · R3 20 (grants [7] / absent / not an array -> 400 invalid_request, x3 ops + 2
#         dispatch) · R4 8 · R5 4 · R6 10 · R7 7 · R8 14 (signed pre-handshake EXECUTE ->
#         401 over a socket, half-open, in-process, + the dispatch-outbound seam with a
#         re-entrant EXECUTE). Re-pointed, not counted: P-1's peers-null row (deny -> allow,
#         R1); `mkGrant` gains handlers/operations (R2); rows that asserted a pre-handshake
#         signed EXECUTE served 200 (R8's defect) now run established: the in-process
#         helpers rdSendParams / rzaSend / stubConn, and the R-u (7), RZ R1 x3 and P-3
#         local socket antecedents (hello + authenticate first).
#   844 = + 4, Q-R R7 PARENT side asserted (2026-10-03, the R7 row corrected to per grant
#         pair): parent [good, operations-7] over child [operations echo] ALLOWS, parent
#         [operations-7] alone DENIES — in-process at the attenuation check and over the
#         wire (echo 200 / 403). Replaces the QR-INFO measurement line.
#   955 = + 111, 0.8.3.24 (2026-10-05, SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24):
#         V-1 58 (in_declared_form: 4 antecedents + 12 predicate rows + 5 V1i controls +
#         12 mint rows (3 ops x 33 B include/exclude, 31 B, control) + 6 V1c (3 sites +
#         control + 2 wire) + 15 path-guard (5 segments x validate_absolute_path/pathFlexOk/
#         wire) + 4 peer_pattern V1g/V1h) · V-2 34 (7 shapes x 4 sites + 6 wire incl. PD-2) ·
#         V-3 11 (4 listing + 4 grant_subset + 2 chain + 1 one-predicate) · V-4 6 · V-5 2.
#         Re-pinned, not counted: R-u's derive_peer_id row (asserts the table's hash_type;
#         a 40-byte key no longer derives a peer-id) and Q-R R5's antecedent (a 16-byte
#         digest is no longer "canonical by key/hash type").
#   1026 = + 71, the post-0.8.3.24 proposal rev 1 (2026-10-05,
#         SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1, `xCases`): X-1 3 · X-5 26 (6 predicate
#         + 9 mint + 6 dispatch incl. wire + 2 hello/authenticate + 1 configure + 2 path) ·
#         X-6 8 · X-7 13 · X-2 7 (incl. 2 controls; built: invalid_path now precedes
#         verify_request on an established connection) + X5g wire 1 · X-3 2 · X-9 10 · X-10 2
#         (no seam -> service_unavailable; closed seam -> connection_broken).
#         Re-pinned, not counted (18): R-m digest length (invalid_request -> unsupported_key_type,
#         X-6); R-u 0xFE predicate, P-3 0xFE row, Q-8 0xFE configure (-> canonical/200, X-5);
#         V1h x2, Q-R R5 x2 (X-7 / X-1); P-5 established unsigned + wrong-key x3 paths
#         (401 -> 400 invalid_path, X-2); R-h, R-u PD-2, V2e controls (503 no_outbound_seam ->
#         service_unavailable, X-10). PROOF_FLOOR 44 unchanged (no proof touched).
#   1043 = + 17, post-0.8.3.25 rev 3 S-7 (2026-10-06, `s7Cases`, ported from go): S7a 4
#         (every-link isRevoked: 2 antecedents + intermediate revoked + parent not) · S7b 1
#         (unresolvable link = revoked) · S7c 6 (grow-only marker, revoked_by, subtree
#         predicate incl. the sibling-prefix negative) · S7d 6 (granterMayRevoke table).
#   1053 = + 10, post-0.8.3.25 rev 3 S-13 delegation_caveats half (2026-10-06, `s13Cases`,
#         ported from go b2321ec3): 5 antecedents allow (none · known · no_delegation
#         false · known on the presented token · null known) + 5 deny (unknown on parent ·
#         unknown on the presented token · ill-typed depth · ill-typed no_delegation ·
#         non-map). Red first: 1048 · 5 fail before the fix. PROOF_FLOOR 44 unchanged
#         (`walk_allow_cons` + `walk_allow_head` destructure the new conjunct; none added).
#   1056 = + 3, S-7 grow-only under concurrency (2026-10-06, `s7Cases` S7e, ported from go
#         b0554cae): Store.bindIfAbsent binds an empty path, reports false on a bound one, and
#         the first binding survives; revoke writes its marker through it (one modifyGet).
#         PROOF_FLOOR 44 unchanged.
#   1108 = + 52, post-0.8.3.25 REVISION 4 on S-7 and S-13 (2026-10-07, `r4Cases`): R4b 14
#         (case (b) carried as the target: granter / upstream granter / grantee refused /
#         expired target / revoked chain / rev 3 fallback gone / case (a) / unsigned link /
#         foreign root, a link under a group root, + marker rows) · R4w 10 (multi-granter withdrawal, non-signer,
#         unsigned signer, constituent not a granter below the root) · R4n 6 (unwithdrawn
#         count) · R4q 8 (per-revoker quota 1024 incl. 10 concurrent at 1020) · R4g 4 ·
#         R4c 10 (S-13 constraints: skip the entry). Red first: 1079 · 29 fail against
#         the rev 3 tree. Re-pointed, not counted: CA's dispatch antecedent gains a plain
#         sibling entry (echo declares no constraint key). PROOF_FLOOR 44 unchanged.
#   1135 = + 27, the rev 4 follow-up (2026-10-07, `r4fCases`, ported from go/haskell): R4m 10
#         (landed §5.5 M6 "in signers AND has signed": pure row, resolve layer, case (a) and
#         case (b) over dispatch, and a WITHDRAWN local signature still "has signed") · R4u 8
#         (handlers/unregister cannot unbind revocations/ or withdrawals/: 403 permission_denied,
#         entry still bound, l2 still revoked, + an ordinary unregister control) · R4a 9 (case (b)
#         is by signature + linkage + root only: a widening link and a past-no_delegation link
#         are revocable by their granters; unsigned / mis-linked still 403; 67 links still 400).
#         Red first: 1120 · 15 fail of 1135. PROOF_FLOOR 44 unchanged (the M6 conjunct sits
#         before the membership one, so `multiSigRootOk_quorum` is untouched).
#   1167 = + 32, post-0.8.3.25 rev 4 S-10 verify-before-bind (2026-10-07, `s10Cases`): the
#         choke point is `Store.bindCore` (every bind / bindIfAbsent). S10s 16 (store: junk
#         refused, genuine bound, junk does not displace, an unverified binding reclaimed,
#         F-1 wrong slot / wrong target / algorithm "system/peer" / not a signature /
#         unresolvable signer refused, bundle-resolved signer binds and is stored,
#         bindIfAbsent) · S10t 9 (tree:put via dispatch, junk -> genuine -> junk at the
#         client's slot and the local slot = 403 permission_denied / 200 / 403, + the
#         client's signature at the local slot) · S10i 3 (ingest) · S10r 4 (register's grant
#         signature bound; unregister removes it, landed §6.13 / Q-33). Red first: 1147 ·
#         20 fail of 1167. Re-pointed, not counted: R-d 6d/6e/6f plant their bad signatures
#         RAW (`plantRaw`) — `Store.bind` no longer produces that state. PROOF_FLOOR 44.
#   1170 = + 3, a holder revoking its own token while presenting it is CASE (A) (2026-10-07,
#         go `9695805`, our Q-31 reading): the R4b "Z presenting l2" row flips 403 -> 200 and
#         gains the marker (revoked_by Z) and not-quota-charged rows; a new pair asserts a
#         self-held token WITHOUT revoke scope -> 403 + nothing written. Routing: dispatch takes
#         case (b) only when `verifyRevokeByGranter` allows, else `verifyRequest` +
#         check_permission. Red first: 1168 · 2 fail of 1170. PROOF_FLOOR 44 unchanged.
#   1273 = + 103, post-0.8.3.25 REVISIONS 5 + 6 (2026-10-08, `r56Cases`): S8 8 (pure K-24
#         boundaries) + S9 wire 2 · V 14 (S-6/S-8/L-18 codes, skew, ttl 0, a future-dated
#         created_at, chain/scope/expiry before revocation) · U 5 (unregister removes no
#         signature) · W 8 (the withdrawal record by tree:get: the A1 trace, expires_at,
#         charged_to) · M 6 (the marker's earliest expires_at, charged_to on case (b) only)
#         · P 33 (S-9: any envelope, tiers, 401/403 peer_revoked, chain links, the K-of-N
#         count, sessions end, the grow-only subtree, deny entries, the bounded cache) · A 5
#         (rev 6 audience) · Q 20 (root-grantee quota over a per-revoker sub-limit, the held
#         group, pre-threshold withdrawals, restart) · K 2 (the count over `included`).
#         RED: 1213 pass · 50 fail of 1263 before the fix (the S8/S9-wire 10 were added with
#         it). Re-pointed, not counted: S10r (unregister keeps the signature), R4n x3
#         (deny -> revoked: a withdrawn root is S-7-revoked, M4 counts verified signatures),
#         R4w w5 (a dead root's withdrawal is pre-threshold -> 403 without a held group), and
#         the r4MultiRoot / rbQuorum fixtures gain rev 6's `audience`. PROOF_FLOOR 44
#         unchanged (`verifyChain_time_independent` gains a `created_at` hypothesis: S-8's
#         start is `created_at` when `not_before` is absent).
#   1295 = + 22, the rev 5/6 fix-up after go `7f10079`'s census (2026-10-08): A +6 (rev 6's
#         audience HELD behind `multiGranterAudienceRev6`, default off: the 5 rev-6 rows run
#         with it on, Q's h4 too; off -> no audience / another constituent / rev 5's peer-id
#         form all 200, M6 still 403, a pre-threshold withdrawal with no audience 200, and
#         the default is off) · B 10 (S-8's §5.7 edits: no expires_at under a finite parent
#         accepted outside a max_delegation_ttl caveat, refused under one; parent's
#         created_at not compared; created_at > F + S refused; expires_at later than the
#         parent's refused, equal accepted; child_ttl from created_at) · D 6 (authz_expired_1
#         reproduced + its A1 trace). RED: 1283 pass · 9 fail of 1292 (A 4, B 3, D 2; D's
#         rows were then re-pinned to the trace, +3). PROOF_FLOOR 44 -> 48.
#   1246 = 1295 - 119 + 70, M1 back to landed text plus what keystone's revision-11 analysis
#         keeps (2026-10-11, output/scratch/rev11-audited-m1-brief.md). DELETED with the
#         mechanisms they tested (a removal deletes its tests): case (b) (S7d 6, R4b 7, R4a 8,
#         M 3), withdrawals (R4w 10, R4n 3 of 4, R4m 3, W 8), the quota (R4q 7, Q 20, P's
#         charged rows), the held group (Q), the audience switch's OFF arm (A 6), the
#         grow-only reservation (S7c 3, R4g 4, R4u 6, P's 8 tree:put rows), the key-revocation
#         cache (P 2 + the chain-named tier's 5), dispatcher ingestion (R-o 1). Converted, not
#         counted: R-b (b) and S10i now drive tree:put's carried-signature bind; P's K1 / K7 /
#         multi-granter rows re-pointed to revision 11's retention; S9 wire's key gains a
#         policy entry. ADDED `m11Cases` 70: D2 3 · D3 5 · D6 7 · D8 12 (incl. the store-
#         fallback test) · B1 12 · B2 7 · B3 16 · B4 3 · B5 5. RED first: 1327 pass · 41 fail
#         of 1368 against the rev 5/6 tree (D5's 3 RED rows then dropped as duplicates of
#         r56A, which now runs on a peer as created). PROOF_FLOOR 48 unchanged.
#   1267 = + 21, the rev-11 fix-up round (2026-10-11, output/scratch/rev11-fixup-brief.md):
#         F1 13 (`capability:request` bounded by the MATCHED policy entry — grants ceiling,
#         hex / Base58 / default / exact-suppresses-default / empty entry, and its ttl_ms as
#         a MIN_DEFINED term: 60000, 0, default's, request-shorter, request-longer, overflow)
#         · F2 8 (a live session is an S-9 retention dependency: 5 in-process + 3 over a
#         socket with no policy entry). RED first: 1253 pass · 14 fail of 1267. Re-pointed,
#         not counted: R-u (6), RZ R3, CA, P-2, Q-R, V-1 and X-5 mint antecedents get a
#         policy entry that bounds nothing they ask (a peer as created matches its owner token
#         or the floor `default`); P's K1 and B3's kA disconnect before "holds nothing here".
#         PROOF_FLOOR 48 unchanged.
#   1242 = 1267 + 24 - 49, REVISION 12 of the core proposal (2026-10-11,
#         output/scratch/rev12-m1-brief.md). ADDED `r12Cases` 24: X1 11 (S-9 withdrawn: a
#         carried / bound / denied `system/peer/revocation` or `system/peer/deny` refuses
#         nothing, ends no session over a socket, and a tree:put of one is an ordinary
#         write; the K-of-N count is verified signatures) · X2 2 (no revoked_by) · X3 6
#         (the landed multi-granter root without `audience`, M6, the multi-granter type
#         hash 3b9cd006…, a render check against the corpus's revocation 959ece…, and this
#         peer's render of the rev-12 revocation 7eabc485…) · C1 2 · C3 2 (a ttl_ms 0
#         handshake token is born expired). RED first: 1278 pass · 13 fail of 1291.
#         DELETED with S-9 and revoked_by (a removal deletes its tests): r56P 17, r56A 5,
#         r56S's S-9 wire 2, m11B3 16, fxF2 8, S7c's revoked_by row 1. Re-pointed, not
#         counted: R4b's and M's marker rows (no revoked_by), B4's (a marker is bound),
#         and the r4MultiRoot / rbQuorum / r56Multi fixtures lose `audience`.
#         PROOF_FLOOR 48 unchanged (no proof touched).
#   1303 = 1242 - 8 + 69, REVISIONS 13 + 14 of the core proposal (2026-10-12,
#         output/scratch/rev14-m1-brief.md). DELETED with the mechanisms they tested: R-c's
#         three default-self-grant rows (the default is gone), r56B's two acceptance rows (a
#         link with no expires_at under a finite parent; landed §5.6 refuses it), r56M's and
#         m11B4's marker-expires_at rows, r12 X3's rev-12 revocation render (7eabc485…).
#         ADDED `r14Cases` 69: X1 4 · X2 3 · B1/X3 11 (declared built-in scopes + the own-write
#         gate) · K-37/B2/B5 13 · K-38 register 2 · configure K-37/B3/B5 7 (incl. this peer's
#         policy-entry render fd7e1f50… and its not-the-corpus row) · K-38 configure 4 · B3/B4
#         expiry 4 · K-38/B4 expired tokens 3 · B7 4 · B8 5 · B9 5 · C 3. RED first: 1264 pass
#         · 38 fail of 1302 against the rev-12 tree (the render row was then split in two).
#         Re-pointed, not counted: ruMint / caMint / qrMintRaw's delegate arm presents a parent
#         the local peer holds (B9: parent.grantee == caller). PROOF_FLOOR 48 unchanged
#         (`expiryNotLater_trans` / `isAttenuated_trans` lose their middle-link hypothesis;
#         `expiryNotLater_absent_child` replaced by `expiryNotLater_absent_child_finite_parent`).
#   1308 = + 5 `r14TreeCases` (2026-10-12, rev 14 S-15 B1 for the tree): system/tree's own
#         grant is EMPTY; its /*/* get/put moves to its handler entity's max_scope, the §6.8
#         row-1 serve bound (go/haskell/swift shape). Rows: an own-grant check of a tree
#         write is refused · max_scope declared · serveBound = it · caller put 200 · caller
#         get 200. r14's B1 tree row re-pointed (expects []), R-c's Rc7 row re-pointed to
#         system/capability (the tree's bound no longer falls to its own grant); not counted.
#         RED first: 1305 pass · 3 fail of 1308. PROOF_FLOOR 48 unchanged.
#   1349 = + 41, landed 0.8.3.26 §6.2 / §4.4 / §6.8 (2026-10-13, output/scratch/rev15-m1-brief.md,
#         `r15Cases` 39 + `r14ExpiryCases` +2): R1 13 (a dead policy entry -- expired, parent
#         revoked, parent expired -- still matches and grants nothing; `default` is not reached,
#         at request and at the handshake) · R2 4 (a handler grant whose parent is revoked or
#         unresolvable -> 403 permission_denied) · R7 2 (no linkage across parent) · R3 8
#         (unregister at a path holding no system/handler -> 404 not_registered: a marker, a
#         policy entry, an empty path; the marker still revokes) · R4 7 (register / configure
#         under a token with expires_at <= now -> 403 capability_expired, nothing written) · R5 2
#         (delegate: equal to the parent link admitted) · R6 3 (a persisted token presented by
#         hash and not carried -> 403 capability_denied). Re-pointed, not counted: r14's K-38
#         rows (capability_revoked / capability_expired -> permission_denied), m11 D6's unregister
#         rows (200 + unbound -> 404 + still bound). The r14 K-38/B4 expiry fixture moved to
#         `r14ExpiryCases` (its token expired inside the skew window, which rule 2 now refuses;
#         expiry is read at an advanced clock, 3 rows -> 5). RED first: 1324 pass · 25 fail of
#         1349 against the revision-14 tree. PROOF_FLOOR 48 unchanged (no proof touched).
#   1511 = 1349 + 4 + 158, THE ENCRYPTED SESSION (core 0.8.3.26 §4; 2026-10-13,
#         output/scratch/session-m1-brief.md). The plaintext connection is DELETED and every
#         row that drove it was re-shaped onto the session, net +4 (1353): the hello/nonce
#         rows of R-i, R-f′, R-m, R-u, R-v, X-5, X-6 now drive `authenticate` (§4.7 steps
#         3–7, then §4.6 steps 1–3 by session proof), every socket row runs inside a real
#         session (`loopPair`, `estSession`), the pre-establishment rows assert "no frame,
#         session ended" (§4.2), and R-x / P-6 / P-7 frames are `connect:renew`. Re-pinned,
#         not counted: an unsigned authenticate with a non-admitted peer_id form is 400
#         unsupported_key_type (step 7 now precedes the signature). ADDED `sessCases` 158:
#         S0 4 (an empty own grant serves nothing) · KAT 40 (session-vectors.json from both
#         roles: 40/40) · S1 50 (offer codec 27, lengths/ephemerals/M2 tamper 6, flights over
#         the real responder 7, transport 10) + 1 wire · S2 28 (first frame and §4.7's eight
#         checks 14, authenticate + pipelining, 409, 501, renew, a refused authenticate
#         discards what was pipelined, the initiator's grant; renew under a live and a DEAD
#         entry, 429; the connection path in each §1.4 spelling) · S4 15 (not_session_author and its order, audience, a response that
#         answers nothing, the dial naming its peer, EXECUTEs both ways on one session) · S5 6
#         (503 session_closing, not admitted at the other end's CLOSE, truncated →
#         connection_broken, drain before CLOSE, read-and-discard after it) · S6 9 (the
#         54-type floor, the 4.7 connect types and this peer's render of their hashes,
#         connection state keyed by session) · §4.10 (e)–(h) 5. The KAT rows need the
#         TEST-ONLY seeded codec (build-seeded-codec.sh). Plants in a scratch copy (each
#         reddened its rows): an empty own grant read as no ceiling (S0 3 + R-c), the
#         session binding skipped (R-f′ §4.6 ×3), not_session_author skipped (S4 ×3), CLOSE
#         without draining (S5 drain), the initiator's binding check skipped (S2 §4.7 (5)).
#         Not caught, and not observable: the responder's own M1-length check removed (the
#         codec refuses the M1 too, so the wire answer — close, no byte — is the same).
#         PROOF_FLOOR 48 unchanged.
#   1519 = + 8, the M1 session alignment (core 0.8.3.26): S2 +2 (§4.7 a responder first
#         frame with zero, or two with one valid, session-proofs is refused) · S4 +3 (§4.2a
#         no `author` at a non-connect path -> 401 not_session_author; foreign namespace 400
#         and invalid path 400 still answer first) · S6 +3 (§3.13 the entry is updated in
#         place to closed; closed entries bounded at maxClosedConnections = 64, oldest out).
#   1522 = + 3, §4.0 (3) close — both directions (core 0.8.3.26, found by the candidate
#         oracle's session_close_answers_admitted_then_closes): S5 +3 — an EXECUTE read
#         before the other end's CLOSE (one burst, the task pool held so the reader reaches
#         the CLOSE first) is answered 200, x3; then our own CLOSE, x3; twin: our own close
#         initiated first -> 503 session_closing. RED first: 1521 · 1 fail of 1522 (all three
#         answered 503 session_closing: runEstablished set conn.closing at the peer's CLOSE).
#         PROOF_FLOOR 48 unchanged.
#   1537 = + 15, close-out B (post-0.8.3.25 B DRAFT 2: C-14, C-2, B-2): S4 C-14 (no `author`
#         at a non-connect path -> 401 authentication_failed, row re-pointed) · S6 C-2 (net
#         0: the closed-entry bound rows are replaced — none at boot, removed at close, none
#         kept, removed at failure) · B-2 +15 (a no-scope built-in has no grant entity, its
#         absence accepted and read as admitting nothing; a caller-registered no-scope
#         handler's grant is written with `parent`, and its absence stays 403). R-d (1)/(3)
#         re-pointed at dispatch-outbound (echo now holds no grant; rdPeer seeds one so the
#         validation rows test a PRESENT grant). C-5 was already held both sides (R-f′ §4.6
#         (1), S2 §4.7). Plants in place (each reddened its rows, then restored): C-14 code
#         reverted (S4 ×1), dropConnection skipped (S6 C-2 ×3), every absent grant accepted
#         (B-2 ×1, R-d (4) ×1). PROOF_FLOOR 48 unchanged.
#   1549 = + 12, C-10 / K-1 / K-2 at go 03e8b27 (B DRAFT 3 C-10 ruled; channel DRAFT 3 K-1,
#         K-2): r56B C-10 +3 (control 200; minted_under on the leaf, on an ancestor -> 403
#         capability_denied) · B2/B3 +2 (minted_under, and no parent; rows re-pointed from
#         `parent`) · R-f′ §4.6 (1) +3 (channel tls13, other declarations -> 401; the covered
#         twin -> 200) · S2 +4 (the first frame's proof names ecs and covers the hello; hello
#         altered under its proof, channel tls13 -> refused; absence still accepted, A-79).
#         `rehello` now re-signs a proof covering the rebuilt hello, so each §4.7 row tests its
#         own step. S6 PROOF_HASH and B3's policy-entry pin re-rendered. Plants in place (each
#         reddened its rows, then restored): C-10 refusal removed (C-10 ×2), K check removed at
#         the responder (K-1, K-2 ×2) and at the initiator (S2 K ×2). PROOF_FLOOR 48 unchanged.
#   1657 = + 108, K-29-1: carried-request DRAFT 7 on `ecs` (post-0.8.3.26 A; `k29Cases`): the
#         name KAT and key order, F122's encoder, F121's closed wrapper, F119 and the width
#         rule at the receive boundary (48 codec rows), §5.2's new order, the carried
#         request and `once` (23 dispatch rows), every response signed and named only past
#         the boundary, (a2) included (20 wire rows), and the caller under F113's switch
#         and F108's allocators (17 rows). 4 rows re-pointed, not counted (3 S4
#         not_session_author rows, 1 mis-keyed-entry fixture).
#   1680 = + 23, K-29-1 alignment (`alCases`, one reading per split, AL-1..AL-7): AL-1 the
#         deadline right after the signature (expired + unresolvable grantee, expired +
#         over-deep chain -> 403 request_expired; 2 antecedents, 1 bad-signature row);
#         AL-2 `once` with no author on renew/ping (renew over the wire, signed+named) and
#         once:false as absent; AL-3 a response failing the receive boundary is discarded
#         and counted with no frame back (4 rows); AL-4 routing by request_id AND name
#         (+1 antecedent); AL-5 the legacy arm's signature is one over the ROOT (+1
#         antecedent); AL-6 the mistyped EXECUTE after 503 and before the address gate
#         (4 rows); AL-7 hello/authenticate declare once_max_ms (3 hash rows). The two S6
#         field-list rows and HELLO_HASH/AUTH_HASH re-pointed, not counted. Red on the carry
#         and fixed: AL-1, AL-3, AL-7. Green from start, each planted red: AL1-D, AL2, AL4,
#         AL5, AL6-C, AL6-A.
#   1755 = + 75, the FOLD (core 0.8.3.27/.28, K-30-1) and the two new bindings (2026-10-16):
#         the switch is gone — k29Caller's OFF-arm row now reads "discarded" and its two ON
#         rows are deleted (one arm left: −2); AL-5 re-read under F127 plus one row (a NAMED
#         response whose only signature is over a grant token is discarded: +1); §4.7's
#         A-79 acceptance row became an antecedent and three absence rows refuse (+3);
#         `foldCases` 20 (the `once` step after operation-existence, once:false = absent,
#         F126's deliver_to / not-deliver_token / params / resource types, the unreferenced
#         mis-keyed entry, a response never answered); `chCases` 53 (`plain` 20: the KAT,
#         a served session, every authored request unprotected, the record's channel, the
#         openings at the wrong listener, C-0 replay, framing, 65,534-byte bodies, CLOSE =
#         outcome unknown, an altered response; `tls13` 33: the §2 verdict on facts 8, live
#         group/ALPN/resumption/early-data/certificate refusals, the exporter against RFC
#         8446 §7.5 from scratch and against the K-27-3 vector, the vector's first frame
#         byte-exact, a served tls13 session). Re-pointed, not counted: authEnvFor's proof
#         is covered by default; R-h's and Q-R R8's test ends sign and name their answers.
#   1763  2026-10-16 (the reconciliation round): `pe612Cases` 6 (§6.12 protocol_error — an
#         accepted error with no code, an accepted response with no result, each with its
#         control; the same malformed response unsigned is discarded first; dispatch-outbound
#         surfaces 502 protocol_error) and `tlsBudgetCases` 2 (§4.10(g) on tls13: the
#         handshake's bytes count from the first byte — a sub-64-KiB authenticate past the
#         bound with them, and its control). Re-pointed, not counted: S6's session-proof type
#         hash is 2a6b5a26… (channel and declarations required, §3.8).
#   1767  2026-10-16: `authenticate.grant` is the bare record {token} (NTS §2.8 — a named
#         type_ref, not core/entity), +4: R-f′ (4) rows for an entity envelope, no token, a
#         token that is not a system/hash; S2 the bare record admitted and held as sent. (The
#         channel-interop run: a swift server refused every lean client's envelope.)
#   1840  2026-10-18, K-31-1: amendment DRAFT 2 (post-0.8.3.28, "the fold is corrected where it
#         contradicts itself"), `k31Cases` +73: D-1 8 (member types before establishment, §4.7
#         step 1a; refused as an authenticate, the session ends) · D-2 12 (member types through
#         every declared type; params a BOUND core/entity) · D-4 8 (cause-major, by key order
#         both ways) · D-5 5 (any verifying author signature) · D-6 10 (connect EXECUTE with
#         author/capability → 400 at step 4; the sender's half on the general execute path and
#         at writeFramed) · D-7 7 · D-8 4 (refusal carries ""; the sender never writes "") · D-9 3
#         · F135 1 · F128 8 (resource admission before handler resolution and scope) · Part B 6 ·
#         §3.9 zero grant.token 1. Re-pinned, not counted: AL-2's ping+once row 400 → 501 (D-7).
#         Every group planted red (14 plants, K-31-1 report). PROOF_FLOOR 48 -> 51
#         (BoundaryProofs: boundaryCause_perm, authorSigned_perm, authorSigned_extra).
#   1842  2026-10-18, K-31-1 follow-up: F128's order tail at the no-handler arm (`k31F128Exp`,
#         +2) — a delegated cap expired 2 h ago at a path with no handler is 404
#         handler_not_found (handler resolution before validity), and the same cap at the tree
#         handler stays 403 capability_expired. Found by amend-probe f128_expired_cap_no_handler
#         (A-LEAN-K31-2). Red first: 1841 · 1 fail of 1842. PROOF_FLOOR 51 unchanged.
#   1895  2026-10-18, K-32-1: amendment DRAFT 3 Part D (`k32Cases`, +53) — D-10 4 (a get with no
#         resource is checked on its prefix, the root; catch-all absent == targets [""]) · D-11 11
#         (targets: [] and request_id "" are member types; the two empties and exclude [] untouched)
#         · D-12 12 (malformed wins inside the hash-format cause, both orders; it already held) ·
#         D-13 14 (audience/expires_at on a connect EXECUTE → 400 at step 4, after 501/409; the
#         sender's half) · D-14 12 (every exclude entry admitted; 400 invalid_path before 404/403).
#         Every group planted red (7 plants; D-12 by a planted positional order). PROOF_FLOOR 51
#         unchanged (no proved property moved).
#   1979  2026-10-20, K-33-1/K-34/K-35-1: 0.8.3.29 + post-0.8.3.29 DRAFT 2 (`k33Cases`, +84) —
#         F156 6 (an unmatchable caller exclude empties effective_targets) · F157 7 (targets AND
#         exclude admitted on §1.4's rules or NEVER_MATCH) · F164 8 (no first-segment test at
#         admission; at the tree a read answers by scope, a write is storage's) · D-15 9 (entity:// normalized first) · D-16 15 (C0/DEL/`//` in one
#         predicate, at admission, dispatch_path and the tree write) · D-17 13 (a signature-slot
#         write that cannot bind: 400 signature_path_conflict, binds nothing; ingestion skips) ·
#         F159 9 (any verifying link / constituent signature) · F160 item 2 3, item 4 3, item 3 7,
#         item 6 4 (one candidate; the dial records it). Six rows superseded in place, not
#         counted (the fail-OPEN caller-exclude row; five S10t 403 rows -> 400). Every group
#         planted red (16 plants). PROOF_FLOOR 51 unchanged (the `canonSegs` theorem re-checked).
#   1985  2026-10-20, K-33 follow-up: checkResourceScope is §5.2's pseudocode whole (+6 CRS rows).
#   1992  2026-10-21, post-0.8.3.29 DRAFT 3 F170: §4.7's candidate is the floor identity entity
#         (+7 net in k33Cases' F160-3/F170 group: order-observed, signing-decoy antecedent, the
#         signing decoy both orders kept-honest, signing-decoy-only refused both orders, its dial
#         fails AT §4.7, the signing-decoy dial observed last; i3both/dlBoth superseded in place).
#         Planted red: the DRAFT 2 "otherwise the first" fallback (3 fail), the floor-hash
#         conjunct dropped (5 fail). PROOF_FLOOR 51 unchanged (no proof states the selection).
#   1994  2026-10-24, A-LEAN-K32-2: `put` admission reads an EMPTY digest as invalid_request
#         before the run-this-code test (§6.3 step 1, 0.8.3.27), matching the receive boundary
#         (+2 R-e (1e) rows: 0x02 alone, 0x00 alone). Planted red (Re5): the guard dropped.
#   2014  2026-10-24, PT — pseudocode transcription of §5.2 (pinned 0.8.3.29), `ptCases`: one
#         row per arm not already covered exactly (+20: SV1-SV8, ET2/4/6/7, CRS2/3/5-10; ET1/3/5
#         and CRS1/4/11 map to existing rows, named in the group header). Planted red, one row
#         each: signatureVerifies' signer conjunct dropped (PT SV4), effectiveSurvivors dropping a
#         NEVER_MATCH target (PT ET6), check_resource_scope's concrete grant-exclude test dropped
#         (PT CRS7) — no other row went red on any of the three. PROOF_FLOOR 51 unchanged.
#   2016  2026-10-24, check_resource_scope to the §5.2 pseudocode (pinned 0.8.3.29): the
#         NEVER_MATCH grant-exclude test moves from one hoisted test into each arm's per-target
#         loop (the concrete arm gains it inline), and the empty-targets refusal goes (+2: PT
#         CRS12, CRS13). Plants: hoisted check back (CRS12 red); empty guard back (CRS13 red).
#         PROOF_FLOOR 51 unchanged: `checkResourceScope_no_targets_deny` is restated as
#         `checkResourceScope_no_targets_vacuous` (= true), same count.
#   2044  2026-10-25, core post-0.8.3.30 C DRAFT 2 (a signature means what its math says):
#         s10Cases RETIRED (-32: S-10's verify-before-bind / never-displaced / reclaim, tree:put's
#         400 signature_path_conflict, the carried-signature bind; its 4 S10r rows moved to PCu);
#         `pcCases` added (+52: PCs store, PCr read recipe, PCt no write rule, PCi carrying
#         persists nothing, PCa algorithm ignored, PCv S+L strict, PCg own grant / seed, PCu);
#         PT RR1-RR8 (+8, §3.5's recipe on one candidate). Re-pointed in place, not counted: the
#         13 K33 D-17 rows (same inputs, now 200 / bound where named / not relocated), 2 M11 D8
#         rows (carried signatures NOT bound), 2 R-b (b) rows (recipe finds / ed448 has no
#         pointer). Plants run, each red on its named rows: isSignatureBy target / signer /
#         verify conjunct dropped; algorithm checked; seed reader bytes-only; tree:put 400 at a
#         pointer; the carried bind re-inserted. PROOF_FLOOR 51 unchanged (no theorem stated
#         the write rule, never-displaced or the carried bind).
#   2115  2026-10-25, core post-0.8.3.30 C DRAFT 5 (+71): `c5Cases` (+68: PC7 the shared
#         ed25519-strict corpus, 1 parse row + 11 vectors through Identity.verifiesOver, the ONE
#         entry point; PC7a `algorithm` gone from signEntity and the system/signature type, 4;
#         PCk system/signature:keep — installed 3, stores what verifies 11, repairs junk /
#         leaves a genuine one 6, decided by the request 13 x 2 peers (met / not met) + 1,
#         authorized by the operation 5) · PCr10 + PT RR9 (a `target` relabel is found: verified
#         over the asked H) · CH tls13 vector split in two (the K-27-3 frame carries the
#         withdrawn `algorithm`: byte-identical with it restored, and ours carries none).
#         Re-pointed in place, not counted (DRAFT 5 compares no field at a pointer): PCr5 and
#         PCr6 (relabel / other type -> found), PCg3b (relabelled seed signature -> grants),
#         R-d 6f (relabelled grant signature -> 200), PT RR2 / RR4 (found); isSignatureBy is
#         replaced by Identity.verifiesOver. K33 C's "different verifying signature" and its
#         carried twin now ADD a leftover `algorithm` (dropping it no longer differs).
#         The PC7 rows measure the CODEC (no peer-side pre-check): red on a codec built before
#         C-ABI §3.7's exact set — rebuild the seeded test codec (build-seeded-codec.sh).
#         Plants run, each red on its named rows: the signer comparison re-inserted at
#         signatureFoundAt (R-d 6f, PCr5, PCg3b); keep's "already verifies" check dropped (PCk2
#         stored:false x2); keep's exactly-{public_key, key_type} test dropped (PCk3's
#         signer-names-the-3-member-map rows x2 — the plain extra-member row cannot see it: the
#         extra member already moves the hash).
#   2126 = 2115 + 11 (2026-10-25, M1 DRAFT 5 agreement): PCk0 +2 (decision 3: keep-request /
#         keep-result not published; the published type set is exactly 54), PCk2 +3 (decision 1:
#         an entity of another type at the pointer whose bytes verify is found and kept;
#         control junk bytes), PCk3 +6 (decision 2: a signature lacking signer / target /
#         signature -> 400 invalid_params, at a met and an unmet peer — keepAdmit answered
#         signature_unverified for all three until this change).
#   2147 = 2126 + 21 (2026-10-26, C DRAFTs 6 and 7): `c67Cases` +15 (PCh 4: held is a binding
#         or a declared retention — bind T, unbind, keep -> 404 target_not_held while T is in
#         the content store, control a second binding -> 200; TPr 11: §6.3 tree:put with entity
#         absent / null removes the binding -> 200 put-result {removed: true}, entity kept, one
#         `deleted` event, unbound path -> 404 not_found (A-K41-1), CAS 409 still gates it) ·
#         PCk0 +1 (keep types PUBLISHED, 56 bound, floor 54 — decision 3 inverted in place) ·
#         PCk3 +4 (ml-dsa-65, slh-dsa-sha2-128s -> 400 unsupported_key_type, met + unmet; the
#         ed448 rows re-pinned signature_unverified -> unsupported_key_type, not counted) ·
#         B5 +1 (the stored token is held/retained; the grantee-peer row inverted: the leaf
#         grantee is NOT stored). Fixtures that made a keep target "held" by putEntity now bind
#         it (`c5Hold`). PLANTED red: Store.held reading the content store + removal refusing
#         400 unexpected_params -> 11 fail (PCh 3, TPr 8). PROOF_FLOOR 51 unchanged.
#   2173 = 2147 + 26 (2026-11-01, K-C-13, post-0.8.3.30 D DRAFT 2): `d2Cases` D2x 11 (item 1:
#         extract_peer through dispatch_path, NO_PEER for a refused uri, check_permission DENY on
#         it, dispatch-outbound 400 invalid_path on it + an echo control that reaches the seam) ·
#         D2z/D2g/D2u/D2p 15 (item 2: zero-hash and guessed-hash writes and removals by a caller
#         that may not write P -> 403 all eight, its plain removals -> 403, CAS before the
#         binding test -> 409 not 404, a bound removal -> 200 then get -> 404). PLANTED red, one
#         at a time: old extract_peer fallback -> 5 · CAS before the path check -> 4 · binding
#         test before CAS -> 1 · a CAS-matching expected_hash skipping the path check -> 8 · a
#         removal skipping the path check -> 6; nothing outside d2Cases reddened.
#   2202 = 2173 + 29 (2026-11-03, K-C-15, post-0.8.3.30 C DRAFT 10 item 3c + D DRAFT 3 item 2 +
#         §6.2's register pattern): `kc15Cases` KR 9 (register retention: unregister and a
#         replacement without L end it, a replacement with L keeps it, L's signature kept after
#         the grant binds) · KC 7 (configure retention: removal and replacement end it, control
#         keeps it) · KP 3 + KQ 2 (put: admission before the precondition, after the path
#         check) · KN 8 (relative/absolute/entity:// spellings install and unregister; a foreign
#         namespace installs nothing, wire and seam). PLANTED red: see kc15Cases's header.
#   2261 = 2202 + 59 (2026-11-09, core 0.8.3.32): `x2Cases` 31 (X-2, a remote caller's keep:
#         dispatch first, invalid_params, the one-concrete-P ladder, signer = author, no
#         system/signature P, identity/bytes, get P in the granter's frame, held = bound AT P,
#         the control at the author's pointer) · `x12Cases` 26 (X-12, §5.5a surface 4: request
#         8, configure/register 12 in both postures, delegate 6 against its parent link's
#         granter frame) · PCk4 +2 (keep grant alone -> 403, nothing stored). The PCk1-3 and PCh
#         identity/key/bytes/junk/held rows re-pointed at the peer's OWN keep (`c5KeepOwn`), not
#         counted; PCk4's keep-alone -> 200 row rewritten to keep + get P -> 200.
#   2322 = 2261 + 61 (2026-11-19, post-0.8.3.33 -K DRAFT 2 + §11.1 and -I DRAFT 1 amended
#         11-17): `kdCases` — kdKCases 34 (K3 at authenticate/request/boot/seed/register, delegate
#         child unrecorded; K2 dropped record -> denied; K4 revoke unbinds nothing; the marker
#         pin: marked + record held / DROPPED / re-bound -> revoked; failed record write at
#         request (500, 507) and authenticate (500, no token, no session); a failed record or
#         marker read -> 500; the off-protocol root denied until tree:put records it; K5
#         restart, same key, fresh memory: every root issued before -> denied) · kdStoreCases 16
#         (K7 207 with the binding present, on a write and a removal; K8 a failed unbind -> 500
#         not 404, a failed get/bind -> 500; §11.1 a listing failing partway -> 500, never a
#         shorter 200; the record sweep) · kdICases 11 (-I §6: expired / revoked / non-covering /
#         unreadable-peers / unreadable-constraints target-minted credentials SENT;
#         foreign-rooted, wrong grantee, unreadable delegated child, COMPOSE/BYPASS refused).
#         PLANTED red, one at a time: the marker pin removed -> exactly the two-condition row;
#         the -I walk timed again (`verifyChainRootedAt`) -> exactly KD-I1.
#         The 2261 rows before it pass behind the -K OFF-PROTOCOL FIXTURE (`tRecord`, Selftest
#         header): the test records the roots it signs with a peer's key; K29's two type hashes
#         re-pinned (EXTENSION-DURABILITY retired), not counted.
#   2391 = 2322 + 69 (2026-11-27, core 0.8.3.34–.39, ported from the go peer): `f38Cases` 44
#         (.34: the record step after scope/validity/revocation 5, the runtime `nonce` 6, a failed
#         marker 500/507 4; .38 -P revoke-on-replace 9; .36 -M patterns_overlap 11 + the §9.1
#         check-set scope rows 9) · `f39Cases` 25 (-37-A at the sender 4 + its caveat 2 + A-a 1 +
#         the target's clock 2; §7a.1 reentry_ancestors 9; five type-hash pins + 2 field rows).
#         Re-pointed, not counted: the K-38 configure row now presents its token before the
#         second handshake (-P revokes it after), and K29's EXECUTE_RESPONSE type hash (+
#         budget_consumed). PLANTED red, one at a time: the record step ahead of the walk -> 4;
#         revoke-on-replace dropped -> 5; the sender's walk timed -> 5; ancestors out of the
#         bundle -> 2; out of the outbound included -> 1. PROOF_FLOOR 51 unchanged.
#   2415 = 2391 + 24 (2026-11-27, K2 / formalization's K-4a): §5.4 `matches_pattern` has NO
#         interior wildcard — `matchesSeg` is a top-level `/*/` step over `matchesLit`. Rows
#         K2-1..24 in `cases`: interior `*` literal 2, `/*/*/x` 2, `/*/*` 3, `/*/a/*` 3, trailing
#         `/*` 3, exact 2, `/P/*/*` 2, never-match 2, patterns_overlap 5. PLANTED red, one at a
#         time: the every-position arm restored -> 3 (K2-1, K2-3, K2-16); `afterPeerSegs [_] => []`
#         -> 1 (K2-23); `patternsOverlapTail` on `matchesSeg` -> 1 (K2-24). PROOF_FLOOR 51 -> 66.
#   2416 = 2415 + 1 (2026-11-28, arch -27-j K-27a-6 / A-27j-4, F299): `classifyChain` applies §5.7's
#         `min(created_at, now + S)` clamp before it hands out a validity code, so a forward-dated
#         link that breaks the clamped `max_delegation_ttl` fails §5.2's chain step first: 403
#         capability_denied (was capability_not_yet_valid). F39-T flipped to the new code, F39-T2
#         (+1) keeps the not-yet-valid arm inside the clamped cap. PLANT `chainTtlClampedOk` removed
#         -> F39-T red, F39-T2 green (2415 · 1 fail). PROOF_FLOOR 66 -> 67
#         (`checkPermission_no_grants_deny_keys`, formalization -27-a's L3 ask).
#   2420 = 2416 + 4 (2026-11-29, core 0.8.3.40/.41): `once` leaves the core (every once row
#         flipped in place to "served as if absent", none added) and B1's record and revocation
#         are one step: KD-K4 (+1, a failed record revokes nothing) and KD-B1 (+3, a failed marker
#         leaves no fresh record bound). PLANTED red together: the dispatch once step restored
#         (4 rows), the connect refusal restored (4), the unbind dropped (1) -> 2411 · 9 fail.
#   2452 = 2447 + 5 (2026-12-01, -41-B G4 member types: author / capability must decode).
#   2447 = 2420 + 27 (2026-12-01, the release drafts -41-A DRAFT 6 / -41-B DRAFT 9 / -41-C
#         DRAFT 7 at protocol 51ce6d6): the K31 zero-token row RE-DERIVED to Z-h (establishes,
#         not counted) + Z-i 3 (h'', h'00', a wrong width: 400) + p41Cases 24 (classifier 8,
#         G7-b/G11-a 3, F9 5, G2/G3 3, Z6 pagination 4, G14 dial bound 1). PLANTED red
#         together: collection through the store again and `offset` ignored -> 2445 · 2 fail.
#   2468 = 2452 + 16 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 3 P4, `p4Cases`): what is
#         pipelined behind `authenticate` is judged after it, and §4.10(g) counts to that
#         frame's end — 1 antecedent + per binding (ecs, tls13, plain) P4-a 200 / P4-a 400
#         non_canonical_ecf / P4-b 401 / P4-b close / the past-(g) control. RED FIRST on the
#         unmodified peer: 2459 · 9 fail (the three answer rows on each binding).
#   2501 = 2468 + 33 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 5, `d5Cases`): per binding
#         (ecs, tls13, plain) K-02b-3 hold 4 (frame read / no ciphertext past the record /
#         plaintext held < one message / raw read < one message), K-02b-4 drain 3 (401 + CLOSE /
#         open past (f), (g) and a declared 2 GiB frame / ends at our CLOSE), obligation 5 4 (a
#         signature- and a bytes-refused authenticate, a valid one pipelined: refusal, close).
#         RED FIRST: 2495 · 6 fail (tls13's 3 hold rows; the drain row on all three). PLANTED:
#         H1 the shim's 32 KiB socket reads -> 2 fail; H2 pullMessage ignoring the hold -> 2 fail.
#   2523 = 2501 + 22 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 6, `d6Cases`): K-02c-1/-2 tls13
#         count at the tight boundary 4 (antecedent / count 65536 with the later message's
#         len16 ‖ type given back / preEstablish answers / one byte more is not); K-02c-3 drain
#         ends 6 (ecs and tls13 protection failure, tls13 and plain unknown type and CLOSE with a
#         body) + its §4.10(e) slot 3; (f) met at the decision 3; P7-a 6 (a CLOSE after / before
#         the first frame is read, per binding). RED FIRST: the (f) rows, 3 fail (plant F = the
#         re-arm after the write). PLANTED: C1 later framing counted -> 2; C2 raw drain to the
#         transport's end -> 12; C3 (e) slot left before the drain -> 3.
#   2588 = 2523 + 65 (2026-12-07, core -F DRAFT 1 + Amendment 1, -E DRAFT 2 Am. 2, -A R8, ported
#         from the go pilot, `fCases`): F1 10 (a fresh mint at authenticate and renew revokes
#         nothing, drops no record; with every marker write faulted it still mints) · F3 8 (every
#         root of the identity by its record, nothing else) · F3 fail-closed 8 · F3 widened + F6 9
#         (a dropped root record leaves T1 named through the stored chains; both minted_under
#         readers agree) · F-7 7 · F-8 7 · E2a/E2b/E3/E7/R8 16. INVERTED in place, not counted:
#         KD-B1 x2, F38-P1 x3, F38-P2 x3 (-P/B1 withdrawn), -41-C F9's record row (F6), fxF1's
#         entry-ttl_ms-0 row (R8). PLANTED red, one at a time (2026-12-07):
#         (i-a) the root-record re-read put back at the dispatch reader only -> 3 (F6-r, F-7's
#         served row, F-8's antecedent); (i-b) at the policy reader only -> 6 (F6-r, F-7 x4,
#         F-8 x2); (ii) F3's stored-entry walk removed -> 9 (F3-c x3, F3-w x2, F-8 x4);
#         (iii) B1's replace-revoke put back in currentGrant -> 28 (KD-B1→F1 x2, F38-P x5,
#         F1-a/b x7, F3-a's antecedent, and 13 rows elsewhere that re-authenticate).
#   2635 = 2588 + 47 (2026-12-07, core -G DRAFT 1 G1 + -F Amendment 2 F9/F7, `gCases`): G-1/G-2r/
#         G-2p/G-3p/G-2/G-3 named/G-3 omitted x3 arms 27 · G-4 9 · F-10 5 · F-9 6. INVERTED in place,
#         not counted: F3-c's unresolvable-minted_under row (skipped -> an error, F9). PLANTED red,
#         one at a time (2026-12-07): (a) the G1 `peers` condition deleted -> 6 (G-1, G-2r, G-2p,
#         G-3p, G-4, G-4 row 2; the named G-2/G-3 stay green: dispatch refuses them either way);
#         (b) F9's skip put back (`storedAuthorityVerdict` in issuedRootsFor) -> 2 (F-10, F3-c).
#   2693 = 2635 + 58 (2026-12-07, the M1 alignment round, `alignCases`): A1 20 (check_grant_covers
#         at revoke/configure: wire G1-peers pair x2 ops, pure function, in-process disagreements)
#         · A2 21 (minted_under present but not bytes: grant reader, policy reader, withdrawal
#         naming, presented chain) · A3 9 (max_scope never counts; install and dispatch) · A4 8
#         (conformance handlers consulted only when installed). RE-DERIVED in place, not counted:
#         K31 Part B's ownDeclaresNoScope row (tree: no -> yes) and its absent-grant row (moved
#         to system/capability), B1's tree row (EMPTY grant -> NO grant), B-2's scoped-held list
#         (tree removed), B4's no-author revoke row (now under the owner capability). PLANTED red,
#         one at a time: (a) `peers` dropped in grantCoversTuple -> 9 (5 A1 + R-u x2, X5d, D2x);
#         (b) absent capability allows / unresolved frame = local -> 6 A1; (c) the capability
#         type check dropped -> 1 (A1 non-capability); (d) non-bytes minted_under read as absent
#         -> 10 A2; (e) the presented-chain test back to bytesField -> 1 (A2 presented);
#         (f) maxScopeFor counted again -> 8 (6 A3, B1 tree, K31 Part B); (g) conformance
#         handlers consulted unconditionally -> 4 A4.
#   2760 = 2693 + 67 (2026-12-07, K-07f-1: -H DRAFT 1, -F Amendment 3, -G Amendment 1 G4, §1.3
#         null-is-absent, our drifts 1 and 3; `k7fCases`): K1 15 (H-1/H-2 wire pairs, H-3 stored
#         pair x2, PD-2 3, H2 pure 4) · F-11 4 · F-12/F12 13 · K5 null 9 · K6 configure 4 · G-5 4
#         (the matched-entry API) · K8 10 · K9 8. RE-DERIVED in place, not counted: F3-a x2
#         (expired root now named), A2 grant-null (admitted) and A2 naming x3 (dead, no error),
#         A4 x3 and B-2 x2 (tree-written compiled empty-scope -> .ok none / empty bound / 501),
#         R-c and X3 (own compiled empty-scope register -> NO grant), and the fixtures of R-d (4)
#         and (4'), U, PCu, KD-K9 (given a scope or an expression_path) and R-i (its peer_pattern).
#         PLANTED red, one at a time, in a scratch copy: (K1a) type test dropped -> 6; (K1b) the
#         presented capability only -> 2 (H-2, PD-2 root); (K2) the expiry filter back -> 4;
#         (K4) an undecodable entry read as absent -> 9; (K5a) null malformed again -> 4; (K5b)
#         null counted as present on the presented chain -> 1; (K6) null capability allowed -> 4;
#         (K7) entry selected by operations/handlers alone -> 2; (K8a) the exception limited to
#         installed built-ins -> 13; (K8b) bodies bound by pattern -> 5; (K9) the own register
#         always writes a grant -> 4. PROOF_FLOOR unchanged (`lake build EntityCoreProofs` green).
#   2759 = K-07f-1 alignment AL1: the unfinished row for an entity-native overwrite of a granted
#         built-in dropped (out of scope); the echo-overwrite row now asserts the body stays bound.
#   2760 = alignment AL3: + another type at a policy path is dead; the unreadable-member row
#         rewritten (the entry decodes); the naming fails closed on an undecodable minted_under.
#   2799 = 2760 + 39 (2026-12-07, K-07i-1: -F Amendment 4 F-13, Amendment 5 F14-F17, -H Amendment 1
#         H-4; `k7iCases`): F-17/F17 13 · F-14/F14 8 · F-15/F15 6 · F-16 4 · H-4 2 · F-13 6.
#         RE-DERIVED in place, not counted: the naming answers `IssuedRoots` (roots + unjudged), so
#         F3-c x7, A2 naming x4 and F-12's naming row read "incomplete" where they read "an error";
#         F3-c's control also asserts complete. Own-act `register` callers (registerDemo, KD-K9, K9)
#         go through `registerOwnAct`. PLANTED red in scratch copies, restored from a green copy:
#         batch 1 (each caught by its own rows) — (A-own) the own-act seat passes a null -> 44 fail
#         overall, F-17 control x2 among them (the other 31 are own-act register rows elsewhere);
#         (A-handler) the own-behalf seat runs as the own act -> F-17 x2 + F17 minted_under;
#         (B-partial) roots dropped when incomplete -> F-14 (b) (c) + F14 grant; (C) a bound
#         unheld entry read as absent -> F-15 x2 + F15; (H1-isa) the link type resolved through
#         `extends` -> H-4. Batch 2 — (A-null) a null read as the own act -> F17 null x3;
#         (B-incomplete) unjudged entries never listed -> F-14 (b) (c) + F14 grant + 12
#         re-derived naming rows (18 total). Batch 3 — (B-reads) every binding read as stored
#         authority -> F-14 (a) (a') (plus one S5 §4.0(3) timing row, green on the restore run).
#         PROOF_FLOOR unchanged (`lake build EntityCoreProofs`: 76 graded, standard axioms only).
#   2801 = K-07i-1 fail-closed reading of F14's "one that does not decode": an entry at an
#         authority home that does not decode as what is stored there is unjudged, its
#         minted_under still walked: + F14 (d) x2; F12's "the naming fails on none of them"
#         re-derived to "incomplete on each". PLANT (B-decode) the entry not listed -> those 2 red.
#   2806 = K-07i-1 alignment: formalization FM-07d-1 F-14 (c) x4 and a null minted_under root is a root.
#   2814 = 2026-12-08, 0.8.4.10 §6.2 *Withdrawal* ("its `data` not a map included"): F-14 (d)
#         non-map token x6 (a system/capability/token whose data is an integer, text or array,
#         at the grants and the policy home: listed unjudged, the naming INCOMPLETE, T1 still
#         named) + 2 controls (a well-formed own-act token at each home is judged, COMPLETE).
#         Red first: 2808 · 6 fail of 2814. PROOF_FLOOR unchanged (no proof names the naming).
#   2821 = 2026-12-08, E6 created_at first (core §5.5 *Validity*, 0.8.4 / 0.8.4.10: the
#         future-dating test "is decided before the interval test"): V x5 (created_at an hour
#         ahead with an expired interval / a ttl-0 interval / not_before == expires_at -> 403
#         capability_not_yet_valid; controls: created_at now + the expired interval -> expired,
#         future + expired + out of scope -> scope's capability_denied) + B x2 (a delegated link
#         future + expired -> not_yet_valid; control: future + outlives its parent -> the chain
#         step's capability_denied). Red first: 2817 · 4 fail of 2821. PROOF_FLOOR unchanged.
#   2846 = 2026-12-08, K-08l-1 (core 0.8.4.11, arch -08-l §3), every created_at row with a PAST
#         not_before so only the created_at test can refuse it: 1a x4 (a single- and a 2-of-2
#         multi-signer ROOT created an hour ahead -> not_yet_valid, + 2 controls; green from the
#         start: `walk` already ran linkValidity on the root) + 1b x11 (policyEntryLive: a seed
#         token and a policy entry created an hour ahead are dead, a minted_under root created an
#         hour ahead kills its entry; parentValid: a persisted chain whose root / leaf is
#         future-dated; validateOwnGrantAt: a future-dated own grant -> permission_denied; 5
#         controls) + 2 x6 (§3.10's three types published byte-equal to their blocks, store and
#         tree:get) + 3 x4 (a not-yet-valid leaf under an expired root -> not_yet_valid; an
#         expired leaf under a not-yet-valid root, by not_before or by created_at -> expired; a
#         valid leaf under a not-yet-valid root -> not_yet_valid). PCk0's published count 56 -> 59.
#         Red first: 2837 · 9 fail of 2846. PROOF_FLOOR unchanged.
#   2847 = 2026-12-08, K-08r-1 (core 0.8.4.11 §3.11): + 1 F39-Y pin, `system/bounds` with
#         `chain_depth`, at the oracle's render of the block (go f87c55c8). The other two rows
#         (§5.5's NEVER_MATCH pass, bare listing entries) are measured by the oracle, not here.
#         PROOF_FLOOR unchanged.
#   2930 = 2026-12-09, M1 re-pin core 0.8.4.11 -> 0.8.4.13 (`m13Cases`, + 83): K1 10 (-K §5.7: a
#         carrier is admitted for its own caveats, a link delegated from it is 403) · K2 13 (-K §5.2/§5.5:
#         M3 in the structural pass, before the address-format pass; `m3Valid`) · J 10 (-J: `register`
#         records `expression`; dispatch refuses another binding 403 permission_denied, unbound stays 501;
#         the published block) · I 10 (-I's mark through dispatch-outbound; DELETED at 2972) · SD 4 (§6.9a
#         item 4) · MT 5 (absent request_id/uri/operation/params -> 400 invalid_request) · RV 8 (revoke.token
#         that does not decode -> 400 invalid_params; ZERO_HASH unchanged) · NM 7 (*/x at mint -> 400
#         invalid_path) · VI 16 (a varint over nine bytes is malformed, three sites). RE-DERIVED, not counted:
#         S13's carrier row deny -> allow (K1); E2a's system/handler pin ff85b74c… -> 580b25a3… (-J); R-d (7b)
#         (A2), fRegister (F-7/F-8/F-9) and H-3's fixture bind the expression before `register` / record it
#         (-J); G4m's member-types fixture carries `params`. PLANTED red in scratch copies, restored from a
#         green copy: batch 1 (36 red, each item's own rows only) — K1a carrier denied again (S13 carrier +
#         4 K1), K2 M3 out of the structural pass (3), J dispatch check off (3), I mark ignored (3), MT
#         presence off (4), RV invalid_params arm off (6), NM mint check off (5), VI length bound off (7);
#         batch 2 (19 red) — K1b the parent's readability dropped (4 K1 + 4 S13), J register records nothing
#         (3 J + R-d 7b/A2 + F-7/F-8/F-9 x4), SD owner record dropped (SD + KD-K7). PROOF_FLOOR unchanged:
#         `walk_allow_cons`/`walk_allow_head` re-derived for the gate without `delegationCaveatsReadable`,
#         76 graded, standard axioms only.
#   2972 = 2026-12-10, M1 re-pin core 0.8.4.13 -> 0.8.4.15 (`m15Cases`, + 52; - 10): DELETED the
#         10 I rows (`m13ICases`, -I's mark through dispatch-outbound) with the rule — core -O
#         removed it from the text at 0.8.4.15. ADDED KT 14 (-L: an author / a single-sig granter
#         whose key_type this peer does not verify -> 400 unsupported_key_type; a chain root and a
#         multi-granter's signer are not refused for it) · PF 13 (-L: params under an unrun format
#         -> 400 unsupported_content_hash_format at member types, malformed wins, on renew and on a
#         pre-establishment authenticate) · PA 5 (-L §4.11: the root's and every included value's
#         content_hash and every key, nothing nested) · DO 11 (dispatch-outbound to a peer that is
#         not the caller dials its tcp profile naming it; impostor reads 0 frames; no profile 503)
#         · EX 4 (K-09c-3: expires_at over plain). (DO is 16: + D5's rejection, the ambient arm, the kept session and no
#         resource on either road — the lead's addendum.) RE-POINTED, not counted: kdOut / f39Call's stub
#         session now names the target as its peer (KD-I x8, F39-C1/C2), since a third-peer
#         target is dialed. PLANTED red in place, restored from a saved green copy: batch A (34
#         red) — A1 author key-type test off (KT author x4: 401), A2 the params unrun test off (PF
#         x6), A3 pre-admission reads keys only (PA x3, plus K29 width x12 and K32 D-12), A4 the
#         third-peer arm off (DO seam/impostor/no-profile/D5/kept x5), A5 no expires_at over plain
#         (EX x2; and over the wire the b65b3431 core origination probe under -channel plain:
#         12 dispatch_outbound_* rows red, 17/17 once restored), A7 resource on the reentry road
#         (DO x1); batch B (11 red) — B1 granter key-type test off (KT granter x2: 403), B2 a
#         discovery dial (impostor read 1), B3 D5 accepted (DO x3), B4 no fallback, B5 the unrun
#         test before member types (PF malformed-wins), B6 the ambient grant not presented (inner
#         403), B7 resource on the dial road (inner 403), B8 the session not kept.
#         PROOF_FLOOR unchanged (`walk` untouched; the -L chain test is a wrapper beside
#         `walkUntimed`): 76 graded, standard axioms only.
#   2981 = + 9, core -C Am. 9 rows 66 and 69 (2026-12-21, ocaml's three edits): r69Cases 8
#         (an author / a delegating granter whose key_type is absent or an integer -> 401 / 403,
#         rot13 still the named 400, ed25519 served) · D-9's control 1 (the same failing request
#         with no deliver_token -> 401). RE-POINTED, not counted: D-9 (400 invalid_request, both
#         arms), F126's deliver_token row (400), KT author with no key_type (401). Plants below
#         in the commit message. PROOF_FLOOR unchanged.
#   3004 = core 0.8.4.15 -> 0.8.4.18 (-N), 2026-12-21: + mnCases (12 U, 6 R, 5 G), ported from
#         ocaml's m1_n.ml; six plants each red. PROOF_FLOOR 76 unchanged (no proof touched).
#   3008 = + mnH (4 rows: rule 4's stored chain follows minted_under at every hop; decided
#         2026-12-21), P-N-HOP red.
#   3015 = + mnV (7 rows: rule 3's provenance read follows minted_under at every hop; decided
#         2026-12-21), P-V-HOP red (the H2 and H3 rows).
SELFTEST_FLOOR="${SELFTEST_FLOOR:-3015}"
# BOUNDED (2026-12-10). One run hung for 25+ minutes at ~0% CPU: a row left a listener nobody
# connected to, and the Lean runtime waits on every dedicated task at exit. Nothing bounded it.
# The selftest names each group on stderr as it starts (`grp` in Selftest.lean), so a run stopped
# here says where it stopped. The bound is several times a normal run; raise it deliberately.
SELFTEST_TIMEOUT_S="${SELFTEST_TIMEOUT_S:-600}"
st_rc=0
st_t0=$(date +%s)
st_out=$(timeout -k 10 "$SELFTEST_TIMEOUT_S" "$@" 2>&1) || st_rc=$?
echo "selftest-floor: the selftest ran $(( $(date +%s) - st_t0 )) s (bound ${SELFTEST_TIMEOUT_S} s)"
if [ "$st_rc" -eq 124 ] || [ "$st_rc" -eq 137 ]; then
  last=$(printf '%s\n' "$st_out" | grep -E '^selftest group: ' | tail -n 1)
  if printf '%s\n' "$st_out" | grep -qE '^verdict-core selftest:'; then
    echo "selftest-floor: ERROR every row reported, then the selftest did not EXIT within ${SELFTEST_TIMEOUT_S} s:" >&2
    echo "  a dedicated task is still running (an open listener or a thread nobody joins)." >&2
  else
    echo "selftest-floor: ERROR the selftest did not finish within ${SELFTEST_TIMEOUT_S} s; last group started:" >&2
    echo "  ${last:-<none: it hung before the first group>}" >&2
  fi
  exit 1
fi
# Every FAIL line, ANCHORED OR NOT (2026-10-11): stderr's FAIL lines interleave with stdout,
# and one that lands mid-line after a `P6 |` row does not start a line. This display was
# `^FAIL` and the unanchored print below ran only when the selftest exited 0 — which it never
# does with a failure — so a mid-line FAIL's NAME was swallowed on exactly the run that needed
# it (measured on the rev-12 RED run: 13 fail counted, 12 names printed).
printf '%s\n' "$st_out" | grep -E 'FAIL|^verdict-core selftest:' || true
if [ "$st_rc" -ne 0 ]; then
  echo "selftest-floor: ERROR the selftest exited $st_rc" >&2
  exit 1
fi
marker=$(printf '%s\n' "$st_out" | grep -E '^verdict-core selftest: [0-9]+ pass · [0-9]+ fail \(of [0-9]+\)$' | tail -n 1)
if [ -z "$marker" ]; then
  echo "selftest-floor: ERROR no 'verdict-core selftest:' marker — nothing was counted" >&2
  exit 1
fi
pass=$(printf '%s\n' "$marker" | sed -E 's/^verdict-core selftest: ([0-9]+) pass.*/\1/')
fail=$(printf '%s\n' "$marker" | sed -E 's/.* ([0-9]+) fail .*/\1/')
total=$(printf '%s\n' "$marker" | sed -E 's/.*\(of ([0-9]+)\)$/\1/')
if [ "$fail" -ne 0 ] || [ "$pass" -ne "$total" ]; then
  # (The failing rows' names were printed above, unanchored.)
  echo "selftest-floor: ERROR $pass of $total passed, $fail failed" >&2
  exit 1
fi
if [ "$pass" -lt "$SELFTEST_FLOOR" ]; then
  echo "selftest-floor: ERROR $pass rows passed, floor is $SELFTEST_FLOOR — the suite SHRANK" >&2
  exit 1
fi
echo "selftest-floor: OK — $pass of $total passed, 0 failed (floor $SELFTEST_FLOOR)"
