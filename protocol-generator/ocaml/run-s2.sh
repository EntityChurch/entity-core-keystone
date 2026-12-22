#!/usr/bin/env bash
# S2 codec conformance — entity-core-protocol-ocaml. Container-bound,
# sealed-offline (--network=none), driven from the HOST like its cohort siblings.
#
# This peer had no run-s2.sh until 2026-09-02. Its harnesses existed —
# test/conformance.ml, test/selftest.ml, test/type_registry.ml and the guarded
# test/agility.ml — but the only host-invocable entry point was run-agility.sh,
# and that one re-execs nothing: it is an INSIDE-container script, so running it
# from the host fails at `missing /work/... — build the FFI codec first` while
# the file plainly exists on disk. ($SODIR is a container path; /work is the
# repo's mount point and does not exist on the host.) The S2 axis is swept by
# looking for `run-s2.sh`, so this peer was neither measured nor reported as
# missing, and its transcribed agility pins went unchecked against a corpus that
# had been superseded upstream.
#
#   ./run-s2.sh          # ECF corpus + selftests + type registry + session KAT + agility
#   ./run-s2.sh kat      # the session known-answer replay only
#   ./run-s2.sh agility  # the crypto-agility harness only
#
# FFI impl selection is inherited by run-agility.sh: FFI=c (default) or FFI=rust.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
IMAGE="entity-core-keystone/ocaml-toolchain:latest"

run() {
  podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable --network=none \
    -v "$REPO_ROOT":/work "$IMAGE" sh -c "$1"
}

# type_registry.exe takes the .diag corpus as argv(1) and dies with
# Invalid_argument("index out of bounds") without it — pass it explicitly.
VEC=/work/protocol-generator/shared/test-vectors
CORE='set -e
      cd /work/protocol-generator/ocaml
      eval "$(opam env --switch=ec-ocaml)"
      . ./codec-env.sh
      dune build test/conformance.exe test/selftest.exe test/type_registry.exe
      echo "── ECF conformance corpus ──";  dune exec test/conformance.exe
      echo "── uncovered-range selftests ──"; dune exec test/selftest.exe
      echo "── type-registry byte-diff ──"
      dune exec test/type_registry.exe -- '"$VEC"'/type-registry/type-registry-vectors.diag'

AGILITY='sh /work/protocol-generator/ocaml/run-agility.sh'

# The §4.0 known-answer replay (session-vectors.json, both roles). It needs the
# TEST-ONLY seeded session library, built from the C-ABI source in the c-toolchain
# image into output/ocaml-kat/ (never into the tree, never linked by the peer).
KAT_LIB='sh /work/protocol-generator/ocaml/test/kat/build-kat-lib.sh'
KAT='set -e
     cd /work/protocol-generator/ocaml
     eval "$(opam env --switch=ec-ocaml)"
     . ./codec-env.sh
     export EC_SESSION_KAT=1
     export LIBRARY_PATH="/work/output/ocaml-kat:$LIBRARY_PATH" LD_LIBRARY_PATH="/work/output/ocaml-kat:$LD_LIBRARY_PATH"
     dune build ./test/kat/session_kat.exe
     dune exec ./test/kat/session_kat.exe'

kat() {
  podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable --network=none \
    -v "$REPO_ROOT":/work entity-core-keystone/c-toolchain:latest sh -c "$KAT_LIB" || return 1
  run "$KAT"
}

# THE COUNT IS ASSERTED HERE TOO, NOT ONLY INSIDE THE EXECUTABLE (R-W of
# SWEEP-RECIPE-0.8.2.31-to-0.8.3.13, added 2026-10-01). selftest.exe carries its own
# floor, but that floor lives in the file whose checks it counts -- a deletion that
# also lowers it reads clean. The 0.8.3.x rules have NO oracle check; selftest's
# M1_rules rows are the only thing that measures them. The exit code is read
# directly (captured, never piped: `cmd | tee` reports tee's status), then the
# rendered count is held to this floor. This suite has no skip mechanism -- every
# `check` runs or the executable dies non-zero -- so there is no SKIP to count.
#   175 = 80 before the sweep + 95 M1 rule checks (R-c 7, R-a 10, R-d 17, R-e 12, R-b 11;
#         R-g 12, R-i 7, R-k 3, R-l 2, R-j 3, R-h 11; test/m1_rules.ml).
#   176 = + R-S1 (2026-10-01, SWEEP-RECIPE-0.8.3.13-to-0.8.3.19): a write to a hung-up
#         client must not SIGPIPE the host. Runs under SIG_DFL; its plant kills the run.
#   190 = + R-T 14 (2026-10-01, spec 0.8.3.20, register F91): the target peer is
#         form-canonicalized before the `peers` match; 7 cases, each at check_permission
#         AND the PD-2 gate. Raise it in the commit that adds checks.
#   218 = + R-f′ 28 (2026-10-01, spec 0.8.3.14+): §4.7's total connect refusal order and
#         §4.6 Hardening's nonce consumption (go's connect_order_test.go, 12 scenarios).
#   227 = + 9 (2026-10-01, SWEEP-RECIPE-0.8.3.13-to-0.8.3.19): R-m 4 (hash_type is an
#         address code, 0.8.3.16), R-n 2 (null authority DENIES; no existence oracle,
#         0.8.3.17), R-o 1 (the envelope's own signature is not ingested, 0.8.3.18),
#         R-l′ 1, and R-f′'s second 6+7 double (the peer_id arm of step 7).
#   228 = + 1 concurrent outbound request_id check (r_outid): the §6.11(b) cross-talk race, hardened.
#   408 = 228 - 26 + 206 (2026-10-02, SWEEP-RECIPE-0.8.3.20-to-0.8.3.23, spec 0.8.3.23): R-g 12
#         and R-T 14 DELETED (0.8.3.21 withdrew both canonicalizers; their successors are
#         R-u's); + R-u 66, gap (a) 2, R-v 20, R-x 67 (codec 40 + a 27-row socket table),
#         Tranche A 51 (test/m1_sweep23.ml, test/m1_rx.ml). The floor DROPS 26 rows that
#         asserted withdrawn behaviour -- named, not lost.
#   482 = 408 + 74 (2026-10-02, cohort reconciliation of the same recipe): R1 4 + 1 wire
#         (§1.4 dispatch_path's invalid_path taken AFTER verify_request), R2 63 (an
#         ill-typed scope fails closed in every dimension: 4 x 5 shapes x 3 sites + 3
#         antecedents), R3 6 (mint refuses a non-text / non-array `peers` side).
#   536 = 482 + 54 (2026-10-02, spec 0.8.3.23 §5.5a grant_subset): R-CA -- constraint
#         retention / allowance containment, byte-equal, non-map refused; 18 rows (7
#         accept, 11 refuse) x 3 sites (chain walk, mint via request, mint via delegate).
#   677 = 536 + 141 (2026-10-03, SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1, the
#         post-0.8.3.23 proposal draft rev 1; test/m1_post23.ml): Q-7 22, Q-3 15, Q-1 12,
#         Q-2 47, Q-5 8, Q-6 25, Q-8 12. Q-4 none (no initiator in this peer).
#   772 = 677 + 95 (2026-10-03, the same recipe's Q-R -- reconciliation after the first
#         port; test/m1_qr.ml): R1-R8 rows + antecedents. M1_rules.drive re-pointed to an
#         ESTABLISHED connection (R8); three PD-2 / multisig fixtures made well-typed (R2).
#   776 = 772 + 4 (2026-10-03, Q-R R7 corrected to PER GRANT PAIR, test/m1_qr.ml): the
#         [good, {..operations: 7..}] parent ALLOW + only-unreadable-parent DENY, in-process
#         and wire; two whole-link parent rows re-pointed to ALLOW / 200.
#   872 = 776 + 96 (2026-10-05, SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24, spec
#         0.8.3.24; test/m1_v24.ml): V-1 46 (digest length in in_declared_form), V-2 22
#         (non-map constraints/allowances unreadable at every check), V-3 16 (one
#         grant_readable with the peers-value test), V-4 7 (no relaxation rescue), V-5 5
#         (row only). Re-pointed, count unchanged: m1_sweep23's 40-byte-key derive row.
#   989 = 872 + 117 (2026-10-05, SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1, the
#         post-0.8.3.24 proposal rev 1; test/m1_post24.ml): X-1 8, X-5 30, X-6 12, X-7 28,
#         X-2/X-3 13, X-9 21, X-10 5. X-4 none (no initiator). Re-pointed, count unchanged:
#         R-m, R-u, Q-3, Q-5 (2), Q-8 (3), Q-R R5 (3), V1h -- each asserted superseded text.
#  1013 = 989 + 24 (2026-10-06, post-0.8.3.25 rev 3 S-7; test/m1_s7.ml): S7a 7, S7b 1,
#         S7c 10, S7d 6 -- every-link revocation, grow-only markers, granter may revoke.
#  1023 = 1013 + 10 (2026-10-06, post-0.8.3.25 rev 3 S-13; test/m1_s13.ml): 5 antecedents
#         Allow + 5 Deny -- delegation_caveats fail closed (unknown key, ill-typed value,
#         non-map block), checked on every link including the presented token.
#  1026 = 1023 + 3 (2026-10-06, S-7 grow-only under concurrency; test/m1_s7.ml S7e):
#         Store.bind_if_absent -- binds an empty path, false on a bound one, first binding
#         survives. revoke writes its marker through it (one lock; go b0554cae).
#  1090 = 1026 + 64 (2026-10-07, post-0.8.3.25 rev 4; test/m1_rev4.ml): B 16 (case (b)
#         carried as the target; the rev 3 fallback removed), W/G/N 23 (withdrawal,
#         grow-only withdrawals/, the count), Q 12 (per-revoker quota incl. a race),
#         C 13 (S-13: an undeclared constraint key skips the entry). S7d re-pointed.
#  1100 = 1090 + 10 (2026-10-07; test/m1_rev4.ml X): two defects found in go, both
#         present here. X1-X3 system/handler unregister refuses a pattern under the
#         grow-only revocations/ or withdrawals/ (403 permission_denied, entry intact);
#         M6a-c the landed section 5.5 M6 "local peer in signers AND signed" on the
#         NORMAL path (a 2-of-3 root signed only by the other two is denied). Red first:
#         "selftest: 7 of 1100 FAILED".
#  1156 = 1100 + 56 (2026-10-07, post-0.8.3.25 rev 4 S-10 + core proposal Y-2;
#         test/m1_s10.ml): verify-before-bind at the store's one choke point (junk ->
#         genuine -> junk, F-1 wrong slot, ingest, algorithm), one encoding per varint
#         (hello peer_id key_type 81 00 -> 400 invalid_request); + 1 R-d 6b fixture row.
#         Red first: "selftest: 29 of 1155 FAILED".
#  1157 = 1156 + 1 (2026-10-07; test/m1_rev4.ml B3): a self-held revoke failing the
#         case-(b) predicate is case (a) (go alignment, Q-31) + its marker row.
#         Red first: "selftest: 2 of 1157 FAILED".
#  1279 = 1157 + 122 (2026-10-08, post-0.8.3.25 core proposal revisions 5 + 6;
#         test/m1_rev56.ml): V 26, U 5, W 7, M 7, K 44, G 6, Q 25, N 2. Multi-granter
#         fixtures re-pointed to carry `audience` (count unchanged).
#         Red first: "selftest: 58 of 1277 FAILED".
#  1299 = 1279 + 20 (2026-10-08, the rev 5/6 fix-up after go 7f10079's census;
#         test/m1_rev56.ml): G7-G9 3 (MULTI_GRANTER_AUDIENCE_REV6 held OFF: `audience`
#         not read; G1-G6 and Q8's audience row run with it ON), L 12 (S-8's section 5.7
#         delegation edits), E 5 (go's authz_expired_1 reproduced; the A1 trace).
#         Red first: "selftest: 7 of 1297 FAILED".
#  1306 = 1299 - 106 + 113 (2026-10-11, M1 to keystone's revision-11 analysis: landed
#         0.8.3.25 plus what the analysis keeps; test/m1_rev11.ml). The floor would have
#         DROPPED by 106 rows that asserted DELETED mechanisms -- case (b), withdrawals, the
#         quota/charged_to, the held group, the audience switch, the grow-only reservation,
#         the key-revocation cache, envelope ingestion: m1_s7 27->19, m1_rev4 75->24,
#         m1_rev56 142->95. + 113 new rows (D1-D8 asserted gone, B1-B6 built).
#         Red first: "selftest: 50 of 1398 FAILED".
#  1339 = 1306 + 33 (2026-10-11, the revision-11 fix-up; test/m1_fix11.ml): F1 24
#         (request bounded by the matched policy entry: grants + ttl_ms), F2 9 (a live
#         session is an S-9 retention dependency). Re-pointed, count unchanged: K4-K6,
#         K10/K12, B3, and the request mint fixtures to no matched entry.
#         Red first: "selftest: 15 of 1339 FAILED".
#  1310 = 1339 - 75 + 46 (2026-10-11, M1 to proposal revision 12: S-9, the marker's
#         revoker and the multi-granter addressee withdrawn; test/m1_rev12.ml). The floor
#         DROPS: 75 rows asserted withdrawn behaviour (m1_rev56 K 36 + G2-G5 4, m1_rev11
#         B3 14 + D5 4 + D6 6 + D7 2, m1_fix11 F2 9) -- named, not lost. + 46 new rows
#         (X1 20, X2 5, X3 7, X4 3, C1 2, C2 4, C3 3, C4 2).
#         Red first: 38 FAIL rows of 1310 executed (the revision-11 src).
#  1417 = 1310 - 12 + 119 (2026-10-12, M1 to proposal revisions 13 + 14; test/m1_rev14.ml).
#         The floor would have DROPPED by 12 rows that asserted DELETED mechanisms -- the
#         marker's expires_at (m1_s7 S7a 1, m1_rev56 M1/M2 2, m1_rev11 B4 1, m1_rev12 X2 3),
#         revision 12's S-8 acceptance arm (m1_rev56 L4 1), the default self-grant (m1_rules
#         R-c RC1-RC3 3, m1_rev11 B1 1). + 119 new rows (X1-X3, B1-B9, the confirms).
#         Re-pointed, count unchanged: R-d 6e (S-8's capability_expired), R-a's caller
#         capability (names its granter), every in-process delegate fixture (a held
#         parent), m1_rev12 C4 (refused, nothing minted).
#         Red first: "selftest: 61 of 1429 FAILED" (the revision-12 src, own_tree_access and
#         the section-6.3 frame stubbed to their pre-change answers).
#  1423 = 1417 + 6 (2026-10-12, revision 14 B1: system/tree's own grant is [] and its /*/*
#         get+put is its max_scope = serve bound; test/m1_rev14.ml B1). Red first:
#         "selftest: 5 of 1423 FAILED" (the tree declaring /*/* as its own grant).
#  1493 = 1423 + 70 (2026-10-13, M1 to landed 0.8.3.26; test/m1_rev15.ml): R1 15 (a dead
#         policy entry still matches and grants nothing), R2 13 (a failing handler grant is
#         403 permission_denied), R3 14 (unregister off a system/handler: 404
#         not_registered), R4 8 (no empty grant stored), R5 4, R6 5, R7 5, R9 6. Re-pointed,
#         count unchanged: R-d 6e, m1_rev14 B4/B5, m1_rev11 D6.
#         Red first: "selftest: 28 of 1493 FAILED".
#  1499 = 1493 + 6 (2026-10-13, section 4.4 0.8.3.26; test/m1_rev15.ml R1L): a dead matched
#         entry's handshake token takes its ttl_ms, never its expires_at.
#         Red first: "selftest: 1 of 1499 FAILED".
#  1624 = 1499 + 122 + 5 - 2 (2026-10-13, core 0.8.3.26 section 4, the encrypted session):
#         + 122 test/m1_session.ml (S0-S6); R-f′ 33 -> 38 (re-pointed to authenticate's
#         section 4.7 order; the nonce and sequence rows deleted with the plaintext
#         connection); the 8 plaintext framing rows -> 6 at the session's frame boundary
#         (the three is_framing_refusal rows deleted with the plaintext read path). Every
#         hello-request row is re-pointed to `authenticate` (section 4.5 reads the
#         declarations there) or to the responder's first frame, count unchanged.
#         The known-answer replay is separate: session_kat.exe, 56 checks (kat below).
#  1645 = 1624 + 21 (2026-10-13, the cohort's session alignment; test/m1_session.ml SA):
#         A1 9 (exactly one session proof: zero or two-plus on authenticate -> 401
#         authentication_failed; on the responder's first frame -> the session ends),
#         A2 5 (§4.2a: no author off the connect path -> 401 not_session_author, after
#         the address gate), A3 7 (§3.13: active -> closed in place; closed entries
#         bounded at the newest 64). Red first: "selftest: 3 of 1645 FAILED".
#         Re-pointed, count unchanged: m1_sweep23 R-u (7)'s wire antecedent (an authorless
#         EXECUTE on an established session) to 401 not_session_author.
#  1659 = 1645 + 14 (2026-10-13, close-out B C-2/C-14/B-2; test/m1_session.ml SA):
#         A3 7 -> 9 (C-2: the connection entry is REMOVED at close or failure, never
#         resurrected by a late write, none kept under churn, none at boot; on the wire
#         present while live and gone after close); B2 12 (an own no-scope built-in holds
#         no grant and its absence admits nothing; a caller's register still writes its
#         empty grant). Re-pointed, count unchanged: A2 and m1_sweep23 R-u (7) to 401
#         authentication_failed (C-14); S5 to "removed"; S10r, R-d row 5, X3, B1 off
#         echo's grant (B-2). Red first: "selftest: 7 of 1659 FAILED".
#  1676 = 1659 + 17 (2026-10-15, M1 re-pin to go 03e8b27: C-10, K-1, K-2;
#         test/m1_repin.ml). Red first: "selftest: 3 of 1676 FAILED" (forged grants still
#         spelling S-15's link `parent`).
#  1798 = 1676 + 1 + 121 (2026-10-16, K-29-1, carried-request DRAFT 7 on ecs;
#         test/m1_draft7.ml + the (a2) boundary-EOF row). Each new rule planted red in a
#         scratch copy (the K-29-1 report).
#  1837 = 1798 + 39 (2026-10-16, K-29-1 alignment, one reading per split; test/m1_align.ml):
#         AL-1 5 (request_expired before unresolvable_grantee / chain_depth_exceeded),
#         AL-2 7 (once with no author on the connect path), AL-3 8 (a response failing the
#         boundary is discarded with no frame back), AL-4 2 (routed by request_id AND name),
#         AL-5 3 (a signature counts only when it targets the root), AL-6 10 (a mistyped
#         EXECUTE before the address gate, after 503), AL-7 4 (audience, once_max_ms).
#         Red first on the DRAFT 7 source: 17 rows (AL-2, -3, -5, -6, -7); AL-1, AL-4 and
#         AL-6a green from the start, each planted red (the K-29-1 alignment report).
#  1944 = 1837 - 2 + 4 + 105 (2026-10-16, K-30-1, the fold 0.8.3.27 / vendored 0.8.3.28,
#         and the plain + tls13 bindings): T9's two ON-arm rows retired, K-1/K-2's two
#         absence rows re-pointed and split (2 -> 6), test/m1_fold.ml 105. Plants P-SW,
#         P-ON, P-K1, P-PL, P-CL, P-GR, P-EX (the K-30-1 report).
#  1958 = 1944 + 14 (2026-10-16, the fold's post-merge review: member types over every
#         declared member, §6.12 protocol_error, PLAIN §7's replayed proof, TLS13 §3's
#         close_notify; B-2's tree holds no grant). Plants P-MT, P-PE, P-CN, P-B2.
#  1972 = 1958 + 14 (2026-10-16, the K-30 reconciliation round; test/m1_recon.ml): G 13
#         (§4.10(g) counted from the first byte on every binding -- tls13 at the socket,
#         ecs and plain on their exchange's reads), D 1 (a closed tls13 session never
#         reads its descriptor's next owner). Plants P-G13, P-GX, P-DT.
#  1976 = 1972 + 4 (2026-10-16; test/m1_rules.ml): authenticate.grant is the bare record
#         {token} (NTS §2.8 -- a named type_ref, not core/entity): an entity envelope, no
#         token, a token not a system/hash -> 400 invalid_request; the bare record -> 200.
#         (The channel-interop run: a swift server refused every ocaml client's envelope.)
#  2062 = 1976 + 86 (2026-10-18, K-31-1, amendment DRAFT 2 of
#         PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF;
#         test/m1_amend2.ml): F128 10, D1 7, D2 21, D4 5, D5 6, D6 13, D7 7, D8 6, D9 4,
#         F135 1, PB 5, ZT 1. AL2b and fold D1 re-pointed (D-7, D-6), count unchanged.
#         Plants P-F128, P-D1, P-D2, P-D2S, P-D4, P-D5, P-D6, P-D6S, P-D7, P-D8S, P-D9,
#         P-ZH, P-PB2 each turned named rows red (the K-31-1 report).
#  2117 = 2062 + 55 (2026-10-18, K-32-1, amendment DRAFT 3 of the same proposal, Part D;
#         test/m1_amend3.ml): D10 8, D11 12, D12 8, D13 16, D14 11. Nothing re-pointed.
#         Plants P-D10, P-D11, P-D12, P-D13, P-D13S, P-D14 each turned named rows red.
#  2254 = 2235 + 19 (2026-10-21, post-0.8.3.29 DRAFT 3 F170: §4.7's candidate is the
#         identity entity; test/m1_post29.ml f170): a decoy with its OWN verifying signature,
#         planted first and last in list and wire order. Plant P-F170 turned 5 rows red.
#  2235 = 2229 + 6 (2026-10-20, K-33 follow-up: check_resource_scope is §5.2's pseudocode whole —
#    its subject is effective_targets, a concrete target is validated, the pattern arm exists).
#  2229 = 2117 + 112 (2026-10-20, K-33-1 / K-34 / K-35-1: 0.8.3.29 F156 F157 F159 and
#         post-0.8.3.29 DRAFT 2 F160 items 1/3/4/6, D-15, D-16, F164, D-17, C-5 proved;
#         test/m1_post29.ml). Re-pointed, count unchanged: selftest's unmatchable-caller-
#         exclude row (F156) and m1_s10 S10w/S10x (D-17: 400 signature_path_conflict).
#         Plants P-F156, P-F157, P-D16, P-D16S, P-D15, P-D15A, P-F159R, P-F159L, P-F159M,
#         P-F160-1, P-F160-3, P-F160-4, P-F160-6, P-F164G, P-D17 each turned named rows red.
#  2271 = 2254 + 17 (2026-10-24, PT: pseudocode transcription of §5.2 signature_verifies,
#         effective_targets, check_resource_scope at v0.8.3.29; test/m1_pt.ml): SV 6, ET 3,
#         CRS 8. Nothing re-pointed. Plants P-PT-SV, P-PT-ET, P-PT-CRS each turned named rows red.
#  2273 = 2271 + 2 (2026-10-24, PT follow-up: check_resource_scope's hoisted unmatchable
#         grant-exclude test and empty-targets guard removed, §5.2; test/m1_pt.ml): PT CRS12,
#         PT CRS13. Plants P-PT-CRS12, P-PT-CRS13 each turned its named row red.
#  2287 = 2273 - 50 + 64 (2026-10-25, core proposal C DRAFT 2): retired test/m1_s10.ml's S10
#         store and S10w/x/y rows (36) and test/m1_post29.ml D17 (14) -- the write rule and the
#         carried-signature bind C deletes; added test/m1_c.ml (64). See test/selftest.ml.
#  2369 = 2287 + 82 (2026-10-25, core proposal C DRAFT 5; test/m1_c5.ml): C5-STRICT 19 (the
#         11 ed25519-strict vectors through Identity.verify_over + 2 corpus-shape rows + 6
#         encoding rows the corpus does not isolate), C5-KEEP 11, C5-REPAIR 11, C5-REQ 21 (10 rows at a peer that met the
#         signer and one that did not + their equality), C5-AUTH 6, C5-SHAPE 9, C5-KEPT 5.
#         Re-pointed, count unchanged: m1_c C-READ's three relabel rows (now FOUND / valid --
#         no field is compared at a pointer), m1_c C-ALG's third variant (adds `algorithm`;
#         the peer no longer emits it), m1_draft7 B1 (the response signature has no
#         `algorithm`), m1_fold L4 (the tls13 vector frame predates item 7a: compared with the
#         one member restored). Plants P-C5-SMALL, P-C5-CANON, P-C5-ID, P-C5-KEEPALL,
#         P-C5-FIELD, P-C5-HELD each turned named rows red.
#  2378 = 2369 + 9 (2026-10-25, M1 DRAFT 5 agreement; test/m1_c5.ml): C5-REPAIR +4 (an
#         entity of another type at the pointer verifies -- decision 1, no `type` compared),
#         C5-SHAPE +3 (signature lacking signer / target / signature -> invalid_params --
#         decision 2), C5-AUTH +2 (keep-request / keep-result not published, the published
#         type set exactly 54 -- decision 3).
#  2408 = 2378 + 30 (2026-10-26, core proposal C DRAFTs 6 and 7; test/m1_c6.ml 27): C6-HELD 5
#         (held is a binding or a declared retention; content-store presence is not),
#         C6-REMOVE 17 (§6.3 tree:put with entity absent / null removes, refused since v0.8.0;
#         404 not_found unbound, A-K41-1; CAS and the path check first), C6-KT 5 (ML-DSA-65,
#         SLH-DSA -> 400 unsupported_key_type). + m1_rev14 B5 2 (granters stored, the leaf
#         grantee not; links retained), + m1_c5 C5-AUTH 1 (floor stays 54). Re-pointed, count
#         unchanged: C5-AUTH published rows inverted (decision 3 superseded, 56 bound),
#         C5-SHAPE ed448 -> unsupported_key_type, B1 scopes (no /*/system/signature/*), B5
#         every granter (was granter + grantee), the C5 fixtures hold by binding. Plants
#         P-C6-HELD (Store.held reads the content store), P-C6-RM (removal refused), P-C6-KT,
#         P-C6-TYPES, P-C6-RETAIN each turned named rows red.
#  2477 = 2408 + 69 (2026-11-01, K-C-13, core proposal D DRAFT 2 items 1 and 2; test/m1_k13.ml):
#         EP 20 (extract_peer through dispatch_path -> NO_PEER; check_grant_covers and
#         check_permission DENY on it; dispatch-outbound's refused target 400 invalid_path,
#         nothing dispatched), PUT 29 (wire: removal of nothing, unwritable unbound removal,
#         zero-hash x4, guessed-hash x4, zero hash never removes, precondition before the
#         binding test), PUT-H 20 (the same through the tree handler, where the path check is
#         the handler's). Nothing re-pointed. Plants P-K13-EP, -DO, -CAS, -BIND, -PATH, -NOOP,
#         -HASHAUTH each turned named rows red, nothing else.
#  2514 = 2477 + 37 (2026-11-03, K-C-15, core proposals C DRAFT 10 item 3c and D DRAFT 3
#         item 2 (entity-core-protocol @ eed0a1d), and §6.2's register pattern;
#         test/m1_kc15.ml): REG 13 / CFG 11 (a stored chain's links are retained against the
#         grant or entry they serve and released when it is unbound -- unregister, the
#         entry's removal, a replacement without the link; controls: a replacement WITH it),
#         PUT 4 / PUT-H 3 (admission after the path check, before the precondition),
#         PATTERN 7 (register reads effective_targets[0], canonicalized). Nothing re-pointed.
#         Plants P1-P5 each turned named rows red (P2 also the four m1_rev14 B5 retention
#         rows, which read the same retention); see the test file's header.
#  2579 = 2514 + 65 (2026-11-09, core 0.8.3.32; test/m1_v32.ml 63 + m1_c5 C5-AUTH 2):
#         X-12 (§5.5a surface 4: request, configure, register read the minted side locally
#         and the presented capability in its granter's frame; delegate's parent link
#         likewise, 9 of them) 32, X-2 (a remote caller's keep: P named, signer = author, get P,
#         held = bound at P; keep not in §4.4's floor) 31 + C5-AUTH 2. Re-pointed, count
#         unchanged: every other m1_c5 / m1_c6 keep row to the peer's OWN keep road -- they
#         asserted the withdrawn remote rule (any signer, no resource, held anywhere).
#         Plants P-X12-LL, -CC, -DL, -FB, P-X2-GET, -SIGNER, -SIGPATH, -HELD each turned
#         named rows red (test/m1_v32.ml's header).
#  2662 = 2579 + 83 (2026-11-19, core -K DRAFT 2 + §11.1 and core -I DRAFT 1 amended;
#         test/m1_k2.ml 83): issuance records (K3), root trust's record and marker pin
#         (K2), revoke unbinds nothing (K4), the off-protocol road, the restart (K5), the
#         sweep, K7 / K8 / §11.1 under an injected store failure, -I's sender rows.
#         Plant P-K2PIN (no marker pin) turned the 5 K-REV-DROP / K-READ-marker rows red.
#  2728 = 2662 + 66 (2026-11-27, core 0.8.3.34-.39; test/m1_fold39.ml 66): -K step 4b
#         after revocation (K4b 8), the token nonce (NONCE 4), a marker that does not land
#         (MARK 5), -M patterns_overlap (M 13), -P revoke-on-replace (P 16), -37-A at the
#         sender (37A 9), reentry_ancestors (RA 11). Re-pointed, count unchanged: m1_k2
#         CHAIN's record rows, m1_session S3's "nonce" needle. Plants: the -37-A bound,
#         ancestors out of the bundle, ancestors not forwarded, the record step ahead of
#         validity/revocation, revoke-on-replace skipped, its failure swallowed, the nonce
#         dropped, -M step 2 dropped, parent expiry skipped, ttl skipped at the sender --
#         each turned named rows red (test/m1_fold39.ml).
#  2730 = 2728 + 2 (2026-12-01, core 0.8.3.40-.41; test/m1_fold39.ml "P B1" 2): a replaced
#         token's marker that does not land unbinds the fresh issuance record (B1, record and
#         revocation are one step). Plant P-B1 (drop the unbind) turned exactly those 2 red.
#         Re-derived, count unchanged: 17 rows asserting withdrawn `once` behaviour (.40) --
#         m1_draft7 O1 3 / O6 2 / O10, m1_align AL2a / AL2b / AL7 2, m1_fold D1 3 / D2,
#         m1_amend2 D1 / D7 3 -- each now reads `once` as an unknown member (§2.10).
#  3000 = 2918 + 82 (2026-12-07, core -F DRAFT 1 + Amendment 1, -E DRAFT 2 Am. 2, -A R8, from
#         the go pilot; test/m1_roundf.ml 79, m1_fold39 +1 (the "P" rows inverted to "F1"),
#         m1_d41 +2 (F9's record row inverted to F6)). Re-pointed: m1_fix11 F1 ttl 0, m1_k2 SWEEP.
#  3043 = 3000 + 43 (2026-12-07, core -G G1 + -F Amendment 2 F9; test/m1_roundg.ml 42, m1_v24
#         +1 (V3a's foreign-X row re-pointed by G1)). Inverted: m1_roundf F3W unresolvable link.
#  3211 = 3135 + 76 (2026-12-07, K-07f-1: -H H1/H2, -F F10/F12/F13, -G G4, minted_under null,
#         our drifts 1 and 3; test/m1_k07f.ml 75, m1_roundf F3 +1). Re-pointed fixtures and
#         plants: test/selftest.ml's floor note and m1_k07f's header.
#  3135 = 3043 + 92 (2026-12-07, the M1 alignment round A1-A4; test/m1_align5.ml 92: A1 59
#         (wire 12, frame 4, a 21-input x 2-path agreement table + its antecedent), A2 20, A3 6,
#         A4 7). Re-pointed, count unchanged: m1_k13 EP (v)'s fixtures carry a granter (§5.2
#         check_grant_covers' frame step). Plants P-A1/A1F/A1C/A2/A3/A4 in m1_align5's header.
#  2918 = 2857 + 61 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 6: K-02c-1's count by the unit
#         a binding reads whole, (f) met at the decision, the drain's closed list of ends,
#         P7-a, at ecs, tls13 and plain; test/m1_d6.ml). 6 red before (F4 x3 bindings x2);
#         the rest held, each turned red by its plant (P-D6* in m1_d6.ml's header).
#  2857 = 2827 + 30 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 5 K-02b-3 hold, K-02b-4
#         drain and §4.2's only-the-first-authenticate, at ecs, tls13 and plain; test/m1_d5.ml
#         H 6, D 12, DD 6, F5 6). 10 red before (H tls13, D 2 x3, DD x3; F5 held already);
#         plant P-D5H turns H tls13 red.
#  2827 = 2805 + 22 (2026-12-02, PROPOSAL-POST-0.8.3.42-A DRAFT 3 P4: what is pipelined
#         behind an authenticate is judged after it, at ecs, tls13 and plain; test/m1_p4.ml).
#  2805 = 2804 + 1 (2026-12-02, 0.8.4 §4.10(i) / -41-B DRAFT 11: resolving the name is
#         inside the dial's bound; test/m1_d41.ml g14, plant P-G14R).
#  2804 = 2802 + 2 (2026-12-01, -41-B G14 DRAFT 10: test/m1_d41.ml g14, plant P-G14).
#  2802 = 2730 + 72 (2026-12-01, -41-A DRAFT 6 / -41-B DRAFT 9 / -41-C DRAFT 7 at
#         entity-core-protocol 51ce6d6; test/m1_d41.ml 72): the rows go 934d066e does not
#         drive -- expected_hash's arms, get mode/limit/offset and R28, G9, Z-h/Z-i, G4's
#         member-types decode test, G7's store-held chain, F2 (configure + revoke paths),
#         F4, F9's re-read of the kept chain. Seven plants, each red on exactly its rows.
#         Re-pointed, count unchanged: fixtures that leaned on the store for a chain's
#         identities (G7), a granter-less caller cap at configure (F2), an unrun-format
#         "non-matching" expected_hash (Z2), and ZT (Z-h: 200).
#  3213 = 3211 + 2 (K-07f-1 alignment AL4: a non-token link answers 403 before the unrun-format 400).
#  3259 = 3213 + 46 (2026-12-07, K-07g-1 / -F Amendments 4-5: test/m1_k07i.ml -- F-17 16, F-14 10,
#         F-15 6, F-16 4, H-4 3, F-13 7; plants in its header).
#  3279 = 3270 + 9 (2026-12-08, core 0.8.4.10 §6.2 Withdrawal, "its `data` not a map included":
#         test/m1_k07i.ml F-14 (d) -- an entity at the grants home or a policy path that does
#         not decode is listed unjudged; antecedent 1, d1 3, d2 1, d3 3, control 1).
#         Red first: "selftest: 7 of 3279 FAILED".
#  3285 = 3279 + 6 (2026-12-08, core 0.8.4 §5.5 Validity, E6 created_at first: test/m1_rev11.ml
#         B6 -- a link created after F + S is not_yet_valid before its own expired or empty
#         interval is asked; future + expired 1, future + empty 2, controls 3).
#         Red first: "selftest: 3 of 3285 FAILED".
#  3325 = 3285 + 40 (2026-12-08, K-08l-1, core 0.8.4.11 / arch -08-l §3; test/m1_k08l.ml):
#         V1a 6 (§5.5's created_at test at the ROOT on the request path: single-signer alone,
#         under a leaf, multi-signer; + 3 controls), V1b 17 (the same at every stored walker:
#         the handler grant itself, its minted_under root, a policy entry's named root and a
#         root under its named link, a seed-shaped token entry), T3 11 (§3.10's three types
#         published, byte-equal, fetchable; validate 501 after scope), O3 6 (§5.2: validity
#         from the leaf, the first failing link decides). Re-pointed, count unchanged: m1_c5's
#         published-type count 56 -> 59.
#         Red first: "selftest: 24 of 3325 FAILED" (23 new rows + the re-pointed count).
#  3416 = 3325 + 91 (2026-12-09, the M1 re-pin 0.8.4.11 -> 0.8.4.13; test/m1_r13.ml): K1 13 (-K K1:
#         a caveat's carrier is not denied for it, its child is), K2 4 (-K K2: minted_under and the
#         structural pass, M3 included, before the format pass), J 14 (-J: register records
#         `expression`, dispatch runs only it), I 19 (-I: its mark through
#         dispatch-outbound; deleted at 3416 -> below, -O), S5 5 (§6.9a item 4), MT 5 (member types' presence), RZ 6 (revoke's
#         other zero spellings), NM 7 (NEVER_MATCH at request), V9 18 (nine-byte varints at three
#         sites). Rewritten, count unchanged: m1_rules R-j (2)/(3), m1_s13's carrier row, m1_rev11 B6.
#         Red first: "selftest: 39 of 3416 FAILED".
#  3465 = 3416 - 19 + 68 (2026-12-10, the M1 re-pin 0.8.4.13 -> 0.8.4.15; test/m1_r15.ml): L1 13
#         (-L: an author's key_type this peer does not verify, 400 unsupported_key_type), L2 9 (a
#         single-sig granter's, at the leaf), L3 3 (a multi-granter does not count it), L4 15 (params
#         under an unrun format at member types, connect included), L5 5 (pre-admission), L6 3 (keep),
#         D 17 (dispatch-outbound dials a third peer: profiles, the named peer, 503s, closed after), E 3
#         (expires_at on plain, K-09c-3). DELETED: m1_r13 I 19 (-I left the core at 0.8.4.15, -O).
#         Plants in m1_r15's header.
#  3492 = 3465 + 4 + 23 (2026-12-21): -C Am. 9 rows 66/69 (+4, unraised since 2026-12-14) and core
#        0.8.4.18 -N (test/m1_n.ml: U 12, R 6, G 5).
#   3496 = + m1_n.ml's four "N H" rows (rule 4's stored chain follows minted_under at every hop;
#         decided 2026-12-21), P-N-HOP red.
#   3503 = + m1_n.ml's seven "N V" rows (rule 3's provenance read follows minted_under at every
#         hop; decided 2026-12-21), P-V-HOP red (the H2 and H3 rows).
SELFTEST_FLOOR="${OCAML_SELFTEST_FLOOR:-3503}"

core() {
  local out
  out="$(run "$CORE" 2>&1)" || { echo "$out"; echo "run-s2: CORE suite FAILED" >&2; return 1; }
  echo "$out"
  local n
  n="$(printf '%s\n' "$out" | sed -n 's/^selftest: all \([0-9][0-9]*\) uncovered-range checks PASS$/\1/p')"
  if [ -z "$n" ]; then
    echo "run-s2: selftest printed no pass count — cannot tell all-green from nothing-ran" >&2; return 1
  fi
  if [ "$n" -lt "$SELFTEST_FLOOR" ]; then
    echo "run-s2: selftest ran $n checks, floor is $SELFTEST_FLOOR — the suite SHRANK" >&2; return 1
  fi
  echo "run-s2: OK — selftest $n checks passed (floor $SELFTEST_FLOOR)"
}

case "${1:-all}" in
  agility) run "$AGILITY" ;;
  kat)     kat ;;
  *)       core && kat && run "$AGILITY" ;;
esac
