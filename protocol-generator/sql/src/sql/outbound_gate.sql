-- outbound_gate.sql — §1.4's PD-2 gate: `check_permission` BEFORE a locally-originated
-- sub-dispatch leaves the peer, authored as ONE query (profile [authored]: the authority
-- DECISION is SQL, the host only renders the §3.3 response).
--
-- §1.4, *The enforcement point*: "An implementation MUST evaluate `check_permission` BEFORE
-- a locally-originated sub-dispatch leaves the peer, with all four dimensions applied and
-- `target_peer = extract_peer(uri, local_peer_id)`. THERE IS ONE GATE AND ONE EXEMPTION: The
-- executing handler's grant is the gate, on all four dimensions (§6.8). A valid capability
-- minted by the TARGET peer relaxes Dimension 4 — and only Dimension 4 — to the peers that
-- credential covers… THE TARGET ANSWERS *WHERE*; THE HANDLER'S GRANT STILL ANSWERS *WHAT*."
--
-- ⛔ THE QUERY INTERSECTS TWO AUTHORITIES AND SELECTS ON NEITHER ALONE, AND THAT IS THE ONE
-- PROPERTY WORTH READING IT FOR. `gate` iterates the grant entries of the EXECUTING HANDLER'S
-- OWN grant (`:own_cap`) and nothing else: the credential (`:cred_cap`) is read only by
-- `relax_matches`, whose value is consulted at ONE place — Dimension 4's disjunct — and only
-- after Dimensions 1-3 of that same grant entry have already passed. A query that selected
-- over the credential's grants, or that OR'd the credential in at the top level, would be
-- §6.8's confused-deputy BYPASS, and it would pass both obvious probes:
--   both sources agree -> allow   ·   no source -> refuse
-- are exactly the two vectors a bypass also passes. §1.4: "The discriminating vector is a
-- VALID CREDENTIAL PRESENTED TO A HANDLER WHOSE OWN GRANT DOES NOT COVER THE REQUEST → MUST
-- REFUSE." That vector is driven in src/test/authority_test.c, four cases, and it is the ONLY
-- thing that measures this file: §6.8 says the defect is WIRE-INVISIBLE — "both readings
-- produce a well-formed response and differ only in which authority was consulted" — so the
-- oracle's `dispatch_outbound_reentry` check going green is not evidence for it.
--
-- Bind:
--   :local_peer_id   this peer's Base58 id (the frame every dimension is evaluated in)
--   :target_peer     §1.4's extract_peer(uri, local), with the §6.11 connection-remote
--                    fallback ALREADY APPLIED by the host — see h_dispatch_outbound
--   :root_peer       R7's frame parameter: the peer the credential's chain ROOT must resolve to.
--                    The host ALWAYS binds this to :target_peer; the harness binds it to
--                    :local_peer_id to drive R8's local-frame antecedent through this same query
--   :target_pattern  Dimension 1's input: the PEER-RELATIVE path of the target uri (R3's
--                    pd2_peer_relative_of). A remote handler table is not resolvable from
--                    here, so §1.4 pins this as the substitute for the §6.6 tree walk
--   :operation       Dimension 2's input (id-scope)
--   :resource        Dimension 3's subject, `system/handler/{target_pattern}`, peer-relative
--   :own_cap         content_hash of the EXECUTING handler's own grant token (§6.8 row 1's
--                    ceiling). The host refuses BEFORE reaching this query when it is absent
--   :cred_cap        content_hash of the presented reentry credential, or NULL for the
--                    AMBIENT arm (§1.4: "no credential is presented, and the handler's grant
--                    decides on all four dimensions")
--   :now_ms          §5.10 evaluation instant, sampled once
--
-- One row out: {allowed, cred_verified, relaxed, chain_verified}. The last three are reported
-- separately from `allowed` because the harness asserts on them directly — the quorum case's
-- contract is "refused AND relaxTo == none", and a single boolean cannot say the second half.

WITH RECURSIVE

-- ── R7 — §5.5's chain walk with the expected ROOT GRANTER as a PARAMETER (:root_peer)
--    rather than the verifying peer. §1.4 [MUST] (0.8.2.18): "The presented capability is
--    evaluated end to end in the granter's — the target's — frame [MUST] … §5.5's root-trust
--    rule, `the single-sig root's granter must be the local peer`, rejects every
--    target-minted root outright."
--
--    THE TELL FOR GETTING THIS WRONG IS NAMED IN THE SPEC: "An implementation that passes its
--    own peer id on this path has an arm that LOOKS IMPLEMENTED AND DENIES EVERYTHING: it
--    satisfies the refusal case and fails the acceptance case, which is why a check set MUST
--    discriminate both (§9.1)." Hence the harness drives the ACCEPTANCE case (a genuinely
--    target-minted single-sig root DOES relax) alongside every refusal.
--
--    `granter` is read at the chain ROOT and `grantee` at the LEAF (§1.4, 0.8.2.18):
--    "Reading `granter` at the leaf accepts only the unattenuated grant and refuses every
--    narrowing of it, inverting every other attenuation rule here."
cred_chain(hash, granter, grantee, parent, created_at, expires_at, not_before,
           is_multi, multi_threshold, temporal_malformed, depth, reached_root) AS (
  SELECT c.hash, c.granter, c.grantee, c.parent, c.created_at, c.expires_at, c.not_before,
         c.is_multi, c.multi_threshold, c.temporal_malformed, 0, (c.parent IS NULL)
  FROM cap c WHERE c.hash = :cred_cap
  UNION ALL
  SELECT p.hash, p.granter, p.grantee, p.parent, p.created_at, p.expires_at, p.not_before,
         p.is_multi, p.multi_threshold, p.temporal_malformed, ch.depth + 1, (p.parent IS NULL)
  FROM cap p JOIN cred_chain ch ON p.hash = ch.parent
  WHERE ch.depth < 64                               -- §4.10(b) self-limit, as chain_walk.sql
),

-- ── R7 (cont.) — §5.5 CHAIN VALIDITY WITH THE EXPECTED ROOT GRANTER AS A BOUND PARAMETER.
--
--    `:root_peer` is the whole of R7: "Split the chain verifier into verify_chain(local, …) —
--    unchanged behaviour, delegating — and verify_chain_rooted_at(local, root_peer, …), where
--    the single-signature root's `granter` must resolve to root_peer rather than to the local
--    peer. Everything else … is unchanged. PARAMETERIZE; DO NOT FORK."
--
--    ⛔ AND IT IS A PARAMETER RATHER THAN A CONSTANT FOLDED INTO :target_peer FOR A MEASUREMENT
--    REASON, WHICH IS THE ONLY REASON THAT COUNTS HERE. The host has exactly one call site and
--    always binds :root_peer = :target_peer. The HARNESS binds :root_peer = :local_peer_id to
--    drive R8's antecedent — "the same quorum DOES verify in the local frame" — through THIS
--    query rather than through a different artifact. Without that, the quorum refusal below is
--    over-determined and the R8 guard is unobservable: measured twice on 2026-09-27, first with
--    a blanket "refuse any multi-sig link" (three rungs refusing at once) and then with the
--    guard inside a `JOIN peer g ON g.hash = r.granter`, which a NULL multi-sig `granter` fails
--    regardless. Both times, planting the guard away reddened NOTHING. §1.4 names the trap in
--    the other direction — "an arm that LOOKS IMPLEMENTED AND DENIES EVERYTHING … satisfies the
--    refusal case and fails the acceptance case" — and this is its mirror: an arm that looks
--    GUARDED while something else does the refusing.
chain_ok(ok) AS (
  SELECT CASE

    WHEN :cred_cap IS NULL THEN 0

    -- §5.5: the chain must be REACHABLE …
    WHEN NOT EXISTS (SELECT 1 FROM cred_chain) THEN 0
    WHEN NOT EXISTS (SELECT 1 FROM cred_chain WHERE reached_root = 1) THEN 0

    -- … and its ROOT must be trusted IN THE :root_peer FRAME. Two arms, exactly as
    -- verify_ladder.sql rung (b) has them — and the SECOND one carries R8.
    --
    -- ⛔ R8 — A MULTI-SIGNATURE (K-of-N) ROOT NEVER RELAXES DIMENSION 4 (§1.4, 0.8.2.19):
    -- "*Minted by the target* means the target SOLELY minted it — a single-signature chain root
    -- whose `granter` resolves to the target. A K-of-N root is a GROUP's authority: its
    -- co-signers authorized it too, so it is not the target's sole decision, and treating a
    -- constituent as the granter would let any one signer's target confer the group's grant."
    --
    -- `:root_peer = :local_peer_id` on the quorum arm IS that rule. §5.5's multi-signature
    -- branch accepts a root when "the frame peer is among the signers AND has signed" — correct
    -- for its ORIGINAL purpose, a peer verifying its OWN group root in the LOCAL frame. R7
    -- repurposes the frame parameter, and "changing what a shared parameter MEANS re-scopes
    -- every check that reads it, and those readers are listed nowhere." Without this guard a
    -- K-of-2 credential merely INCLUDING the target passes the root check and relaxes
    -- Dimension 4 — a live over-acceptance in every implementation, and a COMPOSITION bug
    -- rather than a coding error.
    WHEN NOT ( EXISTS (SELECT 1 FROM cred_chain r JOIN peer g ON g.hash = r.granter
                       WHERE r.reached_root = 1 AND r.is_multi = 0
                         AND g.peer_id = :root_peer)
               OR ( :root_peer = :local_peer_id
                    AND EXISTS (SELECT 1 FROM cred_chain r
                                WHERE r.reached_root = 1 AND r.is_multi = 1
                                  AND EXISTS (SELECT 1 FROM multi_signer m
                                              JOIN peer g2 ON g2.hash = m.signer
                                              JOIN signature s ON s.target = r.hash
                                                              AND s.signer = m.signer
                                              WHERE m.cap_hash = r.hash
                                                AND g2.peer_id = :local_peer_id
                                                AND ed25519_verify(g2.public_key,s.target,s.sig) = 1)) ) )
         THEN 0

    -- EVERYTHING BELOW IS THE LOCAL-FRAME WALK, UNCHANGED (R7: "Everything else — per-link
    -- signatures, grantee resolution, temporal validity, attenuation, caveats — is unchanged"),
    -- which is also what keeps the root arms above the only frame-sensitive rungs.

    -- per-link granter signature, SINGLE-SIG links (ed25519_verify INLINE, as everywhere here)
    WHEN EXISTS (SELECT 1 FROM cred_chain c WHERE c.is_multi = 0 AND NOT EXISTS (
                   SELECT 1 FROM signature s JOIN peer g ON g.hash = c.granter
                   WHERE s.target = c.hash AND s.signer = c.granter
                     AND ed25519_verify(g.public_key, s.target, s.sig) = 1)) THEN 0

    -- a MULTI-SIG link's K-of-N threshold (§3.6 / §5.5 M4-M7), as verify_ladder.sql rung (d).
    -- A NULL threshold makes the comparison NULL, the HAVING false, and the rung fail CLOSED.
    WHEN EXISTS (SELECT 1 FROM cred_chain c WHERE c.is_multi = 1 AND NOT EXISTS (
                   SELECT 1 FROM signature s
                   JOIN multi_signer m ON m.cap_hash = c.hash AND m.signer = s.signer
                   JOIN peer p ON p.hash = s.signer
                   WHERE s.target = c.hash
                     AND ed25519_verify(p.public_key, s.target, s.sig) = 1
                   GROUP BY s.target
                   HAVING COUNT(DISTINCT s.signer) >= c.multi_threshold)) THEN 0

    -- per-link grantee resolves (§3.6) …
    WHEN EXISTS (SELECT 1 FROM cred_chain c
                 WHERE NOT EXISTS (SELECT 1 FROM peer p WHERE p.hash = c.grantee)) THEN 0
    -- … and the delegation linkage holds: parent.grantee == child.granter (§5.5). Scoped to
    -- single-sig links exactly as verify_ladder.sql rung (e) is — a multi-sig link has no single
    -- `granter` to compare, and its authorization is the quorum verified above.
    WHEN EXISTS (SELECT 1 FROM cred_chain c JOIN cred_chain pc ON pc.hash = c.parent
                 WHERE c.is_multi = 0 AND (pc.grantee IS NOT c.granter)) THEN 0

    -- temporal: a malformed field first (§6.2 CAP-6a — it defeats the range comparison), then
    -- the range itself against the once-sampled :now_ms (§5.10)
    WHEN EXISTS (SELECT 1 FROM cred_chain c WHERE c.temporal_malformed = 1) THEN 0
    WHEN EXISTS (SELECT 1 FROM cred_chain c WHERE
                   (c.not_before IS NOT NULL AND :now_ms < c.not_before)
                OR (c.expires_at IS NOT NULL AND c.expires_at < :now_ms)) THEN 0

    -- NOT REVOKED (R9 clause 3). The host projects a `revocation` row for any chain link
    -- carrying a marker at /{local}/system/capability/revocations/{hex} (project_cap).
    WHEN EXISTS (SELECT 1 FROM cred_chain c JOIN revocation r ON r.cap_hash = c.hash) THEN 0

    ELSE 1 END
),

-- ── R9 — what Dimension 4 relaxation a TARGET-MINTED credential earns. EVERY CLAUSE IS
--    REQUIRED AND FAILING ANY ONE RELAXES *NOTHING* — it is not an error and does not refuse
--    the dispatch. §1.4: "A credential failing any of these is NOT PRESENTED AUTHORITY, and
--    the sub-dispatch is decided on the handler's grant alone, unrelaxed." That is why this
--    CTE answers 0/1 and never a verdict: an arm that turned a bad credential into a refusal
--    would make a forged credential MORE powerful than no credential at all. ──
cred_valid(ok) AS (
  SELECT CASE

    -- clause 2: the chain verifies, rooted at :root_peer (which the host binds to the target)
    WHEN (SELECT ok FROM chain_ok) = 0 THEN 0

    -- clause 1: nothing to relax when the target IS us. Treating a self-targeted credential as
    -- a relaxation makes the exemption reachable with no foreign mint at all.
    WHEN :target_peer = :local_peer_id THEN 0
    WHEN :target_peer IS NULL OR :target_peer = '' THEN 0

    -- clause 4: the LEAF `grantee` resolves to an identity whose peer-id is the LOCAL peer.
    -- §1.4's Presented arm is "a capability minted BY THE TARGET PEER, naming THIS PEER as
    -- `grantee`" — a credential granted to someone else relaxes nothing.
    WHEN NOT EXISTS (SELECT 1 FROM cred_chain c JOIN peer p ON p.hash = c.grantee
                     WHERE c.depth = 0 AND p.peer_id = :local_peer_id) THEN 0

    -- clause 5: it carries at least one grant entry (there is no scope to relax TO otherwise)
    WHEN NOT EXISTS (SELECT 1 FROM cap_grant g WHERE g.cap_hash = :cred_cap) THEN 0

    ELSE 1 END
),

-- the credential's Dimension-4 scope: the `peers` scope of its FIRST grant entry.
relax AS (
  SELECT kind, pattern FROM grant_scope
  WHERE cap_hash = :cred_cap AND dim = 'peers'
    AND grant_idx = (SELECT min(grant_idx) FROM cap_grant WHERE cap_hash = :cred_cap)
),

-- does that scope cover the target? §1.4 (0.8.2.18) pins the ABSENT case to the GRANTER and
-- says why: evaluated in the dispatcher's frame instead, "§5.2's Dimension 4 default for an
-- absent `peers` field resolves to `{include: [the dispatcher]}` and is tested against a
-- target that is not the dispatcher — SO THE ARM REFUSES EVERY CREDENTIAL IT EXISTS TO
-- ACCEPT, a target-minted grant ordinarily carrying no `peers` field at all." Absent means
-- the granter, i.e. the ordinary reentry shape "you may dispatch back to me".
--
-- ABSENT AND PRESENT-BUT-UNMATCHING ARE DIFFERENT ROWS HERE, DELIBERATELY. Collapsing them
-- is the conflation in the direction that refuses a valid reentry (the imperative cohort
-- carries the same distinction as a (verified, scope) PAIR rather than a lone nullable scope).
relax_matches(m) AS (
  SELECT CASE
    WHEN (SELECT ok FROM cred_valid) = 0 THEN 0
    WHEN NOT EXISTS (SELECT 1 FROM relax) THEN 1          -- absent => the granter => the target
    ELSE (CASE WHEN EXISTS (SELECT 1 FROM relax WHERE kind = 'include'
                            AND id_match(:target_peer, pattern) = 1)
                AND NOT EXISTS (SELECT 1 FROM relax WHERE kind = 'exclude'
                            AND id_match(:target_peer, pattern) = 1)
               THEN 1 ELSE 0 END)
  END
),

-- ── the EXECUTING handler's own grant scopes, canonicalized in the LOCAL frame on BOTH path
--    dimensions. The grant is SELF-ISSUED (granter == this peer), so §5.5a's granter frame
--    and the verifier frame coincide; carrying `grant_scope.granter_peer_id` here instead
--    would be the swift over-scoping bug (ded3e07) at a fourth site. Same sentinel arm as
--    path_permission.sql, PATH-SCOPE ONLY (0.8.2.24 N2/N3). ──
own AS (
  SELECT grant_idx, dim, kind,
         CASE
           WHEN dim IN ('handlers','resources')
                AND (substr(pattern,1,2) = './' OR substr(pattern,1,3) = '../'
                     OR substr(pattern,1,2) = '*/')
           THEN '/never-match'
           WHEN dim IN ('handlers','resources') AND pattern NOT LIKE '/%'
           THEN '/' || :local_peer_id || '/' || pattern
           ELSE pattern
         END AS canon
  FROM grant_scope WHERE cap_hash = :own_cap
),
-- the two PATH subjects, canonicalized once (§5.4). Both arrive peer-relative from the host.
subj(pattern_abs, resource_abs) AS (
  SELECT CASE WHEN :target_pattern LIKE '/%' THEN :target_pattern
              ELSE '/' || :local_peer_id || '/' || :target_pattern END,
         CASE WHEN :resource LIKE '/%' THEN :resource
              ELSE '/' || :local_peer_id || '/' || :resource END
),

-- ── R10 — THE FOUR-DIMENSION GATE. Allow on the FIRST grant entry of the handler's own
--    grant that passes all four; otherwise refuse. ──
gate(allowed) AS (
  SELECT EXISTS (
    SELECT 1 FROM cap_grant g WHERE g.cap_hash = :own_cap

      -- an unmatchable PATH-scope exclude excludes everything (0.8.2.21)
      AND NOT EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                      AND o.kind = 'exclude' AND o.canon = '/never-match')

      -- Dimension 1 — `handlers`, PATH-kind, against the PEER-RELATIVE target pattern
      AND     EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                      AND o.dim = 'handlers' AND o.kind = 'include'
                      AND path_match((SELECT pattern_abs FROM subj), o.canon) = 1)
      AND NOT EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                      AND o.dim = 'handlers' AND o.kind = 'exclude'
                      AND path_match((SELECT pattern_abs FROM subj), o.canon) = 1)

      -- Dimension 2 — `operations`, ID-kind (id_match, never GLOB: F50 / 0.8.2.16)
      AND     EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                      AND o.dim = 'operations' AND o.kind = 'include'
                      AND id_match(:operation, o.canon) = 1)
      AND NOT EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                      AND o.dim = 'operations' AND o.kind = 'exclude'
                      AND id_match(:operation, o.canon) = 1)

      -- Dimension 3 — `resources` over the concrete target `system/handler/{target_pattern}`,
      -- both frames LOCAL (§5.2 check_resource_scope, concrete-target arm)
      AND     EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                      AND o.dim = 'resources' AND o.kind = 'include'
                      AND path_match((SELECT resource_abs FROM subj), o.canon) = 1)
      AND NOT EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                      AND o.dim = 'resources' AND o.kind = 'exclude'
                      AND path_match((SELECT resource_abs FROM subj), o.canon) = 1)

      -- Dimension 4 — `peers`, ID-kind, against :target_peer. §1.4: "A grant carrying no
      -- `peers` scope therefore defaults to `{include: [local_peer_id]}` (§3.6) and IS STILL
      -- CHECKED … Implementations MUST NOT conclude from the inbound path's invariant that
      -- the dimension is inert and MUST NOT skip the check on an absent `peers` field; doing
      -- so authorizes a foreign namespace under a grant nobody scoped for one."
      --
      -- THE RELAXATION IS CONSULTED ONLY HERE AND ONLY AFTER 1-3 HAVE PASSED — it is the
      -- final disjunct of the LAST dimension, inside the same grant entry's row. "The target
      -- answers WHERE; the handler's grant answers WHAT."
      --
      -- Unlike verify_ladder.sql's inbound `perm` rung, the exclude half is consulted whether
      -- or not an include is present: on this path the dimension's whole job is to name a
      -- FOREIGN peer, so an exclude-only scope is a meaningful narrowing rather than a
      -- degenerate one. (The inbound rung's exclude-only gap is the standing `F85` row and is
      -- deliberately NOT touched here — different path, different query, its own repair.)
      AND ( ( CASE
                WHEN EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                             AND o.dim = 'peers' AND o.kind = 'include')
                THEN (CASE WHEN EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                                        AND o.dim = 'peers' AND o.kind = 'include'
                                        AND id_match(:target_peer, o.canon) = 1)
                            AND NOT EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                                        AND o.dim = 'peers' AND o.kind = 'exclude'
                                        AND id_match(:target_peer, o.canon) = 1)
                           THEN 1 ELSE 0 END)
                -- absent `peers` => §3.6's default {include: [local_peer_id]}, still checked
                ELSE (CASE WHEN :target_peer = :local_peer_id
                            AND NOT EXISTS (SELECT 1 FROM own o WHERE o.grant_idx = g.grant_idx
                                        AND o.dim = 'peers' AND o.kind = 'exclude'
                                        AND id_match(:target_peer, o.canon) = 1)
                           THEN 1 ELSE 0 END)
              END ) = 1
            OR (SELECT m FROM relax_matches) = 1 )
  ) AS allowed
)

SELECT (SELECT allowed FROM gate)          AS allowed,
       (SELECT ok      FROM cred_valid)    AS cred_verified,
       (SELECT m       FROM relax_matches) AS relaxed,
       (SELECT ok      FROM chain_ok)      AS chain_verified;
