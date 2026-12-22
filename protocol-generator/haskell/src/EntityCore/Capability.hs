{-# LANGUAGE OverloadedStrings #-}

-- | Capability system (L3) — the §5 verification core: pattern matching (§5.4),
-- request verification (§5.2 'verifyRequest' / 'checkPermission'),
-- delegation-chain verification (§5.5) + per-link granter frame (§5.5a / §PR-8),
-- and attenuation (§5.6).
--
-- Spec-first stance: derived from the §5 pseudocode directly. The Layer-1 verdict
-- is a bare 'Allow' / 'Deny' (§5.10 determinism); the dispatcher maps Deny → 403,
-- with the @unresolvable_grantee@ → 401 carve-out surfaced via 'ReqUnresolvable'.
--
-- == Verdict determinism (N8)
--
-- The verdict is a /pure/ function of the chain state. The store is captured as a
-- pure resolver ('Resolver' = @ByteString -> Maybe Entity@) closing over a content
-- snapshot ∪ the envelope @included@ set, plus a revocation-membership predicate;
-- given the same chain state, two peers produce the same verdict. There is no IO
-- in the verification path, so timing cannot perturb the verdict — only the
-- wall-clock @not_before@/@expires_at@ check reads a supplied @now_ms@.
module EntityCore.Capability
  ( Verdict (..)
  , ReqVerdict (..)
  , HashClass (..)
  , classifyHash
  , zeroHash
  , Resolver
  , verifyRequest
  , checkPermission
  , checkPermissionDeclaring
  , matchedGrant
  , constraintsDeclared
    -- * -H H1: a link is a capability only if its type says so
  , isCapabilityToken
  , carriesMintedUnder
  , grantsHaveUnmatchablePathPattern
  , chainStructurallyInvalid
    -- * §1.5 one form per key_type (0.8.3.21) — the @peers@ dimension and paths
  , isCanonicalPeerIdT
  , peersScopeReadable
  , peersMatch
  , nonCanonicalPeerSegment
  , validateAbsolutePath
  , pathRulesHold
  , resourceEntryAdmitted
    -- * §5.2 effective targets + §6.3 handler-level path check
  , effectiveTargets
  , checkResourceScope
  , patternsOverlap
  , afterPeer
  , checkPathPermission
  , checkPathPermissionIn
    -- * §5.2 check_grant_covers (the grant probe; §6.2 revoke / configure, 0.8.3.42)
  , checkGrantCovers
    -- * §6.3 serve bound (0.8.3.2); there is no default self-grant (S-15, rev 14)
  , serveBoundOf
    -- * §6.3 check_caller_path — §6.8 row 1 (0.8.3.1 / 0.8.3.2)
  , checkCallerPath
  , checkCallerPathIn
  , coveredByCallerExclude
  , resolveGranterPeerId
  , linkGranterPeer
  , grantsOfToken
  , parseGrant
  , grantReadable
  , scopeWellTyped
  , grantSubset
  , Grant (..)
  , Scope (..)
    -- * §3.6 multi-signature granter (exposed for the accept-path unit test)
  , MultiGranter (..)
  , multiGranterOfEntity
  , isMultiSig
  , verifyCapabilityChain
  , verifyCapabilityChainRootedAt
  , ChainVerdict (..)
  , verifyChain
    -- * the verdict context (post-0.8.3.25 S-7 markers)
  , VCtx (..)
  , Rev (..)
  , noRev
  , pureCtx
    -- * -K K2/K3: the issuance record (post-0.8.3.33 DRAFT 2)
  , RecordRead
  , holdsIssuanceRecord
  , issuedRecordPath
  , issuedBase
    -- * -I (post-0.8.3.33 DRAFT 1): the presented credential's provenance
  , presentedProvenance
    -- * §5.1 / §6.2 revocation (post-0.8.3.25 S-7: every link)
  , isRevoked
  , collectChain
  , revocationMarkerPath
    -- * §5.5 PR-3 as revision 11 keeps it: the leaf grantee matched first
  , wellFormedHash
    -- * §1.4 PD-2 outbound sub-dispatch gate
  , peerRelativeOf
  , grantPathFor
  , targetMintedPeersRelaxation
  , checkOutboundSubDispatch
    -- * path / pattern helpers (shared with the peer)
  , normalizeUri
  , canonicalize
  , neverMatch
  , matchesPattern
  , ScopeKind (..)
  , matchesIdPattern
  , startsWith
  , isPeerId
  , parsePeerIdKt
  , extractPeer
  , dispatchPath
  , noPeer
  , firstSegment
    -- * §5.6 temporal ceiling (CAP-5 / CAP-6) + §6.2 CAP-6a ingest
  , addTtl
  , minDefined
  , temporalFieldsRepresentable
    -- * post-0.8.3.25 rev 3 S-13: delegation_caveats fail closed
  , delegationCaveatsReadable
  , checkDelegationCaveats
    -- * core 0.8.4.18 -N: a mint at a caller's request
  , MintCarry (..)
  , mintCaveats
  , carryTtlTerm
    -- * post-0.8.3.25 S-8: one validity predicate, with skew
  , Validity (..)
  , validityAt
  , skewS
  , skewSMax
  , discardRecordR
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Maybe (fromMaybe, mapMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Word (Word64)

import qualified EntityCore.Codec.CBOR as CBOR
import EntityCore.Codec.Varint (varintDecode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (namesKeyType, peerIdOf, signatureVerifies, verifiesKeyType)
import EntityCore.Model
import qualified EntityCore.PeerId as PeerId

-- | Layer-1 (§5.10) verdict.
data Verdict = Allow | Deny
  deriving (Eq, Show)

-- | The §5.2 request verdict: a 3-way split so the dispatcher maps the §4.6 / F20
-- authentication-vs-authorization status boundary (authn → 401, authz → 403,
-- plus the §5.5 unresolvable-grantee 401 carve-out).
--
-- 'ReqAllowRevoked' is a capability whose chain holds but which is invalid in time
-- or revoked — the dispatcher answers it 403 with the carried code
-- (@capability_expired@ / @capability_not_yet_valid@, else @capability_revoked@)
-- only AFTER @check_permission@, because S-5's one order is chain,
-- scope, validity, revocation: out of scope AND expired is @capability_denied@.
-- Since 0.8.3.34 it also carries §5.2 step 4b's @capability_denied@ (a valid,
-- unrevoked root this peer signed whose issuance record it does not hold).
--
-- (Revision 11 analysis, M1 round: 'ReqAllowCaseB' and 'ReqDenyCode' are gone with
-- S-7 case (b). @revoke@ is authorized by the ordinary capability check alone —
-- landed §6.2, "no carve-out, no granter-identity check".)
data ReqVerdict
  = ReqAllow
  | ReqAllowRevoked Text
  | ReqAuthnFail
  | ReqAuthzDeny
  | ReqUnresolvable
  | ReqChainTooDeep
  | ReqStorageError
    -- ^ a record or marker read failed: @500 storage_error@
  | ReqUnsupportedFormat
    -- ^ -41-B G4: the request's @author@ is under a hash format this peer does not
    -- run: @400 unsupported_content_hash_format@, named, at the SIGNATURE step
  | ReqChainUnsupportedFormat
    -- ^ -41-B G4 at the CHAIN step: the @capability@, the leaf's @grantee@, a carried
    -- @parent@ or an address inside the chain under a format this peer does not run —
    -- the same @400 unsupported_content_hash_format@, emitted AFTER the author's
    -- deadline (core 0.8.4.13 §5.2 *The order*: "the author's deadline (403
    -- request_expired) → the chain: every refusal the capability chain makes,
    -- whatever its status"). BEFORE (until 2026-12-09, the 0.8.4.13 re-pin): one
    -- constructor for both, so an expired request whose capability was under an
    -- unrun format answered 400 ahead of 403 request_expired.
  | ReqUnsupportedKeyType
    -- ^ core 0.8.4.14 -L (§1.5 *Where this binds*, §5.2 step 2): the request's
    -- @author@ resolves and its @key_type@ is not one this peer verifies (§7.3):
    -- @400 unsupported_key_type@ at the SIGNATURE step, never @401@. BEFORE (until
    -- 2026-12-10): no verifying signature by it was found, @401 authentication_failed@.
  | ReqChainUnsupportedKeyType
    -- ^ core 0.8.4.14 -L (§5.2 *The order* pass 4, §5.5): a single-sig @granter@ in
    -- the chain whose @key_type@ this peer does not verify: @400
    -- unsupported_key_type@, at that link, a CHAIN-step refusal (after the author's
    -- deadline). BEFORE (until 2026-12-10): its signature did not verify, @403@.
  deriving (Eq, Show)

-- | A pure entity resolver: included set ∪ content-store snapshot. (N8: the
-- verdict is a pure function of this.)
type Resolver = ByteString -> Maybe Entity

data Scope = Scope { scIncl :: [Text], scExcl :: [Text] }

data Grant = Grant
  { grHandlers :: Scope
  , grResources :: Scope
  , grOperations :: Scope
  , grPeers :: Maybe Scope
  , grWellTyped :: Bool
  -- ^ 'False' when the grant is unreadable in ANY dimension ('grantReadable'). Such a
  -- grant satisfies no dispatch at any call site (cohort reconciliation of the
  -- 0.8.3.23 sweep, R2).
  , grConstraints :: Maybe Value
  -- ^ §5.5a: the received @constraints@ value VERBATIM, 'Nothing' when absent.
  -- A non-map makes the grant unreadable ('grantReadable', 0.8.3.24), so
  -- 'grWellTyped' refuses it at every site; 'grantSubset''s 'caMap' test stays as
  -- the text's net.
  , grAllowances :: Maybe Value
  -- ^ §5.5a: the received @allowances@ value VERBATIM, 'Nothing' when absent.
  }

-- ── parse helpers ─────────────────────────────────────────────────────────────

textList :: Value -> [Text]
textList (VArray l) = mapMaybe (\v -> case v of VText s -> Just s; _ -> Nothing) l
textList _ = []

parseScope :: Value -> Scope
parseScope c =
  Scope
    (maybe [] textList (mapGet c "include"))
    (maybe [] textList (mapGet c "exclude"))

parseGrant :: Value -> Grant
parseGrant c =
  let sc key = maybe (Scope [] []) parseScope (mapGet c key)
      -- Q-R R1: §1 makes a present null on an OPTIONAL field absent, so a null
      -- `peers` takes its default ({include:[local]}) at every call site.
      peersV = case mapGet c "peers" of Just VNull -> Nothing; m -> m
   in Grant (sc "handlers") (sc "resources") (sc "operations")
        (parsePeersScope <$> peersV)
        (grantReadable c)
        (mapGet c "constraints")
        (mapGet c "allowances")

-- | §5.2's @grant_readable@ (0.8.3.24) — THE ONE readability predicate: every site
-- that decides authority from a grant reads it through 'grWellTyped'
-- (check_permission, check_path_permission and so every listing, grant_subset, the
-- PD-2 gate and its target-minted relaxation). Mint has its own refusal
-- ('EntityCore.Peer.mintReadabilityRefusal') only because it must tell
-- @invalid_request@ from @unsupported_key_type@.
--
-- Is a received grant-entry READABLE, every dimension, decided per grant UP FRONT
-- (post-first-port reconciliation Q-R, 2026-10-03). The basis is the .23 grant type
-- (§3.6): @handlers@, @resources@ and @operations@ are REQUIRED, @peers@ optional,
-- and §1 makes a present @null@ on an optional field absent. So:
--
--   * a grant that is not a map is unreadable (R3 — @grants: [7]@ used to parse as
--     three empty scopes, readable, and pass a chain link's subset test vacuously);
--   * a required dimension MISSING or @null@ is unreadable (R2 — a missing one used
--     to read as empty, and a missing @resources@ AUTHORIZED every resource-less
--     dispatch, since check_permission does not consult resources without one);
--   * @peers@ absent or @null@ is readable and takes its default (R1 — a null used to
--     be unreadable); present, it must be 'scopeWellTyped' AND every value @*@ or
--     @is_canonical_peer_id@ (§5.2 @scope_readable@'s peers clause);
--   * @constraints@ / @allowances@ absent, @null@ or a map (0.8.3.24).
--
-- R6: the peers clause sits HERE and not only inside 'peersMatch', because
-- @check_path_permission@ (the listing filter, §6.3) did not consult @peers@ until
-- -G G1 (2026-12-07) — a grant with an unreadable @peers@ used to admit listing
-- entries there. It now does, through 'peersMatch'; the clause stays here too.
grantReadable :: Value -> Bool
grantReadable c@(VMap _) =
  all (maybe False scopeWellTyped . mapGet c) ["handlers", "resources", "operations"]
    && case mapGet c "peers" of
      Nothing -> True
      Just VNull -> True
      Just v -> scopeWellTyped v && peersScopeReadable (parsePeersScope v)
    -- 0.8.3.24 (§3.6, §5.2 grant_readable's last clause): `constraints` and
    -- `allowances`, if present and not null, are maps. Until then a non-map was
    -- refused only at mint and in 'grantSubset' ('caMap'), so a received grant with
    -- `constraints: 7` AUTHORIZED at check_permission, check_path_permission (every
    -- listing) and the PD-2 gate — fail-open at every site that does not attenuate.
    && all caReadable ["constraints", "allowances"]
  where
    caReadable k = case mapGet c k of
      Nothing -> True
      Just VNull -> True
      Just (VMap _) -> True
      Just _ -> False
grantReadable _ = False

-- | A received scope is WELL-TYPED when it is a map whose @include@ and @exclude@,
-- where present, are arrays of text strings. 'textList' DROPS a non-text member and
-- reads a non-array side as empty, so before this test
-- @operations {include:["*"], exclude:[7]}@ excluded nothing and ALLOWED, and
-- @include:["*", 7]@ granted @*@ — fail-OPEN, in every dimension. A received
-- capability is signed; it is not repaired: a grant with an ill-typed scope in ANY
-- dimension satisfies no dispatch (check_permission, the PD-2 gate and its
-- relaxation, check_path_permission). The text states this only for @peers@ (§3.6
-- rule 2, @peers_scope_readable@); the other three dimensions are a cohort
-- fail-closed extension, reported upstream as a spec gap.
--
-- Post-0.8.3.23 proposal P-1/P-2: this is @scope_readable@ minus its @peers@ clause
-- (which 'peersScopeReadable' carries at dispatch and the mint refusal at mint),
-- read exactly: a map, whose @include@ IS an array (an ABSENT include is
-- unreadable), and whose @exclude@ is absent, @null@ (read as @[]@: "scope.exclude or
-- []"), or an array; every element text. Until this sweep an absent include read as
-- well-typed (it then granted nothing) and a @null@ exclude as ill-typed (the grant
-- satisfied nothing) — both fail-closed, neither the proposal's reading.
scopeWellTyped :: Value -> Bool
scopeWellTyped c@(VMap _) = incl && excl
  where
    incl = case mapGet c "include" of
      Just (VArray l) -> all isText l
      _ -> False
    excl = case mapGet c "exclude" of
      Nothing -> True
      Just VNull -> True
      Just (VArray l) -> all isText l
      Just _ -> False
    isText (VText _) = True
    isText _ = False
scopeWellTyped _ = False

-- | A @peers@ scope, read so that 'peersScopeReadable' can SEE every value (§3.6
-- rule 2, 0.8.3.21). 'textList' drops a non-text member and reads a non-array side as
-- empty — on a received @peers {include:["*"], exclude:[42]}@ that is NO exclude, so
-- the grant admitted everyone (fail-open; found by the ocaml and swift porters, and
-- present here). A non-text member, or a side that is not an array, is kept as the
-- empty string: neither @*@ nor a peer-id, so the scope is unreadable and the grant
-- satisfies nothing.
parsePeersScope :: Value -> Scope
parsePeersScope c = Scope (side "include") (side "exclude")
  where
    side k = case mapGet c k of
      Nothing -> []
      Just VNull | k == "exclude" -> [] -- P-1: a null exclude is "scope.exclude or []"
      Just (VArray l) -> map (\v -> case v of VText t -> t; _ -> "") l
      Just _ -> [""]

-- ── §5.6 temporal ceiling (CAP-5 / CAP-6) ───────────────────────────────────

-- | Convert a DURATION term to an absolute timestamp, reporting 'Nothing' when
-- the term contributes no ceiling.
--
-- §5.6 rule 3: a term whose conversion overflows is treated as ABSENT, exactly
-- as a null term is. It MUST NOT wrap and MUST NOT saturate -- saturating encodes
-- differently from absence and manufactures @expires_at == 2^64-1@, a finite
-- bound no reader can distinguish from a deliberate one.
--
-- @ttl == 0@ is deliberately NOT special-cased: §5.6 rule 2 makes it a DEFINED
-- value yielding @created_at@ (expire immediately), and letting it fall out of
-- the arithmetic is what keeps it from ever collapsing into the absent /
-- \"no bound\" spelling.
addTtl :: Word64 -> Word64 -> Maybe Word64
addTtl createdAt ttl
  | sum' < createdAt = Nothing   -- wrapped => drop the term
  | otherwise = Just sum'
  where
    sum' = createdAt + ttl

-- | §5.6's MIN_DEFINED: the minimum over the DEFINED terms only, and 'Nothing'
-- when no term is defined (the token genuinely has no expiry).
--
-- Callers pass terms already shaped: absolute timestamps (@parent.expires_at@,
-- @caller_capability.expires_at@) enter directly; durations are converted with
-- 'addTtl' first. Mixing a duration in unconverted yields a near-epoch timestamp
-- and silently clamps every token to already-expired.
minDefined :: [Maybe Word64] -> Maybe Word64
minDefined terms = case [x | Just x <- terms] of
  [] -> Nothing
  xs -> Just (minimum xs)

-- ── §6.2 CAP-6a: unrepresentable temporal fields on INGEST ──────────────────

-- | True when every CAP-6a temporal field on a RECEIVED token is either ABSENT
-- (legal) or a 'VUInt'.
--
-- This is the reader-side half of CAP-6 and where a peer fails OPEN: 'uintField'
-- answers 'Nothing' for BOTH an absent field and a present non-uint one, so a
-- token carrying @expires_at: -1@ slipped past the expiry check and was honored.
-- §6.2 CAP-6a: such a token \"is malformed. A verifier MUST refuse it and MUST NOT
-- treat the unrepresentable field as absent.\"
temporalFieldsRepresentable :: Entity -> Bool
temporalFieldsRepresentable tok =
  all ok ["expires_at", "not_before", "created_at"]
  where
    ok k = case field tok k of
      Nothing -> True           -- absent is legal
      Just (VUInt _) -> True    -- representable
      Just _ -> False           -- present but undecodable as uint64

grantsOfToken :: Entity -> [Grant]
grantsOfToken token = case field token "grants" of
  Just (VArray l) -> map parseGrant l
  _ -> []

-- ── §5.4 pattern matching ─────────────────────────────────────────────────────

startsWith :: Text -> Text -> Bool
startsWith prefix s = prefix `T.isPrefixOf` s

-- | URI normalization (§1.4): strip the @entity://@ scheme and prepend "/" to
-- produce an absolute path; peer-relative paths pass through to 'canonicalize'.
-- (The validator addresses ops as @entity://{peer}/...@ — Swift's headline fix.)
normalizeUri :: Text -> Text
normalizeUri uri
  | "entity://" `T.isPrefixOf` uri = "/" <> T.drop 9 uri
  | otherwise = uri

-- | The unmatchable value (0.8.2.20). Unreachable as a canonical path by
-- CONSTRUCTION: its first segment cannot be a peer_id, since 'isPeerId' requires
-- >= 46 Base58 characters and @-@ is outside the Base58 alphabet.
neverMatch :: Text
neverMatch = "/never-match"

-- | Resolve peer-relative paths to absolute "/{local}/..." form.
--
-- TOTAL (0.8.2.20): the return domain is "a canonical path OR 'neverMatch'". This
-- used to @error@, and the bottom was reachable from the wire — every normative
-- call site is a matcher with no error channel to consume one, so the exception
-- escaped the matcher, the resilience frame caught it, and @../x@ in a resource
-- exclude answered 500 (measured 2026-09-14). The diagnostic belongs at admission
-- (§6.5), which has a caller to answer.
--
-- Post-0.8.3.29 DRAFT 2 D-15: the FIRST step is @normalize@ (§1.4) — the scheme is
-- not a segment, so @entity://{p}/x@ canonicalizes as @/{p}/x@ does. 'normalizeUri'
-- is the identity on every input that does not start with @entity://@, so a
-- caller that already normalized is unchanged. Until K-33 @entity://{p}/x@ fell to
-- the peer-relative arm and became @/{local}/entity://{p}/x@.
canonicalize :: Text -> Text -> Text
canonicalize localPeer path0
  | "./" `T.isPrefixOf` path || "../" `T.isPrefixOf` path = neverMatch
  | "*/" `T.isPrefixOf` path = neverMatch
  | "/" `T.isPrefixOf` path = path
  | otherwise = "/" <> localPeer <> "/" <> path
  where
    path = normalizeUri path0

-- | Match a canonical (absolute) path against a canonical pattern.
matchesPattern :: Text -> Text -> Bool
matchesPattern path pattern
  -- 'neverMatch' never matches, in EITHER operand (0.8.2.20). FIRST, and a matcher
  -- rule rather than a property of the string: the guard below returns True for a
  -- bare "*", so safety must not rest on a value merely looking unmatchable.
  | path == neverMatch || pattern == neverMatch = False
  | pattern == "*" = True
  | "/*/" `T.isPrefixOf` pattern =
      let remainder = T.drop 3 pattern
       in case T.findIndex (== '/') (T.drop 1 path) of
            Nothing -> False
            Just i -> matchesPattern (T.drop (i + 2) path) remainder
  | "/*" `T.isSuffixOf` pattern =
      let prefix = T.dropEnd 1 pattern -- keep trailing /
       in prefix `T.isPrefixOf` path
  | otherwise = path == pattern

-- | Which §5.2 matcher a grant dimension uses (0.8.1, F40). Passed explicitly at every
-- call site — there is no default — so a new one cannot inherit the wrong matcher
-- silently, which is exactly the F40 defect.
data ScopeKind
  = -- | @operations@, @peers@ — @system\/capability\/id-scope@.
    IdScope
  | -- | @handlers@, @resources@ — @system\/capability\/path-scope@.
    PathScope
  deriving (Eq, Show)

-- | §5.2 id-scope match (0.8.1, F40): literal comparison with exactly two wildcard
-- forms — bare @*@ and a trailing @\/*@ segment-prefix. None of the §5.4 path
-- transforms apply, so a pattern carrying path syntax is matched as a literal string:
-- a non-match, never a fault.
matchesIdPattern :: Text -> Text -> Bool
matchesIdPattern value pattern
  | pattern == "*" = True
  | "/*" `T.isSuffixOf` pattern = T.dropEnd 1 pattern `T.isPrefixOf` value
  | otherwise = value == pattern

-- | AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (0.8.2.21). The sentinel is
-- fail-CLOSED in an include (covers nothing -> the grant grants nothing) and
-- fail-OPEN in an exclude (carves out nothing -> the grant is SILENTLY WIDER than
-- its author wrote): same value, same matcher, opposite safety direction, so the
-- reading is chosen where the POSITION is known and 'matchesPattern' stays uniform
-- over its operands.
--
-- EVERY CALL SITE MUST GUARD IT ON PATH-SCOPE (0.8.2.24, N2/N3). This used to be
-- asked of every dimension — the comment here said so, "transcribing §5.2's loop
-- literally", and that was true of the loop as it then read. §5.2's exclude test
-- now sits INSIDE @if dimension_type == "system\/capability\/path-scope"@, and
-- §5.4 says the same from the other side: "a capability carrying an unmatchable
-- PATH-SCOPE pattern is INVALID ... It does NOT reach @operations@ or @peers@
-- [MUST]".
--
-- 'neverMatch' is a §5.4 PATH-canonicalization sentinel with no meaning on an
-- id-scope dimension, whose patterns are literal identifiers that §5.2's own
-- id-scope arm forbids putting through the §5.4 transforms. Asking it outside the
-- type dispatch ran an id pattern through those transforms purely to classify it
-- and then DENIED THE WHOLE DIMENSION on a property unrelated to whether the
-- exclude carves anything out: an @operations@ exclude of @*\/apply@ — an ordinary
-- namespaced operation name, a literal matching nothing under the id-scope grammar
-- — canonicalized to the sentinel and denied every operation. Over-denial, and
-- invisible on any well-formed grant.
excludeIsUnmatchable :: Text -> [Text] -> Bool
excludeIsUnmatchable frame = any (\p -> canonicalize frame p == neverMatch)

matchesScope :: Text -> Text -> Scope -> ScopeKind -> Bool
-- The guard is on the PATH-SCOPE arm only (0.8.2.24). The two id-scope dimensions
-- fall through to the literal matcher below unguarded, which is correct: under the
-- id-scope grammar every non-@*@ pattern is a literal, and a literal is never
-- structurally unmatchable, so there is nothing here for the sentinel to detect.
-- §5.4 says so outright and leaves the id-scope form of the carves-out-nothing
-- hazard deliberately open rather than minting a second sentinel for it — a scope
-- boundary, not an omission.
matchesScope localPeer _value s PathScope
  | excludeIsUnmatchable localPeer (scExcl s) = False   -- 0.8.2.21 — deny
matchesScope localPeer value s kind =
  let covered = case kind of
        IdScope -> \pats -> any (matchesIdPattern value) pats
        PathScope ->
          let cv = canonicalize localPeer value
           in \pats -> any (\p -> matchesPattern cv (canonicalize localPeer p)) pats
   in covered (scIncl s) && not (covered (scExcl s))

-- ── §5.2 check_permission ──────────────────────────────────────────────────────

firstSegment :: Text -> Text
firstSegment uri0 =
  let uri = if "/" `T.isPrefixOf` uri0 then T.drop 1 uri0 else uri0
   in case T.findIndex (== '/') uri of
        Just i -> T.take i uri
        Nothing -> uri

base58Alphabet :: Text
base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

isPeerId :: Text -> Bool
isPeerId seg =
  T.length seg >= 46 && T.all (\c -> T.elem c base58Alphabet) seg

-- | Parse the leading key_type varint from a Base58 peer_id (§4.6 hardening:
-- reject a claimed peer_id whose key_type byte is not Ed25519). 'Nothing' on a
-- malformed peer_id (treated as not-a-rejection by the caller).
parsePeerIdKt :: Text -> Maybe Integer
parsePeerIdKt pid = case PeerId.parsePeerId (TE.encodeUtf8 pid) of
  Right parts -> Just (PeerId.pidKeyType parts)
  Left _ -> Nothing

-- | §1.4 @dispatch_path@: normalize, canonicalize (total — may yield 'neverMatch'),
-- and CONSUME 'validateAbsolutePath''s verdict. 'Nothing' is §1.4's @400
-- invalid_path@. The ONE parser: the wire address gate and 'extractPeer' both call
-- it (post-0.8.3.30 D DRAFT 2 item 1).
dispatchPath :: Text -> Text -> Maybe Text
dispatchPath localPeer uri =
  let canonical = canonicalize localPeer (normalizeUri uri)
   in if validateAbsolutePath canonical then Just canonical else Nothing

-- | §5.2's @NO_PEER@ (post-0.8.3.30 D DRAFT 2 item 1): what 'extractPeer' answers
-- for a uri 'dispatchPath' refuses. NOT a peer-id — @-@ is outside the Base58
-- alphabet, so neither 'isPeerId' nor 'isCanonicalPeerIdT' holds — and so §3.6's
-- "a comparand that is not a peer-id satisfies no grant" refuses it in
-- 'peersMatch', under every @peers@ scope, @*@ included. It is also never equal to
-- a local peer-id, so no caller can read it as local.
noPeer :: Text
noPeer = "-no-peer-"

-- | §5.2 @extract_peer@, as post-0.8.3.30 D DRAFT 2 item 1 replaces it:
--
-- > canonical = dispatch_path(uri, local_peer_id)
-- > if canonical is error: return NO_PEER
-- > return split(canonical[1:], "/")[0]
--
-- A peer-relative uri targets the local peer because canonicalization qualifies
-- it; a uri 'dispatchPath' refuses (@entity://X/...@ with X not a peer_id) targets
-- NO peer and is never read as local. SUPERSEDED (v0.8.0 → 2026-11-01): the
-- first segment of the NORMALIZED uri if 'isPeerId', else the LOCAL peer — so
-- @entity://X/system/tree@ was the local peer and a grant with no @peers@ scope
-- covered it (F195).
extractPeer :: Text -> Text -> Text
extractPeer localPeer uri = case dispatchPath localPeer uri of
  Nothing -> noPeer
  Just canonical -> firstSegment canonical

-- | §PR-8 frame discipline: the GRANT's resource patterns (@s.incl@/@s.excl@)
-- canonicalize against the GRANTER's peer_id (@granterPeer@), NOT the verifier's.
-- The request TARGET and caller-supplied EXCLUDE stay on the local frame (§5.4).
-- | §5.2 @effective_targets@' set: the ONE derivation the authorizer ('checkResourceScope')
-- and the handler ('effectiveTargets') share — §5.2: "THE AUTHORIZER AND THE HANDLER MUST BOTH
-- DERIVE THEIR SUBJECT FROM THIS ONE FUNCTION" (K-33 follow-up).
--
-- 0.8.3.29 F156: AN UNMATCHABLE CALLER EXCLUDE COVERS EVERY TARGET, judged FIRST, before any
-- target is tested — 'matchesPattern' is False on 'neverMatch', so without this arm the exclude
-- is ignored and the operation is WIDER than the request. The set is empty (§3.3's
-- narrowed-to-empty). The wire never reaches here with one (§6.5 admission refuses it);
-- in-process sub-dispatch can. (SUPERSEDED: this used to be fail-OPEN — the target survived.)
effectiveSurvivors :: Text -> [Text] -> [Text] -> [Text]
effectiveSurvivors localPeer targets callerExcl
  | any (\x -> canonicalize localPeer x == neverMatch) callerExcl = []
  | otherwise = filter (not . dropped) targets
  where
    dropped t =
      let ct = canonicalize localPeer t
       in any (\x -> matchesPattern ct (canonicalize localPeer x)) callerExcl

-- | §5.2 @patterns_overlap@ (0.8.3.36, -M): True if some concrete path could match
-- both. THE ERROR DIRECTION IS THE CONTRACT — a wrong True over-refuses, a wrong False
-- skips a grant exclude — so this MAY answer True more often than §5.2's function and
-- MUST NOT answer False more often.
--
--   1. A concrete operand: it overlaps a pattern exactly when the pattern matches it.
--   2. A @/*/@ operand on either side: compare what follows each operand's first
--      segment ('afterPeer'), the step 'matchesPattern' takes, so the two cannot
--      disagree on @/*/@.
--   3. Otherwise: one fixed prefix contains the other.
--
-- BEFORE (until 2026-11-27): step 3 only. @/*/secret@ against @/{P}/secret@ share no
-- character prefix, so the grant exclude was skipped (the -M hole); and @/{P}/a@
-- against @/{P}/a/*@ overlapped although @/*@ gives a subtree no bare-prefix
-- self-match.
patternsOverlap :: Text -> Text -> Bool
patternsOverlap a b
  | not (isPat a) = matchesPattern a b
  | not (isPat b) = matchesPattern b a
  | "/*/" `T.isPrefixOf` a || "/*/" `T.isPrefixOf` b = patternsOverlap (afterPeer a) (afterPeer b)
  | otherwise =
      let strip p = if p == "*" then "" else maybe p id (T.stripSuffix "/*" p)
          pa = strip a
          pb = strip b
       in pb `T.isPrefixOf` pa || pa `T.isPrefixOf` pb
  where
    isPat = T.any (== '*')

-- | §5.2's @after_peer@ (0.8.3.36): @p@ without its first segment (@/{seg}/rest@ →
-- @rest@). @*@ and @/*@ (every path of every peer) give @*@; any other one-segment
-- path, the empty string.
afterPeer :: Text -> Text
afterPeer p
  | p == "*" || p == "/*" = "*"
  | otherwise = case T.findIndex (== '/') (T.drop 1 p) of
      Nothing -> ""
      Just i -> T.drop (i + 2) p

checkResourceScope :: Text -> Text -> Value -> Scope -> Bool
checkResourceScope localPeer granterPeer resource s =
  let targets = maybe [] textList (mapGet resource "targets")
      callerExcl = maybe [] textList (mapGet resource "exclude")
      coveredLocal pats v = any (\p -> matchesPattern v (canonicalize localPeer p)) pats
      coveredGrant pats v = any (\p -> matchesPattern v (canonicalize granterPeer p)) pats
   in -- §5.2 (pinned .29 pseudocode): a loop over effective_targets that returns true
      -- when there is nothing to check. SUPERSEDED (2026-10-24, PT CRS12/CRS13): this
      -- used to refuse an absent/empty `targets` and to test an unmatchable GRANT
      -- exclude ONCE, before the loop. The pseudocode does neither: the NEVER_MATCH
      -- refusal lives only inside the loop, in both arms, so an empty effective set
      -- under such a grant is vacuously true.
      all
          ( \tgt ->
              let ct = canonicalize localPeer tgt
                  isPat = T.any (== '*') ct
               in -- §5.2 check_resource_scope: a CONCRETE target is validated here, at
                  -- the scope check, and the verdict is consumed — fail closed (0.8.2.20).
                  -- Admission does not test the first segment (post-0.8.3.29 DRAFT 2
                  -- F164), so a concrete entry whose first segment is not a peer-id is
                  -- "answered by scope": this DENY.
                  (isPat || validateAbsolutePath ct)
                    && coveredGrant (scIncl s) ct
                    && ( if isPat
                           then
                             -- §5.2's pattern arm (K-33 follow-up; there was none): every
                             -- grant exclude overlapping the pattern must be covered by a
                             -- caller exclude.
                             all
                               ( \ge ->
                                   let cge = canonicalize granterPeer ge
                                    in cge /= neverMatch
                                         && (not (patternsOverlap ct cge) || coveredLocal callerExcl cge)
                               )
                               (scExcl s)
                           else
                             -- §5.2's concrete arm: NEVER_MATCH before matches_pattern
                             -- (an unmatchable exclude excludes everything, 0.8.2.21).
                             all
                               ( \ge ->
                                   let cge = canonicalize granterPeer ge
                                    in cge /= neverMatch && not (matchesPattern ct cge)
                               )
                               (scExcl s)
                       )
          )
          -- The subject is effective_targets (§5.2), never a second inline derivation
          -- (K-33 follow-up: this used to skip caller-excluded targets itself).
          (effectiveSurvivors localPeer targets callerExcl)

-- | §PR-8: the frame for canonicalizing a cap's grant resource patterns is the
-- GRANTER's peer_id. Single-sig granter → derive peer_id from public_key;
-- multi-sig / unresolvable granter → 'Nothing'. NOT the dispatch frame: a 'Nothing'
-- here conflates a multi-sig root (local frame) with an unresolvable granter (a
-- refusal), so dispatch uses 'linkGranterPeer', which keeps them apart (post-0.8.3.25
-- S-10 rev 8: "a resolution that fails there is a refusal, never a fallback to the
-- local peer").
resolveGranterPeerId :: Resolver -> Entity -> Maybe Text
resolveGranterPeerId resolve cap =
  case bytesField cap "granter" of
    Nothing -> Nothing
    Just gh -> resolve gh >>= peerIdOf -- §7.4 peer_id_of: no peer_id -> unresolvable

-- ── §1.5 one form per key_type (0.8.3.21) ───────────────────────────────────

-- | §5.2's @is_canonical_peer_id@ on a 'Text' value ('PeerId.isCanonicalPeerId').
isCanonicalPeerIdT :: Text -> Bool
isCanonicalPeerIdT = PeerId.isCanonicalPeerId . TE.encodeUtf8

-- | §5.2's @peers_scope_readable@ (0.8.3.21): every value, include AND exclude, is
-- @*@ or a peer-id (§3.6 rule 2). A grant whose scope fails it satisfies no
-- dispatch, WHICHEVER position the value sits in — an unreadable exclude must not
-- carve out nothing, and an unreadable include must not grant. A received
-- capability is signed; it is not repaired.
peersScopeReadable :: Scope -> Bool
peersScopeReadable (Scope incl excl) = all (\p -> p == "*" || isCanonicalPeerIdT p) (incl ++ excl)

-- | The @peers@ dimension (Dimension 4) at EVERY call site — §5.2
-- @check_permission@, the §1.4 PD-2 gate and its relaxation — per grant and in the
-- text's order: @peers_scope_readable@ → @is_canonical_peer_id(target)@ → the
-- id-scope literal match. One function, so no call site can skip a step.
--
-- This replaced @canonicalPeerId@ / @resolvePeerScope@ / @peersCover@ (0.8.2.29,
-- 0.8.3.20): a SHA-256-form value was resolved through a RECORDED @system/peer@ or
-- an identity-form value EMBEDDED in the scope, an unresolvable include was dropped
-- and an unresolvable exclude refused the grant. 0.8.3.21 withdrew all of it —
-- there is no second spelling left to resolve — so @{include:[X SHA-256]}@ against
-- target X now DENIES where 0.8.3.20 allowed it (R-T's case 6, reversed).
peersMatch :: Text -> Text -> Scope -> Bool
peersMatch localPeer targetPeer s =
  peersScopeReadable s
    && isCanonicalPeerIdT targetPeer
    && matchesScope localPeer targetPeer s IdScope

-- | @validate_absolute_path@'s 0.8.3.21 arm (§5.4), as the post-0.8.3.23 proposal's
-- P-3 narrows it: an absolute path whose first segment DECODES (§7.4) as
-- @(key_type, hash_type, digest)@, where @key_type@ has a DECLARED canonical form (§1.5's
-- canonical-form table, reserved codes included) and is not 'PeerId.inDeclaredForm'
-- — a different @hash_type@, or (0.8.3.24) a digest of a length other than the one
-- that form fixes — names no peer. A key_type with NO declared form is left to 'isPeerId' — the
-- universal address space addresses identities this peer cannot verify (§1.4), and
-- §1.5's agility path requires it. A segment that does not decode at all is the
-- other arms' business.
--
-- DELIBERATELY NOT 'isCanonicalPeerIdT': that predicate's ALLOCATED cut (§1.5's
-- non-Reserved codes: 0x01–0x03, 0xF0–0xFE since post-0.8.3.24 rev 1 X-5) answers
-- whether a value IS a peer-id (a peer_id field, a @peers@ value, mint);
-- this guard answers whether a path is ADDRESSABLE. Until P-3 this called it, so the
-- check set's synthetic foreign id (key_type 0x00, hash_type 0x38) and every path
-- rooted at an unlisted or experimental key_type answered 400 invalid_path.
nonCanonicalPeerSegment :: Text -> Bool
nonCanonicalPeerSegment path =
  "/" `T.isPrefixOf` path
    && case PeerId.parsePeerId (TE.encodeUtf8 (firstSegment path)) of
      -- 0.8.3.24: §5.2 in_declared_form — the declared hash_type AND digest length.
      Right (PeerId.PeerIdParts kt ht digest) -> PeerId.hasDeclaredForm kt && not (PeerId.inDeclaredForm kt ht digest)
      Left _ -> False

-- | §5.4's @validate_absolute_path@, whole: absolute, a first segment that
-- 'isPeerId', and — 0.8.3.21 — not a peer-id in a non-canonical form. 'False' is
-- the error every caller MUST consume (0.8.2.20): on the dispatch path it is §1.4's
-- @400 invalid_path@. 'neverMatch' fails by construction.
--
-- Post-0.8.3.29 DRAFT 2 D-16: 'pathRulesHold' FIRST, before the absolute-path test.
validateAbsolutePath :: Text -> Bool
validateAbsolutePath path =
  pathRulesHold path
    && "/" `T.isPrefixOf` path
    && isPeerId (firstSegment path)
    && not (nonCanonicalPeerSegment path)

-- | §1.4's path rules, the ONE site (post-0.8.3.29 DRAFT 2 D-16, F163): no control
-- character — U+0000 to U+001F, or U+007F — and no empty segment (@//@). Called by
-- 'validateAbsolutePath' (dispatch, storage, entity-data path fields) and by §6.5
-- admission on each normalized resource entry ('resourceEntryAdmitted'). C1
-- (U+0080–U+009F) and SPACE are not in the set. Until K-33 only the null byte was
-- refused, and only by the tree handler; @a\x01b@ was stored.
pathRulesHold :: Text -> Bool
pathRulesHold path =
  not (T.any (\c -> c <= '\x1F' || c == '\x7F') path)
    && not ("//" `T.isInfixOf` path)

-- | §6.5 resource admission for ONE entry of @resource.targets@ or
-- @resource.exclude@ (0.8.3.29 F157; post-0.8.3.29 DRAFT 2 D-15, D-16, F164): the
-- entry, NORMALIZED (§1.4) and otherwise as written, keeps §1.4's path rules
-- ('pathRulesHold') and does not canonicalize to 'neverMatch'. 'False' is @400
-- invalid_path@. Admission does NOT call 'validateAbsolutePath' and does not test
-- the first segment (F164): an entry may be a pattern (@/*/secret@), and a
-- concrete entry whose first segment is not a peer-id (@/not-a-peer-id/x@) is
-- answered by scope.
resourceEntryAdmitted :: Text -> Text -> Bool
resourceEntryAdmitted localPeer entry =
  let n = normalizeUri entry
   in pathRulesHold n && canonicalize localPeer n /= neverMatch

-- | Gate the wire request at the dispatch authorization boundary. @granterPeer@
-- is the §PR-8 frame for the cap's grant resource patterns; every other dimension
-- (operation, handler, target-peer scope) stays on the local frame.
checkPermission :: Text -> Text -> Entity -> Entity -> Text -> Verdict
checkPermission = checkPermissionDeclaring []

-- | Post-0.8.3.25 rev 4 S-13, the @constraints@ half: may this grant entry be READ
-- at a handler that declares (enforces) exactly @declared@? Every key inside
-- @constraints@ is a restriction (the rule is keyed on the container, never on the
-- field), so an entry carrying a key the target handler does not declare is
-- UNREADABLE there — skipped, as an entry failing 'grantReadable' is (0.8.3.24), and
-- another entry may still authorize. Absent, null and an empty map read as no
-- restriction; a non-map is already unreadable by 'grantReadable'.
constraintsDeclared :: [Text] -> Grant -> Bool
constraintsDeclared declared g = case grConstraints g of
  Just (VMap kvs) -> all known kvs
  _ -> True
  where
    known (VText k, _) = k `elem` declared
    known _ = False

-- | 'checkPermission' at a target handler that declares @declared@ constraint keys
-- (§3.6 @system/handler.constraint_keys@, rev 4; built-in handlers declare none,
-- which is what 'checkPermission' passes).
checkPermissionDeclaring :: [Text] -> Text -> Text -> Entity -> Entity -> Text -> Verdict
checkPermissionDeclaring declared localPeer granterPeer exec token handlerPattern =
  maybe Deny (const Allow) (matchedGrant declared localPeer granterPeer exec token handlerPattern)

-- | -G G4 (core PROPOSAL-POST-0.8.4-G Amendment 1 §10.2, a @[MUST]@): THE GRANT ENTRY
-- DISPATCH MATCHED — the FIRST entry of the presented capability's @grants@, in
-- order, that passes every test of 'checkPermissionDeclaring''s loop; 'Nothing' when
-- none does (DENY). 'checkPermissionDeclaring' IS this function's 'isJust', so the
-- verdict and the entry a handler decides from can never come from two selections.
-- A handler that applies a grant's @allowances@ or @constraints@ applies THIS entry's;
-- any further decision from the caller's grants goes through 'checkPermission',
-- 'checkGrantCovers' or 'checkPathPermission', never by matching grant fields itself.
-- (No handler of this core peer applies @allowances@ or @constraints@ today: the
-- built-ins read the caller's grants only through those three functions and §5.6's
-- subset test. The entry is exposed for the next one.)
matchedGrant :: [Text] -> Text -> Text -> Entity -> Entity -> Text -> Maybe Grant
matchedGrant declared localPeer granterPeer exec token handlerPattern =
  let operation = fromMaybe "" (textField exec "operation")
      uri = fromMaybe "" (textField exec "uri")
      targetPeer = extractPeer localPeer uri
      resource = field exec "resource"
      grantOk g =
        grWellTyped g -- R2: an ill-typed scope in any dimension satisfies nothing
          && constraintsDeclared declared g -- S-13 rev 4: skip, not deny
          && matchesScope localPeer operation (grOperations g) IdScope
          && matchesScope localPeer handlerPattern (grHandlers g) PathScope
          -- 0.8.3.21: peers_scope_readable, is_canonical_peer_id(target), then the
          -- literal id-scope match; a scope or target that is not a peer-id skips
          -- the grant (another may still authorize).
          && peersMatch localPeer targetPeer (fromMaybe (Scope [localPeer] []) (grPeers g))
          && case resource of
            Nothing -> True
            Just r -> checkResourceScope localPeer granterPeer r (grResources g)
   in case filter grantOk (grantsOfToken token) of
        (g : _) -> Just g
        [] -> Nothing

-- ── §5.2 effective targets and §6.3 check_path_permission ─────────────────────

-- | §5.2's effective target list (0.8.2.20): the caller's own @resource.exclude@
-- removes entries from the request BEFORE anything else looks at it.
--
-- The survivors come back in the caller's OWN SPELLING, not canonicalized —
-- 0.8.2.21 is explicit that @effective_targets@ yields raw survivors, and the
-- distinction is load-bearing because the value flows on to the store lookup,
-- which canonicalizes for itself.
--
-- The 'Bool' says whether a @resource@ was present at all. An ABSENT resource and
-- a resource whose every target was excluded are different inputs to §3.3 — the
-- first is "no resource", the second is an empty effective list — and for a
-- resource-OPTIONAL operation 0.8.2.24 (N7) makes them DIFFERENT REQUESTS with
-- different answers, not merely different inputs to one.
--
-- THE PAIR IS THE NON-LOSSY PROJECTION §3.3 REQUIRES [MUST] (0.8.2.25, N11):
-- "where an implementation projects @resource.targets@ onto the effective set
-- ahead of the handler, that projection MUST NOT be lossy about its own emptiness
-- — narrow when narrowing leaves something, and retain the raw pair when narrowing
-- would empty it." A function returning only a list cannot satisfy that:
-- collapsing @[qA] exclude [qA]@ to @[]@ deletes the two-empties discriminator
-- before any handler can read it, and the handler's refusal arm becomes dead code
-- that only a WIRE drive can detect.
--
-- A @targets@ key that is PRESENT but not an array reads as PRESENT-and-empty, not
-- as absent. Reading it as absent would answer it with the ABSENT case, which for
-- @get@ is the whole root listing — wider than the request, which is the answer
-- §3.3 forbids. (This is the one place the two vanguard peers diverged; corrected
-- toward the present reading.)
effectiveTargets :: Text -> Entity -> ([Text], Bool)
effectiveTargets localPeer exec =
  case field exec "resource" of
    Just r@(VMap _) -> case mapGet r "targets" of
      Nothing -> ([], False)
      Just targetsV ->
        let targets = textList targetsV
            callerExcl = maybe [] textList (mapGet r "exclude")
         in (effectiveSurvivors localPeer targets callerExcl, True)
    _ -> ([], False)

-- | §6.3's handler-level path check.
--
-- IT IS NOT A SECONDARY CHECK (§5.2, 0.8.2.20). It is the enforcement wherever the
-- subject is derived after dispatch, and the dispatch-level check can be made
-- VACUOUS by caller-controlled input: a caller who excludes the one target its
-- capability does not cover removes that target from 'checkPermission''s view
-- entirely, and a handler that then acts on it has authorized nothing.
--
-- FOUR DIMENSIONS, ONE GRANT (-G G1, core PROPOSAL-POST-0.8.4-G DRAFT 1 §4):
-- @handlers@, @operations@, @peers@ (against @local_peer_id@: the path is in this
-- peer's tree) and @resources@, every one from the same grant entry. Every path
-- decision in this peer — 'checkCallerPath' (both halves), the listing filter and its
-- @count@ ('EntityCore.Peer.entryVisible'), the serve bound, a built-in's own-grant
-- writes ('EntityCore.Peer.ownCovers', row 2) — CALLS this function; none
-- re-implements the loop. @revoke@'s marker and @configure@'s policy path are NOT
-- path checks: §6.2 names 'checkGrantCovers' there (alignment round A1, 2026-12-07;
-- they called this function until then).
-- BEFORE (until 2026-12-07): THREE DIMENSIONS. @peers@ was not consulted ("the path
-- is local by construction"), so a grant scoped to another peer, beside a sibling
-- grant that passed dispatch, authorized this peer's paths when @resource@ was
-- omitted and admitted its entries to a listing (-G §1).
--
-- THE FRAME. Landed §6.3's block reads
-- @matches_scope(canonical_path, grant.resources, "path-scope", local_peer_id)@,
-- and this peer called that the spec's own signature until revision 14 §5 (F93)
-- corrected it: for a principal's capability @grant.resources@ canonicalize against
-- the capability's GRANTER (§5.5a), and only the local peer's own authorities (the
-- serve bound, a handler's grant) keep the local frame. 'checkPathPermission' is
-- the local-frame form; 'checkPathPermissionIn' takes the frame.
--
-- There is no caller-exclude set at this call site: the subject is a single
-- concrete path, and the caller's exclusions have already been applied in deriving
-- it. Every grant exclude covering the subject therefore denies — which
-- 'matchesScope' already implements, including 0.8.2.21's sentinel rule, so this
-- function is three calls to it and nothing else.
--
-- An empty @resources.include@ is a legal grant shape (§5.2: handlers that touch
-- no tree paths) and DENIES every path here, which is what that note says it
-- should: @any@ over an empty include list is False.
--
-- 'canonicalize' is total and may answer 'neverMatch', which matches no grant
-- (§5.4) — so a malformed path falls through to DENY rather than being matched
-- against anything.
checkPathPermission :: Text -> Text -> Text -> Entity -> Text -> Bool
checkPathPermission localPeer = checkPathPermissionIn localPeer localPeer

-- | 'checkPathPermission' with the frame @grant.resources@ canonicalize against
-- (revision 14 §5, F93): for a PRINCIPAL's capability that is its granter's
-- @peer_id@ (§5.5a), so a foreign-granted relative pattern (@app/*@, the
-- granter's @app@) is never read as the local peer's. The target path stays
-- canonicalized against @local_peer_id@; @handlers@ and @operations@ are not
-- framed. The serve bound and a handler's own grant are granted by the local peer
-- and pass @frame = local_peer_id@ ('checkPathPermission').
checkPathPermissionIn :: Text -> Text -> Text -> Text -> Entity -> Text -> Bool
checkPathPermissionIn localPeer frame operation path token handlerPattern =
  let cp = canonicalize localPeer path
      grantOk g =
        grWellTyped g -- R2: an ill-typed scope in any dimension satisfies nothing
          -- S-13 rev 4: at L2 the target handler is the tree handler, which is
          -- built in and declares no constraint keys, so any key skips the entry.
          && constraintsDeclared [] g
          && matchesScope localPeer handlerPattern (grHandlers g) PathScope
          && matchesScope localPeer operation (grOperations g) IdScope
          -- -G G1 (core PROPOSAL-POST-0.8.4-G §4): `peers`, in the SAME grant, after
          -- `operations` and before `resources`. A path check touches THIS peer's
          -- tree, so the peer under test is local_peer_id on every dispatch class
          -- (a path under a foreign peer-id prefix is local namespace). Absent is the
          -- default {include:[local_peer_id]}, not a skip (§3.6); the matcher is
          -- 'checkPermission''s ('peersMatch': readability, canonical peer-id, the
          -- id-scope match). §6.8's Dimension-4 relaxation is outbound and never
          -- reaches here.
          && peersMatch localPeer localPeer (fromMaybe (Scope [localPeer] []) (grPeers g))
          && matchesScope frame cp (grResources g) PathScope
   in -- R-n (0.8.3.17): "if authority is null or not decodable as a capability:
      -- return DENY". A null authority carries no grants; an entity that is not a
      -- capability token DENIES even if it carries a `grants` array (until
      -- 2026-10-01 'grantsOfToken' read any entity's `grants`, type unchecked).
      -- -H H2: "decodable as a capability" includes its type (§5.5).
      isCapabilityToken token && any grantOk (grantsOfToken token)

-- | §5.2's @check_grant_covers@ (the spec says implementations SHOULD expose it),
-- transcribed. The grant probe: 'checkPermissionDeclaring''s loop with the target
-- tuple supplied directly rather than read from an EXECUTE.
--
-- @
-- check_grant_covers(handler_path, operation, resource_target, capability, local_peer_id):
--   if capability is null or not decodable as a capability: return DENY
--   target_peer = extract_peer(handler_path, local_peer_id)
--   handler_pattern = handler_path
--   frame = frame_of(capability, local_peer_id, ctx)
--   if frame is null: return DENY
--   for grant in capability.data.grants:
--     grant_readable; constraints_declared(grant, handler_pattern, target_peer, ...);
--     operations; handlers; peers (grant.peers or {include:[local_peer_id]})
--       against target_peer, which must be a canonical peer-id;
--     resources only when resource_target is not null: check_resource_scope(…, frame)
--     return ALLOW
--   return DENY
-- @
--
-- @declared@ is the @constraint_keys@ of the handler @handler_path@ resolves to on
-- this peer; a target peer other than this one declares none, whatever is passed
-- (§5.6, 0.8.3.42). @mframe@ is @frame_of@'s answer ('Nothing': the granter does not
-- resolve — DENY, never the local frame).
--
-- WHY IT EXISTS (alignment round, 2026-12-07): §6.2 names THIS function at @revoke@'s
-- marker and @configure@'s policy entry ("@check_grant_covers(\"system/capability\",
-- operation, {targets: [P]}, caller_capability, local_peer_id)@"). BEFORE, both sites
-- called the near-twin 'checkPathPermissionIn' with handler pattern
-- @system/capability@ — which matched @peers@ against nothing until -G G1 and reads
-- @resources@ through 'matchesScope', not 'checkResourceScope'.
checkGrantCovers :: [Text] -> Text -> Maybe Text -> Text -> Text -> Maybe Value -> Maybe Entity -> Verdict
checkGrantCovers declared localPeer mframe handlerPath operation resourceTarget mcap =
  case (mcap, mframe) of
    (Just cap, Just frame)
      -- -H H2: "decodable as a capability" includes its type (§5.5).
      | isCapabilityToken cap ->
          let targetPeer = extractPeer localPeer handlerPath
              handlerPattern = handlerPath
              declaredHere = if targetPeer /= localPeer then [] else declared
              grantOk g =
                grWellTyped g
                  && constraintsDeclared declaredHere g
                  && matchesScope localPeer operation (grOperations g) IdScope
                  && matchesScope localPeer handlerPattern (grHandlers g) PathScope
                  && peersMatch localPeer targetPeer (fromMaybe (Scope [localPeer] []) (grPeers g))
                  && maybe True (\r -> checkResourceScope localPeer frame r (grResources g)) resourceTarget
           in if any grantOk (grantsOfToken cap) then Allow else Deny
    _ -> Deny

-- ── §6.3 serve bound ──────────────────────────────────────────────────────────
--
-- There is NO default self-grant (post-0.8.3.25 revision 14 S-15): §6.8's pinned
-- @/*/*@ default for a handler declaring neither @requested_scope@ nor
-- @internal_scope@ is deleted, and @grant_scope = requested_scope or internal_scope
-- or []@. Every handler, the built-ins included, gets exactly what it declares; a
-- handler that must serve a caller-directed path declares @max_scope@.

-- | §6.3's @serve_bound@ (0.8.3.2): §6.8 row 1's CEILING — how far a caller may
-- DIRECT this handler.
--
-- @
-- serve_bound(handler, handler_grant):
--   if handler.data.max_scope is present:
--     return {data: {grants: handler.data.max_scope}}
--   return handler_grant
-- @
--
-- /"A bound is not an authority: it is only ever intersected with a principal's
-- capability, so it is not signed and confers nothing."/ It is consumed ONLY as
-- the ceiling half of 'checkCallerPath', never as a substitute for the principal.
--
-- 'Nothing' means the handler has no own grant: §6.8 says the bound is "never
-- absent", and a handler with no grant does not run (R-d) — so the absence is a
-- REFUSAL at every consumer, never "no ceiling". Reading it as unbounded is the
-- EXTENSION-TREE §8.5 reduction §6.8 names.
serveBoundOf :: Maybe Entity -> Maybe Entity -> Maybe Entity
serveBoundOf mhandler mgrant = case mhandler >>= (`field` "max_scope") of
  Just ms@(VArray _) -> Just (makeEntity "system/capability/token" (VMap [(VText "grants", ms)]))
  _ -> case mgrant of
    Just g | Just (VArray _) <- field g "grants" -> Just g
    _ -> Nothing

-- | §6.3's @check_caller_path@ (0.8.3.1; ceiling 0.8.3.2) — §6.8 ROW 1, an
-- access that serves a caller's request. TWO authorities, one frame:
--
-- @
-- check_caller_path(operation, path, principal_capability, ceiling, handler_pattern, local_peer_id):
--   if check_path_permission(operation, path, principal_capability, handler_pattern, local_peer_id) != ALLOW:
--     return DENY
--   return check_path_permission(operation, path, ceiling, handler_pattern, local_peer_id)
-- @
--
-- /"A single @check_path_permission@ call on either set alone is not row 1: on the
-- principal's capability alone it omits the ceiling, and on the handler's grant
-- alone it is the substitution §6.8 forbids."/ Both calls use the SAME
-- @handler_pattern@ — the handler that OWNS the operation.
--
-- The ceiling is 'serveBoundOf''s answer; 'Nothing' (the handler has no own grant)
-- is DENY, never "unbounded" — §6.8: the bound is "never absent".
checkCallerPath :: Text -> Text -> Text -> Entity -> Maybe Entity -> Text -> Bool
checkCallerPath localPeer = checkCallerPathIn localPeer localPeer

-- | 'checkCallerPath' with the principal's frame (its granter's @peer_id@,
-- revision 14 §5); the ceiling keeps the local frame.
checkCallerPathIn :: Text -> Text -> Text -> Text -> Entity -> Maybe Entity -> Text -> Bool
checkCallerPathIn localPeer principalFrame operation path principal mceiling handlerPattern =
  checkPathPermissionIn localPeer principalFrame operation path principal handlerPattern
    && case mceiling of
      Just bound -> checkPathPermission localPeer operation path bound handlerPattern
      Nothing -> False

-- | §5.4 (0.8.3.1): /"Where a handler expands a subject into paths — a pattern
-- target, a prefix — … a path the request's own @resource.exclude@ covers
-- (@is_covered_by@) MUST NOT be acted on [MUST]. … An excluded member is omitted,
-- as the listing filter omits; no code is added."/ A directory listing is the
-- expansion of a prefix.
--
-- The request's OWN excludes, read raw from the EXECUTE, in the local frame. The
-- caller arm is fail-OPEN on an unmatchable pattern (0.8.2.21): 'canonicalize'
-- answers the sentinel, 'matchesPattern' answers False, and the path survives.
coveredByCallerExclude :: Text -> Text -> Entity -> Bool
coveredByCallerExclude localPeer path exec =
  let excl = case field exec "resource" of
        Just r@(VMap _) -> maybe [] textList (mapGet r "exclude")
        _ -> []
      cp = canonicalize localPeer path
   in any (\x -> matchesPattern cp (canonicalize localPeer x)) excl

-- ── §3.6 M3 multi-signature granter ────────────────────────────────────────────
-- The capability @granter@ field is a union (§3.6): a single @system/hash@ (bytes,
-- single-sig — the existing behavior) OR a @{signers: [system/hash], threshold:
-- uint}@ descriptor (a map, multi-sig, ROOT-ONLY). A multi-sig root is verified by
-- 'verifyMultiSigRoot' — M3 structure first, then §5.5 M6 root-at-local + M4 k-of-n
-- quorum.

-- | A parsed multi-granter quorum descriptor: the signer identity hashes and the
-- k-of-n threshold.
data MultiGranter = MultiGranter
  { mgSigners :: [ByteString]
  , mgThreshold :: Word64
  }
  deriving (Eq, Show)

-- | Recognize a multi-sig granter: @granter@ is a CBOR map (not bytes) → parse
-- @signers@ (array of hash bytes) + @threshold@ (uint, defaulting to 0 = below the
-- M3 floor when absent/malformed). 'Nothing' for a single-sig (bytes) granter or a
-- missing granter.
multiGranterOfEntity :: Entity -> Maybe MultiGranter
multiGranterOfEntity cap = case field cap "granter" of
  Just g@(VMap _) ->
    let signers = case mapGet g "signers" of
          Just (VArray xs) -> mapMaybe (\v -> case v of VBytes b -> Just b; _ -> Nothing) xs
          _ -> []
        threshold = case mapGet g "threshold" of Just (VUInt t) -> t; _ -> 0
     in Just (MultiGranter signers threshold)
  _ -> Nothing

-- | True iff the capability carries a §3.6 multi-sig (map) granter.
isMultiSig :: Entity -> Bool
isMultiSig cap = case multiGranterOfEntity cap of Just _ -> True; Nothing -> False

-- | True iff the signer list contains a duplicate hash (M3: signers must be
-- distinct).
hasDuplicateSigners :: [ByteString] -> Bool
hasDuplicateSigners = go []
  where
    go _ [] = False
    go seen (s : rest) = s `elem` seen || go (s : seen) rest

-- | The revocation state a verdict reads: S-7's markers, on every link. (Revision 12
-- withdrew S-9, peer-key revocation, entirely: there is no key predicate. A marker
-- is the only revocation authority.)
--
-- @rvFault@ (-K DRAFT 2 §7): the marker READ for this hash failed. "A store failure on
-- either read is @500 storage_error@, never ... an absent marker", so a faulted read
-- is never answered as unmarked (nor as marked): the chain verdict is
-- 'ChainStorageError'.
data Rev = Rev
  { rvMarked :: ByteString -> Bool
  , rvFault :: ByteString -> Bool
  }

noRev :: Rev
noRev = Rev (const False) (const False)

-- | The issuance-record read (-K K2, §5.1 / §5.5 as DRAFT 2 amends them): for a root's
-- content hash @h@, the hash bound at @system/capability/issued/{hex(h)}@ ('Right
-- Nothing': unbound), or 'Left' when the read FAILED.
type RecordRead = ByteString -> Either () (Maybe ByteString)

-- | What a chain verdict is judged against: the local peer's peer-id (landed §5.5
-- M6 compares a multi-granter root's verified signers with it), the validity clock
-- @F@, the revocation state, and — -K K2 — the issuer's own issuance records.
--
-- @vcRecord@ is 'Nothing' exactly where root trust is RELAXED or no tree state is
-- held: the pure API and §1.4's presented-authority arm (-K §3.2: "Where root trust
-- is relaxed, the check of the record goes with it ... the sender verifies a root
-- the target signed and cannot hold the target's record").
data VCtx = VCtx
  { vcLocal :: Text
  , vcNow :: Word64
  , vcRev :: Rev
  , vcRecord :: Maybe RecordRead
  }

-- | A context for callers that hold no tree state (unit tests, the old pure API):
-- no revocations, no record check, and the local hash found among the resolvable
-- @system/peer@ entities of the bundle.
pureCtx :: Text -> Word64 -> [(ByteString, Entity)] -> VCtx
pureCtx localPeer nowMs _included = VCtx localPeer nowMs noRev Nothing

-- | -K K2's @holds_issuance_record@: the record is bound AND binds exactly @h@ ("record
-- is not null and record.content_hash == h"). 'Left': the read failed.
holdsIssuanceRecord :: RecordRead -> ByteString -> Either () Bool
holdsIssuanceRecord rd h = (== Just h) <$> rd h

-- | The path of root @h@'s issuance record at @localPeer@ (-K K3).
issuedRecordPath :: Text -> ByteString -> Text
issuedRecordPath localPeer h = issuedBase localPeer <> "/" <> hexOf h

issuedBase :: Text -> Text
issuedBase localPeer = "/" <> localPeer <> "/system/capability/issued"

-- | §3.6 M3 structure of a multi-signature root — root-only; a real quorum
-- (n ≥ 2); a usable threshold (2 ≤ threshold ≤ n); distinct signers. (Revision 12
-- withdrew the multi-granter @audience@; landed §5.5 stands.)
multiSigStructureOk :: Entity -> MultiGranter -> Bool
multiSigStructureOk cap mg =
  let signers = mgSigners mg
      n = length signers
      threshold = mgThreshold mg
   in bytesField cap "parent" == Nothing
        && n >= 2
        && threshold >= 2
        && threshold <= fromIntegral n
        && not (hasDuplicateSigners signers)

-- | §5.5 M4: the DISTINCT constituent signers holding a verifying signature over
-- the cap's content hash, found in @included@ — the envelope's own bundle (rev 6:
-- "the signatures counted are the ones §5.5 M4 verified for this request, located
-- ... in included"; a count over already-bound signatures refuses a valid root on
-- its first use). A duplicate signature from one signer counts once.
verifiedSigners :: Resolver -> [(ByteString, Entity)] -> Entity -> MultiGranter -> [ByteString]
verifiedSigners resolve included cap mg =
  -- 0.8.3.29 F159 / DRAFT 2 F160 item 1: a constituent counts when
  -- 'signatureVerifies' holds for it — ANY of its signatures over the cap verifies.
  foldl
    ( \acc s ->
        if s `elem` acc
          then acc
          else case resolve s of
            Nothing -> acc
            Just signerPeer
              -- core 0.8.4.14 -L (§1.5, §5.5): "a signer whose key_type the peer does not
              -- verify is not counted, and nothing is refused for it".
              | not (verifiesKeyType signerPeer) -> acc
              | signatureVerifies (entHash cap) s signerPeer included -> acc ++ [s]
              | otherwise -> acc
    )
    []
    (mgSigners mg)

-- | One reading of a multi-granter root at the local peer, as landed §5.5 states it
-- (M3, M4, M6): structure; the local peer is among the signers whose signature
-- verified; and at least @threshold@ constituent signatures verify. Nothing else is
-- counted (revision 12 withdrew S-9's "belongs to an unrevoked key" term and the
-- rev-6 @audience@).
data RootEval = RootEval
  { reStruct :: Bool -- ^ M3
  , reLocalSigned :: Bool -- ^ landed M6: a verified signer derives the local peer_id
  , reVerified :: [ByteString] -- ^ M4: verified signers, from included
  , reThreshold :: Word64
  }

evalMultiRoot :: VCtx -> Resolver -> [(ByteString, Entity)] -> Entity -> MultiGranter -> RootEval
evalMultiRoot ctx resolve included cap mg =
  let verified = verifiedSigners resolve included cap mg
   in RootEval
        { reStruct = multiSigStructureOk cap mg
        , reLocalSigned = any (\s -> (resolve s >>= peerIdOf) == Just (vcLocal ctx)) verified
        , reVerified = verified
        , reThreshold = mgThreshold mg
        }

-- | The root is THIS peer's: M3 structure, the local peer listed in @signers@ and its
-- signature among the verified ones (M6), and @threshold@ verified signatures (M4).
reIssuedHere :: RootEval -> Bool
reIssuedHere re =
  reStruct re && reLocalSigned re && fromIntegral (length (reVerified re)) >= reThreshold re

-- ── §5.5 / §5.6 chain verification + attenuation ───────────────────────────────

-- | §5.5a per-link granter frame. Multi-sig root (no @granter@) → local frame;
-- single-sig → derive from public_key; **preferred hard-fail** ('Nothing') on an
-- unresolvable granter or a resolved entity with no public_key (never a silent
-- fallback to local, which would re-admit the V1' bug class).
linkGranterPeer :: Resolver -> Text -> Entity -> Maybe Text
linkGranterPeer resolve localPeer cap =
  case bytesField cap "granter" of
    Nothing -> Just localPeer -- multi-sig root (M3) → local frame
    -- §7.4 peer_id_of: an unresolvable granter, or one whose key_type has no
    -- peer_id, → deny.
    Just gh -> resolve gh >>= peerIdOf

-- | §5.6: every child include covered by parent include; child inherits all
-- parent excludes. §5.5a: each side's patterns canonicalize against THAT side's
-- granter peer_id.
--
-- TYPED BY SCOPE KIND (F50, ruled YES at 0.8.2.16). §3.6's grammar binds the scope
-- TYPE, not one function — "an implementation on the canonicalizing reading is
-- non-conformant and MUST adopt the literal matcher" — and F40's id-scope pin
-- therefore reaches here exactly as it reaches 'matchesScope', with delegation-chain
-- WIDENING named as the reason. This function used to canonicalize both operands on
-- every dimension, so an @operations@ or @peers@ pattern was put through the §5.4
-- path transforms purely to compare it: @entity-core-formalization@ measured 2 of 64
-- include pairs and 2 of 64 exclude pairs diverging (@\/tree\/get@ vs @*@,
-- @*\/apply@ vs @*@), FAIL-CLOSED, with a 16-pair control alphabet reporting zero —
-- which is why every hand-tried example missed it.
--
-- The kind is a parameter with NO DEFAULT and is named at every call site, for the
-- same reason 'matchesScope' takes one: a default is how the next dimension inherits
-- the wrong matcher silently, which is the original F40 defect.
--
-- The §5.4 sentinel needs no separate guard on either arm. On the path arm it is
-- inside 'matchesPattern', which refuses 'neverMatch' in EITHER operand, so every
-- path that reaches a match decision here is already guarded. On the id arm it does
-- not apply at all (0.8.2.24, N2/N3 — see 'excludeIsUnmatchable').
scopeSubset :: ScopeKind -> Text -> Text -> Scope -> Scope -> Bool
scopeSubset kind childPeer parentPeer child parent =
  all coveredByParentInclude (scIncl child)
    && all inheritedByChildExclude (scExcl parent)
  where
    coveredByParentInclude cp = case kind of
      IdScope -> any (matchesIdPattern cp) (scIncl parent)
      PathScope ->
        let cc = canonicalize childPeer cp
         in any (\pp -> matchesPattern cc (canonicalize parentPeer pp)) (scIncl parent)
    inheritedByChildExclude pe = case kind of
      IdScope -> any (matchesIdPattern pe) (scExcl child)
      PathScope ->
        let cpe = canonicalize parentPeer pe
         in any (\ce -> matchesPattern cpe (canonicalize childPeer ce)) (scExcl child)

-- | @childPeer@/@parentPeer@ are the §5.5a per-link granter frames applied to the
-- RESOURCE dimension only; handlers/operations/peers stay on @localPeer@. The scope
-- KIND is named per dimension alongside the frame: @handlers@/@resources@ are
-- path-scope, @operations@/@peers@ id-scope (§3.6, F40/F50).
--
-- AN ILL-TYPED SCOPE ON EITHER SIDE FAILS THE TEST (cohort reconciliation of the
-- 0.8.3.23 sweep, attenuation half). 'Scope' is read through the lossy 'textList',
-- so a PARENT @operations {include:["*"], exclude:"delete"}@ arrived here with no
-- exclude and a well-typed child @{include:["*"]}@ was judged a subset — fail-OPEN
-- across a delegation chain, which the dispatch-time 'grWellTyped' test cannot
-- see because it reads only the leaf. Checked FIRST, on both operands, so the
-- chain walk (§5.6) and the mint bound (request / delegate) both refuse.
--
-- AFTER the four dimensions, §5.5a's constraint / allowance attenuation
-- (0.8.3.23): parent constraints retained byte-equal in the child, child
-- allowances contained byte-equal in the parent, both fields maps or refused.
-- Before 2026-10-02 this function stopped at the dimensions, so a child that
-- dropped a constraint or added an allowance was accepted on both paths.
grantSubset :: Text -> Text -> Text -> Grant -> Grant -> Bool
grantSubset localPeer childPeer parentPeer child parent =
  grWellTyped child
    && grWellTyped parent
    && scopeSubset PathScope localPeer localPeer (grHandlers child) (grHandlers parent)
    && scopeSubset IdScope localPeer localPeer (grOperations child) (grOperations parent)
    && scopeSubset PathScope childPeer parentPeer (grResources child) (grResources parent)
    && let cp = fromMaybe (Scope [localPeer] []) (grPeers child)
           pp = fromMaybe (Scope [localPeer] []) (grPeers parent)
        in scopeSubset IdScope localPeer localPeer cp pp
    && caMap (grConstraints parent) `retainedIn` caMap (grConstraints child)
    && caMap (grAllowances child) `retainedIn` caMap (grAllowances parent)

-- | §5.5a's @x or {}@ followed by @is_map@: an absent field — or a PRESENT CBOR
-- @null@, which is what @x or {}@ makes of it (cohort rule: go, ocaml, swift,
-- haskell) — reads as the empty map; any other non-map is 'Nothing', and refuses.
-- A non-map is NOT read as empty: that would let a parent's unreadable
-- @constraints@ impose nothing and a child's unreadable @allowances@ pass.
caMap :: Maybe Value -> Maybe [(Value, Value)]
caMap Nothing = Just []
caMap (Just VNull) = Just []
caMap (Just (VMap kvs)) = Just kvs
caMap (Just _) = Nothing

-- | @need `retainedIn` have@: every key of @need@ is present in @have@ with a
-- byte-equal value (§5.5a). Constraints: parent ⊆ child (a dropped or changed
-- key escalates). Allowances: child ⊆ parent (an added or changed key
-- escalates). Keys and values compare by their canonical encodings (bytes_equal).
-- Either side not a map -> False.
retainedIn :: Maybe [(Value, Value)] -> Maybe [(Value, Value)] -> Bool
retainedIn (Just need) (Just have) =
  let haveB = [(CBOR.encode k, CBOR.encode v) | (k, v) <- have]
   in all (\(k, v) -> lookup (CBOR.encode k) haveB == Just (CBOR.encode v)) need
retainedIn _ _ = False

isAttenuated :: Text -> Text -> Text -> Entity -> Entity -> Bool
isAttenuated localPeer childPeer parentPeer child parent =
  let cg = grantsOfToken child
      pg = grantsOfToken parent
      -- Q-R R7 (corrected 2026-10-03): PER GRANT PAIR, as §5.6's grant_subset is.
      -- Every CHILD grant must be readable and covered — an unreadable child grant
      -- is covered by no parent grant, so the link fails (never drop it and
      -- continue). An unreadable PARENT grant covers nothing, but another readable
      -- parent grant may still cover the child: parent [good, unreadable] with
      -- child [good-narrower] verifies. (The first port read this per LINK and
      -- refused that parent outright.) Both readability tests are 'grantSubset''s
      -- own guards — one layer, so a plant there is observable.
      scopeOk = all (\c -> any (\p -> grantSubset localPeer childPeer parentPeer c p) pg) cg
      -- Landed §5.6's nil-vs-finite rule (revision 14 S-8: "Landed §5.6's
      -- nil-vs-finite rule stands unchanged: a link with no expires_at under a
      -- parent that has one is refused, as one expiring after its parent is"):
      -- is_attenuated is false, so the chain step denies (403 capability_denied).
      -- Revision 5 had accepted the (finite, absent) pair here; revision 14 removed
      -- that acceptance arm and so did this round.
      ttlOk = case (uintField parent "expires_at", uintField child "expires_at") of
        (Just _, Nothing) -> False
        (Just pe, Just ce) -> ce <= pe
        (Nothing, _) -> True
   in scopeOk && ttlOk

-- | Post-0.8.3.25 rev 3 S-13's fail-closed rule for @delegation_caveats@: the
-- block, when present (and not null), is a map whose every key is one this peer
-- implements, each of its type. Landed §5.7 let an unknown field go unenforced, and
-- a non-map or ill-typed value read as "no caveat"; both widened a link past what
-- its delegator wrote. A null value for a known key reads as absent (§5.7).
delegationCaveatsReadable :: Entity -> Bool
delegationCaveatsReadable link = case field link "delegation_caveats" of
  Nothing -> True
  Just VNull -> True
  Just (VMap kvs) -> all ok kvs
  Just _ -> False
  where
    ok (VText k, v)
      | k `elem` ["no_delegation", "max_delegation_depth", "max_delegation_ttl"], VNull <- v = True
    ok (VText "no_delegation", VBool _) = True
    ok (VText "max_delegation_depth", VUInt _) = True
    ok (VText "max_delegation_ttl", VUInt _) = True
    ok _ = False

-- | §5.5 *Validity*'s created_at test (§5.7's rule): "A link whose @created_at@ is
-- later than @now + S@ is 403 @capability_not_yet_valid@, whatever its @not_before@" —
-- a delegator cannot future-date a link to stretch a lifetime measured from it. A
-- @created_at@ that is absent is not a later value. "The comparison with the parent's
-- @created_at@ is not made" — nothing here or in 'isAttenuated' reads the parent's.
-- Read by 'validityAt' as the FIRST of its four tests, so on every link the one
-- predicate judges — the root included (core 0.8.4.11 §5.5: "every link, the root
-- included") and every link a stored-authority walker judges.
-- BEFORE (until 2026-12-08, K-08l-1): applied to delegated links only (one with a
-- parent), and only on the request path ('verifyChain'); a root, and every link
-- 'EntityCore.Peer.storedAuthorityLive' judges, read the interval alone.
notFutureDated :: Word64 -> Entity -> Bool
notFutureDated f link = case uintField link "created_at" of
  Just cr -> cr <= f + skewS
  Nothing -> True

-- | §5.7 delegation caveats — parent's caveats constrain its direct child. @f@ is
-- the validity clock: under @max_delegation_ttl@, S-8 measures @child_ttl@ from
-- @min(created_at, F + S)@, so an absent @created_at@ is measured from @F + S@ (it
-- used to be accepted unbounded), and a link with no @expires_at@ is refused.
--
-- @asSender@ (0.8.3.39, -37-A; §1.4 and §5.7): at a SENDER presenting a credential the
-- target minted, the @now + S@ bound reads the sender's clock and is the TARGET's, so
-- @child_ttl@ is the link's own @expires_at − created_at@, which its bytes fix. A link
-- with no @created_at@ (required by the token type) fixes nothing and is refused there.
-- BEFORE (until 2026-11-27): one measure everywhere, from @min(created_at, F + S)@, so
-- the sender refused a forward-dated link the target would accept.
checkDelegationCaveats :: Bool -> Word64 -> Entity -> Entity -> Int -> Bool
checkDelegationCaveats asSender f parent child depth =
  case field parent "delegation_caveats" of
    Nothing -> True
    Just caveats ->
      let noDeleg = case mapGet caveats "no_delegation" of Just (VBool b) -> b; _ -> False
       in if noDeleg
            then False
            else
              let depthOk = case mapGet caveats "max_delegation_depth" of
                    Just (VUInt m) -> fromIntegral depth < m
                    _ -> True
                  ttlOk = case mapGet caveats "max_delegation_ttl" of
                    Just (VUInt maxttl) -> case uintField child "expires_at" of
                      Just ex
                        | asSender -> case uintField child "created_at" of
                            Just cr -> ex <= cr || ex - cr <= maxttl
                            Nothing -> False
                        | otherwise ->
                            let start = maybe (f + skewS) (min (f + skewS)) (uintField child "created_at")
                             in ex <= start || ex - start <= maxttl
                      Nothing -> False
                    _ -> True
               in depthOk && ttlOk

-- | What core 0.8.4.18 §5.7 @mint_caveats@ returns (-N, with Am. 5): whether the chain
-- denies, the least @max_delegation_ttl@ in force (it clamps a lifetime and is never
-- carried), and the @max_delegation_depth@ a token minted under it carries ('Nothing':
-- no link carries one).
data MintCarry = MintCarry
  { mcDenied :: !Bool
  , mcTtl :: !(Maybe Word64)
  , mcDepth :: !(Maybe Word64)
  }
  deriving (Eq, Show)

-- | core 0.8.4.18 §5.7 @mint_caveats@ (§6.2 *Mints at a caller's request* rule 4): a mint
-- at a caller's request is judged as a delegation from the presented leaf. The minted
-- authority is read as the leaf's child — created at @createdAt@, expiring at the ttl
-- bound alone — and link @j@ of @chain@ (@[leaf, ..., root]@) is its parent at depth @j@,
-- judged by 'delegationCaveatsReadable' and 'checkDelegationCaveats' as the chain walk
-- judges a delegated link. A denial carries depth 0 and keeps the ttl (Am. 5): a caller
-- that does not refuse (a handshake; a mint whose grants are empty) takes what it
-- carries. Admitted, the carried depth is the least @D_j - (j + 1)@, which no admitted
-- link makes negative.
-- OURS: where @createdAt + ttl@ is not representable, the child's @expires_at@ saturates
-- at the largest uint rather than dropping out, so a huge @max_delegation_ttl@ cannot
-- deny through "no expires_at under a ttl caveat"; the mint's own term drops out (§5.6
-- rule 3), as 'addTtl' does at each caller ('carryTtlTerm').
-- PLANTS P-N-OFF0 (D_j - j) / P-N-OFF2 (D_j - (j + 2)) / P-N-DEN0 (a denial carries no
-- depth): test/M1N.hs's "N U" rows red, counts in its header.
mintCaveats :: Word64 -> Word64 -> [Entity] -> MintCarry
mintCaveats f createdAt chain
  | not admitted = MintCarry True ttl (Just 0)
  | otherwise = MintCarry False ttl depth
  where
    caveat k link = case field link "delegation_caveats" of
      Just c@(VMap _) | Just (VUInt v) <- mapGet c k -> Just v
      _ -> Nothing
    ttl = minDefined (map (caveat "max_delegation_ttl") chain)
    child =
      makeEntity "system/capability/token" $
        VMap
          ( (VText "created_at", VUInt createdAt)
              : maybe [] (\t -> [(VText "expires_at", VUInt (fromMaybe maxBound (addTtl createdAt t)))]) ttl
          )
    admitted =
      and [delegationCaveatsReadable link && checkDelegationCaveats False f link child j | (j, link) <- zip [0 ..] chain]
    -- admitted: j + 1 <= D_j at every link carrying one, so no term is negative
    depth = minDefined [(\d -> d - fromIntegral (j + 1)) <$> caveat "max_delegation_depth" link | (j, link) <- zip [0 :: Int ..] chain]

-- | The carried ttl as an expiry term at @createdAt@ (request step 4's fourth term,
-- register's rule-4 clamp, the handshake's): 'Nothing' with no ttl in force, and dropped
-- where the sum is not representable (§5.6 rule 3).
carryTtlTerm :: Word64 -> MintCarry -> Maybe Word64
carryTtlTerm createdAt c = mcTtl c >>= addTtl createdAt

-- | -H H1 (core PROPOSAL-POST-0.8.4-H DRAFT 1 §4, a @[MUST]@): "Every entity a chain
-- collects is a @system/capability/token@." The signature rule separates entities by
-- type, which is inside the hashed bytes; this is where a capability's type is read.
-- One test, every caller: the chain step of 'verifyRequest', 'verifyChain' (stored
-- authority reaches it through 'EntityCore.Peer.storedAuthorityLive', §1.4's
-- presented-authority arm through 'presentedProvenance'), and H2's "decodable as a
-- capability" at 'checkGrantCovers' and 'checkPathPermissionIn'.
-- BEFORE (until 2026-12-07): no chain walker read a link's @type@; an entity of any
-- type carrying a token's fields, signed by its granter, was a link.
isCapabilityToken :: Entity -> Bool
isCapabilityToken e = entType e == "system/capability/token"

-- | §5.5's structural pass, with M3's checks and before any signature (core
-- 0.8.4.11 §5.4 *a capability carrying an unmatchable PATH-SCOPE pattern is
-- INVALID*, §5.5 @verify_capability_chain@): a link any of whose @handlers@ or
-- @resources@ patterns, include or exclude, canonicalizes to 'neverMatch' is an
-- invalid capability, 403 capability_denied. @operations@ and @peers@ (id-scope)
-- are NOT scanned. A @grants@ that is absent or not an array is no grants, a
-- grant or a scope that is not a map is skipped, and a pattern that is not a text
-- string is skipped ('textList'). Read in @localPeer@'s frame: whether a pattern
-- canonicalizes to 'neverMatch' does not depend on the frame.
--
-- One predicate, read wherever this peer runs §5.5's per-link structural test
-- ('chainStructurallyInvalid'): 'verifyChain' (every caller of the walk — stored
-- authority, §1.4's presented-authority arm) and 'verifyRequest''s chain step,
-- which runs the structural test before its address format tests as §5.5 orders
-- them (a 403 here precedes a 400 unsupported_content_hash_format).
-- BEFORE (until 2026-12-08, K-08r-1): no chain walker read it; a link whose grant
-- excluded @*/secret@ (an exclusion that excludes nothing) was honoured, wider than
-- its author wrote.
linkHasUnmatchablePathPattern :: Text -> Entity -> Bool
linkHasUnmatchablePathPattern localPeer e = case field e "grants" of
  Just (VArray gs) -> grantsHaveUnmatchablePathPattern localPeer gs
  _ -> False

-- | §5.4's rule over a list of grant entries (the predicate both
-- 'linkHasUnmatchablePathPattern' and the authoring surfaces read): any @handlers@ or
-- @resources@ pattern, include or exclude, canonicalizing to 'neverMatch'. A grant or
-- a scope that is not a map is skipped, and so is a pattern that is not text.
-- At @request@ / @delegate@ (§5.4: "400 invalid_path at an authoring surface") it is
-- 'EntityCore.Peer.mintUnmatchableRefusal'.
grantsHaveUnmatchablePathPattern :: Text -> [Value] -> Bool
grantsHaveUnmatchablePathPattern localPeer = any grantBad
  where
    grantBad g@(VMap _) = any (scopeBad . mapGet g) ["handlers", "resources"]
    grantBad _ = False
    scopeBad (Just s@(VMap _)) =
      any (\p -> canonicalize localPeer p == neverMatch)
        (maybe [] textList (mapGet s "include") ++ maybe [] textList (mapGet s "exclude"))
    scopeBad _ = False

-- | §5.5's FIRST pass (core 0.8.4.13 §5.2 *The order*, the chain step's pass 1: "over
-- every link, the structural tests: the type, M3, and a path-scope pattern that
-- canonicalizes to NEVER_MATCH (403 capability_denied)"), run over every collected
-- entity before the format pass, root trust, the 401 carve-out and any signature:
-- -H H1's type test, M3's multi-granter structure ('multiSigStructureOk': root-only,
-- at least two signers, no duplicate, @2 <= threshold <= n@) and the unmatchable
-- path-scope pattern ('linkHasUnmatchablePathPattern'). Each is 403 capability_denied.
-- BEFORE (until 2026-12-09, the 0.8.4.13 re-pin, -K K2): M3 was read only inside root
-- trust ('reIssuedHere'), after the format pass, so a leaf whose granter was under an
-- unrun format beneath a threshold-1 multi-granter root answered 400
-- unsupported_content_hash_format, not 403.
chainStructurallyInvalid :: Text -> [Entity] -> Bool
chainStructurallyInvalid localPeer chain =
  not (all isCapabilityToken chain)
    || any m3Bad chain
    || any (linkHasUnmatchablePathPattern localPeer) chain
  where
    m3Bad l = maybe False (not . multiSigStructureOk l) (multiGranterOfEntity l)

-- | Does a link CARRY @minted_under@ (C-10, §5.2 step 3)? §1.3: a present null is
-- equivalent to absent, so @minted_under: null@ carries nothing. Any other present
-- value — bytes, or a text / integer that would not decode — carries it, and the
-- link is refused.
-- BEFORE (until 2026-12-07): a present null was read as carrying it (403).
carriesMintedUnder :: Entity -> Bool
carriesMintedUnder e = case field e "minted_under" of
  Nothing -> False
  Just VNull -> False
  Just _ -> True

-- | §5.5 walk to root via parent hashes. Left on too-deep / unreachable.
collectChain :: Resolver -> Entity -> Either Text [Entity]
collectChain resolve = go (0 :: Int) []
  where
    go depth acc current
      | depth > 64 = Left "ChainTooDeep"
      | otherwise =
          let acc' = current : acc
           in case bytesField current "parent" of
                Nothing -> Right (reverse acc') -- root reached
                Just ph -> case resolve ph of
                  Just parent -> go (depth + 1) acc' parent
                  Nothing -> Left "ChainUnreachable"

-- (§4.10(b)'s depth pre-check, 'chainExceedsDepth', walked the request's view,
-- included ∪ store, ahead of the leaf's grantee. It is gone: depth is now one
-- outcome of the one collection over what the request carries, 'collectCarried',
-- after the leaf tests (-41-B G7, -41-C G11).)

-- | §5.5 chain verification, the old pure shape: Allow/Deny, with the §5.5
-- unresolvable-grantee carve-out signalled by the 'Bool' (True = 401 carve-out).
-- No revocation state ('pureCtx'); every refusal reads Deny.
--
-- The root must be LOCALLY rooted: a single-signature root whose @granter@
-- resolves to this peer, or a §3.6 quorum root that lists this peer among its
-- @signers@ and carries this peer's verified signature (landed §5.5 M6).
verifyCapabilityChain :: Text -> Word64 -> Resolver -> [(ByteString, Entity)] -> Entity -> (Verdict, Bool)
verifyCapabilityChain localPeer nowMs resolve included cap =
  legacy (verifyChain (pureCtx localPeer nowMs included) localPeer resolve included cap)

legacy :: ChainVerdict -> (Verdict, Bool)
legacy ChainOk = (Allow, False)
legacy ChainUnresolvable = (Deny, True)
legacy _ = (Deny, False)

-- | 'verifyCapabilityChain' with the expected ROOT granter named separately from
-- the verifying peer.
--
-- §1.4's PD-2 presented-authority arm needs this: the credential it evaluates is
-- minted by the TARGET peer, so root-trust is relaxed away from the local peer —
-- and every other clause (per-link signatures, grantee resolution, temporal
-- validity, attenuation, caveats) is unchanged.
--
-- A MULTI-SIGNATURE ROOT IS ONLY EVER VALID LOCALLY (§1.4, 0.8.2.19): when
-- @rootPeer /= localPeer@ the quorum arm is REFUSED outright rather than verified.
verifyCapabilityChainRootedAt ::
  Text -> Text -> Word64 -> Resolver -> [(ByteString, Entity)] -> Entity -> (Verdict, Bool)
verifyCapabilityChainRootedAt localPeer rootPeer nowMs resolve included cap =
  legacy (verifyChain (pureCtx localPeer nowMs included) rootPeer resolve included cap)

-- | A chain's verdict, in the order §5.2's pinned @verify_request@ reads it
-- (post-0.8.3.25 S-5): the chain itself (denied, or the 401 carve-out), then its
-- validity (S-8: expired / not yet valid, each its own 403 code since S-6), and only
-- then its revocation (S-7 markers on every link) — so 'ChainRevoked' means "valid in every other respect".
data ChainVerdict
  = ChainOk
  | ChainUnresolvable
  | ChainDenied
  | ChainExpired
  | ChainNotYetValid
  | ChainRevoked
  | ChainNoRecord
    -- ^ §5.2 step 4b (0.8.3.34): a locally-rooted chain, valid and unrevoked, whose
    -- root has no issuance record here — @403 capability_denied@, DEFERRED past scope
    -- like the three above. BEFORE (2026-11-19 → 11-27, -K DRAFT 2) it was answered
    -- at the chain step, beside @ChainNoRecordRevoked@ (no record and a held marker →
    -- capability_revoked, the "marker pin"), which is deleted: revocation now runs
    -- first and answers that case itself.
  | ChainStorageError
    -- ^ a record or marker read failed: @500 storage_error@, never an absence
  | ChainUnsupportedKeyType
    -- ^ core 0.8.4.14 -L: a single-sig link's @granter@ resolves and its @key_type@ is
    -- not one this peer verifies — @400 unsupported_key_type@, named, at that link
    -- (the root excepted: its @peer_id_of@ is null and root trust denies first)
  deriving (Eq, Show)

verifyChain :: VCtx -> Text -> Resolver -> [(ByteString, Entity)] -> Entity -> ChainVerdict
verifyChain ctx rootPeer resolve included capability =
  case collectChain resolve capability of
    Left _ -> ChainDenied
    -- -H H1: the M3 loop's FIRST test, on every collected entity (the presented
    -- capability and every parent fetched by hash), before root trust, the 401
    -- carve-out, the multi-granter structure and any signature. K-08r-1: with it,
    -- §5.5's unmatchable path-scope pattern test on every link.
    Right chain | chainStructurallyInvalid (vcLocal ctx) chain -> ChainDenied
    Right chain ->
      let localPeer = vcLocal ctx
          root = last chain
          -- A foreign root is reached only from §1.4's sender ('presentedProvenance'):
          -- there every check that reads this peer's clock is the target's (0.8.3.39,
          -- -37-A). The validity verdicts below are already accepted by that caller;
          -- the one clock read that returned a structural Deny was §5.7's @now + S@
          -- bound on @child_ttl@.
          asSender = rootPeer /= localPeer
          rootEval = case multiGranterOfEntity root of
            Just mg | rootPeer == localPeer -> Just (evalMultiRoot ctx resolve included root mg)
            _ -> Nothing
          -- Root authority. A multi-signature root (§1.4 0.8.2.19: only ever valid
          -- in the LOCAL frame) must be issued here (M3, the local peer listed and
          -- signed, threshold verified — landed M3/M4/M6); a single-sig root must root at rootPeer.
          rootOk = case multiGranterOfEntity root of
            Just _ -> maybe False reIssuedHere rootEval
            Nothing -> case bytesField root "granter" of
              -- §7.4 peer_id_of: a root whose system/peer has no peer_id (an
              -- unsupported key_type) is unresolvable, and a root check denies.
              Just gh -> (resolve gh >>= peerIdOf) == Just rootPeer
              Nothing -> False
          n = length chain
          -- Per link, §5.5's fourth pass (core 0.8.4.13 §5.2 *The order*: "link by link
          -- from the leaf, each link's signature, grantee, validity and delegation"):
          -- the first failing test of THIS link, or Nothing. Validity is not here: on
          -- the request path it is §5.2 step 4's, after scope ('firstInvalid' below).
          step :: Int -> Entity -> Maybe ChainVerdict
          step i current
            -- §3.6 M3 multi-sig is ROOT-ONLY and fully read by 'evalMultiRoot'; its
            -- grantee must resolve, as any root's must (a Deny, not the carve-out).
            | isMultiSig current =
                if i == n - 1 && maybe False (const True) (bytesField current "grantee" >>= resolve)
                  then Nothing
                  else Just ChainDenied
            | otherwise =
                -- 0.8.3.29 F159: ANY signature over the link by its granter that
                -- verifies suffices ('signatureVerifies'); other signatures over it
                -- are ignored. Until K-33 this took the FIRST signature over the
                -- link ('findSignature', by target alone) and judged that one, so
                -- an extra signature sorting first denied an honest chain.
                let sigOk = case bytesField current "granter" of
                      Just gh -> case resolve gh of
                        Just granter -> signatureVerifies (entHash current) gh granter included
                        Nothing -> False
                      Nothing -> False
                    -- core 0.8.4.14 -L (§5.5 verify_capability_chain, per link): "granter =
                    -- included[current.data.granter]; if granter is null: return DENY; if
                    -- not verifies_key_type(granter.data.key_type): return DENY ; 400
                    -- unsupported_key_type, named (§1.5)" — before the link's signature.
                    -- A root cannot reach here so: root trust ('rootOk') denied it first.
                    -- core -C Am. 9 row 69: a granter naming no key_type STRING is not
                    -- refused for its key type; it verifies nothing, so 'sigOk' (which
                    -- verifies ed25519 only) denies it below, 403 capability_denied, never
                    -- the named 400. BEFORE (until 2026-12-21): no 'namesKeyType' conjunct,
                    -- so an absent key_type was the named 400 (A-HS-0815-1).
                    -- PLANT P-69G: drop the 'namesKeyType' conjunct -> Repin0815Spec "(KG4)" red.
                    keyTypeUnverified = case bytesField current "granter" >>= resolve of
                      Just granter -> namesKeyType granter && not (verifiesKeyType granter)
                      Nothing -> False
                    -- §5.5 PR-3's 401 carve-out is the LEAF's (B5 of the M1 round:
                    -- "only for an absent, zero or malformed grantee, or the
                    -- author's own that does not resolve"). An intermediate link's
                    -- grantee is its child's granter: one that does not resolve fails
                    -- the child's signature below, a 403 like any broken link.
                    granteeUnres =
                      i == (0 :: Int) && case bytesField current "grantee" of
                        Just gh -> resolve gh == Nothing
                        Nothing -> True
                    linkOk
                      | i < n - 1 =
                          let parent = chain !! (i + 1)
                           in case (linkGranterPeer resolve localPeer current, linkGranterPeer resolve localPeer parent) of
                                (Just childPeer, Just parentPeer) ->
                                  ( case (bytesField parent "grantee", bytesField current "granter") of
                                      (Just pg, Just cg) -> pg == cg
                                      _ -> False
                                  )
                                    && isAttenuated localPeer childPeer parentPeer current parent
                                    -- core 0.8.4.13 §5.7 (-K K1): the PARENT's caveats
                                    -- are read when this link is delegated from it —
                                    -- unreadable (an unknown key, not a map, a caveat
                                    -- ill-typed) denies this link and so every link
                                    -- delegated from the carrier.
                                    && delegationCaveatsReadable parent
                                    && checkDelegationCaveats asSender (vcNow ctx) parent current i
                                _ -> False
                      | otherwise = True
                    -- core 0.8.4.13 §5.7 (-K K1): "The carrier itself is not denied
                    -- for its own caveats. They are read when a link is delegated from
                    -- it (check_delegation_caveats)." So a link's OWN caveats are read
                    -- only in 'linkOk' of its child, above.
                    -- BEFORE (until 2026-12-09, S-13 rev 3): read on every link,
                    -- including the presented one, which has no child — the carrier of
                    -- an unknown key was refused presented alone (oracle row
                    -- security.restriction_caveat_carrier_admitted).
                    -- Core post-0.8.3.25 B C-10 (ruled): a presented capability that
                    -- carries @minted_under@ is refused, 403 capability_denied (§5.2
                    -- step 3). @minted_under@ marks a grant minted at a caller's
                    -- request -- the handler's own dispatch authority, its grantee this
                    -- peer -- which is never presented. Every link: a stored grant
                    -- reached as an ancestor is presented as much as the leaf.
                    -- K5 (§1.3): @minted_under: null@ is absent, not carried.
                    notMintedUnder = not (carriesMintedUnder current)
                 in if keyTypeUnverified
                      then Just ChainUnsupportedKeyType
                      else if not sigOk
                      then Just ChainDenied
                      else
                        if granteeUnres
                          then Just ChainUnresolvable -- §5.5 PR-3's 401 carve-out
                          else
                            if not (linkOk && notMintedUnder)
                              then Just ChainDenied
                              else Nothing
          -- BEFORE (until 2026-12-09): every link's tests were combined and the 401
          -- carve-out read first across the whole chain, so a leaf whose signature
          -- failed and whose grantee did not resolve answered 401, not its signature's
          -- 403. Now the first failing test, link by link from the leaf, decides.
          linkVerdict = case [v | Just v <- zipWith step [0 ..] chain] of
            (v : _) -> Just v
            [] -> Nothing
          -- S-8: the one validity predicate on every link, leaf first. CAP-6a: a
          -- present but unrepresentable temporal field is malformed — a Deny.
          -- Core 0.8.4.11 §5.5 Validity: "every link, the root included, is decided by
          -- four tests in this order [MUST]" — the created_at test FIRST, then the
          -- interval's three. All four are 'validityAt', so a single- or multi-signer
          -- ROOT future-dated past F + S is 403 capability_not_yet_valid whatever its
          -- @not_before@, as a delegated link is. The verdict is still emitted at the
          -- validity step, after scope (§5.2's order); a chain-step refusal on the same
          -- link (it outlives its parent) still answers capability_denied first.
          -- §5.2 The order (R3): "link by link from the leaf ... the first failing test
          -- decides" — 'firstInvalid' takes the first non-Valid verdict leaf first;
          -- verdicts are never combined across links.
          -- BEFORE (until 2026-12-08, K-08l-1): the created_at test was applied here, to
          -- DELEGATED links only (@isJust (bytesField l "parent")@); a root read the
          -- interval alone. (Until the E6 round earlier the same day it also ran only
          -- when the interval was Valid.)
          validity = map (validityAt (vcNow ctx)) chain
          firstInvalid = case filter (/= Valid) validity of
            (x : _) -> Just x
            [] -> Nothing
          revoked = isRevoked (rvMarked (vcRev ctx)) resolve capability
          -- A marker read that FAILED, on any link: never read as unmarked.
          markFault = any (rvFault (vcRev ctx) . entHash) chain
          -- §5.2 step 4b (0.8.3.34; §5.1, §5.5 Root trust): where the root is the
          -- LOCAL peer's — never on §1.4's presented-authority arm, where the root is
          -- the target's (rootPeer /= localPeer, and vcRecord is Nothing there) — the
          -- local peer must hold its issuance record of the root, bound and binding
          -- exactly its content hash. A multi-sig root is read the same way: "the
          -- local peer holds its record of having signed it". The record is ITS OWN
          -- STEP, after validity and revocation of every link, "so no earlier step's
          -- code depends on whether a record is held"; with no record the answer is
          -- 403 capability_denied, emitted after scope as step 4's codes are
          -- ('ReqAllowRevoked').
          --
          -- BEFORE (2026-11-19 → 11-27, -K DRAFT 2): the record was read INSIDE root
          -- trust (the chain step), ahead of the 401 carve-out, the per-link walk,
          -- validity and revocation, and answered at once — capability_denied, or
          -- capability_revoked when a link carried a held marker (DRAFT 2's "marker
          -- pin", @ChainNoRecordRevoked@, deleted). An unrecorded root that was also
          -- out of scope, expired or revoked therefore answered by its record.
          recordVerdict = case vcRecord ctx of
            Just rd | rootPeer == localPeer -> case holdsIssuanceRecord rd (entHash root) of
              Left () -> ChainStorageError
              Right True -> ChainOk
              Right False -> ChainNoRecord
            _ -> ChainOk
       in if not rootOk
            then ChainDenied -- pass 3, the root's trust
            else case linkVerdict of
              Just v -> v -- pass 4, link by link from the leaf
              Nothing -> case firstInvalid of
                      Just Unrepresentable -> ChainDenied
                      Just Expired -> ChainExpired
                      Just NotYetValid -> ChainNotYetValid
                      _
                        | markFault -> ChainStorageError
                        | revoked -> ChainRevoked
                        | otherwise -> recordVerdict -- §5.2 step 4b, last

-- | §5.1 @is_revoked@ as post-0.8.3.25 rev 3 S-7 restates it (caller supplies the
-- membership predicate over @system/capability/revocations/{hash_hex}@): a chain is
-- revoked if ANY link carries a marker, not only the presented token and the root
-- (which is all this checked until K-23 measured it red). A link that does not
-- resolve is revoked (fail closed), and so is a cycle. Markers are the sole
-- authority — a capability's own storage path is never read.
isRevoked :: (ByteString -> Bool) -> Resolver -> Entity -> Bool
isRevoked revoked resolve = go []
  where
    go visited current
      | h `elem` visited = True -- cycle (defensive)
      | revoked h = True
      | otherwise = case bytesField current "parent" of
          Nothing -> False -- root reached, none revoked
          Just ph -> maybe True (go (h : visited)) (resolve ph) -- unresolvable link
      where
        h = entHash current

-- | The marker path of a revoked capability hash (§6.2).
revocationMarkerPath :: Text -> ByteString -> Text
revocationMarkerPath localPeer h = revocationsBase localPeer <> "/" <> hexOf h

revocationsBase :: Text -> Text
revocationsBase localPeer = "/" <> localPeer <> "/system/capability/revocations"

-- | A well-formed @system/hash@ (§1.2): a format code this peer knows and a digest of
-- exactly that format's length, not all zero. (B5: "401 unresolvable_grantee remains
-- for a grantee that is absent, zero or not a well-formed hash".)
wellFormedHash :: ByteString -> Bool
wellFormedHash h = case BS.uncons h of
  Just (0x00, d) -> BS.length d == 32 && not (BS.all (== 0) h)
  Just (0x01, d) -> BS.length d == 48 && not (BS.all (== 0) h)
  _ -> False

-- | -41-A Z1: @ZERO_HASH@, the 33 bytes @0x00 ‖ 0x00×32@. Recognized by value before
-- any format test; no other byte string is the zero hash.
zeroHash :: ByteString
zeroHash = BS.cons 0x00 (BS.replicate 32 0)

-- | How a @system/hash@ reads at a site that resolves it (§1.2, §4.11, -41-A Z1, -41-B
-- G4, -41-C G10): the zero hash first, then whether it decodes at all (a format varint
-- that is not truncated, and a non-empty digest — malformed wins), then whether its
-- format is one this peer runs, then whether the digest has that format's width.
data HashClass = HashZero | HashMalformed | HashUnrun | HashWrongWidth | HashOk
  deriving (Eq, Show)

classifyHash :: ByteString -> HashClass
classifyHash h
  | h == zeroHash = HashZero
  | otherwise = case varintDecode h of
      Left _ -> HashMalformed
      Right (_, digest) | BS.null digest -> HashMalformed
      Right (code, digest) -> case lookup code runFormats of
        Nothing -> HashUnrun
        Just width
          | BS.length digest /= width -> HashWrongWidth
          | otherwise -> HashOk
  where
    -- The formats this peer runs (§1.2's table): SHA-256 and SHA-384.
    runFormats = [(0 :: Integer, 32), (1, 48)]
    -- The format code is read by the codec's ONE varint decoder ('varintDecode'):
    -- §7.3 *One encoding* — "a decoder refuses any other [than the minimal
    -- encoding]. A varint of more than one byte whose final byte is 0x00, or of more
    -- than nine bytes, is malformed". A nine-byte minimal code decodes (a format this
    -- peer does not run); @80 00@ and a ten-byte code do not.
    -- BEFORE (until 2026-12-09): a private reader here accepted a non-minimal code
    -- (@80 00 ‖ digest@ read as format 0x00), so the EXECUTE's @capability@ under it
    -- passed member types and answered 403 at the lookup (oracle row
    -- format_agility.varint_format_code_one_encoding_at_three_sites).

-- | -41-B G7: a request's chain, collected from what the request CARRIES and from
-- nowhere else (§6.5: "a capability that is not carried and is named only by hash is
-- not presented"; §6.8: the store "admits it for no one"). Walked from the leaf, the
-- first failing link deciding (-41-C G11): past the depth bound @400@; a @parent@
-- under a format this peer does not run @400 unsupported_content_hash_format@ (G4);
-- one that does not decode, or that the request does not carry, @403@ (unreachable).
data Collected = CollectOk [Entity] | CollectTooDeep | CollectUnreachable | CollectUnrun

collectCarried :: Resolver -> Entity -> Collected
collectCarried carried = go (0 :: Int) []
  where
    go depth acc current
      | depth > 64 = CollectTooDeep
      | otherwise =
          let acc' = current : acc
           in case bytesField current "parent" of
                Nothing -> CollectOk (reverse acc')
                Just ph -> case classifyHash ph of
                  HashUnrun -> CollectUnrun
                  HashOk -> maybe CollectUnreachable (go (depth + 1) acc') (carried ph)
                  _ -> CollectUnreachable

-- | -41-B G4 at the chain step: every address inside the collected chain that the
-- walk resolves — each single-sig @granter@, each interior @grantee@ (the leaf's was
-- tested before collection), and EVERY @signers@ entry of a multi-granter, whatever
-- count the threshold has reached (DRAFT 7: §5.5's M4 loop stops early, so a test
-- made only where a signer is looked up would answer one root two ways by its place
-- in the list). A candidate signature's @signer@ is compared, not resolved, and is
-- never tested here.
chainHasUnrunAddress :: [Entity] -> Bool
chainHasUnrunAddress chain = any linkUnrun (zip [0 :: Int ..] chain)
  where
    unrun h = classifyHash h == HashUnrun
    linkUnrun (i, l) =
      maybe False unrun (bytesField l "granter")
        || (i > 0 && maybe False unrun (bytesField l "grantee"))
        || maybe False (any unrun . mgSigners) (multiGranterOfEntity l)

-- | §5.2 request verification → the verdict. The order, as `0.8.3.41` states it and
-- -41-B G4/G7 and -41-C G10/G11 settle it:
--
-- 1. the author: under a format this peer does not run → @400
--    unsupported_content_hash_format@, named (G4: §1.2 refuses an address "at the point
--    anything resolves it", never as a miss); not carried, or no signature by it over
--    the root verifies → 401. ANY verifying signature by the author suffices (D-5).
-- 2. the capability: under an unrun format → the named 400; not carried → 403.
-- 3. the leaf's @grantee@, BEFORE anything is resolved (G10, G11): absent, not
--    decoding or @ZERO_HASH@ → 401 @unresolvable_grantee@; under an unrun format → the
--    named 400; any other not well-formed (a wrong width) → 401; not the author → 403.
-- 4. the chain, collected ONCE over what the request carries (G7, 'collectCarried'),
--    then G11's @minted_under@ test over that collection (403).
-- 5. every address the collection reached, format-tested (G4, 'chainHasUnrunAddress').
-- 6. every other link test, then validity, revocation and the issuance record
--    ('verifyChain', over the same carried resolver), the last three emitted after scope.
--
-- BEFORE (until 2026-12-01): the chain was collected through the request's view,
-- @included@ ∪ the content store, and its depth was tested before the leaf's grantee.
-- So a caller's unsigned leaf with @parent@ = any P answered @400 chain_depth_exceeded@
-- exactly when this peer's store held a chain 64 or more deep under P (G7-b), and an
-- address under an unrun format was read as a miss (401 / 403) rather than named.
verifyRequest :: VCtx -> Envelope -> ReqVerdict
verifyRequest ctx env =
  let exec = envRoot env
      included = envIncluded env
      carried h = lookup h included
      authorH = bytesField exec "author"
   in case authorH of
        Just a | classifyHash a == HashUnrun -> ReqUnsupportedFormat
        _ -> case authorH >>= \a -> (,) a <$> includedGet env a of
          Nothing -> ReqAuthnFail
          Just (aH, author)
            -- core 0.8.4.14 -L, §5.2 step 2: "if not verifies_key_type(author.data.key_type):
            -- return INVALID(unsupported_key_type)", after the author resolves and before
            -- its signature is judged.
            -- core -C Am. 9 row 69: an author naming no key_type string verifies
            -- nothing, so the request has no verified signer: 401, never the named 400.
            -- PLANT P-69A: drop this arm -> Repin0815Spec "(KA4)" red.
            | not (namesKeyType author) -> ReqAuthnFail
            | not (verifiesKeyType author) -> ReqUnsupportedKeyType
            | not (signatureVerifies (entHash exec) aH author included) -> ReqAuthnFail
            -- From here on every refusal is the CHAIN step's, emitted after the
            -- author's deadline (core 0.8.4.13 §5.2 *The order*): an unrun format is
            -- 'ReqChainUnsupportedFormat', never the signature step's constructor.
            | otherwise -> case bytesField exec "capability" of
                Just c | classifyHash c == HashUnrun -> ReqChainUnsupportedFormat
                mc -> case mc >>= carried of
                  Nothing -> ReqAuthzDeny
                  Just capability -> case fmap classifyHash (bytesField capability "grantee") of
                    Nothing -> ReqUnresolvable
                    Just HashZero -> ReqUnresolvable
                    Just HashMalformed -> ReqUnresolvable
                    Just HashUnrun -> ReqChainUnsupportedFormat
                    Just HashWrongWidth -> ReqUnresolvable
                    Just HashOk
                      | bytesField capability "grantee" /= authorH -> ReqAuthzDeny
                      | otherwise -> case collectCarried carried capability of
                          CollectTooDeep -> ReqChainTooDeep
                          CollectUnrun -> ReqChainUnsupportedFormat
                          CollectUnreachable -> ReqAuthzDeny
                          CollectOk chain
                            -- -41-C G11: the minted_under test, over the collection,
                            -- precedes every other link test, G4's address format
                            -- tests included. (Until 2026-12-01 the format tests ran
                            -- first, so a chain failing both answered 400, not 403.)
                            -- -H H1: every collected entity is a token, tested with
                            -- the structural refusals and before every address test
                            -- and signature (403 capability_denied). K5: a null
                            -- minted_under is absent (§1.3), so it is not carried.
                            -- K-08r-1: the same structural predicate carries §5.5's
                            -- unmatchable path-scope pattern test, so it too precedes
                            -- the address format tests (403 before 400).
                            -- core 0.8.4.13 §5.2 *The order*: "Then the minted_under
                            -- test, over that collection; then every other link test,
                            -- in §5.5's passes": (1) structural over every link (the
                            -- type, M3, NEVER_MATCH — 403), (2) the format of every
                            -- address over every link (400), (3) root trust and (4)
                            -- link by link ('verifyChain').
                            | any carriesMintedUnder chain -> ReqAuthzDeny
                            | chainStructurallyInvalid (vcLocal ctx) chain -> ReqAuthzDeny
                            | chainHasUnrunAddress chain -> ReqChainUnsupportedFormat
                            | otherwise -> case verifyChain ctx (vcLocal ctx) carried included capability of
                                ChainUnresolvable -> ReqUnresolvable
                                ChainDenied -> ReqAuthzDeny
                                -- S-5's one order: chain, scope, validity, revocation.
                                -- Validity / revocation are DEFERRED past
                                -- check_permission, validity first.
                                ChainExpired -> ReqAllowRevoked "capability_expired"
                                ChainNotYetValid -> ReqAllowRevoked "capability_not_yet_valid"
                                ChainRevoked -> ReqAllowRevoked "capability_revoked"
                                ChainOk -> ReqAllow
                                -- §5.2 step 4b (0.8.3.34): the record, after
                                -- revocation, emitted after scope.
                                ChainNoRecord -> ReqAllowRevoked "capability_denied"
                                ChainStorageError -> ReqStorageError
                                ChainUnsupportedKeyType -> ReqChainUnsupportedKeyType

-- ── §1.4 PD-2: outbound sub-dispatch authorization ────────────────────────────

-- | Strip the §1.4 scheme and leading peer segment, answering the PEER-RELATIVE
-- path.
--
-- §1.4 admits three spellings of one address — @system/tree@,
-- @\/{peer}\/system\/tree@ and @entity:\/\/{peer}\/system\/tree@ — and §1.4's PD-2
-- block requires Dimension 1's handler pattern to be the target uri's
-- peer-relative path, because a grant names HANDLERS and a handler pattern never
-- carries a peer segment. Matching a grant against the absolute or schemed form
-- matches nothing, silently, which reads at the wire as an authority refusal.
--
-- The first segment is dropped ONLY when it is a peer_id. A peer-relative
-- @system\/protocol\/connect@ must not lose @system@ — the standing defect on
-- @smalltalk@ and @forth@, where an unconditional strip made every self-minted
-- grant unusable while the handshake stayed green.
peerRelativeOf :: Text -> Text
peerRelativeOf uri =
  let p = normalizeUri uri
   in if not ("/" `T.isPrefixOf` p)
        then p
        else case T.splitOn "/" p of
          ("" : s : rest) | isPeerId s -> T.intercalate "/" rest
          ("" : rest) -> T.intercalate "/" rest
          _ -> p

-- | Store key of a handler's OWN grant (§6.8:
-- @system\/capability\/grants\/{pattern}@), tolerant of the pattern arriving
-- absolute or peer-relative.
--
-- §6.6's tree walk answers an ABSOLUTE pattern because store keys are absolute,
-- while the grant path is built from the PEER-RELATIVE one. The two are one
-- segment apart and concatenating the wrong one yields a doubled peer segment
-- whose lookup misses — which fails closed as \"no handler grant\" and is
-- indistinguishable, at the wire, from a genuine authority refusal.
grantPathFor :: Text -> Text -> Text
grantPathFor localPeer pattern =
  let prefix = "/" <> localPeer <> "/"
      rel = if prefix `T.isPrefixOf` pattern then T.drop (T.length prefix) pattern else pattern
   in "/" <> localPeer <> "/system/capability/grants/" <> rel

-- | Verify a presented reentry credential against §1.4's clauses and, where they
-- all hold, answer the @peers@ scope Dimension 4 relaxes to. 'Nothing' relaxes
-- nothing.
--
-- Every clause is required and failing any relaxes nothing:
--
--   * the chain ROOT @granter@ resolves to the TARGET peer, and is NOT a
--     multi-signature root — a K-of-N root is a GROUP's authority and never
--     relaxes Dimension 4 ('verifyCapabilityChainRootedAt' refuses the quorum arm
--     in a foreign frame, which is where that rule lands);
--   * the LEAF @grantee@ is the local peer;
--   * the chain verifies: per-link signatures, linkage and the attenuation walk
--     (§5.5 / §5.6 — a delegated CHILD link with an unreadable grant fails
--     @grant_subset@ there, so it is not presented authority).
--
-- -I DRAFT 1 (amended 2026-11-17), I1 / §5: "relaxes Dimension 4 — and only
-- Dimension 4 — to the TARGET. What the credential covers is the target's to
-- decide, on arrival." and "The sender MUST NOT refuse a credential that passes them
-- on its own handlers, operations, peers or resources, its expiry, or its
-- revocation". So the relaxation is always @{include: [target]}@, and nothing about
-- the credential's OWN grants, its validity or its markers is read here.
-- SUPERSEDED (0.8.2.19's E1 coverage clause, here until 2026-11-19): the relaxation
-- was the credential's own @peers@ scope, an ill-typed credential grant relaxed
-- nothing, and an expired or revoked credential relaxed nothing — the sender refused
-- on what only the target can judge (§6 of -I: the unreadable-peers and
-- unreadable-constraints rows, the expired, revoked and non-covering rows).
--
-- The @nowMs@ and revocation arguments are kept for the callers' shape; neither
-- decides anything here any more (-K §3.2: the record check is the issuer's too, and
-- is relaxed with root trust on this arm).
targetMintedPeersRelaxation ::
  Text -> Text -> Word64 -> (ByteString -> Bool) -> Resolver -> [(ByteString, Entity)] -> Entity -> Maybe Scope
targetMintedPeersRelaxation localPeer targetPeer nowMs _revoked resolve included cred
  | presentedProvenance localPeer targetPeer nowMs resolve included cred = Just (Scope [targetPeer] [])
  | otherwise = Nothing

-- | -I's provenance test (§1.4 *The presented credential MUST be verified*, as -I
-- DRAFT 1 §5 replaces its list): "The capability chain verifies (§5.5); its ROOT is
-- a single-signature root whose granter resolves to the target peer's identity
-- (§3.6); and its leaf grantee resolves to the local peer's identity."
--
-- "Chain verifies" is the signature and attenuation walk ('verifyChain' against the
-- target's root, no record read — 'pureCtx'); its VALIDITY verdicts
-- ('ChainExpired', 'ChainNotYetValid') are the target's to judge on arrival and are
-- accepted here, as revocation is (no marker is read). Everything structural still
-- refuses: a broken signature or linkage, an unattenuated or unreadable child link,
-- unreadable delegation caveats, @minted_under@, a malformed temporal field, an
-- unresolvable grantee.
presentedProvenance :: Text -> Text -> Word64 -> Resolver -> [(ByteString, Entity)] -> Entity -> Bool
presentedProvenance localPeer targetPeer nowMs resolve included cred
  -- Nothing to relax — the default already covers this peer. Treating a
  -- self-targeted credential as a relaxation would make the exemption reachable
  -- with no foreign mint at all.
  | targetPeer == localPeer = False
  | otherwise =
      granteeIsLocal
        && verifyChain (pureCtx localPeer nowMs included) targetPeer resolve included cred
          `elem` [ChainOk, ChainExpired, ChainNotYetValid]
  where
    -- §7.4 peer_id_of (0.8.3.1).
    granteeIsLocal = case bytesField cred "grantee" of
      Just gh -> (resolve gh >>= peerIdOf) == Just localPeer
      Nothing -> False

-- | §1.4's PD-2 gate: @check_permission@ run before a locally-originated
-- sub-dispatch LEAVES the peer, with all four dimensions applied.
--
-- ONE GATE AND ONE EXEMPTION, in §1.4's own words:
--
--   * the EXECUTING HANDLER'S GRANT decides all four dimensions (§6.8), evaluated
--     in the LOCAL frame, with Dimension 1's pattern the target uri's
--     PEER-RELATIVE path;
--   * a capability MINTED BY THE TARGET PEER naming this peer as @grantee@, whose
--     chain verifies, relaxes Dimension 4 (@peers@) AND ONLY DIMENSION 4, to the
--     target (-I DRAFT 1 I1; it was "to the peers that capability covers" until
--     2026-11-19). What the credential covers, and whether it is still valid or
--     revoked, is the target's to decide on arrival.
--
-- /"The target answers WHERE; the handler's grant answers WHAT."/ A credential is
-- NOT a grant: with no handler grant there is nothing to supply Dimensions 1-3, so
-- the sub-dispatch is refused however good the credential is. That is the COMPOSE,
-- and the BYPASS it is distinguished from is a peer that treats the credential as
-- a standalone authorizer and steers past its own grant — §6.8's confused-deputy
-- substitution. Both obvious vectors agree under either reading (sources agree ->
-- allow, no source -> refuse), so the only input that separates them is a VALID
-- credential presented to a handler whose own grant does NOT cover the request,
-- which MUST refuse.
--
-- A credential failing any verification clause relaxes NOTHING and the handler
-- grant gates unrelaxed — it does not turn the verdict into an error.
--
-- @targetPeer@ is supplied by the caller rather than derived here: on the §6.11
-- reentry seam the uri may be PEER-RELATIVE and the destination is the
-- connection's remote, so @extractPeer uri local@ would answer the LOCAL peer and
-- Dimension 4 would pass vacuously on the default @{include: [local]}@ — the
-- exemption would then never be exercised and a bypass would read as a compose.
--
-- @Nothing@ for the credential is the ambient arm: Dimension 4 is decided by the
-- handler's grant alone.
checkOutboundSubDispatch ::
  Text ->             -- local peer
  Text ->             -- target peer
  Text ->             -- handler pattern (PEER-RELATIVE)
  Text ->             -- operation
  Word64 ->           -- now_ms
  (ByteString -> Bool) -> -- revocation membership
  Resolver ->
  [(ByteString, Entity)] -> -- merged bundle (§7a.2a)
  Entity ->           -- the handler's OWN grant
  Value ->            -- resource
  Maybe Entity ->     -- presented reentry credential, or Nothing for the ambient arm
  Bool
checkOutboundSubDispatch localPeer targetPeer handlerPattern operation nowMs revoked resolve included handlerGrant resource mcred =
  any grantOk (grantsOfToken handlerGrant)
  where
    -- The target goes in AS SPELLED: every Dimension-4 match tests it with
    -- is_canonical_peer_id inside 'peersMatch' (0.8.3.21), so a non-canonical
    -- spelling satisfies no grant. The relaxation's root-at-target test compares it
    -- to a DERIVED id, so it relaxes nothing either.
    -- Computed FIRST and consulted LAST, so no credential can stand in for 1-3.
    relaxTo = mcred >>= targetMintedPeersRelaxation localPeer targetPeer nowMs revoked resolve included
    grantOk g =
      grWellTyped g -- R2: an ill-typed scope in any dimension satisfies nothing
        && matchesScope localPeer handlerPattern (grHandlers g) PathScope
        && matchesScope localPeer operation (grOperations g) IdScope
        && checkResourceScope localPeer localPeer resource (grResources g)
        -- Dimension 4. §5.2's default for an absent `peers` scope is
        -- {include: [local_peer_id]}, so a foreign target fails unless this grant
        -- names it or a target-minted credential relaxes it.
        --
        -- Every `peers` matcher runs the same three §5.2 steps (0.8.3.21) — the
        -- grant's own scope AND the credential's relaxation alike. A null
        -- relaxation relaxes nothing; an unreadable one relaxes nothing either.
        && ( peersMatch localPeer targetPeer (fromMaybe (Scope [localPeer] []) (grPeers g))
               || maybe False (peersMatch localPeer targetPeer) relaxTo
           )

-- ── post-0.8.3.25 S-8: one validity predicate, on the verifier's clock ─────────

-- | @S@, this verifier's declared skew (S-5 / S-8): 30 s, the RECOMMENDED value.
skewS :: Word64
skewS = 30000

-- | @S_MAX@, the protocol constant @S@ is bounded by (S-5): 300 s.
skewSMax :: Word64
skewSMax = 300000

-- | @R@, the discard record (S-5, rev 5): the highest @end + S_MAX@ of anything the
-- peer has actually discarded, durable and never decreasing, its first value the
-- implementation's build time. R rises only when state is discarded; M1 discards
-- nothing (no marker, peer revocation, record or floor is ever removed), so R stays at its
-- initial value for the life of the peer: this constant, 2026-10-08T00:00:00Z.
discardRecordR :: Word64
discardRecordR = 1791417600000

-- | What §5.5's validity predicate (S-8) says of a capability or link at @F@.
data Validity = Valid | NotYetValid | Expired | Unrepresentable
  deriving (Eq, Show)

-- | §5.5 *Validity*'s ONE predicate, its four tests in its order (core 0.8.4.11:
-- "every link, the root included, is decided by four tests in this order [MUST]"):
-- the @created_at@ test ('notFutureDated': later than @F + S@ is not yet valid,
-- whatever @not_before@); an EMPTY interval (@start ≥ end@, e.g. @ttl_ms: 0@), valid at
-- no instant, expired; below @start − S@ not yet valid (judged on @F@); at or past
-- @end + S@ expired (judged on @max(F, R)@). @start = not_before@ if present else
-- @created_at@, @end = expires_at@ (absent: no end). CAP-6a before all four: a present
-- but non-uint temporal field is malformed, never absent.
--
-- Every judge of a link calls this: the request path ('verifyChain', every link) and
-- the stored-authority walker ('EntityCore.Peer.storedAuthorityLive', every link it
-- walks, the entry itself and the root included).
-- BEFORE (until 2026-12-08, K-08l-1): the created_at test was not here — the request
-- path added it for delegated links only, and the stored walker never read it.
validityAt :: Word64 -> Entity -> Validity
validityAt f e
  | not (temporalFieldsRepresentable e) = Unrepresentable
  | not (notFutureDated f e) = NotYetValid
  | emptyInterval = Expired
  | notYet = NotYetValid
  | expired = Expired
  | otherwise = Valid
  where
    start = case uintField e "not_before" of
      Just nb -> Just nb
      Nothing -> uintField e "created_at"
    end = uintField e "expires_at"
    emptyInterval = case (start, end) of
      (Just s, Just en) -> s >= en
      _ -> False
    -- F < start − S, written without underflow.
    notYet = maybe False (\s -> s > skewS && f < s - skewS) start
    -- max(F, R) ≥ end + S, written without overflow.
    expired = case end of
      Just en -> let m = max f discardRecordR in m >= en && m - en >= skewS
      Nothing -> False
