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
  , Resolver
  , verifyRequest
  , checkPermission
  , checkPermissionDeclaring
  , constraintsDeclared
    -- * §1.5 one form per key_type (0.8.3.21) — the @peers@ dimension and paths
  , isCanonicalPeerIdT
  , peersScopeReadable
  , peersMatch
  , nonCanonicalPeerSegment
  , validateAbsolutePath
    -- * §5.2 effective targets + §6.3 handler-level path check
  , effectiveTargets
  , checkPathPermission
    -- * §6.8 default self-grant + §6.3 serve bound (0.8.2.3 / 0.8.3.2)
  , defaultSelfGrant
  , serveBoundOf
    -- * §6.3 check_caller_path — §6.8 row 1 (0.8.3.1 / 0.8.3.2)
  , checkCallerPath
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
    -- * the verdict context (post-0.8.3.25 S-7 markers / S-9 keys)
  , VCtx (..)
  , Rev (..)
  , noRev
  , KeyRevoked
  , noKeyRevoked
  , pureCtx
    -- * §5.1 / §6.2 revocation (post-0.8.3.25 S-7: every link)
  , isRevoked
  , isRevokedK
  , chainExpiryOf
  , revocationMarkerPath
  , peerRevocationPath
  , peerDenyPath
  , inPeerRevocationSubtree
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
  , matchesPattern
  , ScopeKind (..)
  , matchesIdPattern
  , startsWith
  , isPeerId
  , parsePeerIdKt
  , extractPeer
  , firstSegment
  , findSignature
    -- * §5.6 temporal ceiling (CAP-5 / CAP-6) + §6.2 CAP-6a ingest
  , addTtl
  , minDefined
  , temporalFieldsRepresentable
    -- * post-0.8.3.25 rev 3 S-13: delegation_caveats fail closed
  , delegationCaveatsReadable
    -- * post-0.8.3.25 S-8: one validity predicate, with skew
  , Validity (..)
  , validityAt
  , skewS
  , skewSMax
  , discardRecordR
  ) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Maybe (fromMaybe, isJust, mapMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Word (Word64)

import qualified EntityCore.Codec.CBOR as CBOR
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (peerIdOf, verifySignature)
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
-- (@capability_expired@ / @capability_not_yet_valid@, else @capability_revoked@ /
-- @peer_revoked@) only AFTER @check_permission@, because S-5's one order is chain,
-- scope, validity, revocation: out of scope AND expired is @capability_denied@.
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
-- @check_path_permission@ (the listing filter, §6.3) never consults @peers@ — a
-- grant with an unreadable @peers@ used to admit listing entries there.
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
canonicalize :: Text -> Text -> Text
canonicalize localPeer path
  | "./" `T.isPrefixOf` path || "../" `T.isPrefixOf` path = neverMatch
  | "*/" `T.isPrefixOf` path = neverMatch
  | "/" `T.isPrefixOf` path = path
  | otherwise = "/" <> localPeer <> "/" <> path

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

extractPeer :: Text -> Text -> Text
extractPeer localPeer uri =
  let first = firstSegment (normalizeUri uri)
   in if isPeerId first then first else localPeer

-- | §PR-8 frame discipline: the GRANT's resource patterns (@s.incl@/@s.excl@)
-- canonicalize against the GRANTER's peer_id (@granterPeer@), NOT the verifier's.
-- The request TARGET and caller-supplied EXCLUDE stay on the local frame (§5.4).
checkResourceScope :: Text -> Text -> Value -> Scope -> Bool
checkResourceScope localPeer granterPeer resource s =
  let targets = maybe [] textList (mapGet resource "targets")
      callerExcl = maybe [] textList (mapGet resource "exclude")
      coveredLocal pats v = any (\p -> matchesPattern v (canonicalize localPeer p)) pats
      coveredGrant pats v = any (\p -> matchesPattern v (canonicalize granterPeer p)) pats
   in not (null targets)
        -- An unmatchable GRANT exclude excludes everything (0.8.2.21). FIRST, before
        -- any target: the coverage test below is correct in isolation and is simply
        -- never reached on a sentinel, because matchesPattern answers False.
        && not (excludeIsUnmatchable granterPeer (scExcl s))
        && all
          ( \tgt ->
              let ct = canonicalize localPeer tgt
               in if coveredLocal callerExcl ct
                    then True
                    else
                      coveredGrant (scIncl s) ct
                        && not (coveredGrant (scExcl s) ct)
          )
          targets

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
validateAbsolutePath :: Text -> Bool
validateAbsolutePath path =
  "/" `T.isPrefixOf` path
    && isPeerId (firstSegment path)
    && not (nonCanonicalPeerSegment path)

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
   in if any grantOk (grantsOfToken token) then Allow else Deny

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
            -- The caller-exclude arm is fail-OPEN on an unmatchable pattern (§5.4's
            -- table rules it separately from the grant arm): 'canonicalize' answers
            -- 'neverMatch' and 'matchesPattern' then answers False, so the target
            -- simply survives. That asymmetry is 0.8.2.21's whole point and it is
            -- INHERITED from the primitives here rather than restated.
            dropped t =
              let ct = canonicalize localPeer t
               in any (\x -> matchesPattern ct (canonicalize localPeer x)) callerExcl
         in (filter (not . dropped) targets, True)
    _ -> ([], False)

-- | §6.3's handler-level path check.
--
-- IT IS NOT A SECONDARY CHECK (§5.2, 0.8.2.20). It is the enforcement wherever the
-- subject is derived after dispatch, and the dispatch-level check can be made
-- VACUOUS by caller-controlled input: a caller who excludes the one target its
-- capability does not cover removes that target from 'checkPermission''s view
-- entirely, and a handler that then acts on it has authorized nothing.
--
-- THREE DIMENSIONS, NOT FOUR. @peers@ is not consulted here — the path is local by
-- construction at this point (§1.4's inbound rule refuses a foreign namespace at
-- §6.5 step 3, before any handler runs), and §6.3's signature names only
-- @handlers@, @operations@ and @resources@.
--
-- THE FRAME IS @local_peer_id@, NOT THE GRANTER, AND THAT IS THE SPEC'S OWN
-- SIGNATURE RATHER THAN A CHOICE. §6.3's block reads
-- @matches_scope(canonical_path, grant.resources, "path-scope", local_peer_id)@ —
-- there is no granter parameter to pass. §5.5a governs chain ATTENUATION, where
-- the subject is a pattern compared against a parent's pattern; this call site
-- compares a CONCRETE local path the handler is about to touch.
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
checkPathPermission localPeer operation path token handlerPattern =
  let cp = canonicalize localPeer path
      grantOk g =
        grWellTyped g -- R2: an ill-typed scope in any dimension satisfies nothing
          -- S-13 rev 4: at L2 the target handler is the tree handler, which is
          -- built in and declares no constraint keys, so any key skips the entry.
          && constraintsDeclared [] g
          && matchesScope localPeer handlerPattern (grHandlers g) PathScope
          && matchesScope localPeer operation (grOperations g) IdScope
          && matchesScope localPeer cp (grResources g) PathScope
   in -- R-n (0.8.3.17): "if authority is null or not decodable as a capability:
      -- return DENY". A null authority carries no grants; an entity that is not a
      -- capability token DENIES even if it carries a `grants` array (until
      -- 2026-10-01 'grantsOfToken' read any entity's `grants`, type unchecked).
      entType token == "system/capability/token" && any grantOk (grantsOfToken token)

-- ── §6.8 default self-grant + §6.3 serve bound ────────────────────────────────

-- | §6.8's pinned DEFAULT SELF-GRANT (normative since ENTITY-CORE-PROTOCOL
-- 0.8.2.3), the grant a handler takes when its manifest declares neither
-- @requested_scope@ nor @internal_scope@:
--
-- @
-- grant_scope = manifest.data.requested_scope
--            or manifest.data.internal_scope
--            or [ { handlers:   {include: ["*"]}
--                 , operations: {include: ["*"]}
--                 , resources:  {include: ["/*/*"]}
--                 ; peers: OMITTED — defaults to {include: [local_peer_id]} (§3.6)
--                 } ]
-- @
--
-- /"…an implementation that reads @[]@ literally produces handlers that cannot
-- function."/ @resources@ spans every namespace of the LOCAL store; @peers@ is what
-- keeps it local, and it is deliberately ABSENT (§3.6 default), not @["*"]@. This
-- peer bound @[]@ for every bootstrap handler and defaulted @register@ to @[]@
-- until 2026-10-01 — harmless while nothing read the grant as a ceiling, and wrong
-- by the text throughout. Under 0.8.3.2 the own grant IS the serve bound of every
-- handler without @max_scope@, so @[]@ on @system/tree@ refuses every row-1 access.
defaultSelfGrant :: [Value]
defaultSelfGrant =
  [ VMap
      [ (VText "handlers", VMap [(VText "include", VArray [VText "*"])])
      , (VText "operations", VMap [(VText "include", VArray [VText "*"])])
      , (VText "resources", VMap [(VText "include", VArray [VText "/*/*"])])
      ]
  ]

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
checkCallerPath localPeer operation path principal mceiling handlerPattern =
  checkPathPermission localPeer operation path principal handlerPattern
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
  , mgAudience :: Maybe Value
    -- ^ rev 6: the @system/hash@ of the one peer's @system/peer@ at which the root is
    -- valid, a member of @signers@ (kept raw, so a revision-5 text form is SEEN and
    -- refused rather than read as absent)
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
     in Just (MultiGranter signers threshold (mapGet g "audience"))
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

-- | All @system/signature@ entities in the included set whose @target@ == the given
-- hash (the cap's content_hash, for M4).
signaturesTargeting :: ByteString -> [(ByteString, Entity)] -> [Entity]
signaturesTargeting target included =
  [ e
  | (_, e) <- included
  , entType e == "system/signature"
  , case bytesField e "target" of Just t -> t == target; Nothing -> False
  ]

-- | Post-0.8.3.25 S-9: is the key whose @system/peer@ content hash this is revoked
-- HERE — by its own signed revocation (bound in @system/peer/revocations/@, or
-- carried in THIS request's @included@ — request-scoped, rev 11 analysis) or by a
-- deny entry? The date is the @created_at@ of the link or
-- statement being judged, against a deny entry's @before@; 'Nothing' (an undated
-- request) is caught only by a revocation or a deny entry WITHOUT @before@.
type KeyRevoked = ByteString -> Maybe Word64 -> Bool

noKeyRevoked :: KeyRevoked
noKeyRevoked _ _ = False

-- | The revocation state a verdict reads (S-7 markers on every link, S-9 keys).
data Rev = Rev
  { rvMarked :: ByteString -> Bool
  , rvKey :: KeyRevoked
  }

noRev :: Rev
noRev = Rev (const False) noKeyRevoked

-- | What a chain verdict is judged against: the local peer (its peer-id and the
-- content hash of its own @system/peer@ — rev 6 M6 compares a multi-granter root's
-- @audience@ with that hash), the validity clock @F@, and the revocation state.
--
-- (M1 round, revision 11 analysis: the held-group predicate and the rev-6 audience
-- SWITCH are gone. Revision 6's audience is the only behaviour.)
data VCtx = VCtx
  { vcLocal :: Text
  , vcLocalHash :: ByteString
  , vcNow :: Word64
  , vcRev :: Rev
  }

-- | A context for callers that hold no tree state (unit tests, the old pure API):
-- no revocations, and the local hash found among the resolvable @system/peer@
-- entities of the bundle.
pureCtx :: Text -> Word64 -> [(ByteString, Entity)] -> VCtx
pureCtx localPeer nowMs included =
  VCtx localPeer localH nowMs noRev
  where
    localH = case [h | (h, e) <- included, entType e == "system/peer", peerIdOf e == Just localPeer] of
      (h : _) -> h
      [] -> BS.empty

-- | §3.6 M3 structure of a multi-signature root — root-only; a real quorum
-- (n ≥ 2); a usable threshold (2 ≤ threshold ≤ n); distinct signers; and (rev 6)
-- an @audience@ that is a @system/hash@ and a member of @signers@ — REQUIRED.
-- Revision 5 typed it @system/peer-id@: a text audience is not this type and is
-- refused, not read.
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
        && maybe False (`elem` signers) (audienceOf mg)

-- | A multi-granter's @audience@ when it is a @system/hash@ (bytes).
audienceOf :: MultiGranter -> Maybe ByteString
audienceOf mg = case mgAudience mg of
  Just (VBytes b) -> Just b
  _ -> Nothing

-- | §5.5 M4: the DISTINCT constituent signers holding a verifying signature over
-- the cap's content hash, found in @included@ — the envelope's own bundle (rev 6:
-- "the signatures counted are the ones §5.5 M4 verified for this request, located
-- ... in included"; a count over already-bound signatures refuses a valid root on
-- its first use). A duplicate signature from one signer counts once.
verifiedSigners :: Resolver -> [(ByteString, Entity)] -> Entity -> MultiGranter -> [ByteString]
verifiedSigners resolve included cap mg =
  let sigs = signaturesTargeting (entHash cap) included
   in foldl
        ( \acc s ->
            if s `elem` acc
              then acc
              else case resolve s of
                Nothing -> acc
                Just signerPeer ->
                  let signed =
                        any
                          ( \sgn ->
                              (case bytesField sgn "signer" of Just sg -> sg == s; Nothing -> False)
                                && verifySignature sgn signerPeer
                          )
                          sigs
                   in if signed then acc ++ [s] else acc
        )
        []
        (mgSigners mg)

-- | One reading of a multi-granter root at the local peer (rev 6, as the revision-11
-- analysis keeps it: the audience and S-9's count, no withdrawals).
data RootEval = RootEval
  { reStruct :: Bool -- ^ M3 + a well-formed audience in signers
  , reLocal :: Bool -- ^ rev 6 M6: audience IS the local peer's system/peer hash
  , reLocalSigned :: Bool -- ^ landed M6: the local peer signed
  , reVerified :: [ByteString] -- ^ M4: verified signers, from included
  , reLive :: [ByteString] -- ^ verified, and their keys not revoked (S-9)
  , reThreshold :: Word64
  }

evalMultiRoot :: VCtx -> Resolver -> [(ByteString, Entity)] -> Entity -> MultiGranter -> RootEval
evalMultiRoot ctx resolve included cap mg =
  let verified = verifiedSigners resolve included cap mg
      created = Just (fromMaybe 0 (uintField cap "created_at"))
      live = [s | s <- verified, not (rvKey (vcRev ctx) s created)]
   in RootEval
        { reStruct = multiSigStructureOk cap mg
        , reLocal = audienceOf mg == Just (vcLocalHash ctx) && not (BS.null (vcLocalHash ctx))
        , reLocalSigned = vcLocalHash ctx `elem` verified
        , reVerified = verified
        , reLive = live
        , reThreshold = mgThreshold mg
        }

-- | The root is THIS peer's and was issued: structure, audience local, the local
-- peer signed, and @threshold@ verified signatures (M3, M4, M6).
reIssuedHere :: RootEval -> Bool
reIssuedHere re =
  reStruct re && reLocal re && reLocalSigned re && fromIntegral (length (reVerified re)) >= reThreshold re

-- | M6 + S-9's count: issued here AND still @threshold@ signatures whose keys are
-- not revoked. A root whose verified count is met but whose LIVE count is not is
-- revoked (@capability_revoked@), not denied.
reValidHere :: RootEval -> Bool
reValidHere re = reIssuedHere re && fromIntegral (length (reLive re)) >= reThreshold re

-- ── §5.5 / §5.6 chain verification + attenuation ───────────────────────────────

findSignature :: ByteString -> [(ByteString, Entity)] -> Maybe Entity
findSignature target included =
  let match (_, e) =
        entType e == "system/signature"
          && (case bytesField e "target" of Just t -> t == target; Nothing -> False)
   in lookupBy match included
  where
    lookupBy p = foldr (\x acc -> if p x then Just (snd x) else acc) Nothing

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
      -- Post-0.8.3.25 S-8 rev 5: a child's expires_at later than its parent's is
      -- refused (two fields, compared exactly). "Outside [the max_delegation_ttl]
      -- caveat, a link with no expires_at under a parent that has one is accepted:
      -- an absent field is not a later value, and the link is dead when its parent
      -- is, because every link is checked." Until rev 5 that pair was refused here.
      ttlOk = case (uintField parent "expires_at", uintField child "expires_at") of
        (Just _, Nothing) -> True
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

-- | Post-0.8.3.25 S-8 (§5.7 delegation edit): "a link is refused when its
-- @created_at@ is later than @F + S@" — a delegator cannot future-date a link to
-- stretch a lifetime measured from it. Applied to every delegated link (one with a
-- parent); a root's start is S-8's validity predicate's business. A @created_at@
-- that is absent is not a later value. "The comparison with the parent's
-- @created_at@ is not made" — nothing here or in 'isAttenuated' reads the parent's.
-- Since the M1 round (G-2, B6) a failure is the VALIDITY step's not-yet-valid, 403
-- capability_not_yet_valid (read in 'verifyChain'), not a chain-step Deny.
notFutureDated :: Word64 -> Entity -> Bool
notFutureDated f link = case uintField link "created_at" of
  Just cr -> cr <= f + skewS
  Nothing -> True

-- | §5.7 delegation caveats — parent's caveats constrain its direct child. @f@ is
-- the validity clock: under @max_delegation_ttl@, S-8 measures @child_ttl@ from
-- @min(created_at, F + S)@, so an absent @created_at@ is measured from @F + S@ (it
-- used to be accepted unbounded), and a link with no @expires_at@ is refused.
checkDelegationCaveats :: Word64 -> Entity -> Entity -> Int -> Bool
checkDelegationCaveats f parent child depth =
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
                      Just ex ->
                        let start = maybe (f + skewS) (min (f + skewS)) (uintField child "created_at")
                         in ex <= start || ex - start <= maxttl
                      Nothing -> False
                    _ -> True
               in depthOk && ttlOk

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

-- | §4.10(b) structural-bound pre-check: True if the authority chain rooted at
-- the capability exceeds the max depth (64). Walks parent pointers without
-- verifying signatures — depth is a purely structural property, gated BEFORE the
-- per-link authz walk so an over-deep chain is reported as 400 chain_depth_exceeded
-- (structural excess), distinct from a 403 capability_denied authz failure (arch
-- ruling, v7.75 §4.10(b)). An unreachable parent is NOT a depth problem — it
-- returns False here and is left for 'verifyCapabilityChain' to deny (403).
chainExceedsDepth :: Resolver -> Entity -> Bool
chainExceedsDepth resolve = go (0 :: Int)
  where
    go depth current
      | depth > 64 = True
      | otherwise = case bytesField current "parent" of
          Nothing -> False -- root reached within bound
          Just ph -> case resolve ph of
            Just parent -> go (depth + 1) parent
            Nothing -> False -- unreachable — not a depth problem

-- | §5.5 chain verification, the old pure shape: Allow/Deny, with the §5.5
-- unresolvable-grantee carve-out signalled by the 'Bool' (True = 401 carve-out).
-- No revocation state ('pureCtx'); every refusal reads Deny.
--
-- The root must be LOCALLY rooted: a single-signature root whose @granter@
-- resolves to this peer, or a §3.6 quorum root whose @audience@ is this peer and
-- which this peer signed (rev 6 M6).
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
-- then its revocation (S-7 markers on every link, S-9 keys, the multi-granter
-- count) — so 'ChainRevoked' means "valid in every other respect".
data ChainVerdict
  = ChainOk
  | ChainUnresolvable
  | ChainDenied
  | ChainExpired
  | ChainNotYetValid
  | ChainRevoked
  deriving (Eq, Show)

verifyChain :: VCtx -> Text -> Resolver -> [(ByteString, Entity)] -> Entity -> ChainVerdict
verifyChain ctx rootPeer resolve included capability =
  case collectChain resolve capability of
    Left _ -> ChainDenied
    Right chain ->
      let localPeer = vcLocal ctx
          root = last chain
          rootEval = case multiGranterOfEntity root of
            Just mg | rootPeer == localPeer -> Just (evalMultiRoot ctx resolve included root mg)
            _ -> Nothing
          -- Root authority. A multi-signature root (§1.4 0.8.2.19: only ever valid
          -- in the LOCAL frame) must be issued here (M3, audience local, local
          -- signed, threshold verified); a single-sig root must root at rootPeer.
          rootOk = case multiGranterOfEntity root of
            Just _ -> maybe False reIssuedHere rootEval
            Nothing -> case bytesField root "granter" of
              -- §7.4 peer_id_of: a root whose system/peer has no peer_id (an
              -- unsupported key_type) is unresolvable, and a root check denies.
              Just gh -> (resolve gh >>= peerIdOf) == Just rootPeer
              Nothing -> False
          n = length chain
          -- Per link: (grantee unresolvable, structurally sound).
          step i current
            -- §3.6 M3 multi-sig is ROOT-ONLY and fully read by 'evalMultiRoot'; its
            -- grantee must resolve, as any root's must (a Deny, not the carve-out).
            | isMultiSig current =
                (False, i == n - 1 && maybe False (const True) (bytesField current "grantee" >>= resolve))
            | otherwise =
                let sigOk = case bytesField current "granter" of
                      Just gh -> case (findSignature (entHash current) included, resolve gh) of
                        (Just sgn, Just granter) ->
                          let signerOk = case bytesField sgn "signer" of Just s -> s == gh; Nothing -> False
                           in signerOk && verifySignature sgn granter
                        _ -> False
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
                                    && checkDelegationCaveats (vcNow ctx) parent current i
                                _ -> False
                      | otherwise = True
                    -- S-13 (rev 3): a restriction this peer cannot read denies — on
                    -- every link, including the presented one, which has no child.
                    caveatsOk = delegationCaveatsReadable current
                 in (granteeUnres, sigOk && caveatsOk && linkOk)
          results = zipWith step [0 ..] chain
          -- S-8: the one validity predicate on every link, leaf first. CAP-6a: a
          -- present but unrepresentable temporal field is malformed — a Deny.
          -- G-2 (rev 7, built in the M1 round): a DELEGATED link future-dated past
          -- F + S is the predicate's not-yet-valid arm applied to @created_at@ —
          -- 403 capability_not_yet_valid at the validity step, after scope. It was
          -- a chain-step Deny (capability_denied) here until this round.
          validity =
            [ case validityAt (vcNow ctx) l of
                Valid
                  | isJust (bytesField l "parent")
                  , not (notFutureDated (vcNow ctx) l) ->
                      NotYetValid
                v -> v
            | l <- chain
            ]
          firstInvalid = case filter (/= Valid) validity of
            (x : _) -> Just x
            [] -> Nothing
          revoked =
            isRevokedK (rvMarked (vcRev ctx)) (rvKey (vcRev ctx)) resolve capability
              || maybe False (not . reValidHere) rootEval
       in if not rootOk
            then ChainDenied
            else
              if any fst results
                then ChainUnresolvable -- §5.5: the 401 carve-out takes precedence
                else
                  if not (all snd results)
                    then ChainDenied
                    else case firstInvalid of
                      Just Unrepresentable -> ChainDenied
                      Just Expired -> ChainExpired
                      Just NotYetValid -> ChainNotYetValid
                      _ -> if revoked then ChainRevoked else ChainOk

-- | §5.1 @is_revoked@ as post-0.8.3.25 rev 3 S-7 restates it (caller supplies the
-- membership predicate over @system/capability/revocations/{hash_hex}@): a chain is
-- revoked if ANY link carries a marker, not only the presented token and the root
-- (which is all this checked until K-23 measured it red). A link that does not
-- resolve is revoked (fail closed), and so is a cycle. Markers are the sole
-- authority — a capability's own storage path is never read.
isRevoked :: (ByteString -> Bool) -> Resolver -> Entity -> Bool
isRevoked revoked = isRevokedK revoked noKeyRevoked

-- | 'isRevoked' with S-9's @any_key_revoked@: a single-signature link whose
-- @granter@ or @grantee@ key is revoked here (a deny entry with @before@ judged
-- against the link's @created_at@; an undated link counts as at or before it).
-- A multi-granter root's constituents are NOT a link's keys: a revoked one only
-- stops counting toward @threshold@ ('evalMultiRoot'); its grantee is.
isRevokedK :: (ByteString -> Bool) -> KeyRevoked -> Resolver -> Entity -> Bool
isRevokedK revoked keyRevoked resolve = go []
  where
    go visited current
      | h `elem` visited = True -- cycle (defensive)
      | revoked h = True
      | anyKeyRevoked current = True
      | otherwise = case bytesField current "parent" of
          Nothing -> False -- root reached, none revoked
          Just ph -> maybe True (go (h : visited)) (resolve ph) -- unresolvable link
      where
        h = entHash current
    anyKeyRevoked l =
      let at = Just (fromMaybe 0 (uintField l "created_at"))
          keys = [g | not (isMultiSig l), Just g <- [bytesField l "granter"]] ++ [g | Just g <- [bytesField l "grantee"]]
       in any (`keyRevoked` at) keys

-- | The earliest @expires_at@ on whatever of a token's chain resolves here — a
-- marker's @expires_at@ (S-7 rev 5, B4 of the M1 round): absent when nothing on the
-- resolved chain has one, or when the target does not resolve at all (permanent).
chainExpiryOf :: Resolver -> Entity -> Maybe Word64
chainExpiryOf resolve = go (0 :: Int) []
  where
    go d acc cur
      | d > 64 = minDefined acc
      | otherwise =
          let acc' = uintField cur "expires_at" : acc
           in case bytesField cur "parent" >>= resolve of
                Just p -> go (d + 1) acc' p
                Nothing -> minDefined acc'

-- | The marker path of a revoked capability hash (§6.2).
revocationMarkerPath :: Text -> ByteString -> Text
revocationMarkerPath localPeer h = revocationsBase localPeer <> "/" <> hexOf h

-- | Where a key's own signed revocation is bound (S-9):
-- @system/peer/revocations/{hex(peer)}@.
peerRevocationPath :: Text -> ByteString -> Text
peerRevocationPath localPeer h = peerRevocationsBase localPeer <> "/" <> hexOf h

-- | Where the operator's deny entry for a key lives (S-9): @system/peer/deny/{hex(peer)}@.
peerDenyPath :: Text -> ByteString -> Text
peerDenyPath localPeer h = "/" <> localPeer <> "/system/peer/deny/" <> hexOf h

-- | Whether a canonical path lies in S-9's @system/peer/revocations/@ — the subtree
-- itself or anything below it, NOT a sibling that merely shares the prefix
-- (@…/revocationsX@). A @tree:put@ there is an ordinary authorized write, with
-- verify-before-bind (B3 of the M1 round): the entity is a revocation signed by the
-- key it names, at that key's path. Nothing about the subtree is grow-only any more
-- (D6: the reservation is withdrawn).
inPeerRevocationSubtree :: Text -> Text -> Bool
inPeerRevocationSubtree localPeer = inSubtree (peerRevocationsBase localPeer)

inSubtree :: Text -> Text -> Bool
inSubtree base path = path == base || (base <> "/") `T.isPrefixOf` path

revocationsBase :: Text -> Text
revocationsBase localPeer = "/" <> localPeer <> "/system/capability/revocations"

peerRevocationsBase :: Text -> Text
peerRevocationsBase localPeer = "/" <> localPeer <> "/system/peer/revocations"

-- | A well-formed @system/hash@ (§1.2): a format code this peer knows and a digest of
-- exactly that format's length, not all zero. (B5: "401 unresolvable_grantee remains
-- for a grantee that is absent, zero or not a well-formed hash".)
wellFormedHash :: ByteString -> Bool
wellFormedHash h = case BS.uncons h of
  Just (0x00, d) -> BS.length d == 32 && not (BS.all (== 0) h)
  Just (0x01, d) -> BS.length d == 48 && not (BS.all (== 0) h)
  _ -> False

-- | §5.2 request verification → the verdict, in post-0.8.3.25 S-5's pinned order:
-- signature (401) → chain (403) → scope (@check_permission@, run by the dispatcher)
-- → validity (403) → revocation of every link and key (403). An EXPIRED,
-- NOT-YET-VALID or REVOKED capability whose chain holds is 'ReqAllowRevoked'
-- carrying its code (validity first), which the dispatcher answers only after scope —
-- an out-of-scope AND expired (or revoked) capability is @capability_denied@.
--
-- B5 (S-5 rev 8, kept by the revision-11 analysis): at the chain step the LEAF's
-- @grantee@ is matched with the request's @author@ BY HASH before anything is
-- resolved — a well-formed grantee that is not the author is 403
-- @capability_denied@; 401 @unresolvable_grantee@ only for an absent, zero or
-- malformed grantee (or the author's own that does not resolve, which the
-- authentication step above has already refused).
--
-- D2: there is no case (b). A @revoke@ is a request like any other.
verifyRequest :: VCtx -> Resolver -> Envelope -> ReqVerdict
verifyRequest ctx resolve env =
  let exec = envRoot env
      included = envIncluded env
   in -- 2. signature / author — authentication class (→ 401).
      case findSignature (entHash exec) included of
        Nothing -> ReqAuthnFail
        Just sgn ->
          let authorH = bytesField exec "author"
              signerOk = case (bytesField sgn "signer", authorH) of (Just s, Just a) -> s == a; _ -> False
              -- S-9: a request a revoked key authors is 403 peer_revoked. A request
              -- is undated here, so a deny entry WITH @before@ does not reach it.
              authorRevoked = maybe False (\a -> rvKey (vcRev ctx) a Nothing) authorH
           in if not signerOk
                then ReqAuthnFail
                else case authorH >>= includedGet env of
                  Nothing -> ReqAuthnFail
                  Just author ->
                    if not (verifySignature sgn author)
                      then ReqAuthnFail
                      else -- 3. capability / chain — authorization class (→ 403).
                        case bytesField exec "capability" >>= includedGet env of
                          Nothing -> ReqAuthzDeny
                          Just capability
                            -- §4.10(b): an over-deep chain is 400 chain_depth_exceeded,
                            -- before the per-link authz walk.
                            | chainExceedsDepth resolve capability -> ReqChainTooDeep
                            -- B5: the leaf grantee, matched by hash BEFORE resolution.
                            | otherwise -> case bytesField capability "grantee" of
                                Just g | not (wellFormedHash g) -> ReqUnresolvable
                                Nothing -> ReqUnresolvable
                                Just g | Just g /= authorH -> ReqAuthzDeny
                                Just _ ->
                                  case verifyChain ctx (vcLocal ctx) resolve included capability of
                                    ChainUnresolvable -> ReqUnresolvable
                                    ChainDenied -> ReqAuthzDeny
                                    -- S-5's one order: chain, scope, validity, revocation.
                                    -- Validity / revocation are DEFERRED past
                                    -- check_permission, validity first.
                                    ChainExpired -> ReqAllowRevoked "capability_expired"
                                    ChainNotYetValid -> ReqAllowRevoked "capability_not_yet_valid"
                                    cv
                                      | authorRevoked -> ReqAllowRevoked "peer_revoked"
                                      | cv == ChainRevoked -> ReqAllowRevoked "capability_revoked"
                                      | otherwise -> ReqAllow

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
--   * valid (per-link signatures, temporal, attenuation, caveats) and not revoked.
targetMintedPeersRelaxation ::
  Text -> Text -> Word64 -> (ByteString -> Bool) -> Resolver -> [(ByteString, Entity)] -> Entity -> Maybe Scope
targetMintedPeersRelaxation localPeer targetPeer nowMs revoked resolve included cred
  -- Nothing to relax — the default already covers this peer. Treating a
  -- self-targeted credential as a relaxation would make the exemption reachable
  -- with no foreign mint at all.
  | targetPeer == localPeer = Nothing
  | otherwise =
      case verifyCapabilityChainRootedAt localPeer targetPeer nowMs resolve included cred of
        (Allow, False)
          | not (isRevoked revoked resolve cred)
          , granteeIsLocal ->
              -- The credential's own `peers` scope is what Dimension 4 relaxes TO.
              -- Absent means the granter — the target peer — which is the ordinary
              -- reentry shape: "you may dispatch back to me."
              case grantsOfToken cred of
                -- R2: an ill-typed credential grant relaxes nothing.
                (g : _) | grWellTyped g -> Just (fromMaybe (Scope [targetPeer] []) (grPeers g))
                (_ : _) -> Nothing
                [] -> Nothing
        _ -> Nothing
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
--   * a valid capability MINTED BY THE TARGET PEER naming this peer as @grantee@
--     relaxes Dimension 4 (@peers@) AND ONLY DIMENSION 4, to the peers that
--     capability covers, evaluated in the TARGET's frame.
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

-- | S-8's ONE predicate: @[start, end)@ with @start = not_before@ if present else
-- @created_at@, @end = expires_at@ (absent: no end). Valid iff @start < end ∧ start −
-- S ≤ F ∧ max(F, R) < end + S@. Below @start − S@ is not yet valid (judged on @F@);
-- at or past @end + S@ is expired (judged on @max(F, R)@). An EMPTY interval
-- (@start ≥ end@, e.g. @ttl_ms: 0@) is valid at no instant and reads as expired.
-- CAP-6a first: a present but non-uint temporal field is malformed, never absent.
validityAt :: Word64 -> Entity -> Validity
validityAt f e
  | not (temporalFieldsRepresentable e) = Unrepresentable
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
