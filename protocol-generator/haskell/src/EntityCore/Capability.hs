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
    -- * §5.2 resolve_peer_scope (0.8.2.29) — §1.5 FORM canonicalization of @peers@
  , KnownPeers
  , canonicalPeerId
  , resolvePeerScope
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
  , grantsOfToken
  , parseGrant
  , grantSubset
  , Grant (..)
  , Scope (..)
    -- * §3.6 multi-signature granter (exposed for the accept-path unit test)
  , MultiGranter (..)
  , multiGranterOfEntity
  , isMultiSig
  , verifyMultiSigRoot
  , verifyCapabilityChain
  , verifyCapabilityChainRootedAt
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
  ) where

import Crypto.Hash (Digest, SHA256, hash)
import qualified Data.ByteArray as BA
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Maybe (fromMaybe, listToMaybe, mapMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Word (Word64)

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (peerIdOf, peerIdOfPubkey, verifySignature)
import EntityCore.Model
import qualified EntityCore.PeerId as PeerId

-- | Layer-1 (§5.10) verdict.
data Verdict = Allow | Deny
  deriving (Eq, Show)

-- | The §5.2 request verdict: a 3-way split so the dispatcher maps the §4.6 / F20
-- authentication-vs-authorization status boundary (authn → 401, authz → 403,
-- plus the §5.5 unresolvable-grantee 401 carve-out).
data ReqVerdict = ReqAllow | ReqAuthnFail | ReqAuthzDeny | ReqUnresolvable | ReqChainTooDeep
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
   in Grant (sc "handlers") (sc "resources") (sc "operations")
        (parseScope <$> mapGet c "peers")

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
-- multi-sig / unresolvable granter → 'Nothing' (caller falls back to local).
resolveGranterPeerId :: Resolver -> Entity -> Maybe Text
resolveGranterPeerId resolve cap =
  case bytesField cap "granter" of
    Nothing -> Nothing
    Just gh -> resolve gh >>= peerIdOf -- §7.4 peer_id_of: no peer_id -> unresolvable

-- ── §5.2 resolve_peer_scope (0.8.2.29) ────────────────────────────────────────

-- | The @system/peer@ entities this peer has ON HAND — the public keys a
-- SHA-256-form peer-id can be resolved against (§1.5). A pure snapshot, captured
-- once per dispatch like the 'Resolver' (N8): the content store's peers plus any
-- carried in the envelope's @included@. Carrying a key cannot forge a resolution —
-- the digest IS @SHA-256(public_key)@, so a key resolves exactly the one id it
-- hashes to.
type KnownPeers = [Entity]

-- | §5.2's @canonical_peer_id@ (0.8.3.20): §1.5 FORM canonicalization of ONE
-- peer-id value, and the ONLY one — used for BOTH operands of the @peers@ match
-- (§3.6 rule 4), so no call site can canonicalize one operand only.
--
-- Identity form (@hash_type 0x00@) IS the Ed25519 canonical form and resolves to
-- itself, re-encoded. A SHA-256-form id (@hash_type 0x01@) resolves only when its
-- public key is ON HAND, which is exactly two cases:
--
--   (a) RECORDED — a known @system/peer@ whose key hashes to the digest; the
--       answer is that peer's DERIVED id (§7.4 @peer_id_of@, the table that
--       verifies);
--   (b) EMBEDDED in @scopeValues@ — the raw include + exclude of the scope under
--       evaluation: an identity-form value whose key hashes to the digest. It needs
--       no stored state and is not §1.5's prohibited correlation, because the
--       SHA-256 form is a function of the value.
--
-- Any other value — unparseable, another key_type (this peer verifies Ed25519 only,
-- R-b's table), a wildcard pattern, a SHA-256 handle with no key on hand — is
-- UNRESOLVABLE: 'Nothing'. The caller decides what that means, by POSITION.
canonicalPeerId :: KnownPeers -> [Text] -> Text -> Maybe Text
canonicalPeerId known scopeValues p = case PeerId.parsePeerId (TE.encodeUtf8 p) of
  Right (PeerId.PeerIdParts 0x01 0x00 d)
    | BS.length d == 32 -> Just (peerIdOfPubkey d)
  Right (PeerId.PeerIdParts 0x01 0x01 d)
    | BS.length d == 32 ->
        listToMaybe $
          [ pid -- (a) recorded
          | pe <- known
          , entType pe == "system/peer"
          , Just pk <- [bytesField pe "public_key"]
          , sha256Of pk == d
          , Just pid <- [peerIdOf pe]
          ]
            ++ [ peerIdOfPubkey qd -- (b) embedded in the scope under evaluation
               | q <- scopeValues
               , q /= "*"
               , Right (PeerId.PeerIdParts 0x01 0x00 qd) <- [PeerId.parsePeerId (TE.encodeUtf8 q)]
               , BS.length qd == 32
               , sha256Of qd == d
               ]
  _ -> Nothing
  where
    sha256Of :: ByteString -> ByteString
    sha256Of b = BA.convert (hash b :: Digest SHA256)

-- | The include + exclude of a RAW @peers@ scope: the values whose embedded keys
-- are on hand for 'canonicalPeerId' (§5.2, 0.8.3.20).
scopeValuesOf :: Scope -> [Text]
scopeValuesOf (Scope incl excl) = incl ++ excl

-- | §5.2's @resolve_peer_scope@ (0.8.2.29), applied before EVERY @peers@ match.
-- FAIL-CLOSED ASYMMETRIC, and the asymmetry is the rule:
--
--   * an UNRESOLVABLE INCLUDE is DROPPED — the grant is narrower than its author
--     wrote (authority withheld). Nothing left → 'Nothing', the grant is skipped;
--   * an UNRESOLVABLE EXCLUDE REFUSES THE GRANT ('Nothing') — "cannot tell" read as
--     "does not match" carves out nothing and admits the excluded peer: authority
--     granted by a canonicalization gap. Another grant may still authorize.
--
-- @*@ passes through on both sides. Keeping an unresolvable include VERBATIM is
-- not equivalent to dropping it: it still matches a target spelled the same way.
resolvePeerScope :: KnownPeers -> Scope -> Maybe Scope
resolvePeerScope known s@(Scope incl excl) =
  let canon p = if p == "*" then Just p else canonicalPeerId known (scopeValuesOf s) p
      inclOut = mapMaybe canon incl
   in if null inclOut
        then Nothing
        else Scope inclOut <$> traverse canon excl

-- | The @peers@ dimension (Dimension 4) at EVERY call site — §5.2
-- @check_permission@, the §1.4 PD-2 gate and its relaxation: resolve the RAW
-- scope, canonicalize the TARGET against the same raw values, then the literal
-- id-scope match. A null scope or a target that cannot be canonicalized does not
-- satisfy the grant (§3.6 rule 4's third fail-closed arm, 0.8.3.20). Matched raw,
-- an exclude of Y missed Y's SHA-256 form and admitted it (register F91); this
-- peer used to canonicalize the target from recorded keys only and match it
-- as spelled when that failed — a second canonicalizer, now gone.
peersCover :: Text -> KnownPeers -> Text -> Scope -> Bool
peersCover localPeer known targetPeer raw = fromMaybe False $ do
  rs <- resolvePeerScope known raw
  t <- canonicalPeerId known (scopeValuesOf raw) targetPeer
  pure (matchesScope localPeer t rs IdScope)

-- | Gate the wire request at the dispatch authorization boundary. @granterPeer@
-- is the §PR-8 frame for the cap's grant resource patterns; every other dimension
-- (operation, handler, target-peer scope) stays on the local frame. @known@ is the
-- §5.2 @resolve_peer_scope@ key set for the @peers@ dimension (R-g).
checkPermission :: Text -> Text -> Entity -> Entity -> Text -> KnownPeers -> Verdict
checkPermission localPeer granterPeer exec token handlerPattern known =
  let operation = fromMaybe "" (textField exec "operation")
      uri = fromMaybe "" (textField exec "uri")
      targetPeer = extractPeer localPeer uri
      resource = field exec "resource"
      grantOk g =
        matchesScope localPeer operation (grOperations g) IdScope
          && matchesScope localPeer handlerPattern (grHandlers g) PathScope
          -- 0.8.2.29 / 0.8.3.20: resolve_peer_scope AND canonical_peer_id on the
          -- target, then match; a null scope or target skips the grant.
          && peersCover localPeer known targetPeer (fromMaybe (Scope [localPeer] []) (grPeers g))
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
        matchesScope localPeer handlerPattern (grHandlers g) PathScope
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

-- | All @system/signature@ entities in the included set whose @target@ == the given
-- hash (the cap's content_hash, for M4).
signaturesTargeting :: ByteString -> [(ByteString, Entity)] -> [Entity]
signaturesTargeting target included =
  [ e
  | (_, e) <- included
  , entType e == "system/signature"
  , case bytesField e "target" of Just t -> t == target; Nothing -> False
  ]

-- | Verify a multi-signature ROOT capability (§3.6 M3 / §5.5 M4·M6). Returns True
-- (ALLOW) only if the quorum is well-formed AND a threshold of DISTINCT signers
-- signed the cap's content hash. Structural validation (M3) precedes signature
-- counting (§3.6 precedence 25): a malformed quorum is denied on its structure, not
-- on its signatures. Every path returns a 'Bool' → the dispatcher maps False to 403
-- @capability_denied@ (never a throw, never a diverge).
verifyMultiSigRoot :: Text -> Word64 -> Resolver -> [(ByteString, Entity)] -> Entity -> MultiGranter -> Bool
verifyMultiSigRoot localPeer nowMs resolve included cap mg =
  let signers = mgSigners mg
      n = length signers
      threshold = mgThreshold mg
      peerIdOfSigner h = resolve h >>= peerIdOf -- §7.4 peer_id_of
      -- §3.6 M3 structure — root-only; a real quorum (n ≥ 2); a usable threshold
      -- (2 ≤ threshold ≤ n); distinct signers.
      structureOk =
        bytesField cap "parent" == Nothing
          && n >= 2
          && threshold >= 2
          && threshold <= fromIntegral n
          && not (hasDuplicateSigners signers)
      -- §5.5 M6 root-at-local — the local peer MUST be a quorum member.
      localInSigners = any (\s -> peerIdOfSigner s == Just localPeer) signers
      -- temporal validity + grantee resolution (as for any root).
      temporalOk =
        temporalFieldsRepresentable cap   -- CAP-6a: see the chain-walk note below
          && (case uintField cap "not_before" of Just nb -> nowMs >= nb; Nothing -> True)
          && (case uintField cap "expires_at" of Just ex -> ex >= nowMs; Nothing -> True)
      granteeOk = case bytesField cap "grantee" of Just gh -> resolve gh /= Nothing; Nothing -> False
      -- §5.5 M4 k-of-n — count DISTINCT signers with a valid signature over the
      -- cap's content hash; ≥ threshold ⇒ quorum. A duplicate signature from the
      -- same signer does NOT inflate the count (we fold over the distinct signer
      -- list, recording each signer at most once).
      sigs = signaturesTargeting (entHash cap) included
      validSigners =
        foldl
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
                     in if signed then s : acc else acc
          )
          []
          signers
      quorumOk = fromIntegral (length validSigners) >= threshold
   in structureOk && localInSigners && temporalOk && granteeOk && quorumOk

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
grantSubset :: Text -> Text -> Text -> Grant -> Grant -> Bool
grantSubset localPeer childPeer parentPeer child parent =
  scopeSubset PathScope localPeer localPeer (grHandlers child) (grHandlers parent)
    && scopeSubset IdScope localPeer localPeer (grOperations child) (grOperations parent)
    && scopeSubset PathScope childPeer parentPeer (grResources child) (grResources parent)
    && let cp = fromMaybe (Scope [localPeer] []) (grPeers child)
           pp = fromMaybe (Scope [localPeer] []) (grPeers parent)
        in scopeSubset IdScope localPeer localPeer cp pp

isAttenuated :: Text -> Text -> Text -> Entity -> Entity -> Bool
isAttenuated localPeer childPeer parentPeer child parent =
  let cg = grantsOfToken child
      pg = grantsOfToken parent
      scopeOk = all (\c -> any (\p -> grantSubset localPeer childPeer parentPeer c p) pg) cg
      ttlOk = case (uintField parent "expires_at", uintField child "expires_at") of
        (Just _, Nothing) -> False -- child infinite, parent finite
        (Just pe, Just ce) -> ce <= pe
        (Nothing, _) -> True
   in scopeOk && ttlOk

-- | §5.7 delegation caveats — parent's caveats constrain its direct child.
checkDelegationCaveats :: Entity -> Entity -> Int -> Bool
checkDelegationCaveats parent child depth =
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
                    Just (VUInt maxttl) -> case (uintField child "expires_at", uintField child "created_at") of
                      (Just ex, Just cr) -> (ex - cr) <= maxttl
                      (Just _, Nothing) -> True
                      (Nothing, _) -> False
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

-- | §5.5 single-sig chain verification. Returns Allow/Deny, with the §5.5
-- unresolvable-grantee carve-out signalled by the 'Bool' (True = 401 carve-out).
--
-- The root must be LOCALLY rooted: a single-signature root whose @granter@
-- resolves to this peer, or a §3.6 quorum root this peer is a validated member of.
verifyCapabilityChain :: Text -> Word64 -> Resolver -> [(ByteString, Entity)] -> Entity -> (Verdict, Bool)
verifyCapabilityChain localPeer =
  verifyCapabilityChainRootedAt localPeer localPeer

-- | 'verifyCapabilityChain' with the expected ROOT granter named separately from
-- the verifying peer.
--
-- §1.4's PD-2 presented-authority arm needs this: the credential it evaluates is
-- minted by the TARGET peer, so root-trust is relaxed away from the local peer —
-- and every other clause (per-link signatures, grantee resolution, temporal
-- validity, attenuation, caveats) is unchanged. Parameterized rather than forked
-- because a second copy of a chain walk is a second copy that drifts, and the
-- clauses below are where the authority decision actually lives.
--
-- A MULTI-SIGNATURE ROOT IS ONLY EVER VALID LOCALLY (§1.4, 0.8.2.19). When
-- @rootPeer /= localPeer@ the quorum arm is REFUSED outright rather than verified:
-- /minted by the target/ means the target SOLELY minted it, and a K-of-N root is a
-- GROUP's authority — its co-signers authorized it too. Verifying the quorum here
-- and accepting it would let any one signer's target confer the whole group's
-- grant, which is E3/F66's over-acceptance. §5.5's M6 also requires the LOCAL peer
-- in the signer set, so the quorum arm has no meaning in a foreign frame even on
-- its own terms.
verifyCapabilityChainRootedAt ::
  Text -> Text -> Word64 -> Resolver -> [(ByteString, Entity)] -> Entity -> (Verdict, Bool)
verifyCapabilityChainRootedAt localPeer rootPeer nowMs resolve included capability =
  case collectChain resolve capability of
    Left _ -> (Deny, False)
    Right chain ->
      let root = last chain
          -- Root authority: a §3.6 M3 multi-sig root (root-only) must pass k-of-n
          -- quorum validation; a single-sig root must root at the local peer.
          rootOk = case multiGranterOfEntity root of
            -- §1.4 (0.8.2.19): a multi-signature root NEVER relaxes Dimension 4, so
            -- it is only ever valid in the LOCAL frame. Refuse outright rather than
            -- verify.
            Just mg
              | rootPeer /= localPeer -> False
              | otherwise -> verifyMultiSigRoot localPeer nowMs resolve included root mg
            Nothing -> case bytesField root "granter" of
              -- §7.4 peer_id_of: a root whose system/peer has no peer_id (an
              -- unsupported key_type) is unresolvable, and a root check denies.
              Just gh -> (resolve gh >>= peerIdOf) == Just rootPeer
              Nothing -> False
       in if not rootOk
            then (Deny, False)
            else
              let n = length chain
                  step i current
                    -- §3.6 M3 multi-sig is ROOT-ONLY and is fully verified above
                    -- (structure, quorum signatures, temporal, grantee). At the root
                    -- (i == n-1) it contributes no additional per-link obligation; a
                    -- multi-sig token anywhere but the chain root is rejected.
                    | isMultiSig current = (False, i == n - 1)
                    | otherwise =
                    let sigOk = case bytesField current "granter" of
                          Just gh -> case (findSignature (entHash current) included, resolve gh) of
                            (Just sgn, Just granter) ->
                              let signerOk = case bytesField sgn "signer" of Just s -> s == gh; Nothing -> False
                               in signerOk && verifySignature sgn granter
                            _ -> False
                          Nothing -> False
                        granteeUnres = case bytesField current "grantee" of
                          Just gh -> resolve gh == Nothing
                          Nothing -> True
                        temporalOk =
                          -- CAP-6a FIRST: a present-but-unrepresentable temporal
                          -- field is malformed and MUST be refused. Must precede
                          -- the range checks below, which use uintField and so
                          -- cannot tell "absent" from "present but not a uint".
                          temporalFieldsRepresentable current
                            && (case uintField current "not_before" of Just nb -> nowMs >= nb; Nothing -> True)
                            && (case uintField current "expires_at" of Just ex -> ex >= nowMs; Nothing -> True)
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
                                        && checkDelegationCaveats parent current i
                                    _ -> False
                          | otherwise = True
                     in (granteeUnres, sigOk && temporalOk && linkOk)
                  results = zipWith step [0 ..] chain
                  -- §5.5: an unresolvable grantee anywhere raises the 401 carve-out,
                  -- which takes precedence over a plain Deny.
                  anyUnres = any fst results
                  allOk = all snd results
               in if anyUnres
                    then (Deny, True)
                    else if allOk then (Allow, False) else (Deny, False)

-- | §5.1 revocation marker check (caller supplies the membership predicate over
-- @system/capability/revocations/{hash_hex}@).
isRevoked :: (ByteString -> Bool) -> Resolver -> Entity -> Bool
isRevoked revoked resolve capability =
  let rootHash = case collectChain resolve capability of
        Right chain -> entHash (last chain)
        Left _ -> entHash capability
   in revoked (entHash capability) || revoked rootHash

-- | §5.2 request verification → 3-way verdict (the §4.6 / F20 status boundary).
-- @nowMs@ feeds the temporal check; @revoked@ is the revocation-membership
-- predicate (a pure snapshot of the revocations subtree).
verifyRequest :: Text -> Word64 -> (ByteString -> Bool) -> Resolver -> Envelope -> ReqVerdict
verifyRequest localPeer nowMs revoked resolve env =
  let exec = envRoot env
      included = envIncluded env
   in -- 2. signature / author — authentication class (→ 401).
      case findSignature (entHash exec) included of
        Nothing -> ReqAuthnFail
        Just sgn ->
          let authorH = bytesField exec "author"
              signerOk = case (bytesField sgn "signer", authorH) of (Just s, Just a) -> s == a; _ -> False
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
                            -- §4.10(b) resource bound: a chain exceeding max depth is
                            -- rejected as 400 chain_depth_exceeded (structural excess) BEFORE
                            -- the per-link authz walk — distinct from 403 capability_denied.
                            -- Arch v7.75 ruling: 400 lets the caller distinguish "shorten
                            -- your chain" from "you lack the capability".
                            | chainExceedsDepth resolve capability -> ReqChainTooDeep
                            | otherwise ->
                            case verifyCapabilityChain localPeer nowMs resolve included capability of
                              (_, True) -> ReqUnresolvable
                              (Deny, _) -> ReqAuthzDeny
                              (Allow, _) ->
                                let granteeOk = case (bytesField capability "grantee", authorH) of
                                      (Just g, Just a) -> g == a
                                      _ -> False
                                 in if not granteeOk
                                      then ReqAuthzDeny
                                      else if isRevoked revoked resolve capability then ReqAuthzDeny else ReqAllow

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
                (g : _) -> Just (fromMaybe (Scope [targetPeer] []) (grPeers g))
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
  KnownPeers ->       -- §5.2 resolve_peer_scope key set (R-g)
  Bool
checkOutboundSubDispatch localPeer targetPeer handlerPattern operation nowMs revoked resolve included handlerGrant resource mcred known =
  any grantOk (grantsOfToken handlerGrant)
  where
    -- The target goes in AS SPELLED (R-T, 0.8.3.20): every Dimension-4 match
    -- canonicalizes it inside 'peersCover', against that scope's own values. The
    -- relaxation's root-at-target test compares it to a DERIVED id, so a
    -- non-canonical spelling relaxes nothing — fail-closed, as go does.
    -- Computed FIRST and consulted LAST, so no credential can stand in for 1-3.
    relaxTo = mcred >>= targetMintedPeersRelaxation localPeer targetPeer nowMs revoked resolve included
    grantOk g =
      matchesScope localPeer handlerPattern (grHandlers g) PathScope
        && matchesScope localPeer operation (grOperations g) IdScope
        && checkResourceScope localPeer localPeer resource (grResources g)
        -- Dimension 4. §5.2's default for an absent `peers` scope is
        -- {include: [local_peer_id]}, so a foreign target fails unless this grant
        -- names it or a target-minted credential relaxes it.
        --
        -- R-g / R-T: EVERY `peers` matcher resolves the scope AND canonicalizes the
        -- target (0.8.3.20) — the grant's own scope AND the credential's
        -- relaxation alike. A null relaxation relaxes nothing.
        && ( peersCover localPeer known targetPeer (fromMaybe (Scope [localPeer] []) (grPeers g))
               || maybe False (peersCover localPeer known targetPeer) relaxTo
           )
