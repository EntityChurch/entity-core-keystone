{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

-- | Peer assembly — bootstrap, the four MUST system handlers (§6.2: tree,
-- handler, capability, connect), the dispatch chain (§6.5), per-connection state,
-- the v7.74 live hooks (§6.13a register/unregister, §6.13b outbound closure,
-- §6.10 emit via 'EntityCore.Store'), the §6.9a Peer Authority Bootstrap, and the
-- §7a conformance test-handlers.
--
-- Spec-first: the handshake (§4.1/§4.6 three-check proof-of-possession), the
-- dispatch chain order (verify → resolve → check_permission → handler), and the
-- §4.4 / §6.9a initial-grant delivery are derived directly from V7. Transport
-- lives in 'EntityCore.Transport'; this module is the protocol brain — a function
-- from inbound envelope to outbound response envelope, plus a per-connection
-- state record. Store mutation runs in 'IO' (STM underneath, §7b-safe); the
-- pure capability verdict comes from 'EntityCore.Capability'.
module EntityCore.Peer
  ( Peer (..)
  , Conn (..)
  , Remote (..)
    -- * the channel and the session (§4.0, §4.0a and the binding documents; §4.1–§4.7)
  , ChannelKind (..)
  , channelName
  , chanSecure
  , proofNamesThisChannel
  , proofCoversDeclarations
    -- * §3.3 every response signed and naming its request (0.8.3.27)
  , signResponsesRef
  , verifyResponsesRef
  , signResponseEnv
  , responseAcceptable
  , responseSignedBy
  , withFields
  , responderFirstFrame
  , responderFirstFrameAt
  , verifyResponderFrame
  , initiatorAuthenticate
  , sessionProof
  , mintGrantFor
  , issuedRootsFor
  , sweepIssuedRecords
  , Naming (..)
  , namingComplete
  , capabilityHandler
  , registerHandler
  , RegisterAuthority (..)
  , registerOwnAct
  , registerOnOwnBehalf
  , Outcome (..)
  , storedAuthorityLive
  , DialTarget (..)
  , recordConnection
  , isAuthenticate
  , isConnectUri
    -- * §4.10 (e)–(h) admission
  , Admission
  , admitHandshake
  , registerPreAuth
  , releasePreAuth
  , nextSessionId
  , preAuthMax
  , handshakesPerSecond
  , authDeadlineMs
  , preEstablishmentBytes
  , drainDeadlineMs
  , createPeer
  , newConn
  , nextOutRequestId
  , dispatch
  , internalErrorResponse
  , outboundDispatch
  , Dialer
  , transportProfilesFor
  , OutboundResult (..)
  , responseMalformed
  , maxDeadlineMs
    -- * §6.3 serve bound (0.8.3.2) — exported for the R-c/R-a gate tests
  , serveBound
    -- * B2: the handshake mint (exported for its unit rows)
  , handshakeMint
  , ownGrantVerdict
  , builtinScope
  , grantScopeEmpty
  , builtinNoGrantScope
  , declaresNoScope
  , admitsNothing
  , ownNoScopeHandler
    -- * X-2: the peer's own keep road (the remote road is the wire's)
  , ownKeep
  ) where

import Control.Concurrent.STM
import Control.Monad (forM_, when)
import qualified Data.Map.Strict as Map
import Crypto.Random (getRandomBytes)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.IORef
import Data.List (genericDrop, genericTake, sortOn)
import Data.Maybe (fromMaybe, isJust, isNothing, listToMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word64)
import System.IO.Unsafe (unsafePerformIO)

import EntityCore.Capability
  ( ReqVerdict (..)
  , Verdict (..)
  , canonicalize
  , checkCallerPathIn
  , coveredByCallerExclude
  , serveBoundOf
  , extractPeer
  , grantsOfToken
  , isPeerId
  , normalizeUri
  , verifyRequest
    -- §1.4 PD-2 outbound sub-dispatch gate
  , Resolver
  , checkOutboundSubDispatch
  , grantPathFor
  , peerRelativeOf
  )
import qualified EntityCore.Capability as Cap
import EntityCore.Codec.Value (Value (..))
import EntityCore.Codec.Varint (varintDecode)
import EntityCore.ContentHash (authorContentHash, contentHash, peerIdentityFloorFormat)
import EntityCore.Identity (Identity (..), bindsPeerId, identityOfSeed, isIdentityEntity, peerEntityOfPubkey, peerIdOf, signEntity, signatureAtPointer, signatureIn, signatureVerifies)
import EntityCore.Model
import EntityCore.PeerId (PeerIdParts (..), parsePeerId)
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Store (Store)
import qualified EntityCore.Signature as Sig
import qualified EntityCore.Store as Store
import qualified EntityCore.TypeDefs as TypeDefs
import EntityCore.Wire (emptyParams, errorResult, isConnectPath, makeConnectExecute, makeExecuteTo, makeResponse)

-- ── peer + connection state ──────────────────────────────────────────────────

data Peer = Peer
  { peerIdentity :: Identity
  , peerStore :: Store
  , peerLocal :: Text
  , peerSeedPolicy :: SeedPolicy
  , peerConformance :: Bool -- ^ --validate: register the system/validate/* §7a handlers
  , peerAdmission :: Admission
    -- (core -F F1, 2026-12-07: the per-identity @peerHandshakeLive@ slot is gone with
    -- §4.2's "at most one live handshake token per remote identity", which -F withdraws;
    -- a mint revokes nothing, 'mintGrantFor'.)
  , peerDialer :: IORef (Maybe Dialer)
    -- ^ how a dispatch reaches a peer that is not the caller: dial @address@ (a
    -- channel-prefixed @host:port@, 'EntityCore.Transport.parseDialAddress') expecting
    -- @peer_id@, answering the established session.
    -- Installed by the transport when the peer serves ('EntityCore.Transport.acceptLoopOn');
    -- 'Nothing' (no transport) means no peer but the caller can be reached.
    -- (Replaced, 2026-12-10: @peerOpenSessions@, the -I open-session index a marked
    -- dispatch rode; core 0.8.4.15 -O removes -I from the core, and nothing else read it.)
  }

-- | §4.10 (e)–(h) (0.8.3.26): the pre-authentication bounds, each finite and
-- declared; past each the session closes with no byte. The values are the
-- declarations ('preAuthMax', 'handshakesPerSecond', 'authDeadlineMs',
-- 'preEstablishmentBytes').
data Admission = Admission
  { admRate :: TVar (Word64, Int)
    -- ^ (h): the current one-second window and the handshakes begun in it
  , admPreAuth :: TVar (Map.Map Int (IO ()))
    -- ^ (e): sessions whose initiator is not yet authenticated, oldest first, each
    -- with the action that drops it
  , admSeq :: TVar Int
  }

-- | (e) concurrent sessions whose initiator is not yet authenticated.
preAuthMax :: Int
preAuthMax = 256

-- | (h) handshakes begun per second (this peer does not also bound per source).
handshakesPerSecond :: Int
handshakesPerSecond = 1000

-- | (f) time from accept to a verified @authenticate@ (the RECOMMENDED 10 s).
authDeadlineMs :: Int
authDeadlineMs = 10000

-- | (g) bytes received before establishment (the RECOMMENDED 64 KiB).
preEstablishmentBytes :: Int
preEstablishmentBytes = 65536

-- | §4.0 Close: the declared drain deadline (the RECOMMENDED 30 s).
drainDeadlineMs :: Int
drainDeadlineMs = 30000

newAdmission :: IO Admission
newAdmission = Admission <$> newTVarIO (0, 0) <*> newTVarIO Map.empty <*> newTVarIO 0

-- | (h): take one handshake from this second's budget; 'False' past it. Both a key
-- exchange and @connect:renew@ count.
admitHandshake :: Peer -> IO Bool
admitHandshake p = do
  sec <- (`div` 1000) <$> nowMs
  atomically $ do
    (w, n) <- readTVar (admRate (peerAdmission p))
    let n' = if w == sec then n + 1 else 1
    writeTVar (admRate (peerAdmission p)) (sec, n')
    pure (n' <= handshakesPerSecond)

-- | (e): register a session not yet authenticated, with how to drop it. Past the
-- bound the OLDEST is dropped (the SHOULD). Answers the ticket to release.
registerPreAuth :: Peer -> IO () -> IO Int
registerPreAuth p dropIt = do
  (ticket, victims) <- atomically $ do
    t <- readTVar (admSeq (peerAdmission p))
    writeTVar (admSeq (peerAdmission p)) (t + 1)
    m <- readTVar (admPreAuth (peerAdmission p))
    let m' = Map.insert t dropIt m
        excess = Map.size m' - preAuthMax
        (old, kept) = if excess > 0 then Map.splitAt excess m' else (Map.empty, m')
    writeTVar (admPreAuth (peerAdmission p)) kept
    pure (t, Map.elems old)
  sequence_ victims
  pure ticket

-- | The session authenticated or ended: no longer counted against (e).
releasePreAuth :: Peer -> Int -> IO ()
releasePreAuth p t = atomically (modifyTVar' (admPreAuth (peerAdmission p)) (Map.delete t))

-- | This peer's local identifier for a new session (§3.13's @{session}@).
nextSessionId :: Peer -> IO Text
nextSessionId p = atomically $ do
  t <- readTVar (admSeq (peerAdmission p))
  writeTVar (admSeq (peerAdmission p)) (t + 1)
  pure ("s" <> T.pack (show t))

-- | The secure channel a session runs on — its binding (post-0.8.3.26 proposal
-- §4; spike K-1). The session proof names it in @channel@, and each end compares
-- that with the binding the session actually runs: a proof made for one binding
-- does not verify on another, whatever its @binding@ bytes.
data ChannelKind = ChanEcs | ChanTls13 | ChanPlain deriving (Eq, Show)

-- | The proof's @channel@ value.
channelName :: ChannelKind -> Text
channelName ChanEcs = "ecs"
channelName ChanTls13 = "tls13"
channelName ChanPlain = "plain"

-- | Is the binding a SECURE one (core §4.0 / §4.0a, 0.8.3.27: C-1 to C-4 as well as C-0 and
-- C-5)? The core reads this in exactly three places: whether an authored request
-- on its author's session needs @expires_at@ (carried-request §4.2a), what a
-- received @CLOSE@ proves, and P-2/P-3/P-5.
chanSecure :: ChannelKind -> Bool
chanSecure ChanPlain = False
chanSecure _ = True

-- ── §3.3 every response signed (0.8.3.27; was carried-request DRAFT 2 §3a) ──

-- | Bench toggles only (spike §3): @-sign-responses=false@ / @-verify-responses=false@.
-- Never off in a conformance run.
{-# NOINLINE signResponsesRef #-}
signResponsesRef :: IORef Bool
signResponsesRef = unsafePerformIO (newIORef True)

{-# NOINLINE verifyResponsesRef #-}
verifyResponsesRef :: IORef Bool
verifyResponsesRef = unsafePerformIO (newIORef True)

-- | An entity with extra @data@ members (the encoder sorts the keys).
withFields :: Entity -> [(Value, Value)] -> Entity
withFields e extra = case entData e of
  VMap kvs -> makeEntity (entType e) (VMap (kvs ++ extra))
  _ -> e

-- | §3.3 (0.8.3.27): every EXECUTE_RESPONSE carries @request@ (the
-- NAME of the envelope it answers, 'envelopeName'; absent on every refusal at or
-- before the receive boundary, which names nothing) and is signed by its responder:
-- a @system/signature@ over the response root's content hash, in @included@.
signResponseEnv :: Peer -> Maybe ByteString -> Envelope -> IO Envelope
signResponseEnv p mreq (Envelope root inc) = do
  let root' = maybe root (\h -> withFields root [(VText "request", VBytes h)]) mreq
  sign <- readIORef signResponsesRef
  pure $
    if sign
      then let sgn = signEntity (peerIdentity p) root' in Envelope root' (inc ++ [(entHash sgn, sgn)])
      else Envelope root' inc

-- | §3.3, the caller's test: the response names a request (@request@ present —
-- the caller then matches it against what it has outstanding) and carries a
-- signature over its root by @responder@ that verifies. 'Left' says why it is
-- discarded.
responseAcceptable :: Entity -> Envelope -> IO (Either String ByteString)
responseAcceptable responder env = do
  signed <- responseSignedBy responder env
  pure $ case bytesField (envRoot env) "request" of
    Nothing -> Left "no request (uncorrelated: information only)"
    Just h
      | signed -> Right h
      | otherwise -> Left "no valid responder signature"

-- | §3.3's signature half alone: a @system/signature@ over the response root's
-- content hash by @responder@, in @included@, that verifies ('True' with caller
-- verification off). Post-0.8.3.29 DRAFT 2 F160 item 4 (§6.5's EXECUTE_RESPONSE
-- arm): 'signatureVerifies' over the root for the peer asked — any verifying one.
responseSignedBy :: Entity -> Envelope -> IO Bool
responseSignedBy responder env = do
  verify <- readIORef verifyResponsesRef
  let root = envRoot env
  pure (not verify || signatureVerifies (entHash root) (entHash responder) responder (envIncluded env))

-- | Per-session state (§4.2: "Session state is per-session"). The binding @h@
-- (§4.0) is set by the transport when the key exchange completes; the session's
-- peer is set when the session is established (§4.6 accepted, or §4.7's checks
-- passed at the initiator) and is what §4.2a compares @author@ against. The
-- §6.13(b) handler-facing outbound seam is set by the transport.
data Conn = Conn
  { connEstablished :: IORef Bool
  , connBinding :: IORef ByteString
    -- ^ §4.0's @h@ (on @tls13@, the RFC 9266 exporter); empty until the channel
    -- is up
  , connChannel :: IORef ChannelKind
    -- ^ the binding the session runs (K-1); @ecs@ until the transport says
  , connRemote :: IORef (Maybe Remote)
    -- ^ the session's authenticated peer (§4.2a)
  , connPeerGrant :: IORef (Maybe Entity)
    -- ^ the grant the other end delivered for this side (§4.4)
  , connOutbound :: IORef (Maybe (Maybe Word64 -> Envelope -> IO OutboundResult))
    -- ^ the §6.13(b) seam: an optional PER-REQUEST deadline in ms, then the request
  , connOutCounter :: IORef Int
  }

-- | A session's authenticated peer: its peer-id, its identity hash (what @author@
-- must equal, §4.2a) and its @system/peer@ entity.
data Remote = Remote
  { remotePeerId :: Text
  , remoteIdentity :: ByteString
  , remotePeerEntity :: Entity
  }

-- | §6.12 @protocol_error@ (0.8.3.27): an EXECUTE_RESPONSE root the caller ACCEPTED
-- (§3.3's tests passed) that is malformed — a required §3.3 member absent or not of
-- its type (@request_id@ text, @status@ uint, @result@ an entity), or an error
-- (@status >= 400@) whose @result@ carries no text @code@ (§3.3's error shape).
responseMalformed :: Entity -> Bool
responseMalformed root =
  case (textField root "request_id", uintField root "status", field root "result") of
    (Just _, Just st, Just res)
      | either (const True) (const False) (entityOfCbor res) -> True
      | st >= 400 -> not (hasCode res)
      | otherwise -> False
    _ -> True
  where
    hasCode res = case mapGet res "data" >>= (`mapGet` "code") of
      Just (VText c) -> not (T.null c)
      _ -> False

-- | A dial to a named peer: @peer_id@, then the address. 'Right' is the established
-- session (its outbound seam up, served by this peer's dispatch chain like any other,
-- §4.1); 'Left' says why the
-- establishment failed. The initiator's §4.7 checks are the dialer's: a responder
-- whose proof names any other peer ends the session with no byte sent.
type Dialer = Text -> String -> IO (Either String Conn)

-- | What one outbound EXECUTE through the §6.11 reentry seam came to.
data OutboundResult
  = -- | The correlated EXECUTE_RESPONSE.
    OutReply Envelope
  | -- | No reentrant connection at all (the seam is absent).
    OutUnavailable
  | -- | The reentrant connection closed before this request's reply arrived
    -- (§6.12 @connection_broken@; split from 'OutUnavailable' by X-10).
    OutBroken
  | -- | THIS request's own deadline expired first (§6.11(c), GUIDE-CONFORMANCE
    -- §7a.1b). The pending entry is gone, so a late reply is dropped.
    OutTimedOut
  | -- | Not admitted (§4.0 Close): refused @503 session_closing@, outstanding at the
    -- other end's CLOSE, or sent after it.
    OutNotAdmitted
  | -- | Never sent: the request breaks a sender rule ('EntityCore.Wire.senderRefusal',
    -- amendment DRAFT 2 D-6 / D-8). Nothing was written and nothing is pending.
    OutRefused String

newConn :: IO Conn
newConn = Conn <$> newIORef False <*> newIORef BS.empty <*> newIORef ChanEcs <*> newIORef Nothing <*> newIORef Nothing <*> newIORef Nothing <*> newIORef 0

-- | A handler outcome: status, result entity, any protocol entities to bundle.
data Outcome = Outcome
  { ocStatus :: Int
  , ocResult :: Entity
  , ocIncluded :: [(ByteString, Entity)]
  }

ok :: Entity -> Outcome
ok result = Outcome 200 result []

okI :: [(ByteString, Entity)] -> Entity -> Outcome
okI included result = Outcome 200 result included

errOc :: Int -> Text -> Outcome
errOc status code = Outcome status (errorResult Nothing code) []

errMsg :: Int -> Text -> Text -> Outcome
errMsg status code msg = Outcome status (errorResult (Just msg) code) []

-- | §3.3: a failed store operation is @500 storage_error@ (@507 storage_full@), never
-- an answer of absence (-K K8).
storageFault :: Store.StoreFault -> Outcome
storageFault Store.FaultFull = errOc 507 "storage_full"
storageFault Store.FaultError = errOc 500 "storage_error"

nowMs :: IO Word64
nowMs = round . (* 1000) <$> getPOSIXTime

-- ── grant construction (§4.4 / §5.4) ─────────────────────────────────────────

scopeV :: [Text] -> [Text] -> Value
scopeV incl excl =
  VMap
    ( (VText "include", VArray (map VText incl))
        : [(VText "exclude", VArray (map VText excl)) | not (null excl)]
    )

grantV :: [Text] -> [Text] -> [Text] -> Maybe [Text] -> Value
grantV handlers resources operations peers =
  VMap
    ( [ (VText "handlers", scopeV handlers [])
      , (VText "resources", scopeV resources [])
      , (VText "operations", scopeV operations [])
      ]
        ++ maybe [] (\p -> [(VText "peers", scopeV p [])]) peers
    )

-- ── §6.9a seed policy ─────────────────────────────────────────────────────────

-- | The §4.4 discovery floor: every authenticated identity gets at least this.
discoveryFloor :: [Value]
discoveryFloor =
  [ grantV ["system/tree"] ["system/type/*", "system/handler/*"] ["get"] Nothing
  , grantV ["system/capability"] [] ["request"] Nothing
  ]

-- | A wide-open admin scope — the degenerate @default → *@ (= retired
-- @--debug-open-grants@).
openGrantsScope :: [Value]
openGrantsScope = [grantV ["*"] ["*", "/*/*"] ["*"] (Just ["*"])]

-- | Full owner authority over the local namespace @/{peer_id}/*@ (§6.9a).
ownerGrants :: Peer -> [Value]
ownerGrants p = [grantV ["*"] ["*"] ["*"] (Just [peerLocal p])]

-- | Raw grants from a seed-policy entry, handling both §6.9a.0 shapes: a cap
-- token (detached-signature — verify the sig at the §3.5 pointer first) or a
-- policy-entry (scope template).
seedEntryGrants :: Peer -> Entity -> IO [Value]
seedEntryGrants p e
  | entType e == "system/capability/token" = do
      let sigPath = "/" <> peerLocal p <> "/system/signature/" <> hexOf (entHash e)
      msgn <- Store.getAt (peerStore p) sigPath
      -- §6.9a + §3.5's read recipe (post-0.8.3.30 C DRAFT 5 §2 items 2, 5a): the
      -- entity at the pointer counts only when its signature bytes verify over
      -- this cap under the LOCAL key — no field of it is compared (the fields
      -- locate, the math judges). Anything else is "not found here", and the entry
      -- grants nothing (fail closed). DRAFT 2 also compared target and signer.
      pure $
        if signatureAtPointer (entHash e) (idPeerEntity (peerIdentity p)) msgn
          then grantsOf
          else []
  | entType e == "system/capability/policy-entry" = pure grantsOf
  | otherwise = pure []
  where
    grantsOf = case field e "grants" of Just (VArray l) -> l; _ -> []

-- | §6.9a authenticate-time derivation: dual-form lookup (hex → Base58 →
-- default), then UNION the matched scope with the §4.4 discovery floor (v7.62 §8).
--
-- B2 of the M1 round (post-0.8.3.25 S-7, rev 11): also the MATCHED entry's
-- @ttl_ms@ — the handshake mint's lifetime. 'Nothing' when no entry matched (the
-- floor alone: no forced expiry is built), when the entry carries none, or when the
-- entry is the token-shaped seed (it has no @ttl_ms@ field).
--
-- §4.4 (0.8.3.26): "A handshake mint's lifetime is its policy entry's." An entry
-- that is expired, or whose @parent@ is expired or revoked, "still matches and
-- grants nothing" ('matchPolicyEntry'): it suppresses @default@, and "what the
-- floor alone grants is minted as above" — so the matched entry's @ttl_ms@ applies
-- whether the entry is live or dead. Its @expires_at@ is a ceiling only for "a mint
-- under a LIVE entry" (§6.2 configure), so a dead entry's is not applied.
deriveSeedGrants :: Peer -> Word64 -> Entity -> Text -> IO ([Value], Maybe Word64, Maybe Word64)
deriveSeedGrants p now remotePeer remotePid = do
  matched <- matchPolicyEntry p now (entHash remotePeer) (Just remotePid)
  let mLive = case matched of Just (PolicyLive e) -> Just e; _ -> Nothing
  policyGrants <- maybe (pure []) (seedEntryGrants p) mLive
  pure
    ( if null policyGrants then discoveryFloor else discoveryFloor ++ policyGrants
    , matched >>= matchedPolicyEntity >>= policyEntryTtl
    , mLive >>= policyEntryExpiry
    )

-- | What policy resolution matched ('matchPolicyEntry'): a LIVE entry, or a DEAD one,
-- which matches, grants nothing and suppresses @default@ — with its entity when it is
-- held (expired, revoked under, or not decoding, F12), without when the path is bound
-- to an entity this peer does not hold (-F F15).
data PolicyMatch = PolicyLive Entity | PolicyDead (Maybe Entity)

-- | The matched entry's entity, when this peer holds it (live or dead).
matchedPolicyEntity :: PolicyMatch -> Maybe Entity
matchedPolicyEntity (PolicyLive e) = Just e
matchedPolicyEntity (PolicyDead me) = me

-- | §6.2 "Resolution: exact-match-or-default-fallback" — the ONE entry-matching
-- function, shared by the handshake ('deriveSeedGrants') and @capability:request@
-- (F1): an exact match on the identity's hex, then on its Base58 peer-id (the
-- pre-contact form, when known), then @default@; 'Nothing' when none is bound (the
-- caller has no policy entry). A matching entry suppresses the fallback even when
-- its grants are empty.
--
-- §6.2 (0.8.3.26): "An entry that is expired, or whose @parent@ is expired or
-- revoked, still matches and grants nothing: it suppresses the fallback exactly as
-- an entry with empty @grants@ does, so a restriction never lapses into
-- @default@." Resolution therefore stops at the first BOUND entry; the 'Bool' is
-- whether it is live ('entryLive'). A reader treats a dead entry as granting
-- nothing — never as unbound.
--
-- -F F15 (core PROPOSAL-POST-0.8.4-F Amendment 5 §14.2): a policy path BOUND to an
-- entity this peer does not hold MATCHES — resolution finds an entry by its path, and
-- the binding is at the path — and is DEAD ('PolicyDead' 'Nothing'): it grants
-- nothing and suppresses @default@ ("losing state never widens what a peer honors",
-- §1.12 P-12). Every reader of the matched entry reads it through here: the
-- handshake mint and @renew@ ('deriveSeedGrants'), and @capability:request@'s ceiling.
-- A dead entry that is not held has no field to read, so no @ttl_ms@ either: what
-- it grants is the floor, with no lifetime from it.
-- BEFORE (until 2026-12-07): the entry was read with 'Store.getAt', which answers
-- 'Nothing' for a bound path whose bytes are missing exactly as for an unbound one, so
-- resolution fell through to the Base58 entry and then @default@.
matchPolicyEntry :: Peer -> Word64 -> ByteString -> Maybe Text -> IO (Maybe PolicyMatch)
matchPolicyEntry p now identityHash mPeerId = do
  let base = "/" <> peerLocal p <> "/system/capability/policy/"
      at path = do
        mh <- Store.hashAt (peerStore p) path
        me <- maybe (pure Nothing) (Store.getByHash (peerStore p)) mh
        case (mh, me) of
          -- -F F12: an entry stored here that does not decode MATCHES (it is found
          -- by its path), grants nothing and suppresses @default@ — dead, never
          -- absent and never live ('policyEntryDecodes').
          (_, Just e)
            | not (policyEntryDecodes e) -> pure (Just (PolicyDead (Just e)))
            | otherwise -> do
                ok' <- entryLive p now e
                pure (Just (if ok' then PolicyLive e else PolicyDead (Just e)))
          -- -F F15: bound, and the bound entity is not held — dead, never absent.
          (Just _, Nothing) -> pure (Just (PolicyDead Nothing))
          (Nothing, _) -> pure Nothing
  firstJustM
    ( [at (base <> hexOf identityHash)]
        ++ [at (base <> pid) | Just pid <- [mPeerId]]
        ++ [at (base <> "default")]
    )

-- | -F F12 (Amendment 3 §12.3): does an entity stored at a policy path DECODE as a
-- policy entry? "A stored entry at a policy path whose @minted_under@ is present and
-- not a @system/hash@, or that otherwise does not decode as a policy entry" is DEAD
-- at every reader: it matches, grants nothing, and suppresses @default@ (§3.6: a
-- grant the verifier cannot read grants nothing; §5.1: losing state never widens).
-- Every reader of a policy entry — the handshake mint and @renew@ ('deriveSeedGrants')
-- and @capability:request@ — resolves through 'matchPolicyEntry', which calls this.
--
-- Two shapes are stored at a policy path (§6.9a.0):
--
--   * @system/capability/policy-entry@ decodes when, per its type: @minted_under@ is
--     absent, null (§1.3: absent) or a byte string ('mintedUnderLink'); @grants@ is
--     present and an array; @peer_pattern@ is present and a text string; @expires_at@
--     and @ttl_ms@ are each absent, null or an unsigned integer; @notes@ absent, null
--     or text. The members of @grants@ are not judged here: an unreadable entry is
--     skipped where it is read (§3.6, 'Cap.grantReadable'), as in any token.
--   * the token-shaped seed (@system/capability/token@, the peer's own) decodes when
--     its @minted_under@ is absent, null or bytes; its signature is judged by
--     'seedEntryGrants'.
--
-- Any other type stored at a policy path does not decode, and neither does an entity of
-- either type whose @data@ is not a map ('dataIsMap'; core 0.8.4.10 §6.2 Withdrawal: "one
-- that does not decode (its @data@ not a map included)").
-- BEFORE (until 2026-12-08): a token-shaped entry whose @data@ was a CBOR integer, text
-- string or array decoded ('field' reads every key of a non-map as absent, so its
-- @minted_under@ read as absent): matched LIVE at the readers (granting nothing — it has
-- no @grants@ — and suppressing @default@, the same verdict as dead) and judged an own-act
-- root by the withdrawal naming, which read complete. A policy-entry-typed non-map
-- already failed on its @grants@.
-- BEFORE (until 2026-12-07): an entry of another type, or a policy entry whose
-- @ttl_ms@ was not an integer, read as LIVE (its grants applied — none for another
-- type — and an ill-typed @ttl_ms@ as no lifetime at all); a token-shaped entry's
-- @minted_under@ was not read.
policyEntryDecodes :: Entity -> Bool
policyEntryDecodes e
  | not (dataIsMap e) = False
  | entType e == "system/capability/policy-entry" =
      muOk
        && isArray (field e "grants")
        && isText (field e "peer_pattern")
        && optional isUInt "expires_at"
        && optional isUInt "ttl_ms"
        && optional (isText . Just) "notes"
  | entType e == "system/capability/token" = muOk
  | otherwise = False
  where
    muOk = either (const False) (const True) (mintedUnderLink e)
    isArray (Just (VArray _)) = True
    isArray _ = False
    isText (Just (VText _)) = True
    isText _ = False
    isUInt (VUInt _) = True
    isUInt _ = False
    optional good k = case field e k of
      Nothing -> True
      Just VNull -> True
      Just v -> good v

-- | Is the entity's @data@ a map? An entity whose @data@ is not a map does not decode as
-- stored authority at either home (core 0.8.4.10 §6.2 Withdrawal: "its @data@ not a map
-- included"); 'field' reads every key of a non-map as absent, so without this test such
-- an entity reads as a token carrying no @minted_under@ — an own-act root.
dataIsMap :: Entity -> Bool
dataIsMap e = case entData e of
  VMap _ -> True
  _ -> False

-- | Is a policy entry live at @now@ (§6.2 Mints at a caller's request, rule 3)? The
-- ONE stored-authority predicate ('storedAuthorityLive'), against DURABLE state (the
-- content store and the marker set; @configure@ persisted the chain, B5). The
-- token-shaped seed is the peer's own and has neither field.
entryLive :: Peer -> Word64 -> Entity -> IO Bool
entryLive p now e
  | entType e /= "system/capability/policy-entry" = pure True
  | otherwise = do
      resolve <- Store.snapshotContentFn (peerStore p)
      tree <- Store.snapshotTreeMember (peerStore p)
      pure (storedAuthorityLive resolve (tree . Cap.revocationMarkerPath (peerLocal p)) now e)

-- | The walk from a piece of stored authority this peer minted at a caller's request —
-- a handler grant @register@ bound, or a policy entry @configure@ bound — to the root
-- it rests on: the entry, then its @minted_under@ (S-15 rule 3's link, so named by B
-- C-10; a grant stored before the rename carries @parent@), then each token's own §5.5
-- @parent@, to the link with neither. Resolved from DURABLE state only (B5 persisted
-- the chain at mint). 'Nothing' when a link does not resolve, the walk revisits a
-- hash, or it runs past 64 links (§4.10(b)'s depth, as 'Cap.collectChain' bounds it).
storedWalk :: (ByteString -> Maybe Entity) -> Entity -> Maybe [Entity]
storedWalk resolve = go (0 :: Int) []
  where
    go depth acc current
      | depth > 64 = Nothing
      | entHash current `elem` map entHash acc = Nothing
      | otherwise =
          let acc' = current : acc
           in case mintedUnderLink current of
                -- a minted_under present and not a byte string does not decode:
                -- the walk fails, so every reader refuses the entry
                Left () -> Nothing
                Right (Just ph) -> resolve ph >>= go (depth + 1) acc'
                Right Nothing -> case bytesField current "parent" of
                  Nothing -> Just (reverse acc')
                  Just ph -> resolve ph >>= go (depth + 1) acc'

-- | A stored entry's @minted_under@, READ ONCE for every reader (F6's one predicate,
-- 'storedWalk', and F3/F9's naming, 'issuedRootsFor'): absent → @Right Nothing@; a
-- byte string → @Right (Just h)@; present and anything else → @Left ()@, an entry
-- that DOES NOT DECODE (-F §11.3: "An entry that does not decode … still fails the
-- naming closed"; the readers refuse it). A CBOR @null@ is absent (§1: "MUST treat
-- it as equivalent to absent for application logic").
--
-- BEFORE (until 2026-12-07, alignment round A2): both readers asked
-- @bytesField e "minted_under"@, which answers 'Nothing' for a text string or an
-- integer as it does for an absent field — so such an entry walked as a PEER-OWN
-- grant (no link: validity only, no revocation walk) and was admitted at dispatch
-- and at policy resolution, and the naming SKIPPED it as carrying no link.
mintedUnderLink :: Entity -> Either () (Maybe ByteString)
mintedUnderLink e = case field e "minted_under" of
  Nothing -> Right Nothing
  Just VNull -> Right Nothing
  Just (VBytes h) -> Right (Just h)
  Just _ -> Left ()

-- | S-15 rule 3's reader check over stored authority — THE ONE PREDICATE both readers
-- of a stored @minted_under@ call: handler-grant dispatch ('validateOwnGrant', §6.8)
-- and policy-entry resolution ('entryLive', read at authenticate, renew and
-- @request@). The walk resolves ('storedWalk'); every link of it is valid now (S-8's
-- one predicate, §5.5 Validity); and, where the entry carries a link, S-7's
-- @is_revoked@ holds of no link of it. Signatures and linkage were verified when the
-- chain was persisted and cannot change, so neither is asked; §5.5 chain linkage is
-- not run across @minted_under@ (the entry is not a link).
--
-- -F F6 (core PROPOSAL-POST-0.8.4-F Amendment 1 §10.1; §5.1 *A stored entry carrying
-- @minted_under@ does not read its root's record*): the root's issuance record is NOT
-- read here. A dropped record ends the root's presentation at this peer (§5.2 step 4b)
-- and nothing built under it; a @revoke@ ends both.
-- BEFORE (2026-12-01 to 2026-12-07): -41-C F9 (§6.8 item 5's "the root's issuance
-- record"): 'validateOwnGrant' re-read the root's record and 'entryLive' did not — the
-- split -F Amendment 1 rules on. 'entryLive' also checked only the @minted_under@
-- token's own validity, not every link's.
--
-- -H H1 (core PROPOSAL-POST-0.8.4-H DRAFT 1; "every caller of this function: … stored
-- authority (§6.5)"): every link of the persisted chain past the entry itself — the
-- @minted_under@ token and each @parent@ above it — is a @system/capability/token@
-- ('Cap.isCapabilityToken'), or the entry is refused (a handler grant: 403
-- permission_denied at dispatch-time grant validation; a policy entry: dead). The
-- entry is not a link: a handler grant's own type is tested by 'validateOwnGrant', a
-- policy entry's by 'policyEntryDecodes'.
-- BEFORE (until 2026-12-07): the walk read no link's type.
--
-- K-08l-1 (core 0.8.4.11 §5.5 *Validity*, arch -08-l §3.1: "a stored-authority walker
-- judges every link for validity (§6.2 rule 3), so the @created_at@ test applies there
-- too"): every link of the walk — the entry itself, its @minted_under@ token, each
-- @parent@ to the root — is judged by §5.5's four tests in their order, the
-- @created_at@ test first ('Cap.validityAt', the request path's one predicate).
-- BEFORE (until 2026-12-08): 'Cap.validityAt' read the interval alone, so an entry or
-- a link with @created_at > now + S@ and a past @not_before@ was live here.
storedAuthorityLive :: (ByteString -> Maybe Entity) -> (ByteString -> Bool) -> Word64 -> Entity -> Bool
storedAuthorityLive resolve revoked now e = case storedWalk resolve e of
  Nothing -> False
  Just walk ->
    all Cap.isCapabilityToken (drop 1 walk)
      && all (\l -> Cap.validityAt now l == Cap.Valid) walk
      && (length walk == 1 || not (any (Cap.isRevoked revoked resolve) walk))

-- | The matched entry's @expires_at@ (an absolute timestamp, B3).
policyEntryExpiry :: Entity -> Maybe Word64
policyEntryExpiry e
  | entType e == "system/capability/policy-entry" = uintField e "expires_at"
  | otherwise = Nothing

-- | The matched entry's @ttl_ms@ (a duration); the token-shaped seed has none.
policyEntryTtl :: Entity -> Maybe Word64
policyEntryTtl e
  | entType e == "system/capability/policy-entry" = uintField e "ttl_ms"
  | otherwise = Nothing

firstJustM :: Monad m => [m (Maybe a)] -> m (Maybe a)
firstJustM [] = pure Nothing
firstJustM (m : ms) = m >>= \case Just x -> pure (Just x); Nothing -> firstJustM ms

-- ── -K K3: the issuance record (post-0.8.3.33 DRAFT 2, §5.1) ──────────────────
--
-- "Every root whose granter is the local peer ... that the peer would honor if
-- presented to it, is recorded by binding @system/capability/issued/{hex(h)}@ to its
-- content hash @h@. The operation that signs the root writes the record BEFORE the
-- root leaves the peer. If the write fails, the operation fails (@500
-- storage_error@, @507 storage_full@) and delivers nothing." The bound entity is the
-- token itself.
--
-- THE SITES, found by subject (every 'mintTokenLinked' whose granter is this peer and
-- that has no @parent@):
--
--   * @authenticate@ / @renew@, and the initiator's own @authenticate.grant@ —
--     'mintGrantFor' (this peer never hands back a cached token: it mints afresh at
--     every authenticate, so the reuse clause has no site here);
--   * @capability:request@ — 'mintBounded' with no parent (a @delegate@ child is NOT
--     recorded: its chain's root is);
--   * the built-in handlers' own grants at boot — 'installBootstrapHandler';
--   * the §6.9a L0 owner capability — 'createPeer'.
--
-- Examined and NOT a site: the handler grant @register@ mints ('registerHandler'):
-- it carries @minted_under@, so presented it is refused (§5.2 step 3, C-10) — not a
-- root "the peer would honor if presented to it" (A-HS-K-1). No other root is signed
-- by this peer: the remaining 'signEntity' calls sign EXECUTEs, responses and
-- session proofs, never a capability.
--
-- A record is not authority (root trust still needs the signature and chain). It
-- holds its token (it is a binding), as K3 intends.
recordIssued :: Peer -> Entity -> IO (Either Outcome ())
recordIssued p token = do
  t <- nowMs
  sweepIssuedRecords p t
  r <- Store.tryBind (peerStore p) (Cap.issuedRecordPath (peerLocal p) (entHash token)) token
  pure $ case r of
    Right _halted -> Right () -- a Phase 1 halt is not a failed write (K7)
    Left Store.FaultFull -> Left (errMsg 507 "storage_full" "issuance record write failed")
    Left Store.FaultError -> Left (errMsg 500 "storage_error" "issuance record write failed")

-- | -K §3.2 / §5.1 (SHOULD): "After @expires_at + S@ a record decides nothing, and a
-- peer SHOULD drop it. A root with no @expires_at@ keeps its record." Run at every
-- record write, so the record set is bounded by the live roots it issued. A read
-- that fails drops NOTHING; an unbind that fails stops the sweep. Dropping only
-- narrows (an unrecorded root is refused), so the discard record R
-- ('Cap.discardRecordR') need not move for it.
--
-- THE THRESHOLD IS @expires_at + S_MAX@, not @+ S@ (A-HS-K-2 in the ambiguity log): a
-- record does still decide something after @expires_at + S@ — with it an expired root
-- answers @403 capability_expired@ (after scope), without it @403 capability_denied@
-- (at the chain step), and @expires_at + S@ is exactly the instant the root first
-- reads as expired. "After" admits any later instant, so the sweep waits @S_MAX@
-- (300 s) and the expired answer stays observable for that long.
-- Since 0.8.3.34 the record is §5.2 step 4b, after validity, so a dropped record no
-- longer moves an expired root's answer (it stays @capability_expired@) and A-HS-K-2's
-- premise is gone. The S_MAX threshold is kept: dropping later than @+ S@ is still
-- the SHOULD, and nothing now observes the difference.
sweepIssuedRecords :: Peer -> Word64 -> IO ()
sweepIssuedRecords p t = do
  r <- Store.tryBindingsUnder (peerStore p) (Cap.issuedBase (peerLocal p) <> "/")
  case r of
    Left _ -> pure ()
    Right recs -> go [path | (path, tok) <- recs, Just ex <- [uintField tok "expires_at"], t >= ex, t - ex >= Cap.skewSMax]
  where
    go [] = pure ()
    go (path : rest) = do
      u <- Store.tryUnbindIfBound (peerStore p) path
      case u of
        Left _ -> pure ()
        Right _ -> go rest

-- | -F F14 (Amendment 5 §14.1): what the withdrawal naming ('issuedRootsFor') returns —
-- "what it judged", which "cannot be read as complete" while anything is unjudged.
data Naming = Naming
  { namedRoots :: [Entity]
  -- ^ every root judged to be the identity's and unrevoked, deduplicated by hash
  , unjudgedPaths :: [Text]
  -- ^ the entries (or listings) that could not be judged; empty iff complete
  }
  deriving (Show)

-- | -F F14: a naming is complete iff it left nothing unjudged. A withdrawal whose
-- naming is not complete is not complete.
namingComplete :: Naming -> Bool
namingComplete = null . unjudgedPaths

-- | -F F3 (core PROPOSAL-POST-0.8.4-F §4, widened by Amendment 1 §10.2; §6.2
-- *Withdrawal reaches live connections*: MUST be able to name, SHOULD expose): every
-- unrevoked root (F10: expired or not) whose grantee is @identityHash@ and which this peer holds,
-- "through its issuance record or as a link of a chain a stored entry carrying
-- @minted_under@ persisted". A complete withdrawal is the policy write, then @revoke@
-- of every root this names. An identity can hold several: a mint revokes nothing (F1).
--
-- THE KEYSTONE'S IMPLEMENTATION (decided, for every M1 peer alike): the union,
-- deduplicated by root hash, of
--
--   (a) the roots named through the issuance records (§5.1: every root is recorded at
--       mint — authenticate's, renew's, the dialer's grant and @request@'s alike);
--   (b) for every stored handler grant (@system/capability/grants/…@) and every stored
--       policy entry (@system/capability/policy/…@) that carries @minted_under@ (or,
--       on an entry stored before C-10's rename, @parent@ — 'storedWalk' follows it on
--       a grant and a policy entry alike, so an entry the reader admits through it is
--       one this names): the root of its persisted
--       chain ('storedWalk': @minted_under@ first, then each token's @parent@, to the
--       link with neither), named if its grantee is the identity and it is
--       unrevoked. -F F9 (Amendment 2 §11.3): "whatever the state of that chain's
--       other links" — an entry its readers refuse ('storedAuthorityLive': an
--       expired or revoked interior link) is NOT skipped; only the root is filtered.
--       An entry whose chain does not resolve is unjudged (F14, below), not a skip.
--       No issuer check (§5.5 Root trust admitted every stored root when it was
--       persisted).
--
-- -F F14 (Amendment 5 §14.1) — IT NAMES WHAT IT CAN AND REPORTS WHAT IT CANNOT JUDGE
-- ('Naming': the roots named, and the paths left unjudged; complete iff that list is
-- empty). An entry of stored authority the naming cannot judge does not stop it: "the
-- naming names every root it can judge and reports that it is incomplete, and a
-- withdrawal is not complete while such an entry is stored." Unjudged, each by the
-- path it was read at: a listing whose read fails (the listed prefix); a record that
-- is listed but not held, binds a root other than the one its path names, or names no
-- grantee; a stored entry that is bound but not held (F15), whose @minted_under@ is
-- present and not a byte string, whose persisted chain does not resolve, cycles or
-- runs past 64 links ('storedWalk'), or whose root names no grantee; and a root whose
-- marker cannot be read (its revocation is not judged, so it is not named).
-- BEFORE (until 2026-12-07, -F F9 §11.3's last sentence): every one of those FAILED
-- THE NAMING CLOSED ('Left'), so one entry anyone could store where the naming reads
-- left the withdrawal naming nothing at all.
--
-- -F F10 (Amendment 3 §12.1): "every UNREVOKED root", expired or not — THE NAMING READS
-- NO CLOCK. The filter on the root is one thing, a marker, which no clock changes; an
-- expired root still held is named (a clock that steps back would read it valid
-- again). The @Word64@ argument is the caller's clock and is read by nothing: kept so
-- that no caller's clock can change the answer, and so the exported signature holds.
-- BEFORE (until 2026-12-07): a root at or past @expires_at + S@ at @now@ was skipped.
--
-- -F F11 (§12.2), as F14 (§14.1) states its subject: the naming reads THE AUTHORITY
-- THIS PEER STORES — "an entry a reader at this peer honors by its @minted_under@" —
-- and nothing else: "An entity elsewhere that carries a field of that name is not
-- authority, and the naming does not read it." It reads three prefixes, every one in
-- this peer's own namespace (§1.4): the issuance records
-- (@/{local}/system/capability/issued/@) and the two homes of a stored
-- @minted_under@, and nothing under @app/@ or another peer's namespace. The homes are
-- two, and both are read below: @register@'s handler
-- grant (@system/capability/grants/{pattern}@) and @configure@'s policy entry
-- (@system/capability/policy/{peer_pattern}@). No other operation of this peer writes
-- the field ('mintTokenLinked' with @"minted_under"@ is called by @register@ alone;
-- @configure@ sets it on the entry), and this core peer hosts no extension that stores
-- one (no @peer_config@).
issuedRootsFor :: Peer -> ByteString -> Word64 -> IO Naming
issuedRootsFor p identityHash _now = do
  let st = peerStore p
      local = peerLocal p
      recBase = Cap.issuedBase local <> "/"
      grantBase = "/" <> local <> "/system/capability/grants/"
      policyBase = "/" <> local <> "/system/capability/policy/"
      -- F14: a listing whose read fails leaves its whole prefix unjudged.
      listed what r = either (const (Left what)) Right r
  recsR <- listed recBase <$> Store.tryBoundUnder st recBase
  grantsR <- listed grantBase <$> Store.tryBoundUnder st grantBase
  policyR <- listed policyBase <$> Store.tryBoundUnder st policyBase
  resolve <- Store.snapshotContentFn st
  treeRead <- Store.snapshotTreeRead st
  -- Each entry: 'Right' (Just root) named, 'Right' Nothing judged and not named
  -- (another identity's, revoked, or carrying no link), 'Left' path unjudged.
  let markerRead path h = case treeRead (Cap.revocationMarkerPath local h) of
        Left _ -> Left path
        Right m -> Right (isJust m)
      -- a root: named, skipped (another identity's, revoked), or unjudged. F10: no
      -- expiry test — an expired root is named.
      judge path r = case bytesField r "grantee" of
        Nothing -> Left path
        Just g
          | g /= identityHash -> Right Nothing
          | otherwise -> (\rv -> if rv then Nothing else Just r) <$> markerRead path (entHash r)
      fromRecord (path, h, me) = case me of
        Nothing -> Left path
        Just e
          | hexOf h /= T.drop (T.length recBase) path || entHash e /= h -> Left path
          | otherwise -> judge path e
      fromStored (path, _, me) = case me of
        -- F15: a stored entry bound and not held cannot be judged.
        Nothing -> Left path
        Just e
          -- A2: a minted_under present and not a byte string does not decode.
          | Left () <- mintedUnderLink e -> Left path
          -- No link (and no pre-C-10 @parent@, which 'storedWalk' follows): the
          -- entry rests on no root of another's; nothing to name through it.
          | Right Nothing <- mintedUnderLink e
          , not (isJust (bytesField e "parent")) ->
              Right Nothing
          -- -F F9 (Amendment 2 §11.3): the walk to the root, "whatever the state of
          -- that chain's other links"; only the ROOT is judged ('judge': grantee,
          -- unrevoked). A chain that does not resolve is unjudged (F14).
          -- BEFORE (2026-12-07, Amendment 1): an entry 'storedAuthorityLive' refused
          -- (an expired or revoked interior link, an unresolved link) was SKIPPED, so a
          -- withdrawal missed the root of an entry refused today and live tomorrow.
          | otherwise -> case storedWalk resolve e of
              Nothing -> Left path
              Just walk -> judge path (last walk)
      perEntry f = either (\base -> [Left base]) (map f)
      -- F14 (K-07i-1 alignment AL-D, 2026-12-07): an entry at an authority home that does not
      -- decode cannot be judged, so it is LISTED; 'fromStored' still walks a byte-string
      -- @minted_under@ it carries and names that root ("names every root it can judge"), as
      -- go, swift and lean read it. At the grants home "decodes" is a token whose
      -- @minted_under@ is absent, null or bytes; at the policy home, 'policyEntryDecodes'.
      -- At both, the entity's @data@ is a map ('dataIsMap', F-14 (d)).
      -- BEFORE (K-07i-1 build): an undecodable entry whose @minted_under@ walked was judged,
      -- and the naming read complete.
      -- BEFORE (until 2026-12-08): neither home asked for a map, so a token whose @data@
      -- was an integer, text string or array read @minted_under@ as absent, was judged an
      -- own-act root ('fromStored': nothing to name through it), and the naming read complete.
      undecodable decodesAt = either (const []) (\es -> [Left pth | (pth, _, Just ent) <- es, not (decodesAt ent)])
      grantDecodes ent = dataIsMap ent && entType ent == "system/capability/token" && either (const False) (const True) (mintedUnderLink ent)
      results =
        perEntry fromRecord recsR ++ perEntry fromStored grantsR ++ perEntry fromStored policyR
          ++ undecodable grantDecodes grantsR ++ undecodable policyEntryDecodes policyR
      dedupOn key = go' []
        where
          go' _ [] = []
          go' seen (x : xs)
            | key x `elem` seen = go' seen xs
            | otherwise = x : go' (key x : seen) xs
  pure
    Naming
      { namedRoots = dedupOn entHash [r | Right (Just r) <- results]
      , unjudgedPaths = dedupOn id [u | Left u <- results]
      }

-- | Mint a root capability token granted by us to @granteeHash@. Signs it,
-- returns @(token, signature)@.
mintToken :: Peer -> ByteString -> Maybe ByteString -> [Value] -> IO (Entity, Entity)
mintToken p granteeHash parent grants = do
  t <- nowMs
  mintTokenAt p t granteeHash parent Nothing grants

-- | 'mintToken' with @created_at@ supplied by the caller and §5.6's MIN_DEFINED
-- ceiling attached, so a computed @expires_at@ is guaranteed relative to the SAME
-- instant that lands in the token (§5.10 also wants the evaluation timestamp
-- sampled once per verdict rather than re-read per term).
--
-- @Nothing@ for the expiry means no term was defined and the token genuinely has
-- no expiry -- the ONLY "no bound" spelling. @Just v@ is emitted verbatim,
-- including @v == created_at@, which §5.6 rule 2 requires for @ttl_ms == 0@ and
-- which means "already expired at every observable instant", not "unbounded".
mintTokenAt :: Peer -> Word64 -> ByteString -> Maybe ByteString -> Maybe Word64 -> [Value] -> IO (Entity, Entity)
mintTokenAt = mintTokenLinked "parent"

-- | 'mintTokenAt' naming its link field: @"parent"@ for a §5.5 chain link, or
-- @"minted_under"@ for S-15 rule 3's link from a grant minted at a caller's request
-- to the caller's token (core post-0.8.3.25 B C-10: never a chain link).
--
-- 0.8.3.34 §5.1 *Across a restart* and §3.6: this peer is memory-only, so it takes
-- the second branch, and every root it mints after a start must differ from every
-- root it minted before. Every runtime mint — root, self-delegated child, handler
-- grant — carries a @nonce@ of 16 CSPRNG bytes, chosen here and never taken from a
-- request [MUST]. Configured authority MAY omit it; this peer carries it there too.
-- (In IO for that draw.) BEFORE (until 2026-11-27): no nonce, and the mint was a pure
-- function of its inputs, so two mints of one grant in one millisecond were one root.
mintTokenLinked :: Text -> Peer -> Word64 -> ByteString -> Maybe ByteString -> Maybe Word64 -> [Value] -> IO (Entity, Entity)
mintTokenLinked linkField p createdAt granteeHash parent expiresAt = mintTokenCarrying linkField p createdAt granteeHash parent expiresAt Nothing

-- | 'mintTokenLinked' with core 0.8.4.18 rule 4's carried depth (-N): a token minted at a
-- caller's request, or at a handshake under a live entry's chain, carries the
-- @max_delegation_depth@ 'Cap.mintCaveats' gives ('Nothing': none). Never a ttl caveat,
-- which clamps the token's own @expires_at@ instead.
mintTokenCarrying :: Text -> Peer -> Word64 -> ByteString -> Maybe ByteString -> Maybe Word64 -> Maybe Word64 -> [Value] -> IO (Entity, Entity)
mintTokenCarrying linkField p createdAt granteeHash parent expiresAt maxDelegationDepth grants = do
  nonce <- getRandomBytes 16 :: IO ByteString
  let dat =
        VMap
          ( [ (VText "granter", VBytes (idIdentityHash (peerIdentity p)))
            , (VText "grantee", VBytes granteeHash)
            , (VText "grants", VArray grants)
            , (VText "created_at", VUInt createdAt)
            , (VText "nonce", VBytes nonce)
            ]
              ++ maybe [] (\e -> [(VText "expires_at", VUInt e)]) expiresAt
              ++ maybe [] (\ph -> [(VText linkField, VBytes ph)]) parent
              ++ maybe [] (\d -> [(VText "delegation_caveats", VMap [(VText "max_delegation_depth", VUInt d)])]) maxDelegationDepth
          )
      token = makeEntity "system/capability/token" dat
      sgn = signEntity (peerIdentity p) token
  pure (token, sgn)

-- | The handshake mint (B2 of the M1 round; post-0.8.3.25 S-7 rev 11 as the analysis
-- keeps it). @expires_at = created_at + ttl_ms@ of the MATCHED policy entry when it
-- has one (landed §5.6 rule 2: @ttl_ms: 0@ gives @expires_at = created_at@; rule 3: an
-- unrepresentable sum is DROPPED, so no @expires_at@); absent → none.
--
-- "A handshake never returns a capability that is revoked, or not valid now" (rev
-- 10, kept): this peer mints afresh at every authenticate, and a mint in the same
-- millisecond as an earlier one for the same key and grants is BYTE-IDENTICAL to it —
-- so if that earlier token was revoked the new one is too. A collision with a marker
-- steps @created_at@ BACK one millisecond and mints again (the means the text's note
-- names), never forward past the clock.
-- Since 0.8.3.34 every mint carries a fresh @nonce@ ('mintTokenLinked'), so no mint is
-- byte-identical to an earlier one and the step-back is unreachable; it is kept as a
-- no-op guard. BEFORE (until 2026-11-27): the step-back was the live defence.
handshakeMint :: Peer -> Word64 -> ByteString -> [Value] -> Maybe Word64 -> IO (Entity, Entity)
handshakeMint p t0 kh grants ttl = handshakeMintCapped p t0 kh grants ttl Nothing Nothing

-- | 'handshakeMint' with the matched entry's @expires_at@ as a further ceiling
-- (B4, revision 14 S-15: "its token's @expires_at@ is no later than the entry's").
--
-- core 0.8.4.18 §4.4 (-N, Am. 5): @carry@ is 'handshakeCarry''s — the token carries the
-- depth it gives and its lifetime is clamped within the chain's least
-- @max_delegation_ttl@ ('Nothing': the entry imposes none).
handshakeMintCapped :: Peer -> Word64 -> ByteString -> [Value] -> Maybe Word64 -> Maybe Word64 -> Maybe Cap.MintCarry -> IO (Entity, Entity)
handshakeMintCapped p t0 kh grants ttl entryExp carry = go (0 :: Int) t0
  where
    go n t = do
      minted@(token, _) <-
        mintTokenCarrying "parent" p t kh Nothing
          (Cap.minDefined [ttl >>= Cap.addTtl t, entryExp, carry >>= Cap.carryTtlTerm t])
          (carry >>= Cap.mcDepth)
          grants
      marked <- isJust <$> Store.hashAt (peerStore p) (Cap.revocationMarkerPath (peerLocal p) (entHash token))
      if marked && t > 0 && n < 4096 then go (n + 1) (t - 1) else pure minted

-- ── §6.13(b) handler-facing outbound dispatch ─────────────────────────────────

-- | Build, sign (as the local peer), and send an outbound EXECUTE through the
-- §6.11 reentry seam on the serving connection (@connOutbound@), returning the
-- correlated EXECUTE_RESPONSE envelope. Present on every peer even though no core
-- handler originates — a runtime-registered handler (§6.13a) may.
-- | Send an outbound EXECUTE through the §6.11 reentry seam.
--
-- @granterPeers@ and @capSignatures@ are PLURAL (GUIDE-CONFORMANCE §7a.1,
-- 0.8.2.19) so a K-of-N root can present every granter identity and every link
-- signature; the ordinary single-granter case is a list of one. Every member goes
-- into @included@ because §5.5's chain walk resolves granters and signers BY HASH
-- out of that map — a granter left out is a link the verifier cannot reach, which
-- fails closed and reads as the peer refusing the credential form rather than as a
-- carrier we truncated.
--
-- The AMBIENT arm carries no credential ('Nothing' selects it), so the EXECUTE
-- carries no @capability@ field and the bundle carries no cap, granter or
-- cap-signature. It still authenticates as this peer — §5.2a's auth class is a
-- separate question from whether any capability covers the request.
outboundDispatch ::
  Peer ->
  Conn ->
  Text -> -- uri
  Text -> -- operation
  Entity -> -- params
  Maybe Value -> -- resource
  Maybe Entity -> -- capability (Nothing = the §1.4 PD-2 ambient arm)
  [Entity] -> -- granter peers
  [Entity] -> -- capability signatures
  Maybe Word64 -> -- per-request deadline, ms (GUIDE-CONFORMANCE §7a.1b); Nothing = none
  IO OutboundResult
-- | A fresh outbound request_id: 16 random bytes, hex. A resend is a new request
-- (§4.2a, 0.8.3.27; F108, first as carried-request DRAFT 4), so an id never repeats. It was a counter on
-- this connection (made atomic after a cross-talk race, 2026-10-01), and a counter
-- that restarts with each connection gives a resend after a reconnect its first
-- send's id — over a binding that adds no default expires_at, its first send's bytes,
-- so a kept answer to the first verifies on the second (go found the same, go 6506c3e).
nextOutRequestId :: Conn -> IO Text
nextOutRequestId _ = hexOf <$> (getRandomBytes 16 :: IO ByteString)

outboundDispatch p conn uri operation params resource mcapability granterPeers capSignatures mdeadline = do
  mSend <- readIORef (connOutbound conn)
  case mSend of
    Nothing -> pure OutUnavailable -- no reentrant connection → seam unavailable
    Just send -> do
      requestId <- nextOutRequestId conn
      mremote <- readIORef (connRemote conn)
      -- §3.2: the audience is the session's peer — the one this request is for.
      chanK <- readIORef (connChannel conn)
      t <- nowMs
      -- §4.2a (0.8.3.27): on a binding that is not secure every
      -- authored request is carried, so it carries its author's expiry.
      let exec0 = makeExecuteTo (remotePeerId <$> mremote) requestId uri operation params resource (idIdentityHash (peerIdentity p)) (entHash <$> mcapability)
          exec = if chanSecure chanK then exec0 else withFields exec0 [(VText "expires_at", VUInt (t + 60000))]
          execSig = signEntity (peerIdentity p) exec
          credCarried = case mcapability of
            Nothing -> []
            Just capability ->
              (entHash capability, capability)
                : [(entHash e, e) | e <- granterPeers ++ capSignatures]
          included =
            credCarried
              ++ [ (idIdentityHash (peerIdentity p), idPeerEntity (peerIdentity p))
                 , (entHash execSig, execSig)
                 ]
      -- Amendment DRAFT 2, D-6 (sender half, MUST): a connect EXECUTE is sent
      -- with no author and no capability — on this GENERAL path too, not only on
      -- the session's own renew. Until DRAFT 2 a dispatch-outbound naming
      -- system/protocol/connect was authored, signed and credentialed like any
      -- other request. ('outboundWithin' refuses such a request as a belt.)
      if isConnectPath uri
        then send mdeadline (Envelope (makeConnectExecute requestId operation params) [])
        else send mdeadline (Envelope exec included)

-- ── connect handler (§4.1, §4.2, §4.4, §4.6, §4.7 — core 0.8.3.26) ────────────

-- | The connect operations this peer implements: @authenticate@ (§4.6) and
-- @renew@ (§4.4). The session itself — the key exchange and the responder's first
-- frame — is the transport's ('responderFirstFrame'); there is no @hello@
-- request and no nonce (§4.7: the binding @h@ replaced the issued nonce).
--
-- §4.7's refusal order: (1) pre-admission is the transport's; (2) an unimplemented
-- connect operation is 501 in any state; (3) state — a second @authenticate@ is
-- 409 with its parameters not evaluated; then authenticate's (4)–(7) and §4.6's
-- steps 1–3. Before establishment 'dispatch' hands this handler nothing but
-- @authenticate@ (§4.2).
connectHandler :: Peer -> Conn -> Entity -> [(ByteString, Entity)] -> IO Outcome
connectHandler p conn exec included = do
  established <- readIORef (connEstablished conn)
  case field exec "operation" of
    Just (VText "authenticate")
      | established -> pure (errOc 409 "connection_already_established")
      | otherwise -> authenticateOp
    Just (VText "renew")
      | established -> renewOp
      | otherwise -> pure (errOc 401 "authentication_failed")
    -- §4.7 step 2 (§3.3's 501 row): a well-formed connect operation this peer does
    -- not implement is 501 unsupported_operation in any state. That includes
    -- `ping` (§4.2: an example, EXTENSION-NETWORK's) and `hello`, which is no
    -- longer a request (§4.1: the responder's first frame).
    Just (VText other)
      | not (T.null other) -> pure (errMsg 501 "unsupported_operation" ("connect: " <> other))
    -- §4.7 step 4: an operation name absent or not a text string is STRUCTURE.
    _ -> pure (errMsg 400 "invalid_request" "connect: operation absent or not text")
  where
    authenticateOp = do
      binding <- readIORef (connBinding conn)
      chan <- readIORef (connChannel conn)
      case authRefusal chan binding of
        Left o -> pure o
        Right (claimed, publicKey, mgrant) -> do
          let remotePeer = peerEntityOfPubkey publicKey
              remote = Remote claimed (entHash remotePeer) remotePeer
          -- -K K3: the token is minted and RECORDED first; a failed record write
          -- fails the authenticate (500/507) and the session is NOT established.
          mintGrantFor p remotePeer claimed >>= \case
            Left refusal -> pure refusal
            Right minted -> do
              writeIORef (connRemote conn) (Just remote)
              writeIORef (connPeerGrant conn) mgrant
              writeIORef (connEstablished conn) True
              pure (grantOutcome minted)

    -- §4.4 connect:renew: what the authenticate exchange would deliver now, on the
    -- session's peer; counts against §4.10(h), 429 rate_limited past it.
    renewOp
      | Just o <- connectStructureRefusal exec = pure o
      | otherwise = renewBody
    renewBody = do
      admitted <- admitHandshake p
      mremote <- readIORef (connRemote conn)
      case mremote of
        _ | not admitted -> pure (errOc 429 "rate_limited")
        Nothing -> pure (errOc 401 "authentication_failed")
        Just remote -> deliverGrant remote

    -- §4.4 (0.8.3.26): "Both ends grant by one rule: floor ∪ the granter's policy
    -- entry for that identity", the matched entry's ttl_ms as its lifetime, live or
    -- dead, and a live entry's expires_at as its ceiling. A dead matched entry
    -- grants nothing beyond the floor (§6.2).
    deliverGrant remote =
      -- -K K3: the record write failed, so the mint failed: 500 / 507, no token.
      either id grantOutcome <$> mintGrantFor p (remotePeerEntity remote) (remotePeerId remote)

    grantOutcome (token, sgn) =
      let grantResult =
            makeEntity "system/capability/grant" (VMap [(VText "token", VBytes (entHash token))])
       in okI
          [ (entHash token, token)
          , (idIdentityHash (peerIdentity p), idPeerEntity (peerIdentity p))
          , (entHash sgn, sgn)
          ]
          grantResult

    -- §4.7 steps 4–7 (= §4.6 step 0), then §4.6 steps 1–3, the FIRST failure
    -- answering. 'Right' carries the identity to establish.
    authRefusal chan binding = do
      let invalid what = Left (errMsg 400 "invalid_request" ("authenticate: " <> what))
      -- (4) STRUCTURE, the EXECUTE's own connect members (D-6, D-7).
      maybe (Right ()) Left (connectStructureRefusal exec)
      auth <- maybe (invalid "params absent") Right (entityField exec "params")
      let arr key = case field auth key of
            Nothing -> ArrAbsent
            Just (VArray l) | Just ts <- traverse asText l -> ArrOk ts
            _ -> ArrBad
          asText = \case VText s -> Just s; _ -> Nothing
          protos = arr "protocols"
          hashFormats = arr "hash_formats"
          keyTypes = arr "key_types"
          lacks v = \case ArrOk l -> v `notElem` l; _ -> False
          -- `grant: {type_ref: "system/capability/grant"}` names a type, not
          -- `core/entity`: on the wire it is a BARE VALUE RECORD `{token}` (NTS §2.8 —
          -- implementations MUST NOT wrap a named-type value as an entity envelope). An
          -- envelope has no `token` member, so it is not of its declared type (§4.7 step 4).
          mgrant = case field auth "grant" of
            -- -41-A Z-h / CSF-14: nothing at authenticate resolves `token`, so a
            -- `system/hash` that decodes is of its type, and `ZERO_HASH` (Z1) or a
            -- hash naming nothing establishes; the grant then confers nothing. Only one
            -- that does not decode (`h''`, Z-i) or has a wrong width under a format this
            -- peer runs is not of its declared type. BEFORE (until 2026-12-01):
            -- 'Cap.wellFormedHash', which refused the zero hash with 400.
            Just v@(VMap _) | Just t <- bytesField (makeEntity "system/capability/grant" v) "token"
                            , Cap.classifyHash t `notElem` [Cap.HashMalformed, Cap.HashWrongWidth]
                            -> Just (makeEntity "system/capability/grant" v)
            _ -> Nothing
      -- (4) STRUCTURE — §3.8's declaration is the membership: every member not
      -- declared optional present and of its type, every optional one of its type
      -- when present, a peer_id that decodes, and the floor format (§4.5a item 1b:
      -- authenticate crosses before a format is negotiated).
      claimed <- maybe (invalid "peer_id absent or not text") Right (textField auth "peer_id")
      publicKey <- maybe (invalid "public_key absent or not bytes") Right (bytesField auth "public_key")
      kt <- maybe (invalid "key_type absent or not text") Right (textField auth "key_type")
      case protos of
        ArrOk (_ : _) -> Right ()
        _ -> invalid "protocols absent, empty or not a text array"
      case hashFormats of ArrBad -> invalid "hash_formats not a text array"; _ -> Right ()
      case keyTypes of ArrBad -> invalid "key_types not a text array"; _ -> Right ()
      _ <- maybe (invalid "timestamp absent or not an unsigned integer") Right (uintField auth "timestamp")
      case field auth "grant" of
        Nothing -> Right ()
        Just _ -> case mgrant of
          Just _ -> Right ()
          _ -> invalid "grant not a system/capability/grant record {token}"
      parts <- maybe (invalid "peer_id does not decode") Right (peerIdDecodes claimed)
      if BS.take 1 (entHash auth) /= BS.singleton 0x00 || BS.take 1 (entHash exec) /= BS.singleton 0x00
        then invalid "not authored under the floor format (ECFv1-SHA-256)"
        else Right ()
      -- (5) protocols — §8.4's identifiers, compared once a version is shared.
      if lacks "entity-core/1.0" protos then Left (errOc 400 "incompatible_protocol") else Right ()
      -- (6) hash_formats — absent defaults to the floor (§4.5).
      if lacks "ecfv1-sha256" hashFormats then Left (errOc 400 "incompatible_hash_format") else Right ()
      -- (7) key types: authenticate.key_type itself, the key type the peer_id
      -- encodes, a peer_id in a form §1.5 does not admit (0.8.3.21 — a key-type
      -- fact, ordered here, never step 3), a public_key of the wrong length for the
      -- key type (§4.6 Hardening), and the key_types accept-set (mutual
      -- verifiability).
      if kt /= "ed25519"
        || BS.length publicKey /= 32
        || pidKeyType parts /= 0x01
        || not (Cap.isCanonicalPeerIdT claimed)
        || lacks "ed25519" keyTypes
        then Left (errOc 400 "unsupported_key_type")
        else Right ()
      -- §4.6 step 1, session binding: THE included proof (§4.6 step 1, §4.7
      -- 0.8.3.26 — exactly one; zero or two-plus fails closed, 401) with role
      -- "initiator", peer_id = authenticate.peer_id, binding = this session's h,
      -- and (K-1) channel = the binding this session runs: a mismatch is a failed
      -- proof, on every binding.
      let identity = peerEntityOfPubkey publicKey
          carried =
            [ makeEntity (entType e) (entData e) -- hash recomputed (§4.6 Hardening)
            | (_, e) <- included
            , entType e == "system/protocol/connect/session-proof"
            ]
          proofs =
            [ pr
            | [pr] <- [carried]
            , textField pr "role" == Just "initiator"
            , textField pr "peer_id" == Just claimed
            , maybe False (\b -> not (BS.null binding) && b == binding) (bytesField pr "binding")
            , proofNamesThisChannel chan pr
            , proofCoversDeclarations chan pr auth
            ]
      if null proofs then Left (errOc 401 "authentication_failed") else Right ()
      -- §4.6 step 2, proof of possession: a signature whose target is the proof's
      -- content hash, whose signer is the identity built from {public_key,
      -- key_type}, verifying against public_key. Absent and invalid are both 401.
      -- Post-0.8.3.29 DRAFT 2 F160 items 1-2: 'signatureVerifies' — ANY such
      -- signature that verifies satisfies the step (it already was an any-of).
      -- The identity is built from authenticate's own {public_key, key_type}, one
      -- value: nothing is selected from included (§4.6 is unaffected by item 3).
      let signs pr = signatureVerifies (entHash pr) (entHash identity) identity included
      if any signs proofs then Right () else Left (errOc 401 "authentication_failed")
      -- §4.6 step 3, identity binding, in the one form.
      if bindsPeerId publicKey claimed then Right () else Left (errOc 401 "identity_mismatch")
      Right (claimed, publicKey, mgrant)

-- | Amendment DRAFT 2 — §4.7 step 4 (structure) for the EXECUTE's own members on
-- a connect operation, judged only for an operation that passed steps 2 and 3:
--
-- * __D-6__: a connect EXECUTE carrying @author@ or @capability@ is @400
--   invalid_request@. Ignoring them would serve an authored, possibly carried
--   @renew@ as the carrier's own session operation (the seam collapse §4.2a's
--   partition exists to prevent); verifying them breaks pre-establishment
--   @authenticate@.
--
-- 0.8.3.40 (@once@ leaves the core): D-7's refusal of @once: true@ here is
-- withdrawn. @once@ is an unknown member and is ignored (§2.10), so a @renew@
-- carrying it is served. BEFORE (until 2026-12-01): @once: true@ was 400 at this step.
connectStructureRefusal :: Entity -> Maybe Outcome
connectStructureRefusal exec
  -- Amendment DRAFT 3, D-13 (F155 a), with D-6: each of the four binds a request
  -- to an author, and a connect operation has no author and no signature, so on
  -- one they are claims nobody signed. Until DRAFT 3 an unauthored audience or
  -- expires_at on renew was ignored (200).
  | any (\k -> isJust (field exec k)) ["author", "capability", "audience", "expires_at"] =
      Just (errMsg 400 "invalid_request" "connect: a connect EXECUTE carries none of author, capability, audience and expires_at (section 4.2a)")
  | otherwise = Nothing

-- | The grant this peer delivers to an identity (§4.4: floor ∪ its policy entry for
-- that identity), minted now. Shared by @authenticate@, @renew@ and the
-- initiator's @authenticate.grant@.
--
-- -K K3 / its §4.2 text: "The token it mints, at authenticate or renew, is recorded
-- before the response is sent" — 'Left' is the failed record write, and then no token
-- is delivered.
--
-- -F F1 (core PROPOSAL-POST-0.8.4-F §4, §4.2 [MUST]): a mint revokes nothing. A token
-- minted for an identity, at authenticate or renew, at either end (this one function
-- serves authenticate, renew and the dialer's reciprocal grant), leaves every earlier
-- token of that identity as it was: no marker is written and no record is dropped
-- because this mint happened. An earlier token ends when it expires, is revoked, or its
-- record is dropped for the peer's own bound ('sweepIssuedRecords'); a withdrawal names
-- every one ('issuedRootsFor', -F F3).
-- BEFORE (until 2026-12-07): -P (0.8.3.38) and B1 (0.8.3.41) — a fresh mint wrote a
-- marker on the token the last handshake delivered to the same remote (a per-identity
-- slot, peerHandshakeLive, held under an MVar), and a marker that did not land failed
-- the mint and unbound the fresh record. So a renew on one session revoked the token in
-- use on every other, and what was registered or configured under it ended with it
-- (-F §1 C1-C3). Withdrawn by core -F with -E E1.
mintGrantFor :: Peer -> Entity -> Text -> IO (Either Outcome (Entity, Entity))
mintGrantFor p remotePeer remotePid = do
  t <- nowMs
  (grants, ttl, entryExp) <- deriveSeedGrants p t remotePeer remotePid
  carry <- handshakeCarry p t remotePeer remotePid
  minted@(token, _) <- handshakeMintCapped p t (entHash remotePeer) grants ttl entryExp carry
  recorded <- recordIssued p token
  pure (minted <$ recorded)

-- | core 0.8.4.18 §4.4 (-N, Am. 5): "A handshake mint is bounded by the caveats of the
-- chain its live policy entry was minted under [MUST]", renew included — what
-- 'Cap.mintCaveats' gives the chain the LIVE matched entry's @minted_under@ names, read
-- from durable state (the chain configure persisted), with the token in the child's
-- place. Where it denies (reachable only for an entry whose grants are empty, which
-- configure does not refuse), the handshake does not refuse: depth 0. An entry with no
-- @minted_under@ (the peer's own configuration) imposes none; a dead entry bounds
-- nothing it no longer grants.
-- PLANTS P-N-HS (no carry) / P-N-HS0 (a denial carries no depth) -> the oracle's
-- caveat_mint_handshake_* rows red.
--
-- The chain rule 4 reads for STORED authority ("a hop is a holder") is 'storedWalk''s: the head,
-- then each hop — @minted_under@ where the link carries it, else §5.5's @parent@ — from durable
-- state. OURS, decided 2026-12-21 (routed to arch): @minted_under@ is followed at EVERY hop. The
-- text: "the chain this rule reads is the grant followed by the chain its minted_under names",
-- and "every mint a handler makes on its own behalf, is bounded by the caveats of the caller whose
-- request created that authority"; a grant "carries no delegation_caveats of its own: a later mint
-- by the handler reads them through its minted_under". Read as §5.5's chain of the named token
-- alone, a handler two own-behalf hops down reads [G2, G1] and the caller's caveats drop out.
-- BEFORE (2026-12-21, first build): 'Cap.collectChain' over the named token (parent links only).
-- PLANT P-N-HOP (follow @parent@ only) -> test/M1NSpec.hs "N H" deny example red.
handshakeCarry :: Peer -> Word64 -> Entity -> Text -> IO (Maybe Cap.MintCarry)
handshakeCarry p t remotePeer remotePid = do
  matched <- matchPolicyEntry p t (entHash remotePeer) (Just remotePid)
  case matched of
    Just (PolicyLive e) | Right (Just mu) <- mintedUnderLink e -> do
      resolve <- Store.snapshotContentFn (peerStore p)
      pure $ resolve mu >>= storedWalk resolve >>= Just . Cap.mintCaveats t t
    _ -> pure Nothing

-- ── the session's frames (§4.1, §4.4, §4.6, §4.7) ─────────────────────────────

-- | This peer's session proof (§4.6) over the binding @h@ on the channel @chan@
-- (K-1), and its signature.
sessionProof :: Peer -> Text -> ChannelKind -> ByteString -> ByteString -> (Entity, Entity)
sessionProof p role chan declarations binding =
  let proof =
        makeEntity
          "system/protocol/connect/session-proof"
          ( VMap
              [ (VText "role", VText role)
              , (VText "peer_id", VText (peerLocal p))
              , (VText "binding", VBytes binding)
              , (VText "channel", VText (channelName chan))
              , (VText "declarations", VBytes declarations) -- K-2
              ]
          )
   in (proof, signEntity (peerIdentity p) proof)

-- | §4.6 step 1 / §4.7 (0.8.3.27): a proof's @channel@ names the binding this
-- session runs on (§4.0a). Absent, of another type, or another name: a failed
-- proof, on EVERY binding. (Until the fold this peer held absence to the rule on
-- @plain@ only, behind a switch that was OFF — 'foldTrigger', removed at 0.8.3.27.)
proofNamesThisChannel :: ChannelKind -> Entity -> Bool
proofNamesThisChannel chan pr = case field pr "channel" of
  Just (VText c) -> c == channelName chan
  _ -> False

-- | §4.6 step 1 / §4.7 (0.8.3.27): a proof's @declarations@ is the content hash of
-- the declaration it arrived with (the responder's hello, the initiator's
-- authenticate params), recomputed from its @{type, data}@ (§4.6 Hardening).
-- Absent, mistyped or another hash: a failed proof, on every binding.
proofCoversDeclarations :: ChannelKind -> Entity -> Entity -> Bool
proofCoversDeclarations _ pr decl = case field pr "declarations" of
  Just (VBytes d) -> d == entHash (makeEntity (entType decl) (entData decl))
  _ -> False

-- | The responder's first frame (§4.1, §4.4): root its @hello@ (§3.8, with
-- @skew_ms@, §5.5), @included@ its @system/peer@, its session proof (role
-- "responder", binding @h@) and the signature. Authored under the floor (§4.5a
-- item 1b). It answers no request.
responderFirstFrame :: Peer -> ChannelKind -> ByteString -> IO Envelope
responderFirstFrame p chan binding = do
  t <- nowMs
  pure (responderFirstFrameAt p chan binding t)

-- | 'responderFirstFrame' with its @hello@'s timestamp given: the frame is then a
-- function of its inputs (the tls13 exporter vector builds it from fixed ones).
responderFirstFrameAt :: Peer -> ChannelKind -> ByteString -> Word64 -> Envelope
responderFirstFrameAt p chan binding t =
  let hello =
        makeEntity
          "system/protocol/connect/hello"
          ( VMap
              [ (VText "peer_id", VText (peerLocal p))
              , (VText "protocols", VArray [VText "entity-core/1.0"])
              , (VText "timestamp", VUInt t)
              , (VText "hash_formats", VArray [VText "ecfv1-sha256"])
              , (VText "key_types", VArray [VText "ed25519"])
              , (VText "skew_ms", VUInt Cap.skewS)
              ]
          )
      (proof, sgn) = sessionProof p "responder" chan (entHash hello) binding
   in Envelope
        hello
        [ (idIdentityHash (peerIdentity p), idPeerEntity (peerIdentity p))
        , (entHash proof, proof)
        , (entHash sgn, sgn)
        ]

-- | Who a dial names (§4.7): a peer-id, or a discovery dial whose caller accepts
-- the received peer-id before anything is sent after the exchange.
data DialTarget = DialPeer Text | DialDiscover (Text -> IO Bool)

-- | The initiator's eight checks on the responder's first frame (§4.7), in order.
-- Any failure ends the session with no frame. 'Right' is the responder's identity.
verifyResponderFrame :: ChannelKind -> ByteString -> Maybe Text -> Envelope -> Either String Remote
verifyResponderFrame chan binding dialed env = do
  let root = envRoot env
      inc = map snd (envIncluded env)
      req what ok' = if ok' then Right () else Left what
  -- (1) the root is a hello
  req "root is not a hello" (entType root == "system/protocol/connect/hello")
  proof <- case [makeEntity (entType e) (entData e) | e <- inc, entType e == "system/protocol/connect/session-proof"] of
    [pr] -> Right pr
    _ -> Left "not exactly one session proof"
  ppid <- maybe (Left "proof peer_id absent") Right (textField proof "peer_id")
  -- (2) the proof's peer_id is the peer it dialed (a discovery dial: its caller's)
  req "proof peer_id is not the dialed peer" (maybe True (== ppid) dialed)
  -- (5) role "responder", binding = this initiator's own h, and (K-1) channel =
  -- the binding this session runs
  req "proof role is not responder" (textField proof "role" == Just "responder")
  req "proof binding is not this session's h" (bytesField proof "binding" == Just binding)
  -- §4.7 (0.8.3.27): the proof names the binding dialed (channel) and covers the
  -- hello it arrived with (declarations); either absent fails, on every binding
  req "proof names another channel" (proofNamesThisChannel chan proof)
  req "proof does not cover the hello's declarations" (proofCoversDeclarations chan proof root)
  -- (3) + (4) + (6) — post-0.8.3.29 DRAFT 2 F160 item 3, ONE condition on ONE
  -- candidate: "some system/peer in included has peer_id_of equal to it and a
  -- key_type the initiator can verify, and a signature in included over the proof,
  -- whose signer is that entity's content hash, verifies against that entity's key
  -- (signature_verifies). The three hold of one candidate; the frame passes if any
  -- candidate satisfies all three." Until K-33 this took the FIRST system/peer
  -- whose peer_id_of matched and judged it: a decoy with the same key and an extra
  -- data member (same peer_id, different hash) placed first ended the handshake.
  -- Item 6: the Remote recorded is THE candidate that satisfied the check — never
  -- re-selected from included. DRAFT 3 (F170): the candidate is THE IDENTITY
  -- ENTITY — "some system/peer in included whose content hash is the floor hash
  -- of its own {public_key, key_type} (§4.5a item 1a), with peer_id_of …"
  -- ('isIdentityEntity'). A system/peer with a further data member derives the
  -- same peer_id under another hash and is not it, EVEN IF its own signature over
  -- the proof verifies; so at most one candidate per key satisfies, and no
  -- tie-break exists. (Superseded: through DRAFT 2 this peer kept the FIRST
  -- satisfying candidate in included order — a decoy with an extra member that
  -- also signed the proof, planted first, was recorded as the responder's
  -- identity, and every later response, signed under the honest hash, was
  -- discarded.) Two system/peer entities in one frame are NOT refused (§4.4's
  -- "exactly one" is the session-proof's).
  let candidates =
        [ makeEntity (entType e) (entData e) -- hash recomputed
        | e <- inc
        , entType e == "system/peer"
        ]
      satisfies c =
        isIdentityEntity c
          && peerIdOf c == Just ppid
          && textField c "key_type" == Just "ed25519"
          && signatureVerifies (entHash proof) (entHash c) c (envIncluded env)
  peer <- case filter satisfies candidates of
    (c : _) -> Right c
    [] -> Left "no included system/peer that is the identity entity, derives the proof's peer_id, has a verifiable key_type and signed the proof"
  -- (7) the hello's peer_id equals the proof's and is canonical
  req "hello peer_id is not the proof's" (textField root "peer_id" == Just ppid)
  req "hello peer_id is not canonical" (Cap.isCanonicalPeerIdT ppid)
  -- (8) the hello carries every member §3.8 declares without optional: true, each
  -- of its type, and every optional one present of its type
  let textArr k = case field root k of
        Just (VArray l) -> all (\case VText _ -> True; _ -> False) l
        _ -> False
      optArr k = maybe True (const (textArr k)) (field root k)
  req "hello protocols absent or not a text array" (textArr "protocols")
  req "hello timestamp absent or not a uint" (isJust (uintField root "timestamp"))
  -- 0.8.3.40: `once_max_ms` is no longer a hello member (`once` left the core), so it
  -- is an unknown member and is not typed here. It was, from 0.8.3.27 until 2026-12-01.
  let optUInt k = maybe True (\case VUInt _ -> True; _ -> False) (field root k)
  req "hello optional member not of its type" (optArr "hash_formats" && optArr "key_types" && optUInt "skew_ms")
  Right (Remote ppid (entHash peer) peer)

-- | The initiator's @authenticate@ (§4.6): no @author@, no @capability@; params
-- the initiator's identity and declarations and — a serving peer that dials —
-- @grant@, its capability for the responder (§4.4); @included@ its system/peer,
-- its session proof (role "initiator", binding @h@), the signature, and the
-- grant's token and signature.
initiatorAuthenticate :: Peer -> ChannelKind -> ByteString -> Remote -> Text -> IO Envelope
initiatorAuthenticate p chan binding remote requestId = do
  t <- nowMs
  -- -K K3: the grant this dialer offers is a root it signs, so it is recorded before
  -- it leaves. `grant` is OPTIONAL in authenticate (§3.8): when the record write
  -- fails, the mint fails and the authenticate goes out WITHOUT a grant — nothing
  -- unrecorded is delivered, and the session itself does not depend on it.
  minted <- mintGrantFor p (remotePeerEntity remote) (remotePeerId remote)
  let ident = peerIdentity p
      grantFields = case minted of
        Right (token, _) ->
          [(VText "grant", entData (makeEntity "system/capability/grant" (VMap [(VText "token", VBytes (entHash token))])))]
        Left _ -> []
      grantCarried = case minted of
        Right (token, tokSig) -> [(entHash token, token), (entHash tokSig, tokSig)]
        Left _ -> []
      auth =
        makeEntity
          "system/protocol/connect/authenticate"
          ( VMap
              ( [ (VText "peer_id", VText (peerLocal p))
                , (VText "public_key", VBytes (idPublicKey ident))
                , (VText "key_type", VText "ed25519")
                , (VText "protocols", VArray [VText "entity-core/1.0"])
                , (VText "timestamp", VUInt t)
                , (VText "hash_formats", VArray [VText "ecfv1-sha256"])
                , (VText "key_types", VArray [VText "ed25519"])
                ]
                  -- the grant: a bare record, never an envelope (NTS §2.8)
                  ++ grantFields
              )
          )
      (proof, sgn) = sessionProof p "initiator" chan (entHash auth) binding
      exec = makeConnectExecute requestId "authenticate" auth
  pure
    ( Envelope
        exec
        ( [ (idIdentityHash ident, idPeerEntity ident)
          , (entHash proof, proof)
          , (entHash sgn, sgn)
          ]
            ++ grantCarried
        )
    )

-- | §3.13 (0.8.3.26) as ruled by post-0.8.3.25 close-out B, C-2: connection
-- state is keyed by session — @system/connection/{peer_id}/{session}@ — and
-- "the entity lives as long as its session. It is written at establishment and
-- removed at close or failure, and it is never persisted: a peer holds no
-- @system/connection@ entry at boot. No closed entries are kept."
-- Establishment binds it with @status: "active"@; close or failure UNBINDS it.
-- (Superseded: until C-2 close rebound it @status: "closed"@ and the newest 64
-- closed entries were kept — a durable write a stranger's handshake caused.)
recordConnection :: Peer -> Conn -> Text -> Text -> Bool -> IO ()
recordConnection p conn session address active = do
  mremote <- readIORef (connRemote conn)
  case mremote of
    Nothing -> pure ()
    Just remote -> do
      let path = "/" <> peerLocal p <> "/system/connection/" <> remotePeerId remote <> "/" <> session
      if not active
        then do
          prior <- Store.getAt (peerStore p) path
          case prior of
            Just e | entType e == "system/connection" -> Store.unbind (peerStore p) path
            _ -> pure ()
        else do
          t <- nowMs
          chan <- readIORef (connChannel conn)
          Store.bind (peerStore p) path $
            makeEntity
              "system/connection"
              ( VMap
                  [ (VText "peer_id", VText (remotePeerId remote))
                  , (VText "transport", VText "tcp")
                  , (VText "address", VText address)
                  , (VText "status", VText "active")
                  , (VText "established_at", VUInt t)
                  , ( VText "parameters"
                    , VMap
                        ( [ (VText "protocol_version", VText "entity-core/1.0")
                          , (VText "hash_format", VText "ecfv1-sha256")
                          -- §3.13 (0.8.3.27): "parameters.channel is required on every
                          -- record of a session, ecs included" — it was not written
                          -- until the post-fold review, and @suite@ named the ecs
                          -- suite on every binding.
                          , (VText "channel", VText (channelName chan))
                          ]
                            -- "suite — the binding's own suite or cipher suite": the
                            -- ecs suite; plain has none, and the tls13 cipher suite is
                            -- not carried to this record, so it is not claimed
                            ++ [(VText "suite", VText "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256") | chan == ChanEcs]
                        )
                    )
                  ]
              )

-- | §4.7 step 4's "a @peer_id@ that does not decode": exactly §7.4's
-- @decode_peer_id@ — not Base58, a malformed varint, or an empty digest. It does NOT
-- check the form (post-0.8.3.24 proposal rev 1, X-6): a value that decodes in a form
-- §1.5 does not admit, a wrong digest length included, is §4.7 step 7's key-type
-- fact, @400 unsupported_key_type@ (at @hello@ via 'Cap.isCanonicalPeerIdT'; at
-- @authenticate@ at §4.6 step 3's place). Until X-6 a key_type-0x01 id under an
-- allocated hash_type with a digest other than 32 bytes failed HERE, so
-- @Base58(01 00 ‖ 33 B)@ was @400 invalid_request@.
--
-- KNOWN TEXT GAP (reported, not a porter's choice): 0.8.3.24 §1.2's Status paragraph
-- still keeps @400 invalid_request@ for "a digest of the wrong length for its declared
-- types", and the proposal does not edit §1.2. This builds the proposal's ruling.
peerIdDecodes :: Text -> Maybe PeerIdParts
peerIdDecodes s = either (const Nothing) Just (parsePeerId (TE.encodeUtf8 s))

-- | A negotiated hello list: absent, present and a text array, or present and
-- not of its declared type (§4.7 step 4).
data HelloArr = ArrAbsent | ArrBad | ArrOk [Text]

-- ── tree handler (§6.3) ───────────────────────────────────────────────────────

-- | Every path the caller writes in @resource@ — each @targets@ entry and, since
-- amendment DRAFT 3's D-14, each @exclude@ entry — that is text (member types has
-- already refused a non-text one), for resource admission (F128, D-14).
resourcePaths :: Entity -> [Text]
resourcePaths exec = concatMap member ["targets", "exclude"]
  where
    member k = case field exec "resource" >>= (`mapGet` k) of
      Just (VArray xs) -> [t | VText t <- xs]
      _ -> []

-- | §1.4 / §5.4 path-flex validation before canonicalize.
--
-- Post-0.8.3.29 DRAFT 2: the target is NORMALIZED first (D-15 — @entity://{p}/x@
-- is @/{p}/x@, the scheme's @//@ is not an empty segment), and §1.4's path rules
-- are 'Cap.pathRulesHold' (D-16 — every C0 control and DEL, not the null byte
-- alone, and no @//@). Admission has already refused both on the wire; this is
-- the tree write's own consume-the-rule site.
--
-- @storage@ says whether the path is about to be STORED (a put): only then is the
-- first segment tested, as 'validate_absolute_path' (storage) tests it. A READ of
-- an absolute path whose first segment is not a peer-id is answered by scope and
-- then by what the tree holds — post-0.8.3.29 DRAFT 2 F164: "a concrete entry
-- whose first segment is not a peer-id is admitted and is answered by scope". Until
-- K-33 the get answered such a target 400 invalid_path here, after admission had
-- admitted it.
pathFlexOk :: Bool -> Text -> Bool
pathFlexOk storage target0
  | not (Cap.pathRulesHold target) = False
  | otherwise =
      let segs0 = T.splitOn "/" target
          (absOk, body0) =
            if "/" `T.isPrefixOf` target
              then case segs0 of
                -- validate_absolute_path (§5.4): a first segment that is a peer-id,
                -- and — 0.8.3.21 — not one in a form §1.5 does not admit.
                ("" : first : _) -> (not storage || (isPeerId first && not (Cap.nonCanonicalPeerSegment target)), drop 1 segs0)
                _ -> (False, segs0)
              else (True, segs0)
       in absOk
            && let body = case reverse body0 of ("" : rest) -> reverse rest; _ -> body0
                in all (\s -> not (T.null s) && s /= "." && s /= "..") body
  where
    target = normalizeUri target0

-- | What the handler needs from the dispatch chain, CARRIED rather than
-- recomputed (§6.3, 0.8.2.23). The dispatch-level check already resolved both;
-- recomputing invites the two to drift, and §6.8 is explicit that the authority is
-- selected by who named the path.
data DispatchCtx = DispatchCtx
  { dcExec :: Entity
  , -- | The caller's verified capability, 'Nothing' on an internal/bootstrap call.
    dcCallerCap :: Maybe Entity
  , -- | The OWNING handler's pattern (§6.3, 0.8.2.23). For the tree handler owner
    -- and runner coincide, so the distinction is not observable on the wire here —
    -- the field is named for the owner anyway, because that is the reading.
    dcPattern :: Text
  , -- | The OWNING handler's SERVE BOUND (§6.3 @serve_bound@, 0.8.3.2), resolved at
    -- the dispatch site from the handler entity + its own grant and carried beside
    -- the caller capability. It is a BOUND, never an authority: it is read only as
    -- the ceiling half of 'checkCallerPath'. 'Nothing' (no own grant) denies.
    dcServeBound :: Maybe Entity
  , -- | The frame the caller capability's @grant.resources@ are read in: its
    -- GRANTER's @peer_id@ (revision 14 §5, F93), resolved at the dispatch site.
    dcPrincipalFrame :: Text
  }

-- | §6.3's per-entry listing check for one child segment (0.8.2.21/.22).
--
-- An UNAUTHENTICATED context (no capability) is the bootstrap/internal path and is
-- NOT filtered: the filter's subject is "the caller's verified capability", and
-- where there is none there is no caller to narrow.
--
-- R-a (0.8.3.1/.2): the entry check is §6.8 ROW 1 — 'checkCallerPath', the
-- caller's capability AND the tree's serve bound (via 'pathPermitted') — and a
-- child the request's OWN @resource.exclude@ covers is OMITTED, capability or not:
-- a listing is the expansion of a prefix, and §5.4 says an excluded member of an
-- expansion is not acted on.
entryVisible :: Peer -> DispatchCtx -> Text -> Text -> Bool
entryVisible p ctx dir segment =
  let child = (if T.null dir || T.last dir == '/' then dir else dir <> "/") <> segment
   in not (coveredByCallerExclude (peerLocal p) child (dcExec ctx))
        && pathPermitted p ctx "get" child

-- | Render a directory listing, FILTERED per §6.3 (0.8.2.21/.22).
--
-- "When any handler returns a multi-entry result whose entries are tree paths,
-- each entry MUST be individually checked using @check_path_permission@. Entries
-- for which @check_path_permission@ returns DENY MUST be omitted. The result's
-- @count@ field MUST reflect the filtered entry count, not the source tree's total
-- count."
--
-- This is the read path at its highest volume and it is why 0.8.2.21 refused to
-- carve reads out of the caller-specified-path rule: an unfiltered listing
-- discloses the EXISTENCE of every binding under a prefix to a caller whose
-- capability covers none of them. A @count@ that still reports the source total is
-- that same disclosure in one field.
--
-- The DIRECTORY itself is deliberately NOT checked — §6.3 makes each ENTRY the
-- subject, and testing the prefix would deny a listing to a caller whose grant
-- covers children but not the node above them, which is the ordinary shape of a
-- narrowed grant.
buildListing :: Peer -> DispatchCtx -> Text -> IO Outcome
buildListing p ctx path =
  -- -K §11.1 (2026-11-18): "never a listing missing what the store could not read" —
  -- a read that fails partway is 500 storage_error, never a shorter 200.
  Store.tryListing (peerStore p) path >>= \case
    Left fault -> pure (storageFault fault)
    Right entries0 -> buildListingFrom p ctx path entries0

buildListingFrom :: Peer -> DispatchCtx -> Text -> [(Text, Maybe ByteString, Bool)] -> IO Outcome
buildListingFrom p ctx path entries0 =
  -- §6.3 `limit` / `offset` (primitive/uint, optional): entries ordered by segment,
  -- `offset` skipped, at most `limit` returned. -41-A Z6: `limit: 0` is a value and
  -- returns no entries; absent is the default (all). Not a uint → 400 invalid_params.
  -- BEFORE (until 2026-12-01): both were never read, so `limit: 0` listed everything.
  let prm = entityField (dcExec ctx) "params"
      uintParam k = case prm >>= (`field` k) of
        Nothing -> Right Nothing
        Just (VUInt n) -> Right (Just n)
        Just _ -> Left k
   in case (,) <$> uintParam "limit" <*> uintParam "offset" of
        Left k -> pure (errMsg 400 "invalid_params" ("get: " <> k <> " is not an unsigned integer"))
        Right (mLimit, mOffset) -> buildPage p ctx path entries0 mLimit (fromMaybe 0 mOffset)

buildPage :: Peer -> DispatchCtx -> Text -> [(Text, Maybe ByteString, Bool)] -> Maybe Word64 -> Word64 -> IO Outcome
buildPage p ctx path entries0 mLimit offset = do
  -- -E E3 (§6.3): the live tree is type-blind — a `system/deletion-marker` put at a path
  -- is an ordinary binding, listed like any other (live deletion is put with entity
  -- null). BEFORE (until 2026-12-07): a leaf bound to a deletion marker was omitted, so
  -- get and the listing disagreed about the same path.
  let visible = sortOn (\(seg, _, _) -> seg) (filter (\(seg, _, _) -> entryVisible p ctx path seg) entries0)
      paged = genericDrop offset visible
      entries = maybe paged (`genericTake` paged) mLimit
      -- §3.9 / type system §2.8: each entry is the BARE @system/tree/listing-entry@
      -- map @{hash?, has_children}@ — a field typed by a @type_ref@ carries its value,
      -- never an entity wrapping it (no @type@, @data@ or @content_hash@).
      -- BEFORE (until 2026-12-08, K-08r-1): each entry was wrapped as an entity.
      entryMap =
        map
          ( \(seg, mh, hasChildren) ->
              ( VText seg
              , VMap
                  ( (VText "has_children", VBool hasChildren)
                      : maybe [] (\h -> [(VText "hash", VBytes h)]) mh
                  )
              )
          )
          entries
  pure $
    ok
      ( makeEntity
          "system/tree/listing"
          ( VMap
              [ (VText "path", VText path)
              , (VText "entries", VMap entryMap)
              -- §3.9 `count`: "Total entries under prefix (in-scope filtered)" — the visible
      -- total, not the page. (Until 2026-12-01, the first day this peer paged, it
      -- was the page size.)
      , (VText "count", VUInt (fromIntegral (length visible)))
              , (VText "offset", VUInt offset)
              ]
          )
      )

-- | -41-A Z2: what a present @expected_hash@ asks of a put.
data PutCondition = Unconditional | CreateOnly | Replace ByteString

-- | §6.3's @put@ admission ladder (normative, 0.8.2.11).
--
-- @put@ is a RECEIPT path: the submitter authors the entity, the peer validates
-- what it received (§1.8 item 1) and MUST NOT author a submitted entity's
-- @content_hash@ on the submitter's behalf. Two ordered steps:
--
--   1. STRUCTURE — a map carrying a non-empty text @type@, a PRESENT @data@
--      (any CBOR value; null is a legal payload), and a @content_hash@ that is
--      a well-formed @system/hash@ whose total byte length matches its format
--      code (§1.2). Any failure → 400 @invalid_request@. A well-formed hash
--      naming a format code this peer cannot verify is the separate §1.2
--      ingest-dispatch case → 400 @unsupported_content_hash_format@.
--   2. HASH — carried @content_hash@ vs @content_hash({type, data})@.
--      Disagreement → 400 @hash_mismatch@.
--
-- Step 1 strictly precedes step 2 as a DATA DEPENDENCY, not a choice: step 2's
-- inputs are exactly what step 1 establishes, so a submission that is both
-- malformed and mis-hashed is step 1's and answers @invalid_request@.
--
-- Structural admission is not semantic validation: @data@ is never checked
-- against the type named by @type@.
admitPut :: Value -> Either Outcome Entity
admitPut v = do
  pairs <- case v of
    VMap ps -> Right ps
    _ -> refuse "invalid_request" "put: entity is not a map"
  let get k = lookup (VText k) pairs
  typ <- case get "type" of
    Just (VText t) | not (T.null t) -> Right t
    _ -> refuse "invalid_request" "put: entity.type absent, empty or not a text string"
  dataV <- case get "data" of
    Just d -> Right d
    Nothing -> refuse "invalid_request" "put: entity.data absent"
  carried <- case get "content_hash" of
    Just (VBytes b) -> Right b
    _ -> refuse "invalid_request" "put: entity.content_hash absent or not a byte string"
  (code, rest) <- case varintDecode carried of
    -- -41-C G9: a hash that does not decode (a truncated varint, or the format byte
    -- alone with no digest, `h'02'` included) is malformed whatever its code, and
    -- malformed wins over the format test. BEFORE (until 2026-12-01): `h'02'`
    -- reached the format test and answered unsupported_content_hash_format.
    Right (_, r) | BS.null r -> refuse "invalid_request" "put: entity.content_hash has no digest"
    Right r -> Right r
    Left _ -> refuse "invalid_request" "put: entity.content_hash is not a well-formed system/hash"
  digestLen <- case hashDigestLen code of
    -- §1.2 / §4.7 row 5 — well-formed, but this peer cannot interpret it. NOT
    -- invalid_request: the shape is fine, the algorithm is what we lack.
    Nothing -> refuse "unsupported_content_hash_format" "put: unsupported content_hash_format"
    Just n -> Right n
  if BS.length rest /= digestLen
    then refuse "invalid_request" "put: content_hash length does not match its format code"
    else case contentHash code typ dataV of
      Right computed
        | computed == carried ->
            -- The carried hash IS the entity's address; recomputing it into the
            -- store would be the authoring arm §6.3 forbids.
            Right (Entity typ dataV carried)
      _ -> refuse "hash_mismatch" "put: content_hash does not match content_hash({type, data})"
  where
    refuse code msg = Left (errMsg 400 code msg)

-- | Digest byte length for a @content_hash_format@ code per the §1.2 seed
-- table, or 'Nothing' when this peer cannot verify that code. The total wire
-- length is this plus the varint prefix, which is not a constant of the code
-- (§7.3): codes ≥ 0x80 occupy more than one byte.
--
-- __@0x00@ and @0x01@ only.__ @0x02@ (ECFv1-SHA-512) is ALLOCATED by §1.5 with a
-- defined 64-byte digest, and this peer used to verify it — @crypton@ ships
-- SHA-512, so an allocated code with a known algorithm looked computable and
-- therefore verifiable. That reading is withdrawn. §1.5 marks @0x02@ /Reserved/,
-- and all three ground-up implementations (go, rust, py) read /Reserved/ as
-- not-implemented and refuse it.
--
-- __The justification is the three-way convergence, NOT the wire vector that
-- surfaced it.__ Aligning a peer to a vector is authoring against the oracle;
-- aligning it to three independently written implementations is not, and those
-- three ARE independent convergence in a way 46 peers from one generator are not.
-- §1.5's @Status@ column never states what it obliges — that gap is routed as F55,
-- and until it is answered the conservative reading is the interoperable one.
--
-- @0x01@ STAYS: the crypto-agility corpus exercises SHA-384 and S2 goes red
-- without it. And the asymmetry is deliberate — __name the codes a peer can
-- VERIFY, not the codes its construction path will serialise__: 'contentHash'
-- will still emit a prefix for an unimplemented code on the forward-compat
-- construction path (§4.7), and this is the ingest surface, which is the one that
-- decides interop.
hashDigestLen :: Integer -> Maybe Int
hashDigestLen 0x00 = Just 32
hashDigestLen 0x01 = Just 48
hashDigestLen _ = Nothing

-- | Is a resource target a §5.4 PATTERN rather than a concrete path? A
-- resource-requiring operation takes a concrete path (0.8.2.20); a trailing @/@ is
-- a LISTING request rather than a pattern, so only a @*@ makes it one.
isPatternPath :: Text -> Bool
isPatternPath = T.any (== '*')

-- | -E E7 (§3.3): a non-empty target ending in @/@ names a listing (§1.4), never a
-- binding.
endsInSlash :: Text -> Bool
endsInSlash t = not (T.null t) && T.last t == '/'

-- | @get@ (§6.3). RESOLVE THE OPERATION FIRST; only then run the §3.3 ladder.
--
-- 'treeHandler' used to answer @(anyOperation, noResource)@ from one arm placed
-- ABOVE the unknown-operation arm, so @system\/tree:bogusop@ with no @resource@
-- answered a RESOURCE fault (@400 ambiguous_resource@) for an OPERATION fault —
-- while the same call WITH a resource correctly answered 501. The resource ladder
-- is reachable only for a KNOWN operation that takes a resource, which is what
-- splitting the handler into per-operation functions makes structural.
treeGet :: Peer -> DispatchCtx -> IO Outcome
treeGet p ctx = do
  -- §3.3's ladder runs on the EFFECTIVE list (0.8.2.20), never on
  -- `resource.targets`: a handler that counts the effective list and then indexes
  -- targets[0] has implemented the arithmetic completely and is still reading a
  -- path no authorization covered.
  let (eff, hadResource) = Cap.effectiveTargets (peerLocal p) (dcExec ctx)
  case eff of
    []
      -- THE TWO EMPTIES ARE DISTINCT HERE, AND THE OPERATION'S OWN SPECIFICATION
      -- IS WHAT SAYS SO. §3.3's "an empty effective list IS the absent case" is
      -- scoped "for an operation that REQUIRES a resource" (0.8.2.24, N7); `get`
      -- does not. For a resource-OPTIONAL operation 0.8.2.25 (N10) decides the
      -- present-but-empty case by whether the absent case is WIDER than the
      -- request — BROAD-RESULT refuses it, OPTIONAL-FILTER answers it empty — and
      -- requires the operation to declare which it is.
      --
      -- EXTENSION-TREE §2.2a (v4.11) is that declaration: `get` is
      -- resource-OPTIONAL and BROAD-RESULT, absent-case answer "the root listing",
      -- self-excluded case "400 path_required". Both arms are pinned by text and
      -- neither is this peer's choice.
      --
      -- Amendment DRAFT 3, D-10 (F151): with `resource` ABSENT this check is "the
      -- sole enforcement" (§6.3 item 2), so the handler checks the subject the
      -- request ranges over, as dispatch would have checked it had it been named:
      -- the listing's PREFIX, which for the empty target is the root. A denial is
      -- 403 capability_denied; the listing filter then judges each entry as
      -- before. A grant covering the root as a named target covers it absent, so
      -- under a catch-all grant this is the same 200 and the same listing as
      -- `targets: [""]`. Until DRAFT 3 the absent case went straight to the
      -- filter, and a child narrowed to one subtree got 200 with count 0 where
      -- naming the root got 403. (Core `get` only.)
      | not hadResource ->
          let root = "/" <> peerLocal p <> "/"
           in if not (pathPermitted p ctx "get" root)
                then pure (errMsg 403 "capability_denied" root)
                else buildListing p ctx root
      -- The self-excluded request: `resource` PRESENT, every target carved out by
      -- the caller's OWN exclude. Serving it the absent case "answers a request
      -- for one excluded path with a listing of the tree" (EXTENSION-TREE §2.2a) —
      -- the root listing is wider than what was asked for, which is what
      -- BROAD-RESULT means.
      | otherwise -> pure (errMsg 400 "path_required" "tree: effective target list is empty")
    [target]
      | not (pathFlexOk False target) -> pure (errMsg 400 "invalid_path" target)
      | T.null target || T.last target == '/' ->
          buildListing p ctx (canonicalize (peerLocal p) target)
      | isPatternPath target -> pure (errMsg 400 "malformed_resource" target)
      | otherwise -> do
          let path = canonicalize (peerLocal p) target
          -- §6.3: the handler MUST verify the CALLER's capability covers the path
          -- it is about to read. Not a secondary check — the dispatch-level check
          -- never saw this path if the caller excluded it.
          if not (pathPermitted p ctx "get" path)
            then pure (errMsg 403 "capability_denied" path)
            else do
              -- §6.3 `mode`: "entity" (default) | "hash". -41-A Z6: a present value
              -- is never the absent default, and one outside that set (`""`
              -- included, or not text) is `400 invalid_params` (§5.2: params.data is
              -- the handler's to judge). BEFORE (until 2026-12-01): anything but
              -- "hash" read as the default.
              case entityField (dcExec ctx) "params" >>= (`field` "mode") of
                Just m | m `notElem` [VText "entity", VText "hash"] ->
                  pure (errMsg 400 "invalid_params" "get: mode is \"entity\" or \"hash\"")
                mode -> do
                  me <- Store.getAt (peerStore p) path
                  case me of
                    Just e
                      -- R28 (-41-B DRAFT 9): a `system/hash` whose data IS the
                      -- byte string, never a map carrying it.
                      | mode == Just (VText "hash") -> pure (ok (makeEntity "system/hash" (VBytes (entHash e))))
                      | otherwise -> pure (ok e)
                    Nothing -> pure (errMsg 404 "not_found" path)
    _ -> pure (errMsg 400 "ambiguous_resource" "tree: more than one effective target")

-- | §6.8 ROW 1 at a tree access: §6.3's @check_caller_path@ (0.8.3.1; ceiling
-- 0.8.3.2) — the caller's verified capability, then the handler's serve bound,
-- one frame. Until 2026-10-01 this was ONE @check_path_permission@ call on the
-- caller's capability, which §6.3 now names as not row 1.
--
-- A context with NO capability is §6.8's peer-root row (/"A peer-root dispatch →
-- no check"/) — the bootstrap/internal path, which the wire never reaches (dispatch
-- refuses a capability-less EXECUTE before any handler). It stays as it was.
pathPermitted :: Peer -> DispatchCtx -> Text -> Text -> Bool
pathPermitted p ctx operation path = case dcCallerCap ctx of
  Nothing -> True
  Just cap -> checkCallerPathIn (peerLocal p) (dcPrincipalFrame ctx) operation path cap (dcServeBound ctx) (dcPattern ctx)

-- | @put@ (§6.3). The same ladder as 'treeGet', with the two empties COLLAPSED
-- rather than split: EXTENSION-TREE §2.2a (v4.11) declares @put@ resource-REQUIRED,
-- so §3.3's "an empty effective list IS the absent case" applies in its unscoped
-- form and both empties answer @path_required@. Same table @get@ cites, one row
-- down — the field is per-operation and neither answer is derivable from source.
--
-- NOTE THE CODE CHANGE 0.8.2.20 FORCED: this answered @ambiguous_resource@ for a
-- MISSING target, which 0.8.2.20 names as the exact inversion it forbids. The
-- remedies differ — /supply a resource/ is not /disambiguate your request/ — and
-- the code is what selects between them.
treePut :: Peer -> DispatchCtx -> IO Outcome
treePut p ctx = do
  let exec = dcExec ctx
      -- `hadResource` is deliberately not consulted: both empties collapse here.
      (eff, _hadResource) = Cap.effectiveTargets (peerLocal p) exec
  case eff of
    [] -> pure (errMsg 400 "path_required" "tree: put requires a resource target")
    [target]
      | not (pathFlexOk True target) -> pure (errMsg 400 "invalid_path" target)
      -- §3.3's concrete-path clause, -E E7: a single target that is a pattern, or ends
      -- in `/` (which names a listing, never a binding, §1.4), is 400 malformed_resource.
      -- BEFORE (until 2026-12-07): a trailing `/` was written as if it named a binding.
      | isPatternPath target || endsInSlash target -> pure (errMsg 400 "malformed_resource" target)
      | otherwise -> do
          let path = canonicalize (peerLocal p) target
          if not (pathPermitted p ctx "put" path)
            then pure (errMsg 403 "capability_denied" path)
            -- D6 (M1 round, revision 11 analysis): NO subtree is reserved. Writes
            -- under system/capability/revocations/, system/peer/… and the
            -- rest are governed by the ordinary capability check above, like every
            -- path — landed §6.2: "capabilities govern all writes; there is no
            -- mechanism to forbid raw tree:put, and there should not be". (Until this
            -- round the revocation and withdrawal sets refused every caller 403.)
            else do
              let params = entityField exec "params"
                  expected = params >>= (`field` "expected_hash")
                  -- §6.3: "When `entity` is absent or null: removes the binding at
                  -- the path." Nothing = a removal; Just raw = a write.
                  write = case params >>= (`field` "entity") of
                    Nothing -> Nothing
                    Just VNull -> Nothing
                    Just raw -> Just raw
              -- D DRAFT 3 item 2 (post-0.8.3.30): path check (above), then, for a
              -- write, `put` admission (structure, then hash), then the expected_hash
              -- precondition, then, for a removal, the binding test. A submission
              -- that is not an entity fails on every retry, so it answers 400 ahead
              -- of a 409 the caller could win by retrying.
              -- BEFORE (until 2026-11-03): admission ran last, after the precondition,
              -- so a tampered entity with a stale expected_hash answered 409 (F200).
              case traverse admitPut write of
                Left refusal -> pure refusal
                Right admitted -> case expectedCondition expected of
                 Left refusal -> pure refusal
                 Right cond -> do
                  current <- Store.hashAt (peerStore p) path
                  let casOk = case cond of
                        Unconditional -> True
                        CreateOnly -> current == Nothing
                        Replace h -> current == Just h
                  if not casOk
                    then pure (errMsg 409 "hash_mismatch" path)
                    else case admitted of
                      -- Revision 12 (S-9 withdrawn): a put under system/peer/… is an
                      -- ordinary authorized write of an entity; no type has a special
                      -- meaning there.
                      -- The result shape of a removal and an unbound path are not
                      -- stated in core; this follows the reference (404 not_found;
                      -- system/tree/put-result {removed: true}) and is logged
                      -- (SPEC-AMBIGUITY-LOG, A-K41-1).
                      -- BEFORE (v0.8.0 → 2026-10-26): 400 unexpected_params "put:
                      -- missing entity" — every removal refused.
                      Nothing -> removeAt path
                      Just e -> bindPut path e
    _ -> pure (errMsg 400 "ambiguous_resource" "tree: more than one effective target")
  where
    -- -41-A Z2 (§3.9 as amended): the key's PRESENCE decides whether the put is
    -- conditional. Absent: unconditional. `ZERO_HASH` (Z1, by value) or null (Z3: a
    -- field whose definition says what null means): CAS-create. Any other value that
    -- decodes as a well-formed `system/hash`: replace. One that does not decode, has
    -- a wrong width, or is not bytes: `400 invalid_params`; one under a format this
    -- peer does not run: `400 unsupported_content_hash_format` (malformed wins).
    -- Judged after the path check and admission, before the binding test.
    -- BEFORE (until 2026-12-01): read with bytesField, so a present null or a
    -- non-bytes value was the ABSENT case, an unconditional overwrite (the lost
    -- update -41-A closes), and h'' / h'00' were read as non-zero hashes (409).
    expectedCondition = \case
      Nothing -> Right Unconditional
      Just VNull -> Right CreateOnly
      Just (VBytes h) -> case Cap.classifyHash h of
        Cap.HashZero -> Right CreateOnly
        Cap.HashOk -> Right (Replace h)
        Cap.HashUnrun -> Left (errMsg 400 "unsupported_content_hash_format" "put: expected_hash names a format this peer does not run")
        _ -> Left (errMsg 400 "invalid_params" "put: expected_hash is not a well-formed system/hash")
      Just _ -> Left (errMsg 400 "invalid_params" "put: expected_hash is not a system/hash")
    -- Post-0.8.3.30 C DRAFT 2 §2 items 1, 3, 6: a put under system/signature/ is an
    -- ORDINARY write, governed by the caller's capability (checked above) like any
    -- other path — "a peer decides what its own tree holds, and a write by another
    -- party is a write under the capability it was granted". And the put persists
    -- the ENTITY and nothing else: "carrying persists nothing" holds without
    -- exception, so no signature and no system/peer the envelope's included carries
    -- is stored or bound.
    -- SUPERSEDED (both deleted by C): S-10 / D-17's slot predicate and its 400
    -- signature_path_conflict (a held slot, a verified binding never displaced), and
    -- D8's 'bindCarriedSignatures' (0.8.3.26 §6.5's first bullet, "an operation that
    -- binds an entity binds the verified signatures included carries over it").
    --
    -- -K (post-0.8.3.33 DRAFT 2) at the tree write, both arms through the store's
    -- fallible operations:
    --   * K8 / §3.3's 500 row: a bind or an unbind that FAILS is 500 storage_error
    --     (507 storage_full) — never 404, which is an answer of absence;
    --   * K7 / §6.10: a registered Phase 1 consumer that halts after the commit is
    --     207, the binding PRESENT, the halted consumers named — never a refusal.
    -- A tree:put to system/capability/issued/{hex(h)} is an ordinary write here, as
    -- every path is (-K §3.2 "Who may write it": under the caller's capability).
    bindPut path e = do
      r <- Store.tryBind (peerStore p) path e
      pure $ case r of
        Left fault -> storageFault fault
        Right [] -> ok (makeEntity "system/hash" (VBytes (entHash e)))
        Right halted -> partial (Just (entHash e)) halted
    removeAt path = do
      r <- Store.tryUnbindIfBound (peerStore p) path
      pure $ case r of
        Left fault -> storageFault fault
        -- core 0.8.4.20 §6.3 *put's result* (-M): a removal answers the hash now bound there,
        -- ZERO_HASH (§1.2), as a system/hash. BEFORE (until 2026-12-21):
        -- system/tree/put-result {removed: true}.
        Right (True, []) -> ok (makeEntity "system/hash" (VBytes (BS.replicate 33 0)))
        Right (True, halted) -> partial Nothing halted
        Right (False, _) -> errMsg 404 "not_found" path
    -- §3.3's 207 row names SYSTEM-COMPOSITION §2.7A's system/tree/partial-result,
    -- which is not in the vendored snapshot: its fields here are this peer's
    -- (A-HS-K-3 in the ambiguity log) — what was bound, and who halted.
    partial mh halted =
      Outcome
        207
        ( makeEntity
            "system/tree/partial-result"
            ( VMap
                ( maybe [] (\h -> [(VText "hash", VBytes h)]) mh
                    ++ [(VText "halted", VArray (map VText halted))]
                )
            )
        )
        []

treeHandler :: Peer -> DispatchCtx -> IO Outcome
treeHandler p ctx = case fromMaybe "" (textField (dcExec ctx) "operation") of
  "get" -> treeGet p ctx
  "put" -> treePut p ctx
  other -> pure (errMsg 501 "unsupported_operation" ("tree: " <> other))

-- ── capability handler (§6.2) ──────────────────────────────────────────────────

isZeroHash :: ByteString -> Bool
isZeroHash = BS.all (== 0)

-- | §3.6 rule 1 at mint (@configure@, @request@, @delegate@; 0.8.3.21): a @peers@
-- value that is neither @*@ nor a peer-id is refused — @400 invalid_request@ when it
-- does not decode as a peer-id (or is not a text string), @400
-- unsupported_key_type@ when it decodes in a form §1.5 does not admit. Stored policy
-- and minted capabilities therefore carry only peer-ids. 'Nothing': nothing to refuse.
mintPeersRefusal :: [Value] -> Maybe Outcome
mintPeersRefusal grants =
  listToMaybe
    [ o
    | g <- grants
    , Just pv <- [mapGet g "peers"]
    , pv /= VNull -- Q-R R1: a null `peers` is absent (§1), nothing to refuse
    , Just o <- [shape pv]
    ]
  where
    -- Reconciliation R3 (2026-10-02): a side that is present but NOT AN ARRAY is
    -- refused too. It used to be skipped, so `peers {include:"*"}` and
    -- `{include:["*"], exclude:"x"}` minted 200 — stored policy and a minted
    -- capability carrying a scope no receiver can read.
    shape pv = case pv of
      VMap _ ->
        listToMaybe
          [ o
          | side <- ["include", "exclude"]
          , Just vs <- [mapGet pv side]
          , not (side == "exclude" && vs == VNull) -- "scope.exclude or []" (P-1)
          , o <- case vs of
              VArray l -> [o' | Just o' <- map refusal l]
              _ -> [errMsg 400 "invalid_request" ("peers." <> side <> ": not an array")]
          ]
      _ -> Just (errMsg 400 "invalid_request" "peers: not a map")
    refusal = \case
      VText "*" -> Nothing
      VText t
        | Cap.isCanonicalPeerIdT t -> Nothing
        | Right _ <- parsePeerId (TE.encodeUtf8 t) -> Just (errMsg 400 "unsupported_key_type" ("peers: " <> t))
        | otherwise -> Just (errMsg 400 "invalid_request" ("peers: " <> t))
      _ -> Just (errMsg 400 "invalid_request" "peers: not a text value")

-- | §3.6 rule 1 at mint, the grant-readability instance (0.8.3.24; built as the
-- post-0.8.3.23 proposal's P-2, reconciled by Q-R): @configure@, @request@ and
-- @delegate@ refuse a requested grant that §5.2's @grant_readable@ rejects — not a
-- map; a REQUIRED dimension (@handlers@, @resources@, @operations@) absent or
-- @null@; a present dimension that is not @scope_readable@ (not a map · @include@ not
-- an array · @exclude@ present, non-null, not an array · a non-text element · a
-- @peers@ element neither @*@ nor a DECODING peer-id); @constraints@ / @allowances@
-- present, not @null@ and not a map — @400 invalid_request@, BEFORE the subset bound,
-- so @403 scope_exceeds_authority@ is only ever real excess. An absent or @null@
-- @peers@ is readable (it takes its default). A @peers@ element that decodes but is
-- not canonical (wrong hash_type, or — 0.8.3.24 — wrong digest length) is not this
-- refusal: it is 'mintPeersRefusal''s @400 unsupported_key_type@, checked after this
-- one. This is the mint-side spelling of 'Cap.grantReadable', separate only because
-- the @peers@ clause splits into two codes here.
mintReadabilityRefusal :: [Value] -> Maybe Outcome
mintReadabilityRefusal grants =
  listToMaybe
    [ errMsg 400 "invalid_request" why
    | g <- grants
    , Just why <- [grantUnreadable g]
    ]
  where
    -- Q-R (2026-10-03), the .23 grant type: a grant that is not a map (R3), and a
    -- REQUIRED dimension (handlers / resources / operations) missing or null (R2), is
    -- unreadable; a null `peers` is absent (R1). Until then a missing required
    -- dimension read as empty and MINTED, and a null `peers` was refused.
    grantUnreadable g@(VMap _) =
      listToMaybe
        ( [ d <> ": missing or null (a required dimension)"
          | d <- ["handlers", "resources", "operations"]
          , maybe True (== VNull) (mapGet g d)
          ]
            ++ [ d <> ": unreadable scope"
               | d <- ["handlers", "resources", "operations", "peers"]
               , Just v <- [mapGet g d]
               , v /= VNull
               , not (Cap.scopeWellTyped v && (d /= "peers" || peersDecode v))
               ]
            ++ [ k <> ": present, not null and not a map"
               | k <- ["constraints", "allowances"]
               , Just v <- [mapGet g k]
               , case v of VMap _ -> False; VNull -> False; _ -> True
               ]
        )
    grantUnreadable _ = Just "grant entry: not a map"
    peersDecode v = all elemOk (texts "include" ++ texts "exclude")
      where
        texts k = case mapGet v k of Just (VArray l) -> [t | VText t <- l]; _ -> []
        elemOk t = t == "*" || either (const False) (const True) (parsePeerId (TE.encodeUtf8 t))

-- | §5.4 at an authoring surface (core 0.8.4.13: "a capability any of whose
-- handlers or resources scope patterns canonicalizes to NEVER_MATCH MUST be refused —
-- 400 invalid_path at an authoring surface (§6.2 request / delegate)"): a requested
-- grant whose @handlers@ or @resources@ include or exclude carries such a pattern
-- (@*/x@) is refused before the subset bound, nothing minted. @operations@ and
-- @peers@ are not read (§5.4: "It does NOT reach operations or peers"). Checked after
-- readability and the @peers@ forms, so a grant failing both answers their
-- @invalid_request@ / @unsupported_key_type@.
-- BEFORE (until 2026-12-09): no mint read it; @*/x@ reached the subset bound, 403
-- scope_exceeds_authority (an include) or minted (an exclude: it carves out nothing).
mintUnmatchableRefusal :: Peer -> [Value] -> Maybe Outcome
mintUnmatchableRefusal p grants
  | Cap.grantsHaveUnmatchablePathPattern (peerLocal p) grants =
      Just (errMsg 400 "invalid_path" "a handlers or resources pattern canonicalizes to NEVER_MATCH (section 5.4)")
  | otherwise = Nothing

-- | §6.2's @{peer_pattern}@ at @configure@, classified in the post-0.8.3.24 proposal
-- rev 1's X-7 order — the first that applies decides:
--
--   1. the literal @default@ → the default entry;
--   2. @is_canonical_peer_id(p)@ (§5.2) → the Base58 form (a declared-form @0xFE@ id
--      included, X-5);
--   3. non-empty and every character a lowercase hex digit → the hex form if it is
--      @00@ followed by 64 hex digits (X-1), otherwise @400 invalid_request@;
--   4. @decode_peer_id(p)@ (§7.4) decodes → @400 unsupported_key_type@;
--   5. anything else (a partial prefix, a @/@, the empty string, Base58 that does
--      not decode) → @400 invalid_request@.
--
-- X-1: the hex form is the hex of the caller's @system/peer@ identity hash, which
-- §4.5a item 1a authors under ECFv1-SHA-256 on every home, so it is always @00@ + 64
-- hex (66) WHATEVER the active format. 0.8.3.24 (V-5) sized it by the active
-- format's code and digest length; on this SHA-256-only peer the width was the same,
-- but the derivation was the wrong one. X-7: §5.4's @is_peer_id@ 46-character floor
-- is NOT used here (Q-R R5 had put it ahead of the decode, so a 44-character
-- @Base58(01 00 ‖ 31 B)@ was @invalid_request@; it is now step 4's
-- @unsupported_key_type@, the same code it takes in @peers@), and a lowercase-hex
-- value is decided by step 3 before any Base58 decode (a 98-character hex string
-- with no @0@ decodes as Base58 and would otherwise be @unsupported_key_type@).
-- @invalid_peer_pattern@ is defined in no spec and is never emitted.
policyPatternRefusal :: Text -> Maybe Outcome
policyPatternRefusal pp
  | pp == "default" = Nothing
  | Cap.isCanonicalPeerIdT pp = Nothing
  | not (T.null pp) && T.all isLowerHexDigit pp =
      if isFloorHex then Nothing else Just (errMsg 400 "invalid_request" ("peer_pattern: hex form is 00 followed by 64 hex digits: " <> pp))
  | Right _ <- parsePeerId (TE.encodeUtf8 pp) = Just (errMsg 400 "unsupported_key_type" ("peer_pattern: " <> pp))
  | otherwise = Just (errMsg 400 "invalid_request" ("peer_pattern is none of default / hex / a Base58 peer-id: " <> pp))
  where
    isLowerHexDigit c = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
    isFloorHex = T.length pp == 66 && "00" `T.isPrefixOf` pp

-- | core 0.8.4.18 §6.2 *Mints at a caller's request* rule 4 (-N): what the PRESENTED
-- capability's chain carries to a mint made at @t@ ('Cap.mintCaveats', the minted
-- authority in the leaf's child's place). The chain resolves through the request's view;
-- it was verified there, so a link that does not resolve cannot occur, and reads as a
-- denial.
presentedCarry :: Resolver -> Word64 -> Entity -> Cap.MintCarry
presentedCarry view t cap = case Cap.collectChain view cap of
  Right chain -> Cap.mintCaveats t t chain
  Left _ -> Cap.MintCarry True Nothing (Just 0)

-- | The one mint path of @request@ and @delegate@. P-2's readability refusal, then
-- §3.6 rule 1's @peers@ refusal, sit FIRST, before the subset check: a minted
-- capability carries only readable scopes and peer-ids.
--
-- @policy@ is the matched policy entry's bound for @request@ (F1, landed §6.2
-- request steps 3-4): its grants are a second ceiling (403 @scope_exceeds_authority@
-- beyond it; an EMPTY entry refuses every non-empty request) and its @ttl_ms@ a
-- MIN_DEFINED term, and (B4, revision 14 S-15) its @expires_at@ an absolute one.
-- 'Nothing' when no entry matched — "step 3 only enforces bounds that exist" — and
-- always for @delegate@.
--
-- @bound@ is the authority the mint is attenuated from: the caller's PRESENTED
-- capability for @request@, the PARENT LINK for @delegate@ (§6.2 / §3.6 delegate:
-- "grants are a subset of parent's" — ⊆, so a child equal to its parent is
-- admitted). Its @expires_at@ is a MIN_DEFINED term either way. @boundFrame@ is
-- the frame @bound@'s resources are read in — its granter's ('boundFrameOf';
-- 'Nothing', an unresolvable granter, admits nothing).
--
-- @presentedView@ (core 0.8.4.18, -N) is the request's view for @request@ — the presented
-- capability's chain resolves through it for rule 4 — and 'Nothing' for @delegate@.
mintBounded :: Peer -> Maybe Entity -> Maybe Text -> Maybe ([Value], Maybe Word64, Maybe Word64) -> [Value] -> Maybe Word64 -> ByteString -> Maybe ByteString -> Maybe Cap.Resolver -> IO Outcome
mintBounded p0 _ _ _ reqGrants _ _ _ _
  | Just o <- mintReadabilityRefusal reqGrants = pure o
  | Just o <- mintPeersRefusal reqGrants = pure o
  | Just o <- mintUnmatchableRefusal p0 reqGrants = pure o
mintBounded p bound boundFrame policy reqGrants reqTtlMs granteeHash parent presentedView = do
  -- §5.6 MIN_DEFINED temporal ceiling (CAP-5 / CAP-6). Sample created_at ONCE
  -- and convert the duration terms against that same instant.
  createdAt <- nowMs
  -- core 0.8.4.18 §6.2 request step 2a, *Mints at a caller's request* rule 4 (-N): `request`
  -- is judged as a delegation from the presented capability ('Cap.mintCaveats' over its
  -- chain, the token in the child's place). A denial is 403 capability_denied BEFORE step
  -- 3's scope bound — unless the ask's grants are empty, which pass nothing on (the token
  -- then carries depth 0). `delegate` (a parent) is §5.5's link, bounded by its parent, and
  -- not a mint under this rule. The chain was verified through the same view, so a link
  -- that does not resolve cannot occur, and reads as a denial.
  -- BEFORE (until 2026-12-21): the caveats bound only a delegation link, so a holder under
  -- no_delegation minted a fresh root through `request`.
  -- PLANT P-N-REQ: drop the refusal -> test/M1N.hs "N R" deny + ORDER rows red, and the
  -- oracle's caveat_mint_request_under_no_delegation_refused.
  let carry = case (parent, bound, presentedView) of
        (Nothing, Just cap, Just view) -> Just (presentedCarry view createdAt cap)
        _ -> Nothing
      withinEntry = maybe True (\(eg, _, _) -> coveredBy p (map Cap.parseGrant eg) reqGrants) policy
  if maybe False Cap.mcDenied carry && not (null reqGrants)
    then pure (errMsg 403 "capability_denied" "request: a delegation caveat of the presented chain forbids the mint (section 6.2 rule 4)")
    else if not (coveredByCaller p boundFrame bound reqGrants) || not withinEntry
    then pure (errOc 403 "scope_exceeds_authority")
    else do
      -- Not an authorization decision: an over-long ttl_ms from a bounded caller
      -- MINTS a clamped token at 200 -- "rejecting it is non-conformant" (§5.6).
      -- The bound exists because `request` mints a ROOT token (parent: null), so
      -- §5.6's parent-child attenuation never reaches it.
      let boundExpiry = bound >>= \c -> uintField c "expires_at"
          reqExpiry = reqTtlMs >>= Cap.addTtl createdAt
          entryTtlExpiry = policy >>= (\(_, ttl, _) -> ttl) >>= Cap.addTtl createdAt
          entryExpiry = policy >>= \(_, _, ex) -> ex
          -- core 0.8.4.18 request step 4's fourth term: created_at + rule 4's ttl
          caveatExpiry = carry >>= Cap.carryTtlTerm createdAt
          expiresAt = Cap.minDefined [boundExpiry, entryTtlExpiry, entryExpiry, reqExpiry, caveatExpiry]
      -- -A R8 (§6.2 *Mints at a caller's request* rule 2, which binds `request` too): a
      -- root whose expires_at would not be later than its created_at — ttl_ms: 0, or a
      -- presented capability already past — is refused 403 capability_expired, and
      -- nothing is stored; a peer never stores a grant that is already empty.
      -- `delegate` (parent present) is §5.5's attenuation of an unrecorded child and
      -- is not named by the rule. BEFORE (until 2026-12-07): `request` minted and
      -- recorded the empty root, 200.
      if isNothing parent && maybe False (<= createdAt) expiresAt
        then pure (errMsg 403 "capability_expired" "request: the minted interval is empty")
        else do
          (token, sgn) <- mintTokenCarrying "parent" p createdAt granteeHash parent expiresAt (carry >>= Cap.mcDepth) reqGrants
          let grantResult = makeEntity "system/capability/grant" (VMap [(VText "token", VBytes (entHash token))])
              delivered =
                okI
                  [ (entHash token, token)
                  , (idIdentityHash (peerIdentity p), idPeerEntity (peerIdentity p))
                  , (entHash sgn, sgn)
                  ]
                  grantResult
          -- -K K3 / its §6.2 request step 4: "The handler writes the token's issuance
          -- record before it returns it" — a ROOT only (`request`, no parent). A
          -- `delegate` child is not recorded ("children are not recorded: their chain's
          -- root is"), and `delegate` still writes nothing. A failed write: 500 / 507,
          -- no token.
          case parent of
            Just _ -> pure delivered
            Nothing -> either id (const delivered) <$> recordIssued p token

-- | The subset test landed §6.2 applies to @capability:request@ (§5.2
-- @matches_scope@ per grant pair): every requested grant is covered by some grant of
-- the caller's PRESENTED capability. Post-0.8.3.25 S-15 (rev 11) applies the same
-- test to every mint at a caller's request — @register@'s handler grant and
-- @configure@'s policy entry (B1 of the M1 round). No presented capability covers
-- nothing; an empty request is covered by anything.
--
-- FRAMES (§5.5a surface 4, 0.8.3.32): what is MINTED is read in this peer's frame —
-- this peer signs it — and the presented capability in ITS GRANTER's frame
-- (@mframe@, from 'boundFrameOf'), resources dimension only ('Cap.grantSubset'
-- keeps handlers, operations and the @peers@ default local). 'Nothing' — a granter
-- that does not resolve through the request's view — covers nothing: no fallback
-- to the local frame (§6.5).
-- BEFORE (until 2026-11-09, X-12): both sides were read locally, which is true of
-- the minted grant and false of a foreign-granted presented leaf: a chain X→C
-- holding @data/*@ (= /{X}/data/*) minted /{P}/data/* from an ask of @data/*@, and
-- refused the in-scope ask /{X}/data/sub/*.
coveredByCaller :: Peer -> Maybe Text -> Maybe Entity -> [Value] -> Bool
coveredByCaller p mframe callerCap reqGrants = case (callerCap, mframe) of
  (Just cap, Just frame) -> coveredByIn p frame (grantsOfToken cap) reqGrants
  _ -> False

-- | §5.6 @frame_of@ (0.8.3.32) for the authority a mint is bounded by: a
-- single-sig capability's granter's @peer_id@, resolved through the request's view
-- (§5.1 @resolve@) and DERIVED (§7.4); a multi-sig root's is this peer's.
boundFrameOf :: Peer -> Resolver -> Maybe Entity -> Maybe Text
boundFrameOf p resolve mcap = mcap >>= Cap.linkGranterPeer resolve (peerLocal p)

-- | §6.2 Mints at a caller's request, rule 2 (0.8.3.26): the mint's @expires_at@
-- is the presented capability's, and it must be later than the mint time @t@
-- (its @created_at@). A presented capability with no @expires_at@ imposes none.
mintOutlivesNow :: Word64 -> Maybe Entity -> Bool
mintOutlivesNow t callerCap = maybe True (> t) (callerCap >>= (`uintField` "expires_at"))

-- | Every requested grant is covered by some grant of @parentGrants@ (§5.2
-- @matches_scope@ per grant pair). An empty request is covered by anything; a
-- non-empty one by nothing empty. Both sides this peer's own: a policy ceiling
-- (§6.2 request step 3, "the policy entry's grants are this peer's own").
coveredBy :: Peer -> [Cap.Grant] -> [Value] -> Bool
coveredBy p = coveredByIn p (peerLocal p)

-- | 'coveredBy' with @parentGrants@' resources read in @parentFrame@ and the
-- requested grants in this peer's (§5.5a surface 4).
coveredByIn :: Peer -> Text -> [Cap.Grant] -> [Value] -> Bool
coveredByIn p parentFrame parentGrants =
  all
    ( \cg ->
        let c = Cap.parseGrant cg
         in any (\pg -> Cap.grantSubset (peerLocal p) (peerLocal p) parentFrame c pg) parentGrants
    )

reqGrantsOf :: Maybe Entity -> [Value]
reqGrantsOf params = case params >>= (`field` "grants") of Just (VArray l) -> l; _ -> []

-- | Q-R R3 (2026-10-03): at @configure@ / @request@ / @delegate@ a @grants@ that is
-- absent or not an array is @400 invalid_request@ (the field is required by every
-- params type that carries it). Until then 'reqGrantsOf' read it as @[]@ and the
-- peer minted an EMPTY token (or stored an empty policy entry) at 200.
grantsFieldRefusal :: Maybe Entity -> Maybe Outcome
grantsFieldRefusal params = case params >>= (`field` "grants") of
  Just (VArray _) -> Nothing
  Nothing -> Just (errMsg 400 "invalid_request" "grants: absent")
  Just _ -> Just (errMsg 400 "invalid_request" "grants: not an array")

-- | §5.6: @request.ttl_ms@ is a DURATION term. Absent => no term. A present but
-- non-uint value is likewise no term (and the frame carrying it is rejected at
-- decode by §6.3 long before here).
reqTtlOf :: Maybe Entity -> Maybe Word64
reqTtlOf params = params >>= \pe -> uintField pe "ttl_ms"

-- | The capability handler. @frame@ is the presented capability's granter frame
-- (B7: revoke's resource is read in it); @ownGrant@ is this handler's own grant,
-- as dispatch validated it, under which every write here goes (B1).
capabilityHandler :: Peer -> Resolver -> Text -> Entity -> Entity -> [(ByteString, Entity)] -> Maybe Entity -> IO Outcome
capabilityHandler p resolve frame ownGrant exec included callerCap = do
  let op = fromMaybe "" (textField exec "operation")
      params = entityField exec "params"
      author = bytesField exec "author"
  -- §6.2 (0.8.3.42) "`revoke` and `configure` are authorized on the path they write":
  -- @check_grant_covers("system/capability", operation, {targets: [P]},
  -- caller_capability, local_peer_id)@ — 'Cap.checkGrantCovers', §5.2 transcribed —
  -- whatever @EXECUTE.resource@ carries; DENY is 403 capability_denied. P is
  -- RELATIVE, as the text writes it (check_resource_scope canonicalizes it locally).
  -- The target handler's @constraint_keys@ are read as check_permission reads them;
  -- @frame@ is the presented capability's @frame_of@, which dispatch resolved.
  -- BEFORE (until 2026-12-07, alignment round A1): both sites called
  -- 'Cap.checkPathPermissionIn' with handler pattern @system/capability@ — the
  -- near-twin §6.3 function, which read no @peers@ until -G G1.
  capDeclared <- handlerConstraintKeys p "system/capability"
  let coversWritten operation pathP =
        Cap.checkGrantCovers capDeclared (peerLocal p) (Just frame) "system/capability" operation
          (Just (VMap [(VText "targets", VArray [VText pathP])])) callerCap
          == Cap.Allow
  case op of
    "request" -> case author of
      Nothing -> pure (errOc 403 "capability_denied")
      Just _ | Just o <- grantsFieldRefusal params -> pure o
      Just granteeHash -> do
        -- §6.2 request step 2: the matched policy entry for the caller's identity
        -- (exact hex, its Base58 peer-id resolved through the request's view, else
        -- default). §6.2 (0.8.3.26): a live entry's expires_at caps the token; an
        -- entry that is expired, or whose parent is expired or revoked, still
        -- matches and grants nothing — its ceiling is EMPTY, so default is not
        -- consulted and every non-empty request is 403 scope_exceeds_authority.
        t <- nowMs
        matched <- matchPolicyEntry p t granteeHash (resolve granteeHash >>= peerIdOf)
        policy <- case matched of
          Nothing -> pure Nothing
          Just (PolicyDead _) -> pure (Just ([], Nothing, Nothing))
          Just (PolicyLive e) -> do
            eg <- seedEntryGrants p e
            pure (Just (eg, policyEntryTtl e, policyEntryExpiry e))
        mintBounded p callerCap (boundFrameOf p resolve callerCap) policy (reqGrantsOf params) (reqTtlOf params) granteeHash Nothing (Just resolve)
    -- B9, landed §6.2 / §3.6 delegate-request: same-peer-only (501 otherwise); "the
    -- caller holds the parent directly (parent.grantee == caller's authenticated
    -- identity)"; "grants are a subset of parent's" (⊆). The parent resolves
    -- through the request's view; one that does not, or is not a token, or whose
    -- grantee is not the author, is 403 capability_denied (the caller does not hold
    -- it — the text names no code). The child is bounded by the PARENT LINK, not by
    -- the presented capability: beyond the parent is 403 scope_exceeds_authority,
    -- the code of a mint exceeding its authority (revision 14 S-7).
    --
    -- §5.5a surfaces 2 and 4 (0.8.3.32): the parent link is read in ITS granter's
    -- frame, the child (this peer signs it) in this peer's. BEFORE (until
    -- 2026-11-09, X-12): the parent was read locally — a parent X→P holding
    -- @data/*@ (= /{X}/data/*) admitted a child @data/*@ (= /{P}/data/*) and
    -- refused the child /{X}/data/sub/*.
    "delegate" -> case params >>= (`bytesField` "parent") of
      Nothing -> pure (errMsg 400 "unexpected_params" "delegate: parent required")
      Just ph | isZeroHash ph -> pure (errMsg 400 "unexpected_params" "delegate: zero parent")
      Just ph ->
        if author /= Just (idIdentityHash (peerIdentity p))
          then pure (errMsg 501 "unsupported_operation" "delegate: same-peer-only in v1")
          else case author of
            Nothing -> pure (errOc 403 "capability_denied")
            Just _ | Just o <- grantsFieldRefusal params -> pure o
            Just granteeHash -> case resolve ph of
              Just parent
                | entType parent == "system/capability/token"
                , bytesField parent "grantee" == Just granteeHash ->
                    mintBounded p (Just parent) (boundFrameOf p resolve (Just parent)) Nothing (reqGrantsOf params) (reqTtlOf params) granteeHash (Just ph) Nothing
              _ -> pure (errMsg 403 "capability_denied" "delegate: the caller does not hold the parent")
    -- Landed §6.2 "Authorization on revoke": the caller's capability covers
    -- system/capability:revoke — decided by check_permission before this handler
    -- ran, "no carve-out, no granter-identity check". Revision 13/14 S-7: "revoke's
    -- resource is the marker it writes, system/capability/revocations/{hex(target)},
    -- so a grant's resources bound what it may revoke" — one grant must cover the
    -- handler, the operation AND the marker path (read in the capability's granter
    -- frame); else 403 capability_denied.
    "revoke" -> case params >>= (`bytesField` "token") of
      Nothing -> pure (errMsg 400 "unexpected_params" "revoke: missing token")
      -- -C Am. 5 row 59 (ruled 2026-12-09, built ahead of its fold): ZERO_HASH is never a
      -- content hash, so it names no token: 400 invalid_params.
      -- BEFORE (until 2026-12-09): ZERO_HASH answered 400 unexpected_params.
      Just tokenH | tokenH == Cap.zeroHash -> pure (errMsg 400 "invalid_params" "revoke: zero token")
      -- §1.2 ZERO_HASH ("no other byte string is the zero hash; judged as any other
      -- system/hash at that site"), §5.2 (params.data is the handler's to judge): a
      -- token that does not decode, or has a wrong width for its format — h'',
      -- h'00', 0x00 followed by 31 or by 33 zero bytes among them — fails
      -- revoke-request's input type, 400 invalid_params. A well-formed hash no token
      -- has writes its marker, 200, as before.
      -- BEFORE (until 2026-12-09): every all-zero byte string was read as the zero
      -- hash, 400 unexpected_params; a non-zero malformed one wrote a marker.
      Just tokenH
        | Cap.classifyHash tokenH `elem` [Cap.HashMalformed, Cap.HashWrongWidth] ->
            pure (errMsg 400 "invalid_params" "revoke: token is not a well-formed system/hash")
      Just tokenH -> do
        let markerPath = Cap.revocationMarkerPath (peerLocal p) tokenH
            coversMarker = coversWritten "revoke" ("system/capability/revocations/" <> hexOf tokenH)
        if not coversMarker
          then pure (errMsg 403 "capability_denied" "revoke: the capability does not cover the marker path")
          else
            if not (ownCovers p ownGrant markerPath)
              then pure (errMsg 403 "capability_denied" "capability handler: own grant does not cover the marker path")
              else do
                t <- nowMs
                -- X1 (revision 13 §0.4): the marker is landed {token, reason?,
                -- revoked_at} — no expires_at. "A marker is a write revoke's
                -- authority caused, and it is kept, as landed."
                let marker =
                      makeEntity
                        "system/capability/revocation"
                        (VMap [(VText "token", VBytes tokenH), (VText "revoked_at", VUInt t)])
                -- A marker already bound is never overwritten (an atomic
                -- bind-if-absent, so two concurrent revokes cannot race past it): a
                -- repeat is idempotent.
                --
                -- -K K4 (its §6.2 revoke text): "It unbinds nothing: a marker revokes
                -- whatever is bound (§5.1), and a root's issuance record stays until
                -- the peer drops it." The marker is the ONLY write; the record of the
                -- revoked root is not touched (DRAFT 1's optional unbind is deleted).
                --
                -- 0.8.3.34 §5.1: a marker that did not land is 500 storage_error (507
                -- when full), and the token is then not revoked. BEFORE (until
                -- 2026-11-27): 'Store.bindIfAbsent', whose write could not report a
                -- failure, so a failed marker answered 200.
                Store.tryBindIfAbsent (peerStore p) markerPath marker >>= \case
                  Left Store.FaultFull -> pure (errMsg 507 "storage_full" "revoke: the marker could not be written")
                  Left Store.FaultError -> pure (errMsg 500 "storage_error" "revoke: the marker could not be written")
                  Right _ -> pure (ok emptyParams)
    "configure" -> nowMs >>= \tc -> let coversPolicyEntry pp = coversWritten "configure" ("system/capability/policy/" <> pp)
     in case params >>= (`textField` "peer_pattern") of
      Nothing -> pure (errMsg 400 "unexpected_params" "configure: missing peer_pattern")
      Just pp -> case policyPatternRefusal pp of
              Just o -> pure o
              Nothing -> case params of
                -- §3.6 rule 1 (0.8.3.21): the entry's grants are stored policy, and
                -- stored policy carries only peer-ids — `*`, or the one form §1.5
                -- admits.
                Just _
                  | Just o <- grantsFieldRefusal params -> pure o
                  | Just o <- mintReadabilityRefusal (reqGrantsOf params) -> pure o
                  | Just o <- mintPeersRefusal (reqGrantsOf params) -> pure o
                  -- S-15 rule 1: the entry's grants ⊆ the caller's presented
                  -- capability, by request's subset test, AFTER the readability
                  -- refusals (so 403 is only ever real excess). An empty grants is
                  -- covered by anything (landed CAP-2: the withdrawal form).
                  -- Each side in its own frame (§5.5a surface 4, 0.8.3.32): the entry
                  -- in this peer's, the presented capability in its granter's.
                  -- -41-C F2 (DRAFT 3, a new MUST): `configure` is authorized on the
                  -- path it writes, policy/{peer_pattern} AS WRITTEN once
                  -- classification has decided its form, whatever `resource` names:
                  -- the predicate `revoke` uses for its marker. After classification's
                  -- 400s (the caller's own bytes), before scope_exceeds_authority.
                  -- BEFORE (until 2026-12-01): only the operation was checked, so a
                  -- grant for one entry could write any peer's, `default` included.
                  | not (coversPolicyEntry pp) -> pure (errMsg 403 "capability_denied" "configure: the capability does not cover the policy entry it writes")
                  -- core 0.8.4.18 §6.2 configure *Order* and rule 4 (-N): after the path
                  -- check, before scope_exceeds_authority, a configure whose presented
                  -- chain denies the mint is 403 capability_denied, nothing written —
                  -- unless its grants are empty (the withdrawal form passes nothing on).
                  -- The entry is NOT clamped: it is held by no one; each token minted
                  -- from it is, at the handshake ('handshakeCarry').
                  -- PLANT P-N-CFG: drop this arm -> the oracle's
                  -- caveat_mint_configure_under_no_delegation_refused red.
                  | Just cap <- callerCap
                  , not (null (reqGrantsOf params))
                  , Cap.mcDenied (presentedCarry resolve tc cap) ->
                      pure (errMsg 403 "capability_denied" "configure: a delegation caveat of the presented chain forbids the mint (section 6.2 rule 4)")
                  | not (coveredByCaller p (boundFrameOf p resolve callerCap) callerCap (reqGrantsOf params)) -> pure (errOc 403 "scope_exceeds_authority")
                Just prm -> do
                 t <- nowMs
                 -- §6.2 Mints at a caller's request, rule 2 (0.8.3.26): an entry whose
                 -- expires_at would not be later than the mint time is refused 403
                 -- capability_expired, and nothing is written.
                 if not (mintOutlivesNow t callerCap)
                 then pure (errOc 403 "capability_expired")
                 else do
                  let path = "/" <> peerLocal p <> "/system/capability/policy/" <> pp
                      -- B3 (S-15 rules 2-3): the PEER sets expires_at (the presented
                      -- capability's; none if it has none) and minted_under (its
                      -- content hash; B C-10's name for rule 3's link). Values the
                      -- caller supplied are not kept, @parent@ included.
                      kept = case entData prm of
                        VMap kvs -> [kv | kv@(k, _) <- kvs, k `notElem` [VText "expires_at", VText "minted_under", VText "parent"]]
                        _ -> []
                      bound =
                        [(VText "expires_at", VUInt ex) | Just ex <- [callerCap >>= (`uintField` "expires_at")]]
                          ++ [(VText "minted_under", VBytes (entHash c)) | Just c <- [callerCap]]
                      entry = makeEntity (entType prm) (VMap (kept ++ bound))
                  -- C DRAFT 7 item 3c: the chain's signatures are kept through keep,
                  -- not written under this handler's grant, so only the entry's own
                  -- path is checked against it. BEFORE (DRAFT 5): every pointer too.
                  let plan = persistPlan resolve included callerCap
                  if not (ownCovers p ownGrant path)
                    then pure (errMsg 403 "capability_denied" "capability handler: own grant does not cover the write")
                    else do
                      -- C DRAFT 10 item 3c: retain against the entry, bind it, THEN keep.
                      retainAuthority p plan entry
                      Store.bind (peerStore p) path entry
                      keepAuthoritySigs p plan
                      pure (ok emptyParams)
                Nothing -> pure (errOc 400 "unexpected_params")
    other -> pure (errMsg 501 "unsupported_operation" ("capability: " <> other))

-- | B1: a built-in's own write is a tree @put@ under its OWN grant (§6.2
-- "handler-authorized — the capability handler manages its own namespace … under
-- its own grant"). A valid grant that does not cover the access is
-- @403 capability_denied@ (§3.3), at the caller of this.
ownCovers :: Peer -> Entity -> Text -> Bool
ownCovers p ownGrant path = Cap.checkPathPermission (peerLocal p) "put" path ownGrant "system/tree"

-- ── B5: what a handler that stores authority for later persists (S-10) ───────

-- | What @register@ / @configure@ persist for the presented capability. Companion
-- item 20 (DRAFT 7): "A handler that stores a capability to wield or present after
-- the request stores, as its own effect, every link, and then keeps each link's
-- signature with its granter's identity (system/signature:keep, which stores the
-- identity). The links are held for as long as the authority is." So the links go to
-- the content store and are RETAINED ('Store.retain' — the declared retention C
-- DRAFT 6's /held/ reads), then each verifying signature is kept through 'keepWith'
-- with the identity that signed it. No system/peer is stored as a separate step:
-- keep stores the identity of each signature it keeps, and a carried identity that
-- signs no link (the leaf grantee) is not stored.
--
-- BEFORE (2026-10-25, DRAFT 5): the plan stored every granter and grantee
-- system/peer the content store lacked, and bound each signature at its pointer
-- directly, under a @/*/system/signature/*@ grant in the handler's own scope. C
-- DRAFT 7 item 3c: no grant over any system/signature/ path, the peer's own handlers
-- included; they keep through keep.
data PersistPlan = PersistPlan
  { ppLinks :: [Entity] -- ^ every link of the presented chain
  , ppSigs :: [(Entity, Entity)] -- ^ (each link's verified signature, the identity that made it)
  }

persistPlan :: Resolver -> [(ByteString, Entity)] -> Maybe Entity -> PersistPlan
persistPlan resolve included mcap =
  let links = case mcap of
        Nothing -> []
        Just cap -> either (const [cap]) id (Cap.collectChain resolve cap)
      party l k = [ph | Just ph <- [bytesField l k]]
      -- What is kept is each link's signature by its GRANTER — LOCATED in included
      -- by target (the link) and signer (the granter's identity hash), and verified
      -- over the link under the granter's key (DRAFT 5 items 2, 2a: 'signatureIn').
      -- One per expected signer (the first that verifies). A multi-granter link's
      -- expected signers are its @signers@.
      expected l = case Cap.multiGranterOfEntity l of
        Just mg -> Cap.mgSigners mg
        Nothing -> party l "granter"
      sigs =
        [ (sg, gp)
        | l <- links
        , gh <- expected l
        , Just gp <- [resolve gh]
        , Just sg <- [signatureIn (entHash l) gh gp included]
        ]
   in PersistPlan (dedupe links) sigs
  where
    dedupe = foldr (\e acc -> if any ((== entHash e) . entHash) acc then acc else e : acc) []

-- | Write a 'PersistPlan', first half: store each link and retain it against
-- @owner@, the entity whose binding the chain serves (C DRAFT 10 item 3c) — the
-- policy entry @configure@ binds, or the handler grant @register@ binds. The handler
-- then binds @owner@, and only then calls 'keepAuthoritySigs': keep refuses a target
-- that is not held, and a link retained for an owner not yet bound is not held.
--
-- BEFORE (until 2026-11-03): one @persistAuthority@ retained with no owner and kept
-- each signature in the same pass, before the owner was bound.
retainAuthority :: Peer -> PersistPlan -> Entity -> IO ()
retainAuthority p plan owner =
  forM_ (ppLinks plan) $ \l -> do
    Store.putEntity (peerStore p) l
    Store.retain (peerStore p) (entHash l) (entHash owner)

-- | Second half, AFTER the owner is bound: keep each signature through 'keepWith'
-- (keep's steps b–f; 'persistPlan' located it, keep re-judges it).
keepAuthoritySigs :: Peer -> PersistPlan -> IO ()
keepAuthoritySigs p plan = forM_ (ppSigs plan) $ \(sg, ident) -> keepEntity p sg ident

-- | The peer's own handlers' keep: a signature entity and the identity entity that
-- signed it, through keep's steps b–f. A refusal stores nothing and is not reported
-- (the caller's own operation already succeeded on the authority it verified).
keepEntity :: Peer -> Entity -> Entity -> IO ()
keepEntity p sg ident = case keepFields (entData sg) (entData ident) of
  Left _ -> pure ()
  Right kr -> () <$ keepWith p kr

-- ── signature handler (§6.2, post-0.8.3.30 C DRAFT 7 §2 item 3c) — keep ──────

-- | @system/signature:keep@: store a signature at its invariant pointer, and store
-- nothing that does not verify. Admission, in THIS order — RULED (C DRAFT 6 item
-- 3c, "It checks in this order, and answers the first that fails"); it is the order
-- this peer built provisionally at DRAFT 5:
--
--   (a) @params@ is not a @system/signature/keep-request@ whose data is a map with a
--       @signature@ map (@signer@, @target@, @signature@ bytes) and an @identity@
--       map carrying @public_key@ (bytes) and @key_type@ (text) — @identity@ is
--       REQUIRED (DRAFT 5) — → @400 invalid_params@;
--   (b) @identity@ is the identity @signer@ names only when its RAW map has exactly
--       the two members @{public_key, key_type}@ and the floor content hash
--       (ECFv1-SHA-256, §4.5a item 1a) of @system/peer@ over THAT map equals
--       @signer@ — the raw map, never a decode-and-rebuild that drops a member →
--       else @400 signature_unverified@;
--   (c) a key_type this peer cannot verify (anything but @ed25519@: Ed448, ML-DSA-65,
--       SLH-DSA and every Reserved or unknown code) → @400 unsupported_key_type@
--       (C DRAFT 6, §1.5). BEFORE (DRAFT 5): @signature_unverified@, the text's code;
--   (d) the signature bytes do not verify over @target@ under identity's key,
--       strictly (§7.3, item 7) → @400 signature_unverified@;
--   (e) the peer does not HOLD @target@ — bound at a path or retained
--       ('Store.held'), never mere content-store presence (C DRAFT 6), and apart
--       from this request: keep reads NOTHING from its envelope's @included@ →
--       @404 target_not_held@. BEFORE (DRAFT 5): content-store presence;
--   (f) the pointer @/{peer_id_of(identity)}/system/signature/{hex(target)}@: an
--       entity there whose bytes verify over @target@ under identity's key (no
--       field compared, item 2) → nothing changes, @stored: false@; otherwise the
--       signature entity is bound there, @stored: true@. Either way @identity@ is
--       stored (as a @system/peer@) in the content store.
--
-- The bind is the peer's own write (§6.8), made under keep's contract: no path
-- grant is consulted, and the handler declares no scope (it holds no grant). The
-- peer's own handlers keep through 'keepWith' too (C DRAFT 7 item 3c: "a handler of
-- the peer's own keeps one through keep as well"); none holds a system/signature/
-- grant. Lifetime: a kept signature lasts while its target is held; this peer's
-- store collects nothing, so nothing is owed.
--
-- That ladder is now the PEER'S OWN keep ('ownKeep', 'keepEntity'). A REMOTE
-- caller's keep is 'remoteKeep' (0.8.3.32, X-2).
signatureHandler :: Peer -> Entity -> Entity -> Text -> IO Outcome
signatureHandler = remoteKeep

-- | The peer's own keep from a keep-request entity (its handlers keep through
-- 'keepEntity'; this is the same road, answering): step (a), then 'keepWith'.
-- Exported for the rows that ask the own road's identity / key-type / bytes /
-- held checks, which a remote caller can no longer reach.
ownKeep :: Peer -> Entity -> IO (Int, Entity)
ownKeep p prm = do
  o <- case keepRequestOf (Just prm) of
    Left why -> pure (errMsg 400 "invalid_params" why)
    Right kr -> keepWith p kr
  pure (ocStatus o, ocResult o)

-- | A REMOTE caller's @system/signature:keep@ (0.8.3.32, §6.2 "The peer's own keep
-- and a remote caller's differ [MUST]"). Dispatch's scope check has already applied
-- the caller's keep grant to @resource@, so its 403 precedes everything here. Then,
-- first failure answers:
--
--   (a) @params@ is not a keep-request → @400 invalid_params@ ('keepRequest');
--   (b) the EFFECTIVE targets of @resource@ (after the caller's excludes) are not
--       exactly one concrete path P → @400 path_required@ (absent or empty),
--       @ambiguous_resource@ (more than one), @malformed_resource@ (a pattern, or a
--       trailing-slash listing) — as 'treePut' assigns them, @invalid_path@
--       included;
--   (c) @signature.signer@ is not the request's @author@, or P is
--       @/{any}/system/signature@ or under it → @400 invalid_params@;
--   (d)–(f) identity · key_type · the bytes ('keepAdmit', shared with the own road;
--       for a remote caller they cannot fail once (c) holds of an accepted session,
--       and are kept for their place in the order);
--   (g) a @system/tree:get@ of P by this caller would fail @check_caller_path@ —
--       the presented capability in its granter's frame (@frame@, as dispatch
--       resolved it), and system/tree's serve bound, handler pattern system/tree,
--       operation get → @403 capability_denied@;
--   (h) the entity BOUND AT P is not the one @target@ names → @404
--       target_not_held@. A retention and the content store do not count.
--
-- Every check before (h) reads the request, the capability and the serve bound,
-- never the peer's state, so (h) is exactly the answer @get P@ already gives this
-- caller. The pointer is the author's (= the signer's, by (c)).
-- BEFORE (until 2026-11-09, X-2): a remote caller's keep took the own road — any
-- signer, no resource, held = bound anywhere or retained — so it answered whether
-- the peer held an entity the caller could not read, at any path.
remoteKeep :: Peer -> Entity -> Entity -> Text -> IO Outcome
remoteKeep p exec cap frame = case keepRequest exec of
  Left why -> pure (errMsg 400 "invalid_params" why)
  Right kr -> case Cap.effectiveTargets (peerLocal p) exec of
    (_, False) -> pure (errMsg 400 "path_required" "keep: a remote caller's keep names the path P its target is bound at")
    ([], _) -> pure (errMsg 400 "path_required" "keep: effective target list is empty")
    ([target], _)
      | not (pathFlexOk True target) -> pure (errMsg 400 "invalid_path" target)
      | isPatternPath target || T.null target || T.last target == '/' -> pure (errMsg 400 "malformed_resource" target)
      | otherwise -> do
          let path = canonicalize (peerLocal p) target
          if bytesField exec "author" /= Just (krSigner kr)
            then pure (errMsg 400 "invalid_params" "keep: at a remote caller's request the signer is the author")
            else
              if underSignaturePath path
                then pure (errMsg 400 "invalid_params" "keep: a signature pointer is never a held location for a remote caller")
                else case keepAdmit kr of
                  Just refusal -> pure refusal
                  Nothing -> do
                    let treePattern = "/" <> peerLocal p <> "/system/tree"
                    bound <- serveBound p treePattern
                    if not (checkCallerPathIn (peerLocal p) frame "get" path cap bound treePattern)
                      then pure (errMsg 403 "capability_denied" path)
                      else do
                        atP <- Store.getAt (peerStore p) path
                        if fmap entHash atP /= Just (krTarget kr)
                          then pure (errMsg 404 "target_not_held" path)
                          else keepStore p kr
    _ -> pure (errMsg 400 "ambiguous_resource" "keep: more than one effective target")

-- | A canonical @/{peer}/system/signature@, or anything under it.
underSignaturePath :: Text -> Bool
underSignaturePath canonical = case T.splitOn "/" canonical of
  ("" : _peer : rest) -> case rest of
    ("system" : "signature" : _) -> True
    _ -> False
  _ -> False

-- | A keep-request's members, as carried: the signature's and identity's raw data
-- maps and the fields read from them.
data KeepReq = KeepReq
  { krSigKvs, krIdKvs :: [(Value, Value)]
  , krSigner, krTarget, krSigBytes, krPub :: ByteString
  , krKeyType :: Text
  }

-- | Steps (b)–(f) of the PEER'S OWN keep, used by its own handlers ('keepEntity')
-- and 'ownKeep': any signer, held = bound at a path or retained as a declared
-- effect ('Store.held'). Never reached from the wire since X-2 ('remoteKeep').
keepWith :: Peer -> KeepReq -> IO Outcome
keepWith p kr = case keepAdmit kr of
  Just refusal -> pure refusal
  Nothing -> do
    isHeld <- Store.held (peerStore p) (krTarget kr)
    if not isHeld
      then pure (errOc 404 "target_not_held")
      else keepStore p kr

-- | Steps (b)–(d): identity, key type, the bytes, in that order — shared by both
-- roads. 'Nothing': admitted.
keepAdmit :: KeepReq -> Maybe Outcome
keepAdmit kr
  | not (isFloorIdentity (krIdKvs kr) (krSigner kr)) = Just (errMsg 400 "signature_unverified" "identity is not the identity signer names")
  | krKeyType kr /= "ed25519" = Just (errMsg 400 "unsupported_key_type" ("key_type this peer cannot verify: " <> krKeyType kr))
  | not (either (const False) id (Sig.ed25519Verify (krPub kr) (krTarget kr) (krSigBytes kr))) =
      Just (errMsg 400 "signature_unverified" "signature does not verify over target under identity's key")
  | otherwise = Nothing

-- | Step (f): the peer's own write at the signer's invariant pointer, unless what
-- is there already verifies; the identity goes to the content store either way.
keepStore :: Peer -> KeepReq -> IO Outcome
keepStore p kr = do
  let target = krTarget kr
      identityE = makeEntity "system/peer" (VMap (krIdKvs kr))
      sigE = makeEntity "system/signature" (VMap (krSigKvs kr))
  case peerIdOf identityE of
    -- unreachable: (c) admitted ed25519 only, which always derives
    Nothing -> pure (errMsg 400 "unsupported_key_type" "identity derives no peer_id")
    Just pid -> do
      let path = "/" <> pid <> "/system/signature/" <> hexOf target
          -- decided against the pointer in the same transaction as the
          -- write: bind only if the binding is still the one judged
          attempt = do
            cur <- Store.getAt (peerStore p) path
            if signatureAtPointer target identityE cur
              then pure False
              else do
                won <- Store.bindWhen (== (entHash <$> cur)) (peerStore p) path sigE
                if won then pure True else attempt
      storedNow <- attempt
      Store.putEntity (peerStore p) identityE
      pure
        ( ok
            ( makeEntity
                "system/signature/keep-result"
                (VMap [(VText "path", VText path), (VText "stored", VBool storedNow)])
            )
        )

-- | Step (a): the keep-request's shape.
keepRequest :: Entity -> Either Text KeepReq
keepRequest exec = keepRequestOf (entityField exec "params")

keepRequestOf :: Maybe Entity -> Either Text KeepReq
keepRequestOf mreq = do
  req <- maybe (Left "keep: missing params") Right mreq
  if entType req /= "system/signature/keep-request"
    then Left ("keep expects system/signature/keep-request, got " <> entType req)
    else Right ()
  sigV <- maybe (Left "keep-request: signature absent") Right (mapGet (entData req) "signature")
  idV <- maybe (Left "keep-request: identity absent (required)") Right (mapGet (entData req) "identity")
  keepFields sigV idV

-- | Step (a)'s member checks over a signature map and an identity map, as carried.
keepFields :: Value -> Value -> Either Text KeepReq
keepFields sigV idV = do
  sigKvs <- case sigV of VMap kvs -> Right kvs; _ -> Left "keep-request: signature is not a map"
  idKvs <- case idV of VMap kvs -> Right kvs; _ -> Left "keep-request: identity is not a map"
  let bytesOf v k = case mapGet v k of Just (VBytes b) -> Right b; _ -> Left ("keep-request: " <> k <> " absent or not bytes")
  signer <- bytesOf sigV "signer"
  target <- bytesOf sigV "target"
  sigBytes <- bytesOf sigV "signature"
  pub <- bytesOf idV "public_key"
  keyType <- case mapGet idV "key_type" of Just (VText t) -> Right t; _ -> Left "keep-request: identity.key_type absent or not text"
  Right (KeepReq sigKvs idKvs signer target sigBytes pub keyType)

-- | Step (b): the raw identity map is exactly @{public_key, key_type}@ and its
-- floor-format @system/peer@ content hash is @signer@.
isFloorIdentity :: [(Value, Value)] -> ByteString -> Bool
isFloorIdentity kvs signer =
  twoMembers
    && authorContentHash peerIdentityFloorFormat "system/peer" (VMap kvs) == Right signer
  where
    pk = VText "public_key"
    kt = VText "key_type"
    twoMembers = case kvs of
      [(k1, _), (k2, _)] -> (k1, k2) == (pk, kt) || (k1, k2) == (kt, pk)
      _ -> False

-- ── handlers handler (§6.2 / §6.13(a)) — register/unregister ──────────────────

-- | The install pattern, from @effective_targets(EXECUTE.resource,
-- local_peer_id)[0]@ (§6.2: "read as effective_targets(EXECUTE.resource,
-- local_peer_id)[0]"), canonicalized — so @system/handler/x@,
-- @/{local}/system/handler/x@ and @entity://{local}/system/handler/x@ name one
-- pattern, and a target in another peer's namespace installs nothing here.
--
-- BEFORE (until 2026-11-03): a raw @system/handler/@ prefix test on the first target
-- as sent, so the absolute and URI spellings of the local path answered 400
-- invalid_resource (go 06dc70d's C DRAFT 10 register row is the first to send the
-- absolute form), and a second target was silently ignored.
--
-- §6.2's cardinality, from the effective list: zero → 400 path_required, more than one →
-- 400 ambiguous_resource, a single pattern target → 400 malformed_resource. BEFORE (until
-- 2026-11-05): zero and many both answered ambiguous_resource and a pattern target
-- installed at 200 (go b66e7eb's register_cardinality rows, outside --profile core).
registerPattern :: Text -> Entity -> Either Outcome Text
registerPattern localPeer exec = case Cap.effectiveTargets localPeer exec of
  (_, False) -> Left (errMsg 400 "path_required" "register/unregister require a resource target")
  ([], _) -> Left (errMsg 400 "path_required" "register/unregister require a resource target")
  -- -E E7: a trailing `/` names a listing, never a binding (§3.3, §1.4).
  -- BEFORE (until 2026-12-07): only the pattern case was refused.
  ([target], True) | isPatternPath target || endsInSlash target -> Left (errMsg 400 "malformed_resource" target)
  ([target], True) ->
    -- survivors are normalized, not canonical (as in 'treePut')
    let prefix = "/" <> localPeer <> "/system/handler/"
        path = canonicalize localPeer target
     in if not (prefix `T.isPrefixOf` path) || T.length path == T.length prefix
          then Left (errMsg 400 "invalid_resource" "resource target MUST be system/handler/{pattern}")
          else Right (T.drop (T.length prefix) path)
  _ -> Left (errMsg 400 "ambiguous_resource" "register/unregister require exactly one resource target")

-- | §6.2: user-installed handlers MUST NOT register at system/* paths.
isReservedSystemPattern :: Text -> Bool
isReservedSystemPattern pattern = pattern == "system" || "system/" `T.isPrefixOf` pattern

-- | register (§6.13a / §6.2): the five normative writes. (1) manifest, (2) types,
-- (3) self-issued signed grant, (4) grant-signature at @system/signature/{hash}@
-- (§3.5 pointer), (5) interface index. A 501 stub is non-conformant under v7.74.
--
-- Revision 14 S-15: the handler's grant is attenuated from the registrant's
-- PRESENTED capability — scope ⊆ it (403 scope_exceeds_authority), @expires_at@ its
-- (none if it has none), @parent@ its content hash — and what verifying that later
-- needs is persisted (B5). Every write goes under this handler's OWN grant (B1).
--
-- -F F17 (core PROPOSAL-POST-0.8.4-F Amendment 5 §14.4): the grant is minted under
-- "the authority this register's access runs under" ('RegisterAuthority'), never a null
-- read as the peer's own: 'Presented' the caller's capability (a caller's request, on
-- the wire or in a sub-dispatch) or the executing handler's own grant (a handler
-- registering on its own behalf, 'registerOnOwnBehalf'); 'OwnAct' the peer's own act
-- ('registerOwnAct'), an explicit state. Not own act and nothing presented: @403
-- capability_denied@, nothing written ("a mint at no authority"). Own act: no bound,
-- no @minted_under@, no @expires_at@, and the no-grant rule for a compiled handler
-- with no grant scope keys on OWN ACT, not on the absence of a capability.
-- BEFORE (until 2026-12-07): the authority was the caller capability, 'Maybe'; a
-- null fell to the subset test and answered 403 scope_exceeds_authority (a null
-- covers nothing), there was no own-act road through register at all (the built-ins
-- are installed by 'installBootstrapHandler'), and every register wrote a grant.
registerHandler :: Peer -> Resolver -> Entity -> [(ByteString, Entity)] -> RegisterAuthority -> Entity -> IO Outcome
registerHandler p resolve ownGrant included authority exec = case registerPattern (peerLocal p) exec of
  Left e -> pure e
  Right pattern
    | isReservedSystemPattern pattern ->
        -- ASCII-ONLY WIRE STRING. The `§` that used to open this message is a
        -- wire-VISIBLE literal — the codec CBOR-text-encodes it and sends it — and
        -- that is the class AGENTS.md ratifies on two independent crashes (Oz's
        -- compiled string constant corrupted by a `§`; Io's own UTF-8 validator
        -- rejecting byte-correct UTF-8, killing the process and cascading 104
        -- FAILs). `§` stays in COMMENTS, which are never encoded.
        pure (errMsg 403 "forbidden_pattern" ("section 6.2: user-installed handlers MUST NOT register at system/* paths: " <> pattern))
  Right pattern -> case entityField exec "params" of
    Nothing -> pure (errMsg 400 "unexpected_params" "register: missing params")
    Just req
      | entType req /= "system/handler/register-request" ->
          pure (errMsg 400 "unexpected_params" ("register expects register-request, got " <> entType req))
      -- -41-C F4 (§3.12, *Resource carries the install path*): the pattern is the
      -- resource's, and a PRESENT `manifest.pattern` that differs from it, by byte
      -- inequality (DRAFT 2), is `400 manifest_pattern_mismatch`, nothing installed.
      -- BEFORE (until 2026-12-01): a differing manifest.pattern was ignored.
      | Just mp <- field req "manifest" >>= (`mapGet` "pattern")
      , mp /= VText pattern ->
          pure (errMsg 400 "manifest_pattern_mismatch" "register: manifest.pattern differs from the resource's pattern")
      | otherwise -> do
          let manifest = fromMaybe (VMap []) (field req "manifest")
              name = case mapGet manifest "name" of Just (VText s) -> s; _ -> pattern
              operations = fromMaybe (VMap []) (mapGet manifest "operations")
              exprPath = case mapGet manifest "expression_path" of Just (VText s) -> Just s; _ -> Nothing
          -- core 0.8.4.13 §6.2 process_registration (-J): "expression:
          -- bound_hash(manifest.data.expression_path) ; absent when none is bound" —
          -- the content hash of the entity bound at expression_path NOW, when register
          -- runs. Dispatch runs only that expression ('entityNativeBody').
          boundExpr <- case exprPath of
            Just ep -> Store.getAt (peerStore p) (canonicalize (peerLocal p) ep)
            Nothing -> pure Nothing
          let exprHash = entHash <$> boundExpr
              internalScope = mapGet manifest "internal_scope"
              -- max_scope is the handler's SERVE BOUND (§6.3, 0.8.3.2): it must
              -- survive onto the handler entity or 'serveBound' cannot see it. It was
              -- declared in the type floor and dropped here until 2026-10-01.
              maxScope = case mapGet manifest "max_scope" of
                Just ms@(VArray _) -> Just ms
                _ -> Nothing
              -- S-13 rev 4: the constraint keys the handler enforces travel from the
              -- manifest onto the stored system/handler, where dispatch reads them.
              constraintKeys = case mapGet manifest "constraint_keys" of
                Just ks@(VArray _) -> Just ks
                _ -> Nothing
              -- Revision 14 S-15: `grant_scope = requested_scope or internal_scope or
              -- []`. ABSENT falls through, an explicit `[]` is kept ("MAY be empty —
              -- a valid scoping"), and a handler declaring neither gets an EMPTY
              -- grant — there is no default self-grant, for any handler.
              grantScope = case (field req "requested_scope", internalScope) of
                (Just (VArray l), _) -> l
                (_, Just (VArray l)) -> l
                _ -> []
              interfaceRel = "system/handler/" <> pattern
              absPath rel = "/" <> peerLocal p <> "/" <> rel
              handlerE =
                makeEntity
                  "system/handler"
                  ( VMap
                      ( (VText "interface", VText interfaceRel)
                          : maybe [] (\pp -> [(VText "expression_path", VText pp)]) exprPath
                          ++ maybe [] (\eh -> [(VText "expression", VBytes eh)]) exprHash
                          ++ maybe [] (\s -> [(VText "internal_scope", s)]) internalScope
                          ++ maybe [] (\ms -> [(VText "max_scope", ms)]) maxScope
                          ++ maybe [] (\ks -> [(VText "constraint_keys", ks)]) constraintKeys
                      )
                  )
              typeNames = case field req "types" of
                Just (VMap kvs) -> [(tn, v) | (VText tn, v) <- kvs]
                _ -> []
          -- -F F17: §14.4's pseudocode. @presented@ is the authority this access runs
          -- under; @own_act@ is the explicit state. Neither: a mint at no authority.
          let presented = case authority of
                OwnAct -> Nothing
                Presented c -> c
              ownAct = case authority of
                OwnAct -> True
                Presented _ -> False
              emptyOrAbsent v = case v of
                Nothing -> True
                Just VNull -> True
                Just (VArray []) -> True
                _ -> False
              -- §6.2 step 3: "no_grant_scope = (requested_scope is absent or empty)
              -- and (internal_scope is absent or empty)".
              noGrantScope = emptyOrAbsent (field req "requested_scope") && emptyOrAbsent internalScope
              compiled = emptyOrAbsent (mapGet manifest "expression_path")
              -- "if own_act and no_grant_scope and expression_path is absent: grant =
              -- absent" (§6.2 step 3 as F17 rewrites its null test). A register at a
              -- caller's request, or on a handler's own behalf, always writes one.
              -- BEFORE (until 2026-12-07): no register omitted the grant.
              noGrant = ownAct && noGrantScope && compiled
          t <- nowMs
          -- core 0.8.4.18 register (rule 4, -N): carried = mint_caveats(chain_of(presented),
          -- now()). chain_of is the request's chain for a caller's capability; for a
          -- handler registering on its own behalf, its grant followed by the chain its
          -- `minted_under` names (a hop is a holder). A presented capability never carries
          -- `minted_under` (§5.2 step 3 refuses it), so the field tells the two apart. The
          -- grant is clamped within the carried ttl (rules 2 and 4) and carries no depth
          -- caveat: the text's grant has none.
          -- PLANT P-N-REG: drop the ttl term -> the oracle's
          -- caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry red.
          -- For the handler's own grant the chain is 'storedWalk''s: the grant, then every hop,
          -- @minted_under@ at each (decided 2026-12-21, see 'handshakeCarry'). A chain that
          -- cannot be read bounds as a denial.
          let carried = case presented of
                Just a | not ownAct -> Just $ case mintedUnderLink a of
                  Right (Just _) -> maybe (Cap.MintCarry True Nothing (Just 0)) (Cap.mintCaveats t t) (storedWalk resolve a)
                  _ -> presentedCarry resolve t a
                _ -> Nothing
              clamp = Cap.minDefined [presented >>= (`uintField` "expires_at"), carried >>= Cap.carryTtlTerm t]
          if not ownAct && isNothing presented
            then pure (errMsg 403 "capability_denied" "register: no authority (not the peer's own act, and no capability)")
          -- core 0.8.4.18 rule 4 (-N): a denying chain refuses the grant unless its scope
          -- is empty, 403 capability_denied, before rule 1 and before the first write.
          -- PLANT P-N-REGD: drop this arm -> test/M1N.hs "N G" deny rows red (no oracle
          -- row drives it).
          else if maybe False Cap.mcDenied carried && not (null grantScope)
            then pure (errMsg 403 "capability_denied" "register: a delegation caveat of the presented chain forbids the grant (section 6.2 rule 4)")
          -- S-15 rule 1: the handler's grant ⊆ the presented authority, by request's
          -- subset test — before anything is written — each side in its own frame
          -- (§5.5a surface 4, 0.8.3.32). Own act: no bound.
          else if not ownAct && not (coveredByCaller p (boundFrameOf p resolve presented) presented grantScope)
            then pure (errOc 403 "scope_exceeds_authority")
            -- §6.2 Mints at a caller's request, rule 2 (0.8.3.26): "A mint whose
            -- expires_at would not be later than its created_at (the mint time) is
            -- refused, 403 capability_expired; a peer never stores a grant that is
            -- already empty." Nothing is written.
            else if not ownAct && maybe False (<= t) clamp
            then pure (errOc 403 "capability_expired")
            else do
            -- rules 2-3: expires_at and minted_under (B C-10) from the presented
            -- authority; own act, neither (the local peer is the root authority).
            minted <-
              if noGrant
                then pure Nothing
                else
                  Just
                    <$> mintTokenLinked "minted_under" p t (idIdentityHash (peerIdentity p)) (entHash <$> presented)
                      (if ownAct then Nothing else clamp) grantScope
            let -- The grant's signature is NOT in this write set: it is kept through
                -- 'keepEntity' once the grant is bound (C DRAFT 7 item 3c — the peer's
                -- own handlers keep through keep), and so are the chain's (B5).
                writes =
                  [absPath pattern]
                    ++ [absPath ("system/capability/grants/" <> pattern) | isJust minted]
                    ++ [absPath interfaceRel]
                    ++ [absPath ("system/type/" <> tn) | (tn, _) <- typeNames]
                plan = persistPlan resolve included presented
            if not (all (ownCovers p ownGrant) writes)
              then pure (errMsg 403 "capability_denied" "handlers handler: own grant does not cover the write")
              -- -K K3 — NOT RECORDED, by the by-subject rule's own qualifier: a root
              -- "the peer would honor if presented to it". This grant carries
              -- minted_under, and a presented link carrying minted_under is refused
              -- 403 capability_denied at §5.2 step 3 (C-10), so this peer never
              -- honors it presented; it is decided by §6.8's own-grant validation,
              -- which reads no record. Recording it would also keep the grant BOUND
              -- (a record holds its token) after unregister, and so keep every link
              -- of the registrant's chain retained for ever (C DRAFT 10 item 3c ends
              -- a retention when its owner is bound nowhere) — measured red on
              -- KC15Spec RT1/RT2. A-HS-K-1 in the ambiguity log: -K §3.2 names "the
              -- handler grants the peer mints for itself" as recorded, for a peer that
              -- PRESENTS them (NETWORK's self-execute); this core peer has no road
              -- that does. The built-in handlers' grants carry no minted_under and ARE
              -- recorded ('installBootstrapHandler').
              -- -F F17: an OWN-ACT register's grant carries no minted_under, as a
              -- built-in's does, so it IS recorded, before anything is bound (a failed
              -- record write: 500 / 507, nothing installed).
              else do
               recorded <- case minted of
                 Just (token, _) | ownAct -> recordIssued p token
                 _ -> pure (Right ())
               case recorded of
                Left o -> pure o
                Right () -> do
                  -- B5: what verifying the grant's parent later needs — retained against
                  -- the grant (C DRAFT 10 item 3c), its signatures kept once the grant is
                  -- bound, below.
                  forM_ minted $ \(token, _) -> retainAuthority p plan token
                  -- (1) manifest at the pattern path.
                  Store.bind (peerStore p) (absPath pattern) handlerE
                  -- (2) associated types at system/type/{type_name}.
                  forM_ typeNames $ \(tn, v) -> Store.bind (peerStore p) (absPath ("system/type/" <> tn)) (makeEntity "system/type" v)
                  -- (3) self-issued signed grant + (4) grant-signature at the §3.5 pointer,
                  -- kept through keep once the grant is bound (so it is held) — only
                  -- where a grant was built above.
                  -- BEFORE (DRAFT 5): bound directly at the pointer under the handler's grant.
                  forM_ minted $ \(token, sgn) -> do
                    Store.bind (peerStore p) (absPath ("system/capability/grants/" <> pattern)) token
                    keepAuthoritySigs p plan
                    keepEntity p sgn (idPeerEntity (peerIdentity p))
                  -- (5) interface index.
                  let ifaceE =
                        makeEntity
                          "system/handler/interface"
                          (VMap [(VText "pattern", VText pattern), (VText "name", VText name), (VText "operations", operations)])
                  Store.bind (peerStore p) (absPath interfaceRel) ifaceE
                  let result =
                        makeEntity
                          "system/handler/register-result"
                          (VMap ((VText "pattern", VText pattern) : [(VText "grant", entData token) | Just (token, _) <- [minted]]))
                  pure (ok result)

-- | A peer-relative path made absolute under the local peer.
absPathOf :: Peer -> Text -> Text
absPathOf p rel = "/" <> peerLocal p <> "/" <> rel

-- | unregister (§6.2 / §6.13(a) as post-0.8.3.25 rev 5 edits them): unbind the
-- manifest, the interface and the grant at @system/capability/grants/{pattern}@.
-- It REMOVES NO SIGNATURE (§6.2 as post-0.8.3.30 C DRAFT 2 §2 item 5 words it:
-- "removes no signature"; a signature is not authority — markers are, S-7). Until
-- rev 5 this removed the
-- signature over whatever token @grants/{pattern}@ named — a path anyone with a
-- capability on it can rebind, so rebinding it to another token this peer signed and
-- unregistering deleted THAT token's verified signature. Installed types are left
-- in place (A-OC-009).
unregisterHandler :: Peer -> Entity -> Entity -> IO Outcome
unregisterHandler p ownGrant exec = case registerPattern (peerLocal p) exec of
  Left e -> pure e
  -- D6 (M1 round): no reserved subtree. unregister is authorized by the capability
  -- check alone, as register is; the paths it unbinds are the caller's to name.
  -- B1: the unbinds are writes under this handler's own grant.
  Right pattern -> do
    let absPath = absPathOf p
        paths = [absPath ("system/capability/grants/" <> pattern), absPath pattern, absPath ("system/handler/" <> pattern)]
    registered <- maybe False ((== "system/handler") . entType) <$> Store.getAt (peerStore p) (absPath pattern)
    -- §6.2 unregister (0.8.3.26): "A path that holds no system/handler entity
    -- answers 404 not_registered and nothing is unbound: unregister never removes a
    -- revocation marker or a policy entry." Decided before anything else is read.
    if not registered
      then pure (errOc 404 "not_registered")
      else if not (all (ownCovers p ownGrant) paths)
      then pure (errMsg 403 "capability_denied" "handlers handler: own grant does not cover the write")
      else do
        mapM_ (Store.unbind (peerStore p)) paths
        pure (ok emptyParams)

-- | The handlers handler as DISPATCH reaches it: always serving a caller's request, so
-- @register@'s authority is the caller's capability ('Presented'), whatever it is —
-- the wire has no road to 'OwnAct' (-F F17).
handlersHandler :: Peer -> Resolver -> Entity -> [(ByteString, Entity)] -> Maybe Entity -> Entity -> IO Outcome
handlersHandler p resolve ownGrant included callerCap exec = case fromMaybe "" (textField exec "operation") of
  "register" -> registerHandler p resolve ownGrant included (Presented callerCap) exec
  "unregister" -> unregisterHandler p ownGrant exec
  other -> pure (errMsg 501 "unsupported_operation" ("handler: " <> other))

-- | -F F17 (core PROPOSAL-POST-0.8.4-F Amendment 5 §14.4): the authority a @register@'s
-- access runs under (§6.8's table: "the principal's capability for an access serving
-- a caller's request, and the executing handler's own grant for one it makes on its
-- own behalf"), and the peer's own act, which "the peer reaches ... as an explicit
-- state, never by a null (F13; §5.2's three-valued authority)".
--
--   * 'OwnAct' — the peer's own act (startup, local configuration). No bound, no
--     @minted_under@, no @expires_at@. Reached ONLY through 'registerOwnAct', an
--     in-process seat; dispatch never constructs it.
--   * 'Presented' — the authority of this access: the caller's capability (dispatch,
--     'handlersHandler') or the executing handler's own grant ('registerOnOwnBehalf').
--     @'Presented' 'Nothing'@ is no authority: 403 capability_denied.
data RegisterAuthority = OwnAct | Presented (Maybe Entity)

-- | -F F17: @register@ as the PEER'S OWN ACT — the one road with no bound. In process
-- only: nothing on the wire reaches it (dispatch passes 'Presented'). The writes go
-- under the handlers handler's own grant (B1), validated as dispatch validates it
-- (403 permission_denied when it does not hold). @exec@ is the EXECUTE the peer
-- would build for the register (its @resource@ names the install path).
-- (No peer-internal code of this peer reaches @register@: the built-ins are installed
-- by 'installBootstrapHandler', at boot, which writes no grant through register.)
registerOwnAct :: Peer -> Entity -> IO Outcome
registerOwnAct p exec = do
  now <- nowMs
  ownGrantVerdict p now "system/handler" >>= \case
    Left _ -> pure (errOc 403 "permission_denied")
    Right own -> do
      resolve <- Store.snapshotContentFn (peerStore p)
      registerHandler p resolve own [] OwnAct exec

-- | -F F17: a handler at @handlerPattern@ (peer-relative) that registers ON ITS OWN
-- BEHALF — an autonomous sub-dispatch with no caller (§6.8: "the caller capability is
-- absent. The handler grant is the sole authority"). This peer has no production road
-- for it (no handler of this core peer sub-dispatches on its own behalf); this is the
-- one in-process seat, shaped like 'registerOwnAct' and unreachable from the wire.
--
-- First, §6.8's handler-level check: the executing handler's own grant (validated as
-- dispatch validates a grant, 'ownGrantVerdict') covers @system/handler@ @register@ at
-- the EXECUTE's resource ('Cap.checkGrantCovers', in that grant's granter's frame) —
-- else 403 capability_denied, nothing written (a grant that does not validate is no
-- authority, so it covers nothing). Then @register@ runs with that grant as its
-- authority: the requested grant is within it (else 403 scope_exceeds_authority),
-- @minted_under@ is its content hash, @expires_at@ its.
registerOnOwnBehalf :: Peer -> Text -> Entity -> IO Outcome
registerOnOwnBehalf p handlerPattern exec = do
  now <- nowMs
  resolve <- Store.snapshotContentFn (peerStore p)
  declared <- handlerConstraintKeys p "system/handler"
  hv <- ownGrantVerdict p now handlerPattern
  let covers g =
        Cap.checkGrantCovers declared (peerLocal p) (boundFrameOf p resolve (Just g)) "system/handler" "register"
          (field exec "resource") (Just g)
          == Cap.Allow
  case hv of
    Right g
      | covers g ->
          ownGrantVerdict p now "system/handler" >>= \case
            Left _ -> pure (errOc 403 "permission_denied")
            Right own -> registerHandler p resolve own [] (Presented (Just g)) exec
    _ -> pure (errMsg 403 "capability_denied" "register: the handler's own grant does not cover system/handler register at the resource")

-- | Entity-native dispatch (§6.13a): a dynamically-registered handler has no
-- in-process body; evaluate the body at its expression_path. The minimal
-- @compute/literal@ shape returns a @compute/result@ (the §10.1 round-trip);
-- richer bodies → 501. See A-HS-010.
entityNativeDispatch :: Peer -> Text -> IO Outcome
entityNativeDispatch p handlerPath =
  entityNativeBody p handlerPath >>= \case
    Left refusal -> pure refusal
    Right expr -> case field expr "value" of
      Just value ->
        pure
          ( ok
              ( makeEntity
                  "compute/result"
                  (VMap [(VText "value", value), (VText "expression", VBytes (entHash expr))])
              )
          )
      Nothing -> pure (errMsg 400 "unexpected_params" "compute/literal missing value")

-- | The runnable body of an entity-native handler — its @compute/literal@ — or the
-- refusal that says it has none. §6.1 (0.8.3.6) "No runnable body [MUST]": a
-- handler that resolves but cannot be executed here — no body bound and no
-- expression_path; an expression_path that names no entity; an expression of a
-- kind this peer cannot evaluate — answers 501 unsupported_operation, after
-- check_permission and the grant validation, and "It is never 404
-- handler_not_found". These were three private spellings (501 no_handler_body, 404
-- expression_not_found, 501 unsupported_expression) until 2026-10-01. It is §5.2's
-- operation-existence step, so it is judged BEFORE the @once@ step
-- ('operationRefusal', 0.8.3.27).
entityNativeBody :: Peer -> Text -> IO (Either Outcome Entity)
entityNativeBody p handlerPath = do
  mhe <- Store.getAt (peerStore p) handlerPath
  case mhe of
    Nothing -> pure (Left (errMsg 404 "handler_not_found" handlerPath))
    Just he -> case textField he "expression_path" of
      Nothing -> pure (Left (errMsg 501 "unsupported_operation" ("no runnable body: " <> handlerPath)))
      Just exprPath -> do
        let absP = canonicalize (peerLocal p) exprPath
        mexpr <- Store.getAt (peerStore p) absP
        pure $ case mexpr of
          Nothing -> Left (errMsg 501 "unsupported_operation" ("expression_path names nothing: " <> absP))
          -- core 0.8.4.13 §6.1 Entity-native dispatch step 2 (-J): "Run the
          -- expression register recorded [MUST]. ... A binding with another hash, or
          -- a binding where register recorded none, is refused 403 permission_denied
          -- (§3.3) without invoking the evaluator." Step 1 (the grant) has already run
          -- ('validateOwnGrant'); an unbound expression_path stays 501, above.
          -- BEFORE (until 2026-12-09): whatever was bound at expression_path ran, so
          -- a party with tree write there could swap the code under a valid grant.
          Just expr
            | bytesField he "expression" /= Just (entHash expr) ->
                Left (errMsg 403 "permission_denied" "the expression bound at expression_path is not the one register recorded")
            | entType expr == "compute/literal" -> Right expr
            | otherwise -> Left (errMsg 501 "unsupported_operation" ("unsupported expression kind: " <> entType expr))

-- | §5.2's operation-existence step (0.8.3.27: the last refusal before the @once@
-- step): the refusal the resolved handler makes because it does not implement the
-- named operation, or has no runnable body — 'Nothing' when the operation exists
-- and the handler's body would run. It reads the same operation tables each
-- built-in's body dispatches on, so the body's own 501 arm is the same answer and
-- is no longer reachable from 'dispatch'.
--
-- WHY IT IS ITS OWN STEP: §4.2b item 3 places @once@ "after operation-existence
-- (501 unsupported_operation) and the last before the handler's body", so that a
-- @once@ request to an operation the handler does not implement is refused for
-- THAT and never recorded. Folded into each body, it ran after the @once@ step.
operationRefusal :: Peer -> Text -> Entity -> IO (Maybe Outcome)
operationRefusal p pattern exec =
  let op = fromMaybe "" (textField exec "operation")
      unsupported what = pure (Just (errMsg 501 "unsupported_operation" (what <> ": " <> op)))
      implements what ops = if op `elem` ops then pure Nothing else unsupported what
      rel = stripLocal p pattern
   in -- K8: a compiled body only for a handler this peer installed; any other
      -- handler is judged as an entity-native one (no expression_path: 501).
      if not (ownInstalled p rel)
        then either Just (const Nothing) <$> entityNativeBody p pattern
        else case rel of
        "system/tree" -> implements "tree" ["get", "put"]
        "system/capability" -> implements "capability" ["request", "revoke", "configure", "delegate"]
        "system/handler" -> implements "handler" ["register", "unregister"]
        "system/signature" -> implements "signature" ["keep"]
        -- the types handler declares validate and implements no operation
        "system/type" -> unsupported "type"
        -- §7a scaffolding: echo and dispatch-outbound take any operation name
        "system/validate/echo" -> pure Nothing
        "system/validate/dispatch-outbound" -> pure Nothing
        _ -> either Just (const Nothing) <$> entityNativeBody p pattern

typesHandler :: Peer -> Entity -> IO Outcome
typesHandler _ exec =
  pure (errMsg 501 "unsupported_operation" ("type: " <> fromMaybe "" (textField exec "operation")))

-- ── §7a conformance test-handlers (system/validate namespace) ─────────────────
-- NOT core protocol — conformance scaffolding (GUIDE-CONFORMANCE §7a), present
-- only under the conformance opt-in (--validate), off by default.

-- | echo — return the params entity VERBATIM (no compute, no re-wrap; the
-- cohort-wide re-wrap bug is the non-conformant party).
echoHandler :: Peer -> Entity -> IO Outcome
echoHandler _ exec = case entityField exec "params" of
  Just prm -> pure (ok prm)
  Nothing -> pure (errMsg 400 "invalid_params" "echo requires a params entity")

-- | The largest @deadline_ms@ this peer honours: 10 minutes. GUIDE-CONFORMANCE
-- §7a.1b requires refusing what cannot be honoured, not any particular ceiling —
-- and a value above it is REFUSED, never clamped: "It MUST NOT apply a different
-- value".
maxDeadlineMs :: Word64
maxDeadlineMs = 10 * 60 * 1000

-- | GUIDE-CONFORMANCE §7a.1b: @deadline_ms@ is optional and independent of the
-- reentry triple. Absent → no deadline (today's behaviour); @0@ or anything but an
-- unsigned integer → @400 invalid_params@; above 'maxDeadlineMs' → @400
-- invalid_params@ (the peer cannot honour it).
parseDeadlineMs :: Entity -> Either Text (Maybe Word64)
parseDeadlineMs prm = case field prm "deadline_ms" of
  Nothing -> Right Nothing
  Just (VUInt d)
    | d == 0 -> Left "deadline_ms must be a positive integer"
    | d > maxDeadlineMs -> Left "deadline_ms exceeds what this peer can honour (600000 ms)"
    | otherwise -> Right (Just d)
  Just _ -> Left "deadline_ms must be a positive integer"

-- | dispatch-outbound — originate exactly one outbound EXECUTE, back to the caller via
-- §6.11 reentry, or (keystone decision, 2026-12-10) to a third peer the target names by
-- dialing it ('dialThirdPeer'); return the downstream response verbatim (generic relay).
dispatchOutboundHandler ::
  Peer -> Conn -> Entity ->
  Entity ->                 -- this handler's OWN grant, as dispatch VALIDATED it (§6.8)
  Word64 ->                 -- now_ms
  Resolver ->
  (ByteString -> Bool) ->   -- revocation membership
  [(ByteString, Entity)] -> -- the parent envelope's `included`
  IO Outcome
dispatchOutboundHandler p conn exec ownGrant t resolve revoked baseIncluded = case entityField exec "params" of
  Nothing -> pure (errMsg 400 "invalid_params" "dispatch-outbound requires a params entity")
  Just prm ->
    let target = fromMaybe "" (textField prm "target")
        operation = fromMaybe "" (textField prm "operation")
        mvalue = field prm "value"
        mcapability = entityField prm "reentry_capability"
        -- GUIDE-CONFORMANCE §7a.1: PLURAL carriers [0.8.2.19]. Arrays, and the
        -- single-granter case is an array of ONE. They were singular, which made
        -- §1.4's multi-signature-root rule ungateable on the wire: driving it needs
        -- two granter identities and two signatures, and a single-credential carrier
        -- cannot express that input.
        --
        -- TRANSITIONAL: the SINGULAR spellings are still accepted, as a list of one,
        -- because THE RENAME IS NOT INDEPENDENT OF THE ORACLE PIN. The pinned oracle
        -- is what all 46 tracked reports are measured against and it sends the
        -- SINGULAR names; a plural-only peer reads the triple as absent there, takes
        -- the ambient arm and refuses -- measured on the `go` vanguard as 2 of 778
        -- severities moving PASS -> FAIL. Accepting both keeps the cohort 0-FAIL at
        -- BOTH check sets.
        -- REMOVE THIS FALLBACK AT THE ORACLE RE-PIN, and not before: the exit
        -- condition is that `tools/oracle-pin.env`'s `ref` names an oracle whose
        -- dispatch-outbound probe sends the plural carriers.
        mgranters = case entityListField prm "reentry_granters" of
          Just gs -> Just gs
          Nothing -> (: []) <$> entityField prm "reentry_granter"
        mcapSigs = case entityListField prm "reentry_cap_signatures" of
          Just ss -> Just ss
          Nothing -> (: []) <$> entityField prm "reentry_cap_signature"
        -- The triple is ALL-OR-NONE (§7a.1): all three present selects the PRESENTED
        -- arm, all three absent selects the AMBIENT arm, and a PARTIAL set is
        -- 400 invalid_params -- a partial credential is malformed, not ambient. An
        -- empty array is partial, not present: it carries no credential.
        nonEmpty :: Maybe [a] -> Bool
        nonEmpty = maybe False (not . null)
        nPresent = length (filter id [maybe False (const True) mcapability, nonEmpty mgranters, nonEmpty mcapSigs])
        -- GUIDE-CONFORMANCE §7a.1 @reentry_ancestors@ (built with core 0.8.3.39's -37-A
        -- wire rows): the credential's parent links, the leaf's parent first, up to
        -- and including the root. Absent, the leaf is a root. It belongs to the
        -- PRESENTED arm, so without the triple it is 400 invalid_params, and so is a
        -- value that is not an array of entities. The links ride in params like the
        -- rest of the credential (§7a.2a), join the verification bundle below, and
        -- are forwarded in the outbound envelope's @included@ so the target can walk
        -- the chain whose root it minted. BEFORE (until 2026-11-27): not read; a
        -- delegated credential's parent resolved nowhere and the chain failed closed.
        ancestorsPresent = isJust (field prm "reentry_ancestors")
        mancestors = entityListField prm "reentry_ancestors"
     in case mvalue of
          Nothing -> pure (errMsg 400 "invalid_params" "dispatch-outbound requires value")
          Just value
            -- §7a.1b (R-h): a malformed or unhonourable deadline_ms is refused before
            -- anything leaves the peer, whatever the triple says.
            | Left why <- parseDeadlineMs prm -> pure (errMsg 400 "invalid_params" why)
            | nPresent /= 0 && nPresent /= 3 ->
                pure (errMsg 400 "invalid_params" "dispatch-outbound reentry authority is all-or-none")
            | ancestorsPresent && isNothing mancestors ->
                pure (errMsg 400 "invalid_params" "reentry_ancestors must be an array of capability entities")
            | ancestorsPresent && nPresent /= 3 ->
                pure (errMsg 400 "invalid_params" "reentry_ancestors belongs to the presented arm")
            -- Post-0.8.3.30 D DRAFT 2 item 1: a `target` §1.4's dispatch_path refuses
            -- (`entity://X/...`, X not a peer_id) targets NO peer — 400 invalid_path,
            -- and nothing is dispatched. It is never read as local and so never
            -- rewritten to the connection's remote below. SUPERSEDED (to
            -- 2026-11-01): extract_peer read it as LOCAL, and the seam then aimed it
            -- at the caller.
            | isNothing (Cap.dispatchPath (peerLocal p) target) ->
                pure (errMsg 400 "invalid_path" target)
            | otherwise -> do
                let hasCred = nPresent == 3
                    granterPeers = if hasCred then fromMaybe [] mgranters else []
                    capSignatures = if hasCred then fromMaybe [] mcapSigs else []
                    ancestors = if hasCred then fromMaybe [] mancestors else []
                    mcred = if hasCred then mcapability else Nothing
                    -- §7a.1: [value] IS the outbound params data — pass through, do NOT re-wrap.
                    inner = makeEntity "primitive/any" value
                    -- `target` arrives as any of §1.4's three spellings and the
                    -- validator sends the SCHEMED ABSOLUTE form. Both the
                    -- handler-pattern dimension and the resource target want the
                    -- PEER-RELATIVE path — §1.4's PD-2 block says so for Dimension 1,
                    -- and a resource target carrying a scheme is not a path at all.
                    -- Latent while nothing consulted it.
                    relTarget = peerRelativeOf target
                    resource = VMap [(VText "targets", VArray [VText ("system/handler/" <> relTarget)])]
                    -- §7a.2a: the presented arm verifies against a BUNDLE MERGED FROM
                    -- THE PARENT ENVELOPE'S `included`. The credential, its granters
                    -- and its signatures arrive NESTED IN PARAMS (ratified shape (a),
                    -- in-band), so they are not in the parent's included and a verifier
                    -- handed that alone cannot resolve a single link — every credential
                    -- then reads as invalid and the legitimate reentry is refused.
                    -- BOTH halves must be extended: the assoc list (signatureVerifies walks
                    -- it) AND the resolver (granter/grantee resolution goes by hash).
                    -- Extending only one leaves the credential half-resolvable, which
                    -- fails closed and reads at the wire as an authority refusal.
                    credEntities =
                      if hasCred
                        then maybe [] (: []) mcapability ++ ancestors ++ granterPeers ++ capSignatures
                        else []
                    bundle = [(entHash e, e) | e <- credEntities] ++ baseIncluded
                    resolve' h = case lookup h bundle of Just e -> Just e; Nothing -> resolve h
                    -- §1.4: target_peer = extract_peer(uri, local_peer_id). The
                    -- validator sends the absolute form, so the URI names the target.
                    -- Where the uri is PEER-RELATIVE there is no peer in it and the
                    -- §6.11 seam's destination is the connection's remote, so that is
                    -- the fallback — without it Dimension 4 passes vacuously.
                    uriPeer = extractPeer (peerLocal p) target
                mremote <- readIORef (connRemote conn)
                let targetPeer =
                      if uriPeer == peerLocal p then maybe uriPeer remotePeerId mremote else uriPeer
                -- §1.4 PD-2: check_permission runs BEFORE the sub-dispatch leaves the
                -- peer, all four dimensions, on THIS handler's own grant — with a
                -- target-minted credential relaxing Dimension 4 and nothing else.
                -- Consulting only the presented credential here is the §6.8
                -- confused-deputy bypass.
                --
                -- R-d (0.8.3.13) SUPERSEDES the in-body absent-grant branch that stood
                -- here (`403 capability_denied`, .31 recipe R5): dispatch now validates
                -- the grant before this handler runs and answers 403
                -- permission_denied, so the branch was unreachable. The grant is the
                -- one dispatch VALIDATED, carried in rather than re-read — which is
                -- also what .31's C7(b), "carry it rather than re-read it", asked for.
                -- A VALID grant that does not cover the onward dispatch stays
                -- capability_denied (§3.3: "A valid handler grant that does not cover
                -- an access is therefore capability_denied, never permission_denied").
                case () of
                  _
                    | not (checkOutboundSubDispatch (peerLocal p) targetPeer relTarget operation t revoked resolve' bundle ownGrant resource mcred) ->
                        -- §7a.1a: the surfaced code is the AUTHORIZATION domain's code.
                        -- A generic transport- or gateway-class code would launder an
                        -- authorization verdict into a route fault, and the ambient and
                        -- presented branches would then disagree about what the same
                        -- gate decided.
                        pure (errMsg 403 "capability_denied" "outbound sub-dispatch not authorized by the handler grant")
                    | otherwise -> do
                        -- §7a.1b: the deadline is applied to THIS invocation's outbound
                        -- EXECUTE at the request layer (§6.11(c)) — a timer owned by the
                        -- call, never a connection-wide one.
                        let mdeadline = either (const Nothing) id (parseDeadlineMs prm)
                        -- The ancestors travel with the granters: outboundDispatch puts both
                        -- in the outbound @included@ (§7a.1, 0.8.3.39).
                        -- WHERE THE ONE EXECUTE GOES (keystone decision, 2026-12-10; the
                        -- GUIDE-CONFORMANCE §7a.1 gap routed by the lead). A target that names
                        -- the caller's peer, or no peer (peer-relative, or this peer), rides
                        -- the serving session back to the caller: the §6.11 reentry path,
                        -- unchanged. A target naming a peer P that is NOT the caller is
                        -- reached by DIALING P ('dialThirdPeer'): P's transport profiles are
                        -- read from this peer's own tree, the dial names P (§4.7: the
                        -- responder's proof must name P, or the session ends with no byte
                        -- sent), and the EXECUTE is built and sent exactly as on the reentry
                        -- path. The dialed session is NOT closed after the response (lead's
                        -- addendum, 2026-12-10: the harness renews down it): it stays a live
                        -- dialed session served by this peer's dispatch chain (§4.1), ended
                        -- when the remote closes or the peer stops. No profile, or no
                        -- establishment, is 503 service_unavailable
                        -- (the text names no code for a failed establishment; ours, stated).
                        -- (Until 2026-12-10 every target rode the serving session, so a
                        -- target naming a third peer was sent to the CALLER; and core
                        -- 0.8.4.13's -I mode rode an open session or answered a 503 of its
                        -- own. -I left the core at 0.8.4.15, -O.)
                        -- The EXECUTE carries NO @resource@ (lead's addendum, 2026-12-10), on
                        -- both paths: §3.2 makes it optional and echo touches no path. The
                        -- @system/handler/{pattern}@ value above is this peer's OWN §1.4 gate
                        -- input, which a target's credential (scoped to the handler it
                        -- names) does not cover, so a target refused it 403. BEFORE (until
                        -- 2026-12-10): sent on the wire.
                        let sendOn c = outboundDispatch p c target operation inner Nothing mcred (ancestors ++ granterPeers) capSignatures mdeadline
                            thirdPeer = uriPeer /= peerLocal p && Just uriPeer /= fmap remotePeerId mremote
                        mres <-
                          if thirdPeer
                            then dialThirdPeer p uriPeer sendOn
                            else Right <$> sendOn conn
                        case mres of
                         Left why -> pure (errMsg 503 "service_unavailable" why)
                         Right res -> case res of
                          -- ASCII-ONLY WIRE STRING (see the forbidden_pattern note above): the
                          -- `§6.11` this message used to carry is encoded and sent.
                          -- X-10 (post-0.8.3.24 proposal rev 1, §3.3's 503 row): a generic
                          -- 503 carries the default `service_unavailable`. This was
                          -- `no_outbound_seam`, a spelling no spec code set defines.
                          OutUnavailable -> pure (errMsg 503 "service_unavailable" "no live section 6.11 reentry connection")
                          -- §6.12's more-specific 503: the transport closed before the
                          -- response (also `no_outbound_seam` until X-10).
                          OutBroken -> pure (errMsg 503 "connection_broken" "reentry connection closed before the response")
                          -- §6.11(c) expiry surfaces as recv_timeout (§7a.1b).
                          OutTimedOut -> pure (errMsg 503 "recv_timeout" "outbound reentry exceeded deadline_ms")
                          -- §4.0 Close: refused session_closing, or outstanding at the
                          -- other end's CLOSE — not admitted; the caller MAY resend.
                          OutNotAdmitted -> pure (errMsg 503 "session_closing" "the session is closing; the request was not admitted")
                          -- D-6 / D-8 sender rules: this peer would not send it.
                          OutRefused why -> pure (errMsg 500 "internal_error" (T.pack ("outbound request refused by this sender: " ++ why)))
                          -- §6.12 (0.8.3.27): a response "received, accepted by §3.3's
                          -- tests, and malformed" — a required §3.3 field missing, or an
                          -- error status with no `code` — is 502 protocol_error. One that
                          -- FAILS §3.3's tests never gets here: the transport discarded
                          -- it and the deadline runs on. BEFORE (2026-10-16): a missing
                          -- status read as 0 and a missing result as {}, so a codeless
                          -- 403 was relayed as a well-formed answer.
                          OutReply env
                            | responseMalformed (envRoot env) ->
                                pure (errMsg 502 "protocol_error" "the reentry response is malformed")
                          OutReply env ->
                            let status = fromMaybe 0 (uintField (envRoot env) "status")
                                resultCbor = fromMaybe (VMap []) (field (envRoot env) "result")
                             in pure (ok (makeEntity "primitive/any" (VMap [(VText "status", VUInt status), (VText "result", resultCbor)])))

-- | dispatch-outbound to a peer @pid@ that is not the caller (keystone decision,
-- 2026-12-10): read @pid@'s transport profiles from this peer's OWN tree
-- ('transportProfilesFor'), try each in order until one establishes a session with
-- @pid@ through this peer's own dialer ('peerDialer'), send the one EXECUTE over it
-- (@send@, the reentry path's builder). The session is left open (served, §4.1) after
-- the response; one whose establishment failed is never kept. 'Left' is the message of the 503: no profile, no dialer, or every
-- establishment failed (refused, timed out, another peer answering, any §4.7 check).
-- A session whose responder is not @pid@ is ended by the dialer with no byte sent,
-- so nothing reaches an impostor. Every message is ASCII (it goes on the wire).
dialThirdPeer :: Peer -> Text -> (Conn -> IO OutboundResult) -> IO (Either Text OutboundResult)
dialThirdPeer p pid send = do
  addrs <- transportProfilesFor p pid
  mdial <- readIORef (peerDialer p)
  case (addrs, mdial) of
    ([], _) -> pure (Left ("no transport profile for the target peer under system/peer/transport/: nothing was dialed"))
    (_, Nothing) -> pure (Left "this peer has no dialer: nothing was dialed")
    (_, Just dial) -> tryEach dial addrs []
  where
    tryEach :: Dialer -> [String] -> [Text] -> IO (Either Text OutboundResult)
    tryEach _ [] errs = pure (Left ("could not establish a session with the target peer: " <> T.intercalate "; " (reverse errs)))
    tryEach dial (a : rest) errs = do
      r <- dial pid a
      case r of
        Left e -> tryEach dial rest (T.filter (\c -> c >= ' ' && c <= '~') (T.pack (a ++ ": " ++ e)) : errs)
        Right c -> Right <$> send c

-- | The dial addresses of @pid@'s transport profiles, in EXTENSION-NETWORK §6.5.1a's
-- order. The profiles are read from this peer's own tree at
-- @system/peer/transport/{h}/{profile-id}@, @{h}@ the lowercase hex of @pid@'s
-- @system/peer@ identity entity's content hash (core §3.13's table, §4's
-- @system/peer/transport@ paragraph). That entity is recovered from an identity-form
-- Ed25519 @pid@; a @pid@ it cannot be recovered from has no profile here. Only
-- @system/peer/transport/tcp@ is dialed (the one transport this peer speaks); a profile
-- that fails §6.5.1's field rules ('tcpProfileAddress') is skipped, never repaired.
-- Ordered by @(priority asc, profile-id lex)@, @priority@ absent = 100 and @0@ for
-- the reserved id @primary@.
transportProfilesFor :: Peer -> Text -> IO [String]
transportProfilesFor p pid = case parsePeerId (TE.encodeUtf8 pid) of
  Right (PeerIdParts 0x01 0x00 pk) | BS.length pk == 32 -> do
    let prefix = "/" <> peerLocal p <> "/system/peer/transport/" <> hexOf (entHash (peerEntityOfPubkey pk)) <> "/"
    bound <- Store.bindingsUnder (peerStore p) prefix
    let found =
          [ (prio, pidSeg, addr)
          | (path, e) <- bound
          , let pidSeg = T.drop (T.length prefix) path
          , not (T.null pidSeg)
          , not ("/" `T.isInfixOf` pidSeg)
          , Just (prio, addr) <- [tcpProfileAddress pidSeg e]
          ]
    pure [addr | (_, _, addr) <- sortOn (\(pr, sg, _) -> (pr, sg)) found]
  _ -> pure []

-- | One @system/peer/transport/tcp@ profile (EXTENSION-NETWORK §6.5.1, §6.5.1a,
-- §6.5.2a) as @(priority, dial address)@, or 'Nothing' when it fails the field rules:
-- the seven required members present and of their types; @transport_type@ equal to
-- the type's suffix (D5: "Decoders MUST reject a mismatch"); @endpoint@ a map whose
-- one @url@ is @tcp://host:port@ (D4); @channel@ absent (= @ecs@) or one of @ecs@,
-- @tls13@, @plain@ ("A dialer speaks only the binding a profile names"); @priority@
-- absent or an unsigned integer. The inner @peer_id@ is required but NOT compared
-- with @pid@ (D7: "self-description and is not evidence") — the position named it,
-- and §4.7 proves who answers.
tcpProfileAddress :: Text -> Entity -> Maybe (Word64, String)
tcpProfileAddress profileId e = do
  _ <- if entType e == "system/peer/transport/tcp" then Just () else Nothing
  _ <- textField e "peer_id"
  tt <- textField e "transport_type"
  _ <- if tt == "tcp" then Just () else Nothing
  url <- field e "endpoint" >>= (`mapGet` "url") >>= \case VText u -> Just u; _ -> Nothing
  _ <- field e "supported_ops" >>= \case VArray xs | all isTextV xs -> Just (); _ -> Nothing
  _ <- textField e "freshness"
  _ <- field e "nonce_required" >>= \case VBool _ -> Just (); _ -> Nothing
  _ <- textField e "cap_flow"
  chan <- case field e "channel" of
    Nothing -> Just "ecs"
    Just (VText c) | c `elem` ["ecs", "tls13", "plain"] -> Just c
    _ -> Nothing
  prio <- case field e "priority" of
    Nothing -> Just (if profileId == "primary" then 0 else 100)
    Just (VUInt n) -> Just n
    _ -> Nothing
  hostPort <- T.stripPrefix "tcp://" url
  _ <- if T.null hostPort || "/" `T.isInfixOf` hostPort then Nothing else Just ()
  pure (prio, T.unpack (chan <> "://" <> hostPort))
  where
    isTextV v = case v of VText _ -> True; _ -> False

-- ── carried material persists nothing (D8; post-0.8.3.25 S-10 rev 9) ──────────
--
-- There is no dispatcher-level ingestion. Until the M1 round every
-- @system/signature@ an envelope carried (and its signer's @system/peer@) was written
-- to the content store and bound at its invariant pointer before any handler ran: a
-- durable write per carried signature that no token authorized. What @included@
-- carries is now visible through the request's view (the resolver 'buildResolver'
-- builds, @included@ ∪ the store) for that dispatch only. Post-0.8.3.30 C DRAFT 2
-- §2 item 3: carrying persists nothing, WITHOUT exception — the route by which
-- tree:put bound the signatures it carried over the put entity
-- ('bindCarriedSignatures', 0.8.3.26 §6.5's first bullet) is deleted. A signature
-- persists only as the effect of a party that needs it later: a handler storing
-- authority for later ('persistPlan', register / configure), and this peer's own
-- grant and seed signatures.

-- ── handler resolution (§6.6) — backward tree-walk ────────────────────────────

resolveHandler :: Peer -> Text -> IO (Maybe (Text, Text))
resolveHandler p path = do
  let segs = T.splitOn "/" path
      n = length segs
      tryLen i
        | i < 1 = pure Nothing
        | otherwise = do
            let prefix = T.intercalate "/" (take i segs)
            me <- Store.getAt (peerStore p) prefix
            case me of
              Just e | entType e == "system/handler" -> pure (Just (prefix, T.drop (T.length prefix) path))
              _ -> tryLen (i - 1)
  tryLen n

-- | Post-0.8.3.25 rev 4 S-13: the constraint keys the handler at @pattern@ declares
-- (enforces) — @constraint_keys@ on its stored @system/handler@ entity, absent =
-- none. Built-in handlers are installed without it and so declare none. Read from
-- the entity, NOT from the type registry (whose typedefs are a drift target pinned
-- to the oracle and do not carry the field yet). A non-text member declares nothing.
handlerConstraintKeys :: Peer -> Text -> IO [Text]
handlerConstraintKeys p pattern = do
  mh <- Store.getAt (peerStore p) ("/" <> peerLocal p <> "/" <> stripLocal p pattern)
  pure $ case mh of
    Just h | entType h == "system/handler", Just (VArray ks) <- field h "constraint_keys" -> [k | VText k <- ks]
    _ -> []

stripLocal :: Peer -> Text -> Text
stripLocal p pattern =
  let prefix = "/" <> peerLocal p <> "/"
   in if prefix `T.isPrefixOf` pattern then T.drop (T.length prefix) pattern else pattern

-- | §6.3's @serve_bound@ (0.8.3.2) for the handler at @pattern@, read from the
-- store: the handler entity's @max_scope@ when declared, otherwise the handler's
-- own grant ('serveBoundOf'). 'Nothing' — no own grant — is a refusal at every
-- consumer, never "unbounded".
--
-- The pattern is STRIPPED to its peer-relative form first. §6.6's tree walk
-- answers an ABSOLUTE pattern (@/{peer}/system/tree@) and the handler entity's key
-- is built from the relative one: without the strip a declared @max_scope@ is
-- silently skipped and the own grant answers instead, so the bound "works" for
-- the wrong reason (found by plant A3 on the go vanguard).
serveBound :: Peer -> Text -> IO (Maybe Entity)
serveBound p pattern = do
  let rel = stripLocal p pattern
  mh <- Store.getAt (peerStore p) ("/" <> peerLocal p <> "/" <> rel)
  mg <- Store.getAt (peerStore p) (grantPathFor (peerLocal p) rel)
  pure (serveBoundOf (mh >>= \h -> if entType h == "system/handler" then Just h else Nothing) mg)

-- | §6.8's dispatch-time handler-grant validation (0.8.3.13 order: AFTER
-- check_permission, BEFORE the handler step, language-native or entity-native
-- alike):
--
--   1. __Presence.__ @system/capability/grants/{pattern}@ resolves to a token.
--   2. __Authority.__ "The @granter@ field equals the local peer's identity hash."
--   3. __Signature.__ "The signature verifies against the local peer's public key"
--      — the §3.5 pointer @system/signature/{hex(grant hash)}@, whose @target@ is
--      the grant and whose @signer@ is the local identity.
--   4. __Temporal validity__ (CAP-6a first, then @not_before@/@expires_at@).
--
-- "A grant that fails any check is treated identically to a missing grant:
-- dispatch MUST return 403 @permission_denied@ (§3.3)" — the 'Left' code, never a
-- fallback to the caller's capability.
--
-- §6.2 Mints at a caller's request, rule 3 (0.8.3.26; the link named @minted_under@ by
-- core post-0.8.3.25 B C-10, where the landed text says @parent@): a grant carrying it
-- was minted at a caller's request, and "dispatch reading a handler's grant —
-- checks that link's validity and revocation (§5.1, §5.5). Revoking the caller's
-- token revokes what it minted." So beyond §6.8's four checks such a grant fails
-- when its @parent@ does not resolve, is not valid now, or when @is_revoked@ over
-- the grant (which walks @parent@) holds. Every failure is §6.8's: "A grant that
-- fails any check is treated identically to a missing grant" — 403
-- @permission_denied@. "@parent@ here is not a §5.5 chain link: no linkage is
-- checked across it" — the grant's granter is the local peer and its parent's
-- grantee is the caller.
validateOwnGrant :: Peer -> Word64 -> (ByteString -> Bool) -> Text -> IO (Either Text Entity)
validateOwnGrant p now revoked pattern = do
  let local = idIdentityHash (peerIdentity p)
  mg <- Store.getAt (peerStore p) (grantPathFor (peerLocal p) pattern)
  case mg of
    Just g
      | entType g == "system/capability/token"
      , bytesField g "granter" == Just local -> do
          msig <- Store.getAt (peerStore p) ("/" <> peerLocal p <> "/system/signature/" <> hexOf (entHash g))
          -- §6.8 / §3.5's read recipe (post-0.8.3.30 C DRAFT 5 §2 items 2, 5a):
          -- the math only, checked HERE — the bytes at the pointer verify over the
          -- grant under the local key; no field is compared, and the store
          -- guarantees nothing at a pointer. A party granted a write over this peer's
          -- system/signature/ can replace the signature; the handler then fails
          -- closed (403 permission_denied), and no write makes a grant verify that
          -- this peer did not sign.
          let sigOk = signatureAtPointer (entHash g) (idPeerEntity (peerIdentity p)) msig
          -- §6.8 item 5, provenance, and S-15 rule 3: a grant carrying minted_under is
          -- checked against the chain the minting peer KEPT (-41-B G7: stored authority
          -- is verified from what was persisted, never from a request's included), by
          -- the ONE stored-authority predicate policy resolution also calls. -F F6: the
          -- root's issuance record is not among what it reads (§5.1).
          -- BEFORE (2026-12-01 to 2026-12-07): -41-C F9 re-read the root's record here.
          stored <- Store.snapshotContentFn (peerStore p)
          pure $
            if sigOk && storedAuthorityLive stored revoked now g
              then Right g
              else Left "permission_denied"
    -- §6.5 item 2's exception and §6.1 *No runnable body* (K8, our drift 1): the ONE
    -- accepted absence is a handler that by ITS OWN FIELDS has no grant scope — no
    -- @expression_path@ and an absent or empty @internal_scope@ ('noGrantScopeEntity')
    -- — whatever installed it. Its absent grant reads as admitting nothing
    -- ('admitsNothing'). Any other missing grant is still 403 permission_denied.
    -- BEFORE (until 2026-12-07): the exception was limited to the handlers this peer
    -- installed ('ownNoScopeHandler'), so a tree-written compiled handler with an empty
    -- scope answered 403 permission_denied where §6.1 answers 501.
    Nothing -> do
      mh <- Store.getAt (peerStore p) ("/" <> peerLocal p <> "/" <> stripLocal p pattern)
      pure (if maybe False noGrantScopeEntity mh then Right admitsNothing else Left "permission_denied")
    _ -> pure (Left "permission_denied")

-- | 'validateOwnGrant' against durable state (the store and the marker set), at
-- an explicit clock — B4's rows drive the expiry arm through it.
ownGrantVerdict :: Peer -> Word64 -> Text -> IO (Either Text Entity)
ownGrantVerdict p now pattern = do
  tree <- Store.snapshotTreeMember (peerStore p)
  validateOwnGrant p now (tree . Cap.revocationMarkerPath (peerLocal p)) pattern

-- ── dispatch chain (§6.5) ──────────────────────────────────────────────────────

internalErrorResponse :: Envelope -> Maybe Envelope
internalErrorResponse env =
  let requestId = fromMaybe "" (textField (envRoot env) "request_id")
   in Just (Envelope (makeResponse requestId 500 (errorResult Nothing "internal_error")) [])

-- | THE REQUEST'S VIEW (D8; S-10 rev 8): a pure snapshot resolver over included ∪
-- content store (N8). Build it once per dispatch so the capability verdict is a pure
-- function of a fixed chain state. Every reader of a request's entities — the
-- author, a granter or grantee @system/peer@, a chain parent, a signer — resolves
-- through this, and a 'Nothing' from it is a refusal at every consumer.
--
-- -K K2 reads from the same snapshot: the marker reads
-- with their faults ('Cap.Rev') and the issuance-record read ('Cap.RecordRead'). A
-- marker read that FAILED reads as marked to the boolean predicate (fail closed)
-- and is flagged in 'Cap.rvFault', so the chain verdict answers 500 storage_error.
buildView :: Peer -> Envelope -> IO (ByteString -> Maybe Entity, Cap.Rev, Cap.RecordRead)
buildView p env = do
  contentSnapshot <- Store.snapshotContentFn (peerStore p)
  treeRead <- Store.snapshotTreeRead (peerStore p)
  let included = envIncluded env
      resolve h = case lookup h included of Just e -> Just e; Nothing -> contentSnapshot h
      markerRead h = treeRead (Cap.revocationMarkerPath (peerLocal p) h)
      rev =
        Cap.Rev
          { Cap.rvMarked = \h -> either (const True) isJust (markerRead h)
          , Cap.rvFault = \h -> either (const True) (const False) (markerRead h)
          }
      record h = either (const (Left ())) Right (treeRead (Cap.issuedRecordPath (peerLocal p) h))
  pure (resolve, rev, record)

dispatch :: Peer -> Conn -> Envelope -> IO (Maybe Envelope)
dispatch p conn env = do
  let exec = envRoot env
  established0 <- readIORef (connEstablished conn)
  if not established0 && not (isAuthenticate p exec)
    -- §4.2 / §6.5 (0.8.3.26): before establishment the responder accepts only
    -- `authenticate` and what is pipelined behind it (dispatched after it, so
    -- established by then). Anything else ends the session with NO frame:
    -- 'Nothing', and the transport closes.
    then pure Nothing
  else if entType exec /= "system/protocol/execute"
    then
      -- §6.5's "Other type?" arm, as REWRITTEN at 0.8.2.25 (N12/N17): "400
      -- invalid_request, coded frame; MAY then close (§3.3, §4.11). NOT a bare
      -- close — that is indistinguishable from a network fault."
      --
      -- §3.3 used to read "the connection MUST be closed", assigning no code and
      -- requiring no frame, and that row was REPLACED at .25 (N18 — §9.1's floor
      -- row went with it). This peer did something weaker still: it returned
      -- Nothing, the transport wrote NOTHING and kept the connection open, which is
      -- §4.11's other non-conformant behaviour — the SILENT DROP, "the weaker of
      -- the two precisely because nothing surfaces it".
      --
      -- This is a PRE-ADMISSION refusal: the root is not an EXECUTE, so nothing was
      -- ever admitted and §4.9(c) does not reach it. `request_id` is read
      -- best-effort — an arbitrary root type is under no obligation to carry one,
      -- and §4.11 licenses the uncorrelated frame exactly there. We do NOT close:
      -- on a multiplexed connection that would cost every ADMITTED in-flight
      -- request its response, and §4.11 leaves the close to us.
      pure
        ( Just
            ( Envelope
                ( makeResponse
                    (fromMaybe "" (textField exec "request_id"))
                    400
                    (errorResult (Just "root entity is neither EXECUTE nor EXECUTE_RESPONSE") "invalid_request")
                )
                []
            )
        )
    else do
      let requestId = fromMaybe "" (textField exec "request_id")
          uri = fromMaybe "" (textField exec "uri")
      outcome <-
        if isConnectUri p uri
          -- Amendment DRAFT 2, D-6 / D-7: a connect EXECUTE's `author`,
          -- `capability` and `once: true` are judged at §4.7 STEP 4 (structure),
          -- inside 'connectHandler' — after step 2 (501 for an unimplemented
          -- operation) and step 3 (409 for a second authenticate). K-29-1 AL-2 had
          -- refused `once: true` here, ahead of both, so `once: true` on `ping` was
          -- 400 where §4.7's order makes it 501.
          then connectHandler p conn exec (envIncluded env)
          else do
            -- D8 / S-10: nothing carried is ingested — carrying persists nothing.
            (resolve, rev, recordRead) <- buildView p env
            let revoked = Cap.rvMarked rev
            t <- nowMs
            -- §4.7 (0.8.2.6) — THE ADDRESS IS EVALUATED BEFORE AUTHENTICATION. This gate
            -- used to sit inside the ReqAllow arm, so a pre-establishment EXECUTE naming a
            -- FOREIGN namespace took the 401 an unauthenticated request takes. §4.7's own
            -- reason: "a 401 directs the caller to authenticate and retry, and for a
            -- foreign-namespace address that retry cannot succeed at any authentication
            -- state — so the 401 names a remedy that does not exist." §6.5 step 3 calls it
            -- "a gate, not an ordering preference" and §1.4 makes the downstream permission
            -- check unreachable here, so evaluating authentication first can only mislead.
            --
            -- A first segment that DECODES as a peer-id in a form §1.5 does not admit
            -- names no peer (0.8.3.21): it is validate_absolute_path's invalid_path
            -- below, not this foreign-namespace refusal, which it skips.
            --
            -- Post-0.8.3.23 proposal P-5 (operator-accepted 2026-10-03): BEFORE
            -- ESTABLISHMENT the address table gains a row ahead of the foreign-namespace
            -- one — a path that fails validate_absolute_path is 400 invalid_path,
            -- evaluated before authentication, by §4.7's own argument (a 401 names a
            -- retry that cannot succeed at any authentication state). Until that sweep
            -- the pre-establishment invalid path answered 401 like the established one.
            --
            -- Post-0.8.3.24 proposal rev 1, X-2 (and X-3): the address — canonicalize,
            -- then validate_absolute_path (400 invalid_path), then the foreign
            -- namespace (400 invalid_request) — is ONE gate evaluated before
            -- verify_request IN EVERY CONNECTION STATE. P-5 had kept the established
            -- connection on verify-first for invalid_path ("a 401 there is about this
            -- frame's signature, which a retry can fix"), so an established request
            -- failing both was 401; X-2 rules it 400 invalid_path: nothing in the
            -- address reads the signature, the capability or the connection state.
            -- Canonicalization computes the DISPATCH PATH only; verify_request still
            -- hashes execute.data.uri as sent.
            -- §1.4 dispatch_path, the ONE parser ('Cap.dispatchPath'; extract_peer
            -- calls it too, post-0.8.3.30 D DRAFT 2 item 1).
            let mAddrPath = Cap.dispatchPath (peerLocal p) uri
                addrPath = fromMaybe Cap.neverMatch mAddrPath
                author = bytesField exec "author"
            mremote <- readIORef (connRemote conn)
            chanK <- readIORef (connChannel conn)
            -- §3.2, §4.2a: `expires_at`. (`once` left the core at 0.8.3.40: it is an
            -- unknown member, ignored, §2.10.) A request is CARRIED when its author is not the session's peer, or
            -- when it is authored at all on a binding that is not secure (`plain`):
            -- the channel cannot protect it, so it protects itself.
            let expF = field exec "expires_at"
                expAt = uintField exec "expires_at"
                carried = isJust author && (author /= (remoteIdentity <$> mremote) || not (chanSecure chanK))
                expired = maybe False (\e -> t >= e + Cap.skewS) expAt
            if isNothing mAddrPath
              then pure (errMsg 400 "invalid_path" uri)
              else if not (Cap.nonCanonicalPeerSegment addrPath) && extractPeer (peerLocal p) addrPath /= peerLocal p
              then pure (errMsg 400 "invalid_request" "not local peer")
              -- §3.2 / §6.5 address gate (0.8.3.26): `audience` names the peer the
              -- request is for, is required with `author`, and ≠ the local peer is
              -- 400 invalid_request. An authored request naming no audience is
              -- refused the same way: the text requires the field and is silent on
              -- its absence, and accepting it would let a request taken off its
              -- session be valid at any peer (the fail-closed reading).
              else if (isJust author || isJust (field exec "audience")) && textField exec "audience" /= Just (peerLocal p)
              then pure (errMsg 400 "invalid_request" "audience is not this peer")
              -- Spike §4 step 1, the structural refusals: a mistyped `expires_at`; a
              -- carried request with no expiry. (0.8.3.40 removed `once`'s three: a
              -- mistyped `once`, and `once` with no author or no expiry.)
              else if isJust expF && isNothing expAt
              then pure (errMsg 400 "invalid_request" "expires_at of the wrong type")
              else if carried && isNothing expAt
              then pure (errMsg 400 "invalid_request" "a carried request carries expires_at")
              -- A non-connect EXECUTE with NO `author` is 401 authentication_failed
              -- at §5.2's signature step — §4.7's retirement note for
              -- not_session_author (0.8.3.27: "an EXECUTE with no author outside the
              -- connect path is 401 authentication_failed at the signature step").
              else if isNothing author
              then pure (errOc 401 "authentication_failed")
              -- §4.2a (0.8.3.27): a session carries requests its peer did not
              -- author; 401 not_session_author is retired (§4.7's retirement
              -- note), and an authored EXECUTE is verified on
              -- its own author, capability, audience and signature, whoever sent it,
              -- and runs under its own capability only (verify_request's
              -- grantee == author already refuses a carrier's grant).
              else do
                let ctx =
                      Cap.VCtx
                        { Cap.vcLocal = peerLocal p
                        , Cap.vcNow = t
                        , Cap.vcRev = rev
                          -- -K K2: root trust at this peer reads its own records.
                        , Cap.vcRecord = Just recordRead
                        }
                    authorized pendingRevoked = do
                      -- (The §1.4 address gate that used to sit here has moved ABOVE the
                      -- verdict — §4.7 0.8.2.6 orders it before authentication, and since
                      -- post-0.8.3.24 rev 1 X-2 invalid_path is there too, in every state.
                      -- Reaching this arm at all means the path is local and valid; the
                      -- re-test below is the consume-the-error belt, unreachable.)
                      let path = addrPath
                      -- §1.4 dispatch_path: validate_absolute_path(canonical) MUST be
                      -- consumed — an error is 400 invalid_path (0.8.2.20). Every arm: no
                      -- peer-id first segment (a NEVER_MATCH path, `/foo/...`), and the
                      -- 0.8.3.21 non-canonical peer-id segment (R-u). Until this sweep the
                      -- path went straight to handler resolution and answered 404.
                      if not (Cap.validateAbsolutePath path)
                        then pure (errMsg 400 "invalid_path" uri)
                        -- Amendment DRAFT 2, F128 (CORE-TREE-PATH-FLEX-1): RESOURCE
                        -- ADMISSION (§5.4, §6.5) precedes handler resolution and
                        -- scope. A target that canonicalizes to NEVER_MATCH (`./`,
                        -- `../`, `*/`) is 400 invalid_path whatever the caller holds
                        -- and whether or not a handler exists: the fault is in the
                        -- caller's own bytes. Until DRAFT 2 it reached the matcher
                        -- (403 capability_denied) or handler resolution (404).
                        -- DRAFT 3, D-14 (F155 b): every path the caller writes in
                        -- `resource` — each `targets` entry AND each `exclude`
                        -- entry ('resourcePaths'). An unmatchable exclude used to
                        -- reach the in-predicate rule (it covers everything) and
                        -- answer 200 or path_required; that rule stays as the
                        -- second layer for a path that reaches it otherwise.
                        -- 0.8.3.29 F157 + post-0.8.3.29 DRAFT 2 D-15, D-16, F164: each
                        -- entry, NORMALIZED and otherwise as written, keeps §1.4's
                        -- path rules (no control character, no empty segment) and
                        -- does not canonicalize to NEVER_MATCH
                        -- ('Cap.resourceEntryAdmitted'). It does not call
                        -- validate_absolute_path and does not test the first segment.
                        else if not (all (Cap.resourceEntryAdmitted (peerLocal p)) (resourcePaths exec))
                        then pure (errMsg 400 "invalid_path" "resource path breaks section 1.4's path rules or does not canonicalize (section 5.4)")
                        else do
                          mres <- resolveHandler p path
                          case mres of
                            Nothing -> pure (errMsg 404 "handler_not_found" path)
                            Just (pattern, _suffix) -> do
                              let callerCap = bytesField exec "capability" >>= includedGet env
                              case callerCap of
                                Nothing -> pure (errOc 403 "capability_denied")
                                Just cap -> do
                                  -- §PR-8's frame for the cap's resource patterns, resolved
                                  -- through the request's VIEW (D8; S-10 rev 8/10): a
                                  -- multi-granter root is framed locally; a single granter
                                  -- that does not derive is a REFUSAL, never a fallback to
                                  -- the local peer (that fallback framed a foreign grant
                                  -- in the local namespace: fail-open). It stood here as
                                  -- `fromMaybe (peerLocal p)` until the M1 round.
                                  let mGranterPeer = Cap.linkGranterPeer resolve (peerLocal p) cap
                                      -- Revision 14 §5: the frame the principal's
                                      -- resources are read in downstream. Only read
                                      -- on the Allow arm, where it resolved.
                                      principalFrame = fromMaybe (peerLocal p) mGranterPeer
                                  -- S-13 rev 4: the TARGET handler's declared constraint keys;
                                  -- a grant entry carrying any other key is skipped.
                                  declared <- handlerConstraintKeys p pattern
                                  -- -G G4: the entry dispatch MATCHED — the first of
                                  -- the presented grants, in order, passing every test
                                  -- of check_permission's loop ('Cap.matchedGrant'). The
                                  -- verdict is its presence, so the entry a handler
                                  -- would decide from and the allow come from ONE
                                  -- selection. (No built-in applies allowances or
                                  -- constraints; see 'Cap.matchedGrant'.)
                                  let matched = mGranterPeer >>= \granterPeer -> Cap.matchedGrant declared (peerLocal p) granterPeer exec cap pattern
                                      verdict = maybe Deny (const Allow) matched
                                  case verdict of
                                    Deny -> pure (errOc 403 "capability_denied")
                                    -- S-5's one order: chain, then scope, then expiry /
                                    -- not-yet-valid, then revocation of every link and key.
                                    -- A capability whose chain holds but which is expired,
                                    -- not yet valid or revoked is refused here, after scope
                                    -- (S-6 capability_expired / capability_not_yet_valid;
                                    -- L-18 capability_revoked).
                                    Allow | Just code <- pendingRevoked -> pure (errOc 403 code)
                                    -- §6.5 (0.8.3.13): the handler grant is validated AFTER
                                    -- check_permission — so a caller check_permission refuses
                                    -- sees one answer whatever the grant's state — and BEFORE
                                    -- the handler step, for EVERY handler, language-native or
                                    -- entity-native: "a missing grant is never passed over"
                                    -- (§9.1). A request failing both the grant and the body is
                                    -- permission_denied, never 501.
                                    _ -> validateOwnGrant p t revoked pattern >>= \case
                                     Left code -> pure (errOc 403 code)
                                     Right ownGrant -> operationRefusal p pattern exec >>= \case
                                      -- §5.2's order: operation-existence, the last
                                      -- refusal before the handler. (0.8.3.40 removed
                                      -- the `once` step that followed it: a request
                                      -- carrying `once` is served as if it were absent.)
                                      Just refusal -> pure refusal
                                      -- K8: a language-native body is bound only to a
                                      -- handler this peer installed ('ownInstalled');
                                      -- any other is entity-native (501 when it has no
                                      -- expression_path, already answered above).
                                      Nothing | not (ownInstalled p (stripLocal p pattern)) -> entityNativeDispatch p pattern
                                      Nothing -> case stripLocal p pattern of
                                      -- §6.3 needs the OWNING handler's pattern and the
                                      -- caller's capability; both were just computed here,
                                      -- so they are CARRIED rather than recomputed
                                      -- (0.8.2.23). So is the validated own grant.
                                       "system/tree" -> do
                                         -- §6.3 serve_bound, fed from the resolved handler at
                                         -- the dispatch site and carried (0.8.3.2).
                                         bound <- serveBound p pattern
                                         treeHandler p (DispatchCtx exec callerCap pattern bound principalFrame)
                                       "system/capability" -> capabilityHandler p resolve principalFrame ownGrant exec (envIncluded env) callerCap
                                       "system/handler" -> handlersHandler p resolve ownGrant (envIncluded env) callerCap exec
                                       "system/type" -> typesHandler p exec
                                       "system/signature" -> signatureHandler p exec cap principalFrame
                                       "system/validate/echo" -> echoHandler p exec
                                       -- §1.4 PD-2 needs the OWNING handler's pattern (Dimension 1
                                       -- is matched peer-relative), the resolver + revocation
                                       -- predicate (to verify a presented credential) and the
                                       -- parent `included` (the §7a.2a bundle base). All four were
                                       -- computed above, so they are CARRIED rather than recomputed.
                                       "system/validate/dispatch-outbound" ->
                                         dispatchOutboundHandler p conn exec ownGrant t resolve revoked (envIncluded env)
                                       _ -> entityNativeDispatch p pattern
                -- -41-B G7: the chain is verified from what the request carries;
                -- 'verifyRequest' reads no store for it (its markers and records excepted).
                case verifyRequest ctx env of
                  -- -41-B G4: the author under a format this peer does not run, named
                  -- (the signature step's).
                  ReqUnsupportedFormat -> pure (errOc 400 "unsupported_content_hash_format")
                  -- core 0.8.4.14 -L: the author's key_type unverifiable, the signature
                  -- step's 400 (never 401).
                  ReqUnsupportedKeyType -> pure (errMsg 400 "unsupported_key_type" "the request's author has a key_type this peer does not verify")
                  ReqAuthnFail -> pure (errOc 401 "authentication_failed")
                  -- Spike §4 step 3: the author's deadline, after the signature
                  -- and before the capability check (§5.5's predicate: expired at
                  -- or past expires_at + S).
                  --
                  -- K-29-1 AL-1: IMMEDIATELY after the request's own signature
                  -- (proposal §3: "signature (401) → the author's deadline → chain
                  -- linkage, signatures, attenuation and caveats"), so ahead of 401
                  -- unresolvable_grantee (core §3.3: structurally authz, surfaces as
                  -- 401 — a carve-out of the CHAIN step) and of 400
                  -- chain_depth_exceeded. Until K-29-1 both answered first.
                  _ | expired -> pure (errOc 403 "request_expired")
                  -- core 0.8.4.13 §5.2 *The order*: the author's deadline precedes
                  -- "the chain: every refusal the capability chain makes, whatever its
                  -- status", 400 unsupported_content_hash_format for the capability or
                  -- an address inside the chain included. BEFORE (until 2026-12-09):
                  -- answered with the author's, above the deadline.
                  ReqChainUnsupportedFormat -> pure (errOc 400 "unsupported_content_hash_format")
                  -- core 0.8.4.14 -L: a single-sig granter in the chain, named, a chain
                  -- refusal (after the author's deadline).
                  ReqChainUnsupportedKeyType -> pure (errMsg 400 "unsupported_key_type" "a capability link's granter has a key_type this peer does not verify")
                  ReqUnresolvable -> pure (errOc 401 "unresolvable_grantee")
                  ReqChainTooDeep -> pure (errOc 400 "chain_depth_exceeded")
                  ReqAuthzDeny -> pure (errOc 403 "capability_denied")
                  -- (-K K2's chain-step refusal, ReqChainRefused, is gone: since
                  -- 0.8.3.34 the record is §5.2 step 4b and arrives as ReqAllowRevoked
                  -- "capability_denied", after scope. BEFORE: 2026-11-19 → 11-27.)
                  ReqStorageError -> pure (errMsg 500 "storage_error" "a record or marker read failed")
                  ReqAllow -> authorized Nothing
                  ReqAllowRevoked code -> authorized (Just code)
      let response = makeResponse requestId (ocStatus outcome) (ocResult outcome)
      pure (Just (Envelope response (ocIncluded outcome)))

-- | Does @uri@ name THIS peer's @system/protocol/connect@? Peer-relative during
-- setup (§4.3), or fully qualified — the initiator knows the responder's peer_id
-- from its first frame — in any of §1.4's spellings.
isConnectUri :: Peer -> Text -> Bool
isConnectUri p uri = canonicalize (peerLocal p) (normalizeUri uri) == "/" <> peerLocal p <> "/system/protocol/connect"

-- | An EXECUTE of @authenticate@ on this peer's @system/protocol/connect@ (§4.2).
isAuthenticate :: Peer -> Entity -> Bool
isAuthenticate p exec =
  entType exec == "system/protocol/execute"
    && maybe False (isConnectUri p) (textField exec "uri")
    && textField exec "operation" == Just "authenticate"

-- ── bootstrap (§6.9) ──────────────────────────────────────────────────────────

opSpec :: Maybe Text -> Maybe Text -> Value
opSpec inp out =
  VMap (f "input_type" inp ++ f "output_type" out)
  where
    f k = maybe [] (\s -> [(VText k, VText s)])

bootstrapHandlers :: [(Text, Text, [(Text, (Maybe Text, Maybe Text))])]
bootstrapHandlers =
  [ ("system/tree", "Tree", [("get", (Nothing, Nothing)), ("put", (Nothing, Nothing))])
  ,
    ( "system/handler"
    , "Handlers"
    ,
      [ ("register", (Just "system/handler/register-request", Just "system/handler/register-result"))
      -- -E E2b (§6.2's manifest, matching §3.12): unregister's params are primitive/any.
      -- BEFORE (until 2026-12-07): system/handler/unregister-request, a type no home defines.
      , ("unregister", (Just "primitive/any", Nothing))
      ]
    )
  , ("system/type", "Types", [("validate", (Just "system/type/validate-request", Just "system/type/validate-result"))])
  , -- post-0.8.3.30 C DRAFT 5 §2 item 3c: registered always (reachable only by a
    -- grant naming system/signature and keep); declares no scope, so no grant
    ( "system/signature"
    , "Signature"
    , [("keep", (Just "system/signature/keep-request", Just "system/signature/keep-result"))]
    )
  ,
    ( "system/capability"
    , "Capability"
    ,
      [ ("request", (Just "system/capability/request", Just "system/capability/grant"))
      , ("revoke", (Just "system/capability/revoke-request", Nothing))
      , ("configure", (Just "system/capability/policy-entry", Nothing))
      , ("delegate", (Just "system/capability/delegate-request", Just "system/capability/grant"))
      ]
    )
  , ( "system/protocol/connect"
    , "Connect"
    , [ ("authenticate", (Just "system/protocol/connect/authenticate", Just "system/capability/grant"))
      , ("renew", (Nothing, Just "system/capability/grant"))
      ]
    )
  ]

-- | B1 (revision 14 S-15): what each built-in DECLARES — @(internal_scope,
-- max_scope)@. "Every handler, the peer's built-ins included, receives exactly the
-- scope it declares; a handler that declares none is the landed pure-functional
-- handler" — there is no default self-grant. Until this round every built-in but
-- dispatch-outbound took §6.8's @/*/*@ default.
--
--   * @system/tree@ performs nothing under its own grant (it IS the store); what
--     it SERVES is a caller-directed path, so its reach is declared as
--     @max_scope@ (revision 14 §5: "a handler that must serve one declares
--     max_scope"): get/put over every local path, foreign-namespace regions
--     included.
--   * @system/capability@ writes policy entries and revocation markers.
--   * @system/handler@ writes a registration's manifest at its pattern (any local
--     non-@system/@ path), its interface, types and grant.
--   * Neither holds a grant over any @system/signature/@ path (C DRAFT 7 item 3c):
--     the grant signature and (B5) the presented chain's signatures are KEPT through
--     keep ('keepEntity'). BEFORE (DRAFT 5): both scopes carried
--     @/*/system/signature/*@ and bound them directly.
--   * @system/type@, @system/protocol/connect@ and @system/validate/echo@ do
--     nothing impure under their own grant and declare none. (connect reads
--     policy entries and mints inline; those reads are the kernel's, not gated by
--     a grant in this peer.)
--   * @system/validate/dispatch-outbound@ keeps its narrow sub-dispatch grant —
--     NARROW BY DESIGN (GUIDE-CONFORMANCE §7a.1: with a wide grant, consulting it
--     and skipping it give the same answer and the confused-deputy discriminator
--     cannot fire).
--
-- Each own write is a @system/tree:put@ in the grant's terms ('ownCovers').
builtinScope :: Text -> ([Value], Maybe [Value])
builtinScope "system/tree" = ([], Just [ownGrantV ["system/tree"] ["get", "put"] ["/*/*"] []])
builtinScope "system/capability" =
  ( [ownGrantV ["system/tree"] ["put"] ["system/capability/policy/*", "system/capability/revocations/*"] []]
  , Nothing
  )
builtinScope "system/handler" =
  ( [ ownGrantV ["system/tree"] ["put"] ["*"] ["system/*"]
    , ownGrantV ["system/tree"] ["put"] ["system/handler/*", "system/type/*", "system/capability/grants/*"] []
    ]
  , Nothing
  )
builtinScope "system/validate/dispatch-outbound" =
  ( [ VMap
        [ (VText "handlers", VMap [(VText "include", VArray [VText "system/validate/echo"])])
        , (VText "operations", VMap [(VText "include", VArray [VText "echo"])])
        , (VText "resources", VMap [(VText "include", VArray [VText "system/handler/system/validate/echo"])])
        ]
    ]
  , Nothing
  )
builtinScope _ = ([], Nothing)

-- | A grant entry in (handlers, operations, resources) order, with resource
-- excludes; @peers@ omitted (the local peer, §3.6).
ownGrantV :: [Text] -> [Text] -> [Text] -> [Text] -> Value
ownGrantV handlers operations resources excl =
  VMap
    [ (VText "handlers", scopeV handlers [])
    , (VText "operations", scopeV operations [])
    , (VText "resources", scopeV resources excl)
    ]

-- | Install a handler's three bootstrap entities (manifest at pattern, interface
-- index, own grant). The manifest carries the declaration ('builtinScope').
installBootstrapHandler :: Peer -> (Text, Text, [(Text, (Maybe Text, Maybe Text))]) -> IO ()
installBootstrapHandler p (pattern, name, ops) = do
  let operations = VMap (map (\(o, (i, ou)) -> (VText o, opSpec i ou)) ops)
      (internal, maxScope) = builtinScope pattern
      handlerE =
        makeEntity
          "system/handler"
          ( VMap
              ( (VText "interface", VText ("system/handler/" <> pattern))
                  : [(VText "internal_scope", VArray internal) | not (null internal)]
                  ++ [(VText "max_scope", VArray ms) | Just ms <- [maxScope]]
              )
          )
  Store.bind (peerStore p) ("/" <> peerLocal p <> "/" <> pattern) handlerE
  let interfaceE =
        makeEntity
          "system/handler/interface"
          (VMap [(VText "pattern", VText pattern), (VText "name", VText name), (VText "operations", operations)])
  Store.bind (peerStore p) ("/" <> peerLocal p <> "/system/handler/" <> pattern) interfaceE
  -- §6.8: the grant MUST exist at `system/capability/grants/{pattern}` and a
  -- handler with no valid grant does not run. The peer's own registration: no
  -- parent, no caller bound (S-15).
  --
  -- The SIGNATURE is bound too (R-d, 0.8.3.13): §6.8's dispatch-time validation
  -- verifies the grant against the local key.
  --
  -- Close-out B, B-2: "a handler that declares no scope receives no grant" — a
  -- built-in with an empty GRANT scope (no internal_scope; max_scope does not count,
  -- A3) gets NO token and no signature ('declaresNoScope'); dispatch reads the
  -- absence as admitting nothing ('validateOwnGrant'). Superseded: until B-2 every
  -- such built-in got a byte-identical empty grant.
  when (not (declaresNoScope pattern)) $ do
    (token, sgn) <- mintToken p (idIdentityHash (peerIdentity p)) Nothing internal
    -- -K K3: a handler grant the peer mints for itself is a presentable root (its
    -- grantee is this peer, no minted_under), so it is recorded. A failed write at
    -- boot fails the boot ('bootRecord').
    bootRecord p token
    Store.bind (peerStore p) ("/" <> peerLocal p <> "/system/capability/grants/" <> pattern) token
    Store.bind (peerStore p) ("/" <> peerLocal p <> "/system/signature/" <> hexOf (entHash token)) sgn

-- | -K K3 at boot (the built-in handler grants, the §6.9a L0 owner capability —
-- its §6.9a item 4: "each with its issuance record"). There is no request to answer
-- at boot, so a failed record write fails 'createPeer' itself: a peer that cannot
-- record what it signs does not start honouring it.
bootRecord :: Peer -> Entity -> IO ()
bootRecord p token =
  recordIssued p token >>= \case
    Right () -> pure ()
    Left _ -> ioError (userError "boot: issuance record write failed (storage_error)")

-- | B-2: a built-in that declares no GRANT scope ('builtinNoGrantScope' over its
-- declaration). Such a handler receives no grant. THE ONE PREDICATE: install
-- ('installBootstrapHandler', writes 3 and 4) and dispatch ('ownNoScopeHandler', §6.8
-- item 1's exception) both call it.
declaresNoScope :: Text -> Bool
declaresNoScope = builtinNoGrantScope . builtinScope

-- | §6.2 (0.8.3.27/0.8.3.29) on a built-in's @(internal_scope, max_scope)@
-- declaration: "Its grant scope is @requested_scope@ and @internal_scope@ … and it is
-- empty when each is absent or empty; @max_scope@ does not count, because it is the
-- serve bound and confers nothing (§6.8)." A built-in is installed by the peer's own
-- act, so it has no @requested_scope@ (§6.2 step 3: that is a member of a
-- register-request); @max_scope@ is read by nothing here.
-- BEFORE (until 2026-12-07, alignment round A3): the declaration's @max_scope@ was
-- passed as 'grantScopeEmpty''s @requested_scope@, so @system/tree@ (@max_scope@
-- alone) was minted an EMPTY grant, with its signature and issuance record, and its
-- absent grant was 403 permission_denied at dispatch.
builtinNoGrantScope :: ([Value], Maybe [Value]) -> Bool
builtinNoGrantScope (internal, _maxScope) = grantScopeEmpty internal Nothing

-- | Amendment DRAFT 2, Part B (F146): a handler's grant scope is EMPTY when its
-- @requested_scope@ and its @internal_scope@ are EACH absent or empty — stated
-- without §6.2's truthiness expression (@requested_scope or internal_scope or []@),
-- which a language whose @[]@ is truthy reads as "requested wins" and so calls
-- @requested_scope: []@ beside a non-empty @internal_scope@ empty.
grantScopeEmpty :: [Value] -> Maybe [Value] -> Bool
grantScopeEmpty internal requested = null internal && maybe True null requested

-- | The §7a conformance handlers, installed only under @--validate@.
conformanceHandlers :: [(Text, Text, [(Text, (Maybe Text, Maybe Text))])]
conformanceHandlers =
  [ ("system/validate/echo", "validate-echo", [("echo", (Nothing, Nothing))])
  , ("system/validate/dispatch-outbound", "validate-dispatch-outbound", [("dispatch", (Nothing, Nothing))])
  ]

-- | B-2: is @pattern@ (peer-relative) a handler THIS PEER compiled in and
-- installed itself that declares no scope — one the peer's own install wrote no
-- grant for ('installBootstrapHandler')?
-- K8 (2026-12-07): dispatch no longer consults this. The no-grant-scope exception is
-- keyed on the stored handler's own fields ('noGrantScopeEntity'), and installation
-- decides only which handlers have a language-native body ('ownInstalled').
ownNoScopeHandler :: Peer -> Text -> Bool
ownNoScopeHandler p pattern = ownInstalled p pattern && declaresNoScope pattern

-- | K8 (§6.5 item 2's exception, §6.1 *No runnable body*, §6.2's register pseudocode):
-- does a stored handler entity have NO GRANT SCOPE by its own fields? A
-- @system/handler@ with no @expression_path@ (a compiled handler; §1.3: null is
-- absent) whose stored @internal_scope@ is absent, null or an empty array. Nothing
-- else counts: @max_scope@ is the serve bound and confers nothing (A3), and this peer
-- does not store a @requested_scope@ on the handler entity (it is a member of the
-- register-request only). Fail closed: an @expression_path@ present with any other
-- value, or an @internal_scope@ that is not an array, is not "no grant scope".
-- Keyed on the handler's fields, NOT on who installed it.
noGrantScopeEntity :: Entity -> Bool
noGrantScopeEntity h =
  entType h == "system/handler"
    && absentOrNull (field h "expression_path")
    && case field h "internal_scope" of
      Nothing -> True
      Just VNull -> True
      Just (VArray []) -> True
      _ -> False
  where
    absentOrNull Nothing = True
    absentOrNull (Just VNull) = True
    absentOrNull _ = False

-- | K8: a language-native body is bound ONLY to a handler THIS PEER installed — the
-- built-ins always, the @system/validate/*@ conformance handlers only when
-- @--validate@ installed them. A handler entity written into the tree at a pattern
-- where this peer has a compiled body does NOT get that body: it has no runnable body
-- (§6.1), 501 unsupported_operation, after @check_permission@ and the grant
-- validation ('operationRefusal', 'dispatch').
-- BEFORE (until 2026-12-07): bodies were bound by PATTERN, so a manifest written at
-- @system/validate/echo@ on a peer without @--validate@ ran the echo body.
ownInstalled :: Peer -> Text -> Bool
ownInstalled p pattern =
  pattern `elem` [pat | (pat, _, _) <- bootstrapHandlers ++ (if peerConformance p then conformanceHandlers else [])]

-- | B-2: what an own no-scope handler's ABSENT grant reads as — a token granting
-- nothing. It is never written and never signed: an in-memory stand-in whose
-- empty @grants@ admits nothing at every consumer (no sub-dispatch passes
-- 'checkOutboundSubDispatch', no entry supplies a serve bound). An absent grant
-- is NEVER "no ceiling".
admitsNothing :: Entity
admitsNothing = makeEntity "system/capability/token" (VMap [(VText "grants", VArray [])])

-- | Build a peer from a 32-byte seed + seed policy. Materializes the §6.9 core
-- handlers, the §9.5 type floor (seam), and the §6.9a Peer Authority Bootstrap
-- (owner cap + default seed-policy entry). The @--validate@ opt-in additionally
-- bootstraps the §7a conformance handlers.
createPeer :: ByteString -> SeedPolicy -> Bool -> IO Peer
createPeer seed seedPolicy conformance = do
  identity <- either error pure (identityOfSeed seed)
  store <- Store.newStore
  admission <- newAdmission
  dialer <- newIORef Nothing
  let localPeer = idPeerId identity
      p = Peer identity store localPeer seedPolicy conformance admission dialer
  -- local identity entity in the store (root-granter resolution)
  Store.putEntity store (idPeerEntity identity)
  -- §9.5 type floor (render-from-model seam; minimal seed at S3, A-HS-009)
  TypeDefs.publish store localPeer
  -- §6.9 core handlers
  mapM_ (installBootstrapHandler p) bootstrapHandlers
  -- §6.9a Peer Authority Bootstrap (L0 write-set): owner cap (detached-sig shape)
  -- + default seed-policy entry. Read back by authenticate (dual-form lookup).
  let policyBase = "/" <> localPeer <> "/system/capability/policy/"
  (ownerToken, ownerSig) <- mintToken p (idIdentityHash identity) Nothing (ownerGrants p)
  -- -K K3 / §6.9a item 4: the L0 seed capability entity, with its issuance record.
  bootRecord p ownerToken
  Store.bind store (policyBase <> hexOf (idIdentityHash identity)) ownerToken
  Store.bind store ("/" <> localPeer <> "/system/signature/" <> hexOf (entHash ownerToken)) ownerSig
  let defaultGrants = case seedPolicy of
        SeedPolicyDebugOpen -> openGrantsScope
        _ -> discoveryFloor
      defaultEntry =
        makeEntity
          "system/capability/policy-entry"
          (VMap [(VText "peer_pattern", VText "default"), (VText "grants", VArray defaultGrants)])
  Store.bind store (policyBase <> "default") defaultEntry
  -- §7a conformance handlers — only under --validate (off by default → 404).
  when conformance $ mapM_ (installBootstrapHandler p) conformanceHandlers
  -- Close-out B, C-2 / B-2 boot sweeps: a peer holds no `system/connection` entry
  -- at boot, and no pre-B-2 empty own-handler grant. This peer's store is
  -- in-memory only ('Store.newStore' above — nothing is loaded from a previous
  -- run), so both hold by construction and there is nothing to unbind.
  --
  -- -K K5 ("Across a restart, one of two"): the SECOND branch, for free. Nothing is
  -- persisted — no issuance record, no revocation marker, no stored entry carrying
  -- minted_under — and the only thing read from disk is the key (--name). So a
  -- restart under the same key starts with exactly the records written above (for
  -- roots signed again by this boot's own act) and refuses every root it issued
  -- before: its holders re-establish (§4.4).
  pure p
