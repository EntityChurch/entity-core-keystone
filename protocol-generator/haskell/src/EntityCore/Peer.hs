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
  , createPeer
  , newConn
  , nextOutRequestId
  , dispatch
  , internalErrorResponse
  , outboundDispatch
  , OutboundResult (..)
  , maxDeadlineMs
    -- * §6.3 serve bound (0.8.3.2) — exported for the R-c/R-a gate tests
  , serveBound
    -- * private state (post-0.8.3.25 S-5 rev 6 / S-7)
  , rebuildPrivateQuota
    -- * S-9 sessions
  , forgetSession
  ) where

import Control.Monad (forM_, guard, join, unless, when)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.IORef
import Data.List (partition)
import qualified Data.Map.Strict as Map
import Data.Maybe (catMaybes, fromMaybe, isJust, listToMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word64)
import System.IO (IOMode (ReadMode), withBinaryFile)

import EntityCore.Capability
  ( ReqVerdict (..)
  , Verdict (..)
  , canonicalize
  , checkCallerPath
  , checkPermissionDeclaring
  , coveredByCallerExclude
  , defaultSelfGrant
  , serveBoundOf
  , extractPeer
  , findSignature
  , grantsOfToken
  , isPeerId
  , normalizeUri
  , resolveGranterPeerId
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
import EntityCore.ContentHash (contentHash)
import EntityCore.Identity (Identity (..), bindsPeerId, ed25519VerifyRaw, identityOfSeed, peerEntityOfPubkey, peerIdOf, signEntity, verifySignature)
import EntityCore.Model
import EntityCore.PeerId (PeerIdParts (..), parsePeerId)
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Store (Store)
import qualified EntityCore.Store as Store
import qualified EntityCore.TypeDefs as TypeDefs
import EntityCore.Wire (emptyParams, errorResult, makeExecute, makeResponse)

-- ── peer + connection state ──────────────────────────────────────────────────

data Peer = Peer
  { peerIdentity :: Identity
  , peerStore :: Store
  , peerLocal :: Text
  , peerSeedPolicy :: SeedPolicy
  , peerConformance :: Bool -- ^ --validate: register the system/validate/* §7a handlers
  , peerRevCache :: IORef Cap.RevCache
    -- ^ S-9's bounded cache: revocations of keys with only the floor, a session or a
    -- record here (never bound — that would let any identity grow the store)
  , peerRevCacheEnt :: IORef (Map.Map ByteString Entity)
    -- ^ the cached revocations themselves, so one is BOUND if its key gains authority
  , peerSessions :: IORef [(ByteString, Conn)]
    -- ^ every established session, by the system/peer hash it authenticated (S-9:
    -- binding a revocation ends every session with that key)
  , peerAudienceRev6 :: Bool
    -- ^ read rev 6's multi-granter @audience@; 'Cap.multiGranterAudienceRev6' (OFF,
    -- held until the oracle sends rev 6's system/hash audience) unless a test turns
    -- it on
  }

-- | Per-connection state (§4.2). Mutable handshake fields + the §6.13(b)
-- handler-facing outbound seam (set by the transport when the connection is
-- reentrant; 'Nothing' otherwise).
data Conn = Conn
  { connEstablished :: IORef Bool
  , connIssuedNonce :: IORef (Maybe ByteString)
  , connHelloPeerId :: IORef (Maybe Text)
  , connHelloDone :: IORef Bool
    -- ^ a hello was answered on this connection (§4.7 step 3: a second one is out
    -- of order, even after a refused authenticate consumed the nonce)
  , connOutbound :: IORef (Maybe (Maybe Word64 -> Envelope -> IO OutboundResult))
    -- ^ the §6.13(b) seam: an optional PER-REQUEST deadline in ms, then the request
  , connOutCounter :: IORef Int
  , connClose :: IORef (IO ())
    -- ^ ends this connection (S-9: binding a revocation ends every session with that
    -- key). The transport sets it; in-process it is a no-op.
  , connPeerKey :: IORef (Maybe ByteString)
    -- ^ the system/peer hash this connection authenticated, once established
  }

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

newConn :: IO Conn
newConn = Conn <$> newIORef False <*> newIORef Nothing <*> newIORef Nothing <*> newIORef False <*> newIORef Nothing <*> newIORef 0 <*> newIORef (pure ()) <*> newIORef Nothing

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

nowMs :: IO Word64
nowMs = round . (* 1000) <$> getPOSIXTime

-- ── randomness (nonce; §4.6 SHOULD ≥32-byte CSPRNG) ──────────────────────────

randomBytes :: Int -> IO ByteString
randomBytes n =
  -- §4.6 SHOULD ≥32-byte CSPRNG. Read EXACTLY n bytes from /dev/urandom — NOT
  -- BS.readFile (which reads to EOF; on a character device that never ends and
  -- hangs the connect handler).
  withBinaryFile "/dev/urandom" ReadMode (`BS.hGet` n)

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
      pure $ case msgn of
        Just sgn | verifySignature sgn (idPeerEntity (peerIdentity p)) -> grantsOf
        _ -> []
  | entType e == "system/capability/policy-entry" = pure grantsOf
  | otherwise = pure []
  where
    grantsOf = case field e "grants" of Just (VArray l) -> l; _ -> []

-- | §6.9a authenticate-time derivation: dual-form lookup (hex → Base58 →
-- default), then UNION the matched scope with the §4.4 discovery floor (v7.62 §8).
deriveSeedGrants :: Peer -> Entity -> Text -> IO [Value]
deriveSeedGrants p remotePeer remotePeerId = do
  let base = "/" <> peerLocal p <> "/system/capability/policy/"
  mEntry <-
    firstJustM
      [ Store.getAt (peerStore p) (base <> hexOf (entHash remotePeer))
      , Store.getAt (peerStore p) (base <> remotePeerId)
      , Store.getAt (peerStore p) (base <> "default")
      ]
  policyGrants <- maybe (pure []) (seedEntryGrants p) mEntry
  pure $ if null policyGrants then discoveryFloor else discoveryFloor ++ policyGrants

firstJustM :: Monad m => [m (Maybe a)] -> m (Maybe a)
firstJustM [] = pure Nothing
firstJustM (m : ms) = m >>= \case Just x -> pure (Just x); Nothing -> firstJustM ms

-- | Mint a root capability token granted by us to @granteeHash@. Signs it,
-- returns @(token, signature)@.
mintToken :: Peer -> ByteString -> Maybe ByteString -> [Value] -> IO (Entity, Entity)
mintToken p granteeHash parent grants = do
  t <- nowMs
  pure (mintTokenAt p t granteeHash parent Nothing grants)

-- | 'mintToken' with @created_at@ supplied by the caller and §5.6's MIN_DEFINED
-- ceiling attached, so a computed @expires_at@ is guaranteed relative to the SAME
-- instant that lands in the token (§5.10 also wants the evaluation timestamp
-- sampled once per verdict rather than re-read per term).
--
-- @Nothing@ for the expiry means no term was defined and the token genuinely has
-- no expiry -- the ONLY "no bound" spelling. @Just v@ is emitted verbatim,
-- including @v == created_at@, which §5.6 rule 2 requires for @ttl_ms == 0@ and
-- which means "already expired at every observable instant", not "unbounded".
mintTokenAt :: Peer -> Word64 -> ByteString -> Maybe ByteString -> Maybe Word64 -> [Value] -> (Entity, Entity)
mintTokenAt p createdAt granteeHash parent expiresAt grants =
  let dat =
        VMap
          ( [ (VText "granter", VBytes (idIdentityHash (peerIdentity p)))
            , (VText "grantee", VBytes granteeHash)
            , (VText "grants", VArray grants)
            , (VText "created_at", VUInt createdAt)
            ]
              ++ maybe [] (\e -> [(VText "expires_at", VUInt e)]) expiresAt
              ++ maybe [] (\ph -> [(VText "parent", VBytes ph)]) parent
          )
      token = makeEntity "system/capability/token" dat
      sgn = signEntity (peerIdentity p) token
   in (token, sgn)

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
-- | A fresh outbound request_id for this connection, taken ATOMICALLY. It was an
-- increment followed by a separate read, so two concurrent sub-dispatches could both
-- read the same n and send the same request_id: the second pending slot replaced the
-- first, one reply reached the wrong caller and the other caller timed out. That is
-- the §6.11(b) reentry cross-talk the oracle's t1_2_concurrent_reentry caught once in
-- about ten runs, 2026-10-01. The race had been there since the initial release.
nextOutRequestId :: Conn -> IO Text
nextOutRequestId conn = do
  n <- atomicModifyIORef' (connOutCounter conn) (\c -> (c + 1, c + 1))
  pure ("out-" <> T.pack (show n))

outboundDispatch p conn uri operation params resource mcapability granterPeers capSignatures mdeadline = do
  mSend <- readIORef (connOutbound conn)
  case mSend of
    Nothing -> pure OutUnavailable -- no reentrant connection → seam unavailable
    Just send -> do
      requestId <- nextOutRequestId conn
      let exec = makeExecute requestId uri operation params resource (idIdentityHash (peerIdentity p)) (entHash <$> mcapability)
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
      send mdeadline (Envelope exec included)

-- ── connect handler (§4.1, §4.6) ──────────────────────────────────────────────

connectHandler :: Peer -> Conn -> Entity -> [(ByteString, Entity)] -> IO Outcome
connectHandler p conn exec included = do
  established <- readIORef (connEstablished conn)
  case field exec "operation" of
    Just (VText "hello") -> helloOp established
    Just (VText "authenticate") -> authenticateOp established
    -- §4.7 step 2 (0.8.3.10, §3.3's 501 row): a well-formed connect operation this
    -- peer does not implement is 501 unsupported_operation IN ANY STATE, before
    -- state is consulted. It exists in no state, so it is not out of order, and it
    -- is not malformed, so 400 named a remedy it does not have. That includes
    -- `ping`: this peer implements no keepalive, and a 501 to a ping is an answer
    -- (NETWORK 1.14, register F90). Until 0.8.3.10 this arm was 400 invalid_request.
    Just (VText other)
      | not (T.null other) -> pure (errMsg 501 "unsupported_operation" ("connect: " <> other))
    -- §4.7 step 4: an operation name absent or not a text string is STRUCTURE. It
    -- cannot be step 2 — there is no well-formed name to be unimplemented.
    _ -> pure (errMsg 400 "invalid_request" "connect: operation absent or not text")
  where
    -- hello runs §4.7's refusal order (0.8.3.5, total at 0.8.3.14): step 1 is the
    -- pre-admission layer's and step 2 is above; here 3 state → 4 structure →
    -- 5 protocols → 6 hash_formats → 7 key types. An input failing several rows is
    -- answered by the FIRST.
    helloOp established
      -- (3) STATE. Parameters are not evaluated: no value of them makes a second
      -- hello runnable. Established → already_established; not established but a
      -- hello was already answered (half-open, OR the nonce consumed by a refused
      -- authenticate) → sequence_error. Both 409.
      | established = pure (errOc 409 "connection_already_established")
      | otherwise = do
          greeted <- readIORef (connHelloDone conn)
          if greeted
            then pure (errOc 409 "connection_sequence_error")
            else case entityField exec "params" of
              Nothing -> pure (errMsg 400 "invalid_request" "hello: params absent")
              Just params -> case helloRefusal params of
                Just o -> pure o
                Nothing -> do
                  writeIORef (connHelloPeerId conn) (textField params "peer_id")
                  nonce <- randomBytes 32
                  writeIORef (connIssuedNonce conn) (Just nonce)
                  writeIORef (connHelloDone conn) True
                  t <- nowMs
                  let hello =
                        makeEntity
                          "system/protocol/connect/hello"
                          ( VMap
                              [ (VText "peer_id", VText (peerLocal p))
                              , (VText "nonce", VBytes nonce)
                              , (VText "protocols", VArray [VText "entity-core/1.0"])
                              , (VText "timestamp", VUInt t)
                              , (VText "hash_formats", VArray [VText "ecfv1-sha256"])
                              , (VText "key_types", VArray [VText "ed25519"])
                              ]
                          )
                  pure (ok hello)

    -- Steps 4..7 as DATA rather than as nesting: the first Just wins, so the order
    -- is stated in one place instead of being implied by indentation.
    helloRefusal params =
      let arr key = case field params key of
            Nothing -> ArrAbsent
            Just (VArray l) | Just ts <- traverse asText l -> ArrOk ts
            _ -> ArrBad
          asText = \case VText s -> Just s; _ -> Nothing
          protos = arr "protocols"
          hashFormats = arr "hash_formats"
          keyTypes = arr "key_types"
          pid = textField params "peer_id"
          parsed = pid >>= peerIdDecodes
          lacks v = \case ArrOk l -> v `notElem` l; _ -> False
          invalid what = errMsg 400 "invalid_request" ("hello: " <> what)
       in listToMaybe . catMaybes $
            -- (4) STRUCTURE — 400 invalid_request. `protocols` absent, empty or not
            -- a text array; a negotiated list present but not a text array;
            -- `peer_id` or `nonce` absent; a `peer_id` that does not decode as a
            -- peer-id. A peer_id that decodes and names an unallocated key type is
            -- NOT structure: it is step 7. This peer authors and accepts only the
            -- floor format, so a supported non-floor hello cannot arise (§4.5a).
            --
            -- R-v (0.8.3.22): §3.8's declaration defines the membership, at every
            -- §2.11 level — `timestamp` is a REQUIRED primitive/uint, so absent or
            -- not an unsigned integer is structure here; and `compression` /
            -- `encryption` are declared optional text arrays like the other two. The
            -- timestamp's VALUE is never refused (0, far-future, any skew — §4.6):
            -- only its presence and type are structure. Until this sweep this peer
            -- had no timestamp check at all (absent → 200).
            [ invalid "protocols absent, empty or not a text array"
                <$ guard (case protos of ArrOk (_ : _) -> False; _ -> True)
            , invalid "hash_formats not a text array" <$ guard (case hashFormats of ArrBad -> True; _ -> False)
            , invalid "key_types not a text array" <$ guard (case keyTypes of ArrBad -> True; _ -> False)
            , invalid "compression not a text array" <$ guard (case arr "compression" of ArrBad -> True; _ -> False)
            , invalid "encryption not a text array" <$ guard (case arr "encryption" of ArrBad -> True; _ -> False)
            , invalid "peer_id absent" <$ guard (pid == Nothing)
            , invalid "nonce absent" <$ guard (bytesField params "nonce" == Nothing)
            , invalid "timestamp absent or not an unsigned integer" <$ guard (uintField params "timestamp" == Nothing)
            , invalid "peer_id does not decode" <$ guard (parsed == Nothing)
            , -- (5) `protocols` — §8.4's identifiers; every other hello field is
              -- defined by the protocol version, so it is evaluated only once a
              -- version is shared.
              errOc 400 "incompatible_protocol" <$ guard (lacks "entity-core/1.0" protos)
            , -- (6) `hash_formats` — absent defaults to the floor (§4.5).
              errOc 400 "incompatible_hash_format" <$ guard (lacks "ecfv1-sha256" hashFormats)
            , -- (7) key types: the key type the hello's peer_id encodes (§4.5 mutual
              -- verifiability — the initiator's own key type rides in its peer_id,
              -- not in the accept-set), and the key_types accept-set itself. A
              -- peer_id's code is its key_type AND its hash_type (R-m, 0.8.3.16): an
              -- unallocated hash_type is a key-type fact, not structure — and so is a
              -- peer_id in a form §1.5 does not admit, the SHA-256 form of an Ed25519
              -- key (§1.5 one form per key_type, R-u, 0.8.3.21), and — post-0.8.3.24
              -- rev 1 X-6 — a wrong digest length, which DECODES (step 4 does not test
              -- the form). The FIRST arm is the IMPLEMENTED key-type set and must stay
              -- ahead of the form test: since X-5 'Cap.isCanonicalPeerIdT' answers
              -- True for a declared-form 0xFE id (§1.5's tables, not local support),
              -- so the form test alone would let a 0xFE peer through hello.
              errOc 400 "unsupported_key_type" <$ guard (fmap pidKeyType parsed /= Just 0x01)
            , errOc 400 "unsupported_key_type" <$ guard (maybe False (not . Cap.isCanonicalPeerIdT) pid)
            , errOc 400 "unsupported_key_type" <$ guard (lacks "ed25519" keyTypes)
            ]

    -- authenticate runs §4.7 steps 3 and 4, then §4.6's proof-of-possession steps
    -- 0–3 in §4.6's order (0.8.3.14).
    authenticateOp established = do
      mIssued <- readIORef (connIssuedNonce conn)
      case mIssued of
        -- (3) STATE: authenticate's state is its nonce. Established (RT-6: a
        -- replay re-presents the consumed nonce), pre-hello, or the nonce already
        -- consumed → 401 invalid_nonce, before §4.6 step 0, whatever the params.
        _ | established -> pure (errOc 401 "invalid_nonce")
        Nothing -> pure (errOc 401 "invalid_nonce")
        Just issued -> do
          -- Every admitted authenticate holding a live nonce CONSUMES it, accepted
          -- or refused at any later step (§4.6 Hardening, 0.8.3.14): one proof
          -- attempt per issued challenge. A connection whose nonce is consumed
          -- without establishing is dead to the handshake.
          writeIORef (connIssuedNonce conn) Nothing
          case authStructure of
            Left o -> pure o
            Right (claimed, echoed, publicKey, kt, parts)
              -- §4.6 step 0: key-type support, before identity binding. A
              -- non-32-byte key is the Hardening block's one rejection path for a
              -- malformed key.
              | kt /= "ed25519" || BS.length publicKey /= 32 || pidKeyType parts /= 0x01 ->
                  pure (errOc 400 "unsupported_key_type")
              -- §4.6 step 1: nonce-echo (the mismatch arm; no-live-nonce was state).
              | echoed /= issued -> pure (errOc 401 "invalid_nonce")
              -- §4.6 step 2: proof of possession.
              | not (sigOk publicKey) -> pure (errOc 401 "authentication_failed")
              -- §4.6 step 3's place (R-m, 0.8.3.16; R-u, 0.8.3.21): a peer_id whose
              -- hash_type is unallocated, OR allocated but not its key_type's
              -- canonical one (§1.5 one form), is a key-type fact refused AFTER the
              -- signature — never 401 identity_mismatch, never 200. An unsigned
              -- authenticate carrying one is 401 at step 2 above.
              | not (Cap.isCanonicalPeerIdT claimed) -> pure (errOc 400 "unsupported_key_type")
              | otherwise -> bindAndAccept claimed publicKey

    -- (4) STRUCTURE — every declared field of the authenticate entity present and
    -- of its type, and a peer_id that decodes.
    authStructure = do
      let invalid what = errMsg 400 "invalid_request" ("authenticate: " <> what)
          need what = maybe (Left (invalid (what <> " absent"))) Right
      auth <- need "params" (entityField exec "params")
      claimed <- need "peer_id" (textField auth "peer_id")
      echoed <- need "nonce" (bytesField auth "nonce")
      publicKey <- need "public_key" (bytesField auth "public_key")
      kt <- need "key_type" (textField auth "key_type")
      parts <- maybe (Left (invalid "peer_id does not decode")) Right (peerIdDecodes claimed)
      Right (claimed, echoed, publicKey, kt, parts)

    sigOk publicKey = case entityField exec "params" of
      Nothing -> False
      Just auth -> case findSignature (entHash auth) included of
        Just sgn -> case bytesField sgn "signature" of
          Just sb -> either (const False) id (verifyPoP publicKey (entHash auth) sb)
          Nothing -> False
        Nothing -> False

    -- §4.6 step 3: identity binding, derived and compared in the ONE form (§1.5,
    -- 0.8.3.21). Until then this derived in the presented id's hash_type, accepted
    -- a SHA-256-form spelling and canonicalized it on acceptance; R-u deleted that.
    bindAndAccept claimed publicKey
      | not (bindsPeerId publicKey claimed) = pure (errOc 401 "identity_mismatch")
      | otherwise = do
        helloPid <- readIORef (connHelloPeerId conn)
        -- hello vs authenticate: one form per identity, so this is byte equality.
        -- The stored remote id is the hello's, which is canonical by construction
        -- (step 7 refused any other form), so there is nothing to canonicalize.
        if isJust helloPid && helloPid /= Just claimed
          then pure (errOc 401 "identity_mismatch")
          else do
            let remotePeer = peerEntityOfPubkey publicKey
                kh = entHash remotePeer
            -- S-9: "A key that is revoked, or denied without before: its
            -- authenticate is 401 peer_revoked" — after the proof (the key is now
            -- known to be the presenter's), before anything is minted.
            (keyRevoked, _) <- verdictState p
            if keyRevoked kh Nothing
              then pure (errOc 401 "peer_revoked")
              else do
                -- success: mint the §4.4 / §6.9a initial cap from the declared seed
                -- policy (UNION discovery floor), looked up by the (canonical) id.
                grants <- deriveSeedGrants p remotePeer claimed
                (token, sgn) <- mintToken p kh Nothing grants
                writeIORef (connEstablished conn) True
                -- S-9: the session is registered by its key, so that binding a
                -- revocation can end it.
                writeIORef (connPeerKey conn) (Just kh)
                atomicModifyIORef' (peerSessions p) (\ss -> ((kh, conn) : ss, ()))
                let grantResult =
                      makeEntity "system/capability/grant" (VMap [(VText "token", VBytes (entHash token))])
                pure $
                  okI
                    [ (entHash token, token)
                    , (idIdentityHash (peerIdentity p), idPeerEntity (peerIdentity p))
                    , (entHash sgn, sgn)
                    ]
                    grantResult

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

-- proof-of-possession verifies a raw Ed25519 signature over the message
verifyPoP :: ByteString -> ByteString -> ByteString -> Either String Bool
verifyPoP = ed25519VerifyRaw

-- ── tree handler (§6.3) ───────────────────────────────────────────────────────

resourceTarget :: Entity -> Maybe Text
resourceTarget exec = case field exec "resource" of
  Just r -> case mapGet r "targets" of
    Just (VArray (VText t : _)) -> Just t
    _ -> Nothing
  Nothing -> Nothing

-- | §1.4 / §5.4 path-flex validation before canonicalize.
pathFlexOk :: Text -> Bool
pathFlexOk target
  | T.elem '\0' target = False
  | otherwise =
      let segs0 = T.splitOn "/" target
          (absOk, body0) =
            if "/" `T.isPrefixOf` target
              then case segs0 of
                -- validate_absolute_path (§5.4): a first segment that is a peer-id,
                -- and — 0.8.3.21 — not one in a form §1.5 does not admit.
                ("" : first : _) -> (isPeerId first && not (Cap.nonCanonicalPeerSegment target), drop 1 segs0)
                _ -> (False, segs0)
              else (True, segs0)
       in absOk
            && let body = case reverse body0 of ("" : rest) -> reverse rest; _ -> body0
                in all (\s -> not (T.null s) && s /= "." && s /= "..") body

isDeletionMarker :: Peer -> ByteString -> IO Bool
isDeletionMarker p h = do
  me <- Store.getByHash (peerStore p) h
  pure $ case me of Just e -> entType e == "system/deletion-marker"; Nothing -> False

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
  , -- | The envelope's @included@ — a tree put of a signature resolves its signer
    -- here when the content store does not hold it yet (S-10's verify-before-bind).
    dcIncluded :: [(ByteString, Entity)]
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
buildListing p ctx path = do
  entries0 <- Store.listing (peerStore p) path
  entries1 <-
    filterM
      ( \(_, mh, hasChildren) -> case mh of
          Just h | not hasChildren -> not <$> isDeletionMarker p h
          _ -> pure True
      )
      entries0
  let entries = filter (\(seg, _, _) -> entryVisible p ctx path seg) entries1
      entryMap =
        map
          ( \(seg, mh, hasChildren) ->
              ( VText seg
              , entityToCbor
                  ( makeEntity
                      "system/tree/listing-entry"
                      ( VMap
                          ( (VText "has_children", VBool hasChildren)
                              : maybe [] (\h -> [(VText "hash", VBytes h)]) mh
                          )
                      )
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
              , (VText "count", VUInt (fromIntegral (length entries)))
              , (VText "offset", VUInt 0)
              ]
          )
      )

filterM :: Monad m => (a -> m Bool) -> [a] -> m [a]
filterM _ [] = pure []
filterM f (x : xs) = do b <- f x; rest <- filterM f xs; pure (if b then x : rest else rest)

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
      | not hadResource -> buildListing p ctx ("/" <> peerLocal p <> "/")
      -- The self-excluded request: `resource` PRESENT, every target carved out by
      -- the caller's OWN exclude. Serving it the absent case "answers a request
      -- for one excluded path with a listing of the tree" (EXTENSION-TREE §2.2a) —
      -- the root listing is wider than what was asked for, which is what
      -- BROAD-RESULT means.
      | otherwise -> pure (errMsg 400 "path_required" "tree: effective target list is empty")
    [target]
      | not (pathFlexOk target) -> pure (errMsg 400 "invalid_path" target)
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
              me <- Store.getAt (peerStore p) path
              case me of
                Just e ->
                  let mode = entityField (dcExec ctx) "params" >>= (`textField` "mode")
                   in if mode == Just "hash"
                        then pure (ok (makeEntity "system/hash" (VBytes (entHash e))))
                        else pure (ok e)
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
  Just cap -> checkCallerPath (peerLocal p) operation path cap (dcServeBound ctx) (dcPattern ctx)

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
      | not (pathFlexOk target) -> pure (errMsg 400 "invalid_path" target)
      | isPatternPath target -> pure (errMsg 400 "malformed_resource" target)
      | otherwise -> do
          let path = canonicalize (peerLocal p) target
          if not (pathPermitted p ctx "put" path)
            then pure (errMsg 403 "capability_denied" path)
            -- S-7 (post-0.8.3.25 rev 3): the revocation set is grow-only and written
            -- only by `revoke`, so a tree put there — bind, overwrite or delete — is
            -- refused for every caller.
            -- Rev 4: the reservation also covers system/capability/withdrawals/.
            else if Cap.inGrowOnlySubtree (peerLocal p) path
            then pure (errMsg 403 "permission_denied" "tree: the revocation and withdrawal sets are written only by revoke")
            -- S-9: system/peer/revocations/ is grow-only too (rev 4), but a tree:put
            -- there is "authorized like any other tree:put": it binds a NEW
            -- revocation, signed by the key it names, at that key's path — and never
            -- overwrites or unbinds one.
            else if Cap.inPeerRevocationSubtree (peerLocal p) path
            then putPeerRevocation p ctx path (entityField exec "params" >>= (`field` "entity"))
            else do
              let params = entityField exec "params"
                  entity = params >>= (`field` "entity")
                  expected = params >>= (`bytesField` "expected_hash")
              current <- Store.hashAt (peerStore p) path
              let zero33 = BS.replicate 33 0
                  casOk = case expected of
                    Nothing -> True
                    Just h | h == zero33 -> current == Nothing
                    Just h -> current == Just h
              if not casOk
                then pure (errMsg 409 "hash_mismatch" path)
                else case entity of
                  Just raw -> case admitPut raw of
                    Left refusal -> pure refusal
                    -- S-10 (post-0.8.3.25 rev 4): at a signature slot the bind is
                    -- refused unless the entity is a signature by the slot's signer,
                    -- over the slot's target, that verifies — and a verified binding
                    -- is never displaced. The check is the store's (every bind's);
                    -- here it is answered: 403 permission_denied.
                    Right e ->
                      Store.bindChecked (peerStore p) (`lookup` dcIncluded ctx) path e >>= \case
                        Left Store.SlotTaken -> pure (errMsg 403 "permission_denied" "tree: the signature slot already holds a verified signature")
                        Left _ -> pure (errMsg 403 "permission_denied" "tree: a signature slot binds only a signature by its signer over its target that verifies")
                        Right () -> do
                          afterTreeBind p path e
                          pure (ok (makeEntity "system/hash" (VBytes (entHash e))))
                  Nothing -> pure (errMsg 400 "unexpected_params" "put: missing entity")
    _ -> pure (errMsg 400 "ambiguous_resource" "tree: more than one effective target")

-- | A tree:put under @system/peer/revocations/@ (S-9).
putPeerRevocation :: Peer -> DispatchCtx -> Text -> Maybe Value -> IO Outcome
putPeerRevocation p ctx path entity = do
  current <- Store.hashAt (peerStore p) path
  mkey <- case entity of
    Just raw | Right e <- admitPut raw -> fmap (\kh -> (kh, e)) <$> selfSignedRevocation p (dcIncluded ctx) e
    _ -> pure Nothing
  case mkey of
    Just (kh, e)
      | current == Nothing
      , path == Cap.peerRevocationPath (peerLocal p) kh -> do
          forM_ (lookup kh (dcIncluded ctx)) (Store.putEntity (peerStore p))
          bound <- Store.bindIfAbsent (peerStore p) path e
          if bound
            then do
              endSessions p kh
              pure (ok (makeEntity "system/hash" (VBytes (entHash e))))
            else pure refusal
    _ -> pure refusal
  where
    refusal = errMsg 403 "permission_denied" "tree: system/peer/revocations/ binds only a NEW revocation signed by the key it names, at that key's path"

-- | After an ordinary tree:put binds @e@ at @path@: a deny entry WITHOUT @before@
-- ends the key's sessions (S-9, rev 4); a capability link naming a key whose
-- revocation is cached binds that revocation (the key has gained authority).
afterTreeBind :: Peer -> Text -> Entity -> IO ()
afterTreeBind p path e = do
  when ((("/" <> peerLocal p <> "/system/peer/deny/") `T.isPrefixOf` path) && entType e == "system/peer/deny" && uintField e "before" == Nothing) $
    forM_ (bytesField e "peer") (endSessions p)
  when (entType e == "system/capability/token") $
    promoteCached p
      ( [g | Just g <- [bytesField e "granter", bytesField e "grantee"]]
          ++ maybe [] Cap.mgSigners (Cap.multiGranterOfEntity e)
      )

treeHandler :: Peer -> DispatchCtx -> IO Outcome
treeHandler p ctx = case fromMaybe "" (textField (dcExec ctx) "operation") of
  "get" -> treeGet p ctx
  "put" -> treePut p ctx
  other -> pure (errMsg 501 "unsupported_operation" ("tree: " <> other))

-- ── capability handler (§6.2) ──────────────────────────────────────────────────

-- | Find a token entity by content hash in the local store. Used for the §5.6
-- @parent.expires_at@ term on the delegate path; an unresolvable parent simply
-- contributes no term (MIN_DEFINED is over DEFINED terms only).
resolveToken :: Peer -> ByteString -> IO (Maybe Entity)
resolveToken p h = Store.getByHash (peerStore p) h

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

-- | The one mint path of @request@ and @delegate@. P-2's readability refusal, then
-- §3.6 rule 1's @peers@ refusal, sit FIRST, before the subset check: a minted
-- capability carries only readable scopes and peer-ids.
mintBounded :: Peer -> Maybe Entity -> [Value] -> Maybe Word64 -> ByteString -> Maybe ByteString -> IO Outcome
mintBounded _ _ reqGrants _ _ _
  | Just o <- mintReadabilityRefusal reqGrants = pure o
  | Just o <- mintPeersRefusal reqGrants = pure o
mintBounded p callerCap reqGrants reqTtlMs granteeHash parent = do
  let bounded = case callerCap of
        Nothing -> False
        Just cap ->
          let parentGrants = grantsOfToken cap
           in all
                ( \cg ->
                    let c = Cap.parseGrant cg
                     in any (\pg -> Cap.grantSubset (peerLocal p) (peerLocal p) (peerLocal p) c pg) parentGrants
                )
                reqGrants
  if not bounded
    then pure (errOc 403 "scope_exceeds_authority")
    else do
      -- §5.6 MIN_DEFINED temporal ceiling (CAP-5 / CAP-6). Sample created_at ONCE
      -- and convert the duration terms against that same instant.
      --
      -- Not an authorization decision: an over-long ttl_ms from a bounded caller
      -- MINTS a clamped token at 200 -- "rejecting it is non-conformant" (§5.6).
      -- The bound exists because `request` mints a ROOT token (parent: null), so
      -- §5.6's parent-child attenuation never reaches it.
      createdAt <- nowMs
      parentExpiry <- case parent of
        Nothing -> pure Nothing
        Just ph -> do
          mpe <- resolveToken p ph
          pure (mpe >>= \pe -> uintField pe "expires_at")
      let callerExpiry = callerCap >>= \c -> uintField c "expires_at"
          reqExpiry = reqTtlMs >>= Cap.addTtl createdAt
          expiresAt = Cap.minDefined [parentExpiry, callerExpiry, reqExpiry]
          (token, sgn) = mintTokenAt p createdAt granteeHash parent expiresAt reqGrants
      let grantResult = makeEntity "system/capability/grant" (VMap [(VText "token", VBytes (entHash token))])
      pure $
        okI
          [ (entHash token, token)
          , (idIdentityHash (peerIdentity p), idPeerEntity (peerIdentity p))
          , (entHash sgn, sgn)
          ]
          grantResult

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

-- | Post-0.8.3.25 S-7 (rev 5): "every durable write a chain makes possible — a
-- case-(b) marker, a withdrawal, a peer revocation bound because a chain names its
-- key — counts against a declared quota of that ROOT LINK'S GRANTEE (past it, 429
-- rate_limited)". One holder of a delegable capability mints fresh keys offline
-- without limit, so a per-revoker quota alone bounds nothing. Rev 6: a
-- pre-threshold withdrawal is charged to its constituent instead. Counted
-- atomically with the write ('Store.bindIfAbsentQuota'). Case (a) writes are not
-- counted: they are authorized by a capability this peer issued.
rootGranteeQuota :: Int
rootGranteeQuota = 1024

-- | Rev 5: "a peer MAY also apply a per-revoker sub-limit". This peer keeps its rev-4
-- per-revoker quota as that sub-limit: a case-(b) write must pass BOTH.
perRevokerSubLimit :: Int
perRevokerSubLimit = 1024

capabilityHandler :: Peer -> Resolver -> Maybe Cap.CaseBPlan -> Entity -> Maybe Entity -> IO Outcome
capabilityHandler p resolve caseB exec callerCap = do
  let op = fromMaybe "" (textField exec "operation")
      params = entityField exec "params"
      author = bytesField exec "author"
  case op of
    "request" -> case author of
      Nothing -> pure (errOc 403 "capability_denied")
      Just _ | Just o <- grantsFieldRefusal params -> pure o
      Just granteeHash -> mintBounded p callerCap (reqGrantsOf params) (reqTtlOf params) granteeHash Nothing
    "delegate" -> case params >>= (`bytesField` "parent") of
      Nothing -> pure (errMsg 400 "unexpected_params" "delegate: parent required")
      Just ph | isZeroHash ph -> pure (errMsg 400 "unexpected_params" "delegate: zero parent")
      Just ph ->
        if author /= Just (idIdentityHash (peerIdentity p))
          then pure (errMsg 501 "unsupported_operation" "delegate: same-peer-only in v1")
          else case author of
            Nothing -> pure (errOc 403 "capability_denied")
            Just _ | Just o <- grantsFieldRefusal params -> pure o
            Just granteeHash -> mintBounded p callerCap (reqGrantsOf params) (reqTtlOf params) granteeHash (Just ph)
    "revoke" -> case params >>= (`bytesField` "token") of
      Nothing -> pure (errMsg 400 "unexpected_params" "revoke: missing token")
      Just tokenH | isZeroHash tokenH -> pure (errMsg 400 "unexpected_params" "revoke: zero token")
      Just tokenH -> do
        t <- nowMs
        -- S-7 (rev 3, 5, 6): the marker records who revoked; its expires_at is the
        -- EARLIEST on the target's chain (absent only if no link has one — the chain
        -- dies when its first link does); a case-(b) marker names whose quota it
        -- counts against in charged_to, so that share is rebuilt from the subtree.
        let marker expiresAt chargedTo =
              makeEntity
                "system/capability/revocation"
                ( VMap
                    ( [(VText "token", VBytes tokenH), (VText "revoked_at", VUInt t)]
                        ++ [(VText "revoked_by", VBytes a) | Just a <- [author]]
                        ++ [(VText "expires_at", VUInt ex) | Just ex <- [expiresAt]]
                        ++ [(VText "charged_to", VBytes c) | Just c <- [chargedTo]]
                    )
                )
            -- Rev 5 §3.6: system/capability/withdrawal {token, signer, revoked_at,
            -- expires_at? (the root's, copied by the handler), charged_to? (rev 6)}.
            withdrawal a plan =
              makeEntity
                "system/capability/withdrawal"
                ( VMap
                    ( [(VText "token", VBytes tokenH), (VText "signer", VBytes a), (VText "revoked_at", VUInt t)]
                        ++ [(VText "expires_at", VUInt ex) | Just ex <- [Cap.cbExpiresAt plan]]
                        ++ [(VText "charged_to", VBytes (Cap.cbChargedTo plan))]
                    )
                )
            -- Case (b): counted against the charged party's quota AND the revoker's
            -- sub-limit, in the same transaction as the bind-if-absent. An
            -- already-bound path writes and counts nothing and answers 200.
            counted a plan path e =
              Store.bindIfAbsentQuota
                (peerStore p)
                [ (Store.granteeQuotaKey (Cap.cbChargedTo plan), rootGranteeQuota)
                , (Store.revokerQuotaKey a, perRevokerSubLimit)
                ]
                path
                e
                >>= \case
                  Store.QOverQuota -> pure (errMsg 429 "rate_limited" "revoke: the case-(b) quota is spent")
                  _ -> pure (ok emptyParams)
        case (caseB, author) of
          -- A constituent withdraws its own signature from a multi-granter root:
          -- a withdrawal, never a revocation marker.
          (Just plan@(Cap.CaseBPlan Cap.CaseBWithdrawal _ _), Just a) ->
            counted a plan (Cap.withdrawalPath (peerLocal p) tokenH a) (withdrawal a plan)
          (Just plan@(Cap.CaseBPlan Cap.CaseBMarker _ _), Just a) ->
            counted a plan (Cap.revocationMarkerPath (peerLocal p) tokenH)
              (marker (Cap.cbExpiresAt plan) (Just (Cap.cbChargedTo plan)))
          (Just _, Nothing) -> pure (errOc 403 "capability_denied") -- unreachable: verified author
          -- Case (a). Grow-only: a marker already bound is never overwritten (an
          -- atomic bind-if-absent, so two concurrent revokes cannot race past it).
          (Nothing, _) -> do
            let expiresAt = resolve tokenH >>= Cap.chainExpiryOf resolve
            _ <- Store.bindIfAbsent (peerStore p) (Cap.revocationMarkerPath (peerLocal p) tokenH) (marker expiresAt Nothing)
            pure (ok emptyParams)
    "configure" -> case params >>= (`textField` "peer_pattern") of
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
                Just prm -> do
                  Store.bind (peerStore p) ("/" <> peerLocal p <> "/system/capability/policy/" <> pp) prm
                  -- S-9: a key named in a policy entry holds durable authority; a
                  -- cached revocation of it is bound now.
                  promoteByPattern p pp
                  pure (ok emptyParams)
                Nothing -> pure (errOc 400 "unexpected_params")
    other -> pure (errMsg 501 "unsupported_operation" ("capability: " <> other))

-- ── handlers handler (§6.2 / §6.13(a)) — register/unregister ──────────────────

registerPattern :: Entity -> Either Outcome Text
registerPattern exec = case resourceTarget exec of
  Nothing -> Left (errMsg 400 "ambiguous_resource" "register/unregister require exactly one resource target")
  Just target ->
    let prefix = "system/handler/"
     in if not (prefix `T.isPrefixOf` target) || T.length target == T.length prefix
          then Left (errMsg 400 "invalid_resource" "resource target MUST be system/handler/{pattern}")
          else Right (T.drop (T.length prefix) target)

-- | §6.2: user-installed handlers MUST NOT register at system/* paths.
isReservedSystemPattern :: Text -> Bool
isReservedSystemPattern pattern = pattern == "system" || "system/" `T.isPrefixOf` pattern

-- | register (§6.13a / §6.2): the five normative writes. (1) manifest, (2) types,
-- (3) self-issued signed grant, (4) grant-signature at @system/signature/{hash}@
-- (§3.5 pointer), (5) interface index. A 501 stub is non-conformant under v7.74.
registerHandler :: Peer -> Entity -> IO Outcome
registerHandler p exec = case registerPattern exec of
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
      | otherwise -> do
          let manifest = fromMaybe (VMap []) (field req "manifest")
              name = case mapGet manifest "name" of Just (VText s) -> s; _ -> pattern
              operations = fromMaybe (VMap []) (mapGet manifest "operations")
              exprPath = case mapGet manifest "expression_path" of Just (VText s) -> Just s; _ -> Nothing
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
              -- §6.13 `grant_scope = requested_scope or internal_scope or <default>`:
              -- ABSENT falls through, an explicit `[]` is kept ("MAY be empty — a
              -- valid scoping"). The final arm is §6.8's pinned default self-grant
              -- (0.8.2.3), not `[]`.
              grantScope = case (field req "requested_scope", internalScope) of
                (Just (VArray l), _) -> l
                (_, Just (VArray l)) -> l
                _ -> defaultSelfGrant
              interfaceRel = "system/handler/" <> pattern
              absPath rel = "/" <> peerLocal p <> "/" <> rel
              handlerE =
                makeEntity
                  "system/handler"
                  ( VMap
                      ( (VText "interface", VText interfaceRel)
                          : maybe [] (\pp -> [(VText "expression_path", VText pp)]) exprPath
                          ++ maybe [] (\s -> [(VText "internal_scope", s)]) internalScope
                          ++ maybe [] (\ms -> [(VText "max_scope", ms)]) maxScope
                          ++ maybe [] (\ks -> [(VText "constraint_keys", ks)]) constraintKeys
                      )
                  )
          -- (1) manifest at the pattern path.
          Store.bind (peerStore p) (absPath pattern) handlerE
          -- (2) associated types at system/type/{type_name}.
          case field req "types" of
            Just (VMap kvs) ->
              forM_ kvs $ \case
                (VText tn, v) -> Store.bind (peerStore p) (absPath ("system/type/" <> tn)) (makeEntity "system/type" v)
                _ -> pure ()
            _ -> pure ()
          -- (3) self-issued signed grant + (4) grant-signature at the §3.5 pointer.
          (token, sgn) <- mintToken p (idIdentityHash (peerIdentity p)) Nothing grantScope
          Store.bind (peerStore p) (absPath ("system/capability/grants/" <> pattern)) token
          Store.bind (peerStore p) (absPath ("system/signature/" <> hexOf (entHash token))) sgn
          -- (5) interface index.
          let ifaceE =
                makeEntity
                  "system/handler/interface"
                  (VMap [(VText "pattern", VText pattern), (VText "name", VText name), (VText "operations", operations)])
          Store.bind (peerStore p) (absPath interfaceRel) ifaceE
          let result =
                makeEntity
                  "system/handler/register-result"
                  (VMap [(VText "pattern", VText pattern), (VText "grant", entData token)])
          pure (ok result)

-- | A peer-relative path made absolute under the local peer.
absPathOf :: Peer -> Text -> Text
absPathOf p rel = "/" <> peerLocal p <> "/" <> rel

-- | unregister (§6.2 / §6.13(a) as post-0.8.3.25 rev 5 edits them): unbind the
-- manifest, the interface and the grant at @system/capability/grants/{pattern}@.
-- It REMOVES NO SIGNATURE: a signature is not authority (markers are, S-7) and a
-- verified signature binding is never displaced (S-10). Until rev 5 this removed the
-- signature over whatever token @grants/{pattern}@ named — a path anyone with a
-- capability on it can rebind, so rebinding it to another token this peer signed and
-- unregistering deleted THAT token's verified signature. Installed types are left
-- in place (A-OC-009).
unregisterHandler :: Peer -> Entity -> IO Outcome
unregisterHandler p exec = case registerPattern exec of
  Left e -> pure e
  Right pattern
    -- S-7 (rev 3/4): the revocation and withdrawal sets are grow-only and written
    -- only by revoke. unregister unbinds paths DERIVED from the caller's pattern, so
    -- a pattern landing under system/capability/{revocations,withdrawals}/ would
    -- delete a marker and revive the revoked chain. The same guard tree put uses,
    -- applied to every path this handler unbinds that the pattern positions.
    -- S-9 (rev 4): system/peer/revocations/ joins the reservation.
    | any (Cap.inReservedSubtree (peerLocal p) . absPathOf p)
        [pattern, "system/handler/" <> pattern, "system/capability/grants/" <> pattern] ->
        pure (errMsg 403 "permission_denied" "handler: the revocation, withdrawal and peer-revocation sets are grow-only")
  Right pattern -> do
    let absPath = absPathOf p
    Store.unbind (peerStore p) (absPath ("system/capability/grants/" <> pattern))
    Store.unbind (peerStore p) (absPath pattern)
    Store.unbind (peerStore p) (absPath ("system/handler/" <> pattern))
    pure (ok emptyParams)

handlersHandler :: Peer -> Entity -> IO Outcome
handlersHandler p exec = case fromMaybe "" (textField exec "operation") of
  "register" -> registerHandler p exec
  "unregister" -> unregisterHandler p exec
  other -> pure (errMsg 501 "unsupported_operation" ("handler: " <> other))

-- | Entity-native dispatch (§6.13a): a dynamically-registered handler has no
-- in-process body; evaluate the body at its expression_path. The minimal
-- @compute/literal@ shape returns a @compute/result@ (the §10.1 round-trip);
-- richer bodies → 501. See A-HS-010.
entityNativeDispatch :: Peer -> Text -> IO Outcome
entityNativeDispatch p handlerPath = do
  mhe <- Store.getAt (peerStore p) handlerPath
  case mhe of
    Nothing -> pure (errMsg 404 "handler_not_found" handlerPath)
    -- §6.1 (0.8.3.6) "No runnable body [MUST]": a handler that resolves but cannot
    -- be executed here — no body bound and no expression_path; an expression_path
    -- that names no entity; an expression of a kind this peer cannot evaluate —
    -- answers 501 unsupported_operation, after check_permission and the grant
    -- validation, and "It is never 404 handler_not_found". These were three
    -- private spellings (501 no_handler_body, 404 expression_not_found, 501
    -- unsupported_expression) until 2026-10-01.
    Just he -> case textField he "expression_path" of
      Nothing -> pure (errMsg 501 "unsupported_operation" ("no runnable body: " <> handlerPath))
      Just exprPath -> do
        let absP = canonicalize (peerLocal p) exprPath
        mexpr <- Store.getAt (peerStore p) absP
        case mexpr of
          Nothing -> pure (errMsg 501 "unsupported_operation" ("expression_path names nothing: " <> absP))
          Just expr
            | entType expr == "compute/literal" -> case field expr "value" of
                Just value ->
                  pure
                    ( ok
                        ( makeEntity
                            "compute/result"
                            (VMap [(VText "value", value), (VText "expression", VBytes (entHash expr))])
                        )
                    )
                Nothing -> pure (errMsg 400 "unexpected_params" "compute/literal missing value")
            | otherwise -> pure (errMsg 501 "unsupported_operation" ("unsupported expression kind: " <> entType expr))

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

-- | dispatch-outbound — originate exactly one outbound EXECUTE via §6.11 reentry
-- back to the caller, return the downstream response verbatim (generic relay).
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
     in case mvalue of
          Nothing -> pure (errMsg 400 "invalid_params" "dispatch-outbound requires value")
          Just value
            -- §7a.1b (R-h): a malformed or unhonourable deadline_ms is refused before
            -- anything leaves the peer, whatever the triple says.
            | Left why <- parseDeadlineMs prm -> pure (errMsg 400 "invalid_params" why)
            | nPresent /= 0 && nPresent /= 3 ->
                pure (errMsg 400 "invalid_params" "dispatch-outbound reentry authority is all-or-none")
            | otherwise -> do
                let hasCred = nPresent == 3
                    granterPeers = if hasCred then fromMaybe [] mgranters else []
                    capSignatures = if hasCred then fromMaybe [] mcapSigs else []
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
                    -- BOTH halves must be extended: the assoc list (findSignature walks
                    -- it) AND the resolver (granter/grantee resolution goes by hash).
                    -- Extending only one leaves the credential half-resolvable, which
                    -- fails closed and reads at the wire as an authority refusal.
                    credEntities =
                      if hasCred
                        then maybe [] (: []) mcapability ++ granterPeers ++ capSignatures
                        else []
                    bundle = [(entHash e, e) | e <- credEntities] ++ baseIncluded
                    resolve' h = case lookup h bundle of Just e -> Just e; Nothing -> resolve h
                    -- §1.4: target_peer = extract_peer(uri, local_peer_id). The
                    -- validator sends the absolute form, so the URI names the target.
                    -- Where the uri is PEER-RELATIVE there is no peer in it and the
                    -- §6.11 seam's destination is the connection's remote, so that is
                    -- the fallback — without it Dimension 4 passes vacuously.
                    uriPeer = extractPeer (peerLocal p) target
                mHello <- readIORef (connHelloPeerId conn)
                let targetPeer =
                      if uriPeer == peerLocal p then fromMaybe uriPeer mHello else uriPeer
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
                        res <- outboundDispatch p conn target operation inner (Just resource) mcred granterPeers capSignatures mdeadline
                        case res of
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
                          OutReply env ->
                            let status = fromMaybe 0 (uintField (envRoot env) "status")
                                resultCbor = fromMaybe (VMap []) (field (envRoot env) "result")
                             in pure (ok (makeEntity "primitive/any" (VMap [(VText "status", VUInt status), (VText "result", resultCbor)])))

-- ── dispatcher-level signature ingestion (§6.5) ───────────────────────────────

ingestSignatures :: Peer -> Envelope -> IO ()
ingestSignatures p env =
  forM_ (envIncluded env) $ \(_, e) ->
    -- R-o (0.8.3.18): the envelope's OWN signature — one whose target is the
    -- root's content_hash — is skipped: not stored, not bound. Every other
    -- signature (a capability's, carried in the same envelope) is ingested.
    when (entType e == "system/signature" && bytesField e "target" /= Just (entHash (envRoot env))) $ do
      Store.putEntity (peerStore p) e
      case bytesField e "signer" of
        Just signerH -> case includedGet env signerH of
          Just signerPeer -> do
            Store.putEntity (peerStore p) signerPeer
            -- §7.4 peer_id_of (0.8.3.1): a signer whose key_type has no peer_id
            -- is not bound — "ingestion does not bind". A recovery narrower or
            -- wider than the verification table binds at a path the later lookup
            -- misses.
            case (bytesField e "target", peerIdOf signerPeer) of
              -- S-10: 'Store.bind' binds only a signature that verifies at this
              -- slot and never displaces a verified one; a junk one is not bound.
              (Just target, Just pid) ->
                Store.bind (peerStore p) ("/" <> pid <> "/system/signature/" <> hexOf target) e
              _ -> pure ()
          Nothing -> pure ()
        Nothing -> pure ()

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
-- dispatch MUST return 403 @permission_denied@ (§3.3)" — 'Nothing' is that
-- refusal, never a fallback to the caller's capability.
validateOwnGrant :: Peer -> Word64 -> Text -> IO (Maybe Entity)
validateOwnGrant p now pattern = do
  let local = idIdentityHash (peerIdentity p)
  mg <- Store.getAt (peerStore p) (grantPathFor (peerLocal p) pattern)
  case mg of
    Just g
      | entType g == "system/capability/token"
      , bytesField g "granter" == Just local -> do
          msig <- Store.getAt (peerStore p) ("/" <> peerLocal p <> "/system/signature/" <> hexOf (entHash g))
          let sigOk = case msig of
                Just sgn ->
                  bytesField sgn "target" == Just (entHash g)
                    && bytesField sgn "signer" == Just local
                    && verifySignature sgn (idPeerEntity (peerIdentity p))
                Nothing -> False
              -- S-8: the one validity predicate (CAP-6a first, inside it).
              temporalOk = Cap.validityAt now g == Cap.Valid
          pure (if sigOk && temporalOk then Just g else Nothing)
    _ -> pure Nothing

-- ── post-0.8.3.25 S-9: peer key revocation ───────────────────────────────────

-- | One snapshot of the state a verdict reads beyond markers and withdrawals: S-9's
-- key predicate (a bound revocation, the bounded cache, a deny entry) and rev 6's
-- held-group predicate.
verdictState :: Peer -> IO (Cap.KeyRevoked, Cap.MultiGranter -> Bool)
verdictState p = do
  getE <- Store.snapshotGetFn (peerStore p)
  cache <- readIORef (peerRevCache p)
  let local = peerLocal p
      keyRevoked h mdate =
        isJust (getE (Cap.peerRevocationPath local h))
          || Cap.revCacheMember h cache
          || case getE (Cap.peerDenyPath local h) of
            -- "denied without before" is everything; with before, the links and
            -- statements created at or before it. An undated request is neither.
            Just d | entType d == "system/peer/deny" -> case uintField d "before" of
              Nothing -> True
              Just b -> maybe False (<= b) mdate
            _ -> False
      -- rev 6: the group is HELD when the multi-granter entity of the root's
      -- (sorted) signers and threshold is bound at multi-granters/{hex(its hash)} —
      -- by its hash, not merely by a binding under the right key.
      groupHeld mg =
        fmap entHash (getE (Cap.heldGroupPath local mg)) == Just (entHash (Cap.heldGroupEntity mg))
  pure (keyRevoked, groupHeld)

-- | The key a @system/peer/revocation@ revokes, when the bundle carries its
-- signature by THAT key (signer == peer) and it verifies against it. Anything else
-- is not the key's statement and is ignored.
selfSignedRevocation :: Peer -> [(ByteString, Entity)] -> Entity -> IO (Maybe ByteString)
selfSignedRevocation p included rv
  | entType rv /= "system/peer/revocation" = pure Nothing
  | otherwise = case bytesField rv "peer" of
      Nothing -> pure Nothing
      Just kh -> do
        mpeer <- maybe (Store.getByHash (peerStore p) kh) (pure . Just) (lookup kh included)
        let signedByKey = case mpeer of
              Just pe
                | entType pe == "system/peer" ->
                    any
                      ( \(_, sg) ->
                          entType sg == "system/signature"
                            && bytesField sg "target" == Just (entHash rv)
                            && bytesField sg "signer" == Just kh
                            && verifySignature sg pe
                      )
                      included
              _ -> False
        pure (if signedByKey then Just kh else Nothing)

-- | S-9: "A peer that receives a system/peer/revocation — in the included of any
-- envelope, including one whose request is then refused — verifies that its
-- signature's signer is peer and that it verifies against that key." Then it is
-- kept as long as the authority it cancels ('retainPeerRevocation'), and every
-- session with the key ends.
ingestPeerRevocations :: Peer -> Envelope -> IO ()
ingestPeerRevocations p env =
  forM_ [e | (_, e) <- envIncluded env, entType e == "system/peer/revocation"] $ \rv ->
    selfSignedRevocation p (envIncluded env) rv >>= \case
      Nothing -> pure ()
      Just kh -> do
        -- The statement and its key stay resolvable beside the binding.
        Store.putEntity (peerStore p) rv
        forM_ (includedGet env kh) (Store.putEntity (peerStore p))
        retainPeerRevocation p env kh rv
        endSessions p kh

-- | What the peer keeps is decided by the authority the key holds HERE (S-9, rev 5):
--
--   * durable — named in a policy or deny entry, or holding / having granted a
--     STORED capability link (rev 6: one bound in this peer's own tree, never mere
--     content-store presence): bound in the grow-only subtree. A link with
--     @expires_at@ is the "expiring" tier, which MAY be discarded later; this peer
--     discards nothing, so both are bound and permanent;
--   * expiring, by a chain — it arrives beside a chain rooted here that verifies by
--     signature and root and names the key: bound, and charged to that chain's ROOT
--     GRANTEE's quota in private state only (the statement is the key's own and
--     carries no field it did not sign, so no charged_to). Past the quota it is
--     cached instead — still enforced;
--   * only the floor, a session or a record: the bounded cache.
retainPeerRevocation :: Peer -> Envelope -> ByteString -> Entity -> IO ()
retainPeerRevocation p env kh rv = do
  let st = peerStore p
      path = Cap.peerRevocationPath (peerLocal p) kh
  bound <- isJust <$> Store.hashAt st path
  unless bound $ do
    durable <- holdsAuthority p kh
    if durable
      then () <$ Store.bindIfAbsent st path rv
      else do
        (resolve, _, _) <- buildResolver p env
        t <- nowMs
        let ctx = Cap.VCtx (peerLocal p) (idIdentityHash (peerIdentity p)) t Cap.noRev (const False) (peerAudienceRev6 p)
            presented = [c | Just c <- [bytesField (envRoot env) "capability" >>= includedGet env]]
            others = [e | (_, e) <- envIncluded env, entType e == "system/capability/token"]
            named = listToMaybe (catMaybes [Cap.chainNamingKey ctx resolve (envIncluded env) kh c | c <- presented ++ others])
        case named of
          Just rootGrantee ->
            Store.bindIfAbsentQuota st [(Store.granteeQuotaKey rootGrantee, rootGranteeQuota)] path rv >>= \case
              Store.QOverQuota -> cacheRevocation p kh rv
              _ -> pure ()
          Nothing -> cacheRevocation p kh rv

-- | Durable authority (S-9's first tier, and the stored-link half of the second).
holdsAuthority :: Peer -> ByteString -> IO Bool
holdsAuthority p kh = do
  let st = peerStore p
      local = peerLocal p
      policy = "/" <> local <> "/system/capability/policy/"
  mpe <- Store.getByHash st kh
  let named = (policy <> hexOf kh) : Cap.peerDenyPath local kh : [policy <> pid | Just pe <- [mpe], Just pid <- [peerIdOf pe]]
  inPolicy <- or <$> mapM (fmap isJust . Store.hashAt st) named
  if inPolicy
    then pure True
    else any (namesKey kh . snd) <$> Store.bindingsUnder st ("/" <> local <> "/")

-- | A capability link that names the key as granter, grantee or group signer.
namesKey :: ByteString -> Entity -> Bool
namesKey kh e =
  entType e == "system/capability/token"
    && ( bytesField e "granter" == Just kh
           || bytesField e "grantee" == Just kh
           || maybe False ((kh `elem`) . Cap.mgSigners) (Cap.multiGranterOfEntity e)
       )

-- | Hold a revocation in the bounded cache (the oldest is evicted past its size).
cacheRevocation :: Peer -> ByteString -> Entity -> IO ()
cacheRevocation p kh rv = do
  c <- atomicModifyIORef' (peerRevCache p) (\c0 -> let c1 = Cap.revCacheInsert kh c0 in (c1, c1))
  atomicModifyIORef' (peerRevCacheEnt p) (\m -> (Map.filterWithKey (\k _ -> Cap.revCacheMember k c) (Map.insert kh rv m), ()))

-- | "...and bound if the key gains authority while cached" (S-9): called where this
-- peer binds something that names keys (a capability link, a policy entry).
promoteCached :: Peer -> [ByteString] -> IO ()
promoteCached p khs = do
  m <- readIORef (peerRevCacheEnt p)
  forM_ [(kh, rv) | kh <- khs, Just rv <- [Map.lookup kh m]] $ \(kh, rv) ->
    Store.bindIfAbsent (peerStore p) (Cap.peerRevocationPath (peerLocal p) kh) rv

-- | The keys a just-bound policy pattern names: the hex form decodes to the hash; a
-- Base58 peer-id is matched against the cached keys' own system/peer entities.
promoteByPattern :: Peer -> Text -> IO ()
promoteByPattern p pp = do
  m <- readIORef (peerRevCacheEnt p)
  byId <- fmap catMaybes . mapM (\kh -> (\me -> if (me >>= peerIdOf) == Just pp then Just kh else Nothing) <$> Store.getByHash (peerStore p) kh) $ Map.keys m
  promoteCached p (maybe [] pure (unhexText pp) ++ byId)

unhexText :: Text -> Maybe ByteString
unhexText t
  | T.null t || odd (T.length t) || not (T.all (`elem` ("0123456789abcdef" :: String)) t) = Nothing
  | otherwise = Just (BS.pack (go (T.unpack t)))
  where
    go (a : b : rest) = fromIntegral (nib a * 16 + nib b) : go rest
    go _ = []
    nib c = length (takeWhile (/= c) "0123456789abcdef")

-- | S-9 (rev 4): "Binding a revocation, or a deny entry without before, ends every
-- session with that key": its sessions close (truncated, §4.0), and the connection is
-- no longer established, so nothing more is served on it.
endSessions :: Peer -> ByteString -> IO ()
endSessions p kh = do
  hit <- atomicModifyIORef' (peerSessions p) (\ss -> let (a, b) = partition ((== kh) . fst) ss in (b, a))
  forM_ hit $ \(_, c) -> do
    writeIORef (connEstablished c) False
    join (readIORef (connClose c))

-- | Drop a closed connection from the session registry (the transport calls this).
forgetSession :: Peer -> Conn -> IO ()
forgetSession p conn =
  atomicModifyIORef' (peerSessions p) (\ss -> (filter (\(_, c) -> connEstablished c /= connEstablished conn) ss, ()))

-- | Post-0.8.3.25 S-5 rev 6: the quota counts are PRIVATE state — never bound in the
-- tree, never served. A marker or withdrawal the quota charged records the charged
-- party in @charged_to@, so the counts are rebuilt from the two subtrees: the charged
-- party's count (root grantee, or a pre-threshold withdrawal's constituent) from
-- @charged_to@, and the per-revoker sub-limit from the marker's @revoked_by@ / the
-- withdrawal's @signer@. A peer revocation charged because a chain named its key
-- carries no @charged_to@ (it is the key's own statement); its charge lives in
-- private state only, and this peer's private state is in memory, as its store is.
rebuildPrivateQuota :: Peer -> IO ()
rebuildPrivateQuota p = do
  let st = peerStore p
      local = peerLocal p
  ms <- Store.bindingsUnder st (Cap.revocationMarkerPath local "" )
  ws <- Store.bindingsUnder st ("/" <> local <> "/system/capability/withdrawals/")
  let charges =
        [ k
        | (_, e) <- ms ++ ws
        , Just c <- [bytesField e "charged_to"]
        , k <-
            Store.granteeQuotaKey c
              : [ Store.revokerQuotaKey r
                | Just r <-
                    [ if entType e == "system/capability/withdrawal"
                        then bytesField e "signer"
                        else bytesField e "revoked_by"
                    ]
                ]
        ]
  Store.setPrivateQuota st (Map.fromListWith (+) [(k, 1) | k <- charges])

-- ── dispatch chain (§6.5) ──────────────────────────────────────────────────────

internalErrorResponse :: Envelope -> Maybe Envelope
internalErrorResponse env =
  let requestId = fromMaybe "" (textField (envRoot env) "request_id")
   in Just (Envelope (makeResponse requestId 500 (errorResult Nothing "internal_error")) [])

-- | A pure snapshot resolver over included ∪ content store (N8). Build it once per
-- dispatch (after signature ingestion) so the capability verdict is a pure
-- function of a fixed chain state.
buildResolver :: Peer -> Envelope -> IO (ByteString -> Maybe Entity, ByteString -> Bool, Cap.Withdrawn)
buildResolver p env = do
  contentSnapshot <- Store.snapshotContentFn (peerStore p)
  treeSnapshot <- Store.snapshotTreeMember (peerStore p)
  let included = envIncluded env
      resolve h = case lookup h included of Just e -> Just e; Nothing -> contentSnapshot h
      revoked h = treeSnapshot (Cap.revocationMarkerPath (peerLocal p) h)
      withdrawn root signer = treeSnapshot (Cap.withdrawalPath (peerLocal p) root signer)
  pure (resolve, revoked, withdrawn)

dispatch :: Peer -> Conn -> Envelope -> IO (Maybe Envelope)
dispatch p conn env = do
  let exec = envRoot env
  if entType exec /= "system/protocol/execute"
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
        if uri == "system/protocol/connect"
          then do
            -- S-9: a revocation is accepted from the included of ANY envelope.
            ingestPeerRevocations p env
            connectHandler p conn exec (envIncluded env)
          else do
            ingestSignatures p env
            -- S-9: before anything is decided — so a revocation is taken even from an
            -- envelope whose request is then refused, and applies to this request.
            ingestPeerRevocations p env
            (resolve, revoked, withdrawn) <- buildResolver p env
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
            let addrPath = canonicalize (peerLocal p) (normalizeUri uri)
            established <- readIORef (connEstablished conn)
            if not (Cap.validateAbsolutePath addrPath)
              then pure (errMsg 400 "invalid_path" uri)
              else if not (Cap.nonCanonicalPeerSegment addrPath) && extractPeer (peerLocal p) addrPath /= peerLocal p
              then pure (errMsg 400 "invalid_request" "not local peer")
              -- Q-R R8 (2026-10-03): §4.2's third pre-authorization rule, restated by
              -- §4.7's 0.8.2.5 note — a non-connect EXECUTE before the connection is
              -- established "carries no verified signer, so it is auth-class and MUST
              -- be refused 401 authentication_failed". A per-request signature is not
              -- a verified signer: the connection has authenticated no one. The two
              -- address rows above still answer first (§4.7 0.8.2.6, P-5). Until this
              -- line a SIGNED pre-handshake request was authorized by its signature
              -- alone and SERVED (200, or 404 on an unregistered path).
              else if not established
              then pure (errOc 401 "authentication_failed")
              else do
               (keyRevoked, groupHeld) <- verdictState p
               sessionKey <- readIORef (connPeerKey conn)
               -- S-9 (rev 4): "a key that is revoked mid-session authenticates nothing
               -- more on that session than on a new one". Binding ends the session
               -- ('endSessions'); this is the belt for a session that a revocation
               -- reached some other way (a deny entry, the cache).
               if maybe False (`keyRevoked` Nothing) sessionKey
                then do
                  mapM_ (endSessions p) sessionKey
                  pure (errOc 401 "peer_revoked")
                else do
                -- Rev 4 S-7: a revoke at system/capability whose capability IS its
                -- target is case (b) when the case-(b) predicate holds, decided in
                -- verify_request's chain step; otherwise it is case (a) and arrives
                -- here as ReqAllow, to be decided by check_permission below.
                let atCapability = addrPath == "/" <> peerLocal p <> "/system/capability"
                    ctx =
                      Cap.VCtx
                        { Cap.vcLocal = peerLocal p
                        , Cap.vcLocalHash = idIdentityHash (peerIdentity p)
                        , Cap.vcNow = t
                        , Cap.vcRev = Cap.Rev revoked withdrawn keyRevoked
                        , Cap.vcGroupHeld = groupHeld
                        , Cap.vcAudienceRev6 = peerAudienceRev6 p
                        }
                    authorized caseB pendingRevoked = do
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
                        else do
                          mres <- resolveHandler p path
                          case mres of
                            Nothing -> pure (errMsg 404 "handler_not_found" path)
                            Just (pattern, _suffix) -> do
                              let callerCap = bytesField exec "capability" >>= includedGet env
                              case callerCap of
                                Nothing -> pure (errOc 403 "capability_denied")
                                Just cap -> do
                                  let granterPeer = fromMaybe (peerLocal p) (resolveGranterPeerId resolve cap)
                                  -- S-13 rev 4: the TARGET handler's declared constraint keys;
                                  -- a grant entry carrying any other key is skipped.
                                  declared <- handlerConstraintKeys p pattern
                                  -- Rev 4 S-7 case (b) was authorized by its own predicate in
                                  -- verify_request and needs no capability: check_permission
                                  -- is not consulted for it. (The rev-3 fall-back — case (b)
                                  -- after a Deny of the caller's OWN capability — is gone: a
                                  -- revoke presenting a non-target capability is case (a).)
                                  let verdict = case caseB of
                                        Just _ | stripLocal p pattern == "system/capability" -> Allow
                                        Just _ -> Deny -- belt: case (b) is only ever a revoke at system/capability
                                        Nothing -> checkPermissionDeclaring declared (peerLocal p) granterPeer exec cap pattern
                                  case verdict of
                                    Deny -> pure (errOc 403 "capability_denied")
                                    -- S-5's one order: chain, then scope, then expiry /
                                    -- not-yet-valid, then revocation of every link and key.
                                    -- A capability whose chain holds but which is expired,
                                    -- not yet valid or revoked is refused here, after scope
                                    -- (S-6 capability_expired / capability_not_yet_valid;
                                    -- L-18 capability_revoked; S-9 peer_revoked).
                                    Allow | Just code <- pendingRevoked -> pure (errOc 403 code)
                                    -- §6.5 (0.8.3.13): the handler grant is validated AFTER
                                    -- check_permission — so a caller check_permission refuses
                                    -- sees one answer whatever the grant's state — and BEFORE
                                    -- the handler step, for EVERY handler, language-native or
                                    -- entity-native: "a missing grant is never passed over"
                                    -- (§9.1). A request failing both the grant and the body is
                                    -- permission_denied, never 501.
                                    _ -> validateOwnGrant p t pattern >>= \case
                                     Nothing -> pure (errOc 403 "permission_denied")
                                     -- §6.3 needs the OWNING handler's pattern and the
                                     -- caller's capability; both were just computed here,
                                     -- so they are CARRIED rather than recomputed
                                     -- (0.8.2.23). So is the validated own grant.
                                     Just ownGrant -> case stripLocal p pattern of
                                      "system/tree" -> do
                                        -- §6.3 serve_bound, fed from the resolved handler at
                                        -- the dispatch site and carried (0.8.3.2).
                                        bound <- serveBound p pattern
                                        treeHandler p (DispatchCtx exec callerCap pattern bound (envIncluded env))
                                      "system/capability" -> capabilityHandler p resolve caseB exec callerCap
                                      "system/handler" -> handlersHandler p exec
                                      "system/type" -> typesHandler p exec
                                      "system/validate/echo" -> echoHandler p exec
                                      -- §1.4 PD-2 needs the OWNING handler's pattern (Dimension 1
                                      -- is matched peer-relative), the resolver + revocation
                                      -- predicate (to verify a presented credential) and the
                                      -- parent `included` (the §7a.2a bundle base). All four were
                                      -- computed above, so they are CARRIED rather than recomputed.
                                      "system/validate/dispatch-outbound" ->
                                        dispatchOutboundHandler p conn exec ownGrant t resolve revoked (envIncluded env)
                                      _ -> entityNativeDispatch p pattern
                case verifyRequest ctx atCapability resolve env of
                  ReqUnresolvable -> pure (errOc 401 "unresolvable_grantee")
                  ReqAuthnFail -> pure (errOc 401 "authentication_failed")
                  ReqAuthzDeny -> pure (errOc 403 "capability_denied")
                  -- S-9: peer_revoked on a case-(b) revoke by a revoked key. (Expiry is
                  -- deferred past check_permission, in ReqAllowRevoked.)
                  ReqDenyCode code -> pure (errOc 403 code)
                  ReqChainTooDeep -> pure (errOc 400 "chain_depth_exceeded")
                  ReqAllow -> authorized Nothing Nothing
                  ReqAllowRevoked code -> authorized Nothing (Just code)
                  ReqAllowCaseB k -> authorized (Just k) Nothing
      let response = makeResponse requestId (ocStatus outcome) (ocResult outcome)
      pure (Just (Envelope response (ocIncluded outcome)))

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
      , ("unregister", (Just "system/handler/unregister-request", Nothing))
      ]
    )
  , ("system/type", "Types", [("validate", (Just "system/type/validate-request", Just "system/type/validate-result"))])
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
  , ("system/protocol/connect", "Connect", [("hello", (Nothing, Nothing)), ("authenticate", (Nothing, Nothing))])
  ]

-- | A handler's OWN grant (§6.8) — the authority it spends when it dispatches
-- onward, as distinct from any capability a caller presents. §6.8 row 1: an access
-- in service of a caller's request needs the caller's verified capability AND this
-- grant, and BOTH must pass.
--
-- NARROW BY DESIGN for @dispatch-outbound@, and the narrowness is what makes the
-- intersection MEASURABLE. GUIDE-CONFORMANCE §7a.1 makes it a scaffold-contract
-- requirement: with a wide grant, consulting it and skipping it give the same
-- answer on every input, so the confused-deputy discriminator cannot fire and a
-- bypass reads as conformant.
--
-- Every other bootstrap handler takes §6.8's pinned DEFAULT SELF-GRANT (0.8.2.3),
-- never `[]`. This bound `[]` until 2026-10-01, on the reasoning that an empty
-- grant suits a handler that never dispatches onward — harmless while nothing read
-- the grant as a ceiling, and wrong by the text throughout: "an implementation
-- that reads `[]` literally produces handlers that cannot function". Under 0.8.3.2
-- the grant IS the serve bound of every handler declaring no max_scope.
ownGrantsFor :: Text -> [Value]
ownGrantsFor "system/validate/dispatch-outbound" =
  [ VMap
      [ (VText "handlers", VMap [(VText "include", VArray [VText "system/validate/echo"])])
      , (VText "operations", VMap [(VText "include", VArray [VText "echo"])])
      , (VText "resources", VMap [(VText "include", VArray [VText "system/handler/system/validate/echo"])])
      ]
  ]
ownGrantsFor _ = defaultSelfGrant

-- | Install a handler's three bootstrap entities (manifest at pattern, interface
-- index, own grant).
installBootstrapHandler :: Peer -> (Text, Text, [(Text, (Maybe Text, Maybe Text))]) -> IO ()
installBootstrapHandler p (pattern, name, ops) = do
  let operations = VMap (map (\(o, (i, ou)) -> (VText o, opSpec i ou)) ops)
      handlerE = makeEntity "system/handler" (VMap [(VText "interface", VText ("system/handler/" <> pattern))])
  Store.bind (peerStore p) ("/" <> peerLocal p <> "/" <> pattern) handlerE
  let interfaceE =
        makeEntity
          "system/handler/interface"
          (VMap [(VText "pattern", VText pattern), (VText "name", VText name), (VText "operations", operations)])
  Store.bind (peerStore p) ("/" <> peerLocal p <> "/system/handler/" <> pattern) interfaceE
  -- §6.8: the grant MUST exist at `system/capability/grants/{pattern}` and a
  -- handler with no valid grant does not run — so this bind is the ceiling row 1
  -- intersects against, not bookkeeping.
  --
  -- The SIGNATURE is bound too (R-d, 0.8.3.13): §6.8's dispatch-time validation
  -- verifies the grant against the local key, and this discarded it (`(token, _)`)
  -- until 2026-10-01 — harmless while nothing validated, and the moment dispatch
  -- did, every bootstrap handler would answer 403 permission_denied.
  (token, sgn) <- mintToken p (idIdentityHash (peerIdentity p)) Nothing (ownGrantsFor pattern)
  Store.bind (peerStore p) ("/" <> peerLocal p <> "/system/capability/grants/" <> pattern) token
  Store.bind (peerStore p) ("/" <> peerLocal p <> "/system/signature/" <> hexOf (entHash token)) sgn

-- | Build a peer from a 32-byte seed + seed policy. Materializes the §6.9 core
-- handlers, the §9.5 type floor (seam), and the §6.9a Peer Authority Bootstrap
-- (owner cap + default seed-policy entry). The @--validate@ opt-in additionally
-- bootstraps the §7a conformance handlers.
createPeer :: ByteString -> SeedPolicy -> Bool -> IO Peer
createPeer seed seedPolicy conformance = do
  identity <- either error pure (identityOfSeed seed)
  store <- Store.newStore
  cache <- newIORef (Cap.emptyRevCache Cap.peerRevocationCacheSize)
  cacheEnt <- newIORef Map.empty
  sessions <- newIORef []
  let localPeer = idPeerId identity
      p = Peer identity store localPeer seedPolicy conformance cache cacheEnt sessions Cap.multiGranterAudienceRev6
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
  when conformance $
    mapM_
      (installBootstrapHandler p)
      [ ("system/validate/echo", "validate-echo", [("echo", (Nothing, Nothing))])
      , ("system/validate/dispatch-outbound", "validate-dispatch-outbound", [("dispatch", (Nothing, Nothing))])
      ]
  -- S-5 rev 6: the quota counts are private state rebuilt from the subtrees.
  rebuildPrivateQuota p
  pure p
