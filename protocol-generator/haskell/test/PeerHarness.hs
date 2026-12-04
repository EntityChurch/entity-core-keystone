{-# LANGUAGE OverloadedStrings #-}

-- | In-process dispatch harness for the 0.8.3.13 sweep's gate tests (R-a..R-e of
-- @SWEEP-RECIPE-0.8.2.31-to-0.8.3.13@).
--
-- Every request goes through the peer's REAL @dispatch@ — signature ingestion,
-- the §1.4 address gate, @verify_request@, handler resolution, @check_permission@,
-- the handler-grant validation and the handler — exactly as a frame off the wire
-- would after decoding. Nothing is short-circuited: the caller's capability is a
-- genuine root token minted and signed by the peer's own identity (the test knows
-- the seed) and granted to a second, real client identity that signs the EXECUTE.
module PeerHarness
  ( H (..)
  , newH
  , grantOf
  , capFor
  , call
  , callAs
  , Reply (..)
  , relPath
  , absPath
  , treeGetResource
  , bindAt
  , unbindAt
  , registerApp
  , dropPolicyEntries
  , connFor
  , remoteOf
  , testBinding
  , seedIdentity
  , handshakeEnv
  , handshakeEnvCarrying
  , dispatchAuthored
  , onSessionOf
  , recordSignedRoots
  , dispatchRecorded
  ) where

import qualified Data.ByteString as BS
import Data.IORef (writeIORef)
import Data.Text (Text)
import Data.Word (Word8)

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, peerIdOf, signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Peer (..), Remote (..), createPeer, dispatch, newConn)
import EntityCore.SeedPolicy (SeedPolicy (..))
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeConnectExecute, makeExecute)

data H = H
  { hPeer :: Peer
  , hConn :: Conn
  , hOwner :: Identity -- ^ the peer's own identity (same seed)
  , hClient :: Identity -- ^ the caller
  , hAuthConn :: Conn
    -- ^ an ESTABLISHED connection — what every authenticated EXECUTE presupposes.
    -- 'hConn' starts un-established, for the handshake rows. Since Q-R R8
    -- (2026-10-03) a non-connect EXECUTE on a never-handshaken connection is 401
    -- authentication_failed (§4.2's third pre-authorization rule), so 'callAs' — and
    -- every other in-process row about authorization rather than the handshake —
    -- dispatches here. Marked established directly (no in-process handshake): a
    -- handshake mints a seed-policy token into the store, which would perturb the
    -- rows that count what the store holds.
  }

seedOf :: Word8 -> BS.ByteString
seedOf = BS.replicate 32

identOf :: Word8 -> Identity
identOf b = either error id (identityOfSeed (seedOf b))

-- | A fresh peer (seed 0x61), conformance handlers on or off, and a caller (0x62).
newH :: Bool -> IO H
newH conformance = do
  p <- createPeer (seedOf 0x61) SeedPolicyStandard conformance
  c <- newConn
  writeIORef (connBinding c) testBinding
  ca <- connFor (identOf 0x62)
  pure (H p c (identOf 0x61) (identOf 0x62) ca)

-- | The identity of seed byte @b@ (32 × b).
seedIdentity :: Word8 -> Identity
seedIdentity = identOf

-- | The binding @h@ the in-process sessions carry (§4.0): any 32 bytes, since no
-- key exchange runs in process.
testBinding :: BS.ByteString
testBinding = BS.replicate 32 0x68

-- | The session's peer for an identity (§4.2a).
remoteOf :: Identity -> Remote
remoteOf i = Remote (idPeerId i) (idIdentityHash i) (idPeerEntity i)

-- | An ESTABLISHED session whose authenticated peer is @i@ — what every
-- authenticated EXECUTE authored by @i@ presupposes (§4.2a: a session carries only
-- frames its peer authored). Marked established directly: a handshake mints a
-- seed-policy token into the store, which would perturb the rows that count what
-- the store holds.
connFor :: Identity -> IO Conn
connFor i = do
  ca <- newConn
  writeIORef (connBinding ca) testBinding
  writeIORef (connRemote ca) (Just (remoteOf i))
  writeIORef (connEstablished ca) True
  pure ca

-- | One grant: handlers / operations / resources includes, optional resource excludes.
grantOf :: [Text] -> [Text] -> [Text] -> Value
grantOf handlers operations resources =
  VMap
    [ (VText "handlers", VMap [(VText "include", VArray (map VText handlers))])
    , (VText "operations", VMap [(VText "include", VArray (map VText operations))])
    , (VText "resources", VMap [(VText "include", VArray (map VText resources))])
    ]

-- | A root capability granted by the peer to the client, and its signature.
capFor :: H -> [Value] -> (Entity, Entity)
capFor h grants =
  let tok =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash (hOwner h)))
              , (VText "grantee", VBytes (idIdentityHash (hClient h)))
              , (VText "grants", VArray grants)
              , (VText "created_at", VUInt 1)
              ]
          )
   in (tok, signEntity (hOwner h) tok)

data Reply = Reply {rStatus :: Int, rCode :: Maybe Text, rResult :: Maybe Entity}
  deriving (Show)

relPath :: H -> Text -> Text
relPath h rel = "/" <> peerLocal (hPeer h) <> "/" <> rel

absPath :: H -> Text -> Text
absPath = relPath

-- | Dispatch an authenticated EXECUTE at the peer-local @rel@ path.
call :: H -> [Value] -> Text -> Text -> Entity -> Maybe Value -> IO Reply
call h grants = callAs h (capFor h grants) []

-- | 'call' with an explicit capability pair and extra @included@ entities.
callAs :: H -> (Entity, Entity) -> [Entity] -> Text -> Text -> Entity -> Maybe Value -> IO Reply
callAs h (cap, capSig) extra rel op params resource = do
  let cl = hClient h
      exec = makeExecute "t" (relPath h rel) op params resource (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
      included =
        [ (idIdentityHash cl, idPeerEntity cl)
        , (entHash execSig, execSig)
        , (entHash cap, cap)
        , (entHash capSig, capSig)
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]
          ++ [(entHash e, e) | e <- extra]
  recordSignedRoots (hPeer h) (map snd included)
  menv <- dispatch (hPeer h) (hAuthConn h) (Envelope exec included)
  pure $ case menv of
    Nothing -> Reply (-1) Nothing Nothing
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in Reply st (res >>= (`textField` "code")) res

-- | -K K3, the off-protocol road (post-0.8.3.33 -K DRAFT 2 §3.2): "A root the peer's
-- key signs outside any operation of the peer ... is recorded by the act that signs
-- it, through a tree write to its record path." Every fixture here that builds a
-- root with the peer's own key (it knows the seed) IS such an act, so the harness
-- records each one it is about to present — a ROOT (no @parent@) whose @granter@ is
-- the peer's identity. Children are never recorded. The rows that ask what happens
-- WITHOUT a record ("K-DRAFT2Spec") dispatch with raw 'dispatch' instead.
recordSignedRoots :: Peer -> [Entity] -> IO ()
recordSignedRoots p es =
  mapM_
    ( \e ->
        Store.bind (peerStore p) ("/" <> peerLocal p <> "/system/capability/issued/" <> hexOf (entHash e)) e
    )
    [ e
    | e <- es
    , entType e == "system/capability/token"
    , bytesField e "parent" == Nothing
    , signedByPeer e
    ]
  where
    self = idIdentityHash (peerIdentity p)
    -- a single granter that is the peer, or a §3.6 multi-granter listing it among
    -- its signers ("the local peer holds its record of having signed it")
    signedByPeer e = case field e "granter" of
      Just (VBytes g) -> g == self
      Just g@(VMap _) -> case mapGet g "signers" of
        Just (VArray ss) -> VBytes self `elem` ss
        _ -> False
      _ -> False

-- | 'dispatch' after 'recordSignedRoots' over the envelope's @included@ — for the
-- fixtures that build their own envelopes around a root signed with the peer's key.
dispatchRecorded :: Peer -> Conn -> Envelope -> IO (Maybe Envelope)
dispatchRecorded p conn env = do
  recordSignedRoots p (map snd (envIncluded env))
  dispatch p conn env

treeGetResource :: [Text] -> [Text] -> Value
treeGetResource targets excl =
  VMap
    ( (VText "targets", VArray (map VText targets))
        : [(VText "exclude", VArray (map VText excl)) | not (null excl)]
    )

bindAt :: H -> Text -> Entity -> IO ()
bindAt h rel = Store.bind (peerStore (hPeer h)) (relPath h rel)

unbindAt :: H -> Text -> IO ()
unbindAt h rel = Store.unbind (peerStore (hPeer h)) (relPath h rel)

-- | Register @app/<name>@ through the real @system/handler register@ path, with
-- the given extra manifest fields. Returns the status.
registerApp :: H -> Text -> [(Value, Value)] -> IO Int
registerApp h name extra = do
  let manifest =
        VMap
          ( [ (VText "name", VText name)
            , (VText "operations", VMap [(VText "run", VMap [])])
            ]
              ++ extra
          )
      req = makeEntity "system/handler/register-request" (VMap [(VText "manifest", manifest)])
  r <-
    call h [grantOf ["system/handler"] ["register"] ["*", "/*/*"]] "system/handler" "register" req
      (Just (treeGetResource ["system/handler/app/" <> name] []))
  pure (rStatus r)

-- | Unbind every policy entry (the owner's seed and @default@), so that NO entry
-- matches any caller. F1 (2026-10-11): @capability:request@ is bounded by the
-- matched entry, and "step 3 only enforces bounds that exist" — fixtures whose
-- subject is the CALLER's bound (readability, attenuation typing, peer-id forms)
-- drop the entries so the policy ceiling (the default discovery floor, or the
-- owner's own-namespace seed) does not decide their row.
dropPolicyEntries :: Peer -> IO ()
dropPolicyEntries p = do
  let st = peerStore p
  bs <- Store.bindingsUnder st ("/" <> peerLocal p <> "/system/capability/policy/")
  mapM_ (Store.unbind st . fst) bs

-- | An in-process §4.6 authenticate by @who@ on @conn@ (whose binding is set to
-- 'testBinding'): the declarations, the session proof and its signature. Answers
-- the authenticate response envelope.
handshakeEnv :: Peer -> Conn -> Identity -> IO Envelope
handshakeEnv p conn who = handshakeEnvCarrying p conn who []

-- | 'handshakeEnv' whose authenticate also carries @carried@ in its included.
handshakeEnvCarrying :: Peer -> Conn -> Identity -> [Entity] -> IO Envelope
handshakeEnvCarrying p conn who carried = do
  writeIORef (connBinding conn) testBinding
  let auth =
        makeEntity "system/protocol/connect/authenticate" $
          VMap
            [ (VText "peer_id", VText (idPeerId who))
            , (VText "public_key", VBytes (idPublicKey who))
            , (VText "key_type", VText "ed25519")
            , (VText "protocols", VArray [VText "entity-core/1.0"])
            , (VText "timestamp", VUInt 1)
            ]
      proof =
        makeEntity "system/protocol/connect/session-proof" $
          VMap
            [ (VText "role", VText "initiator")
            , (VText "peer_id", VText (idPeerId who))
            , (VText "binding", VBytes testBinding)
            , (VText "channel", VText "ecs")
            , (VText "declarations", VBytes (entHash auth)) -- K-2 (spike)
            ]
      sig = signEntity who proof
      exec = makeConnectExecute "c-authenticate" "authenticate" auth
      inc = [(idIdentityHash who, idPeerEntity who), (entHash proof, proof), (entHash sig, sig)] ++ [(entHash e, e) | e <- carried]
  menv <- dispatch p conn (Envelope exec inc)
  maybe (error "authenticate: no frame") pure menv

-- | Dispatch on an ESTABLISHED session whose peer is the EXECUTE's own author
-- (resolved from @included@): §4.2a, a session carries only frames its peer
-- authored. For the in-process rows about authorization, which author requests as
-- several identities; the session-author rule itself is asserted in SessionPeerSpec.
dispatchAuthored :: Peer -> Envelope -> IO (Maybe Envelope)
dispatchAuthored p env = do
  conn <- newConn
  writeIORef (connBinding conn) testBinding
  writeIORef (connEstablished conn) True
  case bytesField (envRoot env) "author" of
    Just a | Just e <- lookup a (envIncluded env) ->
      writeIORef (connRemote conn) (Just (Remote (maybe "" id (peerIdOf e)) a e))
    _ -> pure ()
  dispatchRecorded p conn env

-- | @conn@, unless it is the harness's shared established session ('hAuthConn',
-- whose peer is the client) and @by@ is someone else: then a session of @by@'s own.
onSessionOf :: H -> Conn -> Identity -> IO Conn
onSessionOf h conn by
  | connEstablished conn == connEstablished (hAuthConn h) && idIdentityHash by /= idIdentityHash (hClient h) = connFor by
  | otherwise = pure conn
