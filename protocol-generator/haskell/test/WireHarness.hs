{-# LANGUAGE OverloadedStrings #-}

-- | A raw-socket harness for the post-0.8.3.23 proposal's wire rows
-- (SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1): a peer listening via
-- 'listenOn' + 'acceptLoop', so every payload goes through the REAL admission path
-- ('readLoop' → 'envelopeOfFrame' → 'preAdmissionRefusal' / 'dispatch'), written raw
-- (length prefix + bytes) and answered as any client would see it. The socket half
-- is the one 'NonCanonicalSpec' uses, factored out so later specs share it.
module WireHarness
  ( Answer (..)
  , WConn
  , mkWConn
  , wSock
  , wBinding
  , wChan
  , wFirst
  , withListeningPeer
  , withConn
  , withEstConn
  , dialSessionRaw
  , rxSend
  , rxSendEnv
  , sendFrameRaw
  , readFrameW
  , Got (..)
  , closeW
  , sendCloseW
  , helloFrame
  , helloWith
  , helloIdentity
  , answerOf
  , wireHandshake
  , wireHandshakeAs
  , authFrameAs
  , authFrameAsWith
  , authFrameOn
  , helloAs
  , peerOwner
  , execFrame
  , execFrameAs
  , registerTestPeer
  ) where

import Control.Concurrent (forkIO, killThread)
import Control.Exception (bracket)
import Data.IORef (IORef, atomicModifyIORef', newIORef, readIORef)
import System.IO.Unsafe (unsafePerformIO)
import qualified Data.ByteString as BS
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import Network.Socket
import System.Timeout (timeout)

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer, createPeer)
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Session hiding (Stream (..))
import EntityCore.Transport (acceptLoop, listenOn, socketStream)
import EntityCore.Wire (envelopeOfFrame, frameHeader, makeConnectExecute, makeExecuteTo, parseFrameLength)
import PeerHarness (recordSignedRoots)

-- | What came back for one frame: status, code (empty on 200) and request_id — or no
-- coded frame at all (closed, dropped or nothing within the bound).
data Answer = Answer Int Text Text | NoFrame
  deriving (Eq)

instance Show Answer where
  show NoFrame = "NO FRAME"
  show (Answer s c r) = show s ++ (if T.null c then "" else " " ++ T.unpack c) ++ " rid=" ++ T.unpack r

-- | A fresh peer (seed 0xC0, standard seed policy, conformance handlers off) listening
-- on an ephemeral loopback port for the duration of the action.
withListeningPeer :: (Peer -> Int -> IO a) -> IO a
withListeningPeer act = do
  p <- createPeer (BS.replicate 32 0xC0) SeedPolicyStandard False
  registerTestPeer p
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) ->
    bracket (forkIO (acceptLoop p ls)) killThread $ \_ -> act p port

-- | The test side of one session (§4.0): the socket, the established channel (this
-- side the initiator), its binding @h@ and the responder's first frame.
data WConn = WConn
  { wSock :: Socket
  , wChan :: Channel
  , wBinding :: BS.ByteString
  , wFirst :: Maybe Envelope
  }

-- | A 'WConn' over an established channel (either role).
mkWConn :: Socket -> Channel -> BS.ByteString -> WConn
mkWConn sock ch h = WConn sock ch h Nothing

dial :: Int -> IO Socket
dial port = do
  addr : _ <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just "127.0.0.1") (Just (show port))
  s <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
  connect s (addrAddress addr)
  pure s

-- | Dial and run the key exchange as the initiator, then read the responder's
-- first frame. Nothing is authenticated yet.
dialSessionRaw :: Int -> IO WConn
dialSessionRaw port = do
  sock <- dial port
  let st = socketStream sock
  r <- timeout 5000000 (initiatorHandshake releaseOps [suiteName] st)
  case r of
    Just (Right (sess, h)) -> do
      ch <- newChannel sess st
      let w = WConn sock ch h Nothing
      g <- readFrameW 5000000 w
      pure w {wFirst = case g of GotEnv e -> Just e; _ -> Nothing}
    _ -> close sock >> fail "precondition: the session key exchange failed"

withConn :: Int -> (WConn -> IO a) -> IO a
withConn port = bracket (dialSessionRaw port) (close . wSock)

-- | 'withConn', authenticated as 'helloIdentity' first (an ESTABLISHED session).
withEstConn :: Int -> (WConn -> IO a) -> IO a
withEstConn port act = withConn port $ \w -> do
  okA <- wireHandshake w
  if okA then act w else fail "precondition: authenticate refused"

closeW :: WConn -> IO ()
closeW = close . wSock

-- | This side's CLOSE (§4.0): closes this direction only.
sendCloseW :: WConn -> IO ()
sendCloseW = sendCloseMsg . wChan

data Got = GotEnv Envelope | GotEof | GotTimeout | GotGarbage | GotClose
  deriving (Show)

-- | Read one frame off the session within @us@ microseconds. 'GotClose' is the
-- other end's CLOSE; 'GotEof' the transport's end or a broken session.
readFrameW :: Int -> WConn -> IO Got
readFrameW us w = do
  r <- timeout us $ do
    h <- readPlain (wChan w) True 4
    case h of
      PlainOk hdr -> do
        b <- readPlain (wChan w) False (parseFrameLength hdr)
        pure $ case b of
          PlainOk body -> either (const GotGarbage) GotEnv (envelopeOfFrame body)
          _ -> GotEof
      PlainClosed -> pure GotClose
      _ -> pure GotEof
  pure (fromMaybe GotTimeout r)

-- | Write raw frame-stream bytes as one atomic run of DATA messages.
--
-- -K K3's off-protocol road, for the wire fixtures: every root a fixture builds with
-- a peer's own key ('execFrameAs' with 'peerOwner', 'PeerHarness.capFor', ...) is
-- signed OUTSIDE any operation of that peer, and "is recorded by the act that signs
-- it" (-K DRAFT 2 §3.2). The act here is the fixture, so before the bytes leave, each
-- whole frame in them is decoded and its peer-signed roots are recorded at every
-- 'registerTestPeer'-ed peer whose key signed them ('recordSignedRoots'). The rows
-- that ask what happens WITHOUT a record do not go through here.
sendFrameRaw :: WConn -> BS.ByteString -> IO Bool
sendFrameRaw w bs = do
  recordFrameRoots bs
  sendFrameBytes (wChan w) bs

-- | Peers whose fixture-signed roots 'sendFrameRaw' records (test-only registry).
{-# NOINLINE testPeers #-}
testPeers :: IORef [Peer]
testPeers = unsafePerformIO (newIORef [])

registerTestPeer :: Peer -> IO ()
registerTestPeer p = atomicModifyIORef' testPeers (\ps -> (take 32 (p : ps), ()))

recordFrameRoots :: BS.ByteString -> IO ()
recordFrameRoots bs
  | BS.length bs < 4 = pure ()
  | otherwise = do
      let n = parseFrameLength (BS.take 4 bs)
          body = BS.take n (BS.drop 4 bs)
      if n <= 0 || BS.length body < n
        then pure ()
        else do
          case envelopeOfFrame body of
            Right env -> readIORef testPeers >>= mapM_ (\p -> recordSignedRoots p (map snd (envIncluded env)))
            Left _ -> pure ()
          recordFrameRoots (BS.drop (4 + n) bs)

-- | Write one length-prefixed payload, read one frame back (5 s bound).
rxSend :: WConn -> BS.ByteString -> IO Answer
rxSend sock payload = maybe NoFrame answerOf <$> rxSendEnv sock payload

-- | 'rxSend', answering the decoded response envelope itself.
rxSendEnv :: WConn -> BS.ByteString -> IO (Maybe Envelope)
rxSendEnv w payload = do
  okW <- sendFrameRaw w (frameHeader (BS.length payload) <> payload)
  if not okW
    then pure Nothing
    else do
      g <- readFrameW 5000000 w
      pure $ case g of
        GotEnv e -> Just e
        _ -> Nothing

answerOf :: Envelope -> Answer
answerOf env =
  let root = envRoot env
      st = maybe (-1) fromIntegral (uintField root "status")
      res = field root "result" >>= either (const Nothing) Just . entityOfCbor
   in Answer st (if st == 200 then "" else fromMaybe "" (res >>= (`textField` "code"))) (fromMaybe "" (textField root "request_id"))

-- | The identity of the peer 'withListeningPeer' starts (seed 0xC0).
peerOwner :: Identity
peerOwner = either error id (identityOfSeed (BS.replicate 32 0xC0))

-- | A real §4.6 authenticate over the session as 'helloIdentity'. 'True' when it
-- answered 200.
wireHandshake :: WConn -> IO Bool
wireHandshake = wireHandshakeAs helloIdentity

-- | 'wireHandshake' as identity @cl@.
wireHandshakeAs :: Identity -> WConn -> IO Bool
wireHandshakeAs cl w = do
  a <- rxSendEnv w (authFrameAs cl (wBinding w) "hs-auth")
  pure (fmap answerOf a == Just (Answer 200 "" "hs-auth"))

-- | An authenticate frame by @cl@ on a session whose binding is @h@: the
-- declarations, the session proof and its signature (§4.6).
authFrameAs :: Identity -> BS.ByteString -> Text -> BS.ByteString
authFrameAs cl h rid = authFrameAsWith cl h rid []

-- | 'authFrameAs' with @extra@ members in the authenticate params, which the session
-- proof then covers (its @declarations@ is their hash).
authFrameAsWith :: Identity -> BS.ByteString -> Text -> [(Value, Value)] -> BS.ByteString
authFrameAsWith = authFrameOn "ecs"

-- | 'authFrameAsWith' on the binding named @channel@ (the session proof's
-- @channel@, §4.6): @ecs@, @tls13@ or @plain@.
authFrameOn :: Text -> Identity -> BS.ByteString -> Text -> [(Value, Value)] -> BS.ByteString
authFrameOn channel cl h rid extra =
  let auth =
        makeEntity
          "system/protocol/connect/authenticate"
          ( VMap
              ( [ (VText "public_key", VBytes (idPublicKey cl))
                , (VText "key_type", VText "ed25519")
                , (VText "peer_id", VText (idPeerId cl))
                , (VText "protocols", VArray [VText "entity-core/1.0"])
                , (VText "timestamp", VUInt 1700000000000)
                ]
                  ++ extra
              )
          )
      proof =
        makeEntity
          "system/protocol/connect/session-proof"
          (VMap [(VText "role", VText "initiator"), (VText "peer_id", VText (idPeerId cl)), (VText "binding", VBytes h), (VText "channel", VText channel), (VText "declarations", VBytes (entHash auth))])
      sg = signEntity cl proof
      exec = makeConnectExecute rid "authenticate" auth
   in encode (envelopeToCbor (Envelope exec [(idIdentityHash cl, idPeerEntity cl), (entHash proof, proof), (entHash sg, sg)]))

-- | A non-connect EXECUTE from 'helloIdentity' carrying a root capability the peer
-- ('peerOwner') granted it with @grants@; @signed@ False omits the request signature.
execFrame :: Bool -> [Value] -> Text -> Text -> Text -> Entity -> Maybe Value -> BS.ByteString
execFrame signed grants rid uri op params resource = fst (execFrameAs helloIdentity signed grants rid uri op (const params) resource)

-- | 'execFrame' authored by @cl@ (the token is granted to @cl@); @mkParams@ sees the
-- token's hash (a delegate names it as its parent). Answers the frame and the hash.
execFrameAs :: Identity -> Bool -> [Value] -> Text -> Text -> Text -> (BS.ByteString -> Entity) -> Maybe Value -> (BS.ByteString, BS.ByteString)
execFrameAs cl signed grants rid uri op mkParams resource =
  let owner = peerOwner
      params = mkParams (entHash tok)
      tok =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash owner))
              , (VText "grantee", VBytes (idIdentityHash cl))
              , (VText "grants", VArray grants)
              , (VText "created_at", VUInt 1)
              ]
          )
      tokSig = signEntity owner tok
      exec = makeExecuteTo (Just (idPeerId owner)) rid uri op params resource (idIdentityHash cl) (Just (entHash tok))
      execSig = signEntity cl exec
      inc =
        [(idIdentityHash cl, idPeerEntity cl)]
          ++ [(entHash execSig, execSig) | signed]
          ++ [(entHash tok, tok), (entHash tokSig, tokSig)]
          ++ [(idIdentityHash owner, idPeerEntity owner) | idIdentityHash owner /= idIdentityHash cl]
   in (encode (envelopeToCbor (Envelope exec inc)), entHash tok)

helloIdentity :: Identity
helloIdentity = either error id (identityOfSeed (BS.replicate 32 0xC1))

-- | A frame every ESTABLISHED session answers 200: @connect:renew@ (§4.4), the
-- session's own operation (no author, no capability). The pre-authentication
-- @hello@ request it replaces is gone (§4.1, 0.8.3.26); before establishment this
-- frame, like anything but @authenticate@, gets no frame (§4.2).
helloFrame :: Text -> BS.ByteString
helloFrame rid = helloWith rid []

-- | 'helloFrame' with extra (unknown, MUST-ignore) params fields.
helloWith :: Text -> [(Value, Value)] -> BS.ByteString
helloWith = helloAs helloIdentity

-- | 'helloWith'; the identity is no longer carried (a connect op names no author).
helloAs :: Identity -> Text -> [(Value, Value)] -> BS.ByteString
helloAs _ rid extra =
  let params = makeEntity "primitive/any" (VMap extra)
      exec = makeConnectExecute rid "renew" params
   in encode (envelopeToCbor (Envelope exec []))
