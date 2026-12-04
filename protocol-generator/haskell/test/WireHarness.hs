{-# LANGUAGE OverloadedStrings #-}

-- | A raw-socket harness for the post-0.8.3.23 proposal's wire rows
-- (SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1): a peer listening via
-- 'listenOn' + 'acceptLoop', so every payload goes through the REAL admission path
-- ('readLoop' → 'envelopeOfFrame' → 'preAdmissionRefusal' / 'dispatch'), written raw
-- (length prefix + bytes) and answered as any client would see it. The socket half
-- is the one 'NonCanonicalSpec' uses, factored out so later specs share it.
module WireHarness
  ( Answer (..)
  , withListeningPeer
  , withConn
  , dial
  , rxSend
  , helloFrame
  , helloWith
  , helloIdentity
  , rxSendEnv
  , answerOf
  , wireHandshake
  , wireHandshakeAs
  , helloAs
  , peerOwner
  , execFrame
  , execFrameAs
  ) where

import Control.Concurrent (forkIO, killThread)
import Control.Exception (IOException, bracket, try)
import qualified Data.ByteString as BS
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import Network.Socket
import Network.Socket.ByteString (recv, sendAll)
import System.Timeout (timeout)

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer, createPeer)
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Transport (acceptLoop, listenOn)
import EntityCore.Wire (envelopeOfFrame, frameHeader, makeExecute, parseFrameLength)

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
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) ->
    bracket (forkIO (acceptLoop p ls)) killThread $ \_ -> act p port

dial :: Int -> IO Socket
dial port = do
  addr : _ <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just "127.0.0.1") (Just (show port))
  s <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
  connect s (addrAddress addr)
  pure s

withConn :: Int -> (Socket -> IO a) -> IO a
withConn port = bracket (dial port) close

recvExact :: Socket -> Int -> IO (Maybe BS.ByteString)
recvExact sock n = go BS.empty
  where
    go acc
      | BS.length acc >= n = pure (Just acc)
      | otherwise = do
          r <- try (recv sock (n - BS.length acc)) :: IO (Either IOException BS.ByteString)
          case r of
            Right chunk | not (BS.null chunk) -> go (acc <> chunk)
            _ -> pure Nothing

-- | Write one length-prefixed payload, read one frame back (5 s bound).
rxSend :: Socket -> BS.ByteString -> IO Answer
rxSend sock payload = maybe NoFrame answerOf <$> rxSendEnv sock payload

-- | 'rxSend', answering the decoded response envelope itself.
rxSendEnv :: Socket -> BS.ByteString -> IO (Maybe Envelope)
rxSendEnv sock payload = do
  w <- try (sendAll sock (frameHeader (BS.length payload) <> payload)) :: IO (Either IOException ())
  case w of
    Left _ -> pure Nothing
    Right () -> fmap (maybe Nothing id) . timeout 5000000 $ do
      mh <- recvExact sock 4
      case mh of
        Nothing -> pure Nothing
        Just hdr -> do
          mb <- recvExact sock (parseFrameLength hdr)
          pure (mb >>= either (const Nothing) Just . envelopeOfFrame)

answerOf :: Envelope -> Answer
answerOf env =
  let root = envRoot env
      st = maybe (-1) fromIntegral (uintField root "status")
      res = field root "result" >>= either (const Nothing) Just . entityOfCbor
   in Answer st (if st == 200 then "" else fromMaybe "" (res >>= (`textField` "code"))) (fromMaybe "" (textField root "request_id"))

-- | The identity of the peer 'withListeningPeer' starts (seed 0xC0).
peerOwner :: Identity
peerOwner = either error id (identityOfSeed (BS.replicate 32 0xC0))

-- | A real §4.6 handshake over the socket as 'helloIdentity': hello, then a signed
-- authenticate echoing the issued nonce. 'True' when both answered 200.
wireHandshake :: Socket -> IO Bool
wireHandshake = wireHandshakeAs helloIdentity

-- | 'wireHandshake' as identity @cl@.
wireHandshakeAs :: Identity -> Socket -> IO Bool
wireHandshakeAs cl sock = do
  h <- rxSendEnv sock (helloAs cl "hs-hello" [])
  let nonce = fromMaybe BS.empty $ do
        env <- h
        res <- field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
        bytesField res "nonce"
      auth =
        makeEntity
          "primitive/any"
          ( VMap
              [ (VText "public_key", VBytes (idPublicKey cl))
              , (VText "key_type", VText "ed25519")
              , (VText "nonce", VBytes nonce)
              , (VText "peer_id", VText (idPeerId cl))
              ]
          )
      exec = makeExecute "hs-auth" "system/protocol/connect" "authenticate" auth Nothing (idIdentityHash cl) Nothing
      sg = signEntity cl auth
      frame = encode (envelopeToCbor (Envelope exec [(idIdentityHash cl, idPeerEntity cl), (entHash sg, sg)]))
  a <- rxSendEnv sock frame
  pure (fmap answerOf h == Just (Answer 200 "" "hs-hello") && fmap answerOf a == Just (Answer 200 "" "hs-auth"))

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
      exec = makeExecute rid uri op params resource (idIdentityHash cl) (Just (entHash tok))
      execSig = signEntity cl exec
      inc =
        [(idIdentityHash cl, idPeerEntity cl)]
          ++ [(entHash execSig, execSig) | signed]
          ++ [(entHash tok, tok), (entHash tokSig, tokSig)]
          ++ [(idIdentityHash owner, idPeerEntity owner) | idIdentityHash owner /= idIdentityHash cl]
   in (encode (envelopeToCbor (Envelope exec inc)), entHash tok)

helloIdentity :: Identity
helloIdentity = either error id (identityOfSeed (BS.replicate 32 0xC1))

-- | A valid pre-authentication @hello@ EXECUTE with request_id @rid@.
helloFrame :: Text -> BS.ByteString
helloFrame rid = helloWith rid []

-- | 'helloFrame' with extra (unknown, MUST-ignore) params fields.
helloWith :: Text -> [(Value, Value)] -> BS.ByteString
helloWith = helloAs helloIdentity

-- | 'helloWith' presenting identity @me@.
helloAs :: Identity -> Text -> [(Value, Value)] -> BS.ByteString
helloAs me rid extra =
  let params =
        makeEntity
          "system/protocol/connect/hello"
          ( VMap
              ( [ (VText "peer_id", VText (idPeerId me))
                , (VText "nonce", VBytes (BS.replicate 32 0x5a))
                , (VText "protocols", VArray [VText "entity-core/1.0"])
                , (VText "timestamp", VUInt 1700000000000)
                ]
                  ++ extra
              )
          )
      exec = makeExecute rid "system/protocol/connect" "hello" params Nothing (idIdentityHash me) Nothing
   in encode (envelopeToCbor (Envelope exec []))
