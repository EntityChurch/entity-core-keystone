{-# LANGUAGE OverloadedStrings #-}

-- | PROPOSAL-POST-0.8.3.42-A DRAFT 3, P4 — what is pipelined behind an
-- @authenticate@ is judged AFTER it (§4.2's new sentence), and §4.10(g) counts the
-- session's input only "up to the end of the session's first authenticate frame,
-- what follows it being judged after that authenticate is decided".
--
-- The measured defect (wire probe, @ecs@): an authenticate and, in the SAME
-- transport message, the start of an ~80 KiB non-canonical frame that takes the
-- session's input past 64 KiB. The peer reset the connection without answering the
-- authenticate, because (g) was counted per raw read of the whole message. With the
-- two in separate messages it answered. Every row is driven on every binding the
-- peer serves (@ecs@, @tls13@, @plain@), over a socket, against 'acceptLoopOn'.
--
-- PLANTS (each must redden a named example):
--   PA1 count (g) per raw read again (limit the stream through the first frame) → "(P4-a)", "(P4-b)"
--   PA2 drop the bound on the first frame                                       → "(P4-g)"
module PipelinedAuthSpec (spec, withSessionOn, withSessionCounted, frameOf, chanText, statusOf, noByte) where

import Control.Concurrent (forkIO, killThread)
import Control.Exception (bracket)
import Data.IORef
import qualified Data.ByteString as BS
import Data.Text (Text)
import Network.Socket
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Peer (ChannelKind (..), createPeer)
import EntityCore.SeedPolicy (SeedPolicy (..))
import qualified EntityCore.Session as S
import EntityCore.Session (initiatorHandshake, newChannel, newClearChannel, plainInitiator, releaseOps, suiteName)
import qualified EntityCore.Tls13 as Tls
import EntityCore.Transport (Serve (..), acceptLoopOn, listenOn, socketStream)
import EntityCore.Wire (frameHeader)
import WireHarness

frameOf :: BS.ByteString -> BS.ByteString
frameOf payload = frameHeader (BS.length payload) <> payload

-- | An ~80 KiB frame that decodes as CBOR and is NOT canonical ECF: a renew whose
-- 80,000-byte pad carries its length in a non-minimal 8-byte head (canonical is the
-- 4-byte one). Established, it is @400 non_canonical_ecf@.
bigNonCanonical :: Text -> BS.ByteString
bigNonCanonical rid =
  let canon = helloWith rid [(VText "pad", VBytes (BS.replicate 80000 0))]
      minimal = BS.pack [0x5a, 0x00, 0x01, 0x38, 0x80] -- bytes(80000), 4-byte head
      nonMin = BS.pack [0x5b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x38, 0x80]
      (pre, rest) = BS.breakSubstring minimal canon
   in if BS.null rest then error "bigNonCanonical: head not found" else pre <> nonMin <> BS.drop (BS.length minimal) rest

chanText :: ChannelKind -> Text
chanText c = case c of ChanEcs -> "ecs"; ChanTls13 -> "tls13"; ChanPlain -> "plain"

serveFor :: ChannelKind -> IO Serve
serveFor ChanEcs = pure ServeEcs
serveFor ChanTls13 = ServeTls13 Tls.defaultTlsOpts <$> Tls.newServerCred
serveFor ChanPlain = pure ServePlain

-- | A fresh peer serving @chan@; a session to it, dialed by hand (the test side is
-- the initiator, nothing authenticated), its first frame read off.
withSessionOn :: ChannelKind -> (WConn -> IO a) -> IO a
withSessionOn chan act = withSessionCounted chan (const act)

-- | 'withSessionOn', also handing the action a count of every byte the test side
-- has written beneath the transport messages so far (@ecs@ and @plain@: the
-- binding's exchange included; @tls13@: not counted, it stays 0) — where in the
-- session's input the next byte lands (PROPOSAL-POST-0.8.3.42-A DRAFT 5, P4-c).
withSessionCounted :: ChannelKind -> (IORef Int -> WConn -> IO a) -> IO a
withSessionCounted chan act = do
  cnt <- newIORef 0
  p <- createPeer (BS.replicate 32 0xC0) SeedPolicyStandard False
  serve <- serveFor chan
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) ->
    bracket (forkIO (acceptLoopOn serve p ls)) killThread $ \_ ->
      bracket (dialOn port) close $ \sock -> do
        r <- timeout 5000000 (secure cnt sock)
        case r of
          Just (Right w) -> readFrameW 5000000 w >> act cnt w
          _ -> fail "precondition: the binding's exchange failed"
  where
    dialOn port = do
      addr : _ <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just "127.0.0.1") (Just (show port))
      s <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
      connect s (addrAddress addr)
      pure s
    counted cnt st = st {S.stSend = \b -> modifyIORef' cnt (+ BS.length b) >> S.stSend st b}
    secure cnt sock = case chan of
      ChanEcs -> do
        let st = counted cnt (socketStream sock)
        hs <- initiatorHandshake releaseOps [suiteName] st
        either (pure . Left) (\(s, h) -> Right . (\ch -> mkWConn sock ch h) <$> newChannel s st) hs
      ChanPlain -> do
        let st = counted cnt (socketStream sock)
        hs <- plainInitiator st
        either (pure . Left) (\h -> Right . (\ch -> mkWConn sock ch h) <$> newClearChannel st) hs
      ChanTls13 -> do
        r <- Tls.tlsClient Tls.defaultTlsOpts sock
        case r of
          Left e -> pure (Left e)
          Right (ctx, h) -> Right . (\ch -> mkWConn sock ch h) <$> (newClearChannel =<< Tls.tlsStream ctx)

statusOf :: Got -> Maybe (Int, Text)
statusOf g = case g of
  GotEnv env -> case answerOf env of
    Answer s c _ -> Just (s, c)
    NoFrame -> Nothing
  _ -> Nothing

isEnded :: Got -> Bool
isEnded g = case g of GotEof -> True; GotClose -> True; _ -> False

-- | Nothing at all came back: no frame and no CLOSE, the transport just ended.
noByte :: Got -> Bool
noByte g = case g of GotEof -> True; _ -> False

spec :: Spec
spec = describe "P4 (PROPOSAL-POST-0.8.3.42-A DRAFT 3): what is pipelined behind an authenticate is judged after it; (g) counts to its end" $
  mapM_ rows [ChanEcs, ChanTls13, ChanPlain]
  where
    rows chan = describe (show chan) $ do
      -- The authenticate (~1 KiB) and the start of the big frame travel in ONE
      -- transport message ('sendFrameBytes' fills each DATA message to its
      -- largest body), and that message takes the session's input past 64 KiB.
      it "(P4-a) accepted authenticate + an 80 KiB non-canonical frame pipelined in one transport message past (g) -> 200, then 400 non_canonical_ecf on the session" $ do
        got <- withSessionOn chan $ \w -> do
          _ <- sendFrameRaw w (frameOf (authFrameOn (chanText chan) helloIdentity (wBinding w) "a-ok" []) <> frameOf (bigNonCanonical "big"))
          first <- readFrameW 5000000 w
          second <- readFrameW 5000000 w
          pure (statusOf first, statusOf second)
        got `shouldBe` (Just (200, ""), Just (400, "non_canonical_ecf"))

      it "(P4-b) refused authenticate + the same pipelined frame -> 401 authentication_failed, then the close; the frame is never answered" $ do
        got <- withSessionOn chan $ \w -> do
          -- a proof over ANOTHER session's binding: §4.6 step 1
          _ <- sendFrameRaw w (frameOf (authFrameOn (chanText chan) helloIdentity (BS.replicate 32 0x01) "a-bad" []) <> frameOf (bigNonCanonical "big"))
          first <- readFrameW 5000000 w
          second <- readFrameW 5000000 w
          pure (statusOf first, isEnded second)
        got `shouldBe` (Just (401, "authentication_failed"), True)

      it "(P4-g) control: an authenticate whose OWN end lies past (g) ends the session with no byte (no frame, no CLOSE)" $ do
        got <- withSessionOn chan $ \w -> do
          _ <- sendFrameRaw w (frameOf (authFrameOn (chanText chan) helloIdentity (wBinding w) "a-big" [(VText "pad", VBytes (BS.replicate 70000 0))]))
          readFrameW 5000000 w
        got `shouldSatisfy` noByte
