{-# LANGUAGE OverloadedStrings #-}

-- | Spike (branch spike/tls13): the @tls13@ channel binding and K-1, as fixed by
-- @research/stewardship/SPIKE-2026-10-13-tls13-binding-what-the-spike-builds.md@ §6.
--
--   * K-1 — @channel@ in the session proof: a proof made for one binding fails on
--     the other, at the responder (401 authentication_failed) and at the initiator
--     (the session ends with no frame), on BOTH bindings — in process and live.
--   * @tls13@ loopback against itself: handshake, @authenticate@, one request, a
--     clean close (CLOSE both ways, then close_notify); and @ecs@ beside it.
--   * a non-hybrid group → no channel: refused in the handshake by a conforming
--     end, and refused AFTER a completed handshake by each end's group check.
--   * ALPN missing → no channel, at each end.
--   * truncation is decided by CLOSE alone: close_notify then a TCP drop with no
--     CLOSE is @connection_broken@; CLOSE then close_notify is not.
--
-- Everything here is haskell ↔ haskell. It does not show the binding value agrees
-- with another TLS stack (it does not: see 'EntityCore.Tls13.exporterBinding').
--
-- PLANTS (each must redden a named example):
--   drop the responder's channel comparison          → "(K1-R…)"
--   drop the initiator's channel comparison          → "(K1-I…)"
--   skip the post-handshake group check              → "(G2)"
--   skip the post-handshake ALPN check               → "(A1)", "(A2)"
--   read a TLS EOF as a clean close                  → "(T1)"
module Tls13Spec (spec) where

import Control.Concurrent (forkIO, killThread)
import Control.Concurrent.MVar
import Control.Exception (bracket)
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.IORef
import Data.List (isInfixOf)
import Data.Text (Text)
import Network.Socket
import qualified Network.TLS as TLS
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.Model
import EntityCore.Peer
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Session (Channel, PlainRead (..), initiatorHandshake, newChannel, newClearChannel, plainInitiator, plainResponder, readPlain, releaseOps, responderHandshake, sendCloseMsg, sendFrameBytes, suiteName)
import qualified EntityCore.Tls13 as Tls
import EntityCore.Transport
import EntityCore.Wire (envelopeOfFrame, frameOfEnvelope, makeConnectExecute, parseFrameLength)
import PeerHarness (H (..), newH, testBinding)

answer :: Maybe Envelope -> (Int, Maybe Text)
answer menv = case menv of
  Nothing -> (-1, Nothing)
  Just env ->
    ( maybe (-1) fromIntegral (uintField (envRoot env) "status")
    , field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor >>= \e -> textField e "code"
    )

unit :: Either String a -> Either String ()
unit = fmap (const ())

-- | What became of an outbound request.
outcome :: OutboundResult -> String
outcome r = case r of
  OutReply _ -> "reply"
  OutBroken -> "connection_broken"
  OutNotAdmitted -> "not admitted"
  OutTimedOut -> "timed out"
  _ -> "unavailable"

isLeftWith :: String -> Either String a -> Bool
isLeftWith needle = either (needle `isInfixOf`) (const False)

other :: ChannelKind -> ChannelKind
other ChanEcs = ChanTls13
other ChanTls13 = ChanEcs
other ChanPlain = ChanEcs

renew :: Text -> Envelope
renew rid = Envelope (makeConnectExecute rid "renew" (makeEntity "primitive/any" (VMap []))) []

-- | A peer with seed byte @b@.
peerOf :: BS.ByteString -> IO Peer
peerOf seed = createPeer seed SeedPolicyStandard False

-- | The listener side of a binding, as a conforming peer serves it.
serveFor :: ChannelKind -> IO Serve
serveFor ChanEcs = pure ServeEcs
serveFor ChanTls13 = ServeTls13 Tls.defaultTlsOpts <$> Tls.newServerCred
serveFor ChanPlain = pure ServePlain

bindFor :: ChannelKind -> Binding
bindFor ChanEcs = BindEcs
bindFor ChanTls13 = BindTls13 Tls.defaultTlsOpts
bindFor ChanPlain = BindPlain

-- | A real peer listening on @serve@; @act@ gets its port.
withListener :: Peer -> Serve -> (Int -> IO a) -> IO a
withListener p serve act =
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) ->
    bracket (forkIO (acceptLoopOn serve p ls)) killThread $ \_ -> act port

within :: IO a -> IO a
within io = timeout (20 * 1000000) io >>= maybe (expectationFailure "timed out" >> error "timed out") pure

-- ── a scripted end: the channel without the peer's layer A ───────────────────

-- | One secured channel, driven by hand.
data Hand = Hand {rCh :: Channel, rH :: ByteString, rBye :: IO (), rSock :: Socket}

connectTo :: Int -> IO Socket
connectTo port = do
  addr : _ <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just "127.0.0.1") (Just (show port))
  sock <- socket (addrFamily addr) Stream defaultProtocol
  connect sock (addrAddress addr)
  pure sock

rawDial :: ChannelKind -> Tls.TlsOpts -> Int -> IO (Either String Hand)
rawDial chan o port = do
  sock <- connectTo port
  case chan of
    ChanEcs -> do
      let st = socketStream sock
      hs <- initiatorHandshake releaseOps [suiteName] st
      case hs of
        Left e -> pure (Left e)
        Right (s, h) -> (\ch -> Right (Hand ch h (pure ()) sock)) <$> newChannel s st
    ChanPlain -> do
      let st = socketStream sock
      hs <- plainInitiator st
      case hs of
        Left e -> pure (Left e)
        Right h -> (\ch -> Right (Hand ch h (pure ()) sock)) <$> newClearChannel st
    ChanTls13 -> do
      r <- Tls.tlsClient o sock
      case r of
        Left e -> pure (Left e)
        Right (ctx, h) -> do
          ch <- newClearChannel =<< Tls.tlsStream ctx
          pure (Right (Hand ch h (Tls.tlsBye ctx) sock))

rawAccept :: ChannelKind -> Tls.TlsOpts -> Socket -> IO (Either String Hand)
rawAccept chan o ls = do
  (sock, _) <- accept ls
  case chan of
    ChanEcs -> do
      let st = socketStream sock
      hs <- responderHandshake releaseOps st
      case hs of
        Left e -> pure (Left e)
        Right (s, h) -> (\ch -> Right (Hand ch h (pure ()) sock)) <$> newChannel s st
    ChanPlain -> do
      let st = socketStream sock
      hs <- plainResponder st
      case hs of
        Left e -> pure (Left e)
        Right h -> (\ch -> Right (Hand ch h (pure ()) sock)) <$> newClearChannel st
    ChanTls13 -> do
      cred <- Tls.newServerCred
      r <- Tls.tlsServer o cred sock
      case r of
        Left e -> pure (Left e)
        Right (ctx, h) -> do
          ch <- newClearChannel =<< Tls.tlsStream ctx
          pure (Right (Hand ch h (Tls.tlsBye ctx) sock))

readEnv :: Channel -> IO (Maybe Envelope)
readEnv ch = do
  hdr <- readPlain ch True 4
  case hdr of
    PlainOk b -> do
      body <- readPlain ch False (parseFrameLength b)
      pure $ case body of
        PlainOk p -> either (const Nothing) Just (envelopeOfFrame p)
        _ -> Nothing
    _ -> pure Nothing

writeEnv :: Channel -> Envelope -> IO Bool
writeEnv ch = sendFrameBytes ch . frameOfEnvelope

-- | A scripted responder: secures the channel, sends @peer@'s first frame naming
-- @proofChan@, answers @authenticate@ through the peer's real dispatch, then hands
-- the channel to @andThen@.
scriptedResponder :: Peer -> ChannelKind -> ChannelKind -> Socket -> (Hand -> IO ()) -> IO ()
scriptedResponder p chan proofChan ls andThen = do
  r <- rawAccept chan Tls.defaultTlsOpts ls
  case r of
    Left _ -> pure ()
    Right raw -> do
      first <- responderFirstFrame p proofChan (rH raw)
      _ <- writeEnv (rCh raw) first
      mauth <- readEnv (rCh raw)
      case mauth of
        Nothing -> close (rSock raw)
        Just auth -> do
          conn <- newConn
          writeIORef (connBinding conn) (rH raw)
          writeIORef (connChannel conn) chan
          resp <- dispatch p conn auth
          -- §3a (spike): every response is signed and names its request
          mapM_ (\out -> signResponseEnv p (Just (entHash (envRoot auth))) out >>= writeEnv (rCh raw)) resp
          andThen raw

spec :: Spec
spec = describe "spike tls13: the binding and K-1" $ do
  describe "K-1 in process: channel in the session proof" $ do
    let remoteOfH h = Remote (peerLocal (hPeer h)) (idIdentityHash (hOwner h)) (idPeerEntity (hOwner h))
    mapM_
      ( \chan -> do
          it ("(K1-R " ++ show chan ++ ") the responder: a proof naming the other binding -> 401 authentication_failed; its own -> 200") $ do
            a <- newH False
            b <- newH False
            let run proofChan = do
                  env <- initiatorAuthenticate (hPeer a) proofChan testBinding (remoteOfH b) "ia"
                  conn <- newConn
                  writeIORef (connBinding conn) testBinding
                  writeIORef (connChannel conn) chan
                  answer <$> dispatch (hPeer b) conn env
            run (other chan) `shouldReturn` (401, Just "authentication_failed")
            fst <$> run chan `shouldReturn` 200
          it ("(K1-I " ++ show chan ++ ") the initiator: a responder proof naming the other binding fails §4.7's checks; its own passes") $ do
            h <- newH False
            wrong <- responderFirstFrame (hPeer h) (other chan) testBinding
            right <- responderFirstFrame (hPeer h) chan testBinding
            unit (verifyResponderFrame chan testBinding (Just (peerLocal (hPeer h))) wrong) `shouldSatisfy` isLeftWith "channel"
            unit (verifyResponderFrame chan testBinding (Just (peerLocal (hPeer h))) right) `shouldBe` Right ()
      )
      [ChanEcs, ChanTls13, ChanPlain]

  describe "K-1 live, both ends, both bindings" $
    mapM_
      ( \chan -> do
          it ("(K1-R-live " ++ show chan ++ ") a real responder answers a wrong-channel authenticate 401 authentication_failed") $ within $ do
            server <- peerOf (BS.replicate 32 0x31)
            client <- peerOf (BS.replicate 32 0x32)
            serve <- serveFor chan
            withListener server serve $ \port -> do
              Right raw <- rawDial chan Tls.defaultTlsOpts port
              Just first <- readEnv (rCh raw)
              remote <- either fail pure (verifyResponderFrame chan (rH raw) Nothing first)
              auth <- initiatorAuthenticate client (other chan) (rH raw) remote "ia"
              _ <- writeEnv (rCh raw) auth
              resp <- readEnv (rCh raw)
              close (rSock raw)
              answer resp `shouldBe` (401, Just "authentication_failed")
          it ("(K1-I-live " ++ show chan ++ ") a real initiator ends the session when the responder's proof names the other binding") $ within $ do
            server <- peerOf (BS.replicate 32 0x33)
            client <- peerOf (BS.replicate 32 0x34)
            bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) -> do
              _ <- forkIO (scriptedResponder server chan (other chan) ls (\raw -> close (rSock raw)))
              r <- dialSessionVia (bindFor chan) client "127.0.0.1" port (DialPeer (peerLocal server))
              unit r `shouldSatisfy` isLeftWith "channel"
      )
      [ChanEcs, ChanTls13, ChanPlain]

  describe "loopback: handshake, authenticate, one request, a clean close" $
    mapM_
      ( \chan -> it ("(L " ++ show chan ++ ") established on " ++ show chan ++ ", connect:renew 200, CLOSE both ways") $ within $ do
          server <- peerOf (BS.replicate 32 0x41)
          client <- peerOf (BS.replicate 32 0x42)
          serve <- serveFor chan
          withListener server serve $ \port -> do
            Right d <- dialSessionVia (bindFor chan) client "127.0.0.1" port (DialPeer (peerLocal server))
            readIORef (connChannel (dConn d)) `shouldReturn` chan
            readIORef (connEstablished (dConn d)) `shouldReturn` True
            (fst . answer <$> sendOver (dHandle d) (renew "r1")) `shouldReturn` 200
            closeSessionClean (dHandle d) `shouldReturn` True
      )
      [ChanEcs, ChanTls13, ChanPlain]

  describe "the dial address names the binding" $
    it "(N1) tls13://, ecs:// and bare host:port; an unknown scheme is refused" $ do
      let shape = fmap (\(b, h, p) -> (case b of BindEcs -> "ecs"; BindTls13 _ -> "tls13"; BindPlain -> "plain" :: String, h, p)) . parseDialAddress
      shape "tls13://127.0.0.1:7001" `shouldBe` Right ("tls13", "127.0.0.1", 7001)
      shape "ecs://h:1" `shouldBe` Right ("ecs", "h", 1)
      shape "localhost:9" `shouldBe` Right ("ecs", "localhost", 9)
      shape "tls13://[::1]:9" `shouldBe` Right ("tls13", "::1", 9)
      shape "plain://127.0.0.1:9" `shouldBe` Right ("plain", "127.0.0.1", 9)
      either (const True) (const False) (shape "quic://h:1") `shouldBe` True

  describe "group: X25519MLKEM768 only" $ do
    it "(G1) a client offering only X25519 gets no channel from a conforming listener" $ within $ do
      server <- peerOf (BS.replicate 32 0x51)
      client <- peerOf (BS.replicate 32 0x52)
      serve <- serveFor ChanTls13
      withListener server serve $ \port -> do
        r <- dialSessionVia (BindTls13 Tls.defaultTlsOpts {Tls.toGroups = [TLS.X25519]}) client "127.0.0.1" port (DialPeer (peerLocal server))
        either (const True) (const False) r `shouldBe` True
    it "(G2) a handshake that COMPLETED on X25519 is refused by each end's own group check" $ within $ do
      let classical = Tls.defaultTlsOpts {Tls.toGroups = [TLS.X25519]}
      (srv, cli) <- tlsPair classical classical
      srv `shouldSatisfy` isLeftWith "group"
      cli `shouldSatisfy` isLeftWith "group"

  describe "ALPN entity-core/1, required" $ do
    it "(A1) a client offering no ALPN: the server end refuses" $ within $ do
      (srv, _) <- tlsPair Tls.defaultTlsOpts Tls.defaultTlsOpts {Tls.toAlpn = Nothing}
      srv `shouldSatisfy` isLeftWith "ALPN"
    it "(A2) a server selecting no ALPN: the client end refuses" $ within $ do
      (_, cli) <- tlsPair Tls.defaultTlsOpts {Tls.toAlpn = Nothing} Tls.defaultTlsOpts
      cli `shouldSatisfy` isLeftWith "ALPN"
    it "(A3) a real initiator offering no ALPN gets no session" $ within $ do
      server <- peerOf (BS.replicate 32 0x53)
      client <- peerOf (BS.replicate 32 0x54)
      serve <- serveFor ChanTls13
      withListener server serve $ \port -> do
        r <- dialSessionVia (BindTls13 Tls.defaultTlsOpts {Tls.toAlpn = Nothing}) client "127.0.0.1" port (DialPeer (peerLocal server))
        either (const True) (const False) r `shouldBe` True

  describe "truncation is decided by CLOSE alone" $ do
    it "(T1) close_notify then a TCP drop, with no CLOSE: the outstanding request is connection_broken" $ within $ do
      outcome <$> outstandingThen (\raw -> rBye raw >> close (rSock raw)) `shouldReturn` "connection_broken"
    it "(T2) CLOSE then close_notify: the outstanding request was not admitted (a clean close, not a truncation)" $ within $ do
      outcome <$> outstandingThen (\raw -> sendCloseMsg (rCh raw) >> rBye raw >> close (rSock raw)) `shouldReturn` "not admitted"

-- | Both TLS ends in process, server options then client options; each end's
-- verdict.
tlsPair :: Tls.TlsOpts -> Tls.TlsOpts -> IO (Either String (), Either String ())
tlsPair so co =
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) -> do
    cred <- Tls.newServerCred
    srvV <- newEmptyMVar
    _ <- forkIO $ do
      (sock, _) <- accept ls
      r <- Tls.tlsServer so cred sock
      putMVar srvV (unit r)
      close sock
    sock <- connectTo port
    cli <- unit <$> Tls.tlsClient co sock
    close sock
    srv <- takeMVar srvV
    pure (srv, cli)

-- | A real @tls13@ initiator, established against a scripted responder that reads
-- one more request and then runs @end@ instead of answering it. The request's
-- outcome.
outstandingThen :: (Hand -> IO ()) -> IO OutboundResult
outstandingThen end = do
  server <- peerOf (BS.replicate 32 0x61)
  client <- peerOf (BS.replicate 32 0x62)
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) -> do
    _ <- forkIO (scriptedResponder server ChanTls13 ChanTls13 ls (\raw -> readEnv (rCh raw) >> end raw))
    Right d <- dialSessionVia (BindTls13 Tls.defaultTlsOpts) client "127.0.0.1" port (DialPeer (peerLocal server))
    sendOverWithin (dHandle d) (Just 10000) (renew "r-out")
