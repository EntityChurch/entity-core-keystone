{-# LANGUAGE OverloadedStrings #-}

-- | PROPOSAL-POST-0.8.3.42-A DRAFT 6 — the unit a binding reads whole, a refused
-- authenticate closed CLOSE-first, the drain's closed list of ends, (f) met at the
-- decision, and P7 (a CLOSE before the authenticate gets no byte). Built over the
-- DRAFT 5 build ('Draft5P4Spec'). Most of these are NOT observable on the wire
-- (the oracle's P4-b, P1-e, P7-a rows already pass): each is driven here.
--
--   K-02c-1/2 (count) §4.10(g) counts through the authenticate's last byte "and the
--           protection that follows it in the unit its binding reads whole, and
--           none of the bytes that unit carries after it" — under tls13 the RECORD;
--           a later message's len16 ‖ type, or a whole CLOSE, in that record is
--           given back.
--   O2      a refused authenticate: the coded refusal, THEN the responder's CLOSE,
--           then the drain (§4.2, §4.0 Close (2)) — even when the initiator's
--           CLOSE is already waiting behind the authenticate.
--   K-02c-3 the drain ends at (i) the initiator's CLOSE, promptly; (ii) the
--           transport's end; (iii) a message §4.0 ends a session on; (iv) the drain
--           deadline (30 s, not driven); (v) §4.10(e) dropping the session — a
--           draining refused session still counts toward (e).
--   O4      §4.10(f) is met at the decision: it does not end the drain.
--   P7-a    before establishment a CLOSE before any authenticate ends the session
--           with no byte, never a CLOSE in reply.
--   K-02d-1 keystone's reading of DRAFT 6 §4.2: the drain deadline runs FROM THE
--           DECISION and bounds, as one budget, the refusal's write, the CLOSE's
--           write and the drain (a short deadline and a stall after the decision,
--           through the test seams 'drainDeadlineRef' / 'afterDecisionHook').
--
-- PLANTS (each must redden a named example; each is the fix removed or the
-- held behaviour broken):
--   D6-1 count what the stream beneath holds ('readFirstFrame' without '- held')  → "(K-02c-2"
--   D6-2 CLOSE left to 'beginClose''s forked thread, the drain started at once     → "(O2"
--   D6-3 the drain reads on past the initiator's CLOSE                              → "(K-02c-3 i"
--   D6-4 the drain reads on past a malformed message                                → "(K-02c-3 iii"
--   D6-5 release the (e) ticket at the decision, before the drain                   → "(K-02c-3 v"
--   D6-6 run the drain inside the (f) timeout                                       → "(O4"
--   D6-7 answer a pre-establishment CLOSE with a CLOSE                              → "(P7-a"
module Draft6Spec (spec) where

import Control.Concurrent (forkIO, killThread, threadDelay, threadWaitRead)
import Control.Exception (bracket, bracket_)
import Control.Monad (replicateM, replicateM_)
import qualified Data.ByteString as BS
import Data.IORef
import Data.Maybe (isJust)
import Data.Word (Word8)
import Network.Socket
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Peer (ChannelKind (..), Peer, createPeer, drainDeadlineMs, preAuthMax, preEstablishmentBytes, registerPreAuth)
import EntityCore.SeedPolicy (SeedPolicy (..))
import qualified EntityCore.Session as S
import EntityCore.Session (initiatorHandshake, newChannel, newClearChannel, plainInitiator, releaseOps, suiteName)
import qualified EntityCore.Tls13 as Tls
import EntityCore.Transport (FrameRead (..), Serve (..), acceptLoopOn, afterDecisionHook, drainDeadlineRef, listenOn, readFirstFrame, socketStream)
import EntityCore.Wire (frameHeader)
import PipelinedAuthSpec (chanText, frameOf, statusOf)
import WireHarness

-- ── a session whose test side can write any transport message ───────────────

-- | What a row is handed: the peer, the session (initiator side, nothing
-- authenticated), and a writer of one raw transport message of any type and body
-- beneath the channel (sealed under @ecs@, @len16 ‖ type ‖ body@ in the clear).
data Sess6 = Sess6 {s6Peer :: Peer, s6Conn :: WConn, s6Raw :: Word8 -> BS.ByteString -> IO ()}

-- | A fresh peer serving @chan@ and a session dialed to it by hand. When
-- @readHello@ the responder's first frame is read off before the row runs.
withSess6 :: ChannelKind -> Bool -> (Sess6 -> IO a) -> IO a
withSess6 chan readHello act = do
  p <- createPeer (BS.replicate 32 0xC6) SeedPolicyStandard False
  serve <- case chan of
    ChanEcs -> pure ServeEcs
    ChanTls13 -> ServeTls13 Tls.defaultTlsOpts <$> Tls.newServerCred
    ChanPlain -> pure ServePlain
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) ->
    bracket (forkIO (acceptLoopOn serve p ls)) killThread $ \_ ->
      bracket (dialOn port) close $ \sock -> do
        r <- timeout 5000000 (secure sock)
        case r of
          Just (Right (w, raw)) -> do
            if readHello then () <$ readFrameW 5000000 w else pure ()
            act (Sess6 p w raw)
          _ -> fail "precondition: the binding's exchange failed"
  where
    dialOn port = do
      addr : _ <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just "127.0.0.1") (Just (show port))
      s <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
      connect s (addrAddress addr)
      pure s
    clear st ty body = S.stSend st (BS.pack [fromIntegral (l `div` 256), fromIntegral (l `mod` 256), ty] <> body)
      where
        l = 1 + BS.length body
    secure sock = case chan of
      ChanEcs -> do
        let st = socketStream sock
        hs <- initiatorHandshake releaseOps [suiteName] st
        case hs of
          Left e -> pure (Left e)
          Right (s, h) -> do
            ch <- newChannel s st
            -- ecs's seal refuses a type or body §4.0 calls malformed, so such a
            -- message is written as one that fails the protection (a bad tag):
            -- another message §4.0 ends a session on
            let raw ty body = S.sessSeal s ty body >>= maybe (S.stSend st (BS.pack [0, 19] <> BS.replicate 19 0xAA)) (S.stSend st)
            pure (Right (mkWConn sock ch h, raw))
      ChanPlain -> do
        let st = socketStream sock
        hs <- plainInitiator st
        case hs of
          Left e -> pure (Left e)
          Right h -> do
            ch <- newClearChannel st
            pure (Right (mkWConn sock ch h, clear st))
      ChanTls13 -> do
        r <- Tls.tlsClient Tls.defaultTlsOpts sock
        case r of
          Left e -> pure (Left e)
          Right (ctx, h) -> do
            st <- Tls.tlsStream ctx
            ch <- newClearChannel st
            pure (Right (mkWConn sock ch h, clear st))

-- | Whether the socket beneath turns readable (a byte, the end, a reset) within
-- @us@. ('readFrameW''s own timeout is swallowed as 'GotEof' by the streams, see
-- 'Draft5P4Spec.readableWithin'.)
readableWithin :: Int -> WConn -> IO Bool
readableWithin us w = withFdSocket (wSock w) $ \fd -> isJust <$> timeout us (threadWaitRead (fromIntegral fd))

-- | What arrives next: 'GotTimeout' if the socket stays quiet for @us@.
nextAfterQuiet :: Int -> WConn -> IO Got
nextAfterQuiet us w = do
  r <- readableWithin us w
  if r then readFrameW 2000000 w else pure GotTimeout

-- | A proof over ANOTHER session's binding: refused, 401 (§4.6 step 1).
badAuth :: ChannelKind -> BS.ByteString
badAuth chan = frameOf (authFrameOn (chanText chan) helloIdentity (BS.replicate 32 0x01) "a-bad" [])

-- | Send a refused authenticate, read the refusal and what follows it.
refuse :: ChannelKind -> Sess6 -> IO (Maybe (Int, String), String)
refuse chan s = do
  _ <- sendFrameRaw (s6Conn s) (badAuth chan)
  a <- readFrameW 5000000 (s6Conn s)
  b <- readFrameW 5000000 (s6Conn s)
  pure (fmap (fmap show) (statusOf a), show b)

-- | Run @act@ with the drain deadline at @ms@ and a stall of @us@ after the
-- responder's decision on the first authenticate (the test seams), restored after.
withDecisionStall :: Int -> Int -> IO a -> IO a
withDecisionStall ms us =
  bracket_
    (writeIORef drainDeadlineRef ms >> writeIORef afterDecisionHook (threadDelay us))
    (writeIORef drainDeadlineRef drainDeadlineMs >> writeIORef afterDecisionHook (pure ()))

refused :: (Maybe (Int, String), String)
refused = (Just (401, "\"authentication_failed\""), "GotClose")

-- ── in-memory tls13 record stream (as 'Draft5P4Spec.recordStream') ──────────

clearMsg :: Word8 -> BS.ByteString -> BS.ByteString
clearMsg ty body = let l = 1 + BS.length body in BS.pack [fromIntegral (l `div` 256), fromIntegral (l `mod` 256), ty] <> body

chunksOf :: Int -> BS.ByteString -> [BS.ByteString]
chunksOf k bs
  | BS.null bs = []
  | otherwise = let (a, b) = BS.splitAt k bs in a : chunksOf k b

-- | @pt@ in 16 KiB records, each received whole and counted against @budget@ with
-- its 22 bytes of record overhead, as 'Tls.tlsServerCounted' counts at the socket.
recordStream :: IORef Int -> BS.ByteString -> IO S.Stream
recordStream budget pt = do
  rest <- newIORef (chunksOf 16384 pt)
  buf <- newIORef BS.empty
  let pull = do
        rs <- readIORef rest
        case rs of
          [] -> pure False
          r : more -> do
            writeIORef rest more
            modifyIORef' budget (subtract (BS.length r + 22))
            modifyIORef' buf (<> r)
            pure True
      takeN n = do
        b <- readIORef buf
        let (a, r) = BS.splitAt n b
        writeIORef buf r
        pure (Just a)
      rcv n = do
        b <- readIORef buf
        if BS.length b >= n then takeN n else pull >>= \ok -> if ok then rcv n else pure Nothing
      some n = do
        b <- readIORef buf
        if not (BS.null b) then takeN n else pull >>= \ok -> if ok then some n else pure Nothing
  pure (S.Stream rcv (const (pure ())) (BS.length <$> readIORef buf) (Just some))

-- | A @payload@-byte first frame alone in its clear DATA message, and @later@ (one
-- or more whole transport messages) behind it in the same record. The length the
-- first frame was read at, or 'Nothing' if (g) ended the session.
firstThenLater :: Int -> BS.ByteString -> IO (Maybe Int)
firstThenLater payload later = do
  budget <- newIORef preEstablishmentBytes
  st <- recordStream budget (clearMsg S.msgData (frameHeader payload <> BS.replicate payload 0x61) <> later)
  ch <- newClearChannel st
  fr <- readFirstFrame ch budget
  pure (case fr of FrOk p -> Just (BS.length p); _ -> Nothing)

spec :: Spec
spec = describe "PROPOSAL-POST-0.8.3.42-A DRAFT 6: the unit read whole, CLOSE-first, the drain's ends, (f) at the decision, P7" $ do
  -- message 1 = 3 + 4 + P bytes; behind it in the 4th record a 33-byte DATA message
  -- (or a 3-byte CLOSE). Four records' overhead = 88. Through the record carrying
  -- the authenticate's end, less what follows it: 3 + 4 + P + 88 = P + 95.
  -- P = 65,441 counts 65,536 (answered); with the later message's 3-byte len16 ‖
  -- type counted it would be 65,539 (past (g)).
  describe "K-02c-1/K-02c-2 (count): tls13 — the record counts; what it carries after the authenticate is given back" $ do
    it "(K-02c-2 tls13) a later message's len16 ‖ type in the carrying record is not counted: P+95 = 65,536 -> read" $
      firstThenLater 65441 (clearMsg S.msgData (BS.replicate 30 0x62)) >>= (`shouldBe` Just 65441)
    it "(K-02c-2 tls13) a whole CLOSE in the carrying record is not counted -> read" $
      firstThenLater 65441 (clearMsg S.msgClose BS.empty) >>= (`shouldBe` Just 65441)
    it "(K-02c-2 tls13 control) one byte more of the authenticate's own message: 65,537 -> no frame" $
      firstThenLater 65442 (clearMsg S.msgData (BS.replicate 30 0x62)) >>= (`shouldBe` Nothing)

  mapM_ perBinding [ChanEcs, ChanTls13, ChanPlain]

  -- (f) is 10 s from accept ('authDeadlineMs'); on ecs only, to bound the suite
  describe "O4: §4.10(f) is met at the decision" $
    it "(O4 ecs) a refused session still draining 12 s after accept is not ended by (f); the initiator's CLOSE then ends it" $ do
      got <- withSess6 ChanEcs True $ \s -> do
        r <- refuse ChanEcs s
        _ <- S.sendFrameBytes (wChan (s6Conn s)) (BS.replicate 1000 0)
        still <- nextAfterQuiet 12000000 (s6Conn s)
        S.sendCloseMsg (wChan (s6Conn s))
        end <- nextAfterQuiet 3000000 (s6Conn s)
        pure (r, show still, show end)
      got `shouldBe` (refused, "GotTimeout", "GotEof")
  where
    perBinding chan = describe (show chan) $ do
      it "(O2) a refused authenticate with the initiator's CLOSE already behind it: the refusal, THEN the responder's CLOSE, then the end (x20)" $ do
        outs <- replicateM 20 $ withSess6 chan True $ \s -> do
          _ <- sendFrameRaw (s6Conn s) (badAuth chan)
          S.sendCloseMsg (wChan (s6Conn s))
          a <- readFrameW 5000000 (s6Conn s)
          b <- readFrameW 5000000 (s6Conn s)
          c <- nextAfterQuiet 3000000 (s6Conn s)
          pure (fmap fst (statusOf a), show b, show c)
        filter (/= (Just 401, "GotClose", "GotEof")) outs `shouldBe` []

      it "(K-02c-3 i) the drain ends AT the initiator's CLOSE: the transport ends within 2 s, not at the 30 s drain deadline" $ do
        got <- withSess6 chan True $ \s -> do
          r <- refuse chan s
          _ <- S.sendFrameBytes (wChan (s6Conn s)) (BS.replicate 5000 0)
          S.sendCloseMsg (wChan (s6Conn s))
          end <- nextAfterQuiet 2000000 (s6Conn s)
          pure (r, show end)
        got `shouldBe` (refused, "GotEof")

      it "(K-02c-3 ii) the drain ends at the transport's end" $ do
        got <- withSess6 chan True $ \s -> do
          r <- refuse chan s
          shutdown (wSock (s6Conn s)) ShutdownSend
          end <- nextAfterQuiet 2000000 (s6Conn s)
          pure (r, show end)
        got `shouldBe` (refused, "GotEof")

      it "(K-02c-3 iii) the drain ends at a message §4.0 ends a session on (an unknown type, a CLOSE with a body; ecs: a failed tag)" $ do
        got <- mapM (\(ty, body) -> withSess6 chan True $ \s -> do
                        r <- refuse chan s
                        s6Raw s ty body
                        end <- nextAfterQuiet 2000000 (s6Conn s)
                        pure (r, show end))
                 [(0x7f, "x"), (S.msgClose, "x")]
        got `shouldBe` replicate 2 (refused, "GotEof")

      it "(K-02c-3 v) a draining refused session still counts toward §4.10(e): filling (e) drops it" $ do
        got <- withSess6 chan True $ \s -> do
          r <- refuse chan s
          still <- nextAfterQuiet 300000 (s6Conn s)
          replicateM_ preAuthMax (registerPreAuth (s6Peer s) (pure ()))
          end <- readableWithin 2000000 (s6Conn s)
          pure (r, show still, end)
        got `shouldBe` (refused, "GotTimeout", True)

      it "(P7-a) after the responder's first frame, a CLOSE and nothing else: the transport ends with no byte, never a CLOSE" $ do
        got <- withSess6 chan True $ \s -> do
          S.sendCloseMsg (wChan (s6Conn s))
          nextAfterQuiet 3000000 (s6Conn s)
        show got `shouldBe` "GotEof"

      it "(P7-a') a CLOSE sent before the responder's first frame is read: the hello (sent unasked), then no byte, never a CLOSE" $ do
        got <- withSess6 chan False $ \s -> do
          S.sendCloseMsg (wChan (s6Conn s))
          a <- readFrameW 5000000 (s6Conn s)
          b <- nextAfterQuiet 3000000 (s6Conn s)
          pure (isEnv a, show b)
        got `shouldBe` (True, "GotEof")

      -- K-02d-1: one deadline from the decision covers the refusal's write, the
      -- CLOSE's write and the drain. BEFORE (until 2026-12-02) it started when the
      -- drain began, so the two writes were under no deadline: (a) waited out the
      -- whole stall and then answered; (b) drained a full deadline after the CLOSE.
      it "(K-02d-1 a) the drain deadline runs from the decision: a write stalled past it ends the session at it, with no byte" $ do
        got <- withDecisionStall 1000 3000000 $ withSess6 chan True $ \s -> do
          _ <- sendFrameRaw (s6Conn s) (badAuth chan)
          nextAfterQuiet 2000000 (s6Conn s)
        show got `shouldBe` "GotEof"

      it "(K-02d-1 b) the writes and the drain share the one deadline: a 1 s stall under 1.5 s leaves the drain 0.5 s, not 1.5 s" $ do
        got <- withDecisionStall 1500 1000000 $ withSess6 chan True $ \s -> do
          r <- refuse chan s
          end <- nextAfterQuiet 1000000 (s6Conn s)
          pure (r, show end)
        got `shouldBe` (refused, "GotEof")
      where
        isEnv g = case g of GotEnv _ -> True; _ -> False
