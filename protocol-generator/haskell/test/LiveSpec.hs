{-# LANGUAGE OverloadedStrings #-}

-- | R-j and R-h of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13, driven over LIVE loopback
-- sockets against the real transport — what they constrain (when a connection may
-- close; which timer a request waits on) does not exist in-process.
--
-- R-j (§4.11, 0.8.2.29; fn ¹⁴(d)) — where the close is a choice it is BOUNDED by
-- what is in flight: an oversize frame arriving while an admitted request is in
-- flight gets its 413, the declared length is discarded, and the connection keeps
-- serving. Idle, the close stays (coordinator's option (b)). Truncated still closes.
--
-- R-h (GUIDE-CONFORMANCE §7a.1b, core §6.11(c); fn ¹⁴(b)) — @deadline_ms@ on
-- dispatch-outbound is a PER-REQUEST timer at the request layer: expiry is @503
-- recv_timeout@, two staggered deadlines on ONE connection resolve independently,
-- the pending entry is removed, and 0 / non-uint / above-ceiling are @400
-- invalid_params@, never clamped.
--
-- EVERY CALL THAT COULD HANG IS BOUNDED, PRECONDITIONS INCLUDED (the go vanguard's
-- lesson: an unbounded precondition turns a plant into a binary-wide timeout
-- instead of a named failure). Each row names its PLANT.
module LiveSpec (spec) where

import Control.Concurrent (forkIO, killThread, threadDelay)
import Control.Concurrent.MVar
import Control.Exception (IOException, bracket, try)
import qualified Data.ByteString as BS
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word64)
import GHC.Clock (getMonotonicTime)
import Network.Socket
import Network.Socket.ByteString (recv, sendAll)
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (OutboundResult (..), Peer (..), createPeer, newConn)
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Transport (acceptLoop, listenOn, pendingCount, runWithConn, sendOverWithin)
import EntityCore.Wire (envelopeOfFrame, frameHeader, frameOfEnvelope, makeExecute, makeResponse, maxFrame, parseFrameLength)
import PeerHarness (H (..), capFor, grantOf)
import WireHarness (wireHandshakeAs)

-- ── bounded socket helpers ────────────────────────────────────────────────────

bound :: Int
bound = 5000000 -- 5 s: every wait in this module is under it

data Got = GotEnv Envelope | GotEof | GotTimeout | GotGarbage
  deriving (Show)

recvExact :: Socket -> Int -> IO (Maybe BS.ByteString)
recvExact sock n = go BS.empty
  where
    go acc
      | BS.length acc >= n = pure (Just acc)
      | otherwise = do
          -- IOException ONLY: catching SomeException would swallow the 'timeout'
          -- exception and report a stalled read as EOF (it did, and a plant survived).
          r <- try (recv sock (n - BS.length acc)) :: IO (Either IOException BS.ByteString)
          case r of
            Right chunk | not (BS.null chunk) -> go (acc <> chunk)
            _ -> pure Nothing

-- | Read one frame within @us@ microseconds.
readFrameT :: Int -> Socket -> IO Got
readFrameT us sock = do
  r <- timeout us $ do
    mh <- recvExact sock 4
    case mh of
      Nothing -> pure GotEof
      Just hdr -> do
        mb <- recvExact sock (parseFrameLength hdr)
        pure $ case mb of
          Nothing -> GotEof
          Just body -> either (const GotGarbage) GotEnv (envelopeOfFrame body)
  pure (fromMaybe GotTimeout r)

sendEnv :: Socket -> Envelope -> IO ()
sendEnv sock env = sendAll sock (frameOfEnvelope env)

-- | Send that reports failure instead of throwing (a closed peer is an outcome).
sendRaw :: Socket -> BS.ByteString -> IO Bool
sendRaw sock bs = do
  r <- timeout bound (try (sendAll sock bs) :: IO (Either IOException ()))
  pure (maybe False (either (const False) (const True)) r)

statusCode :: Envelope -> (Text, Int, Maybe Text)
statusCode env =
  let root = envRoot env
      res = field root "result" >>= either (const Nothing) Just . entityOfCbor
   in ( fromMaybe "" (textField root "request_id")
      , maybe (-1) fromIntegral (uintField root "status")
      , res >>= (`textField` "code")
      )

-- ── a live peer and a raw client ─────────────────────────────────────────────

ident :: Int -> Identity
ident b = either error id (identityOfSeed (BS.replicate 32 (fromIntegral b)))

dial :: Int -> IO Socket
dial port = do
  addr : _ <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just "127.0.0.1") (Just (show port))
  s <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
  connect s (addrAddress addr)
  pure s

-- | A --validate peer listening on loopback, a raw client socket to it, and an
-- 'H' (for minting caller capabilities the peer will honour).
--
-- The socket is ESTABLISHED first — a real hello + authenticate as the harness
-- client. Until Q-R R8 (2026-10-03) these rows sent their signed EXECUTEs on a
-- never-handshaken connection and asserted them SERVED, which is the defect R8
-- fixes (§4.2's third pre-authorization rule: 401 authentication_failed); the rows
-- are about §4.11 / §7a.1b, not about the handshake, so they are re-pointed at an
-- established connection rather than inverted.
withLive :: (H -> Socket -> IO a) -> IO a
withLive act = do
  p <- createPeer (BS.replicate 32 0x61) SeedPolicyStandard True
  c <- newConn
  let h = H p c (ident 0x61) (ident 0x62) c
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) ->
    bracket (forkIO (acceptLoop p ls)) killThread $ \_ ->
      bracket (dial port) close $ \sock -> do
        hs <- wireHandshakeAs (hClient h) sock
        if hs then pure () else expectationFailure "precondition: the handshake was refused"
        act h sock

-- | A signed, capability-carrying EXECUTE from the harness client.
execEnv :: H -> Text -> Text -> Text -> Entity -> Envelope
execEnv h rid rel op params =
  let cl = hClient h
      (cap, capSig) = capFor h [grantOf ["*"] ["*"] ["*", "/*/*"]]
      exec = makeExecute rid ("/" <> peerLocal (hPeer h) <> "/" <> rel) op params Nothing (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
   in Envelope
        exec
        [ (idIdentityHash cl, idPeerEntity cl)
        , (entHash execSig, execSig)
        , (entHash cap, cap)
        , (entHash capSig, capSig)
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]

-- | dispatch-outbound reentering THIS connection at system/validate/echo.
outboundParams :: [(Value, Value)] -> Entity
outboundParams extra =
  makeEntity
    "primitive/any"
    ( VMap
        ( [ (VText "target", VText "system/validate/echo")
          , (VText "operation", VText "echo")
          , (VText "value", VMap [(VText "ping", VUInt 1)])
          ]
            ++ extra
        )
    )

-- | The §7a.2a reentry credential, minted by the CLIENT — the connection's
-- authenticated remote — to the peer: "you may dispatch back to me". Since Q-R R8
-- (2026-10-03) these rows run on an ESTABLISHED connection, so the §6.11 seam's
-- destination is the client's peer-id, a FOREIGN target, and Dimension 4 is decided
-- by this credential's relaxation (§1.4 PD-2). Before, the connection had never
-- authenticated anyone, the destination fell back to the LOCAL peer, and the
-- handler grant's default @peers@ passed vacuously.
reentryCred :: H -> [(Value, Value)]
reentryCred h =
  let cl = hClient h
      sc xs = VMap [(VText "include", VArray (map VText xs))]
      g = VMap [(VText "handlers", sc ["*"]), (VText "resources", sc ["*", "/*/*"]), (VText "operations", sc ["*"]), (VText "peers", sc ["*"])]
      cap =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash cl))
              , (VText "grantee", VBytes (idIdentityHash (hOwner h)))
              , (VText "grants", VArray [g])
              , (VText "created_at", VUInt 1)
              ]
          )
   in [ (VText "reentry_capability", entityToCbor cap)
      , (VText "reentry_granter", entityToCbor (idPeerEntity cl))
      , (VText "reentry_cap_signature", entityToCbor (signEntity cl cap))
      ]

-- | Admit a dispatch-outbound and read the reentry EXECUTE it originates back at
-- us — the request is then held IN FLIGHT until we answer. Answers its request_id.
admitHeld :: H -> Socket -> Text -> [(Value, Value)] -> IO Text
admitHeld h sock rid extra = do
  sendEnv sock (execEnv h rid "system/validate/dispatch-outbound" "dispatch" (outboundParams (reentryCred h ++ extra)))
  g <- readFrameT bound sock
  case g of
    GotEnv env | entType (envRoot env) == "system/protocol/execute" ->
      pure (fromMaybe "" (textField (envRoot env) "request_id"))
    other -> expectationFailure ("precondition: expected the reentry EXECUTE, got " ++ show other) >> pure ""

answer :: Socket -> Text -> IO ()
answer sock rid =
  sendEnv sock (Envelope (makeResponse rid 200 (makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)]))) [])

oversizeHeader :: BS.ByteString
oversizeHeader = frameHeader (maxFrame + 1)

expectRefusal :: Socket -> Int -> Text -> IO ()
expectRefusal sock st code = do
  g <- readFrameT bound sock
  case g of
    GotEnv env -> let (_, s, c) = statusCode env in (s, c) `shouldBe` (st, Just code)
    other -> expectationFailure ("expected a " ++ show st ++ " coded frame, got " ++ show other)

expectEof :: Socket -> IO ()
expectEof sock = do
  g <- readFrameT 3000000 sock
  case g of
    GotEof -> pure ()
    other -> expectationFailure ("expected the connection to close, got " ++ show other)

-- ── R-h transport rows: a runWithConn connection whose remote is a raw socket ──

-- | A peer's connection seam (@runWithConn@) dialled to a raw test-side socket.
withSeam :: (Socket -> (Maybe Word64 -> Envelope -> IO OutboundResult) -> IO Int -> IO a) -> IO a
withSeam act = do
  p <- createPeer (BS.replicate 32 0x71) SeedPolicyStandard False
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) -> do
    accepted <- newEmptyMVar
    _ <- forkIO (accept ls >>= putMVar accepted . fst)
    csock <- dial port
    mremote <- timeout bound (takeMVar accepted)
    case mremote of
      Nothing -> expectationFailure "precondition: accept timed out" >> fail "accept"
      Just remote ->
        bracket (pure remote) close $ \_ -> do
          (_, hdl) <- runWithConn p csock
          act remote (sendOverWithin hdl) (pendingCount hdl)

reqTo :: Text -> Envelope
reqTo rid =
  Envelope (makeExecute rid "system/validate/echo" "echo" (makeEntity "primitive/any" (VMap [])) Nothing (BS.replicate 33 0) Nothing) []

isTimedOut, isReply, isBroken :: OutboundResult -> Bool
isTimedOut OutTimedOut = True
isTimedOut _ = False
isBroken OutBroken = True
isBroken _ = False
isReply (OutReply _) = True
isReply _ = False

spec :: Spec
spec = do
  describe "R-j: §4.11 — the oversize close is BOUNDED by what is in flight (option (b))" $ do
    -- PLANT J1: restore the unconditional close after the 413.
    it "(1) oversize while a request is IN FLIGHT -> 413, the stream resyncs, and the held request is still answered" $
      withLive $ \h sock -> do
        out <- admitHeld h sock "held" []
        _ <- sendRaw sock oversizeHeader
        expectRefusal sock 413 "payload_too_large"
        sent <- sendRaw sock (BS.replicate (maxFrame + 1) 0)
        sent `shouldBe` True
        answer sock out
        g <- readFrameT bound sock
        case g of
          GotEnv env -> let (rid, st, _) = statusCode env in (rid, st) `shouldBe` ("held", 200)
          other -> expectationFailure ("the in-flight request lost its response: " ++ show other)

    -- PLANT J2: always drain (never close). PLANT J3: never decrement the count.
    it "(2) antecedent: oversize on an IDLE connection (a request already answered) -> 413, then close" $
      withLive $ \h sock -> do
        sendEnv sock (execEnv h "e1" "system/validate/echo" "echo" (makeEntity "primitive/any" (VMap [])))
        g <- readFrameT bound sock
        case g of
          GotEnv env -> let (_, st, _) = statusCode env in st `shouldBe` 200
          other -> expectationFailure ("precondition: echo answered " ++ show other)
        threadDelay 100000 -- the count is released just after the response write
        _ <- sendRaw sock oversizeHeader
        expectRefusal sock 413 "payload_too_large"
        expectEof sock

    it "(3) the TRUNCATED arm still closes, even with a request in flight -> 400 invalid_request, then close" $
      withLive $ \h sock -> do
        _ <- admitHeld h sock "held" []
        _ <- sendRaw sock (frameHeader 100 <> BS.replicate 10 0)
        shutdown sock ShutdownSend
        expectRefusal sock 400 "invalid_request"
        expectEof sock

  describe "R-h: deadline_ms is a PER-REQUEST timer at the request layer (§7a.1b, §6.11(c))" $ do
    -- PLANT H1: ignore the deadline in outboundWithin (wait for reply/close only).
    -- PLANT H2: do not remove the pending entry on expiry.
    it "(T1) a call at D to a remote that never answers times out NEAR D, and its pending entry is gone" $
      withSeam $ \_remote send pendingN -> do
        t0 <- getMonotonicTime
        r <- timeout bound (send (Just 300) (reqTo "never"))
        t1 <- getMonotonicTime
        fmap isTimedOut r `shouldBe` Just True
        (t1 - t0 >= 0.25 && t1 - t0 < 3) `shouldBe` True
        pendingN `shouldReturn` 0

    -- X-10 (post-0.8.3.24 rev 1): a reentry connection that closes before the reply is
    -- OutBroken (dispatch-outbound answers 503 connection_broken, §6.12), not the
    -- seam-absent OutUnavailable (503 service_unavailable). PLANT X10p: fold the two.
    it "(X10) a call whose remote closes before answering -> OutBroken, and its pending entry is gone" $
      withSeam $ \remote send pendingN -> do
        _ <- forkIO (threadDelay 100000 >> close remote)
        r <- timeout bound (send Nothing (reqTo "closed"))
        fmap isBroken r `shouldBe` Just True
        pendingN `shouldReturn` 0

    -- PLANT H3: one CONNECTION-WIDE timer (the first deadline registered governs
    -- every request on the connection).
    it "(T2) two staggered deadlines on ONE connection resolve independently: first expires, second answered" $
      withSeam $ \remote send _ -> do
        ra <- newEmptyMVar
        rb <- newEmptyMVar
        _ <- forkIO (send (Just 300) (reqTo "a") >>= putMVar ra)
        threadDelay 50000
        _ <- forkIO (send (Just 2500) (reqTo "b") >>= putMVar rb)
        -- the remote reads both requests, then answers ONLY b, between the deadlines
        f1 <- readFrameT bound remote
        f2 <- readFrameT bound remote
        case (f1, f2) of
          (GotEnv _, GotEnv _) -> pure ()
          other -> expectationFailure ("precondition: remote got " ++ show other)
        a <- timeout bound (takeMVar ra)
        fmap isTimedOut a `shouldBe` Just True
        threadDelay 300000
        answer remote "b"
        b <- timeout bound (takeMVar rb)
        fmap isReply b `shouldBe` Just True

    -- PLANT H4: ignore deadline_ms in the handler. PLANT H5: report expiry as
    -- the seam-unavailable code (service_unavailable since X-10; was no_outbound_seam).
    it "(H) dispatch-outbound with deadline_ms to a caller that never answers -> 503 recv_timeout near D" $
      withLive $ \h sock -> do
        t0 <- getMonotonicTime
        _ <- admitHeld h sock "dl" [(VText "deadline_ms", VUInt 300)]
        g <- readFrameT bound sock
        t1 <- getMonotonicTime
        case g of
          GotEnv env -> let (rid, st, code) = statusCode env in (rid, st, code) `shouldBe` ("dl", 503, Just "recv_timeout")
          other -> expectationFailure ("expected 503 recv_timeout, got " ++ show other)
        (t1 - t0 >= 0.25 && t1 - t0 < 4) `shouldBe` True

    let refusedWith extra = withLive $ \h sock -> do
          sendEnv sock (execEnv h "v" "system/validate/dispatch-outbound" "dispatch" (outboundParams (reentryCred h ++ extra)))
          g <- readFrameT bound sock
          case g of
            GotEnv env | entType (envRoot env) == "system/protocol/execute/response" ->
              let (_, st, code) = statusCode env in pure (st, code)
            GotEnv env -> pure (-2, textField (envRoot env) "request_id")
            other -> expectationFailure (show other) >> pure (-1, Nothing)

    it "(V0) deadline_ms = 0 -> 400 invalid_params" $
      refusedWith [(VText "deadline_ms", VUInt 0)] `shouldReturn` (400, Just "invalid_params")

    it "(V1) a non-integer deadline_ms -> 400 invalid_params" $
      refusedWith [(VText "deadline_ms", VText "300")] `shouldReturn` (400, Just "invalid_params")

    -- PLANT H6: clamp to the ceiling instead of refusing. (The clamped call would
    -- leave the peer and wait for a reentry reply, so it reads as a reentry
    -- EXECUTE here, never as 400.)
    it "(V2) deadline_ms above the 600000 ms ceiling -> 400 invalid_params, never clamped" $
      refusedWith [(VText "deadline_ms", VUInt 600001)] `shouldReturn` (400, Just "invalid_params")

    it "(V3) antecedent: deadline_ms AT the ceiling is honoured — the call leaves the peer and its reply is relayed" $
      withLive $ \h sock -> do
        out <- admitHeld h sock "at" [(VText "deadline_ms", VUInt 600000)]
        answer sock out
        g <- readFrameT bound sock
        case g of
          GotEnv env -> let (rid, st, _) = statusCode env in (rid, st) `shouldBe` ("at", 200)
          other -> expectationFailure ("expected the relayed 200, got " ++ show other)
