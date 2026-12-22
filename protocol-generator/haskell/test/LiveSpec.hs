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
import Control.Exception (bracket)
import qualified Data.ByteString as BS
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Word (Word64)
import GHC.Clock (getMonotonicTime)
import Network.Socket
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (ChannelKind (..), DialTarget (..), OutboundResult (..), Peer (..), createPeer, newConn, responderFirstFrame, responseMalformed, signResponseEnv, withFields)
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Session (newChannel, releaseOps, responderHandshake)
import EntityCore.Transport (Dialed (..), acceptLoop, dialSession, listenOn, pendingCount, sendOverWithin, socketStream)
import EntityCore.Wire (frameHeader, frameOfEnvelope, makeExecute, makeResponse, maxFrame)
import PeerHarness (H (..), capFor, grantOf)
import WireHarness (Got (..), WConn, closeW, dialSessionRaw, mkWConn, readFrameW, registerTestPeer, sendCloseW, sendFrameRaw, wireHandshakeAs)

-- ── bounded session helpers ───────────────────────────────────────────────────

bound :: Int
bound = 5000000 -- 5 s: every wait in this module is under it

-- | Read one frame within @us@ microseconds.
readFrameT :: Int -> WConn -> IO Got
readFrameT = readFrameW

sendEnv :: WConn -> Envelope -> IO ()
sendEnv w env = () <$ sendFrameRaw w (frameOfEnvelope env)

-- | Send raw frame-stream bytes; reports failure instead of throwing.
sendRaw :: WConn -> BS.ByteString -> IO Bool
sendRaw w bs = fromMaybe False <$> timeout bound (sendFrameRaw w bs)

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

-- | A --validate peer listening on loopback, a client SESSION to it (§4.0), and an
-- 'H' (for minting caller capabilities the peer will honour). The session is
-- ESTABLISHED first — an authenticate as the harness client.
withLive :: (H -> WConn -> IO a) -> IO a
withLive act = do
  p <- createPeer (BS.replicate 32 0x61) SeedPolicyStandard True
  registerTestPeer p
  c <- newConn
  let h = H p c (ident 0x61) (ident 0x62) c
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) ->
    bracket (forkIO (acceptLoop p ls)) killThread $ \_ ->
      bracket (dialSessionRaw port) closeW $ \w -> do
        hs <- wireHandshakeAs (hClient h) w
        if hs then pure () else expectationFailure "precondition: the handshake was refused"
        act h w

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

-- | dispatch-outbound aimed at @target@ (any §1.4 spelling).
outboundTo :: Text -> [(Value, Value)] -> Entity
outboundTo target extra =
  makeEntity
    "primitive/any"
    ( VMap
        ( [ (VText "target", VText target)
          , (VText "operation", VText "echo")
          , (VText "value", VMap [(VText "ping", VUInt 1)])
          ]
            ++ extra
        )
    )

-- | 'reentryCred' minted by @granter@ (the peer the dispatch is aimed at) to the peer.
reentryCredBy :: Identity -> H -> [(Value, Value)]
reentryCredBy cl h =
  let sc xs = VMap [(VText "include", VArray (map VText xs))]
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
admitHeld :: H -> WConn -> Text -> [(Value, Value)] -> IO (Maybe Envelope)
admitHeld h sock rid extra = do
  sendEnv sock (execEnv h rid "system/validate/dispatch-outbound" "dispatch" (outboundParams (reentryCred h ++ extra)))
  g <- readFrameT bound sock
  case g of
    GotEnv env | entType (envRoot env) == "system/protocol/execute" -> pure (Just env)
    other -> expectationFailure ("precondition: expected the reentry EXECUTE, got " ++ show other) >> pure Nothing

-- | Answer the peer's request @req@ as @who@: §3a (spike) — the response names
-- its request and carries @who@'s signature, or the peer discards it.
answer :: Identity -> WConn -> Maybe Envelope -> IO ()
answer who sock mreq = case mreq of
  Nothing -> pure ()
  Just req ->
    let rid = fromMaybe "" (textField (envRoot req) "request_id")
        root = withFields (makeResponse rid 200 (makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)]))) [(VText "request", VBytes (envelopeName req))]
        sgn = signEntity who root
     in sendEnv sock (Envelope root [(entHash sgn, sgn)])

oversizeHeader :: BS.ByteString
oversizeHeader = frameHeader (maxFrame + 1)

expectRefusal :: WConn -> Int -> Text -> IO ()
expectRefusal sock st code = do
  g <- readFrameT bound sock
  case g of
    GotEnv env -> let (_, s, c) = statusCode env in (s, c) `shouldBe` (st, Just code)
    other -> expectationFailure ("expected a " ++ show st ++ " coded frame, got " ++ show other)

-- (expectEof, the idle-close row's helper, went with that row on 2026-12-09.)

-- ── R-h transport rows: a dialled session whose remote the test drives ─────────

-- | A peer's session seam: the peer DIALS (§4.1, the initiator) a test-side
-- responder that completes the key exchange, sends a genuine first frame and
-- accepts the authenticate, then is driven frame by frame by the row.
withSeam :: (WConn -> (Maybe Word64 -> Envelope -> IO OutboundResult) -> IO Int -> IO a) -> IO a
withSeam act = do
  p <- createPeer (BS.replicate 32 0x71) SeedPolicyStandard False
  remotePeer <- createPeer (BS.replicate 32 0x72) SeedPolicyStandard False
  registerTestPeer p >> registerTestPeer remotePeer
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) -> do
    accepted <- newEmptyMVar
    _ <- forkIO $ do
      (sock, _) <- accept ls
      let st = socketStream sock
      Right (sess, h) <- responderHandshake releaseOps st
      ch <- newChannel sess st
      let w = mkWConn sock ch h
      first <- responderFirstFrame remotePeer ChanEcs h
      sendEnv w first
      g <- readFrameT bound w
      case g of
        GotEnv env -> signResponseEnv remotePeer (Just (envelopeName env)) (Envelope (makeResponse (fromMaybe "" (textField (envRoot env) "request_id")) 200 (makeEntity "system/capability/grant" (VMap [(VText "token", VBytes (BS.replicate 33 0))]))) []) >>= sendEnv w
        _ -> pure ()
      putMVar accepted w
    d <- dialSession p "127.0.0.1" port (DialPeer (peerLocal remotePeer))
    mremote <- timeout bound (takeMVar accepted)
    case (d, mremote) of
      (Right dialed, Just remote) ->
        bracket (pure remote) closeW $ \_ ->
          act remote (sendOverWithin (dHandle dialed)) (pendingCount (dHandle dialed))
      (Left e, _) -> expectationFailure ("precondition: dial refused: " ++ e) >> fail "dial"
      _ -> expectationFailure "precondition: accept timed out" >> fail "accept"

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
        answer (hClient h) sock out
        g <- readFrameT bound sock
        case g of
          GotEnv env -> let (rid, st, _) = statusCode env in (rid, st) `shouldBe` ("held", 200)
          other -> expectationFailure ("the in-flight request lost its response: " ++ show other)

    -- core 0.8.4.13 §4.11 / SUITE §7 CORE-PREADMISSION-REFUSAL-1 (f), M1 re-pin item
    -- 11: after establishment the oversize frame's declared body is skipped and the
    -- session continues, idle or not. SUPERSEDED in place: until 2026-12-09 this row was
    -- "(2) antecedent: oversize on an IDLE connection (a request already answered) ->
    -- 413, then close" (option (b)), and the close raced the caller's in-flight view.
    -- PLANT J2′: restore the idle close → red.
    it "(2) oversize on an IDLE established session (a request already answered) -> 413, the declared body is skipped, and the session continues (a new request -> 200)" $
      withLive $ \h sock -> do
        sendEnv sock (execEnv h "e1" "system/validate/echo" "echo" (makeEntity "primitive/any" (VMap [])))
        g <- readFrameT bound sock
        case g of
          GotEnv env -> let (_, st, _) = statusCode env in st `shouldBe` 200
          other -> expectationFailure ("precondition: echo answered " ++ show other)
        threadDelay 100000 -- the count is released just after the response write
        _ <- sendRaw sock oversizeHeader
        expectRefusal sock 413 "payload_too_large"
        sent <- sendRaw sock (BS.replicate (maxFrame + 1) 0)
        sent `shouldBe` True
        sendEnv sock (execEnv h "e2" "system/validate/echo" "echo" (makeEntity "primitive/any" (VMap [])))
        g2 <- readFrameT bound sock
        case g2 of
          GotEnv env -> let (rid, st, _) = statusCode env in (rid, st) `shouldBe` ("e2", 200)
          other -> expectationFailure ("the session did not continue after the 413: " ++ show other)

    -- §4.0 (0.8.3.26): a CLOSE that is not on a frame boundary is a malformed
    -- message — the session ends with NO byte, whatever is in flight (nothing the
    -- receiver could send would be authenticated as an answer). The plaintext
    -- transport's coded 400 for a truncated frame has no session analogue.
    it "(3) a CLOSE inside a frame ends the session with no byte, even with a request in flight" $
      withLive $ \h sock -> do
        _ <- admitHeld h sock "held" []
        _ <- sendRaw sock (frameHeader 100 <> BS.replicate 10 0)
        sendCloseW sock
        g <- readFrameT 3000000 sock
        case g of
          GotEof -> pure ()
          other -> expectationFailure ("expected the session to end with no byte, got " ++ show other)

  -- core 0.8.4.13 §6.8 `open_connection_only` / §6.12 `no_open_connection` (-I, M1
  -- re-pin item 4), through the §7a scaffold: `open_connection_only: true` in
  -- dispatch-outbound's params marks the handler's own outbound sub-request.
  -- PLANT I1: ignore the mark (ride the serving session whatever the target) → (I1) red.
  -- PLANT I2: answer every marked dispatch 503 no_open_connection → (I2) (I3) red.
  -- PLANT I4: read a non-boolean mark as absent → (I4) red.
  describe "-I: open_connection_only — a marked dispatch rides an open session or fails 503 no_open_connection" $ do
    let mark = [(VText "open_connection_only", VBool True)]
    it "(I1) no session with the target: 503 no_open_connection, and no frame reaches anyone" $
      withLive $ \h sock -> do
        let z = ident 0x77
        sendEnv sock (execEnv h "i1" "system/validate/dispatch-outbound" "dispatch" (outboundTo ("/" <> idPeerId z <> "/system/validate/echo") (reentryCredBy z h ++ mark)))
        g <- readFrameT bound sock
        case g of
          GotEnv env -> statusCode env `shouldBe` ("i1", 503, Just "no_open_connection")
          other -> expectationFailure ("expected the 503, got " ++ show other)
        -- No stray EXECUTE: the follow-up echo's answer is the very next frame (a
        -- short-timeout read is not usable here — this harness reports an interrupted
        -- read as GotEof; see DX1).
        sendEnv sock (execEnv h "i1b" "system/validate/echo" "echo" (makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])))
        g2 <- readFrameT bound sock
        case g2 of
          GotEnv env -> let (rid, st, _) = statusCode env in (rid, st) `shouldBe` ("i1b", 200)
          other -> expectationFailure ("expected the echo's 200 next, got " ++ show other)
    it "(I2) the target is the session's peer: the sub-request rides the open session and is relayed (200); the mark is not on the wire" $
      withLive $ \h sock -> do
        out <- admitHeld h sock "i2" mark
        let onWire = case out of
              Just req -> case entData (envRoot req) of
                VMap kvs -> any ((== VText "open_connection_only") . fst) kvs
                  || maybe False (\pe -> case entData pe of VMap pk -> any ((== VText "open_connection_only") . fst) pk; _ -> False) (entityField (envRoot req) "params")
                _ -> False
              Nothing -> True
        onWire `shouldBe` False
        answer (hClient h) sock out
        g <- readFrameT bound sock
        case g of
          GotEnv env -> let (rid, st, _) = statusCode env in (rid, st) `shouldBe` ("i2", 200)
          other -> expectationFailure ("the marked dispatch was not relayed: " ++ show other)
    it "(I3) a send over the open session that fails answers as any send does (503 recv_timeout), never no_open_connection" $
      withLive $ \h sock -> do
        _ <- admitHeld h sock "i3" (mark ++ [(VText "deadline_ms", VUInt 300)])
        g <- readFrameT bound sock
        case g of
          GotEnv env -> statusCode env `shouldBe` ("i3", 503, Just "recv_timeout")
          other -> expectationFailure ("expected 503 recv_timeout, got " ++ show other)
    it "(I4) open_connection_only that is not a boolean -> 400 invalid_params, nothing sent" $
      withLive $ \h sock -> do
        sendEnv sock (execEnv h "i4" "system/validate/dispatch-outbound" "dispatch" (outboundParams (reentryCred h ++ [(VText "open_connection_only", VText "yes")])))
        g <- readFrameT bound sock
        case g of
          GotEnv env -> statusCode env `shouldBe` ("i4", 400, Just "invalid_params")
          other -> expectationFailure ("expected 400, got " ++ show other)

  -- Post-0.8.3.30 D DRAFT 2 item 1, §4 row (a), live: "nothing is dispatched" is
  -- observable here as no reentry EXECUTE reaching the client's socket. The target is
  -- system/validate/echo, not the row's system/tree, because dispatch-outbound's own
  -- grant is NARROW BY DESIGN (echo only) and the control must be able to dispatch.
  -- PLANT DX-guard (drop dispatch-outbound's dispatch_path test, extract_peer as
  -- built): DX1 answers 403 capability_denied (NO_PEER satisfies no peers scope).
  -- PLANT DX-guard + EP-old (item 1 wholly reverted): DX1 answers 403 too — the
  -- target read as LOCAL and was re-aimed at the caller, but the mangled handler
  -- pattern "not-a-peer/system/validate/echo" is outside this handler's narrow
  -- grant; under a wider grant it would have been dispatched. DX2 stays green.
  describe "D DRAFT 2 item 1: a dispatch-outbound target dispatch_path refuses is 400 invalid_path and dispatches nothing" $ do
    let paramsTo h target =
          makeEntity
            "primitive/any"
            ( VMap
                ( [ (VText "target", VText target)
                  , (VText "operation", VText "echo")
                  , (VText "value", VMap [(VText "ping", VUInt 1)])
                  ]
                    ++ reentryCred h
                )
            )
    it "(DX1) target entity://X/system/validate/echo, X not a peer_id -> 400 invalid_path, and no reentry EXECUTE reaches the caller" $
      withLive $ \h sock -> do
        sendEnv sock (execEnv h "dx1" "system/validate/dispatch-outbound" "dispatch" (paramsTo h "entity://not-a-peer/system/validate/echo"))
        g <- readFrameT bound sock
        first' <- case g of
          GotEnv env | entType (envRoot env) == "system/protocol/execute" -> pure ("", -2, Just "a reentry EXECUTE was dispatched")
          GotEnv env -> pure (statusCode env)
          other -> pure ("", -1, Just (T.pack (show other)))
        -- The handler sends its reentry EXECUTE BEFORE it answers, so a 400 arriving
        -- first already says nothing left; the follow-up echo's answer being the very
        -- next frame says no stray EXECUTE arrived after it either, and that the
        -- session is still serving. (A short-timeout read is not usable here: this
        -- harness's read reports an interrupted read as GotEof.)
        sendEnv sock (execEnv h "dx1b" "system/validate/echo" "echo" (makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])))
        g2 <- readFrameT bound sock
        next' <- case g2 of
          GotEnv env | entType (envRoot env) == "system/protocol/execute" -> pure ("", -2, Just "a reentry EXECUTE was dispatched")
          GotEnv env -> pure (statusCode env)
          other -> pure ("", -1, Just (T.pack (show other)))
        (first', next') `shouldBe` (("dx1", 400, Just "invalid_path"), ("dx1b", 200, Nothing))
    it "(DX2) control: target entity://{local}/system/validate/echo -> dispatched: the reentry EXECUTE reaches the caller, and its answer is relayed 200" $
      withLive $ \h sock -> do
        let l = peerLocal (hPeer h)
        sendEnv sock (execEnv h "dx2" "system/validate/dispatch-outbound" "dispatch" (paramsTo h ("entity://" <> l <> "/system/validate/echo")))
        g <- readFrameT bound sock
        case g of
          GotEnv env | entType (envRoot env) == "system/protocol/execute" -> do
            answer (hClient h) sock (Just env)
            g2 <- readFrameT bound sock
            case g2 of
              GotEnv r -> let (rid, st, _) = statusCode r in (rid, st) `shouldBe` ("dx2", 200)
              other -> expectationFailure ("expected the dispatch-outbound answer, got " ++ show other)
          other -> expectationFailure ("expected the reentry EXECUTE, got " ++ show other)

  describe "§4.0 close: the other end's CLOSE" $
    -- PLANT C1: resolve outstanding requests as broken (connection_broken) at the
    -- other end's CLOSE instead of not-admitted.
    it "(C1) the client CLOSEs while the peer's reentry EXECUTE is outstanding at it -> that request was not admitted: dispatch-outbound 503 session_closing, then the peer's CLOSE" $
      withLive $ \h sock -> do
        _ <- admitHeld h sock "held" []
        sendCloseW sock
        g <- readFrameT bound sock
        case g of
          GotEnv env -> let (rid, st, code) = statusCode env in (rid, st, code) `shouldBe` ("held", 503, Just "session_closing")
          other -> expectationFailure ("expected 503 session_closing, got " ++ show other)
        g2 <- readFrameT bound sock
        case g2 of
          GotClose -> pure ()
          other -> expectationFailure ("expected the peer's CLOSE, got " ++ show other)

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
        _ <- forkIO (threadDelay 100000 >> closeW remote)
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
        reqB <- case (f1, f2) of
          (GotEnv e1, GotEnv e2) -> pure [e | e <- [e1, e2], textField (envRoot e) "request_id" == Just "b"]
          other -> expectationFailure ("precondition: remote got " ++ show other) >> pure []
        a <- timeout bound (takeMVar ra)
        fmap isTimedOut a `shouldBe` Just True
        threadDelay 300000
        answer (ident 0x72) remote (case reqB of (e : _) -> Just e; [] -> Nothing)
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
        answer (hClient h) sock out
        g <- readFrameT bound sock
        case g of
          GotEnv env -> let (rid, st, _) = statusCode env in (rid, st) `shouldBe` ("at", 200)
          other -> expectationFailure ("expected the relayed 200, got " ++ show other)

  -- §6.12 protocol_error (0.8.3.27): a response the caller ACCEPTED (§3.3's tests
  -- passed: signed over its root by the peer asked, naming the request) that is
  -- malformed — a required §3.3 member missing, or an error status with no `code` —
  -- ends as 502 protocol_error, not as a relayed answer.
  -- PLANT PE: drop the 'responseMalformed' arm in dispatch-outbound (it relayed a
  -- missing status as 0 and a missing result as {}) → (PE1) (PE2) (PE3).
  describe "§6.12: an accepted, malformed response is 502 protocol_error" $ do
    let answerRoot who sock mreq members = case mreq of
          Nothing -> pure ()
          Just req ->
            let rid = fromMaybe "" (textField (envRoot req) "request_id")
                root = makeEntity "system/protocol/execute/response" (VMap (members rid ++ [(VText "request", VBytes (envelopeName req))]))
                sgn = signEntity who root
             in sendEnv sock (Envelope root [(entHash sgn, sgn)])
        relayed members = withLive $ \h sock -> do
          out <- admitHeld h sock "pe" []
          answerRoot (hClient h) sock out members
          g <- readFrameT bound sock
          case g of
            GotEnv env -> pure (statusCode env)
            other -> expectationFailure ("expected the dispatch-outbound answer, got " ++ show other) >> pure ("", -1, Nothing)
        ridM :: Text -> [(Value, Value)]
        ridM r = [(VText "request_id", VText r)]
        stM :: Word64 -> [(Value, Value)]
        stM n = [(VText "status", VUInt n)]
        resM e = [(VText "result", entityToCbor e)]
        codeless = makeEntity "system/protocol/error" (VMap [(VText "message", VText "no code")])
        coded = makeEntity "system/protocol/error" (VMap [(VText "code", VText "capability_denied")])
        anyR = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])
        resp = makeEntity "system/protocol/execute/response" . VMap
    it "(PE1) an error status whose result carries no code -> 502 protocol_error" $
      relayed (\r -> ridM r ++ stM 403 ++ resM codeless) `shouldReturn` ("pe", 502, Just "protocol_error")
    it "(PE2) no status -> 502 protocol_error" $
      relayed (\r -> ridM r ++ resM anyR) `shouldReturn` ("pe", 502, Just "protocol_error")
    it "(PE3) no result -> 502 protocol_error" $
      relayed (\r -> ridM r ++ stM 200) `shouldReturn` ("pe", 502, Just "protocol_error")
    it "(PE4) antecedent: a well-formed coded error is relayed (dispatch-outbound 200)" $
      relayed (\r -> ridM r ++ stM 403 ++ resM coded) `shouldReturn` ("pe", 200, Nothing)
    it "(PE5) responseMalformed: False on a well-formed 200 and a coded error; True on a codeless error, no request_id, a text status, a non-entity result" $
      map
        (responseMalformed . resp)
        [ ridM "x" ++ stM 200 ++ resM anyR
        , ridM "x" ++ stM 403 ++ resM coded
        , ridM "x" ++ stM 403 ++ resM codeless
        , stM 200 ++ resM anyR
        , ridM "x" ++ [(VText "status", VText "200")] ++ resM anyR
        , ridM "x" ++ stM 200 ++ [(VText "result", VUInt 1)]
        ]
        `shouldBe` [False, False, True, True, True, True]
