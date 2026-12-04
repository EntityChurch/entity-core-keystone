{-# LANGUAGE OverloadedStrings #-}

-- | Spike (branch spike/plain): research/stewardship/SPIKE-2026-10-15-plain-and-
-- signed-responses-what-the-spike-builds.md §7 — the rows the binding loops in
-- 'Tls13Spec' do not already cover.
--
--   * K-2 — the session proof covers the declarations it is sent with: a mismatch
--     or an absence fails the proof, both ends, on every binding.
--   * @plain@ — a wrong prefix, a wrong version and a short read close with NO
--     byte; an @ecs@ listener reading @"ECP"@ closes with no byte; the binding
--     value is fresh per connection (C-0) and matches its known answer.
--   * §3a — a response with no signature, another key's, an invalid one, or one
--     naming a request not outstanding is DISCARDED and the request times out; a
--     correct one is then accepted.
--   * What CLOSE proves — on @plain@ an outstanding request ends outcome-unknown
--     (connection_broken); on @ecs@ it was not admitted.
--   * Carried-request DRAFT 2 — expires_at / once refusals in the spike's order.
--   * Carried-request DRAFT 6/7 §3a — a root whose fields do not type as an
--     EXECUTE is refused before the signature, signed, with its request_id, and
--     named by its envelope's name; the caller accepts a response only when it names
--     an envelope outstanding here: one naming no request (signed or not, refusal or
--     not), one naming the ROOT's hash, and one whose wire wrapper is open are all
--     discarded. The DRAFT 3/4 request_id-only match is gone.
--
-- PLANTS (each must redden a named example):
--   drop the K-2 check at the responder           → "(K2-R …)"
--   drop the K-2 check at the initiator           → "(K2-I …)"
--   accept an unsigned response                   → "(S1)"
--   resolve outstanding requests as not admitted on a plain CLOSE → "(C1)"
--   evaluate once before authorization            → "(O4)"
--   drop the mistyped-root check at the responder  → "(U1 …)"
--   put the request_id-only match back            → "(U2)"
--   the caller keys an outstanding call on its root hash (DRAFT 3-5) → "(U5)", "(S6)"
--   drop the closed-wrapper check (the caller's decode)  → "(U6)"
module PlainSpec (spec) where

import Control.Concurrent (forkIO, killThread, threadDelay)
import Control.Exception (SomeException, bracket, try)
import qualified Data.ByteString as BS
import Data.IORef
import Data.Text (Text)
import Network.Socket
import Network.Socket.ByteString (recv, sendAll)
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Session (Channel, PlainRead (..), newChannel, newClearChannel, plainBindingValue, plainResponder, readPlain, releaseOps, responderHandshake, sendCloseMsg, sendFrameBytes)
import EntityCore.Transport
import qualified EntityCore.Tls13 as Tls
import EntityCore.Codec.CBOR (encode)
import EntityCore.Wire (envelopeOfFrame, frameHeader, frameOfEnvelope, makeConnectExecute, makeExecute, makeResponse, parseFrameLength)
import PeerHarness (H (..), capFor, grantOf, newH, relPath, seedIdentity, testBinding)

-- ── helpers ──────────────────────────────────────────────────────────────────

answer :: Maybe Envelope -> (Int, Maybe Text)
answer menv = case menv of
  Nothing -> (-1, Nothing)
  Just env ->
    let root = envRoot env
        res = field root "result" >>= either (const Nothing) Just . entityOfCbor
     in (maybe (-1) fromIntegral (uintField root "status"), res >>= (`textField` "code"))

-- | @e@ with the data member @k@ set to @v@ (replaced, or added).
setField :: Text -> Value -> Entity -> Entity
setField k v e = case entData e of
  VMap kvs -> makeEntity (entType e) (VMap ([kv | kv@(VText k', _) <- kvs, k' /= k] ++ [(VText k, v)]))
  _ -> e

within :: IO a -> IO a
within io = timeout (20 * 1000000) io >>= maybe (expectationFailure "timed out" >> error "timed out") pure

peerOf :: Int -> IO Peer
peerOf b = createPeer (BS.replicate 32 (fromIntegral b)) SeedPolicyStandard False

withListener :: Peer -> Serve -> (Int -> IO a) -> IO a
withListener p serve act =
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) ->
    bracket (forkIO (acceptLoopOn serve p ls)) killThread $ \_ -> act port

connectTo :: Int -> IO Socket
connectTo port = do
  addr : _ <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just "127.0.0.1") (Just (show port))
  sock <- socket (addrFamily addr) Stream defaultProtocol
  connect sock (addrAddress addr)
  pure sock

-- | Send @bytes@ (then, when @halfClose@, end this direction) and collect what
-- the listener sends until it closes. 'Nothing' if it neither sends nor closes.
probeBytes :: Serve -> BS.ByteString -> Bool -> IO (Maybe BS.ByteString)
probeBytes serve bytes halfClose = do
  p <- peerOf 0x91
  withListener p serve $ \port -> do
    sock <- connectTo port
    sendAll sock bytes
    if halfClose then shutdown sock ShutdownSend else pure ()
    -- a close with unread input arrives as a reset: the end, with no byte either
    let drain acc = do
          c <- either (const BS.empty) id <$> (try (recv sock 4096) :: IO (Either SomeException BS.ByteString))
          if BS.null c then pure acc else drain (acc <> c)
    r <- timeout (8 * 1000000) (drain BS.empty)
    close sock
    pure r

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

-- | A scripted responder over @chan@ (ecs or plain): the channel, a genuine first
-- frame, @authenticate@ through the peer's real dispatch answered SIGNED, then
-- @andThen@ drives the channel.
scripted :: Peer -> ChannelKind -> Socket -> (Channel -> IO ()) -> IO ()
scripted p chan ls andThen = do
  (sock, _) <- accept ls
  let st = socketStream sock
  mch <- case chan of
    ChanPlain -> either (const Nothing) Just <$> plainResponder st >>= traverse (\h -> (,) h <$> newClearChannel st)
    _ -> do
      hs <- responderHandshake releaseOps st
      case hs of
        Right (s, h) -> Just . (,) h <$> newChannel s st
        Left _ -> pure Nothing
  case mch of
    Nothing -> close sock
    Just (h, ch) -> do
      first <- responderFirstFrame p chan h
      _ <- writeEnv ch first
      mauth <- readEnv ch
      case mauth of
        Nothing -> close sock
        Just auth -> do
          conn <- newConn
          writeIORef (connBinding conn) h
          writeIORef (connChannel conn) chan
          resp <- dispatch p conn auth
          mapM_ (\out -> signResponseEnv p (Just (envelopeName auth)) out >>= writeEnv ch) resp
          andThen ch
          -- Hold the socket past every caller deadline the rows use (1.5 s): once this
          -- thread ends nothing references `sock`, and its finalizer may close it under
          -- GC, so a row expecting "timed out" saw connection_broken (1 run in 3).
          threadDelay 5000000
          close sock

-- | A real initiator established against 'scripted' over @chan@; the outcome of
-- one renew sent after it, the responder having run @onRequest@ on that request.
outcomeWith :: ChannelKind -> (Peer -> Channel -> Envelope -> IO ()) -> IO OutboundResult
outcomeWith chan onRequest = do
  server <- peerOf 0x92
  client <- peerOf 0x93
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) -> do
    _ <- forkIO (scripted server chan ls (\ch -> readEnv ch >>= maybe (pure ()) (onRequest server ch)))
    Right d <- dialSessionVia (if chan == ChanPlain then BindPlain else BindEcs) client "127.0.0.1" port (DialPeer (peerLocal server))
    sendOverWithin (dHandle d) (Just 1500) (Envelope (makeConnectExecute "r-out" "renew" (makeEntity "primitive/any" (VMap []))) [])

label :: OutboundResult -> String
label r = case r of
  OutReply e -> "reply " ++ show (answer (Just e))
  OutBroken -> "connection_broken"
  OutNotAdmitted -> "not admitted"
  OutTimedOut -> "timed out"
  _ -> "unavailable"

-- | A response to @req@ from @p@ with its signature replaced by @sigs@ and its
-- @request@ by @reqHash@.
forged :: Envelope -> Maybe BS.ByteString -> [Entity] -> Envelope
forged req reqHash sigs =
  let rid = maybe "" id (textField (envRoot req) "request_id")
      root0 = makeResponse rid 200 (makeEntity "primitive/any" (VMap []))
      root = maybe root0 (\hh -> withFields root0 [(VText "request", VBytes hh)]) reqHash
   in Envelope root [(entHash s, s) | s <- sigs]

-- ── in-process: a request on the harness's established session ───────────────

treeGetGrant :: Value
treeGetGrant = grantOf ["system/tree"] ["get"] ["system/type/*"]

-- | A tree get by the harness client (the session's peer) under @grants@, with
-- @extra@ data members; @signer@ signs it (the client unless a row says otherwise).
reqOn :: H -> Conn -> [Value] -> [(Value, Value)] -> Identity -> IO (Int, Maybe Text)
reqOn h conn grants extra signer = do
  let cl = hClient h
      (cap, capSig) = capFor h grants
      res = VMap [(VText "targets", VArray [VText "system/type/primitive/any"])]
      exec = withFields (makeExecute "o" (relPath h "system/tree") "get" (makeEntity "primitive/any" (VMap [])) (Just res) (idIdentityHash cl) (Just (entHash cap))) extra
      sig = signEntity signer exec
      inc = [(idIdentityHash cl, idPeerEntity cl), (entHash sig, sig), (entHash cap, cap), (entHash capSig, capSig), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))]
  answer <$> dispatch (hPeer h) conn (Envelope exec inc)

spec :: Spec
spec = describe "spike plain: K-2, the plain binding, §3a, CLOSE, carried requests" $ do
  describe "K-2: the session proof covers the declarations it is sent with" $
    mapM_
      ( \chan -> do
          it ("(K2-R " ++ show chan ++ ") the responder: altered authenticate params or no declarations -> 401; intact -> 200") $ do
            a <- newH False
            b <- newH False
            let remoteB = Remote (peerLocal (hPeer b)) (idIdentityHash (hOwner b)) (idPeerEntity (hOwner b))
                run env = do
                  conn <- newConn
                  writeIORef (connBinding conn) testBinding
                  writeIORef (connChannel conn) chan
                  answer <$> dispatch (hPeer b) conn env
            env <- initiatorAuthenticate (hPeer a) chan testBinding remoteB "ia"
            -- altered after the proof was made: the proof names the old params' hash
            let params = maybe (error "params") id (entityField (envRoot env) "params")
                altered = env {envRoot = setField "params" (entityToCbor (setField "timestamp" (VUInt 7) params)) (envRoot env)}
                -- a proof with no declarations, validly signed
                bare =
                  makeEntity
                    "system/protocol/connect/session-proof"
                    (VMap [(VText "role", VText "initiator"), (VText "peer_id", VText (peerLocal (hPeer a))), (VText "binding", VBytes testBinding), (VText "channel", VText (channelName chan))])
                bareSig = signEntity (hOwner a) bare
                proofHashes = [Just (entHash p) | (_, p) <- envIncluded env, entType p == "system/protocol/connect/session-proof"]
                -- the genuine proof and its signature out, the bare proof and its signature in
                noDecl = env {envIncluded = [(k, e) | (k, e) <- envIncluded env, entType e /= "system/protocol/connect/session-proof", bytesField e "target" `notElem` proofHashes] ++ [(entHash bare, bare), (entHash bareSig, bareSig)]}
            run altered `shouldReturn` (401, Just "authentication_failed")
            -- absence fails only where enforced (the fold trigger; plain always)
            fst <$> run noDecl `shouldReturn` (if enforced chan then 401 else 200)
            fst <$> run env `shouldReturn` 200
          it ("(K2-I " ++ show chan ++ ") the initiator: a hello altered under its proof, or a proof with no declarations, fails §4.7") $ do
            h <- newH False
            env <- responderFirstFrame (hPeer h) chan testBinding
            let pid = peerLocal (hPeer h)
                altered = env {envRoot = setField "skew_ms" (VUInt 1) (envRoot env)}
                bare =
                  makeEntity
                    "system/protocol/connect/session-proof"
                    (VMap [(VText "role", VText "responder"), (VText "peer_id", VText pid), (VText "binding", VBytes testBinding), (VText "channel", VText (channelName chan))])
                bareSig = signEntity (hOwner h) bare
                noDecl = env {envIncluded = [(k, e) | (k, e) <- envIncluded env, entType e == "system/peer"] ++ [(entHash bare, bare), (entHash bareSig, bareSig)]}
                verdict = either Left (const (Right ())) . verifyResponderFrame chan testBinding (Just pid)
            verdict altered `shouldSatisfy` either (const True) (const False)
            verdict noDecl `shouldSatisfy` either (const (enforced chan)) (const (not (enforced chan)))
            verdict env `shouldBe` Right ()
      )
      [ChanEcs, ChanTls13, ChanPlain]

  describe "plain: the exchange" $ do
    let nonce = BS.replicate 32 0x01
    it "(P1) a wrong prefix closes with no byte" $ within $
      probeBytes ServePlain ("ECX\x01" <> nonce) False `shouldReturn` Just BS.empty
    it "(P2) a version other than 0x01 closes with no byte" $ within $
      probeBytes ServePlain ("ECP\x02" <> nonce) False `shouldReturn` Just BS.empty
    it "(P3) a short read closes with no byte" $ within $
      probeBytes ServePlain ("ECP\x01" <> BS.take 10 nonce) True `shouldReturn` Just BS.empty
    it "(P4) an ecs listener reading \"ECP\" closes with no byte" $ within $
      probeBytes ServeEcs ("ECP\x01" <> nonce) False `shouldReturn` Just BS.empty
    it "(P5) the binding value: its known answer, and fresh on every connection (C-0)" $ within $ do
      -- SHA-256("entity-core-plain/1" ‖ 0x00^32 ‖ 0x01^32)
      plainBindingValue (BS.replicate 32 0x00) (BS.replicate 32 0x01)
        `shouldBe` BS.pack [0x91, 0x7f, 0xd6, 0x99, 0xdc, 0xdb, 0xc1, 0xa6, 0x85, 0x9d, 0x60, 0xc5, 0x7d, 0x76, 0xaf, 0x31, 0x23, 0x7f, 0xf1, 0x91, 0xec, 0xf8, 0xa9, 0x60, 0x39, 0x29, 0x99, 0x23, 0x67, 0xb3, 0x23, 0xb5]
      server <- peerOf 0x94
      client <- peerOf 0x95
      withListener server ServePlain $ \port -> do
        Right d1 <- dialSessionVia BindPlain client "127.0.0.1" port (DialPeer (peerLocal server))
        Right d2 <- dialSessionVia BindPlain client "127.0.0.1" port (DialPeer (peerLocal server))
        readIORef (connChannel (dConn d1)) `shouldReturn` ChanPlain
        b1 <- readIORef (connBinding (dConn d1))
        b2 <- readIORef (connBinding (dConn d2))
        (BS.length b1, b1 == b2) `shouldBe` (32, False)
        _ <- closeSessionClean (dHandle d1)
        closeSessionClean (dHandle d2) `shouldReturn` True

  describe "§3a: a response that fails the caller's test is discarded, and the request stays outstanding" $ do
    let other = seedIdentity 0x99
        discarded name build = it name $ within $ do
          r <- outcomeWith ChanPlain (\p ch req -> writeEnv ch (build p req) >> pure ())
          label r `shouldBe` "timed out"
        selfSig p root = signEntity (peerIdentity p) root
    discarded "(S1) no signature" $ \_ req -> forged req (Just (envelopeName req)) []
    discarded "(S2) a signature by another key" $ \_ req ->
      let e = forged req (Just (envelopeName req)) [] in e {envIncluded = [let s = signEntity other (envRoot e) in (entHash s, s)]}
    discarded "(S3) a signature that does not verify" $ \p req ->
      let e = forged req (Just (envelopeName req)) []
          s = selfSig p (envRoot e)
          bad = setField "signature" (VBytes (BS.replicate 64 0)) s
       in e {envIncluded = [(entHash bad, bad)]}
    discarded "(S4) validly signed, naming a request this caller did not send" $ \p req ->
      let e = forged req (Just (BS.cons 0x00 (BS.replicate 32 0x5a))) [] in e {envIncluded = [let s = selfSig p (envRoot e) in (entHash s, s)]}
    discarded "(S5) validly signed, naming no request (an uncorrelated refusal ends nothing)" $ \p req ->
      let e = forged req Nothing [] in e {envIncluded = [let s = selfSig p (envRoot e) in (entHash s, s)]}
    it "(S6) after a forged one, the responder's genuine response is accepted" $ within $ do
      r <- outcomeWith ChanPlain $ \p ch req -> do
        _ <- writeEnv ch (forged req (Just (envelopeName req)) [])
        genuine <- signResponseEnv p (Just (envelopeName req)) (forged req Nothing [])
        writeEnv ch genuine >> pure ()
      take 5 (label r) `shouldBe` "reply"

  -- The fold trigger (F113; channel DRAFT 4 §3/§10, carried-request §3a: emit first,
  -- enforce second). OFF on dev: over a secure binding a BARE response (neither a
  -- signature nor @request@) is heard by its request_id, and a proof without K-1/K-2
  -- is accepted; over plain both are refused; with the trigger ON, refused everywhere.
  -- PLANTS: FT1 'enforcedWith' always True -> (T1), (T5 off); FT2 it ignores the
  -- trigger -> (T4), (T5 on); FT3 it treats plain as secure -> (T2), (T5 plain).
  describe "the fold trigger (F113): emit first, enforce second" $ do
    let bare req = forged req Nothing []
    it "(T1) ecs, trigger off: a bare response is heard by its request_id" $ within $ do
      r <- outcomeWith ChanEcs (\_ ch req -> writeEnv ch (bare req) >> pure ())
      take 5 (label r) `shouldBe` "reply"
    it "(T2) plain: a bare response is discarded" $ within $ do
      r <- outcomeWith ChanPlain (\_ ch req -> writeEnv ch (bare req) >> pure ())
      label r `shouldBe` "timed out"
    it "(T3) ecs, trigger off: a named unsigned response is held to both, discarded" $ within $ do
      r <- outcomeWith ChanEcs (\_ ch req -> writeEnv ch (forged req (Just (envelopeName req)) []) >> pure ())
      label r `shouldBe` "timed out"
    it "(T4) the routing decision, by trigger and binding" $ do
      let e = bare (Envelope (makeConnectExecute "t4" "renew" (makeEntity "primitive/any" (VMap []))) [])
      [legacyArm t k e | t <- [False, True], k <- [ChanEcs, ChanTls13, ChanPlain]]
        `shouldBe` [True, True, False, False, False, False]
    it "(T5) a proof without channel/declarations, by trigger and binding" $ do
      let pr = makeEntity "system/protocol/connect/session-proof" (VMap [(VText "role", VText "initiator")])
          decl = makeEntity "primitive/any" (VMap [])
      [ (proofNamesThisChannelWith t k pr, proofCoversDeclarationsWith t k pr decl)
        | t <- [False, True], k <- [ChanEcs, ChanTls13, ChanPlain] ]
        `shouldBe` [(True, True), (True, True), (False, False), (False, False), (False, False), (False, False)]

  describe "carried-request DRAFT 6/7 §3a: a root that does not type as an EXECUTE, and the caller's name test" $ do
    mapM_
      ( \(name, serveM, bnd) ->
          it ("(U1 " ++ name ++ ") unsigned, operation an integer -> a signed 400 with its request_id, named by its envelope") $ within $ do
            server <- peerOf 0x96
            client <- peerOf 0x97
            serve <- serveM
            withListener server serve $ \port -> do
              Right d <- dialSessionVia bnd client "127.0.0.1" port (DialPeer (peerLocal server))
              let bad =
                    makeEntity
                      "system/protocol/execute"
                      ( VMap
                          [ (VText "request_id", VText "u-mistyped")
                          , (VText "uri", VText ("entity://" <> peerLocal server <> "/system/tree"))
                          , (VText "operation", VUInt 5)
                          ]
                      )
              r <- sendOverWithin (dHandle d) (Just 3000) (Envelope bad [])
              case r of
                OutReply e -> do
                  answer (Just e) `shouldBe` (400, Just "invalid_request")
                  textField (envRoot e) "request_id" `shouldBe` Just "u-mistyped"
                  bytesField (envRoot e) "request" `shouldBe` Just (envelopeName (Envelope bad []))
                  responseSignedBy (remotePeerEntity (dRemote d)) e `shouldReturn` True
                other -> expectationFailure ("want a reply, got " ++ label other)
      )
      [ ("ecs", pure ServeEcs, BindEcs)
      , ("plain", pure ServePlain, BindPlain)
      , ("tls13", ServeTls13 Tls.defaultTlsOpts <$> Tls.newServerCred, BindTls13 Tls.defaultTlsOpts)
      ]
    let signedBare name status signer want = it name $ within $ do
          r <- outcomeWith ChanPlain $ \p ch req -> do
            let rid = maybe "" id (textField (envRoot req) "request_id")
                root = makeResponse rid status (makeEntity "primitive/any" (VMap []))
                s = signEntity (maybe (peerIdentity p) id signer) root
            writeEnv ch (Envelope root [(entHash s, s)]) >> pure ()
          take (length want) (label r) `shouldBe` want
    signedBare "(U2) a signed 400 naming no request, its request_id outstanding once -> discarded, timed out (no id-only match)" 400 Nothing "timed out"
    signedBare "(U3) the same signed by another key -> discarded, timed out" 400 (Just (seedIdentity 0x99)) "timed out"
    signedBare "(U4) a signed 200 naming no request -> discarded, timed out" 200 Nothing "timed out"
    it "(U5) a validly signed response naming the request's ROOT hash (DRAFT 3-5) -> discarded, timed out" $ within $ do
      r <- outcomeWith ChanPlain $ \p ch req -> do
        genuine <- signResponseEnv p (Just (entHash (envRoot req))) (forged req Nothing [])
        writeEnv ch genuine >> pure ()
      label r `shouldBe` "timed out"
    it "(U6) a genuine signed response with an extra key in its wire wrapper (F121) -> discarded, timed out" $ within $ do
      r <- outcomeWith ChanPlain $ \p ch req -> do
        genuine <- signResponseEnv p (Just (envelopeName req)) (forged req Nothing [])
        let payload = case envelopeToCbor genuine of
              VMap kvs -> encode (VMap (kvs ++ [(VText "zz", VUInt 1)]))
              v -> encode v
        sendFrameBytes ch (frameHeader (BS.length payload) <> payload) >> pure ()
      label r `shouldBe` "timed out"
    it "(U7) antecedent: the same genuine response with a closed wrapper -> accepted" $ within $ do
      r <- outcomeWith ChanPlain $ \p ch req -> do
        genuine <- signResponseEnv p (Just (envelopeName req)) (forged req Nothing [])
        writeEnv ch genuine >> pure ()
      take 5 (label r) `shouldBe` "reply"

  describe "what a received CLOSE proves (channel DRAFT 3 §3)" $ do
    it "(C1) plain: a request outstanding at the other end's CLOSE is outcome-unknown (connection_broken)" $ within $ do
      r <- outcomeWith ChanPlain (\_ ch _ -> sendCloseMsg ch)
      label r `shouldBe` "connection_broken"
    it "(C2) ecs: the same request was not admitted" $ within $ do
      r <- outcomeWith ChanEcs (\_ ch _ -> sendCloseMsg ch)
      label r `shouldBe` "not admitted"

  describe "carried-request DRAFT 2: expires_at and once, in the spike's refusal order" $ do
    let future = 4102444800000 -- 2100-01-01
        past = 1000
        onSession chan = do
          h <- newH False
          writeIORef (connChannel (hAuthConn h)) chan
          pure h
        inScope = [treeGetGrant]
        outOfScope = [grantOf ["system/tree"] ["put"] ["system/type/*"]]
    it "(O0) antecedent: on ecs, the session's own request with no expires_at -> 200" $ do
      h <- onSession ChanEcs
      fst <$> reqOn h (hAuthConn h) inScope [] (hClient h) `shouldReturn` 200
    it "(O1) on plain, the session's own request with no expires_at -> 400 invalid_request; with one -> 200" $ do
      h <- onSession ChanPlain
      reqOn h (hAuthConn h) inScope [] (hClient h) `shouldReturn` (400, Just "invalid_request")
      fst <$> reqOn h (hAuthConn h) inScope [(VText "expires_at", VUInt future)] (hClient h) `shouldReturn` 200
    it "(O2) expires_at not an unsigned integer -> 400 invalid_request" $ do
      h <- onSession ChanEcs
      reqOn h (hAuthConn h) inScope [(VText "expires_at", VText "soon")] (hClient h) `shouldReturn` (400, Just "invalid_request")
    it "(O3) expired AND a signature by another key -> 401 (the signature first)" $ do
      h <- onSession ChanEcs
      fst <$> reqOn h (hAuthConn h) inScope [(VText "expires_at", VUInt past)] (seedIdentity 0x98) `shouldReturn` 401
    it "(O3′) expired AND out of scope -> 403 request_expired (before the capability check)" $ do
      h <- onSession ChanEcs
      reqOn h (hAuthConn h) outOfScope [(VText "expires_at", VUInt past)] (hClient h) `shouldReturn` (403, Just "request_expired")
    it "(O4) once AND out of scope -> 403 capability_denied (501 only after authorization)" $ do
      h <- onSession ChanEcs
      reqOn h (hAuthConn h) outOfScope [(VText "once", VBool True), (VText "expires_at", VUInt future)] (hClient h) `shouldReturn` (403, Just "capability_denied")
    it "(O5) once, in scope -> 501 once_unsupported; never executed as if absent" $ do
      h <- onSession ChanEcs
      reqOn h (hAuthConn h) inScope [(VText "once", VBool True), (VText "expires_at", VUInt future)] (hClient h) `shouldReturn` (501, Just "once_unsupported")
    it "(O6) once with no expires_at -> 400 invalid_request" $ do
      h <- onSession ChanEcs
      reqOn h (hAuthConn h) inScope [(VText "once", VBool True)] (hClient h) `shouldReturn` (400, Just "invalid_request")
    it "(O7) once on an EXECUTE with no author -> 400 invalid_request, not 401" $ do
      h <- onSession ChanEcs
      let exec = withFields (makeExecuteTo' h) [(VText "once", VBool True), (VText "expires_at", VUInt future)]
      answer <$> dispatch (hPeer h) (hAuthConn h) (Envelope exec []) `shouldReturn` (400, Just "invalid_request")
  where
    makeExecuteTo' h =
      makeEntity
        "system/protocol/execute"
        ( VMap
            [ (VText "request_id", VText "u")
            , (VText "uri", VText (relPath h "system/tree"))
            , (VText "operation", VText "get")
            , (VText "params", entityToCbor (makeEntity "primitive/any" (VMap [])))
            ]
        )
