{-# LANGUAGE OverloadedStrings #-}

-- | K-29-1 alignment (output/scratch/align-brief.md): ONE reading per point the M1
-- builders split on, a row per reading. The census sees none of these.
--
--   AL-1 the deadline's place: 403 request_expired right after the request's own
--        signature, ahead of 401 unresolvable_grantee and 400 chain_depth_exceeded.
--   AL-2 @once: true@ with no @author@ is 400 invalid_request on ANY EXECUTE, a
--        connect operation (@renew@, @ping@) included.
--   AL-3 a frame that reads liberally as a response and fails the receive boundary
--        is discarded and counted, and NO frame is written back.
--   AL-4 a response is matched only when its @request_id@ AND its @request@ are the
--        outstanding call's.
--   AL-5 a response's signature is the one whose @target@ is the response root
--        (F127, §3.3; the legacy arm this row first pinned is gone with the switch).
--   AL-6 a mistyped EXECUTE is 400 invalid_request after 503 session_closing and
--        before the address gate.
--   (AL-7 is TypeRegistrySpec's three pinned digests, now the oracle's render.)
--
-- The fold (0.8.3.27, built to 0.8.3.28; arch's §2.1 delta from DRAFT 7):
--   FD-1 §4.2b item 3 / §5.2's order: the `once` step comes AFTER operation-existence
--        — a `once` request naming an operation the handler does not implement is
--        501 unsupported_operation (this peer offers no `once`, so nothing is ever
--        recorded; once_unsupported only for an operation that exists).
--   FD-2 §3.2, §4.2b item 1: `once: false` is the same request as no `once`; `once:
--        true` with no `author` is 400 invalid_request, before the signature step.
--   FD-3 §5.2's member types (F126): `deliver_to`, `resource`, `bounds` and `params`
--        are judged with the rest, and so is `deliver_token` (core -C Am. 9 row 66).
--   FD-4 §1.8 item 1 (mechanism (b) withdrawn): an UNREFERENCED mis-keyed `included`
--        entry is 400 hash_mismatch with no `request`, ending nothing at the caller.
--   FD-5 ECF 1.15 §4.5: a varint of more than nine bytes is malformed.
--   FD-7 §4.10 (g) / ENTITY-CHANNEL-TLS13.md §1: the tls13 handshake's own bytes
--        count against the pre-establishment budget (found in the post-fold review).
--   (§3a/K-1/K-2 on every binding, no switch: PlainSpec's T1-T5, K2-R, K2-I, and
--    ConnectOrderSpec (12). F127 is AL-5 above.)
--
-- PLANTS (each executed in a scratch copy, each must redden the rows named):
--   AL-1 judge the deadline after the chain step again           → (A1a) (A1b)
--   AL-2 drop the connect-arm once/author check                  → (A2)
--   AL-3 answer a boundary-failing response with §4.11's 400     → (A3)
--   AL-4 match by name alone                                     → (A4)
--   AL-5 'responseSignedBy' accepts a signature over ANY entity    → (A5a) (A5c)
--   AL-6 judge the mistyped root before session_closing          → (A6a)
--   AL-6 run the address gate ahead of the mistyped check        → (A6b)
--   FD-1 the `once` step back ahead of 'operationRefusal'          → (D1a)
--   FD-2 read `once: false` as `once`                             → (D2a)
--   FD-3 drop the struct members from 'executeMistyped'           → (D3a)
--   FD-3 leave `deliver_token` untyped again                      → (D3b)
--   FD-4 skip the key binding for an entry the request does not reference → (D4a)
--   FD-5 drop the nine-byte bound in 'varintDecode'               → (D5a)
--   FD-7 stop counting in 'tlsServerCounted''s backend             → (D7a)
module Align291Spec (spec) where

import Control.Concurrent (forkIO, threadDelay)
import Control.Concurrent.MVar
import Control.Exception (bracket)
import qualified Data.ByteString as BS
import Data.IORef
import Data.Word (Word64)
import Data.Text (Text)
import Network.Socket
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Session (Channel, PlainRead (..), newChannel, newClearChannel, plainResponder, readPlain, releaseOps, responderHandshake, sendFrameBytes)
import EntityCore.Transport
import EntityCore.Codec.Varint (varintDecode)
import qualified EntityCore.Tls13 as Tls
import EntityCore.Wire (envelopeOfFrame, executeMistyped, frameHeader, frameOfEnvelope, makeConnectExecute, makeExecute, makeResponse, parseFrameLength, preAdmissionRefusal)
import PeerHarness (H (..), capFor, dispatchRecorded, grantOf, newH, relPath, seedIdentity)

-- ── helpers ──────────────────────────────────────────────────────────────────

answer :: Maybe Envelope -> (Int, Maybe Text)
answer menv = case menv of
  Nothing -> (-1, Nothing)
  Just env ->
    let root = envRoot env
        res = field root "result" >>= either (const Nothing) Just . entityOfCbor
     in (maybe (-1) fromIntegral (uintField root "status"), res >>= (`textField` "code"))

within :: IO a -> IO a
within io = timeout (20 * 1000000) io >>= maybe (expectationFailure "timed out" >> error "timed out") pure

peerOf :: Int -> IO Peer
peerOf b = createPeer (BS.replicate 32 (fromIntegral b)) SeedPolicyStandard False

withListener :: Peer -> (Int -> IO a) -> IO a
withListener p act =
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) -> do
    _ <- forkIO (acceptLoopOn ServeEcs p ls)
    act port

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

label :: OutboundResult -> String
label r = case r of
  OutReply e -> "reply " ++ show (answer (Just e))
  OutBroken -> "connection_broken"
  OutNotAdmitted -> "not admitted"
  OutTimedOut -> "timed out"
  _ -> "unavailable"

-- | A scripted responder over @chan@ (as PlainSpec's): the channel, a genuine first
-- frame, @authenticate@ through the peer's real dispatch answered SIGNED, then
-- @andThen@ on the next request; its result is put in @out@.
scripted :: Peer -> ChannelKind -> Socket -> MVar a -> (Channel -> IO a) -> IO ()
scripted p chan ls out andThen = do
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
          resp <- dispatchRecorded p conn auth
          mapM_ (\o -> signResponseEnv p (Just (envelopeName auth)) o >>= writeEnv ch) resp
          andThen ch >>= putMVar out
          threadDelay 5000000
          close sock

-- | A real initiator established against 'scripted'; one renew with a 1.5 s
-- deadline. The responder runs @onRequest@ on it. Answers the outcome, the
-- initiator's discard count after the responder's step finished, and that step's
-- result.
outcomeWith :: ChannelKind -> (Peer -> Channel -> Envelope -> IO a) -> IO (OutboundResult, Int, a)
outcomeWith chan onRequest = do
  server <- peerOf 0xa2
  client <- peerOf 0xa3
  out <- newEmptyMVar
  bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) -> do
    _ <- forkIO (scripted server chan ls out (\ch -> readEnv ch >>= maybe (error "no request") (onRequest server ch)))
    Right d <- dialSessionVia (if chan == ChanPlain then BindPlain else BindEcs) client "127.0.0.1" port (DialPeer (peerLocal server))
    r <- sendOverWithin (dHandle d) (Just 1500) (Envelope (makeConnectExecute "r-out" "renew" (makeEntity "primitive/any" (VMap []))) [])
    a <- takeMVar out
    n <- discardCount (dHandle d)
    pure (r, n, a)

-- | Does a frame come back within 2.5 s (past the caller's 1.5 s deadline)?
frameBack :: Channel -> IO Bool
frameBack ch = maybe False (maybe False (const True)) <$> timeout 2500000 (readEnv ch)

-- | A 200 to @req@ with request_id @rid@, unsigned, naming nothing.
respTo :: Text -> Envelope
respTo rid = Envelope (makeResponse rid 200 (makeEntity "primitive/any" (VMap []))) []

ridOf :: Envelope -> Text
ridOf req = maybe "" id (textField (envRoot req) "request_id")

-- ── in-process: authored requests on the harness's established session ──────

future, past :: Word64
future = 4102444800000
past = 1000

-- | A tree get by the harness client under capability @cap@ (its chain in
-- @chain@), with @extra@ data members, signed by @signer@.
reqWith :: H -> Entity -> [Entity] -> [(Value, Value)] -> Identity -> IO (Int, Maybe Text)
reqWith h cap chain extra signer = do
  let cl = hClient h
      res = VMap [(VText "targets", VArray [VText "system/type/primitive/any"])]
      exec = withFields (makeExecute "al1" (relPath h "system/tree") "get" (makeEntity "primitive/any" (VMap [])) (Just res) (idIdentityHash cl) (Just (entHash cap))) extra
      sig = signEntity signer exec
      inc = [(idIdentityHash cl, idPeerEntity cl), (entHash sig, sig), (entHash cap, cap), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))] ++ [(entHash e, e) | e <- chain]
  answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec inc)

-- | 'reqWith' naming the operation.
reqOp :: H -> Text -> Entity -> [Entity] -> [(Value, Value)] -> Identity -> IO (Int, Maybe Text)
reqOp h op cap chain extra signer = do
  let cl = hClient h
      res = VMap [(VText "targets", VArray [VText "system/type/primitive/any"])]
      exec = withFields (makeExecute "fd1" (relPath h "system/tree") op (makeEntity "primitive/any" (VMap [])) (Just res) (idIdentityHash cl) (Just (entHash cap))) extra
      sig = signEntity signer exec
      inc = [(idIdentityHash cl, idPeerEntity cl), (entHash sig, sig), (entHash cap, cap), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))] ++ [(entHash e, e) | e <- chain]
  answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec inc)

treeGet :: Value
treeGet = grantOf ["system/tree"] ["get"] ["system/type/*"]

-- | A root token by the peer whose grantee is the all-zero hash (not well formed:
-- 401 unresolvable_grantee at the chain step), and its signature.
unresolvableCap :: H -> (Entity, Entity)
unresolvableCap h =
  let tok =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash (hOwner h)))
              , (VText "grantee", VBytes (BS.replicate 33 0))
              , (VText "grants", VArray [treeGet])
              , (VText "created_at", VUInt 1)
              ]
          )
   in (tok, signEntity (hOwner h) tok)

-- | A chain of 67 tokens (66 parents above the leaf: over §4.10(b)'s 64). Answers
-- the leaf and every ancestor.
deepChain :: H -> (Entity, [Entity])
deepChain h =
  let (root, rootSig) = capFor h [treeGet]
      step prev _ =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash (hClient h)))
              , (VText "grantee", VBytes (idIdentityHash (hClient h)))
              , (VText "grants", VArray [treeGet])
              , (VText "created_at", VUInt 1)
              , (VText "parent", VBytes (entHash prev))
              ]
          )
      toks = scanl step root [1 .. 66 :: Int]
   in (last toks, rootSig : init toks)

spec :: Spec
spec = describe "K-29-1 alignment and the 0.8.3.27 fold (AL-1 .. AL-6, FD-1 .. FD-5)" $ do
  describe "AL-1: 403 request_expired is judged right after the request's own signature" $ do
    it "(A1a) expired, the capability's grantee does not resolve -> 403 request_expired (unexpired: 401 unresolvable_grantee)" $ do
      h <- newH False
      let (cap, capSig) = unresolvableCap h
      reqWith h cap [capSig] [(VText "expires_at", VUInt future)] (hClient h) `shouldReturn` (401, Just "unresolvable_grantee")
      reqWith h cap [capSig] [(VText "expires_at", VUInt past)] (hClient h) `shouldReturn` (403, Just "request_expired")
    it "(A1b) expired, the chain over-deep -> 403 request_expired (unexpired: 400 chain_depth_exceeded)" $ do
      h <- newH False
      let (leaf, chain) = deepChain h
      reqWith h leaf chain [(VText "expires_at", VUInt future)] (hClient h) `shouldReturn` (400, Just "chain_depth_exceeded")
      reqWith h leaf chain [(VText "expires_at", VUInt past)] (hClient h) `shouldReturn` (403, Just "request_expired")
    it "(A1c) expired, the author's signature bad -> 401 authentication_failed (unchanged)" $ do
      h <- newH False
      let (cap, capSig) = unresolvableCap h
      reqWith h cap [capSig] [(VText "expires_at", VUInt past)] (seedIdentity 0x98) `shouldReturn` (401, Just "authentication_failed")

  describe "AL-2 (withdrawn at 0.8.3.40): once is an unknown member, connect operations included" $
    -- 0.8.3.40: `once` left the core, so a renew carrying `once: true` is served (§2.10).
    -- BEFORE (until 2026-12-01): 400 invalid_request (AL-2, then D-7 at §4.7 step 4).
    it "(A2) an established session's renew carrying once: true -> 200, signed and named; ping, unimplemented: 501; once: false -> 200" $ within $ do
      server <- peerOf 0xa4
      client <- peerOf 0xa5
      withListener server $ \port -> do
        Right d <- dialSessionVia BindEcs client "127.0.0.1" port (DialPeer (peerLocal server))
        let renew rid extra = Envelope (withFields (makeConnectExecute rid "renew" (makeEntity "primitive/any" (VMap []))) extra) []
            -- Amendment DRAFT 3 D-13: a connect EXECUTE is never SENT with
            -- expires_at, so this client refuses the two expires_at arms unsent
            -- (asserted below); the receiver's order for them (501 before step 4)
            -- is Amend3Spec (D13b) (D13c).
            ping = Envelope (withFields (makeConnectExecute "a2-ping" "ping" (makeEntity "primitive/any" (VMap []))) [(VText "once", VBool True)]) []
            ask env = do
              r <- sendOverWithin (dHandle d) (Just 3000) env
              case r of
                OutReply e -> do
                  bytesField (envRoot e) "request" `shouldBe` Just (envelopeName env)
                  responseSignedBy (remotePeerEntity (dRemote d)) e `shouldReturn` True
                  pure (answer (Just e))
                other -> expectationFailure ("want a reply, got " ++ label other) >> pure (-1, Nothing)
        fst <$> ask (renew "a2-false" [(VText "once", VBool False)]) `shouldReturn` 200
        fst <$> ask (renew "a2-true" [(VText "once", VBool True)]) `shouldReturn` 200
        refused <- sendOverWithin (dHandle d) (Just 3000) (renew "a2-true-exp" [(VText "once", VBool True), (VText "expires_at", VUInt future)])
        (case refused of OutRefused _ -> True; _ -> False) `shouldBe` True
        ask ping `shouldReturn` (501, Just "unsupported_operation")

  describe "AL-3: a response that fails the receive boundary is discarded and counted, with no frame back" $ do
    it "(A3) a genuine signed, named response with an extra key in its envelope map -> no frame written back, timed out, the discard counter rises" $ within $ do
      (r, n, back) <- outcomeWith ChanPlain $ \p ch req -> do
        genuine <- signResponseEnv p (Just (envelopeName req)) (respTo (ridOf req))
        let payload = case envelopeToCbor genuine of
              VMap kvs -> encode (VMap (kvs ++ [(VText "zz", VUInt 1)]))
              v -> encode v
        _ <- sendFrameBytes ch (frameHeader (BS.length payload) <> payload)
        frameBack ch
      (label r, back, n >= 1) `shouldBe` ("timed out", False, True)
    it "(A3′) antecedent: a frame that is not CBOR at all is still answered (§4.11's 400)" $ within $ do
      (_, _, back) <- outcomeWith ChanPlain $ \_ ch _ -> do
        _ <- sendFrameBytes ch (frameHeader 3 <> BS.pack [0xff, 0xff, 0xff])
        frameBack ch
      back `shouldBe` True

  describe "AL-4: a response is matched by request_id AND request" $ do
    it "(A4) a signed response naming the outstanding envelope but carrying another request_id -> discarded, timed out" $ within $ do
      (r, n, ()) <- outcomeWith ChanPlain $ \p ch req -> do
        e <- signResponseEnv p (Just (envelopeName req)) (respTo "not-r-out")
        writeEnv ch e >> pure ()
      (label r, n >= 1) `shouldBe` ("timed out", True)
    it "(A4′) antecedent: the same with the outstanding request_id -> accepted" $ within $ do
      (r, n, ()) <- outcomeWith ChanPlain $ \p ch req -> do
        e <- signResponseEnv p (Just (envelopeName req)) (respTo (ridOf req))
        writeEnv ch e >> pure ()
      (take 5 (label r), n) `shouldBe` ("reply", 0)

  describe "AL-5 (F127, §3.3): the response's signature is the one over the response root" $ do
    it "(A5a) named, validly signed by the responder over a grant token only, none over the root -> discarded, timed out" $ within $ do
      (r, n, ()) <- outcomeWith ChanEcs $ \p ch req -> do
        let other = makeEntity "system/capability/grant" (VMap [(VText "token", VBytes (BS.cons 0x00 (BS.replicate 32 0x5a)))])
            s = signEntity (peerIdentity p) other
            Envelope root _ = respTo (ridOf req)
            named = withFields root [(VText "request", VBytes (envelopeName req))]
        writeEnv ch (Envelope named [(entHash other, other), (entHash s, s)]) >> pure ()
      (label r, n >= 1) `shouldBe` ("timed out", True)
    it "(A5b) no request, a signature over the ROOT -> discarded (a response with no request ends nothing)" $ within $ do
      (r, n, ()) <- outcomeWith ChanEcs $ \p ch req -> do
        let Envelope root _ = respTo (ridOf req)
            s = signEntity (peerIdentity p) root
        writeEnv ch (Envelope root [(entHash s, s)]) >> pure ()
      (label r, n >= 1) `shouldBe` ("timed out", True)
    it "(A5c) the caller's test, in process: another entity's signature -> Left; the root's -> Right its request" $ do
      let ident = seedIdentity 0x44
          Envelope root0 _ = respTo "x"
          name = BS.cons 0x00 (BS.replicate 32 0x33)
          root = withFields root0 [(VText "request", VBytes name)]
          other = makeEntity "primitive/any" (VMap [(VText "k", VUInt 1)])
          sOther = signEntity ident other
          sRoot = signEntity ident root
      a <- responseAcceptable (idPeerEntity ident) (Envelope root [(entHash other, other), (entHash sOther, sOther)])
      b <- responseAcceptable (idPeerEntity ident) (Envelope root [(entHash sRoot, sRoot)])
      (either (const "rejected") (const "accepted") a, b) `shouldBe` ("rejected" :: String, Right name)

  describe "AL-6: a mistyped EXECUTE, after session_closing and before the address gate" $ do
    let mistyped uri =
          makeEntity
            "system/protocol/execute"
            (VMap [(VText "request_id", VText "a6"), (VText "uri", VText uri), (VText "operation", VUInt 5)])
    it "(A6a) the admission decision: closing + mistyped -> 503 session_closing; open + mistyped -> 400 invalid_request; after this side's CLOSE -> discarded" $
      [admission False True (mistyped "/x"), admission False False (mistyped "/x"), admission True True (mistyped "/x")]
        `shouldBe` [AdmitRefuse 503 "session_closing", AdmitRefuse 400 "invalid_request", AdmitDiscard]
    it "(A6b) a mistyped operation whose uri also fails the address gate -> 400 invalid_request, signed and named (well-typed: 400 invalid_path)" $ within $ do
      server <- peerOf 0xa6
      client <- peerOf 0xa7
      withListener server $ \port -> do
        Right d <- dialSessionVia BindEcs client "127.0.0.1" port (DialPeer (peerLocal server))
        let bad = Envelope (mistyped "/foo/bar") []
            typed = Envelope (makeEntity "system/protocol/execute" (VMap [(VText "request_id", VText "a6t"), (VText "uri", VText "/foo/bar"), (VText "operation", VText "get"), (VText "params", entityToCbor (makeEntity "primitive/any" (VMap [])))])) []
            ask env = do
              r <- sendOverWithin (dHandle d) (Just 3000) env
              case r of
                OutReply e -> do
                  bytesField (envRoot e) "request" `shouldBe` Just (envelopeName env)
                  responseSignedBy (remotePeerEntity (dRemote d)) e `shouldReturn` True
                  pure (answer (Just e))
                other -> expectationFailure ("want a reply, got " ++ label other) >> pure (-1, Nothing)
        ask typed `shouldReturn` (400, Just "invalid_path")
        ask bad `shouldReturn` (400, Just "invalid_request")

  -- ── the fold (0.8.3.27) ────────────────────────────────────────────────────
  describe "FD-1 (§4.2b item 3, §5.2): the once step comes after operation-existence" $ do
    let both = grantOf ["system/tree"] ["get", "frobnicate"] ["system/type/*"]
        onceOn h op extra = do
          let (cap, capSig) = capFor h [both]
          reqOp h op cap [capSig] extra (hClient h)
    it "(D1a) once: true on an operation the tree handler does not implement -> 501 unsupported_operation, not once_unsupported" $ do
      h <- newH False
      onceOn h "frobnicate" [(VText "once", VBool True), (VText "expires_at", VUInt future)] `shouldReturn` (501, Just "unsupported_operation")
    -- 0.8.3.40: the `once` step is gone; BEFORE (until 2026-12-01): 501 once_unsupported.
    it "(D1b) once: true on an operation it implements -> 200, served as if absent (0.8.3.40)" $ do
      h <- newH False
      fst <$> onceOn h "get" [(VText "once", VBool True), (VText "expires_at", VUInt future)] `shouldReturn` 200
    it "(D1c) the antecedents: without once, frobnicate is 501 unsupported_operation and get is 200" $ do
      h <- newH False
      onceOn h "frobnicate" [] `shouldReturn` (501, Just "unsupported_operation")
      fst <$> onceOn h "get" [] `shouldReturn` 200

  describe "FD-2 (§3.2, §4.2b item 1): once: false is absent; once: true needs an author" $ do
    it "(D2a) an authored tree get with once: false -> 200, as with no once" $ do
      h <- newH False
      let (cap, capSig) = capFor h [treeGet]
      fst <$> reqWith h cap [capSig] [(VText "once", VBool False)] (hClient h) `shouldReturn` 200
    -- 0.8.3.40: `once` no longer needs an author; with none the request is 401, as
    -- without `once`. BEFORE (until 2026-12-01): 400 invalid_request at structure.
    it "(D2b) a tree get with NO author and once: true -> 401, as with no once (0.8.3.40)" $ do
      h <- newH False
      let exec = withFields (makeExecute "d2b" (relPath h "system/tree") "get" (makeEntity "primitive/any" (VMap [])) Nothing (BS.cons 0x00 (BS.replicate 32 0)) Nothing) []
          noAuthor = makeEntity (entType exec) (case entData exec of
            VMap kvs -> VMap ([kv | kv@(k, _) <- kvs, k /= VText "author", k /= VText "capability"] ++ [(VText "once", VBool True), (VText "expires_at", VUInt future)])
            v -> v)
      fst . answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope noAuthor []) `shouldReturn` 401

  describe "FD-3 (§5.2 member types, F126): every declared member of an EXECUTE, and only those" $ do
    -- (core 0.8.4.13 §5.2: an absent required member is mistyped, so the base carries
    -- params unless a row sets it; before 2026-12-09 it omitted it.)
    let exec extra = makeEntity "system/protocol/execute" (VMap ([(VText "request_id", VText "d3"), (VText "uri", VText "/x"), (VText "operation", VText "get")] ++ [p | p <- [(VText "params", entityToCbor (makeEntity "primitive/any" (VMap [])))], fst p `notElem` map fst extra] ++ extra))
    it "(D3a) deliver_to, resource, bounds or params of the wrong type -> mistyped (400 invalid_request at admission)" $
      [ admission False False (exec [(VText k, VText "not a map")]) | k <- ["deliver_to", "resource", "bounds", "params"] ]
        `shouldBe` replicate 4 (AdmitRefuse 400 "invalid_request")
    -- core -C Am. 9 row 66: deliver_token is declared (system/hash, since 0.8.4.11 -E),
    -- so text is mistyped; an undeclared member stays open. BEFORE (until 2026-12-21):
    -- "deliver_token is not an EXECUTE member", any value admitted (F126's note).
    it "(D3b) deliver_token is declared: text is mistyped (row 66); an undeclared member is open, admitted" $
      [executeMistyped (exec [(VText "deliver_token", VText "text")]), executeMistyped (exec [(VText "x_extension_member", VText "text")]), executeMistyped (exec [(VText "deliver_to", VMap [(VText "uri", VText "/x")])])]
        `shouldBe` [True, False, False]

  describe "FD-4 (§1.8 item 1, §3.3): every included key is bound, referenced or not" $ do
    it "(D4a) a renew carrying one UNREFERENCED mis-keyed entry -> refused at the boundary with no request: the wait is not ended (timed out), a discard is counted" $ within $ do
      server <- peerOf 0xa8
      client <- peerOf 0xa9
      withListener server $ \port -> do
        Right d <- dialSessionVia BindEcs client "127.0.0.1" port (DialPeer (peerLocal server))
        let stray = makeEntity "primitive/any" (VMap [(VText "x", VUInt 1)])
            renew rid inc = Envelope (makeConnectExecute rid "renew" (makeEntity "primitive/any" (VMap []))) inc
        ok <- sendOverWithin (dHandle d) (Just 3000) (renew "d4-ok" [(entHash stray, stray)])
        fmap (fst . answer . Just) (case ok of OutReply e -> Just e; _ -> Nothing) `shouldBe` Just 200
        r <- sendOverWithin (dHandle d) (Just 1500) (renew "d4-bad" [(BS.cons 0x00 (BS.replicate 32 0xab), stray)])
        n <- discardCount (dHandle d)
        (label r, n >= 1) `shouldBe` ("timed out", True)
    it "(D4b) the code the boundary assigns that frame: 400 hash_mismatch" $ do
      let stray = makeEntity "primitive/any" (VMap [(VText "x", VUInt 1)])
          env = Envelope (makeConnectExecute "d4" "renew" (makeEntity "primitive/any" (VMap []))) [(BS.cons 0x00 (BS.replicate 32 0xab), stray)]
      either (preAdmissionRefusal . Right) (const (0, "decoded")) (envelopeOfFrame (encode (envelopeToCbor env)))
        `shouldBe` (400, "hash_mismatch")

  describe "FD-5 (ECF 1.15 §4.5): a varint is at most nine bytes" $ do
    it "(D5a) ten bytes -> malformed; nine bytes -> decodes" $
      ( either (const "refused") (const "decoded") (varintDecode (BS.replicate 9 0x81 <> BS.pack [0x01]))
      , either (const "refused") (const "decoded") (varintDecode (BS.replicate 8 0x81 <> BS.pack [0x01])) )
        `shouldBe` ("refused" :: String, "decoded" :: String)
    it "(D5b) a root content_hash whose format varint is ten bytes -> 400 invalid_request (does not decode), not unsupported_content_hash_format" $ do
      let root = makeEntity "primitive/any" (VMap [])
          long = BS.replicate 9 0x81 <> BS.pack [0x01] <> BS.drop 1 (entHash root)
          payload = encode (VMap [(VText "root", VMap [(VText "type", VText "primitive/any"), (VText "data", VMap []), (VText "content_hash", VBytes long)])])
      either (preAdmissionRefusal . Right) (const (0, "decoded")) (envelopeOfFrame payload)
        `shouldBe` (400, "invalid_request")

  describe "FD-7 (§4.10 (g), ENTITY-CHANNEL-TLS13.md §1): the TLS handshake counts against the pre-establishment budget" $ do
    let handshakeUnder budgetBytes = bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) -> do
          cred <- Tls.newServerCred
          out <- newEmptyMVar
          _ <- forkIO $ do
            (sock, _) <- accept ls
            budget <- newIORef budgetBytes
            r <- Tls.tlsServerCounted Tls.defaultTlsOpts cred budget sock
            putMVar out (either (const False) (const True) r)
            close sock
          addr : _ <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just "127.0.0.1") (Just (show port))
          c <- socket (addrFamily addr) Stream defaultProtocol
          connect c (addrAddress addr)
          _ <- forkIO (Tls.tlsClient Tls.defaultTlsOpts c >> pure ())
          r <- timeout (10 * 1000000) (takeMVar out)
          close c
          pure r
    it "(D7a) a budget smaller than the ClientHello -> the responder's handshake fails; the 64 KiB default -> it completes" $ within $ do
      small <- handshakeUnder 512
      full <- handshakeUnder preEstablishmentBytes
      (small, full) `shouldBe` (Just False, Just True)

