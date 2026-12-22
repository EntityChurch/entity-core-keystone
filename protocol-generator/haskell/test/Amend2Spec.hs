{-# LANGUAGE OverloadedStrings #-}

-- | K-31-1: amendment DRAFT 2 of
-- @PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF@
-- (entity-core-protocol @dev@ @ 2afb584). One group per ruling, each citing its id.
-- Rows that cross a socket use 'WireHarness' (the transport's admission runs there,
-- in-process 'dispatch' does not).
--
--   F128 resource admission (400 invalid_path) precedes handler resolution and scope
--   D-1  before establishment an authenticate is named by uri + operation; the rest
--        is member types, refused as §4.7 refuses an authenticate
--   D-2  member types through every type §3.2 names; params is a binding core/entity
--   D-4  receive-boundary causes are cause-major, independent of key order
--   D-5  any verifying author signature over the root suffices
--   D-6  a connect EXECUTE with author / capability is 400; and is never SENT so
--   D-7  once: true on a connect operation is judged at §4.7 step 4
--   D-8  a refusal that read no request_id carries ""; a sender never writes ""
--   D-9  core member types judges only §3.2's members
--   F135 a zero-hash leaf grantee is 401
--   Part B a compiled handler's grant scope is empty iff requested and internal are
--        each absent or empty; any other absent or failing grant is 403
--   §3.9 a zero authenticate grant.token is 400 invalid_request
--
-- PLANTS (each executed in a scratch copy, each must redden the rows named):
--   F128 drop the resource-admission arm in 'dispatch'                → (F128a) (F128b)
--   D-1  drop the pre-establishment "authenticate && mistyped" arm   → (D1a)
--   D-2  judge params / resource as maps only in 'executeMistyped'    → (D2a) (D2b) (D2c) (D2d)
--   D-4  entity-major 'envelopeOfCbor' (each entry through every test) → (D4a)
--   D-5  'verifyRequest' takes the FIRST signature over the root       → (D5a)
--   D-6  drop 'connectStructureRefusal''s author/capability arm        → (D6a)
--   D-6  drop 'outboundDispatch''s connect branch                      → (D6c)
--   D-7  the once/no-author check back ahead of 'connectHandler'       → (D7a)
--   D-8  drop the empty-request_id arm of 'senderRefusal'              → (D8b)
--   D-9  leave deliver_token untyped in 'executeMistyped' (P-D9)       → (D9a) (D9b)
--   F135 a zero grantee read as a well-formed non-author (403)         → (F135)
--   B    the truthiness reading of the grant scope                     → (Ba)
module Amend2Spec (spec) where

import qualified Data.ByteString as BS
import Data.IORef
import Data.Text (Text)
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Capability (grantPathFor)
import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer
import EntityCore.SeedPolicy (SeedPolicy (..))
import qualified EntityCore.Store as Store
import EntityCore.Transport
import EntityCore.Wire (envelopeOfFrame, executeMistyped, makeConnectExecute, makeExecute, makeExecuteTo, preAdmissionRefusal, senderRefusal)
import PeerHarness (H (..), capFor, dispatchRecorded, grantOf, newH, relPath, seedIdentity)
import WireHarness

-- ── helpers ──────────────────────────────────────────────────────────────────

within :: IO a -> IO a
within io = timeout (30 * 1000000) io >>= maybe (expectationFailure "timed out" >> error "timed out") pure

answer :: Maybe Envelope -> (Int, Maybe Text)
answer menv = case menv of
  Nothing -> (-1, Nothing)
  Just env ->
    let root = envRoot env
        res = field root "result" >>= either (const Nothing) Just . entityOfCbor
     in (maybe (-1) fromIntegral (uintField root "status"), res >>= (`textField` "code"))

-- | Replace (or add) members of an entity's @data@; the hash is recomputed.
setMembers :: Entity -> [(Value, Value)] -> Entity
setMembers e extra = case entData e of
  VMap kvs -> makeEntity (entType e) (VMap ([kv | kv@(k, _) <- kvs, k `notElem` map fst extra] ++ extra))
  _ -> e

wide :: Value
wide =
  VMap
    [ (VText k, VMap [(VText "include", VArray (map VText v))])
    | (k, v) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["*", "/*/*"]), ("peers", ["*"])]
    ]

narrow :: Value
narrow = grantOf ["system/tree"] ["get"] ["system/type/*"]

ownerUri :: Text -> Text
ownerUri rel = "/" <> idPeerId peerOwner <> "/" <> rel

-- | An authored EXECUTE frame by 'helloIdentity' under a token from the listening
-- peer granting @grants@, with @extra@ data members replacing the built ones, and
-- @signed@ choosing whether the author's signature is carried.
authored :: Bool -> [Value] -> Text -> Text -> Text -> Maybe Value -> [(Value, Value)] -> [(BS.ByteString, Entity)] -> BS.ByteString
authored signed grants rid uri op resource extra extraInc =
  let cl = helloIdentity
      owner = peerOwner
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
      exec0 = makeExecuteTo (Just (idPeerId owner)) rid uri op (makeEntity "primitive/any" (VMap [])) resource (idIdentityHash cl) (Just (entHash tok))
      exec = setMembers exec0 extra
      execSig = signEntity cl exec
      inc =
        [(idIdentityHash cl, idPeerEntity cl), (entHash tok, tok), (entHash tokSig, tokSig), (idIdentityHash owner, idPeerEntity owner)]
          ++ [(entHash execSig, execSig) | signed]
          ++ extraInc
   in encode (envelopeToCbor (Envelope exec inc))

-- | One request on a fresh established raw session at a fresh listening peer.
onWire :: BS.ByteString -> IO Answer
onWire frame = withListeningPeer $ \_ port -> withEstConn port $ \w -> rxSend w frame

code :: Answer -> (Int, Text)
code a = case a of Answer s c _ -> (s, c); NoFrame -> (-1, "NO FRAME")

-- | Does the raw session end (no further frame, the transport closes) within 5 s?
sessionEnds :: WConn -> IO Bool
sessionEnds w = do
  g <- readFrameW 5000000 w
  pure $ case g of
    GotClose -> True
    GotEof -> True
    _ -> False

-- | The listening peer's authenticate frame for 'helloIdentity', its root's
-- members replaced by @extra@ (the proof covers the authenticate params, not the
-- EXECUTE root, so it still verifies).
authWith :: WConn -> Text -> [(Value, Value)] -> BS.ByteString
authWith w rid extra =
  case envelopeOfFrame (authFrameAs helloIdentity (wBinding w) rid) of
    Right (Envelope root inc) -> encode (envelopeToCbor (Envelope (setMembers root extra) inc))
    Left e -> error (show e)

-- | A connect EXECUTE on the harness's ESTABLISHED in-process connection.
connectOn :: H -> Text -> [(Value, Value)] -> IO (Int, Maybe Text)
connectOn h op extra = do
  let exec = setMembers (makeConnectExecute ("c-" <> op) op (makeEntity "primitive/any" (VMap []))) extra
  answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec [])

-- | A tree get by the harness client with the given signatures in the given order.
withSigs :: H -> (Entity -> [Entity]) -> IO (Int, Maybe Text)
withSigs h sigsFor = do
  let cl = hClient h
      (cap, capSig) = capFor h [narrow]
      res = VMap [(VText "targets", VArray [VText "system/type/primitive/any"])]
      exec = makeExecute "d5" (relPath h "system/tree") "get" (makeEntity "primitive/any" (VMap [])) (Just res) (idIdentityHash cl) (Just (entHash cap))
      inc =
        [(idIdentityHash cl, idPeerEntity cl), (entHash cap, cap), (entHash capSig, capSig), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))]
          ++ [(entHash s, s) | s <- sigsFor exec]
  answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec inc)

-- | A signature entity by @signer@ (hash) over @target@ with the given bytes.
sigEnt :: BS.ByteString -> BS.ByteString -> BS.ByteString -> Entity
sigEnt target signer bytes =
  makeEntity "system/signature" (VMap [(VText "target", VBytes target), (VText "signer", VBytes signer), (VText "signature", VBytes bytes)])

boundary :: Value -> (Int, Text)
boundary v = either (preAdmissionRefusal . Right) (const (0, "decoded")) (envelopeOfFrame (encode v))

spec :: Spec
spec = describe "K-31-1: amendment DRAFT 2 (the fold corrected where it contradicts itself)" $ do
  -- ── F128 ─────────────────────────────────────────────────────────────────
  describe "F128 / CORE-TREE-PATH-FLEX-1: resource admission (400 invalid_path) precedes handler resolution and scope" $ do
    it "(F128a) a `../system/tree` target -> 400 invalid_path under a covering grant AND under one that covers nothing (was 403)" $ within $ do
      let res = Just (VMap [(VText "targets", VArray [VText "../system/tree"])])
      a <- onWire (authored True [wide] "f128a" (ownerUri "system/tree") "get" res [] [])
      b <- onWire (authored True [narrow] "f128b" (ownerUri "system/tree") "get" res [] [])
      map code [a, b] `shouldBe` replicate 2 (400, "invalid_path")
    it "(F128b) the same target at a path with no handler -> 400 invalid_path (was 404); its antecedent, a good target there -> 404" $ within $ do
      let at t = authored True [wide] "f128c" (ownerUri "app/no-such-handler") "get" (Just (VMap [(VText "targets", VArray [VText t])])) [] []
      a <- onWire (at "../system/tree")
      b <- onWire (at "system/type/primitive/any")
      map code [a, b] `shouldBe` [(400, "invalid_path"), (404, "handler_not_found")]
    it "(F128c) antecedent: a good target under the covering grant -> 200; `./x` and `*/x` are inadmissible too" $ within $ do
      let at t = authored True [wide] "f128d" (ownerUri "system/tree") "get" (Just (VMap [(VText "targets", VArray [VText t])])) [] []
      rs <- mapM (onWire . at) ["system/type/primitive/any", "./x", "*/x"]
      map code rs `shouldBe` [(200, ""), (400, "invalid_path"), (400, "invalid_path")]

  -- ── D-1 ──────────────────────────────────────────────────────────────────
  describe "D-1: before establishment an authenticate is named by its uri and operation; its other members are member types" $ do
    it "(D1a) the first frame an authenticate whose audience is mistyped -> 400 invalid_request, then the session ends" $ within $
      withListeningPeer $ \_ port -> withConn port $ \w -> do
        a <- rxSend w (authWith w "d1a" [(VText "audience", VUInt 1)])
        ended <- sessionEnds w
        (code a, ended) `shouldBe` ((400, "invalid_request"), True)
    it "(D1b) the first frame an authenticate whose params is {} (D-2) -> 400 invalid_request, then the session ends" $ within $
      withListeningPeer $ \_ port -> withConn port $ \w -> do
        a <- rxSend w (authWith w "d1b" [(VText "params", VMap [])])
        ended <- sessionEnds w
        (code a, ended) `shouldBe` ((400, "invalid_request"), True)
    it "(D1c) the first frame at the connect uri whose operation is not text -> no frame, the session ends" $ within $
      withListeningPeer $ \_ port -> withConn port $ \w -> do
        a <- rxSend w (authWith w "d1c" [(VText "operation", VUInt 5)])
        ended <- sessionEnds w
        (show a, ended) `shouldBe` ("NO FRAME", True)
    it "(D1d) a SECOND authenticate whose audience is mistyped -> 400 invalid_request (an untyped one: 409)" $ within $
      withListeningPeer $ \_ port -> withEstConn port $ \w -> do
        a <- rxSend w (authWith w "d1d" [(VText "audience", VUInt 1)])
        b <- rxSend w (authWith w "d1e" [])
        map code [a, b] `shouldBe` [(400, "invalid_request"), (409, "connection_already_established")]

  -- ── D-2 ──────────────────────────────────────────────────────────────────
  describe "D-2: member types through every type §3.2 names; params is a core/entity whose content_hash binds it" $ do
    let res = Just (VMap [(VText "targets", VArray [VText "system/type/primitive/any"])])
        getWith rid extra = authored True [wide] rid (ownerUri "system/tree") "get" res extra []
    it "(D2a) params = {} -> 400 invalid_request (was 200)" $ within $
      (code <$> onWire (getWith "d2a" [(VText "params", VMap [])])) `shouldReturn` (400, "invalid_request")
    it "(D2b) params whose content_hash is false -> 400 invalid_request, never 500" $ within $ do
      let lying = VMap [(VText "type", VText "primitive/any"), (VText "data", VMap []), (VText "content_hash", VBytes (BS.cons 0x00 (BS.replicate 32 0x11)))]
      (code <$> onWire (getWith "d2b" [(VText "params", lying)])) `shouldReturn` (400, "invalid_request")
    it "(D2c) resource {targets: 5} -> 400 invalid_request (was 403); the well-typed antecedent -> 200" $ within $ do
      a <- onWire (getWith "d2c" [(VText "resource", VMap [(VText "targets", VUInt 5)])])
      b <- onWire (getWith "d2d" [])
      map code [a, b] `shouldBe` [(400, "invalid_request"), (200, "")]
    it "(D2d) the declared types, in full: resource-target, bounds, delivery-spec, core/entity" $ do
      -- (core 0.8.4.13 §5.2: an absent required member is mistyped, so every fixture
      -- carries params; before 2026-12-09 these omitted it.)
      let ex extra = makeEntity "system/protocol/execute" (VMap ([(VText "request_id", VText "d2"), (VText "uri", VText "/x"), (VText "operation", VText "get")] ++ [(VText "params", good) | VText "params" `notElem` map fst extra] ++ extra))
          good = entityToCbor (makeEntity "primitive/any" (VMap []))
          rows =
            [ ("resource targets absent", [(VText "resource", VMap [(VText "exclude", VArray [VText "a"])])], True)
            , ("resource targets [1]", [(VText "resource", VMap [(VText "targets", VArray [VUInt 1])])], True)
            , ("resource exclude \"a\"", [(VText "resource", VMap [(VText "targets", VArray [VText "a"]), (VText "exclude", VText "a")])], True)
            , ("resource ok", [(VText "resource", VMap [(VText "targets", VArray [VText "a"]), (VText "exclude", VArray [VText "b"])])], False)
            , ("bounds ttl text", [(VText "bounds", VMap [(VText "ttl", VText "x")])], True)
            , ("bounds visited [1]", [(VText "bounds", VMap [(VText "visited", VArray [VUInt 1])])], True)
            , ("bounds ok", [(VText "bounds", VMap [(VText "ttl", VUInt 1), (VText "chain_id", VText "c"), (VText "visited", VArray [VText "a"])])], False)
            , ("deliver_to {}", [(VText "deliver_to", VMap [])], True)
            , ("deliver_to uri 5", [(VText "deliver_to", VMap [(VText "uri", VUInt 5)])], True)
            , ("deliver_to ok", [(VText "deliver_to", VMap [(VText "uri", VText "/x"), (VText "operation", VText "o")])], False)
            , ("params {}", [(VText "params", VMap [])], True)
            , ("params ok", [(VText "params", good)], False)
            ]
      [(n, executeMistyped (ex m)) | (n, m, _) <- rows] `shouldBe` [(n, w) | (n, _, w) <- rows :: [(String, [(Value, Value)], Bool)]]
    it "(D2e) typing a path checks string-ness only: a `../x` target is well-typed, so it reaches admission (400 invalid_path)" $ do
      let ex = makeEntity "system/protocol/execute" (VMap [(VText "request_id", VText "d2"), (VText "uri", VText "/x"), (VText "operation", VText "get"), (VText "params", entityToCbor (makeEntity "primitive/any" (VMap []))), (VText "resource", VMap [(VText "targets", VArray [VText "../x"])])])
      executeMistyped ex `shouldBe` False

  -- ── D-4 ──────────────────────────────────────────────────────────────────
  describe "D-4: receive-boundary causes are cause-major, whatever the included keys' order" $ do
    let root = makeEntity "primitive/any" (VMap [])
        stray = makeEntity "primitive/any" (VMap [(VText "x", VUInt 1)])
        notEntity = VMap [(VText "type", VText ""), (VText "data", VMap []), (VText "content_hash", VBytes (BS.cons 0x00 (BS.replicate 32 0x22)))]
        low = BS.cons 0x00 (BS.replicate 32 0x01)
        high = BS.cons 0x00 (BS.replicate 32 0xfe)
        env inc = VMap [(VText "root", entityToCbor root), (VText "included", VMap inc)]
    it "(D4a) a not-entity entry and a mis-keyed entry -> 400 invalid_request with either key order (entity test before key binding)" $
      [ boundary (env [(VBytes low, notEntity), (VBytes high, entityToCbor stray)])
        , boundary (env [(VBytes low, entityToCbor stray), (VBytes high, notEntity)])
        ]
        `shouldBe` replicate 2 (400, "invalid_request")
    it "(D4b) the antecedents: the mis-keyed entry alone -> 400 hash_mismatch; the not-entity entry alone -> 400 invalid_request" $
      [boundary (env [(VBytes high, entityToCbor stray)]), boundary (env [(VBytes low, notEntity)])]
        `shouldBe` [(400, "hash_mismatch"), (400, "invalid_request")]
    it "(D4c) hash format over every hash before any binding: an unsupported-format key beside a mis-keyed entry -> 400 unsupported_content_hash_format, either order" $ do
      let fmt = BS.cons 0x05 (BS.replicate 32 0x33)
      [ boundary (env [(VBytes low, entityToCbor stray), (VBytes fmt, entityToCbor stray)])
        , boundary (env [(VBytes fmt, entityToCbor stray), (VBytes high, entityToCbor stray)])
        ]
        `shouldBe` replicate 2 (400, "unsupported_content_hash_format")

  -- ── D-5 ──────────────────────────────────────────────────────────────────
  describe "D-5: any verifying signature by the author over the root suffices; others are ignored" $ do
    it "(D5a) a forged author-signed signature beside the genuine one -> 200, in either order" $ do
      h <- newH False
      let cl = hClient h
          forged exec = sigEnt (entHash exec) (idIdentityHash cl) (BS.replicate 64 0x00)
      a <- withSigs h (\e -> [forged e, signEntity cl e])
      b <- withSigs h (\e -> [signEntity cl e, forged e])
      map fst [a, b] `shouldBe` [200, 200]
    it "(D5b) a third party's valid signature over the root, first, beside the author's -> 200" $ do
      h <- newH False
      let mallory = seedIdentity 0x9a
      fst <$> withSigs h (\e -> [signEntity mallory e, signEntity (hClient h) e]) `shouldReturn` 200
    it "(D5c) no verifying author signature (only a forged one, or only a third party's) -> 401 authentication_failed" $ do
      h <- newH False
      let cl = hClient h
      a <- withSigs h (\e -> [sigEnt (entHash e) (idIdentityHash cl) (BS.replicate 64 0x00)])
      b <- withSigs h (\e -> [signEntity (seedIdentity 0x9a) e])
      [a, b] `shouldBe` replicate 2 (401, Just "authentication_failed")

  -- ── D-6 ──────────────────────────────────────────────────────────────────
  describe "D-6: a connect EXECUTE carrying author or capability is 400 at §4.7 step 4, and is never sent" $ do
    it "(D6a) renew + author; + author, audience, expires_at, signature; + capability -> 400 invalid_request" $ do
      h <- newH False
      let cl = hClient h
          aH = VBytes (idIdentityHash cl)
      a <- connectOn h "renew" [(VText "author", aH)]
      b <- connectOn h "renew" [(VText "author", aH), (VText "audience", VText (peerLocal (hPeer h))), (VText "expires_at", VUInt 4102444800000)]
      c <- connectOn h "renew" [(VText "capability", VBytes (BS.cons 0x00 (BS.replicate 32 0x44)))]
      -- the signed form, through dispatch with the author's signature carried
      let exec = setMembers (makeConnectExecute "c-sig" "renew" (makeEntity "primitive/any" (VMap []))) [(VText "author", aH), (VText "audience", VText (peerLocal (hPeer h)))]
          sg = signEntity cl exec
      d <- answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec [(idIdentityHash cl, idPeerEntity cl), (entHash sg, sg)])
      [a, b, c, d] `shouldBe` replicate 4 (400, Just "invalid_request")
    it "(D6b) the antecedent: a bare renew -> 200; and §4.7's order: an unimplemented op + author -> 501, a second authenticate + author -> 409" $ do
      h <- newH False
      let aH = VBytes (idIdentityHash (hClient h))
      a <- connectOn h "renew" []
      b <- connectOn h "ping" [(VText "author", aH)]
      c <- connectOn h "authenticate" [(VText "author", aH)]
      [fst a, fst b, fst c] `shouldBe` [200, 501, 409]
    it "(D6c) the sender, on its GENERAL path: a dispatch-outbound naming system/protocol/connect is sent with no author, no capability and nothing included" $ do
      p <- createPeer (BS.replicate 32 0x71) SeedPolicyStandard False
      conn <- newConn
      sent <- newIORef Nothing
      writeIORef (connOutbound conn) (Just (\_ env -> writeIORef sent (Just env) >> pure OutTimedOut))
      let tok = makeEntity "system/capability/token" (VMap [(VText "grants", VArray [])])
      _ <- outboundDispatch p conn "system/protocol/connect" "renew" (makeEntity "primitive/any" (VMap [])) Nothing (Just tok) [] [] Nothing
      Just env <- readIORef sent
      let root = envRoot env
      (field root "author", field root "capability", length (envIncluded env), textField root "operation")
        `shouldBe` (Nothing, Nothing, 0, Just "renew")
    it "(D6d) the sender rule at the one send point: a connect EXECUTE with an author is refused unsent; a bare one passes" $ do
      let bare = makeConnectExecute "s1" "renew" (makeEntity "primitive/any" (VMap []))
          withA = setMembers bare [(VText "author", VBytes (BS.cons 0x00 (BS.replicate 32 1)))]
          withC = setMembers bare [(VText "capability", VBytes (BS.cons 0x00 (BS.replicate 32 1)))]
          absUri = setMembers withA [(VText "uri", VText (ownerUri "system/protocol/connect"))]
      map (maybe False (const True) . senderRefusal) [bare, withA, withC, absUri] `shouldBe` [False, True, True, True]
      within $ withListeningPeer $ \_ port -> do
        client <- createPeer (BS.replicate 32 0x72) SeedPolicyStandard False
        Right d <- dialSessionVia BindEcs client "127.0.0.1" port (DialPeer (idPeerId peerOwner))
        r <- sendOverWithin (dHandle d) (Just 2000) (Envelope withA [])
        n <- pendingCount (dHandle d)
        (case r of OutRefused _ -> True; _ -> False, n) `shouldBe` (True, 0)

  -- ── D-7 ──────────────────────────────────────────────────────────────────
  -- 0.8.3.40 (`once` leaves the core): D-7 is withdrawn. `once` is an unknown member,
  -- ignored (§2.10), so renew carrying it is served and `once: 5` is admitted. BEFORE
  -- (until 2026-12-01): renew 400 invalid_request; `once: 5` 400 at admission.
  describe "D-7 (withdrawn at 0.8.3.40): once: true on a connect operation changes nothing" $ do
    it "(D7a) unimplemented connect op -> 501 unsupported_operation; second authenticate -> 409; renew -> 200" $ do
      h <- newH False
      let o = [(VText "once", VBool True)]
      a <- connectOn h "ping" o
      b <- connectOn h "authenticate" o
      c <- connectOn h "renew" o
      (a, b, fst c) `shouldBe` ((501, Just "unsupported_operation"), (409, Just "connection_already_established"), 200)
    it "(D7b) once: 5 is an unknown member since 0.8.3.40: admitted" $
      admission False False (setMembers (makeConnectExecute "o5" "ping" (makeEntity "primitive/any" (VMap []))) [(VText "once", VUInt 5)])
        `shouldBe` Admit

  -- ── D-8 ──────────────────────────────────────────────────────────────────
  describe "D-8: a refusal that read no request_id carries \"\"; a sender never writes \"\"" $ do
    it "(D8a) an EXECUTE with request_id 7 and a mis-keyed entry -> 400 hash_mismatch, request_id present and \"\"" $ within $
      withListeningPeer $ \_ port -> withEstConn port $ \w -> do
        let stray = makeEntity "primitive/any" (VMap [(VText "x", VUInt 1)])
            exec = setMembers (makeConnectExecute "x" "renew" (makeEntity "primitive/any" (VMap []))) [(VText "request_id", VUInt 7)]
            payload = encode (envelopeToCbor (Envelope exec [(BS.cons 0x00 (BS.replicate 32 0xab), stray)]))
        menv <- rxSendEnv w payload
        (answer menv, field . envRoot <$> menv <*> pure "request_id") `shouldBe` ((400, Just "hash_mismatch"), Just (Just (VText "")))
    it "(D8b) the sender: an EXECUTE whose request_id is \"\" (or absent) is refused unsent" $ do
      let e0 = makeConnectExecute "" "renew" (makeEntity "primitive/any" (VMap []))
          e1 = makeEntity (entType e0) (case entData e0 of VMap kvs -> VMap [kv | kv@(k, _) <- kvs, k /= VText "request_id"]; v -> v)
          ok = makeConnectExecute "r" "renew" (makeEntity "primitive/any" (VMap []))
      map (maybe False (const True) . senderRefusal) [e0, e1, ok] `shouldBe` [True, True, False]
      within $ withListeningPeer $ \_ port -> do
        client <- createPeer (BS.replicate 32 0x73) SeedPolicyStandard False
        Right d <- dialSessionVia BindEcs client "127.0.0.1" port (DialPeer (idPeerId peerOwner))
        r <- sendOverWithin (dHandle d) (Just 2000) (Envelope e0 [])
        n <- pendingCount (dHandle d)
        (case r of OutRefused _ -> True; _ -> False, n) `shouldBe` (True, 0)
    it "(D8c) this peer's own request_ids are never empty (the outbound generator)" $ do
      c <- newConn
      ids <- mapM (const (nextOutRequestId c)) [1 .. 16 :: Int]
      filter (== "") ids `shouldBe` []

  -- ── D-9 ──────────────────────────────────────────────────────────────────
  describe "D-9: core member types judges only §3.2's members" $ do
    -- core -C Am. 9 row 66: deliver_token is a member §3.2 declares (system/hash), so a
    -- mistyped one is 400 invalid_request at member types, ahead of the signature.
    -- BEFORE (until 2026-12-21) (D9a) wanted 401 and (D9b) 200: D-9's reading from before
    -- deliver_token joined §3.2. The control is the spec's: the same failing request with
    -- no deliver_token (an undeclared member only) is 401.
    it "(D9a) a mistyped deliver_token on a request whose signature is absent -> 400 invalid_request (row 66)" $ within $ do
      let res = Just (VMap [(VText "targets", VArray [VText "system/type/primitive/any"])])
      a <- onWire (authored False [wide] "d9a" (ownerUri "system/tree") "get" res [(VText "deliver_token", VUInt 5), (VText "x_extension_member", VArray [])] [])
      code a `shouldBe` (400, "invalid_request")
    it "(D9a-c) CONTROL: the same failing request with no deliver_token -> 401 authentication_failed" $ within $ do
      let res = Just (VMap [(VText "targets", VArray [VText "system/type/primitive/any"])])
      a <- onWire (authored False [wide] "d9ac" (ownerUri "system/tree") "get" res [(VText "x_extension_member", VArray [])] [])
      code a `shouldBe` (401, "authentication_failed")
    it "(D9b) with the author's signature, a mistyped deliver_token is still 400 invalid_request (row 66)" $ within $ do
      let res = Just (VMap [(VText "targets", VArray [VText "system/type/primitive/any"])])
      a <- onWire (authored True [wide] "d9b" (ownerUri "system/tree") "get" res [(VText "deliver_token", VUInt 5)] [])
      code a `shouldBe` (400, "invalid_request")

  -- ── F135 ─────────────────────────────────────────────────────────────────
  describe "F135: a zero-hash leaf grantee is not a well-formed grantee (§3.9): 401" $
    it "(F135) the leaf's grantee is 33 zero bytes -> 401 unresolvable_grantee" $ do
      h <- newH False
      let tok =
            makeEntity
              "system/capability/token"
              ( VMap
                  [ (VText "granter", VBytes (idIdentityHash (hOwner h)))
                  , (VText "grantee", VBytes (BS.replicate 33 0))
                  , (VText "grants", VArray [narrow])
                  , (VText "created_at", VUInt 1)
                  ]
              )
          tokSig = signEntity (hOwner h) tok
          cl = hClient h
          res = VMap [(VText "targets", VArray [VText "system/type/primitive/any"])]
          exec = makeExecute "f135" (relPath h "system/tree") "get" (makeEntity "primitive/any" (VMap [])) (Just res) (idIdentityHash cl) (Just (entHash tok))
          sg = signEntity cl exec
          inc = [(idIdentityHash cl, idPeerEntity cl), (entHash sg, sg), (entHash tok, tok), (entHash tokSig, tokSig), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))]
      answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec inc) `shouldReturn` (401, Just "unresolvable_grantee")

  -- ── Part B ───────────────────────────────────────────────────────────────
  describe "Part B: a compiled handler's grant scope, and its absent or failing grant" $ do
    let x = VMap [(VText "handlers", VMap [])]
    it "(Ba) the grant scope is empty iff requested_scope and internal_scope are EACH absent or empty (no truthiness)" $
      [grantScopeEmpty [] Nothing, grantScopeEmpty [] (Just []), grantScopeEmpty [x] (Just []), grantScopeEmpty [] (Just [x]), grantScopeEmpty [x] Nothing]
        `shouldBe` [True, True, False, False, False]
    -- RE-POINTED (alignment round A3, 2026-12-07): system/tree declares max_scope
    -- alone, and max_scope does not count, so its grant scope is EMPTY and its absent
    -- grant is the no-scope exception (AlignM1Spec A3). The compiled built-in with a
    -- grant scope is system/capability (internal_scope non-empty).
    it "(Bb) a compiled handler with a grant scope (system/capability) and its grant ABSENT -> 403 permission_denied; the antecedent -> 200" $ do
      h <- newH False
      let (cap, capSig) = capFor h [grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]]
      r0 <- reqRevoke h cap capSig
      Store.unbind (peerStore (hPeer h)) (grantPathFor (peerLocal (hPeer h)) "system/capability")
      r <- reqRevoke h cap capSig
      (r0, r) `shouldBe` ((200, Nothing), (403, Just "permission_denied"))
    it "(Bc) its grant PRESENT and failing a check (not signed by the peer) -> 403 permission_denied; the antecedent -> 200" $ do
      h <- newH False
      let (cap, capSig) = capFor h [narrow]
      r0 <- reqTree h cap capSig
      let forgedGrant =
            makeEntity
              "system/capability/token"
              (VMap [(VText "granter", VBytes (idIdentityHash (hOwner h))), (VText "grantee", VBytes (idIdentityHash (hOwner h))), (VText "grants", VArray [narrow]), (VText "created_at", VUInt 2)])
      Store.bind (peerStore (hPeer h)) (grantPathFor (peerLocal (hPeer h)) "system/tree") forgedGrant
      r1 <- reqTree h cap capSig
      (fst r0, r1) `shouldBe` (200, (403, Just "permission_denied"))

  -- ── §3.9 ─────────────────────────────────────────────────────────────────
  -- ── §3.9 / -41-A Z-h, Z-i ─────────────────────────────────────────────────
  -- -41-A Z1 gives the zero hash its bytes, and nothing at authenticate resolves
  -- `token` (§4.4), so a ZERO_HASH token is of its declared type: the session
  -- establishes and the grant confers nothing (Z-h, CSF-14). A token that does not
  -- decode is not a system/hash: 400 invalid_request at §4.7 step 4 (Z-i). BEFORE
  -- (until 2026-12-01): the zero token was 400 here, and the test altered params
  -- after the proof, so it could not have seen an establishment.
  describe "§3.9 / -41-A Z-h, Z-i: an authenticate grant.token" $ do
    let withToken tok w = authFrameAsWith helloIdentity (wBinding w) "z" [(VText "grant", VMap [(VText "token", VBytes tok)])]
    it "(Z) grant {token: ZERO_HASH}, nothing included -> 200, established (Z-h)" $ within $
      withListeningPeer $ \_ port -> withConn port $ \w -> do
        a <- rxSend w (withToken (BS.cons 0x00 (BS.replicate 32 0)) w)
        fst (code a) `shouldBe` 200
    it "(Z-i) grant {token: h''} -> 400 invalid_request (a connect field not of its type)" $ within $
      withListeningPeer $ \_ port -> withConn port $ \w -> do
        a <- rxSend w (withToken BS.empty w)
        code a `shouldBe` (400, "invalid_request")
  where
    reqTree h cap capSig = do
      let cl = hClient h
          res = VMap [(VText "targets", VArray [VText "system/type/primitive/any"])]
          exec = makeExecute "pb" (relPath h "system/tree") "get" (makeEntity "primitive/any" (VMap [])) (Just res) (idIdentityHash cl) (Just (entHash cap))
          sg = signEntity cl exec
          inc = [(idIdentityHash cl, idPeerEntity cl), (entHash sg, sg), (entHash cap, cap), (entHash capSig, capSig), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))]
      answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec inc)
    reqRevoke h cap capSig = do
      let cl = hClient h
          dummy = makeEntity "primitive/any" (VMap [(VText "bb", VUInt 1)])
          params = makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash dummy))])
          exec = makeExecute "pbr" (relPath h "system/capability") "revoke" params Nothing (idIdentityHash cl) (Just (entHash cap))
          sg = signEntity cl exec
          inc = [(idIdentityHash cl, idPeerEntity cl), (entHash sg, sg), (entHash cap, cap), (entHash capSig, capSig), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))]
      answer <$> dispatchRecorded (hPeer h) (hAuthConn h) (Envelope exec inc)
