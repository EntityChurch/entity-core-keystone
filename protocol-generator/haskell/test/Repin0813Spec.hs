{-# LANGUAGE OverloadedStrings #-}

-- | The M1 re-pin core 0.8.4.11 → 0.8.4.13 (2026-12-09), built at the haskell peer.
-- Each row names the item of the builder brief it measures and the text it reads.
-- The two live items (-I's open_connection_only through dispatch-outbound, and §4.11's
-- oversize frame on an established session) are in 'LiveSpec', beside the rows they
-- share a harness with; the in-process half of -I (the session index) is here.
--
--   1. -K K1, §5.7: a link's delegation_caveats are read when a link is delegated from
--      it; the carrier presented alone is admitted.           → (K1a) (K1b) (K1c) (K1-c)
--   2. -K K2, §5.2 The order: the structural pass (type, M3, NEVER_MATCH) over every
--      link precedes the format pass.                        → (K2a) (K2b) (K2c) (K2-c)
--   3. -J, §3.7 / §6.1 / §6.2: register records the bound expression's hash; dispatch
--      runs only that expression.                            → (J1) (J2) (J3) (J4)
--   4. -I, §6.8 / §6.12: the open-session index a marked dispatch rides.     → (I6)
--   5. §6.9a item 4: the detached-signature seed entry has its record; the
--      tree-as-trust-root entry has none; its mints are recorded.            → (S1)
--   6. §5.2 member types judges presence.                          → (M6) (M6-c)
--   7. revoke.token's other zero spellings, 400 invalid_params.    → (R7) (R7-c)
--   8. §1.4 / §5.4 NEVER_MATCH at mint, 400 invalid_path.  → (N8a) (N8b) (N8c) (N8d) (N8-c)
--   9. §7.3 One encoding at three sites.                   → (V9a) (V9b) (V9c) (V9d)
--  10. §5.2 The order: the author's deadline precedes every chain refusal. → (E10) (E10-c)
module Repin0813Spec (spec) where

import qualified Data.ByteString as BS
import Data.IORef
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Data.Word (Word64)
import Test.Hspec

import EntityCore.Capability (HashClass (..), Verdict (..), classifyHash, issuedRecordPath, verifyCapabilityChain, zeroHash)
import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), OutboundResult (..), Peer (..), newConn, openSessionTo, recordConnection, withFields)
import qualified EntityCore.Store as Store
import qualified EntityCore.Transport as Tr
import EntityCore.Wire (envelopeOfFrame, executeMistyped, makeExecute, preAdmissionRefusal)
import PeerHarness
import Rev14Spec (callBy, echoGrant, nowMsIO, ping, requestMint, revokeGrant, sc, stc, tok, treeGetGrant)

-- | A delegate and a co-signer, seeds unused elsewhere in this module.
w, cx :: Identity
w = seedIdentity 0xD1
cx = seedIdentity 0xD2

hit :: H -> Text -> IO (Int, Maybe Text)
hit h rel = (\r -> (rStatus r, rCode r)) <$> call h [grantOf ["*"] ["*"] ["*", "/*/*"]] rel "run" ping Nothing

-- | A hash under format 0x02 (a format this peer does not run), at Ed448's width.
unrun :: BS.ByteString
unrun = BS.cons 0x02 (BS.replicate 64 0x07)

spec :: Spec
spec = describe "M1 re-pin core 0.8.4.11 -> 0.8.4.13" $ do
  -- ── 1 ─────────────────────────────────────────────────────────────────────
  -- PLANT K1: read 'delegationCaveatsReadable' on the link itself again → (K1a-c) red.
  describe "(1) -K K1, §5.7: the carrier of a caveat is not denied for its own caveats" $ do
    let carrier h cav = tok (hOwner h) (hClient h) Nothing [echoGrant] [(VText "delegation_caveats", cav)]
        alone h cav =
          let r = carrier h cav
           in sc . fst <$> callBy h (hClient h) r [signEntity (hOwner h) r, idPeerEntity (hOwner h)] "system/validate/echo" "echo" ping Nothing
        withChild h cav =
          let r = carrier h cav
              c = tok (hClient h) w (Just r) [echoGrant] []
           in sc . fst
                <$> callBy h w c [r, signEntity (hOwner h) r, signEntity (hClient h) c, idPeerEntity (hClient h), idPeerEntity (hOwner h)]
                  "system/validate/echo" "echo" ping Nothing
        unknownKey = VMap [(VText "max_hops_by_region", VUInt 1)]
        notMap = VText "no_delegation"
        ndOne = VMap [(VText "no_delegation", VUInt 1)]
    it "(K1a) an unknown key, the carrier presented alone with grants covering the request -> 200" $ do
      h <- newH True
      alone h unknownKey `shouldReturn` (200, Nothing)
    it "(K1b) delegation_caveats not a map, the carrier presented alone -> 200" $ do
      h <- newH True
      alone h notMap `shouldReturn` (200, Nothing)
    it "(K1c) no_delegation: 1, the carrier presented alone -> 200" $ do
      h <- newH True
      alone h ndOne `shouldReturn` (200, Nothing)
    it "(K1-c) control: each carrier with a child delegated beneath it -> 403 capability_denied" $ do
      h <- newH True
      mapM (withChild h) [unknownKey, notMap, ndOne] `shouldReturn` replicate 3 (403, Just "capability_denied")

  -- ── 2 ─────────────────────────────────────────────────────────────────────
  -- PLANT K2: drop M3 from 'chainStructurallyInvalid' → (K2a) (K2b) (K2c) red.
  describe "(2) -K K2, §5.2 The order: the structural pass precedes the format pass" $ do
    let mroot h signers thr =
          makeEntity "system/capability/token" . VMap $
            [ (VText "granter", VMap [(VText "signers", VArray (map (VBytes . idIdentityHash) signers)), (VText "threshold", VUInt thr)])
            , (VText "grantee", VBytes (idIdentityHash (hClient h)))
            , (VText "grants", VArray [echoGrant])
            , (VText "created_at", VUInt 1)
            ]
        -- a leaf whose single-sig granter is under 0x02, delegated to w
        leafUnder root =
          makeEntity "system/capability/token" . VMap $
            [ (VText "granter", VBytes unrun)
            , (VText "grantee", VBytes (idIdentityHash w))
            , (VText "grants", VArray [echoGrant])
            , (VText "parent", VBytes (entHash root))
            , (VText "created_at", VUInt 1)
            ]
        present h root =
          sc . fst
            <$> callBy h w (leafUnder root)
              [root, signEntity (hOwner h) root, signEntity cx root, idPeerEntity (hOwner h), idPeerEntity cx]
              "system/validate/echo" "echo" ping Nothing
    it "(K2a) CHAIN-PASS-1: the root's threshold 1 (M3), the leaf's granter under 0x02 -> 403 capability_denied" $ do
      h <- newH True
      present h (mroot h [hOwner h, cx] 1) `shouldReturn` (403, Just "capability_denied")
    it "(K2b) M3: duplicate signers, the leaf's granter under 0x02 -> 403 capability_denied" $ do
      h <- newH True
      present h (mroot h [hOwner h, hOwner h] 2) `shouldReturn` (403, Just "capability_denied")
    it "(K2c) M3: one signer, the leaf's granter under 0x02 -> 403 capability_denied" $ do
      h <- newH True
      present h (mroot h [hOwner h] 1) `shouldReturn` (403, Just "capability_denied")
    it "(K2-c) control: the root made valid (2-of-2) -> 400 unsupported_content_hash_format" $ do
      h <- newH True
      present h (mroot h [hOwner h, cx] 2) `shouldReturn` (400, Just "unsupported_content_hash_format")
    -- PLANT K2d: read the 401 carve-out across the chain before any link's signature
    -- (the combined verdict restored) → (K2d) red.
    it "(K2d) pass 4, link by link from the leaf: a leaf whose signature fails AND whose grantee does not resolve is its signature's 403, not the 401 carve-out; control: signed -> the carve-out" $ do
      h <- newH True
      let o = hOwner h
          ghost = BS.cons 0x00 (BS.replicate 32 0x5A) -- a well-formed grantee nothing resolves
          leaf = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (idIdentityHash o)), (VText "grantee", VBytes ghost), (VText "grants", VArray [echoGrant]), (VText "created_at", VUInt 1)])
          verdict sigs = verifyCapabilityChain (peerLocal (hPeer h)) 0 (`lookup` inc) inc leaf
            where
              inc = [(entHash e, e) | e <- idPeerEntity o : leaf : sigs]
      (verdict [], verdict [signEntity o leaf]) `shouldBe` ((Deny, False), (Deny, True))

  -- ── 3 ─────────────────────────────────────────────────────────────────────
  -- PLANT J1: 'registerHandler' records no `expression` → (J1) red (and J2 (pre)).
  -- PLANT J2: 'entityNativeBody' skips the hash test → (J2) (J3) red.
  describe "(3) -J: register records the expression; dispatch runs only that expression" $ do
    let lit n = makeEntity "compute/literal" (VMap [(VText "value", VUInt n)])
        handlerAt h n = Store.getAt (peerStore (hPeer h)) (relPath h ("app/" <> n))
    it "(J1) register records the hash of the expression bound at expression_path; dispatch -> 200" $ do
      h <- newH True
      bindAt h "app/j1-expr" (lit 42)
      registerApp h "j1" [(VText "expression_path", VText "app/j1-expr")] `shouldReturn` 200
      he <- handlerAt h "j1"
      (he >>= (`bytesField` "expression")) `shouldBe` Just (entHash (lit 42))
      hit h "app/j1" `shouldReturn` (200, Nothing)
    it "(J2) a binding at expression_path with another hash -> 403 permission_denied, the evaluator not run" $ do
      h <- newH True
      bindAt h "app/j2-expr" (lit 42)
      registerApp h "j2" [(VText "expression_path", VText "app/j2-expr")] `shouldReturn` 200
      pre <- hit h "app/j2"
      bindAt h "app/j2-expr" (lit 43)
      post <- hit h "app/j2"
      (pre, post) `shouldBe` ((200, Nothing), (403, Just "permission_denied"))
    it "(J3) registered while expression_path was unbound (no `expression`), bound afterwards -> 403 permission_denied" $ do
      h <- newH True
      registerApp h "j3" [(VText "expression_path", VText "app/j3-expr")] `shouldReturn` 200
      he <- handlerAt h "j3"
      (isJust he, he >>= (`field` "expression")) `shouldBe` (True, Nothing)
      bindAt h "app/j3-expr" (lit 42)
      hit h "app/j3" `shouldReturn` (403, Just "permission_denied")
    it "(J4) control: an unbound expression_path stays 501 unsupported_operation" $ do
      h <- newH True
      registerApp h "j4" [(VText "expression_path", VText "app/j4-expr")] `shouldReturn` 200
      hit h "app/j4" `shouldReturn` (501, Just "unsupported_operation")

  -- ── 4 ─────────────────────────────────────────────────────────────────────
  -- PLANT I6: 'openSessionTo' reads the serving session only → (I6) red.
  describe "(4) -I, §6.8: the sessions a marked outbound dispatch may ride" $
    it "(I6) the serving session to the target; else an established session with it in either direction; never an unestablished or ended one" $ do
      h <- newH True
      let p = hPeer h
          seam = Just (\_ _ -> pure OutUnavailable)
      serving <- connFor (hClient h)
      writeIORef (connOutbound serving) seam
      other <- connFor cx
      writeIORef (connOutbound other) seam
      let tag = maybe "none" (\c -> if connEstablished c == connEstablished other then "other" else if connEstablished c == connEstablished serving then "serving" else "?" :: String)
          look t = tag <$> openSessionTo p serving t
      r0 <- look (idPeerId cx)
      recordConnection p other "sI6" "" True
      r1 <- look (idPeerId cx)
      r2 <- look (idPeerId (hClient h))
      writeIORef (connEstablished other) False
      r3 <- look (idPeerId cx)
      writeIORef (connEstablished other) True
      recordConnection p other "sI6" "" False
      r4 <- look (idPeerId cx)
      r5 <- look (idPeerId w)
      [r0, r1, r2, r3, r4, r5] `shouldBe` ["none", "other", "serving", "none", "none", "none"]

  -- ── 5 ─────────────────────────────────────────────────────────────────────
  -- PLANT S1: 'createPeer' writes no record for the owner entry → (S1) red.
  describe "(5) §6.9a item 4: the seed entries' issuance records" $
    it "(S1) the detached-signature owner entry has its record; the tree-as-trust-root default entry has none; a token minted from it at authenticate is recorded" $ do
      h <- newH False
      let p = hPeer h
          st = peerStore p
          base = "/" <> peerLocal p <> "/system/capability/policy/"
          recordOf e = Store.getAt st (issuedRecordPath (peerLocal p) (entHash e))
      Just owner <- Store.getAt st (base <> hexOf (idIdentityHash (hOwner h)))
      Just def <- Store.getAt st (base <> "default")
      ownerRec <- recordOf owner
      defRec <- recordOf def
      conn <- newConn
      env <- handshakeEnv p conn (seedIdentity 0xD3)
      let toks = [e | (_, e) <- envIncluded env, entType e == "system/capability/token"]
      recs <- mapM recordOf toks
      (fmap entHash ownerRec == Just (entHash owner), isNothing defRec, length toks, map (fmap entHash) recs == map (Just . entHash) toks)
        `shouldBe` (True, True, 1, True)

  -- ── 6 ─────────────────────────────────────────────────────────────────────
  -- PLANT M6: drop the presence test from 'executeMistyped' → (M6) red.
  describe "(6) §5.2 member types judges presence" $ do
    let full = makeExecute "m6" "/x/system/tree" "get" ping Nothing (BS.cons 0x00 (BS.replicate 32 0x11)) Nothing
        without k = makeEntity (entType full) (case entData full of VMap kvs -> VMap [kv | kv@(kk, _) <- kvs, kk /= VText k]; v -> v)
    it "(M6) an EXECUTE with request_id, uri, operation or params absent -> 400 invalid_request at admission" $
      [Tr.admission False False (without k) | k <- ["request_id", "uri", "operation", "params"]]
        `shouldBe` replicate 4 (Tr.AdmitRefuse 400 "invalid_request")
    it "(M6-c) control: the same EXECUTE with every member -> admitted; an absent optional member (resource) -> admitted" $
      [Tr.admission False False full, Tr.admission False False (without "author")] `shouldBe` [Tr.Admit, Tr.Admit]

  -- ── 7 ─────────────────────────────────────────────────────────────────────
  -- PLANT R7: restore the all-zero test (every zero spelling unexpected_params) → (R7) red.
  describe "(7) revoke.token's other zero spellings" $ do
    let revoke h t = (\r -> (rStatus r, rCode r)) <$> call h [revokeGrant] "system/capability" "revoke" (makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes t)])) Nothing
    it "(R7) h'', h'00', 0x00 followed by 31 zero bytes, 0x00 followed by 33 zero bytes -> 400 invalid_params" $ do
      h <- newH False
      mapM (revoke h) [BS.empty, BS.singleton 0, BS.replicate 32 0, BS.replicate 34 0] `shouldReturn` replicate 4 (400, Just "invalid_params")
    it "(R7-c) control: a well-formed hash no token has -> 200; ZERO_HASH itself -> 400 invalid_params (-C Am. 5 row 59)" $ do
      h <- newH False
      mapM (revoke h) [BS.cons 0x00 (BS.replicate 32 0x11), zeroHash] `shouldReturn` [(200, Nothing), (400, Just "invalid_params")]

  -- ── 8 ─────────────────────────────────────────────────────────────────────
  -- PLANT N8: drop 'mintUnmatchableRefusal' from 'mintBounded' → (N8a) (N8b) (N8c) (N8d) red.
  describe "(8) §1.4 / §5.4: a pattern canonicalizing to NEVER_MATCH at mint is 400 invalid_path" $ do
    let sc' inc exc = VMap ((VText "include", VArray (map VText inc)) : [(VText "exclude", VArray (map VText exc)) | not (null exc)])
        g hs ops rinc rexc = VMap [(VText "handlers", sc' hs []), (VText "operations", sc' ops []), (VText "resources", sc' rinc rexc)]
        req grants = do
          h <- newH False
          dropPolicyEntries (hPeer h)
          stc <$> requestMint h grants
    it "(N8a) request: */x as the resources include -> 400 invalid_path" $
      req [g ["system/tree"] ["get"] ["*/x"] []] `shouldReturn` (400, Just "invalid_path")
    it "(N8b) request: */x appended to the resources exclude -> 400 invalid_path" $
      req [g ["system/tree"] ["get"] ["*", "/*/*"] ["*/x"]] `shouldReturn` (400, Just "invalid_path")
    it "(N8c) request: */x as the handlers include -> 400 invalid_path" $
      req [g ["*/x"] ["get"] ["*"] []] `shouldReturn` (400, Just "invalid_path")
    it "(N8d) delegate: */x appended to the resources exclude -> 400 invalid_path" $ do
      h <- newH False
      let o = hOwner h
          parent = tok o o Nothing [treeGetGrant] []
          cap = tok o o Nothing [grantOf ["system/capability"] ["delegate"] ["*", "/*/*"]] []
          params = makeEntity "system/capability/delegate-request" (VMap [(VText "parent", VBytes (entHash parent)), (VText "grants", VArray [g ["system/tree"] ["get"] ["*", "/*/*"] ["*/x"]])])
      (r, _) <- callBy h o cap [signEntity o cap, parent, signEntity o parent] "system/capability" "delegate" params Nothing
      sc r `shouldBe` (400, Just "invalid_path")
    it "(N8-c) control: /*/x appended to the exclude -> 200; */x in operations is not this rule (not invalid_path)" $ do
      a <- req [g ["system/tree"] ["get"] ["*", "/*/*"] ["/*/x"]]
      b <- req [g ["system/tree"] ["*/x"] ["*", "/*/*"] []]
      (a, snd b /= Just "invalid_path") `shouldBe` ((200, Nothing), True)

  -- ── 9 ─────────────────────────────────────────────────────────────────────
  -- PLANT V9: 'classifyHash' and 'isDecodingHash' accept a non-minimal code (the
  -- private reader restored) → (V9a) (V9b) (V9d) red.
  describe "(9) §7.3 One encoding: varint format codes at three sites" $ do
    let d = BS.replicate 32 0x11
        nonMin = BS.pack [0x80, 0x00] <> d
        nine = BS.pack (replicate 8 0x80 ++ [0x01]) <> d
        ten1 = BS.pack (replicate 9 0x80 ++ [0x01]) <> d
        ten2 = BS.pack (replicate 9 0x80 ++ [0x02]) <> BS.replicate 23 0x11 -- 33 bytes in all
        authorH = BS.cons 0x00 (BS.replicate 32 0x22)
        withCap v = makeExecute "m9" "/x/system/tree" "get" ping Nothing authorH (Just v)
    it "(V9a) classifyHash: 80 00 malformed, the nine-byte minimal code a format not run, ten bytes malformed" $
      map classifyHash [nonMin, nine, ten1, ten2] `shouldBe` [HashMalformed, HashUnrun, HashMalformed, HashMalformed]
    it "(V9b) the EXECUTE's capability: 80 00 and ten bytes mistyped (400 invalid_request); the nine-byte code decodes" $
      map (executeMistyped . withCap) [nonMin, nine, ten1, ten2] `shouldBe` [True, False, True, True]
    it "(V9c) an included key: 400 unsupported_content_hash_format for the nine-byte code, 400 invalid_request for the rest" $ do
      let frameWith k = encode (VMap [(VText "root", entityToCbor ping), (VText "included", VMap [(VBytes k, entityToCbor ping)])])
          code k = either (Just . preAdmissionRefusal . Right) (const Nothing) (envelopeOfFrame (frameWith k))
      map code [nine, nonMin, ten1, ten2]
        `shouldBe` [Just (400, "unsupported_content_hash_format"), Just (400, "invalid_request"), Just (400, "invalid_request"), Just (400, "invalid_request")]
    it "(V9d) a carried link's parent: the nine-byte code 400 unsupported_content_hash_format; 80 00 and ten bytes 403 capability_denied" $ do
      h <- newH True
      let leaf pb = tok (hOwner h) (hClient h) Nothing [echoGrant] [(VText "parent", VBytes pb)]
          run pb = sc . fst <$> callBy h (hClient h) (leaf pb) [idPeerEntity (hOwner h)] "system/validate/echo" "echo" ping Nothing
      mapM run [nine, nonMin, ten1]
        `shouldReturn` [(400, Just "unsupported_content_hash_format"), (403, Just "capability_denied"), (403, Just "capability_denied")]

  -- ── 10 ────────────────────────────────────────────────────────────────────
  -- PLANT E10: answer 'ReqChainUnsupportedFormat' ahead of the deadline → (E10) red.
  describe "(10) §5.2 The order: the author's deadline precedes every chain refusal" $ do
    let cl h = hClient h
        -- (capability hash in the EXECUTE, the entities carried)
        capUnrun _ = (unrun, [])
        parentUnrun h = let t = tok (hOwner h) (cl h) Nothing [echoGrant] [(VText "parent", VBytes unrun)] in (entHash t, [t])
        granteeUnrun h =
          let t = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (idIdentityHash (hOwner h))), (VText "grantee", VBytes unrun), (VText "grants", VArray [echoGrant]), (VText "created_at", VUInt 1)])
           in (entHash t, [t])
        noGrantee h =
          let t = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (idIdentityHash (hOwner h))), (VText "grants", VArray [echoGrant]), (VText "created_at", VUInt 1)])
           in (entHash t, [t])
        cases = [capUnrun, parentUnrun, granteeUnrun, noGrantee]
        at :: H -> Word64 -> (H -> (BS.ByteString, [Entity])) -> IO (Int, Maybe Text)
        at h expAt mk = do
          let (capH, carried) = mk h
              exec0 = makeExecute "e10" (relPath h "system/validate/echo") "echo" ping Nothing (idIdentityHash (cl h)) (Just capH)
              exec = withFields exec0 [(VText "expires_at", VUInt expAt)]
              sgn = signEntity (cl h) exec
              inc = [(idIdentityHash (cl h), idPeerEntity (cl h)), (entHash sgn, sgn)] ++ [(entHash e, e) | e <- carried]
          menv <- dispatchAuthored (hPeer h) (Envelope exec inc)
          pure $ case menv of
            Nothing -> (-1, Nothing)
            Just env ->
              let res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
               in (maybe (-1) fromIntegral (uintField (envRoot env) "status"), res >>= (`textField` "code"))
    it "(E10) expired and validly signed: capability, carried parent or leaf grantee under 0x02, or no leaf grantee -> 403 request_expired" $ do
      h <- newH True
      now <- nowMsIO
      mapM (at h (now - 600000)) cases `shouldReturn` replicate 4 (403, Just "request_expired")
    it "(E10-c) control: each request live -> its chain code (400 unsupported_content_hash_format x3, 401 unresolvable_grantee)" $ do
      h <- newH True
      now <- nowMsIO
      mapM (at h (now + 600000)) cases
        `shouldReturn` (replicate 3 (400, Just "unsupported_content_hash_format") ++ [(401, Just "unresolvable_grantee")])
