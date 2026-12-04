{-# LANGUAGE OverloadedStrings #-}

-- | Post-0.8.3.25 REVISION 4 — S-7's moves under work already built (rev 3), and
-- S-13's constraints half. Every row except the two pure ones goes through the
-- peer's REAL 'dispatch' (PeerHarness), so the wire answer is what is asserted.
--
--   (1) case (b) is carried AS THE TARGET: a `revoke` whose `capability` equals
--       `params.token` is decided by "the target's chain verifies here by signature
--       and root, and the author is a granter at or above it" — not expiry, not
--       revocation. A revoke presenting any OTHER capability is case (a); the rev-3
--       fall-back to (b) after a Deny is gone.
--   (2) a constituent of a multi-granter root withdraws ITS OWN signature
--       (system/capability/withdrawals/{root}/{signer}); it is not a granter of
--       anything below the root (our reading, reported upstream).
--   (3) a multi-granter root counts verified, UNWITHDRAWN signatures against
--       `threshold`; and M6 (landed): the local peer must have SIGNED, not merely
--       be listed.
--   (5) case-(b) markers and withdrawals count against a per-revoker quota of
--       1024 → 429 rate_limited, nothing written; atomic under concurrency.
--   (6) the grow-only reservation covers withdrawals/ (prefix-boundary safe).
--   (7) S-13 rev 4: a `constraints` key the TARGET handler does not declare makes
--       that grant entry unreadable there — skipped, not a deny of the request.
--   (8) system/handler unregister cannot unbind a marker or a withdrawal through a
--       crafted pattern (the defect found on the go sibling; red here too).
--
-- RED (2026-10-07, against the rev-3 tree at 6021ac30, before any source change):
-- see the session report; every row marked [RED] failed its assertion there.
module RevocationRev4Spec (spec) where

import Control.Concurrent (forkIO)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.Monad (forM, forM_, replicateM)
import qualified Data.ByteString as BS
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Data.Word (Word64, Word8)
import Test.Hspec

import EntityCore.Capability (Verdict (..), checkPathPermission, verifyCapabilityChain)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..), dispatch)
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecute)
import PeerHarness

identOf :: Word8 -> Identity
identOf b = either error id (identityOfSeed (BS.replicate 32 b))

w, v, x, f :: Identity
w = identOf 0xC4
v = identOf 0xC5
x = identOf 0xC7
f = identOf 0xC6

ping :: Entity
ping = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])

echoGrant :: Value
echoGrant = grantOf ["system/validate/echo"] ["echo"] ["*", "/*/*"]

openGrant :: Value
openGrant = grantOf ["*"] ["*"] ["*", "/*/*"]

-- | A single-sig token. @extra@ distinguishes otherwise-identical links.
tok :: Identity -> Identity -> Maybe Entity -> [Value] -> [(Value, Value)] -> Entity
tok granter grantee parent grants extra =
  makeEntity
    "system/capability/token"
    ( VMap
        ( [ (VText "granter", VBytes (idIdentityHash granter))
          , (VText "grantee", VBytes (idIdentityHash grantee))
          , (VText "grants", VArray grants)
          ]
            ++ [(VText "parent", VBytes (entHash p)) | Just p <- [parent]]
            ++ extra
        )
    )

-- | A K-of-N root granted to @grantee@.
groupRoot :: [Identity] -> Word64 -> Identity -> [Value] -> Entity
groupRoot signers k grantee grants =
  makeEntity
    "system/capability/token"
    ( VMap
        [ ( VText "granter"
          , VMap
              ( [(VText "signers", VArray (map (VBytes . idIdentityHash) signers)), (VText "threshold", VUInt k)]
                  -- rev 6 (re-pointed 2026-10-08): the required audience, the first signer.
                  ++ [(VText "audience", VBytes (idIdentityHash a)) | (a : _) <- [signers]]
              )
          )
        , (VText "grantee", VBytes (idIdentityHash grantee))
        , (VText "grants", VArray grants)
        ]
    )

revokeParams :: Entity -> Entity
revokeParams t = makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash t))])

-- | Dispatch an EXECUTE authored by @by@, presenting @cap@ as its capability.
callBy :: H -> Identity -> Entity -> [Entity] -> Text -> Text -> Entity -> IO Reply
callBy h by cap extra rel op params = do
  let exec = makeExecute "r4" (relPath h rel) op params Nothing (idIdentityHash by) (Just (entHash cap))
      execSig = signEntity by exec
      included =
        [ (idIdentityHash by, idPeerEntity by)
        , (entHash execSig, execSig)
        , (entHash cap, cap)
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]
          ++ [(entHash e, e) | e <- extra]
  menv <- dispatch (hPeer h) (hAuthConn h) (Envelope exec included)
  pure $ case menv of
    Nothing -> Reply (-1) Nothing Nothing
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in Reply st (res >>= (`textField` "code")) res

-- | Case (b): @by@ revokes @target@, presenting the target itself.
revokeB :: H -> Identity -> Entity -> [Entity] -> IO Reply
revokeB h by target extra = callBy h by target extra "system/capability" "revoke" (revokeParams target)

sc :: Reply -> (Int, Maybe Text)
sc r = (rStatus r, rCode r)

markerPath :: H -> Entity -> Text
markerPath h t = "/" <> peerLocal (hPeer h) <> "/system/capability/revocations/" <> hexOf (entHash t)

withdrawalPath :: H -> Entity -> Identity -> Text
withdrawalPath h root s =
  "/" <> peerLocal (hPeer h) <> "/system/capability/withdrawals/" <> hexOf (entHash root) <> "/" <> hexOf (idIdentityHash s)

getAt :: H -> Text -> IO (Maybe Entity)
getAt h = Store.getAt (peerStore (hPeer h))

peers :: [Identity] -> [Entity]
peers = map idPeerEntity

-- | Owner → client root (echo only), client → w link, w → v link; everything signed.
data Chain = Chain {cRoot :: Entity, cLink :: Entity, cLink2 :: Entity, cBundle :: [Entity]}

chainFor :: H -> [(Value, Value)] -> Chain
chainFor h linkExtra =
  let cl = hClient h
      root = tok (hOwner h) cl Nothing [echoGrant] [(VText "created_at", VUInt 1)]
      link = tok cl w (Just root) [echoGrant] linkExtra
      link2 = tok w v (Just link) [echoGrant] []
   in Chain root link link2 ([root, signEntity (hOwner h) root, link, signEntity cl link, link2, signEntity w link2] ++ peers [w, v])

withConstraints :: Value -> Value -> Value
withConstraints (VMap kvs) c = VMap (kvs ++ [(VText "constraints", c)])
withConstraints g _ = g

spec :: Spec
spec = describe "S-7 / S-13 revision 4 (post-0.8.3.25): case (b) as the target, withdrawals, the count, the quota, undeclared constraints" $ do
  describe "(1) case (b) is carried as the target" $ do
    it "[RED] the granter presents the TARGET with no revoke capability: 200, marker revoked_by = author, expires_at copied" $ do
      h <- newH True
      let c = chainFor h [(VText "expires_at", VUInt 9000000000000)]
      r <- revokeB h (hClient h) (cLink c) (cBundle c)
      sc r `shouldBe` (200, Nothing)
      Just m <- getAt h (markerPath h (cLink c))
      bytesField m "revoked_by" `shouldBe` Just (idIdentityHash (hClient h))
      uintField m "expires_at" `shouldBe` Just 9000000000000

    it "[RED] an upstream granter revokes a link two levels down by presenting it" $ do
      h <- newH True
      let c = chainFor h []
      sc <$> revokeB h (hClient h) (cLink2 c) (cBundle c) `shouldReturn` (200, Nothing)
      getAt h (markerPath h (cLink2 c)) >>= (`shouldSatisfy` isJust)

    it "[RED] presenting its OWN (non-target) capability is case (a): no revoke cap -> 403, nothing written" $ do
      h <- newH True
      let c = chainFor h []
      r <- callBy h (hClient h) (cRoot c) (cBundle c) "system/capability" "revoke" (revokeParams (cLink c))
      sc r `shouldBe` (403, Just "capability_denied")
      getAt h (markerPath h (cLink c)) >>= (`shouldSatisfy` isNothing)

    it "[RED] an EXPIRED target is still revocable by its granter (expiry is not checked)" $ do
      h <- newH True
      let c = chainFor h [(VText "expires_at", VUInt 2)]
      sc <$> revokeB h (hClient h) (cLink c) (cBundle c) `shouldReturn` (200, Nothing)
      getAt h (markerPath h (cLink c)) >>= (`shouldSatisfy` isJust)

    it "[RED] an already-revoked target: case (b) answers 200 and the marker is never overwritten" $ do
      h <- newH True
      let c = chainFor h []
          pre = makeEntity "system/capability/revocation" (VMap [(VText "token", VBytes (entHash (cLink c))), (VText "revoked_at", VUInt 1)])
      Store.bind (peerStore (hPeer h)) (markerPath h (cLink c)) pre
      sc <$> revokeB h (hClient h) (cLink c) (cBundle c) `shouldReturn` (200, Nothing)
      Store.hashAt (peerStore (hPeer h)) (markerPath h (cLink c)) `shouldReturn` Just (entHash pre)

    -- Re-pointed 2026-10-07 (M1 aligns with go-the-reference; our Q-31 reading): a
    -- grantee presenting its OWN token to revoke that token fails the case-(b)
    -- predicate (it is not a granter), so it is CASE (A) — ordinary verification and
    -- check_permission on that same token. This row asserted 403 even when the token
    -- grants revoke; it is split into the two case-(a) outcomes.
    it "[RED] the target's GRANTEE presenting it, the token granting revoke on itself: case (a) -> 200 and the marker" $ do
      h <- newH True
      let cl = hClient h
          root = tok (hOwner h) cl Nothing [openGrant] []
          link = tok cl w (Just root) [grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]] []
          bundle = [root, signEntity (hOwner h) root, link, signEntity cl link, idPeerEntity w, idPeerEntity cl]
      sc <$> revokeB h w link bundle `shouldReturn` (200, Nothing)
      Just m <- getAt h (markerPath h link)
      bytesField m "revoked_by" `shouldBe` Just (idIdentityHash w)

    it "the target's GRANTEE presenting it, the token WITHOUT revoke scope: case (a) -> 403, nothing written" $ do
      h <- newH True
      let cl = hClient h
          root = tok (hOwner h) cl Nothing [openGrant] []
          link = tok cl w (Just root) [echoGrant] []
          bundle = [root, signEntity (hOwner h) root, link, signEntity cl link, idPeerEntity w, idPeerEntity cl]
      sc <$> revokeB h w link bundle `shouldReturn` (403, Just "capability_denied")
      getAt h (markerPath h link) >>= (`shouldSatisfy` isNothing)

    it "a chain not rooted at this peer: 403 capability_denied" $ do
      h <- newH True
      let cl = hClient h
          root = tok f cl Nothing [echoGrant] []
          link = tok cl w (Just root) [echoGrant] []
      sc <$> revokeB h cl link [root, signEntity f root, link, signEntity cl link, idPeerEntity f, idPeerEntity w]
        `shouldReturn` (403, Just "capability_denied")

    it "an unsigned target: 403 capability_denied" $ do
      h <- newH True
      let c = chainFor h []
          unsigned = filter (/= signEntity (hClient h) (cLink c)) (cBundle c)
      sc <$> revokeB h (hClient h) (cLink c) unsigned `shouldReturn` (403, Just "capability_denied")

  describe "(2) a multi-granter root: a constituent withdraws its own signature" $ do
    it "[RED] a signer withdraws: 200, a withdrawal record {token, signer, revoked_at}, NO revocation marker" $ do
      h <- newH True
      let g = groupRoot [hOwner h, hClient h, x] 2 w [echoGrant]
          bundle = [g, signEntity (hOwner h) g, signEntity (hClient h) g] ++ peers [w, x]
      sc <$> revokeB h (hClient h) g bundle `shouldReturn` (200, Nothing)
      Just wd <- getAt h (withdrawalPath h g (hClient h))
      bytesField wd "token" `shouldBe` Just (entHash g)
      bytesField wd "signer" `shouldBe` Just (idIdentityHash (hClient h))
      uintField wd "revoked_at" `shouldSatisfy` isJust
      getAt h (markerPath h g) >>= (`shouldSatisfy` isNothing)

    it "a non-signer's case (b) on a group root: 403" $ do
      h <- newH True
      let g = groupRoot [hOwner h, hClient h, x] 2 w [echoGrant]
          bundle = [g, signEntity (hOwner h) g, signEntity (hClient h) g] ++ peers [w, x, v]
      sc <$> revokeB h v g bundle `shouldReturn` (403, Just "capability_denied")

    it "a listed signer whose signature is absent cannot withdraw: 403" $ do
      h <- newH True
      let g = groupRoot [hOwner h, hClient h, x] 2 w [echoGrant]
          bundle = [g, signEntity (hOwner h) g, signEntity (hClient h) g] ++ peers [w, x]
      sc <$> revokeB h x g bundle `shouldReturn` (403, Just "capability_denied")

    it "a constituent is NOT a granter of a link below the group root (our reading): 403" $ do
      h <- newH True
      let g = groupRoot [hOwner h, hClient h, x] 2 w [echoGrant]
          l = tok w v (Just g) [echoGrant] []
          bundle = [g, signEntity (hOwner h) g, signEntity (hClient h) g, l, signEntity w l] ++ peers [w, x, v]
      sc <$> revokeB h (hClient h) l bundle `shouldReturn` (403, Just "capability_denied")
      getAt h (markerPath h l) >>= (`shouldSatisfy` isNothing)

  describe "(3) the multi-granter count: verified, unwithdrawn signatures against threshold" $ do
    it "[RED] 2-of-2 signed by both: after one withdrawal the root authorizes nothing" $ do
      h <- newH True
      let g = groupRoot [hOwner h, hClient h] 2 w [echoGrant]
          bundle = [g, signEntity (hOwner h) g, signEntity (hClient h) g] ++ peers [w, hClient h]
      sc <$> callBy h w g bundle "system/validate/echo" "echo" ping `shouldReturn` (200, Nothing)
      sc <$> revokeB h (hClient h) g bundle `shouldReturn` (200, Nothing)
      -- L-18 (re-pointed 2026-10-08): a withdrawal-killed root is capability_revoked.
      sc <$> callBy h w g bundle "system/validate/echo" "echo" ping `shouldReturn` (403, Just "capability_revoked")

    it "[RED] 2-of-3 signed by all three: one withdrawal leaves it valid, a second kills it" $ do
      h <- newH True
      let g = groupRoot [hOwner h, hClient h, x] 2 w [echoGrant]
          bundle = [g, signEntity (hOwner h) g, signEntity (hClient h) g, signEntity x g] ++ peers [w, x, hClient h]
      sc <$> revokeB h (hClient h) g bundle `shouldReturn` (200, Nothing)
      sc <$> callBy h w g bundle "system/validate/echo" "echo" ping `shouldReturn` (200, Nothing)
      sc <$> revokeB h x g bundle `shouldReturn` (200, Nothing)
      sc <$> callBy h w g bundle "system/validate/echo" "echo" ping `shouldReturn` (403, Just "capability_revoked")

    it "[RED] M6: the local peer listed but NOT signed -> Deny, even with threshold met by others" $ do
      let local = identOf 0xD1
          a = identOf 0xD2
          b = identOf 0xD3
          g = groupRoot [local, a, b] 2 a [echoGrant]
          inc = [(entHash e, e) | e <- [g, signEntity a g, signEntity b g] ++ peers [local, a, b]]
      fst (verifyCapabilityChain (idPeerId local) 0 (`lookup` inc) inc g) `shouldBe` Deny
      let inc' = inc ++ [(entHash s, s) | s <- [signEntity local g]]
      fst (verifyCapabilityChain (idPeerId local) 0 (`lookup` inc') inc' g) `shouldBe` Allow

  describe "(5) the per-revoker quota (1024, markers and withdrawals together)" $ do
    it "[RED] the 1025th case-(b) write is 429 rate_limited, nothing written; re-revoking is 200; another revoker is unaffected" $ do
      h <- newH True
      let cl = hClient h
          root = tok (hOwner h) cl Nothing [echoGrant] []
          base = [root, signEntity (hOwner h) root, idPeerEntity w]
          linkN i = tok cl w (Just root) [echoGrant] [(VText "created_at", VUInt i)]
          g1 = groupRoot [hOwner h, cl] 2 w [echoGrant]
          g2 = groupRoot [hOwner h, cl, x] 2 w [echoGrant]
          gBundle g = [g, signEntity (hOwner h) g, signEntity cl g] ++ peers [w, x]
      -- One withdrawal + 1023 markers = 1024 writes by the client.
      sc <$> revokeB h cl g1 (gBundle g1) `shouldReturn` (200, Nothing)
      oks <- forM [1 .. 1023] $ \i -> let l = linkN i in rStatus <$> revokeB h cl l (base ++ [l, signEntity cl l])
      filter (/= 200) oks `shouldBe` []
      let over = linkN 5000
      sc <$> revokeB h cl over (base ++ [over, signEntity cl over]) `shouldReturn` (429, Just "rate_limited")
      getAt h (markerPath h over) >>= (`shouldSatisfy` isNothing)
      -- A withdrawal is counted against the same revoker.
      sc <$> revokeB h cl g2 (gBundle g2) `shouldReturn` (429, Just "rate_limited")
      getAt h (withdrawalPath h g2 cl) >>= (`shouldSatisfy` isNothing)
      -- An already-written marker is not a new write: still 200.
      let l1 = linkN 1
      sc <$> revokeB h cl l1 (base ++ [l1, signEntity cl l1]) `shouldReturn` (200, Nothing)
      -- Another revoker has its own quota.
      let l2 = tok w v (Just (linkN 1)) [echoGrant] []
      sc <$> revokeB h w l2 (base ++ [linkN 1, signEntity cl (linkN 1), l2, signEntity w l2, idPeerEntity v])
        `shouldReturn` (200, Nothing)

    it "[RED] concurrent revokes cannot overshoot: 1020 written, 10 racing -> exactly 4 x 200 and 6 x 429" $ do
      h <- newH True
      let cl = hClient h
          root = tok (hOwner h) cl Nothing [echoGrant] []
          base = [root, signEntity (hOwner h) root, idPeerEntity w]
          linkN i = tok cl w (Just root) [echoGrant] [(VText "created_at", VUInt i)]
          go i = let l = linkN i in rStatus <$> revokeB h cl l (base ++ [l, signEntity cl l])
      pre <- forM [1 .. 1020] go
      filter (/= 200) pre `shouldBe` []
      vars <- replicateM 10 newEmptyMVar
      forM_ (zip [2001 ..] vars) $ \(i, mv) -> forkIO (go i >>= putMVar mv)
      raced <- mapM takeMVar vars
      (length (filter (== 200) raced), length (filter (== 429) raced)) `shouldBe` (4, 6)

  describe "(6) grow-only covers withdrawals" $
    it "[RED] tree put under withdrawals/ is 403 permission_denied; withdrawalsX is not refused" $ do
      h <- newH True
      let putCap = grantOf ["system/tree"] ["put"] ["*", "/*/*"]
          e = makeEntity "primitive/any" (VMap [(VText "v", VUInt 1)])
          params = makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor e)])
          putAt rel = call h [putCap] "system/tree" "put" params (Just (treeGetResource [rel] []))
      sc <$> putAt ("system/capability/withdrawals/" <> hexOf (entHash e) <> "/" <> hexOf (entHash e))
        `shouldReturn` (403, Just "permission_denied")
      sc <$> putAt "system/capability/withdrawals" `shouldReturn` (403, Just "permission_denied")
      rStatus <$> putAt "system/capability/withdrawalsX" `shouldReturn` 200

  describe "(7) S-13 rev 4: an undeclared constraints key makes the ENTRY unreadable at that handler" $ do
    let undeclared = VMap [(VText "max_rows", VUInt 5)]
    it "[RED] the only covering entry carries a key the built-in handler does not declare: 403 capability_denied" $ do
      h <- newH True
      sc <$> call h [withConstraints echoGrant undeclared] "system/validate/echo" "echo" ping Nothing
        `shouldReturn` (403, Just "capability_denied")

    it "skip, not deny: [undeclared-key entry, plain covering entry] -> 200; an empty constraints map is readable" $ do
      h <- newH True
      sc <$> call h [withConstraints echoGrant undeclared, echoGrant] "system/validate/echo" "echo" ping Nothing
        `shouldReturn` (200, Nothing)
      sc <$> call h [withConstraints echoGrant (VMap [])] "system/validate/echo" "echo" ping Nothing
        `shouldReturn` (200, Nothing)

    it "[RED] a registered handler declaring constraint_keys honours its key and skips an undeclared one" $ do
      h <- newH True
      registerApp h "r4c" [(VText "constraint_keys", VArray [VText "max_rows"])] `shouldReturn` 200
      let appGrant = grantOf ["app/r4c"] ["run"] ["*", "/*/*"]
      -- Past check_permission: no runnable body is 501 (§6.1).
      sc <$> call h [withConstraints appGrant undeclared] "app/r4c" "run" ping Nothing
        `shouldReturn` (501, Just "unsupported_operation")
      sc <$> call h [withConstraints appGrant (VMap [(VText "region", VText "eu")])] "app/r4c" "run" ping Nothing
        `shouldReturn` (403, Just "capability_denied")

    it "[RED] check_path_permission: the tree handler is built-in and declares none" $ do
      let lp = idPeerId (identOf 0xD4)
          tokOf g = makeEntity "system/capability/token" (VMap [(VText "grants", VArray [g])])
          treeG = grantOf ["system/tree"] ["get"] ["*", "/*/*"]
          path = "/" <> lp <> "/app/x"
      checkPathPermission lp "get" path (tokOf (withConstraints treeG undeclared)) "system/tree" `shouldBe` False
      checkPathPermission lp "get" path (tokOf (withConstraints treeG (VMap []))) "system/tree" `shouldBe` True

  describe "(8) system/handler unregister cannot unbind the grow-only sets" $ do
    -- The defect (found on the go sibling, TestS7r4UnregisterCannotUnbindGrowOnly):
    -- unregister unbinds `/{local}/{pattern}` for whatever pattern the resource names,
    -- so `system/handler/system/capability/revocations/{hex}` deletes the marker and
    -- the revoked chain revives. A marker or a withdrawal is written only by revoke.
    let unregCap = grantOf ["system/handler"] ["unregister"] ["*", "/*/*"]
        unreg h rel =
          call h [unregCap] "system/handler" "unregister"
            (makeEntity "system/handler/unregister-request" (VMap []))
            (Just (treeGetResource ["system/handler/" <> rel] []))
        echoBy h by cap bundle = sc <$> callBy h by cap bundle "system/validate/echo" "echo" ping
    it "[RED] unregister naming a revocation marker: 403 permission_denied, marker intact, the chain stays revoked" $ do
      h <- newH True
      let c = chainFor h []
          bundle = cBundle c ++ peers [hClient h]
      echoBy h w (cLink c) bundle `shouldReturn` (200, Nothing)
      sc <$> revokeB h (hClient h) (cLink c) (cBundle c) `shouldReturn` (200, Nothing)
      echoBy h w (cLink c) bundle `shouldReturn` (403, Just "capability_revoked")
      let rel = "system/capability/revocations/" <> hexOf (entHash (cLink c))
      sc <$> unreg h rel `shouldReturn` (403, Just "permission_denied")
      getAt h (markerPath h (cLink c)) >>= (`shouldSatisfy` isJust)
      echoBy h w (cLink c) bundle `shouldReturn` (403, Just "capability_revoked")
      echoBy h v (cLink2 c) (bundle ++ peers [v]) `shouldReturn` (403, Just "capability_revoked")

    it "[RED] unregister naming a withdrawal (and the bare withdrawals/ base): 403, withdrawal intact, the root stays dead" $ do
      h <- newH True
      let g = groupRoot [hOwner h, hClient h] 2 w [echoGrant]
          bundle = [g, signEntity (hOwner h) g, signEntity (hClient h) g] ++ peers [w, hClient h]
      echoBy h w g bundle `shouldReturn` (200, Nothing)
      sc <$> revokeB h (hClient h) g bundle `shouldReturn` (200, Nothing)
      let rel = "system/capability/withdrawals/" <> hexOf (entHash g) <> "/" <> hexOf (idIdentityHash (hClient h))
      sc <$> unreg h rel `shouldReturn` (403, Just "permission_denied")
      sc <$> unreg h "system/capability/withdrawals" `shouldReturn` (403, Just "permission_denied")
      getAt h (withdrawalPath h g (hClient h)) >>= (`shouldSatisfy` isJust)
      echoBy h w g bundle `shouldReturn` (403, Just "capability_revoked")
