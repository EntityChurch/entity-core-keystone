{-# LANGUAGE OverloadedStrings #-}

-- | Post-0.8.3.25 REVISION 4 — S-7's moves under work already built (rev 3), and
-- S-13's constraints half, AS THE M1 ROUND (2026-10-11, keystone's revision-11
-- analysis) LEAVES THEM. Every row except the pure ones goes through the peer's REAL
-- 'dispatch' (PeerHarness), so the wire answer is what is asserted.
--
--   (1) @revoke@ is authorized by the ordinary capability check and nothing else
--       (landed §6.2: "no carve-out, no granter-identity check"). Case (b) — a
--       granter revoking by presenting the target — is DELETED (D2); a holder whose
--       own token covers revoke on itself still revokes it.
--   (2) a constituent of a multi-granter root holds no withdrawal (D3).
--   (3) M6 (landed): the local peer must have SIGNED, not merely be listed.
--   (7) S-13 rev 4: a `constraints` key the TARGET handler does not declare makes
--       that grant entry unreadable there — skipped, not a deny of the request.
--   (8) system/handler unregister is authorized like register; a marker it unbinds
--       is unbound (D6: no reserved subtree).
--
-- DELETED in the M1 round with what they tested: case (b)'s upstream, expired and
-- re-revoke rows; the four withdrawal rows of (2) and the two withdrawal-count rows
-- of (3); the per-revoker quota (5, two rows: D1); grow-only withdrawals (6: D3/D6);
-- unregister of a withdrawal (8: D3). RED evidence for the inverted rows is in this
-- round's report: each failed against the rev-6 build before the source change.
module RevocationRev4Spec (spec) where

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
              [(VText "signers", VArray (map (VBytes . idIdentityHash) signers)), (VText "threshold", VUInt k)]
              -- (revision 12: the rev-6 audience is withdrawn; landed shape)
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

-- | @by@ revokes @target@, presenting the target itself (what case (b) was).
revokeB :: H -> Identity -> Entity -> [Entity] -> IO Reply
revokeB h by target extra = callBy h by target extra "system/capability" "revoke" (revokeParams target)

sc :: Reply -> (Int, Maybe Text)
sc r = (rStatus r, rCode r)

markerPath :: H -> Entity -> Text
markerPath h t = "/" <> peerLocal (hPeer h) <> "/system/capability/revocations/" <> hexOf (entHash t)

getAt :: H -> Text -> IO (Maybe Entity)
getAt h = Store.getAt (peerStore (hPeer h))

peers :: [Identity] -> [Entity]
peers = map idPeerEntity

-- | Owner → client root (echo only), client → w link, w → v link; everything signed.
data Chain = Chain {cRoot :: Entity, cLink :: Entity, _cLink2 :: Entity, cBundle :: [Entity]}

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
spec = describe "S-7 / S-13 revision 4 (post-0.8.3.25), as the M1 round leaves it: revoke by token alone, M6, undeclared constraints" $ do
  describe "(1) revoke is authorized by the ordinary capability check" $ do
    -- D2: RED against the rev-6 build (200 and a marker, case (b)).
    it "[RED] the granter presents the TARGET, holding no revoke capability: 403 capability_denied, nothing written" $ do
      h <- newH True
      let c = chainFor h [(VText "expires_at", VUInt 9000000000000)]
      r <- revokeB h (hClient h) (cLink c) (cBundle c)
      sc r `shouldBe` (403, Just "capability_denied")
      getAt h (markerPath h (cLink c)) >>= (`shouldSatisfy` isNothing)

    it "presenting its OWN capability, which does not cover revoke: 403, nothing written" $ do
      h <- newH True
      let c = chainFor h []
      r <- callBy h (hClient h) (cRoot c) (cBundle c) "system/capability" "revoke" (revokeParams (cLink c))
      sc r `shouldBe` (403, Just "capability_denied")
      getAt h (markerPath h (cLink c)) >>= (`shouldSatisfy` isNothing)

    it "the target's GRANTEE presenting it, the token granting revoke on itself: 200 and the marker, with no revoked_by (rev 12 X2)" $ do
      h <- newH True
      let cl = hClient h
          root = tok (hOwner h) cl Nothing [openGrant] []
          link = tok cl w (Just root) [grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]] []
          bundle = [root, signEntity (hOwner h) root, link, signEntity cl link, idPeerEntity w, idPeerEntity cl]
      sc <$> revokeB h w link bundle `shouldReturn` (200, Nothing)
      Just m <- getAt h (markerPath h link)
      field m "revoked_by" `shouldBe` Nothing
      field m "charged_to" `shouldBe` Nothing

    it "the target's GRANTEE presenting it, the token WITHOUT revoke scope: 403, nothing written" $ do
      h <- newH True
      let cl = hClient h
          root = tok (hOwner h) cl Nothing [openGrant] []
          link = tok cl w (Just root) [echoGrant] []
          bundle = [root, signEntity (hOwner h) root, link, signEntity cl link, idPeerEntity w, idPeerEntity cl]
      sc <$> revokeB h w link bundle `shouldReturn` (403, Just "capability_denied")
      getAt h (markerPath h link) >>= (`shouldSatisfy` isNothing)

    it "the grantee presenting a revoke-scoped token whose chain is not rooted at this peer: 403 capability_denied" $ do
      h <- newH True
      let cl = hClient h
          revG = grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]
          root = tok f cl Nothing [revG] []
          link = tok cl w (Just root) [revG] []
      sc <$> revokeB h w link [root, signEntity f root, link, signEntity cl link, idPeerEntity f, idPeerEntity w, idPeerEntity cl]
        `shouldReturn` (403, Just "capability_denied")
      getAt h (markerPath h link) >>= (`shouldSatisfy` isNothing)

    it "the grantee presenting an UNSIGNED revoke-scoped token: 403 capability_denied" $ do
      h <- newH True
      let cl = hClient h
          revG = grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]
          root = tok (hOwner h) cl Nothing [openGrant] []
          link = tok cl w (Just root) [revG] []
      sc <$> revokeB h w link [root, signEntity (hOwner h) root, link, idPeerEntity w, idPeerEntity cl]
        `shouldReturn` (403, Just "capability_denied")

  describe "(2) a multi-granter root: no withdrawal (D3)" $
    -- RED against the rev-6 build (200 and a withdrawal record).
    it "[RED] a constituent revoking the root it signed, holding no revoke capability: 403, no withdrawal, no marker" $ do
      h <- newH True
      let g = groupRoot [hOwner h, hClient h, x] 2 w [echoGrant]
          bundle = [g, signEntity (hOwner h) g, signEntity (hClient h) g] ++ peers [w, x]
          wdPath = "/" <> peerLocal (hPeer h) <> "/system/capability/withdrawals/" <> hexOf (entHash g) <> "/" <> hexOf (idIdentityHash (hClient h))
      sc <$> revokeB h (hClient h) g bundle `shouldReturn` (403, Just "capability_denied")
      getAt h wdPath >>= (`shouldSatisfy` isNothing)
      getAt h (markerPath h g) >>= (`shouldSatisfy` isNothing)
      -- and the root still authorizes its grantee
      sc <$> callBy h w g (bundle ++ peers [hClient h]) "system/validate/echo" "echo" ping `shouldReturn` (200, Nothing)

  describe "(3) M6 (landed)" $
    it "M6: the local peer listed but NOT signed -> Deny, even with threshold met by others" $ do
      let local = identOf 0xD1
          a = identOf 0xD2
          b = identOf 0xD3
          g = groupRoot [local, a, b] 2 a [echoGrant]
          inc = [(entHash e, e) | e <- [g, signEntity a g, signEntity b g] ++ peers [local, a, b]]
      fst (verifyCapabilityChain (idPeerId local) 0 (`lookup` inc) inc g) `shouldBe` Deny
      let inc' = inc ++ [(entHash s, s) | s <- [signEntity local g]]
      fst (verifyCapabilityChain (idPeerId local) 0 (`lookup` inc') inc' g) `shouldBe` Allow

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

  describe "(8) system/handler unregister writes under the handlers handler's OWN grant (revision 14 S-15, B1)" $
    -- Re-pointed 2026-10-12. Until revision 14 the handlers handler held the
    -- default self-grant (/*/*), so a caller covering the unbind un-revoked through
    -- unregister (200, the marker unbound). Now the handler holds exactly what it
    -- declares — the paths a registration writes, nothing under
    -- system/capability/revocations/ — so the unbind is refused 403
    -- capability_denied and the marker survives. The caller's own capability is not
    -- what refuses it (it covers the unbind); the handler's grant is.
    -- Re-pointed 2026-10-13 (landed 0.8.3.26 §6.2 unregister): "A path that holds
    -- no system/handler entity answers 404 not_registered and nothing is unbound".
    it "unregister naming a revocation marker, covered by the caller: 404 not_registered, the marker kept" $ do
      h <- newH True
      let c = chainFor h []
          bundle = cBundle c ++ peers [hClient h]
          unregCap = grantOf ["system/handler"] ["unregister"] ["*", "/*/*"]
          revokeCap = grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]
          echoBy by cap bndl = sc <$> callBy h by cap bndl "system/validate/echo" "echo" ping
          rel = "system/capability/revocations/" <> hexOf (entHash (cLink c))
      echoBy w (cLink c) bundle `shouldReturn` (200, Nothing)
      sc <$> call h [revokeCap] "system/capability" "revoke" (revokeParams (cLink c)) Nothing `shouldReturn` (200, Nothing)
      echoBy w (cLink c) bundle `shouldReturn` (403, Just "capability_revoked")
      sc <$> call h [unregCap] "system/handler" "unregister"
        (makeEntity "system/handler/unregister-request" (VMap []))
        (Just (treeGetResource ["system/handler/" <> rel] []))
        `shouldReturn` (404, Just "not_registered")
      getAt h (markerPath h (cLink c)) >>= (`shouldSatisfy` isJust)
      echoBy w (cLink c) bundle `shouldReturn` (403, Just "capability_revoked")
