{-# LANGUAGE OverloadedStrings #-}

-- | Post-0.8.3.25 rev 3 S-7 — revocation at every link, markers grow-only, and a
-- granter may revoke what it granted (K-23). Mirrors go's
-- @revocation_every_link_test.go@. The oracle's K-23 wire checks drive the
-- intermediate-link, leaf and marker-delete arms; this file holds the arm the
-- oracle does not drive — (b), a granter revoking its own link with no revoke
-- capability — plus the in-process statement of the other three. Unlike go's
-- file, the marker and tree-put rows go through the peer's REAL 'dispatch'
-- (PeerHarness), because this peer's handlers are not exported.
--
-- BEFORE (measured 2026-10-06 on the M1 peers, oracle go@20c1751 -category
-- security): revocation_intermediate_link_denied FAIL, revocation_leaf_link_denied
-- PASS, revocation_marker_delete_refused FAIL. 'isRevoked' read only the presented
-- token and the root; tree put bound anything under revocations/.
--
-- PLANTS (run 2026-10-06, each in its own scratch copy under
-- output/scratch/plant-s7-haskell/<R>/, never the real tree; all four redden this
-- file, 547 examples each):
--   R1 'isRevoked' checks only the presented token and the root (the pre-S-7 body)
--      → 2 failures: "a marker on the intermediate link l1 …" and "a link that does
--      not resolve reads as revoked …"
--   R2 drop the 'inRevocationSubtree' guard in tree put → 1 failure: "tree put into
--      the revocation set is 403 permission_denied …". Go's file cannot catch R2
--      (it never drives tree put); this one drives it through 'dispatch', so here
--      it is caught in-process as well as by the oracle's
--      revocation_marker_delete_refused
--   (R3/R4 named 'granterMayRevoke', replaced at rev 4 by 'caseBRevoke'; same table)
--   R3 'granterMayRevoke' returns False → 4 failures: the table's three True rows
--      and "a granter revokes its own link through dispatch …"
--   R4 'granterMayRevoke' matches the grantee as well → 2 failures: the table's
--      "Y is l1's grantee …" and "Z is l2's grantee …" rows
module RevocationEveryLinkSpec (spec) where

import qualified Data.ByteString as BS
import Data.Maybe (isJust)
import Data.Word (Word8)
import Test.Hspec

import EntityCore.Capability
  ( Verdict (..)
  , caseBRevoke
  , inRevocationSubtree
  , isRevoked
  , revocationMarkerPath
  , verifyCapabilityChain
  )
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..))
import qualified EntityCore.Store as Store
import PeerHarness

identOf :: Word8 -> Identity
identOf b = either error id (identityOfSeed (BS.replicate 32 b))

-- local → X (root) → Y (l1) → Z (l2), every link signed by its granter.
local, x, y, z :: Identity
local = identOf 0xB0
x = identOf 0xB1
y = identOf 0xB2
z = identOf 0xB3

s7Grant :: Value
s7Grant =
  VMap
    [ (VText k, VMap [(VText "include", VArray (map VText v))])
    | (k, v) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["/" <> idPeerId local <> "/*"]), ("peers", ["*"])]
    ]

s7Token :: Identity -> Identity -> Maybe BS.ByteString -> Entity
s7Token granter grantee parent =
  makeEntity
    "system/capability/token"
    ( VMap
        ( [ (VText "granter", VBytes (idIdentityHash granter))
          , (VText "grantee", VBytes (idIdentityHash grantee))
          , (VText "grants", VArray [s7Grant])
          ]
            ++ [(VText "parent", VBytes p) | Just p <- [parent]]
        )
    )

root, l1, l2 :: Entity
root = s7Token local x Nothing
l1 = s7Token x y (Just (entHash root))
l2 = s7Token y z (Just (entHash l1))

bundle :: [(BS.ByteString, Entity)]
bundle =
  [ (entHash e, e)
  | e <-
      [ idPeerEntity local, idPeerEntity x, idPeerEntity y, idPeerEntity z, root, l1, l2
      , signEntity local root, signEntity x l1, signEntity y l2
      ]
  ]

resolveIn :: [(BS.ByteString, Entity)] -> BS.ByteString -> Maybe Entity
resolveIn inc h = lookup h inc

-- | A revocation-membership predicate over a set of marked hashes.
markedAt :: [Entity] -> BS.ByteString -> Bool
markedAt es h = h `elem` map entHash es

revokeParams :: Entity -> Entity
revokeParams token = makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash token))])

spec :: Spec
spec = describe "S-7: revocation at every link, grow-only markers, a granter revokes its own link (post-0.8.3.25 rev 3)" $ do
  it "a marker on the intermediate link l1 revokes the chain presented at l2 (and not l1's parent)" $ do
    -- Antecedents: the three-link chain verifies and nothing is revoked yet.
    fst (verifyCapabilityChain (idPeerId local) 0 (resolveIn bundle) bundle l2) `shouldBe` Allow
    isRevoked (markedAt []) (resolveIn bundle) l2 `shouldBe` False
    isRevoked (markedAt [l1]) (resolveIn bundle) l2 `shouldBe` True
    isRevoked (markedAt [l1]) (resolveIn bundle) root `shouldBe` False

  it "a link that does not resolve reads as revoked (fail closed), and so does a cycle" $ do
    -- l1 is not resolvable anywhere.
    isRevoked (markedAt []) (resolveIn [(entHash l2, l2)]) l2 `shouldBe` True
    -- A resolver that answers every parent with l1 itself: l1 → l1 is a cycle.
    isRevoked (markedAt []) (const (Just l1)) l1 `shouldBe` True

  it "the subtree predicate covers the subtree and below, not a sibling sharing the prefix" $ do
    let lp = idPeerId local
    inRevocationSubtree lp (revocationMarkerPath lp (entHash l1)) `shouldBe` True
    inRevocationSubtree lp ("/" <> lp <> "/system/capability/revocations") `shouldBe` True
    inRevocationSubtree lp ("/" <> lp <> "/system/capability/revocationsX") `shouldBe` False

  it "revoke binds a marker carrying revoked_by and expires_at, and never overwrites one" $ do
    h <- newH False
    let store = peerStore (hPeer h)
        revokeCap = grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]
        target =
          makeEntity "system/capability/token" (VMap [(VText "grants", VArray []), (VText "expires_at", VUInt 4242)])
        path = revocationMarkerPath (peerLocal (hPeer h)) (entHash target)
    r <- callAs h (capFor h [revokeCap]) [target] "system/capability" "revoke" (revokeParams target) Nothing
    rStatus r `shouldBe` 200
    Just marker <- Store.getAt store path
    bytesField marker "revoked_by" `shouldBe` Just (idIdentityHash (hClient h))
    uintField marker "expires_at" `shouldBe` Just 4242
    -- A second revoke of an already-marked token: 200, the marker unchanged.
    let other = makeEntity "system/capability/token" (VMap [(VText "grants", VArray [])])
        otherPath = revocationMarkerPath (peerLocal (hPeer h)) (entHash other)
        preBound = makeEntity "system/capability/revocation" (VMap [(VText "token", VBytes (entHash other)), (VText "revoked_at", VUInt 1)])
    Store.bind store otherPath preBound
    r2 <- callAs h (capFor h [revokeCap]) [] "system/capability" "revoke" (revokeParams other) Nothing
    rStatus r2 `shouldBe` 200
    Store.hashAt store otherPath `shouldReturn` Just (entHash preBound)

  it "tree put into the revocation set is 403 permission_denied; a prefix-sharing sibling is not refused" $ do
    h <- newH False
    let putCap = grantOf ["system/tree"] ["put"] ["*", "/*/*"]
        e = makeEntity "primitive/any" (VMap [(VText "v", VUInt 1)])
        params = makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor e)])
        putAt rel = call h [putCap] "system/tree" "put" params (Just (treeGetResource [rel] []))
    r <- putAt ("system/capability/revocations/" <> hexOf (entHash e))
    (rStatus r, rCode r) `shouldBe` (403, Just "permission_denied")
    r' <- putAt "system/capability/revocationsX"
    rStatus r' `shouldBe` 200

  -- Re-pointed at rev 4 (2026-10-07): 'granterMayRevoke' (which read the target from
  -- an EXECUTE carrying its own capability) is replaced by 'caseBRevoke', the
  -- predicate verify_request applies when the capability IS the target. Same table.
  describe "caseBRevoke (S-7 (b), rev 4: the author is a granter at or above the target)" $
    mapM_
      ( \(by, tok, want, why) ->
          it why $
            isJust (caseBRevoke (idPeerId local) (resolveIn bundle) bundle (idIdentityHash by) tok) `shouldBe` want
      )
      [ (x, l1, True, "X granted l1")
      , (x, l2, True, "X granted a link above l2")
      , (y, l2, True, "Y granted l2")
      , (y, l1, False, "Y is l1's grantee, not a granter at or above it")
      , (z, l2, False, "Z is l2's grantee and granted nothing")
      , (z, root, False, "Z granted nothing on root's chain")
      ]

  -- Re-pointed at rev 4: the granter now presents the TARGET as the capability (case
  -- (b) is carried as the target). Presenting its own root capability instead is
  -- case (a) and 403 — RevocationRev4Spec holds that row.
  it "a granter revokes its own link through dispatch with no revoke capability; a non-granter is 403" $ do
    h <- newH False
    let cl = hClient h
        w = identOf 0xB4
        -- The client's own capability covers tree get only — nothing on system/capability.
        rootCap@(rootTok, _) = capFor h [grantOf ["system/tree"] ["get"] ["*", "/*/*"]]
        link = makeEntity "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash cl))
              , (VText "grantee", VBytes (idIdentityHash w))
              , (VText "grants", VArray [grantOf ["system/tree"] ["get"] ["*", "/*/*"]])
              , (VText "parent", VBytes (entHash rootTok))
              ]
          )
        -- A token the client granted nothing on: owner → w directly.
        unrelated = makeEntity "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash (hOwner h)))
              , (VText "grantee", VBytes (idIdentityHash w))
              , (VText "grants", VArray [grantOf ["system/tree"] ["get"] ["*", "/*/*"]])
              ]
          )
        extra = [link, signEntity cl link, unrelated, signEntity (hOwner h) unrelated, idPeerEntity w]
    r <- callAs h (link, signEntity cl link) (extra ++ [rootTok, snd rootCap]) "system/capability" "revoke" (revokeParams link) Nothing
    rStatus r `shouldBe` 200
    Store.getAt (peerStore (hPeer h)) (revocationMarkerPath (peerLocal (hPeer h)) (entHash link))
      >>= (`shouldSatisfy` maybe False (const True))
    r' <- callAs h (unrelated, signEntity (hOwner h) unrelated) extra "system/capability" "revoke" (revokeParams unrelated) Nothing
    (rStatus r', rCode r') `shouldBe` (403, Just "capability_denied")
