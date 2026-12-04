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
-- PLANTS (run 2026-10-06; R2-R4 retired with what they planted in, M1 round
-- 2026-10-11):
--   R1 'isRevoked' checks only the presented token and the root (the pre-S-7 body)
--      → 2 failures: "a marker on the intermediate link l1 …" and "a link that does
--      not resolve reads as revoked …"
--
-- M1 ROUND (2026-10-11, keystone's revision-11 analysis): the grow-only
-- reservation (D6) and case (b) (D2) are deleted. A tree put under revocations/ is
-- an ordinary authorized write; a granter with no revoke capability cannot revoke
-- the link it gave (landed §6.2: "no carve-out, no granter-identity check"). The
-- subtree-predicate row and the six-row caseBRevoke table are deleted with what
-- they tested; the two dispatch rows are inverted, each RED against the rev-6 build.
module RevocationEveryLinkSpec (spec) where

import qualified Data.ByteString as BS
import Data.Word (Word8)
import Test.Hspec

import EntityCore.Capability
  ( Verdict (..)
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

  -- Re-pointed 2026-10-12 (revision 13 §0.4): the marker carries no expires_at.
  it "revoke binds a landed marker (no expires_at, no revoked_by), and never overwrites one" $ do
    h <- newH False
    let store = peerStore (hPeer h)
        revokeCap = grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]
        target =
          makeEntity "system/capability/token" (VMap [(VText "grants", VArray []), (VText "expires_at", VUInt 4242)])
        path = revocationMarkerPath (peerLocal (hPeer h)) (entHash target)
    r <- callAs h (capFor h [revokeCap]) [target] "system/capability" "revoke" (revokeParams target) Nothing
    rStatus r `shouldBe` 200
    Just marker <- Store.getAt store path
    field marker "revoked_by" `shouldBe` Nothing
    uintField marker "expires_at" `shouldBe` Nothing
    -- D1: no charged_to on any marker.
    field marker "charged_to" `shouldBe` Nothing
    -- A second revoke of an already-marked token: 200, the marker unchanged.
    let other = makeEntity "system/capability/token" (VMap [(VText "grants", VArray [])])
        otherPath = revocationMarkerPath (peerLocal (hPeer h)) (entHash other)
        preBound = makeEntity "system/capability/revocation" (VMap [(VText "token", VBytes (entHash other)), (VText "revoked_at", VUInt 1)])
    Store.bind store otherPath preBound
    r2 <- callAs h (capFor h [revokeCap]) [] "system/capability" "revoke" (revokeParams other) Nothing
    rStatus r2 `shouldBe` 200
    Store.hashAt store otherPath `shouldReturn` Just (entHash preBound)

  -- D6 (M1 round): RED against the rev-6 build, which answered the covered put 403
  -- permission_denied for every caller.
  it "tree put into the revocation set is an ordinary authorized write: covered -> 200, not covered -> 403 capability_denied" $ do
    h <- newH False
    let e = makeEntity "primitive/any" (VMap [(VText "v", VUInt 1)])
        params = makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor e)])
        rel = "system/capability/revocations/" <> hexOf (entHash e)
        putAt cap = call h [cap] "system/tree" "put" params (Just (treeGetResource [rel] []))
    r <- putAt (grantOf ["system/tree"] ["put"] ["*", "/*/*"])
    (rStatus r, rCode r) `shouldBe` (200, Nothing)
    Store.hashAt (peerStore (hPeer h)) (relPath h rel) `shouldReturn` Just (entHash e)
    h2 <- newH False
    r' <- call h2 [grantOf ["system/tree"] ["put"] ["system/other/*"]] "system/tree" "put" params (Just (treeGetResource [rel] []))
    (rStatus r', rCode r') `shouldBe` (403, Just "capability_denied")
    Store.hashAt (peerStore (hPeer h2)) (relPath h2 rel) `shouldReturn` Nothing

  -- D2 (M1 round): RED against the rev-6 build, which answered the first call 200
  -- and bound a marker (case (b)). The granter holds no revoke capability, so
  -- neither the target nor its own token authorizes it.
  it "a granter with no revoke capability cannot revoke its own link: presenting the target or its own token -> 403, nothing written" $ do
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
        extra = [link, signEntity cl link, idPeerEntity w, rootTok, snd rootCap]
        markerPath = revocationMarkerPath (peerLocal (hPeer h)) (entHash link)
    -- The target as the capability: its grantee is w, not the author (B5).
    r <- callAs h (link, signEntity cl link) extra "system/capability" "revoke" (revokeParams link) Nothing
    (rStatus r, rCode r) `shouldBe` (403, Just "capability_denied")
    -- Its own token, which does not cover system/capability:revoke.
    r' <- callAs h rootCap extra "system/capability" "revoke" (revokeParams link) Nothing
    (rStatus r', rCode r') `shouldBe` (403, Just "capability_denied")
    Store.hashAt (peerStore (hPeer h)) markerPath `shouldReturn` Nothing
