{-# LANGUAGE OverloadedStrings #-}

-- | R-n of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — §6.3 check_path_permission on a
-- null or undecodable authority DENIES, and the Level-2 property (0.8.3.17): for a
-- path the caller has no Level-2 authority over, the answer carries no fact about
-- the path. Mirrors go's @level2_test.go@.
--
-- PLANTS:
--   N1 a null authority covers everything (peer-root)          → "(a)"
--   N2 resolve the path before check_caller_path (404 if absent) → "(b)"
module Level2Spec (spec) where

import Data.Text (Text)
import Test.Hspec

import EntityCore.Capability (checkPathPermission)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Model
import EntityCore.Peer (Peer (..))
import PeerHarness

treeGrant :: [Text] -> [Text] -> Value
treeGrant = grantOf ["system/tree"]

spec :: Spec
spec = describe "R-n: check_path_permission on a null authority DENIES; no existence oracle (0.8.3.17)" $ do
  -- (a) a null authority, and one that is not a capability (a `grants` array that
  -- WOULD cover the path, under another type), DENY — and a real token over the
  -- same path ALLOWS, so the denial is the authority's and not the path's.
  it "(a) null and non-capability authorities DENY; a token with the same grant ALLOWS" $ do
    h <- newH False
    let local = peerLocal (hPeer h)
        pat = absPath h "system/tree"
        path = absPath h "app/a/x"
        grants = VMap [(VText "grants", VArray [treeGrant ["get"] ["app/a/*"]])]
        nullAuth = Entity "" VNull ""
        notCap = makeEntity "primitive/any" grants
        cap = makeEntity "system/capability/token" grants
    ( checkPathPermission local "get" path nullAuth pat
      , checkPathPermission local "get" path notCap pat
      , checkPathPermission local "get" path cap pat
      )
      `shouldBe` (False, False, True)

  -- (b) same caller, dispatch-admitted (its capability covers app/a/*), but the
  -- tree's serve bound does not — no Level-2 authority over app/a/. An EXISTING
  -- path and an ABSENT one get byte-identical (status, code).
  it "(b) no Level-2 authority: an existing and an absent path answer identically (403 capability_denied)" $ do
    h <- newH False
    bindAt h "app/a/x" (makeEntity "primitive/any" (VMap [(VText "v", VText "x")]))
    bindAt h "system/tree" $
      makeEntity
        "system/handler"
        ( VMap
            [ (VText "interface", VText "system/handler/system/tree")
            , (VText "max_scope", VArray [treeGrant ["get", "put"] ["app/c/*"]])
            ]
        )
    let getP t =
          call h [treeGrant ["get"] ["app/a/*"]] "system/tree" "get" (makeEntity "primitive/any" (VMap []))
            (Just (treeGetResource [t] []))
    present <- getP "app/a/x"
    absent <- getP "app/a/never-bound"
    ((rStatus present, rCode present), (rStatus absent, rCode absent))
      `shouldBe` ((403, Just "capability_denied"), (403, Just "capability_denied"))
