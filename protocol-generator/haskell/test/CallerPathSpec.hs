{-# LANGUAGE OverloadedStrings #-}

-- | R-a of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — §6.8 row 1 is TWO authorities:
-- @check_caller_path@ (§6.3, 0.8.3.1), the caller's capability AND the serve bound
-- (0.8.3.2), at every tree access and every listing entry; and a path the request's
-- own @resource.exclude@ covers is omitted from an expansion (§5.4, 0.8.3.1).
--
-- Wire-invisible in the both-ALLOW case (proposal §3), and the oracle implements no
-- 0.8.3.x rule: these tests are the gate. Each names the PLANT that turns it red.
-- Every row is driven through the peer's real 'dispatch'. The serve bound is
-- narrowed by binding a @max_scope@ onto the tree's own handler entity — the tree
-- ships declaring a @max_scope@ over every local path (revision 14 S-15: its own
-- grant is empty; there is no default self-grant).
module CallerPathSpec (spec) where

import Data.List (sort)
import Data.Text (Text)
import Test.Hspec

import EntityCore.Capability (checkCallerPath)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Model
import EntityCore.Peer (Peer (..))
import PeerHarness

treeGrant :: [Text] -> [Text] -> Value
treeGrant = grantOf ["system/tree"]

-- | A peer with entities at app/{a,c}/{x,y}.
newRA :: IO H
newRA = do
  h <- newH False
  mapM_
    (\p -> bindAt h p (makeEntity "primitive/any" (VMap [(VText "v", VText p)])))
    ["app/a/x", "app/a/y", "app/c/x", "app/c/y"]
  pure h

-- | Narrow the tree's serve bound by declaring a max_scope on its handler entity.
declareTreeReach :: H -> [Text] -> IO ()
declareTreeReach h resources =
  bindAt h "system/tree" $
    makeEntity
      "system/handler"
      ( VMap
          [ (VText "interface", VText "system/handler/system/tree")
          , (VText "max_scope", VArray [treeGrant ["get", "put"] resources])
          ]
      )

getAs :: H -> [Text] -> Text -> [Text] -> IO Reply
getAs h callerRes target excl =
  call h [treeGrant ["get"] callerRes] "system/tree" "get" (makeEntity "primitive/any" (VMap []))
    (Just (treeGetResource [target] excl))

listed :: Reply -> Maybe [Text]
listed r = do
  res <- rResult r
  VMap kvs <- field res "entries"
  pure (sort [k | (VText k, _) <- kvs])

spec :: Spec
spec = describe "R-a: check_caller_path — row 1 is two authorities (§6.3, 0.8.3.1/.2)" $ do
  -- (1') antecedent: the caller covers P and the bound (the default) covers P.
  it "(1') caller and serve bound both cover P -> 200" $ do
    h <- newRA
    rStatus <$> getAs h ["app/a/*"] "app/a/x" [] `shouldReturn` 200

  -- (1) the ceiling binds: caller covers P, the declared reach does not.
  -- PLANT: make checkCallerPath return after the first (caller) check. ALSO
  -- catches: dropping serveBound's stripLocal (the declared reach is then skipped
  -- and the default own grant answers).
  it "(1) the serve bound binds the caller: caller covers P, the reach does not -> 403" $ do
    h <- newRA
    declareTreeReach h ["app/c/*"]
    r <- getAs h ["app/a/*"] "app/a/x" []
    (rStatus r, rCode r) `shouldBe` (403, Just "capability_denied")

  -- R-c's case (3): reach never authorizes — the bound covers P, the caller does not
  -- (first component); and its mirror, case (1), the caller covers P, the bound does
  -- not (second). At the function, because the dispatch-level check refuses the
  -- first input before any handler runs.
  -- PLANT: authorize on the serve bound alone (skip the caller check) -> first goes
  -- True; return after the caller check -> second goes True.
  it "R-c (3) reach never authorizes, and (1) the bound binds: either set alone -> DENY" $ do
    h <- newRA
    let p = hPeer h
        callerCap = fst (capFor h [treeGrant ["get"] ["app/c/*"]])
        bound = makeEntity "system/capability/token" (VMap [(VText "grants", VArray [treeGrant ["get"] ["app/a/*"]])])
        pat = absPath h "system/tree"
    (checkCallerPath (peerLocal p) "get" (absPath h "app/a/x") callerCap (Just bound) pat,
     checkCallerPath (peerLocal p) "get" (absPath h "app/c/x") callerCap (Just bound) pat)
      `shouldBe` (False, False)

  -- The same property on the wire, where the expansion is the only seam: the
  -- caller's capability names the DIRECTORY literally (so dispatch admits the
  -- listing) and none of its children; the declared reach covers the children.
  -- PLANT: authorize on the serve bound alone (skip the caller check).
  it "R-c (3) on the wire: a listing whose children only the reach covers lists nothing" $ do
    h <- newRA
    declareTreeReach h ["app/a/*"]
    r <- getAs h ["app/a/", "app/a/x"] "app/a/" []
    listed r `shouldBe` Just ["x"]

  -- (2) the listing filter takes both sets, and its antecedent.
  -- PLANT: filter listing entries on the caller capability only.
  it "(2) a listing filters on BOTH authorities (antecedent: both list under the default)" $ do
    h <- newRA
    r0 <- getAs h ["app/a/*"] "app/a/" []
    declareTreeReach h ["app/a/y"]
    r1 <- getAs h ["app/a/*"] "app/a/" []
    (listed r0, listed r1) `shouldBe` (Just ["x", "y"], Just ["y"])

  -- (3) the caller's own exclude binds the expansion, and its antecedent.
  -- PLANT: delete the coveredByCallerExclude test from entryVisible.
  it "(3) the request's own resource.exclude omits a listing entry (§5.4, 0.8.3.1)" $ do
    h <- newRA
    r0 <- getAs h ["app/c/*"] "app/c/" []
    r1 <- getAs h ["app/c/*"] "app/c/" ["app/c/x"]
    (listed r0, listed r1) `shouldBe` (Just ["x", "y"], Just ["y"])

  -- put is the other row-1 tree site. Antecedent then refusal, same caller.
  -- PLANT: in treePut, check the caller capability alone.
  it "(1) at put: the serve bound binds a covered caller (antecedent: default bound -> 200)" $ do
    h <- newRA
    let e = makeEntity "primitive/any" (VMap [(VText "n", VUInt 1)])
        params = makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor e)])
        putAs = call h [treeGrant ["put"] ["app/a/*"]] "system/tree" "put" params (Just (treeGetResource ["app/a/z"] []))
    r0 <- putAs
    declareTreeReach h ["app/c/*"]
    r1 <- putAs
    (rStatus r0, rStatus r1, rCode r1) `shouldBe` (200, 403, Just "capability_denied")
