{-# LANGUAGE OverloadedStrings #-}

-- | Core PROPOSAL-POST-0.8.4-E DRAFT 2 (Amendment 2), the behaviour rows a generated
-- peer owes besides the type descriptors (TypeRegistrySpec's E2a pins):
--
--   E3 (§6.3) the live tree is type-blind: a @system/deletion-marker@ put at a path is
--      an ordinary binding, and a listing shows it.                       → (E3)
--   E7 (§3.3) a resource-requiring operation answers a single target ending in @/@
--      with @400 malformed_resource@ — put, register and unregister; tree:get is not
--      resource-requiring and still lists.                             → (E7a) (E7b)
--   E2b (§6.2's manifest, §3.12) @unregister@'s @input_type@ is @primitive/any@. → (E2b)
--
-- Mirrors the go pilot's @round_e_test.go@ and its KC19 trailing-/ row. Every request
-- goes through the peer's REAL 'EntityCore.Peer.dispatch' (PeerHarness).
--
-- Plants: restore the listing filter → (E3) red; drop the trailing-/ arm in put → (E7a)
-- red; in 'registerPattern' → (E7b) red.
module RoundESpec (spec) where

import Data.Maybe (isNothing)
import Data.Text (Text)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Model
import EntityCore.Peer (Peer (..))
import qualified EntityCore.Store as Store
import PeerHarness

rw :: [Value]
rw = [grantOf ["system/tree"] ["get", "put"] ["*", "/*/*"]]

putAt :: H -> Text -> Entity -> IO (Int, Maybe Text)
putAt h rel e = do
  r <- call h rw "system/tree" "put" (makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor e)])) (Just (treeGetResource [relPath h rel] []))
  pure (rStatus r, rCode r)

-- | A tree:get listing at @rel@ (ending in @/@): (status, the listed segments).
listAt :: H -> Text -> IO (Int, [Text])
listAt h rel = do
  r <- call h rw "system/tree" "get" (makeEntity "primitive/any" (VMap [])) (Just (treeGetResource [relPath h rel] []))
  let segs = case rResult r >>= (`field` "entries") of
        Just (VMap kvs) -> [k | (VText k, _) <- kvs]
        _ -> []
  pure (rStatus r, segs)

handlerOp :: H -> Text -> Text -> IO (Int, Maybe Text)
handlerOp h op target = do
  let params
        | op == "register" =
            makeEntity "system/handler/register-request"
              (VMap [(VText "manifest", VMap [(VText "name", VText "e7"), (VText "operations", VMap [(VText "run", VMap [])])])])
        | otherwise = makeEntity "primitive/any" (VMap [])
  r <- call h [grantOf ["system/handler"] [op] ["*", "/*/*"]] "system/handler" op params (Just (treeGetResource [target] []))
  pure (rStatus r, rCode r)

spec :: Spec
spec = describe "core -E DRAFT 2 (Amendment 2): E3, E7, E2b" $ do
  it "(E3) a deletion marker put at a path is an ordinary binding: the listing shows it; control: an ordinary binding" $ do
    h <- newH False
    gone <- putAt h "app/e3/gone" (makeEntity "system/deletion-marker" (VMap []))
    here <- putAt h "app/e3/here" (makeEntity "app/note" (VMap []))
    (st, segs) <- listAt h "app/e3/"
    (gone, here, st, "gone" `elem` segs, "here" `elem` segs) `shouldBe` ((200, Nothing), (200, Nothing), 200, True, True)

  it "(E7a) put at a single target ending in / -> 400 malformed_resource, nothing bound; control: the concrete path 200; get at a trailing / still lists" $ do
    h <- newH False
    let e = makeEntity "app/note" (VMap [])
    refused <- putAt h "app/e7/" e
    boundBare <- Store.getAt (peerStore (hPeer h)) (relPath h "app/e7")
    boundSlash <- Store.getAt (peerStore (hPeer h)) (relPath h "app/e7/")
    concrete <- putAt h "app/e7" e
    (lst, _) <- listAt h "app/"
    (refused, isNothing boundBare, isNothing boundSlash, concrete, lst)
      `shouldBe` ((400, Just "malformed_resource"), True, True, (200, Nothing), 200)

  it "(E7b) register and unregister at system/handler/app/x/ -> 400 malformed_resource, nothing installed" $ do
    h <- newH False
    reg <- handlerOp h "register" "system/handler/app/e7x/"
    unreg <- handlerOp h "unregister" "system/handler/app/e7x/"
    installed <- Store.getAt (peerStore (hPeer h)) (relPath h "app/e7x")
    (reg, unreg, isNothing installed) `shouldBe` ((400, Just "malformed_resource"), (400, Just "malformed_resource"), True)

  it "(E2b) system/handler's manifest names unregister's input_type primitive/any" $ do
    h <- newH False
    Just hd <- Store.getAt (peerStore (hPeer h)) (relPath h "system/handler")
    iface <- case field hd "interface" of
      Just (VText path) -> Store.getAt (peerStore (hPeer h)) (relPath h path)
      _ -> pure Nothing
    let unregIn = do
          i <- iface
          ops <- field i "operations"
          u <- mapGet ops "unregister"
          mapGet u "input_type"
    unregIn `shouldBe` Just (VText "primitive/any")
