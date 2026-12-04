{-# LANGUAGE OverloadedStrings #-}

-- | K-C-15 — post-0.8.3.30 C DRAFT 10 item 3c and D DRAFT 3 item 2 (core
-- entity-core-protocol @ eed0a1d, not yet folded), and §6.2's register pattern.
--
--   RT  C DRAFT 10 item 3c: "A retention ends when the authority it serves is no
--       longer bound [MUST] … the operation that ends it (unregister, a policy
--       entry's removal), a plain removal of the binding, or a write that replaces it
--       (a register at the same pattern, a configure at the same key …). The release
--       follows the write that ends the binding … It is decided per target: a target
--       that an authority still bound relies on stays held." Here the authority is
--       the grant @register@ binds and the entry @configure@ binds; each stored link
--       is retained against it ('Store.retain''s owner).
--   PO  D DRAFT 3 item 2: @put@ checks the path, then (for a write) admission, then
--       the @expected_hash@ precondition, then (for a removal) the binding test.
--   RP  §6.2: register / unregister read the pattern from
--       @effective_targets(EXECUTE.resource, local_peer_id)[0]@, canonicalized.
--
-- The fixture is Rev14Spec's B5 chain: @root@ (peer → X) and @leaf@ (X → client),
-- presented as @leaf@. L is @root@ — a delegated link nothing else holds; @leaf@ is
-- checked beside it. @direct@ is a root token peer → client whose chain holds
-- neither.
--
-- PLANTS (scratch copy under output/scratch/, each run against the full suite after an
-- unplanted copy ran 1071 examples, 0 failures; each reddened exactly the rows named):
--   P1 'Store.held' ignores whether an owner is bound (any owner → held)
--        → RT1, RT2, RT4, RT5 (every end of a retention)
--   P2 'Store.retain' prunes the owner it is recording (so a chain's earlier link
--      loses its owner when the next is retained)
--        → RT1, RT3, RT4, RT6 (every row asserting held after the write), and
--          Rev14Spec B5's two [RED] rows (links retained)
--   P3 'treePut' admits after the precondition (the old order)      → PO1
--   P4 'treePut' admits before the path check                       → PO2
--   P5 'registerPattern' back to the raw @system/handler/@ prefix test → RP1
module KC15Spec (spec) where

import Data.ByteString (ByteString)
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..))
import qualified EntityCore.Store as Store
import DDraft2Spec (narrowTreeBound, writer)
import PeerHarness
import Rev14Spec (clientHex, clientTok, configureGrant, getAt, policyEntry, registerGrant, registerUnder, sc, tok, x)

-- | Rev14Spec B5's chain: (root, leaf, what the leaf's presentation carries).
chain :: H -> (Entity, Entity, [Entity])
chain h =
  let root = tok (hOwner h) x Nothing [registerGrant, configureGrant] []
      leaf = tok x (hClient h) (Just root) [registerGrant, configureGrant] []
   in (root, leaf, [root, signEntity (hOwner h) root, idPeerEntity x, idPeerEntity (hOwner h)])

-- | -K K3: the harness records the chain's ROOT when it presents it (the fixture signs
-- it with the peer's key, outside any operation of the peer), and "a record holds its
-- token" (-K §3.2). These rows ask about the RETENTION a stored authority declares,
-- so the record is dropped once the authority is stored ("a peer MAY drop a record
-- at any time"); what holds the root afterwards is then the retention alone.
dropRecord :: H -> Entity -> IO ()
dropRecord h root = unbindAt h ("system/capability/issued/" <> hexOf (entHash root))

heldBoth :: H -> Entity -> Entity -> IO (Bool, Bool)
heldBoth h root leaf = do
  let st = peerStore (hPeer h)
  (,) <$> Store.held st (entHash root) <*> Store.held st (entHash leaf)

unregisterApp :: H -> Text -> IO (Int, Maybe Text)
unregisterApp h target =
  sc <$> call h [grantOf ["system/handler"] ["unregister"] ["*", "/*/*"]] "system/handler" "unregister"
    (makeEntity "system/handler/unregister-request" (VMap [])) (Just (treeGetResource [target] []))

configureUnder :: H -> (Entity, Entity) -> [Entity] -> [Value] -> IO (Int, Maybe Text)
configureUnder h pair extra grants =
  sc <$> callAs h pair extra "system/capability" "configure" (policyEntry (clientHex h) grants []) Nothing

-- | A write whose entity does not hash to its @content_hash@ (a well-formed
-- system/hash of another entity), with an optional @expected_hash@.
tamperedPut :: H -> [Value] -> Text -> Maybe ByteString -> IO (Int, Maybe Text)
tamperedPut h grants rel mexp = do
  let e = makeEntity "test/kc15" (VMap [(VText "tag", VText "t")])
      other = makeEntity "test/kc15" (VMap [(VText "tag", VText "other")])
      bad = VMap [(VText "type", VText (entType e)), (VText "data", entData e), (VText "content_hash", VBytes (entHash other))]
      prm =
        makeEntity "primitive/any" $
          VMap ((VText "entity", bad) : [(VText "expected_hash", VBytes x') | Just x' <- [mexp]])
  sc <$> call h grants "system/tree" "put" prm (Just (treeGetResource [relPath h rel] []))

wellFormedPut :: H -> [Value] -> Text -> Entity -> Maybe ByteString -> IO (Int, Maybe Text)
wellFormedPut h grants rel e mexp = do
  let prm =
        makeEntity "primitive/any" $
          VMap ((VText "entity", entityToCbor e) : [(VText "expected_hash", VBytes x') | Just x' <- [mexp]])
  sc <$> call h grants "system/tree" "put" prm (Just (treeGetResource [relPath h rel] []))

spec :: Spec
spec = describe "K-C-15 (C DRAFT 10 item 3c, D DRAFT 3 item 2, section 6.2 register pattern)" $ do
  -- ── RT ─────────────────────────────────────────────────────────────────────
  describe "RT (C DRAFT 10 item 3c): a core retention ends at its event, per target" $ do
    it "(RT1) register under a chain containing L -> L held; unregister -> not held" $ do
      h <- newH False
      let (root, leaf, extra) = chain h
      a <- registerUnder h (leaf, signEntity x leaf) extra "kc" Nothing
      dropRecord h root
      heldPre <- heldBoth h root leaf
      b <- unregisterApp h "system/handler/app/kc"
      heldPost <- heldBoth h root leaf
      (a, heldPre, b, heldPost) `shouldBe` ((200, Nothing), (True, True), (200, Nothing), (False, False))
    it "(RT2) a re-register at the same pattern under a chain WITHOUT L -> not held" $ do
      h <- newH False
      let (root, leaf, extra) = chain h
      a <- registerUnder h (leaf, signEntity x leaf) extra "kc" Nothing
      dropRecord h root
      b <- registerUnder h (clientTok h [registerGrant, configureGrant] []) [] "kc" Nothing
      heldPost <- heldBoth h root leaf
      (a, b, heldPost) `shouldBe` ((200, Nothing), (200, Nothing), (False, False))
    -- A different requested_scope, so the replacement grant is a different entity (a
    -- new owner): the control is the per-target rule, not an identical rebind.
    it "(RT3) control: a re-register at the same pattern under a chain WITH L (a different grant) -> still held" $ do
      h <- newH False
      let (root, leaf, extra) = chain h
      a <- registerUnder h (leaf, signEntity x leaf) extra "kc" Nothing
      g0 <- getAt h (relPath h "system/capability/grants/app/kc")
      b <- registerUnder h (leaf, signEntity x leaf) extra "kc" (Just [registerGrant])
      g1 <- getAt h (relPath h "system/capability/grants/app/kc")
      heldPost <- heldBoth h root leaf
      (a, b, isJust g0 && (entHash <$> g0) /= (entHash <$> g1), heldPost) `shouldBe` ((200, Nothing), (200, Nothing), True, (True, True))
    it "(RT4) configure under a chain containing L -> L held; the entry's removal (CAP-3, a plain unbind) -> not held" $ do
      h <- newH False
      let (root, leaf, extra) = chain h
      a <- configureUnder h (leaf, signEntity x leaf) extra []
      dropRecord h root
      heldPre <- heldBoth h root leaf
      unbindAt h ("system/capability/policy/" <> clientHex h)
      heldPost <- heldBoth h root leaf
      (a, heldPre, heldPost) `shouldBe` ((200, Nothing), (True, True), (False, False))
    it "(RT5) a configure at the same key under a chain WITHOUT L -> not held" $ do
      h <- newH False
      let (root, leaf, extra) = chain h
      a <- configureUnder h (leaf, signEntity x leaf) extra []
      dropRecord h root
      b <- configureUnder h (clientTok h [registerGrant, configureGrant] []) [] []
      heldPost <- heldBoth h root leaf
      (a, b, heldPost) `shouldBe` ((200, Nothing), (200, Nothing), (False, False))
    it "(RT6) control: a configure at the same key under a chain WITH L (different grants) -> still held" $ do
      h <- newH False
      let (root, leaf, extra) = chain h
      a <- configureUnder h (leaf, signEntity x leaf) extra []
      b <- configureUnder h (leaf, signEntity x leaf) extra [registerGrant]
      heldPost <- heldBoth h root leaf
      (a, b, heldPost) `shouldBe` ((200, Nothing), (200, Nothing), (True, True))

  -- ── PO ─────────────────────────────────────────────────────────────────────
  describe "PO (D DRAFT 3 item 2): path -> admission (writes) -> expected_hash -> binding test" $ do
    it "(PO1) a caller that may write bound P: tampered entity + stale expected_hash -> 400 hash_mismatch, binding unchanged; control: well-formed entity -> 409" $ do
      h <- newH False
      let rel = "test/p/kc15-po1"
          t = makeEntity "test/kc15" (VMap [(VText "tag", VText "bound")])
          stale = entHash (makeEntity "test/kc15" (VMap [(VText "tag", VText "stale")]))
      bindAt h rel t
      a <- tamperedPut h writer rel (Just stale)
      still <- Store.hashAt (peerStore (hPeer h)) (relPath h rel)
      c <- wellFormedPut h writer rel (makeEntity "test/kc15" (VMap [(VText "tag", VText "new")])) (Just stale)
      (a, still, c) `shouldBe` ((400, Just "hash_mismatch"), Just (entHash t), (409, Just "hash_mismatch"))
    -- The caller's capability covers P; the tree's serve bound does not, so the
    -- refusal is put's own path check (dispatch's check_permission passes it).
    it "(PO2) a caller that may NOT write P (narrowed serve bound) sends a tampered write -> 403 capability_denied; control: a caller that may -> 400 hash_mismatch" $ do
      hb <- newH False
      narrowTreeBound hb
      a <- tamperedPut hb writer "test/p/kc15-po2" Nothing
      hw <- newH False
      c <- tamperedPut hw writer "test/p/kc15-po2" Nothing
      (a, c) `shouldBe` ((403, Just "capability_denied"), (400, Just "hash_mismatch"))

  -- ── RP ─────────────────────────────────────────────────────────────────────
  describe "RP (section 6.2): register reads its pattern from the effective target" $ do
    it "(RP1) relative, absolute and entity:// spellings of one local path install one pattern each; unregister reads it the same way; another peer's namespace installs nothing" $ do
      h <- newH False
      let l = peerLocal (hPeer h)
          other = seedIdentity 0xE8
          reg target =
            sc <$> call h [registerGrant] "system/handler" "register"
              (makeEntity "system/handler/register-request" (VMap [(VText "manifest", VMap [(VText "name", VText "h"), (VText "operations", VMap [(VText "run", VMap [])])])]))
              (Just (treeGetResource [target] []))
      rs <- mapM reg ["system/handler/app/kc15a", "/" <> l <> "/system/handler/app/kc15b", "entity://" <> l <> "/system/handler/app/kc15c"]
      installed <- mapM (\r -> isJust <$> getAt h (relPath h ("app/" <> r))) ["kc15a", "kc15b", "kc15c"]
      u <- unregisterApp h ("entity://" <> l <> "/system/handler/app/kc15b")
      gone <- isNothing <$> getAt h (relPath h "app/kc15b")
      (foreignSt, _) <- reg ("/" <> idPeerId other <> "/system/handler/app/kc15d")
      foreignLocal <- getAt h (relPath h "app/kc15d")
      foreignThere <- getAt h ("/" <> idPeerId other <> "/app/kc15d")
      (rs, installed, u, gone) `shouldBe` (replicate 3 (200, Nothing), [True, True, True], (200, Nothing), True)
      (foreignSt /= 200, isNothing foreignLocal, isNothing foreignThere) `shouldBe` (True, True, True)
