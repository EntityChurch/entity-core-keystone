{-# LANGUAGE OverloadedStrings #-}

-- | Core 0.8.3.32's two behaviour changes (spec-data v0.8.3.32).
--
--   X12  §5.5a surface 4: a mint at a caller's request — @request@, @configure@
--        (the entry's grants), @register@ (the handler grant's requested_scope) —
--        reads what is MINTED in this peer's frame and the PRESENTED capability in
--        its GRANTER's frame, resources only. @delegate@ (surfaces 2 / 4): the
--        child in this peer's frame, the PARENT LINK in its granter's; an
--        unresolvable parent granter denies.
--   X2   §6.2 "The peer's own keep and a remote caller's differ [MUST]": a remote
--        caller's keep names one concrete P, signs as its author, may not name a
--        signature pointer, needs a get of P, and is held only when T is bound AT
--        P. The peer's own keep is PostCSpec's KP rows ('ownKeep').
--   FL   §4.4 (0.8.3.32): system/signature:keep is not in the discovery floor.
--
-- Fixture for X12 (as go's TestX12*): R : P → X grants [data(R_res), mint]; L : X →
-- C (parent R) grants [data(L_res), mint]; C presents L. L's @data/*@ is /{X}/data/*.
-- @mint@ names /{P}/system/* so register's resource passes dispatch.
--
-- Every row goes through the peer's REAL 'dispatch'.
--
-- PLANTS (2026-11-09; a scratch copy of the peer under /tmp, mounted OVER
-- /work/protocol-generator/haskell; each built clean under -f dev, then ran the full
-- suite, 1077 examples, after the unplanted copy ran 0 failures). Each reddened
-- exactly the rows named and nothing else:
--   (a) 'coveredByIn' reads the presented side locally (local-both, the pre-fix
--       shape)          → X12 request (A, A′, B, B′, B″), configure, register, delegate
--   (b) 'coveredByIn' reads the minted side in the granter's frame (caller-both)
--                        → X12 request (A, B″, C), configure, register, delegate
--   (c) 'remoteKeep' drops the get-P check  → X2 rung 5 (404 / 200), PostCSpec KP4
--   (d) 'remoteKeep' drops signer = author  → X2 rung 3 (another signer: 200)
--   (e) 'remoteKeep' drops the system/signature/ refusal → X2 rung 3 (403, not 400)
--   (f) 'remoteKeep' answers held from 'Store.held' → X2 rung 6 (all four: 200)
--   (g) @delegate@ reads its parent locally → X12 delegate
module Core32Spec (spec) where

import qualified Data.ByteString as BS
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Test.Hspec

import qualified EntityCore.Capability as Cap
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..))
import qualified EntityCore.Store as Store
import PeerHarness
import Rev14Spec (callBy, getAt, grantAt, handshakeTok, policyEntry, registerUnder, sc, tok, x)

-- ── X12 fixtures ─────────────────────────────────────────────────────────────

dataG :: [Text] -> Value
dataG = grantOf ["*"] ["*"]

mintG :: H -> Value
mintG h = grantOf ["system/capability", "system/handler", "system/tree"] ["request", "configure", "register", "delegate"] [relPath h "system/*"]

pX, pP :: H -> Text
pX _ = "/" <> idPeerId x
pP h = "/" <> peerLocal (hPeer h)

-- | (L, its signature) and what presenting it carries: R, R's signature by P, X.
chainRL :: H -> [Text] -> [Text] -> ((Entity, Entity), [Entity])
chainRL h rRes lRes =
  let r = tok (hOwner h) x Nothing [dataG rRes, mintG h] []
      l = tok x (hClient h) (Just r) [dataG lRes, mintG h] []
   in ((l, signEntity x l), [r, signEntity (hOwner h) r, idPeerEntity x])

requestAsk :: H -> (Entity, Entity) -> [Entity] -> Text -> IO (Int, Maybe Text)
requestAsk h pair extra ask =
  sc <$> callAs h pair extra "system/capability" "request"
    (makeEntity "system/capability/request" (VMap [(VText "grants", VArray [dataG [ask]])])) Nothing

-- | configure for a fresh peer_pattern; (status, code, entry written).
configureAsk :: H -> (Entity, Entity) -> [Entity] -> Identity -> Text -> IO (Int, Maybe Text, Bool)
configureAsk h pair extra who res = do
  let pp = hexOf (idIdentityHash who)
  r <- callAs h pair extra "system/capability" "configure" (policyEntry pp [dataG [res]] []) Nothing
  bound <- isJust <$> getAt h (relPath h ("system/capability/policy/" <> pp))
  pure (rStatus r, rCode r, bound)

-- | register app/@name@ with requested_scope [data(res)]; (status, code, grant bound).
registerAsk :: H -> (Entity, Entity) -> [Entity] -> Text -> Text -> IO (Int, Maybe Text, Bool)
registerAsk h pair extra name res = do
  (st, code) <- registerUnder h pair extra name (Just [dataG [res]])
  bound <- isJust <$> grantAt h ("app/" <> name)
  pure (st, code, bound)

-- ── X2 fixtures ──────────────────────────────────────────────────────────────

xTarget :: Text -> Entity
xTarget tag = makeEntity "test/core32-target" (VMap [(VText "tag", VText tag)])

stranger :: Identity
stranger = seedIdentity 0x5d

keepParams :: Entity -> Maybe Value -> Entity
keepParams sg mid =
  makeEntity "system/signature/keep-request" $
    VMap ((VText "signature", entData sg) : [(VText "identity", i) | Just i <- [mid]])

idMap :: Identity -> Maybe Value
idMap = Just . entData . idPeerEntity

ptrOf :: Identity -> Entity -> Text
ptrOf who t = "/" <> idPeerId who <> "/system/signature/" <> hexOf (entHash t)

keepG, getTestG :: Value
keepG = grantOf ["system/signature"] ["keep"] ["*", "/*/*"]
getTestG = grantOf ["system/tree"] ["get"] ["test/*"]

type KeepAns = (Int, Maybe Text, Maybe Text, Maybe Bool)

-- | The client's keep under @grants@, with @resource@ (Nothing = absent).
keepBy :: H -> [Value] -> [Entity] -> Entity -> Maybe Value -> IO KeepAns
keepBy h grants extra prm resource = do
  r <- callAs h (capFor h grants) extra "system/signature" "keep" prm resource
  let res = rResult r
      stored' = case res >>= (`field` "stored") of Just (VBool b) -> Just b; _ -> Nothing
  pure (rStatus r, rCode r, if rStatus r == 200 then res >>= (`textField` "path") else Nothing, stored')

at :: [Text] -> Maybe Value
at ts = Just (treeGetResource ts [])

spec :: Spec
spec = describe "core 0.8.3.32: X-12 (a mint's two frames) and X-2 (a remote caller's keep)" $ do
  -- ── X12 ──────────────────────────────────────────────────────────────────
  describe "X12 (section 5.5a surface 4): the mint in this peer's frame, the presented capability in its granter's" $ do
    -- Under no policy entry (open, as go's WithOpenGrants), so no ceiling masks.
    it "request: data/* -> 403; /P/data/* -> 403; /X/data/sub/* -> 200; /X/data/* -> 200; data/sub/* -> 403; a leaf naming /P/data/* (R covering it) asked data/* -> 200; a root P->C data/* asked data/* -> 200" $ do
      h <- newH False
      dropPolicyEntries (hPeer h)
      let (pair, extra) = chainRL h [pX h <> "/data/*"] ["data/*"]
          arms = ["data/*", pP h <> "/data/*", pX h <> "/data/sub/*", pX h <> "/data/*", "data/sub/*"]
      got <- mapM (requestAsk h pair extra) arms
      let (pairC, extraC) = chainRL h [pX h <> "/data/*", pP h <> "/data/*"] [pP h <> "/data/*"]
      c <- requestAsk h pairC extraC "data/*"
      let rd = tok (hOwner h) (hClient h) Nothing [dataG ["data/*"], mintG h] []
      d <- requestAsk h (rd, signEntity (hOwner h) rd) [] "data/*"
      zip arms got ++ [("C", c), ("D", d)]
        `shouldBe` zip arms
          [ (403, Just "scope_exceeds_authority")
          , (403, Just "scope_exceeds_authority")
          , (200, Nothing)
          , (200, Nothing)
          , (403, Just "scope_exceeds_authority")
          ]
          ++ [("C", (200, Nothing)), ("D", (200, Nothing))]
    it "configure: an entry granting data/* -> 403 scope_exceeds_authority and nothing written; /X/data/* -> 200, written" $ do
      h <- newH False
      let (pair, extra) = chainRL h [pX h <> "/data/*"] ["data/*"]
      no <- configureAsk h pair extra (seedIdentity 0xD1) "data/*"
      yes <- configureAsk h pair extra (seedIdentity 0xD2) (pX h <> "/data/*")
      (no, yes) `shouldBe` ((403, Just "scope_exceeds_authority", False), (200, Nothing, True))
    it "register: requested_scope data/* -> 403 scope_exceeds_authority and no grant bound; /X/data/* -> 200, bound" $ do
      h <- newH False
      let (pair, extra) = chainRL h [pX h <> "/data/*"] ["data/*"]
      no <- registerAsk h pair extra "x12-refused" "data/*"
      yes <- registerAsk h pair extra "x12-admitted" (pX h <> "/data/*")
      (no, yes) `shouldBe` ((403, Just "scope_exceeds_authority", False), (200, Nothing, True))
    -- delegate is same-peer-only here (501 for any other author), so the author is
    -- the peer itself; the parent is a link X -> P holding data/* (= /X/data/*).
    it "delegate: the child in this peer's frame, the parent link in its granter's: data/* -> 403; /X/data/sub/* -> 200; the parent's granter unresolvable -> 403; control a P->P parent, data/* -> 200" $ do
      h <- newH False
      let o = hOwner h
          presented = tok o o Nothing [grantOf ["system/capability"] ["delegate"] ["*", "/*/*"]] []
          delegate parent carried ask = do
            (r, _) <- callBy h o presented ([signEntity o presented, parent] ++ carried) "system/capability" "delegate"
              (makeEntity "system/capability/delegate-request" (VMap [(VText "grants", VArray [dataG [ask]]), (VText "parent", VBytes (entHash parent))])) Nothing
            pure (sc r)
          fromX = tok x o Nothing [dataG ["data/*"]] []
          fromP = tok o o Nothing [dataG ["data/*"]] []
      a <- delegate fromX [idPeerEntity x] "data/*"
      b <- delegate fromX [idPeerEntity x] (pX h <> "/data/sub/*")
      u <- delegate fromX [] (pX h <> "/data/sub/*")
      c <- delegate fromP [] "data/*"
      (a, b, u, c)
        `shouldBe` ( (403, Just "scope_exceeds_authority")
                   , (200, Nothing)
                   , (403, Just "scope_exceeds_authority")
                   , (200, Nothing)
                   )

  -- ── X2 ───────────────────────────────────────────────────────────────────
  -- §6.2's remote-caller order rung by rung, each refusal beside a control that
  -- differs from it in that rung only, the author's pointer unwritten after every
  -- refusal. Y = the client (the author), T bound at P = /{L}/test/x2/{hex(T)}.
  describe "X2 (section 6.2, 0.8.3.32): a remote caller's keep" $ do
    let t = xTarget "x2"
    it "walks the order: scope, params, the resource ladder, signer = author, the signature path, identity, bytes, get P, bound at P; control 200 at the author's pointer, again stored:false" $ do
      h <- newH False
      let y = hClient h
          sigY = signEntity y t
          prm = keepParams sigY (idMap y)
          rel = "test/x2/" <> hexOf (entHash t)
          pAt = relPath h rel
          both = [keepG, getTestG]
          ptrY = ptrOf y t
          unwritten = isNothing <$> getAt h ptrY
      bindAt h rel t
      -- (0) dispatch's scope check first: wrong on every later rung, no keep grant.
      r0 <- keepBy h [getTestG] [] (keepParams sigY Nothing) Nothing
      -- (1) params, before the resource ladder.
      r1 <- keepBy h both [] (keepParams sigY Nothing) Nothing
      -- (2) exactly one concrete path.
      r2a <- keepBy h both [] prm Nothing
      r2b <- keepBy h both [] prm (at [pAt, relPath h "test/x2/other"])
      r2c <- keepBy h both [] prm (at ["test/x2/*"])
      r2d <- keepBy h both [] prm (at ["test/x2/"])
      r2e <- keepBy h both [] prm (Just (treeGetResource [pAt] [pAt]))
      w2 <- unwritten
      -- (3) signer = author; P not under system/signature/.
      let sigS = signEntity stranger t
      r3a <- keepBy h both [] (keepParams sigS (idMap stranger)) (at [pAt])
      wS <- isNothing <$> getAt h (ptrOf stranger t)
      r3b <- keepBy h both [] prm (at [relPath h ("system/signature/" <> hexOf (entHash t))])
      r3c <- keepBy h both [] prm (at [relPath h "system/signature"])
      -- (4) identity · bytes.
      r4a <- keepBy h both [] (keepParams sigY (idMap stranger)) (at [pAt])
      let forged = makeEntity "system/signature" $ case entData sigY of
            VMap kvs -> VMap [(k, if k == VText "signature" then VBytes (BS.replicate 64 7) else v) | (k, v) <- kvs]
            v -> v
      r4b <- keepBy h both [] (keepParams forged (idMap y)) (at [pAt])
      w4 <- unwritten
      -- (5) get P before held: unreadable P is 403 whether or not T is bound there.
      let outside = "other/x2/" <> hexOf (entHash t)
      r5a <- keepBy h both [] prm (at [relPath h outside])
      bindAt h outside t
      r5b <- keepBy h both [] prm (at [relPath h outside])
      unbindAt h outside
      w5 <- unwritten
      -- (6) held = T bound AT P, nothing else.
      let empty = relPath h "test/x2/empty"
      r6a <- keepBy h both [] prm (at [empty])
      r6b <- keepBy h both [t] prm (at [empty])
      bindAt h "test/x2/second" (xTarget "x2-another")
      r6c <- keepBy h both [] prm (at [relPath h "test/x2/second"])
      -- a target only RETAINED (its owner bound), never bound: held to the own road,
      -- not to a remote caller.
      let t2 = xTarget "x2-retained"
          owner = xTarget "x2-owner"
      Store.putEntity (peerStore (hPeer h)) t2
      bindAt h "test/x2/owner" owner
      Store.retain (peerStore (hPeer h)) (entHash t2) (entHash owner)
      heldT2 <- Store.held (peerStore (hPeer h)) (entHash t2)
      r6d <- keepBy h both [] (keepParams (signEntity y t2) (idMap y)) (at [empty])
      w6 <- unwritten
      -- control
      ok1 <- keepBy h both [] prm (at [pAt])
      verifies <- getAt h ptrY
      ok2 <- keepBy h both [] prm (at [pAt])
      ( r0, r1, [r2a, r2b, r2c, r2d, r2e], w2, r3a, wS, r3b, r3c, r4a, r4b, w4)
        `shouldBe` ( (403, Just "capability_denied", Nothing, Nothing)
                   , (400, Just "invalid_params", Nothing, Nothing)
                   , [ (400, Just "path_required", Nothing, Nothing)
                     , (400, Just "ambiguous_resource", Nothing, Nothing)
                     , (400, Just "malformed_resource", Nothing, Nothing)
                     , (400, Just "malformed_resource", Nothing, Nothing)
                     , (400, Just "path_required", Nothing, Nothing)
                     ]
                   , True
                   , (400, Just "invalid_params", Nothing, Nothing)
                   , True
                   , (400, Just "invalid_params", Nothing, Nothing)
                   , (400, Just "invalid_params", Nothing, Nothing)
                   , (400, Just "signature_unverified", Nothing, Nothing)
                   , (400, Just "signature_unverified", Nothing, Nothing)
                   , True
                   )
      (r5a, r5b, w5, heldT2, [r6a, r6b, r6c, r6d], w6)
        `shouldBe` ( (403, Just "capability_denied", Nothing, Nothing)
                   , (403, Just "capability_denied", Nothing, Nothing)
                   , True
                   , True
                   , replicate 4 (404, Just "target_not_held", Nothing, Nothing)
                   , True
                   )
      (ok1, fmap entHash verifies, ok2)
        `shouldBe` ((200, Nothing, Just ptrY, Just True), Just (entHash sigY), (200, Nothing, Just ptrY, Just False))

  -- ── FL ───────────────────────────────────────────────────────────────────
  describe "FL (section 4.4, 0.8.3.32): system/signature:keep is not in the floor" $
    it "the handshake-minted token (the default entry: the discovery floor) does not cover system/signature:keep at any path; control: it covers system/tree get of system/type/*" $ do
      h <- newH False
      t <- handshakeTok h (hClient h)
      let local = peerLocal (hPeer h)
          sigPattern = relPath h "system/signature"
          treePattern = relPath h "system/tree"
      ( any (\pth -> Cap.checkPathPermission local "keep" pth t sigPattern) [relPath h "test/x", relPath h "system/type/x", relPath h "system/signature/x"]
        , Cap.checkPathPermission local "get" (relPath h "system/type/x") t treePattern
        )
        `shouldBe` (False, True)
