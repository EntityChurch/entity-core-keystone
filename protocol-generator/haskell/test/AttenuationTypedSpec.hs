{-# LANGUAGE OverloadedStrings #-}

-- | Cohort reconciliation of the 0.8.3.23 sweep, ATTENUATION half
-- (SWEEP-RECIPE-0.8.3.20-to-0.8.3.23, 2026-10-02).
--
-- An ILL-TYPED scope on EITHER side of a delegation link fails §5.6's subset
-- test, so the chain is invalid and the request is denied at verification
-- (verifyCapabilityChain -> Deny -> 403). The same test bounds mint
-- (request / delegate): a requested grant with an ill-typed scope was not a subset
-- of anything -> 403 scope_exceeds_authority — until the post-0.8.3.23 proposal's
-- P-2 (2026-10-03) moved it to 400 invalid_request, BEFORE the bound (MintReadableSpec
-- carries the full P-2 table; the row below is amended in place).
--
-- BEFORE this change 'grantSubset' read both sides through the lossy 'textList',
-- so a PARENT link with @operations {include:["*"], exclude:"delete"}@ LOST its
-- exclude and a well-typed child @{include:["*"]}@ was judged a subset —
-- fail-OPEN across a delegation chain (go and ocaml already failed closed). The
-- dispatch-time typing test ('grWellTyped') only ever sees the LEAF's grants, so
-- it could not catch a widening hidden in an ancestor.
--
-- PLANT AT: drop the 'grWellTyped' guard from 'grantSubset' -> every ill-typed
-- row below goes red (the antecedent rows stay green).
module AttenuationTypedSpec (spec) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Text (Text)
import Data.Word (Word8)
import Test.Hspec

import EntityCore.Capability (Verdict (..), verifyCapabilityChain)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..))
import EntityCore.Wire (makeExecuteTo)
import PeerHarness

identOf :: Word8 -> Identity
identOf b = either error id (identityOfSeed (BS.replicate 32 b))

local, other :: Identity
local = identOf 0xA0
other = identOf 0xA1

texts :: [Text] -> Value
texts = VArray . map VText

dims :: [Text]
dims = ["handlers", "operations", "resources", "peers"]

-- Absolute resource pattern: §5.5a's per-link frames cannot be what refuses a link.
base :: [(Text, [Text])]
base = [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["/*/*"]), ("peers", ["*"])]

baseOf :: Text -> [Text]
baseOf d = maybe [] id (lookup d base)

-- | A grant from 'base', with dimension @d@ replaced by @v@.
grantWith :: Text -> Value -> Value
grantWith d v = VMap [(VText k, if k == d then v else VMap [(VText "include", texts b)]) | (k, b) <- base]

wellTyped :: Text -> Value
wellTyped d = VMap [(VText "include", texts (baseOf d))]

-- | The ill-typings of one dimension's scope, each keeping @include:base@ readable
-- where it can so that only the typing can refuse.
illShapes :: Text -> [(String, Value)]
illShapes d =
  [ ("exclude:\"zz\" (not an array)", VMap [(VText "include", texts (baseOf d)), (VText "exclude", VText "zz")])
  , ("exclude:[7]", VMap [(VText "include", texts (baseOf d)), (VText "exclude", VArray [VUInt 7])])
  , ("include:base++[7]", VMap [(VText "include", VArray (map VText (baseOf d) ++ [VUInt 7]))])
  , ("dimension not a map", VText "*")
  ]

token :: ByteString -> ByteString -> Maybe ByteString -> Value -> Entity
token granter grantee parent g =
  makeEntity
    "system/capability/token"
    ( VMap
        ( [ (VText "granter", VBytes granter)
          , (VText "grantee", VBytes grantee)
          , (VText "grants", VArray [g])
          ]
            ++ maybe [] (\p -> [(VText "parent", VBytes p)]) parent
        )
    )

-- | A two-link chain local -> other -> local; the verdict of verifying the CHILD.
chain :: Value -> Value -> Verdict
chain parentG childG =
  let root = token (idIdentityHash local) (idIdentityHash other) Nothing parentG
      child = token (idIdentityHash other) (idIdentityHash local) (Just (entHash root)) childG
      bundle =
        [ (entHash e, e)
        | e <- [root, child, idPeerEntity local, idPeerEntity other, signEntity local root, signEntity other child]
        ]
   in fst (verifyCapabilityChain (idPeerId local) 0 (`lookup` bundle) bundle child)

-- | 'chain' with whole grant lists on each link.
chainN :: [Value] -> [Value] -> Verdict
chainN parentGs childGs =
  let tok granter grantee parent gs =
        makeEntity
          "system/capability/token"
          ( VMap
              ( [ (VText "granter", VBytes granter)
                , (VText "grantee", VBytes grantee)
                , (VText "grants", VArray gs)
                ]
                  ++ maybe [] (\p -> [(VText "parent", VBytes p)]) parent
              )
          )
      root = tok (idIdentityHash local) (idIdentityHash other) Nothing parentGs
      child = tok (idIdentityHash other) (idIdentityHash local) (Just (entHash root)) childGs
      bundle =
        [ (entHash e, e)
        | e <- [root, child, idPeerEntity local, idPeerEntity other, signEntity local root, signEntity other child]
        ]
   in fst (verifyCapabilityChain (idPeerId local) 0 (`lookup` bundle) bundle child)

-- | request / delegate through the real dispatch, under a wide well-typed caller cap.
mintRaw :: Text -> Value -> IO (Int, Maybe Text)
mintRaw op g = do
  h0 <- newH False
  dropPolicyEntries (hPeer h0) -- F1: the caller's bound is this row's subject
  let h = h0 {hClient = hOwner h0}
      wide = VMap [(VText k, VMap [(VText "include", texts b)]) | (k, b) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["*", "/*/*"]), ("peers", ["*"])]]
      (cap, capSig) = capFor h [wide]
      params = case op of
        "request" -> makeEntity "system/capability/request" (VMap [(VText "grants", VArray [g])])
        _ -> makeEntity "system/capability/delegate-request" (VMap [(VText "parent", VBytes (entHash cap)), (VText "grants", VArray [g])])
      cl = hClient h
      exec = makeExecuteTo (Just (peerLocal (hPeer h))) "at" "system/capability" op params Nothing (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
      inc =
        [ (idIdentityHash cl, idPeerEntity cl), (entHash execSig, execSig)
        , (entHash cap, cap), (entHash capSig, capSig), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]
  menv <- dispatchAuthored (hPeer h) (Envelope exec inc)
  pure $ case menv of
    Nothing -> (-1, Nothing)
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (st, if st == 200 then Nothing else res >>= (`textField` "code"))

spec :: Spec
spec = describe "0.8.3.23 cohort reconciliation — an ill-typed scope on either side of a link fails attenuation" $ do
  describe "AT parent ill-typed, child well-typed and wider -> chain Deny" $
    mapM_
      ( \d ->
          it ("AT parent " <> show d <> ": " <> show (map fst (illShapes d))) $
            [(n, chain (grantWith d v) (grantWith d (wellTyped d))) | (n, v) <- illShapes d]
              `shouldBe` [(n, Deny) | (n, _) <- illShapes d]
      )
      dims
  describe "AT child ill-typed, parent well-typed -> chain Deny" $
    mapM_
      ( \d ->
          it ("AT child " <> show d <> ": " <> show (map fst (illShapes d))) $
            [(n, chain (grantWith d (wellTyped d)) (grantWith d v)) | (n, v) <- illShapes d]
              `shouldBe` [(n, Deny) | (n, _) <- illShapes d]
      )
      dims
  describe "AT antecedent: a real array exclude is inherited or the link fails" $ do
    let withEx = VMap [(VText "include", texts ["*"]), (VText "exclude", texts ["delete"])]
        wideOps = VMap [(VText "include", texts ["*"])]
    it "AT antecedent operations: child dropping exclude:[delete] -> Deny; carrying it -> Allow; plain well-typed chain -> Allow" $
      ( chain (grantWith "operations" withEx) (grantWith "operations" wideOps)
      , chain (grantWith "operations" withEx) (grantWith "operations" withEx)
      , chain (grantWith "operations" wideOps) (grantWith "operations" wideOps)
      )
        `shouldBe` (Deny, Allow, Allow)
  describe "Q-R R7 per grant pair (corrected 2026-10-03): an unreadable PARENT grant covers nothing, a readable sibling still may" $ do
    let g o = VMap [(VText "handlers", texts' ["*"]), (VText "operations", o), (VText "resources", texts' ["/*/*"])]
        texts' xs = VMap [(VText "include", texts xs)]
    it "R7 ALLOW parent [{h *, ops *, res /*/*}, {h *, ops: 7, res /*/*}], child [{h *, ops [echo], res /*/*}] -> Allow" $
      chainN [g (texts' ["*"]), g (VUInt 7)] [g (texts' ["echo"])] `shouldBe` Allow
    it "R7 DENY parent whose ONLY grant is unreadable ([{… ops: 7}] / [7]), child [{… ops [echo]}] -> Deny" $
      (chainN [g (VUInt 7)] [g (texts' ["echo"])], chainN [VUInt 7] [g (texts' ["echo"])]) `shouldBe` (Deny, Deny)
    it "R7 DENY child [7, good] / [{… ops: 7}, good] under parent [good-wide] -> Deny (no drop-and-continue)" $
      ( chainN [g (texts' ["*"])] [VUInt 7, g (texts' ["echo"])]
      , chainN [g (texts' ["*"])] [g (VUInt 7), g (texts' ["echo"])]
      )
        `shouldBe` (Deny, Deny)
  describe "AT mint: a requested grant with an ill-typed scope is not bounded" $ do
    it "AT request / delegate: operations / handlers / resources exclude:\"zz\" -> 400 invalid_request (P-2; was 403)" $ do
      let bad d = VMap [(VText "include", texts (baseOf d)), (VText "exclude", VText "zz")]
      got <- sequence [(,,) op d <$> mintRaw op (grantWith d (bad d)) | op <- ["request", "delegate"], d <- ["handlers", "operations", "resources"]]
      [(op, d, r) | (op, d, r) <- got, r /= (400, Just "invalid_request")] `shouldBe` []
    it "AT mint antecedent: the same grant well-typed mints at request / delegate -> 200" $ do
      got <- mapM (\op -> (,) op <$> mintRaw op (grantWith "operations" (wellTyped "operations"))) ["request", "delegate"]
      got `shouldBe` [(op, (200, Nothing)) | op <- ["request", "delegate"]]
