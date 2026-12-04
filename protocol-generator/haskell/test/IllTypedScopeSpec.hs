{-# LANGUAGE OverloadedStrings #-}

-- | Cohort reconciliation of the 0.8.3.23 sweep (SWEEP-RECIPE-0.8.3.20-to-0.8.3.23,
-- 2026-10-02).
--
-- R1 — §1.4 dispatch_path's whole @validate_absolute_path@ runs AFTER
-- @verify_request@ (§6.5's order) ON AN ESTABLISHED CONNECTION: an UNAUTHENTICATED
-- @/foo/system/tree@ keeps its authentication refusal; the authenticated one is
-- @400 invalid_path@. AMENDED 2026-10-03 by the post-0.8.3.23 proposal's P-5: before
-- establishment the invalid path answers first, @400 invalid_path@, signed or not
-- (the full P-5 table is PreEstPathSpec, over the wire).
--
-- R2 — an ILL-TYPED received scope fails CLOSED in every dimension. A grant whose
-- scope in ANY of handlers / operations / resources / peers carries a non-text
-- entry, or an include / exclude that is not an array, satisfies NO dispatch — at
-- check_permission, the §1.4 PD-2 gate and check_path_permission. The text states
-- this only for @peers@ (§3.6 rule 2, @peers_scope_readable@); the other three
-- dimensions are a cohort fail-closed extension, reported upstream as a spec gap.
-- BEFORE this change the scope parser DROPPED a non-text member and read a
-- non-array side as empty, so @operations {include:["*"], exclude:[7]}@ excluded
-- nothing and ALLOWED (fail-open) at all three sites.
--
-- R3 — mint (configure / request / delegate) refuses a @peers@ include / exclude
-- that is present but not an array, or carries a non-text entry, with
-- @400 invalid_request@. BEFORE: a non-array side was skipped and minted 200.
--
-- PLANTS (scratch plants.py, applied in place and reverted byte-identically):
--   WT   grWellTyped ignored at check_permission          → "R2 check_permission …"
--   WTG  grWellTyped ignored at the PD-2 gate             → "R2 PD-2 gate …"
--   WTP  grWellTyped ignored at check_path_permission     → "R2 check_path_permission …"
--   WTD  only `peers` typed (the pre-reconciliation cut)  → handlers/operations/resources rows
--   WTR  grWellTyped ignored at the PD-2 relaxation       → "R2 PD-2 relaxation …"
--   M3   mint skips a non-array peers side again          → "R3 …"
--   R1   validate_absolute_path moved above verify_request → "R1 …"
-- (WT / WTG leave the `peers` rows green: peers_scope_readable already refuses
-- them there — the typing test is a second layer for that dimension.)
module IllTypedScopeSpec (spec) where

import qualified Data.ByteString as BS
import Data.IORef (writeIORef)
import Data.Text (Text)
import Test.Hspec

import EntityCore.Capability (Scope (..), Verdict (..), checkOutboundSubDispatch, checkPathPermission, checkPermission, targetMintedPeersRelaxation)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..))
import EntityCore.Wire (makeExecute)
import PeerHarness

ident :: Int -> Identity
ident b = either error id (identityOfSeed (BS.replicate 32 (fromIntegral b)))

local, x :: Identity
local = ident 0x90
x = ident 0x91

lp :: Text
lp = idPeerId local

texts :: [Text] -> Value
texts = VArray . map VText

-- | The ill-typings, in table order. The first is the well-typed antecedent.
shapes :: [Text] -> [(String, Value)]
shapes base =
  [ ("well-typed {include:base}", VMap [(VText "include", texts base)])
  , ("exclude:[7]", VMap [(VText "include", texts base), (VText "exclude", VArray [VUInt 7])])
  , ("exclude:\"zz\" (not an array)", VMap [(VText "include", texts base), (VText "exclude", VText "zz")])
  , ("include:base++[7]", VMap [(VText "include", VArray (map VText base ++ [VUInt 7]))])
  , ("include:\"<base>\" (not an array)", VMap [(VText "include", VText (mconcat (take 1 base)))])
  ]

expected :: [Bool]
expected = [True, False, False, False, False]

dims :: [Text]
dims = ["handlers", "operations", "resources", "peers"]

-- | A grant from per-dimension base includes, with dimension @d@ replaced by @v@.
grantWith :: [(Text, [Text])] -> Text -> Value -> Value
grantWith base d v =
  VMap [(VText k, if k == d then v else VMap [(VText "include", texts b)]) | (k, b) <- base]

tokenOf :: Value -> Entity
tokenOf g =
  makeEntity
    "system/capability/token"
    ( VMap
        [ (VText "granter", VBytes (idIdentityHash local))
        , (VText "grantee", VBytes (idIdentityHash local))
        , (VText "grants", VArray [g])
        ]
    )

-- check_permission and check_path_permission: a local get on app/x.
localBase :: [(Text, [Text])]
localBase = [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["app/*"]), ("peers", ["*"])]

permitsWith :: Text -> Value -> Bool
permitsWith d v =
  let exec =
        makeExecute "it" ("/" <> lp <> "/system/tree") "get" (makeEntity "primitive/any" (VMap []))
          (Just (VMap [(VText "targets", texts ["app/x"])])) (idIdentityHash local) Nothing
   in checkPermission lp lp exec (tokenOf (grantWith localBase d v)) ("/" <> lp <> "/system/tree") == Allow

pathPermitsWith :: Text -> Value -> Bool
pathPermitsWith d v =
  checkPathPermission lp "get" ("/" <> lp <> "/app/x") (tokenOf (grantWith localBase d v)) ("/" <> lp <> "/system/tree")

-- The PD-2 gate: echo dispatched to X under the handler's own grant, ambient arm.
gateBase :: [(Text, [Text])]
gateBase =
  [ ("handlers", ["system/validate/echo"])
  , ("operations", ["echo"])
  , ("resources", ["system/handler/system/validate/echo"])
  , ("peers", ["*"])
  ]

gateAdmitsWith :: Text -> Value -> Bool
gateAdmitsWith d v =
  checkOutboundSubDispatch lp (idPeerId x) "system/validate/echo" "echo" 0 (const False) (const Nothing) []
    (tokenOf (grantWith gateBase d v))
    (VMap [(VText "targets", texts ["system/handler/system/validate/echo"])])
    Nothing

site :: String -> [(Text, [Text])] -> (Text -> Value -> Bool) -> Spec
site name base f =
  mapM_
    ( \d ->
        it ("R2 " <> name <> " — " <> show d <> ": " <> show (map fst (shapes (baseOf d)))) $
          map (f d . snd) (shapes (baseOf d)) `shouldBe` expected
    )
    dims
  where
    baseOf d = maybe [] id (lookup d base)

-- | An EXECUTE through the real 'dispatch'; @signed@ False omits the caller's
-- signature (unauthenticated).
callRaw :: H -> Bool -> [Value] -> Text -> Text -> Entity -> IO (Int, Maybe Text)
callRaw h signed grants uri op params = do
  let (cap, capSig) = capFor h grants
      cl = hClient h
      exec = makeExecute "il" uri op params Nothing (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
      inc =
        [(idIdentityHash cl, idPeerEntity cl)]
          ++ [(entHash execSig, execSig) | signed]
          ++ [(entHash cap, cap), (entHash capSig, capSig), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))]
  menv <- dispatchRecorded (hPeer h) (hConn h) (Envelope exec inc)
  pure $ case menv of
    Nothing -> (-1, Nothing)
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (st, if st == 200 then Nothing else res >>= (`textField` "code"))

wideStar :: Value
wideStar =
  VMap
    [ (VText "handlers", VMap [(VText "include", texts ["*"])])
    , (VText "operations", VMap [(VText "include", texts ["*"])])
    , (VText "resources", VMap [(VText "include", texts ["*", "/*/*"])])
    , (VText "peers", VMap [(VText "include", texts ["*"])])
    ]

mintGrant :: Value -> Value
mintGrant peersV =
  VArray
    [ VMap
        [ (VText "handlers", VMap [(VText "include", texts ["system/tree"])])
        , (VText "operations", VMap [(VText "include", texts ["get"])])
        , (VText "resources", VMap [(VText "include", texts ["app/*"])])
        , (VText "peers", peersV)
        ]
    ]

mintRaw :: Text -> Value -> IO (Int, Maybe Text)
mintRaw op peersV = do
  h0 <- newH False
  dropPolicyEntries (hPeer h0) -- F1: the caller's bound is this row's subject
  let h = h0 {hClient = hOwner h0}
      (cap, _) = capFor h [wideStar]
      params = case op of
        "configure" ->
          makeEntity "system/capability/policy-entry"
            (VMap [(VText "peer_pattern", VText "default"), (VText "grants", mintGrant peersV)])
        "request" -> makeEntity "system/capability/request" (VMap [(VText "grants", mintGrant peersV)])
        _ ->
          makeEntity "system/capability/delegate-request"
            (VMap [(VText "parent", VBytes (entHash cap)), (VText "grants", mintGrant peersV)])
  -- An established connection (Q-R R8): this row is about mint, not the handshake.
  conn <- connFor (hOwner h0)
  callRaw h {hConn = conn} True [wideStar] (relPath h "system/capability") op params

spec :: Spec
spec = describe "0.8.3.23 cohort reconciliation (R1, R2, R3)" $ do
  describe "R1 dispatch_path validate_absolute_path is after verify_request (§6.5)" $
    -- RE-POINTED 2026-10-05 (post-0.8.3.24 proposal rev 1, X-2): the address gate,
    -- invalid_path included, precedes verify_request in EVERY state, so the
    -- established unauthenticated row is 400 invalid_path (was 401).
    -- RE-POINTED (0.8.3.26 §4.2): before establishment anything but authenticate
    -- ends the session with NO frame — the pre-establishment rows (P-5's 400) are
    -- now no frame at all.
    it "R1 /foo/system/tree: established, unauthenticated -> 400 invalid_path (X-2); authenticated -> 400 invalid_path; pre-establishment both -> NO frame (§4.2)" $ do
      h <- newH False
      let q = makeEntity "primitive/any" (VMap [])
      preUn <- callRaw h False [wideStar] "/foo/system/tree" "get" q
      preAu <- callRaw h True [wideStar] "/foo/system/tree" "get" q
      writeIORef (connEstablished (hConn h)) True
      un <- callRaw h False [wideStar] "/foo/system/tree" "get" q
      au <- callRaw h True [wideStar] "/foo/system/tree" "get" q
      (preUn, preAu, un, au)
        `shouldBe` ((-1, Nothing), (-1, Nothing), (400, Just "invalid_path"), (400, Just "invalid_path"))

  describe "R2 an ill-typed received scope satisfies no dispatch, every dimension" $ do
    site "check_permission" localBase permitsWith
    site "PD-2 gate" gateBase gateAdmitsWith
    site "check_path_permission" localBase pathPermitsWith
    it "R2 through dispatch: operations / handlers / resources / peers exclude:[7] -> 403; antecedent -> 200" $ do
      h <- newH True
      let ping = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])
          base = [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["*", "/*/*"]), ("peers", ["*"])]
          bad d = VMap [(VText "include", texts (maybe [] id (lookup d base))), (VText "exclude", VArray [VUInt 7])]
      got <- mapM (\d -> (,) d . rStatus <$> call h [grantWith base d (bad d)] "system/validate/echo" "echo" ping Nothing) dims
      ok' <- rStatus <$> call h [grantWith base "peers" (VMap [(VText "include", texts ["*"])])] "system/validate/echo" "echo" ping Nothing
      (got, ok') `shouldBe` ([(d, 403) | d <- dims], 200)
    -- RE-POINTED 2026-11-19 by -I DRAFT 1 (I1, its §6 unreadable-grant rows): what a
    -- target-minted credential covers, readable or not, is the TARGET's to decide on
    -- arrival; the sender relaxes Dimension 4 to the target on provenance alone. So
    -- the ill-typed credential now relaxes exactly as the well-typed one (was:
    -- relaxes nothing, gate refuses).
    it "R2 PD-2 relaxation (-I): a target-minted credential with operations exclude:[7] relaxes to the target like the well-typed one; the gate admits both" $ do
      let credOf opsV =
            makeEntity "system/capability/token"
              (VMap [ (VText "granter", VBytes (idIdentityHash x)), (VText "grantee", VBytes (idIdentityHash local))
                    -- Q-R R2: handlers / resources are REQUIRED; a grant missing them
                    -- is unreadable and relaxes nothing, so the fixture carries them
                    -- (wide) and only `operations` varies.
                    , (VText "grants", VArray [VMap [(VText "handlers", VMap [(VText "include", texts ["*"])]), (VText "operations", opsV), (VText "resources", VMap [(VText "include", texts ["*"])])]]) ])
          inc c = [(idIdentityHash x, idPeerEntity x), (idIdentityHash local, idPeerEntity local), let sg = signEntity x c in (entHash sg, sg)]
          relax c = scIncl <$> targetMintedPeersRelaxation lp (idPeerId x) 0 (const False) (`lookup` inc c) (inc c) c
          ownNoPeers = tokenOf (VMap [(VText k, VMap [(VText "include", texts b)]) | (k, b) <- gateBase, k /= "peers"])
          gate c = checkOutboundSubDispatch lp (idPeerId x) "system/validate/echo" "echo" 0 (const False) (`lookup` inc c) (inc c)
                     ownNoPeers (VMap [(VText "targets", texts ["system/handler/system/validate/echo"])]) (Just c)
          good = credOf (VMap [(VText "include", texts ["*"])])
          bad = credOf (VMap [(VText "include", texts ["*"]), (VText "exclude", VArray [VUInt 7])])
      (relax good, gate good, relax bad, gate bad) `shouldBe` (Just [idPeerId x], True, Just [idPeerId x], True)

  describe "R3 mint refuses an ill-typed `peers` side with 400 invalid_request" $ do
    let bad =
          [ VMap [(VText "include", VText "*")]
          , VMap [(VText "include", texts ["*"]), (VText "exclude", VText "zz")]
          , VMap [(VText "include", VArray [VText "*", VUInt 7])]
          , VMap [(VText "include", texts ["*"]), (VText "exclude", VArray [VUInt 7])]
          , VText "*" -- `peers` itself not a map
          ]
    it "R3 non-array include / exclude and non-text entries -> 400 invalid_request at configure, request, delegate" $ do
      got <- sequence [(,,) op i <$> mintRaw op v | op <- ["configure", "request", "delegate"], (i, v) <- zip [0 :: Int ..] bad]
      [(op, i, r) | (op, i, r) <- got, r /= (400, Just "invalid_request")] `shouldBe` []
    it "R3 antecedent: peers {include:[*]} mints at configure, request, delegate -> 200" $ do
      got <- mapM (\op -> (,) op <$> mintRaw op (VMap [(VText "include", texts ["*"])])) ["configure", "request", "delegate"]
      got `shouldBe` [(op, (200, Nothing)) | op <- ["configure", "request", "delegate"]]
