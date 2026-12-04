{-# LANGUAGE OverloadedStrings #-}

-- | §5.5a @grant_subset@ — constraint / allowance attenuation (0.8.3.23 text,
-- 2026-10-02).
--
-- After the four scope dimensions, @grant_subset@ requires:
--
--   * @constraints@ (narrowing): every PARENT key is present in the child with a
--     byte-equal value (dropped or changed -> false);
--   * @allowances@ (expanding): every CHILD key is present in the parent with a
--     byte-equal value (added or changed -> false);
--   * both default to @{}@ (the pseudocode's @x or {}@) and MUST be maps — any
--     other value on either side -> false.
--
-- COHORT RULE (go, ocaml, swift, haskell): a PRESENT CBOR @null@ reads as absent
-- (@{}@), exactly as @x or {}@ does; any other non-map refuses.
--
-- BEFORE this change 'grantSubset' compared the four scope dimensions only, so
-- every escalation row below was ACCEPTED on both the chain walk (§5.6, via
-- 'verifyCapabilityChain') and the mint bound (request / delegate).
--
-- PLANTS: drop the constraint loop -> the CA constraint rows go red; drop the
-- allowance loop -> the CA allowance rows go red; read a non-map as @{}@ -> the
-- CA non-map rows go red. The antecedent / null rows stay green throughout.
module ConstraintAttenuationSpec (spec) where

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
local = identOf 0xB0
other = identOf 0xB1

texts :: [Text] -> Value
texts = VArray . map VText

-- | A wide, well-typed grant (absolute resource pattern so §5.5a's per-link frames
-- cannot be what refuses) plus the given constraints / allowances fields.
-- 'Nothing' = field absent.
grantCA :: Maybe Value -> Maybe Value -> Value
grantCA cons allw =
  VMap
    ( [ (VText k, VMap [(VText "include", texts b)])
      | (k, b) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["*", "/*/*"]), ("peers", ["*"])]
      ]
        ++ maybe [] (\v -> [(VText "constraints", v)]) cons
        ++ maybe [] (\v -> [(VText "allowances", v)]) allw
    )

m :: [(Text, Value)] -> Value
m kvs = VMap [(VText k, v) | (k, v) <- kvs]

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

-- | request / delegate through the real dispatch: the caller's capability carries
-- @parentG@, the requested grant is @childG@.
mint :: Text -> Value -> Value -> IO (Int, Maybe Text)
mint op parentG childG = do
  h0 <- newH False
  dropPolicyEntries (hPeer h0) -- F1: the caller's bound is this row's subject
  let h = h0 {hClient = hOwner h0}
      -- Post-0.8.3.25 rev 4 S-13 (2026-10-07): a constraints key the TARGET handler
      -- does not declare makes that entry unreadable THERE. The target here is
      -- system/capability, built in, declaring none, so a parent entry carrying a
      -- constraint key can no longer authorize the dispatch itself; a second,
      -- dispatch-only entry does that, so the request still reaches the mint bound
      -- this file measures. It is narrower than every child row (handlers
      -- [system/capability] vs the child's [*]), so it cannot bound a child — the
      -- constraint arm is still decided against parentG alone.
      (cap, capSig) = capFor h ([parentG] ++ [dispatchOnly | undeclaredConstraint parentG])
      params = case op of
        "request" -> makeEntity "system/capability/request" (VMap [(VText "grants", VArray [childG])])
        _ -> makeEntity "system/capability/delegate-request" (VMap [(VText "parent", VBytes (entHash cap)), (VText "grants", VArray [childG])])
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

-- | Does a grant carry a constraint key (a non-empty constraints map)? Rev 4 S-13.
undeclaredConstraint :: Value -> Bool
undeclaredConstraint g = case mapGet g "constraints" of
  Just (VMap (_ : _)) -> True
  _ -> False

-- | Covers the mint dispatch only (rev 4 S-13; see 'mint').
dispatchOnly :: Value
dispatchOnly = grantOf ["system/capability"] ["request", "delegate"] ["*", "/*/*"]

-- | (row name, parent grant, child grant, expected: True = accepted).
type Row = (String, Value, Value, Bool)

k1, k2 :: Value
k1 = m [("k", VUInt 1)]
k2 = m [("k", VUInt 2)]

constraintRows :: [Row]
constraintRows =
  [ ("child drops a parent constraint", grantCA (Just k1) Nothing, grantCA Nothing Nothing, False)
  , ("child drops one of two parent constraints", grantCA (Just (m [("k", VUInt 1), ("j", VText "x")])) Nothing, grantCA (Just k1) Nothing, False)
  , ("child changes a constraint value", grantCA (Just k1) Nothing, grantCA (Just k2) Nothing, False)
  , ("child changes a constraint value's type (1 vs \"1\")", grantCA (Just k1) Nothing, grantCA (Just (m [("k", VText "1")])) Nothing, False)
  ]

allowanceRows :: [Row]
allowanceRows =
  [ ("child adds an allowance (parent has none)", grantCA Nothing Nothing, grantCA Nothing (Just k1), False)
  , ("child adds an allowance key the parent lacks", grantCA Nothing (Just k1), grantCA Nothing (Just (m [("k", VUInt 1), ("j", VUInt 9)])), False)
  , ("child changes an allowance value", grantCA Nothing (Just k1), grantCA Nothing (Just k2), False)
  ]

nonMapRows :: [Row]
nonMapRows =
  [ ("parent constraints not a map (array), child none", grantCA (Just (VArray [VUInt 1])) Nothing, grantCA Nothing Nothing, False)
  , ("parent constraints not a map (text), child same text", grantCA (Just (VText "x")) Nothing, grantCA (Just (VText "x")) Nothing, False)
  , ("child constraints not a map (array), parent none", grantCA Nothing Nothing, grantCA (Just (VArray [VUInt 1])) Nothing, False)
  , ("child constraints not a map (uint), parent none", grantCA Nothing Nothing, grantCA (Just (VUInt 0)) Nothing, False)
  , ("parent allowances not a map (array), child none", grantCA Nothing (Just (VArray [VUInt 1])), grantCA Nothing Nothing, False)
  , ("child allowances not a map (text), parent none", grantCA Nothing Nothing, grantCA Nothing (Just (VText "x")), False)
  , ("child allowances not a map (bool), parent has a map", grantCA Nothing (Just k1), grantCA Nothing (Just (VBool True)), False)
  ]

antecedentRows :: [Row]
antecedentRows =
  [ ("none on either side", grantCA Nothing Nothing, grantCA Nothing Nothing, True)
  , ("child carries constraints byte-equal", grantCA (Just k1) Nothing, grantCA (Just k1) Nothing, True)
  , ("child adds a constraint (narrowing)", grantCA (Just k1) Nothing, grantCA (Just (m [("k", VUInt 1), ("j", VUInt 2)])) Nothing, True)
  , ("child carries a subset of parent allowances", grantCA Nothing (Just (m [("k", VUInt 1), ("j", VUInt 2)])), grantCA Nothing (Just k1), True)
  , ("child drops every parent allowance", grantCA Nothing (Just k1), grantCA Nothing Nothing, True)
  , ("empty maps on both sides", grantCA (Just (m [])) (Just (m [])), grantCA (Just (m [])) (Just (m [])), True)
  ]

nullRows :: [Row]
nullRows =
  [ ("constraints null on both sides", grantCA (Just VNull) Nothing, grantCA (Just VNull) Nothing, True)
  , ("allowances null on both sides", grantCA Nothing (Just VNull), grantCA Nothing (Just VNull), True)
  , ("parent constraints null, child none", grantCA (Just VNull) Nothing, grantCA Nothing Nothing, True)
  , ("parent allowances null, child none", grantCA Nothing (Just VNull), grantCA Nothing Nothing, True)
  , ("parent has a constraint, child's constraints null", grantCA (Just k1) Nothing, grantCA (Just VNull) Nothing, False)
  , ("child allowances null, parent none", grantCA Nothing Nothing, grantCA Nothing (Just VNull), True)
  ]

groups :: [(String, [Row])]
groups =
  [ ("constraint", constraintRows)
  , ("allowance", allowanceRows)
  , ("non-map", nonMapRows)
  , ("antecedent", antecedentRows)
  , ("null", nullRows)
  ]

chainVerdict :: Bool -> Verdict
chainVerdict ok = if ok then Allow else Deny

mintVerdict :: Bool -> (Int, Maybe Text)
mintVerdict ok = if ok then (200, Nothing) else (403, Just "scope_exceeds_authority")

-- | Post-0.8.3.23 proposal P-2 (2026-10-03): at mint, a REQUESTED grant whose
-- @constraints@ / @allowances@ is present, not null and not a map is @400
-- invalid_request@ BEFORE the subset bound — it used to answer 403 by failing it.
-- 0.8.3.24 (§5.2 grant_readable, V-2): a non-map on the CALLER's (parent) side makes
-- the caller's own capability grant unreadable, so the dispatch to
-- @system/capability@ is refused first, @403 capability_denied@ — RE-POINTED from
-- the bound's @403 scope_exceeds_authority@, which the request no longer reaches.
mintExpect :: Value -> Value -> Bool -> (Int, Maybe Text)
mintExpect parent child ok
  | any (unreadable parent) ["constraints", "allowances"] = (403, Just "capability_denied")
  | any (unreadable child) ["constraints", "allowances"] = (400, Just "invalid_request")
  | otherwise = mintVerdict ok
  where
    unreadable g k = case mapGet g k of
      Nothing -> False
      Just VNull -> False
      Just (VMap _) -> False
      Just _ -> True

spec :: Spec
spec = describe "§5.5a grant_subset — constraint / allowance attenuation (0.8.3.23)" $ do
  describe "CA chain walk (verifyCapabilityChain)" $
    mapM_
      ( \(g, rows) ->
          it ("CA chain " <> g <> " rows") $
            [(n, chain p c) | (n, p, c, _) <- rows] `shouldBe` [(n, chainVerdict ok) | (n, _, _, ok) <- rows]
      )
      groups
  describe "CA mint bound (request / delegate through dispatch)" $
    mapM_
      ( \(g, rows) ->
          it ("CA mint " <> g <> " rows") $ do
            got <- sequence [(,,) op n <$> mint op p c | op <- ["request", "delegate"], (n, p, c, _) <- rows]
            got `shouldBe` [(op, n, mintExpect p c ok) | op <- ["request", "delegate"], (n, p, c, ok) <- rows]
      )
      groups
