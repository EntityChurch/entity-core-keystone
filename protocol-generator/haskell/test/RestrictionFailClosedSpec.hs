{-# LANGUAGE OverloadedStrings #-}

-- | Post-0.8.3.25 rev 3 S-13 — a restriction a verifier does not understand denies
-- (K-29), the delegation_caveats half. Mirrors go's
-- @restriction_fail_closed_test.go@, same ten rows. Landed §5.7 said unknown caveat
-- fields are "not enforced by peers that do not understand them"; S-13 replaces
-- that: a link carrying a delegation_caveats field this peer does not implement is
-- denied. The constraints half (a constraint key the handler does not declare) is
-- held (L-17).
--
-- The rule is read per LINK, not per parent→child step: the landed walk consults a
-- parent's caveats only when it has a child, so an unknown caveat on the presented
-- token itself was never looked at. Malformed is unreadable too: a
-- delegation_caveats that is not a map, or a known caveat of the wrong type, used
-- to read as "no caveat" (fail open).
--
-- BEFORE (this file against the pre-fix tree, 2026-10-06, ./run-s2.sh): the five
-- antecedents [✔], all five deny rows [✘] with "expected: Deny / but got: Allow";
-- "557 examples, 5 failures". AFTER: "557 examples, 0 failures".
module RestrictionFailClosedSpec (spec) where

import qualified Data.ByteString as BS
import Data.Word (Word8)
import Test.Hspec

import EntityCore.Capability (Verdict (..), verifyCapabilityChain)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model

identOf :: Word8 -> Identity
identOf b = either error id (identityOfSeed (BS.replicate 32 b))

-- local → X (root) → Y (leaf, presented), every link signed by its granter.
local, x, y :: Identity
local = identOf 0xC0
x = identOf 0xC1
y = identOf 0xC2

s13Grant :: Value
s13Grant =
  VMap
    [ (VText k, VMap [(VText "include", VArray (map VText v))])
    | (k, v) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["/" <> idPeerId local <> "/*"]), ("peers", ["*"])]
    ]

s13Token :: Identity -> Identity -> Maybe BS.ByteString -> Maybe Value -> Entity
s13Token granter grantee parent cav =
  makeEntity
    "system/capability/token"
    ( VMap
        ( [ (VText "granter", VBytes (idIdentityHash granter))
          , (VText "grantee", VBytes (idIdentityHash grantee))
          , (VText "grants", VArray [s13Grant])
          ]
            ++ [(VText "parent", VBytes p) | Just p <- [parent]]
            ++ [(VText "delegation_caveats", c) | Just c <- [cav]]
        )
    )

verifyS13 :: Maybe Value -> Maybe Value -> Verdict
verifyS13 rootCav leafCav =
  let root = s13Token local x Nothing rootCav
      leaf = s13Token x y (Just (entHash root)) leafCav
      inc =
        [ (entHash e, e)
        | e <- [idPeerEntity local, idPeerEntity x, idPeerEntity y, root, leaf, signEntity local root, signEntity x leaf]
        ]
   in fst (verifyCapabilityChain (idPeerId local) 0 (`lookup` inc) inc leaf)

spec :: Spec
spec = describe "S-13: delegation_caveats fail closed, on every link (post-0.8.3.25 rev 3)" $
  mapM_
    (\(r, l, want, why) -> it why $ verifyS13 r l `shouldBe` want)
    [ (Nothing, Nothing, Allow, "antecedent: no caveats anywhere")
    , (known, Nothing, Allow, "antecedent: a known, well-typed caveat the child satisfies")
    , (ndFalse, Nothing, Allow, "antecedent: no_delegation false")
    , (Nothing, known, Allow, "antecedent: a known caveat on the presented token")
    , (nullKnown, Nothing, Allow, "antecedent: a known caveat that is null reads as absent (§5.7)")
    , (unknown, Nothing, Deny, "an unknown caveat on a parent")
    -- core 0.8.4.13 §5.7 (-K K1): "The carrier itself is not denied for its own
    -- caveats. They are read when a link is delegated from it." SUPERSEDED in place:
    -- until 2026-12-09 this row read "an unknown caveat on the presented token (no
    -- child to check it against)" and wanted Deny.
    , (Nothing, unknown, Allow, "the carrier of an unknown caveat, presented with no child beneath it, is admitted (K1)")
    , (Nothing, notMap, Allow, "the carrier of a delegation_caveats that is not a map, no child beneath it, is admitted (K1)")
    , (Nothing, ndIllTyped, Allow, "the carrier of no_delegation: 0 (not a bool), no child beneath it, is admitted (K1)")
    , (illTyped, Nothing, Deny, "a known caveat of the wrong type")
    , (ndIllTyped, Nothing, Deny, "no_delegation that is not a bool")
    , (notMap, Nothing, Deny, "delegation_caveats that is not a map")
    ]
  where
    m k v = Just (VMap [(VText k, v)])
    unknown = m "max_hops_by_region" (VUInt 1)
    known = m "max_delegation_depth" (VUInt 5)
    illTyped = m "max_delegation_depth" (VText "5")
    notMap = Just (VText "no_delegation")
    ndFalse = m "no_delegation" (VBool False)
    ndIllTyped = m "no_delegation" (VUInt 0)
    nullKnown = m "max_delegation_depth" VNull
