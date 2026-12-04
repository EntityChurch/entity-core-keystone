{-# LANGUAGE OverloadedStrings #-}

-- | R-g of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — §5.2 @resolve_peer_scope@
-- (0.8.2.29; CONFORMANCE-MATRIX fn ¹⁴(a)): §1.5 FORM canonicalization of the
-- @peers@ dimension before the literal match, fail-closed asymmetric. The
-- 778-check set gates none of it; these rows are the gate. Each names its PLANT.
--
-- Carried from the go vanguard: plant G2 (keep an unresolvable include VERBATIM
-- instead of dropping it) survives every row whose target is spelled in identity
-- form — a verbatim SHA-256 string never equals an identity-form target. Row (3b)
-- spells the TARGET the same SHA-256 way, and is the row that catches G2.
module PeerScopeSpec (spec) where

import Crypto.Hash (Digest, SHA256, hash)
import qualified Data.ByteArray as BA
import qualified Data.ByteString as BS
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Capability (KnownPeers, Verdict (..), checkOutboundSubDispatch, checkPermission)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)
import EntityCore.Wire (makeExecute)
import PeerHarness

ident :: Int -> Identity
ident b = either error id (identityOfSeed (BS.replicate 32 (fromIntegral b)))

local, x, y :: Identity
local = ident 0x80
x = ident 0x81
y = ident 0x82

-- | The SHA-256-form spelling of an Ed25519 identity's peer-id (§1.5,
-- @hash_type 0x01@) — well-formed, non-canonical.
sha256Form :: Identity -> Text
sha256Form i =
  TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 0x01 (BA.convert (hash (idPublicKey i) :: Digest SHA256))))

scopeV :: [Text] -> [Text] -> Value
scopeV incl excl =
  VMap
    ( (VText "include", VArray (map VText incl))
        : [(VText "exclude", VArray (map VText excl)) | not (null excl)]
    )

-- | A caller token whose one grant is wide on handlers/operations/resources and
-- carries the given @peers@ scope.
peersToken :: [Text] -> [Text] -> Entity
peersToken incl excl =
  makeEntity
    "system/capability/token"
    ( VMap
        [ ( VText "grants"
          , VArray
              [ VMap
                  [ (VText "handlers", scopeV ["*"] [])
                  , (VText "operations", scopeV ["*"] [])
                  , (VText "resources", scopeV ["*", "/*/*"] [])
                  , (VText "peers", scopeV incl excl)
                  ]
              ]
          )
        ]
    )

-- | check_permission for an EXECUTE addressed at the namespace spelled @target@.
allowsAt :: KnownPeers -> Text -> Entity -> Bool
allowsAt known target tok =
  let lp = idPeerId local
      exec =
        makeExecute "rg" ("/" <> target <> "/app/x") "get" (makeEntity "primitive/any" (VMap []))
          Nothing (idIdentityHash local) Nothing
   in checkPermission lp lp exec tok ("/" <> lp <> "/system/tree") known == Allow

allows :: KnownPeers -> Identity -> Entity -> Bool
allows known target = allowsAt known (idPeerId target)

echoGrant :: [Value] -> Value
echoGrant peers =
  VMap
    ( [ (VText "handlers", scopeV ["system/validate/echo"] [])
      , (VText "operations", scopeV ["echo"] [])
      , (VText "resources", scopeV ["system/handler/system/validate/echo"] [])
      ]
        ++ [(VText "peers", p) | p <- peers]
    )

ownGrant :: [Value] -> Entity
ownGrant peers =
  makeEntity
    "system/capability/token"
    ( VMap
        [ (VText "granter", VBytes (idIdentityHash local))
        , (VText "grantee", VBytes (idIdentityHash local))
        , (VText "grants", VArray [echoGrant peers])
        ]
    )

echoResource :: Value
echoResource = VMap [(VText "targets", VArray [VText "system/handler/system/validate/echo"])]

-- | The PD-2 gate dispatching @echo@ to @target@, ambient or with a credential.
outbound :: KnownPeers -> Identity -> Entity -> Maybe Entity -> [(BS.ByteString, Entity)] -> Bool
outbound known target own mcred inc =
  checkOutboundSubDispatch
    (idPeerId local) (idPeerId target) "system/validate/echo" "echo" 0 (const False)
    (`lookup` inc) inc own echoResource mcred known

-- | The PD-2 gate dispatching @echo@ to a target SPELLED exactly as given, under a
-- handler grant whose @peers@ is @{include, exclude}@; ambient arm.
outboundAt :: KnownPeers -> Text -> [Text] -> [Text] -> Bool
outboundAt known target incl excl =
  checkOutboundSubDispatch
    (idPeerId local) target "system/validate/echo" "echo" 0 (const False)
    (const Nothing) [] (ownGrant [scopeV incl excl]) echoResource Nothing known

-- | R-T of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — §5.2 @canonical_peer_id@ on the
-- TARGET operand of the @peers@ match (0.8.3.20, register F91). The proposal's
-- five cases plus case 6, each at check_permission AND at the §1.4 PD-2 gate. No
-- oracle check asks any of them; these rows are the gate.
--
-- PLANTS: T1 match the target raw → 1, 2, 5 go ALLOW; T2 drop the scope-embedded
-- arm of canonicalPeerId → 6 goes DENY (only an ALLOW row can see that arm: the
-- fail-closed arm denies an unresolvable target anyway); T3 match the raw target
-- when it is unresolvable → 5 goes ALLOW; T4 the peers match always False → 4, 6.
rtSpec :: Spec
rtSpec = describe "R-T: canonical_peer_id on the target of the `peers` match (§5.2, 0.8.3.20)" $ do
  let both name known target incl excl expected = do
        it (name <> " — check_permission") $
          allowsAt known target (peersToken incl excl) `shouldBe` expected
        it (name <> " — PD-2 gate") $
          outboundAt known target incl excl `shouldBe` expected
      exY = (["*"], [idPeerId y])
      w = ident 0x85 -- a key this peer never recorded
  both "(1) target Y in SHA-256 form, Y NOT recorded, exclude Y -> DENY"
    [] (sha256Form y) (fst exY) (snd exY) False
  both "(2) target Y in SHA-256 form, Y recorded, exclude Y -> DENY"
    [idPeerEntity y] (sha256Form y) (fst exY) (snd exY) False
  both "(3) target Y in identity form, exclude Y -> DENY"
    [] (idPeerId y) (fst exY) (snd exY) False
  both "(4) positive control: target Z /= Y, canonical, exclude Y -> ALLOW"
    [] (idPeerId x) (fst exY) (snd exY) True
  both "(5) include *, target a SHA-256 handle of an UNRECORDED key -> DENY"
    [] (sha256Form w) ["*"] [] False
  both "(5') antecedent: the same handle with its key recorded -> ALLOW"
    [idPeerEntity w] (sha256Form w) ["*"] [] True
  both "(6) include X identity, target X in SHA-256 form, X NOT recorded -> ALLOW"
    [] (sha256Form x) [idPeerId x] [] True

spec :: Spec
spec = rtSpec >> rgSpec

rgSpec :: Spec
rgSpec = describe "R-g: resolve_peer_scope — §1.5 form canonicalization of `peers` (§5.2, 0.8.2.29)" $ do
  it "regression: an identity-form include of X matches target X" $
    allows [] x (peersToken [idPeerId x] []) `shouldBe` True

  -- PLANT G1: match `peers` literally (skip resolvePeerScope in checkPermission).
  it "(1) a SHA-256-form include of X RESOLVES when X's system/peer is on hand -> allowed" $
    allows [idPeerEntity x] x (peersToken [sha256Form x] []) `shouldBe` True

  it "(3) the same include with X's key NOT on hand is dropped -> refused" $
    allows [] x (peersToken [sha256Form x] []) `shouldBe` False

  -- PLANT G2: keep an unresolvable include verbatim instead of dropping it. Only
  -- a target spelled in that same SHA-256 form can tell the two apart.
  it "(3b) G2 discriminator: an unresolvable include does not match a target spelled the SAME way -> refused" $
    allowsAt [] (sha256Form x) (peersToken [sha256Form x] []) `shouldBe` False

  it "(2') antecedent: include * exclude Y (resolvable) still admits X" $
    allows [idPeerEntity y] x (peersToken ["*"] [sha256Form y]) `shouldBe` True

  -- PLANT G3: drop an unresolvable exclude instead of refusing the grant — the
  -- fail-open the function exists to close.
  it "(2) include * with an UNRESOLVABLE exclude refuses the grant -> X refused" $
    allows [] x (peersToken ["*"] [sha256Form y]) `shouldBe` False

  -- PLANT G4: compare the exclude literally (Y's identity form /= its SHA-256 form).
  it "(2'') a RESOLVED SHA-256-form exclude of Y excludes target Y" $
    allows [idPeerEntity y] y (peersToken ["*"] [sha256Form y]) `shouldBe` False

  -- PLANT G5: do not canonicalize the target ("BOTH operands", §5.2).
  it "(T) the target is form-canonicalized too: X spelled SHA-256, X on hand, include X -> allowed" $
    allowsAt [idPeerEntity x] (sha256Form x) (peersToken [idPeerId x] []) `shouldBe` True

  describe "the PD-2 gate's Dimension 4 is a `peers` matcher too (§1.4)" $ do
    -- PLANT G6: skip resolvePeerScope on the handler grant's peers in
    -- checkOutboundSubDispatch.
    it "(P1) the handler grant's SHA-256-form include of X, X on hand -> dispatch to X allowed" $
      outbound [idPeerEntity x] x (ownGrant [scopeV [sha256Form x] []]) Nothing [] `shouldBe` True

    it "(P1') antecedent: the same grant, X's key not on hand -> refused" $
      outbound [] x (ownGrant [scopeV [sha256Form x] []]) Nothing [] `shouldBe` False

    -- PLANT G7: skip resolvePeerScope on the credential's relaxation.
    it "(P2) a target-minted credential relaxing to X in SHA-256 form, X on hand -> allowed" $ do
      let cred =
            makeEntity
              "system/capability/token"
              ( VMap
                  [ (VText "granter", VBytes (idIdentityHash x))
                  , (VText "grantee", VBytes (idIdentityHash local))
                  , (VText "grants", VArray [VMap [(VText "peers", scopeV [sha256Form x] [])]])
                  ]
              )
          inc =
            [ (idIdentityHash x, idPeerEntity x)
            , (idIdentityHash local, idPeerEntity local)
            , let s = signEntity x cred in (entHash s, s)
            , (entHash cred, cred)
            ]
      -- The handler grant names no foreign peer: only the relaxation can admit X.
      outbound [idPeerEntity x] x (ownGrant []) (Just cred) inc `shouldBe` True
      -- Antecedent: the same credential relaxing to an UNRESOLVABLE id relaxes nothing.
      outbound [] (ident 0x83) (ownGrant []) (Just cred) inc `shouldBe` False

  -- PLANT G8: build the dispatch-time key set empty (`known = []` in dispatch).
  it "(D) through dispatch: a caller grant naming the LOCAL peer in SHA-256 form is honoured" $ do
    h <- newH True
    let lp = hOwner h
        g =
          VMap
            [ (VText "handlers", scopeV ["*"] [])
            , (VText "operations", scopeV ["*"] [])
            , (VText "resources", scopeV ["*", "/*/*"] [])
            , (VText "peers", scopeV [sha256Form lp] [])
            ]
        ping = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])
    r <- call h [g] "system/validate/echo" "echo" ping Nothing
    rStatus r `shouldBe` 200
    -- Antecedent: an unresolvable SHA-256 include (a key never seen) -> 403.
    let g' =
          VMap
            [ (VText "handlers", scopeV ["*"] [])
            , (VText "operations", scopeV ["*"] [])
            , (VText "resources", scopeV ["*", "/*/*"] [])
            , (VText "peers", scopeV [sha256Form (ident 0x84)] [])
            ]
    r' <- call h [g'] "system/validate/echo" "echo" ping Nothing
    (rStatus r', rCode r') `shouldBe` (403, Just "capability_denied")
