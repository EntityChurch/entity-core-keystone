{-# LANGUAGE OverloadedStrings #-}

-- | R-b of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — @peer_id_of@ (§7.4, 0.8.3.1): a
-- @system/peer@'s peer_id is DERIVED from @(public_key, key_type)@ through the
-- table this peer verifies with, and an unsupported key_type has none — a root
-- check denies, ingestion does not bind.
--
-- The discriminating fixture carries a REAL Ed25519 public key under key_type
-- @"ed448"@: every signature over it still verifies (verification reads only the
-- key), so the only thing that can refuse it is the key_type rule. Each of the six
-- call sites has its own row, so a plant that reverts ONE site to the old
-- key_type-blind derivation is caught by name, not only the helper plant.
--
-- NOT APPLICABLE, stated rather than faked: the proposal's other discriminator — a
-- non-Ed25519 signer whose signature is bound and found at one path — needs a
-- non-Ed25519 signature this peer verifies, and this peer verifies Ed25519 only.
module PeerIdOfSpec (spec) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Maybe (isJust)
import Data.Text (Text)
import Data.Word (Word8)
import Test.Hspec

import EntityCore.Capability
  ( Scope (..)
  , Verdict (..)
  , resolveGranterPeerId
  , targetMintedPeersRelaxation
  , verifyCapabilityChain
  )
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed)
import EntityCore.Model
import EntityCore.Peer (Peer (..))
import qualified EntityCore.Signature as Sig
import qualified EntityCore.Store as Store
import PeerHarness

identOf :: Word8 -> Identity
identOf b = either error id (identityOfSeed (BS.replicate 32 b))

-- | A system/peer carrying @who@'s real public key under the given key_type; an
-- empty key_type means the field is ABSENT.
peerAs :: Identity -> Text -> Entity
peerAs who kt =
  makeEntity
    "system/peer"
    ( VMap
        ( (VText "public_key", VBytes (idPublicKey who))
            : [(VText "key_type", VText kt) | kt /= ""]
        )
    )

-- | A signature by @who@'s KEY over @target@, attributed to the @signer@ entity.
signAs :: Identity -> Entity -> Entity -> Entity
signAs who target signer =
  makeEntity
    "system/signature"
    ( VMap
        [ (VText "target", VBytes (entHash target))
        , (VText "signer", VBytes (entHash signer))
        , (VText "algorithm", VText "ed25519")
        , (VText "signature", VBytes (either (const "") id (Sig.ed25519Sign (idSeed who) (entHash target))))
        ]
    )

token :: ByteString -> ByteString -> Maybe ByteString -> Entity
token granter grantee parent =
  makeEntity
    "system/capability/token"
    ( VMap
        ( [ (VText "granter", VBytes granter)
          , (VText "grantee", VBytes grantee)
          -- An ABSOLUTE resource pattern, so §5.5a's per-link frames (each side
          -- canonicalizes against its own granter) cannot be what refuses a link.
          , (VText "grants", VArray [grantOf ["system/tree"] ["get"] ["/*/*"]])
          ]
            ++ maybe [] (\p -> [(VText "parent", VBytes p)]) parent
        )
    )

inc :: [Entity] -> [(ByteString, Entity)]
inc es = [(entHash e, e) | e <- es]

local, other :: Identity
local = identOf 0x71
other = identOf 0x72

-- | (a) a single-signature chain rooted at the local KEY under @kt@.
rootChain :: Text -> Verdict
rootChain kt =
  let granter = peerAs local kt
      tok = token (entHash granter) (idIdentityHash local) Nothing
      bundle = inc [tok, granter, signAs local tok granter, idPeerEntity local]
   in fst (verifyCapabilityChain (idPeerId local) 0 (`lookup` bundle) bundle tok)

-- | A two-link chain local -> X -> local, where X is @other@'s key under @kt@: the
-- non-root link's granter frame is linkGranterPeer's.
twoLink :: Text -> Verdict
twoLink kt =
  let x = peerAs other kt
      root = token (idIdentityHash local) (entHash x) Nothing
      child = token (entHash x) (idIdentityHash local) (Just (entHash root))
      bundle =
        inc
          [ root, child, x, idPeerEntity local
          , signAs local root (idPeerEntity local), signAs other child x
          ]
   in fst (verifyCapabilityChain (idPeerId local) 0 (`lookup` bundle) bundle child)

-- | A 2-of-2 quorum root whose LOCAL member is the local key under @kt@ (M6).
quorum :: Text -> Verdict
quorum kt =
  let me = peerAs local kt
      them = idPeerEntity other
      cap =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VMap [(VText "signers", VArray [VBytes (entHash me), VBytes (entHash them)]), (VText "threshold", VUInt 2), (VText "audience", VBytes (entHash me))])
              , (VText "grantee", VBytes (idIdentityHash local))
              , (VText "grants", VArray [VMap []])
              ]
          )
      bundle = inc [cap, me, them, idPeerEntity local, signAs local cap me, signAs other cap them]
   in fst (verifyCapabilityChain (idPeerId local) 0 (`lookup` bundle) bundle cap)

-- | §1.4 PD-2: a credential minted by @other@ (the target) naming the local KEY
-- under @kt@ as grantee.
relaxation :: Text -> Maybe [Text]
relaxation kt =
  let grantee = peerAs local kt
      cred = token (idIdentityHash other) (entHash grantee) Nothing
      bundle = inc [cred, grantee, idPeerEntity other, signAs other cred (idPeerEntity other)]
   in scIncl <$> targetMintedPeersRelaxation (idPeerId local) (idPeerId other) 0 (const False) (`lookup` bundle) bundle cred

-- | (b) the bind route (D8 of the M1 round: dispatcher ingestion is gone; a carried
-- signature is bound only by a tree:put of the entity it signs). A tree:put of the
-- target carrying a signature by the peer's own KEY, attributed to a system/peer
-- under @kt@: is it bound under /{local}/system/signature/{hex target}?
ingested :: Text -> IO Bool
ingested kt = do
  h <- newH False
  let signer = peerAs (hOwner h) kt
      target = makeEntity "primitive/any" (VMap [(VText "rb", VText kt)])
      sgn = signAs (hOwner h) target signer
  _ <-
    callAs h (capFor h [grantOf ["system/tree"] ["put"] ["*", "/*/*"]]) [signer, sgn] "system/tree" "put"
      (makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor target)]))
      (Just (treeGetResource ["app/rb-" <> kt] []))
  isJust <$> Store.getAt (peerStore (hPeer h)) (relPath h ("system/signature/" <> hexOf (entHash target)))

spec :: Spec
spec = describe "R-b: peer_id_of derives through key_type (§7.4, 0.8.3.1)" $ do
  -- PLANT B1 (every row below): make peerIdOf ignore key_type (derive Ed25519 from
  -- public_key regardless — the behaviour before 2026-10-01). Each row ALSO names
  -- the per-site plant that reverts only its own call site.

  -- (a) root granter. PLANT B4: the root check derives from public_key directly.
  it "(a) a root whose system/peer is the local key under ed448 (or no key_type) DENIES; ed25519 verifies" $
    (rootChain "ed25519", rootChain "ed448", rootChain "")
      `shouldBe` (Allow, Deny, Deny)

  -- (b) the bind route. PLANT B2: bindCarriedSignatures derives from public_key directly.
  it "(b) the tree:put bind route binds an ed25519 signer's signature, and does NOT bind an ed448 one" $ do
    ok25519 <- ingested "ed25519"
    ok448 <- ingested "ed448"
    (ok25519, ok448) `shouldBe` (True, False)

  -- linkGranterPeer (§5.5a per-link frame). PLANT B5: linkGranterPeer derives
  -- from public_key directly.
  it "a non-root link whose granter's system/peer is ed448 has no frame -> DENY; ed25519 -> ALLOW" $
    (twoLink "ed25519", twoLink "ed448") `shouldBe` (Allow, Deny)

  -- M6 root-at-local membership. PLANT B3: the M6 test derives from public_key.
  it "M6: a quorum whose local member is the local key under ed448 is not rooted here" $
    (quorum "ed25519", quorum "ed448") `shouldBe` (Allow, Deny)

  -- resolveGranterPeerId (§PR-8 frame). PLANT B6: derive from public_key directly.
  it "resolveGranterPeerId: an ed448 granter has no peer_id" $ do
    let g25519 = peerAs local "ed25519"
        g448 = peerAs local "ed448"
        resolveIn es hsh = lookup hsh (inc es)
    ( resolveGranterPeerId (resolveIn [g25519]) (token (entHash g25519) (idIdentityHash other) Nothing)
      , resolveGranterPeerId (resolveIn [g448]) (token (entHash g448) (idIdentityHash other) Nothing)
      )
      `shouldBe` (Just (idPeerId local), Nothing)

  -- §1.4 PD-2 grantee-is-local. PLANT B7: granteeIsLocal derives from public_key.
  it "PD-2: a target-minted credential whose grantee is the local key under ed448 relaxes nothing" $
    (relaxation "ed25519", relaxation "ed448") `shouldBe` (Just [idPeerId other], Nothing)
