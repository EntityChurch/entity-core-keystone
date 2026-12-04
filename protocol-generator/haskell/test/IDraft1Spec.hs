{-# LANGUAGE OverloadedStrings #-}

-- | Core post-0.8.3.33 -I DRAFT 1 (2026-11-16, amended 2026-11-17): "the sender checks
-- that the target minted a presented credential, and the target decides what it
-- covers". The rows are -I §6's table, each one through the real §1.4 PD-2 gate
-- ('checkOutboundSubDispatch'), with the narrow §7a.1 handler grant whose Dimension 4
-- default ({include: [local]}) refuses the foreign target unless a credential relaxes
-- it — so "sent" here means the gate ADMITS and "not presented authority" means it
-- refuses.
module IDraft1Spec (spec) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Word (Word64, Word8)
import Test.Hspec

import EntityCore.Capability (checkOutboundSubDispatch)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model (Entity (..), makeEntity)

ident :: Word8 -> Identity
ident b = either (error . show) id (identityOfSeed (BS.replicate 32 b))

inc :: Entity -> (ByteString, Entity)
inc e = (entHash e, e)

scope :: [Value] -> Value
scope xs = VMap [(VText "include", VArray xs)]

star :: Value
star = scope [VText "*"]

-- | A grant: handlers / operations / resources wide, plus @extra@.
grantW :: [(Value, Value)] -> Value
grantW extra = VMap ([(VText "handlers", star), (VText "operations", star), (VText "resources", scope [VText "*", VText "/*/*"])] ++ extra)

token :: Identity -> Identity -> [Value] -> [(Value, Value)] -> Entity
token granter grantee grants extra =
  makeEntity "system/capability/token" $
    VMap
      ( [ (VText "granter", VBytes (idIdentityHash granter))
        , (VText "grantee", VBytes (idIdentityHash grantee))
        , (VText "grants", VArray grants)
        , (VText "created_at", VUInt 10)
        ]
          ++ extra
      )

narrowGrant :: Value
narrowGrant =
  VMap
    [ (VText "handlers", scope [VText "system/validate/echo"])
    , (VText "operations", scope [VText "echo"])
    , (VText "resources", scope [VText "system/handler/system/validate/echo"])
    ]

echoResource :: Value
echoResource = VMap [(VText "targets", VArray [VText "system/handler/system/validate/echo"])]

now :: Word64
now = 2000000000000

spec :: Spec
spec = describe "core post-0.8.3.33 -I DRAFT 1 (amended): the sender judges provenance, the target judges coverage" $ do
  let local = ident 0x31
      target = ident 0x32
      third = ident 0x33
      mid = ident 0x34
      handlerGrant = token local local [narrowGrant] []
      peers = map (\i -> (idIdentityHash i, idPeerEntity i)) [local, target, third, mid]
      -- the gate, for a credential signed by @signers@ (each link by its granter)
      gateWith :: Bool -> String -> [Entity] -> Entity -> Bool
      gateWith revokedAll op links cred =
        let bundle = peers ++ map inc links
         in checkOutboundSubDispatch (idPeerId local) (idPeerId target) "system/validate/echo" (if op == "put" then "put" else "echo") now
              (const revokedAll) (`lookup` bundle) bundle handlerGrant echoResource (Just cred)
      signedBy g t = [t, signEntity g t]
      sent c = gateWith False "echo" (signedBy target c) c
      good = token target local [grantW []] []

  describe "-I §6: what the sender no longer refuses (sent; the target refuses on arrival)" $ do
    it "(I0) control: a readable, live credential the target minted for this peer -> sent" $
      sent good `shouldBe` True
    it "(I1) the target minted it, REVOKED (every marker read as held) -> sent" $
      gateWith True "echo" (signedBy target good) good `shouldBe` True
    it "(I2) the target minted it, EXPIRED -> sent" $ do
      let c = token target local [grantW []] [(VText "expires_at", VUInt 11)]
      sent c `shouldBe` True
    it "(I3) the target minted it, NOT COVERING the request (it names another handler) -> sent" $ do
      let c = token target local [VMap [(VText "handlers", scope [VText "other/handler"]), (VText "operations", scope [VText "other"]), (VText "resources", scope [VText "other/*"])]] []
      sent c `shouldBe` True
    it "(I4) the target minted it, a single grant whose peers is UNREADABLE -> sent" $ do
      let c = token target local [grantW [(VText "peers", scope [VText "garbage"])]] []
      sent c `shouldBe` True
    it "(I5) the target minted it, a single grant whose constraints is UNREADABLE (constraints: 7) -> sent" $ do
      let c = token target local [grantW [(VText "constraints", VUInt 7)]] []
      sent c `shouldBe` True

  describe "-I §6: what stays refused at the sender (not presented authority, or the handler's own grant)" $ do
    it "(N1) rooted at a peer other than the target -> refused" $ do
      let c = token third local [grantW []] []
      gateWith False "echo" (signedBy third c) c `shouldBe` False
    it "(N2) the leaf grantee is not this peer -> refused" $ do
      let c = token target third [grantW []] []
      sent c `shouldBe` False
    it "(N3) a delegated credential whose CHILD link carries an unreadable grant -> refused; control: the same child readable -> sent" $ do
      let root = token target mid [grantW []] []
          child extra = makeEntity "system/capability/token" $
            VMap
              [ (VText "granter", VBytes (idIdentityHash mid))
              , (VText "grantee", VBytes (idIdentityHash local))
              , (VText "grants", VArray [VMap ([(VText "handlers", star), (VText "operations", star), (VText "resources", scope [VText "/*/*"])] ++ extra)])
              , (VText "created_at", VUInt 11)
              , (VText "parent", VBytes (entHash root))
              ]
          chainOf c = signedBy target root ++ signedBy mid c
          bad = child [(VText "constraints", VUInt 7)]
          ok' = child []
      (gateWith False "echo" (chainOf bad) bad, gateWith False "echo" (chainOf ok') ok') `shouldBe` (False, True)
    it "(N4) a credential whose signature does not verify -> refused" $
      gateWith False "echo" [good] good `shouldBe` False
    it "(N5) COMPOSE / BYPASS unchanged: the same valid credential, an operation the handler's grant does not cover -> refused" $
      gateWith False "put" (signedBy target good) good `shouldBe` False
    it "(N6) AMBIENT unchanged: no credential, a foreign target -> refused" $
      let bundle = peers
       in checkOutboundSubDispatch (idPeerId local) (idPeerId target) "system/validate/echo" "echo" now (const False) (`lookup` bundle) bundle handlerGrant echoResource Nothing
            `shouldBe` False
