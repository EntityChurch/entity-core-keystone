{-# LANGUAGE OverloadedStrings #-}

-- | Core post-0.8.3.33-A DRAFT 1, items 1 and 2: a grant minted for a third party is
-- presented at its granter, ends with what it was minted under, and the handshake
-- delivers the grantee's held grants.
--
--   item 1 (§5.2 step 3 / step 4, §6.2 rule 3): a presented link carrying
--   @minted_under@ is no longer refused outright. Stored authority (grantee = this
--   peer) still is (K-6); a third-party mint whose granter is not this peer (K-5),
--   or whose @minted_under@ this peer does not hold in DURABLE state (K-7), is 403
--   capability_denied; otherwise what it was minted under is walked from durable
--   state, recursively (K-4), counted against §4.10(b) (K-10), and its links JOIN
--   the validity and revocation passes (K-2, K-3, J-1).
--   item 2 (§4.4): authenticate and renew list @held@, which at this peer is always
--   empty and so absent (H-1, H-2); the grant type carries it (H-3).
--
-- Every link is signed by the LOCAL peer key (the harness owner) unless the row is
-- about a foreign granter. Every wire row goes through the peer's REAL 'dispatch'.
--
-- Plants (scratch copy, one at a time; each turned exactly the named rows red, and
-- the unplanted copy ran 1094 / 0):
--   PA  drop the granter clause in 'walkMintedUnder'       -> K-5
--   PB  drop the durable-held clause                        -> K-7a
--   PC  drop the walked links' revocation term (verifyChain) -> K-2, K-3, K-4
--   PD  nested order (presented validity+revocation first)  -> J-1
--   PE  drop the walked links' revocation term (walkedLive) -> W-1
module Post33ASpec (spec) where

import Control.Monad (forM_)
import qualified Data.ByteString as BS
import Data.List (find)
import Data.Maybe (isJust)
import Data.Text (Text)
import qualified Data.Text as T
import Numeric (showHex)
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..), dispatch, heldGrantsFor, maxHeld, newConn)
import qualified EntityCore.Store as Store
import EntityCore.TypeDefs (TypeDef (..), allTypes, typeDefData)
import EntityCore.Wire (makeConnectExecute)
import PeerHarness
import Rev14Spec
  ( callBy
  , echoGrant
  , ping
  , registerGrant
  , registerUnder
  , revokeTok
  , runApp
  , sc
  , tok
  )

-- | A third party (the assigner A of the draft) and another (C).
ida, idc :: Identity
ida = seedIdentity 0xD1
idc = seedIdentity 0xD3

under :: Entity -> [(Value, Value)]
under c = [(VText "minted_under", VBytes (entHash c))]

-- | Make @caps@ durable and HELD the way the draft's retention rule reads: stored,
-- and retained against @owner@ (the mint made under them), which is bound.
holdUnder :: H -> Entity -> [Entity] -> IO ()
holdUnder h owner caps = do
  let st = peerStore (hPeer h)
  forM_ caps $ \c -> do
    Store.putEntity st c
    Store.retain st (entHash c) (entHash owner)
  bindAt h (mintPath owner) owner

mintPath :: Entity -> Text
mintPath t = "test/third-party-mints/" <> hexOf (entHash t)

-- | Echo as the client, presenting @pair@, carrying @extra@.
echoAs :: H -> (Entity, Entity) -> [Entity] -> IO (Int, Maybe Text)
echoAs h pair extra = sc <$> callAs h pair extra "system/validate/echo" "echo" ping Nothing

-- | C_A: the local peer's capability for A (what A presented when T was minted).
capA :: H -> [(Value, Value)] -> Entity
capA h = tok (hOwner h) ida Nothing [echoGrant, registerGrant]

-- | T: the third-party mint, the local peer granting the client under @c@.
mintT :: H -> Entity -> [Value] -> [(Value, Value)] -> (Entity, Entity)
mintT h c grants extra = let t = tok (hOwner h) (hClient h) Nothing grants (under c ++ extra) in (t, signEntity (hOwner h) t)

spec :: Spec
spec = describe "core post-0.8.3.33-A DRAFT 1: a third-party mint is judged at its granter; held" $ do
  describe "item 1: the minted_under walk (section 5.2 step 3 and step 4)" $ do
    it "K-1 a third-party mint at its granter whose minted_under is held -> 200" $ do
      h <- newH True
      let ca = capA h []
          pair@(t, _) = mintT h ca [echoGrant] []
      holdUnder h t [ca]
      echoAs h pair [] `shouldReturn` (200, Nothing)

    it "K-2 a marker on the minted_under capability -> 403 capability_revoked" $ do
      h <- newH True
      let ca = capA h []
          pair@(t, _) = mintT h ca [echoGrant] []
      holdUnder h t [ca]
      revokeTok h ca `shouldReturn` (200, Nothing)
      echoAs h pair [] `shouldReturn` (403, Just "capability_revoked")

    it "K-3 the minted_under capability is a delegation whose PARENT is revoked -> 403 capability_revoked" $ do
      h <- newH True
      let root = tok (hOwner h) ida Nothing [echoGrant] []
          ca = tok ida idc (Just root) [echoGrant] []
          pair@(t, _) = mintT h ca [echoGrant] []
      holdUnder h t [ca, root]
      echoAs h pair [] `shouldReturn` (200, Nothing)
      revokeTok h root `shouldReturn` (200, Nothing)
      echoAs h pair [] `shouldReturn` (403, Just "capability_revoked")

    it "K-4 two-level recursion (D under T under C_A), C_A revoked -> 403 capability_revoked" $ do
      h <- newH True
      let ca = capA h []
          t = tok (hOwner h) idc Nothing [echoGrant] (under ca)
          d = tok (hOwner h) (hClient h) Nothing [echoGrant] (under t)
          pair = (d, signEntity (hOwner h) d)
      holdUnder h t [ca]
      holdUnder h d [t]
      echoAs h pair [] `shouldReturn` (200, Nothing)
      revokeTok h ca `shouldReturn` (200, Nothing)
      echoAs h pair [] `shouldReturn` (403, Just "capability_revoked")

    it "K-5 a link carrying minted_under whose granter is not this peer -> 403 capability_denied" $ do
      h <- newH True
      let ca = capA h []
          root = tok (hOwner h) ida Nothing [echoGrant] []
          leaf = tok ida (hClient h) (Just root) [echoGrant] (under ca)
          extra = [root, signEntity (hOwner h) root, idPeerEntity ida]
          ctl = tok ida (hClient h) (Just root) [echoGrant] []
      holdUnder h leaf [ca]
      echoAs h (ctl, signEntity ida ctl) extra `shouldReturn` (200, Nothing)
      echoAs h (leaf, signEntity ida leaf) extra `shouldReturn` (403, Just "capability_denied")

    it "K-5 (shape) T minted by another peer, presented here -> 403 capability_denied" $ do
      h <- newH True
      let ca = capA h []
          t = tok ida (hClient h) Nothing [echoGrant] (under ca)
      holdUnder h t [ca]
      echoAs h (t, signEntity ida t) [idPeerEntity ida] `shouldReturn` (403, Just "capability_denied")

    it "K-6 stored authority (grantee = this peer) presented by this peer -> 403 capability_denied" $ do
      h <- newH True
      let o = hOwner h
          ca = capA h []
          g = tok o o Nothing [echoGrant] (under ca)
          ctl = tok o o Nothing [echoGrant] []
          echoBy t = sc . fst <$> callBy h o t [signEntity o t] "system/validate/echo" "echo" ping Nothing
      holdUnder h g [ca]
      echoBy ctl `shouldReturn` (200, Nothing)
      echoBy g `shouldReturn` (403, Just "capability_denied")

    it "K-6 stored authority as an ANCESTOR link -> 403 capability_denied" $ do
      h <- newH True
      let o = hOwner h
          ca = capA h []
          root = tok o o Nothing [echoGrant] (under ca)
          leaf = tok o (hClient h) (Just root) [echoGrant] []
      holdUnder h root [ca]
      echoAs h (leaf, signEntity o leaf) [root, signEntity o root] `shouldReturn` (403, Just "capability_denied")

    it "K-7a the minted_under capability is no longer held (its owner unbound; still in the content store) -> 403 capability_denied" $ do
      h <- newH True
      let ca = capA h []
          pair@(t, _) = mintT h ca [echoGrant] []
      holdUnder h t [ca]
      echoAs h pair [] `shouldReturn` (200, Nothing)
      unbindAt h (mintPath t)
      echoAs h pair [ca] `shouldReturn` (403, Just "capability_denied")

    it "K-7b the minted_under capability is carried only in included, never durable -> 403 capability_denied" $ do
      h <- newH True
      let ca = capA h []
          pair = mintT h ca [echoGrant] []
      echoAs h pair [ca, signEntity (hOwner h) ca] `shouldReturn` (403, Just "capability_denied")

    it "K-10 the walk takes the chain past section 4.10(b) -> 400 chain_depth_exceeded; one link fewer -> 200" $ do
      h <- newH True
      -- a durable chain of n links (root granted by this peer), signatures not
      -- needed: walked links are judged for time and markers only (ruling P3).
      let chainOf n =
            let root = tok (hOwner h) ida Nothing [echoGrant] []
             in take n (iterate (\p -> tok ida ida (Just p) [echoGrant] []) root)
          over = chainOf 65 -- + T = 66 links: past the bound
          fits = chainOf 64 -- + T = 65 links: the deepest admitted
          pairOver@(tOver, _) = mintT h (last over) [echoGrant] []
          pairFits@(tFits, _) = mintT h (last fits) [echoGrant] []
      holdUnder h tOver over
      holdUnder h tFits fits
      echoAs h pairFits [] `shouldReturn` (200, Nothing)
      echoAs h pairOver [] `shouldReturn` (400, Just "chain_depth_exceeded")

    it "J-1 joined order: the presented link revoked AND a walked link expired -> 403 capability_expired" $ do
      h <- newH True
      let ca = capA h [(VText "expires_at", VUInt 2)]
          pair@(t, _) = mintT h ca [echoGrant] []
          ctlCa = capA h []
          ctl@(ct, _) = mintT h ctlCa [echoGrant] []
      holdUnder h t [ca]
      holdUnder h ct [ctlCa]
      -- control: the presented link revoked alone reads capability_revoked
      revokeTok h ct `shouldReturn` (200, Nothing)
      echoAs h ctl [] `shouldReturn` (403, Just "capability_revoked")
      revokeTok h t `shouldReturn` (200, Nothing)
      echoAs h pair [] `shouldReturn` (403, Just "capability_expired")

    it "W-1 a handler registered under a third-party mint ends with what that mint was minted under" $ do
      h <- newH False
      let ca = capA h []
          pair@(t, _) = mintT h ca [registerGrant] []
      holdUnder h t [ca]
      registerUnder h pair [] "w1" Nothing `shouldReturn` (200, Nothing)
      runApp h "w1" `shouldReturn` (501, Just "unsupported_operation")
      revokeTok h ca `shouldReturn` (200, Nothing)
      runApp h "w1" `shouldReturn` (403, Just "permission_denied")

  describe "item 2: held (section 4.4)" $ do
    let grantRecord env = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
    it "H-1 authenticate's grant carries a token and no held (empty is absent)" $ do
      h <- newH False
      env <- newConn >>= \c -> handshakeEnv (hPeer h) c (hClient h)
      let g = grantRecord env
      (isJust (g >>= (`bytesField` "token")), g >>= (`field` "held")) `shouldBe` (True, Nothing)

    it "H-2 renew's grant carries a token and no held" $ do
      h <- newH False
      c <- newConn
      _ <- handshakeEnv (hPeer h) c (hClient h)
      menv <- dispatch (hPeer h) c (Envelope (makeConnectExecute "c-renew" "renew" (makeEntity "primitive/any" (VMap []))) [])
      let g = menv >>= grantRecord
      ((`uintField` "status") . envRoot <$> menv, isJust (g >>= (`bytesField` "token")), g >>= (`field` "held"))
        `shouldBe` (Just (Just 200), True, Nothing)

    it "H-2' the held enumeration is empty at this peer, bounded at 64" $ do
      h <- newH False
      ((,) maxHeld . length <$> heldGrantsFor (hPeer h) (idIdentityHash (hClient h))) `shouldReturn` (64, 0)

    it "H-3 system/capability/grant carries optional held and hashes to the oracle's render" $ do
      let digest td = hexOf' (BS.drop 1 (entHash (makeEntity "system/type" (typeDefData td))))
      (digest <$> find ((== "system/capability/grant") . tdName) allTypes)
        `shouldBe` Just "83ebcd4122542ae9f17fe448b4c2f0134a958b5b05142cac1d3c0e2e077eae78"

hexOf' :: BS.ByteString -> Text
hexOf' = T.pack . concatMap (\w -> let s = showHex w "" in if length s == 1 then '0' : s else s) . BS.unpack
