{-# LANGUAGE OverloadedStrings #-}

-- | K-08l-1 (2026-12-08): core 0.8.4.11's three lines (arch -08-l §3), built at the
-- haskell M1 peer. Each behaviour row has a control that passes before and after.
--
--   1. §5.5 *Validity* ("every link, the root included, is decided by four tests in
--      this order [MUST]: the created_at test …"): the created_at test is part of the
--      ONE predicate ('Cap.validityAt'), so it applies to the ROOT on the request path
--      (single- and multi-signer) and to every link a stored-authority walker judges
--      ('EntityCore.Peer.storedAuthorityLive': the entry itself, its @minted_under@
--      token, each @parent@ to the root).
--                   → (1a) (1a-order) (1a-multi) (1b-own-entry) (1b-own-root) (1b-policy)
--                     controls: (1a-c) (1a-multi-c) (1a-delegated-c) (1b-own-c) (1b-policy-c)
--   2. §9.5's conditional class: @system/type@ is registered here, so §3.10's three
--      blocks are published at @system/type/<name>@ as written; @validate@ still
--      answers 501 after check_permission.          → (2a) (2b) (2c)  control: (2-c)
--   3. §5.2 *The order*: validity is decided link by link from the leaf, the first
--      failing test decides; verdicts are not combined. This peer was leaf-first
--      already ('firstInvalid' in 'Cap.verifyChain'): both rows are GREEN from the
--      start, and that is the evidence; the plants below give them teeth.
--                                                        → (3a) (3b)  control: (3-c)
--
-- Every (1a)/(1b) row uses the window @created_at = now + 1 h, not_before = now − 1 h,
-- expires_at = now + 2 h@, so only the created_at test can refuse it (without
-- @not_before@ the interval's start IS @created_at@ and the row would be vacuous).
--
-- RED FIRST (2026-12-08, the unchanged peer): (1a) (1a-order) (1a-multi)
-- (1b-own-entry) (1b-own-root) (1b-policy) (2a) (2b) (2c) red; every control and (3a)
-- (3b) green.
--
-- PLANTS (2026-12-08, each restored from a scratch copy of the green file):
--   P1 the created_at test taken out of 'Cap.validityAt', the request path's
--      delegated-only arm restored (the peer before this round)
--        → red: (1a) (1a-order) (1a-multi) (1b-own-entry) (1b-own-root) (1b-policy)
--   P2 request path only: the created_at test on delegated links only
--        → red: (1a) (1a-order) (1a-multi)
--   P3 stored walkers only: 'storedAuthorityLive' judges the interval alone
--        → red: (1b-own-entry) (1b-own-root) (1b-policy)
--   P4 publish without 'TypeDefs.typeHandlerTypes' → red: (2a) (2b) (2c), PostCSpec (KP8)
--   P5 combine verdicts, expired-if-any first → red: (3a)
--   P6 combine verdicts, not-yet-valid-if-any first → red: (3b)
module K08lSpec (spec) where

import qualified Data.ByteString as BS
import Data.Either (isRight)
import Data.Text (Text)
import Data.Word (Word64)
import Test.Hspec

import EntityCore.Codec (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..), ownGrantVerdict)
import qualified EntityCore.Store as Store
import qualified EntityCore.TypeDefs as TypeDefs
import FoldFSpec (handshake, hexI, q, treeGet)
import PeerHarness
import Rev14Spec (callBy, echoGrant, hasGrant, nowMsIO, ping, policyEntry, sc)

hour :: Word64
hour = 3600000

-- | A delegate and two co-signers, seeds unused elsewhere in this module.
w, x, y :: Identity
w = seedIdentity 0xC1
x = seedIdentity 0xC2
y = seedIdentity 0xC3

-- | A token carrying EXACTLY the temporal members given (no default @created_at@).
tk :: Identity -> Identity -> Maybe Entity -> [Value] -> [(Text, Word64)] -> Entity
tk granter grantee parent grants times =
  makeEntity "system/capability/token" $
    VMap
      ( [ (VText "granter", VBytes (idIdentityHash granter))
        , (VText "grantee", VBytes (idIdentityHash grantee))
        , (VText "grants", VArray grants)
        ]
          ++ [(VText "parent", VBytes (entHash p)) | Just p <- [parent]]
          ++ [(VText k, VUInt v) | (k, v) <- times]
      )

-- | Only the created_at test refuses this window; the interval is valid now.
futureDated, pastDated :: Word64 -> [(Text, Word64)]
futureDated now = [("created_at", now + hour), ("not_before", now - hour), ("expires_at", now + 2 * hour)]
pastDated now = [("created_at", now - hour), ("not_before", now - hour), ("expires_at", now + 2 * hour)]

-- | §7a echo, authored by @by@ presenting @cap@ with @extra@ in included.
echoAs :: H -> Identity -> Entity -> [Entity] -> IO (Int, Maybe Text)
echoAs h by cap extra = sc . fst <$> callBy h by cap extra "system/validate/echo" "echo" ping Nothing

-- | A root from the peer to the client, presented by the client.
presentRoot :: H -> [(Text, Word64)] -> IO (Int, Maybe Text)
presentRoot h times =
  let r = tk (hOwner h) (hClient h) Nothing [echoGrant] times
   in echoAs h (hClient h) r [signEntity (hOwner h) r, idPeerEntity (hOwner h)]

-- | A 2-of-3 root (the peer, x, y) granted to w, signed by the peer and x, presented by w.
presentMulti :: H -> [(Text, Word64)] -> IO (Int, Maybe Text)
presentMulti h times =
  let g =
        makeEntity "system/capability/token" $
          VMap
            ( [ ( VText "granter"
                , VMap
                    [ (VText "signers", VArray (map (VBytes . idIdentityHash) [hOwner h, x, y]))
                    , (VText "threshold", VUInt 2)
                    ]
                )
              , (VText "grantee", VBytes (idIdentityHash w))
              , (VText "grants", VArray [echoGrant])
              ]
                ++ [(VText k, VUInt v) | (k, v) <- times]
            )
   in echoAs h w g ([signEntity (hOwner h) g, signEntity x g] ++ map idPeerEntity [hOwner h, x, y])

-- | Root (peer → client) and one delegated link (client → w), presented by w.
presentChain :: H -> [(Text, Word64)] -> [(Text, Word64)] -> IO (Int, Maybe Text)
presentChain h rootT linkT =
  let root = tk (hOwner h) (hClient h) Nothing [echoGrant] rootT
      link = tk (hClient h) w (Just root) [echoGrant] linkT
   in echoAs h w link
        [ root
        , signEntity (hOwner h) root
        , signEntity (hClient h) link
        , idPeerEntity (hClient h)
        , idPeerEntity (hOwner h)
        ]

-- | The peer's own grant at @app/<name>@, signed at its pointer, carrying @extra@.
bindOwnGrant :: H -> Text -> [(Value, Value)] -> [(Text, Word64)] -> IO ()
bindOwnGrant h name extra times = do
  let o = hOwner h
      g0 = tk o o Nothing [] times
      g = case entData g0 of
        VMap kvs -> makeEntity "system/capability/token" (VMap (kvs ++ extra))
        _ -> g0
  bindAt h ("system/capability/grants/app/" <> name) g
  bindAt h ("system/signature/" <> hexOf (entHash g)) (signEntity o g)

ownLive :: H -> Text -> IO (Either Text Entity)
ownLive h name = do
  now <- nowMsIO
  ownGrantVerdict (hPeer h) now ("app/" <> name)

-- | A root the peer minted to the client, held in the content store only (what a
-- @minted_under@ resolves to).
storedRoot :: H -> [(Text, Word64)] -> IO Entity
storedRoot h times = do
  let r = tk (hOwner h) (hClient h) Nothing [treeGet] times
  Store.putEntity (peerStore (hPeer h)) r
  pure r

-- | A policy entry for q, minted under @root@; does q's authenticate deliver its grant?
policyUnder :: H -> Entity -> IO Bool
policyUnder h root = do
  bindAt h ("system/capability/policy/" <> hexI q)
    (policyEntry (hexI q) [treeGet] [(VText "minted_under", VBytes (entHash root))])
  hasGrant treeGet . fst . snd <$> handshake h q

-- ── §3.10's blocks, as written ───────────────────────────────────────────────

ref, refOpt, arrOpt :: Text -> Value
ref t = VMap [(VText "type_ref", VText t)]
refOpt t = VMap [(VText "type_ref", VText t), (VText "optional", VBool True)]
arrOpt t = VMap [(VText "array_of", ref t), (VText "optional", VBool True)]

block :: Text -> [(Text, Value)] -> Entity
block name fs =
  makeEntity "system/type" (VMap [(VText "name", VText name), (VText "fields", VMap [(VText k, v) | (k, v) <- fs])])

validateBlocks :: [(Text, Entity)]
validateBlocks =
  [ ( "system/type/validate-request"
    , block "system/type/validate-request"
        [ ("entity", ref "core/entity")
        , ("type_name", refOpt "system/type/name")
        ]
    )
  , ( "system/type/validate-result"
    , block "system/type/validate-result"
        [ ("valid", ref "primitive/bool")
        , ("violations", arrOpt "system/type/violation")
        , ("unevaluated_fields", arrOpt "primitive/string")
        ]
    )
  , ( "system/type/violation"
    , block "system/type/violation"
        [ ("field", ref "primitive/string")
        , ("kind", ref "primitive/string")
        , ("constraint", refOpt "system/type/name")
        , ("reason", ref "primitive/string")
        ]
    )
  ]

-- | An entity's canonical ECF bytes (type, data, content_hash) and its content hash:
-- what "byte-equal" means (in-memory map order is not compared; the encoder sorts).
canon :: Entity -> (BS.ByteString, BS.ByteString)
canon e = (encode (entityToCbor e), entHash e)

typeGet :: H -> Text -> IO Reply
typeGet h name =
  call h [grantOf ["system/tree"] ["get"] ["*", "/*/*"]] "system/tree" "get" (makeEntity "primitive/any" (VMap []))
    (Just (treeGetResource [relPath h ("system/type/" <> name)] []))

validateCall :: H -> [Text] -> IO (Int, Maybe Text)
validateCall h ops =
  sc <$> call h [grantOf ["system/type"] ops ["*", "/*/*"]] "system/type" "validate"
    (makeEntity "system/type/validate-request" (VMap [(VText "entity", entityToCbor ping)]))
    (Just (treeGetResource [relPath h "system/type/primitive/any"] []))

spec :: Spec
spec = describe "K-08l-1: core 0.8.4.11 (arch -08-l section 3)" $ do
  describe "1. section 5.5 Validity: the created_at test at every link, the root included" $ do
    it "(1a) a single-signer ROOT, created_at > now + S, not_before past, interval valid -> 403 capability_not_yet_valid" $ do
      h <- newH True
      now <- nowMsIO
      presentRoot h (futureDated now) `shouldReturn` (403, Just "capability_not_yet_valid")
    it "(1a-c) control: the same root with created_at in the past -> 200" $ do
      h <- newH True
      now <- nowMsIO
      presentRoot h (pastDated now) `shouldReturn` (200, Nothing)
    it "(1a-order) a ROOT future-dated AND past its end: the created_at test is decided first -> 403 capability_not_yet_valid" $ do
      h <- newH True
      now <- nowMsIO
      presentRoot h [("created_at", now + hour), ("not_before", now - 3 * hour), ("expires_at", now - 2 * hour)]
        `shouldReturn` (403, Just "capability_not_yet_valid")
    it "(1a-multi) a 2-of-3 multi-signer ROOT, created_at > now + S, interval valid -> 403 capability_not_yet_valid" $ do
      h <- newH True
      now <- nowMsIO
      presentMulti h (futureDated now) `shouldReturn` (403, Just "capability_not_yet_valid")
    it "(1a-multi-c) control: the same multi-signer root with created_at in the past -> 200" $ do
      h <- newH True
      now <- nowMsIO
      presentMulti h (pastDated now) `shouldReturn` (200, Nothing)
    it "(1a-delegated-c) control: a DELEGATED link future-dated under a valid root -> 403 capability_not_yet_valid (as before this round)" $ do
      h <- newH True
      now <- nowMsIO
      presentChain h (pastDated now) (futureDated now) `shouldReturn` (403, Just "capability_not_yet_valid")
    it "(1b-own-entry) the peer's own handler grant, itself future-dated (not_before past) -> not live (permission_denied)" $ do
      h <- newH False
      now <- nowMsIO
      bindOwnGrant h "k8e" [] (futureDated now)
      ownLive h "k8e" `shouldReturn` Left "permission_denied"
    it "(1b-own-root) an own grant minted_under a ROOT future-dated (not_before past) -> not live (permission_denied)" $ do
      h <- newH False
      now <- nowMsIO
      root <- storedRoot h (futureDated now)
      bindOwnGrant h "k8r" [(VText "minted_under", VBytes (entHash root))] [("created_at", now - hour)]
      ownLive h "k8r" `shouldReturn` Left "permission_denied"
    it "(1b-own-c) control: the own grant and the root under it both past-dated -> live" $ do
      h <- newH False
      now <- nowMsIO
      bindOwnGrant h "k8c" [] (pastDated now)
      root <- storedRoot h (pastDated now)
      bindOwnGrant h "k8d" [(VText "minted_under", VBytes (entHash root))] [("created_at", now - hour)]
      (,) <$> (isRight <$> ownLive h "k8c") <*> (isRight <$> ownLive h "k8d") `shouldReturn` (True, True)
    it "(1b-policy) a policy entry minted_under a ROOT future-dated (not_before past) is dead: q's token lacks its grant" $ do
      h <- newH False
      now <- nowMsIO
      root <- storedRoot h (futureDated now)
      policyUnder h root `shouldReturn` False
    it "(1b-policy-c) control: the same entry under a past-dated root is live: q's token carries its grant" $ do
      h <- newH False
      now <- nowMsIO
      root <- storedRoot h (pastDated now)
      policyUnder h root `shouldReturn` True

  describe "2. section 9.5's conditional class: section 3.10's three types where system/type is registered" $ do
    it "(2a) the three are bound at system/type/<name>, each the block as written (same canonical bytes, same content hash)" $ do
      h <- newH False
      got <- mapM (\(n, _) -> Store.getAt (peerStore (hPeer h)) (relPath h ("system/type/" <> n))) validateBlocks
      map (fmap canon) got `shouldBe` map (Just . canon . snd) validateBlocks
    it "(2b) each is fetchable through system/tree get, byte-equal to the block rendering" $ do
      h <- newH False
      rs <- mapM (typeGet h . fst) validateBlocks
      map (\r -> (rStatus r, fmap canon (rResult r))) rs
        `shouldBe` map (\(_, e) -> (200, Just (canon e))) validateBlocks
    it "(2c) the floor stays 54; 59 bound (54 + keep 2 + type 3)" $ do
      h <- newH False
      ts <- Store.bindingsUnder (peerStore (hPeer h)) (relPath h "system/type/")
      (length TypeDefs.allTypes, length ts) `shouldBe` (54, 59)
    it "(2-c) control: validate is unimplemented -> 501 unsupported_operation, after check_permission (uncovered -> 403)" $ do
      h <- newH False
      covered <- validateCall h ["validate"]
      uncovered <- validateCall h ["get"]
      (covered, fst uncovered) `shouldBe` ((501, Just "unsupported_operation"), 403)

  describe "3. section 5.2 The order: validity link by link from the leaf, the first failing test decides" $ do
    it "(3a) leaf not yet valid (created_at test), root expired -> 403 capability_not_yet_valid (the leaf's)" $ do
      h <- newH True
      now <- nowMsIO
      presentChain h
        [("created_at", now - 3 * hour), ("expires_at", now - hour)]
        [("created_at", now + hour), ("not_before", now - 3 * hour), ("expires_at", now - hour)]
        `shouldReturn` (403, Just "capability_not_yet_valid")
    it "(3b) leaf expired, root not yet valid (not_before ahead) -> 403 capability_expired (the leaf's)" $ do
      h <- newH True
      now <- nowMsIO
      presentChain h
        [("created_at", now - 3 * hour), ("not_before", now + hour)]
        [("created_at", now - 3 * hour), ("expires_at", now - hour)]
        `shouldReturn` (403, Just "capability_expired")
    it "(3-c) control: both links valid -> 200" $ do
      h <- newH True
      now <- nowMsIO
      presentChain h (pastDated now) [("created_at", now - hour), ("expires_at", now + 2 * hour)]
        `shouldReturn` (200, Nothing)
