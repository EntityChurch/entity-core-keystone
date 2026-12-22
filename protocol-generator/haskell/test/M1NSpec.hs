{-# LANGUAGE OverloadedStrings #-}

-- | core 0.8.4.18 folds -N (2026-12-21): "a mint at a caller's request passes on no more
-- than the capability could". Read as text in protocol-generator/shared/spec-data/
-- v0.8.4.18/ENTITY-CORE-PROTOCOL.md: §5.7 @mint_caveats@, §6.2 *Mints at a caller's
-- request* rule 4, @request@ steps 2a and 4, @configure@'s Order, @register@'s
-- pseudocode, §4.4's handshake paragraph. Ported from ocaml's test/m1_n.ml, row for row.
--
--   U  'Cap.mintCaveats' itself: the depth a minted token carries is the least, over the
--      chain, of @D_j - (j + 1)@; the ttl bound is the least @max_delegation_ttl@; a
--      denial (no_delegation, a depth exhausted at any link, a caveat not understood on
--      the leaf) carries depth 0 and keeps the ttl (Am. 5).
--   R  @request@ (step 2a), by in-process dispatch: a denying chain is 403
--      capability_denied with no token, unless the ask's grants are empty, which mint
--      and carry depth 0; an admitted chain's token carries the depth that remains. No
--      oracle row drives the empty-grants request.
--   G  @register@ under a denying chain: no oracle row drives its refusal (K-21a-1).
--   H  a handler's own-behalf mints two hops down (decided 2026-12-21): rule 4's stored chain
--      follows @minted_under@ at every hop ('storedWalk'), so the caller's depth counts every
--      holder. No oracle row drives it: own-behalf has no wire road.
--   V  rule 3's provenance read through the same hops (decided 2026-12-21): revoking the
--      caller's C ends every grant built under it, however many own-behalf hops down
--      ('storedAuthorityLive' over 'storedWalk'). No oracle row: no wire road.
--
-- PLANTS (each one src/ edit, the suite run, src/ restored; counts in the commit):
--   P-N-OFF0  mintCaveats' depth term D_j - j                -> U depth rows red
--   P-N-OFF2  mintCaveats' depth term D_j - (j + 2)          -> U depth rows red
--   P-N-DEN0  a denial carries no depth                      -> U denial rows, R empty-ask row red
--   P-N-REQ   mintBounded's rule-4 refusal dropped           -> R deny + ORDER rows red
--   P-N-EMPTY the refusal applied to an empty ask too        -> R empty-ask row red
--   P-N-REGD  register's rule-4 refusal dropped              -> G deny rows red (no oracle row)
--   P-N-HOP   the own-behalf chain follows @parent@ only       -> H deny example red (no oracle row)
--   P-V-HOP   rule 3's read takes @minted_under@ at the first hop only -> V H2/H3 red (no oracle row)
-- Measured by the oracle instead: P-N-CFG (configure's arm), P-N-REG (register's ttl
-- term), P-N-HS / P-N-HS0 (the handshake carry) — the caveat_mint_* rows.
module M1NSpec (spec) where

import Data.Text (Text)
import Data.Word (Word64)
import Test.Hspec

import qualified EntityCore.Capability as Cap
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.Model
import EntityCore.Peer (Outcome (..), Peer (..), ownGrantVerdict, registerOnOwnBehalf)
import EntityCore.Wire (makeExecute)
import qualified EntityCore.Store as Store
import PeerHarness
import Rev14Spec (callBy, clientTok, getAt, nowMsIO, registerGrant, registerReq, requestGrant, sc, treeGetGrant)

ntok :: [(Text, Value)] -> Entity
ntok cav =
  makeEntity "system/capability/token" $
    VMap ((VText "created_at", VUInt 1) : [(VText "delegation_caveats", VMap [(VText k, v) | (k, v) <- cav]) | not (null cav)])

depth, ttl :: Word64 -> (Text, Value)
depth d = ("max_delegation_depth", VUInt d)
ttl t = ("max_delegation_ttl", VUInt t)

nodeleg :: (Text, Value)
nodeleg = ("no_delegation", VBool True)

carry :: [Entity] -> IO (Bool, Maybe Word64, Maybe Word64)
carry chain = do
  now <- nowMsIO
  let c = Cap.mintCaveats now now chain
  pure (Cap.mcDenied c, Cap.mcTtl c, Cap.mcDepth c)

caveatsOf :: [(Text, Value)] -> [(Value, Value)]
caveatsOf [] = []
caveatsOf cav = [(VText "delegation_caveats", VMap [(VText k, v) | (k, v) <- cav])]

-- | @capability:request@ for @asks@ under a client root carrying @cav@: (status, code)
-- and the minted token's max_delegation_depth (Left "no token" / Right Nothing absent).
request :: H -> [(Text, Value)] -> [Value] -> IO ((Int, Maybe Text), Either () (Maybe Word64))
request h cav asks = do
  let (cap, capSig) = clientTok h [requestGrant, treeGetGrant] (caveatsOf cav)
  (r, inc) <- callBy h (hClient h) cap [capSig, idPeerEntity (hOwner h)] "system/capability" "request"
    (makeEntity "system/capability/request" (VMap [(VText "grants", VArray asks)])) Nothing
  let minted = [e | (_, e) <- inc, entType e == "system/capability/token"]
      uint v = case v of VUInt d -> Just d; _ -> Nothing
      carried = case minted of
        [t] -> Right (field t "delegation_caveats" >>= (`mapGet` "max_delegation_depth") >>= uint)
        _ -> Left ()
  pure ((rStatus r, rCode r), carried)

spec :: Spec
spec = describe "core 0.8.4.18 -N: a mint at a caller's request passes on no more than the capability could" $ do
  describe "N U mintCaveats" $ do
    let row name chain want = it name (carry chain `shouldReturn` want)
    row "no caveats on any link -> admitted, no ttl, no depth" [ntok [], ntok []] (False, Nothing, Nothing)
    row "leaf max_delegation_depth 2 -> the token carries 1" [ntok [depth 2], ntok []] (False, Nothing, Just 1)
    row "leaf max_delegation_depth 1 -> the token carries 0" [ntok [depth 1], ntok []] (False, Nothing, Just 0)
    row "leaf max_delegation_depth 0 -> denied, depth 0" [ntok [depth 0]] (True, Nothing, Just 0)
    row "a link one hop above the leaf at depth 2 -> the token carries 0 (2 - 2)" [ntok [], ntok [depth 2], ntok []] (False, Nothing, Just 0)
    row "... at depth 3 -> the token carries 1 (3 - 2, CAVEAT-MINT-5b)" [ntok [], ntok [depth 3], ntok []] (False, Nothing, Just 1)
    row "... at depth 1 -> denied (the mint would stand two hops below it)" [ntok [], ntok [depth 1], ntok []] (True, Nothing, Just 0)
    row "the least term over the chain: leaf 5, the link above it 2 -> 0" [ntok [depth 5], ntok [depth 2]] (False, Nothing, Just 0)
    row "leaf no_delegation -> denied, depth 0" [ntok [nodeleg]] (True, Nothing, Just 0)
    row "the ttl bound is the least max_delegation_ttl over the chain, and is not a depth" [ntok [ttl 60000], ntok [ttl 30000]] (False, Just 30000, Nothing)
    row "a denial keeps the ttl (Am. 5): no_delegation with max_delegation_ttl 5000" [ntok [nodeleg, ttl 5000]] (True, Just 5000, Just 0)
    row "a caveat not understood on the leaf (an unknown key) -> denied" [ntok [("x_unknown", VBool True)]] (True, Nothing, Just 0)

  describe "N R request (step 2a)" $
    it "refuses a denying chain before step 3, mints an empty ask at depth 0, carries the depth that remains" $ do
      h <- newH False
      let outside = grantOf ["system/other"] ["get"] ["*", "/*/*"] -- not within the client root
      -- ORDER: step 2a precedes step 3.
      (fst <$> request h [] [outside]) `shouldReturn` (403, Just "scope_exceeds_authority")
      (fst <$> request h [depth 0] [outside]) `shouldReturn` (403, Just "capability_denied")
      -- from here no policy entry matches, so the caller's capability is the only scope
      -- bound (step 3 "only enforces bounds that exist")
      Store.unbind (peerStore (hPeer h)) (relPath h "system/capability/policy/default")
      request h [depth 0] [treeGetGrant] `shouldReturn` ((403, Just "capability_denied"), Left ())
      request h [depth 0] [] `shouldReturn` ((200, Nothing), Right (Just 0))
      request h [depth 2] [treeGetGrant] `shouldReturn` ((200, Nothing), Right (Just 1))
      request h [] [treeGetGrant] `shouldReturn` ((200, Nothing), Right Nothing)

  describe "N G register (rule 4's refusal; no oracle row drives it)" $
    it "refuses a non-empty grant under a denying chain, installs nothing, admits an empty one" $ do
      h <- newH False
      let reg name requested cav = do
            let pair = clientTok h [registerGrant, treeGetGrant] (caveatsOf cav)
            sc <$> callAs h pair [] "system/handler" "register" (registerReq name requested)
              (Just (treeGetResource ["system/handler/app/" <> name] []))
          installed name = (/= Nothing) <$> getAt h (relPath h ("app/" <> name))
      reg "n-g1" (Just [treeGetGrant]) [depth 0] `shouldReturn` (403, Just "capability_denied")
      installed "n-g1" `shouldReturn` False
      reg "n-g2" (Just []) [depth 0] `shouldReturn` (200, Nothing)
      reg "n-g3" (Just [treeGetGrant]) [] `shouldReturn` (200, Nothing)
      installed "n-g3" `shouldReturn` True

  describe "N H a handler's own-behalf mints, two hops down (rule 4's stored chain; no oracle row)" $
    it "bounds H2's mint by the caller's depth through G2, G1 and C" $ do
      h <- newH False
      let regAny = grantOf ["system/handler"] ["register"] ["system/handler/app/*"]
          ownReg handlerPat name scope =
            (\o -> (ocStatus o, textField (ocResult o) "code")) <$> registerOnOwnBehalf (hPeer h) handlerPat
              (makeExecute "m1n" (relPath h "system/handler") "register" (registerReq name (Just scope))
                 (Just (treeGetResource ["system/handler/app/" <> name] [])) (idIdentityHash (hOwner h)) Nothing)
      -- the caller holds C (max_delegation_depth 2) and registers H1, minted under C
      sc <$> callAs h (clientTok h [registerGrant] (caveatsOf [depth 2])) [] "system/handler" "register"
        (registerReq "n-h1" (Just [regAny])) (Just (treeGetResource ["system/handler/app/n-h1"] []))
        `shouldReturn` (200, Nothing)
      -- H1 on its own behalf registers H2: chain [G1, C], C at depth 1
      ownReg "app/n-h1" "n-h2" [regAny] `shouldReturn` (200, Nothing)
      -- H2 on its own behalf, a non-empty grant: chain [G2, G1, C], C at depth 2 -> denied
      ownReg "app/n-h2" "n-h3" [regAny] `shouldReturn` (403, Just "capability_denied")
      -- CONTROL: an empty grant scope passes nothing on
      ownReg "app/n-h2" "n-h4" [] `shouldReturn` (200, Nothing)

  describe "N V rule 3's provenance read, through every own-behalf hop (no oracle row)" $
    it "revoking C ends H1's, H2's and H3's grants" $ do
      h <- newH False
      let regAny = grantOf ["system/handler"] ["register"] ["system/handler/app/*"]
          ownReg handlerPat name =
            ocStatus <$> registerOnOwnBehalf (hPeer h) handlerPat
              (makeExecute "m1n" (relPath h "system/handler") "register" (registerReq name (Just [regAny]))
                 (Just (treeGetResource ["system/handler/app/" <> name] [])) (idIdentityHash (hOwner h)) Nothing)
          capC = clientTok h [registerGrant] []
          live pat = do
            now <- nowMsIO
            either Left (const (Right ())) <$> ownGrantVerdict (hPeer h) now pat
      sc <$> callAs h capC [] "system/handler" "register"
        (registerReq "v-h1" (Just [regAny])) (Just (treeGetResource ["system/handler/app/v-h1"] []))
        `shouldReturn` (200, Nothing)
      ownReg "app/v-h1" "v-h2" `shouldReturn` 200
      ownReg "app/v-h2" "v-h3" `shouldReturn` 200
      -- CONTROL: before the revocation H3's grant is live
      live "app/v-h3" `shouldReturn` Right ()
      let c = fst capC
      Store.bind (peerStore (hPeer h)) (Cap.revocationMarkerPath (peerLocal (hPeer h)) (entHash c))
        (makeEntity "system/capability/revocation" (VMap [(VText "token", VBytes (entHash c)), (VText "revoked_at", VUInt 1)]))
      -- H1 (minted under C), H2 (under G1, under C), H3 (three hops below C): every one refused
      live "app/v-h1" `shouldReturn` Left "permission_denied"
      live "app/v-h2" `shouldReturn` Left "permission_denied"
      live "app/v-h3" `shouldReturn` Left "permission_denied"
