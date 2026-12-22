{-# LANGUAGE OverloadedStrings #-}

-- | The M1 alignment round (2026-12-07) — four readings the five M1 peers are aligned
-- on, each a row with a control that proves the input reaches the code, and a plant:
--
--   A1 (§6.2 0.8.3.42) @revoke@ and @configure@ call @check_grant_covers@ as §6.2 names
--      it — 'Cap.checkGrantCovers', §5.2 transcribed — on P =
--      @system/capability/revocations/{hex(token)}@ / @system/capability/policy/{peer_pattern}@.
--      BEFORE: the near-twin 'Cap.checkPathPermissionIn' (§6.3). After -G G1 the two
--      agree on every input but one: the target handler's @constraint_keys@ (§5.6:
--      "At @check_grant_covers@ the target handler is the one its @handler_path@
--      names") — the path check read the TREE's (none). → (A1-revoke) (A1-configure)
--      (A1-function) (A1-constraint_keys)
--   A2 (-F §11.3 + F6; the non-bytes case is OUR fail-closed reading) a stored entry
--      whose @minted_under@ is present and not a byte string DOES NOT DECODE: both
--      readers refuse it (handler-grant dispatch, policy resolution — one predicate,
--      'storedAuthorityLive'), and the withdrawal naming errors on it.
--      → (A2-dispatch) (A2-policy) (A2-naming)
--   A3 (§6.2 0.8.3.27/0.8.3.29, §6.8 item 1, §6.1 *No runnable body*) the no-grant-scope
--      test reads @requested_scope@ and @internal_scope@ only; @max_scope@ never
--      counts; install and dispatch call ONE predicate ('declaresNoScope').
--      Install outcome changed for exactly one built-in: @system/tree@ (max_scope
--      alone) — BEFORE an empty grant (token, signature, issuance record), AFTER none.
--      → (A3-predicate) (A3-install) (A3-dispatch) (A3-row2)
--   A4 the no-scope exception consults only handlers this peer installed: with
--      conformance off, @system/validate/*@ is not one ('ownNoScopeHandler' gates the
--      conformance table on the flag; it already did — this pins it). → (A4)
--      RE-POINTED 2026-12-07 by K8 (K07fSpec): the exception is keyed on the
--      handler's own fields; installation decides only which handlers have a body.
--      (A4) now answers 501, and P4 below no longer applies.
--
-- PLANTS (run 2026-12-07, each restored from a scratch copy, never from git):
--   P1 drop the @peers@ match inside 'Cap.checkGrantCovers' → red: A1-revoke,
--      A1-configure, A1-function.
--   P1' pass @[]@ (the tree's keys) as @check_grant_covers@'s declared keys at the
--      capability handler → red: A1-constraint_keys.
--   P2 read a non-bytes @minted_under@ as absent ('mintedUnderLink') → red:
--      A2-dispatch, A2-policy, A2-naming.
--   P3 count @max_scope@ again in 'builtinNoGrantScope' → red: A3-predicate,
--      A3-install, A3-dispatch.
--   P4 drop the conformance gate in 'ownNoScopeHandler' → red: A4.
module AlignM1Spec (spec) where

import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Test.Hspec

import qualified EntityCore.Capability as Cap
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Naming (..), Peer (..), admitsNothing, builtinNoGrantScope, declaresNoScope, namingComplete, ownGrantVerdict, ownNoScopeHandler)
import qualified EntityCore.Store as Store
import FoldFSpec (anyP, hexI, markerAt, namesFor, q)
import PeerHarness
import Rev14Spec (echoGrant, nowMsIO, policyEntry, requestMint, stc, tok)

scopeV :: [Text] -> Value
scopeV inc = VMap [(VText "include", VArray (map VText inc))]

-- | A grant entry; @Nothing@ peers is ABSENT (the default, the local peer).
grantG :: [Text] -> [Text] -> [Text] -> Maybe [Text] -> Value
grantG handlers ops incl peers =
  VMap
    ( [ (VText "handlers", scopeV handlers)
      , (VText "operations", scopeV ops)
      , (VText "resources", scopeV incl)
      ]
        ++ [(VText "peers", scopeV ps) | Just ps <- [peers]]
    )

awayQ, absentP, starP :: Maybe [Text]
awayQ = Just [idPeerId q]
absentP = Nothing
starP = Just ["*"]

victim :: Text -> Entity
victim t = anyP [(VText "a1", VText t)]

revokeReq :: Entity -> Entity
revokeReq t = makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash t))])

-- | The caller's root (the peer → the client) carrying @grants@, recorded by 'callAs'.
callCap :: H -> [Value] -> Text -> Text -> Entity -> IO (Int, Maybe Text)
callCap h grants rel op params = do
  r <- callAs h (capFor h grants) [] rel op params Nothing
  pure (rStatus r, rCode r)

policyAt :: H -> Text -> IO Bool
policyAt h pp = isJust <$> Store.getAt (peerStore (hPeer h)) (absPath h ("system/capability/policy/" <> pp))

-- | Bind a peer-signed token at @system/capability/grants/{rel}@ with its signature.
bindOwnGrant :: H -> Text -> Entity -> IO ()
bindOwnGrant h rel g = do
  bindAt h ("system/capability/grants/" <> rel) g
  bindAt h ("system/signature/" <> hexOf (entHash g)) (signEntity (hOwner h) g)

-- | The four @minted_under@ shapes A2 drives: text, integer, absent, valid bytes
-- (naming a valid root held in the content store).
data MU = MUText | MUUInt | MUAbsent | MUBytes deriving (Eq, Show)

muField :: H -> MU -> IO [(Value, Value)]
muField h mu = case mu of
  MUText -> pure [(VText "minted_under", VText "not-a-hash")]
  MUUInt -> pure [(VText "minted_under", VUInt 7)]
  MUAbsent -> pure []
  MUBytes -> do
    let root = tok (hOwner h) (hClient h) Nothing [echoGrant] [(VText "tag", VText "a2-root")]
    Store.putEntity (peerStore (hPeer h)) root
    pure [(VText "minted_under", VBytes (entHash root))]

spec :: Spec
spec = describe "M1 alignment round (A1-A4)" $ do
  -- ── A1 ────────────────────────────────────────────────────────────────────
  describe "A1: revoke and configure call check_grant_covers on the path they write (§6.2, 0.8.3.42)" $ do
    -- Grant 1 passes dispatch (handlers system/capability, the op, resource absent)
    -- and does not cover P; grant 2 covers P and only P, with @ps@ peers.
    it "(A1-revoke) grant 2 covering the marker is scoped to another peer -> 403 capability_denied, no marker; control: its peers absent -> 200, marked" $ do
      let run ps = do
            h <- newH False
            let t = victim "revoke"
            r <-
              callCap h
                [ grantG ["system/capability"] ["revoke"] [absPath h "app/*"] absentP
                , grantG ["system/capability"] ["revoke"] [absPath h "system/capability/revocations/*"] ps
                ]
                "system/capability" "revoke" (revokeReq t)
            m <- markerAt h t
            pure (r, m)
      away <- run awayQ
      absent <- run absentP
      (away, absent) `shouldBe` (((403, Just "capability_denied"), False), ((200, Nothing), True))

    it "(A1-configure) grant 2 covering policy/{peer_pattern} is scoped to another peer -> 403 capability_denied, no entry; control: its peers absent -> 200, written" $ do
      let run ps = do
            h <- newH False
            r <-
              callCap h
                [ grantG ["system/capability"] ["configure"] [absPath h "app/*"] absentP
                , grantG ["system/capability"] ["configure"] [absPath h "system/capability/policy/*"] ps
                ]
                "system/capability" "configure" (policyEntry (hexI q) [] [])
            w <- policyAt h (hexI q)
            pure (r, w)
      away <- run awayQ
      absent <- run absentP
      (away, absent) `shouldBe` (((403, Just "capability_denied"), False), ((200, Nothing), True))

    it "(A1-function) check_grant_covers(system/capability, revoke, {targets:[P]}): peers away -> DENY, absent / * -> ALLOW; no capability, no frame, a capability that is not a token -> DENY" $ do
      h <- newH False
      let local = peerLocal (hPeer h)
          pP = "system/capability/revocations/" <> hexOf (entHash (victim "fn"))
          target = Just (VMap [(VText "targets", VArray [VText pP])])
          capOf ps = fst (capFor h [grantG ["system/capability"] ["revoke"] [absPath h "system/capability/revocations/*"] ps])
          covers frame mcap = Cap.checkGrantCovers [] local frame "system/capability" "revoke" target mcap
          notToken = anyP [(VText "grants", VArray [grantG ["*"] ["*"] ["*", "/*/*"] absentP])]
      [covers (Just local) (Just (capOf ps)) | ps <- [awayQ, absentP, starP]]
        `shouldBe` [Cap.Deny, Cap.Allow, Cap.Allow]
      [covers (Just local) Nothing, covers Nothing (Just (capOf absentP)), covers (Just local) (Just notToken)]
        `shouldBe` [Cap.Deny, Cap.Deny, Cap.Deny]

    -- The one input on which the function called before (the §6.3 path check, whose
    -- target handler is the TREE, declaring no constraint_keys) and check_grant_covers
    -- (the handler handler_path names: system/capability) disagree.
    it "(A1-constraint_keys) system/capability declares constraint_keys [k]: a grant carrying constraints {k} covers the marker -> 200, marked; control: undeclared -> 403 capability_denied at dispatch" $ do
      let run declare = do
            h <- newH False
            Just m <- Store.getAt (peerStore (hPeer h)) (absPath h "system/capability")
            let m' = case entData m of
                  VMap kvs -> makeEntity (entType m) (VMap (kvs ++ [(VText "constraint_keys", VArray [VText "k"])]))
                  _ -> m
            if declare then bindAt h "system/capability" m' else pure ()
            let t = victim "ck"
                g = case grantG ["system/capability"] ["revoke"] [absPath h "system/capability/revocations/*"] absentP of
                  VMap kvs -> VMap (kvs ++ [(VText "constraints", VMap [(VText "k", VUInt 1)])])
                  v -> v
            r <- callCap h [g] "system/capability" "revoke" (revokeReq t)
            mk <- markerAt h t
            pure (r, mk)
      declared <- run True
      undeclared <- run False
      (declared, undeclared) `shouldBe` (((200, Nothing), True), ((403, Just "capability_denied"), False))

  -- ── A2 ────────────────────────────────────────────────────────────────────
  describe "A2: a minted_under present and not a byte string does not decode (-F section 11.3, F6)" $ do
    it "(A2-dispatch) a stored handler grant whose minted_under is text / an integer -> refused (permission_denied); controls: absent -> admitted, valid bytes -> admitted" $ do
      let run mu = do
            h <- newH False
            extra <- muField h mu
            bindOwnGrant h "app/a2" (tok (hOwner h) (hOwner h) Nothing [] extra)
            now <- nowMsIO
            either Left (const (Right ())) <$> ownGrantVerdict (hPeer h) now "app/a2"
      mapM run [MUText, MUUInt, MUAbsent, MUBytes]
        `shouldReturn` [Left "permission_denied", Left "permission_denied", Right (), Right ()]

    it "(A2-policy) the client's policy entry whose minted_under is text / an integer grants nothing (request -> 403 scope_exceeds_authority); controls: absent / valid bytes -> 200" $ do
      let run mu = do
            h <- newH False
            extra <- muField h mu
            bindAt h ("system/capability/policy/" <> hexI (hClient h)) (policyEntry (hexI (hClient h)) [echoGrant] extra)
            stc <$> requestMint h [echoGrant]
      mapM run [MUText, MUUInt, MUAbsent, MUBytes]
        `shouldReturn` [(403, Just "scope_exceeds_authority"), (403, Just "scope_exceeds_authority"), (200, Nothing), (200, Nothing)]

    -- RE-POINTED 2026-12-07 (-F Amendment 5 F14, §14.1): text / integer WAS an error
    -- (the naming failed closed); such an entry is now unjudged — the naming is
    -- incomplete and still names every root it can judge.
    it "(A2-naming) the withdrawal naming over a stored grant / policy entry whose minted_under is text / an integer -> incomplete (F14); controls: absent -> not named, complete; valid bytes -> its root named" $ do
      let run at mu = do
            h <- newH False
            extra <- muField h mu
            case at of
              "grant" -> bindOwnGrant h "app/a2n" (tok (hOwner h) (hOwner h) Nothing [] extra)
              _ -> bindAt h ("system/capability/policy/" <> hexI q) (policyEntry (hexI q) [] extra)
            r <- namesFor h (hClient h)
            pure (if not (namingComplete r) then "incomplete" else if null (namedRoots r) then "none" else "named" :: Text)
      rs <- sequence [run at mu | at <- ["grant", "policy" :: Text], mu <- [MUText, MUUInt, MUAbsent, MUBytes]]
      rs `shouldBe` concat (replicate 2 ["incomplete", "incomplete", "none", "named"])

  -- ── A3 ────────────────────────────────────────────────────────────────────
  describe "A3: max_scope never counts toward the grant scope; install and dispatch use one predicate" $ do
    let x = grantG ["system/tree"] ["get"] ["/*/*"] absentP
    it "(A3-predicate) (internal_scope, max_scope): ([], [x]) -> no grant scope; ([x], [x]) / ([x], none) -> has one; ([], none) -> none; system/tree -> none, system/capability -> has one" $ do
      map builtinNoGrantScope [([], Just [x]), ([x], Just [x]), ([], Nothing), ([x], Nothing)]
        `shouldBe` [True, False, True, False]
      map declaresNoScope ["system/tree", "system/capability"] `shouldBe` [True, False]

    it "(A3-install) system/tree (max_scope alone) is installed with NO grant and no signature; its manifest keeps max_scope; control: system/capability (internal_scope) has its grant" $ do
      h <- newH True
      let st = peerStore (hPeer h)
      treeGrant <- Store.getAt st (absPath h "system/capability/grants/system/tree")
      capGrant <- Store.getAt st (absPath h "system/capability/grants/system/capability")
      Just treeM <- Store.getAt st (absPath h "system/tree")
      (isNothing treeGrant, isJust (field treeM "max_scope"), isNothing (field treeM "internal_scope"), isJust capGrant)
        `shouldBe` (True, True, True, True)

    it "(A3-dispatch) system/tree's grant absent: the no-grant-scope exception (its absent grant admits nothing; a covered get -> 200), NOT 403; control: system/capability's grant absent -> 403 permission_denied" $ do
      h <- newH False
      now <- nowMsIO
      treeV <- ownGrantVerdict (hPeer h) now "system/tree"
      rt <- call h [grantOf ["system/tree"] ["get"] ["*", "/*/*"]] "system/tree" "get" (anyP []) (Just (treeGetResource [absPath h "system/handler/system/tree"] []))
      let treeGet = (rStatus rt, rCode rt)
      unbindAt h "system/capability/grants/system/capability"
      capV <- ownGrantVerdict (hPeer h) now "system/capability"
      capR <- callCap h [grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]] "system/capability" "revoke" (revokeReq (victim "a3"))
      (fmap entHash treeV, treeGet, either Left (const (Right ())) capV, capR)
        `shouldBe` (Right (entHash admitsNothing), (200, Nothing), Left "permission_denied", (403, Just "permission_denied"))

    -- §6.8 row 2: nothing the peer does is on the tree's own behalf (it serves the
    -- caller under the caller's capability and its max_scope bound), so a put still
    -- lands with no grant.
    it "(A3-row2) with no tree grant, a covered put lands (row 1 only: the caller's capability and the max_scope bound)" $ do
      h <- newH False
      let e = anyP [(VText "v", VUInt 3)]
      r <- call h [grantOf ["system/tree"] ["put"] ["*", "/*/*"]] "system/tree" "put" (anyP [(VText "entity", entityToCbor e)]) (Just (treeGetResource [absPath h "app/a3"] []))
      got <- Store.getAt (peerStore (hPeer h)) (absPath h "app/a3")
      ((rStatus r, rCode r), fmap entHash got) `shouldBe` ((200, Nothing), Just (entHash e))

  -- ── A4 ────────────────────────────────────────────────────────────────────
  -- RE-POINTED 2026-12-07 (K8, our drift 1): A4 pinned 403 permission_denied for
  -- this input ("the no-scope exception consults only handlers this peer
  -- installed"). §6.5 item 2's exception is keyed on the handler's own fields, and
  -- §6.1 *No runnable body*: the written manifest has no grant scope and no body (the
  -- echo body is bound only to the handler --validate installed) -> 501. What A4
  -- still pins: ownNoScopeHandler (install's predicate) is False with conformance off.
  describe "A4 (re-pointed by K8): a written system/validate/echo manifest is not an installed handler" $
    it "(A4) conformance OFF: a manifest written at system/validate/echo with no grant -> 501 unsupported_operation (no body bound), not an own no-scope handler; control: conformance ON -> echo 200" $ do
      let run conformance = do
            h <- newH conformance
            if conformance
              then pure ()
              else bindAt h "system/validate/echo" (makeEntity "system/handler" (VMap [(VText "interface", VText "system/handler/system/validate/echo")]))
            r <- call h [grantOf ["*"] ["*"] ["*", "/*/*"]] "system/validate/echo" "echo" (anyP [(VText "ping", VUInt 1)]) Nothing
            pure (ownNoScopeHandler (hPeer h) "system/validate/echo", (rStatus r, rCode r))
      off <- run False
      on <- run True
      (off, on) `shouldBe` ((False, (501, Just "unsupported_operation")), (True, (200, Nothing)))
