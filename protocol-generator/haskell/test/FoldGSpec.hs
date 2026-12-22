{-# LANGUAGE OverloadedStrings #-}

-- | Core PROPOSAL-POST-0.8.4-G DRAFT 1 (G1) and PROPOSAL-POST-0.8.4-F Amendment 2
-- (F7's row, F9), 2026-12-07 — the rows a generated peer owes:
--
--   G1 (-G §4) 'Cap.checkPathPermission' matches each grant's @peers@ (absent:
--      @{include:[local_peer_id]}@) against @local_peer_id@, in the SAME grant as
--      @handlers@ / @operations@ / @resources@, by 'checkPermission''s matcher. Every
--      path decision in this peer calls that one function (the listing filter and
--      its @count@, 'checkCallerPath' both halves, the serve bound, row 2's
--      'ownCovers', @revoke@'s marker, @configure@'s policy path), so G1 reaches all.
--                                                     → (G-4) (G-1) (G-2) (G-3)
--   F9 (-F Amendment 2 §11.3) 'issuedRootsFor' walks every stored @minted_under@
--      entry to its root "whatever the state of that chain's other links": an entry
--      its readers refuse (here: an interior link revoked) still names its root.
--      An entry whose chain does not resolve still fails the naming closed.
--      (RE-POINTED 2026-12-07 by -F Amendment 5 F14: such an entry leaves the naming
--      INCOMPLETE, its path listed — no longer an error.)
--                                                     → (F-10) (F9 -> F14, unjudged)
--   F7 (-F Amendment 2 §11.1) a withdrawal of R ends what this peer issued to R, not
--      what a delegator S delegated to R.                                  → (F-9)
--
-- §1's TOKEN, AS THIS PEER BUILDS IT: a root the peer grants X with every dimension
-- @*@ (so @peers@ covers Q), and a child X → R carrying grant A (the paths, minus the
-- secret, @peers@ absent) and grant B (the secret only, @peers {include:[Q]}@), so
-- the chain verifies and dispatch passes on A. Resources are ABSOLUTE: the child's
-- granter is X, and a relative pattern would be read in X's frame.
--
-- WHAT THIS PEER CAN AND CANNOT DRIVE THROUGH DISPATCH (G-2, G-3):
--   * This peer's tree takes its subject from @resource@ only (the URI suffix is not
--     read). A @get@ with @resource@ omitted is the ROOT listing (EXTENSION-TREE
--     §2.2a, BROAD-RESULT), and a @put@ with @resource@ omitted is @400
--     path_required@ (put is resource-REQUIRED). So "get/put of app/secret with
--     resource omitted" has no wire form here. G-2 is driven as its nearest
--     dispatch form — the resource-omitted root listing, whose sole enforcement is
--     the path check — and at the function ('checkCallerPath', the tree's real serve
--     bound) for the literal @get@ of @app/secret@.
--   * G-3's resource-omitted WRITE is driven through @revoke@, which this peer
--     authorizes on the marker path it writes whatever @resource@ names (S-7): a
--     resource-omitted request whose written path only B covers. Plus the function
--     form for the literal @put@ of @app/secret@.
--
-- PLANTS (run 2026-12-07, each restored from git after):
--   (a) the G1 condition deleted from 'Cap.checkPathPermissionIn' → red: G-4 (function),
--       G-4 (row 2, dispatch), G-1, G-2 (root listing), G-2 (function), G-3 (revoke),
--       G-3 (function) — 7 of 7 G rows; every control stays green.
--   (b) the F9 skip restored in 'issuedRootsFor' (an entry 'storedAuthorityLive'
--       refuses is skipped; an unresolved chain skipped) → red: F-10 (T1 not named
--       after L's revoke: Right [] where Right [T1]) and (F9, fail closed) (Right []
--       where an error). F-9 and F-9's control stay green under it (F9 does not
--       decide F-9).
--   Suite after restore: 1226 examples, 0 failures (1215 + 11 here).
module FoldGSpec (spec) where

import Data.Either (isRight)
import Data.Maybe (isJust)
import Data.Text (Text)
import Test.Hspec

import qualified EntityCore.Capability as Cap
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Naming (..), Peer (..), namingComplete, ownGrantVerdict, serveBound)
import qualified EntityCore.Store as Store
import FoldFSpec
  ( anyP
  , handshake
  , hashes
  , hexI
  , issuedRel
  , markerAt
  , namesFor
  , q
  , registerG
  , revokeD
  , runAppD
  , treeGet
  , withPolicy
  )
import PeerHarness
import Rev14Spec (callBy, nowMsIO, policyEntry, registerReq, tok)

-- | X: the root's grantee, who delegates §1's token to R (the harness client).
xI :: Identity
xI = seedIdentity 0x91

-- | Z: R's delegate in F-10.
zI :: Identity
zI = seedIdentity 0x93

-- | S: the delegator in F-9.
sI :: Identity
sI = seedIdentity 0x95

scopeV :: [Text] -> [Text] -> Value
scopeV inc exc = VMap ((VText "include", VArray (map VText inc)) : [(VText "exclude", VArray (map VText exc)) | not (null exc)])

-- | A grant entry; @Nothing@ peers is ABSENT (the default, the local peer).
grantG :: [Text] -> [Text] -> [Text] -> [Text] -> Maybe [Text] -> Value
grantG handlers ops incl excl peers =
  VMap
    ( [ (VText "handlers", scopeV handlers [])
      , (VText "operations", scopeV ops [])
      , (VText "resources", scopeV incl excl)
      ]
        ++ [(VText "peers", scopeV ps []) | Just ps <- [peers]]
    )

-- | B's three @peers@: scoped away to Q, absent (the control), and @*@.
awayQ, absentP, starP :: Maybe [Text]
awayQ = Just [idPeerId q]
absentP = Nothing
starP = Just ["*"]

-- | The chain §6's rows build: the peer → X, every dimension @*@ (its @peers@ covers
-- Q), then X → R carrying @grants@. Answers R's pair and what it carries.
chainTo :: H -> [Value] -> ((Entity, Entity), [Entity])
chainTo h grants =
  let root = tok (hOwner h) xI Nothing [grantG ["*"] ["*"] ["*", "/*/*"] [] starP] []
      child = tok xI (hClient h) (Just root) grants []
   in ((child, signEntity xI child), [root, signEntity (hOwner h) root, idPeerEntity xI])

-- | §1's tree token: A over @dir@ and everything under it except @secret@, B over
-- @secret@ alone with @bPeers@; both carrying @ops@.
treeToken :: H -> [Text] -> Text -> Text -> Maybe [Text] -> ((Entity, Entity), [Entity])
treeToken h ops dir secret bPeers =
  chainTo
    h
    [ grantG ["system/tree"] ops [absPath h dir, absPath h (dir <> "*")] [absPath h secret] absentP
    , grantG ["system/tree"] ops [absPath h secret] [] bPeers
    ]

entryV :: Entity
entryV = anyP [(VText "v", VUInt 1)]

-- | (status, the entries' names, count) of a listing reply.
listing :: Reply -> (Int, Maybe [Text], Maybe Integer)
listing r =
  ( rStatus r
  , do
      res <- rResult r
      VMap kvs <- field res "entries"
      pure [k | (VText k, _) <- kvs]
  , rResult r >>= (`uintField` "count") >>= Just . fromIntegral
  )

has :: Text -> (Int, Maybe [Text], Maybe Integer) -> Bool
has seg (_, es, _) = maybe False (seg `elem`) es

-- | A delegated link @granter → grantee@ under @parent@, created now (never before
-- its parent).
linkUnder :: Identity -> Identity -> Entity -> [Value] -> IO Entity
linkUnder granter grantee parent grants = do
  now <- nowMsIO
  pure $
    makeEntity "system/capability/token" $
      VMap
        [ (VText "granter", VBytes (idIdentityHash granter))
        , (VText "grantee", VBytes (idIdentityHash grantee))
        , (VText "grants", VArray grants)
        , (VText "created_at", VUInt now)
        , (VText "parent", VBytes (entHash parent))
        ]

-- | Re-mint the capability handler's own grant (signed by the peer, signature bound).
rebindOwn :: H -> Text -> [Value] -> IO ()
rebindOwn h pattern grants = do
  let o = hOwner h
      g = tok o o Nothing grants []
  bindAt h ("system/capability/grants/" <> pattern) g
  bindAt h ("system/signature/" <> hexOf (entHash g)) (signEntity o g)

-- | A dummy capability hash for @revoke@ to mark.
victim :: H -> Text -> Entity
victim h t = tok (hOwner h) q Nothing [treeGet] [(VText "tag", VText t)]

revokeReq :: Entity -> Entity
revokeReq t = makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash t))])

spec :: Spec
spec = describe "core -G G1 and -F Amendment 2 (F7 row, F9)" $ do
  -- ── G-4 ───────────────────────────────────────────────────────────────────
  describe "G-4: row 2 — a handler grant scoped away from this peer touches none of its paths" $ do
    it "(G-4) checkPathPermission on a handler grant whose only covering grant has peers {include:[Q]} -> DENY; absent -> ALLOW; {include:[*]} -> ALLOW" $ do
      h <- newH False
      let local = peerLocal (hPeer h)
          own ps = tok (hOwner h) (hOwner h) Nothing [grantG ["system/tree"] ["put"] [absPath h "data/*"] [] ps] []
          verdict ps = Cap.checkPathPermission local "put" (absPath h "data/x") (own ps) "system/tree"
      (verdict awayQ, verdict absentP, verdict starP) `shouldBe` (False, True, True)

    it "(G-4, dispatch) the capability handler's own grant scoped to Q: revoke is 403 capability_denied and no marker lands; absent and * -> 200, marked" $ do
      let run ps = do
            h <- newH False
            rebindOwn h "system/capability" [grantG ["system/tree"] ["put"] ["system/capability/policy/*", "system/capability/revocations/*"] [] ps]
            let t = victim h "g4"
            r <- revokeD h t
            m <- markerAt h t
            pure (r, m)
      away <- run awayQ
      absent <- run absentP
      star <- run starP
      (away, absent, star)
        `shouldBe` (((403, Just "capability_denied"), False), ((200, Nothing), True), ((200, Nothing), True))

  -- ── G-1 ───────────────────────────────────────────────────────────────────
  describe "G-1: a listing omits an entry only a grant scoped away covers" $
    it "(G-1) §1's token, a listing of app/: secret absent and count excludes it; B's peers absent -> listed; {include:[*]} -> listed" $ do
      let run ps = do
            h <- newH False
            mapM_ (\p -> bindAt h p entryV) ["app/x", "app/secret"]
            let (pair, extra) = treeToken h ["get"] "app/" "app/secret" ps
            listing <$> callAs h pair extra "system/tree" "get" (anyP []) (Just (treeGetResource [absPath h "app/"] []))
      away <- run awayQ
      absent <- run absentP
      star <- run starP
      (away, absent, star)
        `shouldBe` ((200, Just ["x"], Just 1), (200, Just ["secret", "x"], Just 2), (200, Just ["secret", "x"], Just 2))

  -- ── G-2 ───────────────────────────────────────────────────────────────────
  describe "G-2: a get that omits resource (sole enforcement)" $ do
    it "(G-2, root listing) resource omitted: the root listing omits secret, which only B covers, and count excludes it; B's peers absent -> listed" $ do
      let run ps = do
            h <- newH False
            bindAt h "secret" entryV
            let (pair, extra) = treeToken h ["get"] "" "secret" ps
            l <- listing <$> callAs h pair extra "system/tree" "get" (anyP []) Nothing
            pure (l, has "secret" l, has "app" l || has "system" l)
      ((s1, _, c1), away, awayOthers) <- run awayQ
      ((s2, _, c2), absent, absentOthers) <- run absentP
      (s1, away, awayOthers, s2, absent, absentOthers, fmap (+ 1) c1 == c2)
        `shouldBe` (200, False, True, 200, True, True, True)

    it "(G-2, function) check_caller_path for get of app/secret under the tree's real serve bound: DENY; B's peers absent -> ALLOW" $ do
      let run ps = do
            h <- newH False
            let ((cap, _), _) = treeToken h ["get"] "app/" "app/secret" ps
                pat = absPath h "system/tree"
            bound <- serveBound (hPeer h) pat
            pure (Cap.checkCallerPath (peerLocal (hPeer h)) "get" (absPath h "app/secret") cap bound pat)
      (,) <$> run awayQ <*> run absentP `shouldReturn` (False, True)

  -- ── G-3 ───────────────────────────────────────────────────────────────────
  describe "G-3: a write that omits resource" $ do
    it "(G-3, revoke) resource omitted, the marker path only B covers: 403 capability_denied and no marker is written; B's peers absent -> 200, written" $ do
      let run ps = do
            h <- newH False
            let t = victim h "g3"
                marker = "system/capability/revocations/" <> hexOf (entHash t)
                (pair, extra) =
                  chainTo
                    h
                    [ grantG ["system/capability"] ["revoke"] [absPath h "system/capability/revocations/*"] [absPath h marker] absentP
                    , grantG ["system/capability"] ["revoke"] [absPath h marker] [] ps
                    ]
            r <- callAs h pair extra "system/capability" "revoke" (revokeReq t) Nothing
            m <- markerAt h t
            pure ((rStatus r, rCode r), m)
      away <- run awayQ
      absent <- run absentP
      (away, absent) `shouldBe` (((403, Just "capability_denied"), False), ((200, Nothing), True))

    it "(G-3, function) check_caller_path for put of app/secret: DENY and the binding is unchanged by any route; B's peers absent -> ALLOW; put with resource omitted is 400 path_required here" $ do
      let run ps = do
            h <- newH False
            bindAt h "app/secret" entryV
            let (pair@(cap, _), extra) = treeToken h ["get", "put"] "app/" "app/secret" ps
                pat = absPath h "system/tree"
                newE = anyP [(VText "v", VUInt 2)]
            bound <- serveBound (hPeer h) pat
            omitted <- callAs h pair extra "system/tree" "put" (anyP [(VText "entity", entityToCbor newE)]) Nothing
            bound2 <- Store.getAt (peerStore (hPeer h)) (absPath h "app/secret")
            pure
              ( Cap.checkCallerPath (peerLocal (hPeer h)) "put" (absPath h "app/secret") cap bound pat
              , (rStatus omitted, rCode omitted)
              , fmap entHash bound2 == Just (entHash entryV)
              )
      away <- run awayQ
      absent <- run absentP
      (away, absent)
        `shouldBe` ((False, (400, Just "path_required"), True), (True, (400, Just "path_required"), True))

  -- ── F-10 ──────────────────────────────────────────────────────────────────
  describe "F-10 (-F Amendment 2 section 11.3, F9): the naming counts an entry its readers refuse" $ do
    it "(F-10) R holds T1; Z registers under L (R -> Z from T1); L revoked (the handler is refused); T1's record dropped -> the naming for R includes T1; control: named before L's revoke, not after T1's" $ do
      h <- withPolicy [treeGet, registerG]
      (_, t1) <- handshake h (hClient h)
      l <- linkUnder (hClient h) zI (fst t1) [registerG]
      (reg, _) <-
        callBy h zI l [signEntity (hClient h) l, fst t1, snd t1, idPeerEntity (hClient h), idPeerEntity (hOwner h)]
          "system/handler" "register" (registerReq "f10" Nothing) (Just (treeGetResource ["system/handler/app/f10"] []))
      (rStatus reg, rCode reg) `shouldBe` (200, Nothing)
      unbindAt h (issuedRel (fst t1))
      now0 <- nowMsIO
      liveBefore <- isRight <$> ownGrantVerdict (hPeer h) now0 "app/f10"
      namedBefore <- namesFor h (hClient h)
      revokeD h l `shouldReturn` (200, Nothing)
      now1 <- nowMsIO
      refusedAfter <- not . isRight <$> ownGrantVerdict (hPeer h) now1 "app/f10"
      recordGone <- not . isJust <$> Store.hashAt (peerStore (hPeer h)) (absPath h (issuedRel (fst t1)))
      namedAfter <- namesFor h (hClient h)
      revokeD h (fst t1) `shouldReturn` (200, Nothing)
      namedFinal <- namesFor h (hClient h)
      let t1h = [hexOf (entHash (fst t1))]
      (liveBefore, refusedAfter, recordGone, hashes namedBefore, hashes namedAfter, hashes namedFinal)
        `shouldBe` (True, True, True, (t1h, True), (t1h, True), ([], True))

    -- INVERTED from Amendment 1's naming (BEFORE: an entry whose persisted chain does
    -- not resolve — one the readers refuse — was SKIPPED, 'Right []'). F9: it still
    -- fails the naming closed. No earlier row asserted the skip; this one pins the error.
    -- RE-POINTED 2026-12-07 (-F Amendment 5 F14, §14.1, which replaces F9's last
    -- sentence): an error (the naming failed closed, nothing named) -> the naming is
    -- INCOMPLETE and lists the entry's path. Still never a skip.
    it "(F9 -> F14, unjudged) a stored entry whose minted_under does not resolve leaves the naming incomplete, its path listed, not a skip" $ do
      h <- newH False
      let missing = tok (hOwner h) (hClient h) Nothing [treeGet] [(VText "tag", VText "never-stored")]
          g = tok (hOwner h) (hOwner h) Nothing [] [(VText "minted_under", VBytes (entHash missing))]
      bindAt h "system/capability/grants/app/f9u" g
      n <- namesFor h (hClient h)
      (namingComplete n, unjudgedPaths n) `shouldBe` (False, [absPath h "system/capability/grants/app/f9u"])

  -- ── F-9 ───────────────────────────────────────────────────────────────────
  describe "F-9 (-F Amendment 2 section 11.1, F7): a withdrawal of a delegate" $ do
    let setup name = do
          h <- withPolicy [treeGet]
          bindAt h ("system/capability/policy/" <> hexI sI) (policyEntry (hexI sI) [registerG] [])
          (_, ts) <- handshake h sI
          l <- linkUnder sI (hClient h) (fst ts) [registerG]
          (reg, _) <-
            callBy h (hClient h) l [signEntity sI l, fst ts, snd ts, idPeerEntity sI, idPeerEntity (hOwner h)]
              "system/handler" "register" (registerReq name Nothing) (Just (treeGetResource ["system/handler/app/" <> name] []))
          (rStatus reg, rCode reg) `shouldBe` (200, Nothing)
          pure (h, fst ts, l)
        withdraw h who = do
          bindAt h ("system/capability/policy/" <> hexI who) (policyEntry (hexI who) [] [])
          Naming named [] <- namesFor h who
          revokes <- mapM (revokeD h) named
          pure (map (hexOf . entHash) named, all (== (200, Nothing)) revokes)
    it "(F-9) S holds T_S, delegates L to R, R registers under L; R withdrawn -> R's naming is empty and the dispatch is served; control: revoke of L -> 403 permission_denied" $ do
      (h, _, l) <- setup "f9"
      (namedR, okR) <- withdraw h (hClient h)
      served <- runAppD h "f9"
      revokeD h l `shouldReturn` (200, Nothing)
      refused <- runAppD h "f9"
      (namedR, okR, served, refused)
        `shouldBe` ([], True, (501, Just "unsupported_operation"), (403, Just "permission_denied"))
    it "(F-9 control) a withdrawal of S names T_S and ends the handler R registered under L: 403 permission_denied" $ do
      (h, ts, _) <- setup "f9s"
      served <- runAppD h "f9s"
      (namedS, okS) <- withdraw h sI
      refused <- runAppD h "f9s"
      (served, namedS, okS, refused)
        `shouldBe` ((501, Just "unsupported_operation"), [hexOf (entHash ts)], True, (403, Just "permission_denied"))
