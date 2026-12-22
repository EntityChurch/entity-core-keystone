{-# LANGUAGE OverloadedStrings #-}

-- | Pass 2, K-07f-1 (2026-12-07): arch's rulings on -H DRAFT 1, -F Amendment 3 and -G
-- Amendment 1, plus two drifts of ours, built at the haskell M1 peer. Each item is a
-- row with a control that proves the input reaches the code, and a plant.
--
--   K1 (-H H1/H2) every collected chain link is a @system/capability/token@
--      ('Cap.isCapabilityToken'): the chain step of 'Cap.verifyRequest', every
--      'Cap.verifyChain' caller, stored authority ('storedAuthorityLive'), and H2 at
--      'Cap.checkGrantCovers' / 'Cap.checkPathPermission'.
--                                           → (H-1) (H-2) (H-3) (H2-covers)
--   K2 (-F F10) the naming reads no clock: an expired root is named.        → (F-11)
--   K3 (-F F11) the homes of @minted_under@ here are two (register's handler grant,
--      configure's policy entry) and the naming reads both — confirmed by the
--      existing rows (FoldFSpec F3c, F-8; AlignM1Spec A2-naming); no row added.
--   K4 (-F F12) a policy entry that does not decode is DEAD at every reader
--      ('policyEntryDecodes', inside 'matchPolicyEntry').      → (F-12) (F12-shapes)
--   K5 (§1.3) @minted_under: null@ is absent, at every reader and on the presented
--      chain ('Cap.carriesMintedUnder').
--                       → (K5-dispatch) (K5-policy) (K5-naming) (K5-presented)
--   K6 (-F F13) a null caller capability at revoke / configure is no authority.
--      → (K6)
--   K7 (-G G4) the entry dispatch matched is the first passing entry, in order
--      ('Cap.matchedGrant').                                               → (G-5)
--   K8 (our drift 1) the no-grant-scope exception is keyed on the handler's own
--      fields; a compiled body is bound only to a handler this peer installed.
--                                          → (K8-app) (K8-echo) (K8-control)
--   K9 (our drift 3) the peer's own register of a compiled empty-scope handler
--      writes NO grant; a register at a caller's request writes all five.   → (K9)
--
-- PLANTS (run 2026-12-07, each restored from a scratch copy of the green file, never
-- from git; each was red on exactly the rows named, every other K07f row green):
--   K1a drop the type test at all three sites → red: H-1, H-2, H-3.
--   K1b test only the presented capability (the chain's head) → red: H-2.
--   K2  put the expiry filter back on the root in 'issuedRootsFor' → red: F-11.
--   K4  read an undecodable policy entry as absent → red: F-12, F12-shapes.
--   K5a read a present null as carried on the presented chain → red: K5-presented.
--   K5b read a stored null as not decoding ('mintedUnderLink') → red: K5-dispatch,
--       K5-policy, K5-naming.
--   K6  treat a null caller capability as the peer's own act → red: K6 (the revoke
--       marker is written; configure is still refused, later, by §5.6's subset test).
--   K7  select the entry by operations / handlers alone → red: G-5.
--   K8a restrict the exception to installed built-ins → red: K8-app, K8-echo.
--   K8b bind bodies by pattern regardless of installation → red: K8-echo.
--   K9  mint an empty grant at the own install → red: K9.
module K07fSpec (spec) where

import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Data.Word (Word64)
import Test.Hspec

import qualified EntityCore.Capability as Cap
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Naming (..), Outcome (..), Peer (..), capabilityHandler, issuedRootsFor, namingComplete, ownGrantVerdict)
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecute)
import FoldFSpec (anyP, handshake, hexI, markerAt, namesFor, q, revokeD)
import PeerHarness
import Rev14Spec (callBy, echoGrant, nowMsIO, policyEntry, requestMint, stc, tok, treeGetGrant)

ping :: Entity
ping = anyP [(VText "ping", VUInt 1)]

-- | The client every 'newH' peer is built with (seed 0x62): R's policy path is named
-- before the peer exists.
clientId :: Identity
clientId = seedIdentity 0x62

-- | A third and a fourth identity (the delegates of H-1 / H-2).
dI, eI :: Identity
dI = seedIdentity 0x55
eI = seedIdentity 0x58

-- | @tok@'s fields under any type.
linkAs :: Text -> Identity -> Identity -> Maybe Entity -> [Value] -> Entity
linkAs ty granter grantee parent grants =
  let t = tok granter grantee parent grants []
   in makeEntity ty (entData t)

reply :: Reply -> (Int, Maybe Text)
reply r = (rStatus r, rCode r)

-- | The peer's root R to the client, granting echo (recorded when presented).
rootR :: H -> Entity
rootR h = tok (hOwner h) (hClient h) Nothing [echoGrant] []

-- | A stored handler grant at @system/capability/grants/{rel}@, with its signature.
bindOwnGrant :: H -> Text -> Entity -> IO ()
bindOwnGrant h rel g = do
  bindAt h ("system/capability/grants/" <> rel) g
  bindAt h ("system/signature/" <> hexOf (entHash g)) (signEntity (hOwner h) g)

-- | The five @minted_under@ shapes K5 drives.
data MU = MUNull | MUText | MUUInt | MUAbsent | MUBytes deriving (Eq, Show)

muField :: H -> MU -> IO [(Value, Value)]
muField h mu = case mu of
  MUNull -> pure [(VText "minted_under", VNull)]
  MUText -> pure [(VText "minted_under", VText "not-a-hash")]
  MUUInt -> pure [(VText "minted_under", VUInt 7)]
  MUAbsent -> pure []
  MUBytes -> do
    let root = tok (hOwner h) (hClient h) Nothing [echoGrant] [(VText "tag", VText "k5-root")]
    Store.putEntity (peerStore (hPeer h)) root
    pure [(VText "minted_under", VBytes (entHash root))]

-- | A root of the client's, recorded here (the off-protocol road), with @extra@.
recordRoot :: H -> [(Value, Value)] -> IO Entity
recordRoot h extra = do
  let t = tok (hOwner h) (hClient h) Nothing [treeGetGrant] extra
  bindAt h ("system/capability/issued/" <> hexOf (entHash t)) t
  pure t

-- | Grants of the token @who@ receives at authenticate.
authGrants :: H -> Identity -> IO [Value]
authGrants h who = do
  (_, (t, _)) <- handshake h who
  pure (case field t "grants" of Just (VArray l) -> l; _ -> [])

-- | A grant entry; @Nothing@ peers is absent.
grantP :: [Text] -> [Text] -> [Text] -> [Text] -> Maybe [Text] -> [(Value, Value)] -> Value
grantP handlers ops incl excl peers extra =
  VMap
    ( [ (VText "handlers", VMap [(VText "include", VArray (map VText handlers))])
      , (VText "operations", VMap [(VText "include", VArray (map VText ops))])
      , ( VText "resources"
        , VMap ((VText "include", VArray (map VText incl)) : [(VText "exclude", VArray (map VText excl)) | not (null excl)])
        )
      ]
        ++ [(VText "peers", VMap [(VText "include", VArray (map VText ps))]) | Just ps <- [peers]]
        ++ extra
    )

-- | The capability handler, IN PROCESS, as the peer's own code would call it: the
-- peer's own grant validated, frame local, the store as resolver, nothing included.
capOp :: H -> Maybe Entity -> Text -> Entity -> IO (Int, Maybe Text)
capOp h callerCap op params = do
  let p = hPeer h
  now <- nowMsIO
  Right own <- ownGrantVerdict p now "system/capability"
  resolve <- Store.snapshotContentFn (peerStore p)
  let exec = makeExecute "k6" (relPath h "system/capability") op params Nothing (idIdentityHash (hOwner h)) (entHash <$> callerCap)
  o <- capabilityHandler p resolve (peerLocal p) own exec [] callerCap
  pure (ocStatus o, textField (ocResult o) "code")

spec :: Spec
spec = describe "pass 2 K-07f-1: -H, -F Amendment 3, -G Amendment 1, drifts 1 and 3" $ do
  -- ── K1 ────────────────────────────────────────────────────────────────────
  describe "K1 (-H H1/H2): every collected link is a system/capability/token" $ do
    it "(H-1) a presented primitive/any with a token's fields, signed by R's grantee, within R -> 403 capability_denied; control: the same fields as a token -> 200" $ do
      let run ty = do
            h <- newH True
            let r = rootR h
                c = linkAs ty (hClient h) dI (Just r) [echoGrant]
            (rp, _) <-
              callBy h dI c
                [r, signEntity (hOwner h) r, signEntity (hClient h) c, idPeerEntity (hClient h), idPeerEntity (hOwner h)]
                "system/validate/echo" "echo" ping Nothing
            pure (reply rp)
      notToken <- run "primitive/any"
      token <- run "system/capability/token"
      (notToken, token) `shouldBe` ((403, Just "capability_denied"), (200, Nothing))

    it "(H-2) the primitive/any entity as the MIDDLE link of three, the leaf a token -> 403 capability_denied; control: every link a token -> 200" $ do
      let run ty = do
            h <- newH True
            let r = rootR h
                m = linkAs ty (hClient h) dI (Just r) [echoGrant]
                l = tok dI eI (Just m) [echoGrant] []
            (rp, _) <-
              callBy h eI l
                [ r, signEntity (hOwner h) r, m, signEntity (hClient h) m, signEntity dI l
                , idPeerEntity (hClient h), idPeerEntity dI, idPeerEntity (hOwner h)
                ]
                "system/validate/echo" "echo" ping Nothing
            pure (reply rp)
      notToken <- run "primitive/any"
      token <- run "system/capability/token"
      (notToken, token) `shouldBe` ((403, Just "capability_denied"), (200, Nothing))

    it "(H-3) a handler grant whose persisted chain has a primitive/any link -> refused at dispatch-time grant validation, 403 permission_denied; control: the link a token -> dispatched (200)" $ do
      let run ty = do
            h <- newH False
            let x = linkAs ty (hOwner h) (hClient h) Nothing [grantOf ["app/h3"] ["run"] ["*", "/*/*"]]
                g = tok (hOwner h) (hOwner h) Nothing [] [(VText "minted_under", VBytes (entHash x))]
            Store.putEntity (peerStore (hPeer h)) x
            -- core 0.8.4.13 §6.1 step 2 (-J): dispatch runs only the expression the
            -- handler's `expression` records, so the fixture records it (as register
            -- would). Before 2026-12-09 the handler carried no `expression`.
            let lit = makeEntity "compute/literal" (VMap [(VText "value", VUInt 42)])
            bindAt h "app/h3-expr" lit
            bindAt h "app/h3" (makeEntity "system/handler" (VMap [(VText "interface", VText "system/handler/app/h3"), (VText "expression_path", VText "app/h3-expr"), (VText "expression", VBytes (entHash lit))]))
            bindOwnGrant h "app/h3" g
            now <- nowMsIO
            v <- either Left (const (Right ())) <$> ownGrantVerdict (hPeer h) now "app/h3"
            r <- call h [grantOf ["app/h3"] ["run"] ["*", "/*/*"]] "app/h3" "run" ping Nothing
            pure (v, reply r)
      notToken <- run "primitive/any"
      token <- run "system/capability/token"
      (notToken, token)
        `shouldBe` ((Left "permission_denied", (403, Just "permission_denied")), (Right (), (200, Nothing)))

    it "(H2-covers) check_grant_covers / check_path_permission over a primitive/any carrying every token field -> DENY; control: the same as a token -> ALLOW" $ do
      h <- newH False
      let local = peerLocal (hPeer h)
          g = grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]
          as ty = linkAs ty (hOwner h) (hClient h) Nothing [g]
          target = Just (VMap [(VText "targets", VArray [VText "system/capability/revocations/00"])])
          covers ty = Cap.checkGrantCovers [] local (Just local) "system/capability" "revoke" target (Just (as ty))
          path ty = Cap.checkPathPermission local "revoke" "system/capability/revocations/00" (as ty) "system/capability"
      [covers "primitive/any", covers "system/capability/token"] `shouldBe` [Cap.Deny, Cap.Allow]
      [path "primitive/any", path "system/capability/token"] `shouldBe` [False, True]

  -- ── K2 ────────────────────────────────────────────────────────────────────
  describe "K2 (-F F10): the naming reads no clock" $
    it "(F-11) R holds T1 (and an empty-interval root); the clock set past T1's expires_at -> the naming includes both; control: after revoke of T1 it does not" $ do
      h <- newH False
      now <- nowMsIO
      t1 <- recordRoot h [(VText "created_at", VUInt now), (VText "expires_at", VUInt (now + 3600000))]
      t0 <- recordRoot h [(VText "tag", VText "empty"), (VText "created_at", VUInt 10), (VText "expires_at", VUInt 10)]
      let past = now + 2 * 3600000 :: Word64
          names = (\n -> (map entHash (namedRoots n), namingComplete n)) <$> issuedRootsFor (hPeer h) (idIdentityHash (hClient h)) past
      named0 <- names
      revokeD h t1 `shouldReturn` (200, Nothing)
      named1 <- names
      ((\(hs, c) -> (entHash t1 `elem` hs, entHash t0 `elem` hs, c)) named0, (\(hs, c) -> (entHash t1 `elem` hs, c)) named1)
        `shouldBe` ((True, True, True), (False, True))

  -- ── K4 ────────────────────────────────────────────────────────────────────
  describe "K4 (-F F12): a policy entry that does not decode is dead at every reader" $ do
    let entryG = grantOf ["system/tree"] ["put"] ["*", "/*/*"]
        withDefault mEntry = do
          h <- newH False
          bindAt h "system/capability/policy/default" (policyEntry "default" [treeGetGrant] [])
          case mEntry of
            Just e -> bindAt h ("system/capability/policy/" <> hexI (hClient h)) e
            Nothing -> pure ()
          pure h
    it "(F-12) default grants above the floor; R's entry has minted_under a text string -> R authenticates to the FLOOR ONLY, and request of default's grant is refused; control: R's entry removed -> default's grants" $ do
      hFloor <- withDefault (Just (policyEntry (hexI (clientId)) [] []))
      floorG <- authGrants hFloor (hClient hFloor)
      hDead <- withDefault (Just (policyEntry (hexI (clientId)) [entryG] [(VText "minted_under", VText "x")]))
      deadG <- authGrants hDead (hClient hDead)
      deadReq <- stc <$> requestMint hDead [treeGetGrant]
      hNone <- withDefault Nothing
      noneG <- authGrants hNone (hClient hNone)
      noneReq <- stc <$> requestMint hNone [treeGetGrant]
      (deadG == floorG, treeGetGrant `elem` deadG, entryG `elem` deadG, deadReq, treeGetGrant `elem` noneG, noneReq)
        `shouldBe` (True, False, False, (403, Just "scope_exceeds_authority"), True, (200, Nothing))

    it "(F12-shapes) an entry of another type / a policy entry with ttl_ms text / without grants -> the floor only; control: ttl_ms an integer -> the entry's grant" $ do
      let hex = hexI (clientId)
          shapes =
            [ anyP [(VText "peer_pattern", VText hex), (VText "grants", VArray [entryG])]
            , policyEntry hex [entryG] [(VText "ttl_ms", VText "60000")]
            , makeEntity "system/capability/policy-entry" (VMap [(VText "peer_pattern", VText hex)])
            ]
      hFloor <- withDefault (Just (policyEntry hex [] []))
      floorG <- authGrants hFloor (hClient hFloor)
      got <- mapM (\e -> withDefault (Just e) >>= \h -> authGrants h (hClient h)) shapes
      hOk <- withDefault (Just (policyEntry hex [entryG] [(VText "ttl_ms", VUInt 3600000)]))
      okG <- authGrants hOk (hClient hOk)
      (map (== floorG) got, entryG `elem` okG) `shouldBe` (replicate 3 True, True)

  -- ── K5 ────────────────────────────────────────────────────────────────────
  describe "K5 (section 1.3): minted_under: null is absent, at every reader" $ do
    it "(K5-dispatch) a stored handler grant with minted_under null -> admitted, as absent; controls: text / integer -> refused (permission_denied), absent / bytes -> admitted" $ do
      let run mu = do
            h <- newH False
            extra <- muField h mu
            bindOwnGrant h "app/k5" (tok (hOwner h) (hOwner h) Nothing [] extra)
            now <- nowMsIO
            either Left (const (Right ())) <$> ownGrantVerdict (hPeer h) now "app/k5"
      mapM run [MUNull, MUText, MUUInt, MUAbsent, MUBytes]
        `shouldReturn` [Right (), Left "permission_denied", Left "permission_denied", Right (), Right ()]

    it "(K5-policy) the client's policy entry with minted_under null is live (request -> 200); controls: text / integer -> dead (403 scope_exceeds_authority), absent -> 200" $ do
      let run mu = do
            h <- newH False
            extra <- muField h mu
            bindAt h ("system/capability/policy/" <> hexI (hClient h)) (policyEntry (hexI (hClient h)) [echoGrant] extra)
            stc <$> requestMint h [echoGrant]
      mapM run [MUNull, MUText, MUUInt, MUAbsent]
        `shouldReturn` [(200, Nothing), (403, Just "scope_exceeds_authority"), (403, Just "scope_exceeds_authority"), (200, Nothing)]

    -- RE-POINTED 2026-12-07 (-F Amendment 5 F14): the text control WAS an error; it
    -- is now an incomplete naming.
    it "(K5-naming) the naming over a stored grant / policy entry with minted_under null -> complete, nothing named (as absent); controls: text -> incomplete (F14); bytes -> its root named" $ do
      let run at mu = do
            h <- newH False
            extra <- muField h mu
            case at of
              "grant" -> bindOwnGrant h "app/k5n" (tok (hOwner h) (hOwner h) Nothing [] extra)
              _ -> bindAt h ("system/capability/policy/" <> hexI q) (policyEntry (hexI q) [] extra)
            r <- namesFor h (hClient h)
            pure (if not (namingComplete r) then "incomplete" else if null (namedRoots r) then "none" else "named" :: Text)
      rs <- sequence [run at mu | at <- ["grant", "policy" :: Text], mu <- [MUNull, MUText, MUAbsent, MUBytes]]
      rs `shouldBe` concat (replicate 2 ["none", "incomplete", "none", "named"])

    it "(K5-presented) a presented token with minted_under null -> served (200); controls: text / bytes -> 403 capability_denied (carried), absent -> 200" $ do
      let run mu = do
            h <- newH True
            extra <- muField h mu
            let c = tok (hOwner h) (hClient h) Nothing [echoGrant] extra
            reply <$> callAs h (c, signEntity (hOwner h) c) [] "system/validate/echo" "echo" ping Nothing
      mapM run [MUNull, MUText, MUBytes, MUAbsent]
        `shouldReturn` [(200, Nothing), (403, Just "capability_denied"), (403, Just "capability_denied"), (200, Nothing)]

  -- ── K6 ────────────────────────────────────────────────────────────────────
  describe "K6 (-F F13): a null caller capability at revoke / configure is no authority" $
    it "(K6) in process, no capability: revoke -> 403 capability_denied, no marker; configure -> 403 capability_denied, no entry; control: the owner capability -> 200, written" $ do
      let victim = anyP [(VText "k6", VText "victim")]
          revokeP = makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash victim))])
          configureP = policyEntry (hexI q) [] []
          entryAt h = isJust <$> Store.getAt (peerStore (hPeer h)) (relPath h ("system/capability/policy/" <> hexI q))
          run mcap = do
            h <- newH False
            cap <- mcap h
            rv <- capOp h cap "revoke" revokeP
            cf <- capOp h cap "configure" configureP
            m <- markerAt h victim
            w <- entryAt h
            pure (rv, cf, m, w)
          ownerCap h = Store.getAt (peerStore (hPeer h)) (relPath h ("system/capability/policy/" <> hexI (hOwner h)))
      none <- run (const (pure Nothing))
      owner <- run ownerCap
      (none, owner)
        `shouldBe` ( ((403, Just "capability_denied"), (403, Just "capability_denied"), False, False)
                   , ((200, Nothing), (200, Nothing), True, True)
                   )

  -- ── K7 ────────────────────────────────────────────────────────────────────
  describe "K7 (-G G4): the entry dispatch matched is the first passing entry, in order" $
    it "(G-5) grants [B, A]: B scoped away (peers Q) with allowances, A passing with none -> the matched entry is A (no allowances); control: B's peers absent, B first -> B's allowances" $ do
      h <- newH False
      let local = peerLocal (hPeer h)
          allow = [(VText "allowances", VMap [(VText "scope", VText "content_store")])]
          a = grantP ["system/tree"] ["get"] [absPath h "app/*"] [absPath h "app/secret"] Nothing []
          b ps = grantP ["system/tree"] ["get"] [absPath h "app/secret"] [] ps allow
          exec = makeExecute "g5" (relPath h "system/tree") "get" (anyP []) Nothing (idIdentityHash (hClient h)) Nothing
          matched gs = Cap.grAllowances <$> Cap.matchedGrant [] local local exec (fst (capFor h gs)) "system/tree"
      (matched [b (Just [idPeerId q]), a], matched [b Nothing, a])
        `shouldBe` (Just Nothing, Just (Just (VMap [(VText "scope", VText "content_store")])))

  -- ── K8 ────────────────────────────────────────────────────────────────────
  describe "K8 (drift 1): a tree-written compiled handler with no grant scope and no grant -> 501" $ do
    let manifest pat extra = makeEntity "system/handler" (VMap ((VText "interface", VText ("system/handler/" <> pat)) : extra))
        open = [grantOf ["*"] ["*"] ["*", "/*/*"]]
    it "(K8-app) a compiled empty-scope handler written at app/k8, no grant -> 501 unsupported_operation (after check_permission: an uncovered caller is 403 capability_denied)" $ do
      h <- newH False
      bindAt h "app/k8" (manifest "app/k8" [])
      covered <- call h open "app/k8" "run" ping Nothing
      uncovered <- call h [grantOf ["app/other"] ["run"] ["*"]] "app/k8" "run" ping Nothing
      (reply covered, reply uncovered) `shouldBe` ((501, Just "unsupported_operation"), (403, Just "capability_denied"))
    it "(K8-echo) the same entity written at system/validate/echo with conformance OFF -> 501, the echo body does not run; control: --validate installed it -> 200, the params echoed" $ do
      hOff <- newH False
      bindAt hOff "system/validate/echo" (manifest "system/validate/echo" [])
      off <- call hOff open "system/validate/echo" "echo" ping Nothing
      hOn <- newH True
      on <- call hOn open "system/validate/echo" "echo" ping Nothing
      ((reply off, fmap entHash (rResult off) == Just (entHash ping)), (reply on, fmap entHash (rResult on) == Just (entHash ping)))
        `shouldBe` (((501, Just "unsupported_operation"), False), ((200, Nothing), True))
    it "(K8-control) a written handler with a non-empty internal_scope and no grant -> 403 permission_denied; one with an empty internal_scope [] -> 501" $ do
      h <- newH False
      bindAt h "app/k8s" (manifest "app/k8s" [(VText "internal_scope", VArray [grantOf ["system/tree"] ["get"] ["*"]])])
      bindAt h "app/k8e" (manifest "app/k8e" [(VText "internal_scope", VArray [])])
      scoped <- call h open "app/k8s" "run" ping Nothing
      emptyS <- call h open "app/k8e" "run" ping Nothing
      (reply scoped, reply emptyS) `shouldBe` ((403, Just "permission_denied"), (501, Just "unsupported_operation"))

  -- ── K9 ────────────────────────────────────────────────────────────────────
  describe "K9 (drift 3): the peer's own register of a compiled empty-scope handler writes no grant" $
    it "(K9) --validate: system/tree, system/type, system/signature, system/protocol/connect, system/validate/echo have NO grant; controls: system/capability and dispatch-outbound have theirs, and a caller's register of an empty-scope compiled handler writes its (empty) grant" $ do
      h <- newH True
      let st = peerStore (hPeer h)
          grantOfP pat = Store.getAt st (absPath h ("system/capability/grants/" <> pat))
          noScope = ["system/tree", "system/type", "system/signature", "system/protocol/connect", "system/validate/echo"]
      own <- mapM grantOfP noScope
      scoped <- mapM grantOfP ["system/capability", "system/validate/dispatch-outbound"]
      sigs <- mapM (\g -> Store.getAt st (absPath h ("system/signature/" <> hexOf (entHash g)))) [g | Just g <- scoped]
      registerApp h "k9" [] `shouldReturn` 200
      reg <- grantOfP "app/k9"
      ( all isNothing own
        , all isJust scoped
        , all isJust sigs
        , fmap (`field` "grants") reg
        , fmap (isJust . (`bytesField` "minted_under")) reg
        )
        `shouldBe` (True, True, True, Just (Just (VArray [])), Just True)
