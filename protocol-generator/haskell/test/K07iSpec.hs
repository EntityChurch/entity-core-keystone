{-# LANGUAGE OverloadedStrings #-}

-- | Pass 3, K-07i (2026-12-07): core -F Amendment 5 (F14-F17) and Amendment 4 (F-13's
-- row), and -H Amendment 1 (H-4), built at the haskell M1 peer. Each item is a row with
-- a control that proves the input reaches the code.
--
--   A (-F F17, §14.4) a @register@ mints under the authority its access runs under
--      ('RegisterAuthority'): the caller's capability ('Presented', dispatch), the
--      executing handler's own grant ('registerOnOwnBehalf', the in-process seat), or
--      the peer's own act ('registerOwnAct', an explicit state). Not own act and no
--      authority: 403 capability_denied.
--                         → (F-17) (F17-null) (F17-behalf) (F17-seat) (F17-own-no-grant)
--   B (-F F14, §14.1) the naming ('issuedRootsFor') reads the authority this peer
--      stores, in its own namespace only, and names every root it can judge while
--      reporting the entries it cannot ('Naming', 'namingComplete').
--                                                  → (F-14a) (F-14b) (F-14c)
--      F-14 (d) (2026-12-08, core 0.8.4.10 §6.2): an entity whose @data@ is not a map
--      does not decode at either home, so it is listed unjudged ('dataIsMap').
--                                     → (F-14 (d) grants) (F-14 (d) policy) (control)
--   C (-F F15, §14.2) a policy path bound to an entity this peer does not hold
--      matches and is dead ('PolicyDead' 'Nothing'), at authenticate and at
--      @capability:request@'s ceiling.                                     → (F-15)
--   D (-F F16, §14.3) a dead entry's undecodable @ttl_ms@ is absent. No earlier row
--      asserted the token's @expires_at@ (K07fSpec (F12-shapes) asserts the grants
--      only), so it is added.                                              → (F-16)
--   E (-H Amendment 1, §10) the link-type test is exact ('Cap.isCapabilityToken', a
--      string compare); (-F Amendment 4, §13) no runtime code drops a marker; G-6 is
--      not applicable (no handler of this peer applies a grant's terms per path).
--                                                          → (H-4) (F-13)
--
-- F-13 HAS NO CLOCK SEAM TO DRIVE: this peer reads the wall clock at dispatch
-- ('nowMs'). What the row drives instead: its ONE housekeeping that removes anything
-- by a clock — the issuance-record sweep ('sweepIssuedRecords', which takes the clock
-- as an argument) — run at a clock past T1's @expires_at@, then T1 presented at the
-- real clock, which is before its @expires_at@ (the clock "set back").
--
-- H-4: this peer accepts a type definition as a bound @system/type@ entity (tree put,
-- or @register@'s @types@); the row binds one in process declaring @app/receipt@ to
-- extend @system/capability/token@. Nothing in this peer reads @extends@ for a link.
--
-- PLANTS (run 2026-12-07, each restored from a scratch copy of the green file, never
-- from git; named rows red, every other K07i row green):
--   A1 read @Presented Nothing@ as the peer's own act → red: F17-null.
--   A2 run the own-behalf seat's register as own act (no bound) → red: F-17, F17-behalf.
--   A3 read own act as a null authority → red: F-17 (its control), F17-own-no-grant.
--   B1 fail the whole naming on an unjudged entry (name nothing) → red: F-14b, F-14c.
--   B2 drop the unjudged report (read as complete) → red: F-14b, F-14c.
--   C  read a bound, unheld policy entry as no entry → red: F-15.
--   H  accept a link of a type extending the token type (an is-a reading) → red: H-4.
module K07iSpec (spec) where

import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Data.Word (Word64)
import Test.Hspec

import qualified EntityCore.Capability as Cap
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer
  ( Naming (..)
  , Outcome (..)
  , Peer (..)
  , RegisterAuthority (..)
  , namingComplete
  , ownGrantVerdict
  , registerHandler
  , registerOnOwnBehalf
  , registerOwnAct
  , sweepIssuedRecords
  )
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecute)
import FoldFSpec (anyP, handshake, hexI, issuedRel, markerAt, namesFor, presentRaw, q, revokeD)
import PeerHarness
import Rev14Spec (callBy, echoGrant, nowMsIO, policyEntry, requestMint, stc, tok, treeGetGrant)

ping :: Entity
ping = anyP [(VText "ping", VUInt 1)]

reply :: Reply -> (Int, Maybe Text)
reply r = (rStatus r, rCode r)

-- | The client every 'newH' peer is built with (seed 0x62).
clientId :: Identity
clientId = seedIdentity 0x62

-- | H-4's delegate.
dI :: Identity
dI = seedIdentity 0x55

-- ── A: register ───────────────────────────────────────────────────────────────

-- | The EXECUTE the peer (or a handler) builds to register @app/<name>@: the manifest
-- with @extra@, and @requested_scope@ when given. No caller capability.
regExec :: H -> Text -> Maybe [Value] -> [(Value, Value)] -> Entity
regExec h name requested extra =
  makeExecute "k07i" (relPath h "system/handler") "register" params
    (Just (treeGetResource ["system/handler/app/" <> name] [])) (idIdentityHash (hOwner h)) Nothing
  where
    params =
      makeEntity "system/handler/register-request" $
        VMap
          ( (VText "manifest", VMap ([(VText "name", VText name), (VText "operations", VMap [(VText "run", VMap [])])] ++ extra))
              : [(VText "requested_scope", VArray rs) | Just rs <- [requested]]
          )

-- | §14.5's request: @system/tree@ @get@ on @app/*@.
treeGetApp :: Value
treeGetApp = grantOf ["system/tree"] ["get"] ["app/*"]

-- | Handler H at @app/h17@, its own grant (signed, at its pointer) granting @grants@.
installH :: H -> [Value] -> [(Value, Value)] -> IO Entity
installH h grants extra = do
  let g = tok (hOwner h) (hOwner h) Nothing grants extra
  bindAt h "app/h17" (makeEntity "system/handler" (VMap [(VText "interface", VText "system/handler/app/h17"), (VText "internal_scope", VArray grants)]))
  bindAt h "system/capability/grants/app/h17" g
  bindAt h ("system/signature/" <> hexOf (entHash g)) (signEntity (hOwner h) g)
  pure g

-- | What a register of @app/<name>@ left bound: manifest, grant, interface.
installed :: H -> Text -> IO (Bool, Maybe Entity, Bool)
installed h name = do
  let st = peerStore (hPeer h)
  m <- isJust <$> Store.hashAt st (relPath h ("app/" <> name))
  g <- Store.getAt st (relPath h ("system/capability/grants/app/" <> name))
  i <- isJust <$> Store.hashAt st (relPath h ("system/handler/app/" <> name))
  pure (m, g, i)

oc :: Outcome -> (Int, Maybe Text)
oc o = (ocStatus o, textField (ocResult o) "code")

-- | @register@ with an explicit authority, in process, under the handlers handler's
-- own grant as dispatch validates it.
registerWith :: H -> RegisterAuthority -> Entity -> IO (Int, Maybe Text)
registerWith h authority exec = do
  let p = hPeer h
  now <- nowMsIO
  Right own <- ownGrantVerdict p now "system/handler"
  resolve <- Store.snapshotContentFn (peerStore p)
  oc <$> registerHandler p resolve own [] authority exec

-- ── B, C, D: the naming and policy resolution ─────────────────────────────────

-- | A root of the client's, recorded here (the off-protocol road), distinct by @tag@.
recordRoot :: H -> Text -> IO Entity
recordRoot h tag = do
  let t = tok (hOwner h) (hClient h) Nothing [treeGetGrant] [(VText "tag", VText tag)]
  bindAt h (issuedRel t) t
  pure t

-- | The token @who@ receives at authenticate.
authToken :: H -> Identity -> IO Entity
authToken h who = fst . snd <$> handshake h who

grantsOf :: Entity -> [Value]
grantsOf t = case field t "grants" of Just (VArray l) -> l; _ -> []

-- | A peer whose @default@ grants tree get (above the floor), with @setup@ applied.
withDefault :: (H -> IO ()) -> IO H
withDefault setup = do
  h <- newH False
  bindAt h "system/capability/policy/default" (policyEntry "default" [treeGetGrant] [])
  setup h
  pure h

-- | The floor: the grants R receives under an entry granting nothing.
floorGrants :: IO [Value]
floorGrants = do
  h <- withDefault (\h' -> bindAt h' ("system/capability/policy/" <> hexI clientId) (policyEntry (hexI clientId) [] []))
  grantsOf <$> authToken h (hClient h)

-- | @tok@'s fields under any type.
linkAs :: Text -> Identity -> Identity -> Maybe Entity -> [Value] -> Entity
linkAs ty granter grantee parent grants =
  let t = tok granter grantee parent grants []
   in makeEntity ty (entData t)

spec :: Spec
spec = describe "pass 3 K-07i: -F Amendment 5 (F14-F17) and Amendment 4, -H Amendment 1" $ do
  -- ── A ─────────────────────────────────────────────────────────────────────
  describe "A (-F F17): a register mints under the authority its access runs under" $ do
    it "(F-17) H's grant covers register at P and nothing else; H registers at P a handler requesting system/tree get on app/* -> 403 scope_exceeds_authority, nothing installed; control: the peer's own act registers the same -> installed, its grant with no minted_under and no expires_at" $ do
      h <- newH False
      _ <- installH h [grantOf ["system/handler"] ["register"] ["system/handler/app/p17"]] []
      let exec = regExec h "p17" (Just [treeGetApp]) []
      -- H (app/h17) acts on its own behalf: its grant is the authority
      behalf <- oc <$> registerOnOwnBehalf (hPeer h) "app/h17" exec
      afterBehalf <- installed h "p17"
      own <- oc <$> registerOwnAct (hPeer h) exec
      (m, g, i) <- installed h "p17"
      ( behalf
        , afterBehalf
        , own
        , (m, i)
        , fmap (`field` "minted_under") g
        , fmap (`field` "expires_at") g
        , fmap grantsOf g
        )
        `shouldBe` ( (403, Just "scope_exceeds_authority")
                   , (False, Nothing, False)
                   , (200, Nothing)
                   , (True, True)
                   , Just Nothing
                   , Just Nothing
                   , Just [treeGetApp]
                   )

    it "(F17-null) register with a null capability, not the peer's own act -> 403 capability_denied, nothing installed (a requested scope, and an empty-scope compiled handler alike)" $ do
      h <- newH False
      scoped <- registerWith h (Presented Nothing) (regExec h "n17" (Just [treeGetApp]) [])
      afterScoped <- installed h "n17"
      emptyC <- registerWith h (Presented Nothing) (regExec h "n17e" Nothing [])
      afterEmpty <- installed h "n17e"
      (scoped, afterScoped, emptyC, afterEmpty)
        `shouldBe` ( (403, Just "capability_denied")
                   , (False, Nothing, False)
                   , (403, Just "capability_denied")
                   , (False, Nothing, False)
                   )

    it "(F17-behalf) H's grant covers register at P AND system/tree get on app/*, expiring -> installed; the grant's minted_under is H's grant, its expires_at H's, and it validates at dispatch" $ do
      h <- newH False
      now <- nowMsIO
      let ex = now + 3600000
      hg <- installH h [grantOf ["system/handler"] ["register"] ["system/handler/app/b17"], treeGetApp] [(VText "expires_at", VUInt ex)]
      r <- oc <$> registerOnOwnBehalf (hPeer h) "app/h17" (regExec h "b17" (Just [treeGetApp]) [])
      (m, g, i) <- installed h "b17"
      v <- either Left (const (Right ())) <$> ownGrantVerdict (hPeer h) now "app/b17"
      (r, (m, i), g >>= (`bytesField` "minted_under"), g >>= (`uintField` "expires_at"), v)
        `shouldBe` ((200, Nothing), (True, True), Just (entHash hg), Just ex, Right ())

    it "(F17-seat) the own-behalf seat: H's grant covers register at another pattern only, or H has no grant -> 403 capability_denied, nothing installed" $ do
      h <- newH False
      _ <- installH h [grantOf ["system/handler"] ["register"] ["system/handler/app/other"], treeGetApp] []
      elsewhere <- oc <$> registerOnOwnBehalf (hPeer h) "app/h17" (regExec h "s17" (Just [treeGetApp]) [])
      noGrant <- oc <$> registerOnOwnBehalf (hPeer h) "app/none" (regExec h "s17" (Just [treeGetApp]) [])
      afterSeat <- installed h "s17"
      (elsewhere, noGrant, afterSeat)
        `shouldBe` ((403, Just "capability_denied"), (403, Just "capability_denied"), (False, Nothing, False))

    it "(F17-own-no-grant) K9 keys on own act: the peer's own register of a compiled empty-scope handler writes NO grant; control: with an expression_path its (empty) grant is written, no minted_under, and recorded" $ do
      h <- newH False
      compiled <- oc <$> registerOwnAct (hPeer h) (regExec h "k9o" Nothing [])
      (mc, gc, ic) <- installed h "k9o"
      native <- oc <$> registerOwnAct (hPeer h) (regExec h "k9n" Nothing [(VText "expression_path", VText "app/k9n-expr")])
      (mn, gn, inn) <- installed h "k9n"
      rec <- maybe (pure False) (\g -> isJust <$> Store.hashAt (peerStore (hPeer h)) (relPath h (issuedRel g))) gn
      ( compiled, (mc, isNothing gc, ic)
        , native, (mn, fmap grantsOf gn, fmap (`field` "minted_under") gn, inn, rec)
        )
        `shouldBe` ( (200, Nothing), (True, True, True)
                   , (200, Nothing), (True, Just [], Just Nothing, True, True)
                   )

  -- ── B ─────────────────────────────────────────────────────────────────────
  describe "B (-F F14): the naming reads stored authority only, and names what it can" $ do
    -- the entity §14.5 drives: minted_under a text string
    let bad = policyEntry (hexI q) [] [(VText "minted_under", VText "not-a-hash")]
    it "(F-14a) R holds T1, recorded; the entity is bound at an app/ path and under another peer's namespace -> the naming includes T1 and is complete" $ do
      h <- newH False
      t1 <- recordRoot h "f14a"
      bindAt h "app/f14" bad
      Store.bind (peerStore (hPeer h)) ("/" <> idPeerId q <> "/system/capability/grants/app/f14") bad
      n <- namesFor h (hClient h)
      (entHash t1 `elem` map entHash (namedRoots n), namingComplete n, unjudgedPaths n)
        `shouldBe` (True, True, [])

    it "(F-14b) the same entity at a policy path -> the naming includes T1 and reports itself incomplete, the path listed" $ do
      h <- newH False
      t1 <- recordRoot h "f14b"
      bindAt h ("system/capability/policy/" <> hexI q) bad
      n <- namesFor h (hClient h)
      (entHash t1 `elem` map entHash (namedRoots n), namingComplete n, unjudgedPaths n)
        `shouldBe` (True, False, [relPath h ("system/capability/policy/" <> hexI q)])

    it "(F-14c) a policy path bound to a hash the peer does not hold -> T1 named, the naming incomplete, the path listed" $ do
      h <- newH False
      t1 <- recordRoot h "f14c"
      let never = anyP [(VText "never", VText "stored")]
      Store.bindUnheldForTest (peerStore (hPeer h)) (relPath h ("system/capability/policy/" <> hexI q)) (entHash never)
      n <- namesFor h (hClient h)
      (entHash t1 `elem` map entHash (namedRoots n), namingComplete n, unjudgedPaths n)
        `shouldBe` (True, False, [relPath h ("system/capability/policy/" <> hexI q)])

    -- F-14 (c) as entity-core-formalization's FM-07d-1 states it (WithdrawalJudgeRenamed): a
    -- withdrawal is complete only after a naming that REPORTS ITSELF COMPLETE; an entry whose bytes
    -- return is judged by naming again. RED BEFORE (2026-12-07): the naming failed closed, naming nothing.
    it "(F-14c formalization) a grant minted under T1, T1's record dropped, the grant unheld -> T1 not named, incomplete; the bytes return -> T1 named, complete; T1 revoked -> nothing named, complete" $ do
      h <- newH False
      let st = peerStore (hPeer h)
          t1 = tok (hOwner h) (hClient h) Nothing [treeGetGrant] [(VText "tag", VText "f14c-form")]
          g = tok (hOwner h) (hOwner h) Nothing [] [(VText "minted_under", VBytes (entHash t1))]
          gp = relPath h "system/capability/grants/app/f14c"
      Store.putEntity st t1 -- held, no issuance record
      Store.bindUnheldForTest st gp (entHash g)
      n1 <- namesFor h (hClient h)
      Store.putEntity st g -- the bytes return
      n2 <- namesFor h (hClient h)
      bindAt h ("system/capability/revocations/" <> hexOf (entHash t1))
        (makeEntity "system/capability/revocation" (VMap [(VText "token", VBytes (entHash t1)), (VText "revoked_at", VUInt 1)]))
      n3 <- namesFor h (hClient h)
      ( (entHash t1 `elem` map entHash (namedRoots n1), namingComplete n1, unjudgedPaths n1)
        , (map entHash (namedRoots n2), namingComplete n2)
        , (namedRoots n3, namingComplete n3) )
        `shouldBe` ((False, False, [gp]), ([entHash t1], True), ([], True))

    -- K-07i-1 alignment AL-D: an entry at an authority home that does not decode, whose
    -- minted_under is bytes, is LISTED unjudged and its root still NAMED (F14).
    -- RED BEFORE (haskell's K-07i-1 build): judged, the naming complete.
    it "(K-07i-AL-D) an undecodable policy entry minted under T1 -> T1 named, the naming incomplete, the path listed" $ do
      h <- newH False
      let st = peerStore (hPeer h)
          t1 = tok (hOwner h) (hClient h) Nothing [treeGetGrant] [(VText "tag", VText "ald")]
          pr = "system/capability/policy/k07i-ald"
      Store.putEntity st t1
      bindAt h pr (makeEntity "system/capability/policy-entry" (VMap
        [ (VText "peer_pattern", VText "k07i-ald"), (VText "grants", VText "not-an-array")
        , (VText "minted_under", VBytes (entHash t1)) ]))
      n <- namesFor h (hClient h)
      (map entHash (namedRoots n), namingComplete n, unjudgedPaths n) `shouldBe` ([entHash t1], False, [relPath h pr])

    -- K-07i-1 alignment: a root carrying minted_under: null is a root (§1.3, K5).
    it "(K-07i-AL) a root whose minted_under is a present null is a root: named, complete" $ do
      h <- newH False
      let st = peerStore (hPeer h)
          t1 = tok (hOwner h) (hClient h) Nothing [treeGetGrant] [(VText "minted_under", VNull)]
          g = tok (hOwner h) (hOwner h) Nothing [] [(VText "minted_under", VBytes (entHash t1))]
      Store.putEntity st t1
      bindAt h "system/capability/grants/app/nr" g
      n <- namesFor h (hClient h)
      (map entHash (namedRoots n), namingComplete n) `shouldBe` ([entHash t1], True)

    -- F-14 (d) (core 0.8.4.10 §6.2 Withdrawal: "one that does not decode (its `data` not a
    -- map included) ... does not stop it"): a @system/capability/token@ whose @data@ is a
    -- CBOR integer, text string or array, at either authority home, is LISTED unjudged and
    -- the naming reports itself incomplete; T1, recorded, is still named.
    -- RED BEFORE (2026-12-08): 'field' reads @minted_under@ of a non-map as absent, so the
    -- entity was judged an own-act root (nothing to name through it) and the naming read
    -- complete.
    let nonMaps = [VUInt 7, VText "not-a-map", VArray [VUInt 1]]
        nonMapAt home = do
          rows <- mapM
            ( \d -> do
                h <- newH False
                t1 <- recordRoot h "f14d"
                let path = home <> "f14d"
                bindAt h path (makeEntity "system/capability/token" d)
                n <- namesFor h (hClient h)
                pure (entHash t1 `elem` map entHash (namedRoots n), namingComplete n, unjudgedPaths n == [relPath h path])
            )
            nonMaps
          rows `shouldBe` replicate (length nonMaps) (True, False, True)
    it "(F-14 (d) grants) a system/capability/token whose data is not a map (integer, text, array) at the grants home -> listed unjudged, the naming incomplete, T1 still named" $
      nonMapAt "system/capability/grants/app/"

    it "(F-14 (d) policy) the same non-map tokens at the policy home -> listed unjudged, the naming incomplete, T1 still named" $
      nonMapAt "system/capability/policy/"

    it "(F-14 (d) control) a well-formed own-act token (map data, no minted_under) at the grants home -> not unjudged, the naming complete, T1 named" $ do
      h <- newH False
      t1 <- recordRoot h "f14d-ok"
      bindAt h "system/capability/grants/app/f14d" (tok (hOwner h) (hOwner h) Nothing [treeGetGrant] [])
      n <- namesFor h (hClient h)
      (entHash t1 `elem` map entHash (namedRoots n), namingComplete n, unjudgedPaths n)
        `shouldBe` (True, True, [])

  -- ── C ─────────────────────────────────────────────────────────────────────
  describe "C (-F F15): a policy entry bound and not held is dead" $
    it "(F-15) default grants above the floor; R's policy path is bound to a hash the peer does not hold -> R authenticates to the FLOOR ONLY and request of default's grant is refused; control: the binding removed -> default's grants, request 200" $ do
      floorG <- floorGrants
      let never = policyEntry (hexI clientId) [treeGetGrant] [(VText "tag", VText "lost")]
          unheld h = Store.bindUnheldForTest (peerStore (hPeer h)) (relPath h ("system/capability/policy/" <> hexI clientId)) (entHash never)
      hDead <- withDefault unheld
      deadG <- grantsOf <$> authToken hDead (hClient hDead)
      deadReq <- stc <$> requestMint hDead [treeGetGrant]
      hNone <- withDefault (const (pure ()))
      noneG <- grantsOf <$> authToken hNone (hClient hNone)
      noneReq <- stc <$> requestMint hNone [treeGetGrant]
      (deadG == floorG, treeGetGrant `elem` deadG, deadReq, treeGetGrant `elem` noneG, noneReq)
        `shouldBe` (True, False, (403, Just "scope_exceeds_authority"), True, (200, Nothing))

  -- ── D ─────────────────────────────────────────────────────────────────────
  describe "D (-F F16): a dead entry's ttl_ms that does not decode is absent" $
    it "(F-16) R's entry is stored with ttl_ms a text string -> the floor only, its token with no expires_at; control: ttl_ms 60000 and grants not an array -> the floor, expires_at = created_at + 60000" $ do
      floorG <- floorGrants
      let entryG = grantOf ["system/tree"] ["put"] ["*", "/*/*"]
          at e h = bindAt h ("system/capability/policy/" <> hexI clientId) e
      hText <- withDefault (at (policyEntry (hexI clientId) [entryG] [(VText "ttl_ms", VText "60000")]))
      tText <- authToken hText (hClient hText)
      hCtl <-
        withDefault
          ( at
              ( makeEntity "system/capability/policy-entry" $
                  VMap [(VText "peer_pattern", VText (hexI clientId)), (VText "grants", VText "not-an-array"), (VText "ttl_ms", VUInt 60000)]
              )
          )
      tCtl <- authToken hCtl (hClient hCtl)
      let lifetime t = (\c e -> e - c) <$> uintField t "created_at" <*> uintField t "expires_at"
      ( grantsOf tText == floorG, field tText "expires_at"
        , grantsOf tCtl == floorG, lifetime tCtl
        )
        `shouldBe` (True, Nothing, True, Just (60000 :: Word64))

  -- ── E ─────────────────────────────────────────────────────────────────────
  describe "E (-H Amendment 1, -F Amendment 4)" $ do
    it "(H-4) C of a type the harness declares to extend system/capability/token, a token's fields, within R -> 403 capability_denied; control: C as a system/capability/token -> served" $ do
      let run ty = do
            h <- newH True
            bindAt h "system/type/app/receipt"
              (makeEntity "system/type" (VMap [(VText "name", VText "app/receipt"), (VText "extends", VText "system/capability/token")]))
            let r = tok (hOwner h) (hClient h) Nothing [echoGrant] []
                c = linkAs ty (hClient h) dI (Just r) [echoGrant]
            (rp, _) <-
              callBy h dI c
                [r, signEntity (hOwner h) r, signEntity (hClient h) c, idPeerEntity (hClient h), idPeerEntity (hOwner h)]
                "system/validate/echo" "echo" ping Nothing
            pure (reply rp)
      extends <- run "app/receipt"
      token <- run "system/capability/token"
      (extends, token, Cap.isCapabilityToken (makeEntity "app/receipt" (VMap []))) `shouldBe` ((403, Just "capability_denied"), (200, Nothing), False)

    -- THE CODES (where §13.1 and the landed text disagree): §13.1 writes "403
    -- capability_denied (revoked)", and for its control "403 capability_denied, whether
    -- or not the marker stays". The landed order (v0.8.4 §6.5 / §5.2a, "revocation is
    -- 403 capability_revoked everywhere", and revocation precedes the issuance record)
    -- answers a marked root 403 capability_revoked, record held or not; only the
    -- unmarked, unrecorded root is 403 capability_denied (root trust). The row asserts
    -- the landed codes; what §13 is about — T1 is REFUSED after the clock steps back,
    -- and the marker outlives the sweep — is asserted either way.
    it "(F-13) R holds T1, revoked; every housekeeping run at a clock past T1's expires_at (its record still held, the marker kept); T1 presented at a clock before it -> refused, 403 capability_revoked; control: the record dropped (the sweep past expires_at + S_MAX) -> 403 capability_revoked with the marker, 403 capability_denied without it" $ do
      h <- newH True
      now <- nowMsIO
      let ex = now + 3600000
          t1 = tok (hOwner h) (hClient h) Nothing [echoGrant] [(VText "expires_at", VUInt ex)]
          pair = (t1, signEntity (hOwner h) t1)
          present = presentRaw h pair "system/validate/echo" "echo" ping Nothing
          recordHeld = isJust <$> Store.hashAt (peerStore (hPeer h)) (relPath h (issuedRel t1))
      bindAt h (issuedRel t1) t1
      servedFirst <- present
      revoked <- revokeD h t1
      sweepIssuedRecords (hPeer h) (ex + 1)
      markerKept <- markerAt h t1
      held <- recordHeld
      afterSweep <- present
      sweepIssuedRecords (hPeer h) (ex + Cap.skewSMax + 1)
      dropped <- not <$> recordHeld
      withMarker <- present
      unbindAt h ("system/capability/revocations/" <> hexOf (entHash t1))
      withoutMarker <- present
      (servedFirst, revoked, markerKept, held, afterSweep, dropped, withMarker, withoutMarker)
        `shouldBe` ( (200, Nothing), (200, Nothing), True, True, (403, Just "capability_revoked")
                   , True, (403, Just "capability_revoked"), (403, Just "capability_denied")
                   )
