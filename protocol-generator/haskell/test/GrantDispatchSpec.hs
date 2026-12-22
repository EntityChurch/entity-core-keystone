{-# LANGUAGE OverloadedStrings #-}

-- | R-d of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — the handler's own grant is
-- validated at DISPATCH (§6.5/§6.8, 0.8.3.13): after check_permission, before the
-- handler step, for every handler. Missing/invalid -> 403 permission_denied; a
-- resolved handler with no runnable body -> 501 unsupported_operation (§6.1,
-- 0.8.3.6).
--
-- Every row goes through the peer's real 'dispatch'. No wire seam unbinds a grant
-- and the oracle implements no 0.8.3.x rule: these are the gate. Each row names
-- its PLANT; row numbers follow the recipe's table. The antecedent (A) must stay
-- green under every plant except the TRAP plant, which is what it exists to catch.
module GrantDispatchSpec (spec) where

import Data.Text (Text)
import Test.Hspec

import Data.Maybe (isJust, isNothing)

import EntityCore.Capability (checkOutboundSubDispatch, checkPathPermission, grantPathFor)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..), admitsNothing, ownGrantVerdict, ownNoScopeHandler, serveBound)
import qualified EntityCore.Store as Store
import PeerHarness

openGrants :: [Value]
openGrants = [grantOf ["*"] ["*"] ["*", "/*/*"]]

ping :: Entity
ping = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])

-- | Status and code of @op@ at @rel@ under the given caller grants.
hit :: H -> [Value] -> Text -> Text -> IO (Int, Maybe Text)
hit h grants rel op = do
  r <- call h grants rel op ping Nothing
  pure (rStatus r, rCode r)

-- | A covered call to a native built-in that HAS a grant, under @grants@: a
-- @revoke@ of a dummy hash at @system/capability@ (internal_scope non-empty; the
-- marker is an idempotent bind-if-absent, so a repeat still answers 200).
-- RE-POINTED 2026-12-07 (alignment round A3): these rows drove the tree, whose own
-- grant was EMPTY — but its grant scope is empty (max_scope does not count, §6.2
-- 0.8.3.27/0.8.3.29), so it now receives NO grant and its absence is the no-scope
-- exception. Before that (until 2026-10-13, B-2) they drove @system/validate/echo@.
scopedBuiltin :: Text
scopedBuiltin = "system/capability"

hitScopedAs :: H -> [Value] -> IO (Int, Maybe Text)
hitScopedAs h grants = do
  r <- call h grants scopedBuiltin "revoke" (makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash ping))])) Nothing
  pure (rStatus r, rCode r)

hitScoped :: H -> IO (Int, Maybe Text)
hitScoped h = hitScopedAs h openGrants

grantAt :: H -> Text -> IO Entity
grantAt h rel = do
  mg <- Store.getAt (peerStore (hPeer h)) (grantPathFor (peerLocal (hPeer h)) rel)
  maybe (fail ("no own grant for " <> show rel)) pure mg

sigPathOf :: Entity -> Text
sigPathOf g = "system/signature/" <> hexOf (entHash g)

-- | Replace the own grant at @rel@ with @tok@, signed by @signer@.
rebindGrant :: H -> Text -> Entity -> Identity -> IO ()
rebindGrant h rel tok signer = do
  bindAt h ("system/capability/grants/" <> rel) tok
  bindAt h (sigPathOf tok) (signEntity signer tok)

tokenWith :: H -> [(Value, Value)] -> Value -> Entity
tokenWith h extra grants =
  makeEntity
    "system/capability/token"
    ( VMap
        ( [ (VText "granter", VBytes (idIdentityHash (hOwner h)))
          , (VText "grantee", VBytes (idIdentityHash (hOwner h)))
          , (VText "grants", grants)
          , (VText "created_at", VUInt 1)
          ]
            ++ extra
        )
    )

outboundParams :: Text -> Text -> Entity
outboundParams target op =
  makeEntity
    "primitive/any"
    (VMap [(VText "target", VText target), (VText "operation", VText op), (VText "value", VMap [])])

-- | 'outboundParams' carrying the §7a.2a reentry credential minted by the CLIENT —
-- the session's authenticated peer (§4.2a) — to the peer: the onward dispatch's
-- destination is the session's peer, a FOREIGN target, so Dimension 4 is decided
-- by this credential's relaxation (§1.4 PD-2).
outboundParamsCred :: H -> Text -> Text -> Entity
outboundParamsCred h target op =
  let cl = hClient h
      sc xs = VMap [(VText "include", VArray (map VText xs))]
      g = VMap [(VText "handlers", sc ["*"]), (VText "resources", sc ["*", "/*/*"]), (VText "operations", sc ["*"]), (VText "peers", sc ["*"])]
      cap =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash cl))
              , (VText "grantee", VBytes (idIdentityHash (hOwner h)))
              , (VText "grants", VArray [g])
              , (VText "created_at", VUInt 1)
              ]
          )
   in makeEntity
        "primitive/any"
        ( VMap
            [ (VText "target", VText target)
            , (VText "operation", VText op)
            , (VText "value", VMap [])
            , (VText "reentry_capability", entityToCbor cap)
            , (VText "reentry_granter", entityToCbor (idPeerEntity cl))
            , (VText "reentry_cap_signature", entityToCbor (signEntity cl cap))
            ]
        )

spec :: Spec
spec = describe "R-d: the handler's own grant is validated at dispatch (§6.5/§6.8, 0.8.3.13)" $ do
  -- (A) antecedent. TRAP PLANT: discard the bootstrap grant's signature again
  -- (`(token, _)` in installBootstrapHandler) — every bootstrap handler then
  -- answers 403 permission_denied, and this row is what says so.
  it "(A) antecedent: valid grant, body present, caller covered -> 200" $ do
    h <- newH True
    hitScoped h `shouldReturn` (200, Nothing)

  -- (1)/(5) a LANGUAGE-NATIVE handler whose grant is absent, caller covered.
  -- PLANT D1: skip validateOwnGrant. PLANT D5: exempt language-native handlers.
  it "(1)/(5) a native handler with NO own grant -> 403 permission_denied" $ do
    h <- newH True
    unbindAt h ("system/capability/grants/" <> scopedBuiltin)
    hitScoped h `shouldReturn` (403, Just "permission_denied")

  -- (2) a valid grant and a caller check_permission refuses -> capability_denied.
  -- Pairs with (1): one code for both would pass either alone.
  it "(2) valid grant, caller NOT covered -> 403 capability_denied" $ do
    h <- newH True
    hit h [grantOf ["system/tree"] ["get"] ["*"]] "system/validate/echo" "echo"
      `shouldReturn` (403, Just "capability_denied")

  -- (3) caller not covered AND grant missing -> capability_denied: validation runs
  -- AFTER check_permission, so a refused caller learns nothing about the grant.
  -- PLANT D3: validate the grant before check_permission.
  it "(3) caller NOT covered and grant missing -> 403 capability_denied (order)" $ do
    h <- newH True
    unbindAt h ("system/capability/grants/" <> scopedBuiltin)
    hitScopedAs h [grantOf ["system/validate/echo"] ["echo"] ["*"]]
      `shouldReturn` (403, Just "capability_denied")

  -- (4) covered caller, no grant AND no body -> permission_denied, never 501, for a
  -- handler that HAS a grant scope. PLANT D4: test the body before the grant.
  -- RE-POINTED 2026-12-07 (K8, our drift 1): this row drove a registered handler with
  -- an EMPTY grant scope and pinned 403. §6.5 item 2's exception is keyed on the
  -- handler's OWN fields (no expression_path, internal_scope absent or empty), not on
  -- who installed it: that handler's absent grant admits nothing and it has no
  -- runnable body, 501 (§6.1). The 403 half now carries an internal_scope.
  it "(4) no grant AND no body: with an internal_scope -> 403 permission_denied, never 501; with no grant scope -> 501 (K8)" $ do
    h <- newH True
    let regG = grantOf ["system/handler"] ["register"] ["*", "/*/*"]
    registerApp h "rd-nobody" [(VText "internal_scope", VArray [regG])] `shouldReturn` 200
    unbindAt h "system/capability/grants/app/rd-nobody"
    scoped <- hit h openGrants "app/rd-nobody" "run"
    registerApp h "rd-noscope" [] `shouldReturn` 200
    unbindAt h "system/capability/grants/app/rd-noscope"
    noScope <- hit h openGrants "app/rd-noscope" "run"
    (scoped, noScope) `shouldBe` ((403, Just "permission_denied"), (501, Just "unsupported_operation"))

  -- (4') antecedent of (4): grant present, no body -> 501 unsupported_operation.
  -- PLANT D4': restore the private spelling 501 no_handler_body.
  it "(4') grant valid, no runnable body -> 501 unsupported_operation" $ do
    h <- newH True
    registerApp h "rd-nobody" [] `shouldReturn` 200
    hit h openGrants "app/rd-nobody" "run" `shouldReturn` (501, Just "unsupported_operation")

  -- R-l′ (SWEEP-RECIPE-0.8.3.13-to-0.8.3.19): a caller check_permission REFUSES,
  -- at a registered handler with a VALID own grant and NO body -> 403
  -- capability_denied, never 501. (4)/(4') drive only covered callers, so an
  -- early-501 plant was caught by one row only. PLANT L1: answer 501 for a
  -- bodiless handler with a valid grant before check_permission.
  it "R-l′ caller NOT covered, valid grant, no body -> 403 capability_denied, never 501" $ do
    h <- newH True
    registerApp h "rd-nobody" [] `shouldReturn` 200
    hit h [grantOf ["system/tree"] ["get"] ["*"]] "app/rd-nobody" "run"
      `shouldReturn` (403, Just "capability_denied")

  -- (6a) grant present, its signature is not: invalid is missing.
  -- PLANT D6a: drop the signature lookup (treat a missing signature as valid).
  it "(6a) grant present, signature ABSENT -> 403 permission_denied" $ do
    h <- newH True
    g <- grantAt h scopedBuiltin
    unbindAt h (sigPathOf g)
    hitScoped h `shouldReturn` (403, Just "permission_denied")

  -- (6b) a grant whose granter is NOT the local identity, signed by the LOCAL key
  -- so only the granter field is wrong. PLANT D6b: drop the granter == local check.
  it "(6b) granter is not the local identity -> 403 permission_denied" $ do
    h <- newH True
    g <- grantAt h scopedBuiltin
    let forged =
          makeEntity
            "system/capability/token"
            ( VMap
                [ (VText "granter", VBytes (idIdentityHash (hClient h)))
                , (VText "grantee", VBytes (idIdentityHash (hOwner h)))
                , (VText "grants", maybe (VArray []) id (field g "grants"))
                , (VText "created_at", VUInt 1)
                ]
            )
    rebindGrant h scopedBuiltin forged (hOwner h)
    hitScoped h `shouldReturn` (403, Just "permission_denied")

  -- (6c) an EXPIRED grant, correctly signed. PLANT D6c: drop the expires_at check.
  it "(6c) an expired grant -> 403 permission_denied" $ do
    h <- newH True
    g <- grantAt h scopedBuiltin
    let tok = tokenWith h [(VText "expires_at", VUInt 2)] (maybe (VArray []) id (field g "grants"))
    rebindGrant h scopedBuiltin tok (hOwner h)
    hitScoped h `shouldReturn` (403, Just "permission_denied")

  -- (6c') the temporal arm's antecedent: the SAME re-minted grant with no expiry
  -- serves, so (6c) is about expires_at and not about the re-mint.
  it "(6c') the same re-minted grant WITHOUT expiry -> 200" $ do
    h <- newH True
    g <- grantAt h scopedBuiltin
    let tok = tokenWith h [] (maybe (VArray []) id (field g "grants"))
    rebindGrant h scopedBuiltin tok (hOwner h)
    hitScoped h `shouldReturn` (200, Nothing)

  -- (6d) a signature entity that NAMES the grant and the local signer but whose
  -- bytes do not verify. Carried from the go vanguard, where plant D6 (drop only
  -- the cryptographic verify) survived every other row: each of them removed or
  -- mis-addressed the signature, so the lookup refused before the verify ran.
  -- PLANT D6d: drop the verifySignature call.
  --
  -- RE-POINTED 2026-10-25 (post-0.8.3.30 C DRAFT 2 §2 items 1, 5a): the store no
  -- longer refuses anything at a pointer and nothing there is permanent, so the
  -- forged signature bound OVER the genuine one REPLACES it, and the handler fails
  -- closed: 403 permission_denied both over the genuine and alone. (From S-10
  -- until C, "over" answered 200 because the store refused the forged bind; that
  -- was the never-displaced rule C deletes.) Plant D6d is caught HERE again:
  -- validateOwnGrant's own read recipe ('signatureAtPointer') is the only check.
  it "(6d) a signature naming grant and local signer with BAD BYTES at the pointer: 403 permission_denied over the genuine and alone (C: it replaces, the handler fails closed)" $ do
    h <- newH True
    g <- grantAt h scopedBuiltin
    let other = signEntity (hOwner h) (makeEntity "primitive/any" (VMap [(VText "x", VUInt 7)]))
        forged =
          makeEntity
            "system/signature"
            ( VMap
                [ (VText "target", VBytes (entHash g))
                , (VText "signer", VBytes (idIdentityHash (hOwner h)))
                , (VText "algorithm", VText "ed25519")
                , (VText "signature", maybe (VBytes "") VBytes (bytesField other "signature"))
                ]
            )
    pre <- hitScoped h
    bindAt h (sigPathOf g) forged
    over <- hitScoped h
    unbindAt h (sigPathOf g)
    bindAt h (sigPathOf g) forged
    alone <- hitScoped h
    (pre, over, alone) `shouldBe` ((200, Nothing), (403, Just "permission_denied"), (403, Just "permission_denied"))

  -- (7) a valid grant whose expression_path names nothing -> 501, never 404.
  -- PLANT D7: restore 404 expression_not_found.
  it "(7) expression_path names nothing -> 501 unsupported_operation (never 404)" $ do
    h <- newH True
    registerApp h "rd-dangling" [(VText "expression_path", VText "app/rd-nothing-here")] `shouldReturn` 200
    hit h openGrants "app/rd-dangling" "run" `shouldReturn` (501, Just "unsupported_operation")

  -- (7b) an expression of a kind this peer cannot evaluate -> 501, same code.
  -- PLANT D7b: restore the private spelling 501 unsupported_expression.
  it "(7b) an expression kind this peer cannot evaluate -> 501 unsupported_operation" $ do
    h <- newH True
    bindAt h "app/rd-expr" (makeEntity "compute/lambda" (VMap [(VText "body", VText "?")]))
    registerApp h "rd-kind" [(VText "expression_path", VText "app/rd-expr")] `shouldReturn` 200
    hit h openGrants "app/rd-kind" "run" `shouldReturn` (501, Just "unsupported_operation")

  -- (7') antecedent of (7)/(7b): a runnable entity-native body answers 200.
  it "(7') antecedent: a compute/literal body -> 200" $ do
    h <- newH True
    bindAt h "app/rd-lit" (makeEntity "compute/literal" (VMap [(VText "value", VUInt 42)]))
    registerApp h "rd-ok" [(VText "expression_path", VText "app/rd-lit")] `shouldReturn` 200
    fst <$> hit h openGrants "app/rd-ok" "run" `shouldReturn` 200

  -- .31 R5 SUPERSEDED: dispatch-outbound's own grant ABSENT is now dispatch's
  -- 403 permission_denied, not the in-body 403 capability_denied it was.
  -- PLANT: same as D1 (skip validation) — the handler then runs with no grant.
  it "R5 superseded: dispatch-outbound with NO own grant -> 403 permission_denied" $ do
    h <- newH True
    unbindAt h "system/capability/grants/system/validate/dispatch-outbound"
    r <- call h openGrants "system/validate/dispatch-outbound" "dispatch" (outboundParams "system/validate/echo" "echo") Nothing
    (rStatus r, rCode r) `shouldBe` (403, Just "permission_denied")

  -- R13 STANDS: a VALID own grant that does not cover the onward dispatch is
  -- capability_denied (§3.3, 0.8.3.13). Antecedent: the covered onward dispatch
  -- passes the gate and reaches the seam (503 — no reentrant connection here).
  -- PLANT: answer permission_denied for the PD-2 gate's refusal.
  it "R13 stands: a valid grant NOT covering the onward dispatch -> 403 capability_denied" $ do
    h <- newH True
    ok' <- call h openGrants "system/validate/dispatch-outbound" "dispatch" (outboundParamsCred h "system/validate/echo" "echo") Nothing
    no <- call h openGrants "system/validate/dispatch-outbound" "dispatch" (outboundParams "system/tree" "put") Nothing
    ((rStatus ok', rCode ok'), (rStatus no, rCode no))
      `shouldBe` ((503, Just "service_unavailable"), (403, Just "capability_denied"))

  -- ── close-out B, B-2: a handler that declares no scope receives no grant ────
  describe "B-2 (close-out B): a built-in that declares no scope receives no grant" $ do
    let noScope = ["system/type", "system/protocol/connect", "system/validate/echo"]
        grantEnt h pat = Store.getAt (peerStore (hPeer h)) (grantPathFor (peerLocal (hPeer h)) pat)
    -- PLANT B2a: mint the empty grant again in installBootstrapHandler.
    it "(B2a) no grant entity is written for an own no-scope handler; a scoped built-in keeps its grant" $ do
      h <- newH True
      -- A3 (2026-12-07): system/tree declares max_scope alone — an empty GRANT
      -- scope — so it is among the absent; it was among the present until then.
      absent <- mapM (fmap isNothing . grantEnt h) (noScope ++ ["system/tree"])
      present <- mapM (fmap isJust . grantEnt h) ["system/capability", "system/handler", "system/validate/dispatch-outbound"]
      (absent, present) `shouldBe` (replicate 4 True, replicate 3 True)
    -- The absence is accepted at dispatch, and reads as admitting NOTHING.
    it "(B2b) its absent grant is accepted at dispatch: echo answers 200" $ do
      h <- newH True
      hit h openGrants "system/validate/echo" "echo" `shouldReturn` (200, Nothing)
    -- PLANT B2c: read the absence as "no ceiling" (serveBoundOf Nothing -> unbounded,
    -- or the stand-in carrying a wildcard grant).
    it "(B2c) the absence admits nothing: empty stand-in, no serve bound, every sub-dispatch refused" $ do
      h <- newH True
      let local = peerLocal (hPeer h)
      Right g <- ownGrantVerdict (hPeer h) 1 "system/validate/echo"
      g `shouldBe` admitsNothing
      field g "grants" `shouldBe` Just (VArray [])
      mapM (serveBound (hPeer h)) noScope >>= (`shouldBe` replicate 3 Nothing)
      [checkPathPermission local op (relPath h p) g "system/tree" | op <- ["get", "put"], p <- ["app/a", "system/type/x"]]
        `shouldBe` replicate 4 False
      [ checkOutboundSubDispatch local local "system/validate/echo" "echo" 1 (const False) (const Nothing) [] g (treeGetResource [t] []) Nothing
        | t <- ["system/handler/system/validate/echo", "app/a"]
        ]
        `shouldBe` [False, False]
    -- PLANT B2d: accept ANY missing grant (drop the ownNoScopeHandler test).
    -- RE-POINTED 2026-12-07 (K8, our drift 1): until then a REGISTERED no-scope
    -- handler's absent grant was 403 permission_denied (the exception was limited to
    -- the handlers this peer installed). The exception is keyed on the handler's own
    -- fields: no grant scope -> admits nothing, then 501 (no runnable body); a
    -- registered handler WITH an internal_scope whose grant is gone stays 403.
    it "(B2d) the no-scope exception is keyed on the handler's fields: a registered no-scope handler's absence -> 501 (admits nothing); a scoped one's -> 403" $ do
      h <- newH True
      registerApp h "b2-gone" [] `shouldReturn` 200
      unbindAt h "system/capability/grants/app/b2-gone"
      let regG = grantOf ["system/handler"] ["register"] ["*", "/*/*"]
      registerApp h "b2-scoped" [(VText "internal_scope", VArray [regG])] `shouldReturn` 200
      unbindAt h "system/capability/grants/app/b2-scoped"
      gone <- (,) <$> hit h openGrants "app/b2-gone" "run" <*> (fmap entHash <$> ownGrantVerdict (hPeer h) 1 "app/b2-gone")
      scoped <- (,) <$> hit h openGrants "app/b2-scoped" "run" <*> (fmap entHash <$> ownGrantVerdict (hPeer h) 1 "app/b2-scoped")
      (gone, scoped)
        `shouldBe` (((501, Just "unsupported_operation"), Right (entHash admitsNothing)), ((403, Just "permission_denied"), Left "permission_denied"))
      -- A3 (2026-12-07): system/tree IS an own no-scope handler (max_scope does not
      -- count); it read False until then.
      map (ownNoScopeHandler (hPeer h)) ["app/b2-gone", "system/tree", "system/validate/dispatch-outbound", "system/validate/echo"]
        `shouldBe` [False, True, False, True]
      -- the conformance handlers are compiled in only under --validate
      h0 <- newH False
      ownNoScopeHandler (hPeer h0) "system/validate/echo" `shouldBe` False
    -- PLANT B2e: skip the write for an empty grant at a caller's register too.
    it "(B2e) a grant minted at a caller's register is ALWAYS written, even empty, with its parent" $ do
      h <- newH True
      registerApp h "b2-reg" [] `shouldReturn` 200
      Just g <- grantEnt h "app/b2-reg"
      (field g "grants", isJust (bytesField g "minted_under")) `shouldBe` (Just (VArray []), True)
