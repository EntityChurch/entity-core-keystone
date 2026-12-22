{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

-- | Post-0.8.3.25 core proposal REVISIONS 13 + 14 (M1 round of 2026-10-12): the
-- authority items. "A token grants what it grants": nothing a peer creates on a
-- caller's behalf grants more or lives longer.
--
--   X1  the revocation marker is the landed @{token, reason?, revoked_at}@ again —
--       no @expires_at@ (rev 13 §0.4: a marker is kept).
--   B1  every built-in declares its scope; there is no default self-grant (S-15).
--       A built-in's writes go under its own grant.
--   B2  @register@: the handler grant's @expires_at@ is the presented token's, its
--       @parent@ the token's hash (S-15 rules 2-3).
--   B3  @configure@: the same on the policy entry; the caller cannot set either.
--   B4  the readers check @parent@: dispatch of a handler whose grant's parent is
--       revoked or expired; a mint under an expired / revoked entry (no entry),
--       capped at the entry's @expires_at@.
--   B5  register / configure persist each link (retained), keep each link's verified
--       signature through keep with its granter's identity (C DRAFT 7 item 3c,
--       companion item 20) — and nothing else carried. BEFORE (DRAFT 5): each
--       granter's / grantee's system/peer was stored as a separate step.
--   B7  @revoke@'s resource is the marker path.
--   B8  §6.3 reads a principal capability's resources in its GRANTER's frame.
--   B9  @delegate@: @parent.grantee@ is the caller; the child is bounded by the
--       parent link, not by the presented capability.
--   C   confirmations: raw writes into the capability subtrees are ordinary, and
--       unbinding a marker restores what it revoked.
--
-- Every wire row goes through the peer's REAL 'dispatch' (PeerHarness). Rows marked
-- [RED] failed against the revision-12 build (dev @ 9a04c6a6) before this round's
-- source change; the others are admit twins, guards and positive controls.
module Rev14Spec
  ( spec
    -- helpers shared with Rev15Spec
  , x, nowMsIO, hour, ping, sc, getAt, echoGrant, registerGrant, configureGrant, requestGrant
  , revokeGrant, treeGetGrant, delegateGrant, tok, clientTok, callBy, registerReq, registerUnder
  , grantAt, runApp, revokeTok, policyEntry, clientHex, requestMint, stc, handshakeTok, hasGrant
  ) where

import qualified Data.ByteString as BS
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Data.Time.Clock.POSIX (getPOSIXTime)
import Data.Word (Word64, Word8)
import Test.Hspec

import qualified EntityCore.Capability as Cap
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..), newConn, ownGrantVerdict)
import qualified EntityCore.Store as Store
import EntityCore.Wire (makeExecute)
import PeerHarness

identOf :: Word8 -> Identity
identOf b = either error id (identityOfSeed (BS.replicate 32 b))

x, y :: Identity
x = identOf 0xC4
y = identOf 0xC8

nowMsIO :: IO Word64
nowMsIO = round . (* 1000) <$> getPOSIXTime

hour :: Word64
hour = 3600000

ping :: Entity
ping = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])

sc :: Reply -> (Int, Maybe Text)
sc r = (rStatus r, rCode r)

getAt :: H -> Text -> IO (Maybe Entity)
getAt h = Store.getAt (peerStore (hPeer h))

echoGrant, registerGrant, configureGrant, requestGrant, revokeGrant, treeGetGrant, delegateGrant :: Value
echoGrant = grantOf ["system/validate/echo"] ["echo"] ["*", "/*/*"]
registerGrant = grantOf ["system/handler"] ["register"] ["*", "/*/*"]
configureGrant = grantOf ["system/capability"] ["configure"] ["*", "/*/*"]
requestGrant = grantOf ["system/capability"] ["request"] ["*", "/*/*"]
revokeGrant = grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]
treeGetGrant = grantOf ["system/tree"] ["get"] ["*", "/*/*"]
delegateGrant = grantOf ["system/capability"] ["delegate"] ["*", "/*/*"]

scopeOf :: [Text] -> [Text] -> Value
scopeOf inc exc =
  VMap ((VText "include", VArray (map VText inc)) : [(VText "exclude", VArray (map VText exc)) | not (null exc)])

-- | A grant entry with resource excludes.
grantEx :: [Text] -> [Text] -> [Text] -> [Text] -> Value
grantEx hs ops inc exc =
  VMap [(VText "handlers", scopeOf hs []), (VText "operations", scopeOf ops []), (VText "resources", scopeOf inc exc)]

-- | A token @granter -> grantee@ with @created_at = 1@ and extra fields.
tok :: Identity -> Identity -> Maybe Entity -> [Value] -> [(Value, Value)] -> Entity
tok granter grantee parent grants extra =
  makeEntity "system/capability/token" $
    VMap
      ( [ (VText "granter", VBytes (idIdentityHash granter))
        , (VText "grantee", VBytes (idIdentityHash grantee))
        , (VText "grants", VArray grants)
        , (VText "created_at", VUInt 1)
        ]
          ++ [(VText "parent", VBytes (entHash p)) | Just p <- [parent]]
          ++ extra
      )

-- | The peer's root token to the client, with extra fields (e.g. expires_at).
clientTok :: H -> [Value] -> [(Value, Value)] -> (Entity, Entity)
clientTok h grants extra = let t = tok (hOwner h) (hClient h) Nothing grants extra in (t, signEntity (hOwner h) t)

-- | An EXECUTE authored and signed by @by@ presenting @cap@, carrying exactly @extra@
-- beyond the author's own system/peer and the EXECUTE's signature.
callBy :: H -> Identity -> Entity -> [Entity] -> Text -> Text -> Entity -> Maybe Value -> IO (Reply, [(BS.ByteString, Entity)])
callBy h by cap extra rel op params resource = do
  let exec = makeExecute "r14" (relPath h rel) op params resource (idIdentityHash by) (Just (entHash cap))
      execSig = signEntity by exec
      included = [(idIdentityHash by, idPeerEntity by), (entHash execSig, execSig), (entHash cap, cap)] ++ [(entHash e, e) | e <- extra]
  menv <- dispatchAuthored (hPeer h) (Envelope exec included)
  pure $ case menv of
    Nothing -> (Reply (-1) Nothing Nothing, [])
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (Reply st (res >>= (`textField` "code")) res, envIncluded env)

registerReq :: Text -> Maybe [Value] -> Entity
registerReq name requested =
  makeEntity "system/handler/register-request" $
    VMap
      ( (VText "manifest", VMap [(VText "name", VText name), (VText "operations", VMap [(VText "run", VMap [])])])
          : [(VText "requested_scope", VArray rs) | Just rs <- [requested]]
      )

-- | Register @app/<name>@ presenting the token pair (plus @extra@ carried).
registerUnder :: H -> (Entity, Entity) -> [Entity] -> Text -> Maybe [Value] -> IO (Int, Maybe Text)
registerUnder h pair extra name requested =
  sc <$> callAs h pair extra "system/handler" "register" (registerReq name requested) (Just (treeGetResource ["system/handler/app/" <> name] []))

grantAt :: H -> Text -> IO (Maybe Entity)
grantAt h pattern = getAt h (relPath h ("system/capability/grants/" <> pattern))

grantsOf :: Maybe Entity -> Maybe Value
grantsOf me = me >>= (`field` "grants")

-- | Dispatch @app/<name>:run@ under a fresh token covering it (not the registrant's).
runApp :: H -> Text -> IO (Int, Maybe Text)
runApp h name = sc <$> call h [grantOf ["app/" <> name] ["run"] ["*", "/*/*"]] ("app/" <> name) "run" ping Nothing

revokeTok :: H -> Entity -> IO (Int, Maybe Text)
revokeTok h t =
  sc <$> call h [revokeGrant] "system/capability" "revoke"
    (makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash t))])) Nothing

policyEntry :: Text -> [Value] -> [(Value, Value)] -> Entity
policyEntry pp grants extra =
  makeEntity "system/capability/policy-entry" $
    VMap ([(VText "peer_pattern", VText pp), (VText "grants", VArray grants)] ++ extra)

clientHex :: H -> Text
clientHex h = hexOf (idIdentityHash (hClient h))

-- | @capability:request@ for @grants@ by the client, presenting a token covering
-- request + echo + tree get: (status, code, minted token).
requestMint :: H -> [Value] -> IO (Int, Maybe Text, Maybe Entity)
requestMint h grants = do
  (r, inc) <- callBy h (hClient h) (fst cap) [snd cap, idPeerEntity (hOwner h)] "system/capability" "request"
    (makeEntity "system/capability/request" (VMap [(VText "grants", VArray grants)])) Nothing
  let toks = [e | (_, e) <- inc, entType e == "system/capability/token"]
  pure (rStatus r, rCode r, case toks of [t] -> Just t; _ -> Nothing)
  where
    cap = clientTok h [requestGrant, echoGrant, treeGetGrant] []

stc :: (Int, Maybe Text, Maybe Entity) -> (Int, Maybe Text)
stc (a, b, _) = (a, b)

-- | hello + authenticate as @who@ on a fresh connection; the minted token.
handshakeTok :: H -> Identity -> IO Entity
handshakeTok h who = do
  conn <- newConn
  env <- handshakeEnv (hPeer h) conn who
  case [e | (_, e) <- envIncluded env, entType e == "system/capability/token"] of
    [t] -> pure t
    _ -> error "authenticate: expected exactly one minted token"

hasGrant :: Value -> Entity -> Bool
hasGrant g t = case field t "grants" of Just (VArray l) -> g `elem` l; _ -> False

-- | Re-mint a built-in's own grant (signed by the peer, bound with its signature).
rebindOwnGrant :: H -> Text -> [Value] -> IO ()
rebindOwnGrant h pattern grants = do
  let o = hOwner h
      g = tok o o Nothing grants []
  bindAt h ("system/capability/grants/" <> pattern) g
  bindAt h ("system/signature/" <> hexOf (entHash g)) (signEntity o g)

-- | The built-in declarations this round pins (B1): (pattern, own grant, max_scope).
declared :: H -> [(Text, [Value], Maybe [Value])]
declared _ =
  [ ("system/tree", [], Just [grantOf ["system/tree"] ["get", "put"] ["/*/*"]])
  -- C DRAFT 7 item 3c: no built-in holds a grant over /*/system/signature/* (they
  -- keep through keep). BEFORE (DRAFT 5): both scopes below carried it.
  , ("system/capability", [grantOf ["system/tree"] ["put"] ["system/capability/policy/*", "system/capability/revocations/*"]], Nothing)
  , ( "system/handler"
    , [ grantEx ["system/tree"] ["put"] ["*"] ["system/*"]
      , grantOf ["system/tree"] ["put"] ["system/handler/*", "system/type/*", "system/capability/grants/*"]
      ]
    , Nothing
    )
  , ("system/type", [], Nothing)
  , ("system/protocol/connect", [], Nothing)
  , ("system/validate/echo", [], Nothing)
  ,
    ( "system/validate/dispatch-outbound"
    , [grantOf ["system/validate/echo"] ["echo"] ["system/handler/system/validate/echo"]]
    , Nothing
    )
  ]

spec :: Spec
spec = describe "revisions 13 + 14: a token grants what it grants" $ do
  -- ── X1 ────────────────────────────────────────────────────────────────────
  describe "X1 the revocation marker is landed {token, reason?, revoked_at}" $
    it "[RED] revoke of a resolvable target carrying expires_at binds a marker with no expires_at (and no revoked_by)" $ do
      h <- newH False
      let target = tok (hOwner h) x Nothing [echoGrant] [(VText "expires_at", VUInt 9000000000000)]
      (r, _) <- callBy h (hClient h) (fst (clientTok h [revokeGrant] [])) [snd (clientTok h [revokeGrant] []), idPeerEntity (hOwner h), target]
        "system/capability" "revoke" (makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash target))])) Nothing
      sc r `shouldBe` (200, Nothing)
      Just m <- getAt h (relPath h ("system/capability/revocations/" <> hexOf (entHash target)))
      [k | (VText k, _) <- case entData m of VMap kvs -> kvs; _ -> []] `shouldMatchList` ["token", "revoked_at"]

  -- ── B1 ────────────────────────────────────────────────────────────────────
  describe "B1 every built-in declares its scope; there is no default self-grant" $ do
    -- Close-out B, B-2: a built-in with an empty GRANT scope has NO grant — not an
    -- empty one. A3 (alignment round, 2026-12-07): the grant scope is internal_scope
    -- alone for a built-in; max_scope does not count (§6.2, 0.8.3.27/0.8.3.29), so
    -- the tree, which declares max_scope alone, has none. BEFORE: "the tree declares
    -- max_scope, so it keeps its (empty) grant" (@null g && null ms@ below).
    it "[RED] each built-in's stored own grant is exactly its declaration (the tree has NONE, its reach is max_scope; a no-scope built-in has none)" $ do
      h <- newH True
      got <- mapM (\(pat, _, _) -> (,) pat . grantsOf <$> grantAt h pat) (declared h)
      got `shouldBe` [(pat, if null g then Nothing else Just (VArray g)) | (pat, g, _) <- declared h]
      maxScopes <- mapM (\(pat, _, _) -> (,) pat . (>>= (`field` "max_scope")) <$> getAt h (relPath h pat)) (declared h)
      maxScopes `shouldBe` [(pat, VArray <$> ms) | (pat, _, ms) <- declared h]

    -- RE-POINTED (close-out B, B-2): it had an EMPTY grant; it now has NONE, and
    -- dispatch reads the absence as the stand-in that admits nothing.
    it "[RED] a built-in declaring nothing (system/type) has NO grant, and its absence admits nothing: a tree get under it is refused on every path" $ do
      h <- newH False
      grantAt h "system/type" >>= (`shouldSatisfy` isNothing)
      Right g <- ownGrantVerdict (hPeer h) 1 "system/type"
      field g "grants" `shouldBe` Just (VArray [])
      [Cap.checkPathPermission (peerLocal (hPeer h)) "get" (relPath h p) g "system/tree" | p <- ["system/type/x", "app/a", "system/tree"]]
        `shouldBe` [False, False, False]

    it "[RED] the capability handler writes under its own grant: re-minted EMPTY, configure and revoke are 403 capability_denied, nothing written" $ do
      h <- newH False
      rebindOwnGrant h "system/capability" []
      sc <$> call h [configureGrant] "system/capability" "configure" (policyEntry (clientHex h) [] []) Nothing
        `shouldReturn` (403, Just "capability_denied")
      getAt h (relPath h ("system/capability/policy/" <> clientHex h)) >>= (`shouldSatisfy` isNothing)
      let target = tok (hOwner h) x Nothing [] []
      revokeTok h target `shouldReturn` (403, Just "capability_denied")
      getAt h (relPath h ("system/capability/revocations/" <> hexOf (entHash target))) >>= (`shouldSatisfy` isNothing)

    it "[RED] the handlers handler writes under its own grant: re-minted EMPTY, register is 403 capability_denied, nothing bound" $ do
      h <- newH False
      rebindOwnGrant h "system/handler" []
      sc <$> call h [registerGrant] "system/handler" "register" (registerReq "b1h" Nothing) (Just (treeGetResource ["system/handler/app/b1h"] []))
        `shouldReturn` (403, Just "capability_denied")
      getAt h (relPath h "app/b1h") >>= (`shouldSatisfy` isNothing)

    it "admit twin: with the declared grants, configure, revoke and register succeed" $ do
      h <- newH False
      sc <$> call h [configureGrant] "system/capability" "configure" (policyEntry (clientHex h) [] []) Nothing `shouldReturn` (200, Nothing)
      revokeTok h (tok (hOwner h) x Nothing [] []) `shouldReturn` (200, Nothing)
      registerApp h "b1ok" [] `shouldReturn` 200

  -- ── B2 ────────────────────────────────────────────────────────────────────
  describe "B2 S-15 at register: expires_at and parent are the presented token's" $ do
    it "[RED] under a token with expires_at E: the grant is exactly the requested scope, expires_at = E, parent = the token" $ do
      h <- newH True
      now <- nowMsIO
      let e = now + hour
          pair@(t, _) = clientTok h [registerGrant, echoGrant] [(VText "expires_at", VUInt e)]
      registerUnder h pair [] "b2e" (Just [echoGrant]) `shouldReturn` (200, Nothing)
      Just g <- grantAt h "app/b2e"
      field g "grants" `shouldBe` Just (VArray [echoGrant])
      uintField g "expires_at" `shouldBe` Just e
      bytesField g "minted_under" `shouldBe` Just (entHash t)

    it "[RED] under a token with no expires_at: the grant has none, and parent = the token" $ do
      h <- newH True
      let pair@(t, _) = clientTok h [registerGrant] []
      registerUnder h pair [] "b2n" Nothing `shouldReturn` (200, Nothing)
      Just g <- grantAt h "app/b2n"
      uintField g "expires_at" `shouldBe` Nothing
      bytesField g "minted_under" `shouldBe` Just (entHash t)
      field g "grants" `shouldBe` Just (VArray [])

    it "the peer's own registrations (the built-ins) carry no parent and no expires_at" $ do
      h <- newH True
      gs <- mapM (\(pat, _, _) -> grantAt h pat) (declared h)
      -- B-2: the four no-scope built-ins (A3, 2026-12-07: system/tree among them;
      -- it was three) have no grant at all; the three others are the peer's own
      -- registrations.
      [(bytesField g "minted_under", uintField g "expires_at") | Just g <- gs] `shouldBe` replicate 3 (Nothing, Nothing)

  -- ── B3 ────────────────────────────────────────────────────────────────────
  describe "B3 S-15 at configure: the entry carries the token's expires_at and parent" $ do
    it "[RED] the stored entry's expires_at = the token's and parent = the token; values the caller supplies are not kept" $ do
      h <- newH False
      now <- nowMsIO
      let e = now + hour
          pair@(t, _) = clientTok h [configureGrant, echoGrant] [(VText "expires_at", VUInt e)]
          supplied = policyEntry (clientHex h) [echoGrant] [(VText "expires_at", VUInt (e + 99)), (VText "minted_under", VBytes (BS.cons 0 (BS.replicate 32 7)))]
      sc <$> callAs h pair [] "system/capability" "configure" supplied Nothing `shouldReturn` (200, Nothing)
      Just en <- getAt h (relPath h ("system/capability/policy/" <> clientHex h))
      uintField en "expires_at" `shouldBe` Just e
      bytesField en "minted_under" `shouldBe` Just (entHash t)

    it "[RED] under a token with no expires_at: the entry has none (a supplied one is dropped), parent = the token" $ do
      h <- newH False
      let pair@(t, _) = clientTok h [configureGrant] []
      sc <$> callAs h pair [] "system/capability" "configure" (policyEntry (clientHex h) [] [(VText "expires_at", VUInt 5)]) Nothing
        `shouldReturn` (200, Nothing)
      Just en <- getAt h (relPath h ("system/capability/policy/" <> clientHex h))
      uintField en "expires_at" `shouldBe` Nothing
      bytesField en "minted_under" `shouldBe` Just (entHash t)

    it "the entry the peer writes itself (default) carries neither" $ do
      h <- newH False
      Just en <- getAt h (relPath h "system/capability/policy/default")
      (field en "expires_at", field en "minted_under") `shouldBe` (Nothing, Nothing)

  -- ── B4 ────────────────────────────────────────────────────────────────────
  describe "B4 the readers check parent (S-7 is_revoked, S-8 validity)" $ do
    -- The two handler-grant rows that stood here (revoked parent -> capability_revoked,
    -- expired -> capability_expired) are superseded by landed 0.8.3.26 §6.8 (every
    -- failing check is 403 permission_denied) and moved to Rev15Spec R2.
    -- RE-POINTED (close-out B, B-2): echo declares no scope and has no grant to
    -- unbind. RE-POINTED again (alignment round A3, 2026-12-07): the tree's grant
    -- scope is empty too (max_scope does not count), so it has none; the capability
    -- handler is a peer-registered built-in that has one.
    it "a peer-registered grant failing presence / signature stays permission_denied (landed section 6.8)" $ do
      h <- newH True
      unbindAt h "system/capability/grants/system/capability"
      let dummy = makeEntity "primitive/any" (VMap [(VText "b4", VUInt 1)])
      sc <$> call h [grantOf ["system/capability"] ["revoke"] ["*", "/*/*"]] "system/capability" "revoke" (makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash dummy))])) Nothing
        `shouldReturn` (403, Just "permission_denied")

    it "[RED] configure an entry under a token, revoke the token: request under that entry mints nothing from it" $ do
      h <- newH False
      let pair@(t, _) = clientTok h [configureGrant, echoGrant] []
      sc <$> callAs h pair [] "system/capability" "configure" (policyEntry (clientHex h) [echoGrant] []) Nothing `shouldReturn` (200, Nothing)
      stc <$> requestMint h [echoGrant] `shouldReturn` (200, Nothing)
      revokeTok h t `shouldReturn` (200, Nothing)
      -- the exact entry still matches and grants nothing (0.8.3.26 §6.2)
      stc <$> requestMint h [echoGrant] `shouldReturn` (403, Just "scope_exceeds_authority")

    it "[RED] the handshake: an entry whose parent is revoked contributes nothing to the minted token" $ do
      h <- newH False
      let pair@(t, _) = clientTok h [configureGrant, echoGrant] []
      sc <$> callAs h pair [] "system/capability" "configure" (policyEntry (clientHex h) [echoGrant] []) Nothing `shouldReturn` (200, Nothing)
      handshakeTok h (hClient h) >>= (`shouldSatisfy` hasGrant echoGrant)
      revokeTok h t `shouldReturn` (200, Nothing)
      handshakeTok h (hClient h) >>= (`shouldSatisfy` not . hasGrant echoGrant)

    it "[RED] an expired entry, or one whose parent does not resolve, grants nothing" $ do
      h <- newH False
      bindAt h ("system/capability/policy/" <> clientHex h) (policyEntry (clientHex h) [echoGrant] [(VText "expires_at", VUInt 2)])
      stc <$> requestMint h [echoGrant] `shouldReturn` (403, Just "scope_exceeds_authority")
      bindAt h ("system/capability/policy/" <> clientHex h) (policyEntry (clientHex h) [echoGrant] [(VText "minted_under", VBytes (BS.cons 0 (BS.replicate 32 0x5A)))])
      stc <$> requestMint h [echoGrant] `shouldReturn` (403, Just "scope_exceeds_authority")
      -- admit twin: the same entry with neither field bounds and admits
      bindAt h ("system/capability/policy/" <> clientHex h) (policyEntry (clientHex h) [echoGrant] [])
      stc <$> requestMint h [echoGrant] `shouldReturn` (200, Nothing)

    it "[RED] a mint under an entry with expires_at is capped at it: request and handshake" $ do
      h <- newH False
      now <- nowMsIO
      let e = now + hour
      bindAt h ("system/capability/policy/" <> clientHex h) (policyEntry (clientHex h) [echoGrant] [(VText "expires_at", VUInt e)])
      (st, _, Just t) <- requestMint h [echoGrant]
      st `shouldBe` 200
      uintField t "expires_at" `shouldBe` Just e
      ht <- handshakeTok h (hClient h)
      uintField ht "expires_at" `shouldBe` Just e

  -- ── B5 ────────────────────────────────────────────────────────────────────
  describe "B5 register / configure persist the chain, its signatures and its peers, and nothing else" $ do
    let chain h =
          let root = tok (hOwner h) x Nothing [registerGrant, configureGrant] []
              leaf = tok x (hClient h) (Just root) [registerGrant, configureGrant] []
           in (root, leaf, [root, signEntity (hOwner h) root, idPeerEntity x, idPeerEntity (hOwner h)])
        stray = signEntity y (makeEntity "primitive/any" (VMap [(VText "stray", VUInt 1)]))
        persisted h root leaf = do
          let st = peerStore (hPeer h)
          links <- mapM (Store.getByHash st . entHash) [root, leaf]
          -- Companion item 20 (DRAFT 7): each link's signature is kept WITH ITS
          -- GRANTER'S identity, and keep stores that identity; so the two granters
          -- are persisted (the leaf grantee, who signs no link, is not asked for).
          -- BEFORE (DRAFT 5): every granter AND grantee system/peer was stored.
          peers <- mapM (Store.getByHash st . idIdentityHash) [hOwner h, x]
          -- The links are retained (C DRAFT 6/7's declared retention), so held.
          heldL <- mapM (Store.held st . entHash) [root, leaf]
          sigs <-
            mapM (\(who, t) -> getAt h ("/" <> idPeerId who <> "/system/signature/" <> hexOf (entHash t))) [(hOwner h, root), (x, leaf)]
          strayB <- Store.getByHash st (entHash stray)
          strayP <- Store.getByHash st (idIdentityHash y)
          pure (map isJust links, map isJust peers, heldL, map isJust sigs, isJust strayB || isJust strayP)
    it "[RED] register under a delegated token: both links (retained), both signatures (kept) and the two granters persist; a stray carried signature does not" $ do
      h <- newH False
      let (root, leaf, extra) = chain h
      registerUnder h (leaf, signEntity x leaf) (extra ++ [stray, idPeerEntity y]) "b5r" Nothing `shouldReturn` (200, Nothing)
      persisted h root leaf `shouldReturn` ([True, True], [True, True], [True, True], [True, True], False)

    it "[RED] configure under a delegated token persists the same" $ do
      h <- newH False
      let (root, leaf, extra) = chain h
      sc <$> callAs h (leaf, signEntity x leaf) (extra ++ [stray, idPeerEntity y]) "system/capability" "configure" (policyEntry (clientHex h) [] []) Nothing
        `shouldReturn` (200, Nothing)
      persisted h root leaf `shouldReturn` ([True, True], [True, True], [True, True], [True, True], False)

  -- ── B7 ────────────────────────────────────────────────────────────────────
  describe "B7 revoke's resource is the marker path" $ do
    let target h = tok (hOwner h) x Nothing [] []
        marker h = relPath h ("system/capability/revocations/" <> hexOf (entHash (target h)))
        revokeWith h g =
          sc <$> call h [g] "system/capability" "revoke"
            (makeEntity "system/capability/revoke-request" (VMap [(VText "token", VBytes (entHash (target h)))])) Nothing
    it "[RED] system/capability:revoke whose resources do not cover the marker path: 403 capability_denied, no marker" $ do
      h <- newH False
      revokeWith h (grantOf ["system/capability"] ["revoke"] ["app/*"]) `shouldReturn` (403, Just "capability_denied")
      getAt h (marker h) >>= (`shouldSatisfy` isNothing)
    it "admit twins: resources system/capability/revocations/* or exactly the marker path: 200 and the marker" $ do
      h <- newH False
      revokeWith h (grantOf ["system/capability"] ["revoke"] ["system/capability/revocations/*"]) `shouldReturn` (200, Nothing)
      getAt h (marker h) >>= (`shouldSatisfy` isJust)
      h2 <- newH False
      revokeWith h2 (grantOf ["system/capability"] ["revoke"] ["system/capability/revocations/" <> hexOf (entHash (target h2))]) `shouldReturn` (200, Nothing)

  -- ── B8 ────────────────────────────────────────────────────────────────────
  describe "B8 section 6.3 reads a principal capability's resources in its granter's frame" $ do
    let foreignCap h res =
          let root = tok (hOwner h) x Nothing [grantOf ["system/tree"] ["get"] ["/*/*"]] []
              leaf = tok x (hClient h) (Just root) [grantOf ["system/tree"] ["get"] res] []
           in (leaf, [root, signEntity (hOwner h) root, signEntity x leaf, idPeerEntity x, idPeerEntity (hOwner h)])
        listing h (cap, extra) = do
          (r, _) <- callBy h (hClient h) cap extra "system/tree" "get" (makeEntity "primitive/any" (VMap [])) (Just (treeGetResource ["app/"] []))
          pure (rStatus r, rResult r >>= (`field` "entries") >>= \case VMap kvs -> Just [k | (VText k, _) <- kvs]; _ -> Nothing)
        getOne h (cap, extra) = sc . fst <$> callBy h (hClient h) cap extra "system/tree" "get" (makeEntity "primitive/any" (VMap [])) (Just (treeGetResource ["app/foo"] []))
    it "[RED] a foreign-granted relative app/*: the listing does not show a local entry the dispatch check refuses" $ do
      h <- newH False
      bindAt h "app/foo" ping
      let c = foreignCap h ["app/*", "/" <> peerLocal (hPeer h) <> "/app/"]
      getOne h c `shouldReturn` (403, Just "capability_denied")
      listing h c `shouldReturn` (200, Just [])
    it "admit twin: the same foreign-granted capability naming /{local}/app/* lists and reads the entry" $ do
      h <- newH False
      bindAt h "app/foo" ping
      let c = foreignCap h ["/" <> peerLocal (hPeer h) <> "/app/*", "/" <> peerLocal (hPeer h) <> "/app/"]
      getOne h c `shouldReturn` (200, Nothing)
      listing h c `shouldReturn` (200, Just ["foo"])

  -- ── B9 ────────────────────────────────────────────────────────────────────
  describe "B9 delegate: the caller holds the parent, and the parent link bounds the child" $ do
    let ownerTok h grants = let o = hOwner h; t = tok o o Nothing grants [] in (t, signEntity o t)
        delegate h presented parentH carried grants = do
          (r, inc) <- callBy h (hOwner h) (fst presented) (snd presented : carried) "system/capability" "delegate"
            (makeEntity "system/capability/delegate-request" (VMap [(VText "grants", VArray grants), (VText "parent", VBytes parentH)])) Nothing
          pure (sc r, [e | (_, e) <- inc, entType e == "system/capability/token"])
    it "[RED] a parent whose grantee is not the caller: 403 capability_denied, nothing minted" $ do
      h <- newH False
      let (parent, psig) = clientTok h [echoGrant] []
      delegate h (ownerTok h [delegateGrant, echoGrant]) (entHash parent) [parent, psig, idPeerEntity (hClient h)] [echoGrant]
        `shouldReturn` ((403, Just "capability_denied"), [])
    it "[RED] a parent that does not resolve: 403 capability_denied" $ do
      h <- newH False
      fst <$> delegate h (ownerTok h [delegateGrant, echoGrant]) (BS.cons 0 (BS.replicate 32 0x5A)) [] [echoGrant]
        `shouldReturn` (403, Just "capability_denied")
    it "[RED] grants beyond the parent link but within the presented capability: 403 scope_exceeds_authority" $ do
      h <- newH False
      let (parent, psig) = ownerTok h [echoGrant]
      fst <$> delegate h (ownerTok h [delegateGrant, echoGrant, treeGetGrant]) (entHash parent) [parent, psig] [treeGetGrant]
        `shouldReturn` (403, Just "scope_exceeds_authority")
    it "[RED] grants within the parent link but beyond the presented capability: 200, the child's parent is the link" $ do
      h <- newH False
      let (parent, psig) = ownerTok h [echoGrant]
      (st, toks) <- delegate h (ownerTok h [delegateGrant]) (entHash parent) [parent, psig] [echoGrant]
      st `shouldBe` (200, Nothing)
      map (`bytesField` "parent") toks `shouldBe` [Just (entHash parent)]

  -- ── confirmations ─────────────────────────────────────────────────────────
  describe "confirm: raw writes into the capability subtrees are ordinary; a marker unbound restores" $ do
    it "tree put under system/capability/{policy,grants,revocations}/ with a covering grant: 200, no content check" $ do
      h <- newH False
      let e = makeEntity "primitive/any" (VMap [(VText "v", VUInt 1)])
          putAt rel = sc <$> call h [grantOf ["system/tree"] ["put"] ["*", "/*/*"]] "system/tree" "put"
            (makeEntity "primitive/any" (VMap [(VText "entity", entityToCbor e)])) (Just (treeGetResource [rel] []))
      mapM putAt ["system/capability/policy/zz", "system/capability/grants/app/zz", "system/capability/revocations/zz"]
        `shouldReturn` replicate 3 (200, Nothing)
    it "revoke a token, then unbind its marker: the token is served again" $ do
      h <- newH True
      let pair@(t, _) = clientTok h [echoGrant] []
          echo = sc <$> callAs h pair [] "system/validate/echo" "echo" ping Nothing
      echo `shouldReturn` (200, Nothing)
      revokeTok h t `shouldReturn` (200, Nothing)
      echo `shouldReturn` (403, Just "capability_revoked")
      unbindAt h ("system/capability/revocations/" <> hexOf (entHash t))
      echo `shouldReturn` (200, Nothing)

  -- ── -41-C F4, F2 (no oracle row drives F4; F2-b's revoke half) ───────────────
  -- PLANT F4 (drop the manifest.pattern guard in registerHandler): (F4a) goes red.
  describe "-41-C F4: register installs at the resource's pattern; a differing manifest.pattern is refused" $ do
    let withPattern name mp =
          makeEntity "system/handler/register-request" $
            VMap [(VText "manifest", VMap ([(VText "name", VText name), (VText "operations", VMap [(VText "run", VMap [])])] ++ [(VText "pattern", v) | Just v <- [mp]]))]
        reg h name mp = sc <$> call h [registerGrant] "system/handler" "register" (withPattern name mp) (Just (treeGetResource ["system/handler/app/" <> name] []))
    it "(F4a) manifest.pattern naming another path -> 400 manifest_pattern_mismatch, nothing installed" $ do
      h <- newH False
      reg h "f4a" (Just (VText "system/tree")) `shouldReturn` (400, Just "manifest_pattern_mismatch")
      getAt h (relPath h "system/handler/app/f4a") >>= (`shouldSatisfy` isNothing)
    it "(F4b) no manifest.pattern -> installed at the resource's pattern; (F4c) the same bytes -> installed" $ do
      h <- newH False
      reg h "f4b" Nothing `shouldReturn` (200, Nothing)
      reg h "f4c" (Just (VText "app/f4c")) `shouldReturn` (200, Nothing)
