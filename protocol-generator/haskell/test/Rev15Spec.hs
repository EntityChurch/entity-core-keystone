{-# LANGUAGE OverloadedStrings #-}

-- | Landed 0.8.3.26 §6.2 / §6.8 / §4.4: the authority rules a mint at a caller's
-- request obeys, and what reads it.
--
--   R1  §6.2 configure / Resolution, §4.4: a policy entry that is expired, or whose
--       @parent@ is expired or revoked, STILL MATCHES and grants nothing — it
--       suppresses @default@ exactly as an empty entry does.
--   R2  §6.8: a handler grant that fails any check — its @parent@ revoked,
--       unresolvable or expired, or the grant itself expired — is a missing grant:
--       403 @permission_denied@.
--   R3  §6.2 unregister: a path holding no @system/handler@ entity is 404
--       @not_registered@, and nothing is unbound.
--   R4  §6.2 Mints at a caller's request, rule 2: a register / configure whose
--       @expires_at@ would not be later than its mint time is 403
--       @capability_expired@, and nothing is written.
--   R5  §3.6 / §6.2 delegate: "grants are a subset of parent's" — equal is admitted.
--   R6  a token the peer persisted (as a handler grant's @parent@) is never the
--       source of a caller's presented capability.
--   R7  §6.2 rule 3: @parent@ is not a §5.5 chain link — no linkage across it.
--
-- Every wire row goes through the peer's REAL 'dispatch'. Rows marked [RED] failed
-- against the revision-14 build before this round's source change.
module Rev15Spec (spec) where

import qualified Data.ByteString as BS
import Data.Maybe (isJust, isNothing)
import Data.Text (Text)
import Test.Hspec

import qualified EntityCore.Capability as Cap
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Peer (..), ownGrantVerdict)
import qualified EntityCore.Store as Store
import EntityCore.Wire (executeMistyped, makeExecute)
import PeerHarness
import Rev14Spec
  ( callBy
  , clientHex
  , clientTok
  , configureGrant
  , delegateGrant
  , echoGrant
  , getAt
  , grantAt
  , handshakeTok
  , hasGrant
  , hour
  , nowMsIO
  , ping
  , policyEntry
  , registerGrant
  , registerUnder
  , requestMint
  , revokeTok
  , runApp
  , sc
  , stc
  , tok
  , treeGetGrant
  , x
  )

-- | A @default@ entry WIDER than the restriction under test: echo and tree get.
wideDefault :: H -> IO ()
wideDefault h = bindAt h "system/capability/policy/default" (policyEntry "default" [echoGrant, treeGetGrant] [])

unregisterAt :: H -> Text -> IO (Int, Maybe Text)
unregisterAt h rel =
  sc <$> call h [grantOf ["system/handler"] ["unregister"] ["*", "/*/*"]] "system/handler" "unregister"
    (makeEntity "system/handler/unregister-request" (VMap [])) (Just (treeGetResource ["system/handler/" <> rel] []))

spec :: Spec
spec = describe "0.8.3.26: mints at a caller's request, and what reads them" $ do
  -- ── R1 ────────────────────────────────────────────────────────────────────
  describe "R1 a dead policy entry still matches and grants nothing (section 6.2, 0.8.3.26)" $ do
    it "[RED] an entry whose parent is revoked, beside a wider default: request mints nothing from either" $ do
      h <- newH False
      wideDefault h
      let pair@(t, _) = clientTok h [configureGrant, treeGetGrant] []
      sc <$> callAs h pair [] "system/capability" "configure" (policyEntry (clientHex h) [treeGetGrant] []) Nothing
        `shouldReturn` (200, Nothing)
      -- admit twin: the live entry mints within it, and is the ceiling (not default)
      stc <$> requestMint h [treeGetGrant] `shouldReturn` (200, Nothing)
      stc <$> requestMint h [echoGrant] `shouldReturn` (403, Just "scope_exceeds_authority")
      revokeTok h t `shouldReturn` (200, Nothing)
      stc <$> requestMint h [treeGetGrant] `shouldReturn` (403, Just "scope_exceeds_authority")
      stc <$> requestMint h [echoGrant] `shouldReturn` (403, Just "scope_exceeds_authority")

    it "[RED] an expired entry, beside a wider default: request mints nothing from either" $ do
      h <- newH False
      wideDefault h
      bindAt h ("system/capability/policy/" <> clientHex h) (policyEntry (clientHex h) [treeGetGrant] [(VText "expires_at", VUInt 2)])
      stc <$> requestMint h [treeGetGrant] `shouldReturn` (403, Just "scope_exceeds_authority")
      stc <$> requestMint h [echoGrant] `shouldReturn` (403, Just "scope_exceeds_authority")

    it "[RED] an entry whose parent does not resolve, beside a wider default: request mints nothing from default" $ do
      h <- newH False
      wideDefault h
      bindAt h ("system/capability/policy/" <> clientHex h)
        (policyEntry (clientHex h) [treeGetGrant] [(VText "minted_under", VBytes (BS.cons 0 (BS.replicate 32 0x5A)))])
      stc <$> requestMint h [echoGrant] `shouldReturn` (403, Just "scope_exceeds_authority")

    it "[RED] the handshake: a revoked-parent entry suppresses a wider default; the token is the floor alone" $ do
      h <- newH False
      wideDefault h
      let pair@(t, _) = clientTok h [configureGrant, treeGetGrant] []
      sc <$> callAs h pair [] "system/capability" "configure" (policyEntry (clientHex h) [treeGetGrant] []) Nothing
        `shouldReturn` (200, Nothing)
      live <- handshakeTok h (hClient h)
      (hasGrant treeGetGrant live, hasGrant echoGrant live) `shouldBe` (True, False)
      revokeTok h t `shouldReturn` (200, Nothing)
      dead <- handshakeTok h (hClient h)
      (hasGrant treeGetGrant dead, hasGrant echoGrant dead) `shouldBe` (False, False)

    -- §4.4 (0.8.3.26): a dead entry still matches, so the floor token is "minted as
    -- above" — it takes the entry's ttl_ms; the entry's expires_at caps only a mint
    -- under a LIVE entry (§6.2).
    it "a dead entry with no ttl_ms and a past expires_at: the floor token has no expires_at" $ do
      h <- newH False
      wideDefault h
      bindAt h ("system/capability/policy/" <> clientHex h) (policyEntry (clientHex h) [treeGetGrant] [(VText "expires_at", VUInt 2)])
      t <- handshakeTok h (hClient h)
      (hasGrant echoGrant t, uintField t "expires_at") `shouldBe` (False, Nothing)

    it "[RED] a dead entry (revoked parent) with ttl_ms beside a wider default: no default grants, expires_at = created_at + ttl_ms" $ do
      h <- newH False
      wideDefault h
      let (pt, _) = clientTok h [configureGrant, treeGetGrant] []
      Store.putEntity (peerStore (hPeer h)) pt
      bindAt h ("system/capability/policy/" <> clientHex h)
        (policyEntry (clientHex h) [treeGetGrant] [(VText "minted_under", VBytes (entHash pt)), (VText "ttl_ms", VUInt hour)])
      revokeTok h pt `shouldReturn` (200, Nothing)
      t <- handshakeTok h (hClient h)
      (hasGrant echoGrant t, hasGrant treeGetGrant t) `shouldBe` (False, False)
      uintField t "expires_at" `shouldBe` ((+ hour) <$> uintField t "created_at")

    it "control: removing the entry (not emptying it) restores the default fallback" $ do
      h <- newH False
      wideDefault h
      bindAt h ("system/capability/policy/" <> clientHex h) (policyEntry (clientHex h) [treeGetGrant] [(VText "expires_at", VUInt 2)])
      unbindAt h ("system/capability/policy/" <> clientHex h)
      stc <$> requestMint h [echoGrant] `shouldReturn` (200, Nothing)

  -- ── R2 ────────────────────────────────────────────────────────────────────
  describe "R2 a handler grant failing any check is a missing grant: 403 permission_denied (section 6.8)" $ do
    it "[RED] register under a token, revoke the token: the handler's next dispatch is 403 permission_denied" $ do
      h <- newH False
      let pair@(t, _) = clientTok h [registerGrant] []
      registerUnder h pair [] "r2r" Nothing `shouldReturn` (200, Nothing)
      runApp h "r2r" `shouldReturn` (501, Just "unsupported_operation")
      revokeTok h t `shouldReturn` (200, Nothing)
      runApp h "r2r" `shouldReturn` (403, Just "permission_denied")

    it "[RED] register under an expiring token: past expires_at + S the grant reads permission_denied; before it, valid" $ do
      h <- newH False
      now <- nowMsIO
      let e = now + hour
      registerUnder h (clientTok h [registerGrant] [(VText "expires_at", VUInt e)]) [] "r2e" Nothing `shouldReturn` (200, Nothing)
      let code = either Just (const Nothing)
      (code <$> ownGrantVerdict (hPeer h) now "app/r2e") `shouldReturn` Nothing
      (code <$> ownGrantVerdict (hPeer h) (e + Cap.skewS) "app/r2e") `shouldReturn` Just "permission_denied"

    it "[RED] a handler grant whose parent does not resolve: 403 permission_denied over the wire" $ do
      h <- newH False
      registerUnder h (clientTok h [registerGrant] []) [] "r2u" Nothing `shouldReturn` (200, Nothing)
      let o = hOwner h
          g = tok o o Nothing [] [(VText "minted_under", VBytes (BS.cons 0 (BS.replicate 32 0x5A)))]
      bindAt h "system/capability/grants/app/r2u" g
      bindAt h ("system/signature/" <> hexOf (entHash g)) (signEntity o g)
      runApp h "r2u" `shouldReturn` (403, Just "permission_denied")

    it "[RED] a handler grant whose parent has expired: permission_denied (not capability_expired)" $ do
      h <- newH False
      now <- nowMsIO
      let pt = fst (clientTok h [registerGrant] [(VText "expires_at", VUInt (now + hour))])
          o = hOwner h
          g = tok o o Nothing [] [(VText "minted_under", VBytes (entHash pt))]
      registerUnder h (clientTok h [registerGrant] []) [] "r2p" Nothing `shouldReturn` (200, Nothing)
      -- the grant has no expires_at of its own; only its parent expires
      bindAt h "system/capability/grants/app/r2p" g
      bindAt h ("system/signature/" <> hexOf (entHash g)) (signEntity o g)
      Store.putEntity (peerStore (hPeer h)) pt
      -- A minted pt has an issuance record (-K K3), so the fixture writes it as the mint
      -- would; since -F F6 the grant's reader does not read it, and the expiry is what
      -- this isolates.
      bindAt h ("system/capability/issued/" <> hexOf (entHash pt)) pt
      let code = either Just (const Nothing)
      (code <$> ownGrantVerdict (hPeer h) now "app/r2p") `shouldReturn` Nothing
      (code <$> ownGrantVerdict (hPeer h) (now + hour + Cap.skewS) "app/r2p") `shouldReturn` Just "permission_denied"

    -- §5.1 as core -F Amendment 1 (F6) rules it: a handler grant minted under a caller's
    -- token does not read its root's issuance record at dispatch. A missing record
    -- leaves the grant valid; a `revoke` of the root ends it (403 permission_denied).
    -- BEFORE (2026-12-01 to 2026-12-07): -41-C F9 (§6.8 item 5) — no record answered
    -- permission_denied. INVERTED in place; FoldFSpec (F6) / (F-7) drive the same
    -- question through both readers.
    it "(F9r) -F F6: a handler grant whose minted_under root has no issuance record is still valid; its root revoked -> permission_denied" $ do
      h <- newH False
      now <- nowMsIO
      let pt = fst (clientTok h [registerGrant] [(VText "expires_at", VUInt (now + hour))])
          o = hOwner h
          g = tok o o Nothing [] [(VText "minted_under", VBytes (entHash pt))]
      registerUnder h (clientTok h [registerGrant] []) [] "f9r" Nothing `shouldReturn` (200, Nothing)
      bindAt h "system/capability/grants/app/f9r" g
      bindAt h ("system/signature/" <> hexOf (entHash g)) (signEntity o g)
      Store.putEntity (peerStore (hPeer h)) pt
      let code = either Just (const Nothing)
      (code <$> ownGrantVerdict (hPeer h) now "app/f9r") `shouldReturn` Nothing
      bindAt h ("system/capability/revocations/" <> hexOf (entHash pt))
        (makeEntity "system/capability/revocation" (VMap [(VText "token", VBytes (entHash pt)), (VText "revoked_at", VUInt now)]))
      (code <$> ownGrantVerdict (hPeer h) now "app/f9r") `shouldReturn` Just "permission_denied"

  -- -41-B G4: an `author` or `capability` that does not decode is member types' 400.
  describe "-41-B G4: member types judges a system/hash by whether it decodes" $
    it "(G4m) author or capability h'02' or h'' -> mistyped; 0x02 at its 65-byte width decodes" $ do
      -- (core 0.8.4.13 §5.2: an absent required member is mistyped, so every fixture
      -- carries params; before 2026-12-09 these omitted it.)
      let ex k v = makeEntity "system/protocol/execute" (VMap [(VText "request_id", VText "m"), (VText "uri", VText "/x"), (VText "operation", VText "get"), (VText "params", entityToCbor (makeEntity "primitive/any" (VMap []))), (VText k, VBytes v)])
      [executeMistyped (ex k v) | k <- ["author", "capability"], v <- [BS.singleton 2, BS.empty, BS.cons 2 (BS.replicate 64 1)]]
        `shouldBe` [True, True, False, True, True, False]

  -- ── R3 ────────────────────────────────────────────────────────────────────
  describe "R3 unregister at a path holding no system/handler is 404 not_registered, nothing unbound" $ do
    it "[RED] unregister aimed at a revocation marker: 404 not_registered, the marker still revokes" $ do
      h <- newH True
      let pair@(t, _) = clientTok h [echoGrant] []
          echo = sc <$> callAs h pair [] "system/validate/echo" "echo" ping Nothing
          rel = "system/capability/revocations/" <> hexOf (entHash t)
      revokeTok h t `shouldReturn` (200, Nothing)
      echo `shouldReturn` (403, Just "capability_revoked")
      unregisterAt h rel `shouldReturn` (404, Just "not_registered")
      getAt h (relPath h rel) >>= (`shouldSatisfy` isJust)
      echo `shouldReturn` (403, Just "capability_revoked")

    it "[RED] unregister aimed at a policy entry: 404 not_registered, the entry kept" $ do
      h <- newH False
      let rel = "system/capability/policy/default"
      unregisterAt h rel `shouldReturn` (404, Just "not_registered")
      getAt h (relPath h rel) >>= (`shouldSatisfy` isJust)

    it "[RED] unregister at an empty path: 404 not_registered" $
      newH False >>= \h -> unregisterAt h "app/nothing-here" `shouldReturn` (404, Just "not_registered")

    it "admit twin: unregister of a registered handler is 200 and unbinds it" $ do
      h <- newH False
      registerApp h "r3ok" [] `shouldReturn` 200
      unregisterAt h "app/r3ok" `shouldReturn` (200, Nothing)
      getAt h (relPath h "app/r3ok") >>= (`shouldSatisfy` isNothing)

  -- ── R4 ────────────────────────────────────────────────────────────────────
  describe "R4 never store an empty grant (section 6.2 Mints at a caller's request, rule 2)" $ do
    it "[RED] register under a token whose expires_at is inside the skew window (valid, but <= now): 403 capability_expired, no grant" $ do
      h <- newH False
      now <- nowMsIO
      registerUnder h (clientTok h [registerGrant] [(VText "expires_at", VUInt (now - 1000))]) [] "r4x" Nothing
        `shouldReturn` (403, Just "capability_expired")
      grantAt h "app/r4x" >>= (`shouldSatisfy` isNothing)
      getAt h (relPath h "app/r4x") >>= (`shouldSatisfy` isNothing)

    it "[RED] configure under the same token: 403 capability_expired, no entry" $ do
      h <- newH False
      now <- nowMsIO
      let pair = clientTok h [configureGrant] [(VText "expires_at", VUInt (now - 1000))]
      sc <$> callAs h pair [] "system/capability" "configure" (policyEntry (clientHex h) [] []) Nothing
        `shouldReturn` (403, Just "capability_expired")
      getAt h (relPath h ("system/capability/policy/" <> clientHex h)) >>= (`shouldSatisfy` isNothing)

    it "admit twin: a token expiring in the future registers and configures" $ do
      h <- newH False
      now <- nowMsIO
      let pair = clientTok h [registerGrant, configureGrant] [(VText "expires_at", VUInt (now + hour))]
      registerUnder h pair [] "r4ok" Nothing `shouldReturn` (200, Nothing)
      sc <$> callAs h pair [] "system/capability" "configure" (policyEntry (clientHex h) [] []) Nothing
        `shouldReturn` (200, Nothing)

  -- ── R5 ────────────────────────────────────────────────────────────────────
  describe "R5 delegate: grants are a subset (not a proper subset) of the parent's" $ do
    let ownerTok h grants = let o = hOwner h; t = tok o o Nothing grants [] in (t, signEntity o t)
        delegate h presented parentH carried grants = do
          (r, inc) <- callBy h (hOwner h) (fst presented) (snd presented : carried) "system/capability" "delegate"
            (makeEntity "system/capability/delegate-request" (VMap [(VText "grants", VArray grants), (VText "parent", VBytes parentH)])) Nothing
          pure (sc r, [e | (_, e) <- inc, entType e == "system/capability/token"])
    it "a child whose grants EQUAL the parent link's: 200" $ do
      h <- newH False
      let (parent, psig) = ownerTok h [echoGrant, treeGetGrant]
      (st, toks) <- delegate h (ownerTok h [delegateGrant]) (entHash parent) [parent, psig] [echoGrant, treeGetGrant]
      st `shouldBe` (200, Nothing)
      map (`field` "grants") toks `shouldBe` [Just (VArray [echoGrant, treeGetGrant])]
    it "a child wider than the parent link: 403 scope_exceeds_authority" $ do
      h <- newH False
      let (parent, psig) = ownerTok h [echoGrant]
      fst <$> delegate h (ownerTok h [delegateGrant]) (entHash parent) [parent, psig] [echoGrant, treeGetGrant]
        `shouldReturn` (403, Just "scope_exceeds_authority")

  -- ── R6 ────────────────────────────────────────────────────────────────────
  describe "R6 a token the peer persisted is never the source of a caller's presented capability" $
    it "register under T (T persisted as parent), then present T by hash without carrying it: 403; carrying it: 200" $ do
      h <- newH True
      let pair@(t, tsig) = clientTok h [registerGrant, echoGrant] []
      registerUnder h pair [] "r6" Nothing `shouldReturn` (200, Nothing)
      Just g <- grantAt h "app/r6"
      bytesField g "minted_under" `shouldBe` Just (entHash t)
      let cl = hClient h
          exec = makeExecute "r6" (relPath h "system/validate/echo") "echo" ping Nothing (idIdentityHash cl) (Just (entHash t))
          execSig = signEntity cl exec
          inc = [(idIdentityHash cl, idPeerEntity cl), (entHash execSig, execSig), (entHash tsig, tsig), (idIdentityHash (hOwner h), idPeerEntity (hOwner h))]
          statusOf = fmap (\env -> sc' (envRoot env))
          sc' r = (uintField r "status", field r "result" >>= either (const Nothing) Just . entityOfCbor >>= (`textField` "code"))
      statusOf <$> dispatchAuthored (hPeer h) (Envelope exec inc) `shouldReturn` Just (Just 403, Just "capability_denied")
      statusOf <$> dispatchAuthored (hPeer h) (Envelope exec ((entHash t, t) : inc)) `shouldReturn` Just (Just 200, Nothing)

  -- ── R7 ────────────────────────────────────────────────────────────────────
  describe "R7 parent is not a section 5.5 chain link: no linkage is checked across it" $ do
    let chainUnder h grants =
          let root = tok (hOwner h) x Nothing grants []
              leaf = tok x (hClient h) (Just root) grants []
           in ((leaf, signEntity x leaf), [root, signEntity (hOwner h) root, idPeerEntity x])
    it "a handler grant whose parent is a delegated link (its grantee is the caller, not the grant's granter) dispatches" $ do
      h <- newH False
      let (pair, extra) = chainUnder h [registerGrant]
      registerUnder h pair extra "r7" Nothing `shouldReturn` (200, Nothing)
      runApp h "r7" `shouldReturn` (501, Just "unsupported_operation")
    it "a policy entry whose parent is a delegated link is live: request mints within it" $ do
      h <- newH False
      let (pair, extra) = chainUnder h [configureGrant, echoGrant]
      sc <$> callAs h pair extra "system/capability" "configure" (policyEntry (clientHex h) [echoGrant] []) Nothing
        `shouldReturn` (200, Nothing)
      stc <$> requestMint h [echoGrant] `shouldReturn` (200, Nothing)

  -- ── C-10 (core post-0.8.3.25 B DRAFT 3, ruled; go 03e8b27) ─────────────────
  -- S-15 rule 3's link is `minted_under`, never §5.5's `parent`, and a presented
  -- capability that carries it — on ANY link of the chain — is refused 403
  -- capability_denied at §5.2 step 3. Control: the same chain without it admits.
  --   PLANT C10: drop the minted_under refusal in verifyChain → (C2) and (C3) go red.
  describe "C-10 a presented capability carrying minted_under is refused" $ do
    let echoWith h pair extra = sc <$> callAs h pair extra "system/validate/echo" "echo" ping Nothing
        under = [(VText "minted_under", VBytes (BS.cons 0 (BS.replicate 32 0x5A)))]
    it "(C1) control: a token without minted_under -> 200" $ do
      h <- newH True
      echoWith h (clientTok h [echoGrant] []) [] `shouldReturn` (200, Nothing)
    it "(C2) the presented token carries minted_under -> 403 capability_denied" $ do
      h <- newH True
      echoWith h (clientTok h [echoGrant] under) [] `shouldReturn` (403, Just "capability_denied")
    it "(C3) an ANCESTOR link carries minted_under -> 403 capability_denied" $ do
      h <- newH True
      let root = tok (hOwner h) x Nothing [echoGrant] under
          leaf = tok x (hClient h) (Just root) [echoGrant] []
          extra = [root, signEntity (hOwner h) root, idPeerEntity x]
          ctlRoot = tok (hOwner h) x Nothing [echoGrant] []
          ctlLeaf = tok x (hClient h) (Just ctlRoot) [echoGrant] []
      echoWith h (ctlLeaf, signEntity x ctlLeaf) [ctlRoot, signEntity (hOwner h) ctlRoot, idPeerEntity x] `shouldReturn` (200, Nothing)
      echoWith h (leaf, signEntity x leaf) extra `shouldReturn` (403, Just "capability_denied")
