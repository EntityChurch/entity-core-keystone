{-# LANGUAGE OverloadedStrings #-}

-- | R-u of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 — one peer-id per identity (§1.5 "One
-- form per key_type", 0.8.3.21). A value that decodes as a peer-id in a hash_type
-- other than its key_type's canonical one is NOT a peer-id: refused at hello (§4.7
-- step 7) and authenticate (§4.6 step 3's place) with 400 unsupported_key_type, at
-- mint with 400 unsupported_key_type / invalid_request (§3.6 rule 1), as an absolute
-- path's first segment with 400 invalid_path (§5.4), and in a received capability's
-- @peers@ scope — or as the dispatch target — it satisfies no grant (§3.6 rule 2,
-- §5.2). Arch's proposal-§4 cases (1)–(7) plus (8), each dispatch case at
-- check_permission AND the §1.4 PD-2 gate. No oracle has 0.8.3.21; these are the
-- gate. Mirrors go's @one_form_test.go@.
--
-- REPLACES PeerScopeSpec (R-g, 0.8.2.29 + R-T, 0.8.3.20), deleted whole: its ALLOW
-- rows asserted the withdrawn canonicalization. R-T's case 6 (@{include:[X SHA-256]}@,
-- target X) is case (4) here and now DENIES; R-g's (D) (a caller grant naming the
-- local peer in SHA-256 form, honoured through dispatch) is (D) here, INVERTED to 403.
--
-- PLANTS (each must redden a named example):
--   U1 accept the SHA-256 form at hello              → "(1) hello …"
--   U2 skip peers_scope_readable on exclude only     → "(3) …"
--   U3 skip the target predicate                     → "(2) …"
--   U4 keep a canonicalizing arm                     → "(4) …"
--   U5 skip the form test in validate_absolute_path  → "(7) …"
--   U6 deny everything                               → "(5) …"
module OneFormSpec (spec) where

import Crypto.Hash (Digest, SHA256, hash)
import qualified Data.ByteArray as BA
import qualified Data.ByteString as BS
import Data.IORef (readIORef)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Capability (Verdict (..), checkOutboundSubDispatch, checkPermission, isCanonicalPeerIdT, nonCanonicalPeerSegment, validateAbsolutePath)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Peer (..))
import EntityCore.PeerId (PeerIdParts (..), derivePeerId, formatPeerId)
import EntityCore.Wire (makeExecute, makeExecuteTo)
import ConnectOrderSpec (authWith, fresh, runAuth)
import PeerHarness

ident :: Int -> Identity
ident b = either error id (identityOfSeed (BS.replicate 32 (fromIntegral b)))

local, x, y :: Identity
local = ident 0x80
x = ident 0x81
y = ident 0x82

-- | The SHA-256-form spelling of an Ed25519 identity's peer-id — which 0.8.3.21
-- says is not a peer-id at all. Built by hand: nothing in the peer constructs one.
sha256Form :: Identity -> Text
sha256Form i =
  TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 0x01 (BA.convert (hash (idPublicKey i) :: Digest SHA256))))

pidOf :: Integer -> Integer -> BS.ByteString -> Text
pidOf kt ht d = TE.decodeUtf8 (formatPeerId (PeerIdParts kt ht d))

scopeV :: [Text] -> [Text] -> Value
scopeV incl excl =
  VMap
    ( (VText "include", VArray (map VText incl))
        : [(VText "exclude", VArray (map VText excl)) | not (null excl)]
    )

peersToken :: [Text] -> [Text] -> Entity
peersToken incl excl =
  makeEntity
    "system/capability/token"
    ( VMap
        [ ( VText "grants"
          , VArray
              [ VMap
                  [ (VText "handlers", scopeV ["*"] [])
                  , (VText "operations", scopeV ["*"] [])
                  , (VText "resources", scopeV ["*", "/*/*"] [])
                  , (VText "peers", scopeV incl excl)
                  ]
              ]
          )
        ]
    )

-- | check_permission for an EXECUTE addressed at the namespace spelled @target@.
permits :: Text -> [Text] -> [Text] -> Bool
permits target incl excl =
  let lp = idPeerId local
      exec =
        makeExecute "ru" ("/" <> target <> "/app/x") "get" (makeEntity "primitive/any" (VMap []))
          Nothing (idIdentityHash local) Nothing
   in checkPermission lp lp exec (peersToken incl excl) ("/" <> lp <> "/system/tree") == Allow

echoResource :: Value
echoResource = VMap [(VText "targets", VArray [VText "system/handler/system/validate/echo"])]

-- | The PD-2 gate's Dimension 4 dispatching @echo@ to @target@ under a handler grant
-- whose @peers@ is @{include, exclude}@; ambient arm (no credential).
gateAdmits :: Text -> [Text] -> [Text] -> Bool
gateAdmits target incl excl =
  let own =
        makeEntity
          "system/capability/token"
          ( VMap
              [ (VText "granter", VBytes (idIdentityHash local))
              , (VText "grantee", VBytes (idIdentityHash local))
              , ( VText "grants"
                , VArray
                    [ VMap
                        [ (VText "handlers", scopeV ["system/validate/echo"] [])
                        , (VText "operations", scopeV ["echo"] [])
                        , (VText "resources", scopeV ["system/handler/system/validate/echo"] [])
                        , (VText "peers", scopeV incl excl)
                        ]
                    ]
                )
              ]
          )
   in checkOutboundSubDispatch
        (idPeerId local) target "system/validate/echo" "echo" 0 (const False)
        (const Nothing) [] own echoResource Nothing

-- | Both call sites, one expectation.
both :: String -> Text -> [Text] -> [Text] -> Bool -> Spec
both name target incl excl expected = do
  it (name <> " — check_permission") $ permits target incl excl `shouldBe` expected
  it (name <> " — PD-2 gate") $ gateAdmits target incl excl `shouldBe` expected

-- | An authenticated EXECUTE at an arbitrary @uri@ through the real 'dispatch'.
callUri :: H -> [Value] -> Text -> Text -> Entity -> Maybe Value -> IO (Int, Maybe Text)
callUri h grants uri op params resource = do
  let (cap, capSig) = capFor h grants
      cl = hClient h
      exec = makeExecuteTo (Just (peerLocal (hPeer h))) "ru" uri op params resource (idIdentityHash cl) (Just (entHash cap))
      execSig = signEntity cl exec
      inc =
        [ (idIdentityHash cl, idPeerEntity cl)
        , (entHash execSig, execSig)
        , (entHash cap, cap)
        , (entHash capSig, capSig)
        , (idIdentityHash (hOwner h), idPeerEntity (hOwner h))
        ]
  menv <- dispatchAuthored (hPeer h) (Envelope exec inc)
  pure $ case menv of
    Nothing -> (-1, Nothing)
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (st, if st == 200 then Nothing else res >>= (`textField` "code"))

wide :: [Text] -> Value
wide peers =
  VMap
    [ (VText "handlers", scopeV ["*"] [])
    , (VText "operations", scopeV ["*"] [])
    , (VText "resources", scopeV ["*", "/*/*"] [])
    , (VText "peers", scopeV peers [])
    ]

mintGrants :: [Text] -> Value
mintGrants peers =
  VArray
    [ VMap
        [ (VText "handlers", scopeV ["system/tree"] [])
        , (VText "operations", scopeV ["get"] [])
        , (VText "resources", scopeV ["app/*"] [])
        , (VText "peers", scopeV peers [])
        ]
    ]

-- | One mint op through dispatch, as the PEER ITSELF (delegate is same-peer-only).
mint :: Text -> [Text] -> IO (Int, Maybe Text)
mint op peers = do
  h0 <- newH False
  dropPolicyEntries (hPeer h0) -- F1: the caller's bound is this row's subject
  let h = h0 {hClient = hOwner h0}
      (cap, _) = capFor h [wide ["*"]]
      params = case op of
        "configure" ->
          makeEntity "system/capability/policy-entry"
            (VMap [(VText "peer_pattern", VText "default"), (VText "grants", mintGrants peers)])
        "request" -> makeEntity "system/capability/request" (VMap [(VText "grants", mintGrants peers)])
        _ ->
          makeEntity "system/capability/delegate-request"
            (VMap [(VText "parent", VBytes (entHash cap)), (VText "grants", mintGrants peers)])
  callUri h [wide ["*"]] "system/capability" op params Nothing

spec :: Spec
spec = describe "R-u: one peer-id per identity (§1.5, §3.6, §4.6, §4.7, §5.2, §5.4, 0.8.3.21)" $ do
  describe "the predicate" $ do
    it "is_canonical_peer_id: the one form per allocated key_type, nothing else" $
      [ (what, isCanonicalPeerIdT p)
      | (what, p) <-
          [ ("Ed25519 identity form" :: String, idPeerId x)
          , ("Ed25519 SHA-256 form", sha256Form x)
          , ("Ed448 SHA-256 form (its canonical)", pidOf 0x02 0x01 (BS.replicate 32 0))
          , ("Ed448 identity form", pidOf 0x02 0x00 (BS.replicate 57 0))
          , ("reserved key_type 0x04", pidOf 0x04 0x00 (BS.replicate 32 0))
          , ("experimental key_type 0xFE (allocated, declared form: a peer-id since post-0.8.3.24 rev 1 X-5; RE-POINTED, was False)", pidOf 0xfe 0x01 (BS.replicate 32 0))
          , ("empty digest (does not decode, §7.4)", pidOf 0x01 0x00 BS.empty)
          , ("not Base58", "0OIl")
          , ("*", "*")
          ]
      ]
        `shouldBe` [ ("Ed25519 identity form", True)
                   , ("Ed25519 SHA-256 form", False)
                   , ("Ed448 SHA-256 form (its canonical)", True)
                   , ("Ed448 identity form", False)
                   , ("reserved key_type 0x04", False)
                   , ("experimental key_type 0xFE (allocated, declared form: a peer-id since post-0.8.3.24 rev 1 X-5; RE-POINTED, was False)", True)
                   , ("empty digest (does not decode, §7.4)", False)
                   , ("not Base58", False)
                   , ("*", False)
                   ]
    -- derive_peer_id never constructs a non-canonical id (§1.5, §7.4): the form is
    -- the TABLE's, not the key size's.
    -- 0.8.3.24 RE-POINTED: the declared form also fixes the digest length (§1.5, §5.2
    -- in_declared_form), so a 40-byte "Ed25519 key" names no key: derive_peer_id still
    -- takes the TABLE's hash_type (0x00), and the result is not a peer-id. The 32-byte
    -- key is (control).
    it "derive_peer_id(Ed25519, 40-byte key) takes the table's hash_type 0x00 (form by table, not by size) and is NOT a peer-id at 0.8.3.24 (the 32-byte key is)" $
      ( pidHashType (derivePeerId 0x01 (BS.replicate 40 7))
      , isCanonicalPeerIdT (TE.decodeUtf8 (formatPeerId (derivePeerId 0x01 (BS.replicate 40 7))))
      , isCanonicalPeerIdT (TE.decodeUtf8 (formatPeerId (derivePeerId 0x01 (BS.replicate 32 7))))
      )
        `shouldBe` (0x00, False, True)

  describe "(1) / (1b) the handshake (authenticate, 0.8.3.26)" $ do
    -- PLANT U1.
    it "(1) SIGNED authenticate, SHA-256-form peer_id for the signing key -> 400 unsupported_key_type, not established" $ do
      h <- fresh
      runAuth h (authWith h True [("peer_id", VText (sha256Form (hClient h)))] [])
        `shouldReturn` (400, Just "unsupported_key_type")
      readIORef (connEstablished (hConn h)) `shouldReturn` False
      readIORef (connRemote (hConn h)) >>= (`shouldBe` True) . null
    it "(1') ordered at step 7: SHA-256 form AND no common hash format -> 400 incompatible_hash_format" $ do
      h <- fresh
      runAuth h (authWith h True [("peer_id", VText (sha256Form (hClient h))), ("hash_formats", VArray [VText "ecfv1-sha384"])] [])
        `shouldReturn` (400, Just "incompatible_hash_format")
    -- RE-POINTED (0.8.3.26 §4.6 step 3): the form is a key-type fact at §4.7 step 7,
    -- before the proof — an UNSIGNED authenticate carrying it is no longer 401.
    it "(1b) UNSIGNED, the same input is ALSO step 7 -> 400 unsupported_key_type" $ do
      h <- fresh
      runAuth h (authWith h False [("peer_id", VText (sha256Form (hClient h)))] [])
        `shouldReturn` (400, Just "unsupported_key_type")

  describe "(2)–(5), (8) the `peers` match" $ do
    -- PLANT U3.
    both "(2) {include:[*], exclude:[Y]}, target Y in SHA-256 form -> DENY" (sha256Form y) ["*"] [idPeerId y] False
    both "(2') {include:[*]}, target X in SHA-256 form -> DENY" (sha256Form x) ["*"] [] False
    -- PLANT U2.
    both "(3) received {include:[*], exclude:[Y SHA-256]}, target Z canonical -> DENY" (idPeerId x) ["*"] [sha256Form y] False
    both "(3') antecedent: the same grant with Y canonical admits Z -> ALLOW" (idPeerId x) ["*"] [idPeerId y] True
    -- PLANT U4. R-T's case 6, REVERSED (arch -a §1 case 4).
    both "(4) {include:[X SHA-256]}, target X canonical -> DENY" (idPeerId x) [sha256Form x] [] False
    both "(4') {include:[X, X SHA-256]} — the scope is unreadable -> DENY" (idPeerId x) [idPeerId x, sha256Form x] [] False
    both "(4'') {include:[X SHA-256]}, target X SHA-256 (same spelling) -> DENY" (sha256Form x) [sha256Form x] [] False
    -- PLANT U6: the positive control.
    both "(5) {include:[X]}, target X, both canonical -> ALLOW" (idPeerId x) [idPeerId x] [] True
    describe "(8) a path- or prefix-shaped `peers` value is not a peer-id: DENY for every target" $
      mapM_
        ( \t -> do
            both "(8) {include:[abc/*]}" t ["abc/*"] [] False
            both "(8) {include:[*], exclude:[/x/y]}" t ["*"] ["/x/y"] False
        )
        [idPeerId x, idPeerId y, idPeerId local]
    -- Beyond go (the ocaml / swift porters' finding, present here too): a non-text
    -- member, or a side that is not an array, was DROPPED by the scope parser, so
    -- the exclude below excluded nobody. PLANT NT: parse `peers` with textList again.
    describe "(9) a non-text `peers` member is not a peer-id: the scope is unreadable" $ do
      let rawTok pv = makeEntity "system/capability/token" (VMap [(VText "grants", VArray [VMap [(VText "handlers", scopeV ["*"] []), (VText "operations", scopeV ["*"] []), (VText "resources", scopeV ["*", "/*/*"] []), (VText "peers", pv)]])])
          lp = idPeerId local
          exec = makeExecute "ru" ("/" <> idPeerId x <> "/app/x") "get" (makeEntity "primitive/any" (VMap [])) Nothing (idIdentityHash local) Nothing
          permitsRaw pv = checkPermission lp lp exec (rawTok pv) ("/" <> lp <> "/system/tree") == Allow
      it "(9) {include:[*], exclude:[42]} and {include:[*], exclude:\"x\"} -> DENY; antecedent {include:[*]} -> ALLOW" $
        map permitsRaw
          [ VMap [(VText "include", VArray [VText "*"]), (VText "exclude", VArray [VUInt 42])]
          , VMap [(VText "include", VArray [VText "*"]), (VText "exclude", VText "x")]
          , VMap [(VText "include", VArray [VText "*", VUInt 42])]
          , VMap [(VText "include", VArray [VText "*"])]
          ]
          `shouldBe` [False, False, False, True]

    -- Through the real dispatch chain: R-g's (D), INVERTED.
    it "(D) through dispatch: a caller grant naming the LOCAL peer in SHA-256 form -> 403 capability_denied" $ do
      h <- newH True
      let ping = makeEntity "primitive/any" (VMap [(VText "ping", VUInt 1)])
      r <- call h [wide [sha256Form (hOwner h)]] "system/validate/echo" "echo" ping Nothing
      (rStatus r, rCode r) `shouldBe` (403, Just "capability_denied")
      r' <- call h [wide [idPeerId (hOwner h)]] "system/validate/echo" "echo" ping Nothing
      rStatus r' `shouldBe` 200

  describe "(6) mint: configure / request / delegate (§3.6 rule 1)" $ do
    it "a SHA-256-form peers value -> 400 unsupported_key_type at all three" $ do
      got <- mapM (\op -> (,) op <$> mint op [sha256Form x]) ["configure", "request", "delegate"]
      got `shouldBe` [(op, (400, Just "unsupported_key_type")) | op <- ["configure", "request", "delegate"]]
    it "peers \"foo/*\" and [X, \"/x/y\"] -> 400 invalid_request at all three" $ do
      got <- sequence [(,,) op v <$> mint op v | op <- ["configure", "request", "delegate"], v <- [["foo/*"], [idPeerId x, "/x/y"]]]
      [(op, v) | (op, v, r) <- got, r /= (400, Just "invalid_request")] `shouldBe` []
    it "positive control: peers [X, *] mints at configure and request -> 200" $ do
      got <- mapM (\op -> (,) op <$> mint op [idPeerId x, "*"]) ["configure", "request"]
      got `shouldBe` [(op, (200, Nothing)) | op <- ["configure", "request"]]

  describe "(7) validate_absolute_path (§5.4)" $ do
    -- PLANT U5.
    it "(7) the predicate: a SHA-256-form first segment fails; the canonical one passes" $ do
      validateAbsolutePath ("/" <> sha256Form x <> "/app/x") `shouldBe` False
      nonCanonicalPeerSegment ("/" <> sha256Form x <> "/app/x") `shouldBe` True
      validateAbsolutePath ("/" <> idPeerId x <> "/app/x") `shouldBe` True
    it "(7) through dispatch: a uri under the responder's SHA-256 form -> 400 invalid_path (not invalid_request)" $ do
      h <- newH False
      callUri h [wide ["*"]] ("/" <> sha256Form (hOwner h) <> "/system/tree") "get" (makeEntity "primitive/any" (VMap [])) Nothing
        `shouldReturn` (400, Just "invalid_path")
      -- antecedent: the canonical spelling dispatches.
      (st, _) <- callUri h [wide ["*"]] ("/" <> peerLocal (hPeer h) <> "/system/tree") "get" (makeEntity "primitive/any" (VMap [])) Nothing
      st `shouldNotBe` 400
    -- RE-POINTED (K-34, post-0.8.3.29 DRAFT 2 F164): this row asserted 400
    -- invalid_path, which the TREE HANDLER answered by testing the first segment
    -- after admission. F164: "admission does not call validate_absolute_path ... a
    -- concrete entry whose first segment is not a peer-id is admitted and is
    -- answered by scope" — and §5.2 check_resource_scope consumes
    -- validate_absolute_path on a concrete target, so the scope check DENIES it.
    it "(7) through dispatch: a tree get whose resource target names the SHA-256 form -> 403 capability_denied (answered by scope, F164; was 400)" $ do
      h <- newH False
      callUri h [wide ["*"]] "system/tree" "get" (makeEntity "primitive/any" (VMap [])) (Just (treeGetResource ["/" <> sha256Form (hOwner h) <> "/app/x"] []))
        `shouldReturn` (403, Just "capability_denied")
    -- Gap (a) of the 0.8.3.23 sweep: §1.4's dispatch_path consumes the WHOLE verdict.
    it "(7') dispatch_path: no peer-id first segment (/foo/..., a NEVER_MATCH ./x) -> 400 invalid_path, never 404" $ do
      h <- newH False
      got <- mapM (\u -> (,) u <$> callUri h [wide ["*"]] u "get" (makeEntity "primitive/any" (VMap [])) Nothing) ["/foo/system/tree", "./system/tree"]
      got `shouldBe` [(u, (400, Just "invalid_path")) | u <- ["/foo/system/tree", "./system/tree"]]
