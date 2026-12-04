{-# LANGUAGE OverloadedStrings #-}

-- | SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1 (tier M1) — core
-- PROPOSAL-POST-0.8.3.24-THE-ADDRESS-IS-READ-BEFORE-THE-SIGNATURE-IN-EVERY-STATE-AND-
-- AN-IDENTITY-KEY-IS-ALWAYS-THE-FLOOR, revision 1 (a DRAFT; built against, not vendored).
--
--   X-1 §6.2: a hex @peer_pattern@ is @00@ + 64 lowercase hex on every home (§4.5a
--       item 1a). (was: the ACTIVE format's code and length — V-5)
--   X-5 @is_canonical_peer_id@ reads §1.5's tables: @0xF0–0xFE@ are allocated, so a
--       declared-form @0xFE@ id is a peer-id on every peer; @unsupported_key_type@ for
--       an unimplemented key binds only at a @peer_id@ field (hello / authenticate).
--       (was: allocated = @0x01–0x03@)
--   X-6 a wrong-length @peer_id@ DECODES; at hello it is step 7, @400
--       unsupported_key_type@. (was: step 4, @400 invalid_request@)
--   X-7 @configure@ classifies a @peer_pattern@ in one stated order; no @is_peer_id@
--       floor. (was: the 46-char floor first, then decode; hex by format)
--   X-2 the address before @verify_request@ in every state (FIXED here: an established
--       invalid path + bad signature was 401; see also PreEstPathSpec (5)/(5′)).
--   X-3 before the handshake a RELATIVE own-namespace EXECUTE is 401 (rows only).
--   X-9 rows live in WellFormedSpec (X9a stray break, X9b ai 31 on 0/1/6 — added, X9c
--       f8 00, X9d f8 20). X-10's rows: GrantDispatchSpec R13 (no seam -> 503
--       service_unavailable) and LiveSpec (X10) (closed before the reply -> OutBroken,
--       503 connection_broken; plant X10p folds the two). X-4: no initiator (no row).
--
-- PLANTS: X1p any 66-char lowercase hex (X1b red); X5p1 drop 0xFE from the allocated
-- set (X5a, X5c, X5d, X5f red); X5p2 hello step 7 by is_canonical_peer_id instead of
-- the implemented key-type set (X5e red); X6p the length test back inside the decode
-- (X6a, X6b red; X6c green); X7p1 decode before hex (X7a red); X7p2 the is_peer_id
-- floor ahead of step 4 (X7b red); X2p the address gate after verification on an
-- established connection (X2a red).
module Post24Spec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Base58 (base58Encode)
import EntityCore.Capability (isCanonicalPeerIdT, validateAbsolutePath)
import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.PeerId (parsePeerId)
import EntityCore.Wire (makeExecute)

import Fold24Spec
  ( admitted
  , callerGrant
  , configurePattern
  , dispatchUnder
  , ed31
  , ed33
  , pathAnswer
  , perOp
  , pidOf
  , sc
  , setF
  , texts
  , uk
  )
import WireHarness

-- ── fixtures ─────────────────────────────────────────────────────────────────

-- | @Base58(fe 01 ‖ 01 ‖ 32 B)@: 0xFE experimental-test in its declared form.
fe :: Text
fe = pidOf 0xFE 0x01 32 0x42

-- | @Base58(f0 01 ‖ 01 ‖ 32 B)@: experimental-range 0xF0, which has no declared form.
f0 :: Text
f0 = pidOf 0xF0 0x01 32 0x42

-- | @Base58(01 01 ‖ 32 B)@: the SHA-256 form of an Ed25519 key.
edSha :: Text
edSha = pidOf 0x01 0x01 32 0x42

hex98 :: Text
hex98 = T.replicate 49 "ab"

inv :: Answer
inv = Answer 400 "invalid_request" "pp"

ukA :: Text -> Answer
ukA = Answer 400 "unsupported_key_type"

-- | A hello on a fresh connection whose @peer_id@ is @pid@ (signed by no one: hello
-- is pre-authorized); every other field valid.
helloPid :: Text -> IO Answer
helloPid pid = withListeningPeer $ \_ port -> withConn port $ \s -> rxSend s (helloFramePid "h" pid)

helloFramePid :: Text -> Text -> BS.ByteString
helloFramePid rid pid =
  let me = helloIdentity
      params =
        makeEntity
          "system/protocol/connect/hello"
          ( VMap
              [ (VText "peer_id", VText pid)
              , (VText "nonce", VBytes (BS.replicate 32 0x5a))
              , (VText "protocols", VArray [VText "entity-core/1.0"])
              , (VText "timestamp", VUInt 1700000000000)
              , (VText "hash_formats", VArray [VText "ecfv1-sha256"])
              , (VText "key_types", VArray [VText "ed25519"])
              ]
          )
      exec = makeExecute rid "system/protocol/connect" "hello" params Nothing (idIdentityHash me) Nothing
   in encode (envelopeToCbor (Envelope exec []))

-- | A real hello as 'helloIdentity', then an authenticate SIGNED by it (its own
-- 32-byte key, key_type ed25519, the issued nonce) whose @peer_id@ is @pid@.
authPid :: Text -> IO Answer
authPid pid = withListeningPeer $ \_ port -> withConn port $ \s -> do
  h <- rxSendEnv s (helloAs helloIdentity "a-hello" [])
  let cl = helloIdentity
      nonce = maybe BS.empty id $ do
        env <- h
        res <- field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
        bytesField res "nonce"
      auth =
        makeEntity
          "primitive/any"
          ( VMap
              [ (VText "public_key", VBytes (idPublicKey cl))
              , (VText "key_type", VText "ed25519")
              , (VText "nonce", VBytes nonce)
              , (VText "peer_id", VText pid)
              ]
          )
      exec = makeExecute "a" "system/protocol/connect" "authenticate" auth Nothing (idIdentityHash cl) Nothing
      sg = signEntity cl auth
  rxSend s (encode (envelopeToCbor (Envelope exec [(idIdentityHash cl, idPeerEntity cl), (entHash sg, sg)])))

foreignId :: Text
foreignId = idPeerId (either error id (identityOfSeed (BS.replicate 32 0x33)))

mallory :: Identity
mallory = either error id (identityOfSeed (BS.replicate 32 0x5d))

-- | On an ESTABLISHED connection, a @get@ at @uri@ under a capability with @grants@,
-- signed by the author ('True') or by the WRONG key ('False').
established :: Bool -> [Value] -> Text -> IO (Bool, Answer)
established goodSig grants uri = withListeningPeer $ \_ port -> withConn port $ \s -> do
  hs <- wireHandshake s
  let q = makeEntity "primitive/any" (VMap [])
      frame
        | goodSig = execFrame True grants "x2" uri "get" q Nothing
        | otherwise =
            let cl = helloIdentity
                exec = makeExecute "x2" uri "get" q Nothing (idIdentityHash cl) Nothing
                bad = signEntity mallory exec
             in encode (envelopeToCbor (Envelope exec [(idIdentityHash cl, idPeerEntity cl), (entHash bad, bad), (idIdentityHash mallory, idPeerEntity mallory)]))
  a <- rxSend s frame
  pure (hs, a)

wideG :: Value
wideG =
  VMap
    [ (VText k, VMap [(VText "include", VArray (map VText v))])
    | (k, v) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["*", "/*/*"]), ("peers", ["*"])]
    ]

-- | Before any handshake: an UNSIGNED get at @uri@.
preHandshake :: Text -> IO Answer
preHandshake uri = withListeningPeer $ \_ port -> withConn port $ \s ->
  rxSend s (execFrame False [wideG] "x3" uri "get" (makeEntity "primitive/any" (VMap [])) Nothing)

spec :: Spec
spec = describe "post-0.8.3.24 proposal rev 1 (SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1)" $ do
  describe "X-1 a hex peer_pattern is 00 + 64 lowercase hex on every home (§6.2, §4.5a item 1a)" $
    it "X1a 00+64 hex -> 200 (control, not the caller's hash too); X1b 01+64 hex -> 400 invalid_request; X1c 00+96 hex -> 400 invalid_request" $ do
      a <- configurePattern ("00" <> T.replicate 64 "a")
      a' <- configurePattern (hexOf (idIdentityHash helloIdentity))
      b <- configurePattern ("01" <> T.replicate 64 "a")
      c <- configurePattern ("00" <> T.replicate 96 "a")
      (a, a', b, c) `shouldBe` (Answer 200 "" "pp", Answer 200 "" "pp", inv, inv)

  describe "X-5 is_canonical_peer_id reads §1.5's tables, never local support" $ do
    it "X5a is_canonical_peer_id(FE) = True; X5b FE over 31 B / 33 B = False; 0xF0 (no declared form) = False" $
      map isCanonicalPeerIdT [fe, pidOf 0xFE 0x01 31 0x42, pidOf 0xFE 0x01 33 0x42, f0, pidOf 0xFE 0x00 32 0x42]
        `shouldBe` [True, False, False, False, False]

    perOp "X5c/X5h mint: peers {include:[FE]} -> 200; {include:[F0]} -> 400 unsupported_key_type"
      [ ("X5c FE", setF "peers" (sc [fe]) callerGrant, admitted, "200")
      , ("X5h F0", setF "peers" (sc [f0]) callerGrant, uk, "400 unsupported_key_type")
      ]

    it "X5d a RECEIVED grant peers {include:[*], exclude:[FE]} -> readable, 200 (control: exclude:[the TARGET, this peer — peers binds the target, §1.4] -> 403)" $ do
      a <- dispatchUnder [setF "peers" (VMap [(VText "include", texts ["*"]), (VText "exclude", texts [fe])]) callerGrant]
      b <- dispatchUnder [setF "peers" (VMap [(VText "include", texts ["*"]), (VText "exclude", texts [idPeerId peerOwner])]) callerGrant]
      (a, b) `shouldBe` (Answer 200 "" "d", Answer 403 "capability_denied" "d")

    it "X5e hello.peer_id = FE (this peer implements Ed25519 only) -> 400 unsupported_key_type; authenticate.peer_id = FE -> 400 unsupported_key_type (control: own id hello -> 200)" $ do
      a <- helloPid fe
      b <- authPid fe
      c <- helloPid (idPeerId helloIdentity)
      (a, b, c) `shouldBe` (ukA "h", ukA "a", Answer 200 "" "h")

    it "X5f configure: peer_pattern = FE -> 200 (stored)" $
      configurePattern fe `shouldReturn` Answer 200 "" "pp"

    it "X5g first path segment FE is a valid path: validate_absolute_path True; wire -> 400 invalid_request (foreign namespace), not invalid_path" $ do
      validateAbsolutePath ("/" <> fe <> "/system/tree") `shouldBe` True
      pathAnswer fe `shouldReturn` (True, Answer 400 "invalid_request" "v1")

  describe "X-6 a wrong-length peer_id decodes; at hello it is step 7" $ do
    it "X6a/X6b hello.peer_id = Base58(01 00 ‖ 33 B) / (‖ 31 B) -> 400 unsupported_key_type" $ do
      a <- helloPid ed33
      b <- helloPid ed31
      (a, b) `shouldBe` (ukA "h", ukA "h")

    it "X6c hello.peer_id not Base58 (contains '0') -> 400 invalid_request; X6d a truncated varint -> 400 invalid_request (step 4 unchanged)" $ do
      let notB58 = "0" <> T.drop 1 (idPeerId helloIdentity)
          trunc = TE.decodeUtf8 (base58Encode (BS.pack ([0x01, 0x80])))
      either (const True) (const False) (parsePeerId (TE.encodeUtf8 trunc)) `shouldBe` True
      a <- helloPid notB58
      b <- helloPid trunc
      (a, b) `shouldBe` (Answer 400 "invalid_request" "h", Answer 400 "invalid_request" "h")

    it "X6e authenticate (signed, valid nonce) with peer_id = Base58(01 00 ‖ 33 B) -> 400 unsupported_key_type (control: own id -> 200)" $ do
      a <- authPid ed33
      b <- authPid (idPeerId helloIdentity)
      (a, b) `shouldBe` (ukA "a", Answer 200 "" "a")

  describe "X-7 configure classifies a peer_pattern in one stated order" $ do
    it "X7a \"ab\"x49 (98 lowercase hex; it DOES decode as Base58) -> 400 invalid_request (step 3)" $ do
      either (const False) (const True) (parsePeerId (TE.encodeUtf8 hex98)) `shouldBe` True
      configurePattern hex98 `shouldReturn` inv

    it "X7b Base58(01 00 ‖ 31 B) (44 chars) -> 400 unsupported_key_type (step 4; no is_peer_id floor); X7c ‖ 33 B -> same" $ do
      T.length ed31 `shouldBe` 44
      a <- configurePattern ed31
      b <- configurePattern ed33
      (a, b) `shouldBe` (ukA "pp", ukA "pp")

    it "X7d own canonical id, 00+64 hex, default -> 200" $ do
      a <- configurePattern (idPeerId helloIdentity)
      b <- configurePattern ("00" <> T.replicate 64 "0")
      c <- configurePattern "default"
      (a, b, c) `shouldBe` (Answer 200 "" "pp", Answer 200 "" "pp", Answer 200 "" "pp")

    it "X7e \"a/b\", \"\", \"00abc*\", \"*\" -> 400 invalid_request" $
      mapM configurePattern ["a/b", "", "00abc*", "*"] `shouldReturn` replicate 4 inv

    it "X7f Base58(01 01 ‖ 32 B) (Ed25519 SHA-256-form) -> 400 unsupported_key_type" $
      configurePattern edSha `shouldReturn` ukA "pp"

  describe "X-2 the address is evaluated before verify_request in every connection state" $ do
    it "X2a established: foreign-namespace EXECUTE signed by the WRONG key -> 400 invalid_request (control: own namespace, same bad signature -> 401)" $ do
      a <- established False [wideG] ("/" <> foreignId <> "/system/tree")
      b <- established False [wideG] ("/" <> idPeerId peerOwner <> "/system/tree")
      (a, b) `shouldBe` ((True, Answer 400 "invalid_request" "x2"), (True, Answer 401 "authentication_failed" "x2"))

    it "X2b established: foreign namespace + a capability whose grant is unreadable -> 400 invalid_request (control: own namespace, same capability -> 403)" $ do
      let bad = setF "peers" (sc ["garbage"]) wideG
      a <- established True [bad] ("/" <> foreignId <> "/system/tree")
      b <- established True [bad] ("/" <> idPeerId peerOwner <> "/system/tree")
      (a, b) `shouldBe` ((True, Answer 400 "invalid_request" "x2"), (True, Answer 403 "capability_denied" "x2"))

    it "X2c established: a path failing validate_absolute_path + a bad signature -> 400 invalid_path (also PreEstPathSpec (5′))" $
      established False [wideG] "/foo/system/tree" `shouldReturn` (True, Answer 400 "invalid_path" "x2")

  describe "X-3 the pre-establishment gate canonicalizes first" $
    it "X3a before the handshake a RELATIVE own-namespace EXECUTE -> 401 authentication_failed, not invalid_path (control: /foo/... -> 400 invalid_path)" $ do
      a <- preHandshake "system/tree"
      b <- preHandshake "/foo/system/tree"
      (a, b) `shouldBe` (Answer 401 "authentication_failed" "x3", Answer 400 "invalid_path" "x3")

  it "fixtures: FE and F0 decode; FE is >= 46 Base58 chars" $
    (either (const False) (const True) (parsePeerId (TE.encodeUtf8 fe)), either (const False) (const True) (parsePeerId (TE.encodeUtf8 f0)), T.length fe >= 46)
      `shouldBe` (True, True, True)
