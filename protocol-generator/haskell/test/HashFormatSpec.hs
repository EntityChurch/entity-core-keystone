{-# LANGUAGE OverloadedStrings #-}

-- | R-e of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — a Reserved code is refused AS A
-- CODE IN AN ADDRESS (§1.2, 0.8.3.8/.12): a carried @content_hash@ whose FORMAT
-- this peer does not compute is @400 unsupported_content_hash_format@, decided
-- before any recompute. A supported format with a wrong digest stays
-- @400 hash_mismatch@. A Reserved IDENTIFIER in a hello's offer list is not
-- refused — it simply does not intersect.
--
-- (The precedence of this refusal against OTHER failures is §4.7 step 1 — held
-- with R-f. The code for the single-failure input is not held.) Each row names
-- its PLANT. Rows marked REGRESSION were already true by source read and are kept
-- so they stay true.
module HashFormatSpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Data.Word (Word8)
import Test.Hspec

import EntityCore.Codec.Error (CodecError (..))
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.Model
import EntityCore.Peer (dispatch)
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)
import EntityCore.Wire (makeExecute, preAdmissionRefusal)
import PeerHarness

reEntity :: Entity
reEntity = makeEntity "primitive/any" (VMap [(VText "v", VUInt 1)])

-- | The wire form of 'reEntity' carrying an arbitrary content_hash.
carrying :: BS.ByteString -> Value
carrying h =
  VMap [(VText "type", VText (entType reEntity)), (VText "data", entData reEntity), (VText "content_hash", VBytes h)]

reHash :: Word8 -> Int -> BS.ByteString
reHash fmt n = BS.cons fmt (BS.replicate n 0xAB)

codeOfDecode :: Either CodecError a -> (Int, Text)
codeOfDecode = either (preAdmissionRefusal . Right) (const (200, "decoded"))

hello :: H -> [Text] -> Maybe Text -> IO (Int, Maybe Text)
hello h hashFormats mpid = do
  let params =
        makeEntity
          "system/protocol/connect/hello"
          ( VMap
              [ (VText "peer_id", VText (maybe (idPeerId (hClient h)) id mpid))
              , (VText "nonce", VBytes (BS.replicate 32 7))
              , (VText "protocols", VArray [VText "entity-core/1.0"])
              , (VText "timestamp", VUInt 1)
              , (VText "hash_formats", VArray (map VText hashFormats))
              , (VText "key_types", VArray [VText "ed25519"])
              ]
          )
      exec = makeExecute "h" "system/protocol/connect" "hello" params Nothing (idIdentityHash (hClient h)) Nothing
  menv <- dispatch (hPeer h) (hConn h) (Envelope exec [])
  pure $ case menv of
    Nothing -> (-1, Nothing)
    Just env ->
      ( maybe (-1) fromIntegral (uintField (envRoot env) "status")
      , field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor >>= (`textField` "code")
      )

spec :: Spec
spec = describe "R-e: a reserved hash format in an address is unsupported, not mismatched (§1.2, 0.8.3.8/.12)" $ do
  -- (2) a Reserved format (0x02, SHA-512) — and the Validated 0x01 this peer does
  -- not recompute at ingest — in an address.
  -- PLANT E1: drop the pre-recompute format test in entityOfCbor -> hash_mismatch.
  it "(2) a carried 0x02 (and 0x01) content_hash -> 400 unsupported_content_hash_format" $
    ( codeOfDecode (entityOfCbor (carrying (reHash 0x02 64)))
    , codeOfDecode (entityOfCbor (carrying (reHash 0x01 48)))
    )
      `shouldBe` ((400, "unsupported_content_hash_format"), (400, "unsupported_content_hash_format"))

  -- Antecedent: a SUPPORTED format with a wrong digest is still hash_mismatch.
  -- PLANT E2: refuse every carried hash that does not bind as "unsupported".
  it "antecedent: 0x00 with a wrong digest stays 400 hash_mismatch" $ do
    let good = entHash reEntity
        wrong = BS.init good `BS.snoc` (BS.last good + 1)
    codeOfDecode (entityOfCbor (carrying wrong)) `shouldBe` (400, "hash_mismatch")

  -- Antecedent: a MALFORMED format varint is not "a code we do not run" — it keeps
  -- its old answer. PLANT E3: compare the first byte instead of decoding the varint.
  it "a truncated format varint (0x80) is not classified as an unsupported format" $
    codeOfDecode (entityOfCbor (carrying (BS.pack [0x80]))) `shouldBe` (400, "hash_mismatch")

  -- The same Reserved code in an `included` entity refuses the envelope with it.
  -- PLANT: E1.
  it "a 0x02 content_hash on an `included` entity -> 400 unsupported_content_hash_format" $ do
    let hsh = reHash 0x02 64
        env = VMap [(VText "root", entityToCbor reEntity), (VText "included", VMap [(VBytes hsh, carrying hsh)])]
    codeOfDecode (envelopeOfCbor env) `shouldBe` (400, "unsupported_content_hash_format")

  -- (3) REGRESSION: a hello offering a Reserved identifier ALONGSIDE a supported one
  -- is accepted — the identifier does not intersect.
  -- PLANT E5: refuse the hello when hash_formats names any unknown identifier.
  it "(3) a hello offering [ecfv1-sha512, ecfv1-sha256] is accepted (no intersection, no refusal)" $ do
    h <- newH False
    fst <$> hello h ["ecfv1-sha512", "ecfv1-sha256"] Nothing `shouldReturn` 200

  -- (4) REGRESSION: a hello whose peer_id encodes a Reserved key type (0x04) is a
  -- code in an address -> 400 unsupported_key_type. Antecedent: (3)'s own peer_id.
  -- PLANT E6: drop the hello's initiator key-type check.
  it "(4) a hello whose peer_id names key type 0x04 -> 400 unsupported_key_type" $ do
    h <- newH False
    let pid = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x04 0x01 (BS.replicate 32 9)))
    hello h ["ecfv1-sha256"] (Just pid) `shouldReturn` (400, Just "unsupported_key_type")

  -- (1) REGRESSION: tree put of an entity carrying a 0x02 hash -> 400
  -- unsupported_content_hash_format; the control under 0x00 -> 200.
  -- PLANT E7: let admitPut's hashDigestLen accept 0x02 (64 bytes).
  it "(1) put of an entity under 0x02 -> 400 unsupported_content_hash_format; control 0x00 -> 200" $ do
    h <- newH False
    let putE v = call h [grantOf ["system/tree"] ["put"] ["app/*"]] "system/tree" "put"
          (makeEntity "primitive/any" (VMap [(VText "entity", v)])) (Just (treeGetResource ["app/re"] []))
    bad <- putE (carrying (reHash 0x02 64))
    good <- putE (entityToCbor reEntity)
    ((rStatus bad, rCode bad), rStatus good) `shouldBe` ((400, Just "unsupported_content_hash_format"), 200)
