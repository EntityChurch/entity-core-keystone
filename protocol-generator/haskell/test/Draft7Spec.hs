{-# LANGUAGE OverloadedStrings #-}

-- | K-29-2 (carried-request DRAFT 7, entity-core-protocol 96de1da: §3a, §3.1, §6.3
-- @put@ step 1, §9): the envelope's NAME in @request@, the no-name refusals, F119,
-- the closed wire wrapper (F121) and the width rule — at the REAL admission path over
-- a raw established session ('WireHarness'), plus the name's known-answer vector.
-- Replaces K-28-1's F117Spec: DRAFT 6 withdrew naming a refused root by its
-- recomputed hash, so every refusal at or before the receive boundary names nothing.
--
-- PLANTS (each executed, each must redden the rows named):
--   P1 'envelopeOfCbor' drops the closed-wrapper key checks       → (W1) (W2) (W3)
--   P2 'envelopeName' sorts the included keys bytewise only on the raw key
--      (no length-first)                                           → (N2)
--   P3 the responder names a pre-boundary refusal by the root's
--      recomputed hash again (DRAFT 4)                             → (H1) (F119)
--   P4 the hash-form check treats any code at the wrong width as
--      invalid_request (keystone's withdrawn -16-a reading)        → (L1)
module Draft7Spec (spec) where

import Crypto.Hash (Digest, SHA256, hash)
import qualified Data.ByteArray as BA
import qualified Data.ByteString as BS
import Data.Text (Text)
import Test.Hspec

import EntityCore.Codec.CBOR (decode, encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.Model
import EntityCore.Peer (Peer (..), responseSignedBy)
import WireHarness (execFrame, helloFrame, peerOwner, rxSendEnv, withEstConn, withListeningPeer)

hex :: String -> BS.ByteString
hex = BS.pack . go
  where
    go (a : b : r) = fromIntegral (nib a * 16 + nib b) : go r
    go _ = []
    nib c
      | c >= '0' && c <= '9' = fromEnum c - fromEnum '0'
      | otherwise = fromEnum c - fromEnum 'a' + 10

sha256 :: BS.ByteString -> BS.ByteString
sha256 b = BA.convert (hash b :: Digest SHA256)

-- | Hand-written heads, so the length-first row does not lean on the codec it tests.
bstrHead :: BS.ByteString -> BS.ByteString
bstrHead k
  | BS.length k < 24 = BS.cons (0x40 + fromIntegral (BS.length k)) k
  | otherwise = BS.pack [0x58, fromIntegral (BS.length k)] <> k

-- ── raw-frame surgery ────────────────────────────────────────────────────────

-- | A frame's payload, decoded (it is canonical: we built it), transformed and
-- re-encoded canonically.
onPayload :: (Value -> Value) -> BS.ByteString -> BS.ByteString
onPayload f p = either (error . show) (encode . f) (decode p)

setKey :: Text -> Value -> Value -> Value
setKey k v (VMap kvs) = VMap ([(a, b) | (a, b) <- kvs, a /= VText k] ++ [(VText k, v)])
setKey _ _ x = x

dropKey :: Text -> Value -> Value
dropKey k (VMap kvs) = VMap [(a, b) | (a, b) <- kvs, a /= VText k]
dropKey _ x = x

onRoot :: (Value -> Value) -> Value -> Value
onRoot f env = maybe env (\r -> setKey "root" (f r) env) (mapGet env "root")

-- | Apply @f@ to the first @included@ entity map.
onFirstIncluded :: (Value -> Value) -> Value -> Value
onFirstIncluded f env = case mapGet env "included" of
  Just (VMap ((k, v) : rest)) -> setKey "included" (VMap ((k, f v) : rest)) env
  _ -> env

envOf :: BS.ByteString -> Envelope
envOf p = either (error . show) id (decode p >>= envelopeOfCbor)

-- | An honest authored request R (a signed tree get, so @included@ carries the
-- author's signature, its identity and a capability chain).
honest :: Text -> BS.ByteString
honest rid = execFrame True [] rid ("/" <> idPeerId peerOwner <> "/system/tree") "get" (makeEntity "primitive/any" (VMap [])) Nothing

data Seen = Seen {sStatus :: Maybe Integer, sCode :: Maybe Text, sRequest :: Maybe BS.ByteString}
  deriving (Eq, Show)

-- | Send each payload on ONE established session, in order; each answer must be
-- signed by the peer.
answers :: [BS.ByteString] -> IO [Seen]
answers ps = withListeningPeer $ \p port -> withEstConn port $ \w ->
  mapM
    ( \pl -> do
        Just env <- rxSendEnv w pl
        responseSignedBy (idPeerEntity (peerIdentity p)) env `shouldReturn` True
        let root = envRoot env
            code = field root "result" >>= either (const Nothing) Just . entityOfCbor >>= (`textField` "code")
        pure (Seen (fromIntegral <$> uintField root "status") code (bytesField root "request"))
    )
    ps

noName :: Integer -> Text -> Seen
noName s c = Seen (Just s) (Just c) Nothing

spec :: Spec
spec = describe "K-29-2: carried-request DRAFT 7 (the name, the no-name refusals, the closed wrapper)" $ do
  describe "the name's known-answer vector (go -16-a §4, reproduced independently)" $ do
    it "(N1) the vector: three entities under ecfv1-sha256 -> 0012fb05…2fc2d" $ do
      let root = makeEntity "test/request-name" (VMap [(VText "n", VUInt 1)])
          a = makeEntity "test/a" (VMap [(VText "n", VUInt 2)])
          b = makeEntity "test/b" (VMap [(VText "n", VUInt 3)])
      entHash root `shouldBe` hex "00b573043411fc6130c34e369cae222202acb705e55a6ece4dac5ede2befc6caf9"
      envelopeName (Envelope root [(entHash b, b), (entHash a, a)])
        `shouldBe` hex "0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d"
    it "(N2) keys sort length-first on their ENCODING: a 33-byte 0x02 key precedes a 49-byte 0x01 key" $ do
      -- Chosen so the raw keys sort the OTHER way (0x01… < 0x02…); go's pair (a
      -- 33-byte 0x00 key, a 49-byte 0x01 key) sorts alike either way.
      let root = makeEntity "test/request-name" (VMap [(VText "n", VUInt 1)])
          k33 = BS.cons 0x02 (BS.replicate 32 0xff)
          k49 = BS.cons 0x01 (BS.replicate 48 0x00)
          pre = BS.singleton 0x83 <> bstrHead (entHash root) <> bstrHead k33 <> bstrHead k49
          junk = makeEntity "test/a" (VMap [])
      envelopeName (Envelope root [(k49, junk), (k33, junk)]) `shouldBe` BS.cons 0x00 (sha256 pre)
    it "(N3) an envelope with no included entries names [root.content_hash] alone" $ do
      let root = makeEntity "test/request-name" (VMap [(VText "n", VUInt 1)])
      envelopeName (Envelope root []) `shouldBe` BS.cons 0x00 (sha256 (BS.singleton 0x81 <> bstrHead (entHash root)))
    it "(N4) the encoder writes no `included` for an envelope with none (DRAFT 7)" $
      mapGet (envelopeToCbor (Envelope (makeEntity "test/a" (VMap [])) [])) "included" `shouldBe` Nothing

  describe "the responder names exactly the envelope it established" $ do
    it "(R1) an honest request is answered naming its envelope, not its root" $ do
      let r = honest "d7-r1"
      [s] <- answers [r]
      sRequest s `shouldBe` Just (envelopeName (envOf r))
      sRequest s `shouldNotBe` Just (entHash (envRoot (envOf r)))
    it "(R2) connect:renew (no included) is named [root.content_hash]" $ do
      let r = helloFrame "d7-r2"
      [s] <- answers [r]
      s `shouldBe` Seen (Just 200) Nothing (Just (envelopeName (envOf r)))
    it "(B1) the broken copy: R with the author's signature altered gets a 401 named as the COPY, then R is named as R" $ do
      let r = honest "d7-b1"
          envR = envOf r
          isExecSig (_, e) = entType e == "system/signature" && bytesField e "target" == Just (entHash (envRoot envR))
          broken = [if isExecSig ke then rekey (setSig (snd ke)) else ke | ke <- envIncluded envR]
          setSig e = e {entData = setKey "signature" (VBytes (BS.replicate 64 0x11)) (entData e)}
          rekey e = let e' = makeEntity (entType e) (entData e) in (entHash e', e')
          copy = Envelope (envRoot envR) broken
      [c, s] <- answers [encode (envelopeToCbor copy), r]
      (sStatus c, sRequest c) `shouldBe` (Just 401, Just (envelopeName copy))
      envelopeName copy `shouldNotBe` envelopeName envR
      sRequest s `shouldBe` Just (envelopeName envR)

  describe "F121: the wire wrapper is closed — each copy of R refused 400 invalid_request with NO request" $ do
    let r = helloFrame "d7-w"
        rx = honest "d7-wx"
    it "(W1) an extra key in the envelope map" $
      answers [onPayload (setKey "zz" (VUInt 1)) r] `shouldReturn` [noName 400 "invalid_request"]
    it "(W2) an extra key in the root's entity map" $
      answers [onPayload (onRoot (setKey "zz" (VUInt 1))) r] `shouldReturn` [noName 400 "invalid_request"]
    it "(W3) an extra key in one included entity's map; then R itself is named as R" $ do
      [c, s] <- answers [onPayload (onFirstIncluded (setKey "zz" (VUInt 1))) rx, rx]
      c `shouldBe` noName 400 "invalid_request"
      sRequest s `shouldBe` Just (envelopeName (envOf rx))
    it "(W4) R's root alone with `included: {}`" $
      answers [onPayload (setKey "included" (VMap [])) r] `shouldReturn` [noName 400 "invalid_request"]

  describe "the no-name refusals: each at its landed code, none naming a request" $ do
    let r = helloFrame "d7-h"
        rootHash h = onPayload (onRoot (setKey "content_hash" (VBytes h))) r
    it "(F119) a root with no content_hash -> 400 invalid_request, never run" $
      answers [onPayload (onRoot (dropKey "content_hash")) r] `shouldReturn` [noName 400 "invalid_request"]
    it "(H1) a root failing its hash -> 400 hash_mismatch" $
      answers [rootHash (BS.cons 0x00 (BS.replicate 32 0xab))] `shouldReturn` [noName 400 "hash_mismatch"]
    it "(H2) a root with no type -> 400 invalid_request" $
      answers [onPayload (onRoot (dropKey "type")) r] `shouldReturn` [noName 400 "invalid_request"]
    it "(H3) a type that is not text -> 400 invalid_request" $
      answers [onPayload (onRoot (setKey "type" (VUInt 7))) r] `shouldReturn` [noName 400 "invalid_request"]
    it "(H4) a mis-keyed included entry -> 400 hash_mismatch" $ do
      let rx = honest "d7-h4"
          rekey v = case v of
            VMap ((_, e) : rest) -> VMap ((VBytes (BS.cons 0x00 (BS.replicate 32 0xcd)), e) : rest)
            x -> x
      answers [onPayload (\env -> maybe env (\i -> setKey "included" (rekey i) env) (mapGet env "included")) rx]
        `shouldReturn` [noName 400 "hash_mismatch"]
    it "(H5) not canonical (a non-minimal text head in data) -> 400 non_canonical_ecf" $ do
      let canon = encode (VText "d7-nc-unique-id")
          nonMin = BS.pack [0x78, 15] <> BS.drop 1 canon
          (pre, post) = BS.breakSubstring canon (helloFrame "d7-nc-unique-id")
      answers [pre <> nonMin <> BS.drop (BS.length canon) post] `shouldReturn` [noName 400 "non_canonical_ecf"]
    it "(L1) the width rule: 0x02 at 33 bytes and at 65 -> unsupported_content_hash_format; 0x7f -> the same" $
      answers [rootHash (BS.cons 0x02 (BS.replicate 32 0)), rootHash (BS.cons 0x02 (BS.replicate 64 0)), rootHash (BS.cons 0x7f (BS.replicate 32 0))]
        `shouldReturn` replicate 3 (noName 400 "unsupported_content_hash_format")
    it "(L2) a hash that does not decode (the format byte alone, empty, a truncated varint) or 0x00 at 32 bytes -> invalid_request" $
      answers [rootHash (BS.singleton 0x02), rootHash BS.empty, rootHash (BS.singleton 0x80), rootHash (BS.cons 0x00 (BS.replicate 31 0))]
        `shouldReturn` replicate 4 (noName 400 "invalid_request")
    it "(L3) an included KEY under a code this peer does not run -> unsupported_content_hash_format" $ do
      let rx = honest "d7-l3"
          rekey v = case v of
            VMap ((_, e) : rest) -> VMap ((VBytes (BS.cons 0x02 (BS.replicate 64 0)), e) : rest)
            x -> x
      answers [onPayload (\env -> maybe env (\i -> setKey "included" (rekey i) env) (mapGet env "included")) rx]
        `shouldReturn` [noName 400 "unsupported_content_hash_format"]
