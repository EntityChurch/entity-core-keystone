{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

-- | R-x of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 — every non-canonical ECF frame is
-- @400 non_canonical_ecf@ (§1.11, §4.7, §4.11; ENTITY-CBOR-ENCODING §6.3, §9.2;
-- required since 0.8.2.27, tag positions widened to the whole frame at 0.8.3.23).
-- Bytes that DECODE as CBOR and are not canonical ECF take that code wherever the
-- defect sits; bytes that do NOT decode stay @400 invalid_request@; a correlated
-- coded frame wherever the request_id survives, and the stream stays synchronized.
--
-- DRIVEN OVER A SOCKET, through the REAL admission path: each payload is written raw
-- (length prefix + bytes) to a peer listening via 'acceptLoop', so 'readLoop' /
-- 'envelopeOfFrame' / 'preAdmissionRefusal' / 'salvageRequestId' answer exactly as
-- they would for any client. The base frame is a valid @hello@ EXECUTE, which the
-- peer admits pre-authentication (the control row answers 200). After each refusal
-- the SAME connection is sent a canonical hello, which must be served: the stream
-- stayed synchronized. Mirrors go's @non_canonical_ecf_test.go@ row for row, plus an
-- @included@-entity position and a negative-NaN row.
--
-- PLANTS (each must redden a named example):
--   X1 map one member back to invalid_request   → "wire: every member at every position"
--   X2 let a non-minimal integer decode         → "wire: …", "codec partition"
--   X3 check tags in `data` only                → "wire: …"
--   X4 drop the re-encode-and-compare           → "wire: …" (NaN rows), "codec: … BY NAME"
-- X2 and X3 alone are caught by "codec: each member is refused BY NAME": with the
-- compare intact the wire still answers non_canonical_ecf (the compare refuses the
-- same bytes). X2a / X3a (each WITH the compare removed) are caught on the wire.
module NonCanonicalSpec (spec) where

import Control.Concurrent (forkIO, killThread)
import Control.Exception (IOException, bracket, try)
import Data.Bits ((.&.), (.|.))
import Data.List (isInfixOf)
import qualified Data.ByteString as BS
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import qualified Data.Text as T
import GHC.Float (castWord64ToDouble)
import Network.Socket
import Network.Socket.ByteString (recv, sendAll)
import System.Timeout (timeout)
import Test.Hspec

import EntityCore.Codec.CBOR (decode, encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed)
import EntityCore.Model
import EntityCore.Peer (createPeer)
import EntityCore.SeedPolicy (SeedPolicy (..))
import EntityCore.Transport (acceptLoop, listenOn)
import EntityCore.Wire (envelopeOfFrame, frameHeader, makeExecute, parseFrameLength, preAdmissionRefusal)

-- ── raw encoding: minimal heads, maps in the GIVEN order, duplicates kept ─────

rawEnc :: Value -> BS.ByteString
rawEnc = \case
  VArray xs -> hd 0x80 (length xs) <> foldMap rawEnc xs
  VMap kvs -> hd 0xa0 (length kvs) <> foldMap (\(k, v) -> rawEnc k <> rawEnc v) kvs
  v -> encode v
  where
    hd mt n =
      let b = encode (VUInt (fromIntegral n))
       in BS.cons ((BS.head b .&. 0x1f) .|. mt) (BS.tail b)

-- | Apply @f@ to the value at text key @k@ of a map (decoded order kept).
at :: Text -> (Value -> Value) -> Value -> Value
at k f (VMap kvs) = VMap [(kk, if kk == VText k then f v else v) | (kk, v) <- kvs]
at k _ _ = error ("at: not a map, wanted " ++ T.unpack k)

atMap :: ([(Value, Value)] -> [(Value, Value)]) -> Value -> Value
atMap f (VMap kvs) = VMap (f kvs)
atMap _ _ = error "atMap: not a map"

-- | Replace the ONE occurrence of @needle@ in @hay@ (absent or repeated is an error:
-- a splice that lands twice would be measuring something else).
splice :: BS.ByteString -> BS.ByteString -> BS.ByteString -> BS.ByteString
splice hay needle replacement =
  let (pre, rest) = BS.breakSubstring needle hay
   in if BS.null rest || not (BS.null (snd (BS.breakSubstring needle (BS.drop 1 rest))))
        then error ("splice: needle absent or not unique: " ++ show needle)
        else pre <> replacement <> BS.drop (BS.length needle) rest

enc :: Value -> BS.ByteString
enc = encode

nan :: Double
nan = castWord64ToDouble 0x7ff8000000000000

me :: Identity
me = either error id (identityOfSeed (BS.replicate 32 0xC1))

-- | The base frame: a valid hello EXECUTE with request_id @rid@. @xfloat@ (1.5),
-- @xint@ (5) and @xnan@ (NaN) are unknown params fields — MUST-ignore — giving the
-- float, NaN and small-integer members a unique splice site inside @data@; the
-- one @included@ entity (@yint@: 7) is the included-entity position. The NaN rows
-- splice one NaN for another so the content_hash still verifies and the only
-- defect left is the encoding.
rxHello :: Text -> BS.ByteString
rxHello rid =
  let params =
        makeEntity
          "system/protocol/connect/hello"
          ( VMap
              [ (VText "peer_id", VText (idPeerId me))
              , (VText "nonce", VBytes (BS.replicate 32 0x5a))
              , (VText "protocols", VArray [VText "entity-core/1.0"])
              , (VText "timestamp", VUInt 1700000000000)
              , (VText "xfloat", VFloat 1.5)
              , (VText "xint", VUInt 5)
              , (VText "xnan", VFloat nan)
              ]
          )
      inc = makeEntity "primitive/any" (VMap [(VText "yint", VUInt 7)])
      exec = makeExecute rid "system/protocol/connect" "hello" params Nothing (idIdentityHash me) Nothing
   in encode (envelopeToCbor (Envelope exec [(entHash inc, inc)]))

data RxCase = RxCase
  { cMember :: String
  , cPosition :: String
  , cFrame :: BS.ByteString
  , cCode :: Maybe Text -- ^ Just code = 400 code; Nothing = admitted (200)
  , cRid :: Text -- ^ the request_id the answer must carry ("" = uncorrelated allowed)
  }

nce :: Maybe Text
nce = Just "non_canonical_ecf"

inv :: Maybe Text
inv = Just "invalid_request"

rxCases :: [RxCase]
rxCases =
  [ RxCase "canonical (control)" "-" (rxHello "rx-ok") Nothing "rx-ok"
  , RxCase "truncated item (does not decode)" "whole frame" (let b = rxHello "rx-trunc" in BS.take (BS.length b - 3) b) inv ""
  , RxCase "trailing bytes (does not decode)" "whole frame" (rxHello "rx-trail" <> BS.singleton 0x00) inv ""
  , -- tag (major type 6)
    sp "tag" "data (params.protocols[0])" "rx-tag-d" proto (BS.cons 0xc0 proto) nce
  , sp "tag" "envelope (tag 32 on uri)" "rx-tag-e" uri (BS.pack [0xd8, 0x20] <> uri) nce
  , sp "tag" "envelope (tag on request_id)" "rx-tag-e2" (ridText "rx-tag-e2") (BS.cons 0xc0 (ridText "rx-tag-e2")) nce
  , RxCase "tag 55799" "whole frame" (BS.pack [0xd9, 0xd9, 0xf7] <> rxHello "rx-tag-f") nce "rx-tag-f"
  , sp "tag" "included entity data (yint)" "rx-tag-i" yint (enc (VText "yint") <> BS.pack [0xc0, 0x07]) nce
  , -- non-minimal integer / length
    sp "non-minimal integer" "data (xint 5 as 18 05)" "rx-nmi-d" xint (enc (VText "xint") <> BS.pack [0x18, 0x05]) nce
  , sp "non-minimal integer" "included entity data (yint 7 as 18 07)" "rx-nmi-i" yint (enc (VText "yint") <> BS.pack [0x18, 0x07]) nce
  , sp "non-minimal length" "data (protocols array 98 01)" "rx-nml-d" (BS.cons 0x81 proto) (BS.pack [0x98, 0x01] <> proto) nce
  , sp "non-minimal length" "envelope (request_id text 78 len)" "rx-nml-e" (ridText "rx-nml-e") (BS.pack [0x78, 8] <> "rx-nml-e") nce
  , RxCase "non-minimal length" "whole frame (top map b8 n)" (let b = rxHello "rx-nml-f" in BS.pack [0xb8, BS.head b .&. 0x1f] <> BS.tail b) nce "rx-nml-f"
  , -- indefinite length
    sp "indefinite length" "data (protocols 9f..ff)" "rx-ind-d" (BS.cons 0x81 proto) (BS.cons 0x9f proto <> BS.singleton 0xff) nce
  , sp "indefinite length" "envelope (request_id 7f..ff)" "rx-ind-e" (ridText "rx-ind-e") (BS.cons 0x7f (ridText "rx-ind-e") <> BS.singleton 0xff) nce
  , RxCase "indefinite length" "whole frame (top map bf..ff)" (let b = rxHello "rx-ind-f" in BS.cons 0xbf (BS.tail b) <> BS.singleton 0xff) nce "rx-ind-f"
  , -- keys out of ECF order
    mu "keys out of order" "data (params.data reversed)" "rx-ord-d" (paramsData (atMap reverse)) nce
  , mu "keys out of order" "envelope (execute data reversed)" "rx-ord-e" (execData (atMap reverse)) nce
  , mu "keys out of order" "entity wrapper (root reversed)" "rx-ord-w" (at "root" (atMap reverse)) nce
  , mu "keys out of order" "envelope (top map reversed)" "rx-ord-t" (atMap reverse) nce
  , -- duplicate map key
    mu "duplicate key" "data (params.data nonce twice)" "rx-dup-d" (paramsData (atMap (\kvs -> kvs ++ [(VText "nonce", VBytes (BS.replicate 32 0x5a))]))) nce
  , mu "duplicate key" "envelope (request_id twice)" "rx-dup-e" (execData (atMap (++ [(VText "request_id", VText "rx-dup-e")]))) nce
  , -- non-shortest float / non-canonical NaN
    sp "non-shortest float" "data (1.5 as fb)" "rx-flt-d" (BS.pack [0xf9, 0x3e, 0x00]) (BS.pack [0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]) nce
  , sp "non-canonical NaN" "data (xnan f9 7e00 -> f9 7e01)" "rx-nan-d" (BS.pack [0xf9, 0x7e, 0x00]) (BS.pack [0xf9, 0x7e, 0x01]) nce
  , sp "non-canonical NaN" "data (xnan f9 7e00 -> f9 fe00, sign bit)" "rx-nan-s" (BS.pack [0xf9, 0x7e, 0x00]) (BS.pack [0xf9, 0xfe, 0x00]) nce
  , -- UNSURE members (the text names neither; classified as go did — see the recipe).
    -- Invalid UTF-8 in a text string: WELL-FORMED, so non_canonical_ecf, correlated
    -- (post-0.8.3.23 proposal P-6, 2026-10-03; this row answered invalid_request,
    -- uncorrelated, at the .23 sweep — the go vanguard's reading, now inverted).
    sp "invalid UTF-8 (P-6: well-formed, not ECF)" "data (protocols[0])" "rx-utf-d" proto (BS.init proto <> BS.singleton 0xff) nce
  , -- A well-formed simple value ECF has no value for decodes as CBOR: non-canonical.
    sp "undefined f7 (unsure: non-canonical)" "data (xint -> f7)" "rx-und-d" xint (enc (VText "xint") <> BS.singleton 0xf7) nce
  , sp "simple(16) f0 (unsure: non-canonical)" "data (xint -> f0)" "rx-smp-d" xint (enc (VText "xint") <> BS.singleton 0xf0) nce
  ]
  where
    proto = enc (VText "entity-core/1.0")
    uri = enc (VText "system/protocol/connect")
    xint = enc (VText "xint") <> BS.singleton 0x05
    yint = enc (VText "yint") <> BS.singleton 0x07
    ridText r = enc (VText r)
    sp member pos rid needle repl code = RxCase member pos (splice (rxHello rid) needle repl) code rid
    -- decode the canonical base frame, apply f, re-encode RAW (order + duplicates kept)
    mu member pos rid f code =
      RxCase member pos (rawEnc (f (either (error . show) id (decode (rxHello rid))))) code rid
    execData f = at "root" (at "data" f)
    paramsData f = execData (at "params" (at "data" f))

-- ── the socket ────────────────────────────────────────────────────────────────

recvExact :: Socket -> Int -> IO (Maybe BS.ByteString)
recvExact sock n = go BS.empty
  where
    go acc
      | BS.length acc >= n = pure (Just acc)
      | otherwise = do
          r <- try (recv sock (n - BS.length acc)) :: IO (Either IOException BS.ByteString)
          case r of
            Right chunk | not (BS.null chunk) -> go (acc <> chunk)
            _ -> pure Nothing

data Answer = Answer Int Text Text | NoFrame
  deriving (Eq)

instance Show Answer where
  show NoFrame = "NO FRAME"
  show (Answer s c r) = show s ++ (if T.null c then "" else " " ++ T.unpack c) ++ " rid=" ++ T.unpack r

-- | Write one length-prefixed payload, read one frame back (3 s bound).
rxSend :: Socket -> BS.ByteString -> IO Answer
rxSend sock payload = do
  w <- try (sendAll sock (frameHeader (BS.length payload) <> payload)) :: IO (Either IOException ())
  case w of
    Left _ -> pure NoFrame
    Right () -> fmap (fromMaybe NoFrame) . timeout 3000000 $ do
      mh <- recvExact sock 4
      case mh of
        Nothing -> pure NoFrame
        Just hdr -> do
          mb <- recvExact sock (parseFrameLength hdr)
          pure $ case mb >>= either (const Nothing) Just . envelopeOfFrame of
            Nothing -> NoFrame
            Just env ->
              let root = envRoot env
                  st = maybe (-1) fromIntegral (uintField root "status")
                  res = field root "result" >>= either (const Nothing) Just . entityOfCbor
               in Answer st (if st == 200 then "" else fromMaybe "" (res >>= (`textField` "code"))) (fromMaybe "" (textField root "request_id"))

dial :: Int -> IO Socket
dial port = do
  addr : _ <- getAddrInfo (Just defaultHints {addrSocketType = Stream}) (Just "127.0.0.1") (Just (show port))
  s <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
  connect s (addrAddress addr)
  pure s

-- | Drive one case on a fresh connection: (answer, after, ok).
drive :: Int -> RxCase -> IO (Answer, Maybe Answer, Bool)
drive port c = bracket (dial port) close $ \sock -> do
  a <- rxSend sock (cFrame c)
  let okFirst = case (a, cCode c) of
        (NoFrame, _) -> False
        (Answer s _ r, Nothing) -> s == 200 && r == cRid c
        (Answer s code r, Just want) -> s == 400 && code == want && (T.null (cRid c) || r == cRid c)
  -- The stream stays synchronized: a canonical hello on the same connection is served.
  -- (Every payload here is a COMPLETE frame — even the truncated CBOR item — so the
  -- framing is intact after every refusal and the follow-up is owed on every row.)
  if cCode c == Nothing
    then pure (a, Nothing, okFirst)
    else do
      b <- rxSend sock (rxHello "rx-after")
      pure (a, Just b, okFirst && b == Answer 200 "" "rx-after")

spec :: Spec
spec = describe "R-x: every non-canonical ECF frame is 400 non_canonical_ecf (§1.11, §4.7, §4.11; ECF §9.2)" $ do
  it "wire: every member at every position, correlated, stream synchronized" $ do
    p <- createPeer (BS.replicate 32 0xC0) SeedPolicyStandard False
    rows <- bracket (listenOn 0) (\(ls, _) -> close ls) $ \(ls, port) ->
      bracket (forkIO (acceptLoop p ls)) killThread $ \_ ->
        mapM (\c -> (,) c <$> drive port c) rxCases
    let line (c, (a, aft, okRow)) =
          "| " ++ cMember c ++ " | " ++ cPosition c ++ " | " ++ show a
            ++ " | after: " ++ maybe "-" show aft ++ (if okRow then "" else "   <-- WANT " ++ maybe "200" (\w -> "400 " ++ T.unpack w) (cCode c) ++ (if T.null (cRid c) then "" else " rid=" ++ T.unpack (cRid c)))
    mapM_ (putStrLn . line) rows
    [line r | r@(_, (_, _, False)) <- rows] `shouldBe` []

  -- The partition at the codec: does-not-decode is NOT the non-canonical class; every
  -- member IS. Asserted end to end through 'preAdmissionRefusal', the one classifier.
  it "codec partition: decode error -> the code the wire answers" $ do
    let codeOf b = either (snd . preAdmissionRefusal . Right) (const "decoded") (decode (BS.pack (map fromIntegral b)))
        cases :: [(String, [Integer], Text)]
        cases =
          [ ("non-minimal uint 18 05", [0x18, 0x05], "non_canonical_ecf")
          , ("non-minimal nint 38 05", [0x38, 0x05], "non_canonical_ecf")
          , ("non-minimal length 78 01 61", [0x78, 0x01, 0x61], "non_canonical_ecf")
          , ("indefinite array 9f 01 ff", [0x9f, 0x01, 0xff], "non_canonical_ecf")
          , ("indefinite text 7f 61 61 ff", [0x7f, 0x61, 0x61, 0xff], "non_canonical_ecf")
          , ("keys out of order {bb, a}", [0xa2, 0x62, 0x62, 0x62, 0x01, 0x61, 0x61, 0x02], "non_canonical_ecf")
          , ("duplicate key", [0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02], "non_canonical_ecf")
          , ("tag 0", [0xc0, 0x60], "non_canonical_ecf")
          , ("float 1.0 as fa", [0xfa, 0x3f, 0x80, 0, 0], "non_canonical_ecf")
          , ("NaN payload f9 7e01", [0xf9, 0x7e, 0x01], "non_canonical_ecf")
          , ("negative NaN f9 fe00", [0xf9, 0xfe, 0x00], "non_canonical_ecf")
          , ("unassigned simple value 0xf0 (simple 16)", [0xf0], "non_canonical_ecf")
          , ("undefined 0xf7", [0xf7], "non_canonical_ecf")
          , ("simple value f8 20 (two-byte, >= 32)", [0xf8, 0x20], "non_canonical_ecf")
          , ("truncated text", [0x62, 0x61], "invalid_request")
          , ("reserved additional info 0x1c", [0x1c], "invalid_request")
          , ("lone break 0xff", [0xff], "invalid_request")
          , ("simple value < 32 in f8", [0xf8, 0x10], "invalid_request")
          , ("invalid UTF-8 (P-6)", [0x61, 0xff], "non_canonical_ecf")
          , ("trailing bytes", [0x01, 0x01], "invalid_request")
          , ("indefinite text with a byte-string chunk", [0x7f, 0x41, 0x61, 0xff], "invalid_request")
          , ("indefinite uint 1f", [0x1f], "invalid_request")
          , ("tag then truncation", [0xc0, 0x62, 0x61], "invalid_request")
          , ("non-minimal then truncation", [0x18, 0x05, 0x62], "invalid_request")
          , ("empty input", [], "invalid_request")
          , -- swift's HEAD crash shape: a declared length of 2^64-1 (13 bytes on the wire).
            ("byte string of length 2^64-1", 0x5b : replicate 8 0xff, "invalid_request")
          , ("array of 2^64-1 elements, one present", 0x9b : replicate 8 0xff ++ [0x01], "invalid_request")
          ]
    [(w, codeOf b) | (w, b, want) <- cases, codeOf b /= want]
      `shouldBe` []
    -- Antecedent: canonical bytes decode — 1.0 as f9 3c00, a sorted map, null, -0.0.
    [b | b <- [[0xf9, 0x3c, 0x00], [0xa2, 0x61, 0x61, 0x02, 0x62, 0x62, 0x62, 0x01], [0xf6], [0xf9, 0x80, 0x00], [0xf9, 0x7e, 0x00]], codeOf b /= ("decoded" :: Text)]
      `shouldBe` ([] :: [[Integer]])

  -- The MEMBER is named, not only the class: the strict pass reports each member
  -- before the re-encode-and-compare does. Without this row a plant that lets one
  -- member through the strict pass (X2: a non-minimal integer; X3: a tag outside
  -- `data`) is masked by the compare, which refuses the same bytes with the same
  -- code — the go vanguard's finding, reproduced here.
  it "codec: each member is refused BY NAME (the strict pass, not only the compare)" $ do
    let named b = either show (const "decoded") (decode (BS.pack (map fromIntegral b)))
        cases :: [(String, [Integer], String)]
        cases =
          [ ("non-minimal uint 18 05", [0x18, 0x05], "non-minimal")
          , ("non-minimal length 78 01 61", [0x78, 0x01, 0x61], "non-minimal")
          , ("non-minimal map head b8 00", [0xb8, 0x00], "non-minimal")
          , ("indefinite array 9f 01 ff", [0x9f, 0x01, 0xff], "indefinite")
          , ("keys out of order {bb, a}", [0xa2, 0x62, 0x62, 0x62, 0x01, 0x61, 0x61, 0x02], "canonical order")
          , ("duplicate key", [0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02], "DuplicateKey")
          , ("tag 0 nested", [0x81, 0xc0, 0x00], "TagRejected")
          , ("tag 55799 wrapping the whole item", [0xd9, 0xd9, 0xf7, 0xa0], "TagRejected")
          , ("tag wrapping a map key", [0xa1, 0xc0, 0x61, 0x61, 0x01], "TagRejected")
          , ("tag 32 on an envelope-shaped uri value", [0xa1, 0x63, 0x75, 0x72, 0x69, 0xd8, 0x20, 0x61, 0x78], "TagRejected")
          , ("float 1.0 as fa", [0xfa, 0x3f, 0x80, 0, 0], "not shortest")
          , ("undefined 0xf7", [0xf7], "undefined")
          , ("NaN payload f9 7e01 (only the compare sees it)", [0xf9, 0x7e, 0x01], "re-encoding")
          ]
    [(w, named b) | (w, b, frag) <- cases, not (frag `isInfixOf` named b)] `shouldBe` []

  -- Rule 4a: NaN MUST be encoded F9 7E00 — whatever its sign or payload.
  it "encoder: every NaN is F9 7E00 (Rule 4a)" $
    map (encode . VFloat . castWord64ToDouble) [0x7ff8000000000000, 0xfff8000000000000, 0x7ff0000000000001]
      `shouldBe` replicate 3 (BS.pack [0xf9, 0x7e, 0x00])
