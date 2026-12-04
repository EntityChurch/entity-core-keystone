{-# LANGUAGE OverloadedStrings #-}

-- | Q-6 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — proposal P-6: the
-- @invalid_request@ / @non_canonical_ecf@ line is RFC 8949 §3 WELL-FORMEDNESS.
-- Not well-formed → @400 invalid_request@: truncated (also right after a tag head),
-- additional-information 28–30, a two-byte simple value below 32, a stray break, and
-- (post-0.8.3.24 rev 1 X-9) additional-information 31 on major types 0, 1 and 6.
-- Well-formed, not ECF → @400 non_canonical_ecf@, CORRELATED by @request_id@ (the
-- frame decoded): a tag, an indefinite length, a non-minimal head, a non-shortest
-- float, a non-canonical NaN, keys out of order, duplicate keys, invalid UTF-8 in a
-- text string, @undefined@ (F7), any unassigned simple value (E0–F3, F8 20–F8 FF).
--
-- One frame per member, written raw to a listening peer. The base frame is a valid
-- hello carrying unknown (MUST-ignore) params fields that give every member a unique
-- splice site; after every refusal the SAME connection must serve a canonical hello.
--
-- PLANTS: E1 invalid UTF-8 → invalid_request (its row red); E2 undefined admitted by
-- the strict pass (masked on the wire by the re-encode-and-compare — caught by
-- NonCanonicalSpec's name pin; E2b = E2 with the compare removed, caught here); E3 a
-- two-byte simple below 32 → non_canonical_ecf (its rows red).
module WellFormedSpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import qualified Data.Text as T
import Test.Hspec

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))

import WireHarness

base :: Text -> BS.ByteString
base rid =
  helloWith
    rid
    [ (VText "xint", VUInt 5)
    , (VText "xtext", VText "ok")
    , (VText "xflt", VFloat 1.5)
    , (VText "xarr", VArray [VUInt 1])
    , (VText "xmap", VMap [(VText "a", VUInt 1), (VText "bb", VUInt 2)])
    ]

enc :: Value -> BS.ByteString
enc = encode

-- | Replace the ONE occurrence of @needle@ (absent or repeated is an error).
splice :: BS.ByteString -> BS.ByteString -> BS.ByteString -> BS.ByteString
splice hay needle repl =
  let (pre, rest) = BS.breakSubstring needle hay
   in if BS.null rest || not (BS.null (snd (BS.breakSubstring needle (BS.drop 1 rest))))
        then error ("splice: needle absent or not unique: " ++ show needle)
        else pre <> repl <> BS.drop (BS.length needle) rest

-- | (member, code, payload builder from the rid)
type Row = (String, Text, Text -> BS.ByteString)

at :: Text -> BS.ByteString -> Text -> BS.ByteString
at key replValue rid = splice (base rid) (enc (VText key) <> valueOf key) (enc (VText key) <> replValue)
  where
    valueOf k = case k of
      "xint" -> enc (VUInt 5)
      "xtext" -> enc (VText "ok")
      "xflt" -> enc (VFloat 1.5)
      "xarr" -> enc (VArray [VUInt 1])
      _ -> enc (VMap [(VText "a", VUInt 1), (VText "bb", VUInt 2)])

notWellFormed :: [Row]
notWellFormed =
  [ ("truncated (the frame cut short)", "invalid_request", \rid -> let b = base rid in BS.take (BS.length b - 2) b)
  , ("truncated right after a tag head", "invalid_request", const (BS.pack [0xa1, 0x61, 0x61, 0xc0]))
  , ("additional-information 28 (0x1c)", "invalid_request", at "xint" (BS.pack [0x1c]))
  , ("additional-information 29 (0x3d)", "invalid_request", at "xint" (BS.pack [0x3d]))
  , ("additional-information 30 (0x5e)", "invalid_request", at "xint" (BS.pack [0x5e]))
  , ("two-byte simple value 0 (f8 00)", "invalid_request", at "xint" (BS.pack [0xf8, 0x00]))
  , ("two-byte simple value 31 (f8 1f)", "invalid_request", at "xint" (BS.pack [0xf8, 0x1f]))
  , ("a stray break (0xff as a value)", "invalid_request", at "xint" (BS.pack [0xff]))
    -- post-0.8.3.24 proposal rev 1 X-9 (ECF §9.2 as amended, X9b): additional-
    -- information 31 on major types 0, 1 and 6 is not well-formed (RFC 8949 §3).
  , ("additional-information 31 on major type 0 (1f)", "invalid_request", at "xint" (BS.pack [0x1f]))
  , ("additional-information 31 on major type 1 (3f)", "invalid_request", at "xint" (BS.pack [0x3f]))
  , ("additional-information 31 on major type 6 (df)", "invalid_request", at "xint" (BS.pack [0xdf, 0x05]))
  ]

wellFormedNotEcf :: [Row]
wellFormedNotEcf =
  [ ("a tag (c0 on a value)", "non_canonical_ecf", at "xint" (BS.pack [0xc0, 0x05]))
  , ("an indefinite length (9f 01 ff)", "non_canonical_ecf", at "xarr" (BS.pack [0x9f, 0x01, 0xff]))
  , ("a non-minimal head (18 05)", "non_canonical_ecf", at "xint" (BS.pack [0x18, 0x05]))
  , ("a non-shortest float (1.5 as fb)", "non_canonical_ecf", at "xflt" (BS.pack [0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]))
  , ("a non-canonical NaN (f9 7e01)", "non_canonical_ecf", at "xflt" (BS.pack [0xf9, 0x7e, 0x01]))
  , ("keys out of order ({bb, a})", "non_canonical_ecf", at "xmap" (BS.pack [0xa2, 0x62, 0x62, 0x62, 0x02, 0x61, 0x61, 0x01]))
  , ("duplicate keys ({a, a})", "non_canonical_ecf", at "xmap" (BS.pack [0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]))
  , ("invalid UTF-8 in a text string (62 ff 6b)", "non_canonical_ecf", at "xtext" (BS.pack [0x62, 0xff, 0x6b]))
  , ("invalid UTF-8: a lone continuation byte (62 6f 80)", "non_canonical_ecf", at "xtext" (BS.pack [0x62, 0x6f, 0x80]))
  , ("invalid UTF-8: an encoded surrogate (63 ed a0 80)", "non_canonical_ecf", at "xtext" (BS.pack [0x63, 0xed, 0xa0, 0x80]))
  , ("undefined (f7)", "non_canonical_ecf", at "xint" (BS.pack [0xf7]))
  , ("unassigned simple value 0 (e0)", "non_canonical_ecf", at "xint" (BS.pack [0xe0]))
  , ("unassigned simple value 19 (f3)", "non_canonical_ecf", at "xint" (BS.pack [0xf3]))
  , ("unassigned simple value 32 (f8 20)", "non_canonical_ecf", at "xint" (BS.pack [0xf8, 0x20]))
  , ("unassigned simple value 255 (f8 ff)", "non_canonical_ecf", at "xint" (BS.pack [0xf8, 0xff]))
  ]

spec :: Spec
spec = describe "Q-6 / P-6: invalid_request is not well-formed; non_canonical_ecf is well-formed, not ECF (correlated)" $ do
  it "the base frame is canonical and admitted (control)" $
    withListeningPeer $ \_ port -> withEstConn port $ \s ->
      rxSend s (base "wf-ok") `shouldReturn` Answer 200 "" "wf-ok"
  mapM_ (driveRow False) notWellFormed
  mapM_ (driveRow True) wellFormedNotEcf
  where
    driveRow correlated (member, code, mk) =
      it ((if correlated then "well-formed, not ECF: " else "not well-formed: ") ++ member ++ " -> 400 " ++ T.unpack code ++ (if correlated then ", correlated" else "") ++ "; the connection then serves a hello") $
        withListeningPeer $ \_ port -> withEstConn port $ \s -> do
          let rid = "wf-row"
          a <- rxSend s (mk rid)
          b <- rxSend s (helloFrame "wf-after")
          let okA = case a of
                Answer 400 c r -> c == code && (not correlated || r == rid)
                _ -> False
          (member, okA, a, b) `shouldBe` (member, True, a, Answer 200 "" "wf-after")
