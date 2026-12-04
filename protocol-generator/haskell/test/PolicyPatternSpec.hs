{-# LANGUAGE OverloadedStrings #-}

-- | Q-8 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — proposal P-8:
-- @configure@'s @peer_pattern@ is exactly one of §6.2's three forms (@default@, the
-- hex form, a Base58 peer-id). A Base58 value that decodes but is not
-- @is_canonical_peer_id@ → @400 unsupported_key_type@; anything that is none of the
-- three forms → @400 invalid_request@; @invalid_peer_pattern@ (defined in no spec) is
-- never emitted. Driven over a socket on an established connection.
--
-- PLANTS: P8a accept a decoding non-canonical form (row 2 goes 200); P8b the old code
-- (@invalid_peer_pattern@ for the none-of-three rows).
module PolicyPatternSpec (spec) where

import qualified Data.ByteArray as BA
import Crypto.Hash (Digest, SHA256, hash)
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.Model (hexOf, makeEntity)
import EntityCore.PeerId (PeerIdParts (..), formatPeerId, parsePeerId)

import WireHarness

wide :: Value
wide =
  VMap
    [ (VText k, VMap [(VText "include", VArray (map VText v))])
    | (k, v) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["*", "/*/*"]), ("peers", ["*"])]
    ]

sha256Form :: Identity -> Text
sha256Form i = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 0x01 (BA.convert (hash (idPublicKey i) :: Digest SHA256))))

ok, uk, inv :: Answer -> Bool
ok a = case a of Answer 200 _ _ -> True; _ -> False
uk a = case a of Answer 400 "unsupported_key_type" _ -> True; _ -> False
inv a = case a of Answer 400 "invalid_request" _ -> True; _ -> False

rows :: [(String, Text, Answer -> Bool, String)]
rows =
  [ ("(1) canonical Ed25519", idPeerId helloIdentity, ok, "200")
  , ("(2) Ed25519 SHA-256 form", sha256Form helloIdentity, uk, "400 unsupported_key_type")
  , ("(3) go's 0x00-keyed decoding Base58", "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z", uk, "400 unsupported_key_type")
  , ("(4) partial prefix 00abc*", "00abc*", inv, "400 invalid_request")
  , ("(5) a/b", "a/b", inv, "400 invalid_request")
  , ("(6) the empty string", "", inv, "400 invalid_request")
  , ("(7) default", "default", ok, "200")
  , ("(8) hex form, ECFv1-SHA-256 (66 chars)", hexOf (idIdentityHash helloIdentity), ok, "200")
  , ("(9) 98-char hex: not 00 + 64 hex -> 400 invalid_request (0.8.3.24 §6.2; post-0.8.3.24 rev 1 X-1; RE-POINTED at .24, was 200)", "01" <> T.replicate 96 "a", inv, "400 invalid_request")
  , ("(10) Base58 that does not decode", "3", inv, "400 invalid_request")
  , ("(11) hex of the wrong length (64 chars, format byte 00)", "00" <> T.replicate 62 "a", inv, "400 invalid_request")
  , ("(11′) 64 chars of 'a': it DECODES as Base58, but it is all lowercase hex, so X-7 step 3 decides it -> 400 invalid_request (post-0.8.3.24 rev 1 X-7; RE-POINTED, was unsupported_key_type)", T.replicate 64 "a", inv, "400 invalid_request")
  , ("(12) uppercase hex", T.toUpper (hexOf (idIdentityHash helloIdentity)), inv, "400 invalid_request")
  ]

spec :: Spec
spec = describe "Q-8 / P-8: configure's peer_pattern is one of §6.2's three forms" $ do
  it "the fixtures: (3) decodes as 0x00/0x38; (10) does not decode" $
    ( fmap (\p -> (pidKeyType p, pidHashType p)) (either (const Nothing) Just (parsePeerId "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z"))
    , either (const True) (const False) (parsePeerId "3")
    , T.length (hexOf (idIdentityHash helloIdentity))
    )
      `shouldBe` (Just (0x00, 0x38), True, 66)
  it "over the wire, every row; invalid_peer_pattern is never emitted" $ do
    bad <- withListeningPeer $ \_ port -> withConn port $ \sock -> do
      hs <- wireHandshake sock
      got <-
        mapM
          ( \(n, pp, want, w) -> do
              let params = makeEntity "system/capability/policy-entry" (VMap [(VText "peer_pattern", VText pp), (VText "grants", VArray [])])
              a <- rxSend sock (execFrame True [wide] "p8" "system/capability" "configure" params Nothing)
              pure (n, a, want a, w)
          )
          rows
      pure (["handshake failed" | not hs] ++ [n ++ " | got " ++ show a ++ " | want " ++ w | (n, a, False, w) <- got])
    bad `shouldBe` []
