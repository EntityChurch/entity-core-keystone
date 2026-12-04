{-# LANGUAGE OverloadedStrings #-}

-- | Q-3 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — proposal P-3: §5.4's
-- @.21@ guard fires only when the first segment decodes (§7.4) AND its key_type has
-- a DECLARED canonical form (§1.5's canonical-form table: 0x01–0x0A and 0xFE) AND
-- its hash_type is not that form. A key_type with no declared form is left to
-- @is_peer_id@ (Base58, ≥ 46). @is_canonical_peer_id@ does NOT change.
--
-- Each EVIDENCE row is asserted twice: at 'validateAbsolutePath', and over a socket
-- on an ESTABLISHED connection with a signed, fully-granted EXECUTE at
-- @/<segment>/system/tree@ — where a passing segment is a FOREIGN namespace
-- (@400 invalid_request@, §1.4) and a refused one is @400 invalid_path@.
--
-- PLANTS: Q3a the literal guard (not is_canonical_peer_id) → (a), (d), (e-pass) red;
-- Q3b no guard → (b), (c), (e-refuse) red; Q3c declared set = allocated only
-- (0x01–0x03) → (c), (e-refuse) red.
module DeclaredFormSpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Capability (isCanonicalPeerIdT, validateAbsolutePath)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed)
import EntityCore.Model (makeEntity)
import EntityCore.PeerId (PeerIdParts (..), formatPeerId, hasDeclaredForm, parsePeerId)

import WireHarness

seg :: Integer -> Integer -> Text
seg kt ht = TE.decodeUtf8 (formatPeerId (PeerIdParts kt ht (BS.replicate 32 0x42)))

-- | go's synthetic foreign peer-id: key_type 0x00, hash_type 0x38.
goFixture :: Text
goFixture = "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z"

foreignEd25519 :: Text
foreignEd25519 = idPeerId (either error id (identityOfSeed (BS.replicate 32 0x33)))

-- | (row, first segment, passes validate_absolute_path?)
rows :: [(String, Text, Bool)]
rows =
  [ ("(a) go's fixture 0x00/0x38", goFixture, True)
  , ("(b) Ed25519 in SHA-256 form (0x01/0x01)", seg 0x01 0x01, False)
  , ("(c) 0x04 Reserved (declared identity form) with hash_type 0x01", seg 0x04 0x01, False)
  , ("(d) 0x0B (no declared form) with hash_type 0x01", seg 0x0B 0x01, True)
  , ("(d) 0x0B (no declared form) with hash_type 0x00", seg 0x0B 0x00, True)
  , ("(e-refuse) 0xFE with hash_type 0x00", seg 0xFE 0x00, False)
  , ("(e-pass) 0xFE with hash_type 0x01", seg 0xFE 0x01, True)
  , ("(f) canonical Ed25519 (control)", foreignEd25519, True)
  ]

wide :: Value
wide =
  VMap
    [ (VText k, VMap [(VText "include", VArray (map VText v))])
    | (k, v) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["*", "/*/*"]), ("peers", ["*"])]
    ]

spec :: Spec
spec = describe "Q-3 / P-3: §5.4's guard reads the DECLARED form (§1.5's canonical-form table)" $ do
  it "the fixtures are what they claim: every segment decodes, is >= 46 Base58 chars, (a) is go's 0x00/0x38" $ do
    [r | (r, s, _) <- rows, T.length s < 46] `shouldBe` []
    [(r, fmap (\p -> (pidKeyType p, pidHashType p)) (parsePeerId (TE.encodeUtf8 s))) | (r, s, _) <- take 1 rows]
      `shouldBe` [("(a) go's fixture 0x00/0x38", Right (0x00, 0x38))]
    [r | (r, s, _) <- rows, either (const True) (const False) (parsePeerId (TE.encodeUtf8 s))] `shouldBe` []

  it "has_declared_form is exactly 0x01-0x0A and 0xFE" $
    [kt | kt <- [0 .. 300], hasDeclaredForm kt] `shouldBe` ([0x01 .. 0x0A] ++ [0xFE])

  -- RE-POINTED 2026-10-05 (post-0.8.3.24 proposal rev 1, X-5): allocated is §1.5's
  -- non-Reserved codes (0x01-0x03, 0xF0-0xFE), so a declared-form 0xFE id IS a peer-id.
  it "is_canonical_peer_id: allocated = 0x01-0x03 and 0xF0-0xFE (X-5) — 0xFE in its declared form is a peer-id; 0x00, 0x0B and a wrong hash_type are not" $
    map isCanonicalPeerIdT [foreignEd25519, seg 0xFE 0x01, goFixture, seg 0x0B 0x01, seg 0x01 0x01]
      `shouldBe` [True, True, False, False, False]

  mapM_
    ( \(r, s, passes) ->
        it ("validate_absolute_path " ++ r ++ " -> " ++ (if passes then "passes" else "invalid_path")) $
          validateAbsolutePath ("/" <> s <> "/system/tree") `shouldBe` passes
    )
    rows

  mapM_
    ( \(r, s, passes) ->
        it ("wire, established " ++ r ++ " -> " ++ (if passes then "400 invalid_request (foreign namespace)" else "400 invalid_path")) $
          withListeningPeer $ \_ port -> withConn port $ \sock -> do
            hs <- wireHandshake sock
            a <- rxSend sock (execFrame True [wide] "q3" ("/" <> s <> "/system/tree") "get" (makeEntity "primitive/any" (VMap [])) Nothing)
            (hs, a) `shouldBe` (True, Answer 400 (if passes then "invalid_request" else "invalid_path") "q3")
    )
    rows
