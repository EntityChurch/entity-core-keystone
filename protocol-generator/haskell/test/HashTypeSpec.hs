{-# LANGUAGE OverloadedStrings #-}

-- | R-m of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — a peer_id's code is its key_type
-- AND its hash_type (0.8.3.16). §1.5 allocates hash_type 0x00 and 0x01 only; any
-- other is 400 unsupported_key_type — at §4.7 step 7 for authenticate (0.8.3.26:
-- before §4.6's proof). 400 invalid_request is kept for a
-- peer_id that does not decode, including a digest of the wrong length for its
-- declared types. Mirrors go's @hash_type_test.go@. Driven through the real
-- 'dispatch' via ConnectOrderSpec's helpers.
--
-- PLANTS:
--   M1 accept any hash_type that parses            → "(1)", "(2)"
--   M2 check the form after the proof              → "(2)"
--   M3 drop the digest-length check                → "(3)"
module HashTypeSpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)
import ConnectOrderSpec (authWith, fresh, runAuth)
import PeerHarness

-- | The client's own Ed25519 key under hash_type @h@ (identity-form digest).
hashTypeForm :: H -> Integer -> Text
hashTypeForm h ht = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 ht (idPublicKey (hClient h))))

spec :: Spec
spec = describe "R-m: a peer_id's hash_type is an address code (0.8.3.16)" $ do
  -- 0.8.3.26 §4.6 step 3: "A peer_id in a form §1.5 does not admit never reaches
  -- this step"; it is a key-type fact ordered at §4.7 step 7, BEFORE §4.6's proof
  -- and signature. The hello rows went with the hello request (§4.1).
  it "(1) SIGNED authenticate whose peer_id carries hash_type 0x7f -> 400 unsupported_key_type" $ do
    h <- fresh
    runAuth h (authWith h True [("peer_id", VText (hashTypeForm h 0x7f))] [])
      `shouldReturn` (400, Just "unsupported_key_type")

  -- RE-POINTED (0.8.3.26): step 7 precedes the proof, so an UNSIGNED authenticate
  -- carrying it is ALSO step 7 — no longer 401 at step 2.
  it "(2) UNSIGNED authenticate whose peer_id carries hash_type 0x7f -> 400 unsupported_key_type (step 7 before §4.6)" $ do
    h <- fresh
    runAuth h (authWith h False [("peer_id", VText (hashTypeForm h 0x7f))] [])
      `shouldReturn` (400, Just "unsupported_key_type")

  -- X-6: a wrong digest length DECODES (§7.4); it is §4.7 step 7, not step 4.
  it "(3) authenticate whose peer_id has a 31-byte identity digest -> 400 unsupported_key_type (decodes; step 7)" $ do
    h <- fresh
    let short = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 0x00 (BS.replicate 31 7)))
    runAuth h (authWith h True [("peer_id", VText short)] [])
      `shouldReturn` (400, Just "unsupported_key_type")
