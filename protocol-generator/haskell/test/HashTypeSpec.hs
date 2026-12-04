{-# LANGUAGE OverloadedStrings #-}

-- | R-m of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — a peer_id's code is its key_type
-- AND its hash_type (0.8.3.16). §1.5 allocates hash_type 0x00 and 0x01 only; any
-- other is 400 unsupported_key_type — at step 7 for hello, at §4.6 step 3's place
-- (AFTER the signature) for authenticate. 400 invalid_request is kept for a
-- peer_id that does not decode, including a digest of the wrong length for its
-- declared types. Mirrors go's @hash_type_test.go@. Driven through the real
-- 'dispatch' via ConnectOrderSpec's helpers.
--
-- PLANTS:
--   M1 accept any hash_type that parses            → "(1)", "(2)"
--   M2 refuse the hash_type at authenticate step 0 → "(3)"
--   M3 drop the digest-length check                → "(4)"
module HashTypeSpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)
import ConnectOrderSpec (authWith, fresh, halfOpen, helloWith, liveNonce, run)
import PeerHarness

-- | The client's own Ed25519 key under hash_type @h@ (identity-form digest).
hashTypeForm :: H -> Integer -> Text
hashTypeForm h ht = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 ht (idPublicKey (hClient h))))

spec :: Spec
spec = describe "R-m: a peer_id's hash_type is an address code (0.8.3.16)" $ do
  it "(1) hello whose peer_id carries hash_type 0x7f -> 400 unsupported_key_type (step 7)" $ do
    h <- fresh
    run h "hello" (helloWith h [("peer_id", VText (hashTypeForm h 0x7f))] []) []
      `shouldReturn` (400, Just "unsupported_key_type")

  it "(2) SIGNED authenticate whose peer_id carries hash_type 0x7f -> 400 unsupported_key_type" $ do
    h <- halfOpen
    n <- liveNonce h
    let (a, sig) = authWith h n True [("peer_id", VText (hashTypeForm h 0x7f))] []
    run h "authenticate" a sig `shouldReturn` (400, Just "unsupported_key_type")

  -- The hash_type fact sits at §4.6 step 3's place: an UNSIGNED authenticate
  -- carrying it is refused at step 2 first.
  it "(3) UNSIGNED authenticate whose peer_id carries hash_type 0x7f -> 401 authentication_failed" $ do
    h <- halfOpen
    n <- liveNonce h
    let (a, sig) = authWith h n False [("peer_id", VText (hashTypeForm h 0x7f))] []
    run h "authenticate" a sig `shouldReturn` (401, Just "authentication_failed")

  -- RE-POINTED 2026-10-05 (post-0.8.3.24 proposal rev 1, X-6): a wrong digest length
  -- DECODES (§7.4); it is §4.7 step 7, not step 4. Was 400 invalid_request.
  it "(4) hello whose peer_id has a 31-byte identity digest -> 400 unsupported_key_type (decodes; step 7, X-6)" $ do
    h <- fresh
    let short = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 0x00 (BS.replicate 31 7)))
    run h "hello" (helloWith h [("peer_id", VText short)] []) []
      `shouldReturn` (400, Just "unsupported_key_type")
