{-# LANGUAGE OverloadedStrings #-}

-- | K-28-1 (carried-request DRAFT 4 §3a, F117; entity-core-protocol 3793616), at the
-- REAL admission path over a raw session: a root whose hash can be computed is named
-- by that hash, recomputed over @{type, data}@ (never the @content_hash@ it carried);
-- a root nobody can hash — @data@ and no @type@, py's construction — is named by its
-- @request_id@ alone. Every refusal is a signed 400.
--
-- PLANTS (each must redden a named row):
--   F1 refusedRootHash returns the CARRIED content_hash        → (H1)
--   F2 refusedRootHash hashes a typeless root as type ""       → (H2), (H3)
--   F3 the decode-error refusal names Nothing (DRAFT 3)        → (H1)
module F117Spec (spec) where

import qualified Data.ByteString as BS
import Test.Hspec

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..))
import EntityCore.Model
import EntityCore.Peer (Peer (..), responseSignedBy)
import WireHarness (rxSendEnv, withEstConn, withListeningPeer)

-- | The envelope @{root, included: {}}@ with @root@ given verbatim.
rawFrame :: Value -> BS.ByteString
rawFrame root = encode (VMap [(VText "root", root), (VText "included", VMap [])])

execData :: Peer -> Value
execData p =
  VMap
    [ (VText "request_id", VText "f117-1")
    , (VText "uri", VText ("/" <> idPeerId (peerIdentity p) <> "/system/tree"))
    , (VText "operation", VText "get")
    ]

-- | Send the root @mk@ builds from 'execData' on an established session. Checks the
-- answer is a signed 400 carrying the request_id; returns the data sent and the
-- @request@ the refusal names.
refusalOf :: (Value -> Value) -> IO (Value, Maybe BS.ByteString)
refusalOf mk = withListeningPeer $ \p port -> withEstConn port $ \w -> do
  let dat = execData p
  Just env <- rxSendEnv w (rawFrame (mk dat))
  uintField (envRoot env) "status" `shouldBe` Just 400
  textField (envRoot env) "request_id" `shouldBe` Just "f117-1"
  responseSignedBy (idPeerEntity (peerIdentity p)) env `shouldReturn` True
  pure (dat, bytesField (envRoot env) "request")

wrongHash :: Value
wrongHash = VBytes (BS.cons 0x00 (BS.replicate 32 0xab))

spec :: Spec
spec = describe "K-28-1: carried-request DRAFT 4 §3a (F117), at the admission path" $ do
  it "(H1) a root whose content_hash does not bind is named by the hash recomputed over {type, data}" $ do
    (dat, r) <- refusalOf $ \dat ->
      VMap [(VText "type", VText "system/protocol/execute"), (VText "data", dat), (VText "content_hash", wrongHash)]
    r `shouldBe` Just (entHash (makeEntity "system/protocol/execute" dat))
  it "(H2) a root with data and no type, no content_hash, is named by its request_id alone" $ do
    (_, r) <- refusalOf $ \dat -> VMap [(VText "data", dat)]
    r `shouldBe` Nothing
  it "(H3) a root with data and no type, carrying a content_hash, is named by its request_id alone" $ do
    (_, r) <- refusalOf $ \dat -> VMap [(VText "data", dat), (VText "content_hash", wrongHash)]
    r `shouldBe` Nothing
