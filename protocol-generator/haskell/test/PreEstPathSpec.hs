{-# LANGUAGE OverloadedStrings #-}

-- | Q-5 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — proposal P-5 (operator-
-- accepted 2026-10-03): a PRE-ESTABLISHMENT non-connect EXECUTE whose canonicalized
-- path fails @validate_absolute_path@ is @400 invalid_path@, evaluated before
-- authentication and before the foreign-namespace row. On an ESTABLISHED connection
-- P-5 kept @verify_request@ first (401 stayed 401); the post-0.8.3.24 proposal rev 1
-- X-2 moved the whole address gate above verification in EVERY state, so rows (5)
-- and (5′) are now @400 invalid_path@ (RE-POINTED 2026-10-05, were 401).
--
-- Every row is driven over a socket: pre-establishment rows on a fresh connection,
-- established rows after a real hello + authenticate on the same connection.
--
-- PLANTS: P5a the invalid-path test below the verdict pre-establishment (row 1 goes
-- 401). (P5b — the pre-establishment arm applied established too — is X-2's ruling and
-- is now the built behaviour; its inverse is Post24Spec's X2p.)
module PreEstPathSpec (spec) where

import qualified Data.ByteArray as BA
import qualified Data.ByteString as BS
import Crypto.Hash (Digest, SHA256, hash)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), identityOfSeed, signEntity)
import EntityCore.Model
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)
import EntityCore.Wire (makeExecute)

import WireHarness

wide :: Value
wide =
  VMap
    [ (VText k, VMap [(VText "include", VArray (map VText v))])
    | (k, v) <- [("handlers", ["*"]), ("operations", ["*"]), ("resources", ["*", "/*/*"]), ("peers", ["*"])]
    ]

q :: Entity
q = makeEntity "primitive/any" (VMap [])

sha256Form :: Identity -> Text
sha256Form i = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x01 0x01 (BA.convert (hash (idPublicKey i) :: Digest SHA256))))

foreignId :: Text
foreignId = idPeerId (either error id (identityOfSeed (BS.replicate 32 0x33)))

-- | A get at @uri@: signed, unsigned, or signed by the WRONG key (the signature's
-- signer is not the author).
data Sig = Signed | Unsigned | WrongSigner

frameAt :: Sig -> Text -> Text -> BS.ByteString
frameAt sig rid uri = case sig of
  Signed -> execFrame True [wide] rid uri "get" q Nothing
  Unsigned -> execFrame False [wide] rid uri "get" q Nothing
  WrongSigner ->
    let cl = helloIdentity
        mallory = either error id (identityOfSeed (BS.replicate 32 0x5d))
        exec = makeExecute rid uri "get" q Nothing (idIdentityHash cl) Nothing
        bad = signEntity mallory exec
     in encode (envelopeToCbor (Envelope exec [(idIdentityHash cl, idPeerEntity cl), (entHash bad, bad), (idIdentityHash mallory, idPeerEntity mallory)]))

pre :: Sig -> Text -> IO Answer
pre sig uri = withListeningPeer $ \_ port -> withConn port $ \s -> rxSend s (frameAt sig "q5" uri)

est :: Sig -> Text -> IO (Bool, Answer)
est sig uri = withListeningPeer $ \_ port -> withConn port $ \s -> do
  hs <- wireHandshake s
  a <- rxSend s (frameAt sig "q5" uri)
  pure (hs, a)

own :: Text -> Text
own rel = "/" <> idPeerId peerOwner <> "/" <> rel

spec :: Spec
spec = describe "Q-5 / P-5: before establishment an invalid path is 400 invalid_path, ahead of authentication" $ do
  it "(1) pre-establishment /foo/system/tree -> 400 invalid_path" $
    pre Unsigned "/foo/system/tree" `shouldReturn` Answer 400 "invalid_path" "q5"
  it "(1′) pre-establishment /foo/system/tree, SIGNED -> 400 invalid_path (the signature changes nothing)" $
    pre Signed "/foo/system/tree" `shouldReturn` Answer 400 "invalid_path" "q5"
  it "(2) pre-establishment, the responder's Ed25519 SHA-256-form first segment -> 400 invalid_path" $
    pre Unsigned ("/" <> sha256Form peerOwner <> "/system/tree") `shouldReturn` Answer 400 "invalid_path" "q5"
  it "(3) pre-establishment own-namespace path, unauthenticated -> 401 authentication_failed" $
    pre Unsigned (own "system/tree") `shouldReturn` Answer 401 "authentication_failed" "q5"
  it "(4) pre-establishment canonical foreign namespace -> 400 invalid_request" $
    pre Unsigned ("/" <> foreignId <> "/system/tree") `shouldReturn` Answer 400 "invalid_request" "q5"
  it "(5) established, NO signature, invalid path -> 400 invalid_path (X-2: the address precedes verify_request in every state)" $
    est Unsigned "/foo/system/tree" `shouldReturn` (True, Answer 400 "invalid_path" "q5")
  it "(5′) established, a signature by the WRONG key, invalid path -> 400 invalid_path (X2c)" $
    est WrongSigner "/foo/system/tree" `shouldReturn` (True, Answer 400 "invalid_path" "q5")
  it "(6) established, valid signature, invalid path -> 400 invalid_path" $
    est Signed "/foo/system/tree" `shouldReturn` (True, Answer 400 "invalid_path" "q5")
  it "(6′) established, valid signature, SHA-256-form first segment -> 400 invalid_path" $
    est Signed ("/" <> sha256Form peerOwner <> "/system/tree") `shouldReturn` (True, Answer 400 "invalid_path" "q5")
