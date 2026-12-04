{-# LANGUAGE OverloadedStrings #-}

-- | S2/S3 of the M1 session round — @authenticate@ on the session (core 0.8.3.26
-- §4.2, §4.6, §4.7). §4.7's refusal order: (2) an unimplemented connect operation
-- is 501 in any state; (3) a second @authenticate@ is 409 with its parameters not
-- evaluated; (4) structure → (5) protocols → (6) hash_formats → (7) key types; then
-- §4.6's (1) session binding → (2) proof of possession → (3) identity binding. One
-- single failure per step and one double failure per adjacent pair, the FIRST step
-- answering. Driven in-process through the peer's real 'dispatch' on a session
-- whose binding is 'testBinding'.
--
-- PLANTS (each must redden a named example):
--   F1 an unknown connect op answered 400                  → "(1)"
--   F2 authenticate: structure before state                → "(3)"
--   F3 hash_formats before protocols (swap 5/6)            → "(8)"
--   F4 key types before hash_formats (swap 6/7)            → "(9)"
--   F5 protocols before structure (swap 4/5)               → "(7)"
--   F6 binding not compared to this session's h            → "(12) binding"
--   F7 the proof's signature not required                  → "(13)"
--   F8 identity binding skipped                            → "(14)"
module ConnectOrderSpec
  ( spec
    -- reused by HashTypeSpec, HelloTimestampSpec, OneFormSpec
  , authWith
  , proofFor
  , run
  , runAuth
  , fresh
  , established
  ) where

import qualified Data.ByteString as BS
import Data.IORef (readIORef)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE
import Test.Hspec

import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Remote (..), dispatch)
import EntityCore.PeerId (PeerIdParts (..), formatPeerId)
import EntityCore.Wire (makeConnectExecute)
import PeerHarness

type Fields = [(Text, Value)]

-- | Override @set@, then remove @drop@, preserving the base list's keys.
shape :: Fields -> Fields -> [Text] -> Value
shape base set dropped =
  VMap
    [ (VText k, v)
    | (k, v) <- [(k, maybe v id (lookup k set)) | (k, v) <- base] ++ [kv | kv@(k, _) <- set, lookup k base == Nothing]
    , k `notElem` dropped
    ]

strList :: [Text] -> Value
strList = VArray . map VText

-- | A `system/capability/grant` value as §3.8's `grant` member carries it: the bare
-- record (NTS §2.8), its `token` a well-formed ECFv1-SHA-256 `system/hash`.
grantRecord :: Value
grantRecord = VMap [(VText "token", VBytes (BS.cons 0x00 (BS.replicate 32 0x11)))]

-- | The client's session proof (role "initiator", its peer_id, this session's h),
-- with fields overridden, and — when @sign@ — its signature by the client.
proofFor :: H -> Fields -> Bool -> [Entity]
proofFor h set sign =
  let cl = hClient h
      proof =
        makeEntity "system/protocol/connect/session-proof" $
          shape
            [ ("role", VText "initiator")
            , ("peer_id", VText (idPeerId cl))
            , ("binding", VBytes testBinding)
            , ("channel", VText "ecs")
            ]
            set
            []
   in proof : [signEntity cl proof | sign]

-- | A valid authenticate with fields overridden / dropped, and its included proof
-- and (when @sign@) signature.
authWith :: H -> Bool -> Fields -> [Text] -> (Entity, [Entity])
authWith h sign set dropped =
  let cl = hClient h
      auth =
        makeEntity "system/protocol/connect/authenticate" $
          shape
            [ ("peer_id", VText (idPeerId cl))
            , ("public_key", VBytes (idPublicKey cl))
            , ("key_type", VText "ed25519")
            , ("protocols", strList ["entity-core/1.0"])
            , ("timestamp", VUInt 1)
            , ("hash_formats", strList ["ecfv1-sha256"])
            , ("key_types", strList ["ed25519"])
            ]
            set
            dropped
   in (auth, proofFor h [("declarations", VBytes (entHash auth))] sign)

-- | One connect EXECUTE (no author, no capability) through dispatch on the test
-- session; answers (status, code). @(-1, Nothing)@ is "no frame".
run :: H -> Text -> Entity -> [Entity] -> IO (Int, Maybe Text)
run h op params extra = do
  let cl = hClient h
      exec = makeConnectExecute ("c-" <> op) op params
      inc = (idIdentityHash cl, idPeerEntity cl) : [(entHash e, e) | e <- extra]
  menv <- dispatch (hPeer h) (hConn h) (Envelope exec inc)
  pure $ case menv of
    Nothing -> (-1, Nothing)
    Just env ->
      let st = maybe (-1) fromIntegral (uintField (envRoot env) "status")
          res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
       in (st, if st == 200 then Nothing else res >>= (`textField` "code"))

-- | 'run' of an authenticate built by 'authWith'.
runAuth :: H -> (Entity, [Entity]) -> IO (Int, Maybe Text)
runAuth h (a, extra) = run h "authenticate" a extra

fresh :: IO H
fresh = newH False

established :: IO H
established = do
  h <- fresh
  runAuth h (authWith h True [] []) `shouldReturn` (200, Nothing)
  pure h

unallocatedKeyPeer :: Text
unallocatedKeyPeer = TE.decodeUtf8 (formatPeerId (PeerIdParts 0x7f 0x00 (BS.replicate 32 0)))

isEstablished :: H -> IO Bool
isEstablished h = readIORef (connEstablished (hConn h))

spec :: Spec
spec = describe "S2: authenticate on the session — §4.7's refusal order, §4.6's checks (0.8.3.26)" $ do
  it "(1) an unknown connect op is 501 once established (ping, hello, frobnicate)" $ do
    e <- established
    run e "frobnicate" (makeEntity "primitive/any" (VMap [])) [] `shouldReturn` (501, Just "unsupported_operation")
    run e "ping" (makeEntity "primitive/any" (VMap [])) [] `shouldReturn` (501, Just "unsupported_operation")
    run e "hello" (makeEntity "primitive/any" (VMap [])) [] `shouldReturn` (501, Just "unsupported_operation")

  -- §4.2: before establishment only authenticate is accepted; anything else ends
  -- the session with no frame — including a connect op (renew, ping) and any
  -- non-connect EXECUTE.
  it "(1') before establishment anything but authenticate gets NO frame (renew, ping, an absent op)" $ do
    h <- fresh
    run h "renew" (makeEntity "primitive/any" (VMap [])) [] `shouldReturn` (-1, Nothing)
    run h "ping" (makeEntity "primitive/any" (VMap [])) [] `shouldReturn` (-1, Nothing)
    run h "" (makeEntity "primitive/any" (VMap [])) [] `shouldReturn` (-1, Nothing)

  it "(2) an absent operation name once established is structure -> 400 invalid_request" $ do
    e <- established
    run e "" (makeEntity "primitive/any" (VMap [])) [] `shouldReturn` (400, Just "invalid_request")

  it "(3) state before structure: a second authenticate w/o protocols -> 409 connection_already_established" $ do
    e <- established
    runAuth e (authWith e True [] ["protocols"]) `shouldReturn` (409, Just "connection_already_established")

  it "(4) structure singles -> 400 invalid_request" $ do
    let cases :: [(Text, Fields, [Text])]
        cases =
          [ ("protocols absent", [], ["protocols"])
          , ("protocols empty", [("protocols", strList [])], [])
          , ("protocols not array", [("protocols", VText "entity-core/1.0")], [])
          , ("peer_id absent", [], ["peer_id"])
          , ("public_key absent", [], ["public_key"])
          , ("key_type absent", [], ["key_type"])
          , ("timestamp absent", [], ["timestamp"])
          , ("peer_id undecodable", [("peer_id", VText "0OIl")], [])
          , ("hash_formats not array", [("hash_formats", VText "x")], [])
          , ("key_types not array", [("key_types", VText "x")], [])
          , ("grant not a grant", [("grant", VText "x")], [])
          , ("grant with no token", [("grant", VMap [])], [])
          , ("grant token not a hash", [("grant", VMap [(VText "token", VBytes (BS.pack [0, 1]))])], [])
          , ("grant as an entity envelope", [("grant", entityToCbor (makeEntity "system/capability/grant" grantRecord))], [])
          ]
    got <- mapM (\(name, set, dropped) -> fresh >>= \h -> (,) name <$> runAuth h (authWith h True set dropped)) cases
    got `shouldBe` [(name, (400, Just "invalid_request")) | (name, _, _) <- cases]

  it "(4g) grant is a bare record {token} (NTS §2.8: a named type_ref, not core/entity) -> 200, held" $ do
    h <- fresh
    runAuth h (authWith h True [("grant", grantRecord)] []) `shouldReturn` (200, Nothing)
    g <- readIORef (connPeerGrant (hConn h))
    fmap entData g `shouldBe` Just grantRecord

  it "(5) a peer_id with an unallocated key type -> 400 unsupported_key_type (step 7, not structure)" $ do
    h <- fresh
    runAuth h (authWith h True [("peer_id", VText unallocatedKeyPeer)] []) `shouldReturn` (400, Just "unsupported_key_type")

  it "(6) negotiation singles: protocols, hash_formats, key_types, key_type" $ do
    h1 <- fresh
    runAuth h1 (authWith h1 True [("protocols", strList ["entity-core/9"])] []) `shouldReturn` (400, Just "incompatible_protocol")
    h2 <- fresh
    runAuth h2 (authWith h2 True [("hash_formats", strList ["x"])] []) `shouldReturn` (400, Just "incompatible_hash_format")
    h3 <- fresh
    runAuth h3 (authWith h3 True [("key_types", strList ["x"])] []) `shouldReturn` (400, Just "unsupported_key_type")
    h4 <- fresh
    runAuth h4 (authWith h4 True [("key_type", VText "ed448")] []) `shouldReturn` (400, Just "unsupported_key_type")

  it "(7) 4+5: peer_id absent AND protocols disjoint -> 400 invalid_request" $ do
    h <- fresh
    runAuth h (authWith h True [("protocols", strList ["entity-core/9"])] ["peer_id"]) `shouldReturn` (400, Just "invalid_request")

  it "(8) 5+6: protocols AND hash_formats disjoint -> 400 incompatible_protocol" $ do
    h <- fresh
    runAuth h (authWith h True [("protocols", strList ["entity-core/9"]), ("hash_formats", strList ["x"])] [])
      `shouldReturn` (400, Just "incompatible_protocol")

  it "(9) 6+7: hash_formats disjoint AND (key_types excludes ours | peer_id key type unallocated) -> 400 incompatible_hash_format" $ do
    h <- fresh
    runAuth h (authWith h True [("hash_formats", strList ["x"]), ("key_types", strList ["x"])] [])
      `shouldReturn` (400, Just "incompatible_hash_format")
    g <- fresh
    runAuth g (authWith g True [("hash_formats", strList ["x"]), ("peer_id", VText unallocatedKeyPeer)] [])
      `shouldReturn` (400, Just "incompatible_hash_format")

  it "(10) 7 before §4.6: an unsupported key_types AND no proof at all -> 400 unsupported_key_type" $ do
    h <- fresh
    let (a, _) = authWith h False [("key_types", strList ["x"])] []
    run h "authenticate" a [] `shouldReturn` (400, Just "unsupported_key_type")

  it "(11) the successful exchange: 200, a grant, established, the session's peer is the client" $ do
    h <- fresh
    runAuth h (authWith h True [] []) `shouldReturn` (200, Nothing)
    isEstablished h `shouldReturn` True
    r <- readIORef (connRemote (hConn h))
    fmap remoteIdentity r `shouldBe` Just (idIdentityHash (hClient h))

  describe "(12) §4.6 step 1, session binding -> 401 authentication_failed" $ do
    let bad set = do
          h <- fresh
          let (a, _) = authWith h True [] []
          run h "authenticate" a (proofFor h (set ++ [("declarations", VBytes (entHash a))]) True) `shouldReturn` (401, Just "authentication_failed")
          isEstablished h `shouldReturn` False
    it "binding: another session's h" $ bad [("binding", VBytes (BS.replicate 32 0x69))]
    it "role: a reflected responder proof" $ bad [("role", VText "responder")]
    it "peer_id: another peer's" $ bad [("peer_id", VText (idPeerId (seedIdentity 0x63)))]
    -- K-2 (spike, channel DRAFT 3): the proof covers the declarations it is sent with
    it "(K-2) declarations: another authenticate's hash" $ bad [("declarations", VBytes (BS.cons 0x00 (BS.replicate 32 0x6a)))]
    -- 0.8.3.27 §4.6 step 1: "A proof with no channel or no declarations fails this
    -- step, on every binding" (accepted on ecs until the fold, behind the switch)
    it "(K-2) declarations: absent -> 401 on ecs (the fold)" $ do
      h <- fresh
      let (a, _) = authWith h True [] []
      run h "authenticate" a (proofFor h [] True) `shouldReturn` (401, Just "authentication_failed")
      isEstablished h `shouldReturn` False
    it "no proof at all" $ do
      h <- fresh
      let (a, _) = authWith h True [] []
      run h "authenticate" a [] `shouldReturn` (401, Just "authentication_failed")

  it "(13) §4.6 step 2: an absent signature and an invalid one are both 401 authentication_failed" $ do
    h <- fresh
    runAuth h (authWith h False [] []) `shouldReturn` (401, Just "authentication_failed")
    g <- fresh
    let (a, _) = authWith g True [] []
        proofs = proofFor g [("declarations", VBytes (entHash a))] False
        others = map (signEntity (seedIdentity 0x63)) proofs
    run g "authenticate" a (proofs ++ others) `shouldReturn` (401, Just "authentication_failed")

  it "(14) §4.6 step 3: a peer_id naming other key material -> 401 identity_mismatch" $ do
    h <- fresh
    let otherPid = idPeerId (seedIdentity 0x63)
        (a, _) = authWith h True [("peer_id", VText otherPid)] []
    run h "authenticate" a (proofFor h [("peer_id", VText otherPid), ("declarations", VBytes (entHash a))] True) `shouldReturn` (401, Just "identity_mismatch")

  it "(15) renew on an established session delivers a grant; a second authenticate stays 409" $ do
    e <- established
    run e "renew" (makeEntity "primitive/any" (VMap [])) [] `shouldReturn` (200, Nothing)
    runAuth e (authWith e True [] []) `shouldReturn` (409, Just "connection_already_established")

  it "(16) residue: invalid_nonce and connection_sequence_error are never emitted" $ do
    h <- fresh
    a <- runAuth h (authWith h False [] [])
    b <- runAuth h (authWith h True [] [])
    c <- runAuth h (authWith h True [] [])
    map snd [a, b, c] `shouldNotContain` [Just "invalid_nonce"]
    map snd [a, b, c] `shouldNotContain` [Just "connection_sequence_error"]

  -- K-1 / K-2 (core channel proposal §3, go 03e8b27), §4.6 step 1 at the responder:
  -- a proof naming another binding, or covering declarations other than the
  -- authenticate it arrived with, is 401 authentication_failed. ABSENCE is accepted
  -- until the trigger is named (emit first, enforce second). The proof is signed.
  describe "K-1/K-2 at step 1" $ do
    let signedProof h set = proofFor h set True
        authOnly h = fst (authWith h True [] [])
    it "(K0) channel \"ecs\" and declarations = the authenticate's hash -> 200" $ do
      h <- fresh
      let a = authOnly h
      runAuth h (a, signedProof h [("channel", VText "ecs"), ("declarations", VBytes (entHash a))]) `shouldReturn` (200, Nothing)
    it "(K1) channel naming another binding -> 401 authentication_failed" $ do
      h <- fresh
      let a = authOnly h
      runAuth h (a, signedProof h [("channel", VText "tls13"), ("declarations", VBytes (entHash a))]) `shouldReturn` (401, Just "authentication_failed")
    it "(K2) declarations naming another authenticate -> 401 authentication_failed" $ do
      h <- fresh
      let a = authOnly h
          other = fst (authWith h True [("timestamp", VUInt 2)] [])
      runAuth h (a, signedProof h [("channel", VText "ecs"), ("declarations", VBytes (entHash other))]) `shouldReturn` (401, Just "authentication_failed")

