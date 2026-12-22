{-# LANGUAGE OverloadedStrings #-}

-- | The M1 re-pin core 0.8.4.13 → 0.8.4.15 (2026-12-10), built at the haskell peer:
-- core -L (folded at 0.8.4.14). -O (0.8.4.15) is a removal and deleted rows rather
-- than adding them (Repin0813Spec (I6), LiveSpec (I1)-(I4)); the third-peer
-- dispatch-outbound rows (keystone decision, 2026-12-10) are live and sit in
-- 'LiveSpec', beside the harness they share.
--
-- Each row names the text it reads (0.8.4.15) and the plant that reddens it.
--
--   1. §1.5 *Where this binds*, §5.2 step 2: the request's author.  → (KA1)-(KA5), (KA-c)
--   2. §5.5 per link, §5.2 *The order*: a single-sig granter.       → (KG1)-(KG3), (KG-c)
--   3. §1.5, §5.5: a multi-granter's signer is not counted.         → (KM1), (KM-c)
--   4. §5.2 *How deep member types goes*, §4.7 step 1a: params.     → (PF1)-(PF3), (PF-c)
--   5. §4.11 pre-admission: the root's, an included value's and an included key's
--      format (built before; the row the re-pin owes).               → (PA)
--   (keep's signer, §6.2, was built at C DRAFT 6: PostCSpec (KP9).)
module Repin0815Spec (spec) where

import qualified Data.ByteString as BS
import Data.IORef (writeIORef)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Data.Word (Word64)
import Test.Hspec

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity)
import EntityCore.Model
import EntityCore.Peer (Conn (..), Remote (..), newConn, withFields)
import qualified EntityCore.Signature as Sig
import qualified EntityCore.Transport as Tr
import EntityCore.Wire (envelopeOfFrame, makeConnectExecute, makeExecute, preAdmissionRefusal)
import PeerHarness
import Rev14Spec (echoGrant, nowMsIO, ping, tok)

-- | The identity whose key material the relabelled fixtures carry, and a co-signer.
y, cx :: Identity
y = seedIdentity 0xE1
cx = seedIdentity 0xE2

-- | @y@'s Ed25519 public key under another @key_type@ (absent when 'Nothing'): the
-- key material verifies, the label is one this peer does not verify. So a row that
-- answers anything but the key-type refusal says the label was not read — the
-- signature itself would pass.
relabelled :: Maybe Text -> Entity
relabelled kt =
  makeEntity "system/peer" . VMap $
    (VText "public_key", VBytes (fromMaybe "" (bytesField (idPeerEntity y) "public_key")))
      : [(VText "key_type", VText k) | Just k <- [kt]]

-- | @y@'s Ed25519 public key under a @key_type@ that is not a string (row 69).
relabelledV :: Value -> Entity
relabelledV v =
  makeEntity "system/peer" . VMap $
    [(VText "public_key", VBytes (fromMaybe "" (bytesField (idPeerEntity y) "public_key"))), (VText "key_type", v)]

-- | A @system/signature@ over @target@ by @y@'s key, its @signer@ the entity @who@.
signAs :: Entity -> Entity -> Entity
signAs who target =
  makeEntity
    "system/signature"
    ( VMap
        [ (VText "target", VBytes (entHash target))
        , (VText "signer", VBytes (entHash who))
        , (VText "signature", VBytes (either (const "") id (Sig.ed25519Sign (idSeed y) (entHash target))))
        ]
    )

status :: Maybe Envelope -> (Int, Maybe Text)
status menv = case menv of
  Nothing -> (-1, Nothing)
  Just env ->
    let res = field (envRoot env) "result" >>= either (const Nothing) Just . entityOfCbor
     in (maybe (-1) fromIntegral (uintField (envRoot env) "status"), res >>= (`textField` "code"))

-- | An echo EXECUTE authored by the entity @author@ (signed by @sig@), presenting
-- @cap@, carrying @extra@, with @expires_at@ when given.
authoredBy :: H -> Entity -> (Entity -> Entity) -> Entity -> [Entity] -> Maybe Word64 -> IO (Int, Maybe Text)
authoredBy h author sig cap extra mexp = do
  let exec0 = makeExecute "l" (relPath h "system/validate/echo") "echo" ping Nothing (entHash author) (Just (entHash cap))
      exec = maybe exec0 (\e -> withFields exec0 [(VText "expires_at", VUInt e)]) mexp
      s = sig exec
      inc = [(entHash e, e) | e <- [author, s, cap] ++ extra]
  status <$> dispatchAuthored (hPeer h) (Envelope exec inc)

spec :: Spec
spec = describe "M1 re-pin core 0.8.4.13 -> 0.8.4.15 (-L)" $ do
  -- ── 1 ─────────────────────────────────────────────────────────────────────
  -- PLANT KA: drop the 'verifiesKeyType' test from 'verifyRequest' (the author)
  -- → (KA1)-(KA5) red (401 authentication_failed; (KA5) 403 request_expired).
  describe "(1) §1.5 / §5.2 step 2: an author whose key_type the peer does not verify is 400 unsupported_key_type" $ do
    let capTo h a = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (idIdentityHash (hOwner h))), (VText "grantee", VBytes (entHash a)), (VText "grants", VArray [echoGrant]), (VText "created_at", VUInt 1)])
        run h kt mexp =
          let a = relabelled kt
              c = capTo h a
           in authoredBy h a (signAs a) c [signEntity (hOwner h) c, idPeerEntity (hOwner h)] mexp
    it "(KA1) key_type ml-dsa-65 (allocated, verified by no peer here) -> 400 unsupported_key_type, never 401" $ do
      h <- newH True
      run h (Just "ml-dsa-65") Nothing `shouldReturn` (400, Just "unsupported_key_type")
    it "(KA2) a key_type string the section 1.5 table does not list -> 400 unsupported_key_type" $ do
      h <- newH True
      run h (Just "rot13") Nothing `shouldReturn` (400, Just "unsupported_key_type")
    it "(KA3) ed448 (allocated, not implemented here) -> 400 unsupported_key_type" $ do
      h <- newH True
      run h (Just "ed448") Nothing `shouldReturn` (400, Just "unsupported_key_type")
    -- core -C Am. 9 row 69: an author naming no key_type STRING verifies nothing -> 401,
    -- never the named 400. BEFORE (until 2026-12-21) (KA4) wanted 400 (keystone's reading
    -- A-HS-0815-1, ruled the other way). The control is the ruling's own: a key_type
    -- string naming no algorithm stays 400 ((KA2), rot13).
    -- PLANT P-69A: drop 'verifyRequest''s 'namesKeyType' arm -> (KA4) (KA4b) red (400).
    it "(KA4) key_type absent (row 69) -> 401 authentication_failed, never the named 400" $ do
      h <- newH True
      run h Nothing Nothing `shouldReturn` (401, Just "authentication_failed")
    it "(KA4b) key_type an integer, not a string (row 69) -> 401 authentication_failed" $ do
      h <- newH True
      let a = relabelledV (VUInt 1)
          c = capTo h a
      authoredBy h a (signAs a) c [signEntity (hOwner h) c, idPeerEntity (hOwner h)] Nothing
        `shouldReturn` (401, Just "authentication_failed")
    it "(KA5) the signature step precedes the author's deadline: expired AND ml-dsa-65 -> 400 unsupported_key_type" $ do
      h <- newH True
      now <- nowMsIO
      run h (Just "ml-dsa-65") (Just (now - 600000)) `shouldReturn` (400, Just "unsupported_key_type")
    it "(KA-c) controls: the author absent from included -> 401; an ed25519 author with no signature -> 401; signed -> 200" $ do
      h <- newH True
      let a = relabelled (Just "ml-dsa-65")
          c = capTo h a
          exec0 = makeExecute "l" (relPath h "system/validate/echo") "echo" ping Nothing (entHash a) (Just (entHash c))
      -- the session's peer is the author (§4.2a), as 'dispatchAuthored' would make it
      -- had the author been carried
      conn <- newConn
      writeIORef (connBinding conn) testBinding
      writeIORef (connEstablished conn) True
      writeIORef (connRemote conn) (Just (Remote "" (entHash a) a))
      absent <- status <$> dispatchRecorded (hPeer h) conn (Envelope exec0 [(entHash c, c), (entHash (signAs a exec0), signAs a exec0)])
      let cl = hClient h
          cc = tok (hOwner h) cl Nothing [echoGrant] []
      unsigned <- authoredBy h (idPeerEntity cl) (const (signEntity (hOwner h) cc)) cc [signEntity (hOwner h) cc, idPeerEntity (hOwner h)] Nothing
      signed <- authoredBy h (idPeerEntity cl) (signEntity cl) cc [signEntity (hOwner h) cc, idPeerEntity (hOwner h)] Nothing
      (absent, unsigned, signed) `shouldBe` ((401, Just "authentication_failed"), (401, Just "authentication_failed"), (200, Nothing))

  -- ── 2 ─────────────────────────────────────────────────────────────────────
  -- PLANT KG: drop 'keyTypeUnverified' from 'verifyChain''s link step → (KG1) (KG3)
  -- red ((KG1) 403 capability_denied: the signature then decides; (KG3) unchanged
  -- only if the deadline is read first, so it stays green — it pins the order).
  describe "(2) §5.5 / §5.2 The order: a single-sig granter the peer does not verify is 400 unsupported_key_type, at that link" $ do
    let twoLink h g signLeaf =
          let root = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (idIdentityHash (hOwner h))), (VText "grantee", VBytes (entHash g)), (VText "grants", VArray [echoGrant]), (VText "created_at", VUInt 1)])
              leaf = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (entHash g)), (VText "grantee", VBytes (idIdentityHash (hClient h))), (VText "grants", VArray [echoGrant]), (VText "parent", VBytes (entHash root)), (VText "created_at", VUInt 1)])
           in (leaf, [root, signEntity (hOwner h) root, g, idPeerEntity (hOwner h)] ++ [signAs g leaf | signLeaf])
        present h (leaf, carried) mexp = authoredBy h (idPeerEntity (hClient h)) (signEntity (hClient h)) leaf carried mexp
    it "(KG1) a two-link chain whose delegating link's granter is ml-dsa-65 -> 400 unsupported_key_type" $ do
      h <- newH True
      present h (twoLink h (relabelled (Just "ml-dsa-65")) True) Nothing `shouldReturn` (400, Just "unsupported_key_type")
    it "(KG2) the root exception: a single-sig ROOT whose granter is ml-dsa-65 -> 403 capability_denied (root trust denies first)" $ do
      h <- newH True
      let g = relabelled (Just "ml-dsa-65")
          root = makeEntity "system/capability/token" (VMap [(VText "granter", VBytes (entHash g)), (VText "grantee", VBytes (idIdentityHash (hClient h))), (VText "grants", VArray [echoGrant]), (VText "created_at", VUInt 1)])
      present h (root, [g, signAs g root]) Nothing `shouldReturn` (403, Just "capability_denied")
    it "(KG3) a chain refusal: the request expired AND that granter ml-dsa-65 -> 403 request_expired" $ do
      h <- newH True
      now <- nowMsIO
      present h (twoLink h (relabelled (Just "ml-dsa-65")) True) (Just (now - 600000)) `shouldReturn` (403, Just "request_expired")
    -- core -C Am. 9 row 69: a single-sig granter naming no key_type string verifies
    -- nothing -> 403 capability_denied, never the named 400.
    -- PLANT P-69G: drop the 'namesKeyType' conjunct of 'keyTypeUnverified' -> (KG4) red (400).
    it "(KG4) the delegating link's granter names no key_type, absent or an integer (row 69) -> 403 capability_denied" $ do
      h <- newH True
      a <- present h (twoLink h (relabelled Nothing) True) Nothing
      b <- present h (twoLink h (relabelledV (VUInt 1)) True) Nothing
      (a, b) `shouldBe` ((403, Just "capability_denied"), (403, Just "capability_denied"))
    it "(KG-c) controls: the same chain under ed25519 -> 200; its delegating link's signature absent -> 403 capability_denied" $ do
      h <- newH True
      let g = relabelled (Just "ed25519")
      ok <- present h (twoLink h g True) Nothing
      bad <- present h (twoLink h g False) Nothing
      (ok, bad) `shouldBe` ((200, Nothing), (403, Just "capability_denied"))

  -- ── 3 ─────────────────────────────────────────────────────────────────────
  -- PLANT KM: count a signer whatever its key_type — drop 'verifiesKeyType' from
  -- 'verifiedSigners' AND verify an ed25519 signature under any key_type label in
  -- 'verifyOver' (the "not counted" is held at both layers; only the first is
  -- observable) → (KM1) red (200).
  describe "(3) §1.5 / §5.5: a multi-granter's signer the peer does not verify is not counted, and nothing is refused for it" $ do
    let mroot h signers thr =
          makeEntity "system/capability/token" . VMap $
            [ (VText "granter", VMap [(VText "signers", VArray (map VBytes signers)), (VText "threshold", VUInt thr)])
            , (VText "grantee", VBytes (idIdentityHash (hClient h)))
            , (VText "grants", VArray [echoGrant])
            , (VText "created_at", VUInt 1)
            ]
        present h thr =
          let g = relabelled (Just "ml-dsa-65")
              r = mroot h [idIdentityHash (hOwner h), idIdentityHash cx, entHash g] thr
           in authoredBy h (idPeerEntity (hClient h)) (signEntity (hClient h)) r
                [signEntity (hOwner h) r, signEntity cx r, signAs g r, idPeerEntity (hOwner h), idPeerEntity cx, g]
                Nothing
    it "(KM1) 3-of-3 where the third signer is ml-dsa-65 (its bytes verify under the key) -> 403 capability_denied, never 400" $ do
      h <- newH True
      present h 3 `shouldReturn` (403, Just "capability_denied")
    it "(KM-c) control: the same root at 2-of-3 -> 200 (the ml-dsa-65 signer refuses nothing)" $ do
      h <- newH True
      present h 2 `shouldReturn` (200, Nothing)

  -- ── 4 ─────────────────────────────────────────────────────────────────────
  -- PLANT PF: 'executeParamsUnrun' answers False → (PF1) (PF3) red (Admit).
  -- PLANT PF-order: judge 'executeParamsUnrun' before 'executeMistyped' → (PF2) red.
  describe "(4) §5.2 member types / §4.7 step 1a: params under a format the peer does not run is 400 unsupported_content_hash_format" $ do
    let unrunParams = VMap [(VText "type", VText "primitive/any"), (VText "data", VMap []), (VText "content_hash", VBytes (BS.cons 0x02 (BS.replicate 64 0x07)))]
        setField k nv e = makeEntity (entType e) (case entData e of VMap kvs -> VMap [(kk, if kk == VText k then nv else v) | (kk, v) <- kvs]; v -> v)
        withParams e pv = setField "params" pv e
        exec = makeExecute "pf" "/x/system/tree" "get" ping Nothing (BS.cons 0x00 (BS.replicate 32 0x11)) Nothing
        renew = makeConnectExecute "pf-r" "renew" ping
        adm = Tr.admission False False
    it "(PF1) an otherwise valid EXECUTE whose params.content_hash is under 0x02 -> 400 unsupported_content_hash_format at admission" $
      adm (withParams exec unrunParams) `shouldBe` Tr.AdmitRefuse 400 "unsupported_content_hash_format"
    it "(PF2) malformed wins: the same params with uri a number, or with params.type absent -> 400 invalid_request" $ do
      let badUri = setField "uri" (VUInt 5) (withParams exec unrunParams)
          noType = withParams exec (case unrunParams of VMap kvs -> VMap [kv | kv@(k, _) <- kvs, k /= VText "type"]; v -> v)
      map adm [badUri, noType] `shouldBe` replicate 2 (Tr.AdmitRefuse 400 "invalid_request")
    it "(PF3) connect:renew whose params.content_hash is under 0x02 -> 400 unsupported_content_hash_format" $
      adm (withParams renew unrunParams) `shouldBe` Tr.AdmitRefuse 400 "unsupported_content_hash_format"
    it "(PF-c) control: params under 0x00 that does not bind -> 400 invalid_request; a binding params -> admitted (both paths)" $ do
      let falseHash = VMap [(VText "type", VText "primitive/any"), (VText "data", VMap []), (VText "content_hash", VBytes (BS.cons 0x00 (BS.replicate 32 0x07)))]
      map adm [withParams exec falseHash, withParams renew falseHash, exec, renew]
        `shouldBe` [Tr.AdmitRefuse 400 "invalid_request", Tr.AdmitRefuse 400 "invalid_request", Tr.Admit, Tr.Admit]

  -- ── 5 ─────────────────────────────────────────────────────────────────────
  -- PLANT PA: drop the included-key verdicts from 'envelopeOfCbor''s format cause →
  -- (PA)'s third arm red (it reaches the key binding: 400 hash_mismatch).
  describe "(5) §4.11 pre-admission: the root's, an included value's and an included key's format" $
    it "(PA) each under 0x02, the rest well-formed -> 400 unsupported_content_hash_format, no request" $ do
      let unrun = BS.cons 0x02 (BS.replicate 64 0x07)
          asUnrun e = VMap [(VText "type", VText (entType e)), (VText "data", entData e), (VText "content_hash", VBytes unrun)]
          frame root inc = encode (VMap ((VText "root", root) : [(VText "included", VMap inc) | not (null inc)]))
          code bs = either (Just . preAdmissionRefusal . Right) (const Nothing) (envelopeOfFrame bs)
      map code
        [ frame (asUnrun ping) []
        , frame (entityToCbor ping) [(VBytes (entHash ping), asUnrun ping)]
        , frame (entityToCbor ping) [(VBytes unrun, entityToCbor ping)]
        ]
        `shouldBe` replicate 3 (Just (400, "unsupported_content_hash_format"))
