{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE OverloadedStrings #-}

-- | Wire framing (§1.6) and the two message builders (§3.2 EXECUTE, §3.3
-- EXECUTE_RESPONSE). Frame := @[4-byte BE length][CBOR payload]@; the payload is
-- a CBOR-encoded @system/protocol/envelope@ (§3.1).
--
-- Pure layer only: the @encode@/@decode@ of frame ↔ envelope. The blocking
-- socket read/write of a full frame lives in 'EntityCore.Transport' (the IO
-- edge); these helpers stay total ('Either CodecError'), no exceptions
-- (A-HS-001). Frame length is explicit 4-byte big-endian ('explicit_endianness').
module EntityCore.Wire
  ( maxFrame
  , frameHeader
  , parseFrameLength
  , envelopeOfFrame
  , salvageRequestId
  , salvageUriOperation
  , salvageIsResponse
  , executeMistyped
  , executeParamsUnrun
  , executeMemberRefusal
  , senderRefusal
  , isConnectPath
    -- * §4.11 pre-admission refusals (0.8.2.25)
  , FramingRefusal (..)
  , preAdmissionRefusal
  , frameOfEnvelope
  , makeResponse
  , makeExecute
  , makeExecuteTo
  , makeConnectExecute
  , errorResult
  , emptyParams
  ) where

import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Maybe (isNothing)
import Data.Text (Text)
import qualified Data.Text as T

import EntityCore.Codec.CBOR (decode, decodeSalvage, encode)
import EntityCore.Codec.Error (CodecError (..))
import EntityCore.Codec.Varint (varintDecode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Model

-- | §5.2's MEMBER-TYPES step (0.8.3.27, F126): an EXECUTE root that decoded as an
-- entity but a member of whose @data@ does not have the type §3.2 declares for it —
-- @uri@, @operation@, @audience@ and @deliver_to@ included. It is the first step of
-- the order: after the receive boundary and @503 session_closing@, before the
-- address gate, because "the address gate cannot gate a @uri@ that is not text".
-- Such an envelope has passed the receive boundary (every hash binds, the wrapper
-- is closed), so its signed @400 invalid_request@ names it as @request@ (§3.3) and
-- carries its @request_id@. An ABSENT required member (@request_id@, @uri@,
-- @operation@, @params@) is judged here too (core 0.8.4.13 §5.2); an absent
-- optional one is not.
--
-- Amendment DRAFT 2 (PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-
-- CONTRADICTS-ITSELF):
--
-- * __D-2__ — every member is judged against its declared type THROUGH EVERY TYPE
--   THAT DECLARATION NAMES, and stops at @params.data@ (the handler's): @resource@
--   is a @system/protocol/resource-target@ (@targets@ required, @exclude@ optional,
--   each a list of @system/tree/path@ = strings — string-ness only, so the
--   @invalid_path@ arms stay reachable); @bounds@ a @system/bounds@; @deliver_to@ a
--   @system/delivery-spec@; @params@ a @core/entity@ whose @content_hash@ BINDS it
--   (§1.8): @params = {}@ or a false hash is @400 invalid_request@ here, never a
--   store's @500@. Until DRAFT 2 the struct members were judged as maps only, and
--   @resource: {targets: 5}@ reached the scope matcher (403).
-- * __D-9__ — only §3.2's members are judged. A member nothing in §3.2 declares
--   (@deliver_token@, an extension's) is never refused here (§2.10).
executeMistyped :: Entity -> Bool
executeMistyped e =
  entType e == "system/protocol/execute"
    && ( any (not . present isText) ["uri", "operation", "audience"]
           -- Amendment DRAFT 3, D-11 (F152): a minimum §3.2 states is member types.
           -- request_id is "any non-empty string"; "" is 400 invalid_request here,
           -- before signature and authority (and "" is D-8's value for a refusal
           -- that read none, so it keeps its single meaning).
           || not (present isNonEmptyText "request_id")
           -- core 0.8.4.13 §5.2 ("member types judges presence"; §3.2: request_id,
           -- uri, operation and params are not optional): an ABSENT required member
           -- is 400 invalid_request here, the order's first step.
           -- BEFORE (until 2026-12-09): an absent top-level member was not judged
           -- here ("the step that needs it refuses its absence"), so an EXECUTE with
           -- no request_id or no params answered 200, no uri 404, no operation 501.
           || any (\k -> isNothing (field e k)) ["request_id", "uri", "operation", "params"]
           -- -41-B G4 (DRAFT 6): `author` and `capability` are `system/hash`, judged at
           -- member types by whether they DECODE (§4.11's row: a truncated varint, an
           -- empty digest); a format the peer does not run decodes and is G4's named
           -- 400 later. BEFORE (until 2026-12-01): bytes-ness only, so `h'02'` reached
           -- the lookup and answered 401 / 403.
           || any (not . present isDecodingHash) ["author", "capability"]
           || not (present isBindingEntity "params")
           || not (present isResourceTarget "resource")
           || not (present isBounds "bounds")
           || not (present isDeliverySpec "deliver_to")
           -- core -C Am. 9 row 66: `deliver_token` is a member §3.2 DECLARES
           -- (system/hash, its meaning an extension's; since 0.8.4.11, -E), so member
           -- types types it like `deliver_to`: a mistyped one is 400 invalid_request
           -- here, ahead of the signature. §5.2's "MUST NOT refuse an extension's
           -- member" is about members §3.2 does NOT declare. BEFORE (until
           -- 2026-12-21): left untyped, the reading D-9's oracle row asserted before
           -- it joined §3.2. PLANT P-D9: drop this line -> Amend2Spec "D9" red.
           || not (present isDecodingHash "deliver_token")
           || not (present isUInt "expires_at")
           -- (`once`, typed primitive/bool here until 0.8.3.40, is no longer a member:
           -- `once: 5` is an unknown member and is ignored.)
       )
  where
    present ok k = maybe True ok (field e k)

-- | The declared-type tests 'executeMistyped' applies (§3.2 and the types it
-- names). @opt k ok m@: member @k@ of map @m@ absent, or of its type; @req@: present
-- and of its type.
-- | A @system/hash@ that decodes: a format varint in its ONE encoding, followed by a
-- non-empty digest. §7.3 *One encoding* (core 0.8.4.13): "a decoder refuses any other
-- [than the minimal encoding]. A varint of more than one byte whose final byte is
-- 0x00, or of more than nine bytes, is malformed: ... as a content_hash, 400
-- invalid_request" — read by the codec's one decoder ('varintDecode').
-- BEFORE (until 2026-12-09): a private reader that bounded the length at nine bytes
-- but accepted a non-minimal code, so @capability = 80 00 ‖ digest@ passed member
-- types and answered 403 capability_denied at the lookup.
isDecodingHash :: Value -> Bool
isDecodingHash (VBytes b) = case varintDecode b of
  Right (_, digest) -> not (BS.null digest)
  Left _ -> False
isDecodingHash _ = False

isText, isBytes, isUInt, isPathList :: Value -> Bool
isText v = case v of VText _ -> True; _ -> False
isBytes v = case v of VBytes _ -> True; _ -> False
isUInt v = case v of VUInt _ -> True; _ -> False
-- | @array_of: system/tree/path@ — a list of strings. String-ness only: the path's
-- form is the address gate's and admission's (@invalid_path@), never member types'.
isPathList v = case v of VArray xs -> all isText xs; _ -> False

opt, req :: Text -> (Value -> Bool) -> Value -> Bool
opt k ok m = maybe True ok (mapGet m k)
req k ok m = maybe False ok (mapGet m k)

isMapV :: Value -> Bool
isMapV v = case v of VMap _ -> True; _ -> False

-- | §3.2 @resource@: @system/protocol/resource-target@.
isResourceTarget :: Value -> Bool
isResourceTarget m = isMapV m && req "targets" isTargetList m && opt "exclude" isPathList m
  where
    -- Amendment DRAFT 3, D-11 (F152): @targets@ "MUST contain at least one entry"
    -- (§3.2, NTS §9.4a) — cardinality is structure, so @targets: []@ is @400
    -- invalid_request@ at member types. Over an empty list check_resource_scope
    -- evaluates nothing, so the dispatch check would be vacuous (F68's shape).
    -- @exclude@ states no minimum.
    isTargetList v = isPathList v && case v of VArray (_ : _) -> True; _ -> False

-- | A text string that is not empty (§3.2 @request_id@: "any non-empty string").
isNonEmptyText :: Value -> Bool
isNonEmptyText v = case v of VText t -> not (T.null t); _ -> False

-- | §3.2 @bounds@: @system/bounds@ (§5.9).
isBounds :: Value -> Bool
isBounds m =
  isMapV m
    && all (\k -> opt k isUInt m) ["ttl", "budget", "cascade_depth", "chain_depth"]
    && all (\k -> opt k isText m) ["chain_id", "parent_chain_id"]
    && opt "visited" isPathList m

-- | §3.2 @deliver_to@: @system/delivery-spec@.
isDeliverySpec :: Value -> Bool
isDeliverySpec m = isMapV m && req "uri" isText m && opt "operation" isText m

-- | §3.2 @params@: a @core/entity@ — a non-empty text @type@, @data@, and a
-- @content_hash@ byte string that binds @{type, data}@ (§1.8; D-2: "@params@ is an
-- entity whose @content_hash@ binds it").
--
-- core 0.8.4.14 -L: a @content_hash@ under a format this peer does not run is NOT a
-- typing failure here — it "cannot be bound, and is refused [at member types], 400
-- unsupported_content_hash_format, never as a hash that does not bind", and only once
-- every member is well-typed ('executeMemberRefusal'). So such a @params@ is typed
-- (its @type@, @data@ and a hash that DECODES) and the format test is the next one.
-- BEFORE (until 2026-12-10): 'entityOfCbor' refused it, and it was 400 invalid_request.
isBindingEntity :: Value -> Bool
isBindingEntity v =
  isMapV v
    && req "type" (\t -> case t of VText s -> not (T.null s); _ -> False) v
    && req "data" (const True) v
    && req "content_hash" isBytes v
    && (either (const False) (const True) (entityOfCbor v) || req "content_hash" isUnrunHash v)

-- | §1.2's @unsupported_format(h)@ (core 0.8.4.13 §5.2): @h@ decodes ('isDecodingHash':
-- the format varint in its one encoding and a non-empty digest), is not @ZERO_HASH@
-- (whose code is @0x00@), and names a format code this peer does not run — every
-- code but @0x00@, ECFv1-SHA-256, the one this peer computes ('entityOfCbor').
isUnrunHash :: Value -> Bool
isUnrunHash v = case v of
  VBytes b | isDecodingHash v, Right (code, _) <- varintDecode b -> code /= 0x00
  _ -> False

-- | core 0.8.4.14 -L (§5.2 *How deep member types goes*, §3.2's @params@ row, §5.2a,
-- §4.7 step 1a): an EXECUTE whose @params.content_hash@ is under a format this peer
-- does not run (its OWN set, never one a session advertised or negotiated). Judged
-- only after 'executeMistyped' passes ("Malformed wins").
executeParamsUnrun :: Entity -> Bool
executeParamsUnrun e =
  entType e == "system/protocol/execute"
    && maybe False (\pv -> req "content_hash" isUnrunHash pv) (field e "params")

-- | §5.2's member-types step whole, as one code: every member typed first
-- ('executeMistyped', @invalid_request@), then a @params@ under an unrun format
-- (@unsupported_content_hash_format@). Read at admission on an established session and
-- at @authenticate@'s place before establishment, so @connect:renew@ and every other
-- EXECUTE share it (§4.7 step 1a: "every EXECUTE path shares this one rule").
executeMemberRefusal :: Entity -> Maybe Text
executeMemberRefusal e
  | executeMistyped e = Just "invalid_request"
  | executeParamsUnrun e = Just "unsupported_content_hash_format"
  | otherwise = Nothing

-- | §1.6 SHOULD bound — 16 MiB.
maxFrame :: Int
maxFrame = 16 * 1024 * 1024

-- | Build the 4-byte big-endian length header for a payload.
frameHeader :: Int -> ByteString
frameHeader len =
  BS.pack
    [ fromIntegral (len `shiftR` 24) .&. 0xff
    , fromIntegral (len `shiftR` 16) .&. 0xff
    , fromIntegral (len `shiftR` 8) .&. 0xff
    , fromIntegral len .&. 0xff
    ]

-- | Parse a 4-byte big-endian length header.
parseFrameLength :: ByteString -> Int
parseFrameLength hdr =
  let b i = fromIntegral (BS.index hdr i) :: Int
   in (b 0 `shiftL` 24) .|. (b 1 `shiftL` 16) .|. (b 2 `shiftL` 8) .|. b 3

-- ── envelope <-> frame ────────────────────────────────────────────────────────

envelopeOfFrame :: ByteString -> Either CodecError Envelope
envelopeOfFrame payload = decode payload >>= envelopeOfCbor

-- | Recover ONLY the @request_id@ from a frame the strict decoder rejected, so
-- the rejection can be delivered CORRELATED (§4.11) instead of uncorrelated.
--
-- The frame stays rejected. Nothing else is read out of it: no entity is built,
-- nothing is stored, and every non-canonical member is read rather than
-- interpreted. 'decodeSalvage' is the decoder's well-formedness pass, so EVERY
-- member of the non-canonical class is correlated wherever the id survives — a
-- tag anywhere (looked through at every step, the whole frame included), a
-- non-minimal or indefinite request_id, keys out of order or duplicated. Until the
-- 0.8.3.23 sweep only a tag was looked through and everything else answered
-- uncorrelated. 'Nothing' when the bytes do not decode at all: §4.11's best-effort
-- uncorrelated frame.
salvageRequestId :: ByteString -> Maybe Text
salvageRequestId payload = case decodeSalvage payload of
  Left _ -> Nothing
  Right v -> do
    root <- mapGet v "root"
    dat <- mapGet root "data"
    rid <- mapGet dat "request_id"
    case rid of
      VText t -> Just t
      _ -> Nothing

-- | -41-B G1: the @uri@ and @operation@ of a frame the strict decoder REFUSED, read
-- liberally as 'salvageRequestId' reads its id. Before establishment only a frame that
-- is an @authenticate@ BY THESE TWO (§4.7 step 1a) gets a coded refusal; every other
-- refused frame ends the session with no byte. Nothing else is read out of it.
salvageUriOperation :: ByteString -> Maybe (Text, Text)
salvageUriOperation payload = case decodeSalvage payload of
  Left _ -> Nothing
  Right v -> do
    root <- mapGet v "root"
    dat <- mapGet root "data"
    uri <- mapGet dat "uri"
    op <- mapGet dat "operation"
    case (uri, op) of
      (VText u, VText o) -> Just (u, o)
      _ -> Nothing

-- | K-29-1 AL-3: does a frame the strict decoder REFUSED read, liberally, as a
-- response? It decodes as CBOR (the well-formedness pass, as 'salvageRequestId')
-- and its root map's @type@ is the text @system/protocol/execute/response@. Such a
-- frame is DISCARDED and counted with no frame written back (§3.1: "a caller
-- discards a response whose wrapper is not this shape"; a response is not a
-- request, and a refusal of it answers nothing). Anything else that fails is
-- §4.11's coded 400, unchanged.
salvageIsResponse :: ByteString -> Bool
salvageIsResponse payload = case decodeSalvage payload of
  Left _ -> False
  Right v -> (mapGet v "root" >>= (`mapGet` "type")) == Just (VText "system/protocol/execute/response")

-- | §4.11's pre-admission refusal causes (0.8.2.25) that arise BELOW the decoder —
-- at the framing layer, where there is no 'CodecError' to carry them because no
-- CBOR was ever parsed. 'preAdmissionRefusal' maps both these and 'CodecError' onto
-- one (status, code) table so the classification lives in one place.
data FramingRefusal
  = -- | §4.10(a) / N14: the declared envelope exceeds the configured maximum.
    -- Reported BEFORE the body is buffered, so nothing is spent on it.
    FrameTooLarge
  | -- | A length prefix declaring N bytes followed by fewer — §4.11's framing arm.
    -- DISTINCT from EOF: a clean close is not a refusal of anything and there is
    -- nobody left to answer.
    FrameTruncated
  deriving (Eq, Show)

-- | The (status, code) §4.11 assigns a pre-admission refusal's CAUSE (0.8.2.25).
--
-- "A peer that refuses a frame pre-admission MUST put a coded EXECUTE_RESPONSE on
-- the wire [MUST] — correlated by @request_id@ where the id is available, and
-- otherwise as a best-effort coded frame carrying no correlation." §4.9(c)'s
-- deliver-or-signal rule is scoped to "every request the peer ADMITS" and therefore
-- reaches none of these, which is why §4.11 exists.
--
-- THE FRAME OBLIGATION BELONGS TO THE CLASS; THE CODE BELONGS TO THE CAUSE [MUST].
-- A single code for the whole class answers an honest caller under the wrong reason
-- and sends them to the wrong layer.
--
-- @
-- connect-auth proof-of-possession    401 authentication_failed  (the connect
--                                                                 handler's, not here)
-- envelope over the configured max     413 payload_too_large      (§4.10(a), N14)
-- resolution integrity (mis-keyed)     400 hash_mismatch          (§5.2a, §1.8)
-- carried hash format not computed     400 unsupported_content_hash_format (§1.2,
--                                                                 0.8.3.8\/.12)
-- decodes, not canonical ECF           400 non_canonical_ecf      (§4.7, §1.11 —
--                                                                 the CLASS, 0.8.2.27)
-- framing \/ never becomes an Envelope  400 invalid_request        (§4.7, §4.11)
-- root neither EXECUTE nor RESPONSE    400 invalid_request        (§3.3, N12\/N17 —
--                                                                 in dispatch, not here)
-- @
--
-- The three 400 codes partition the input by the remedy each selects (§4.7):
-- malformed frame → invalid_request; decodes but not canonical → non_canonical_ecf;
-- canonical but its claim about the content is false → hash_mismatch. This comment
-- used to scope non_canonical_ecf to "tag-policy violations specifically" — the
-- reading 0.8.2.27 retired — and every other member answered invalid_request.
preAdmissionRefusal :: Either FramingRefusal CodecError -> (Int, Text)
preAdmissionRefusal (Left FrameTooLarge) = (413, "payload_too_large")
preAdmissionRefusal (Left FrameTruncated) = (400, "invalid_request")
preAdmissionRefusal (Right e) = case e of
  HashMismatch _ -> (400, "hash_mismatch")
  -- §1.2 (0.8.3.8/.12): a content_hash naming a format this peer does not compute
  -- is a CODE IN AN ADDRESS, refused with the table's unsupported code.
  UnsupportedHashFormat _ -> (400, "unsupported_content_hash_format")
  -- §4.7 / §1.11 (0.8.2.27): non_canonical_ecf names a CLASS — bytes that DO decode
  -- as CBOR and are not canonical ECF. Every member takes it: a tag at any position,
  -- a non-minimal integer or length, an indefinite length, keys out of order, a
  -- duplicate key, a non-shortest or non-Rule-4a float, a simple value ECF does not
  -- have. Until the 0.8.3.23 sweep only the tag did and the rest answered
  -- invalid_request (R-x). 'decode' guarantees these three constructors never
  -- describe bytes that fail to decode.
  TagRejected _ -> (400, "non_canonical_ecf")
  NonCanonicalEcf _ -> (400, "non_canonical_ecf")
  DuplicateKey _ -> (400, "non_canonical_ecf")
  -- Proposal P-7 (post-0.8.3.23, §4.10(d) as drafted): nesting past the declared
  -- bound is invalid_request — named here, not left to the default arm.
  TooDeep _ -> (400, "invalid_request")
  -- Does not decode (Truncated, Malformed, TrailingBytes), or decodes into no
  -- Envelope: §4.11's framing arm.
  _ -> (400, "invalid_request")

frameOfEnvelope :: Envelope -> ByteString
frameOfEnvelope env =
  let !payload = encode (envelopeToCbor env)
   in frameHeader (BS.length payload) <> payload

-- ── EXECUTE_RESPONSE builder (§3.3) ───────────────────────────────────────────

makeResponse :: Text -> Int -> Entity -> Entity
makeResponse requestId status result =
  makeEntity
    "system/protocol/execute/response"
    ( VMap
        [ (VText "request_id", VText requestId)
        , (VText "status", VUInt (fromIntegral status))
        , (VText "result", entityToCbor result)
        ]
    )

-- ── EXECUTE builder (§3.2) — used by the §6.13(b) handler outbound seam ───────

-- The @capability@ hash is 'Maybe' because §1.4's PD-2 AMBIENT arm carries no
-- credential at all: the sub-dispatch is authorized by the executing handler's own
-- grant and there is nothing to name. An empty 'ByteString' would NOT do — that is
-- a present field holding a hash that resolves to nothing, which §5.2 reads as an
-- unresolvable capability rather than as its absence.
makeExecute :: Text -> Text -> Text -> Entity -> Maybe Value -> ByteString -> Maybe ByteString -> Entity
makeExecute requestId uri = makeExecuteTo (uriPeer uri) requestId uri

-- | 'makeExecute' with an explicit @audience@ (§3.2, 0.8.3.26: "names the peer the
-- request is for", required with @author@, inside the signed entity). 'makeExecute'
-- takes it from an absolute @uri@ — the peer the request names — and a
-- peer-relative @uri@ names none, so such a request carries none and its receiver
-- refuses it; the session's own outbound path names the session's peer explicitly.
makeExecuteTo :: Maybe Text -> Text -> Text -> Text -> Entity -> Maybe Value -> ByteString -> Maybe ByteString -> Entity
makeExecuteTo audience requestId uri operation params resource author capability =
  makeEntity
    "system/protocol/execute"
    ( VMap
        ( [ (VText "request_id", VText requestId)
          , (VText "uri", VText uri)
          , (VText "operation", VText operation)
          , (VText "params", entityToCbor params)
          , (VText "author", VBytes author)
          ]
            ++ maybe [] (\c -> [(VText "capability", VBytes c)]) capability
            ++ maybe [] (\r -> [(VText "resource", r)]) resource
            ++ maybe [] (\a -> [(VText "audience", VText a)]) audience
        )
    )

-- | A connect operation (§4.2, §4.6): the session's own, so it carries no
-- @author@, no @capability@ and no @audience@.
makeConnectExecute :: Text -> Text -> Entity -> Entity
makeConnectExecute requestId operation params =
  makeEntity
    "system/protocol/execute"
    ( VMap
        [ (VText "request_id", VText requestId)
        , (VText "uri", VText "system/protocol/connect")
        , (VText "operation", VText operation)
        , (VText "params", entityToCbor params)
        ]
    )

-- | Amendment DRAFT 2 — the SENDER's half of two rulings, checked at the one point
-- every outbound request passes ('EntityCore.Transport.outboundWithin'), so it holds
-- by construction rather than by each builder's coincidence:
--
-- * __D-8__: a sender MUST NOT write the empty string as a @request_id@ (it is
--   what a refusal that read no @request_id@ carries).
-- * __D-6__: a connect EXECUTE is SENT with no @author@ and no @capability@
--   (§4.2a's sender rule).
--
-- 'Just' the reason when @e@ must not be sent.
senderRefusal :: Entity -> Maybe String
senderRefusal e
  | entType e /= "system/protocol/execute" = Nothing
  | maybe True T.null (textField e "request_id") = Just "an EXECUTE's request_id is never empty or absent (D-8)"
  -- D-6, widened by DRAFT 3's D-13 (F155 a): a connect EXECUTE is sent with none
  -- of author, capability, audience and expires_at.
  | maybe False isConnectPath (textField e "uri")
  , any (\k -> maybe False (const True) (field e k)) ["author", "capability", "audience", "expires_at"] =
      Just "a connect EXECUTE is sent with none of author, capability, audience and expires_at (D-6, D-13)"
  | otherwise = Nothing

-- | Does @uri@ address @system/protocol/connect@ — peer-relative, @/{peer}/…@ or
-- @entity://{peer}/…@ (§1.4's three spellings)?
isConnectPath :: Text -> Bool
isConnectPath uri =
  let rel = case T.stripPrefix "entity://" uri of
        Just rest -> T.drop 1 (T.dropWhile (/= '/') rest)
        Nothing -> case T.stripPrefix "/" uri of
          Just rest -> T.drop 1 (T.dropWhile (/= '/') rest)
          Nothing -> uri
   in rel == "system/protocol/connect"

-- | The peer an absolute URI names: @/{peer}/…@ or @entity://{peer}/…@.
uriPeer :: Text -> Maybe Text
uriPeer uri = case T.stripPrefix "entity://" uri of
  Just rest -> seg rest
  Nothing -> case T.stripPrefix "/" uri of
    Just rest -> seg rest
    Nothing -> Nothing
  where
    seg r = let p = T.takeWhile (/= '/') r in if T.null p then Nothing else Just p

-- | @system/protocol/error@ result entity (§3.3).
errorResult :: Maybe Text -> Text -> Entity
errorResult message code =
  makeEntity
    "system/protocol/error"
    (VMap ((VText "code", VText code) : maybe [] (\m -> [(VText "message", VText m)]) message))

-- | Empty-params shape (§3.2): @primitive/any@ whose data is the canonical empty
-- map (the @0xA0@ encoding, N3).
emptyParams :: Entity
emptyParams = makeEntity "primitive/any" (VMap [])
