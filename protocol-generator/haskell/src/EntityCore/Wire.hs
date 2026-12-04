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
  , salvageIsResponse
  , executeMistyped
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
import Data.Text (Text)
import qualified Data.Text as T

import EntityCore.Codec.CBOR (decode, decodeSalvage, encode)
import EntityCore.Codec.Error (CodecError (..))
import EntityCore.Codec.Value (Value (..))
import EntityCore.Model

-- | §5.2's MEMBER-TYPES step (0.8.3.27, F126): an EXECUTE root that decoded as an
-- entity but a member of whose @data@ does not have the type §3.2 declares for it —
-- @uri@, @operation@, @audience@ and @deliver_to@ included. It is the first step of
-- the order: after the receive boundary and @503 session_closing@, before the
-- address gate, because "the address gate cannot gate a @uri@ that is not text".
-- Such an envelope has passed the receive boundary (every hash binds, the wrapper
-- is closed), so its signed @400 invalid_request@ names it as @request@ (§3.3) and
-- carries its @request_id@. An ABSENT member is not judged here; the step that
-- needs it refuses its absence. A member §3.2 does not declare is not judged at all
-- (open types, §2.10: there is no @deliver_token@ on an EXECUTE — that is
-- SUBSCRIPTION's; this peer judged it as bytes until the fold).
--
-- The struct-typed members (@params@ a @core/entity@, @resource@, @bounds@,
-- @deliver_to@) are judged as maps here; what is inside them is the step that reads
-- them (the resource-target scope, the handler's params).
executeMistyped :: Entity -> Bool
executeMistyped e =
  entType e == "system/protocol/execute"
    && ( any (not . present isText) ["request_id", "uri", "operation", "audience"]
           || any (not . present isBytes) ["author", "capability"]
           || any (not . present isMap) ["params", "resource", "bounds", "deliver_to"]
           || not (present isUInt "expires_at")
           || not (present isBool "once")
       )
  where
    present ok k = maybe True ok (field e k)
    isText v = case v of VText _ -> True; _ -> False
    isBytes v = case v of VBytes _ -> True; _ -> False
    isUInt v = case v of VUInt _ -> True; _ -> False
    isBool v = case v of VBool _ -> True; _ -> False
    isMap v = case v of VMap _ -> True; _ -> False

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
