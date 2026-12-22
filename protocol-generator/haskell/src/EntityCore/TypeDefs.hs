{-# LANGUAGE OverloadedStrings #-}

-- | Core type floor (V7 §9.5) — the render-from-model registry (A-HS-009 resolved
-- at S4).
--
-- Design (cross-peer ruling): peers render @system/type/*@ from an in-code model
-- through the native S2 codec, NOT by ingesting fixture bytes — the entity's
-- content_hash is computed by our own encoder over the model, then byte-diffed
-- against the canonical type-registry vectors (the S8 drift target). A core peer
-- publishes exactly the §9.5 floor — the 54 core + operational + type-system
-- bootstrap types; extension vocabularies (compute\/*, content\/*, …) are NOT
-- published by a core peer (refined G4 \/ F17). The oracle's @type_system@
-- category matches the 54 floor as a hard FAIL gate and WARNs (matched-if-present)
-- on the non-floor types it also probes.
--
-- Omit-empty: an absent\/false\/zero field drops the key, so the rendered ECF map
-- is byte-identical to the Go reference encoder. The codec sorts map keys
-- canonically (length-then-lex), so field declaration order is irrelevant to the
-- bytes — only the present key\/value set matters.
--
-- Faithful port of the cross-blessed C#\/TS\/OCaml\/Zig registry (byte-identical
-- to the Go oracle vectors).
module EntityCore.TypeDefs
  ( coreTypes
  , coreTypeCount
  , publish
    -- * Render-from-model internals (exported for the S4 byte-diff test)
  , FSpec (..)
  , TypeDef (..)
  , fref
  , opt
  , sized
  , farray
  , fmapOf
  , funion
  , typeDefData
  , allTypes
  , signatureHandlerTypes
  , typeHandlerTypes
  ) where

import Data.Text (Text)

import EntityCore.Codec.Value (Value (..))
import EntityCore.Model (Entity, makeEntity)
import EntityCore.Store (Store, bind)

-- ── FSpec — a field spec inside a TypeDef (system/type/field-spec shape) ──────
--
-- Exactly one structural carrier is set: a type_ref, an array_of, a map_of, or a
-- union_of. Rendered omit-empty into the field-spec ECF map.

data FSpec = FSpec
  { fsTypeRef  :: Maybe Text
  , fsOptional :: Bool
  , fsArrayOf  :: Maybe FSpec
  , fsMapOf    :: Maybe FSpec
  , fsUnionOf  :: Maybe [FSpec]
  , fsKeyType  :: Maybe Text
  , fsByteSize :: Maybe Word
  }

emptyFSpec :: FSpec
emptyFSpec = FSpec Nothing False Nothing Nothing Nothing Nothing Nothing

-- | @type_ref@ to a named type.
fref :: Text -> FSpec
fref t = emptyFSpec { fsTypeRef = Just t }

-- | Mark a field-spec optional.
opt :: FSpec -> FSpec
opt s = s { fsOptional = True }

-- | Add a @byte_size@ carrier.
sized :: Word -> FSpec -> FSpec
sized n s = s { fsByteSize = Just n }

-- | @array_of@ the given element spec.
farray :: FSpec -> FSpec
farray elemSpec = emptyFSpec { fsArrayOf = Just elemSpec }

-- | @map_of@ the given value spec, with an optional @key_type@.
fmapOf :: Maybe Text -> FSpec -> FSpec
fmapOf keyT valSpec = emptyFSpec { fsMapOf = Just valSpec, fsKeyType = keyT }

-- | @union_of@ the given variant specs.
funion :: [FSpec] -> FSpec
funion vs = emptyFSpec { fsUnionOf = Just vs }

-- | Render a field-spec to its ECF data map (omit-empty).
fspecData :: FSpec -> Value
fspecData s =
  VMap $ concat
    [ kv "type_ref" VText (fsTypeRef s)
    , [ (VText "optional", VBool True) | fsOptional s ]
    , kv "array_of" fspecData (fsArrayOf s)
    , kv "map_of" fspecData (fsMapOf s)
    , case fsUnionOf s of
        Just vs -> [ (VText "union_of", VArray (map fspecData vs)) ]
        Nothing -> []
    , kv "key_type" VText (fsKeyType s)
    , kv "byte_size" (VUInt . fromIntegral) (fsByteSize s)
    ]
  where
    kv :: Text -> (a -> Value) -> Maybe a -> [(Value, Value)]
    kv k f = maybe [] (\x -> [(VText k, f x)])

-- ── TypeDef — a core type definition (system/type entity data) ────────────────

data TypeDef = TypeDef
  { tdName    :: Text
  , tdExtends :: Maybe Text
  , tdFields  :: [(Text, FSpec)]
  , tdLayout  :: [Text]
  , tdWritesFields :: Bool
    -- ^ the block writes @fields@, even when empty: a type publishes @fields@ exactly as
    -- its block writes it (-C Am. 5 row 57; F354: deletion-marker's @"fields": {}@).
    -- BEFORE (until 2026-12-09): an empty fields map was omitted.
  }

def :: Text -> TypeDef
def n = TypeDef n Nothing [] [] False

-- These builders are used infix (@td \`withFields\` fields@) so the @TypeDef@ is
-- the LEFT operand — hence @td@ comes first.
withExtends :: TypeDef -> Text -> TypeDef
withExtends td e = td { tdExtends = Just e }

withFields :: TypeDef -> [(Text, FSpec)] -> TypeDef
withFields td fs = td { tdFields = fs, tdWritesFields = True }

withLayout :: TypeDef -> [Text] -> TypeDef
withLayout td ls = td { tdLayout = ls }

-- | Render the @system/type@ data map (omit-empty). Field declaration order is
-- preserved within the @fields@ sub-map; the codec re-sorts keys canonically.
typeDefData :: TypeDef -> Value
typeDefData td =
  VMap $ concat
    [ [ (VText "name", VText (tdName td)) ]
    , maybe [] (\e -> [(VText "extends", VText e)]) (tdExtends td)
    , [ (VText "fields", VMap [ (VText k, fspecData s) | (k, s) <- tdFields td ])
      | tdWritesFields td || not (null (tdFields td)) ]
    , [ (VText "layout", VArray (map VText (tdLayout td)))
      | not (null (tdLayout td)) ]
    ]

typeDefEntity :: TypeDef -> Entity
typeDefEntity td = makeEntity "system/type" (typeDefData td)

-- ── reused nested specs ───────────────────────────────────────────────────────

spString, spAny, spHash, spCoreEntity, spTreePath, spGrantEntry, spMultiGranter :: FSpec
spString       = fref "primitive/string"
spAny          = fref "primitive/any"
spHash         = fref "system/hash"
spCoreEntity   = fref "core/entity"
spTreePath     = fref "system/tree/path"
spGrantEntry   = fref "system/capability/grant-entry"
spMultiGranter = fref "system/capability/multi-granter"

spFieldSpec, spOpSpec, spListingEntry, spType, spTypeName :: FSpec
spFieldSpec    = fref "system/type/field-spec"
spOpSpec       = fref "system/handler/operation-spec"
spListingEntry = fref "system/tree/listing-entry"
spType         = fref "system/type"
spTypeName     = fref "system/type/name"

-- ── the 54 core type definitions ──────────────────────────────────────────────

allTypes :: [TypeDef]
allTypes =
  [ -- primitives (8)
    def "primitive/any"
  , def "primitive/bool"
  , def "primitive/bytes"
  , def "primitive/float"
  , def "primitive/int"
  , def "primitive/null"
  , def "primitive/string"
  , def "primitive/uint"

    -- structural roots + envelopes (5)
  , def "entity" `withFields`
      [ ("type", fref "primitive/string")
      , ("data", fref "primitive/any")
      ]
  , def "core/entity" `withFields`
      [ ("type", fref "primitive/string")
      , ("data", fref "primitive/any")
      , ("content_hash", fref "system/hash")
      ]
  , def "core/envelope" `withFields`
      [ ("root", fref "core/entity")
      , ("included", opt (fmapOf (Just "system/hash") spCoreEntity))
      ]
  , def "system/envelope" `withExtends` "core/envelope"
  , def "system/protocol/envelope" `withExtends` "core/envelope"

    -- identity / hash / signature (4)
  , (def "system/hash" `withExtends` "primitive/bytes") `withFields`
      [ ("format_code", sized 1 (fref "primitive/uint"))
      , ("digest", fref "primitive/bytes")
      ] `withLayout` ["format_code", "digest"]
    -- NATIVE §10.1: "`peer_id` is NOT a field on this type [MUST]" (core §3.5). BEFORE
    -- (until 2026-11-27): the descriptor published `peer_id: system/peer-id`, which no
    -- identity entity of this peer ever carried ('peerEntityOfPubkey').
  , def "system/peer" `withFields`
      [ ("key_type", fref "primitive/string")
      , ("public_key", fref "primitive/bytes")
      ]
  , def "system/peer-id" `withExtends` "primitive/string"
    -- post-0.8.3.30 C DRAFT 5 §2 item 7a: `algorithm` is REMOVED from the type
    -- (a received member is ignored under MUST-ignore). Pinned ahead of the corpus
    -- in TypeRegistrySpec until the shared vectors move.
  , def "system/signature" `withFields`
      [ ("signature", fref "primitive/bytes")
      , ("signer", fref "system/hash")
      , ("target", fref "system/hash")
      ]

    -- protocol surface (7)
  -- The three connect types are this peer's own render of ENTITY-NATIVE-TYPE-SYSTEM
  -- 4.7 §9.2, §9.3 and the session-proof paragraph (core 0.8.3.26 §3.8): no nonce,
  -- hello's skew_ms, authenticate's declarations and grant. Their hashes are pinned
  -- in TypeRegistrySpec as AHEAD of the shared corpus, to be diffed against the
  -- oracle's at the re-pin.
  , def "system/protocol/connect/authenticate" `withFields`
      [ ("peer_id", fref "system/peer-id")
      , ("public_key", fref "primitive/bytes")
      , ("key_type", fref "primitive/string")
      , ("protocols", farray spString)
      , ("timestamp", fref "primitive/uint")
      , ("hash_formats", opt (farray spString))
      , ("key_types", opt (farray spString))
      , ("grant", opt (fref "system/capability/grant"))
        -- 0.8.3.40 (`once` leaves the core; TYPE-SYSTEM 4.12 §9.2, §9.3): no
        -- `once_max_ms`, so the type hash returns to its pre-AL-7 value.
      ]
  , def "system/protocol/connect/hello" `withFields`
      [ ("peer_id", fref "system/peer-id")
      , ("protocols", farray spString)
      , ("timestamp", fref "primitive/uint")
      , ("hash_formats", opt (farray spString))
      , ("key_types", opt (farray spString))
      , ("skew_ms", opt (fref "primitive/uint"))
        -- 0.8.3.40: `once_max_ms` removed, as on authenticate.
      ]
    -- Core channel proposal §3: K-1 `channel` and K-2 `declarations`, optional while
    -- their absence is tolerated (emit first, enforce second; go's shape at 03e8b27).
    -- AHEAD of the shared corpus.
  , def "system/protocol/connect/session-proof" `withFields`
      [ ("role", fref "primitive/string")
      , ("peer_id", fref "system/peer-id")
      , ("binding", fref "primitive/bytes")
      , ("channel", fref "primitive/string")
      , ("declarations", fref "system/hash")
      ]
    -- Core §3.3's block is `{code, message?}`: an extension's additive fields belong
    -- in an instance, not in the core definition. BEFORE (initial release until
    -- 2026-11-27): + `rejected_marker` (system/hash, optional), an
    -- EXTENSION-CONTINUATION instance field this peer never emitted.
  , def "system/protocol/error" `withFields`
      [ ("code", fref "primitive/string")
      , ("message", opt (fref "primitive/string"))
      ]
  , def "system/protocol/execute" `withFields`
      [ ("operation", fref "primitive/string")
      , ("params", fref "core/entity")
      , ("request_id", fref "primitive/string")
      , ("uri", fref "system/tree/path")
      , ("author", opt (fref "system/hash"))
      , ("bounds", opt (fref "system/bounds"))
      , ("capability", opt (fref "system/hash"))
      , ("deliver_to", opt (fref "system/delivery-spec"))
      , ("deliver_token", opt (fref "system/hash"))
        -- EXTENSION-DURABILITY is retired (deprecated and archived by architecture,
        -- 2026-11-17): `durability_request` is no longer declared, so a received one
        -- is an unknown EXECUTE member and is ignored (MUST-ignore). Nothing in this
        -- peer ever read it.
        -- §3.2 (0.8.3.27; was carried-request DRAFT 2 §3, §4.2b): the author's deadline (ms
        -- since the epoch). `once` (primitive/bool, optional) was DELETED at 0.8.3.40,
        -- when it left the core, and the EXECUTE type hash moved with it.
      , ("expires_at", opt (fref "primitive/uint"))
        -- K-29-1 AL-7: §3.2's `audience`. The brief named primitive/string; the
        -- oracle's render (go 8dab8b9, the type_system WARN) is system/peer-id,
        -- optional, and the render is followed.
      , ("audience", opt (fref "system/peer-id"))
      , ("resource", opt (fref "system/protocol/resource-target"))
      ]
  , def "system/protocol/execute/response" `withFields`
      [ ("request_id", fref "primitive/string")
      , ("result", fref "core/entity")
      , ("status", fref "primitive/uint")
        -- (`durability` removed with EXTENSION-DURABILITY, 2026-11-17.)
        -- §3.3 (0.8.3.27; was carried-request DRAFT 2 §3a): the content hash of the EXECUTE
        -- answered. Optional in the TYPE because §4.11's uncorrelated refusal has
        -- none; the rule requires it on every other response.
      , ("request", opt (fref "system/hash"))
        -- Core §3.3: the type carries the optional field and a peer MAY emit it. This
        -- peer emits none, and still publishes the field (a published type without it
        -- is a different type). BEFORE (until 2026-11-27): absent.
      , ("budget_consumed", opt (fref "primitive/uint"))
      ]
  , def "system/protocol/resource-target" `withFields`
      [ ("targets", farray spTreePath)
      , ("exclude", opt (farray spTreePath))
      ]

    -- capability (12)
  , def "system/capability/grant" `withFields`
      [ ("token", fref "system/hash") ]
  , def "system/capability/grant-entry" `withFields`
      [ ("handlers", fref "system/capability/path-scope")
      , ("operations", fref "system/capability/id-scope")
      , ("resources", fref "system/capability/path-scope")
      , ("allowances", opt (fmapOf Nothing spAny))
      , ("constraints", opt (fmapOf Nothing spAny))
      , ("peers", opt (fref "system/capability/id-scope"))
      ]
  , def "system/capability/id-scope" `withFields`
      [ ("include", farray spString)
      , ("exclude", opt (farray spString))
      ]
  , def "system/capability/path-scope" `withFields`
      [ ("include", farray spTreePath)
      , ("exclude", opt (farray spTreePath))
      ]
  , def "system/capability/request" `withFields`
      [ ("grants", farray spGrantEntry)
      , ("ttl_ms", opt (fref "primitive/uint"))
      ]
    -- Landed shape (revision 13 §0.4 withdrew the marker's `expires_at`): the
    -- corpus vector again.
  , def "system/capability/revocation" `withFields`
      [ ("token", fref "system/hash")
      , ("revoked_at", fref "primitive/uint")
      , ("reason", opt (fref "primitive/string"))
      ]
  , def "system/capability/revoke-request" `withFields`
      [ ("token", fref "system/hash")
      , ("reason", opt (fref "primitive/string"))
      ]
  , def "system/capability/delegate-request" `withFields`
      [ ("grants", farray spGrantEntry)
      , ("parent", fref "system/hash")
      , ("ttl_ms", opt (fref "primitive/uint"))
      ]
  , def "system/capability/delegation-caveats" `withFields`
      [ ("max_delegation_depth", opt (fref "primitive/uint"))
      , ("max_delegation_ttl", opt (fref "primitive/uint"))
      , ("no_delegation", opt (fref "primitive/bool"))
      ]
    -- Revision 14 S-15: `expires_at` and rule 3's link, set by configure from the
    -- presented capability, absent on an entry the peer writes itself. The link is
    -- `minted_under` (core post-0.8.3.25 B C-10; it was `parent`). AHEAD of the
    -- shared corpus; TypeRegistrySpec pins THIS PEER'S RENDER of the shape by hash —
    -- it is not a corpus vector.
  , def "system/capability/policy-entry" `withFields`
      [ ("grants", farray spGrantEntry)
      , ("peer_pattern", fref "primitive/string")
      , ("expires_at", opt (fref "primitive/uint"))
      , ("minted_under", opt (fref "system/hash"))
      , ("notes", opt (fref "primitive/string"))
      , ("ttl_ms", opt (fref "primitive/uint"))
      ]
  , def "system/capability/token" `withFields`
      [ ("created_at", fref "primitive/uint")
      , ("grantee", fref "system/hash")
      , ("granter", funion [spHash, spMultiGranter])
      , ("grants", farray spGrantEntry)
      , ("delegation_caveats", opt (fref "system/capability/delegation-caveats"))
      , ("expires_at", opt (fref "primitive/uint"))
        -- core post-0.8.3.25 B C-10: S-15 rule 3's link on a grant minted at a
        -- caller's request; never a §5.5 chain link (that is `parent`).
      , ("minted_under", opt (fref "system/hash"))
        -- 0.8.3.34 (§3.6, §5.1): 16 random bytes on every token minted at runtime.
        -- BEFORE (until 2026-11-27): absent.
      , ("nonce", opt (fref "primitive/bytes"))
      , ("not_before", opt (fref "primitive/uint"))
      , ("parent", opt (fref "system/hash"))
      , ("resource_limits", opt (fref "system/resource-limits"))
      ]
    -- Landed 0.8.3.25 shape (revision 12 withdrew the rev-6 `audience`).
  , def "system/capability/multi-granter" `withFields`
      [ ("signers", farray spHash)
      , ("threshold", fref "primitive/uint")
      ]

    -- handler machinery (6)
    -- -E E2a (core PROPOSAL-POST-0.8.4-E §2): §3.7's blocks are the home, and a block
    -- determines its published entity. + `constraint_keys` on both; the manifest as its
    -- block states it (no `extends`, `pattern` optional).
    -- BEFORE (until 2026-12-07): neither carried constraint_keys, and the manifest
    -- extended system/handler/interface with a required pattern.
    -- core 0.8.4.13 §3.7 (-J): + `expression` (system/hash, optional), the content
    -- hash of the expression bound at expression_path when register ran (§6.2).
  , def "system/handler" `withFields`
      [ ("interface", fref "system/tree/path")
      , ("expression_path", opt (fref "system/tree/path"))
      , ("expression", opt spHash)
      , ("internal_scope", opt (farray spGrantEntry))
      , ("max_scope", opt (farray spGrantEntry))
      , ("constraint_keys", opt (farray (fref "primitive/string")))
      ]
  , def "system/handler/interface" `withFields`
      [ ("name", fref "primitive/string")
      , ("operations", fmapOf Nothing spOpSpec)
      , ("pattern", fref "system/tree/path")
      ]
  , def "system/handler/manifest" `withFields`
      [ ("pattern", opt (fref "system/tree/path"))
      , ("name", fref "primitive/string")
      , ("operations", fmapOf Nothing spOpSpec)
      , ("max_scope", opt (farray spGrantEntry))
      , ("internal_scope", opt (farray spGrantEntry))
      , ("constraint_keys", opt (farray (fref "primitive/string")))
      , ("expression_path", opt (fref "system/tree/path"))
      ]
  , def "system/handler/operation-spec" `withFields`
      [ ("input_type", opt (fref "system/type/name"))
      , ("output_type", opt (fref "system/type/name"))
      ]
  , def "system/handler/register-request" `withFields`
      [ ("manifest", fref "system/handler/manifest")
      , ("requested_scope", opt (farray spGrantEntry))
      , ("types", opt (fmapOf Nothing spType))
      ]
  , def "system/handler/register-result" `withFields`
      [ ("grant", fref "system/capability/token")
      , ("pattern", fref "system/tree/path")
      ]

    -- tree (5)
  , def "system/tree/get-request" `withFields`
      [ ("limit", opt (fref "primitive/uint"))
      , ("mode", opt (fref "primitive/string"))
      , ("offset", opt (fref "primitive/uint"))
      , ("tree_id", opt (fref "primitive/string"))
      ]
  , def "system/tree/put-request" `withFields`
      [ ("entity", opt (fref "core/entity"))
      , ("expected_hash", opt (fref "system/hash"))
      , ("tree_id", opt (fref "primitive/string"))
      ]
  , def "system/tree/listing" `withFields`
      [ ("count", fref "primitive/uint")
      , ("entries", fmapOf Nothing spListingEntry)
      , ("offset", fref "primitive/uint")
      , ("path", fref "system/tree/path")
      , ("next_page", opt (fref "system/hash"))
      ]
  , def "system/tree/listing-entry" `withFields`
      [ ("has_children", fref "primitive/bool")
      , ("hash", opt (fref "system/hash"))
      ]
  , def "system/tree/path" `withExtends` "primitive/string"

    -- type-system bootstrap (3)
  , def "system/type" `withFields`
      [ ("name", fref "system/type/name")
      , ("extends", opt (fref "system/type/name"))
      , ("fields", opt (fmapOf Nothing spFieldSpec))
      , ("layout", opt (farray spString))
      , ("type_args", opt (fmapOf Nothing spTypeName))
      , ("type_params", opt (farray spString))
      ]
  , def "system/type/field-spec" `withFields`
      [ ("type_ref", opt (fref "system/type/name"))
      , ("optional", opt (fref "primitive/bool"))
      , ("array_of", opt (fref "system/type/field-spec"))
      , ("map_of", opt (fref "system/type/field-spec"))
      , ("union_of", opt (farray spFieldSpec))
      , ("key_type", opt (fref "system/type/name"))
      , ("byte_size", opt (fref "primitive/uint"))
      , ("type_param", opt (fref "primitive/string"))
      , ("type_args", opt (fmapOf Nothing spTypeName))
      , ("default", opt (fref "primitive/any"))
      , ("constraints", opt (farray spCoreEntity))
      ]
  , def "system/type/name" `withExtends` "primitive/string"

    -- operational (4)
  , def "system/bounds" `withFields`
      [ ("budget", opt (fref "primitive/uint"))
      , ("cascade_depth", opt (fref "primitive/uint"))
        -- core 0.8.4.11 §3.11's block (K-08r-1): the causal continuation-advancement
        -- depth. BEFORE (until 2026-12-08): not published.
      , ("chain_depth", opt (fref "primitive/uint"))
      , ("chain_id", opt (fref "primitive/string"))
      , ("parent_chain_id", opt (fref "primitive/string"))
      , ("ttl", opt (fref "primitive/uint"))
      , ("visited", opt (farray spTreePath))
      ]
  , def "system/resource-limits" `withFields`
      [ ("max_budget", opt (fref "primitive/uint"))
      , ("max_ttl", opt (fref "primitive/uint"))
      , ("max_visited_length", opt (fref "primitive/uint"))
      ]
    -- Core §3.11 / NATIVE §10.7: `operation` is optional and defaults to `receive`.
    -- BEFORE (until 2026-11-27): required in the descriptor.
  , def "system/delivery-spec" `withFields`
      [ ("operation", opt (fref "primitive/string"))
      , ("uri", fref "system/tree/path")
      ]
  , def "system/deletion-marker" `withFields` []
  ]

-- | The number of core types published (54, the §9.5 floor at 4.7).
coreTypeCount :: Int
coreTypeCount = length allTypes

-- | The rendered @system/type@ entities for all core types, keyed by name.
coreTypes :: [(Text, Entity)]
coreTypes = [ (tdName td, typeDefEntity td) | td <- allTypes ]

-- | The Signature Handler's op types (C DRAFT 7 item 3c: "A peer that hosts the
-- handler at system/signature registers system/signature/keep-request and
-- system/signature/keep-result at system/type/*, as §3's handler-op type convention
-- says of every handler it installs. Neither is in the §9.5 floor, which does not
-- move.") NOT in 'allTypes': the floor stays 54.
signatureHandlerTypes :: [TypeDef]
signatureHandlerTypes =
  [ def "system/signature/keep-request" `withFields`
      [ ("signature", fref "system/signature")
      , ("identity", fref "system/peer")
      ]
  , def "system/signature/keep-result" `withFields`
      [ ("path", fref "primitive/string")
      , ("stored", fref "primitive/bool")
      ]
  ]

-- | The Types handler's op types — core 0.8.4.11 §9.5's conditional class: "Type
-- handler (3), when @system/type@ is registered — §3.10", each "required at a peer
-- that registers its handler". This peer registers @system/type@ (its @validate@
-- declared and answered 501), so all three are published, each §3.10 block as written
-- (§9.5: "each @S@ is the field-spec map as written"). NOT in 'allTypes': the floor
-- stays 54.
typeHandlerTypes :: [TypeDef]
typeHandlerTypes =
  [ def "system/type/validate-request" `withFields`
      [ ("entity", fref "core/entity")
      , ("type_name", opt (fref "system/type/name"))
      ]
  , def "system/type/validate-result" `withFields`
      [ ("valid", fref "primitive/bool")
      , ("violations", opt (farray (fref "system/type/violation")))
      , ("unevaluated_fields", opt (farray (fref "primitive/string")))
      ]
  , def "system/type/violation" `withFields`
      [ ("field", fref "primitive/string")
      , ("kind", fref "primitive/string")
      , ("constraint", opt (fref "system/type/name"))
      , ("reason", fref "primitive/string")
      ]
  ]

-- | Publish every core type at @\/{peer}\/system\/type\/{name}@ (content-addressed
-- in the store too, via 'bind'), and beside the floor §9.5's conditional class for the
-- two handlers it names that this peer registers: the Signature Handler's two op types
-- (C DRAFT 7 item 3c) and the Types handler's three (§3.10). 59 bound.
--
-- BEFORE (until 2026-12-08, K-08l-1): the Types handler's three were not published
-- (56 bound), though @system/type@ declared @validate@ with them as its op types.
--
-- BEFORE (2026-10-25, DRAFT 5 decision 3): the keep types were NOT published — the
-- M1 peers agreed not to while the text was silent (A-K40-8). DRAFT 7 rules: publish.
publish :: Store -> Text -> IO ()
publish store localPeer =
  mapM_
    (\(name, e) -> bind store ("/" <> localPeer <> "/system/type/" <> name) e)
    (coreTypes ++ [(tdName td, typeDefEntity td) | td <- signatureHandlerTypes ++ typeHandlerTypes])
