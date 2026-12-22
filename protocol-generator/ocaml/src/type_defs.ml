(* Core type floor (V7 §9.5) — render-from-model. The 54 core type *models* live
   in [Type_defs_data] (an in-code override table generated from the cross-impl
   Go-rendered type shapes); here we render each to a materialized
   [system/type] entity and publish it at system/type/{name}.

   Render-from-model, not ingest-bytes: the entity's content_hash is computed by
   our own S2 codec over the model, then diffed against the canonical
   type-registry vectors (test/type_registry.ml). A core peer publishes exactly
   these 54 (§9.5) — matched-if-present for anything outside the floor. *)

(* (type_name, rendered system/type entity) for all 54 core types. *)
let all : (string * Model.entity) list =
  List.map (fun (name, data) -> (name, Model.make ~typ:"system/type" data)) Type_defs_data.core_types

(* The Signature Handler's two op types (core proposal C DRAFT 7 item 3c: "A peer that
   hosts the handler at system/signature registers system/signature/keep-request and
   system/signature/keep-result at system/type/*, as §3's handler-op type convention says of
   every handler it installs. Neither is in the §9.5 floor, which does not move."). Not in
   [all]: the floor stays 54. *)
let signature_handler_types : (string * Model.entity) list =
  let tref t = Cbor.Map [ (Cbor.Text "type_ref", Cbor.Text t) ] in
  let def name fields =
    (name, Model.make ~typ:"system/type"
       (Cbor.Map [ (Cbor.Text "name", Cbor.Text name);
                   (Cbor.Text "fields", Cbor.Map (List.map (fun (k, t) -> (Cbor.Text k, tref t)) fields)) ]))
  in
  [ def "system/signature/keep-request" [ ("identity", "system/peer"); ("signature", "system/signature") ];
    def "system/signature/keep-result" [ ("path", "primitive/string"); ("stored", "primitive/bool") ] ]

(* core 0.8.4.11 §9.5's conditional class: "Type handler (3), when `system/type` is
   registered -- §3.10: system/type/validate-request, system/type/validate-result,
   system/type/violation". This peer registers system/type always (Peer.bootstrap_handlers;
   its `validate` answers 501 unsupported_operation, §9.3 Level 2), so it publishes the three.
   §9.5: "A block `T := { fields: { m: S, ... } }` is published at `system/type/T` as `{type:
   "system/type", data: {name: "T", fields: {m: S, ...}}}` ... each `S` is the field-spec map
   as written" -- §3.10's blocks, transcribed here member for member (comments are not part of
   them). Hand-written beside [signature_handler_types], NOT in [Type_defs_data.core_types]:
   that table is the floor of 54 (generated, tools/gen-typedefs.py), and the floor does not
   move. Not in [all]. BEFORE (until 2026-12-08): not published (56 bound).
   PLANT P-T3: drop these from [publish] -> m1_k08l "T3" rows and m1_c5's count row red. *)
let type_handler_types : (string * Model.entity) list =
  let m l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l) in
  let tref ?(opt = false) t = m ((("type_ref", Cbor.Text t)) :: if opt then [ ("optional", Cbor.Bool true) ] else []) in
  let arr_opt t = m [ ("array_of", m [ ("type_ref", Cbor.Text t) ]); ("optional", Cbor.Bool true) ] in
  let def name fields = (name, Model.make ~typ:"system/type" (m [ ("name", Cbor.Text name); ("fields", m fields) ])) in
  [ def "system/type/validate-request"
      [ ("entity", tref "core/entity"); ("type_name", tref ~opt:true "system/type/name") ];
    def "system/type/validate-result"
      [ ("valid", tref "primitive/bool"); ("violations", arr_opt "system/type/violation");
        ("unevaluated_fields", arr_opt "primitive/string") ];
    def "system/type/violation"
      [ ("field", tref "primitive/string"); ("kind", tref "primitive/string");
        ("constraint", tref ~opt:true "system/type/name"); ("reason", tref "primitive/string") ] ]

(* Publish every core type at its tree path under the local peer's namespace:
   /{peer}/system/type/{name}, and beside the floor the type handler's three types (§9.5's
   conditional class) and the Signature Handler's two op types (59 bound). The bytes are also
   content-addressed in the store.
   BEFORE (DRAFT 5, M1 decision 3): the keep types were NOT published while the text was
   silent (A-K40-8); DRAFT 7 rules: publish them. *)
let publish (store : Store.t) ~(local_peer : string) : unit =
  List.iter
    (fun (name, e) ->
      Store.bind store ~path:("/" ^ local_peer ^ "/system/type/" ^ name) e)
    (all @ type_handler_types @ signature_handler_types)
