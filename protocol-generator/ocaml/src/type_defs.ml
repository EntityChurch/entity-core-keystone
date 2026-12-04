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

(* Publish every core type at its tree path under the local peer's namespace:
   /{peer}/system/type/{name}, and beside the floor the Signature Handler's two op types
   (56 bound). The bytes are also content-addressed in the store.
   BEFORE (DRAFT 5, M1 decision 3): the keep types were NOT published while the text was
   silent (A-K40-8); DRAFT 7 rules: publish them. *)
let publish (store : Store.t) ~(local_peer : string) : unit =
  List.iter
    (fun (name, e) ->
      Store.bind store ~path:("/" ^ local_peer ^ "/system/type/" ^ name) e)
    (all @ signature_handler_types)
