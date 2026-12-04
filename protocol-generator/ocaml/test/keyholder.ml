(* core -K DRAFT 2 (post-0.8.3.33), §3.2's off-protocol road, AS THE TESTS' KEY HOLDER.

   Every pre-K fixture that builds a capability ROOT and signs it with the PEER'S OWN key
   (rather than asking the peer to mint it) is an act "outside any operation of the
   peer": an embedding application holding the key. Under K2 such a root is refused
   until "the act that signs it" records it, through a write to its record path. These
   helpers are that act, done the way an embedding application holding the store does it
   (a direct bind at system/capability/issued/{hex(h)}), so the rows those fixtures were
   written for keep asking what they asked.

   The record is not authority (§3.2): a root recorded here still needs its signature
   and chain, so a forged-root row stays refused. These helpers are NEVER used by the K
   rows themselves (test/m1_k2.ml), which build their roots unrecorded on purpose and
   write the record over the wire. *)

open Entitycore_codec

(* Record, in [store] verified as [local_peer], every ROOT among [es] that names the local
   peer as its granter (or among a multi-granter's signers): a token with no parent and no
   minted_under. Granters resolve through [es] itself, then [store]. *)
let record_pid (store : Store.t) ~(local_peer : string) (es : Model.entity list) : unit =
  let by_hash h =
    match List.find_opt (fun (e : Model.entity) -> String.equal e.Model.hash h) es with
    | Some e -> Some e
    | None -> Store.get_by_hash store h
  in
  let is_local h = match by_hash h with Some ide -> Identity.peer_id_of ide = Some local_peer | None -> false in
  List.iter
    (fun (e : Model.entity) ->
      let mine =
        String.equal e.Model.typ "system/capability/token"
        && Model.field e "parent" = None
        && Model.field e "minted_under" = None
        &&
        match Model.field e "granter" with
        | Some (Cbor.Bytes g) -> is_local g
        | Some (Cbor.Map kvs) -> (
            match List.assoc_opt (Cbor.Text "signers") kvs with
            | Some (Cbor.Array l) -> List.exists (function Cbor.Bytes s -> is_local s | _ -> false) l
            | _ -> false)
        | _ -> false
      in
      if mine then Store.bind store ~path:(Capability.issuance_record_path ~local_peer e.Model.hash) e)
    es

let record (p : Peer.t) (es : Model.entity list) : unit =
  record_pid p.Peer.store ~local_peer:p.Peer.local_peer (p.Peer.identity.Identity.peer_entity :: es)

(* Drop-in shadows for the pre-K fixture modules: [module Peer = Keyholder.Peer_k] and
   [module Capability = Keyholder.Capability_k] at the top of a file make every dispatch
   and every chain verification it drives first record the own roots it carries -- the
   key holder's act, before the presentation. *)
module Peer_k = struct
  include Peer
  let dispatch (p : Peer.t) conn (e : Model.envelope) =
    record p (e.Model.root :: List.map snd e.Model.included);
    Peer.dispatch p conn e
end

module Capability_k = struct
  include Capability
  let chain_verdict ?root_peer ~local_peer ~store cap inc =
    record_pid store ~local_peer (cap :: List.map snd inc);
    Capability.chain_verdict ?root_peer ~local_peer ~store cap inc
  let verify_capability_chain ?root_peer ~local_peer ~store cap inc =
    record_pid store ~local_peer (cap :: List.map snd inc);
    Capability.verify_capability_chain ?root_peer ~local_peer ~store cap inc
  let verify_request ?deadline_passed ~local_peer ~store (e : Model.envelope) =
    record_pid store ~local_peer (List.map snd e.Model.included);
    Capability.verify_request ?deadline_passed ~local_peer ~store e
end
