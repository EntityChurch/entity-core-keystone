(* A-OC-006 — type-registry byte-diff. Renders all 53 core types (§9.5) from the
   in-code model and diffs each content_hash against the canonical
   type-registry-vectors (.diag source-of-truth). The peer-side dual of the
   S2 codec corpus: proves the render-from-model output is byte-identical to the
   cross-impl Go-rendered registry. Argv: path to type-registry-vectors.diag. *)

open Entitycore_codec

(* Parse name → expected content_hash hex (64 chars, digest only) from the .diag.
   Lines look like: { "name": "X", "tree_path": "...", "content_hash":
   "ecf-sha256:<64hex>", "data": h'...' }. *)
let parse_diag (path : string) : (string, string) Hashtbl.t =
  let tbl = Hashtbl.create 256 in
  let ic = open_in path in
  (try
     while true do
       let line = input_line ic in
       match
         ( Str.string_match (Str.regexp {|.*"name": "\([^"]*\)".*"content_hash": "ecf-sha256:\([0-9a-f]+\)"|}) line 0 )
       with
       | true -> Hashtbl.replace tbl (Str.matched_group 1 line) (Str.matched_group 2 line)
       | false -> ()
     done
   with End_of_file -> ());
  close_in ic;
  tbl

(* ONE DECLARED DIVERGENCE FROM THE SHARED CORPUS (2026-10-11, M1 to revision 11).
   system/capability/multi-granter carries `audience: {type_ref: "system/hash"}`
   (required): revision 6's M6 rule is this peer's only behaviour, and the shared
   type-registry vectors predate it. The expected digest below was computed OUTSIDE this
   codec -- the corpus's own data bytes for the type, with the one `audience` entry
   inserted in canonical key order (signers, audience, threshold) and hashed as
   {data, type: "system/type"} by hand in Python, which reproduces the corpus digest
   3b9cd006... for the unmodified bytes first. It is a pin, not a skip: the row still
   fails if the rendering moves. Delete this entry when the shared vectors carry it. *)
let overrides = [ ("system/capability/multi-granter", "71a893c9a1a72e6af0279dcbca60f0d4a392f136ad87f12ecb6adead23a77ac6") ]

let () =
  let diag = Sys.argv.(1) in
  let expected = parse_diag diag in
  List.iter
    (fun (name, digest) ->
      Printf.printf "OVERRIDE %s: expected %s (shared corpus: %s)\n" name digest
        (Option.value ~default:"absent" (Hashtbl.find_opt expected name));
      Hashtbl.replace expected name digest)
    overrides;
  let pass = ref 0 and fail = ref 0 in
  List.iter
    (fun (name, e) ->
      (* our hash is 33 bytes: format byte 0x00 ‖ 32-byte digest. Compare digest. *)
      let digest_hex = Model.hex (String.sub e.Model.hash 1 (String.length e.Model.hash - 1)) in
      match Hashtbl.find_opt expected name with
      | Some exp when String.equal exp digest_hex -> incr pass
      | Some exp ->
          incr fail;
          Printf.printf "FAIL %s\n  expected %s\n  got      %s\n" name exp digest_hex
      | None ->
          incr fail;
          Printf.printf "FAIL %s — not found in vectors\n" name)
    Type_defs.all;
  Printf.printf "type-registry: %d/%d byte-identical\n" !pass (!pass + !fail);
  if !fail > 0 then exit 1
