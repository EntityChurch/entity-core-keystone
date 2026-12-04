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

(* ONE DECLARED DIVERGENCE FROM THE SHARED CORPUS (2026-10-11, M1 to proposal revision 12).
   system/capability/revocation carries the optional `expires_at` revision 12 S-7 keeps
   (the earliest expires_at on the target's chain when that chain resolves here). The
   digest below is THIS PEER'S RENDER of the rev-12 shape, NOT a shared corpus vector:
   computed OUTSIDE this codec -- the corpus's own data bytes for the type with the one
   `expires_at` entry ({optional: true, type_ref: "primitive/uint"}) inserted in
   canonical key order (token, reason, expires_at, revoked_at) and hashed as
   {data, type: "system/type"} by hand in Python, which reproduces the corpus digest
   959ece55... for the unmodified bytes first. It is a pin, not a skip: the row still
   fails if the rendering moves. Delete this entry when the shared vectors carry it.
   system/capability/multi-granter is NOT overridden: it is back to the landed 0.8.3.25
   shape and pins the corpus digest 3b9cd006790e7ed5d8188c4382855e7e02712c7354afcc7da84f1a90c8304079. *)
let overrides = [ ("system/capability/revocation", "7eabc4850332617303e3bf0bd2bc53d2b0d58474502d40465c571b14d357cf5b") ]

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
