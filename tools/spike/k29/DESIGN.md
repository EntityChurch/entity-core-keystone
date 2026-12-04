# K-29-2: carried-request DRAFT 7 on both spike peers (shared design)

Source text: entity-core-protocol dev @ 96de1da, carried-request proposal §3a, §3.1 (DRAFT 7), §6.3 put step 1
(DRAFT 7), §9, §12c, §12d. The spike peers are at DRAFT 4 (F117). Built on branch spike/plain, worktree
/tmp/spike-plain. Go peer: protocol-generator/go/src. Haskell peer: protocol-generator/haskell.

## Responder: the receive boundary, in this order

The boundary is the strict decode of the whole frame plus the envelope parse. Every refusal at or before it
carries NO `request` (and it ends nothing at the caller). It MAY still carry a salvaged request_id; keep that.

1. Frame does not decode -> 400 invalid_request. Decodes but not canonical (any member, any depth, tags,
   key order, non-minimal heads) -> 400 non_canonical_ecf. (unchanged)
2. **Closed wrapper (F121):** the envelope map's keys are exactly {"root"} or {"root","included"}; nothing else.
   If "included" is present it must be a map with >= 1 entry (`included: {}` is refused). Every entity map
   DIRECTLY in the envelope (the root, and each `included` value) has exactly the keys {"type","data","content_hash"}.
   Any violation -> 400 invalid_request. This is a key count/name check on map heads; do NOT apply it to entity
   or envelope values that sit inside `data` (those stay open).
   `included` present but not a map -> 400 invalid_request. A non-bytes `included` key -> 400 invalid_request.
3. **The root is a core/entity (put step 1):** `type` a NON-EMPTY text string, `data` present, `content_hash`
   present and a byte string. Else 400 invalid_request (F119: no content_hash is invalid_request, never run).
4. **content_hash format, for the root and each included entity (the DRAFT 7 width rule):**
   a. does not decode as a system/hash (empty bytes, truncated varint, or format prefix with an EMPTY digest,
      e.g. the format byte alone) -> 400 invalid_request;
   b. a format code this peer does not run (anything but 0x00, reserved or unallocated) ->
      400 unsupported_content_hash_format, WHATEVER THE LENGTH (0x02 with 33 bytes is unsupported, not
      invalid_request);
   c. a code we run (0x00) whose total length is wrong -> 400 invalid_request.
   The same rule applies to each `included` map KEY (a key under an unsupported format ->
   unsupported_content_hash_format; a malformed key -> invalid_request).
5. Root's content_hash != recomputed hash -> 400 hash_mismatch. An included key that does not bind to the
   entity under it (or the entity's own content_hash does not bind) -> 400 hash_mismatch.

Only an envelope that passes 1-5 is NAMED. After the boundary, every response (success or refusal: an EXECUTE whose
fields do not type, e.g. integer `operation`; a third root type; 503 session_closing; 401; 403; 404; 500 ...)
carries `request` = the envelope's name.

## The name (DRAFT 6/7 §3a)

    name = 0x00 || SHA-256( ECF( [ root.content_hash, k_1, ..., k_n ] ) )

an ECF definite-length array of byte strings: the root's content_hash bytes (as carried, which step 5 proved
equal to the recomputed hash), then every `included` key, sorted in ECF §1.3 order (by ENCODED key length
first, then bytewise on the encoded bytes). With no included entries the array has one element.
One function, used by both the caller and the responder.

Known-answer vector (go -16-a §4, reproduced independently by /tmp/k29/name_vector.py):
  root     {type "test/request-name", data a1616e01}
  included {type "test/a", data a1616e02}, {type "test/b", data a1616e03}
  preimage (106 B) 83582100b573043411fc6130c34e369cae222202acb705e55a6ece4dac5ede2befc6caf9
                   582100223f069cbbea516891fe5e87bbf16e4d7a579dffbc02f3339cfda371e224972e
                   58210084f9038104a97b80e10a600e6d4fb2c25182aa0f3f1800b5ae67a860f1345e38
  name     0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d
Each peer pins this vector in a unit test computed by ITS OWN codec, and a second test for length-first order
(a 49-byte 0x01 key vs a 33-byte 0x00 key: the 33-byte one sorts first).

## Caller

- Register each outbound call under the NAME of the envelope it writes (not the root hash).
- Accept a response only if: it is signed by the session's peer, AND it carries `request` equal to the name of an
  outstanding call (routed by request_id, then checked by name), AND its wrapper is closed (step 2 above; a
  response whose wrapper is open never reaches routing).
- **Delete the DRAFT 4 id-only match.** A response with no `request` (signed or not, refusal or not) is
  discarded and counted; the call stays outstanding to its deadline.
- Everything the host's `-check` mode / bench / main.go compares against `env.Root.Hash` as "the request" must
  compare against the envelope's name instead.

## Delete

- The DRAFT 4 / F117 predicate that names a refused root by its recomputed hash (Go: refusedRootHash; Haskell:
  its equivalent). Every pre-boundary refusal names nothing.

## Tests each peer owes (unit, with plants that were EXECUTED, not described)

- the KAT vector and the length-first order test;
- F121 shapes: (1) extra key in envelope map, (2) extra key in root entity map, (3) extra key in one included
  entity map, (4) `included: {}` -> each 400 invalid_request with NO `request`; plant: dropping the wrapper
  check makes (1)-(3) named as R (red);
- width row: 0x02 at 33 bytes -> unsupported_content_hash_format, no request; format byte alone -> invalid_request,
  no request; 0x02 at 65 bytes -> unsupported, no request; 0x00 at 32 bytes -> invalid_request;
- F119: root with no content_hash -> 400 invalid_request, no request, never executed;
- a root failing its hash / mis-keyed entry / non-canonical -> no request;
- integer `operation` root (passes the boundary) -> refusal named with the envelope's name;
- caller: a signed refusal with no `request` is discarded (the old id-only arm is gone); a signed response naming
  the ROOT hash is discarded (plant: match on root hash -> red); a response with an extra wrapper key is discarded;
- the broken copy: a copy of R with the author's signature altered gets a 401 named as the COPY's envelope,
  which differs from R's name.

Do not commit; the coordinator commits. Report: files touched, unit totals (passed/failed/skipped), each plant
and that it went red, and anything in the text you had to read a particular way.
