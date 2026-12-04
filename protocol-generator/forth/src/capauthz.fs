\ entity-core-protocol-forth — L3 capability chain verification (§5.2 / §5.5 / §PR-8),
\ the AUTHZ interior beyond the S3 depth/grantee primitives (capability.fs). Ported from the
\ Rexx cohort peer's Cap_VerifyChain / Cap_CheckPermission / _verify_multisig_root, the
\ already-converged §5.5 logic. The S3 capability.fs supplies the trichotomy scaffold + the
\ §4.10(b) depth pre-check; THIS file adds the full chain walk (root single-sig + multisig
\ M3/M4/M6), per-link signature + attenuation + grantee/expiry, permission scope matching, and
\ the §5.2 verdict the dispatcher maps to a status.
\
\ Peer-local string work uses the SCRATCH stack (independent of the value arena) so a canon
\ path never contaminates the response being built. Patterns/paths are (addr,len) spans.

\ ── small string predicates over (addr,len) spans ──
\ str-starts ( a u p pu -- flag )  does span (a,u) start with prefix (p,pu)?
: str-starts { a u p pu -- flag }
  u pu < if false exit then  a pu p pu compare 0= ;   \ compare the first pu bytes of a with p
\ str-ends ( a u p pu -- flag )  does span (a,u) end with suffix (p,pu)?
: str-ends { a u p pu -- flag }
  u pu < if false exit then  a u pu - +  pu  p pu compare 0= ;  \ last pu bytes of a vs p
\ span-eq ( a u b bu -- flag )  byte-equal? Null-safe: a 0 address (an unresolved span) is never
\ equal to a real span (guards `compare` against dereferencing a NULL addr).
: span-eq { a u b bu -- flag }
  a 0= b 0= or if false exit then
  a u b bu compare 0= ;
\ index-of-slash-from ( a u start -- idx | -1 )  first '/' at or after start (0-based), or -1.
: slash-from { a u start -- idx }
  u start ?do  a i + c@ [char] / = if i unloop exit then  loop  -1 ;

\ ── §5.4 canonicalization, TOTAL (0.8.2.20): a bare (non-absolute) path is peer-rooted
\ "/<local>/<path>"; the three reserved prefixes have no canonical form and answer the
\ SENTINEL. We render the canonical form into the scratch stack and return its span.
\
\ IT USED TO THROW, AND THE THROW BECAME A 500. A grant whose resources exclude is "../nope"
\ made the whole request an internal_error rather than the 403 §5.2 pins — measured on the
\ wire 2026-09-15 — and a throw out of a MATCHER is a control-flow answer to a question that
\ has a value answer. MATCHING NOTHING IS THE RIGHT ANSWER IN AN INCLUDE AND THE OPPOSITE OF
\ IT IN AN EXCLUDE, which is why the sentinel exists: it lets the exclude-reading call sites
\ tell the two positions apart while the matcher stays uniform over its operands.
\
\ /never-match is unreachable as a real canonical path BY CONSTRUCTION: its first segment
\ would have to be a peer_id, and seg-is-peerid? wants >=46 Base58 characters while '-' is
\ not in the Base58 alphabet at all.
\
\ The two throw codes are RETIRED rather than deleted: nothing raises them now, and a reader
\ who greps for them should find why.
-25400 constant E-RESERVED-RELATIVE    \ retired 2026-09-15 — canon is total
-25401 constant E-AMBIGUOUS-WILDCARD   \ retired 2026-09-15 — canon is total
\ canon ( local-a local-u path-a path-u -- ca cu )  canonicalized span in scratch.
: canon { la lu pa pu -- ca cu }
  pa pu s" ./"  str-starts if s" /never-match" exit then
  pa pu s" ../" str-starts if s" /never-match" exit then
  pa pu s" */"  str-starts if s" /never-match" exit then
  pa pu s" /"   str-starts if pa pu exit then          \ already absolute
  \ build "/" + local + "/" + path into scratch
  1 lu + 1 + pu + sc-alloc { dst }
  [char] / dst c!
  la  dst 1 +  lu move
  [char] /  dst 1 + lu +  c!
  pa  dst 1 + lu + 1 +  pu move
  dst  1 lu + 1 + pu + ;

\ ── §5.4 pattern matching (recursive /*/ + /* suffix) ──
\ matches-pattern ( path-a path-u pat-a pat-u -- flag )
: matches-pattern { pa pu qa qu -- flag }
  \ THE SENTINEL NEVER MATCHES, IN EITHER OPERAND (§5.4, 0.8.2.20) — and it is a MATCHER RULE
  \ asked FIRST, not a property the value happens to have: the very next line answers TRUE for
  \ a bare "*", so safety must not rest on "/never-match" merely looking unmatchable.
  pa pu s" /never-match" span-eq if false exit then
  qa qu s" /never-match" span-eq if false exit then
  qu 1 = qa c@ [char] * = and if true exit then      \ pattern "*" matches all
  \ pattern begins "/*/" : strip a "/<seg>" from path, recurse on the remainder.
  qa qu s" /*/" str-starts if
    pu 0= if false exit then
    pa pu 1 slash-from dup 0< if drop false exit then { i }   \ next '/' at/after index 1
    pa i 1+ +  pu i 1+ -  qa 3 +  qu 3 -  recurse exit
  then
  \ pattern ends "/*" : path must start with pattern-minus-the-'*'.
  qu 2 >= qa qu s" /*" str-ends and if
    pa pu  qa qu 1-  str-starts exit
  then
  pa pu qa qu span-eq ;

\ ── §5.2 id-scope literal match (0.8.1, F40) — `operations` and `peers`. Literal compare
\ with exactly two wildcard forms: bare "*" and a trailing slash-star segment-prefix. None
\ of the §5.4 path transforms apply — no leading-slash universal reading, no interior
\ peer-wildcard, no peer-relative qualification — so a pattern carrying path syntax is
\ matched as a literal string: a non-match, never a fault.
\ matches-id-pattern ( val-a val-u pat-a pat-u -- flag )
: matches-id-pattern { va vu pa pu -- flag }
  pu 1 = pa c@ [char] * = and if true exit then       \ bare "*" matches any value
  pu 2 >= pa pu s" /*" str-ends and if
    va vu  pa pu 1-  str-starts exit                   \ keep the "/", drop the "*"
  then
  va vu pa pu span-eq ;

\ §5.2 scope kind (0.8.1, F40) — REQUIRED at every matches-scope call site, no default, so
\ a new call site cannot silently inherit the wrong matcher (the F40 defect, re-introduced).
0 constant SCOPE-PATH
1 constant SCOPE-ID

\ ── scope reads (a system/capability/*-scope map {include:[...], exclude:[...]}) ──
\ We read the include/exclude arrays straight off the grant's scope TV (no pre-parse).
\ scope-array ( scope-mtv key-a key-u -- atv | 0 )  the include/exclude array TV, or 0.
: scope-array { m ka ku -- atv }
  m 0= if 0 exit then
  m c@ [char] m <> if 0 exit then
  m ka ku tv-map-get ;

\ covered-by-array ( frame-a frame-u val-a val-u atv -- flag )  is canonicalized `val`
\ (already canonicalized against the CALLER frame) matched by any pattern in the array TV,
\ each pattern canonicalized against `frame`? (atv 0 -> no patterns -> false.) PATH-scope only.
: covered-by-array { fa fu va vu atv -- flag }
  atv 0= if false exit then
  atv c@ [char] a <> if false exit then
  atv tv-count { n }
  n 0 ?do
    atv i tv-array-elem dup c@ [char] t = if
      tv-payload { pa pu }                            \ pattern text
      sc-mark { mk }
      fa fu pa pu canon { ca cu }                     \ canonicalize the pattern vs frame
      va vu  ca cu  matches-pattern
      mk sc-free
      if true unloop exit then
    else drop then
  loop  false ;

\ covered-by-id-array ( val-a val-u atv -- flag )  is the RAW (uncanonicalized) `val` matched
\ literally by any pattern in the array TV? (§5.2 id-scope, 0.8.1 F40 — no frame, no canon.)
: covered-by-id-array { va vu atv -- flag }
  atv 0= if false exit then
  atv c@ [char] a <> if false exit then
  atv tv-count { n }
  n 0 ?do
    atv i tv-array-elem dup c@ [char] t = if
      tv-payload { pa pu }                            \ pattern text (literal, no canon)
      va vu pa pu matches-id-pattern
      if true unloop exit then
    else drop then
  loop  false ;

\ excl-unmatchable? ( frame-a frame-u atv -- flag )  does any pattern in the exclude array
\ canonicalize to the §5.4 sentinel?
\
\ AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (0.8.2.21). The sentinel is fail-CLOSED in an
\ include (covers nothing -> the grant grants nothing) and fail-OPEN in an exclude (carves out
\ nothing), so the reading is chosen where the POSITION is known — here — and matches-pattern
\ stays uniform over its operands.
\
\ ASKED ONLY ON SCOPE-PATH (0.8.2.24, N2/N3): the sentinel is a §5.4 PATH-canonicalization
\ artifact with no meaning on an id-scope dimension, whose patterns are literal identifiers
\ §5.2's own id-scope arm forbids putting through the §5.4 transforms. Asked of `operations`,
\ an exclude of star-slash-apply — an ordinary namespaced operation name, a literal matching
\ nothing under the id-scope grammar — canonicalizes to the sentinel and would deny EVERY
\ operation.
: excl-unmatchable? { fa fu atv -- flag }
  atv 0= if false exit then
  atv c@ [char] a <> if false exit then
  atv tv-count { n }
  n 0 ?do
    atv i tv-array-elem dup c@ [char] t = if
      tv-payload { pa pu }
      sc-mark { mk }
      fa fu pa pu canon s" /never-match" span-eq
      mk sc-free
      if true unloop exit then
    else drop then
  loop  false ;

\ matches-scope ( frame-a frame-u val-a val-u scope-mtv kind -- flag )  §5.2, typed (0.8.1
\ F40): kind == SCOPE-ID (operations, peers) compares literally, no canonicalization; kind ==
\ SCOPE-PATH (handlers, resources) is the original §5.4 covered-by-include-AND-NOT-exclude,
\ plus 0.8.2.21's sentinel rule. `kind` has no default — every caller names its dimension.
: matches-scope { fa fu va vu s kind -- flag }
  kind SCOPE-ID = if
    va vu s s" include" scope-array covered-by-id-array 0= if false exit then
    va vu s s" exclude" scope-array covered-by-id-array 0= exit
  then
  fa fu s s" exclude" scope-array excl-unmatchable? if false exit then
  sc-mark { mk }
  fa fu va vu canon { ca cu }                         \ canonicalize the value
  fa fu  ca cu  s s" include" scope-array covered-by-array 0= if mk sc-free false exit then
  fa fu  ca cu  s s" exclude" scope-array covered-by-array                    \ excluded?
  mk sc-free  0= ;                                     \ ALLOW iff NOT excluded

\ ── §PR-8 granter-peer resolution (frames a cap's resource patterns) ──
\ resolve-peer-of-hash ( arr lens nvar h-a h-u -- pid-a pid-u | 0 0 )  peer_id of the peer
\ entity at content-hash h (from included, else store), via its public_key. 0 0 if absent.
: resolve-peer-of-hash { arr lens nvar ha hu -- pa pu }
  hu 0= if 0 0 exit then
  arr lens nvar ha hu inc-get dup 0= if
    drop ha hu store-get-by-hash dup 0= if drop 0 0 exit then
  then { pe }
  pe s" public_key" ent-field dup 0= if drop 0 0 exit then tv-payload { pka pku }
  pku 32 <> if 0 0 exit then
  pka pku id-peerid-of-pub ;

\ cap-granter-tv ( cap -- gtv | 0 )  the raw `granter` value TV (a 'b' single-sig hash or an
\ 'm' multi-granter map), or 0 if absent.
: cap-granter-tv ( cap -- gtv )  s" granter" ent-field ;
\ cap-is-multisig ( cap -- flag )  granter present AND a map ('m').
: cap-is-multisig ( cap -- flag )  cap-granter-tv dup 0= if drop false exit then c@ [char] m = ;

\ granter-peer-of-cap ( arr lens nvar local-a local-u cap -- pid-a pid-u )  the frame peer for
\ a link: the cap's single-sig granter peer_id; a rootless (no-granter) cap frames as `local`;
\ a multisig granter frames as `local` (root-at-local); an unresolvable granter frames as 0 0.
: granter-peer-of-cap { arr lens nvar la lu cap -- pa pu }
  cap cap-granter-tv dup 0= if drop la lu exit then { gtv }   \ no granter -> local frame
  gtv c@ [char] b <> if la lu exit then                       \ multisig granter (map) -> local
  arr lens nvar gtv tv-payload resolve-peer-of-hash ;

\ ── wall clock (ms) for §5.6 validity windows ──
: now-ms ( -- ms )  utime d>s  1000 / ;   \ microseconds (fits one 64-bit cell) -> ms

\ ── the chain: collect parent pointers into a scratch array of cap addrs (root last) ──
64 constant CHAIN-CAP
create chain-arr  CHAIN-CAP cells allot
variable chain-n
\ collect-chain ( cap arr lens nvar -- ok? )  fill chain-arr[0..chain-n) = [cap..root]. false if
\ a parent is unreachable or depth exceeds MAX (structural). No signature work here.
: collect-chain { cap arr lens nvar -- ok }
  0 chain-n !  cap { cur }  0 { depth }
  begin
    depth MAX-CHAIN-DEPTH > if false exit then
    cur chain-arr chain-n @ cells + !  chain-n @ 1+ chain-n !
    cur cap-parent dup 0= if 2drop true exit then       \ no parent -> root reached
    { pu } { pa }  arr lens nvar pa pu inc-get dup 0= if drop false exit then
    to cur  depth 1+ to depth
  again ;
: chain-root ( -- cap )  chain-arr chain-n @ 1- cells + @ ;

\ ── §5.5 M4 quorum count for a multisig root ──
\ multisig-quorum-ok ( root arr lens nvar local-a local-u -- flag )  M3 structure + M6
\ local∈signers + M4 threshold distinct valid signatures. (Ported from _verify_multisig_root.)
: signer-hash-at ( gmap idx -- h-a h-u | 0 0 )  \ the idx-th signer hash from {signers:[b..]}
  { gmap idx }
  gmap s" signers" tv-map-get dup 0= if drop 0 0 exit then { arr }
  arr c@ [char] a <> if 0 0 exit then
  idx arr tv-count >= if 0 0 exit then
  arr idx tv-array-elem dup c@ [char] b <> if drop 0 0 exit then tv-payload ;
: multisig-signers-count ( gmap -- n )
  s" signers" tv-map-get dup 0= if drop 0 exit then
  dup c@ [char] a <> if drop 0 exit then tv-count ;
: multisig-threshold ( gmap -- k )
  s" threshold" tv-map-get dup 0= if drop 0 exit then
  dup c@ [char] i <> if drop 0 exit then tv-int-value ;
\ signer-local-at? ( gmap arr lens nvar local-a local-u idx -- flag )  is signer[idx]'s peer_id
\ == local?  Extracted so the loop body carries no locals (gforth locals-in-loop hazard).
: signer-local-at? { gmap arr lens nvar la lu idx -- flag }
  gmap idx signer-hash-at { ha hu }
  hu 0= if false exit then
  arr lens nvar ha hu resolve-peer-of-hash la lu span-eq ;
\ signer-is-local ( gmap arr lens nvar local-a local-u -- flag )  M6: some signer's peer_id==local.
: signer-is-local { gmap arr lens nvar la lu -- flag }
  gmap multisig-signers-count 0 ?do
    gmap arr lens nvar la lu i signer-local-at? if true unloop exit then
  loop  false ;
\ dup-of? ( gmap idx -- flag )  is signer[idx] equal to any LATER signer? (per-call locals)
: dup-of? { gmap idx -- flag }
  gmap idx signer-hash-at { ia iu }
  gmap multisig-signers-count idx 1+ ?do
    gmap i signer-hash-at ia iu span-eq if true unloop exit then
  loop  false ;
\ dup-signers? ( gmap -- flag )  M3: any two signer hashes equal.
: dup-signers? { gmap -- flag }
  gmap multisig-signers-count 0 ?do
    gmap i dup-of? if true unloop exit then
  loop  false ;
\ count-valid-sigs ( root gmap arr lens nvar -- count )  distinct signers with a valid sig over
\ root's content_hash (each signer counted once). §5.5 M4.
create seen-arr  CHAIN-CAP cells allot   create seen-len CHAIN-CAP cells allot
variable seen-n
: seen-has? { ha hu -- flag }
  seen-n @ 0 ?do  seen-arr i cells + @  seen-len i cells + @  ha hu span-eq if true unloop exit then  loop  false ;
: seen-add { ha hu -- }  ha seen-arr seen-n @ cells + !  hu seen-len seen-n @ cells + !  seen-n @ 1+ seen-n ! ;
\ sig-for-signer ( tha thu sgn-a sgn-u pk-a pk-u arr lens nvar -- flag )  is there a
\ system/signature in `included` whose target==th, signer==sgn, valid under public key pk?
\ (cap-find-signature returns only the FIRST sig on a target; a multisig root carries several,
\ so we scan the full set here matching on signer.)
\ ent-bytes-eq? ( e key-a key-u cmp-a cmp-u -- flag )  is entity e's byte-field `key` == cmp?
: ent-bytes-eq? { e ka ku ca cu -- flag }
  e ka ku ent-field dup 0= if drop false exit then
  dup c@ [char] b <> if drop false exit then
  tv-payload ca cu compare 0= ;
\ is-sig-by? ( e tha thu sgna sgnu pka pku -- flag )  is included-entity e a system/signature on
\ target th, signed by sgn, valid under pk? (per-call locals — no loop-body locals.)
: is-sig-by? { e tha thu sgna sgnu pka pku -- flag }
  e ent-type s" system/signature" compare 0<> if false exit then
  e s" target" tha thu ent-bytes-eq? 0= if false exit then    \ target == th
  e s" signer" sgna sgnu ent-bytes-eq? 0= if false exit then   \ signer == sgn
  e pka pku id-verify-sig ;
\ sig-for-signer ( tha thu sgn-a sgn-u pk-a pk-u arr lens nvar -- flag )  any valid signature in
\ `included` on target th by signer sgn under pk?
: sig-for-signer { tha thu sgna sgnu pka pku arr lens nvar -- flag }
  nvar @ 0 ?do
    arr i cells + @  tha thu sgna sgnu pka pku is-sig-by? if true unloop exit then
  loop  false ;
\ count-sig-at ( root gmap arr lens nvar rha rhu idx -- 1|0 )  1 iff signer[idx] is a distinct
\ (not-yet-seen) signer with a valid signature on root; records it in the seen set. Per-call.
: count-sig-at { gmap arr lens nvar rha rhu idx -- n }
  gmap idx signer-hash-at { sa su }
  su 0= if 0 exit then
  sa su seen-has? if 0 exit then
  arr lens nvar sa su inc-get { speer }
  speer 0= if 0 exit then
  speer s" public_key" ent-field dup 0= if drop 0 exit then tv-payload { pka pku }
  rha rhu sa su pka pku arr lens nvar sig-for-signer 0= if 0 exit then
  sa su seen-add  1 ;
: count-valid-sigs { root gmap arr lens nvar -- count }
  0 seen-n !  root ent-hash { rha rhu }
  0                                                     \ accumulator
  gmap multisig-signers-count 0 ?do
    gmap arr lens nvar rha rhu i count-sig-at +
  loop ;

\ verify-multisig-root ( root arr lens nvar local-a local-u -- flag )  §3.6 M3 + §5.5 M4/M6.
: verify-multisig-root { root arr lens nvar la lu -- flag }
  root cap-granter-tv dup 0= if drop false exit then { gmap }
  gmap c@ [char] m <> if false exit then
  root cap-parent nip 0<> if false exit then           \ M3: multisig cap MUST be root (no parent)
  gmap multisig-signers-count { n }
  n 2 < if false exit then                              \ M3: N >= 2
  gmap multisig-threshold { k }
  k 2 < if false exit then  k n > if false exit then    \ M3: K in [2, N]
  gmap dup-signers? if false exit then                  \ M3: distinct signers
  gmap arr lens nvar la lu signer-is-local 0= if false exit then   \ M6: local in signers
  \ §5.6 validity: reject if now < not_before, or now > expires_at (i.e. expires_at < now).
  root s" not_before" ent-uint if now-ms > if false exit then else drop then       \ not_before > now
  root s" expires_at" ent-uint if now-ms < if false exit then else drop then       \ expires_at < now
  \ grantee resolvable
  root cap-grantee dup 0= if 2drop false exit then { ga gu }
  arr lens nvar ga gu inc-get 0= if false exit then
  \ M4: >= K distinct valid signatures
  root gmap arr lens nvar count-valid-sigs k >= ;

\ (§5.5 root-at-local used to live here as `verify-single-root`. It is now the local-frame case
\ of verify-root-ok below, which the PD-2 work made a parameter of the expected root granter —
\ and the word is gone rather than kept as a wrapper, because a second copy of root trust is a
\ second copy that drifts, and this is the exact check §1.4 warns can be made to "look
\ implemented and deny everything".)

\ ── per-link attenuation (§5.5): a child's grants MUST be a subset of the parent's. We take
\ the pragmatic subset check the cohort converged on: each child grant's include patterns are
\ covered by some parent grant, framed by the respective granter peers. (Full caveat/exclude
\ subset is folded in via matches-scope semantics.) ──
\ grant-scope ( grant-mtv key-a key-u -- scope-mtv | 0 )  a grant's handlers/resources/operations map.
: grant-scope { g ka ku -- s }  g 0= if 0 exit then g c@ [char] m <> if 0 exit then g ka ku tv-map-get ;
\ token-grants ( cap -- arr-tv | 0 )  the {grants:[...]} array TV.
: token-grants ( cap -- atv )  s" grants" ent-field dup 0= if exit then dup c@ [char] a <> if drop 0 then ;

\ scope-subset ( child-frame-a child-frame-u parent-frame-a parent-frame-u child-scope parent-scope -- flag )
\ every child include pattern is covered by the parent include set.
: scope-subset { cfa cfu pfa pfu cs ps -- flag }
  cs s" include" scope-array { cinc }
  cinc 0= if true exit then                             \ no child includes -> vacuously subset
  cinc c@ [char] a <> if true exit then
  cinc tv-count { n }
  n 0 ?do
    cinc i tv-array-elem dup c@ [char] t = if
      tv-payload { pa pu }                              \ child include pattern
      sc-mark { mk }
      cfa cfu pa pu canon { ca cu }                     \ canonicalize vs child frame
      pfa pfu  ca cu  ps s" include" scope-array covered-by-array   \ covered by parent includes?
      mk sc-free
      0= if false unloop exit then
    else drop then
  loop  true ;

\ grant-subset ( local-a local-u child-frame-a child-frame-u parent-frame-a parent-frame-u child-grant parent-grant -- flag )
: grant-subset { la lu cfa cfu pfa pfu cg pg -- flag }
  la lu la lu  cg s" handlers"   grant-scope pg s" handlers"   grant-scope scope-subset 0= if false exit then
  la lu la lu  cg s" operations" grant-scope pg s" operations" grant-scope scope-subset 0= if false exit then
  cfa cfu pfa pfu  cg s" resources" grant-scope pg s" resources" grant-scope scope-subset ;

\ cg-covered-by-some? ( la lu cfa cfu pfa pfu cg pga -- flag )  is child grant cg a subset of
\ SOME grant in the parent's grants array pga?  (Extracted so the outer attenuation loop carries
\ no loop-body locals — the gforth locals-in-loop hazard.)
: cg-covered-by-some? { la lu cfa cfu pfa pfu cg pga -- flag }
  pga tv-count 0 ?do
    la lu cfa cfu pfa pfu cg  pga i tv-array-elem  grant-subset if true unloop exit then
  loop  false ;
\ is-attenuated ( arr lens nvar local-a local-u child parent -- flag )  every child grant is a
\ subset of some parent grant; child expiry <= parent expiry (if parent bounded).
: is-attenuated { arr lens nvar la lu child parent -- flag }
  arr lens nvar la lu child granter-peer-of-cap { cfa cfu }
  arr lens nvar la lu parent granter-peer-of-cap { pfa pfu }
  cfu 0= if false exit then  pfu 0= if false exit then
  child token-grants { cga }
  cga 0= if true exit then
  parent token-grants { pga }
  pga 0= if false exit then
  cga tv-count 0 ?do
    la lu cfa cfu pfa pfu  cga i tv-array-elem  pga  cg-covered-by-some? 0= if false unloop exit then
  loop
  \ expiry attenuation
  parent s" expires_at" ent-uint if { pe }
    child s" expires_at" ent-uint 0= if drop false exit then pe > if false exit then
  else drop then
  true ;

\ ── per-link checks (split out to stay under gforth's per-word locals cap) ──
\ link-sig-ok ( cur arr lens nvar -- flag )  §5.5: cur's single-sig granter signed cur's hash.
: link-sig-ok { cur arr lens nvar -- flag }
  cur cap-granter-tv dup 0= if drop false exit then { gtv }
  gtv c@ [char] b <> if false exit then  gtv tv-payload { gha ghu }
  cur ent-hash arr lens nvar cap-find-signature dup 0= if drop false exit then { sig }
  sig s" signer" ent-field dup 0= if drop false exit then tv-payload gha ghu compare 0<> if false exit then
  arr lens nvar gha ghu inc-get dup 0= if drop false exit then { granter }
  granter s" public_key" ent-field dup 0= if drop false exit then tv-payload { gpku } { gpka }
  sig gpka gpku id-verify-sig ;
\ temporal-representable? ( eaddr -- flag )  §6.2 CAP-6a: true iff every temporal field on
\ a RECEIVED token is either absent (legal) or representable as a uint64.
\
\ This is the reader-side half of CAP-6 and it is where a peer fails OPEN. `ent-uint`
\ answers ( 0 false ) for an ABSENT field, and for a PRESENT one it hands back
\ `tv-int-value` -- which applies the TV's SIGN byte and therefore returns a NEGATIVE cell
\ quite happily. So the range tests below did not skip; they RAN and answered wrong: for a
\ negative not_before, `not_before > now` is false and the capability passed. §6.2 CAP-6a:
\ such a token "is malformed. A verifier MUST refuse it and MUST NOT treat the
\ unrepresentable field as absent." An absent field stays legal and is NOT rejected here.
\
\ The check reads the TV directly rather than through ent-uint, because the sign byte is
\ exactly the bit ent-uint discards. A >2^64 magnitude cannot reach here at all: the TV int
\ carries an 8-byte argument, and a bignum arrives as a major-type-6 tag, rejected at decode.
: temporal-field-ok? { eaddr kaddr ku -- flag }
  eaddr kaddr ku ent-field dup 0= if drop true exit then   \ absent is legal
  dup c@ [char] i <> if drop false exit then               \ present but not an int
  1+ c@ 0= ;                                                \ sign byte 0 => non-negative
: temporal-representable? { eaddr -- flag }
  eaddr s" expires_at" temporal-field-ok? 0= if false exit then
  eaddr s" not_before" temporal-field-ok? 0= if false exit then
  eaddr s" created_at" temporal-field-ok? 0= if false exit then
  true ;

\ link-validity-ok ( cur -- flag )  §5.6 not_before/expires_at window.
: link-validity-ok { cur -- flag }
  \ CAP-6a FIRST: the two range tests below cannot tell absent from unrepresentable, so on
  \ their own they skip the check and honor the token (fail-open).
  cur temporal-representable? 0= if false exit then
  cur s" not_before" ent-uint if now-ms > if false exit then else drop then   \ not_before > now -> not yet valid
  cur s" expires_at" ent-uint if now-ms < if false exit then else drop then   \ expires_at < now -> expired
  true ;
\ link-grantee-resolvable ( cur arr lens nvar -- flag )  §5.2/PR-3: grantee present AND resolves
\ to a system/peer entity (a grantee that resolves to a non-peer, or not at all, is UNRESOLVABLE
\ -> the 401 unresolvable_grantee carve-out).
: link-grantee-resolvable { cur arr lens nvar -- flag }
  cur cap-grantee dup 0= if 2drop false exit then { gea geu }
  arr lens nvar gea geu inc-get dup 0= if drop false exit then    \ resolved entity
  ent-type s" system/peer" compare 0= ;                            \ MUST be a system/peer
\ ── §5.7 delegation caveats (a parent grant may bound its children) ──
\ tv-map-uint ( mtv key-a key-u -- u present? )  read an unsigned int field off a raw map TV.
: tv-map-uint { m ka ku -- u present }
  m 0= if 0 false exit then  m c@ [char] m <> if 0 false exit then
  m ka ku tv-map-get dup 0= if drop 0 false exit then
  dup c@ [char] i <> if drop 0 false exit then  tv-int-value true ;
\ tv-map-bool-true? ( mtv key-a key-u -- flag )  is the boolean field present AND true?
: tv-map-bool-true? { m ka ku -- flag }
  m 0= if false exit then  m c@ [char] m <> if false exit then
  m ka ku tv-map-get dup 0= if drop false exit then  c@ [char] T = ;
\ caveats-ok? ( parent child depth -- flag )  §5.7: honor parent.delegation_caveats bounding the
\ child link. no_delegation -> deny; max_delegation_depth -> depth < mdd; max_delegation_ttl ->
\ (child.expires_at - child.created_at) <= ttl (a child with no expiry fails a ttl cap).
: caveats-ok? { parent child depth -- flag }
  parent s" delegation_caveats" ent-field { cav }
  cav 0= if true exit then  cav c@ [char] m <> if true exit then
  cav s" no_delegation" tv-map-bool-true? if false exit then
  cav s" max_delegation_depth" tv-map-uint if depth swap >= if false exit then else drop then
  cav s" max_delegation_ttl" tv-map-uint if { maxttl }
    child s" expires_at" ent-uint 0= if drop false exit then { cex }
    child s" created_at" ent-uint 0= if drop 0 then { ccr }
    cex ccr - maxttl > if false exit then
  else drop then
  true ;

\ link-parent-ok ( cur parent idx arr lens nvar local-a local-u -- flag )  parent.grantee==child.
\ granter AND child attenuates parent AND the parent's §5.7 delegation caveats permit the link.
: link-parent-ok { cur parent idx arr lens nvar la lu -- flag }
  parent cap-grantee { pga pgu }
  cur cap-granter-tv dup 0= if drop false exit then { cgtv }
  cgtv c@ [char] b <> if false exit then  cgtv tv-payload { cga cgu }
  pgu 0= if false exit then
  pga pgu cga cgu span-eq 0= if false exit then          \ parent.grantee == child.granter (null-safe)
  arr lens nvar la lu cur parent is-attenuated 0= if false exit then
  parent cur idx caveats-ok? ;

\ verify-link ( idx cur arr lens nvar local-a local-u -- verdict )  one chain link's verdict
\ (ALLOW to continue). idx is the chain position; the last position is the root.
: verify-link { idx cur arr lens nvar la lu -- verdict }
  cur cap-is-multisig if
    idx chain-n @ 1- <> if VERDICT-AUTHZ exit then       \ multisig only at the root
  else
    cur arr lens nvar link-sig-ok 0= if VERDICT-AUTHZ exit then
  then
  cur arr lens nvar link-grantee-resolvable 0= if VERDICT-UNRES exit then
  cur link-validity-ok 0= if VERDICT-AUTHZ exit then
  idx chain-n @ 1- < if
    cur  chain-arr idx 1+ cells + @  idx arr lens nvar la lu link-parent-ok 0= if VERDICT-AUTHZ exit then
  then
  VERDICT-ALLOW ;

\ ── §5.5 full chain verification -> VERDICT-ALLOW / VERDICT-AUTHZ / VERDICT-UNRES ──
\
\ THE EXPECTED ROOT GRANTER IS A PARAMETER, NOT THE LOCAL PEER (§1.4 [MUST], 0.8.2.18).
\ §1.4's PD-2 presented arm evaluates a credential "end to end in the granter's — the
\ target's — frame", and §5.5's root-trust rule (`the single-sig root's granter must be the
\ local peer`) rejects every target-minted root outright. So the frame peer is split from
\ the verifying peer and PARAMETERIZED — never forked, because a second copy of a chain walk
\ is a second copy that drifts. Everything else (per-link signatures, grantee resolution,
\ temporal validity, attenuation, caveats) is unchanged, and `verify-chain` below keeps its
\ old meaning exactly by passing `local` for both, so no existing call site is edited.
\
\ AND THE TELL FOR GETTING IT WRONG, in §1.4's own words: an implementation that passes its
\ own peer id on this path "has an arm that looks implemented and denies everything: it
\ satisfies the refusal case and fails the acceptance case" — which is why the test beside this
\ drives BOTH arms (test/pd2.fs t-quorum: R7's refusal and R8(c)'s acceptance).

\ verify-root-ok ( root arr lens nvar local-a local-u root-a root-u -- flag )  §5.5 root trust
\ in the named frame.
\
\ ⛔ A MULTI-SIGNATURE (K-of-N) ROOT NEVER RELAXES DIMENSION 4 (§1.4 [MUST], 0.8.2.19). When
\ the expected root peer is not the local peer the quorum arm is REFUSED OUTRIGHT and the
\ quorum validation is not run at all. "Minted by the target" means the target SOLELY minted
\ it — a single-signature root whose `granter` resolves to the target. A K-of-N root is a
\ GROUP's authority: its co-signers authorized it too, so it is not the target's sole
\ decision, and treating a constituent as the granter would let any one signer's target
\ confer the whole group's grant.
\
\ THIS IS A COMPOSITION BUG, NOT A CODING ERROR, and it is why the guard lives here rather
\ than inside verify-multisig-root. §5.5's multisig branch accepts a root when the FRAME peer
\ is among the signers AND has signed — correct for its original purpose, a peer verifying
\ its OWN group root in the LOCAL frame. Repurposing that frame parameter re-scopes every
\ check that reads it, and those readers are listed nowhere: a K-of-2 credential merely
\ INCLUDING the target then passed the root check and relaxed Dimension 4.
: verify-root-ok { root arr lens nvar la lu ra ru -- flag }
  root cap-is-multisig if
    ra ru la lu span-eq 0= if false exit then          \ quorum: LOCAL frame only
    root arr lens nvar la lu verify-multisig-root exit
  then
  arr lens nvar la lu root granter-peer-of-cap { pa pu }
  pu 0= if false exit then                             \ unresolvable granter -> no root trust
  pa pu ra ru span-eq ;

\ verify-chain-rooted-at ( cap arr lens nvar local-a local-u root-a root-u -- verdict )
: verify-chain-rooted-at { cap arr lens nvar la lu ra ru -- verdict }
  cap arr lens nvar collect-chain 0= if VERDICT-AUTHZ exit then
  chain-root arr lens nvar la lu ra ru verify-root-ok 0= if VERDICT-AUTHZ exit then
  chain-n @ 0 ?do
    i  chain-arr i cells + @  arr lens nvar la lu  verify-link { v }
    v VERDICT-ALLOW <> if v unloop exit then
  loop
  VERDICT-ALLOW ;

\ verify-chain ( cap arr lens nvar local-a local-u -- verdict )  the root-at-local spelling,
\ byte-for-byte the previous behaviour (Forth has no default arguments; the delegating word
\ IS the default).
: verify-chain { cap arr lens nvar la lu -- verdict }
  cap arr lens nvar la lu la lu verify-chain-rooted-at ;

\ ── §1.4's three spellings of one address -> the PEER-RELATIVE path ──
\
\ peer-relative-of ( uri-a uri-u -- ra ru )  §1.4 admits three spellings of one address —
\ "system/tree", "/<peer>/system/tree" and "entity://<peer>/system/tree". This maps all three
\ onto the peer-relative form: drop the scheme, then drop the first path segment ONLY IF that
\ segment is a peer_id. The answer is a SUB-SPAN of the input (no copy, no scratch), so it
\ stays valid exactly as long as the input does.
\
\ THE STRIP IS CONDITIONAL AND THAT IS THE WHOLE RULE. An unconditional strip turns a
\ peer-relative "system/protocol/connect" into "protocol/connect" and makes every self-minted
\ grant unusable WHILE THE HANDSHAKE STAYS GREEN — the standing defect this peer and
\ smalltalk both carried. What it cost here: the handlers dimension compared "tree" against a
\ grant naming "system/tree", so ANY caller-supplied grant written the way §3.7 and §6.2 write
\ them was denied 403. It stayed invisible because the shipped seed policy and the oracle's own
\ caps grant handlers as "*", which is vacuous over the value: the dimension passed for a
\ reason unrelated to what it compares. §1.4's PD-2 block needs the same form for Dimension 1,
\ because a grant names HANDLERS and a handler pattern never carries a peer segment.
\
\ ⛔ THE DISCRIMINATING INPUT IS AN ABSOLUTE PATH WHOSE FIRST SEGMENT IS NOT A PEER-ID.
\ The obvious test — f("system/protocol/connect") == "system/protocol/connect" — is INERT: it
\ returns at the leading-'/' guard one line above the peer-id test and never reaches the
\ conditional at all. The case that reaches it is f("/system/tree") == "system/tree", and
\ test/pd2.fs t-peer-relative drives both.
\
\ THE SCHEME LOSES EIGHT BYTES, NOT NINE, ON PURPOSE. "entity://X/p" normalizes to "/X/p"
\ (§1.4 / the cohort's normalize_uri): the slash that closes the authority marker becomes the
\ leading slash of the absolute path. Dropping all nine leaves "X/p", which reads as
\ already-peer-relative and silently KEEPS the peer segment — a wrong answer that no probe
\ reports, because a too-loose Dimension 1 match succeeds.
: peer-relative-of { ua uu -- ra ru }
  ua uu s" entity://" str-starts if ua 8 + uu 8 - to uu to ua then   \ -> "/<peer>/<path>"
  ua uu s" /" str-starts 0= if ua uu exit then                       \ already peer-relative
  ua 1+ uu 1- to uu to ua                                            \ past the leading '/'
  ua uu 0 slash-from { i }
  i 0< if
    ua uu seg-is-peerid? if ua uu + 0 exit then    \ "/<peer>" alone -> empty remainder
    ua uu exit                                      \ "/<seg>" , not a peer_id -> keep it
  then
  ua i seg-is-peerid? 0= if ua uu exit then         \ NOT a peer_id: the segment is the path
  ua i 1+ +  uu i 1+ - ;

\ ── §6.8's handler-grant key, tolerant of either pattern spelling ──
\ grant-path-for ( pat-a pat-u -- ga gu )  /<local>/system/capability/grants/<pattern>, with a
\ leading "/<local>/" stripped off `pattern` first if it carries one.
\
\ THE TOLERANCE IS THE POINT. §6.6's tree walk answers an ABSOLUTE pattern because store keys
\ are absolute (resolve-handler probes peer-abs), while the grant path is built from the
\ PEER-RELATIVE one. The two are one segment apart, and concatenating the wrong one yields a
\ DOUBLED peer segment whose lookup misses, fails closed as "no handler grant", and is
\ indistinguishable at the wire from a genuine authority refusal.
\
\ F62 IS THE REASON THIS IS NOT A SECOND KEY SPACE: the string built here is byte-identical to
\ the one handlers.fs writes (`s" system/capability/grants/" <pat> cap-cat peer-abs`) for both
\ the bootstrap own-grant (bind-own-grant) and the wire register op's WRITE 3 (reg-write-grant).
\ Three writers, one reader, one key. test/pd2.fs t-own-grant closes the loop by READING BACK
\ what bootstrap bound, through this word.
create gpf-buf 1024 allot
\ grant-pattern-rel ( pat-a pat-u -- ra ru )  the pattern with a leading "/<local>/" removed.
: grant-pattern-rel { pa pu -- ra ru }
  pa pu s" /" str-starts 0= if pa pu exit then
  id-peerid { la lu }
  pu lu 2 + <= if pa pu exit then
  pa 1+ lu la lu compare 0<> if pa pu exit then       \ first segment is not our peer_id
  pa lu 1+ + c@ [char] / <> if pa pu exit then        \ ... and is not a whole segment
  pa lu 2 + +  pu lu 2 + - ;
: grant-path-for { pa pu -- ga gu }
  pa pu grant-pattern-rel { ra ru }
  0 { c }
  [char] / gpf-buf c! 1 to c
  id-peerid gpf-buf c + swap dup { l } move  c l + to c
  s" /system/capability/grants/" gpf-buf c + swap dup { s2 } move  c s2 + to c
  ra gpf-buf c + ru move  c ru + to c
  gpf-buf c ;

\ ── §5.2 permission scope check (the resolved cap covers op + handler) ──

\ exec-handler-path ( exec -- ha hu )  the §6.6 resolved handler pattern for an inbound EXECUTE
\ — one call into peer-relative-of above, NOT a private copy of the strip. It used to carry its
\ own, which is how this peer shipped the unconditional-strip defect in one file while
\ dispatch.fs's uri->handler-path carried the correct discipline 400 lines away, unable to
\ share a word because Forth resolves names at compile time and that file loads later. One
\ implementation, three readers (this, the PD-2 gate's Dimension 1, and §6.3's cpp-hpat).
: exec-handler-path ( exec -- ha hu )  exec-uri peer-relative-of ;

\ ── §5.2 `peers` grant dimension (0.8.1, peers-grant-dimension-oracle-gap remediation) ──
\ extract-peer ( uri-a uri-u local-a local-u -- peer-a peer-u )  target_peer per spec line
\ 2196: the EXECUTE's own dispatch URI's first path segment IF it's a valid peer_id (§1.4
\ seg-is-peerid?, Base58 >=46 chars), else local_peer_id. Strips a leading "entity://" scheme,
\ then a leading "/", then takes up to the next "/" (or the whole remainder if none) — mirrors
\ the reference `first_segment`/`extract_peer` byte-for-byte (rust/src/peer/capability.rs
\ lines 195-213; python/src/entity_core/peer/capability.py).
2variable ep-span
: extract-peer { ua uu la lu -- pa pu }
  ua uu ep-span 2!
  ep-span 2@ s" entity://" str-starts if ep-span 2@ 9 /string ep-span 2! then
  ep-span 2@ s" /" str-starts if ep-span 2@ 1 /string ep-span 2! then
  ep-span 2@ 0 slash-from { i }
  i 0< if ep-span 2@ else ep-span 2@ drop i then
  2dup seg-is-peerid? if exit then
  2drop la lu ;

\ grant-peers-ok? ( exec local-a local-u grant-mtv -- flag )  §5.2 peers dimension: a genuine
\ MUST-gate, checked exactly like operations/handlers/resources — a grant that fails this check
\ does NOT cover the request. `grant.peers` defaults to {include:[local_peer_id]} when absent
\ (spec line 1040/2378) — NOT "no restriction" — so the absent case is target_peer==local_peer_id
\ literally (identical to what SCOPE-ID matches-scope would compute against that synthetic
\ default, since it carries no exclude and its sole include pattern is the literal local id).
: grant-peers-ok? { exec la lu grant -- flag }
  exec exec-uri la lu extract-peer { tpa tpu }
  grant s" peers" grant-scope { ps }
  ps 0= if tpa tpu la lu span-eq exit then
  la lu tpa tpu ps SCOPE-ID matches-scope ;

\ ── §5.2 resource-scope check (§PR-8 granter-framed) ──
\ exec-resource-tv ( exec -- rtv | 0 )  the exec.resource map TV, or 0.
: exec-resource-tv ( exec -- rtv )  s" resource" ent-field ;
\ resource-target-covered? ( local-a local-u granter-a granter-u grant-mtv target-a target-u -- flag )
\ is one canonicalized resource target covered by the grant's resources INCLUDE (framed by the
\ granter peer) AND not by its EXCLUDE?  (Rexx Cap_CheckResourceScope per-target body.)
: resource-target-covered? { la lu ga gu grant ta tu -- flag }
  grant s" resources" grant-scope { rs }
  rs 0= if false exit then
  \ An unmatchable GRANT exclude DENIES (0.8.2.21), asked FIRST, before any target: the
  \ coverage tests below are correct in isolation and are simply never reached on a sentinel,
  \ because matches-pattern answers false for it.
  ga gu rs s" exclude" scope-array excl-unmatchable? if false exit then
  sc-mark { mk }
  la lu ta tu canon { ca cu }                          \ canonicalize the target vs local
  ga gu  ca cu  rs s" include" scope-array covered-by-array 0= if mk sc-free false exit then
  ga gu  ca cu  rs s" exclude" scope-array covered-by-array   \ excluded by the grant?
  mk sc-free  0= ;
\ grant-covers-resource? ( exec local-a local-u granter-a granter-u grant-mtv -- flag )  §5.2
\ resource dimension: if the exec carries a resource with targets, EVERY target MUST be covered
\ by this grant's resources (granter-framed). An exec with NO resource is handler+op only (the
\ path-less §4.4 request shape) -> vacuously covered.
: grant-covers-resource? { exec la lu ga gu grant -- flag }
  exec exec-resource-tv dup 0= if drop true exit then { rtv }
  rtv s" targets" tv-map-get dup 0= if drop true exit then { tgts }   \ no targets -> handler-only
  tgts c@ [char] a <> if true exit then
  tgts tv-count dup 0= if drop true exit then { tn }
  rtv s" exclude" tv-map-get { cex }                    \ the CALLER's own carve-out
  tn 0 ?do
    tgts i tv-array-elem dup c@ [char] t = if
      tv-payload { xa xu }
      \ A TARGET THE CALLER EXCLUDED IS ADMITTED RATHER THAN CHECKED: the caller narrowed it
      \ out of its own request, so there is nothing there to authorize. That is what lets
      \ `targets:[qA] exclude:[qA]` reach the handler and be answered 400 path_required
      \ instead of 403 — and it is what makes §6.3's handler-level check load-bearing rather
      \ than redundant, because the dispatch check no longer sees the excluded path at all.
      \ The caller's exclude frames against the LOCAL peer, never the granter: it is written
      \ in the REQUEST, about paths in THIS peer's namespace.
      cex 0<> if
        sc-mark { mk2 }
        la lu xa xu canon { cxa cxu }
        la lu cxa cxu cex covered-by-array { carved }
        mk2 sc-free
        carved 0= if
          exec la lu ga gu grant xa xu resource-target-covered? 0= if false unloop exit then
        then
      else
        exec la lu ga gu grant xa xu resource-target-covered? 0= if false unloop exit then
      then
    else drop then
  loop  true ;

\ grant-covers-op-handler ( exec local-a local-u granter-a granter-u grant-mtv -- flag )  does
\ one grant cover the exec's operation + resolved handler path + target peer + resource targets
\ (§PR-8 frame)? §5.2/0.8.1 F40: `operations`/`peers` are id-scope (literal), `handlers` is
\ path-scope (canonicalized). `peers` (0.8.1 peers-fix): the target_peer dimension — MUST-gate,
\ same as the other three; previously unchecked entirely
\ (protocol-generator/shared/findings/peers-grant-dimension-oracle-gap.md).
: grant-covers-op-handler { exec la lu ga gu grant -- flag }
  exec exec-operation { opa opu }
  la lu opa opu grant s" operations" grant-scope SCOPE-ID matches-scope 0= if false exit then
  exec exec-handler-path { ha hu }
  la lu ha hu grant s" handlers" grant-scope SCOPE-PATH matches-scope 0= if false exit then
  exec la lu grant grant-peers-ok? 0= if false exit then
  exec la lu ga gu grant grant-covers-resource? ;

\ check-permission ( exec arr lens nvar local-a local-u cap -- flag )  ALLOW iff some grant of
\ the resolved LEAF cap covers operation + handler + resource targets. Resources are framed by
\ the cap's granter peer (§PR-8). This is the §5.2 dispatch-authorization gate (a resolved+
\ verified cap that does not cover the request is the default-DENY -> 403 capability_denied).
: check-permission { exec arr lens nvar la lu cap -- flag }
  cap token-grants { ga }
  ga 0= if false exit then
  arr lens nvar la lu cap granter-peer-of-cap { gpa gpu }   \ §PR-8 granter frame for resources
  ga tv-count { n }
  n 0 ?do
    ga i tv-array-elem { grant }
    exec la lu gpa gpu grant grant-covers-op-handler if true unloop exit then
  loop  false ;

\ ── §6.3 check_path_permission, AND IT IS NOT A SECONDARY CHECK (0.8.2.20) ──
\ It is the enforcement wherever the subject is derived AFTER dispatch, because the
\ dispatch-level check can be made VACUOUS by caller-controlled input: a caller that excludes
\ the one target its capability does not cover removes that target from check-permission's
\ view entirely, and a handler that then acts on it has authorized nothing.
\
\ THREE DIMENSIONS, NOT FOUR, AND THE LOCAL FRAME — both from §6.3's own signature,
\ matches_scope(canonical_path, grant.resources, "path-scope", local_peer_id), which has no
\ granter parameter to pass. §5.5a governs chain ATTENUATION, where the subject is a PATTERN
\ compared against a parent's; this call site compares a CONCRETE local path the handler is
\ about to touch. `peers` is not consulted: the path is local by construction here, since
\ §1.4's inbound gate refused a foreign namespace before any handler ran.
\
\ There is no caller-exclude set at this call site: the subject is one concrete path and the
\ caller's exclusions were applied in deriving it, so every grant exclude covering the subject
\ denies — which matches-scope already implements, including 0.8.2.21's sentinel rule.
variable cpp-cap                        \ the token cap-authorize authorized against, or 0
2variable cpp-hpat                      \ and the handler pattern it matched
: check-path-perm { pa pu -- flag }
  cpp-cap @ dup 0= if drop true exit then { cap }      \ no presented authority -> permitted
  cap token-grants dup 0= if drop false exit then { ga }
  cpp-hpat 2@ { hu } { ha }
  ga tv-count { n }
  n 0 ?do
    ga i tv-array-elem { g }
    g c@ [char] m = if
      id-peerid s" get" g s" operations" grant-scope SCOPE-ID matches-scope if
        id-peerid ha hu g s" handlers" grant-scope SCOPE-PATH matches-scope if
          id-peerid pa pu g s" resources" grant-scope SCOPE-PATH matches-scope if
            true unloop exit
          then
        then
      then
    then
  loop  false ;

\ caller-excluded? ( t-a t-u excl-atv -- flag )  is this raw target carved out by the CALLER's
\ own `resource.exclude`? Framed against the LOCAL peer and never the granter: the exclude is
\ written in the REQUEST, about paths in THIS peer's namespace.
: caller-excluded? { ta tu atv -- flag }
  atv 0= if false exit then
  sc-mark { mk }
  id-peerid ta tu canon { ca cu }
  id-peerid ca cu atv covered-by-array
  mk sc-free ;

\ Fill handlers.fs's two deferred hooks. That module owns the §3.3 ladder and the listing and
\ is loaded FIRST; this one owns §5.4's canonicalizer and matcher. Deferring is what lets both
\ read ONE implementation instead of each carrying its own copy.
' caller-excluded? is caller-excludes?
' check-path-perm  is path-permitted?

\ ── the §5.2 dispatch authorization gate (replaces the S3 cap-verify-authz stub) ──
\ cap-authorize ( exec arr lens nvar -- verdict )  runs AFTER §6.6 handler resolution: resolve
\ the presented cap, run the §4.10(b) depth pre-check, verify the chain (root trust + per-link
\ sig/grantee/expiry/attenuation), bind grantee==author, then check the grant scope covers the
\ operation+handler. A resolved+verified cap that does not cover the op is the default DENY
\ (VERDICT-AUTHZ -> 403 capability_denied).
\ cap-revoked? ( cap arr lens nvar -- flag )  §5.1 is_revoked: deny iff a revocation marker is
\ bound at /<local>/system/capability/revocations/<hex(H)> for H ∈ {leaf cap hash, chain-root
\ hash}. Byte-parity with the Rexx cohort's Cap_IsRevoked (leaf OR root). Scoping to these two
\ SPECIFIC hashes — never anything connection-scoped — is what keeps a single revoke from
\ cascading across the shared conformance connection (A-FT-023 resolution): each revoke denies
\ exactly the revoked token (and its delegated children, caught by the shared root hash).
create revchk-hex 160 allot
\ marker-at-hash? ( h-a h-u -- flag )  is a revocation marker bound for content-hash H?
: marker-at-hash? { ha hu -- flag }
  hu 0= if false exit then
  ha hu revchk-hex hexlc { xa xu }
  s" revocations/" xa xu cap-abs2 store-get-at 0<> ;
: cap-revoked? { cap arr lens nvar -- flag }
  cap ent-hash marker-at-hash? if true exit then            \ leaf cap revoked
  cap arr lens nvar collect-chain if                        \ else check the chain root
    chain-root ent-hash marker-at-hash? exit
  then false ;

\ ══ §1.4's PD-2 gate: check_permission BEFORE a locally-originated sub-dispatch LEAVES ══
\
\ ⛔ THE DEFECT THIS CLOSES IS WIRE-INVISIBLE, and §6.8 says so in terms: "the defect is
\ wire-invisible, because both readings produce a well-formed response and differ only in
\ which authority was consulted." The oracle's dispatch_outbound_reentry check going green is
\ NOT evidence for any of the four words below; test/pd2.fs is (R16).
\
\ ONE GATE AND ONE EXEMPTION, in §1.4's own words. The EXECUTING HANDLER'S GRANT is the gate,
\ on all four dimensions (§6.8), evaluated in the LOCAL frame, with Dimension 1's pattern the
\ target uri's PEER-RELATIVE path. A valid capability MINTED BY THE TARGET PEER, naming this
\ peer as `grantee`, relaxes Dimension 4 — AND ONLY Dimension 4. "The target answers WHERE;
\ the handler's grant still answers WHAT."
\
\ ⭐ AND THE ONLY DISCRIMINATING VECTOR: the two obvious ones (both sources agree -> allow, no
\ source -> refuse) pass a peer whose credential path BYPASSES the grant, so what separates a
\ COMPOSE from a BYPASS is a VALID CREDENTIAL PRESENTED TO A HANDLER WHOSE OWN GRANT DOES NOT
\ COVER THE REQUEST -> MUST REFUSE. One such row PER DIMENSION, or a deleted dimension goes
\ unmeasured: Dimension 3's resource target is derived from the same peer-relative target as
\ Dimension 1's pattern, so with both narrow, deleting Dimension 1 entirely leaves every case
\ green (Dimension 3 answers for both). test/pd2.fs decouples them.

\ cred-grantee-is-local? ( cap arr lens nvar -- flag )  does the LEAF `grantee` resolve (§3.6)
\ to an identity whose peer_id is the LOCAL peer? §1.4 reads `granter` at the chain ROOT and
\ `grantee` at the LEAF — "reading `granter` at the leaf accepts only the unattenuated grant
\ and refuses every narrowing of it, inverting every other attenuation rule here."
\
\ THE ID_HASH COMPARISON IS TRIED FIRST AND IT IS NOT AN OPTIMIZATION. A `grantee` is the
\ content_hash of a system/peer entity and id-idhash is the content_hash of OURS, so the two
\ tests are equivalent — but the resolving one needs our own peer entity to be reachable, and
\ this peer never store-puts it. Depending on resolution here would make a legitimate reentry
\ fail closed whenever the counterpart did not happen to include the grantee it minted for.
: cred-grantee-is-local? { cap arr lens nvar -- flag }
  cap cap-grantee dup 0= if 2drop false exit then { ga gu }
  ga gu id-idhash compare 0= if true exit then         \ our own id_hash, resolution-free
  arr lens nvar ga gu resolve-peer-of-hash id-peerid span-eq ;

\ target-minted-relaxation ( cred arr lens nvar local-a local-u target-a target-u
\                           -- scope-mtv relaxed? )
\ What `peers` scope does this credential relax Dimension 4 to, if any?
\
\ ⚠ THE PAIR IS TWO CELLS ON PURPOSE. A scope of 0 with relaxed? TRUE is a legitimate RESULT
\ — "relaxes to the target itself", an absent `peers` dimension being the ordinary reentry
\ shape "you may dispatch back to me" (§1.4: evaluated in the dispatcher's frame instead,
\ §5.2's default resolves to {include:[the dispatcher]} and "the arm refuses every credential
\ it exists to accept"). A single-value return collapses that into "relaxes nothing", which is
\ the absent-vs-present conflation in the direction that REFUSES A VALID REENTRY.
\
\ EVERY CLAUSE IS REQUIRED AND FAILING ANY RELAXES NOTHING — it is NOT an error and does not
\ refuse the dispatch; §1.4: "A credential failing any of these is not presented authority, and
\ the sub-dispatch is decided on the handler's grant alone, unrelaxed."
\
\ ⚠ CLAUSE 1 IS UNOBSERVABLE WITH A FOREIGN-MINTED FIXTURE — with target == local the root
\ frame is local too, so root trust already refuses a target-minted chain. The input that
\ discriminates it is a SELF-minted credential presented with target == local, which without
\ clause 1 verifies and relaxes: test/pd2.fs t-relaxation drives exactly that.
: target-minted-relaxation { cred arr lens nvar la lu ta tu -- scope relaxed }
  cred 0= if 0 false exit then
  ta tu la lu span-eq if 0 false exit then                  \ 1. nothing to relax
  cred arr lens nvar la lu ta tu verify-chain-rooted-at
    VERDICT-ALLOW <> if 0 false exit then                    \ 2. root == target, not a quorum
  cred arr lens nvar cap-revoked? if 0 false exit then       \ 3. not revoked (§5.1)
  cred arr lens nvar cred-grantee-is-local? 0= if 0 false exit then   \ 4. leaf grantee == us
  cred token-grants dup 0= if drop 0 false exit then { ga }
  ga tv-count 0= if 0 false exit then                       \ 5. at least one grant entry
  ga 0 tv-array-elem dup 0= if drop 0 false exit then { g0 }
  g0 c@ [char] m <> if 0 false exit then
  g0 s" peers" grant-scope  true ;                           \ 0 => the target itself

\ osd-resource-of ( rel-a rel-u -- ta tu )  the resource target the sub-dispatch touches: the
\ DOWNSTREAM handler entity, "system/handler/<relTarget>".
create osd-res-buf 1024 allot
: osd-resource-of { ra ru -- ta tu }
  s" system/handler/" osd-res-buf swap dup { pu } move
  ra osd-res-buf pu + ru move
  osd-res-buf pu ru + ;

\ osd-entry-ok? ( local-a local-u target-a target-u pat-a pat-u op-a op-u grant-entry
\                 relax-scope relaxed? -- flag )  all four dimensions of ONE grant entry.
\ Extracted so the loop in check-outbound-sub-dispatch carries no loop-body locals.
: osd-entry-ok? { la lu ta tu hpa hpu opa opu g rs relaxed -- flag }
  g 0= if false exit then
  g c@ [char] m <> if false exit then
  \ 1. handlers, PATH-kind, against the PEER-RELATIVE target pattern (§1.4 [MUST], 0.8.2.18:
  \    "a remote peer's handler table is not resolvable from the dispatching peer", so the
  \    resolved pattern the §6.6 walk supplies on a LOCAL sub-dispatch does not exist here and
  \    the check §5.2 obliges would otherwise have no defined input).
  la lu hpa hpu g s" handlers" grant-scope SCOPE-PATH matches-scope 0= if false exit then
  \ 2. operations, ID-kind (§5.2 / F40 — no §5.4 path transforms on an id-scope dimension).
  la lu opa opu g s" operations" grant-scope SCOPE-ID matches-scope 0= if false exit then
  \ 3. resources over the downstream handler entity, BOTH FRAMES LOCAL.
  la lu la lu g  hpa hpu osd-resource-of  resource-target-covered? 0= if false exit then
  \ 4. peers — and an ABSENT `peers` scope defaults to {include:[local_peer_id]} (§3.6) and is
  \    STILL CHECKED. §1.4: "Implementations MUST NOT conclude from the inbound path's
  \    invariant that the dimension is inert and MUST NOT skip the check on an absent `peers`
  \    field; doing so authorizes a foreign namespace under a grant nobody scoped for one."
  g s" peers" grant-scope { ps }
  ps 0<> if
    la lu ta tu ps SCOPE-ID matches-scope if true exit then
  else
    ta tu la lu span-eq if true exit then
  then
  \ The relaxation is consulted ONLY here and ONLY after 1-3 have passed: a credential is not
  \ a grant, and with no handler grant covering 1-3 there is nothing to supply them.
  relaxed 0= if false exit then
  rs 0= if true exit then                       \ absent `peers` on the credential -> the target
  la lu ta tu rs SCOPE-ID matches-scope ;

\ check-outbound-sub-dispatch ( local-a local-u target-a target-u pat-a pat-u op-a op-u
\                              handler-grant relax-scope relaxed? -- flag )
\ PURE: the store reads, the clock, the revocation read and the target_peer derivation all
\ belong to the caller (validate.fs) — the predicate has no business knowing about connections.
: check-outbound-sub-dispatch { la lu ta tu hpa hpu opa opu grant rs relaxed -- flag }
  grant 0= if false exit then
  grant token-grants dup 0= if drop false exit then { ga }
  ga tv-count { n }
  n 0 ?do
    la lu ta tu hpa hpu opa opu  ga i tv-array-elem  rs relaxed  osd-entry-ok?
    if true unloop exit then
  loop  false ;

\ ── §6.2 request/delegate mint-bounded check (fills the handlers.fs deferred word) ──
\ one-grant-bounded? ( local-a local-u child-grant parent-grants-atv -- flag )  is child-grant a
\ subset of SOME grant in the presented cap's grants array? (Frames all local — Rexx parity.)
: one-grant-bounded? { la lu cg pga -- flag }
  pga 0= if false exit then  pga c@ [char] a <> if false exit then
  pga tv-count 0 ?do
    la lu la lu la lu  cg  pga i tv-array-elem  grant-subset if true unloop exit then
  loop  false ;
\ mint-bounded? ( exec arr lens nvar grants-atv -- flag )  every requested grant is bounded by
\ the presented cap. No presented cap -> allow (connection-seed bounded). This is the accept-path
\ the oracle's rejection-only capability vectors cannot cover (the keystone payoff): a narrow
\ presented cap that asks to WIDEN is refused; a within-authority ask is granted.
: mint-bounded? { exec arr lens nvar gatv -- flag }
  exec s" capability" ent-field dup 0= if drop true exit then      \ no cap presented -> seed-bounded
    tv-payload { cu } { ca }  arr lens nvar ca cu inc-get { cap }
  cap 0= if true exit then                                         \ unresolved -> defer to authz
  cap token-grants { pga }
  pga 0= if false exit then
  gatv tv-count 0 ?do
    id-peerid  gatv i tv-array-elem  pga  one-grant-bounded? 0= if false unloop exit then
  loop  true ;
' mint-bounded? is req-grants-bounded?

: cap-authorize { exec arr lens nvar -- verdict }
  \ §6.3 needs the SAME token and the SAME handler pattern this gate authorized against, and
  \ the handler runs after it has returned. Cleared FIRST: a run with no presented capability,
  \ or a stale pointer from an earlier request on this connection, would otherwise be checked
  \ against somebody else's authority.
  0 cpp-cap !  0 0 cpp-hpat 2!
  exec s" capability" ent-field dup 0= if drop VERDICT-AUTHZ exit then
    tv-payload { cu } { ca }  arr lens nvar ca cu inc-get { cap }
  cap 0= if VERDICT-AUTHZ exit then
  \ §5.1 revoked-cap check (A-FT-023 RESOLVED, re-enabled): deny a cap whose leaf OR chain-root
  \ hash carries a revocation marker. Scoped to those specific hashes — NOT connection-scoped —
  \ so one revoke denies exactly the revoked token + its children, with no cross-cap cascade.
  cap arr lens nvar cap-revoked? if VERDICT-AUTHZ exit then
  cap arr lens nvar cap-exceeds-depth if VERDICT-DEPTH exit then   \ §4.10(b) BEFORE the walk
  cap arr lens nvar id-peerid verify-chain { v }
  v VERDICT-ALLOW <> if v exit then
  \ grantee binding: the leaf cap's grantee == the request author (§5.2).
  exec s" author" ent-field dup 0= if drop VERDICT-AUTHZ exit then tv-payload { au } { aa }
  cap cap-grantee dup 0= if 2drop VERDICT-AUTHZ exit then aa au compare 0<> if VERDICT-AUTHZ exit then
  \ scope: some grant covers operation + handler.
  exec arr lens nvar id-peerid cap check-permission 0= if VERDICT-AUTHZ exit then
  cap cpp-cap !  exec exec-handler-path cpp-hpat 2!
  VERDICT-ALLOW ;
