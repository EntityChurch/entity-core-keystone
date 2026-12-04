\ entity-core-protocol-forth — §7a conformance handlers (behind --validate).
\
\ Two handlers the Go validator drives black-box (GUIDE-CONFORMANCE §7a):
\   system/validate/echo:echo                 — verbatim echo of the params entity (§7a.1).
\   system/validate/dispatch-outbound:dispatch — originate exactly ONE outbound EXECUTE back to
\     the validator's echo over the SAME inbound connection (§6.11 reentry; §7a.2a), then wrap
\     the downstream {status, result} in a primitive/any result entity — BUT ONLY IF §1.4's
\     PD-2 gate authorizes the sub-dispatch first. That gate is the point of this file.
\
\ Cap-passing (§7a.2a ratified shape (a), in-band): the reentry-authority entities travel
\ NESTED IN PARAMS as CBOR-encoded entity blobs, NOT via envelope `included`. The granters and
\ signatures are ARRAYS (§7a.1, 0.8.2.19) with the singular spellings accepted as an array of
\ one; we decode them, merge them into a bundle for chain verification, and re-emit them into
\ the OUTBOUND EXECUTE's included set (so the validator-as-B finds its own cap chain there).
\
\ These handlers are registered only under --validate (peer.fs), off in production.

\ blob->entity ( b-tv -- eaddr | 0 )  a nested `b` TV whose payload is the raw ECF wire of an
\ entity map {type,data,content_hash}: decode the CBOR, parse the entity (re-validate the hash).
: blob->entity { btv -- eaddr }
  btv 0= if 0 exit then
  btv c@ [char] m = if btv ent<-wire exit then         \ nested entity wire-map directly
  btv c@ [char] b = if                                  \ a byte-string blob of the entity CBOR
    btv tv-payload { pa pu }
    pa pu cbor-decode drop { mtv }
    mtv c@ [char] m <> if 0 exit then
    mtv ent<-wire exit
  then
  0 ;

\ blob->entity-safe ( b-tv -- eaddr | 0 )  as above, but a member whose ECF does not decode, or
\ whose carried content_hash does not match what {type,data} recomputes to, is a MALFORMED
\ CARRIER and not a 500: ent<-wire THROWs on both and this is the only caller that must treat
\ that as "absent" rather than as an internal fault.
: blob->entity-safe { btv -- eaddr }
  btv ['] blob->entity catch if drop 0 then ;

\ ── §7a.1 the reentry credential carriers ──
\ Read ONCE, at the top of the handler, into module state: the §6.11 pump re-enters the
\ dispatcher while this handler is suspended, so anything read after the pump starts is
\ somebody else's request. The gate runs strictly before the pump for the same reason.
\
\ ⛔ THE SINGULAR FALLBACK IS TRANSITIONAL AND ITS EXIT CONDITION IS NAMED. The pinned oracle
\ sends the SINGULAR names; a plural-only peer reads the triple as absent there, takes the
\ ambient arm and refuses — measured on the `go` vanguard as 2 of 778 severities moving
\ PASS -> FAIL. Remove the fallback when tools/oracle-pin.env's `ref` names an oracle whose
\ dispatch-outbound probe sends the PLURAL carriers, and not before.
16 constant MAX-REENTRY-CARRIERS
create rg-ents MAX-REENTRY-CARRIERS cells allot   variable rg-n
create rs-ents MAX-REENTRY-CARRIERS cells allot   variable rs-n
variable rc-cap                                    \ the reentry_capability entity, or 0

\ reentry-elem ( atv idx -- eaddr | 0 )  decode one array member (no loop-body locals upstream).
: reentry-elem { atv idx -- e }
  atv idx tv-array-elem dup 0= if drop 0 exit then blob->entity-safe ;

\ reentry-single ( p sing-a sing-u dst nvar -- )  the singular spelling as a list of one.
: reentry-single { p sa su dst nv -- }
  p sa su ent-field blob->entity-safe dup 0= if drop exit then
  dst !  1 nv ! ;

\ reentry-list ( p plural-a plural-u sing-a sing-u dst nvar -- )  fill dst[0..n) and set nvar.
\
\ nvar == 0 means ABSENT, and there are THREE independent ways to get there — the key is
\ absent, the key is present but not an array, or a member does not decode. A malformed array
\ is reported as ABSENT, NEVER as a silently shorter list, because the all-or-none count below
\ would otherwise read a partial credential as a complete one.
\
\ ⚠ A ONE-MEMBER MALFORMED ARRAY CANNOT TEST THAT: both readings answer the empty list. The
\ discriminator is ONE GOOD MEMBER PLUS ONE BAD ONE, which must still answer 0 — test/pd2.fs
\ t-carriers drives it, along with each of the three rejection branches separately.
: reentry-list { p ka ku sa su dst nv -- }
  0 nv !
  p ka ku ent-field { atv }
  atv 0= if p sa su dst nv reentry-single exit then              \ absent -> singular
  atv c@ [char] a <> if p sa su dst nv reentry-single exit then  \ not an array -> singular
  atv tv-count { n }
  n 0= if exit then                       \ PRESENT-BUT-EMPTY is absent: it carries no credential
  n MAX-REENTRY-CARRIERS > if exit then
  n 0 ?do
    atv i reentry-elem dup 0= if drop unloop exit then   \ leaves nv at 0 — reported ABSENT
    dst i cells + !
  loop
  n nv ! ;                                 \ only a COMPLETE decode publishes the count

\ reentry-read ( params-eaddr -- n-present )  how many of the triple
\ {reentry_capability, reentry_granters, reentry_cap_signatures} are present.
\ 3 -> the presented arm · 0 -> the ambient arm · 1 or 2 -> 400 invalid_params (§7a.1).
\ An EMPTY ARRAY counts as absent, so it lands in the malformed band rather than reading as
\ ambient — a partial credential is malformed, not ambient, and reading it as ambient would
\ silently downgrade a caller's intent.
: reentry-read { p -- n }
  0 rc-cap !  0 rg-n !  0 rs-n !
  p s" reentry_capability" ent-field blob->entity-safe rc-cap !
  p s" reentry_granters"        s" reentry_granter"       rg-ents rg-n reentry-list
  p s" reentry_cap_signatures"  s" reentry_cap_signature" rs-ents rs-n reentry-list
  0
  rc-cap @ 0<> if 1+ then
  rg-n @ 0<> if 1+ then
  rs-n @ 0<> if 1+ then ;

\ ── §7a.2a the merged verification bundle ──
\ The credential, its granters and its signatures arrive NESTED IN PARAMS, so they are NOT in
\ the inbound envelope's `included`. §5.5's verification algorithm resolves chain links out of
\ `included` BY HASH and §5.8 has the authority chain travelling there, so a verifier handed the
\ bare inbound set cannot resolve a single link: EVERY credential reads as invalid and the
\ legitimate reentry is refused. The bundle is the inbound set PLUS the credential PLUS every
\ granter PLUS every signature.
\
\ ⚠ A GREP CANNOT TELL YOU THIS IS RIGHT AND THE WIRE CANNOT EITHER — the validator also
\ carries the credential in the parent envelope, so a peer that keys the bundle WRONG still
\ passes the wire probe, working off a copy nobody put there. That is how the python vanguard
\ passed with a mis-keyed bundle.
\
\ THE MIS-KEYING IS NOT EXPRESSIBLE IN THIS REP, and that is a property of the substrate rather
\ than of care taken here: inc-add keys on `ent-hash` of the entity it is handed and inc-get
\ looks it up through the same accessor, so there is no separately-stored key to get wrong.
\ ent<-wire also RECOMPUTES the hash from {type,data} rather than trusting the wire's
\ content_hash (§1.8 mechanism (b)), so a lying key cannot enter either. What test/pd2.fs
\ therefore checks is the half that CAN break: that the credential resolves OUT of the bundle,
\ and that dropping the cap signature makes the chain unverifiable.
create bundle-addr MAX-INCLUDED cells allot
create bundle-len  MAX-INCLUDED cells allot
variable bundle-n
: bundle-add { e -- }
  e 0= if exit then  bundle-addr bundle-len bundle-n  e e ent-len  inc-add ;
: bundle-build { arr lens nvar -- }
  0 bundle-n !
  nvar @ 0 ?do  arr i cells + @ bundle-add  loop      \ the inbound envelope's included set
  \ OUR OWN peer entity, because §5.5's per-link check resolves `grantee` out of `included` and
  \ nothing else — and a credential minted FOR us names US as grantee. The counterpart has no
  \ obligation to ship back an entity we authored, and this peer does not store-put its own
  \ identity, so without this line every legitimate reentry credential fails
  \ link-grantee-resolvable and the gate refuses what it exists to accept. Scoped to the BUNDLE
  \ deliberately: putting it in the store instead would also make a cap rooted at us verify
  \ with its granter entity absent from `included`, which is an inbound loosening nobody asked
  \ for.
  id-peer drop bundle-add
  rc-cap @ bundle-add
  rg-n @ 0 ?do  rg-ents i cells + @ bundle-add  loop
  rs-n @ 0 ?do  rs-ents i cells + @ bundle-add  loop ;

\ ── §1.4 target_peer derivation, with the §6.11 seam's fallback ──
\ outbound-target-peer ( conn target-a target-u -- pa pu )
\ target_peer = extract_peer(uri, local_peer_id) — and WHERE THAT ANSWERS THE LOCAL PEER,
\ because the uri arrived PEER-RELATIVE, the destination is the connection's remote peer id
\ (the greeted hello peer_id), which is the §6.11 reentry seam's actual destination.
\
\ ⚠ THE FALLBACK IS REQUIRED, NOT DEFENSIVE. On a peer-relative uri there is no peer in it, so
\ Dimension 4 would be tested against the LOCAL peer and PASS VACUOUSLY on the default
\ {include:[local]} — the exemption would then never be exercised and a bypass would read as a
\ compose. A grep will not find this; test/pd2.fs t-target-peer drives all three inputs.
: outbound-target-peer { conn ta tu -- pa pu }
  ta tu id-peerid extract-peer { ua uu }
  ua uu id-peerid span-eq 0= if ua uu exit then      \ the uri named a foreign peer: use it
  conn conn-hello-pid-len@ dup 0= if drop ua uu exit then { hu }
  conn conn-hello-pid-addr hu ;

\ ── the gate ──
\ osd-authorized? ( conn own-grant target-a target-u op-a op-u -- flag )  §1.4's PD-2 gate,
\ composed: Dimension 1's pattern and the resource target are the PEER-RELATIVE form of the
\ target uri (R3), target_peer comes from the uri with the connection fallback, and the
\ relaxation is computed against the MERGED bundle. The store read, the clock and the
\ revocation read all happen on this side; check-outbound-sub-dispatch stays pure.
: osd-authorized? { conn grant ta tu oa ou -- flag }
  ta tu peer-relative-of { rela relu }
  conn ta tu outbound-target-peer { tpa tpu }
  rc-cap @  bundle-addr bundle-len bundle-n  id-peerid  tpa tpu
    target-minted-relaxation { rs relaxed }
  id-peerid  tpa tpu  rela relu  oa ou  grant  rs relaxed  check-outbound-sub-dispatch ;

\ ── the outbound EXECUTE ──
\ outbound-exec ( conn target-a target-u op-a op-u value-tv -- exaddr exu )  build + sign the
\ outbound EXECUTE (fresh request_id, author=us, params=primitive/any(value verbatim)).
\
\ ⚠ THE AMBIENT ARM CARRIES NO `capability` FIELD AT ALL, AND AN EMPTY HASH WILL NOT DO. §5.2:
\ a present field resolving to nothing is an UNRESOLVABLE capability, not an absent one, and
\ the two take different verdicts (401 unresolvable_grantee versus the absent-capability path).
\ wire-execute omits the key entirely on a 0-length hash.
: outbound-exec { conn ta tu oa ou vtv -- ea eu }
  TYPE-ANY vtv vtv tv-node-len ent-make { opa opu }
  conn conn-next-out 0 <# #s [char] o hold #> { ridu } { rida }   \ request_id "o<n>"
  rc-cap @ { capent }
  0 0 { cha chu }
  capent 0<> if capent ent-hash to chu to cha then
  rida ridu  ta tu  oa ou  opa opu  id-idhash  cha chu  wire-execute ;

\ outbound-included ( exaddr -- )  populate incB: §5.8's authority chain travels in `included`
\ (the reentry cap + its granters + its signatures + our peer entity + our exec signature).
\ On the ambient arm none of the credential entities are added — there are none.
: outbound-included { ea -- }
  ea ent-hash id-sign { esu } { esa }
  resp-inc-reset
  rc-cap @ ?dup if
    dup ent-len resp-inc-add
    rg-n @ 0 ?do  rg-ents i cells + @ dup ent-len resp-inc-add  loop
    rs-n @ 0 ?do  rs-ents i cells + @ dup ent-len resp-inc-add  loop
  then
  id-peer resp-inc-add
  esa esu resp-inc-add ;

\ ── system/validate/echo:echo — verbatim (§7a.1) ──
\ The oracle asserts result.data byte-equals params.data; returning the params ENTITY itself
\ (a primitive/any {value: X}) satisfies that with no decode/re-encode round-trip.
: hnd-validate-echo { conn exec arr lens nvar -- status result-eaddr result-eu }
  exec s" echo" op-eq 0= if 501 s" unsupported_operation" 0 0 error-result exit then
  exec params-of dup 0= if drop 400 s" invalid_params" 0 0 error-result exit then { p }
  200 p p ent-len ;

\ wrap-reply ( reply -- status raddr ru )  wrap the downstream {status, result} into a
\ primitive/any result entity (§7a.1 result shape), status 200.
: wrap-reply { reply -- status raddr ru }
  reply resp-status drop { dstatus }
  reply s" result" ent-field dup 0= if drop 0 then { drtv }
  am-mark { mk }
  [char] m b,  2 4 >be
  s" status" tv-text 2drop  dstatus tv-uint 2drop
  s" result" tv-text 2drop
    drtv 0= if am-mark [char] m b, 0 4 >be drop
    else drtv drtv tv-node-len bytes, then
  mk am-span  TYPE-ANY 2swap ent-make  200 -rot ;

\ ── system/validate/dispatch-outbound:dispatch (§7a.2a reentry, §1.4's PD-2 gate) ──
\ params (primitive/any) data: {target, operation, value, reentry_capability,
\ reentry_granters|reentry_granter, reentry_cap_signatures|reentry_cap_signature}. `value` is
\ the downstream echo's params data and is forwarded VERBATIM (re-wrapping double-nests it).
\
\ ORDER IS LOAD-BEARING: parse the carriers (R1), decide the arm (R2), normalize the target
\ (R3), resolve OUR OWN GRANT and fail closed if it is absent (R5) — never falling back to the
\ presented credential, which is §6.8's forbidden substitution — merge the bundle (R6), derive
\ target_peer (R11), then gate (R10). Everything above happens BEFORE the §6.11 pump is entered,
\ because the pump re-enters the dispatcher and invalidates cur-handler-pattern.
: hnd-validate-dispatch-outbound { conn exec arr lens nvar -- status raddr ru }
  exec s" dispatch" op-eq 0= if 501 s" unsupported_operation" 0 0 error-result exit then
  exec params-of dup 0= if drop 400 s" invalid_params" 0 0 error-result exit then { p }
  p s" target"    ent-text dup 0= if 2drop 400 s" invalid_params" 0 0 error-result exit then { tu } { ta }
  p s" operation" ent-text dup 0= if 2drop 400 s" invalid_params" 0 0 error-result exit then { ou } { oa }
  \ `value` missing is its own separate 400 (§7a.1) — not part of the all-or-none band.
  p s" value" ent-field dup 0= if drop 400 s" invalid_params" 0 0 error-result exit then { vtv }
  \ §7a.1 THE CREDENTIAL TRIPLE IS ALL-OR-NONE. 3 -> presented, 0 -> ambient, 1 or 2 -> 400.
  p reentry-read { npres }
  npres 0<> npres 3 <> and if 400 s" invalid_params" 0 0 error-result exit then
  \ §6.8 [MUST]: the EXECUTING handler's OWN grant, at the ONE key space every writer uses
  \ (F62). Absent -> refuse. "A handler with no valid grant does not run", and the refusal is
  \ the AUTHORIZATION domain's code, never a transport- or gateway-class one (§7a.1a): a 503
  \ here would launder an authorization verdict into a route fault, and the ambient and
  \ presented branches would then disagree about what the same gate decided.
  cur-handler-pattern 2@ grant-path-for store-get-at
    dup 0= if drop 403 s" capability_denied" 0 0 error-result exit then { own }
  arr lens nvar bundle-build
  conn own ta tu oa ou osd-authorized? 0= if
    403 s" capability_denied"
    s" outbound sub-dispatch not authorized by the handler grant" error-result exit then
  conn ta tu oa ou vtv outbound-exec { exu } { exa }
  exa outbound-included
  conn exa  incB-addr incB-len incB-n  dispatch-outbound dup 0= if
    drop 503 s" no_outbound_seam" 0 0 error-result exit then    \ a genuinely absent seam only
  wrap-reply ;
