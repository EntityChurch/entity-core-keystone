\ entity-core-protocol-forth — §1.4 PD-2 local gate test (the outbound sub-dispatch seam).
\
\ ⛔ THIS IS THE ONLY THING THAT MEASURES THE RULE. §6.8 says the defect is WIRE-INVISIBLE in
\ terms — "both readings produce a well-formed response and differ only in which authority was
\ consulted" — so the oracle's dispatch_outbound_* checks going green is not evidence for any
\ of it, and tools/arc-probe files the PD-2 arm under `notDriven` because it needs a second
\ peer. Deleting a case below does not turn a number red; it silently stops measuring a
\ security rule. Hence the FLOOR at the bottom as well as the exit code: a test quietly dropped
\ from run-pd2 keeps pass == total, and only the floor notices.
\
\ What is covered, by rule:
\   R1  the plural carriers, the singular fallback, and the three ways a carrier reads ABSENT
\   R2  the all-or-none arm selection, including the 400 on the wire path
\   R3  peer-relative-of — with the ABSOLUTE non-peer-id first segment, not the inert case
\   R4  grant-path-for — both spellings, and a READ-BACK of what bootstrap actually bound
\   R5  the own-grant fail-closed branch, driven by UNBINDING the grant
\   R6  the credential resolves out of the merged bundle; dropping its signature breaks it;
\       and bundle-build itself supplies OUR identity (C20), driven with an empty `included`
\   R7  both arms of the parameterized root (refusal AND acceptance), and a THIRD-PARTY mint
\       (verifies rooted at its minter C; rooted at / presented for target B it is refused)
\   R8  three cases: quorum verifies locally · refused in the target frame · single-sig relaxes
\   R9  the relaxation, with a clause-1 fixture that is SELF-minted (a foreign one proves it),
\       and clause 3 (revocation): bound -> refused, unbound -> relaxes again
\   R10 COMPOSE · one BYPASS row PER DIMENSION · AMBIENT · quorum · and two ALLOW controls
\   R11 all three target_peer inputs, including the peer-relative one
\   R12 the ambient arm's EXECUTE omits `capability` entirely
\   R13 the refusal surfaces 403, never a transport class
\   R14 the scaffold grant is bound, is narrow, and `peers` is absent
\
\ Not covered here, and named rather than left implied: the ACCEPTING end-to-end path through
\ hnd-validate-dispatch-outbound, because it reaches the §6.11 pump and needs a live socket
\ (run-s4.sh's reference-peer-gated probe is what drives that).

require ../src/peer-all.fs

variable pass  variable total
: check ( flag name-addr name-u -- )
  total @ 1+ total !
  rot if pass @ 1+ pass ! ." ok   " else ." FAIL " then type cr ;

\ ── literals as WORDS, never 2constant: gforth's interpreted s" lives in a small rotating
\ buffer, while s" inside a colon definition is compiled into the definition and stable. ──
: P-ECHO   ( -- a u )  s" system/validate/echo" ;
: P-OTHER  ( -- a u )  s" system/validate/other" ;
: R-ECHO   ( -- a u )  s" system/handler/system/validate/echo" ;
: R-OTHER  ( -- a u )  s" system/handler/system/validate/other" ;
: OP-ECHO  ( -- a u )  s" echo" ;
: OP-PUT   ( -- a u )  s" put" ;
: STAR     ( -- a u )  s" *" ;
: SCAFFOLD ( -- a u )  s" system/validate/dispatch-outbound" ;

\ ── seeds + durable identity captures ──
create sdA 32 allot   create sdB 32 allot   create sdC 32 allot
: fill32 ( byte addr -- )  32 0 ?do 2dup i + c! loop 2drop ;
: seeds ( -- )  $41 sdA fill32  $42 sdB fill32  $43 sdC fill32 ;

variable peerA  variable peerA-len   variable hashA  variable hashA-len   2variable pidA
variable peerB  variable peerB-len   variable hashB  variable hashB-len   2variable pidB
variable peerC  variable peerC-len   variable hashC  variable hashC-len   2variable pidC

\ ── string builders (static buffers; every consumer reads them immediately) ──
create tb  512 allot
\ tgt-scheme ( peer-a peer-u path-a path-u -- a u )  "entity://<peer>/<path>"
: tgt-scheme { pa pu xa xu -- a u }
  0 { c }
  s" entity://" tb c + swap dup { l1 } move  c l1 + to c
  pa tb c + pu move  c pu + to c
  [char] / tb c + c!  c 1+ to c
  xa tb c + xu move  c xu + to c
  tb c ;
create tb2 256 allot
\ abs-peer-only ( peer-a peer-u -- a u )  "/<peer>" with no further segment.
: abs-peer-only { pa pu -- a u }
  [char] / tb2 c!  pa tb2 1+ pu move  tb2 pu 1+ ;

\ ── value/entity fixtures ──
: empty-map-tv ( -- tv )  am-mark [char] m b, 0 4 >be am-span drop ;
: arr0 ( -- a u )  am-mark { mk } [char] a b, 0 4 >be  mk am-span ;
: arr1 { aa au -- a u }  am-mark { mk } [char] a b, 1 4 >be  aa au bytes,  mk am-span ;
: arr2 { aa au ba bu -- a u }
  am-mark { mk } [char] a b, 2 4 >be  aa au bytes,  ba bu bytes,  mk am-span ;

\ pk1 ( key-a key-u vtv-a vtv-u -- params-eaddr )  a primitive/any entity {key: <value TV>}.
: pk1 { ka ku va vu -- pe }
  am-mark { mk }  [char] m b, 1 4 >be
  ka ku tv-text 2drop  va vu bytes,
  mk am-span  TYPE-ANY 2swap ent-make drop ;

\ g4 ( handlers$ operations$ resources$ peers$ -- grant-entry-a grant-entry-u )
\ One grant entry, each dimension an {include:[one]}. peers$ = 0 0 OMITS the dimension, which
\ is NOT the same as naming "*": §5.2's default for an absent `peers` is {include:[local]} and
\ it is still checked.
: g4 { ha hu oa ou ra ru pa pu -- ga gu }
  am-mark { mk }
  [char] m b,  pu 0<> if 4 else 3 then 4 >be
  s" handlers"   tv-text 2drop  ha hu path-scope-inc1 2drop
  s" operations" tv-text 2drop  oa ou path-scope-inc1 2drop
  s" resources"  tv-text 2drop  ra ru path-scope-inc1 2drop
  pu 0<> if s" peers" tv-text 2drop  pa pu path-scope-inc1 2drop then
  mk am-span ;

\ tok-of ( grantee-h-a grantee-h-u entry-a entry-u -- token-eaddr token-eu )  a root token with
\ granter = the CURRENTLY INSTALLED identity, carrying exactly this one grant entry. The entry
\ is copied in AFTER the array header, so it is built before the mark (the mint-seed-token
\ shape) — appending it in place would leave the array carrying it twice under a count of one.
: tok-of { gha ghu ga gu -- ea eu }
  am-mark { mk }
  [char] m b, 4 4 >be
  s" grantee"    tv-text 2drop  gha ghu tv-bytes 2drop
  s" granter"    tv-text 2drop  id-idhash tv-bytes 2drop
  s" grants"     tv-text 2drop  am-mark [char] a b, 1 4 >be  ga gu bytes,  drop
  s" created_at" tv-text 2drop  0 tv-uint 2drop
  mk am-span  s" system/capability/token" 2swap ent-make ;

\ hg ( handlers$ operations$ resources$ peers$ -- grant-eaddr )  a HANDLER grant token. The
\ PD-2 gate never verifies the handler grant's own chain — §6.8 asks that it EXIST and that its
\ grants cover the request, and none of the cohort's peers checks its signature either (which
\ is why nobody should record "invalid -> refuse" as implemented; absent -> refuse is).
: hg { ha hu oa ou ra ru pa pu -- ea }
  ha hu oa ou ra ru pa pu g4 { ga gu }
  hashA @ hashA-len @  ga gu  tok-of drop ;

\ ── the credential fixtures ──
2variable credB     2variable credB-sig      \ minted by B for A, no `peers` -> relaxes to B
2variable credC     2variable credC-sig      \ minted by B for A, `peers` names a THIRD peer
2variable credElse  2variable credElse-sig   \ minted by B for SOMEONE ELSE
2variable credSelf  2variable credSelf-sig   \ SELF-minted by A for A (clause 1's fixture)
2variable credBadSig                          \ credB's hash signed by C — does not verify
2variable credThird 2variable credThird-sig  \ minted by C (a THIRD peer) for A, no `peers`
2variable msTok     2variable msSigA  2variable msSigB   \ a K-of-2 quorum root

: t-setup ( -- )
  store-reset
  sdB 32 id-init
  id-peer store-dup peerB-len ! peerB !   id-idhash store-dup hashB-len ! hashB !
  id-peerid store-dup pidB 2!
  sdC 32 id-init
  id-peer store-dup peerC-len ! peerC !   id-idhash store-dup hashC-len ! hashC !
  id-peerid store-dup pidC 2!
  sdA 32 id-init
  id-peer store-dup peerA-len ! peerA !   id-idhash store-dup hashA-len ! hashA !
  id-peerid store-dup pidA 2!
  \ re-bind the per-handler own grants into the FRESH store (store-reset above wiped what
  \ peer-bootstrap bound; hnd-count still holds the registry from t-install).
  install-own-grants ;

\ mint-fixtures — and note WHICH credential each is. R15's substance at unit level: the SESSION
\ capability is the WRONG credential for this seam. Its granter is the responder, not the
\ TARGET, so under R9 it relaxes nothing and the gate refuses; two peers' smokes had been
\ passing it all along and nothing checked until PD-2 landed. Every fixture here is minted BY
\ the target, names this peer as grantee, and carries a narrow grant with no `peers` scope.
: mint-fixtures ( -- )
  sdB 32 id-init
  hashA @ hashA-len @  STAR STAR STAR 0 0 g4  tok-of  store-dup credB 2!
  credB 2@ drop ent-hash id-sign store-dup credB-sig 2!
  hashA @ hashA-len @  STAR STAR STAR pidC 2@ g4  tok-of  store-dup credC 2!
  credC 2@ drop ent-hash id-sign store-dup credC-sig 2!
  hashC @ hashC-len @  STAR STAR STAR 0 0 g4  tok-of  store-dup credElse 2!
  credElse 2@ drop ent-hash id-sign store-dup credElse-sig 2!
  sdA 32 id-init
  hashA @ hashA-len @  STAR STAR STAR 0 0 g4  tok-of  store-dup credSelf 2!
  credSelf 2@ drop ent-hash id-sign store-dup credSelf-sig 2!
  sdC 32 id-init
  credB 2@ drop ent-hash id-sign store-dup credBadSig 2!
  hashA @ hashA-len @  STAR STAR STAR 0 0 g4  tok-of  store-dup credThird 2!
  credThird 2@ drop ent-hash id-sign store-dup credThird-sig 2!
  sdA 32 id-init ;

\ ms-granter ( -- a u )  a §3.6 multi-granter map {signers:[A,B], threshold:2}.
\ ⚠ BOTH the local peer AND the target are signers, and both sign. That is deliberate: a quorum
\ co-signed by the target but NOT including the local peer is refused by §5.5's M6 anyway and
\ proves nothing about R8's guard, and at K-of-N a root the target genuinely signed alongside
\ others still is not the target's SOLE authority.
: ms-granter ( -- a u )
  am-mark { mk }
  [char] m b, 2 4 >be
  s" signers"   tv-text 2drop
    am-mark [char] a b, 2 4 >be
      hashA @ hashA-len @ tv-bytes 2drop
      hashB @ hashB-len @ tv-bytes 2drop
    drop
  s" threshold" tv-text 2drop  2 tv-uint 2drop
  mk am-span ;
: ms-token ( -- ea eu )
  ms-granter { ma mu }
  STAR STAR STAR 0 0 g4 { ga gu }
  am-mark { mk }
  [char] m b, 4 4 >be
  s" grantee"    tv-text 2drop  hashA @ hashA-len @ tv-bytes 2drop
  s" granter"    tv-text 2drop  ma mu bytes,
  s" grants"     tv-text 2drop  am-mark [char] a b, 1 4 >be  ga gu bytes,  drop
  s" created_at" tv-text 2drop  0 tv-uint 2drop
  mk am-span  s" system/capability/token" 2swap ent-make ;
: mint-quorum ( -- )
  ms-token store-dup msTok 2!
  sdA 32 id-init  msTok 2@ drop ent-hash id-sign store-dup msSigA 2!
  sdB 32 id-init  msTok 2@ drop ent-hash id-sign store-dup msSigB 2!
  sdA 32 id-init ;

\ ── included sets (incB is used as the scratch verification bundle; nothing is sent) ──
: badd { ea eu -- }  incB-addr incB-len incB-n  ea eu  inc-add ;
: peers-in ( -- )
  peerA @ peerA-len @ badd  peerB @ peerB-len @ badd  peerC @ peerC-len @ badd ;
\ set1 ( cred-2var sig-2var -- )  the bundle: one credential + its signature + the identities
\ §5.5 resolves. `peerA` stands in for what validate.fs's bundle-build adds as id-peer — the
\ grantee entity, which §5.5's per-link check resolves out of `included` and nowhere else.
: set1 { cv sv -- }  0 incB-n !  cv 2@ badd  sv 2@ badd  peers-in ;
: set-nosig { cv -- }  0 incB-n !  cv 2@ badd  peers-in ;
: set-quorum ( -- )
  0 incB-n !  msTok 2@ badd  msSigA 2@ badd  msSigB 2@ badd  peers-in ;

\ relax-of ( cred-2var sig-2var -- relax-scope relaxed? )  against target B.
: relax-of { cv sv -- rs relaxed }
  cv sv set1
  cv 2@ drop incB-addr incB-len incB-n id-peerid pidB 2@ target-minted-relaxation ;
: no-relax ( -- rs relaxed )  0 false ;

\ gate? ( handler-grant relax-scope relaxed? -- flag )  the PD-2 gate for the standard probe:
\ target = entity://<B>/system/validate/echo, operation = echo, evaluated in A's frame. The
\ pattern is DERIVED through peer-relative-of rather than spelled out, so the composition the
\ handler performs is what the gate is asked about.
: gate? { grant rs relaxed -- flag }
  pidB 2@ P-ECHO tgt-scheme { ta tu }
  id-peerid  pidB 2@  ta tu peer-relative-of  OP-ECHO  grant  rs relaxed
    check-outbound-sub-dispatch ;
\ gate-local? — the same grant, but the target IS the local peer.
: gate-local? { grant rs relaxed -- flag }
  id-peerid  id-peerid  P-ECHO  OP-ECHO  grant  rs relaxed  check-outbound-sub-dispatch ;

\ ══ R4 · R14 · F62 — bootstrap binds the own grant WHERE grant-path-for looks ══
\ grant-count ( pat-a pat-u -- n | -1 when nothing is bound there )
: grant-count { pa pu -- n }
  pa pu grant-path-for store-get-at dup 0= if drop -1 exit then
  token-grants dup 0= if drop -1 exit then
  tv-count ;
: grant-entry0 { pa pu -- g }
  pa pu grant-path-for store-get-at dup 0= if drop 0 exit then
  token-grants dup 0= if drop 0 exit then
  dup tv-count 0= if drop 0 exit then
  0 tv-array-elem ;

: t-install ( -- )
  seeds
  sdA 32 true peer-bootstrap
  SCAFFOLD grant-count 1 =
    s" R4/R14/F62: the scaffold's own grant reads back through grant-path-for" check
  s" system/tree" grant-count 0 =
    s" R14: a handler that never dispatches onward gets an EMPTY grant, not a wide one" check
  SCAFFOLD grant-entry0 { g }
  g 0<> if id-peerid OP-ECHO g s" operations" grant-scope SCOPE-ID matches-scope else false then
    s" R14: the scaffold grant's operations cover `echo`" check
  g 0<> if id-peerid OP-PUT g s" operations" grant-scope SCOPE-ID matches-scope 0= else false then
    s" R14: and NOT `put` — narrow, not `*` (a wide grant makes the BYPASS row unfireable)" check
  g 0<> if g s" peers" grant-scope 0= else false then
    s" R14: `peers` is ABSENT, so §5.2's {include:[local]} default applies and is checked" check
  \ R4's tolerance: the ABSOLUTE spelling §6.6's tree walk answers must reach the SAME key.
  SCAFFOLD grant-path-for store-dup { ka ku }
  id-peerid SCAFFOLD canon grant-path-for ka ku span-eq
    s" R4: the ABSOLUTE pattern does not double the peer segment (same key as peer-relative)" check ;

\ ══ R3 — peer-relative-of ══
: t-peer-relative ( -- )
  s" system/protocol/connect" peer-relative-of s" system/protocol/connect" span-eq
    s" R3: a BARE peer-relative path is unchanged (the INERT case: it returns at the / guard)" check
  s" /system/tree" peer-relative-of s" system/tree" span-eq
    s" R3 ⭐: an ABSOLUTE path whose first segment is NOT a peer-id keeps that segment" check
  pidB 2@ s" system/tree" canon peer-relative-of s" system/tree" span-eq
    s" R3: an absolute path whose first segment IS a peer-id loses exactly that segment" check
  pidB 2@ P-ECHO tgt-scheme peer-relative-of P-ECHO span-eq
    s" R3: entity://<peer>/<path> normalizes to /<peer>/<path> and loses the peer segment" check
  pidB 2@ abs-peer-only peer-relative-of nip 0=
    s" R3: `/<peer>` with no further segment answers the empty remainder" check ;

\ ══ R1 — the carriers ══
: gw ( -- a u )  peerB @ ent->wire ;              \ B's peer entity as a nested wire map
: aw ( -- a u )  peerA @ ent->wire ;
: rl ( params-eaddr -- )  s" reentry_granters" s" reentry_granter" rg-ents rg-n reentry-list ;

: t-carriers ( -- )
  s" reentry_granter" gw pk1 rl
  rg-n @ 1 =  s" R1: the SINGULAR spelling reads as an array of one (transitional)" check
  s" reentry_granters" gw arr1 pk1 rl
  rg-n @ 1 =  s" R1: the PLURAL array spelling is read" check
  s" reentry_granters" gw aw arr2 pk1 rl
  rg-n @ 2 =  s" R1: two members — the input §1.4's K-of-N root rule needs to be drivable" check
  s" reentry_granters" gw  s" not-an-entity" tv-text  arr2 pk1 rl
  rg-n @ 0 =  s" R1 ⭐: one GOOD member + one BAD -> ABSENT, never a silently shorter list" check
  s" reentry_granters" arr0 pk1 rl
  rg-n @ 0 =  s" R1: a PRESENT-but-EMPTY array is absent (partial), not present" check
  s" reentry_granters" s" x" tv-text pk1 rl
  rg-n @ 0 =  s" R1: present-but-not-an-array falls back to the singular (absent here)" check
  empty-params drop rl
  rg-n @ 0 =  s" R1: the key absent and no singular either -> absent" check ;

\ ══ R2 — the all-or-none arm selection ══
: pk3 ( -- pe )                                   \ all three, SINGULAR (what the oracle sends)
  credB 2@ drop ent->wire { ca cu }
  peerB @ ent->wire { ga gu }
  credB-sig 2@ drop ent->wire { sa su }
  am-mark { mk } [char] m b, 3 4 >be
  s" reentry_capability"    tv-text 2drop  ca cu bytes,
  s" reentry_granter"       tv-text 2drop  ga gu bytes,
  s" reentry_cap_signature" tv-text 2drop  sa su bytes,
  mk am-span  TYPE-ANY 2swap ent-make drop ;
: pk3p ( -- pe )                                  \ the same triple, PLURAL
  credB 2@ drop ent->wire { ca cu }
  peerB @ ent->wire arr1 { ga gu }
  credB-sig 2@ drop ent->wire arr1 { sa su }
  am-mark { mk } [char] m b, 3 4 >be
  s" reentry_capability"     tv-text 2drop  ca cu bytes,
  s" reentry_granters"       tv-text 2drop  ga gu bytes,
  s" reentry_cap_signatures" tv-text 2drop  sa su bytes,
  mk am-span  TYPE-ANY 2swap ent-make drop ;

: t-arms ( -- )
  pk3  reentry-read 3 =  s" R2: all three carriers present -> the PRESENTED arm" check
  pk3p reentry-read 3 =  s" R2/R1: the PLURAL spellings also select the presented arm" check
  rg-n @ 1 = rs-n @ 1 = and rc-cap @ 0<> and
    s" R1: and the plural read populated all three carriers" check
  s" reentry_capability" credB 2@ drop ent->wire pk1 reentry-read 1 =
    s" R2 ⭐: only reentry_capability present -> 1, the 400 invalid_params band" check
  empty-params drop reentry-read 0 =
    s" R2: none present -> the AMBIENT arm" check ;

\ ══ R11 — target_peer, with the §6.11 seam's fallback ══
: t-target-peer ( -- )
  0 pidB 2@ conn-set-hello-pid
  0 P-ECHO outbound-target-peer pidB 2@ span-eq
    s" R11 ⭐: a PEER-RELATIVE target falls back to the connection's remote peer" check
  0 pidB 2@ P-ECHO tgt-scheme outbound-target-peer pidB 2@ span-eq
    s" R11: an ABSOLUTE target naming a foreign peer answers that peer" check
  0 0 cells conn-hello-pid-len + !                 \ no remote recorded on this connection
  0 P-ECHO outbound-target-peer id-peerid span-eq
    s" R11: with no remote recorded it degrades to the local peer (the vacuous-pass input)" check
  0 pidB 2@ conn-set-hello-pid ;                   \ restore

\ ══ R7 + R8 — the parameterized root, both arms ══
: t-quorum ( -- )
  set-quorum
  msTok 2@ drop incB-addr incB-len incB-n id-peerid id-peerid verify-chain-rooted-at
    VERDICT-ALLOW =
    s" R8(a): the K-of-2 root DOES verify in the LOCAL frame (§5.5 M3/M4/M6 antecedent)" check
  msTok 2@ drop incB-addr incB-len incB-n id-peerid pidB 2@ verify-chain-rooted-at
    VERDICT-ALLOW <>
    s" R8(b) ⭐: the same co-signed quorum rooted at the TARGET is refused outright" check
  credB credB-sig set1
  credB 2@ drop incB-addr incB-len incB-n id-peerid pidB 2@ verify-chain-rooted-at
    VERDICT-ALLOW =
    s" R8(c): a SINGLE-SIG root minted by the target DOES verify in the target frame" check
  credB 2@ drop incB-addr incB-len incB-n id-peerid id-peerid verify-chain-rooted-at
    VERDICT-ALLOW <>
    s" R7: that same target-minted root is refused in the LOCAL frame (verify-chain intact)" check ;

\ ══ R7 — a THIRD-PARTY mint ══
\ Every fixture above is target-, self- or quorum-minted, so neutering the root-granter == root
\ peer comparison in verify-root-ok's FOREIGN frame (`pa pu ra ru span-eq` made true whenever
\ ra/ru is not local) reddened NOTHING. credThird is minted by C — neither local nor target —
\ for us, with no `peers` scope. The antecedents root the SAME credential at its real minter: it
\ verifies and relaxes, so the refusal for target B is the root check deciding, not "refuses
\ everything". Under that plant the two rule rows turn red and both antecedents stay green.
: t-third-party ( -- )
  credThird credThird-sig set1
  credThird 2@ drop incB-addr incB-len incB-n id-peerid pidC 2@ verify-chain-rooted-at
    VERDICT-ALLOW =
    s" R7 third-party ANTECEDENT: a C-minted chain verifies when rooted at C" check
  credThird 2@ drop incB-addr incB-len incB-n id-peerid pidC 2@ target-minted-relaxation nip
    s" R7 third-party ANTECEDENT: ... and relaxes Dimension 4 for target C" check
  credThird 2@ drop incB-addr incB-len incB-n id-peerid pidB 2@ verify-chain-rooted-at
    VERDICT-ALLOW <>
    s" R7 third-party ⭐: the SAME C-minted chain rooted at target B is refused" check
  credThird credThird-sig relax-of nip 0=
    s" R7 third-party ⭐: ... and presented for target B it relaxes NOTHING" check ;

\ ══ R6 — the merged bundle ══
: t-bundle ( -- )
  credB credB-sig set1
  incB-addr incB-len incB-n credB 2@ drop ent-hash inc-get 0<>
    s" R6: the credential resolves BY CONTENT HASH out of the merged bundle" check
  credB set-nosig
  credB 2@ drop incB-addr incB-len incB-n id-peerid pidB 2@ verify-chain-rooted-at
    VERDICT-ALLOW <>
    s" R6 ⭐: drop the cap signature from the bundle and the chain becomes unverifiable" check
  \ C20 THROUGH bundle-build ITSELF. set1's `peers-in` stands in for the line that adds OUR
  \ identity, so every row above stays green with that line deleted (planted 2026-10-25: 55/55).
  \ Here the inbound `included` is EMPTY and the carriers are exactly what a counterpart ships —
  \ the credential, the target's identity, the signature — so the grantee (us) resolves only if
  \ bundle-build supplied it.
  credB 2@ drop rc-cap !
  peerB @ rg-ents !  1 rg-n !
  credB-sig 2@ drop rs-ents !  1 rs-n !
  0 incA-n !
  incA-addr incA-len incA-n bundle-build
  credB 2@ drop bundle-addr bundle-len bundle-n id-peerid pidB 2@ target-minted-relaxation nip
    s" C20/R6 ⭐: bundle-build supplies OUR identity — a credential minted for us relaxes with an EMPTY inbound included" check
  0 rc-cap !  0 rg-n !  0 rs-n ! ;

\ rev-path-of ( ent -- pa pu )  where cap-revoke binds a marker for this entity's hash.
create rvhex 160 allot
: rev-path-of { e -- pa pu }
  e ent-hash rvhex hexlc { xa xu }  s" revocations/" xa xu cap-abs2 ;

\ ══ R9 — the relaxation, fail-closed per clause ══
: t-relaxation ( -- )
  credB credB-sig relax-of { rs rv }
  rv    s" R9: a target-minted credential verifies and relaxes" check
  rs 0= s" R9: an ABSENT `peers` on the credential relaxes to the granter (the target)" check
  credSelf credSelf-sig set1
  credSelf 2@ drop incB-addr incB-len incB-n id-peerid id-peerid target-minted-relaxation
    nip 0=
    s" R9 ⭐: a SELF-minted credential with target == local relaxes NOTHING (clause 1)" check
  credB credBadSig set1
  credB 2@ drop incB-addr incB-len incB-n id-peerid pidB 2@ target-minted-relaxation
    nip 0=
    s" R9: a credential whose signature does not verify relaxes nothing (not an error)" check
  credElse credElse-sig relax-of nip 0=
    s" R9: a credential granted to SOMEONE ELSE relaxes nothing" check
  set-quorum
  msTok 2@ drop incB-addr incB-len incB-n id-peerid pidB 2@ target-minted-relaxation
    nip 0=
    s" R9/R8: a K-of-N-rooted credential relaxes nothing" check
  \ Clause 3 (§5.1 revocation). verify-link does NOT check revocation on this peer, so clause 3
  \ is NOT discharged inside the walk (C27) and is a live guard of its own — which had no row
  \ (planted away 2026-10-25: 55/55). The antecedent is the first row of this word (credB
  \ relaxes); the marker is then bound on credB's OWN hash, and unbinding it must restore the
  \ relaxation, so the refusal is attributable to the marker and the store is left as found.
  credB 2@ drop rev-path-of  peerB @ peerB-len @  store-bind
  credB credB-sig relax-of nip 0=
    s" R9 ⭐: a REVOKED target-minted credential relaxes nothing (clause 3)" check
  credB 2@ drop rev-path-of store-unbind
  credB credB-sig relax-of nip
    s" R9: ... and the same credential relaxes again once the marker is unbound" check ;

\ ══ R10 — the four-dimension gate ══
\ ⭐ ONE BYPASS ROW PER DIMENSION, and each row WIDENS every dimension it is not testing.
\ Dimension 3's resource target is derived from the same peer-relative target as Dimension 1's
\ pattern, so a D1 row whose `resources` is also narrow is answered by D3 and measures nothing —
\ that is how a four-case table left a whole dimension unmeasured on two peers.
: t-gate ( -- )
  P-ECHO  OP-ECHO  R-ECHO   0 0      hg { gGood }
  P-OTHER OP-ECHO  STAR     0 0      hg { gD1 }
  STAR    OP-PUT   STAR     0 0      hg { gD2 }
  STAR    OP-ECHO  R-OTHER  0 0      hg { gD3 }
  STAR    OP-ECHO  STAR     pidB 2@  hg { gPeers }
  credB credB-sig relax-of { rs rv }
  gGood  rs rv gate?
    s" R10 COMPOSE: a valid credential + a grant that covers the request -> ALLOW" check
  gD1    rs rv gate? 0=
    s" R10 BYPASS/D1 ⭐: the SAME credential, `handlers` does not cover -> REFUSE" check
  gD2    rs rv gate? 0=
    s" R10 BYPASS/D2 ⭐: the SAME credential, `operations` does not cover -> REFUSE" check
  gD3    rs rv gate? 0=
    s" R10 BYPASS/D3 ⭐: the SAME credential, `resources` does not cover -> REFUSE" check
  credC credC-sig relax-of { rs2 rv2 }
  rv2
    s" R10: the third-peer credential DOES verify (so D4's row is not a verification failure)" check
  gGood  rs2 rv2 gate? 0=
    s" R10 BYPASS/D4 ⭐: a valid credential relaxing only to a THIRD peer -> REFUSE" check
  gGood  no-relax gate? 0=
    s" R10 AMBIENT: no credential, foreign target, `peers` absent -> REFUSE" check
  gGood  no-relax gate-local?
    s" R10: no credential, LOCAL target -> ALLOW (D4's absent default is {include:[local]})" check
  gPeers no-relax gate?
    s" R10: no credential, but the grant's own `peers` names the target -> ALLOW" check
  set-quorum
  msTok 2@ drop incB-addr incB-len incB-n id-peerid pidB 2@ target-minted-relaxation
    { rs3 rv3 }
  gGood  rs3 rv3 gate? 0=
    s" R10 quorum: a K-of-N-rooted credential leaves the grant unrelaxed -> REFUSE" check
  0      rs rv gate? 0=
    s" R5: with NO handler grant the sub-dispatch is refused however good the credential" check ;

\ ══ R12 — the ambient arm's outgoing EXECUTE ══
: t-ambient-exec ( -- )
  0 rc-cap !  0 rg-n !  0 rs-n !
  0 pidB 2@ P-ECHO tgt-scheme OP-ECHO empty-map-tv outbound-exec drop { ea }
  ea s" capability" ent-field 0=
    s" R12 ⭐: the AMBIENT arm's EXECUTE omits `capability` entirely (not an empty hash)" check
  credB 2@ drop rc-cap !
  0 pidB 2@ P-ECHO tgt-scheme OP-ECHO empty-map-tv outbound-exec drop { ea2 }
  ea2 s" capability" ent-field 0<>
    s" R12: the PRESENTED arm carries a `capability` field" check
  ea2 s" capability" ent-text credB 2@ drop ent-hash compare 0=
    s" R12: ... and it is the credential's own content hash" check
  0 rc-cap ! ;

\ ══ R2 · R5 · R13 through the HANDLER BODY ══
\ Every arm below refuses BEFORE the §6.11 pump, which is why no socket is needed. The
\ accepting path is deliberately not driven here (it would reach dispatch-outbound and frame
\ out on an unopened fd) — run-s4.sh's reference-peer-gated probe owns that half.
: dp-params { n -- pe }
  am-mark { mk }
  [char] m b,  3 n + 4 >be
  s" target"    tv-text 2drop  pidB 2@ P-ECHO tgt-scheme tv-text 2drop
  s" operation" tv-text 2drop  OP-ECHO tv-text 2drop
  s" value"     tv-text 2drop  am-mark [char] m b, 0 4 >be drop
  n 1 >= if
    s" reentry_capability"    tv-text 2drop  credB 2@ drop ent->wire 2drop
  then
  n 3 >= if
    s" reentry_granter"       tv-text 2drop  peerB @ ent->wire 2drop
    s" reentry_cap_signature" tv-text 2drop  credB-sig 2@ drop ent->wire 2drop
  then
  mk am-span  TYPE-ANY 2swap ent-make drop ;
: mk-exec { pe -- ea }
  s" r1" SCAFFOLD s" dispatch" pe pe ent-len  id-idhash  0 0  wire-execute drop ;
: status-of ( status raddr ru -- status )  2drop ;

: t-handler ( -- )
  SCAFFOLD cur-handler-pattern 2!
  0 pidB 2@ conn-set-hello-pid
  0 incA-n !
  0  1 dp-params mk-exec  incA-addr incA-len incA-n  hnd-validate-dispatch-outbound
    status-of 400 =
    s" R2 ⭐: a PARTIAL credential triple is 400 invalid_params on the handler path" check
  0  0 dp-params mk-exec  incA-addr incA-len incA-n  hnd-validate-dispatch-outbound
    status-of 403 =
    s" R13 ⭐: the gate's refusal is 403, never a transport/gateway class code" check
  SCAFFOLD grant-path-for store-unbind
  0  3 dp-params mk-exec  incA-addr incA-len incA-n  hnd-validate-dispatch-outbound
    status-of 403 =
    s" R5 ⭐: with the handler's own grant UNBOUND, a valid presented request is 403" check
  install-own-grants ;

\ ── the run ──
\ THE FLOOR IS THE SECOND MECHANISM AND IT IS NOT REDUNDANT. A case deleted from run-pd2 keeps
\ pass == total and exits 0 — the shape recorded on smalltalk, whose make targets each printed
\ their own verdict while nothing read it. `swift` took the floor route and `prolog` the
\ exit-code route; this takes both, because there is no wire-observable surface to fall back on.
62 constant PD2-FLOOR

: run-pd2 ( -- )
  0 pass ! 0 total !
  t-install
  t-setup  mint-fixtures  mint-quorum
  t-peer-relative  t-carriers  t-arms  t-target-peer
  t-quorum  t-third-party  t-bundle  t-relaxation  t-gate  t-ambient-exec  t-handler
  cr ." PD2 " pass @ 0 .r ." /" total @ 0 .r cr
  total @ PD2-FLOOR < if
    ." PD2 FLOOR NOT MET: expected at least " PD2-FLOOR 0 .r ."  cases, ran " total @ 0 .r cr
    1 (bye)
  then
  pass @ total @ = if 0 else 1 then (bye) ;
run-pd2
