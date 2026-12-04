/* entity-core-protocol-rexx — §1.4 PD-2 outbound sub-dispatch gate, unit gate
 * (offline, no network, no port).
 *
 * ⛔ THIS FILE IS THE ONLY THING THAT MEASURES THE RULE. §6.8 states the defect's
 * property in terms: "the defect is wire-invisible, because both readings produce a
 * well-formed response and differ only in which authority was consulted." The oracle's
 * `dispatch_outbound_reentry` check going green is NOT evidence for it -- that check is
 * "all sources agree -> allow", one of the two vectors §1.4 says CANNOT discriminate a
 * COMPOSE from a BYPASS. Deleting this step does not turn a number red; it silently stops
 * measuring a security rule. Hence the exit code below and the executed-case FLOOR.
 *
 * What is pinned here, by rule of the 0.8.2.25 -> .31 sweep recipe:
 *   R3  Cap_PeerRelativeOf, including the CONDITIONAL strip
 *   R4  Cap_GrantPathFor, both pattern spellings mapping to one key
 *   R5  the executing handler's own grant: absent -> 403, never a credential fallback
 *   R7  Cap_VerifyChainRootedAt: refusal AND acceptance arms
 *   R8  a multi-signature root never relaxes Dimension 4 (three cases)
 *   R9  the relaxation, fail-closed per clause -- and not as an error
 *   R10 the four-dimension gate: COMPOSE / BYPASS / AMBIENT / quorum
 *   R11 target_peer derivation with the connection-remote fallback
 *   R12 the ambient arm carries no `capability` field
 *   R13 the refusal is 403 capability_denied, never a transport class
 *   R14 the scaffold grant is NARROW (operations == [echo], not * and not empty)
 *   R1/R2 the plural carriers, the singular fallback, and the all-or-none branch
 *
 * EVERY REFUSAL CASE CARRIES AN ACCEPT CONTROL. A deny-only test of an authorization
 * predicate is indistinguishable from one asserting False == False: the fixture could have
 * parsed empty, and then every deny passes for free. §1.4 says the same thing about this
 * rule specifically -- an implementation that passes its own peer id on the presented path
 * "looks implemented and denies everything: it satisfies the refusal case and fails the
 * acceptance case, which is why a check set MUST discriminate both."
 *
 * Usage: rexx <combined> <eccrypto-helper-path>
 */
parse arg eccrypto
numeric digits 200
signal on syntax name Fatal
call Ec_Init
call Crypto_Init eccrypto
EC.!PASS = 0; EC.!FAIL = 0

/* ONE peer and one bare IDENTITY, not two peers. The credential has to be genuinely signed
   BY THE TARGET, because every clause of the relaxation is a real verification -- but the
   target needs no store, no bootstrap and no handlers here, only a keypair to mint and sign
   with. That is also the only shape this substrate supports in one process: a SECOND
   Peer_Create exhausts something in Regina's ADDRESS SYSTEM carrier and the eccrypto helper
   then fails to load its own .so mid-bootstrap (reproduced at HEAD with no test code
   involved, A-RX-005's channel). `lpeer` is us, with the conformance handlers on so the
   §7a scaffold grant exists to gate against. */
lpeer = Peer_Create(copies('11'x, 32), 0, 1)
lident = Peer_Identity(lpeer)
tident = Id_OfSeed(copies('22'x, 32))
LP = Peer_LocalPeer(lpeer)
TP = Id_PeerId(tident)
store = Peer_Store(lpeer)
PAT = 'system/validate/dispatch-outbound'
ABSPAT = '/' || LP || '/' || PAT
ECHO = 'system/validate/echo'
RES = Wire_ResourceTarget('system/handler/' || ECHO)

call Check 'fixture: the two peers have distinct peer_ids', (LP \== TP & Cap_IsPeerId(LP) & Cap_IsPeerId(TP))

/* ══════════ R3 — Cap_PeerRelativeOf, and the CONDITIONAL strip ══════════ */
say '-- R3 peer_relative_of (1.4, 0.8.2.18) --'
call Check 'schemed absolute -> peer-relative', (Cap_PeerRelativeOf('entity://' || TP || '/' || ECHO) == ECHO)
call Check 'absolute -> peer-relative', (Cap_PeerRelativeOf('/' || TP || '/system/tree') == 'system/tree')
call Check 'already peer-relative -> unchanged', (Cap_PeerRelativeOf('system/tree') == 'system/tree')
/* ⭐ THE HALF A GREP CANNOT CONFIRM, and the half that broke two peers: an unconditional
   strip turns a peer-relative system/protocol/connect into protocol/connect and makes every
   self-minted grant unusable WHILE THE HANDSHAKE STAYS GREEN. */
call Check 'a NON-peer-id first segment is NOT stripped (relative)', (Cap_PeerRelativeOf('system/protocol/connect') == 'system/protocol/connect')
call Check 'a NON-peer-id first segment is NOT stripped (leading slash)', (Cap_PeerRelativeOf('/system/protocol/connect') == 'system/protocol/connect')
call Check 'a bare peer segment with no tail -> the empty path', (Cap_PeerRelativeOf('/' || TP) == '')

/* ══════════ R4 — Cap_GrantPathFor tolerates either pattern spelling ══════════ */
say '-- R4 grant_path_for (6.8) --'
gp_rel = Cap_GrantPathFor(LP, PAT)
gp_abs = Cap_GrantPathFor(LP, ABSPAT)
call Check 'peer-relative pattern -> the grant key', (gp_rel == '/' || LP || '/system/capability/grants/' || PAT)
/* §6.6's tree walk answers an ABSOLUTE pattern (store keys are absolute) while the grant
   path is written from the peer-relative one. Concatenating the wrong one DOUBLES the peer
   segment, misses, and fails closed as "no handler grant" -- indistinguishable at the wire
   from a genuine authority refusal. */
call Check 'absolute (what the 6.6 walk answers) does not double the peer segment', (gp_abs == gp_rel)
call Check 'and the key actually resolves in the store', (Store_GetAt(store, gp_abs) \== '')

/* ══════════ R14 — the scaffold grant is NARROW ══════════ */
say '-- R14 the dispatch-outbound own grant is narrow (6.8 / 7a.1) --'
own = Store_GetAt(store, gp_abs)
own_gs = Cap_GrantsOfToken(own)
call Check 'the scaffold handler HAS an own grant (6.8: never absent)', (Lst_Count(own_gs) == 1)
own_ops = Scope_Incl(Grant_Operations(Lst_Item(own_gs, 1)))
own_hnd = Scope_Incl(Grant_Handlers(Lst_Item(own_gs, 1)))
/* ⚠ An EMPTY grant and a WIDE grant fail in OPPOSITE directions and both look fine: empty
   refuses the legitimate probe and goes red at once; wide accepts everything, the smoke
   stays green, and the BYPASS case below cannot fire. The second is the one that ships. */
call Check 'operations include is exactly [echo] -- not * and not empty', (Lst_Count(own_ops) == 1 & Lst_Item(own_ops, 1) == 'echo')
call Check 'handlers include is exactly [system/validate/echo]', (Lst_Count(own_hnd) == 1 & Lst_Item(own_hnd, 1) == ECHO)
/* `peers` ABSENT is deliberate: 5.2's Dimension 4 then defaults to {include:[local]} and is
   STILL CHECKED, which is what leaves the credential something to relax. */
call Check 'peers is ABSENT (so Dimension 4 defaults to local and is still checked)', (Grant_Peers(Lst_Item(own_gs, 1)) == '')
/* The control that keeps "narrow" from meaning "we narrowed everything": a handler that
   never dispatches onward keeps the EMPTY grant. */
tree_grant = Store_GetAt(store, Cap_GrantPathFor(LP, 'system/tree'))
call Check 'a non-dispatching handler keeps an EMPTY own grant', (tree_grant \== '' & Lst_Count(Cap_GrantsOfToken(tree_grant)) == 0)

/* ══════════ fixtures: the credentials ══════════ */
/* THE TARGET MINTS IT, naming US as grantee, with NO `peers` scope -- so absent resolves to
   the granter and means "you may dispatch back to me" (1.4). The session capability is the
   WRONG credential here: its granter is the responder, not the target, so under R9 it
   relaxes nothing. */
cred      = MkCred('echo')                     /* in-scope only */
cred_wide = MkCred('echo reentry-oos-probe')   /* ALSO covers the out-of-scope op */
bundle      = CredBundle(cred)
bundle_wide = CredBundle(cred_wide)
relax      = Cap_TargetMintedRelaxation(LP, TP, store, cred, bundle)
relax_wide = Cap_TargetMintedRelaxation(LP, TP, store, cred_wide, bundle_wide)

/* ══════════ R7 — chain verification parameterized by the expected ROOT granter ══════════ */
say '-- R7 verify_chain_rooted_at (1.4, 0.8.2.18) --'
/* BOTH ARMS, because the refusal alone passes a stub that denies everything. */
call Check 'ACCEPT: a target-minted single-sig root verifies in the TARGET frame', (Cap_VerifyChainRootedAt(LP, TP, store, cred, bundle) == 'ALLOW')
call Check 'REFUSE: the same credential does NOT verify rooted at the LOCAL peer', (Cap_VerifyChainRootedAt(LP, LP, store, cred, bundle) == 'DENY')
/* The 4-argument name must keep meaning "rooted at local" with no edit at any call site. */
call Check 'the 4-arg Cap_VerifyChain still means rooted-at-LOCAL', (Cap_VerifyChain(LP, store, cred, bundle) == 'DENY')
own_m = Peer_MintToken(lpeer, Id_IdHash(tident), Lst_Add('', Cap_Grant(_pl(ECHO), _pl('*'), _pl('echo'), '')), '')
own_cred = Minted_Token(own_m)
own_bundle = Lst_Add(Lst_Add(Lst_Add('', own_cred), Id_PeerEntity(lident)), Minted_Sig(own_m))
own_bundle = Lst_Add(own_bundle, Id_PeerEntity(tident))
call Check 'ACCEPT control: a LOCALLY-minted root still verifies in the local frame', (Cap_VerifyChain(LP, store, own_cred, own_bundle) == 'ALLOW')

/* ══════════ R8 — a MULTI-SIGNATURE (K-of-N) root NEVER relaxes Dimension 4 ══════════ */
say '-- R8 a multi-signature root never relaxes Dimension 4 (1.4, 0.8.2.19) --'
/* ⭐ THE DISCRIMINATING INPUT IS A CO-SIGNED ROOT, not an unsigned one: at K-of-N with N>K a
   root the target GENUINELY SIGNED alongside others still is not the target's sole
   authority. A peer that probes only *listed but not signed* finds it correctly refused and
   wrongly concludes the branch is sound. Three cases, and (a) + (c) are what distinguish
   "correctly refuses a quorum" from "refuses everything". */
qcap = MkQuorumCred()
qbundle = QuorumBundle(qcap)
/* (a) the ANTECEDENT: the same quorum DOES verify in the local frame, so the refusal in (b)
       is attributable to the frame and not to a broken fixture. */
call Check '(a) antecedent: the K-of-2 quorum verifies in the LOCAL frame', (Cap_VerifyChain(LP, store, qcap, qbundle) == 'ALLOW')
/* (b) the same quorum rooted at the TARGET is refused OUTRIGHT. */
call Check '(b) the same quorum rooted at the TARGET is REFUSED', (Cap_VerifyChainRootedAt(LP, TP, store, qcap, qbundle) == 'DENY')
call Check '(b) and it therefore relaxes NOTHING', \Relax_Ok(Cap_TargetMintedRelaxation(LP, TP, store, qcap, qbundle))
/* (c) a SINGLE-SIGNATURE root minted by the target DOES relax -- without this, (b) is
       satisfied by a peer that refuses every credential. */
call Check '(c) a single-signature target-minted root DOES relax', Relax_Ok(relax)

/* ══════════ R9 — the relaxation, fail-closed per clause, and NOT as an error ══════════ */
say '-- R9 target-minted relaxation (1.4) --'
call Check 'the relaxation value covers the TARGET (absent peers -> the granter)', Cap_MatchesScope(LP, TP, Relax_Scope(relax), 'id')
call Check 'and the PAIR is readable: flag and scope do not collapse', (Relax_Ok(relax) & Relax_Scope(relax) \== '')
/* clause 1 */
call Check 'target == local relaxes nothing (the default already covers it)', \Relax_Ok(Cap_TargetMintedRelaxation(LP, LP, store, cred, bundle))
/* clause 2, the signature half: the cap signature dropped from the bundle -- the chain must
   become unverifiable, which is R6's negative as well as R9's. */
call Check 'drop the cap signature from the bundle -> the chain is unverifiable -> relaxes nothing', ,
  \Relax_Ok(Cap_TargetMintedRelaxation(LP, TP, store, cred, Lst_Add(Lst_Add('', cred), Id_PeerEntity(tident))))
/* clause 4 */
other = MkCredTo(Id_IdHash(tident))
call Check 'a credential granted to SOMEONE ELSE relaxes nothing', \Relax_Ok(Cap_TargetMintedRelaxation(LP, TP, store, other, CredBundle(other)))
/* clause 3 */
call Store_Bind store, '/' || LP || '/system/capability/revocations/' || Hexlc(Ent_Hash(cred_wide)), Ent_Make('system/capability/revocation', Ecf_Map('token', Ecf_Bytes(Ent_Hash(cred_wide))))
call Check 'a REVOKED credential relaxes nothing', \Relax_Ok(Cap_TargetMintedRelaxation(LP, TP, store, cred_wide, bundle_wide))
call Store_Unbind store, '/' || LP || '/system/capability/revocations/' || Hexlc(Ent_Hash(cred_wide))
relax_wide = Cap_TargetMintedRelaxation(LP, TP, store, cred_wide, bundle_wide)
call Check 'un-revoked again, the same credential relaxes (the revocation control)', Relax_Ok(relax_wide)
/* ⚠ FAILING A CLAUSE IS A VERDICT, NOT AN EXCEPTION -- and on this substrate that is
   load-bearing: Cap_VerifyChain raises UNRESOLVABLE_GRANTEE through EC.!EXC, which
   Peer_Dispatch maps to 401 AFTER the handler returns. A leaked flag would rewrite this
   handler's 403 into a 401 about a request nobody made. */
call Throw_Clear
badgrantee = MkCredTo(copies('00'x, 33))
call Check 'an unresolvable grantee relaxes nothing', \Relax_Ok(Cap_TargetMintedRelaxation(LP, TP, store, badgrantee, CredBundle(badgrantee)))
call Check 'and the peer-layer THROW FLAG is not leaked (no 401 for a refused relaxation)', (EC.!EXC == '')

/* ══════════ R10 — the four-dimension gate ══════════ */
say '-- R10 the four-dimension gate (1.4 PD-2 / 6.8) --'
/* COMPOSE: a valid credential and a handler grant that covers the request. */
call Check 'COMPOSE: valid credential + covering handler grant -> ALLOW', Cap_CheckOutboundSubDispatch(LP, TP, ECHO, 'echo', own, RES, relax)
/* ⭐ BYPASS: the SAME credential, an operation the handler grant does NOT cover. This is the
   ONLY vector that separates a compose from a bypass -- both obvious vectors pass a peer
   whose credential path steers past its own grant. The credential COVERS this operation, so
   a refusal here is attributable to the handler grant and to nothing else. */
call Check 'BYPASS control: the SAME credential allows the IN-SCOPE op', Cap_CheckOutboundSubDispatch(LP, TP, ECHO, 'echo', own, RES, relax_wide)
call Check 'BYPASS: a covering credential + an op the GRANT does not cover -> REFUSE', \Cap_CheckOutboundSubDispatch(LP, TP, ECHO, 'reentry-oos-probe', own, RES, relax_wide)
/* AMBIENT: no credential, foreign target, a grant naming no peers -> refuse on Dimension 4. */
call Check 'AMBIENT: no credential, foreign target, grant names no peers -> REFUSE', \Cap_CheckOutboundSubDispatch(LP, TP, ECHO, 'echo', own, RES, Relax_None())
call Check 'AMBIENT control: the LOCAL target passes on the absent-peers default', Cap_CheckOutboundSubDispatch(LP, LP, ECHO, 'echo', own, RES, Relax_None())
/* A CREDENTIAL IS NOT A GRANT: with no handler grant there is nothing to supply D1-D3, so
   the best credential in the world does not authorize the dispatch. */
call Check 'an EMPTY handler grant refuses even a valid credential (a credential is not a grant)', \Cap_CheckOutboundSubDispatch(LP, TP, ECHO, 'echo', tree_grant, RES, relax)
/* The other two dimensions, one refusal each, so the gate is not passing on D2+D4 alone. */
call Check 'D1: a handler pattern outside the grant -> REFUSE', \Cap_CheckOutboundSubDispatch(LP, TP, 'system/tree', 'echo', own, RES, relax)
call Check 'D3: a resource target outside the grant -> REFUSE', \Cap_CheckOutboundSubDispatch(LP, TP, ECHO, 'echo', own, Wire_ResourceTarget('system/handler/system/tree'), relax)

/* ══════════ R1 / R2 / R5 / R11 / R12 / R13 — driven through the handler ══════════ */
say '-- R1/R2/R5/R11/R13 through Hnd_DispatchOutbound --'
SCHEMED = 'entity://' || TP || '/' || ECHO
/* R13 + the AMBIENT arm end to end. 403 capability_denied, never 503: surfacing a
   transport class code would launder an authorization verdict into a route fault. */
call Check 'AMBIENT, foreign target -> 403 (not 503, not 200)', (DStatus(SCHEMED, 'echo', '', 'none', '') == 403)
call Check 'AMBIENT, foreign target -> the code is capability_denied', (DCode(SCHEMED, 'echo', '', 'none', '') == 'capability_denied')
/* PRESENTED: the gate passes, so the refusal that follows is the SEAM (no live reentry
   connection in a unit test) -- 503 here means "got past the gate", which is what makes the
   403s above attributable to the gate. */
call Check 'PRESENTED with the PLURAL carriers -> past the gate (503 seam, not 403)', (DStatus(SCHEMED, 'echo', cred, 'plural', '') == 503)
/* ⛔ R1's TRANSITIONAL fallback: the pinned oracle sends the SINGULAR names, and a
   plural-only peer reads the triple as absent there, takes the ambient arm and refuses. */
call Check 'PRESENTED with the SINGULAR spelling -> past the gate (the transitional fallback)', (DStatus(SCHEMED, 'echo', cred, 'singular', '') == 503)
/* R10's BYPASS on the wire-facing path, with the covering credential. */
call Check 'BYPASS through the handler: an out-of-scope op -> 403 capability_denied', (DCode(SCHEMED, 'reentry-oos-probe', cred_wide, 'plural', '') == 'capability_denied')
/* R2: ALL-OR-NONE. */
call Check 'a PARTIAL triple (capability only) -> 400 invalid_params', (DStatus(SCHEMED, 'echo', cred, 'caponly', '') == 400)
call Check 'and its code is invalid_params, not a 403', (DCode(SCHEMED, 'echo', cred, 'caponly', '') == 'invalid_params')
call Check 'an EMPTY granters array counts as ABSENT, so the triple is partial -> 400', (DStatus(SCHEMED, 'echo', cred, 'emptyarr', '') == 400)
call Check 'a missing `value` is its own 400 invalid_params', (DStatus(SCHEMED, 'echo', cred, 'plural', 'NOVALUE') == 400)
/* R5: the executing handler's own grant is absent -> refuse, never fall back to the
   credential. The pattern below has no grant bound anywhere. */
call Check 'NO handler grant -> 403 capability_denied, never the credential as a fallback', ,
  (DStatusAt(SCHEMED, 'echo', cred, 'plural', '', '/' || LP || '/system/validate/nosuch') == 403)
/* R11: a PEER-RELATIVE target over a live reentry connection. extract_peer answers the
   LOCAL peer there, so without the connection-remote fallback Dimension 4 is tested against
   ourselves, passes vacuously on {include:[local]}, and a BYPASS reads as a compose. */
call Check 'R11: peer-relative target + a remote on the connection -> the AMBIENT arm still refuses', (DStatusConn(ECHO, 'echo', '', 'none', '', TP) == 403)
call Check 'R11 control: the same input WITH a covering credential gets past the gate', (DStatusConn(ECHO, 'echo', cred, 'plural', '', TP) == 503)
call Check 'R11 control: with NO remote on the connection the target IS local, and local is allowed', (DStatus(ECHO, 'echo', '', 'none', '') == 503)

/* ══════════ R12 — the ambient arm carries NO `capability` field ══════════ */
say '-- R12 the ambient arm omits `capability` entirely (5.2) --'
/* An EMPTY value will not do: §5.2 reads a present field resolving to nothing as an
   UNRESOLVABLE capability (401), a different verdict from its absence. On this substrate
   there is a second edge -- a zero-length item in the packed `included` list would emit an
   empty-byte-string key in the envelope map. */
amb = Wire_MakeExecute('r-amb', SCHEMED, 'echo', Wire_EmptyParams(), Id_IdHash(lident), '', RES)
call Check 'no capability -> the EXECUTE carries no `capability` field at all', \Ecf_Has(Ent_DataMap(amb), 'capability')
pres = Wire_MakeExecute('r-pres', SCHEMED, 'echo', Wire_EmptyParams(), Id_IdHash(lident), Ent_Hash(cred), RES)
call Check 'control: with a capability the field IS present', Ecf_Has(Ent_DataMap(pres), 'capability')

say ''
say '=== PD-2 (1.4 / 6.8):' EC.!PASS 'pass /' EC.!FAIL 'fail ==='
/* ASSERT THE COUNT, not merely that nothing failed: a gate that examined zero cases prints
   the same word as one that examined every case. Raise the floor when cases are added. */
if EC.!PASS + EC.!FAIL < 55 then do
  say 'FAIL: only' (EC.!PASS + EC.!FAIL) 'cases executed; the suite lost cases'
  exit 1
end
if EC.!FAIL > 0 then exit 1
exit 0

Fatal:
  say 'FATAL SYNTAX rc='rc' line='sigl' ('errortext(rc)')'
  say '  ->' condition('D')
  exit 3

Check: procedure expose EC.
  parse arg name, cond
  if cond then do; EC.!PASS = EC.!PASS + 1; say '  [PASS]' name; end
  else do; EC.!FAIL = EC.!FAIL + 1; say '  [FAIL]' name; end
  return

/* _pl -- a packed list from space-separated words ('' -> the empty list). Same semantics as
   peer.rex's, which classic Rexx shadows with this one (first label of a duplicated name
   wins); keeping them identical is what makes the shadowing harmless. */
_pl: procedure
  parse arg words
  l = ''
  do i = 1 to words(words)
    l = Lst_Add(l, word(words, i))
  end
  return l

/* ── credential fixtures ── */

/* MkCred -- a reentry credential MINTED BY THE TARGET, naming US as grantee, granting the
   given operations on the target's own echo handler, with NO `peers` scope (absent -> the
   granter -> "you may dispatch back to me"). Built by hand rather than through
   Peer_MintTokenAt because the target is an identity here, not a peer -- the shape is the
   same §4.4 token either way. */
MkCred: procedure expose EC. tident lident TP ECHO
  parse arg ops
  return MkCredOps(Id_IdHash(lident), ops)
MkCredTo: procedure expose EC. tident lident TP ECHO
  parse arg grantee_hash
  return MkCredOps(grantee_hash, 'echo')
MkCredOps: procedure expose EC. tident TP ECHO
  parse arg grantee_hash, ops
  g = Cap_Grant(_pl(ECHO), _pl('/' || TP || '/' || ECHO), _pl(ops), '')
  m = Ecf_Map('granter', Ecf_Bytes(Id_IdHash(tident)), 'grantee', Ecf_Bytes(grantee_hash))
  m = Ecf_MapPut(m, 'grants', Ecf_Array(Lst_Add('', g)))
  m = Ecf_MapPut(m, 'created_at', Ecf_Int(Cap_NowMs()))
  return Ent_Make('system/capability/token', m)

/* CredBundle -- §7a.2a's merged bundle for one credential: the credential, its GRANTER
   identity and its signature. Keyed by content hash by construction on this substrate --
   `included` is a packed list and Cap_Resolve scans it by Ent_Hash. */
CredBundle: procedure expose EC. tident lident
  parse arg c
  b = Lst_Add('', c)
  b = Lst_Add(b, Id_PeerEntity(tident))
  b = Lst_Add(b, Id_PeerEntity(lident))
  b = Lst_Add(b, FixSig(c))
  return b

/* The signature for a fixture credential, re-signed by the granter (tpeer) on demand rather
   than cached in a global, so a bundle can never be assembled from a stale one. */
FixSig: procedure expose EC. tident
  parse arg c
  return Id_Sign(tident, c)

/* MkQuorumCred -- a §3.6 K-of-2 multi-granter ROOT whose signer set is {local, target} and
   which BOTH have signed. Co-signed on purpose: a root the target genuinely signed
   alongside others is still not the target's SOLE authority. */
MkQuorumCred: procedure expose EC. lident tident TP ECHO
  signers = Lst_Add(Lst_Add('', Ecf_Bytes(Id_IdHash(lident))), Ecf_Bytes(Id_IdHash(tident)))
  mg = Ecf_Map('signers', Ecf_Array(signers), 'threshold', Ecf_Int(2))
  g = Cap_Grant(_pl(ECHO), _pl('/' || TP || '/' || ECHO), _pl('echo'), '')
  m = Ecf_Map('granter', mg, 'grantee', Ecf_Bytes(Id_IdHash(lident)))
  m = Ecf_MapPut(m, 'grants', Ecf_Array(Lst_Add('', g)))
  m = Ecf_MapPut(m, 'created_at', Ecf_Int(Cap_NowMs()))
  return Ent_Make('system/capability/token', m)

QuorumBundle: procedure expose EC. lident tident
  parse arg q
  b = Lst_Add('', q)
  b = Lst_Add(b, Id_PeerEntity(lident))
  b = Lst_Add(b, Id_PeerEntity(tident))
  b = Lst_Add(b, Id_Sign(lident, q))
  b = Lst_Add(b, Id_Sign(tident, q))
  return b

/* ── driving the handler ──
 *
 * `spelling` selects the carrier shape: none | plural | singular | caponly (capability with
 * both other keys absent) | emptyarr (capability + signatures + an EMPTY granters array).
 * `novalue` == 'NOVALUE' omits the relayed `value`. */
DParams: procedure expose EC. tident
  parse arg target, op, c, spelling, novalue
  m = Ecf_Map('target', Ecf_Str(target), 'operation', Ecf_Str(op))
  if novalue \== 'NOVALUE' then m = Ecf_MapPut(m, 'value', Ecf_Map('value', Ecf_Str('pd2-probe')))
  if spelling == 'none' then return Ent_Make('primitive/any', m)
  m = Ecf_MapPut(m, 'reentry_capability', Ent_ToCbor(c))
  if spelling == 'caponly' then return Ent_Make('primitive/any', m)
  sg = Ent_ToCbor(Id_PeerEntity(tident))
  ss = Ent_ToCbor(FixSig(c))
  select
    when spelling == 'singular' then do
      m = Ecf_MapPut(m, 'reentry_granter', sg)
      m = Ecf_MapPut(m, 'reentry_cap_signature', ss)
    end
    when spelling == 'emptyarr' then do
      m = Ecf_MapPut(m, 'reentry_granters', Ecf_Array(''))
      m = Ecf_MapPut(m, 'reentry_cap_signatures', Ecf_Array(Lst_Add('', ss)))
    end
    otherwise do
      m = Ecf_MapPut(m, 'reentry_granters', Ecf_Array(Lst_Add('', sg)))
      m = Ecf_MapPut(m, 'reentry_cap_signatures', Ecf_Array(Lst_Add('', ss)))
    end
  end
  return Ent_Make('primitive/any', m)

/* DOut -- one Hnd_DispatchOutbound call with an explicit owning handler pattern and an
   optional remote peer_id on the connection (the §6.11 reentry seam's destination). */
DOut: procedure expose EC. lpeer LP ABSPAT tident
  parse arg target, op, c, spelling, novalue, pattern, remote
  if pattern == '' then pattern = ABSPAT
  conn = Conn_New()
  if remote \== '' then call Conn_Set conn, 'hello_peer_id', remote
  pe = DParams(target, op, c, spelling, novalue)
  exec = Wire_MakeExecute('r-pd2', ABSPAT, 'dispatch', pe, '', '', Wire_ResourceTarget('system/handler/' || ABSPAT))
  ctx = Ctx_Make(conn, '', Env_Make(exec, ''), pattern)
  return Hnd_DispatchOutbound(lpeer, 'dispatch', ctx)

DStatus: procedure expose EC. lpeer LP ABSPAT tident
  parse arg target, op, c, spelling, novalue
  return Out_Status(DOut(target, op, c, spelling, novalue, '', ''))
DCode: procedure expose EC. lpeer LP ABSPAT tident
  parse arg target, op, c, spelling, novalue
  return Ent_Text(Out_Result(DOut(target, op, c, spelling, novalue, '', '')), 'code')
DStatusAt: procedure expose EC. lpeer LP ABSPAT tident
  parse arg target, op, c, spelling, novalue, pattern
  return Out_Status(DOut(target, op, c, spelling, novalue, pattern, ''))
DStatusConn: procedure expose EC. lpeer LP ABSPAT tident
  parse arg target, op, c, spelling, novalue, remote
  return Out_Status(DOut(target, op, c, spelling, novalue, '', remote))
