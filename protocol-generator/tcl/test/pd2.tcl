# entity-core-protocol-tcl — §1.4 PD-2 unit gate (offline, NO network, no socket).
#
# THIS IS THE ONLY THING THAT MEASURES THE RULE. §1.4's outbound sub-dispatch gate closes a
# defect §6.8 states is WIRE-INVISIBLE — "both readings produce a well-formed response and
# differ only in which authority was consulted" — so the oracle's `dispatch_outbound_*`
# checks going green is not evidence for it, and `tools/arc-probe` files the PD-2 arm under
# `notDriven` ("needs a second peer"). Deleting this step does not turn a number red; it
# SILENTLY STOPS MEASURING A SECURITY RULE.
#
# THE WHOLE HANDLER IS DRIVEN HERE, NOT JUST THE PREDICATE, and without a socket: a conn
# handle is plain peer state (src/conn.tcl), so the §6.11 outbound seam is a command prefix
# this file installs itself. That buys the four §1.4 cases END TO END — through the params
# read, the all-or-none test, the own-grant resolution, the merged bundle and the
# relaxation — with the captured outgoing EXECUTE available for the ambient-arm assertion
# the wire would otherwise be needed for.
#
# EVERY REFUSAL CASE CARRIES AN ACCEPT CASE. §1.4 says why in terms: "An implementation that
# passes its own peer id on this path has an arm that LOOKS IMPLEMENTED AND DENIES
# EVERYTHING: it satisfies the refusal case and fails the acceptance case, which is why a
# check set MUST discriminate both (§9.1)." A deny-only suite is indistinguishable from one
# asserting False == False.
#
# Usage (in container): LD_LIBRARY_PATH=<codec-build> tclsh test/pd2.tcl <shim.so>

set here [file dirname [file normalize [info script]]]
set root [file dirname $here]
load [lindex $argv 0] Entitycorecrypto
source $root/src/entity_core.tcl

set ::pass 0; set ::fail 0
proc check {name cond} {
    if {[uplevel 1 [list expr $cond]]} { incr ::pass; puts "  \[PASS\] $name" } \
    else       { incr ::fail; puts "  \[FAIL\] $name  <- $cond" }
}

namespace import ::entity::core::ecf::*
set C ::entity::core::capability
set E ::entity::core::entity
set P ::entity::core::peer

proc seed {b} { return [string repeat [binary format c $b] 32] }

# Three peers: LOCAL is the dispatching peer (--validate, so the §7a scaffold is installed),
# TARGET is the peer the sub-dispatch is aimed at, THIRD is a bystander used to build a
# credential granted to someone else.
set local_h  [$P\::create [seed 0x51] 0 1]
set target_h [$P\::create [seed 0x52] 0 1]
set third_h  [$P\::create [seed 0x53] 0 1]
set LP [$P\::local_peer $local_h]
set TP [$P\::local_peer $target_h]
set XP [$P\::local_peer $third_h]
set LSTORE [$P\::store $local_h]
set LID [$P\::identity $local_h]
set TID [$P\::identity $target_h]
set XID [$P\::identity $third_h]

# ── fixtures ──────────────────────────────────────────────────────────────────

# A one-grant scope set, each dimension a Tcl list of include patterns ("" omits `peers`).
proc grant1 {handlers resources operations {peers ""}} {
    return [::entity::core::capability::grant $handlers $resources $operations $peers]
}

# The NARROW target-minted reentry credential §1.4's Presented arm describes: minted by the
# TARGET, naming the dispatching peer as `grantee`, and carrying NO `peers` scope so absent
# resolves to the granter — "you may dispatch back to me".
proc mint_reentry {minter_h grantee_hash {grants ""}} {
    if {$grants eq ""} {
        set grants [list [grant1 {system/validate/echo} \
            {system/handler/system/validate/echo} {echo}]]
    }
    return [::entity::core::peer::mint_token $minter_h $grantee_hash $grants ""]
}

# The bundle §7a.2a requires: envelope `included` (empty here) plus the credential, its
# granters and its signatures, EVERY MEMBER KEYED BY CONTENT HASH.
proc bundle_of {args} {
    set out {}
    foreach e $args { lappend out [::entity::core::envelope::inc $e] }
    return $out
}

# A §3.6 K-of-N multi-granter root token co-signed by BOTH signers. The discriminating input
# for R8 is a CO-SIGNED root, not an unsigned one: at K-of-N with N>K a root the target
# genuinely signed alongside others still is not the target's SOLE authority, so a probe that
# only tries "listed but not signed" finds it correctly refused and wrongly concludes the
# branch is sound.
proc mint_quorum {ident_a ident_b grantee_hash grants} {
    set granter [::entity::core::ecf::map \
        signers [::entity::core::ecf::tarray [list \
            [::entity::core::ecf::bstr [dict get $ident_a id_hash]] \
            [::entity::core::ecf::bstr [dict get $ident_b id_hash]]]] \
        threshold [::entity::core::ecf::tint 2]]
    set tok [::entity::core::entity::make system/capability/token [::entity::core::ecf::map \
        granter    $granter \
        grantee    [::entity::core::ecf::bstr $grantee_hash] \
        grants     [::entity::core::ecf::tarray $grants] \
        created_at [::entity::core::ecf::tint [::entity::core::capability::now_ms]]]]
    return [dict create token $tok \
        sig_a [::entity::core::identity::sign $ident_a $tok] \
        sig_b [::entity::core::identity::sign $ident_b $tok]]
}

# ══════════════════════════════════════════════════════════════════════════════
# R3 — peer_relative_of: the CONDITIONAL strip (§1.4 [MUST], 0.8.2.18)
# ══════════════════════════════════════════════════════════════════════════════
puts "-- R3 peer_relative_of (1.4 Dimension 1's input) --"

check "peer-relative passes through" \
    {[$C\::peer_relative_of system/validate/echo] eq "system/validate/echo"}
check "absolute form drops the peer segment" \
    {[$C\::peer_relative_of "/$TP/system/tree"] eq "system/tree"}
check "schemed form drops scheme AND peer segment" \
    {[$C\::peer_relative_of "entity://$TP/system/tree"] eq "system/tree"}
# THE HALF A GREP CANNOT CONFIRM, and the half that broke `smalltalk` and `forth`: an
# unconditional strip turns system/protocol/connect into protocol/connect and makes every
# self-minted grant unusable WHILE THE HANDSHAKE STAYS GREEN.
check "a NON-peer-id first segment is NOT stripped (bare)" \
    {[$C\::peer_relative_of system/protocol/connect] eq "system/protocol/connect"}
check "a NON-peer-id first segment is NOT stripped (leading slash)" \
    {[$C\::peer_relative_of /system/protocol/connect] eq "system/protocol/connect"}
check "a bare peer id alone yields the empty path" \
    {[$C\::peer_relative_of "/$TP"] eq ""}

# ══════════════════════════════════════════════════════════════════════════════
# R4 — grant_path_for: tolerant of EITHER pattern spelling (§6.8)
# ══════════════════════════════════════════════════════════════════════════════
puts "-- R4 grant_path_for (6.8's grant key) --"

set gp_rel [$C\::grant_path_for $LP system/validate/dispatch-outbound]
set gp_abs [$C\::grant_path_for $LP "/$LP/system/validate/dispatch-outbound"]
check "peer-relative pattern builds the 6.8 key" \
    {$gp_rel eq "/$LP/system/capability/grants/system/validate/dispatch-outbound"}
# §6.6's tree walk answers an ABSOLUTE pattern because store keys are absolute — and that
# is exactly what ctx.handler_pattern carries on this peer. Concatenating it unstripped
# doubles the peer segment, misses, and fails closed as "no handler grant", which is
# indistinguishable at the wire from a genuine authority refusal.
check "absolute (what 6.6's tree walk answers) does not double the peer segment" \
    {$gp_abs eq $gp_rel}
# The ACCEPT assertion: the key a bootstrapped peer actually bound resolves through it.
check "the key resolves in a bootstrapped peer's store" \
    {[::entity::core::store::get_at $LSTORE $gp_abs] ne ""}

# ══════════════════════════════════════════════════════════════════════════════
# R14 — the scaffold handler's own grant is NARROW (GUIDE-CONFORMANCE 7a.1)
# ══════════════════════════════════════════════════════════════════════════════
puts "-- R14 own_grants_for (the scaffold grant's narrowness) --"

set own_grant [::entity::core::store::get_at $LSTORE $gp_abs]
set og [lindex [$C\::grants_of_token $own_grant] 0]
# AN EMPTY GRANT AND A WIDE GRANT FAIL IN OPPOSITE DIRECTIONS AND BOTH LOOK FINE. Empty →
# the gate refuses the legitimate probe, loudly. Wide → the gate accepts everything and the
# BYPASS case below cannot fire. The second is the one that ships, so assert the VALUE.
check "the dispatch-outbound grant is non-empty" {[llength [$C\::grants_of_token $own_grant]] == 1}
check "operations include is exactly {echo}, not * and not empty" \
    {[dict get $og operations] eq [dict create incl {echo} excl {}]}
check "handlers include is exactly {system/validate/echo}" \
    {[dict get $og handlers] eq [dict create incl {system/validate/echo} excl {}]}
check "resources include is exactly the echo handler entity" \
    {[dict get $og resources] eq [dict create incl {system/handler/system/validate/echo} excl {}]}
# `peers` ABSENT is load-bearing: §5.2's Dimension 4 then defaults to {include: [local]} and
# IS STILL CHECKED, which is what makes the ambient arm refuse a foreign target at all.
check "peers is ABSENT (so Dimension 4 defaults to local and is still checked)" \
    {[dict get $og peers] eq ""}
# A handler that never dispatches onward keeps the EMPTY grant.
check "a non-dispatching handler's grant stays empty" \
    {[llength [$C\::grants_of_token [::entity::core::store::get_at $LSTORE \
        "/$LP/system/capability/grants/system/validate/echo"]]] == 0}
check "own_grants_for is a TABLE, not a default (system/tree → empty)" \
    {[llength [$P\::own_grants_for system/tree]] == 0}

# ══════════════════════════════════════════════════════════════════════════════
# R1 — the reentry carriers are ARRAYS, singular = an array of one (7a.1)
# ══════════════════════════════════════════════════════════════════════════════
puts "-- R1 entity_list_field (7a.1's plural carriers) --"

set g_entity [dict get $TID peer_entity]
set p_plural [$E\::make primitive/any [::entity::core::ecf::map \
    reentry_granters [tarray [list [$E\::to_cbor $g_entity]]]]]
set p_singular [$E\::make primitive/any [::entity::core::ecf::map \
    reentry_granter [$E\::to_cbor $g_entity]]]
set p_bad [$E\::make primitive/any [::entity::core::ecf::map \
    reentry_granters [tarray [list [$E\::to_cbor $g_entity] [tstr "not-an-entity"]]]]]
set p_none [$E\::make primitive/any [emptymap]]

check "plural array of one decodes to one entity" \
    {[llength [$E\::entity_list_field $p_plural reentry_granters reentry_granter]] == 1
     && [$E\::hash [lindex [$E\::entity_list_field $p_plural reentry_granters reentry_granter] 0]]
        eq [$E\::hash $g_entity]}
check "the SINGULAR spelling is still read, as a list of one (transitional)" \
    {[llength [$E\::entity_list_field $p_singular reentry_granters reentry_granter]] == 1}
# A MALFORMED ARRAY IS ABSENT, NEVER A SILENTLY SHORTER LIST — otherwise the all-or-none
# test below reads a partial credential as a complete one.
check "an array with a non-decoding member reports ABSENT, not a shorter list" \
    {[llength [$E\::entity_list_field $p_bad reentry_granters reentry_granter]] == 0}
check "neither spelling present -> empty" \
    {[llength [$E\::entity_list_field $p_none reentry_granters reentry_granter]] == 0}

# ══════════════════════════════════════════════════════════════════════════════
# R7 + R8 — rooted-at chain verification; a MULTI-SIGNATURE root never relaxes D4
# ══════════════════════════════════════════════════════════════════════════════
puts {-- R7/R8 verify_capability_chain_rooted_at (1.4 MUST 0.8.2.19) --}

set narrow [list [grant1 {system/validate/echo} {system/handler/system/validate/echo} {echo}]]

# (c) A single-signature root minted by the TARGET verifies in the TARGET's frame …
set cred [mint_reentry $target_h [dict get $LID id_hash]]
set cred_tok [dict get $cred token]
set cred_bundle [bundle_of $cred_tok [dict get $TID peer_entity] \
    [dict get $cred signature] [dict get $LID peer_entity]]
check "single-sig TARGET-minted root VERIFIES rooted at the target (the acceptance case)" \
    {[$C\::verify_capability_chain_rooted_at $LP $TP $LSTORE $cred_tok $cred_bundle] eq "ALLOW"}
# … and is still refused in the LOCAL frame, which is §5.5's unchanged root-trust rule and
# the reason the parameter had to exist at all.
check "the same root is REFUSED rooted at local (5.5's unchanged rule)" \
    {[$C\::verify_capability_chain_rooted_at $LP $LP $LSTORE $cred_tok $cred_bundle] eq "DENY"}
check "verify_capability_chain still means rooted-at-local (every old call site)" \
    {[$C\::verify_capability_chain $LP $LSTORE $cred_tok $cred_bundle]
     eq [$C\::verify_capability_chain_rooted_at $LP $LP $LSTORE $cred_tok $cred_bundle]}

# (a) THE ANTECEDENT: the same quorum DOES verify in the LOCAL frame. Without this case the
# suite cannot tell "correctly refuses a quorum in a foreign frame" from "refuses
# everything" — and it is the case that proves the fixture is well-formed.
set q_local [mint_quorum $LID $TID [dict get $LID id_hash] $narrow]
set q_local_tok [dict get $q_local token]
set q_local_bundle [bundle_of $q_local_tok [dict get $LID peer_entity] \
    [dict get $TID peer_entity] [dict get $q_local sig_a] [dict get $q_local sig_b]]
check "(a) a CO-SIGNED K-of-2 quorum root verifies in the LOCAL frame" \
    {[$C\::verify_capability_chain_rooted_at $LP $LP $LSTORE $q_local_tok $q_local_bundle] eq "ALLOW"}
# (b) The same quorum, same signatures, rooted at the TARGET: refused OUTRIGHT. "A K-of-N
# root is a GROUP's authority: its co-signers authorized it too, so it is not the target's
# sole decision, and treating a constituent as the granter would let any one signer's target
# confer the group's grant."
check "(b) the SAME co-signed quorum is REFUSED rooted at the target" \
    {[$C\::verify_capability_chain_rooted_at $LP $TP $LSTORE $q_local_tok $q_local_bundle] eq "DENY"}

# ══════════════════════════════════════════════════════════════════════════════
# R6 — the merged bundle is keyed by CONTENT HASH (7a.2a)
# ══════════════════════════════════════════════════════════════════════════════
puts "-- R6 the in-band credential bundle (7a.2a) --"

# Neither a grep NOR THE WIRE can check this: the validator also carries the credential in
# the parent envelope, so a mis-keyed bundle still passes the wire probe — it is working off
# a copy nobody put there (how the `python` vanguard passed).
check "the credential resolves OUT OF THE BUNDLE by content hash" \
    {[$C\::cap_resolve $cred_bundle [::entity::core::store::new] [$E\::hash $cred_tok]] ne ""}
check "the granter identity resolves out of the bundle" \
    {[$C\::cap_resolve $cred_bundle [::entity::core::store::new] [dict get $TID id_hash]] ne ""}
# THE NEGATIVE: drop the cap signature and the chain must become unverifiable.
check "dropping the cap signature makes the chain UNVERIFIABLE" \
    {[$C\::verify_capability_chain_rooted_at $LP $TP $LSTORE $cred_tok \
        [bundle_of $cred_tok [dict get $TID peer_entity] [dict get $LID peer_entity]]] eq "DENY"}
# THE KEYS, not merely the membership. A bundle carrying exactly the right ENTITIES under
# WRONG KEYS is the mis-keyed bundle §7a.2a's hazard names — "working off a copy nobody put
# there" — and §5.5 resolves the GRANTER and the GRANTEE by hash, so it must not verify.
check "a MIS-KEYED bundle cannot verify the chain (keys, not membership)" \
    {[$C\::verify_capability_chain_rooted_at $LP $TP $LSTORE $cred_tok \
        [list [list miskey-a [dict get $TID peer_entity]] \
              [list miskey-b [dict get $cred signature]] \
              [list miskey-c [dict get $LID peer_entity]]]] eq "DENY"}
# ⚠ RECORDED, NOT ASSERTED, because on THIS peer it cannot be: find_signature scans the
# bundle's VALUES by their own `target` field rather than looking one up by map key, so
# mis-keying a SIGNATURE entry is unobservable here. Only the granter/grantee entries are
# key-sensitive, and the case above is keyed on those. A peer whose signature lookup is
# by-key needs its own case.

# ══════════════════════════════════════════════════════════════════════════════
# R9 — the Dimension-4 relaxation, fail-closed on every clause
# ══════════════════════════════════════════════════════════════════════════════
puts "-- R9 target_minted_peers_relaxation (1.4's clause list) --"

lassign [$C\::target_minted_peers_relaxation $LP $TP $LSTORE $cred_tok $cred_bundle 0] rv rs
check "a valid target-minted credential RELAXES (the acceptance case)" {$rv == 1}
# THE PAIR IS THE POINT: an empty scope is a legitimate RESULT ("relaxes to the target"), and
# on this substrate a lone scope return could not say which empty it meant.
check "an absent `peers` relaxes to the TARGET (empty scope, verified 1)" {$rv == 1 && $rs eq ""}

lassign [$C\::target_minted_peers_relaxation $LP $LP $LSTORE $cred_tok $cred_bundle 0] rv2 rs2
check "target == local relaxes nothing (the default already covers it)" {$rv2 == 0}

lassign [$C\::target_minted_peers_relaxation $LP $TP $LSTORE $cred_tok $cred_bundle 1] rv3 rs3
check "a REVOKED credential relaxes nothing" {$rv3 == 0}

# A credential whose signature does not verify relaxes NOTHING — and it is NOT an error.
set forged [$E\::make system/capability/token [::entity::core::ecf::map \
    granter    [bstr [dict get $TID id_hash]] \
    grantee    [bstr [dict get $LID id_hash]] \
    grants     [tarray $narrow] \
    created_at [tint [$C\::now_ms]]]]
set forged_bundle [bundle_of $forged [dict get $TID peer_entity] [dict get $LID peer_entity] \
    [dict get $cred signature]]
lassign [$C\::target_minted_peers_relaxation $LP $TP $LSTORE $forged $forged_bundle 0] rv4 rs4
check "an unsigned/forged credential relaxes NOTHING (not an error)" {$rv4 == 0}

# A credential granted to SOMEONE ELSE relaxes nothing: §1.4's Presented arm requires the
# leaf `grantee` to resolve to THIS peer.
set cred_x [mint_reentry $target_h [dict get $XID id_hash]]
set cred_x_bundle [bundle_of [dict get $cred_x token] [dict get $TID peer_entity] \
    [dict get $cred_x signature] [dict get $XID peer_entity]]
lassign [$C\::target_minted_peers_relaxation $LP $TP $LSTORE [dict get $cred_x token] \
    $cred_x_bundle 0] rv5 rs5
check "a credential granted to SOMEONE ELSE relaxes nothing" {$rv5 == 0}

# A K-of-N-rooted credential relaxes nothing — R8 seen through R9, which is where it matters.
#
# ⭐ THE FIXTURE IS THE DISCRIMINATOR AND IT IS DELIBERATELY `q_local`: a quorum whose signers
# are the LOCAL peer and the TARGET, both of whom signed, granted to the local peer. Every
# clause but the quorum refusal holds, so this case fails for exactly one reason — and
# §5.5's M6 branch ("the frame peer is among the signers AND has signed") would ACCEPT it,
# because the frame peer is the local peer and it did sign. Remove R8's guard and this case
# relaxes Dimension 4. A quorum NOT containing the local peer would be refused by M6 anyway
# and would prove nothing about the guard.
lassign [$C\::target_minted_peers_relaxation $LP $TP $LSTORE $q_local_tok $q_local_bundle 0] rv6 rs6
check "a CO-SIGNED K-of-2 credential the local peer signed relaxes NOTHING" {$rv6 == 0}
# The antecedent, restated at THIS layer: the same quorum is a perfectly good LOCAL root, so
# the refusal above is about the frame and not about the fixture being broken.
check "(antecedent) the same quorum IS a valid root in the local frame" \
    {[$C\::verify_capability_chain $LP $LSTORE $q_local_tok $q_local_bundle] eq "ALLOW"}

# An EXPLICIT `peers` scope is carried through verbatim (not collapsed to the target).
set cred_p [mint_reentry $target_h [dict get $LID id_hash] \
    [list [grant1 {system/validate/echo} {system/handler/system/validate/echo} {echo} [list $XP]]]]
set cred_p_bundle [bundle_of [dict get $cred_p token] [dict get $TID peer_entity] \
    [dict get $cred_p signature] [dict get $LID peer_entity]]
lassign [$C\::target_minted_peers_relaxation $LP $TP $LSTORE [dict get $cred_p token] \
    $cred_p_bundle 0] rv7 rs7
check "an EXPLICIT peers scope is the relaxation value, verbatim" \
    {$rv7 == 1 && $rs7 eq [dict create incl [list $XP] excl {}]}

# ══════════════════════════════════════════════════════════════════════════════
# R10 — the four-dimension gate: ONE GATE AND ONE EXEMPTION (1.4's PD-2 block)
# ══════════════════════════════════════════════════════════════════════════════
puts "-- R10 check_outbound_sub_dispatch (the COMPOSE/BYPASS discriminator) --"

set echo_res [::entity::core::wire::resource_target system/handler/system/validate/echo]
set tree_res [::entity::core::wire::resource_target system/handler/system/tree]

# COMPOSE — a valid credential AND a handler grant that covers the request → allow.
check "COMPOSE: valid credential + grant covers -> ALLOW" \
    {[$C\::check_outbound_sub_dispatch $LP $TP system/validate/echo echo \
        $own_grant $echo_res 1 ""] == 1}
# ⭐ BYPASS — THE DISCRIMINATING VECTOR, AND IT IS THE ONLY ONE. "the two obvious vectors —
# both sources agree → allow, no source → refuse — are exactly the two that pass a peer whose
# credential path bypasses the grant. The discriminating vector is a valid credential
# presented to a handler whose own grant does not cover the request → MUST refuse."
check "BYPASS: the SAME valid credential, an operation the grant does NOT cover -> REFUSE" \
    {[$C\::check_outbound_sub_dispatch $LP $TP system/validate/echo put \
        $own_grant $echo_res 1 ""] == 0}
check "BYPASS: the SAME valid credential, a HANDLER the grant does not cover -> REFUSE" \
    {[$C\::check_outbound_sub_dispatch $LP $TP system/tree get \
        $own_grant $tree_res 1 ""] == 0}
check "BYPASS: the SAME valid credential, a RESOURCE the grant does not cover -> REFUSE" \
    {[$C\::check_outbound_sub_dispatch $LP $TP system/validate/echo echo \
        $own_grant $tree_res 1 ""] == 0}
# AMBIENT — no credential, foreign target, a grant naming no peers → refuse. This is the
# escalation Dimension 4's default exists to close.
check "AMBIENT: no credential, FOREIGN target, grant names no peers -> REFUSE" \
    {[$C\::check_outbound_sub_dispatch $LP $TP system/validate/echo echo \
        $own_grant $echo_res 0 ""] == 0}
# … and the ambient arm's ACCEPT case, so the refusal above is not "denies everything".
check "AMBIENT: no credential, LOCAL target -> ALLOW (the default covers it)" \
    {[$C\::check_outbound_sub_dispatch $LP $LP system/validate/echo echo \
        $own_grant $echo_res 0 ""] == 1}
# The quorum arm as the gate sees it: relax 0 → the handler grant alone → refuse.
check "quorum: relaxTo none -> REFUSE (D4 unrelaxed)" \
    {[$C\::check_outbound_sub_dispatch $LP $TP system/validate/echo echo \
        $own_grant $echo_res 0 ""] == 0}
# A relaxation that does not COVER the target relaxes nothing useful.
check "a relaxation naming a DIFFERENT peer does not cover this target -> REFUSE" \
    {[$C\::check_outbound_sub_dispatch $LP $TP system/validate/echo echo \
        $own_grant $echo_res 1 [dict create incl [list $XP] excl {}]] == 0}
check "a relaxation naming THIS target -> ALLOW" \
    {[$C\::check_outbound_sub_dispatch $LP $TP system/validate/echo echo \
        $own_grant $echo_res 1 [dict create incl [list $TP] excl {}]] == 1}
# A handler grant that names the target ITSELF needs no credential at all — the exemption is
# an alternative to Dimension 4, not a precondition of it.
set wide_peers [dict get [$P\::mint_token $local_h [dict get $LID id_hash] \
    [list [grant1 {system/validate/echo} {system/handler/system/validate/echo} {echo} \
        [list $TP]]] ""] token]
check "a grant naming the target in `peers` allows with NO credential" \
    {[$C\::check_outbound_sub_dispatch $LP $TP system/validate/echo echo \
        $wide_peers $echo_res 0 ""] == 1}
# An EMPTY handler grant refuses everything — §6.8's "a handler with no valid grant does not
# run", and the reason R14 may not ship an empty grant for this handler.
set empty_grant [dict get [$P\::mint_token $local_h [dict get $LID id_hash] {} ""] token]
check "an EMPTY handler grant refuses even a valid credential" \
    {[$C\::check_outbound_sub_dispatch $LP $TP system/validate/echo echo \
        $empty_grant $echo_res 1 ""] == 0}

# ══════════════════════════════════════════════════════════════════════════════
# R2/R5/R11/R12/R13 — the WHOLE HANDLER, over a socket-free §6.11 seam
# ══════════════════════════════════════════════════════════════════════════════
puts "-- the handler end to end (R2 400s, R5 fail-closed, R11 fallback, R12, R13) --"

# The §6.11 outbound seam is a command prefix on the conn (src/conn.tcl), so it can be a
# capturing proc — no socket, no port, and the outgoing EXECUTE stays inspectable.
set ::captured ""
proc capture_outbound {env} {
    set ::captured $env
    return [::entity::core::envelope::make \
        [::entity::core::wire::make_response out-1 200 [::entity::core::wire::empty_params]]]
}

# $remote "" models a conn with no hello-declared peer (the R11 fallback then does not fire);
# $live 0 leaves the seam absent, so an ALLOWED dispatch surfaces as 503 no_outbound_seam —
# which is the accept signal for every gate case below, and distinct from the 403 the gate
# itself answers.
proc mkconn {remote live} {
    set c [::entity::core::conn::new]
    ::entity::core::conn::set_ $c established 1
    if {$remote ne ""} { ::entity::core::conn::set_ $c hello_peer_id $remote }
    if {$live} { ::entity::core::conn::set_ $c outbound capture_outbound }
    return $c
}

# `keys` is an alternating list of extra params fields, already tagged.
proc mkctx {peer_h conn_h target op keys} {
    set kv [list target [::entity::core::ecf::tstr $target] \
                 operation [::entity::core::ecf::tstr $op]]
    set params [::entity::core::entity::make primitive/any \
        [::entity::core::ecf::map {*}[concat $kv $keys]]]
    set exec [::entity::core::wire::make_execute r1 \
        "/[::entity::core::peer::local_peer $peer_h]/system/validate/dispatch-outbound" \
        dispatch $params]
    return [dict create exec $exec conn $conn_h included {} caller_cap "" \
        env [::entity::core::envelope::make $exec] \
        handler_pattern "/[::entity::core::peer::local_peer $peer_h]/system/validate/dispatch-outbound"]
}

proc st {outcome} { return [dict get $outcome status] }
proc cd_ {outcome} { return [::entity::core::entity::text [dict get $outcome result] code] }
# A THROWN handler becomes a NAMED failure, not an aborted suite. `599 handler_threw` is a
# test sentinel and not a protocol status: in production src/peer.tcl's resilience frame owns
# this boundary. Measured need — three planted defects (a doubled grant path, a collapsed R9
# pair, a skipped own-grant guard) each reached grants_of_token with an empty token and killed
# the interpreter, so the gate went red on a stack trace instead of on the case that broke,
# and the run reported ZERO failures while exiting non-zero. A control that cannot say WHICH
# rule broke costs the next session the bisect.
proc run_do {peer_h ctx} {
    if {[catch {::entity::core::handlers::dispatch_outbound $peer_h dispatch $ctx} r]} {
        return [dict create status 599 \
            result [::entity::core::wire::error_result handler_threw $r] included {}]
    }
    return $r
}

set VAL [::entity::core::ecf::map ping [tint 7]]
# The three credential carriers, plural spelling.
proc trip {cred granter sig} {
    return [list reentry_capability [::entity::core::entity::to_cbor $cred] \
                 reentry_granters [::entity::core::ecf::tarray \
                     [list [::entity::core::entity::to_cbor $granter]]] \
                 reentry_cap_signatures [::entity::core::ecf::tarray \
                     [list [::entity::core::entity::to_cbor $sig]]]]
}
set TRIP [trip $cred_tok [dict get $TID peer_entity] [dict get $cred signature]]

# R2 — ALL-OR-NONE. A partial credential is MALFORMED, not ambient: reading it as ambient
# would silently downgrade a caller's intent.
set c_dead [mkconn $TP 0]
check "R2: capability alone (1 of 3) -> 400 invalid_params" \
    {[st [run_do $local_h [mkctx $local_h $c_dead system/validate/echo echo \
        [list value $VAL reentry_capability [$E\::to_cbor $cred_tok]]]]] == 400}
check "R2: capability + granters, no signatures (2 of 3) -> 400 invalid_params" \
    {[cd_ [run_do $local_h [mkctx $local_h $c_dead system/validate/echo echo \
        [list value $VAL reentry_capability [$E\::to_cbor $cred_tok] \
              reentry_granters [tarray [list [$E\::to_cbor [dict get $TID peer_entity]]]]]]]] \
     eq "invalid_params"}
check "R2: an EMPTY array counts as absent -> still partial -> 400" \
    {[st [run_do $local_h [mkctx $local_h $c_dead system/validate/echo echo \
        [list value $VAL reentry_capability [$E\::to_cbor $cred_tok] \
              reentry_granters [tarray {}] reentry_cap_signatures [tarray {}]]]]] == 400}
check "R2: a missing `value` is its own 400" \
    {[st [run_do $local_h [mkctx $local_h $c_dead system/validate/echo echo $TRIP]]] == 400}
check "R2: all three absent is the AMBIENT arm, NOT a 400" \
    {[st [run_do $local_h [mkctx $local_h [mkconn "" 0] system/validate/echo echo \
        [list value $VAL]]]] != 400}

# ⭐ THE ARC, END TO END. COMPOSE: the target-minted credential plus a covering grant, over a
# conn whose hello peer IS the target (R11's fallback, since the target uri is
# peer-relative). 503 = the gate ALLOWED and the seam was simply absent.
set c_t [mkconn $TP 0]
check "COMPOSE (handler): target-minted credential + covered op -> the gate ALLOWS (503 seam)" \
    {[st [run_do $local_h [mkctx $local_h $c_t system/validate/echo echo \
        [concat [list value $VAL] $TRIP]]]] == 503}
# ⭐ BYPASS: the SAME credential, an operation the handler's own grant does not cover.
set bypass [run_do $local_h [mkctx $local_h [mkconn $TP 0] system/validate/echo put \
    [concat [list value $VAL] $TRIP]]]
check "BYPASS (handler): SAME credential, uncovered operation -> 403" {[st $bypass] == 403}
check "BYPASS (handler): the code is capability_denied, not a transport class (R13)" \
    {[cd_ $bypass] eq "capability_denied"}
# AMBIENT with a FOREIGN target: refused, because the grant carries no `peers` scope.
set amb [run_do $local_h [mkctx $local_h [mkconn $TP 0] system/validate/echo echo \
    [list value $VAL]]]
check "AMBIENT (handler): foreign target via R11's fallback -> 403 capability_denied" \
    {[st $amb] == 403 && [cd_ $amb] eq "capability_denied"}
# R11 — the fallback is what makes the case above non-vacuous: with NO hello peer the uri is
# peer-relative, target_peer collapses to local, and Dimension 4 passes on its default.
check "R11: with NO connection remote the same ambient dispatch is ALLOWED (503)" \
    {[st [run_do $local_h [mkctx $local_h [mkconn "" 0] system/validate/echo echo \
        [list value $VAL]]]] == 503}
# R15's live defect, pinned: the SESSION capability is the WRONG credential. Its granter is
# the dispatching peer, not the target, so under R9 it relaxes nothing.
set self_cred [mint_reentry $local_h [dict get $TID id_hash]]
set self_trip [trip [dict get $self_cred token] [dict get $LID peer_entity] \
    [dict get $self_cred signature]]
set wrong [run_do $local_h [mkctx $local_h [mkconn $TP 0] system/validate/echo echo \
    [concat [list value $VAL] $self_trip]]]
check "a SELF-minted (session-shaped) credential relaxes nothing -> 403" \
    {[st $wrong] == 403 && [cd_ $wrong] eq "capability_denied"}
# The singular carriers still drive the presented arm (the transitional fallback).
check "the SINGULAR carriers still reach the presented arm (503, not 403)" \
    {[st [run_do $local_h [mkctx $local_h [mkconn $TP 0] system/validate/echo echo \
        [list value $VAL reentry_capability [$E\::to_cbor $cred_tok] \
              reentry_granter [$E\::to_cbor [dict get $TID peer_entity]] \
              reentry_cap_signature [$E\::to_cbor [dict get $cred signature]]]]]] == 503}
# The SCHEMED ABSOLUTE spelling the validator sends resolves to the same peer-relative
# pattern, so the gate reaches the same verdict (R3 through the handler).
check "the SCHEMED ABSOLUTE target spelling reaches the same verdict" \
    {[st [run_do $local_h [mkctx $local_h [mkconn "" 0] "entity://$TP/system/validate/echo" echo \
        [concat [list value $VAL] $TRIP]]]] == 503}

# R5 — the own grant is MANDATORY and the failure is fail-CLOSED. "A handler with no valid
# grant does not run"; never fall back to the presented credential.
set orphan_h [$P\::create [seed 0x54] 0 1]
set OSTORE [$P\::store $orphan_h]
::entity::core::store::unbind $OSTORE \
    "/[$P\::local_peer $orphan_h]/system/capability/grants/system/validate/dispatch-outbound"
set o_cred [mint_reentry $target_h [dict get [$P\::identity $orphan_h] id_hash]]
set o_trip [trip [dict get $o_cred token] [dict get $TID peer_entity] [dict get $o_cred signature]]
set orphan [run_do $orphan_h [mkctx $orphan_h [mkconn $TP 0] system/validate/echo echo \
    [concat [list value $VAL] $o_trip]]]
check "R5: the own grant UNBOUND -> 403 capability_denied (not 503, not success)" \
    {[st $orphan] == 403 && [cd_ $orphan] eq "capability_denied"}

# R12 — the AMBIENT arm carries NO `capability` field at all. An empty hash would NOT do: a
# present field resolving to nothing is an UNRESOLVABLE capability under §5.2 (401), not an
# absent one, and the two take different verdicts.
set ::captured ""
set amb_ok [run_do $local_h [mkctx $local_h [mkconn "" 1] system/validate/echo echo \
    [list value $VAL]]]
check "R12: the ambient dispatch reached the seam (200 relayed)" {[st $amb_ok] == 200}
check "R12: the ambient EXECUTE carries NO `capability` key (not an empty one)" \
    {$::captured ne ""
     && ![::entity::core::ecf::has [$E\::data [::entity::core::envelope::root $::captured]] capability]}
set ::captured ""
set pres_ok [run_do $local_h [mkctx $local_h [mkconn $TP 1] system/validate/echo echo \
    [concat [list value $VAL] $TRIP]]]
check "R12: the presented dispatch reached the seam (200 relayed)" {[st $pres_ok] == 200}
# The `$::captured ne ""` guards keep a refused dispatch from crashing the three assertions
# BELOW the one that reports it: a control that aborts mid-suite hides every case after it.
check "R12: the presented EXECUTE names the credential by hash" \
    {$::captured ne ""
     && [$E\::bytes [::entity::core::envelope::root $::captured] capability] eq [$E\::hash $cred_tok]}
# R1's outbound half: every granter and every signature travels in `included`, because §5.5's
# chain walk resolves them BY HASH out of that map — a granter left out is a link the
# verifier cannot reach.
check "R1: the outgoing envelope carries the credential, granter and signature by hash" \
    {$::captured ne ""
     && [::entity::core::envelope::included_get $::captured [$E\::hash $cred_tok]] ne ""
     && [::entity::core::envelope::included_get $::captured [dict get $TID id_hash]] ne ""
     && [::entity::core::envelope::included_get $::captured \
            [$E\::hash [dict get $cred signature]]] ne ""}
# The relayed target uri stays the RAW spelling the caller sent — the receiver canonicalizes
# it in its own frame — while the RESOURCE carries the peer-relative path (R3).
check "R3: the relayed resource target is the PEER-RELATIVE handler path" \
    {$::captured ne "" && [lindex [::entity::core::ecf::textlist \
        [$E\::mapfield [::entity::core::envelope::root $::captured] resource] targets] 0] \
     eq "system/handler/system/validate/echo"}

puts "\n=== PD-2 (1.4 outbound sub-dispatch): $::pass pass / $::fail fail ==="
# ASSERT THE COUNT, not merely that the failure list is empty: a gate that examined zero
# things prints the same word as one that examined every case. 69 is the case count at the
# time this file was written; raising it is how a silently-dropped case fails.
if {$::pass + $::fail < 69} {
    puts "FAIL: only [expr {$::pass + $::fail}] cases executed; the suite lost cases"
    exit 1
}
exit [expr {$::fail ? 1 : 0}]
