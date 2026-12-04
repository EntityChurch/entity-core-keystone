# entity-core-protocol-tcl — the MUST system handlers (§6.2) + §7a conformance
# handlers. Each is a proc `handle(peer_h, operation, ctx)` returning an OUTCOME
# dict; the per-operation dispatch is a `switch` ladder with an "unknown operation
# → 501" default. A handler that originates an outbound EXECUTE (§6.13(b)/§6.11
# reentry) calls peer::outbound_dispatch, which PUMPS the single event loop until
# the reply correlates (no thread to block).
#
# ctx is a dict {exec <entity> conn <conn_h> included <list> caller_cap <entity|"">
# env <envelope>}.

package require Tcl 8.6-
if {[info exists ::_entity_core_loaded([info script])]} return; set ::_entity_core_loaded([info script]) 1
source [file join [file dirname [info script]] peer.tcl]
source [file join [file dirname [info script]] peerid.tcl]
source [file join [file dirname [info script]] ecf.tcl]

namespace eval ::entity::core::handlers {}

# ── outcome + ctx shorthands ──
proc ::entity::core::handlers::ok {result {included {}}} {
    return [::entity::core::peer::outcome_ok $result $included]
}
proc ::entity::core::handlers::err {status code {message ""}} {
    return [::entity::core::peer::outcome_err $status $code $message]
}
proc ::entity::core::handlers::_exec {ctx} { return [dict get $ctx exec] }
proc ::entity::core::handlers::_params {ctx} { return [::entity::core::entity::entity_field [dict get $ctx exec] params] }

# ── stateless helpers (path/resource parsing + §3.9 zero-hash) ──
proc ::entity::core::handlers::exec_resource_target {exec} {
    set r [::entity::core::entity::mapfield $exec resource]
    if {$r eq ""} { return "" }
    set targets [::entity::core::ecf::textlist $r targets]
    if {$targets eq "" || $targets eq {}} { return "" }
    return [lindex $targets 0]
}

# A §5.4 PATTERN rather than a concrete path. A resource-requiring operation takes a
# concrete path (0.8.2.20); a trailing "/" is a LISTING request, not a pattern -- only a
# star makes it one.
proc ::entity::core::handlers::pattern_path {target} {
    return [expr {[string first "*" $target] >= 0}]
}

# §1.4 path validity (no NUL, no empty/./.. segments; abs paths peer-rooted).
proc ::entity::core::handlers::path_flex_ok {target} {
    if {[string first "\x00" $target] >= 0} { return 0 }
    set segs0 [split $target "/"]
    if {[string index $target 0] eq "/"} {
        if {[llength $segs0] >= 2 && [lindex $segs0 0] eq ""} {
            set abs_ok [::entity::core::capability::is_peer_id [lindex $segs0 1]]
            set body [lrange $segs0 1 end]
        } else {
            set abs_ok 0
            set body $segs0
        }
    } else {
        set abs_ok 1
        set body $segs0
    }
    if {!$abs_ok} { return 0 }
    if {[llength $body] > 0 && [lindex $body end] eq ""} { set body [lrange $body 0 end-1] }
    foreach seg $body {
        if {$seg eq "" || $seg eq "." || $seg eq ".."} { return 0 }
    }
    return 1
}

proc ::entity::core::handlers::is_zero_hash {h} {
    return [expr {[string trim $h "\x00"] eq ""}]
}

proc ::entity::core::handlers::req_grants {params} {
    if {$params eq ""} { return {} }
    set gl [::entity::core::ecf::maplist [::entity::core::entity::data $params] grants]
    return [expr {$gl eq "" ? {} : $gl}]
}

proc ::entity::core::handlers::register_pattern {exec} {
    set target [exec_resource_target $exec]
    if {$target eq ""} { return "" }
    set prefix "system/handler/"
    if {[string range $target 0 [expr {[string length $prefix]-1}]] ne $prefix
        || [string length $target] == [string length $prefix]} { return "" }
    return [string range $target [string length $prefix] end]
}

proc ::entity::core::handlers::register_pattern_error {exec} {
    if {[exec_resource_target $exec] eq ""} {
        return [err 400 ambiguous_resource "register/unregister require exactly one resource target"]
    }
    return [err 400 invalid_resource "resource target MUST be system/handler/{pattern}"]
}

# §6.2: true iff pattern == "system" or pattern starts with "system/" -- user-installed
# handlers MUST NOT register there.
proc ::entity::core::handlers::is_reserved_pattern {pattern} {
    if {$pattern eq "system"} { return 1 }
    set prefix "system/"
    if {[string length $pattern] < [string length $prefix]} { return 0 }
    return [expr {[string range $pattern 0 [expr {[string length $prefix]-1}]] eq $prefix}]
}

# ═════════════════════════ §4.1 / §4.6 connect handler ═════════════════════════
proc ::entity::core::handlers::connect {peer_h operation ctx} {
    switch -- $operation {
        hello        { return [_connect_hello $peer_h $ctx] }
        authenticate { return [_connect_authenticate $peer_h $ctx] }
        default      {
            # §4.7 row 10 (0.8.2.4): on the CONNECT handler an unknown operation is
            # 400 invalid_request, not the 501 every other handler answers. The table
            # separates a STATE conflict from an UNKNOWN operation because they select
            # different remedies — "an unknown connect operation is not out of order at
            # all; it exists in no state", so connection_sequence_error would point the
            # caller at its ORDERING when the defect is its OPERATION NAME. Row 10 is
            # scoped "in any state", so this arm covers pre-handshake AND established;
            # the genuine sequence cases are refused in the two procs, with 409.
            #
            # SCOPED TO THIS PROC DELIBERATELY. The generic registered-handler rule
            # (§3.3's 501 row, §6.2) is a different contract and is separately gated;
            # moving the other handlers' 501 would trade one green check for another.
            #
            # THE COMMENT LIVES INSIDE THE BODY BRACES, NOT BESIDE THE PATTERN. A
            # `switch` body is a LIST of pattern/body pairs, so a `#` line between
            # pairs is not a comment — every word of it becomes a pattern or a body,
            # the list length goes odd, and `switch` raises for EVERY operation
            # including `hello`. Measured: the whole connect handler answered 500
            # internal_error and the peer read as broken rather than mis-commented.
            return [err 400 invalid_request "connect: unknown operation $operation"]
        }
    }
}

# is a §4.5-declared format list PRESENT and DISJOINT from our single supported value?
# Uses `ecf::has` so a present-but-EMPTY array (client supports zero formats) is a
# genuine mismatch → reject, NOT silently skipped as if absent (A-TCL-007 present-
# empty-vs-absent seam; a bare `ne ""` cannot tell {} from absent in Tcl).
proc ::entity::core::handlers::_negotiation_disjoint {params key supported} {
    if {$params eq "" || ![::entity::core::ecf::has [::entity::core::entity::data $params] $key]} {
        return 0
    }
    set declared [::entity::core::ecf::textlist [::entity::core::entity::data $params] $key]
    return [expr {$supported ni $declared}]
}

proc ::entity::core::handlers::_connect_hello {peer_h ctx} {
    set conn [dict get $ctx conn]
    set exec [dict get $ctx exec]
    if {[::entity::core::conn::get $conn established]} {
        return [err 409 connection_already_established]
    }
    # §4.7 out-of-order row + the 0.8.2.8 half-open note: a second hello on a HALF-OPEN
    # connection (hello done, authenticate not yet) is an operation we implement arriving
    # in a state that forbids it — the same class as connection_already_established
    # above, taking the same 409. A half-open connection is NOT established, so the guard
    # above cannot reach it; §4.7 names this gap explicitly because two adjacent rules
    # each look like they cover it and neither does.
    if {[::entity::core::conn::get $conn issued_nonce] ne ""} {
        return [err 409 connection_sequence_error]
    }
    # §4.5 negotiation: reject disjoint hash_formats / key_types up front.
    set params [::entity::core::entity::entity_field $exec params]
    if {[_negotiation_disjoint $params hash_formats ecfv1-sha256]} { return [err 400 incompatible_hash_format] }
    if {[_negotiation_disjoint $params key_types ed25519]} { return [err 400 unsupported_key_type] }
    # §4.5 mutual verifiability, the direction that is NOT the array. `key_types` is an
    # ACCEPT-SET; the initiator's OWN key_type is not in it — it rides in its `peer_id` —
    # so a hello may advertise a perfectly good accept-set and still name an identity we
    # cannot verify. Checking only the array leaves that MUST unenforced at hello, which
    # is where §4.5 wants it; authenticate catches it one leg later, which is conformant
    # but non-canonical.
    #
    # An UNPARSEABLE peer_id is deliberately left alone: that is a malformed field, not a
    # key_type we lack, and authenticate already refuses it — `catch` yielding non-zero is
    # read as "not our question".
    set hello_pid ""
    if {$params ne ""} { set hello_pid [::entity::core::entity::text $params peer_id] }
    if {$hello_pid ne ""} {
        if {![catch {::entity::core::peerid::parse $hello_pid} hparsed]} {
            if {[lindex $hparsed 0] != 1} { return [err 400 unsupported_key_type] }
        }
    }
    # §4.5 `protocols` — the one negotiated field Required with NO default, so there is no
    # floor to fall back to, and its two failure modes carry different codes on purpose
    # (§4.5 table row / §4.7 row 1):
    #
    #   absent or empty     -> 400 invalid_request       (a malformed hello)
    #   non-empty, disjoint -> 400 incompatible_protocol (we compared)
    #
    # "a caller that named no version cannot be told the comparison failed" — the remedies
    # differ (send the field vs change the version) and §4.7 exists so the code selects the
    # remedy. The vocabulary is §8.4's protocol version identifiers, today the single
    # entity-core/1.0.
    #
    # ORDERED LAST AMONG THE NEGOTIATED FIELDS, DELIBERATELY. §4.5 states no precedence
    # between the three, so a hello disjoint in more than one dimension may be refused on
    # any of them — but the choice is OBSERVABLE, and the reference peer refuses key_types
    # first. Checking protocols first is equally spec-legal and makes AGILITY-UNKNOWN-1
    # answer incompatible_protocol, because that probe's own hello carries protocols
    # ["entity-core/v7"] — a spec-line name, not a §8.4 identifier (F56).
    set protos {}
    if {$params ne ""} {
        set protos [::entity::core::ecf::textlist [::entity::core::entity::data $params] protocols]
    }
    if {[llength $protos] == 0} { return [err 400 invalid_request "hello: protocols absent or empty"] }
    if {"entity-core/1.0" ni $protos} { return [err 400 incompatible_protocol] }
    if {$params ne ""} {
        ::entity::core::conn::set_ $conn hello_peer_id $hello_pid
    }
    set nonce [::entity::core::peer::random_bytes 32]
    ::entity::core::conn::set_ $conn issued_nonce $nonce
    return [ok [::entity::core::entity::make system/protocol/connect/hello [::entity::core::ecf::map \
        peer_id      [::entity::core::ecf::tstr [::entity::core::peer::local_peer $peer_h]] \
        nonce        [::entity::core::ecf::bstr $nonce] \
        protocols    [::entity::core::ecf::text_array {entity-core/1.0}] \
        timestamp    [::entity::core::ecf::tint [::entity::core::capability::now_ms]] \
        hash_formats [::entity::core::ecf::text_array {ecfv1-sha256}] \
        key_types    [::entity::core::ecf::text_array {ed25519}]]]]
}

proc ::entity::core::handlers::_connect_authenticate {peer_h ctx} {
    set conn [dict get $ctx conn]
    set exec [dict get $ctx exec]
    set included [dict get $ctx included]
    # RT-6 (§4.6, 0.8.1): a replayed authenticate re-presents the consumed
    # single-use nonce. The anti-replay property is the MUST and the mechanism
    # (established-state tracking) is impl-defined, but the STATUS is pinned to
    # 401 invalid_nonce — a 409 state-conflict under-signals the replay.
    if {[::entity::core::conn::get $conn established]} {
        return [err 401 invalid_nonce]
    }
    set issued_nonce [::entity::core::conn::get $conn issued_nonce]
    if {$issued_nonce eq ""} { return [err 401 invalid_nonce] }
    set auth [::entity::core::entity::entity_field $exec params]
    if {$auth eq ""} { return [err 401 authentication_failed] }
    # §4.6 hardening: reject unsupported key_type / non-32-byte pubkey / non-ed25519 peer_id.
    set bad_kt 0
    set kt_field [::entity::core::entity::text $auth key_type]
    if {$kt_field ne "" && $kt_field ne "ed25519"} { set bad_kt 1 }
    set pub [::entity::core::entity::bytes $auth public_key]
    if {!$bad_kt && $pub ne "" && [string length [binary format a* $pub]] != 32} { set bad_kt 1 }
    set claimed [::entity::core::entity::text $auth peer_id]
    if {!$bad_kt && $claimed ne ""} {
        if {![catch {::entity::core::peerid::parse $claimed} parsed]} {
            if {[lindex $parsed 0] != 1} { set bad_kt 1 }
        }
    }
    if {$bad_kt} { return [err 400 unsupported_key_type] }
    # step 1: nonce-echo
    set echoed [::entity::core::entity::bytes $auth nonce]
    if {!($echoed ne "" && $echoed eq $issued_nonce)} { return [err 401 invalid_nonce] }
    if {$pub eq ""} { return [err 401 authentication_failed] }
    # step 2: proof of possession
    set sgn [::entity::core::capability::find_signature [::entity::core::entity::hash $auth] $included]
    set sig_ok 0
    if {$sgn ne ""} {
        set sb [::entity::core::entity::bytes $sgn signature]
        if {$sb ne "" && [string length [binary format a* $sb]] == 64} {
            set sig_ok [::entity::core::crypto::ed25519_verify $pub [::entity::core::entity::hash $auth] $sb]
        }
    }
    if {!$sig_ok} { return [err 401 authentication_failed] }
    # step 3: identity binding
    if {$claimed ne [::entity::core::identity::peer_id_of_pubkey $pub]} { return [err 401 identity_mismatch] }
    set hello_pid [::entity::core::conn::get $conn hello_peer_id]
    if {$hello_pid ne "" && $hello_pid ne $claimed} { return [err 401 identity_mismatch] }
    # success: mint the initial capability for the remote (§4.4 / §6.9a)
    set remote_peer [::entity::core::identity::peer_entity_of_pubkey $pub]
    set grants [::entity::core::peer::derive_seed_grants $peer_h $remote_peer $claimed]
    set m [::entity::core::peer::mint_token $peer_h [::entity::core::entity::hash $remote_peer] $grants ""]
    ::entity::core::conn::set_ $conn established 1
    return [ok [::entity::core::entity::make system/capability/grant [::entity::core::ecf::map \
        token [::entity::core::ecf::bstr [::entity::core::entity::hash [dict get $m token]]]]] \
        [::entity::core::peer::cap_included $peer_h $m]]
}

# ═════════════════════════ §6.3 tree handler ═════════════════════════
proc ::entity::core::handlers::tree {peer_h operation ctx} {
    switch -- $operation {
        get     { return [_tree_get $peer_h $ctx] }
        put     { return [_tree_put $peer_h $ctx] }
        default { return [err 501 unsupported_operation $operation] }
    }
}

proc ::entity::core::handlers::_tree_get {peer_h ctx} {
    set exec [dict get $ctx exec]
    set local [::entity::core::peer::local_peer $peer_h]
    set store_h [::entity::core::peer::store $peer_h]
    # §3.3's ladder runs on the EFFECTIVE list (0.8.2.20), never on resource.targets: a
    # handler that counts the effective list and then indexes targets[0] has implemented
    # the arithmetic completely and is still reading a path no authorization covered.
    lassign [::entity::core::capability::effective_targets $local $exec] had_resource eff
    if {!$had_resource} {
        # THE TWO EMPTIES ARE DISTINCT HERE, AND THE OPERATION'S OWN SPECIFICATION IS
        # WHAT SAYS SO. §3.3's "an empty effective list IS the absent case" is scoped
        # "for an operation that REQUIRES a resource" (0.8.2.24, N7); `get` does not.
        # For a resource-OPTIONAL operation 0.8.2.25 (N10) decides the present-but-empty
        # case by whether the absent case is WIDER than the request -- BROAD-RESULT
        # refuses it, OPTIONAL-FILTER answers it empty -- and requires the operation to
        # declare which it is.
        #
        # EXTENSION-TREE §2.2a (v4.11) is that declaration: `get` is resource-OPTIONAL
        # and BROAD-RESULT, absent-case answer "the root listing", self-excluded case
        # "400 path_required". So both arms here are pinned by text and neither is this
        # peer's choice.
        return [_tree_listing $peer_h "/$local/" $ctx]
    }
    if {[llength $eff] == 0} {
        # `resource` PRESENT, every target carved out by the caller's own exclude.
        # Serving it the absent case "answers a request for one excluded path with a
        # listing of the tree" (EXTENSION-TREE §2.2a) -- the root listing is wider than
        # what was asked for, which is what BROAD-RESULT means.
        return [err 400 path_required "tree: effective target list is empty"]
    }
    if {[llength $eff] > 1} {
        return [err 400 ambiguous_resource "tree: more than one effective target"]
    }
    set target [lindex $eff 0]
    if {![path_flex_ok $target]} { return [err 400 invalid_path $target] }
    if {$target eq "" || [string index $target end] eq "/"} {
        return [_tree_listing $peer_h [::entity::core::capability::canonicalize $local $target] $ctx]
    }
    if {[pattern_path $target]} { return [err 400 malformed_resource $target] }
    set path [::entity::core::capability::canonicalize $local $target]
    # §6.3: the handler MUST verify the CALLER's capability covers the path it is about
    # to read. Not a secondary check -- the dispatch-level check never saw this path if
    # the caller excluded it.
    set caller_cap [dict get $ctx caller_cap]
    if {$caller_cap ne "" && ![::entity::core::capability::check_path_permission \
            $local get $path $caller_cap [dict get $ctx handler_pattern]]} {
        return [err 403 capability_denied $path]
    }
    set e [::entity::core::store::get_at $store_h $path]
    if {$e eq ""} { return [err 404 not_found $path] }
    set params [::entity::core::entity::entity_field $exec params]
    set mode [expr {$params ne "" ? [::entity::core::entity::text $params mode] : ""}]
    if {$mode eq "hash"} {
        return [ok [::entity::core::entity::make system/hash [::entity::core::ecf::map \
            hash [::entity::core::ecf::bstr [::entity::core::entity::hash $e]]]]]
    }
    return [ok $e]
}

# Digest byte length for a content_hash_format code per the §1.2 seed table, or ""
# when this peer cannot VERIFY that code. The total wire length is this plus the
# varint prefix, which is not a constant of the code (§7.3): codes >= 0x80 occupy
# more than one byte.
proc ::entity::core::handlers::_hash_digest_len {code} {
    if {$code == 0} { return 32 }
    if {$code == 1} { return 48 }
    return ""
}

# §6.3's `put` admission ladder (normative, 0.8.2.11).
#
# `put` is a RECEIPT path: the submitter authors the entity, the peer validates
# what it received (§1.8 item 1) and MUST NOT author a submitted entity's
# content_hash on the submitter's behalf. Two ordered steps:
#
#   1. STRUCTURE — a map carrying a non-empty text `type`, a PRESENT `data` (any
#      CBOR value; null is a legal payload), and a `content_hash` that is a
#      well-formed system/hash whose total byte length matches its format code
#      (§1.2). Any failure -> 400 invalid_request. A well-formed hash naming a
#      format code this peer cannot verify is the separate §1.2 ingest-dispatch
#      case -> 400 unsupported_content_hash_format.
#   2. HASH — carried content_hash vs content_hash({type, data}). Disagreement ->
#      400 hash_mismatch.
#
# Step 1 strictly precedes step 2 as a DATA DEPENDENCY, not a choice: step 2's
# inputs are exactly what step 1 establishes, so a submission that is both
# malformed and mis-hashed is step 1's and answers invalid_request.
#
# Structural admission is not semantic validation: `data` is never checked
# against the type named by `type`.
#
# Returns {admitted <entity>} or {refused <outcome>}.
proc ::entity::core::handlers::_admit_put {v} {
    if {[lindex $v 0] ne "map"} {
        return [list refused [err 400 invalid_request "put: entity is not a map"]]
    }
    set type [::entity::core::ecf::text $v type]
    if {$type eq ""} {
        return [list refused [err 400 invalid_request \
            "put: entity.type absent, empty or not a text string"]]
    }
    # Presence, not truthiness: a CBOR null is a legal `data` payload, and `has`
    # is the peer's own presence predicate rather than the language's empty test.
    if {![::entity::core::ecf::has $v data]} {
        return [list refused [err 400 invalid_request "put: entity.data absent"]]
    }
    set data [::entity::core::ecf::get $v data]
    set carried [::entity::core::ecf::bytes $v content_hash]
    if {$carried eq ""} {
        return [list refused [err 400 invalid_request \
            "put: entity.content_hash absent or not a byte string"]]
    }
    set pos 0
    if {[catch {::entity::core::varint::decode $carried pos} format_code]} {
        return [list refused [err 400 invalid_request \
            "put: entity.content_hash is not a well-formed system/hash"]]
    }
    set digest_len [_hash_digest_len $format_code]
    if {$digest_len eq ""} {
        # §1.2 / §4.7 row 5 — well-formed, but this peer cannot interpret it. NOT
        # invalid_request: the shape is fine, the algorithm is what we lack.
        return [list refused [err 400 unsupported_content_hash_format \
            "put: unsupported content_hash_format"]]
    }
    if {[string length $carried] != $pos + $digest_len} {
        return [list refused [err 400 invalid_request \
            "put: content_hash length does not match its format code"]]
    }
    if {[::entity::core::hash::content_hash $type $data $format_code] ne $carried} {
        return [list refused [err 400 hash_mismatch \
            "put: content_hash does not match content_hash({type, data})"]]
    }
    # The carried hash IS the entity's address; recomputing it into the store
    # would be the authoring arm §6.3 forbids.
    return [list admitted [dict create type $type data $data hash $carried]]
}

proc ::entity::core::handlers::_tree_put {peer_h ctx} {
    set exec [dict get $ctx exec]
    set local [::entity::core::peer::local_peer $peer_h]
    set store_h [::entity::core::peer::store $peer_h]
    # Same ladder as _tree_get, with the two empties COLLAPSED rather than split:
    # EXTENSION-TREE §2.2a (v4.11) declares `put` resource-REQUIRED, so §3.3's "an empty
    # effective list IS the absent case" applies in its unscoped form and both empties
    # answer path_required. That is the same table _tree_get's branch cites, read one row
    # down -- the field is per-operation and neither answer is derivable from this
    # handler's source.
    #
    # Note the code change 0.8.2.20 forced: this branch answered ambiguous_resource for a
    # MISSING target, which 0.8.2.20 names as the exact inversion it forbids ("answering
    # ambiguous_resource for an absent resource inverts them"). The remedies differ --
    # *supply a resource* is not *disambiguate your request* -- and the code selects.
    lassign [::entity::core::capability::effective_targets $local $exec] had_resource eff
    if {!$had_resource || [llength $eff] == 0} {
        return [err 400 path_required "tree: put requires a resource target"]
    }
    if {[llength $eff] > 1} {
        return [err 400 ambiguous_resource "tree: more than one effective target"]
    }
    set target [lindex $eff 0]
    if {![path_flex_ok $target]} { return [err 400 invalid_path $target] }
    if {[pattern_path $target]} { return [err 400 malformed_resource $target] }
    set path [::entity::core::capability::canonicalize $local $target]
    # §6.3 (see _tree_get): the CALLER's capability must cover the path this handler is
    # about to write, because the caller's own exclude can vacate the dispatch-level
    # check.
    set caller_cap [dict get $ctx caller_cap]
    if {$caller_cap ne "" && ![::entity::core::capability::check_path_permission \
            $local put $path $caller_cap [dict get $ctx handler_pattern]]} {
        return [err 403 capability_denied $path]
    }
    set params [::entity::core::entity::entity_field $exec params]
    set raw_entity [expr {$params ne "" ? [::entity::core::entity::field $params entity] : ""}]
    set expected [expr {$params ne "" ? [::entity::core::entity::bytes $params expected_hash] : ""}]
    set current [::entity::core::store::hash_at $store_h $path]
    if {$expected eq ""} {
        set cas_ok 1
    } elseif {[is_zero_hash $expected]} {
        set cas_ok [expr {$current eq ""}]
    } else {
        set cas_ok [expr {$current ne "" && $current eq [binary encode hex $expected]}]
    }
    if {!$cas_ok} { return [err 409 hash_mismatch $path] }
    if {$raw_entity eq ""} { return [err 400 unexpected_params "put: missing entity"] }
    set admitted [_admit_put $raw_entity]
    if {[lindex $admitted 0] eq "refused"} { return [lindex $admitted 1] }
    set entity [lindex $admitted 1]
    ::entity::core::store::bind $store_h $path $entity
    return [ok [::entity::core::entity::make system/hash [::entity::core::ecf::map \
        hash [::entity::core::ecf::bstr [::entity::core::entity::hash $entity]]]]]
}

# §6.3's per-entry listing check for one child segment (0.8.2.21/.22).
#
# An unauthenticated context is the bootstrap/internal path and is NOT filtered: the
# filter's subject is "the caller's verified capability", and where there is none there
# is no caller to narrow.
proc ::entity::core::handlers::_entry_visible {peer_h ctx dir seg} {
    if {$ctx eq ""} { return 1 }
    set caller_cap [dict get $ctx caller_cap]
    if {$caller_cap eq ""} { return 1 }
    set child [expr {[string index $dir end] eq "/" ? $dir : "$dir/"}]
    return [::entity::core::capability::check_path_permission \
        [::entity::core::peer::local_peer $peer_h] get "$child$seg" \
        $caller_cap [dict get $ctx handler_pattern]]
}

# Render a directory listing, FILTERED per §6.3 (0.8.2.21/.22).
#
# "When any handler returns a multi-entry result whose entries are tree paths, each entry
# MUST be individually checked using check_path_permission. Entries for which
# check_path_permission returns DENY MUST be omitted. The result's `count` field MUST
# reflect the filtered entry count, not the source tree's total count."
#
# This is the read path at its highest volume and it is the reason 0.8.2.21 refused to
# carve reads out of the caller-specified-path rule: an unfiltered listing discloses the
# EXISTENCE of every binding under a prefix to a caller whose capability covers none of
# them. `count` following the SOURCE total is that disclosure by itself, which is why it
# is computed from the emitted entries -- this proc used to report [llength $rows].
#
# The DIRECTORY itself is deliberately NOT checked -- §6.3 makes each ENTRY the subject,
# and testing the prefix would deny a listing to a caller whose grant covers children but
# not the node above them, which is the ordinary shape of a narrowed grant.
#
# $ctx is "" on the internal/bootstrap call paths that have no caller at all.
proc ::entity::core::handlers::_tree_listing {peer_h path {ctx ""}} {
    set store_h [::entity::core::peer::store $peer_h]
    set rows {}
    foreach row [::entity::core::store::listing $store_h $path] {
        lassign $row seg hash_hex has_children
        if {$hash_hex ne "" && !$has_children && [_is_deletion_marker $peer_h [binary decode hex $hash_hex]]} { continue }
        if {![_entry_visible $peer_h $ctx $path $seg]} { continue }
        lappend rows $row
    }
    set entry_kv {}
    foreach row $rows {
        lassign $row seg hash_hex has_children
        if {$hash_hex ne ""} {
            set data [::entity::core::ecf::map has_children [::entity::core::ecf::tbool $has_children] \
                hash [::entity::core::ecf::bstr [binary decode hex $hash_hex]]]
        } else {
            set data [::entity::core::ecf::map has_children [::entity::core::ecf::tbool $has_children]]
        }
        set le [::entity::core::entity::make system/tree/listing-entry $data]
        lappend entry_kv [::entity::core::ecf::tstr $seg] [::entity::core::entity::to_cbor $le]
    }
    return [ok [::entity::core::entity::make system/tree/listing [::entity::core::ecf::map \
        path    [::entity::core::ecf::tstr $path] \
        entries [list map $entry_kv] \
        count   [::entity::core::ecf::tint [llength $rows]] \
        offset  [::entity::core::ecf::tint 0]]]]
}

proc ::entity::core::handlers::_is_deletion_marker {peer_h h} {
    set e [::entity::core::store::get_by_hash [::entity::core::peer::store $peer_h] $h]
    return [expr {$e ne "" && [::entity::core::entity::type $e] eq "system/deletion-marker"}]
}

# ═════════════════════════ §6.2/§6.13(a) handlers handler ═════════════════════════
proc ::entity::core::handlers::handlers {peer_h operation ctx} {
    switch -- $operation {
        register   { return [_handlers_register $peer_h $ctx] }
        unregister { return [_handlers_unregister $peer_h $ctx] }
        default    { return [err 501 unsupported_operation $operation] }
    }
}

proc ::entity::core::handlers::_handlers_register {peer_h ctx} {
    set exec [dict get $ctx exec]
    set store_h [::entity::core::peer::store $peer_h]
    set ident [::entity::core::peer::identity $peer_h]
    set pattern [register_pattern $exec]
    if {$pattern eq ""} { return [register_pattern_error $exec] }
    if {[is_reserved_pattern $pattern]} {
        return [err 403 forbidden_pattern "section 6.2: user-installed handlers MUST NOT register at system/* paths: $pattern"]
    }
    set req [::entity::core::entity::entity_field $exec params]
    if {$req eq ""} { return [err 400 unexpected_params "register: missing params"] }
    if {[::entity::core::entity::type $req] ne "system/handler/register-request"} {
        return [err 400 unexpected_params "register expects register-request, got [::entity::core::entity::type $req]"]
    }
    set manifest [::entity::core::entity::mapfield $req manifest]
    if {$manifest eq ""} { set manifest [::entity::core::ecf::emptymap] }
    set name [::entity::core::ecf::text $manifest name]
    if {$name eq ""} { set name $pattern }
    set operations [::entity::core::ecf::mapfield $manifest operations]
    if {$operations eq ""} { set operations [::entity::core::ecf::emptymap] }
    set expr_path [::entity::core::ecf::text $manifest expression_path]
    set internal_scope [::entity::core::ecf::get $manifest internal_scope]
    set grant_scope [::entity::core::ecf::maplist [::entity::core::entity::data $req] requested_scope]
    if {$grant_scope eq "" && $internal_scope ne ""} {
        set grant_scope [::entity::core::ecf::maplist [::entity::core::entity::data $req] internal_scope]
    }
    if {$grant_scope eq ""} { set grant_scope {} }
    set interface_rel "system/handler/$pattern"
    # (1) handler manifest at the pattern path
    set hp [list interface [::entity::core::ecf::tstr $interface_rel]]
    if {$expr_path ne ""} { lappend hp expression_path [::entity::core::ecf::tstr $expr_path] }
    if {$internal_scope ne ""} { lappend hp internal_scope $internal_scope }
    ::entity::core::store::bind $store_h [::entity::core::peer::abs $peer_h $pattern] \
        [::entity::core::entity::make system/handler [::entity::core::ecf::map {*}$hp]]
    # (2) associated types
    set types [::entity::core::entity::mapfield $req types]
    if {$types ne ""} {
        foreach {tk tv} [::entity::core::ecf::entries $types] {
            if {[lindex $tk 0] ne "text"} { continue }
            set tname [lindex $tk 1]
            set td [expr {[lindex $tv 0] eq "map" ? $tv : [::entity::core::ecf::map def $tv]}]
            ::entity::core::store::bind $store_h [::entity::core::peer::abs $peer_h "system/type/$tname"] \
                [::entity::core::entity::make system/type $td]
        }
    }
    # (3) self-issued signed handler grant + (4) grant-signature at §3.5
    set m [::entity::core::peer::mint_token $peer_h [dict get $ident id_hash] $grant_scope ""]
    ::entity::core::store::bind $store_h [::entity::core::peer::abs $peer_h "system/capability/grants/$pattern"] [dict get $m token]
    ::entity::core::store::bind $store_h [::entity::core::peer::abs $peer_h "system/signature/[binary encode hex [::entity::core::entity::hash [dict get $m token]]]"] [dict get $m signature]
    # (5) handler interface entity (discovery index)
    ::entity::core::store::bind $store_h [::entity::core::peer::abs $peer_h $interface_rel] \
        [::entity::core::entity::make system/handler/interface [::entity::core::ecf::map \
            pattern [::entity::core::ecf::tstr $pattern] name [::entity::core::ecf::tstr $name] \
            operations $operations]]
    return [ok [::entity::core::entity::make system/handler/register-result [::entity::core::ecf::map \
        pattern [::entity::core::ecf::tstr $pattern] grant [::entity::core::entity::data [dict get $m token]]]]]
}

proc ::entity::core::handlers::_handlers_unregister {peer_h ctx} {
    set exec [dict get $ctx exec]
    set store_h [::entity::core::peer::store $peer_h]
    set pattern [register_pattern $exec]
    if {$pattern eq ""} { return [register_pattern_error $exec] }
    set g [::entity::core::store::get_at $store_h [::entity::core::peer::abs $peer_h "system/capability/grants/$pattern"]]
    if {$g ne ""} {
        ::entity::core::store::unbind $store_h [::entity::core::peer::abs $peer_h "system/signature/[binary encode hex [::entity::core::entity::hash $g]]"]
        ::entity::core::store::unbind $store_h [::entity::core::peer::abs $peer_h "system/capability/grants/$pattern"]
    }
    ::entity::core::store::unbind $store_h [::entity::core::peer::abs $peer_h $pattern]
    ::entity::core::store::unbind $store_h [::entity::core::peer::abs $peer_h "system/handler/$pattern"]
    return [ok [::entity::core::wire::empty_params]]
}

# ═════════════════════════ system/type:validate handler (EXTENSION) ═════════════════════════
proc ::entity::core::handlers::type {peer_h operation ctx} {
    if {$operation ne "validate"} { return [err 501 unsupported_operation $operation] }
    set store_h [::entity::core::peer::store $peer_h]
    set req [_params $ctx]
    if {$req eq ""} { return [err 400 invalid_params "validate requires a params entity"] }
    set subject [::entity::core::entity::entity_field $req entity]
    if {$subject eq ""} { return [err 400 unexpected_params "validate-request missing entity"] }
    set type_name [::entity::core::entity::text $req type_path]
    if {$type_name eq ""} { set type_name [::entity::core::entity::type $subject] }
    set type_def [::entity::core::store::get_at $store_h [::entity::core::peer::abs $peer_h "system/type/$type_name"]]
    if {$type_def eq ""} {
        set vs [list [::entity::core::ecf::map kind [::entity::core::ecf::tstr unknown_type] \
            field [::entity::core::ecf::tstr $type_name] \
            message [::entity::core::ecf::tstr "no registered type definition for $type_name"]]]
        return [ok [::entity::core::entity::make system/type/validate-result [::entity::core::ecf::map \
            valid [::entity::core::ecf::tbool 0] violations [::entity::core::ecf::tarray $vs]]]]
    }
    set fields [::entity::core::entity::mapfield $type_def fields]
    set subj_data [::entity::core::ecf::asmap [::entity::core::entity::raw_data $subject]]
    set violations {}
    set unevaluated {}
    set declared {}
    if {$fields ne ""} {
        foreach {fk fv} [::entity::core::ecf::entries $fields] {
            if {[lindex $fk 0] ne "text"} { continue }
            set fname [lindex $fk 1]
            dict set declared $fname 1
            set spec [::entity::core::ecf::asmap $fv]
            set optional [expr {$spec ne "" && [::entity::core::ecf::bool_is [::entity::core::ecf::get $spec optional]]}]
            set present [expr {$subj_data ne "" && [::entity::core::ecf::has $subj_data $fname]}]
            if {!$optional && !$present} {
                lappend violations [::entity::core::ecf::map kind [::entity::core::ecf::tstr missing_required_field] \
                    field [::entity::core::ecf::tstr $fname] message [::entity::core::ecf::tstr "required field absent"]]
            }
        }
    }
    if {$subj_data ne ""} {
        foreach {sk sv} [::entity::core::ecf::entries $subj_data] {
            if {[lindex $sk 0] eq "text" && ![dict exists $declared [lindex $sk 1]]} {
                lappend unevaluated [lindex $sk 1]
            }
        }
    }
    set valid [expr {$violations eq {}}]
    set kv [list valid [::entity::core::ecf::tbool $valid]]
    if {$violations ne {}} { lappend kv violations [::entity::core::ecf::tarray $violations] }
    if {$unevaluated ne {}} { lappend kv unevaluated_fields [::entity::core::ecf::text_array $unevaluated] }
    return [ok [::entity::core::entity::make system/type/validate-result [::entity::core::ecf::map {*}$kv]]]
}

# ═════════════════════════ §6.2 capability handler ═════════════════════════
proc ::entity::core::handlers::capability {peer_h operation ctx} {
    switch -- $operation {
        request   { return [_cap_request $peer_h $ctx] }
        delegate  { return [_cap_delegate $peer_h $ctx] }
        revoke    { return [_cap_revoke $peer_h $ctx] }
        configure { return [_cap_configure $peer_h $ctx] }
        default   { return [err 501 unsupported_operation $operation] }
    }
}

proc ::entity::core::handlers::_cap_request {peer_h ctx} {
    set params [_params $ctx]
    set author [::entity::core::entity::bytes [dict get $ctx exec] author]
    if {$author eq ""} { return [err 403 capability_denied] }
    return [_cap_mint_bounded $peer_h $ctx [dict get $ctx caller_cap] $params [req_grants $params] $author ""]
}

proc ::entity::core::handlers::_cap_delegate {peer_h ctx} {
    set params [_params $ctx]
    set author [::entity::core::entity::bytes [dict get $ctx exec] author]
    set ph [expr {$params ne "" ? [::entity::core::entity::bytes $params parent] : ""}]
    if {$ph eq ""} { return [err 400 unexpected_params "delegate: parent required"] }
    if {[is_zero_hash $ph]} { return [err 400 unexpected_params "delegate: zero parent"] }
    set id_hash [dict get [::entity::core::peer::identity $peer_h] id_hash]
    if {!($author ne "" && $id_hash eq $author)} {
        return [err 501 unsupported_operation "delegate: same-peer-only in v1"]
    }
    return [_cap_mint_bounded $peer_h $ctx [dict get $ctx caller_cap] $params [req_grants $params] $author $ph]
}

proc ::entity::core::handlers::_cap_revoke {peer_h ctx} {
    set params [_params $ctx]
    set store_h [::entity::core::peer::store $peer_h]
    set token_h [expr {$params ne "" ? [::entity::core::entity::bytes $params token] : ""}]
    if {$token_h eq ""} { return [err 400 unexpected_params "revoke: missing token"] }
    if {[is_zero_hash $token_h]} { return [err 400 unexpected_params "revoke: zero token"] }
    set marker [::entity::core::entity::make system/capability/revocation [::entity::core::ecf::map \
        token [::entity::core::ecf::bstr $token_h] revoked_at [::entity::core::ecf::tint [::entity::core::capability::now_ms]]]]
    ::entity::core::store::bind $store_h "/[::entity::core::peer::local_peer $peer_h]/system/capability/revocations/[binary encode hex $token_h]" $marker
    return [ok [::entity::core::wire::empty_params]]
}

proc ::entity::core::handlers::_cap_configure {peer_h ctx} {
    set params [_params $ctx]
    set store_h [::entity::core::peer::store $peer_h]
    set pp [expr {$params ne "" ? [::entity::core::entity::text $params peer_pattern] : ""}]
    if {$pp eq ""} { return [err 400 unexpected_params "configure: missing peer_pattern"] }
    set is_hex [expr {[string length $pp] == 66 && [string is xdigit -strict $pp] && [string tolower $pp] eq $pp}]
    if {!($pp eq "default" || $is_hex || [::entity::core::capability::is_peer_id $pp])} {
        return [err 400 invalid_peer_pattern $pp]
    }
    ::entity::core::store::bind $store_h "/[::entity::core::peer::local_peer $peer_h]/system/capability/policy/$pp" $params
    return [ok [::entity::core::wire::empty_params]]
}

proc ::entity::core::handlers::_cap_mint_bounded {peer_h ctx caller_cap params req_grants grantee_hash parent} {
    set local [::entity::core::peer::local_peer $peer_h]
    set bounded 0
    if {$caller_cap ne ""} {
        set parent_grants [::entity::core::capability::grants_of_token $caller_cap]
        set bounded 1
        foreach cg_raw $req_grants {
            set c [::entity::core::capability::parse_grant $cg_raw]
            set covered 0
            foreach pg $parent_grants {
                if {[::entity::core::capability::grant_subset $local $local $local $c $pg]} { set covered 1; break }
            }
            if {!$covered} { set bounded 0; break }
        }
    }
    if {!$bounded} { return [err 403 scope_exceeds_authority] }

    # §5.6 MIN_DEFINED temporal ceiling (CAP-5 / CAP-6). Sample created_at ONCE and
    # convert the duration term against that same instant.
    #
    # Note what this is NOT: an authorization decision. An over-long ttl_ms from a
    # bounded caller MINTS a clamped token and returns 200 — "rejecting it is
    # non-conformant" (§5.6). The bound exists because `request` mints a ROOT token
    # (parent: null), so §5.6's parent-child attenuation never reaches it; without this
    # clamp, temporal attenuation is the one dimension a requester could escape, and
    # policy withdrawal would have no bounded latency.
    set created_at [::entity::core::capability::now_ms]
    set terms {}
    if {$parent ne ""} {
        set pt [::entity::core::capability::cap_resolve \
                    [dict get $ctx included] [::entity::core::peer::store $peer_h] $parent]
        if {$pt ne ""} { lappend terms [::entity::core::entity::uint $pt expires_at] }
    }
    if {$caller_cap ne ""} { lappend terms [::entity::core::entity::uint $caller_cap expires_at] }
    if {$params ne ""} {
        set ttl [::entity::core::entity::uint $params ttl_ms]
        if {$ttl ne ""} { lappend terms [::entity::core::capability::add_ttl $created_at $ttl] }
    }
    set ceiling ""
    foreach t $terms {
        if {$t eq ""} { continue }
        if {$ceiling eq "" || $t < $ceiling} { set ceiling $t }
    }

    set m [::entity::core::peer::mint_token_at $peer_h $created_at $grantee_hash $req_grants $parent $ceiling]
    return [ok [::entity::core::entity::make system/capability/grant [::entity::core::ecf::map \
        token [::entity::core::ecf::bstr [::entity::core::entity::hash [dict get $m token]]]]] \
        [::entity::core::peer::cap_included $peer_h $m]]
}

# ═════════════════════════ §7a conformance handlers (--validate only) ═════════════════════════
proc ::entity::core::handlers::echo {peer_h operation ctx} {
    if {$operation ne "echo"} { return [err 501 unsupported_operation $operation] }
    set p [_params $ctx]
    if {$p eq ""} { return [err 400 invalid_params "echo requires params"] }
    return [ok $p]
}

proc ::entity::core::handlers::dispatch_outbound {peer_h operation ctx} {
    if {$operation ne "dispatch"} { return [err 501 unsupported_operation $operation] }
    set p [_params $ctx]
    if {$p eq ""} { return [err 400 invalid_params "dispatch-outbound requires a params entity"] }
    set local [::entity::core::peer::local_peer $peer_h]
    set store_h [::entity::core::peer::store $peer_h]
    set target [::entity::core::entity::text $p target]
    set op [::entity::core::entity::text $p operation]
    set value [::entity::core::entity::field $p value]
    # GUIDE-CONFORMANCE §7a.1 (0.8.2.19): the reentry carriers are PLURAL — arrays of
    # nested entities, the single-granter case being an array of ONE. They were singular,
    # which made §1.4's multi-signature-root rule ungateable: driving that input needs two
    # granter identities and two signatures, and a single-credential carrier cannot express
    # it.
    #
    # ⛔ THE SINGULAR SPELLINGS STAY ACCEPTED AND THE EXIT CONDITION IS NAMED, because the
    # rename is NOT independent of the oracle pin: the pinned oracle sends the SINGULAR
    # names, so a plural-only peer reads the triple as absent there, takes the ambient arm
    # and refuses (measured on the `go` vanguard as 2 of 778 severities moving PASS→FAIL).
    # Remove the fallback when tools/oracle-pin.env's `ref` names an oracle whose
    # dispatch-outbound probe sends the plural carriers, and not before.
    set cap [::entity::core::entity::entity_field $p reentry_capability]
    set granters [::entity::core::entity::entity_list_field $p reentry_granters reentry_granter]
    set cap_sigs [::entity::core::entity::entity_list_field $p reentry_cap_signatures reentry_cap_signature]
    if {$value eq ""} { return [err 400 invalid_params "dispatch-outbound requires value"] }
    # THE TRIPLE IS ALL-OR-NONE (§7a.1). Three present selects the PRESENTED arm, three
    # absent the AMBIENT arm, and a PARTIAL set is 400 invalid_params: a partial credential
    # is MALFORMED, not ambient, and reading it as ambient would silently downgrade a
    # caller's intent. An empty array counts as absent, and a missing `value` is its own
    # separate 400 above.
    set n_present [expr {($cap ne "") + ([llength $granters] ? 1 : 0) + ([llength $cap_sigs] ? 1 : 0)}]
    if {$n_present != 0 && $n_present != 3} {
        return [err 400 invalid_params "dispatch-outbound reentry authority is all-or-none"]
    }
    set has_cred [expr {$n_present == 3}]
    if {!$has_cred} { set cap ""; set granters {}; set cap_sigs {} }
    # §7a.1 generic relay: `value` is the downstream's params entity data and MUST be
    # forwarded VERBATIM, never re-wrapped (re-wrapping double-nests — the
    # non-conformant party the keystone matrix caught). uri = the bare target: the
    # receiver canonicalizes it to ITSELF (the §6.11 caller = B-role on the same conn).
    set value_map [::entity::core::ecf::asmap $value]
    set inner_data [expr {$value_map ne "" ? $value_map : [::entity::core::ecf::map value $value]}]
    set inner [::entity::core::entity::make primitive/any $inner_data]
    # `target` arrives as any of §1.4's three spellings and the validator sends the SCHEMED
    # ABSOLUTE form. Both Dimension 1's handler pattern and the resource target want the
    # PEER-RELATIVE path — §1.4's PD-2 block says so for Dimension 1, and a resource target
    # carrying a scheme is not a path at all. The outgoing uri stays the RAW target: the
    # receiver canonicalizes it in its own frame.
    set rel_target [::entity::core::capability::peer_relative_of $target]
    set resource [::entity::core::wire::resource_target "system/handler/$rel_target"]

    # ── §1.4 PD-2: the gate, BEFORE the sub-dispatch leaves the peer ──
    #
    # §6.8 [MUST] (0.8.2.24): "Row 1's ceiling is the executing handler's OWN GRANT, and it
    # is never absent... treats a missing or invalid one as permission_denied, and FORBIDS
    # FALLING BACK TO THE CALLER'S CAPABILITY. A handler with no valid grant does not run."
    # `ctx.handler_pattern` is the ABSOLUTE pattern §6.6's tree walk answered and is carried
    # rather than recomputed; grant_path_for is tolerant of that spelling.
    set own_grant [::entity::core::store::get_at $store_h \
        [::entity::core::capability::grant_path_for $local [dict get $ctx handler_pattern]]]
    if {$own_grant eq ""} {
        return [err 403 capability_denied "no handler grant for [dict get $ctx handler_pattern]"]
    }
    # §7a.2a (ratified shape (a), in-band): the credential, its granters and its signatures
    # arrive NESTED IN PARAMS, not in envelope.included — so a verifier handed `ctx.included`
    # alone cannot resolve a single link and EVERY credential reads as invalid. The merged
    # bundle is keyed BY CONTENT HASH, the same way the envelope keys `included`, which is
    # what envelope::inc guarantees by construction.
    #
    # ⚠ NEITHER A GREP NOR THE WIRE CAN CHECK THIS. The validator also carries the credential
    # in the PARENT envelope, so a peer that builds the bundle with the wrong keys still
    # passes the wire probe — it is working off a copy nobody put there. That is how the
    # `python` vanguard passed with a mis-keyed bundle. test/pd2.tcl asserts the credential
    # resolves OUT OF THE BUNDLE, plus the negative.
    set bundle [dict get $ctx included]
    if {$has_cred} {
        lappend bundle [::entity::core::envelope::inc $cap]
        foreach e $granters { lappend bundle [::entity::core::envelope::inc $e] }
        foreach e $cap_sigs { lappend bundle [::entity::core::envelope::inc $e] }
    }
    # §1.4: target_peer = extract_peer(uri, local_peer_id). WHERE THAT ANSWERS THE LOCAL
    # PEER the uri arrived peer-relative, there is no peer in it, and the §6.11 seam's
    # actual destination is the connection's remote — so that is the fallback, and it is
    # REQUIRED rather than defensive: without it Dimension 4 is tested against the local
    # peer and passes vacuously on the default {include: [local]}, "the exemption would then
    # never be exercised and a bypass would read as a compose".
    set uri_peer [::entity::core::capability::extract_peer $local $target]
    set target_peer $uri_peer
    if {$uri_peer eq $local} {
        set remote [::entity::core::conn::get [dict get $ctx conn] hello_peer_id]
        if {$remote ne ""} { set target_peer $remote }
    }
    set have_relax 0
    set relax_scope ""
    if {$has_cred} {
        set revoked [::entity::core::capability::is_revoked $local $store_h $cap $bundle]
        lassign [::entity::core::capability::target_minted_peers_relaxation \
                     $local $target_peer $store_h $cap $bundle $revoked] have_relax relax_scope
    }
    if {![::entity::core::capability::check_outbound_sub_dispatch $local $target_peer \
              $rel_target $op $own_grant $resource $have_relax $relax_scope]} {
        # §7a.1a: the surfaced code belongs to the AUTHORIZATION domain. A transport- or
        # gateway-class code (503 / no_outbound_seam) would launder an authorization verdict
        # into a route fault, and the ambient and presented branches would then disagree
        # about what the same gate decided. The 503 below stays for a genuinely absent seam.
        return [err 403 capability_denied "outbound sub-dispatch not authorized by the handler grant"]
    }
    set resp [::entity::core::peer::outbound_dispatch $peer_h [dict get $ctx conn] \
        $target $op $inner $cap $granters $cap_sigs $resource]
    if {$resp eq ""} { return [err 503 no_outbound_seam "no live section 6.11 reentry connection"] }
    set root [::entity::core::envelope::root $resp]
    set status [::entity::core::entity::uint $root status]
    if {$status eq ""} { set status 0 }
    set result_cbor [::entity::core::entity::field $root result]
    if {$result_cbor eq ""} { set result_cbor [::entity::core::ecf::emptymap] }
    return [ok [::entity::core::entity::make primitive/any [::entity::core::ecf::map \
        status [::entity::core::ecf::tint $status] result $result_cbor]]]
}
