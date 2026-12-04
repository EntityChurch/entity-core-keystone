# dispatch.s — frame read loop + envelope parse + routing + handlers.
# GAS/AT&T. Entities/hashes via FFI; the envelope/data-map CBOR via cbor.s (A-ASM-004).
# Currently implements: hello. authenticate/tree/capability/§9.1 floor land next.

	.include "macros.s"
	.extern ec_content_hash
	.extern write_all, mcpy, strlen
	.extern read_head, skip_value, map_find, get_text, memeq
	.extern cbor_check_frame
	.extern w_u8, w_map, w_arr, w_uint, w_txt, w_bstr, w_raw, w_cstr
	.extern ec_ed25519_verify, ec_ed25519_sign, ec_peerid_format
	.extern g_peerid, g_peerid_len, g_pubkey, g_seed, g_opengrants

	.section .rodata
k_root:   .asciz "root"
k_data:   .asciz "data"
k_op:     .asciz "operation"
k_rid:    .asciz "request_id"
k_result: .asciz "result"
k_status: .asciz "status"
k_nonce:  .asciz "nonce"
k_peerid: .asciz "peer_id"
k_ktypes: .asciz "key_types"
k_protos: .asciz "protocols"
k_ts:     .asciz "timestamp"
k_hfmts:  .asciz "hash_formats"
k_chash:  .asciz "content_hash"
k_type:   .asciz "type"
k_resource: .asciz "resource"
k_targets:  .asciz "targets"
k_params:   .asciz "params"
k_author:   .asciz "author"
k_capability: .asciz "capability"
k_uri:       .asciz "uri"
s_entity_scheme: .asciz "entity://"
ka_expires:  .asciz "expires_at"
ka_notbefore: .asciz "not_before"
s_star:     .asciz "*"
# §5.4 (0.8.2.20) — the unmatchable value canonicalize answers for a form it cannot
# resolve. Unreachable as a real canonical path BY CONSTRUCTION: its first segment would
# have to be a peer_id, and is_peer_id wants ≥46 Base58 characters while '-' is not in the
# Base58 alphabet at all.
s_never_match: .ascii "/never-match"
	.equ NEVER_LEN, . - s_never_match
# F-peers (§5.4 is_peer_id): Base58 alphabet (Bitcoin), 58 bytes, no terminator needed —
# is_peer_id always scans exactly 58 entries.
s_base58_alpha: .ascii "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
v_hello:  .asciz "hello"
v_ed25519:.asciz "ed25519"
v_ed448:  .asciz "ed448"
v_ecore:  .asciz "entity-core/1.0"
v_ecfv1:  .asciz "ecfv1-sha256"
t_hello:  .asciz "system/protocol/connect/hello"
t_resp:   .asciz "system/protocol/execute/response"
t_put_result: .asciz "system/tree/put-result"
t_listing:    .asciz "system/tree/listing"
k_entity:     .asciz "entity"
k_expected:   .asciz "expected_hash"
k_path:       .asciz "path"
k_count:      .asciz "count"
k_offset:     .asciz "offset"
k_entries:    .asciz "entries"
k_hash:       .asciz "hash"
k_has_children: .asciz "has_children"
t_handler:    .asciz "system/handler"
t_deletion_marker: .asciz "system/deletion-marker"
t_iface:      .asciz "system/handler/interface"
t_reg_result: .asciz "system/handler/register-result"
k_manifest:   .asciz "manifest"
k_name:       .asciz "name"
k_pattern:    .asciz "pattern"
k_internal_scope: .asciz "internal_scope"
k_expr_path:  .asciz "expression_path"
k_interface:  .asciz "interface"
k_req_scope:  .asciz "requested_scope"
k_grant:      .asciz "grant"
p_hnd_slash:  .asciz "system/handler/"
p_cap_grants: .asciz "system/capability/grants/"
p_sig_slash:  .asciz "system/signature/"
p_sys_slash:  .asciz "system/"
p_sys_bare:   .asciz "system"
s_pat_connect: .asciz "system/protocol/connect"
s_iface_tree:  .asciz "system/handler/system/tree"
s_iface_connect: .asciz "system/handler/system/protocol/connect"
s_iface_cap:   .asciz "system/handler/system/capability"
s_pat_echo:    .asciz "system/validate/echo"
s_iface_echo:  .asciz "system/handler/system/validate/echo"
s_name_echo:   .asciz "validate/echo"
s_pat_dout:    .asciz "system/validate/dispatch-outbound"
s_iface_dout:  .asciz "system/handler/system/validate/dispatch-outbound"
s_name_dout:   .asciz "validate/dispatch-outbound"
va_dispatch:   .asciz "dispatch"
k_input_type:  .asciz "input_type"
k_output_type: .asciz "output_type"
v_prim_any:    .asciz "primitive/any"
p_cap_policy: .asciz "system/capability/policy/"
p_cap_revoke: .asciz "system/capability/revocations/"
t_revocation: .asciz "system/capability/revocation"
k_reason:     .asciz "reason"
k_revoked_at: .asciz "revoked_at"
k_peer_pattern: .asciz "peer_pattern"
ec_invalid_params: .asciz "invalid_params"
hexchars:     .ascii "0123456789abcdef"
ec_unexpected_params: .asciz "unexpected_params"
ec_hash_mismatch:     .asciz "hash_mismatch"
ec_non_canonical:     .asciz "non_canonical_ecf"
ec_path_required:     .asciz "path_required"
ec_ambiguous_res:     .asciz "ambiguous_resource"
ec_malformed_res:     .asciz "malformed_resource"
ec_invalid_path:      .asciz "invalid_path"
ec_unsupported_chf:   .asciz "unsupported_content_hash_format"

	.bss
	.globl b_req
	.lcomm b_req,    16777216
	.lcomm b_dhello, 4096
	.lcomm b_dresp,  8192
	.lcomm b_env,    16384
	.lcomm ch_hello, 64
	.lcomm ch_resp,  64
	# §6.3 put-admission scratch: the recomputed content_hash of the SUBMITTED entity.
	.lcomm ch_admit, 64
	# §5.2 scope-check channel. Process globals rather than arguments, for the reason
	# ch_admit/ch_bind are: this peer forks per connection and a child serves ONE frame at
	# a time, so there is no second request to race with — and the alternative is threading
	# five values through four call layers with six callee-saved registers already spoken
	# for. grant_scope_ok CLEARS g_res_map on entry so a stale map can never widen a later
	# single-target check.
	.lcomm g_res_map,    8           # the caller's `resource` map for this request, or 0
	.lcomm g_gs_tgt_ptr, 8           # the single concrete subject, when g_res_map is 0
	.lcomm g_gs_tgt_len, 8
	.lcomm g_gro_t_ptr,  8           # the target being examined inside the map walk
	.lcomm g_gro_t_len,  8
	# §5.2 effective-targets result (§3.3's ladder, 0.8.2.20)
	.lcomm g_eff_ptr,    8
	.lcomm g_eff_len,    8
	.lcomm g_tok_data,   8           # §6.3: the token verify_get_scope authorized against
	.lcomm ch_bind,  64              # §3.1 included-key bind: recomputed content_hash
                                         # (fork-per-connection, so a process global is
                                         # one frame at a time — same argument as ch_admit)
	.lcomm b_nonce,  32
	.lcomm b_ts,     16
	.lcomm b_hdr,    8
	.globl g_connfd
	.lcomm g_connfd, 8
	.globl g_rid_ptr
	.lcomm g_rid_ptr,8
	.globl g_rid_len
	.lcomm g_rid_len,8
	.lcomm g_dhlen,  8
	.lcomm g_drlen,  8
	.lcomm g_ms,     8
	.globl g_handler_ptr
	.globl g_handler_len
	.lcomm g_handler_ptr, 8
	.lcomm g_handler_len, 8
	# F-peers: extract_peer(execute.data.uri, local_peer_id) result — the target_peer used by
	# the §5.2 peers-scope check. Set by derive_handler; defaults to g_peerid/g_peerid_len.
	# .globl'd (like g_handler_ptr/len above) so tools/peers-scope-test.c can drive/inspect it.
	.globl g_target_peer_ptr
	.globl g_target_peer_len
	.lcomm g_target_peer_ptr, 8
	.lcomm g_target_peer_len, 8
	# ---- A-ASM-011 per-fork write store (path→entity) ----
	# store_idx: up to STORE_MAX entries × 32 B  [path_ptr, path_len, blob_ptr, blob_len].
	# store_arena: copy arena — the request buffer b_req is reused each frame, so a put must
	# COPY its path + entity bytes here to persist across frames of the connection. Sized for
	# a full --profile core sweep, which multiplexes every stateful probe (hundreds of puts,
	# incl. the concurrency sustained-load fan) onto ONE connection = ONE fork's store.
	.equ STORE_MAX,   8192
	.lcomm store_idx,   262144        # STORE_MAX × 32
	.lcomm store_count, 8
	.equ STORE_ARENA_CAP, 67108864    # 64 MiB
	.lcomm store_arena, 67108864
	.lcomm store_used,  8
	.lcomm b_prd_data,  256
	.lcomm prd_ch,      64
	.lcomm b_put_resp,  2048
	.lcomm put_resp_ch, 64
	.lcomm b_put_env,   4096
	.lcomm b_canon,     4096          # canonicalized store key: /{localPeerID}/{relative-path}
	# ---- listing scratch (trailing-slash get → system/tree/listing) ----
	# listing_ents: up to 384 distinct child segments × 32 B
	#   [0]=seg_ptr [8]=seg_len [16]=hash_ptr(0=null) [24]=has_children(0/1).
	.lcomm listing_ents, 12288
	.lcomm listing_n,   8
	.lcomm g_cpref_ptr, 8
	.lcomm g_cpref_len, 8
	.lcomm g_lprefix_ptr, 8
	.lcomm g_lprefix_len, 8
	.lcomm b_list_data, 2097152       # 2 MiB listing result data
	.lcomm list_data_ch, 64
	.lcomm b_list_env,  2097152
	# ---- system/handler register/unregister scratch ----
	.lcomm b_iface_data, 4096
	.lcomm iface_ch,     64
	.lcomm b_iface_ent,  4096
	.lcomm b_hdlr_data,  4096
	.lcomm hdlr_ch,      64
	.lcomm b_hdlr_ent,   4096
	.lcomm b_htok_data,  4096
	.lcomm g_htoklen,    8
	.lcomm htok_ch,      64
	.lcomm b_htok_ent,   4096
	.lcomm htok_sig,     64
	.lcomm b_hsig_data,  512
	.lcomm hsig_ch,      64
	.lcomm b_hsig_ent,   1024
	.lcomm b_regres_data, 4096
	.lcomm regres_ch,    64
	.lcomm b_regres_env, 8192
	.lcomm b_hpath,      1024
	.lcomm b_hex,        128
	.lcomm g_hpat_ptr,   8
	.lcomm g_hpat_len,   8
	.lcomm b_ent_scratch, 8192
	.lcomm g_chbuf,      8
	.lcomm g_tmplen,     8
	.lcomm b_ipath,      512
	.lcomm g_ipath_len,  8
	.lcomm b_zero33,     48
	# ---- multisig (§5.5) granter verification scratch ----
	.lcomm g_ms_thresh,  8
	.lcomm g_ms_valid,   8
	.lcomm g_ms_local,   8
	.lcomm g_ms_sigptr,  8
	.lcomm g_ms_sigs,    256          # up to 32 signer-hash pointers
	# ---- §5.5 delegation-chain walk + §5.5a canonicalization frames ----
	# A frame is a granter's peer_id (base58, <=128 bytes), derived from its system/peer
	# entity in `included` — it is not on the wire. `c` = the link nearer the leaf, `p` =
	# the link nearer the root; `s`/`q` are the sub/super sides of whichever comparison is
	# running, so the exclude direction can be reversed without copying a frame.
	.lcomm g_cfr,      128
	.lcomm g_cfrlen,   8
	.lcomm g_pfr,      128
	.lcomm g_pfrlen,   8
	.lcomm g_sfr_ptr,  8
	.lcomm g_sfr_len,  8
	.lcomm g_qfr_ptr,  8
	.lcomm g_qfr_len,  8
	.lcomm g_dfr,      128            # dispatch-surface frame (the presented cap's granter)
	.lcomm g_dfrlen,   8
	.lcomm b_canon_a,  1024           # canonicalized child / request-target
	.lcomm b_canon_b,  1024           # canonicalized parent / grant pattern
	.lcomm g_pgee,     48             # child link's granter hash, carried across one hop
	.lcomm g_now,      8              # §5.5 `t` — sampled ONCE per verdict, never per link
	.lcomm g_link_ch,  64             # recomputed content hash of the link under test
	# ---- §6.2 CAP-5 / §5.6 MIN_DEFINED mint ceiling ----
	.lcomm g_caller_td,  8            # the caller capability's token data (the bounding term)
	.lcomm g_params_data, 8           # request params.data (carries ttl_ms)
	.lcomm g_exp_have,   8
	.lcomm g_expv,       8
	# ---- revoke scratch ----
	.lcomm b_revoke_data, 512
	.lcomm revoke_ch,    64
	.lcomm b_revoke_ent, 1024

	.text
	.globl peer_bootstrap
	.type peer_bootstrap, @function
# Compute this peer's identity_hash = content_hash of its system/peer entity, and
# cache the peer-entity data bytes (reused when this peer is emitted in `included`).
peer_bootstrap:
	push %r15
	lea  b_peerdata(%rip), %r15
	mov  $2, %sil
	call w_map
	lea  ka_ktype(%rip), %rdi
	call w_cstr
	lea  v_ed25519(%rip), %rdi
	call w_cstr
	lea  ka_pubkey(%rip), %rdi
	call w_cstr
	lea  g_pubkey(%rip), %rsi
	mov  $32, %rdx
	call w_bstr
	lea  b_peerdata(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_peerdata_len(%rip)
	lea  ta_peer(%rip), %rdi
	mov  $11, %rsi
	lea  b_peerdata(%rip), %rdx
	mov  g_peerdata_len(%rip), %rcx
	lea  g_identity_hash(%rip), %r8
	call ec_content_hash
	pop  %r15
	ret

# =====================================================================
# conn_serve(rdi = connfd) — read framed requests, dispatch each, until EOF.
# =====================================================================
	.globl conn_serve
	.type conn_serve, @function
conn_serve:
	push %r12
	mov  %rdi, %r12
	mov  %r12, g_connfd(%rip)
	# Per-connection handshake state, cleared HERE rather than in build_hello_response.
	# The fork-per-connection path gets a fresh zeroed .bss for free, but host.s's
	# fork-exhaustion fallback serves a connection INLINE in the parent and reuses one
	# process across connections — so the reset has to sit at the start of a connection,
	# not at the start of a handshake. It used to live in build_hello_response, which was
	# fine while nothing read the latch before the hello and is wrong now that §4.7 rows
	# 8/9 do: a second hello must see the state its predecessor left, and only a NEW
	# connection may clear it.
	movq $0, g_authenticated(%rip)
	movq $0, g_hello_done(%rip)
	movq $0, g_hello_peer_len(%rip)
	call seed_dispatch_entities      # publish §6.2 native dispatch entities into this fork
.Lcs_loop:
	# read 4-byte BE length header
	mov  %r12, %rdi
	lea  b_hdr(%rip), %rsi
	mov  $4, %rdx
	call read_full
	cmp  $4, %rax
	je   .Lcs_hdr_ok
	# §4.11 — THE TWO ENDS-OF-STREAM ARE DIFFERENT EVENTS AND THEY DIFFER BY ONE BYTE.
	#
	# Zero bytes read is a clean close AT A FRAME BOUNDARY: there is no refusal here and
	# nobody to answer, and emitting a coded frame would be refusing an ordinary hangup.
	# One to three bytes and then FIN is "a length prefix that never completes", which
	# §4.11's framing arm names in as many words and assigns 400 invalid_request.
	#
	# This loop used to collapse both into `jne .Lcs_done`, which is why the peer closed
	# on a truncated frame with nothing on the wire — §4.11's named "CLOSING with no
	# coded frame", indistinguishable from a network fault (§4.6).
	test %rax, %rax
	jz   .Lcs_done
	jmp  .Lcs_truncated
.Lcs_hdr_ok:
	mov  b_hdr(%rip), %eax
	bswap %eax                       # BE → host
	mov  %eax, %ecx                  # frame len
	test %ecx, %ecx
	jz   .Lcs_loop                   # zero-length frame: ignore
	cmp  $MAX_FRAME, %ecx            # > 16 MiB (§9.1 default payload cap) → 413, keep serving
	ja   .Lcs_oversize
	# read body
	mov  %r12, %rdi
	lea  b_req(%rip), %rsi
	mov  %ecx, %edx
	mov  %rdx, %r13
	call read_full
	cmp  %r13, %rax
	jne  .Lcs_truncated              # declared N, delivered fewer, then EOF
	# ---- §4.11 DECODE BOUNDARY ----
	# Sited HERE, above dispatch, and that placement is the requirement rather than a
	# convenience: §4.11 is about frames refused PRE-ADMISSION, so every one of these
	# causes has to be decided before the §1.4 address gate, before authentication and
	# before any capability question. A peer that runs its address gate first answers
	# `invalid_request` to a tagged frame and has not implemented §6.3's decode-time
	# reject at all — it has merely refused the frame for an unrelated reason that
	# happens to share a code.
	mov  %r13, %rdi
	call frame_precheck              # 0 ok | 1 tag | 2 never becomes an Envelope
	cmp  $1, %rax
	je   .Lcs_noncanon
	cmp  $2, %rax
	je   .Lcs_undecodable
	# §3.1 / §1.8 resolution integrity, at the boundary rather than at the lookup.
	call included_all_keys_bind
	test %rax, %rax
	jz   .Lcs_miskeyed
	call dispatch
	jmp  .Lcs_loop
.Lcs_truncated:
	# Uncorrelated BY CONSTRUCTION — the request_id lives inside a frame that never
	# arrived — and §4.11 provides for exactly that: "otherwise as a best-effort coded
	# frame carrying no correlation". Then close: the stream is no longer framed, so
	# there is nothing further to serve.
	movq $0, g_rid_len(%rip)
	mov  $400, %rdi
	lea  ec_invalid_request(%rip), %rsi
	call send_error
	jmp  .Lcs_done
.Lcs_noncanon:
	# A CBOR tag in the frame. ENTITY-CBOR-ENCODING §6.3 defines `non_canonical_ecf` for
	# tag-policy violations specifically and already MUSTs the refusal; §4.11 rules that
	# same code non-conformant on the FRAMING arm, which is why the two are separate
	# labels here and not one catch-all.
	#
	# The frame is otherwise structurally sound — cbor_check_frame reports TAG only when
	# the walk completed and consumed exactly the frame — so the lenient readers are safe
	# on it and the request_id is recoverable. That ordering is what makes the salvage
	# legitimate rather than a second parse of condemned bytes.
	call salvage_rid
	mov  $400, %rdi
	lea  ec_non_canonical(%rip), %rsi
	call send_error
	jmp  .Lcs_loop                   # the FRAMING is intact: keep serving
.Lcs_undecodable:
	# Complete frame, and not a CBOR value this peer can walk. No salvage is attempted
	# and that is the point: the shape was never established, so map_find over these
	# bytes would be reading a structure that does not exist.
	movq $0, g_rid_len(%rip)
	mov  $400, %rdi
	lea  ec_invalid_request(%rip), %rsi
	call send_error
	jmp  .Lcs_loop
.Lcs_miskeyed:
	# An `included` entry filed under a key that is not its content_hash. §5.2a: a peer
	# that refuses at the DECODE BOUNDARY answers 400 hash_mismatch. `non_canonical_ecf`
	# is not conformant here — the bytes ARE canonical; what is false is the claim the
	# KEY makes, and that code's remedy (re-encode) sends an honest caller to the wrong
	# layer.
	#
	# included_find_by_key keeps its own bind check and that duplication is deliberate:
	# this one is what the WIRE observes, that one is the backstop for any future caller
	# that reaches the map without coming through here. Both spell the same rule.
	call salvage_rid
	mov  $400, %rdi
	lea  ec_hash_mismatch(%rip), %rsi
	call send_error
	jmp  .Lcs_loop
.Lcs_oversize:
	# §4.10(a): answer 413 payload_too_large NOW, then close. request_id is unknown
	# (the body was never parsed) → echo empty, which the section's emission shape
	# explicitly provides for: "SHOULD emit a 413 correlated by request_id when the
	# id is available, and otherwise MAY close the connection after a best-effort
	# coded frame".
	#
	# This used to DRAIN the whole declared body first — in <=1 MiB chunks, up to the
	# 4 GiB a 32-bit length header can name — so the connection could stay framed and
	# keep serving. That reads as the more conformant choice and is the opposite:
	# §4.10(a) requires rejecting "BEFORE fully buffering or decoding it where the
	# transport allows", and the drain is the fully-buffering it forbids, done one
	# buffer at a time. A sender that declares 4 GiB and sends 1 KiB parks the child
	# in read(2) for as long as it likes, and no 413 is ever emitted because the peer
	# is still politely waiting for the payload it already knows it will refuse.
	# Measured 2026-08-29: the oracle timed out reading the response every time and
	# recorded "connection terminated without a 413 frame".
	#
	# Staying framed is worth nothing once the frame is known to be unservable, and
	# the connection is the attacker's to waste, not ours.
	movq $0, g_rid_len(%rip)
	mov  $413, %rdi
	lea  ec_payload_too_large(%rip), %rsi
	call send_error
	jmp  .Lcs_done
.Lcs_done:
	mov  %r12, %rdi
	ksys SYS_close
	pop  %r12
	ret

# read_full(rdi=fd, rsi=buf, rdx=n) -> rax = bytes read (n on success)
	.type read_full, @function
read_full:
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rdi, %r12                  # fd
	mov  %rsi, %r13                  # buf
	mov  %rdx, %r14                  # remaining
	xor  %r15, %r15                  # got
.Lrf:	test %r14, %r14
	jz   .Lrf_done
	mov  %r12, %rdi
	lea  (%r13,%r15), %rsi
	mov  %r14, %rdx
	ksys SYS_read
	test %rax, %rax
	jle  .Lrf_done                   # EOF/error
	add  %rax, %r15
	sub  %rax, %r14
	jmp  .Lrf
.Lrf_done:
	mov  %r15, %rax
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	ret

# frame_precheck(rdi = frame length) -> rax = 0 OK | 1 tag | 2 never becomes an Envelope.
# A thin adapter over cbor.s's strict checker so the read loop names the buffer once.
	.type frame_precheck, @function
frame_precheck:
	push %rbx
	mov  %rdi, %rbx
	lea  b_req(%rip), %rdi
	lea  (%rdi,%rbx), %rsi
	call cbor_check_frame
	pop  %rbx
	ret

# salvage_rid — set g_rid_ptr/g_rid_len from root.data.request_id, or leave the response
# uncorrelated if any step of that is absent.
#
# ZEROES FIRST, unconditionally. g_rid_* are process globals and a child serves many
# frames, so a frame that carries no request_id would otherwise be answered with the
# PREVIOUS frame's — a correlation id that names a completed request is worse than none,
# because the caller matches it to something.
#
# Only ever called on bytes cbor_check_frame has already walked to completion.
	.type salvage_rid, @function
salvage_rid:
	push %rbx
	movq $0, g_rid_len(%rip)
	lea  b_req(%rip), %rdi
	lea  k_root(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsr_ret
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsr_ret
	mov  %rax, %rdi
	lea  k_rid(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsr_ret
	mov  %rax, %rdi
	call get_text
	mov  %rax, g_rid_ptr(%rip)
	mov  %rdx, g_rid_len(%rip)
.Lsr_ret:
	pop  %rbx
	ret

# included_all_keys_bind() -> rax = 1 if every checkable `included` entry hashes to the
# key it is filed under, else 0.  §3.1 / §1.8, at the decode boundary.
#
# SCOPE, stated because it is a hole and not an omission: only 33-byte keys are checked.
# A key of any other length cannot be an ecfv1-sha256 content_hash, and included_find_by_key
# only ever MATCHES 33-byte keys — so an entry filed under a 7-byte key is unresolvable by
# construction and refusing it here would be refusing a frame nothing can act on. If a
# second hash format ever widens that lookup, this length test widens with it.
	.type included_all_keys_bind, @function
included_all_keys_bind:
	push %rbx
	push %r12
	push %r13
	push %r14
	lea  b_req(%rip), %rdi
	lea  ka_included(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Liab_yes                   # no `included` — nothing claims to resolve
	mov  %rax, %rdi
	call read_head                   # rax=after-head, rcx=major, rdx=count
	cmp  $5, %rcx
	jne  .Liab_no                    # `included` is a map or the envelope is not one
	mov  %rax, %r12                  # cursor
	mov  %rdx, %rbx                  # remaining pairs
.Liab_l:
	test %rbx, %rbx
	jz   .Liab_yes
	mov  %r12, %rdi
	call read_head                   # key: rax = bytes, rdx = len
	mov  %rax, %r14                  # key bytes
	mov  %rdx, %r13                  # key len
	lea  (%rax,%rdx), %r12           # cursor → value entity
	cmp  $33, %r13
	jne  .Liab_next                  # not a content_hash shape — see SCOPE above
	mov  %r12, %rdi
	mov  %r14, %rsi
	call included_key_binds
	test %rax, %rax
	jz   .Liab_no
.Liab_next:
	mov  %r12, %rdi
	call skip_value
	mov  %rax, %r12
	dec  %rbx
	jmp  .Liab_l
.Liab_yes:
	mov  $1, %eax
	jmp  .Liab_ret
.Liab_no:
	xor  %eax, %eax
.Liab_ret:
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# dispatch — parse b_req envelope, route by operation. (only hello for now)
# =====================================================================
	.type dispatch, @function
dispatch:
	push %rbx
	# Every frame starts UNCORRELATED. g_rid_* survive across frames in one child, so a
	# frame that carries no request_id would otherwise be answered with its predecessor's.
	movq $0, g_rid_len(%rip)
	# root = map_find(b_req, "root")
	lea  b_req(%rip), %rdi
	lea  k_root(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Ld_badreq                  # decodes, has no `root` — not an Envelope (§4.11)
	mov  %rax, g_root_ptr(%rip)
	# §7a: a root of type system/protocol/execute/response is a reply to one of our outbound
	# reentry echoes — demux it to its pending dispatch-outbound instead of dispatching.
	mov  %rax, %rdi
	lea  k_type(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Ld_badreq                  # a root with no `type` is not an entity
	mov  %rax, %rdi
	call get_text                    # rax = type bytes, rdx = len
	#
	# Compared by LENGTH and then bytes, and NOTHING is held across the memeq calls.
	# read_head clobbers %r9, get_text is read_head, and the op ladder below reuses
	# %r8/%r9 for the operation — parking the type there would be correct today and one
	# inserted map_find away from silently comparing the wrong bytes.
	cmp  $32, %rdx
	je   .Ld_type_resp
	cmp  $23, %rdx
	jne  .Ld_badreq
	mov  %rax, %rdi
	lea  t_execute(%rip), %rsi
	mov  $23, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_badreq
	jmp  .Ld_notresp
.Ld_type_resp:
	mov  %rax, %rdi
	lea  t_resp(%rip), %rsi
	mov  $32, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_badreq                  # length 32 and not the response type
	mov  g_root_ptr(%rip), %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Ld_ret                     # a malformed RESPONSE, not a request. Deliberately
					 # dropped: §4.11 obliges an answer to a frame that is
					 # not a request, and answering a reply would put a
					 # response on the wire for a response.
	mov  %rax, %rdi
	call handle_dispatch_response
	jmp  .Ld_ret
.Ld_notresp:
	# exec = map_find(root, "data")
	mov  g_root_ptr(%rip), %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Ld_badreq
	mov  %rax, %rbx                  # rbx = exec data map
	# request_id → save
	mov  %rbx, %rdi
	lea  k_rid(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Ld_badreq
	mov  %rax, %rdi
	call get_text                    # rax=ptr, rdx=len
	mov  %rax, g_rid_ptr(%rip)
	mov  %rdx, g_rid_len(%rip)
	# §1.4 / §6.5 step 3 — the ADDRESS gate, before the op ladder (which is where this peer
	# resolves a handler at all) and therefore before any capability question is asked. Sited
	# after the request_id is saved so the 400 can carry it. See uri_targets_local.
	mov  %rbx, %rdi                  # exec data map
	call uri_targets_local
	test %rax, %rax
	jnz  .Ld_ret                     # foreign address → 400 invalid_request already sent
	# operation
	mov  %rbx, %rdi
	lea  k_op(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Ld_badreq                  # an EXECUTE with no `operation` is not a request
	mov  %rax, %rdi
	call get_text                    # rax=opptr, rdx=oplen
	# route: save op (ptr in rax, len in rdx) then compare.
	#
	# Every branch below dispatches on LENGTH first and only then compares bytes, so a
	# length collision with an op we do route is the case to get right: a byte mismatch
	# must fall through to .Ld_unknown (→ 501 unsupported_operation), never to .Ld_ret.
	# Falling to .Ld_ret answers NOTHING, and §4.9(c) deliver-or-signal makes that the
	# one outcome a peer may not produce — the caller cannot tell it from a dead peer and
	# waits out its own timeout. Measured 2026-08-30: `ping` collides with `echo` at
	# length 4 and was dropped on exactly this branch. It costs the caller a full 20 s
	# read deadline EVERY connection, which is why t2_2_connection_churn consumed the
	# entire 10-minute budget across 29 of its 100 cycles and starved nine categories —
	# a §4.9(c) violation presenting as a connection-pressure failure.
	mov  %rax, %r8                   # op ptr
	mov  %rdx, %r9                   # op len
	# op == "hello"?
	cmp  $5, %r9
	jne  .Ld_try_auth
	mov  %r8, %rdi
	lea  v_hello(%rip), %rsi
	mov  $5, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_unknown                 # len 5 but not "hello" → 501, never a silent drop
	# §4.5 negotiation: reject a hello whose advertised hash_formats/key_types/protocols are
	# disjoint from ours (400) before building the happy-path response.
	mov  %rbx, %rdi                  # exec data map
	call check_hello_negotiation
	test %rax, %rax
	jnz  .Ld_ret                     # rejected (400 already sent)
	# §4.7 rows 8/9 — a SECOND hello. Two rows, two codes, one status:
	#   established → 409 connection_already_established
	#   half-open   → 409 connection_sequence_error  (§4.7's own worked example: "a second
	#                 hello after hello_done" is an operation this peer implements arriving
	#                 in a state that forbids it)
	#
	# CONTENT BEFORE STATE, DELIBERATELY. §4.5 and §4.7 fix no precedence between the
	# negotiation refusals and these, and the order is OBSERVABLE: measured on `prolog`,
	# negotiation/format_disjoint_reject's disjoint hello arrives on a HALF-OPEN connection
	# in a full core run and on a FRESH one when the category is driven alone, so a
	# state-first ladder answers 409 there and passes in isolation. Content-first satisfies
	# both vectors, which is why it is the order here.
	cmpq $0, g_authenticated(%rip)
	jne  .Ld_hello_established
	cmpq $0, g_hello_done(%rip)
	jne  .Ld_hello_midhandshake
	mov  %rbx, %rdi                  # exec data map
	call record_hello_peer           # latches hello_done + the greeted peer_id (row 8)
	call build_hello_response
	jmp  .Ld_ret
.Ld_hello_established:
	mov  $409, %rdi
	lea  ec_conn_already(%rip), %rsi
	call send_error
	jmp  .Ld_ret
.Ld_hello_midhandshake:
	mov  $409, %rdi
	lea  ec_conn_seq(%rip), %rsi
	call send_error
	jmp  .Ld_ret
.Ld_try_auth:
	# op == "authenticate"?
	cmp  $12, %r9
	jne  .Ld_try_echo
	mov  %r8, %rdi
	lea  va_authenticate(%rip), %rsi
	mov  $12, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_unknown                 # len 12 but not "authenticate" → 501
	mov  %rbx, %rdi                  # exec data map ptr
	call build_authenticate_response
	jmp  .Ld_ret
.Ld_try_echo:
	# op == "echo"? (system/validate/echo)
	cmp  $4, %r9
	jne  .Ld_try_get
	mov  %r8, %rdi
	lea  va_echo(%rip), %rsi
	mov  $4, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_unknown                 # len 4 but not "echo" — e.g. "ping" — → 501
	mov  %rbx, %rdi
	call build_echo_response
	jmp  .Ld_ret
.Ld_try_get:
	# op == "get"? (system/tree get) — resolve against the store + embedded read-only store.
	cmp  $3, %r9
	jne  .Ld_try_request
	mov  %r8, %rdi
	lea  va_get(%rip), %rsi
	mov  $3, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_try_put                 # len 3 but not "get" → maybe "put"
	mov  %rbx, %rdi                  # exec data map ptr
	call serve_tree_get
	jmp  .Ld_ret
.Ld_try_put:
	# op == "put"? (system/tree put) — write into the per-fork store (A-ASM-011).
	cmp  $3, %r9
	jne  .Ld_try_request
	mov  %r8, %rdi
	lea  va_put(%rip), %rsi
	mov  $3, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_try_request
	mov  %rbx, %rdi                  # exec data map ptr
	call serve_tree_put
	jmp  .Ld_ret
.Ld_try_request:
	# op == "request"? (system/capability request) — mint a token per params.data.grants.
	cmp  $7, %r9
	jne  .Ld_try_register
	mov  %r8, %rdi
	lea  va_request(%rip), %rsi
	mov  $7, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_try_register
	mov  %rbx, %rdi                  # exec data map ptr
	call build_request_response
	jmp  .Ld_ret
.Ld_try_register:
	# op == "register"? (system/handler register) — write handler entities to the store.
	cmp  $8, %r9
	jne  .Ld_try_unregister
	mov  %r8, %rdi
	lea  va_register(%rip), %rsi
	mov  $8, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_try_delegate
	mov  %rbx, %rdi
	call serve_register
	jmp  .Ld_ret
.Ld_try_delegate:
	# op == "delegate"? (system/capability delegate) — same-peer-only; unsupported in v1.
	mov  %r8, %rdi
	lea  va_delegate(%rip), %rsi
	mov  $8, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_try_dispatch
	mov  %rbx, %rdi
	call serve_delegate
	jmp  .Ld_ret
.Ld_try_dispatch:
	# op == "dispatch"? (§7a system/validate/dispatch-outbound) — originate a reentry echo.
	mov  %r8, %rdi
	lea  va_dispatch(%rip), %rsi
	mov  $8, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_unknown
	mov  %rbx, %rdi
	call serve_dispatch_outbound
	jmp  .Ld_ret
.Ld_try_unregister:
	# op == "unregister"? (system/handler unregister) — remove handler entities.
	cmp  $10, %r9
	jne  .Ld_try_configure
	mov  %r8, %rdi
	lea  va_unregister(%rip), %rsi
	mov  $10, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_unknown
	mov  %rbx, %rdi
	call serve_unregister
	jmp  .Ld_ret
.Ld_try_configure:
	# op == "configure"? (system/capability configure) — write a peer policy-entry.
	cmp  $9, %r9
	jne  .Ld_try_revoke
	mov  %r8, %rdi
	lea  va_configure(%rip), %rsi
	mov  $9, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_unknown
	mov  %rbx, %rdi
	call serve_configure
	jmp  .Ld_ret
.Ld_try_revoke:
	# op == "revoke"? (system/capability revoke) — write a revocation marker.
	cmp  $6, %r9
	jne  .Ld_unknown
	mov  %r8, %rdi
	lea  va_revoke(%rip), %rsi
	mov  $6, %rcx
	call memeq
	test %rax, %rax
	jz   .Ld_unknown
	mov  %rbx, %rdi
	call serve_revoke
	jmp  .Ld_ret
.Ld_unknown:
	# §4.7's LAST row FIRST: an operation name the responder does not implement, in ANY
	# state, is 400 invalid_request — but ONLY on the CONNECT handler. The same unknown
	# operation on system/tree is 501 unsupported_operation (§3.3's 501 slot) and on an
	# unregistered path 404 handler_not_found, so the scoping is what keeps three different
	# rows apart. Without it this peer answered 501 for an unknown connect op, which points
	# the caller at a capability it might obtain when the defect is the operation NAME.
	#
	# NOT g_handler_ptr/len: derive_handler only strips an "entity://<peer>/" prefix and
	# falls back to system/tree for anything else, and the conformance probes address the
	# connect handler by its BARE peer-relative path (validate's connectURI is
	# "system/protocol/connect", no scheme). Reading the derived handler here matched
	# nothing and left the peer answering 501 — measured.
	mov  %rbx, %rdi                  # exec data map
	call uri_is_connect
	test %rax, %rax
	jz   .Ld_unknown_notconnect
	mov  $400, %rdi
	lea  ec_invalid_request(%rip), %rsi
	call send_error
	jmp  .Ld_ret
.Ld_unknown_notconnect:
	# §3.3's 404 row, and §6.5's resolution-first order puts it BEFORE the 501/403 pair:
	# an unregistered path is `404 handler_not_found` whatever the operation, while an
	# unknown operation on a REGISTERED handler is `501 unsupported_operation`. The
	# oracle's check drives both and discriminates with a control, so answering 501 for
	# each made the 404 row undrivable and it SKIPped under the 0.8.2.8 total-handler
	# exception. A skip counts as a failure here.
	mov  %rbx, %rdi                  # exec data map
	call uri_handler_known
	test %rax, %rax
	jnz  .Ld_unknown_registered
	# §6.6 (F62) — THE TREE WALK, and it is the DEFINITION of resolution while the set above
	# is an index over the handlers this peer routes natively. §6.6's pseudocode ends "the
	# index MUST produce equivalent results to the tree walk", so consulting only the index
	# made this peer contradict itself: it answered 200 to a system/handler:register, 200 to a
	# tree.get of the entity that register wrote, and then 404 handler_not_found at that same
	# pattern. A hit here is a handler we RESOLVED and have no native body for — the wire
	# register binds a system/handler entity carrying an expression_path and this peer has no
	# §6.13(a) entity-native evaluator — so 501, not 404. It is deliberately consulted AFTER
	# the native set: that set answers every path the conformance suite drives, so a peer with
	# an empty store is byte-identical to the peer before this arm existed.
	mov  %rbx, %rdi                  # exec data map
	call uri_handler_in_tree
	test %rax, %rax
	jnz  .Ld_unknown_no_body
	mov  $404, %rdi
	lea  ec_handler_not_found(%rip), %rsi
	call send_error
	jmp  .Ld_ret
.Ld_unknown_no_body:
	mov  $501, %rdi
	lea  ec_no_handler_body(%rip), %rsi
	call send_error
	jmp  .Ld_ret
.Ld_unknown_registered:
	# An operation this peer doesn't route falls into two classes:
	#  - a KNOWN vocabulary op (delegate/configure/revoke/register/unregister/put) we don't
	#    (yet) implement gets an authorization decision — if the presented capability doesn't
	#    cover it, that's a 403 denial (verify_get_scope); otherwise it falls through to 501.
	#  - a genuinely UNKNOWN op → 501 unsupported_operation up front.
	# (A silent no-reply would block validate-peer ~20s/probe, so we always answer.)
	mov  %r8, %rdi                   # op ptr
	mov  %r9, %rsi                   # op len
	call op_is_known
	test %rax, %rax
	jz   .Ld_501                     # unknown op → 501
	mov  %rbx, %rdi                  # exec data map
	call verify_get_scope
	test %rax, %rax
	jnz  .Ld_ret                     # 403 already sent
.Ld_501:
	mov  $501, %rdi
	lea  ec_unsupported_op(%rip), %rsi
	call send_error
	jmp  .Ld_ret
.Ld_badreq:
	# §4.11 — the frame decoded and is NOT a well-formed request: no `root`, a root with
	# no `type`, a root type that is neither EXECUTE nor EXECUTE_RESPONSE, no `data`, no
	# `request_id`, or no `operation`. Every one of those used to fall through to .Ld_ret,
	# which answers NOTHING — §4.9(c)'s silent drop, billed entirely to the caller's own
	# §6.11(c) deadline, so it presents as a slow peer rather than a wrong one.
	#
	# salvage_rid rather than trusting g_rid_*: some of these arms are reached BEFORE the
	# request_id is read, and re-deriving it from the frame is both idempotent and the
	# only way the D7 shape (a decoded non-EXECUTE root) comes back correlated.
	call salvage_rid
	mov  $400, %rdi
	lea  ec_invalid_request(%rip), %rsi
	call send_error
.Ld_ret:
	pop  %rbx
	ret

# op_is_known(rdi = op ptr, rsi = op len) -> rax = 1 if op is a known capability/handler/tree
# write op we recognise but don't route to a dedicated handler (delegate/configure/revoke/
# register/unregister/put). Such ops get an authorization decision (403); anything else is
# a genuinely unknown operation (501 unsupported_operation).
	.type op_is_known, @function
op_is_known:
	push %rbx
	push %r13
	push %r14                        # 3 (odd)
	mov  %rdi, %r13                  # op ptr
	mov  %rsi, %r14                  # op len
	cmp  $8, %r14
	jne  .Loik_c9
	mov  %r13, %rdi
	lea  va_delegate(%rip), %rsi
	mov  $8, %rcx
	call memeq
	test %rax, %rax
	jnz  .Loik_yes
	mov  %r13, %rdi
	lea  va_register(%rip), %rsi
	mov  $8, %rcx
	call memeq
	test %rax, %rax
	jnz  .Loik_yes
	jmp  .Loik_no
.Loik_c9:
	cmp  $9, %r14
	jne  .Loik_c6
	mov  %r13, %rdi
	lea  va_configure(%rip), %rsi
	mov  $9, %rcx
	call memeq
	test %rax, %rax
	jnz  .Loik_yes
	jmp  .Loik_no
.Loik_c6:
	cmp  $6, %r14
	jne  .Loik_c10
	mov  %r13, %rdi
	lea  va_revoke(%rip), %rsi
	mov  $6, %rcx
	call memeq
	test %rax, %rax
	jnz  .Loik_yes
	jmp  .Loik_no
.Loik_c10:
	cmp  $10, %r14
	jne  .Loik_c3
	mov  %r13, %rdi
	lea  va_unregister(%rip), %rsi
	mov  $10, %rcx
	call memeq
	test %rax, %rax
	jnz  .Loik_yes
	jmp  .Loik_no
.Loik_c3:
	cmp  $3, %r14
	jne  .Loik_no
	mov  %r13, %rdi
	lea  va_put(%rip), %rsi
	mov  $3, %rcx
	call memeq
	test %rax, %rax
	jnz  .Loik_yes
.Loik_no:
	xor  %eax, %eax
	jmp  .Loik_ret
.Loik_yes:
	mov  $1, %eax
.Loik_ret:
	pop  %r14
	pop  %r13
	pop  %rbx
	ret

# =====================================================================
# build_hello_response — construct + send a valid hello EXECUTE_RESPONSE.
# =====================================================================
	.type build_hello_response, @function
build_hello_response:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	# The authenticated-latch reset that used to sit here moved to conn_serve: a hello is
	# no longer the start of a connection's state, it is an event that a PRIOR hello may
	# already have forbidden (§4.7 rows 8/9). See conn_serve.
	# nonce (32 CSPRNG bytes)
	lea  b_nonce(%rip), %rdi
	mov  $32, %rsi
	xor  %edx, %edx
	ksys SYS_getrandom
	# timestamp ms = sec*1000 + nsec/1e6
	xor  %edi, %edi                  # CLOCK_REALTIME
	lea  b_ts(%rip), %rsi
	ksys SYS_clock_gettime
	mov  b_ts(%rip), %rax            # sec
	imul $1000, %rax, %r10
	mov  b_ts+8(%rip), %rax          # nsec
	xor  %edx, %edx
	mov  $1000000, %ecx
	div  %rcx                        # rax = nsec/1e6
	add  %r10, %rax
	mov  %rax, g_ms(%rip)

	# ---- D_hello (a6) into b_dhello ----
	lea  b_dhello(%rip), %r15
	mov  $6, %sil
	call w_map
	lea  k_nonce(%rip), %rdi
	call w_cstr
	lea  b_nonce(%rip), %rsi
	mov  $32, %rdx
	call w_bstr
	lea  k_peerid(%rip), %rdi
	call w_cstr
	lea  g_peerid(%rip), %rsi
	mov  g_peerid_len(%rip), %rdx
	call w_txt
	lea  k_ktypes(%rip), %rdi
	call w_cstr
	mov  $2, %sil
	call w_arr
	lea  v_ed25519(%rip), %rdi
	call w_cstr
	lea  v_ed448(%rip), %rdi
	call w_cstr
	lea  k_protos(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_arr
	lea  v_ecore(%rip), %rdi
	call w_cstr
	lea  k_ts(%rip), %rdi
	call w_cstr
	mov  g_ms(%rip), %rsi
	call w_uint
	lea  k_hfmts(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_arr
	lea  v_ecfv1(%rip), %rdi
	call w_cstr
	# dhello_len = r15 - b_dhello
	lea  b_dhello(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_dhlen(%rip)
	# ch_hello = ec_content_hash("system/protocol/connect/hello"(29), D_hello)
	lea  t_hello(%rip), %rdi
	mov  $29, %rsi
	lea  b_dhello(%rip), %rdx
	mov  g_dhlen(%rip), %rcx
	lea  ch_hello(%rip), %r8
	call ec_content_hash

	# ---- D_resp (a3) into b_dresp ----
	lea  b_dresp(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_result(%rip), %rdi        # "result" → hello entity
	call w_cstr
	mov  $3, %sil
	call w_map
	lea  k_data(%rip), %rdi
	call w_cstr
	lea  b_dhello(%rip), %rsi        # embed D_hello verbatim
	mov  g_dhlen(%rip), %rdx
	call w_raw
	lea  k_type(%rip), %rdi
	call w_cstr
	lea  t_hello(%rip), %rdi
	call w_cstr
	lea  k_chash(%rip), %rdi
	call w_cstr
	lea  ch_hello(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  k_status(%rip), %rdi        # "status" → 200
	call w_cstr
	mov  $200, %rsi
	call w_uint
	lea  k_rid(%rip), %rdi           # "request_id" → echo
	call w_cstr
	mov  g_rid_ptr(%rip), %rsi
	mov  g_rid_len(%rip), %rdx
	call w_txt
	# dresp_len
	lea  b_dresp(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_drlen(%rip)
	# ch_resp = ec_content_hash("system/protocol/execute/response"(32), D_resp)
	lea  t_resp(%rip), %rdi
	mov  $32, %rsi
	lea  b_dresp(%rip), %rdx
	mov  g_drlen(%rip), %rcx
	lea  ch_resp(%rip), %r8
	call ec_content_hash

	# ---- envelope (a1) into b_env ----
	lea  b_env(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  k_root(%rip), %rdi
	call w_cstr
	mov  $3, %sil
	call w_map
	lea  k_data(%rip), %rdi
	call w_cstr
	lea  b_dresp(%rip), %rsi         # embed D_resp verbatim
	mov  g_drlen(%rip), %rdx
	call w_raw
	lea  k_type(%rip), %rdi
	call w_cstr
	lea  t_resp(%rip), %rdi
	call w_cstr
	lea  k_chash(%rip), %rdi
	call w_cstr
	lea  ch_resp(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	# env_len
	lea  b_env(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14                  # r14 = env len
	# frame header: 4-byte BE len
	mov  %r14d, %eax
	bswap %eax
	mov  %eax, b_hdr(%rip)
	mov  g_connfd(%rip), %rdi
	lea  b_hdr(%rip), %rsi
	mov  $4, %rdx
	call write_all
	mov  g_connfd(%rip), %rdi
	lea  b_env(%rip), %rsi
	mov  %r14, %rdx
	call write_all
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# authenticate — verify PoP, mint + sign a capability token, return the grant.
# (Happy path: parse → mint → respond. Nonce/signature REJECTION paths are added
#  next for the handshake enforcement checks.)
# =====================================================================
	.section .rodata
ka_ktype:  .asciz "key_type"
ka_pubkey: .asciz "public_key"
ta_peer:   .asciz "system/peer"
ta_token:  .asciz "system/capability/token"
ta_sig:    .asciz "system/signature"
ta_grant:  .asciz "system/capability/grant"
t_prim_any: .asciz "primitive/any"
t_execute: .asciz "system/protocol/execute"
k_value:   .asciz "value"
k_target:  .asciz "target"
k_reentry_capability: .asciz "reentry_capability"
k_reentry_granter: .asciz "reentry_granter"
k_reentry_cap_signature: .asciz "reentry_cap_signature"
k_reentry_granters: .asciz "reentry_granters"
k_reentry_cap_signatures: .asciz "reentry_cap_signatures"
va_authenticate: .asciz "authenticate"
ka_params: .asciz "params"
ka_included: .asciz "included"
ka_granter: .asciz "granter"
ka_grantee: .asciz "grantee"
ka_grants: .asciz "grants"
ka_created: .asciz "created_at"
ka_token:  .asciz "token"
ka_signer: .asciz "signer"
ka_target: .asciz "target"
ka_algo:   .asciz "algorithm"
ka_sig:    .asciz "signature"
ka_handlers: .asciz "handlers"
ka_resources: .asciz "resources"
ka_operations: .asciz "operations"
ka_peers:  .asciz "peers"
ka_include: .asciz "include"
va_star:   .asciz "*"
va_star2:  .asciz "/*/*"
va_systree: .asciz "system/tree"
va_systype_g: .asciz "system/type/*"
va_syshandler_g: .asciz "system/handler/*"
va_get:    .asciz "get"
va_syscap: .asciz "system/capability"
va_request: .asciz "request"
va_delegate: .asciz "delegate"
va_configure: .asciz "configure"
va_revoke:   .asciz "revoke"
va_register: .asciz "register"
va_unregister: .asciz "unregister"
va_put:      .asciz "put"
ta_auth:   .asciz "system/protocol/connect/authenticate"
t_error:   .asciz "system/protocol/error"
k_code:    .asciz "code"
va_echo:   .asciz "echo"
ec_invalid_nonce: .asciz "invalid_nonce"
ec_identity_mismatch: .asciz "identity_mismatch"
ec_auth_failed: .asciz "authentication_failed"
ec_not_found: .asciz "not_found"
# §3.3's 404 RESOLUTION row (0.8.2.7). Distinct from ec_not_found above, which is the
# neighbouring row: a bound-path miss INSIDE a handler that DID resolve.
ec_handler_not_found: .asciz "handler_not_found"
# §6.6 (F62): a handler this peer RESOLVED and cannot RUN. Distinct from the 404 above (no
# handler at any prefix) and from ec_unsupported_op below (a handler we route, asked for an
# operation it does not have). `no_handler_body` is in no spec revision — it is what
# datalog/nim/oz and the reference peer answer, and the cohort spells this failure four ways.
# That vocabulary gap is registered as F60 and is deliberately not invented around here.
ec_no_handler_body: .asciz "no_handler_body"
ec_payload_too_large: .asciz "payload_too_large"
ec_not_impl:  .asciz "not_implemented"
ec_unsupported_op: .asciz "unsupported_operation"
ec_incompat_hf: .asciz "incompatible_hash_format"
ec_unsup_kt:  .asciz "unsupported_key_type"
ec_cap_denied: .asciz "capability_denied"
ec_forbidden_pattern: .asciz "forbidden_pattern"
ec_unresolvable_grantee: .asciz "unresolvable_grantee"
ec_chain_depth: .asciz "chain_depth_exceeded"
ec_invalid_request: .asciz "invalid_request"
# ---- §4.7 connect-error table (0.8.2.4): three codes this peer did not carry ----
# A STATE CONFLICT IS 409 AND AN UNKNOWN OPERATION IS 400, and the two 409s are two
# ROWS: "connection already established" is its own row, while a second hello BEFORE
# authenticate is the out-of-order row -- §4.7's own worked example. The table is a
# normative MUST-emit contract because clients key error handling off result.data.code,
# so a peer that collapses these into one code selects the wrong remedy for the caller.
ec_incompat_proto: .asciz "incompatible_protocol"
ec_conn_seq:  .asciz "connection_sequence_error"
ec_conn_already: .asciz "connection_already_established"
va_sysconnect: .asciz "system/protocol/connect"
s_systype_pfx: .asciz "system/type"
s_syshand_pfx: .asciz "system/handler"
ka_parent:   .asciz "parent"
ka_threshold: .asciz "threshold"
ka_signers:  .asciz "signers"
# ---- §5.5 delegation-chain / §5.6 attenuation vocabulary ----
ka_exclude:  .asciz "exclude"
ka_constraints: .asciz "constraints"
ka_allowances: .asciz "allowances"
ka_deleg_caveats: .asciz "delegation_caveats"
ka_no_delegation: .asciz "no_delegation"
ka_max_deleg_depth: .asciz "max_delegation_depth"
ka_max_deleg_ttl: .asciz "max_delegation_ttl"
ka_ttl_ms:   .asciz "ttl_ms"

	.bss
	# Sized for the full 16 MiB entity cap: a get now serves store-written entities of
	# arbitrary size (the concurrency `slow` binding is deliberately large), whose bytes are
	# copied verbatim into the response — a 2 KiB buffer overflowed into neighbouring .bss.
	.lcomm b_get_data,   17825792     # 17 MiB (16 MiB entity + envelope headroom)
	.lcomm get_data_ch,  64
	.lcomm b_get_env,    17825792
	.lcomm b_incl_tab,   512
	.lcomm tok_recompute_ch, 64
	.lcomm b_derived_pid, 128
	.lcomm g_derived_pid_len, 8
	.lcomm g_auth_hash,  64
	.lcomm g_authenticated, 8         # RT-6 (§4.6): 0/1, set once authenticate succeeds — a
                                           # second authenticate on this connection must not
                                           # re-verify the (single-use) nonce and re-mint a grant.
	# §4.7 rows 8/9. This peer forks per connection, so a .bss global IS per-connection
	# state; nothing here is shared across sockets.
	.lcomm g_hello_done, 8            # 0/1, set only on the ACCEPT path of build_hello_response
                                           # — a REFUSED hello must leave the connection fresh, so
                                           # the caller may retry with a conformant one.
	.lcomm g_rel_ptr, 8              # uri_rel: the peer-relative handler path of data.uri
	.lcomm g_rel_len, 8              # 0 = absent/unusable
	.globl b_hello_peer
	.lcomm b_hello_peer, 128          # §4.7 row 8's second input: the peer_id this connection
	.globl g_hello_peer_len
	.lcomm g_hello_peer_len, 8        # was greeted BY, for the authenticate-side comparison.
	.lcomm b_err,        128
	.lcomm err_ch,       64
	.lcomm b_er_resp,    2048
	.lcomm er_resp_ch,   64
	.lcomm b_er_env,     4096
	.globl b_peerdata
	.lcomm b_peerdata,   256
	.globl g_peerdata_len
	.lcomm g_peerdata_len, 8
	.globl g_identity_hash
	.lcomm g_identity_hash, 64
	.lcomm g_client_pubkey, 64
	.lcomm g_grantee,    64
	.lcomm g_pid_kt,     8
	.lcomm g_pid_ht,     8
	.lcomm g_pid_dlen,   8
	.lcomm b_pid_digest, 64
	.lcomm g_reqg_ptr,   8
	.lcomm g_reqg_len,   8
	.lcomm b_clientpeer, 128
	.lcomm b_tokdata,    2048
	.lcomm g_toklen,     8
	.lcomm tok_ch,       64
	.lcomm tok_sig,      64
	.lcomm b_sigdata,    512
	.lcomm g_sigdlen,    8
	.lcomm sig_ch,       64
	.lcomm b_grantdata,  128
	.lcomm g_grlen,      8
	.lcomm grant_ch,     64
	.lcomm b_ar_resp,    4096
	.lcomm g_ardlen,     8
	.lcomm resp_ch2,     64
	.lcomm b_ar_env,     32768
	.lcomm g_created,    8
	# ---- §7a dispatch-outbound reentry (bidirectional dispatch + demux) ----
	# pending_tab: 16 entries × 80 B  [0]=echo_rid(32) [32]=erid_len [40]=disp_rid(32) [72]=drid_len
	.lcomm pending_tab,  1280
	.lcomm pending_n,    8
	.lcomm echo_ctr,     8
	.lcomm b_erid,       32
	.lcomm g_erid_len,   8
	.lcomm b_eparams,    16384
	.lcomm eparams_ch,   64
	.lcomm b_edata,      16384
	.lcomm edata_ch,     64
	.lcomm esig_bytes,   64
	.lcomm b_esig,       512
	.lcomm esig_ch,      64
	.lcomm do_incl_tab,  1024         # OUT_INCL_MAX (24) x 40 B
	.lcomm g_rcap_hash,  8
	.lcomm b_do_inner,   2048
	.lcomm do_inner_ch,  64
	.lcomm b_do_data,    4096
	.lcomm do_data_ch,   64
	.lcomm b_do_env,     131072
	.lcomm g_root_ptr,   8
	.lcomm g_dtarget_ptr, 8
	.lcomm g_dtarget_len, 8
	.lcomm g_eplen,      8
	.lcomm g_edlen,      8
	.lcomm g_dvalue_ptr, 8
	.lcomm g_dvalue_len, 8
	# ---- §1.4 PD-2 gate scratch (serve_dispatch_outbound) ----
	.lcomm b_drel,       1024         # peer-relative target (R3) — target bounded at 512
	.lcomm g_drel_len,   8
	.lcomm b_dres,       1088         # "system/handler/" + rel (R10 Dimension 3)
	.lcomm g_dres_len,   8
	.lcomm b_dtp,        128          # target_peer (R11)
	.lcomm g_dtpl,       8
	.lcomm b_dgpath,     1024         # the handler grant's store key (R4)
	.lcomm g_dgtd,       8            # the handler grant's token data (R5)
	.lcomm g_dop_ptr,    8            # the operation relayed (C31)
	.lcomm g_dop_len,    8
	.lcomm g_drcap,      8            # reentry_capability entity | 0 (R1)
	.lcomm g_dcapch,     8            # its content hash
	.lcomm g_dngr,       8
	.lcomm g_dnsig,      8
	.lcomm g_dhascred,   8            # R2: 1 presented arm, 0 ambient
	.lcomm g_dhaverelax, 8            # R9's boolean
	.globl g_relaxp
	.lcomm g_relaxp,     8            # R9's scope (0 = "the target"); separate from the boolean
	.lcomm g_cosd_args,  80           # check_outbound_sub_dispatch args block
	.globl g_gr_tab
	.lcomm g_gr_tab,     128          # MAX_CRED x {entity, hash}
	.globl g_sig_tab
	.lcomm g_sig_tab,    128
	.lcomm g_dincl_n,    8
	.lcomm g_dincl_bytes, 8
	.lcomm b_bundle,     1052672      # BUNDLE_CAP + slack (R6)
	# ---- R14 own-grant mint scratch (mint_own_grant) ----
	.lcomm b_og_data,    1024
	.lcomm og_ch,        64
	.lcomm og_sig,       64
	.lcomm b_og_sig,     512
	.lcomm og_sig_ch,    64

	.text
# w_entity(rdi=type_cstr, rsi=data_ptr, rdx=data_len, rcx=chash_ptr) — emit an
# entity map {data:<raw>, type:<cstr>, content_hash:<33>}. Uses r15 cursor.
	.type w_entity, @function
w_entity:
	push %rbx
	push %r12
	push %r13
	push %r14
	mov  %rdi, %r12                  # type cstr
	mov  %rsi, %r13                  # data ptr
	mov  %rdx, %r14                  # data len
	mov  %rcx, %rbx                  # chash ptr
	mov  $3, %sil
	call w_map
	lea  k_data(%rip), %rdi
	call w_cstr
	mov  %r13, %rsi
	mov  %r14, %rdx
	call w_raw
	lea  k_type(%rip), %rdi
	call w_cstr
	mov  %r12, %rdi
	call w_cstr
	lea  k_chash(%rip), %rdi
	call w_cstr
	mov  %rbx, %rsi
	mov  $33, %rdx
	call w_bstr
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# now_ms() -> rax = wall-clock ms
	.type now_ms, @function
now_ms:
	xor  %edi, %edi
	lea  b_ts(%rip), %rsi
	ksys SYS_clock_gettime
	mov  b_ts(%rip), %rax
	imul $1000, %rax, %r10
	mov  b_ts+8(%rip), %rax
	xor  %edx, %edx
	mov  $1000000, %ecx
	div  %rcx
	add  %r10, %rax
	ret

# emit_grants — emit the grants ARRAY (cursor r15) per g_opengrants.
	.type emit_grants, @function
emit_grants:
	mov  g_opengrants(%rip), %rax
	test %rax, %rax
	jz   .Leg_floor
	mov  $1, %sil
	call w_arr
	jmp  emit_grant_wild
.Leg_floor:
	mov  $2, %sil
	call w_arr
	call emit_grant_floor1
	jmp  emit_grant_floor2

# {peers:[*], handlers:[*], resources:[*,/*/*], operations:[*]}
	.type emit_grant_wild, @function
emit_grant_wild:
	mov  $4, %sil
	call w_map
	lea  ka_peers(%rip), %rdi
	call w_incl1
	lea  ka_handlers(%rip), %rdi
	call w_incl1
	lea  ka_resources(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_map
	lea  ka_include(%rip), %rdi
	call w_cstr
	mov  $2, %sil
	call w_arr
	lea  va_star(%rip), %rdi
	call w_cstr
	lea  va_star2(%rip), %rdi
	call w_cstr
	lea  ka_operations(%rip), %rdi
	call w_incl1
	ret

# w_incl1(rdi=field_cstr) — emit  <field>: {include:["*"]}
	.type w_incl1, @function
w_incl1:
	call w_cstr
	mov  $1, %sil
	call w_map
	lea  ka_include(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_arr
	lea  va_star(%rip), %rdi
	call w_cstr
	ret

# floor grant 1: {handlers:{include:[system/tree]}, resources:{include:[system/type/*,
#   system/handler/*]}, operations:{include:[get]}}
	.type emit_grant_floor1, @function
emit_grant_floor1:
	mov  $3, %sil
	call w_map
	lea  ka_handlers(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_map
	lea  ka_include(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_arr
	lea  va_systree(%rip), %rdi
	call w_cstr
	lea  ka_resources(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_map
	lea  ka_include(%rip), %rdi
	call w_cstr
	mov  $2, %sil
	call w_arr
	lea  va_systype_g(%rip), %rdi
	call w_cstr
	lea  va_syshandler_g(%rip), %rdi
	call w_cstr
	lea  ka_operations(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_map
	lea  ka_include(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_arr
	lea  va_get(%rip), %rdi
	call w_cstr
	ret

# floor grant 2: {handlers:{include:[system/capability]}, resources:{include:[]},
#   operations:{include:[request]}}
	.type emit_grant_floor2, @function
emit_grant_floor2:
	mov  $3, %sil
	call w_map
	lea  ka_handlers(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_map
	lea  ka_include(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_arr
	lea  va_syscap(%rip), %rdi
	call w_cstr
	lea  ka_resources(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_map
	lea  ka_include(%rip), %rdi
	call w_cstr
	mov  $0, %sil
	call w_arr
	lea  ka_operations(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_map
	lea  ka_include(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_arr
	lea  va_request(%rip), %rdi
	call w_cstr
	ret

# build_authenticate_response(rdi = exec data map ptr)
	.type build_authenticate_response, @function
build_authenticate_response:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rdi, %r12                  # exec data map
	# RT-6 (§4.6) anti-replay: a SECOND authenticate on an already-established connection
	# must be rejected outright — the nonce is single-use, so re-verifying it and re-minting
	# a grant would let a captured/replayed authenticate frame mint fresh capabilities.
	cmpq $0, g_authenticated(%rip)
	je   .Lauth_not_replay
	mov  $401, %rdi
	lea  ec_invalid_nonce(%rip), %rsi
	call send_error
	jmp  .Lauth_ret
.Lauth_not_replay:
	# params entity
	mov  %r12, %rdi
	lea  ka_params(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lauth_ret
	mov  %rax, %r13                  # params entity
	# params data map
	mov  %r13, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	mov  %rax, %r14                  # params data (pdata)
	# §7.1 agility: reject an unsupported key_type at the handshake (400 unsupported_key_type)
	# before the identity checks. key_type must be the text "ed25519" (the core floor); any
	# other value — including the numeric 0xFD experimental code — is unsupported.
	mov  %r14, %rdi
	lea  ka_ktype(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lauth_kt_ok                # absent → lenient (identity checks still run)
	mov  %rax, %rdi
	call read_head                   # rax = text ptr, rcx = major, rdx = len
	cmp  $3, %rcx                    # must be a text string
	jne  .Lauth_bad_kt
	cmp  $7, %rdx
	jne  .Lauth_bad_kt
	mov  %rax, %rdi
	lea  v_ed25519(%rip), %rsi
	mov  $7, %rcx
	call memeq
	test %rax, %rax
	jz   .Lauth_bad_kt
.Lauth_kt_ok:
	# client public_key → g_client_pubkey (32)
	mov  %r14, %rdi
	lea  ka_pubkey(%rip), %rsi
	mov  $10, %rdx
	call map_find
	mov  %rax, %rdi
	call get_text                    # rax=ptr, rdx=len(32)
	lea  g_client_pubkey(%rip), %rdi
	mov  %rax, %rsi
	mov  $32, %rdx
	call mcpy
	# grantee = ec_content_hash("system/peer", client_peer{key_type,public_key})
	lea  b_clientpeer(%rip), %r15
	mov  $2, %sil
	call w_map
	lea  ka_ktype(%rip), %rdi
	call w_cstr
	lea  v_ed25519(%rip), %rdi
	call w_cstr
	lea  ka_pubkey(%rip), %rdi
	call w_cstr
	lea  g_client_pubkey(%rip), %rsi
	mov  $32, %rdx
	call w_bstr
	lea  b_clientpeer(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx                  # client peer data len
	lea  ta_peer(%rip), %rdi
	mov  $11, %rsi
	lea  b_clientpeer(%rip), %rdx
	lea  g_grantee(%rip), %r8
	call ec_content_hash

	# ================= §5.2 verification (reject → 401) =================
	# 1. nonce echo — params.nonce must equal the nonce we issued (b_nonce)
	mov  %r14, %rdi                  # pdata
	lea  k_nonce(%rip), %rsi
	mov  $5, %rdx
	call map_find
	test %rax, %rax
	jz   .Lauth_bad_nonce
	mov  %rax, %rdi
	call get_text
	cmp  $32, %rdx
	jne  .Lauth_bad_nonce
	mov  %rax, %rdi
	lea  b_nonce(%rip), %rsi
	mov  $32, %rcx
	call memeq
	test %rax, %rax
	jz   .Lauth_bad_nonce
	# 2. peer_id binding — base58(client pubkey) must equal params.peer_id
	mov  $1, %edi
	xor  %esi, %esi
	lea  g_client_pubkey(%rip), %rdx
	mov  $32, %rcx
	lea  b_derived_pid(%rip), %r8
	mov  $128, %r9
	sub  $16, %rsp
	lea  g_derived_pid_len(%rip), %rax
	mov  %rax, (%rsp)
	call ec_peerid_format
	add  $16, %rsp
	mov  %r14, %rdi
	lea  k_peerid(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lauth_bad_pid
	mov  %rax, %rdi
	call get_text                    # rax=ptr, rdx=len
	cmp  g_derived_pid_len(%rip), %rdx
	jne  .Lauth_bad_pid
	mov  %rax, %rdi
	lea  b_derived_pid(%rip), %rsi
	mov  %rdx, %rcx
	call memeq
	test %rax, %rax
	jz   .Lauth_bad_pid
	# 2b. §4.7 row 8 names TWO inputs and this is the second: the authenticate's peer_id
	# must be the peer_id this connection was GREETED by. Rung 2 above proves the identity
	# is SELF-CONSISTENT (derived from its own public_key) and says nothing about whether it
	# is the identity we have been negotiating with — so with only rung 2 a caller may greet
	# as one peer and authenticate as another, and every seed-policy lookup afterwards
	# resolves against the wrong peer. Same row, same code: 401 identity_mismatch.
	# Vacuous when the hello named no peer_id; the field is optional there.
	cmpq $0, g_hello_peer_len(%rip)
	je   .Lauth_hello_bind_ok
	mov  %r14, %rdi                  # pdata
	lea  k_peerid(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lauth_bad_pid
	mov  %rax, %rdi
	call get_text                    # rax = ptr, rdx = len
	cmp  g_hello_peer_len(%rip), %rdx
	jne  .Lauth_bad_pid
	mov  %rax, %rdi
	lea  b_hello_peer(%rip), %rsi
	mov  %rdx, %rcx
	call memeq
	test %rax, %rax
	jz   .Lauth_bad_pid
.Lauth_hello_bind_ok:
	# 3. PoP signature — verify client sig over the authenticate entity content_hash
	mov  %r14, %rdi
	call skip_value
	sub  %r14, %rax                  # pdata len
	mov  %rax, %rcx
	lea  ta_auth(%rip), %rdi
	mov  $36, %rsi
	mov  %r14, %rdx
	lea  g_auth_hash(%rip), %r8
	call ec_content_hash
	lea  b_req(%rip), %rdi
	lea  ka_included(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lauth_bad_sig
	mov  %rax, %rdi
	call find_sig_entity
	test %rax, %rax
	jz   .Lauth_bad_sig
	lea  k_data(%rip), %rsi
	mov  %rax, %rdi
	mov  $4, %rdx
	call map_find
	mov  %rax, %r13                  # sig data map
	mov  %r13, %rdi
	lea  ka_sig(%rip), %rsi
	mov  $9, %rdx
	call map_find
	mov  %rax, %rdi
	call get_text                    # rax = sig(64)
	mov  %rax, %rbx
	lea  g_client_pubkey(%rip), %rdi
	lea  g_auth_hash(%rip), %rsi
	mov  $33, %rdx
	mov  %rbx, %rcx
	call ec_ed25519_verify
	test %eax, %eax
	jnz  .Lauth_bad_sig
	# 4. impersonation — signature.signer must equal client identity_hash (grantee)
	mov  %r13, %rdi
	lea  ka_signer(%rip), %rsi
	mov  $6, %rdx
	call map_find
	mov  %rax, %rdi
	call get_text
	mov  %rax, %rdi
	lea  g_grantee(%rip), %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jz   .Lauth_bad_imp
	# ================= verification passed =================
	movq $1, g_authenticated(%rip)   # RT-6: latch — the next authenticate on this conn is a replay

	call now_ms
	mov  %rax, g_created(%rip)

	# ---- token data ----
	lea  b_tokdata(%rip), %r15
	mov  $4, %sil
	call w_map
	lea  ka_grants(%rip), %rdi
	call w_cstr
	call emit_grants
	lea  ka_grantee(%rip), %rdi
	call w_cstr
	lea  g_grantee(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_granter(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_created(%rip), %rdi
	call w_cstr
	mov  g_created(%rip), %rsi
	call w_uint
	lea  b_tokdata(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_toklen(%rip)
	# tok_ch = ec_content_hash("system/capability/token", token_data)
	lea  ta_token(%rip), %rdi
	mov  $23, %rsi
	lea  b_tokdata(%rip), %rdx
	mov  g_toklen(%rip), %rcx
	lea  tok_ch(%rip), %r8
	call ec_content_hash
	# tok_sig = ec_ed25519_sign(g_seed, tok_ch, 33, out)
	lea  g_seed(%rip), %rdi
	lea  tok_ch(%rip), %rsi
	mov  $33, %rdx
	lea  tok_sig(%rip), %rcx
	call ec_ed25519_sign

	# ---- signature entity data {signer,target,algorithm,signature} ----
	lea  b_sigdata(%rip), %r15
	mov  $4, %sil
	call w_map
	lea  ka_signer(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_target(%rip), %rdi
	call w_cstr
	lea  tok_ch(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_algo(%rip), %rdi
	call w_cstr
	lea  v_ed25519(%rip), %rdi
	call w_cstr
	lea  ka_sig(%rip), %rdi
	call w_cstr
	lea  tok_sig(%rip), %rsi
	mov  $64, %rdx
	call w_bstr
	lea  b_sigdata(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_sigdlen(%rip)
	lea  ta_sig(%rip), %rdi
	mov  $16, %rsi
	lea  b_sigdata(%rip), %rdx
	mov  g_sigdlen(%rip), %rcx
	lea  sig_ch(%rip), %r8
	call ec_content_hash

	# ---- grant result data {token: tok_ch} ----
	lea  b_grantdata(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  ka_token(%rip), %rdi
	call w_cstr
	lea  tok_ch(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  b_grantdata(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_grlen(%rip)
	lea  ta_grant(%rip), %rdi
	mov  $23, %rsi
	lea  b_grantdata(%rip), %rdx
	mov  g_grlen(%rip), %rcx
	lea  grant_ch(%rip), %r8
	call ec_content_hash

	# ---- response data {result, status, request_id} ----
	lea  b_ar_resp(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_result(%rip), %rdi
	call w_cstr
	lea  ta_grant(%rip), %rdi        # result entity = the grant
	lea  b_grantdata(%rip), %rsi
	mov  g_grlen(%rip), %rdx
	lea  grant_ch(%rip), %rcx
	call w_entity
	lea  k_status(%rip), %rdi
	call w_cstr
	mov  $200, %rsi
	call w_uint
	lea  k_rid(%rip), %rdi
	call w_cstr
	mov  g_rid_ptr(%rip), %rsi
	mov  g_rid_len(%rip), %rdx
	call w_txt
	lea  b_ar_resp(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_ardlen(%rip)
	lea  t_resp(%rip), %rdi
	mov  $32, %rsi
	lea  b_ar_resp(%rip), %rdx
	mov  g_ardlen(%rip), %rcx
	lea  resp_ch2(%rip), %r8
	call ec_content_hash

	# ---- envelope {root, included} ----
	lea  b_ar_env(%rip), %r15
	mov  $2, %sil
	call w_map
	lea  k_root(%rip), %rdi
	call w_cstr
	lea  t_resp(%rip), %rdi
	lea  b_ar_resp(%rip), %rsi
	mov  g_ardlen(%rip), %rdx
	lea  resp_ch2(%rip), %rcx
	call w_entity
	lea  ka_included(%rip), %rdi
	call w_cstr
	# Populate the included-entry table {key_ptr,type_ptr,data_ptr,data_len,ch_ptr}
	# then emit sorted by 33-byte key — ECF §4.2 canonical map ordering (the three
	# keys are content hashes, so the order is runtime-dependent). 40 bytes/entry.
	lea  b_incl_tab(%rip), %rcx
	# entry 0: token
	lea  tok_ch(%rip), %rax
	mov  %rax, 0(%rcx)
	lea  ta_token(%rip), %rax
	mov  %rax, 8(%rcx)
	lea  b_tokdata(%rip), %rax
	mov  %rax, 16(%rcx)
	mov  g_toklen(%rip), %rax
	mov  %rax, 24(%rcx)
	lea  tok_ch(%rip), %rax
	mov  %rax, 32(%rcx)
	# entry 1: peer (identity)
	lea  g_identity_hash(%rip), %rax
	mov  %rax, 40(%rcx)
	lea  ta_peer(%rip), %rax
	mov  %rax, 48(%rcx)
	lea  b_peerdata(%rip), %rax
	mov  %rax, 56(%rcx)
	mov  g_peerdata_len(%rip), %rax
	mov  %rax, 64(%rcx)
	lea  g_identity_hash(%rip), %rax
	mov  %rax, 72(%rcx)
	# entry 2: signature
	lea  sig_ch(%rip), %rax
	mov  %rax, 80(%rcx)
	lea  ta_sig(%rip), %rax
	mov  %rax, 88(%rcx)
	lea  b_sigdata(%rip), %rax
	mov  %rax, 96(%rcx)
	mov  g_sigdlen(%rip), %rax
	mov  %rax, 104(%rcx)
	lea  sig_ch(%rip), %rax
	mov  %rax, 112(%rcx)
	mov  $3, %edi
	lea  b_incl_tab(%rip), %rsi
	call emit_sorted_included
	# frame + write
	lea  b_ar_env(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14                  # env len
	mov  %r14d, %eax
	bswap %eax
	mov  %eax, b_hdr(%rip)
	mov  g_connfd(%rip), %rdi
	lea  b_hdr(%rip), %rsi
	mov  $4, %rdx
	call write_all
	mov  g_connfd(%rip), %rdi
	lea  b_ar_env(%rip), %rsi
	mov  %r14, %rdx
	call write_all
	jmp  .Lauth_ret
.Lauth_bad_nonce:
	mov  $401, %rdi
	lea  ec_invalid_nonce(%rip), %rsi
	call send_error
	jmp  .Lauth_ret
.Lauth_bad_pid:
	mov  $401, %rdi
	lea  ec_identity_mismatch(%rip), %rsi
	call send_error
	jmp  .Lauth_ret
.Lauth_bad_sig:
	mov  $401, %rdi
	lea  ec_auth_failed(%rip), %rsi
	call send_error
	jmp  .Lauth_ret
.Lauth_bad_imp:
	mov  $401, %rdi
	lea  ec_identity_mismatch(%rip), %rsi
	call send_error
	jmp  .Lauth_ret
.Lauth_bad_kt:
	mov  $400, %rdi
	lea  ec_unsup_kt(%rip), %rsi
	call send_error
.Lauth_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# build_request_response(rdi = exec data map) — the system/capability `request` handler.
# Authorizes the caller with the same §5.2 gate as the get path (401/403 on failure), then
# mints a token whose grants are copied verbatim from params.data.grants (the caller asks for
# the attenuation it wants), grantee = the request author, granter = this peer; signs it and
# returns a 200 system/capability/grant with {token, granter-peer, signature} in included.
	.type build_request_response, @function
build_request_response:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5 (odd) → align FFI/send calls
	mov  %rdi, %r12                  # exec
	# authorize: auth-class (401) then capability + grant-scope (403). The handler derived
	# from data.uri is system/capability, op is request — the authenticate-minted floor
	# token grants exactly that, so a legitimately-authenticated caller passes.
	mov  %r12, %rdi
	call verify_get_auth
	test %rax, %rax
	jnz  .Lrq_ret
	mov  %r12, %rdi
	call verify_get_cap
	test %rax, %rax
	jnz  .Lrq_ret
	mov  %r12, %rdi
	call verify_op_scope
	test %rax, %rax
	jnz  .Lrq_ret
	# grantee = request author (33) → g_grantee
	mov  %r12, %rdi
	lea  k_author(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrq_malformed
	mov  %rax, %rdi
	call get_text
	lea  g_grantee(%rip), %rdi
	mov  %rax, %rsi
	mov  $33, %rdx
	call mcpy
	# requested grants = params.data.grants (raw CBOR array) → g_reqg_ptr/len
	mov  %r12, %rdi
	lea  ka_params(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrq_malformed
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrq_malformed
	mov  %rax, g_params_data(%rip)   # params.data — the §5.6 ttl_ms term lives here
	mov  %rax, %rdi
	lea  ka_grants(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrq_malformed
	mov  %rax, %r13                  # grants value ptr
	mov  %rax, %rdi
	call skip_value                  # rax = end of grants value
	sub  %r13, %rax                  # grants byte length
	mov  %r13, g_reqg_ptr(%rip)
	mov  %rax, g_reqg_len(%rip)
	# attenuation (§6.2): the requested grants MUST NOT widen scope beyond the caller's
	# token. Resolve the caller's token data (data.capability → included) and require every
	# requested grant to be covered by some caller grant, else 403 capability_denied.
	mov  %r12, %rdi
	lea  k_capability(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrq_denied
	mov  %rax, %rdi
	call get_text
	mov  %rax, %r14                  # caller cap hash
	lea  b_req(%rip), %rdi
	lea  ka_included(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrq_denied
	mov  %rax, %rdi
	mov  %r14, %rsi
	call included_find_by_key
	test %rax, %rax
	jz   .Lrq_denied
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrq_denied
	mov  %rax, %rsi                  # caller token data
	mov  %rax, g_caller_td(%rip)
	mov  %r13, %rdi                  # requested grants array value
	call grants_attenuated
	test %rax, %rax
	jnz  .Lrq_atten_ok
.Lrq_denied:
	mov  $403, %rdi
	lea  ec_cap_denied(%rip), %rsi
	call send_error
	jmp  .Lrq_ret
.Lrq_atten_ok:
	# created_at — sampled ONCE. The duration term below is converted against this same
	# instant; sampling again there emits a token whose stated birth and derived expiry are
	# two different instants.
	call now_ms
	mov  %rax, g_created(%rip)
	# ---- §6.2 CAP-5 / §5.6 MIN_DEFINED mint ceiling ----
	#
	#   expires_at = MIN_DEFINED( caller_capability.expires_at,   ; ABSOLUTE, enters directly
	#                             created_at + request.ttl_ms )   ; DURATION, converted first
	#
	# `request` mints a ROOT token (parent: null), so §5.6's parent-child attenuation never
	# reaches it — without this clamp, temporal attenuation is the one dimension a requester
	# could escape and policy withdrawal would have no bounded latency. This is NOT an
	# authorization decision: an over-long ttl_ms from a bounded caller MINTS the clamped
	# value and returns 200, and refusing it is non-conformant.
	#
	# The value is reached BY CONSTRUCTION, not by comparison. A `<= caller_exp` check
	# satisfies a strictly weaker test than the one being run — the oracle says so in its own
	# failure text — so there is deliberately no comparison against the caller's expiry here.
	#
	# §5.6's third term, `created_at + policy_entry.ttl_ms`, is structurally absent on this
	# peer: it writes policy entries (§6.2 configure) but never reads one back on the request
	# path, so there is no policy entry in scope to take a ttl from. That is a missing TERM,
	# not a missing rule — MIN_DEFINED over the terms that exist is exactly what it computes.
	movq $0, g_exp_have(%rip)
	movq $0, g_expv(%rip)
	mov  g_caller_td(%rip), %rdi
	test %rdi, %rdi
	jz   .Lrq_ttl
	lea  ka_expires(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrq_ttl
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx                  # not a uint64 → unusable, not a term
	jnz  .Lrq_ttl
	mov  %rdx, g_expv(%rip)
	movq $1, g_exp_have(%rip)
.Lrq_ttl:
	mov  g_params_data(%rip), %rdi
	test %rdi, %rdi
	jz   .Lrq_mint
	lea  ka_ttl_ms(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrq_mint
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx
	jnz  .Lrq_mint
	mov  g_created(%rip), %rax
	add  %rdx, %rax
	# §5.6 rule 3: a term that does not fit is DROPPED — never wrapped, never saturated.
	# Saturation would manufacture expires_at == 2^64-1, a finite bound no reader can tell
	# from a deliberate one. ttl_ms == 0 is NOT special-cased (rule 2): it falls out as
	# created_at, which is what keeps "expire immediately" from collapsing into the
	# absent / "no bound" spelling.
	jc   .Lrq_mint
	cmpq $0, g_exp_have(%rip)
	jne  .Lrq_ttl_min
	mov  %rax, g_expv(%rip)
	movq $1, g_exp_have(%rip)
	jmp  .Lrq_mint
.Lrq_ttl_min:
	cmp  g_expv(%rip), %rax
	jae  .Lrq_mint
	mov  %rax, g_expv(%rip)
.Lrq_mint:
	# ---- token data {grants:<raw>, grantee, granter, created_at[, expires_at]} ----
	# Canonical key order is length-then-lex, so expires_at sorts AFTER created_at (same
	# length, c < e) and appends cleanly at the end.
	lea  b_tokdata(%rip), %r15
	mov  $4, %esi
	add  g_exp_have(%rip), %rsi
	call w_map
	lea  ka_grants(%rip), %rdi
	call w_cstr
	mov  g_reqg_ptr(%rip), %rsi
	mov  g_reqg_len(%rip), %rdx
	call w_raw
	lea  ka_grantee(%rip), %rdi
	call w_cstr
	lea  g_grantee(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_granter(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_created(%rip), %rdi
	call w_cstr
	mov  g_created(%rip), %rsi
	call w_uint
	cmpq $0, g_exp_have(%rip)
	je   .Lrq_tokdone
	lea  ka_expires(%rip), %rdi
	call w_cstr
	mov  g_expv(%rip), %rsi
	call w_uint
.Lrq_tokdone:
	lea  b_tokdata(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_toklen(%rip)
	# shared tail: hash+sign the token, build the grant, emit the 200 response.
	call mint_finish
	jmp  .Lrq_ret
.Lrq_malformed:
	# §4.9(c) deliver-or-signal: a `request` missing author / params / params.data /
	# params.data.grants used to fall off the end of this function and answer NOTHING,
	# leaving the caller to wait out its own timeout — indistinguishable from a dead peer.
	# The branch was unreachable for as long as the capability gate refused every delegated
	# capability two stages earlier; implementing the §5.5 chain walk is what let a request
	# get this far, which is the standing lesson in the other direction — a wrong denial can
	# also hide a missing ANSWER, not just a missing check.
	mov  $400, %rdi
	lea  ec_invalid_params(%rip), %rsi
	call send_error
.Lrq_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# mint_finish — shared token-grant tail (globals-only): given b_tokdata/g_toklen already
# built (and g_grantee consumed into it), compute the token content_hash, Ed25519-sign it as
# this peer, build the system/signature entity + the system/capability/grant result, and emit
# the 200 EXECUTE_RESPONSE with {token, granter-peer, signature} sorted into `included`.
# Used by build_request_response; build_authenticate_response keeps its own inline copy.
	.type mint_finish, @function
mint_finish:
	push %rbx
	push %r14
	push %r15                        # 3 (odd) → align the FFI/write calls
	# tok_ch = ec_content_hash("system/capability/token", token_data)
	lea  ta_token(%rip), %rdi
	mov  $23, %rsi
	lea  b_tokdata(%rip), %rdx
	mov  g_toklen(%rip), %rcx
	lea  tok_ch(%rip), %r8
	call ec_content_hash
	# tok_sig = ec_ed25519_sign(g_seed, tok_ch, 33, out)
	lea  g_seed(%rip), %rdi
	lea  tok_ch(%rip), %rsi
	mov  $33, %rdx
	lea  tok_sig(%rip), %rcx
	call ec_ed25519_sign
	# ---- signature entity data {signer,target,algorithm,signature} ----
	lea  b_sigdata(%rip), %r15
	mov  $4, %sil
	call w_map
	lea  ka_signer(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_target(%rip), %rdi
	call w_cstr
	lea  tok_ch(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_algo(%rip), %rdi
	call w_cstr
	lea  v_ed25519(%rip), %rdi
	call w_cstr
	lea  ka_sig(%rip), %rdi
	call w_cstr
	lea  tok_sig(%rip), %rsi
	mov  $64, %rdx
	call w_bstr
	lea  b_sigdata(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_sigdlen(%rip)
	lea  ta_sig(%rip), %rdi
	mov  $16, %rsi
	lea  b_sigdata(%rip), %rdx
	mov  g_sigdlen(%rip), %rcx
	lea  sig_ch(%rip), %r8
	call ec_content_hash
	# ---- grant result data {token: tok_ch} ----
	lea  b_grantdata(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  ka_token(%rip), %rdi
	call w_cstr
	lea  tok_ch(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  b_grantdata(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_grlen(%rip)
	lea  ta_grant(%rip), %rdi
	mov  $23, %rsi
	lea  b_grantdata(%rip), %rdx
	mov  g_grlen(%rip), %rcx
	lea  grant_ch(%rip), %r8
	call ec_content_hash
	# ---- response data {result, status, request_id} ----
	lea  b_ar_resp(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_result(%rip), %rdi
	call w_cstr
	lea  ta_grant(%rip), %rdi
	lea  b_grantdata(%rip), %rsi
	mov  g_grlen(%rip), %rdx
	lea  grant_ch(%rip), %rcx
	call w_entity
	lea  k_status(%rip), %rdi
	call w_cstr
	mov  $200, %rsi
	call w_uint
	lea  k_rid(%rip), %rdi
	call w_cstr
	mov  g_rid_ptr(%rip), %rsi
	mov  g_rid_len(%rip), %rdx
	call w_txt
	lea  b_ar_resp(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_ardlen(%rip)
	lea  t_resp(%rip), %rdi
	mov  $32, %rsi
	lea  b_ar_resp(%rip), %rdx
	mov  g_ardlen(%rip), %rcx
	lea  resp_ch2(%rip), %r8
	call ec_content_hash
	# ---- envelope {root, included} ----
	lea  b_ar_env(%rip), %r15
	mov  $2, %sil
	call w_map
	lea  k_root(%rip), %rdi
	call w_cstr
	lea  t_resp(%rip), %rdi
	lea  b_ar_resp(%rip), %rsi
	mov  g_ardlen(%rip), %rdx
	lea  resp_ch2(%rip), %rcx
	call w_entity
	lea  ka_included(%rip), %rdi
	call w_cstr
	lea  b_incl_tab(%rip), %rcx
	# entry 0: token
	lea  tok_ch(%rip), %rax
	mov  %rax, 0(%rcx)
	lea  ta_token(%rip), %rax
	mov  %rax, 8(%rcx)
	lea  b_tokdata(%rip), %rax
	mov  %rax, 16(%rcx)
	mov  g_toklen(%rip), %rax
	mov  %rax, 24(%rcx)
	lea  tok_ch(%rip), %rax
	mov  %rax, 32(%rcx)
	# entry 1: peer (identity)
	lea  g_identity_hash(%rip), %rax
	mov  %rax, 40(%rcx)
	lea  ta_peer(%rip), %rax
	mov  %rax, 48(%rcx)
	lea  b_peerdata(%rip), %rax
	mov  %rax, 56(%rcx)
	mov  g_peerdata_len(%rip), %rax
	mov  %rax, 64(%rcx)
	lea  g_identity_hash(%rip), %rax
	mov  %rax, 72(%rcx)
	# entry 2: signature
	lea  sig_ch(%rip), %rax
	mov  %rax, 80(%rcx)
	lea  ta_sig(%rip), %rax
	mov  %rax, 88(%rcx)
	lea  b_sigdata(%rip), %rax
	mov  %rax, 96(%rcx)
	mov  g_sigdlen(%rip), %rax
	mov  %rax, 104(%rcx)
	lea  sig_ch(%rip), %rax
	mov  %rax, 112(%rcx)
	mov  $3, %edi
	lea  b_incl_tab(%rip), %rsi
	call emit_sorted_included
	# frame + write
	lea  b_ar_env(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14                  # env len
	mov  %r14d, %eax
	bswap %eax
	mov  %eax, b_hdr(%rip)
	mov  g_connfd(%rip), %rdi
	lea  b_hdr(%rip), %rsi
	mov  $4, %rdx
	call write_all
	mov  g_connfd(%rip), %rdi
	lea  b_ar_env(%rip), %rsi
	mov  %r14, %rdx
	call write_all
	pop  %r15
	pop  %r14
	pop  %rbx
	ret

# send_error(rdi=status, rsi=code_cstr) — emit a status EXECUTE_RESPONSE with a
# system/protocol/error {code} result. No `included`.
	.type send_error, @function
send_error:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rdi, %r12                  # status
	mov  %rsi, %r13                  # code cstr
	lea  b_err(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  k_code(%rip), %rdi
	call w_cstr
	mov  %r13, %rdi
	call w_cstr
	lea  b_err(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, %r14                  # err data len
	lea  t_error(%rip), %rdi
	mov  $21, %rsi
	lea  b_err(%rip), %rdx
	mov  %r14, %rcx
	lea  err_ch(%rip), %r8
	call ec_content_hash
	lea  b_er_resp(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_result(%rip), %rdi
	call w_cstr
	lea  t_error(%rip), %rdi
	lea  b_err(%rip), %rsi
	mov  %r14, %rdx
	lea  err_ch(%rip), %rcx
	call w_entity
	lea  k_status(%rip), %rdi
	call w_cstr
	mov  %r12, %rsi
	call w_uint
	lea  k_rid(%rip), %rdi
	call w_cstr
	mov  g_rid_ptr(%rip), %rsi
	mov  g_rid_len(%rip), %rdx
	call w_txt
	lea  b_er_resp(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, %r14                  # resp data len
	lea  t_resp(%rip), %rdi
	mov  $32, %rsi
	lea  b_er_resp(%rip), %rdx
	mov  %r14, %rcx
	lea  er_resp_ch(%rip), %r8
	call ec_content_hash
	lea  b_er_env(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  k_root(%rip), %rdi
	call w_cstr
	lea  t_resp(%rip), %rdi
	lea  b_er_resp(%rip), %rsi
	mov  %r14, %rdx
	lea  er_resp_ch(%rip), %rcx
	call w_entity
	lea  b_er_env(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14
	mov  %r14d, %eax
	bswap %eax
	mov  %eax, b_hdr(%rip)
	mov  g_connfd(%rip), %rdi
	lea  b_hdr(%rip), %rsi
	mov  $4, %rdx
	call write_all
	mov  g_connfd(%rip), %rdi
	lea  b_er_env(%rip), %rsi
	mov  %r14, %rdx
	call write_all
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# serve_tree_get(rdi = exec data map ptr) — resolve resource.targets[0] against the
# embedded read-only type/handler store; 200 with the stored entity, else 404.
# =====================================================================
	.type serve_tree_get, @function
# chain_depth_check(rdi = exec data map) -> rax = 0 ok, 1 rejected (400 chain_depth_exceeded).
# §9.1/§4.10(b) resource floor: follow the presented capability's `parent` chain through
# `included`; a chain deeper than 64 delegations is rejected before the authority walk. A
# cyclic chain terminates the same way (depth passes 64). Server-minted tokens carry no
# parent (depth 0), so the type_system cohort is untouched.
	.type chain_depth_check, @function
chain_depth_check:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                         # 5 (odd) → align send_error
	mov  %rdi, %r15                  # exec
	lea  k_capability(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcd_ok                     # no capability → nothing to bound
	mov  %rax, %rdi
	call get_text
	mov  %rax, %r14                  # cur = capability hash ptr (33)
	lea  b_req(%rip), %rdi
	lea  ka_included(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcd_ok
	mov  %rax, %r13                  # included
	xor  %r12, %r12                 # depth = 0
.Lcd_loop:
	mov  %r13, %rdi
	mov  %r14, %rsi
	call included_find_by_key
	test %rax, %rax
	jz   .Lcd_ok                     # chain ends (unresolvable) → depth within bound
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcd_ok
	mov  %rax, %rdi
	lea  ka_parent(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcd_ok                     # root reached (no parent) → within bound
	mov  %rax, %rdi
	call get_text
	mov  %rax, %r14                  # cur = parent hash
	inc  %r12
	cmp  $64, %r12
	jbe  .Lcd_loop                   # ≤64 delegations → keep walking
	mov  $400, %rdi
	lea  ec_chain_depth(%rip), %rsi
	call send_error
	mov  $1, %eax
	jmp  .Lcd_ret
.Lcd_ok:
	xor  %eax, %eax
.Lcd_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

	.type serve_tree_get, @function
serve_tree_get:
	push %rbx                         # 3 pushes (odd) → 16B-align the send_*/FFI calls.
	push %r12
	push %r13
	mov  %rdi, %r12                  # exec data map
	# §9.1/§4.10(b) resource floor — reject an over-deep delegation chain (400) up front,
	# before the authority walk, so a maliciously deep chain can't force unbounded work.
	mov  %r12, %rdi
	call chain_depth_check
	test %rax, %rax
	jnz  .Lstg_done                  # 400 chain_depth_exceeded already sent
	# §5.2 auth-class gate — reject unauthenticated/tampered requests (401) before serving.
	mov  %r12, %rdi
	call verify_get_auth             # rdi = exec
	test %rax, %rax
	jnz  .Lstg_done                  # rejected; 401 already sent
	# §5.2 capability-class gate (403) — token present/bound/signed.
	mov  %r12, %rdi
	call verify_get_cap
	test %rax, %rax
	jnz  .Lstg_done                  # rejected; 403 already sent
	# §5.2 grant-scope gate (403 default-deny) — token must permit op×handler×resource.
	mov  %r12, %rdi
	call verify_get_scope
	test %rax, %rax
	jnz  .Lstg_done                  # rejected; 403 already sent
	# ---- §3.3's ladder, on the EFFECTIVE list (0.8.2.20) ----
	# Never on resource.targets: a handler that counts the effective list and then indexes
	# targets[0] has implemented the arithmetic completely and is still reading a path no
	# authorization covered. Measured on this peer 2026-09-15 — `targets:[qA,qB]
	# exclude:[qA]` served qA, the one entry the caller had carved out.
	mov  %r12, %rdi
	call effective_target
	cmp  $1, %rax
	je   .Lstg_rootlist              # no `resource` at all → EXTENSION-TREE §2.2a's
					 # absent-case answer for a resource-OPTIONAL,
					 # BROAD-RESULT operation: the root listing
	cmp  $2, %rax
	je   .Lstg_pathreq
	cmp  $3, %rax
	je   .Lstg_ambig
	mov  g_eff_ptr(%rip), %r13       # raw target ptr (caller's own spelling)
	mov  g_eff_len(%rip), %rbx       # raw target len
	# §"invalid_path" reject (dot-relative / empty-segment / NUL).
	mov  %r13, %rsi
	mov  %rbx, %rcx
	call path_valid
	test %rax, %rax
	jz   .Lstg_invalid
	# empty target (root) or trailing '/' → listing over the store (§tree get listing).
	test %rbx, %rbx
	jz   .Lstg_listing               # empty = root listing
	cmpb $0x2f, -1(%r13,%rbx)         # last byte == '/'?
	jne  .Lstg_concrete
.Lstg_listing:
	mov  %r13, %rdi
	mov  %rbx, %rsi
	call serve_tree_listing          # emits its own 200/404
	jmp  .Lstg_done
.Lstg_rootlist:
	# The root listing is `system/tree`'s ABSENT-case answer, so it is owed only to a
	# request addressed to that handler.
	#
	# This peer routes by OPERATION and derive_handler falls back to system/tree for any
	# URI it cannot parse, so without this test every `get` at an unregistered path — say
	# entity://{peer}/system/peer/status/<hex> — was answered with a listing of the whole
	# tree. Measured: peer_mut_2_no_auto_correlation_across_forms PASS -> FAIL, a 200 where
	# a synthetic unrelated peer_id must get no state at all.
	#
	# What it does NOT fix is the routing: §6.5's resolution-first order makes an
	# unregistered path 404 `handler_not_found` WHATEVER the operation, and this peer only
	# reaches that verdict for UNKNOWN ops (.Ld_unknown_notconnect). A KNOWN op at an
	# unregistered path still lands in the tree handler and answers 404 `not_found`.
	# Pre-existing, unchanged by this commit, and named here rather than left to inference.
	cmpq $11, g_handler_len(%rip)
	jne  .Lstg_404
	mov  g_handler_ptr(%rip), %rdi
	lea  va_systree(%rip), %rsi
	mov  $11, %rcx
	call memeq
	test %rax, %rax
	jz   .Lstg_404
	xor  %r13, %r13
	xor  %rbx, %rbx
	jmp  .Lstg_listing
.Lstg_concrete:
	mov  %r13, %rdi
	mov  %rbx, %rsi
	call has_star
	test %rax, %rax
	jnz  .Lstg_malformed
.Lstg_point:
	# §1.4 canonicalize for the write-store key; the read-only typestore keeps raw keys.
	mov  %r13, %rsi
	mov  %rbx, %rcx
	call canon_path                  # rax=canon ptr, rdx=canon len
	# §6.3 — the handler verifies the CALLER's capability covers the path it is about to
	# read. See check_path_permission for why this is not redundant with the dispatch stage.
	push %rax
	push %rdx
	mov  %rax, %rdi
	mov  %rdx, %rsi
	call check_path_permission
	pop  %rdx
	pop  %rcx                        # the canonical pointer, back off the stack
	test %rax, %rax
	jz   .Lstg_403
	mov  %rcx, %rsi
	mov  %rdx, %rcx
	call store_get                   # -> rax=blob|0, rdx=len
	test %rax, %rax
	jnz  .Lstg_send
	mov  %r13, %rsi                  # raw target for the read-only typestore
	mov  %rbx, %rcx
	call typestore_lookup            # -> rax=blobptr|0, rdx=bloblen
	test %rax, %rax
	jz   .Lstg_404
.Lstg_send:
	mov  %rax, %rdi
	mov  %rdx, %rsi
	call send_get_ok
	jmp  .Lstg_done
.Lstg_invalid:
	mov  $400, %rdi
	lea  ec_invalid_path(%rip), %rsi
	call send_error
	jmp  .Lstg_done
.Lstg_pathreq:
	# `resource` PRESENT and every target carved out by the caller's own exclude. Answering
	# it the absent case would answer a request for one excluded path with a listing of the
	# whole tree — wider than what was asked for, which is what BROAD-RESULT means.
	mov  $400, %rdi
	lea  ec_path_required(%rip), %rsi
	call send_error
	jmp  .Lstg_done
.Lstg_ambig:
	mov  $400, %rdi
	lea  ec_ambiguous_res(%rip), %rsi
	call send_error
	jmp  .Lstg_done
.Lstg_malformed:
	mov  $400, %rdi
	lea  ec_malformed_res(%rip), %rsi
	call send_error
	jmp  .Lstg_done
.Lstg_403:
	mov  $403, %rdi
	lea  ec_cap_denied(%rip), %rsi
	call send_error
	jmp  .Lstg_done
.Lstg_404:
	mov  $404, %rdi
	lea  ec_not_found(%rip), %rsi
	call send_error
.Lstg_done:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# typestore_lookup(rsi = target ptr, rcx = target len) -> rax = blob ptr|0, rdx = blob len.
# Linear scan of the generated type_table (the core floor, currently 58 entries;
# the count is read from type_table_count, never assumed); exact string match on the path
# (the listing path "system/type/" carries its trailing slash, so it matches verbatim too).
	.type typestore_lookup, @function
typestore_lookup:
	push %rbx
	push %r12
	push %r13
	push %r14
	mov  %rsi, %r13                  # target ptr
	mov  %rcx, %r14                  # target len
	lea  type_table(%rip), %rbx
	mov  type_table_count(%rip), %r12
.Ltl_loop:
	test %r12, %r12
	jz   .Ltl_none
	mov  8(%rbx), %rax               # entry.path_len
	cmp  %rax, %r14
	jne  .Ltl_next
	mov  0(%rbx), %rdi               # entry.path_ptr
	mov  %r13, %rsi
	mov  %r14, %rcx
	call memeq
	test %rax, %rax
	jnz  .Ltl_found
.Ltl_next:
	add  $32, %rbx
	dec  %r12
	jmp  .Ltl_loop
.Ltl_found:
	mov  16(%rbx), %rax             # entry.blob_ptr
	mov  24(%rbx), %rdx             # entry.blob_len
	jmp  .Ltl_ret
.Ltl_none:
	xor  %eax, %eax
	xor  %edx, %edx
.Ltl_ret:
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# send_get_ok(rdi = entity blob ptr, rsi = entity blob len) — emit a 200 EXECUTE_RESPONSE
# whose `result` is the pre-serialized stored entity, copied verbatim (w_raw). Mirrors
# send_error's envelope construction.
	.type send_get_ok, @function
send_get_ok:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rdi, %r12                  # blob ptr
	mov  %rsi, %r13                  # blob len
	# ---- data map {result:<blob>, status:200, request_id:<rid>} ----
	lea  b_get_data(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_result(%rip), %rdi
	call w_cstr
	mov  %r12, %rsi
	mov  %r13, %rdx
	call w_raw
	lea  k_status(%rip), %rdi
	call w_cstr
	mov  $200, %rsi
	call w_uint
	lea  k_rid(%rip), %rdi
	call w_cstr
	mov  g_rid_ptr(%rip), %rsi
	mov  g_rid_len(%rip), %rdx
	call w_txt
	lea  b_get_data(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14                  # r14 = data len
	# content_hash of the response entity
	lea  t_resp(%rip), %rdi
	mov  $32, %rsi
	lea  b_get_data(%rip), %rdx
	mov  %r14, %rcx
	lea  get_data_ch(%rip), %r8
	call ec_content_hash
	# ---- envelope {root: <resp entity>} ----
	lea  b_get_env(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  k_root(%rip), %rdi
	call w_cstr
	lea  t_resp(%rip), %rdi
	lea  b_get_data(%rip), %rsi
	mov  %r14, %rdx
	lea  get_data_ch(%rip), %rcx
	call w_entity
	# ---- frame (4-byte BE len) + send ----
	lea  b_get_env(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14
	mov  %r14d, %eax
	bswap %eax
	mov  %eax, b_hdr(%rip)
	mov  g_connfd(%rip), %rdi
	lea  b_hdr(%rip), %rsi
	mov  $4, %rdx
	call write_all
	mov  g_connfd(%rip), %rdi
	lea  b_get_env(%rip), %rsi
	mov  %r14, %rdx
	call write_all
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# A-ASM-011 — per-fork write store (path→entity). store_idx is an array of 32-byte entries
# [0]=path_ptr [8]=path_len [16]=blob_ptr [24]=blob_len, pointing into store_arena where the
# bytes are copied out of the per-frame-reused b_req so they persist across the connection.
# =====================================================================

# store_get(rsi = path ptr, rcx = path len) -> rax = blob ptr|0, rdx = blob len.
# Preserves rsi/rcx so the caller can fall through to the read-only typestore_lookup.
	.globl store_get
	.type store_get, @function
store_get:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                         # 5 (odd) → align
	mov  %rsi, %r13                  # path ptr
	mov  %rcx, %r14                  # path len
	lea  store_idx(%rip), %rbx
	mov  store_count(%rip), %r12
.Lsg_loop:
	test %r12, %r12
	jz   .Lsg_none
	mov  8(%rbx), %rax               # entry.path_len
	cmp  %rax, %r14
	jne  .Lsg_next
	mov  0(%rbx), %rdi               # entry.path_ptr
	mov  %r13, %rsi
	mov  %r14, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lsg_found
.Lsg_next:
	add  $32, %rbx
	dec  %r12
	jmp  .Lsg_loop
.Lsg_found:
	mov  16(%rbx), %rax             # blob ptr
	mov  24(%rbx), %rdx             # blob len
	jmp  .Lsg_ret
.Lsg_none:
	xor  %eax, %eax
	xor  %edx, %edx
.Lsg_ret:
	mov  %r13, %rsi                 # restore path ptr/len for the caller's fallback
	mov  %r14, %rcx
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# store_put(rdi = path ptr, rsi = path len, rdx = blob ptr, rcx = blob len).
# Overwrites an existing binding in place (new blob appended to the arena), else appends a
# new entry. r10 holds the scan counter across memeq (memeq never touches r10).
	.globl store_put
	.type store_put, @function
store_put:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                         # 5 (odd)
	mov  %rdi, %r12                  # path ptr
	mov  %rsi, %r13                  # path len
	mov  %rdx, %r14                  # blob ptr
	mov  %rcx, %r15                  # blob len
	# arena capacity guard — never write past store_arena (would corrupt neighbouring .bss).
	mov  store_used(%rip), %rax
	add  %r13, %rax
	add  %r15, %rax
	cmp  $STORE_ARENA_CAP, %rax
	ja   .Lsp_ret
	lea  store_idx(%rip), %rbx
	mov  store_count(%rip), %r10
.Lsp_scan:
	test %r10, %r10
	jz   .Lsp_new
	mov  8(%rbx), %rax               # entry.path_len
	cmp  %rax, %r13
	jne  .Lsp_scan_next
	mov  0(%rbx), %rdi
	mov  %r12, %rsi
	mov  %r13, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lsp_overwrite
.Lsp_scan_next:
	add  $32, %rbx
	dec  %r10
	jmp  .Lsp_scan
.Lsp_overwrite:
	# rbx = matching entry — append new blob to the arena, repoint the entry.
	lea  store_arena(%rip), %rdi
	add  store_used(%rip), %rdi
	mov  %rdi, 16(%rbx)             # entry.blob_ptr = dst
	mov  %r15, 24(%rbx)             # entry.blob_len
	mov  %r14, %rsi
	mov  %r15, %rdx
	call mcpy
	mov  store_used(%rip), %rax
	add  %r15, %rax
	mov  %rax, store_used(%rip)
	jmp  .Lsp_ret
.Lsp_new:
	mov  store_count(%rip), %rax
	cmp  $STORE_MAX, %rax            # index-full guard — drop rather than overrun store_idx
	jae  .Lsp_ret
	shl  $5, %rax                    # *32
	lea  store_idx(%rip), %rbx
	add  %rax, %rbx                  # rbx = new entry slot
	lea  store_arena(%rip), %rdi
	add  store_used(%rip), %rdi      # dst = arena + used
	mov  %rdi, 0(%rbx)              # entry.path_ptr
	mov  %r13, 8(%rbx)              # entry.path_len
	mov  %r12, %rsi                 # path src
	mov  %r13, %rdx
	call mcpy                        # rax = dst + path_len = blob dst
	mov  %rax, 16(%rbx)            # entry.blob_ptr
	mov  %r15, 24(%rbx)            # entry.blob_len
	mov  %rax, %rdi
	mov  %r14, %rsi                 # blob src
	mov  %r15, %rdx
	call mcpy
	mov  store_used(%rip), %rax
	add  %r13, %rax
	add  %r15, %rax
	mov  %rax, store_used(%rip)
	incq store_count(%rip)
.Lsp_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# canon_path(rsi = path ptr, rcx = path len) -> rax = canon ptr, rdx = canon len.
# §1.4 universal address space: a peer-relative path `foo` canonicalizes to the absolute
# `/{localPeerID}/foo`; an already-absolute `/…` path (incl. foreign namespaces) is verbatim.
# Relative results are built into b_canon; absolute results alias the input.
	.type canon_path, @function
canon_path:
	test %rcx, %rcx
	jz   .Lcp_asis
	cmpb $0x2f, (%rsi)               # leading '/' → already absolute
	je   .Lcp_asis
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5 (odd)
	mov  %rsi, %r13                  # path ptr
	mov  %rcx, %r14                  # path len
	lea  b_canon(%rip), %r12
	movb $0x2f, (%r12)               # '/'
	inc  %r12
	mov  %r12, %rdi
	lea  g_peerid(%rip), %rsi
	mov  g_peerid_len(%rip), %rdx
	call mcpy                        # rax = dst end
	mov  %rax, %r12
	movb $0x2f, (%r12)               # '/'
	inc  %r12
	mov  %r12, %rdi
	mov  %r13, %rsi
	mov  %r14, %rdx
	call mcpy                        # rax = end of canon
	lea  b_canon(%rip), %rdx
	sub  %rdx, %rax                  # rax = canon len
	mov  %rax, %rdx                  # rdx = canon len
	lea  b_canon(%rip), %rax         # rax = canon ptr
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret
.Lcp_asis:
	mov  %rsi, %rax
	mov  %rcx, %rdx
	ret

# path_valid(rsi = path ptr, rcx = path len) -> rax = 1 valid / 0 invalid.
# §"invalid_path": rejects a NUL byte, an empty non-leading segment ("//"), and any "."/".."
# segment (dot-relative). A single trailing '/' (listing) and a single leading '/' (absolute)
# are allowed; Unicode segments are accepted (only the byte rules above apply).
	.type path_valid, @function
path_valid:
	push %rbx
	# §1.4: caller-supplied paths are peer-relative; a leading '/' means an absolute
	# /{peerID}/… address, so the first segment must be peer-id-length. A short leading
	# segment ("/system/…") is a mis-scoped caller path → invalid_path.
	test %rcx, %rcx
	jz   .Lpv_body
	cmpb $0x2f, (%rsi)
	jne  .Lpv_body
	mov  $1, %r8
.Lpv_fs:
	cmp  %rcx, %r8
	jae  .Lpv_fsdone
	cmpb $0x2f, (%rsi,%r8)
	je   .Lpv_fsdone
	inc  %r8
	jmp  .Lpv_fs
.Lpv_fsdone:
	dec  %r8                         # first-segment length
	cmp  $32, %r8
	jb   .Lpv_bad
.Lpv_body:
	xor  %r8, %r8                    # i
	xor  %r9, %r9                    # seg_start
.Lpv_loop:
	cmp  %rcx, %r8
	jae  .Lpv_final
	movzbl (%rsi,%r8), %eax
	test %al, %al
	jz   .Lpv_bad                    # NUL
	cmp  $0x2f, %al                  # '/'
	jne  .Lpv_next
	mov  %r8, %rbx
	sub  %r9, %rbx                   # seg_len
	test %rbx, %rbx
	jnz  .Lpv_checkdot
	test %r9, %r9                    # empty segment: OK only when leading (seg_start==0)
	jnz  .Lpv_bad
	jmp  .Lpv_advance
.Lpv_checkdot:
	cmp  $1, %rbx
	jne  .Lpv_checkdd
	cmpb $0x2e, (%rsi,%r9)           # "."
	je   .Lpv_bad
	jmp  .Lpv_advance
.Lpv_checkdd:
	cmp  $2, %rbx
	jne  .Lpv_advance
	cmpb $0x2e, (%rsi,%r9)
	jne  .Lpv_advance
	lea  1(%r9), %rax
	cmpb $0x2e, (%rsi,%rax)          # ".."
	je   .Lpv_bad
.Lpv_advance:
	lea  1(%r8), %r9
.Lpv_next:
	inc  %r8
	jmp  .Lpv_loop
.Lpv_final:
	mov  %rcx, %rbx
	sub  %r9, %rbx                   # final seg len
	test %rbx, %rbx
	jz   .Lpv_ok                     # trailing '/' or empty → allow
	cmp  $1, %rbx
	jne  .Lpv_fdd
	cmpb $0x2e, (%rsi,%r9)
	je   .Lpv_bad
	jmp  .Lpv_ok
.Lpv_fdd:
	cmp  $2, %rbx
	jne  .Lpv_ok
	cmpb $0x2e, (%rsi,%r9)
	jne  .Lpv_ok
	lea  1(%r9), %rax
	cmpb $0x2e, (%rsi,%rax)
	je   .Lpv_bad
.Lpv_ok:
	mov  $1, %eax
	pop  %rbx
	ret
.Lpv_bad:
	xor  %eax, %eax
	pop  %rbx
	ret

# cas_check(rdi = params.data map, rsi = path ptr, rdx = path len) -> rax = 0 ok / 1 conflict.
# §"tree put" CAS: expected_hash absent → unconditional. all-zero(33B) → path must be ABSENT
# (create). nonzero → path must exist and its entity's content_hash must equal expected_hash.
	.type cas_check, @function
cas_check:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                         # 5
	mov  %rsi, %r13                  # path ptr
	mov  %rdx, %r14                  # path len
	mov  %rdi, %r12                  # params.data
	mov  %r12, %rdi
	lea  k_expected(%rip), %rsi
	mov  $13, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcas_ok                    # absent → unconditional put
	mov  %rax, %rdi
	call get_text                    # rax=exp ptr, rdx=exp len
	mov  %rax, %r15                  # expected hash ptr
	mov  %rdx, %rcx                  # exp len
	xor  %r8, %r8                     # OR-accumulator (0 ⇒ all-zero)
	xor  %r9, %r9
.Lcas_zscan:
	cmp  %rcx, %r9
	jae  .Lcas_zdone
	movzbl (%r15,%r9), %eax
	or   %eax, %r8d
	inc  %r9
	jmp  .Lcas_zscan
.Lcas_zdone:
	mov  %r13, %rsi
	mov  %r14, %rcx
	call store_get                   # rax=cur blob|0, rdx=len
	test %r8, %r8
	jnz  .Lcas_nonzero
	# expected all-zero → require ABSENT
	test %rax, %rax
	jnz  .Lcas_conflict
	jmp  .Lcas_ok
.Lcas_nonzero:
	# require PRESENT with matching content_hash
	test %rax, %rax
	jz   .Lcas_conflict
	mov  %rax, %rdi
	lea  k_chash(%rip), %rsi
	mov  $12, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcas_conflict
	mov  %rax, %rdi
	call get_text                    # rax=cur chash ptr
	mov  %rax, %rdi
	mov  %r15, %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jz   .Lcas_conflict
	jmp  .Lcas_ok
.Lcas_conflict:
	mov  $1, %eax
	jmp  .Lcas_ret
.Lcas_ok:
	xor  %eax, %eax
.Lcas_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# admit_put(rdi = submitted entity value) -> rax: 0 admitted · 1 invalid_request
# · 2 unsupported_content_hash_format · 3 hash_mismatch
#
# §6.3's put admission ladder (normative, 0.8.2.11). `put` is a RECEIPT path: the
# submitter authors the entity, the peer validates what it received (§1.8 item 1)
# and MUST NOT author a submitted entity's content_hash on the submitter's behalf.
# Two ORDERED steps, and the order is a data dependency rather than a choice —
# step 2's inputs are exactly what step 1 establishes, so a submission that is both
# malformed and mis-hashed is step 1's and answers invalid_request.
#   1. STRUCTURE — a map with a non-empty text `type`, a PRESENT `data` (any CBOR
#      value; null is legal), and a `content_hash` that is a well-formed system/hash
#      whose total byte length matches its format code (§1.2). Any failure ->
#      invalid_request; a well-formed hash naming a format code this peer cannot
#      VERIFY is the separate §1.2 row -> unsupported_content_hash_format. The
#      ec_content_hash FFI is the SHA-256 floor, so 0x00 is the whole verifiable set.
#   2. HASH — carried vs content_hash({type, data}) -> hash_mismatch.
# Structural admission is not semantic validation: `data` is never checked against
# the type named by `type`.
# =====================================================================
	.type admit_put, @function
admit_put:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                         # 5 (odd) -> align
	mov  %rdi, %rbx                   # entity value ptr
	# step 1a — must be a map.
	mov  %rbx, %rdi
	call read_head
	cmp  $5, %rcx
	jne  .Lap_invreq
	# step 1b — non-empty text `type`.
	mov  %rbx, %rdi
	lea  k_type(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lap_invreq
	mov  %rax, %rdi
	call read_head                    # rax=after head, rcx=major, rdx=arg
	cmp  $3, %rcx
	jne  .Lap_invreq
	test %rdx, %rdx
	jz   .Lap_invreq
	mov  %rax, %r12                   # type bytes ptr
	mov  %rdx, %r13                   # type len
	# step 1c — `data` PRESENT. Presence, not truthiness: a CBOR null is a legal
	# payload and map_find reports it found, which is the test §6.3 wants.
	mov  %rbx, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lap_invreq
	mov  %rax, %r14                   # data value ptr
	mov  %rax, %rdi
	call skip_value
	sub  %r14, %rax
	mov  %rax, %r15                   # data len
	# step 1d — `content_hash` present and a byte string.
	mov  %rbx, %rdi
	lea  k_chash(%rip), %rsi
	mov  $12, %rdx
	call map_find
	test %rax, %rax
	jz   .Lap_invreq
	mov  %rax, %rdi
	call read_head
	cmp  $2, %rcx
	jne  .Lap_invreq
	test %rdx, %rdx
	jz   .Lap_invreq
	mov  %rax, %rbx                   # carried bytes ptr (entity ptr no longer needed)
	mov  %rdx, %rcx                   # carried len
	# leading multicodec LEB128 format-code varint (§7.3).
	xor  %r8, %r8                     # fmt
	xor  %r9, %r9                     # shift
	xor  %r10, %r10                   # i
	xor  %r11, %r11                   # done
.Lap_vd:
	cmp  %rcx, %r10
	jae  .Lap_vdend
	movzbq (%rbx,%r10,1), %rax
	mov  %rax, %rdx
	and  $0x7f, %rdx
	mov  %r9, %rsi                    # shl needs cl; stash shift
	push %rcx
	mov  %rsi, %rcx
	shl  %cl, %rdx
	pop  %rcx
	or   %rdx, %r8
	inc  %r10
	test $0x80, %al
	jz   .Lap_vdone
	add  $7, %r9
	cmp  $64, %r9
	jae  .Lap_vdend
	jmp  .Lap_vd
.Lap_vdone:
	mov  $1, %r11
.Lap_vdend:
	test %r11, %r11
	jz   .Lap_invreq
	test %r8, %r8
	jnz  .Lap_unsupfmt                # §1.2 / §4.7 row 5 — shape fine, algorithm absent
	mov  %r10, %rax
	add  $32, %rax
	cmp  %rax, %rcx
	jne  .Lap_invreq
	# step 2 — carried vs content_hash({type, data}).
	mov  %r12, %rdi
	mov  %r13, %rsi
	mov  %r14, %rdx
	mov  %r15, %rcx
	lea  ch_admit(%rip), %r8
	call ec_content_hash
	# The recompute can FAIL, and its failure is not the submitter's. ec_content_hash
	# unwinds to its epilogue on error and leaves `out` UNWRITTEN -- ch_admit is .bss
	# holding zeros or the previous admission's digest -- so falling straight into the
	# memeq below compares the carried hash against a stale buffer and reports
	# hash_mismatch: a peer capacity limit stated as an accusation about the
	# submitter's bytes. Measured 2026-09-07 as exactly that (t1_3's 256 KiB staging
	# entity, refused hash_mismatch with every input byte-correct). Distinguish:
	#   -3 EC_DECODE_ERROR -- `data` is not decodable CBOR, which IS a step-1
	#      structural fault -> invalid_request.
	#   -2 EC_OUT_OF_SPACE (or anything else) -- this peer cannot canonicalize a value
	#      that large -> 413 payload_too_large, the §4.10(a) disposition already used
	#      for the frame cap. Never hash_mismatch.
	cmp  $-3, %eax
	je   .Lap_invreq
	test %eax, %eax
	jnz  .Lap_toobig
	lea  ch_admit(%rip), %rdi
	mov  %rbx, %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jz   .Lap_hashmm
	xor  %rax, %rax
	jmp  .Lap_done
.Lap_invreq:
	mov  $1, %rax
	jmp  .Lap_done
.Lap_unsupfmt:
	mov  $2, %rax
	jmp  .Lap_done
.Lap_hashmm:
	mov  $3, %rax
	jmp  .Lap_done
.Lap_toobig:
	mov  $4, %rax
.Lap_done:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# serve_tree_put(rdi = exec data map) — §5.2-gated write of params.data.entity at
# resource.targets[0] into the per-fork store; 200 system/tree/put-result{content_hash}.
# =====================================================================
	.type serve_tree_put, @function
serve_tree_put:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                         # 5 (odd) → align
	mov  %rdi, %r12                  # exec
	mov  %r12, %rdi
	call chain_depth_check
	test %rax, %rax
	jnz  .Lstp_done
	mov  %r12, %rdi
	call verify_get_auth
	test %rax, %rax
	jnz  .Lstp_done
	mov  %r12, %rdi
	call verify_get_cap
	test %rax, %rax
	jnz  .Lstp_done
	mov  %r12, %rdi
	call verify_get_scope
	test %rax, %rax
	jnz  .Lstp_done
	# §3.3's ladder, on the EFFECTIVE list — the same seam `get` uses, so one request
	# cannot receive two different answers according to which operation it named.
	#
	# BOTH EMPTIES ANSWER path_required HERE, and that is the operation's own specification
	# rather than a shortcut: `put` REQUIRES a resource, and 0.8.2.24 (N7) scopes "an empty
	# effective list IS the absent case" to exactly that kind of operation. §3.3 also pins
	# path_required rather than ambiguous_resource for a MISSING target, and 0.8.2.20 names
	# inverting those two as the defect — the remedies are opposites ("name one" against
	# "name fewer").
	mov  %r12, %rdi
	call effective_target
	cmp  $3, %rax
	je   .Lstp_ambig
	test %rax, %rax
	jnz  .Lstp_pathreq
	mov  g_eff_ptr(%rip), %r13
	mov  g_eff_len(%rip), %r14
	# §"invalid_path" reject (dot-relative / empty-segment / NUL) before any write.
	mov  %r13, %rsi
	mov  %r14, %rcx
	call path_valid
	test %rax, %rax
	jz   .Lstp_invalid
	# A pattern is not a concrete subject for a resource-requiring operation (§3.3).
	mov  %r13, %rdi
	mov  %r14, %rsi
	call has_star
	test %rax, %rax
	jnz  .Lstp_malformed
	# §1.4 canonicalize the store key (peer-relative → /{localPeerID}/…).
	mov  %r13, %rsi
	mov  %r14, %rcx
	call canon_path                  # rax=canon ptr, rdx=canon len
	mov  %rax, %r13
	mov  %rdx, %r14
	# entity = params.data.entity
	mov  %r12, %rdi
	lea  k_params(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lstp_400
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lstp_400
	mov  %rax, %r15                  # params.data map
	mov  %rax, %rdi
	lea  k_entity(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lstp_400
	mov  %rax, %rbx                  # entity blob start (into b_req)
	# CAS pre-check
	mov  %r15, %rdi
	mov  %r13, %rsi
	mov  %r14, %rdx
	call cas_check
	test %rax, %rax
	jnz  .Lstp_409
	# §6.3 put ADMISSION (0.8.2.11), AFTER the §3.9 CAS gate so a stale precondition
	# stays a 409 whatever was submitted. See admit_put below.
	mov  %rbx, %rdi
	call admit_put
	test %rax, %rax
	jz   .Lstp_admitted
	cmp  $2, %rax
	je   .Lstp_unsupfmt
	cmp  $3, %rax
	je   .Lstp_hashmm
	cmp  $4, %rax
	je   .Lstp_toobig
	jmp  .Lstp_invreq
.Lstp_admitted:
	# blob len = skip_value(entity) - entity
	mov  %rbx, %rdi
	call skip_value                  # rax = entity end
	sub  %rbx, %rax                  # rax = blob len
	mov  %r13, %rdi
	mov  %r14, %rsi
	mov  %rbx, %rdx
	mov  %rax, %rcx
	call store_put
	# put-result content_hash = the stored entity's own content_hash field (§1.8 recompute-equal)
	mov  %rbx, %rdi
	lea  k_chash(%rip), %rsi
	mov  $12, %rdx
	call map_find
	test %rax, %rax
	jz   .Lstp_400
	mov  %rax, %rdi
	call get_text                    # rax = chash ptr (33B)
	mov  %rax, %rdi
	call send_put_ok
	jmp  .Lstp_done
.Lstp_409:
	mov  $409, %rdi
	lea  ec_hash_mismatch(%rip), %rsi
	call send_error
	jmp  .Lstp_done
.Lstp_invreq:
	mov  $400, %rdi
	lea  ec_invalid_request(%rip), %rsi
	call send_error
	jmp  .Lstp_done
.Lstp_unsupfmt:
	mov  $400, %rdi
	lea  ec_unsupported_chf(%rip), %rsi
	call send_error
	jmp  .Lstp_done
.Lstp_hashmm:
	mov  $400, %rdi
	lea  ec_hash_mismatch(%rip), %rsi
	call send_error
	jmp  .Lstp_done
.Lstp_toobig:
	# The submission is well-formed; this peer cannot canonicalize a value that
	# large. A capacity refusal, correlated (unlike the §4.10(a) frame-cap 413,
	# where the request_id is unavailable by construction).
	mov  $413, %rdi
	lea  ec_payload_too_large(%rip), %rsi
	call send_error
	jmp  .Lstp_done
.Lstp_invalid:
	mov  $400, %rdi
	lea  ec_invalid_path(%rip), %rsi
	call send_error
	jmp  .Lstp_done
.Lstp_pathreq:
	mov  $400, %rdi
	lea  ec_path_required(%rip), %rsi
	call send_error
	jmp  .Lstp_done
.Lstp_ambig:
	mov  $400, %rdi
	lea  ec_ambiguous_res(%rip), %rsi
	call send_error
	jmp  .Lstp_done
.Lstp_malformed:
	mov  $400, %rdi
	lea  ec_malformed_res(%rip), %rsi
	call send_error
	jmp  .Lstp_done
.Lstp_400:
	mov  $400, %rdi
	lea  ec_unexpected_params(%rip), %rsi
	call send_error
.Lstp_done:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# send_put_ok(rdi = 33-byte content_hash ptr) — 200 EXECUTE_RESPONSE whose result is a
# freshly-built system/tree/put-result{content_hash} entity. Mirrors send_error's envelope.
	.type send_put_ok, @function
send_put_ok:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                         # 5
	mov  %rdi, %r12                  # chash ptr (33B)
	# ---- put-result inner data {content_hash:<33B>} ----
	lea  b_prd_data(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  k_chash(%rip), %rdi
	call w_cstr
	mov  %r12, %rsi
	mov  $33, %rdx
	call w_bstr
	lea  b_prd_data(%rip), %rax
	mov  %r15, %r13
	sub  %rax, %r13                  # r13 = prd data len
	lea  t_put_result(%rip), %rdi
	mov  $22, %rsi
	lea  b_prd_data(%rip), %rdx
	mov  %r13, %rcx
	lea  prd_ch(%rip), %r8
	call ec_content_hash
	# ---- response data {result:<put-result entity>, status:200, request_id} ----
	lea  b_put_resp(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_result(%rip), %rdi
	call w_cstr
	lea  t_put_result(%rip), %rdi
	lea  b_prd_data(%rip), %rsi
	mov  %r13, %rdx
	lea  prd_ch(%rip), %rcx
	call w_entity
	lea  k_status(%rip), %rdi
	call w_cstr
	mov  $200, %rsi
	call w_uint
	lea  k_rid(%rip), %rdi
	call w_cstr
	mov  g_rid_ptr(%rip), %rsi
	mov  g_rid_len(%rip), %rdx
	call w_txt
	lea  b_put_resp(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14                  # r14 = resp data len
	lea  t_resp(%rip), %rdi
	mov  $32, %rsi
	lea  b_put_resp(%rip), %rdx
	mov  %r14, %rcx
	lea  put_resp_ch(%rip), %r8
	call ec_content_hash
	# ---- envelope {root:<resp entity>} ----
	lea  b_put_env(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  k_root(%rip), %rdi
	call w_cstr
	lea  t_resp(%rip), %rdi
	lea  b_put_resp(%rip), %rsi
	mov  %r14, %rdx
	lea  put_resp_ch(%rip), %rcx
	call w_entity
	# ---- frame + send ----
	lea  b_put_env(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14
	mov  %r14d, %eax
	bswap %eax
	mov  %eax, b_hdr(%rip)
	mov  g_connfd(%rip), %rdi
	lea  b_hdr(%rip), %rsi
	mov  $4, %rdx
	call write_all
	mov  g_connfd(%rip), %rdi
	lea  b_put_env(%rip), %rsi
	mov  %r14, %rdx
	call write_all
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# system/handler register / unregister (writes handler entities to the per-fork store).
# =====================================================================

# find_raw(rdi=map, rsi=key cstr, rdx=key len) -> rax = value ptr|0, rdx = value byte-length.
# Returns the verbatim CBOR span of a map value (head + body), for embedding via w_raw.
	.type find_raw, @function
find_raw:
	push %r12
	call map_find
	test %rax, %rax
	jz   .Lfr_none
	mov  %rax, %r12
	mov  %rax, %rdi
	call skip_value                  # rax = end
	sub  %r12, %rax
	mov  %rax, %rdx
	mov  %r12, %rax
	pop  %r12
	ret
.Lfr_none:
	xor  %eax, %eax
	xor  %edx, %edx
	pop  %r12
	ret

# mk_entity(rdi=type cstr, rsi=type len, rdx=data ptr, rcx=data len, r8=chash out buf) ->
# rax = entity byte-length. Hashes the data, writes the {data,type,content_hash} entity into
# the shared b_ent_scratch (reg_store copies it out immediately after).
	.type mk_entity, @function
mk_entity:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r12                  # type cstr
	mov  %rsi, %r13                  # type len
	mov  %rdx, %rbx                  # data ptr
	mov  %rcx, %r14                  # data len
	mov  %r8, g_chbuf(%rip)
	mov  %r12, %rdi
	mov  %r13, %rsi
	mov  %rbx, %rdx
	mov  %r14, %rcx
	mov  g_chbuf(%rip), %r8
	call ec_content_hash
	lea  b_ent_scratch(%rip), %r15
	mov  %r12, %rdi
	mov  %rbx, %rsi
	mov  %r14, %rdx
	mov  g_chbuf(%rip), %rcx
	call w_entity
	lea  b_ent_scratch(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx                  # entlen
	mov  %rdx, %rax
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# reg_store(rdi=path ptr, rsi=path len, rdx=blob ptr, rcx=blob len) — canonicalize the path
# (§1.4) and store the entity blob under it.
	.globl reg_store
	.type reg_store, @function
reg_store:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdx, %r14                  # blob ptr
	mov  %rcx, %r15                  # blob len
	mov  %rsi, %rcx
	mov  %rdi, %rsi
	call canon_path                  # rax=canon ptr, rdx=canon len
	mov  %rax, %rdi
	mov  %rdx, %rsi
	mov  %r14, %rdx
	mov  %r15, %rcx
	call store_put
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# pcat(rdi=prefix ptr, rsi=prefix len, rdx=seg ptr, rcx=seg len) -> rax=b_hpath ptr, rdx=len.
	.type pcat, @function
pcat:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %rbx                  # prefix ptr
	mov  %rsi, %r12                  # prefix len
	mov  %rdx, %r13                  # seg ptr
	mov  %rcx, %r14                  # seg len
	lea  b_hpath(%rip), %rdi
	mov  %rbx, %rsi
	mov  %r12, %rdx
	call mcpy                        # rax = dst + preflen
	mov  %rax, %rdi
	mov  %r13, %rsi
	mov  %r14, %rdx
	call mcpy
	lea  b_hpath(%rip), %rax
	mov  %r12, %rdx
	add  %r14, %rdx
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# hexenc(rdi=src 33-byte ptr, rsi=dst ptr) — write 66 lowercase hex chars.
	.type hexenc, @function
hexenc:
	push %rbx
	xor  %rcx, %rcx
.Lhx:
	cmp  $33, %rcx
	jae  .Lhx_done
	movzbl (%rdi,%rcx), %eax
	mov  %eax, %ebx
	shr  $4, %ebx
	lea  hexchars(%rip), %rdx
	movzbl (%rdx,%rbx), %ebx
	mov  %bl, (%rsi)
	inc  %rsi
	movzbl (%rdi,%rcx), %eax
	and  $0xf, %eax
	lea  hexchars(%rip), %rdx
	movzbl (%rdx,%rax), %eax
	mov  %al, (%rsi)
	inc  %rsi
	inc  %rcx
	jmp  .Lhx
.Lhx_done:
	pop  %rbx
	ret

# serve_register(rdi = exec data map) — §5.2-gated system/handler register. Writes 4 entities
# to the store (interface, handler, capability token, signature) and returns 200
# system/handler/register-result {grant, pattern}.
	.type serve_register, @function
serve_register:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r12                  # exec
	mov  %r12, %rdi
	call chain_depth_check
	test %rax, %rax
	jnz  .Lsr_done
	mov  %r12, %rdi
	call verify_get_auth
	test %rax, %rax
	jnz  .Lsr_done
	mov  %r12, %rdi
	call verify_get_cap
	test %rax, %rax
	jnz  .Lsr_done
	mov  %r12, %rdi
	call verify_get_scope
	test %rax, %rax
	jnz  .Lsr_done
	# params.data → r13
	mov  %r12, %rdi
	lea  k_params(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsr_400
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsr_400
	mov  %rax, %r13                  # params.data
	# manifest → r14
	mov  %r13, %rdi
	lea  k_manifest(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsr_400
	mov  %rax, %r14                  # manifest map
	# pattern content → g_hpat
	mov  %r14, %rdi
	lea  k_pattern(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsr_400
	mov  %rax, %rdi
	call get_text
	mov  %rax, g_hpat_ptr(%rip)
	mov  %rdx, g_hpat_len(%rip)
	# ── §6.2 reserved-pattern guard ─────────────────────────────────────
	# user-installed handlers MUST NOT register at system/* paths. Runs
	# right after the pattern is extracted but BEFORE any of the five
	# normative writes below (interface/handler/token/signature/response).
	# Reserved iff pattern == "system" (len 6, exact) or pattern starts
	# with "system/" (len >= 7, prefix).
	mov  g_hpat_len(%rip), %rax
	cmp  $7, %rax
	jl   .Lsr_pat_chk6
	mov  g_hpat_ptr(%rip), %rdi
	lea  p_sys_slash(%rip), %rsi
	mov  $7, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lsr_reserved
	jmp  .Lsr_pat_ok
.Lsr_pat_chk6:
	cmp  $6, %rax
	jne  .Lsr_pat_ok
	mov  g_hpat_ptr(%rip), %rdi
	lea  p_sys_bare(%rip), %rsi
	mov  $6, %rcx
	call memeq
	test %rax, %rax
	jz   .Lsr_pat_ok
.Lsr_reserved:
	mov  $403, %rdi
	lea  ec_forbidden_pattern(%rip), %rsi
	call send_error
	jmp  .Lsr_done
.Lsr_pat_ok:
	# interface store path = "system/handler/" + pattern → save into b_ipath
	lea  p_hnd_slash(%rip), %rdi
	mov  $15, %rsi
	mov  g_hpat_ptr(%rip), %rdx
	mov  g_hpat_len(%rip), %rcx
	call pcat                        # rax=b_hpath, rdx=len
	mov  %rdx, g_ipath_len(%rip)
	lea  b_ipath(%rip), %rdi
	mov  %rax, %rsi
	mov  %rdx, %rdx
	call mcpy

	# ===== 1. interface entity {name, pattern, operations} =====
	lea  b_iface_data(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_name(%rip), %rdi
	call w_cstr
	mov  %r14, %rdi
	lea  k_name(%rip), %rsi
	mov  $4, %rdx
	call find_raw
	mov  %rax, %rsi
	call w_raw
	lea  k_pattern(%rip), %rdi
	call w_cstr
	mov  %r14, %rdi
	lea  k_pattern(%rip), %rsi
	mov  $7, %rdx
	call find_raw
	mov  %rax, %rsi
	call w_raw
	lea  ka_operations(%rip), %rdi
	call w_cstr
	mov  %r14, %rdi
	lea  ka_operations(%rip), %rsi
	mov  $10, %rdx
	call find_raw
	mov  %rax, %rsi
	call w_raw
	lea  b_iface_data(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx
	mov  %rcx, g_tmplen(%rip)
	lea  t_iface(%rip), %rdi
	mov  $24, %rsi
	lea  b_iface_data(%rip), %rdx
	mov  g_tmplen(%rip), %rcx
	lea  iface_ch(%rip), %r8
	call mk_entity                   # rax = entlen; blob in b_ent_scratch
	# store at b_ipath
	mov  %rax, %rcx                  # blob len
	lea  b_ipath(%rip), %rdi
	mov  g_ipath_len(%rip), %rsi
	lea  b_ent_scratch(%rip), %rdx
	call reg_store

	# ===== 2. handler entity {interface, internal_scope, expression_path} =====
	lea  b_hdlr_data(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_interface(%rip), %rdi
	call w_cstr
	lea  b_ipath(%rip), %rsi
	mov  g_ipath_len(%rip), %rdx
	call w_txt
	lea  k_internal_scope(%rip), %rdi
	call w_cstr
	mov  %r14, %rdi
	lea  k_internal_scope(%rip), %rsi
	mov  $14, %rdx
	call find_raw
	mov  %rax, %rsi
	call w_raw
	lea  k_expr_path(%rip), %rdi
	call w_cstr
	mov  %r14, %rdi
	lea  k_expr_path(%rip), %rsi
	mov  $15, %rdx
	call find_raw
	mov  %rax, %rsi
	call w_raw
	lea  b_hdlr_data(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx
	mov  %rcx, g_tmplen(%rip)
	lea  t_handler(%rip), %rdi
	mov  $14, %rsi
	lea  b_hdlr_data(%rip), %rdx
	mov  g_tmplen(%rip), %rcx
	lea  hdlr_ch(%rip), %r8
	call mk_entity
	mov  %rax, %rcx
	mov  g_hpat_ptr(%rip), %rdi
	mov  g_hpat_len(%rip), %rsi
	lea  b_ent_scratch(%rip), %rdx
	call reg_store

	# ===== 3. capability token {grants, grantee, granter, created_at} =====
	call now_ms
	mov  %rax, g_created(%rip)
	lea  b_htok_data(%rip), %r15
	mov  $4, %sil
	call w_map
	lea  ka_grants(%rip), %rdi
	call w_cstr
	mov  %r13, %rdi
	lea  k_req_scope(%rip), %rsi
	mov  $15, %rdx
	call find_raw
	mov  %rax, %rsi
	call w_raw
	lea  ka_grantee(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_granter(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_created(%rip), %rdi
	call w_cstr
	mov  g_created(%rip), %rsi
	call w_uint
	lea  b_htok_data(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx
	mov  %rcx, g_htoklen(%rip)
	lea  ta_token(%rip), %rdi
	mov  $23, %rsi
	lea  b_htok_data(%rip), %rdx
	mov  g_htoklen(%rip), %rcx
	lea  htok_ch(%rip), %r8
	call mk_entity
	# token store path = "system/capability/grants/" + pattern
	mov  %rax, %r15                  # entlen
	lea  p_cap_grants(%rip), %rdi
	mov  $25, %rsi
	mov  g_hpat_ptr(%rip), %rdx
	mov  g_hpat_len(%rip), %rcx
	call pcat                        # rax=b_hpath, rdx=len
	mov  %rax, %rdi
	mov  %rdx, %rsi
	lea  b_ent_scratch(%rip), %rdx
	mov  %r15, %rcx
	call reg_store

	# ===== 4. signature {signer, target, algorithm, signature} over the token hash =====
	lea  g_seed(%rip), %rdi
	lea  htok_ch(%rip), %rsi
	mov  $33, %rdx
	lea  htok_sig(%rip), %rcx
	call ec_ed25519_sign
	lea  b_hsig_data(%rip), %r15
	mov  $4, %sil
	call w_map
	lea  ka_signer(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_target(%rip), %rdi
	call w_cstr
	lea  htok_ch(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_algo(%rip), %rdi
	call w_cstr
	lea  v_ed25519(%rip), %rdi
	call w_cstr
	lea  ka_sig(%rip), %rdi
	call w_cstr
	lea  htok_sig(%rip), %rsi
	mov  $64, %rdx
	call w_bstr
	lea  b_hsig_data(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx
	mov  %rcx, g_tmplen(%rip)
	lea  ta_sig(%rip), %rdi
	mov  $16, %rsi
	lea  b_hsig_data(%rip), %rdx
	mov  g_tmplen(%rip), %rcx
	lea  hsig_ch(%rip), %r8
	call mk_entity
	# sig store path = "system/signature/" + hex(htok_ch)
	mov  %rax, %r15                  # entlen
	lea  htok_ch(%rip), %rdi
	lea  b_hex(%rip), %rsi
	call hexenc
	lea  p_sig_slash(%rip), %rdi
	mov  $17, %rsi
	lea  b_hex(%rip), %rdx
	mov  $66, %rcx
	call pcat
	mov  %rax, %rdi
	mov  %rdx, %rsi
	lea  b_ent_scratch(%rip), %rdx
	mov  %r15, %rcx
	call reg_store

	# ===== register-result {grant:<token data>, pattern} =====
	lea  b_regres_data(%rip), %r15
	mov  $2, %sil
	call w_map
	lea  k_grant(%rip), %rdi
	call w_cstr
	lea  b_htok_data(%rip), %rsi
	mov  g_htoklen(%rip), %rdx
	call w_raw
	lea  k_pattern(%rip), %rdi
	call w_cstr
	mov  g_hpat_ptr(%rip), %rsi
	mov  g_hpat_len(%rip), %rdx
	call w_txt
	lea  b_regres_data(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx
	mov  %rcx, g_tmplen(%rip)
	lea  t_reg_result(%rip), %rdi
	mov  $30, %rsi
	lea  b_regres_data(%rip), %rdx
	mov  g_tmplen(%rip), %rcx
	lea  regres_ch(%rip), %r8
	call mk_entity                   # entity → b_ent_scratch
	# wrap as the response result via send_get_ok
	mov  %rax, %rsi                  # entlen
	lea  b_ent_scratch(%rip), %rdi
	call send_get_ok
	jmp  .Lsr_done
.Lsr_400:
	mov  $400, %rdi
	lea  ec_unexpected_params(%rip), %rsi
	call send_error
.Lsr_done:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# serve_unregister(rdi = exec data map) — remove the handler entities for the pattern named by
# resource.targets[0] (= system/handler/<pattern>). Deletes interface, handler, token and the
# invariant-path signature, then returns 200 with a null result entity.
	.type serve_unregister, @function
serve_unregister:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r12                  # exec
	mov  %r12, %rdi
	call verify_get_auth
	test %rax, %rax
	jnz  .Lsu_done
	mov  %r12, %rdi
	call verify_get_cap
	test %rax, %rax
	jnz  .Lsu_done
	mov  %r12, %rdi
	call verify_get_scope
	test %rax, %rax
	jnz  .Lsu_done
	# target = resource.targets[0]  (= system/handler/<pattern>)
	mov  %r12, %rdi
	lea  k_resource(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsu_ok
	mov  %rax, %rdi
	lea  k_targets(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsu_ok
	mov  %rax, %rdi
	call read_head
	test %rdx, %rdx
	jz   .Lsu_ok
	mov  %rax, %rdi
	call get_text                    # rax=target ptr, rdx=target len (= interface path)
	mov  %rax, %r13                  # target ptr
	mov  %rdx, %r14                  # target len
	# pattern = target after the "system/handler/" (15-byte) prefix
	lea  15(%r13), %r15              # pattern ptr
	mov  %r14, %rbx
	sub  $15, %rbx                   # pattern len
	# token path = "system/capability/grants/" + pattern → look it up for its content_hash
	lea  p_cap_grants(%rip), %rdi
	mov  $25, %rsi
	mov  %r15, %rdx
	mov  %rbx, %rcx
	call pcat                        # rax=b_hpath, rdx=len
	mov  %rax, %rsi
	mov  %rdx, %rcx
	call canon_path                  # rax=canon, rdx=len
	mov  %rax, %rsi
	mov  %rdx, %rcx
	call store_get                   # rax=token blob|0
	test %rax, %rax
	jz   .Lsu_delrest
	# recompute sig path from the token's content_hash field → delete it
	mov  %rax, %rdi
	lea  k_chash(%rip), %rsi
	mov  $12, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsu_delrest
	mov  %rax, %rdi
	call get_text                    # rax = 33-byte token hash ptr
	mov  %rax, %rdi
	lea  b_hex(%rip), %rsi
	call hexenc
	lea  p_sig_slash(%rip), %rdi
	mov  $17, %rsi
	lea  b_hex(%rip), %rdx
	mov  $66, %rcx
	call pcat
	mov  %rax, %rdi
	mov  %rdx, %rsi
	call store_delete
.Lsu_delrest:
	# delete interface (= target), handler (= pattern), token (= grants path)
	mov  %r13, %rdi
	mov  %r14, %rsi
	call store_delete
	mov  %r15, %rdi
	mov  %rbx, %rsi
	call store_delete
	lea  p_cap_grants(%rip), %rdi
	mov  $25, %rsi
	mov  %r15, %rdx
	mov  %rbx, %rcx
	call pcat
	mov  %rax, %rdi
	mov  %rdx, %rsi
	call store_delete
.Lsu_ok:
	# 200 with a null result entity {data:null, type:"", content_hash:<33 zero>}
	lea  b_regres_env(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_data(%rip), %rdi
	call w_cstr
	movb $0xf6, (%r15)               # null
	inc  %r15
	lea  k_type(%rip), %rdi
	call w_cstr
	movb $0x60, (%r15)               # empty text ""
	inc  %r15
	lea  k_chash(%rip), %rdi
	call w_cstr
	lea  b_zero33(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  b_regres_env(%rip), %rax
	mov  %r15, %rsi
	sub  %rax, %rsi
	lea  b_regres_env(%rip), %rdi
	call send_get_ok
.Lsu_done:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# serve_configure(rdi = exec data map) — §system/capability configure. Writes a peer
# policy-entry; accepts both canonical-hex and Base58 peer_pattern forms (§3.6). The 200
# result echoes the params policy-entry entity verbatim.
	.type serve_configure, @function
serve_configure:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r12                  # exec
	mov  %r12, %rdi
	call verify_get_auth
	test %rax, %rax
	jnz  .Lsc_done
	mov  %r12, %rdi
	call verify_get_cap
	test %rax, %rax
	jnz  .Lsc_done
	# NB: no verify_get_scope — a configure request carries no resource.targets (the peer
	# policy names its scope via params.data.grants), so the target-based scope gate does not
	# apply; auth + capability presence is the gate.
	# params entity (raw span) → r13 ptr, r14 len (echoed + stored).
	mov  %r12, %rdi
	lea  k_params(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsc_400
	mov  %rax, %r13                  # params entity start
	mov  %rax, %rdi
	call skip_value
	sub  %r13, %rax
	mov  %rax, %r14                  # params entity len
	# peer_pattern = params.data.peer_pattern
	mov  %r13, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsc_400
	mov  %rax, %rdi
	lea  k_peer_pattern(%rip), %rsi
	mov  $12, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsc_store                  # no peer_pattern → nothing to validate/index
	mov  %rax, %rdi
	call get_text                    # rax=pat ptr, rdx=pat len
	mov  %rax, %r15                  # pattern ptr
	mov  %rdx, %rbx                  # pattern len
	# §V7 §4 reject a partial-prefix wildcard peer_pattern (any '*') → 400 invalid_params.
	xor  %rcx, %rcx
.Lsc_wc:
	cmp  %rbx, %rcx
	jae  .Lsc_wc_ok
	cmpb $0x2a, (%r15,%rcx)          # '*'
	je   .Lsc_invalid
	inc  %rcx
	jmp  .Lsc_wc
.Lsc_wc_ok:
	# store the policy-entry at system/capability/policy/<peer_pattern>
	lea  p_cap_policy(%rip), %rdi
	mov  $25, %rsi
	mov  %r15, %rdx
	mov  %rbx, %rcx
	call pcat                        # rax=b_hpath, rdx=len
	mov  %rax, %rdi
	mov  %rdx, %rsi
	mov  %r13, %rdx
	mov  %r14, %rcx
	call reg_store
.Lsc_store:
	# echo the params policy-entry entity verbatim as the 200 result
	mov  %r13, %rdi
	mov  %r14, %rsi
	call send_get_ok
	jmp  .Lsc_done
.Lsc_invalid:
	mov  $400, %rdi
	lea  ec_invalid_params(%rip), %rsi
	call send_error
	jmp  .Lsc_done
.Lsc_400:
	mov  $400, %rdi
	lea  ec_unexpected_params(%rip), %rsi
	call send_error
.Lsc_done:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# serve_delegate(rdi = exec) — §6.9a delegate. v1 is same-peer-only; a request with a parent
# field is unsupported (501, construct the attenuated child client-side); one lacking the
# required parent field is malformed (400 invalid_params).
	.type serve_delegate, @function
serve_delegate:
	push %rbx
	push %r12
	push %r13                        # 3
	mov  %rdi, %r12
	mov  %r12, %rdi
	lea  k_params(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsdl2_501
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsdl2_501
	mov  %rax, %rdi
	lea  ka_parent(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsdl2_noparent
.Lsdl2_501:
	mov  $501, %rdi
	lea  ec_unsupported_op(%rip), %rsi
	call send_error
	jmp  .Lsdl2_done
.Lsdl2_noparent:
	mov  $400, %rdi
	lea  ec_invalid_params(%rip), %rsi
	call send_error
.Lsdl2_done:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# serve_revoke(rdi = exec) — §6.9a revoke. Writes a system/capability/revocation marker at
# system/capability/revocations/<hex(token)> and returns 200 with the revocation entity. A
# zero token is rejected (400 invalid_params).
	.type serve_revoke, @function
serve_revoke:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r12                  # exec
	mov  %r12, %rdi
	call verify_get_auth
	test %rax, %rax
	jnz  .Lrv_done
	mov  %r12, %rdi
	call verify_get_cap
	test %rax, %rax
	jnz  .Lrv_done
	mov  %r12, %rdi
	lea  k_params(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrv_400
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrv_400
	mov  %rax, %r13                  # params.data
	# token (33B) → r14
	mov  %r13, %rdi
	lea  ka_token(%rip), %rsi
	mov  $5, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrv_400
	mov  %rax, %rdi
	call get_text                    # rax=token ptr, rdx=len
	cmp  $33, %rdx
	jne  .Lrv_400
	mov  %rax, %r14                  # token ptr
	# reject an all-zero token
	xor  %rcx, %rcx
	xor  %r8, %r8
.Lrv_zscan:
	cmp  $33, %rcx
	jae  .Lrv_zdone
	movzbl (%r14,%rcx), %eax
	or   %eax, %r8d
	inc  %rcx
	jmp  .Lrv_zscan
.Lrv_zdone:
	test %r8, %r8
	jz   .Lrv_invalid                # all-zero token
	call now_ms
	mov  %rax, g_created(%rip)
	# reason (verbatim) if present
	mov  %r13, %rdi
	lea  k_reason(%rip), %rsi
	mov  $6, %rdx
	call find_raw
	mov  %rax, %rbx                  # reason value ptr (0 if absent)
	mov  %rdx, g_tmplen(%rip)        # reason len
	# ---- revocation data ----
	lea  b_revoke_data(%rip), %r15
	test %rbx, %rbx
	jz   .Lrv_map2
	mov  $3, %sil
	call w_map
	jmp  .Lrv_tok
.Lrv_map2:
	mov  $2, %sil
	call w_map
.Lrv_tok:
	lea  ka_token(%rip), %rdi
	call w_cstr
	mov  %r14, %rsi
	mov  $33, %rdx
	call w_bstr
	test %rbx, %rbx
	jz   .Lrv_revat
	lea  k_reason(%rip), %rdi
	call w_cstr
	mov  %rbx, %rsi
	mov  g_tmplen(%rip), %rdx
	call w_raw
.Lrv_revat:
	lea  k_revoked_at(%rip), %rdi
	call w_cstr
	mov  g_created(%rip), %rsi
	call w_uint
	lea  b_revoke_data(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx
	mov  %rcx, g_tmplen(%rip)
	lea  t_revocation(%rip), %rdi
	mov  $28, %rsi
	lea  b_revoke_data(%rip), %rdx
	mov  g_tmplen(%rip), %rcx
	lea  revoke_ch(%rip), %r8
	call mk_entity                   # rax=entlen; entity in b_ent_scratch
	mov  %rax, %r15                  # entlen
	# store at system/capability/revocations/<hex(token)>
	mov  %r14, %rdi
	lea  b_hex(%rip), %rsi
	call hexenc
	lea  p_cap_revoke(%rip), %rdi
	mov  $30, %rsi
	lea  b_hex(%rip), %rdx
	mov  $66, %rcx
	call pcat
	mov  %rax, %rdi
	mov  %rdx, %rsi
	lea  b_ent_scratch(%rip), %rdx
	mov  %r15, %rcx
	call reg_store
	# 200 result = the revocation entity
	lea  b_ent_scratch(%rip), %rdi
	mov  %r15, %rsi
	call send_get_ok
	jmp  .Lrv_done
.Lrv_invalid:
	mov  $400, %rdi
	lea  ec_invalid_params(%rip), %rsi
	call send_error
	jmp  .Lrv_done
.Lrv_400:
	mov  $400, %rdi
	lea  ec_unexpected_params(%rip), %rsi
	call send_error
.Lrv_done:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# is_revoked(rdi = 33-byte token hash) -> rax = 1 if a revocation marker exists in the store.
	.type is_revoked, @function
is_revoked:
	push %rbx
	push %r12
	push %r13                        # 3
	mov  %rdi, %r13
	lea  b_hex(%rip), %rsi
	call hexenc
	lea  p_cap_revoke(%rip), %rdi
	mov  $30, %rsi
	lea  b_hex(%rip), %rdx
	mov  $66, %rcx
	call pcat                        # rax=b_hpath, rdx=len
	mov  %rax, %rsi
	mov  %rdx, %rcx
	call canon_path                  # rax=canon, rdx=len
	mov  %rax, %rsi
	mov  %rdx, %rcx
	call store_get                   # rax=blob|0
	test %rax, %rax
	setnz %al
	movzbl %al, %eax
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# seed_one(rdi=pattern ptr, rsi=pattern len, rdx=interface ptr, rcx=interface len) — publish a
# §6.2 native dispatch entity  {interface:<interface>}  (type system/handler, no expression_path
# ⇒ dispatch_type native) at the bare pattern path.
	.type seed_one, @function
seed_one:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r12                  # pattern ptr
	mov  %rsi, %r13                  # pattern len
	mov  %rdx, %rbx                  # interface ptr
	mov  %rcx, %r14                  # interface len
	lea  b_hdlr_data(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  k_interface(%rip), %rdi
	call w_cstr
	mov  %rbx, %rsi
	mov  %r14, %rdx
	call w_txt
	lea  b_hdlr_data(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx
	mov  %rcx, g_tmplen(%rip)
	lea  t_handler(%rip), %rdi
	mov  $14, %rsi
	lea  b_hdlr_data(%rip), %rdx
	mov  g_tmplen(%rip), %rcx
	lea  hdlr_ch(%rip), %r8
	call mk_entity                   # rax = entlen
	mov  %rax, %rcx
	mov  %r12, %rdi
	mov  %r13, %rsi
	lea  b_ent_scratch(%rip), %rdx
	call reg_store
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# seed_dispatch_entities — publish the built-in native dispatch entities (§6.2 N2/N5) into the
# per-fork store so a get at system/{tree,protocol/connect,capability} resolves a system/handler
# entity with an `interface` ref. Called once per connection (per fork).
	.globl seed_dispatch_entities
	.type seed_dispatch_entities, @function
seed_dispatch_entities:
	push %r12                        # 1 (odd) → align
	lea  va_systree(%rip), %rdi
	mov  $11, %rsi
	lea  s_iface_tree(%rip), %rdx
	mov  $26, %rcx
	call seed_one
	lea  s_pat_connect(%rip), %rdi
	mov  $23, %rsi
	lea  s_iface_connect(%rip), %rdx
	mov  $38, %rcx
	call seed_one
	lea  va_syscap(%rip), %rdi
	mov  $17, %rsi
	lea  s_iface_cap(%rip), %rdx
	mov  $32, %rcx
	call seed_one
	# §7a validate scaffold — publishing system/handler/system/validate/dispatch-outbound is
	# the oracle's --validate gate for BOTH validate_echo_dispatch and t1_2_concurrent_reentry.
	lea  s_name_echo(%rip), %rdi
	lea  s_pat_echo(%rip), %rsi
	lea  va_echo(%rip), %rdx
	lea  s_iface_echo(%rip), %rcx
	call seed_vh
	lea  s_name_dout(%rip), %rdi
	lea  s_pat_dout(%rip), %rsi
	lea  va_dispatch(%rip), %rdx
	lea  s_iface_dout(%rip), %rcx
	call seed_vh
	# R14 / §6.8 — bind each validate handler's OWN grant (mint_own_grant): EMPTY for echo,
	# which never dispatches onward; NARROW for dispatch-outbound. Here, per connection, and so
	# AFTER host.s derived the identity the grant is granted by and signed with (recipe C32).
	lea  s_pat_echo(%rip), %rdi
	xor  %esi, %esi
	call mint_own_grant
	lea  s_pat_dout(%rip), %rdi
	mov  $1, %esi
	call mint_own_grant
	pop  %r12
	ret

# seed_vh(rdi=name cstr, rsi=pattern cstr, rdx=op cstr, rcx=interface cstr) — publish a
# validate handler: interface {name,pattern,operations:{op:{input_type,output_type}}} at the
# interface path + a native dispatch entity at the pattern path. Lengths via strlen.
	.type seed_vh, @function
seed_vh:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r12                  # name
	mov  %rsi, %r13                  # pattern
	mov  %rdx, %rbx                  # op
	mov  %rcx, %r14                  # interface
	lea  b_iface_data(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_name(%rip), %rdi
	call w_cstr
	mov  %r12, %rdi
	call w_cstr
	lea  k_pattern(%rip), %rdi
	call w_cstr
	mov  %r13, %rdi
	call w_cstr
	lea  ka_operations(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_map
	mov  %rbx, %rdi                  # op key
	call w_cstr
	mov  $2, %sil
	call w_map
	lea  k_input_type(%rip), %rdi
	call w_cstr
	lea  v_prim_any(%rip), %rdi
	call w_cstr
	lea  k_output_type(%rip), %rdi
	call w_cstr
	lea  v_prim_any(%rip), %rdi
	call w_cstr
	lea  b_iface_data(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx
	mov  %rcx, g_tmplen(%rip)
	lea  t_iface(%rip), %rdi
	mov  $24, %rsi
	lea  b_iface_data(%rip), %rdx
	mov  g_tmplen(%rip), %rcx
	lea  iface_ch(%rip), %r8
	call mk_entity
	mov  %rax, %r15                  # entlen
	mov  %r14, %rdi
	call strlen                      # rax = interface len
	mov  %rax, %rsi
	mov  %r14, %rdi
	lea  b_ent_scratch(%rip), %rdx
	mov  %r15, %rcx
	call reg_store
	# native dispatch entity at the pattern path
	mov  %r13, %rdi
	call strlen                      # rax = pattern len
	mov  %rax, %r12                  # pattern len
	mov  %r14, %rdi
	call strlen                      # rax = interface len
	mov  %rax, %rcx                  # ifacelen (seed_one arg 4)
	mov  %r13, %rdi
	mov  %r12, %rsi
	mov  %r14, %rdx
	call seed_one
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# gen_erid — build a unique outbound-echo request_id "e<hex>" into b_erid (len → g_erid_len).
	.type gen_erid, @function
gen_erid:
	mov  echo_ctr(%rip), %rax
	lea  b_erid(%rip), %rdi
	movb $0x65, (%rdi)               # 'e'
	mov  %rax, %rcx
	shr  $4, %rcx
	and  $0xf, %rcx
	lea  hexchars(%rip), %rdx
	movzbl (%rdx,%rcx), %ecx
	mov  %cl, 1(%rdi)
	mov  %rax, %rcx
	and  $0xf, %rcx
	lea  hexchars(%rip), %rdx
	movzbl (%rdx,%rcx), %ecx
	mov  %cl, 2(%rdi)
	movq $3, g_erid_len(%rip)
	incq echo_ctr(%rip)
	ret

# fill_incl(rdi=incl entry ptr, rsi=parent map, rdx=key cstr, rcx=key len, r8=type cstr) —
# populate a 40-byte emit_sorted_included entry from a parent[key] sub-entity:
# [0]=chash(key) [8]=type [16]=data ptr [24]=data len [32]=chash.
	.type fill_incl, @function
fill_incl:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r12                  # entry
	mov  %r8, %r14                   # type cstr
	mov  %rsi, %rdi                  # parent
	mov  %rdx, %rsi                  # key
	mov  %rcx, %rdx                  # keylen
	call map_find                    # rax = entity map
	test %rax, %rax
	jz   .Lfi_ret
	mov  %rax, %r13                  # entity
	# content_hash
	mov  %r13, %rdi
	lea  k_chash(%rip), %rsi
	mov  $12, %rdx
	call map_find
	test %rax, %rax
	jz   .Lfi_ret
	mov  %rax, %rdi
	call get_text                    # rax = chash ptr
	mov  %rax, 0(%r12)
	mov  %rax, 32(%r12)
	mov  %r14, 8(%r12)
	# data span
	mov  %r13, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lfi_ret
	mov  %rax, 16(%r12)
	mov  %rax, %rdi
	call skip_value
	mov  16(%r12), %rcx
	sub  %rcx, %rax                  # data len
	mov  %rax, 24(%r12)
.Lfi_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# serve_dispatch_outbound(rdi = exec) — §7a.1 system/validate/dispatch-outbound:dispatch, the
# §6.11 reentrant outbound seam: authorize the inbound EXECUTE, parse params {target, value,
# operation?, reentry_*}, RUN §1.4's PD-2 GATE, then author a full outbound EXECUTE back down
# THIS connection (same-connection reentry, §7a.2a) and record the pending dispatch so its
# response is emitted when the echo reply arrives (handle_dispatch_response).
#
# ⭐ THE GATE RUNS BEFORE ANY OF THE FRAME IS BUILT, and that ordering is the rule, not a
# tidiness preference: §1.4 requires check_permission "BEFORE a locally-originated sub-dispatch
# LEAVES THE PEER".
#
# ⚠ §1.4 on the SCOPE of the rule: "the test is: does this dispatch spend a handler's grant, or
# the peer's own root authority?" This body executes under an inbound EXECUTE and spends
# system/validate/dispatch-outbound's grant, so it is in scope — but "the common case is a body
# executing under an inbound EXECUTE; IT IS NOT THE TEST." This peer has exactly one outbound
# origination site and it is this one; a timer, a subscription delivery or a continuation
# advance added later is in scope too and must route through the same gate.
#
# BEFORE THIS SWEEP the body authorized NOTHING — no auth, no capability, no gate — and on any
# missing field fell off the end answering nothing (§4.9(c)'s silent drop). Both are gone.
	.globl serve_dispatch_outbound
	.type serve_dispatch_outbound, @function
serve_dispatch_outbound:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r12                  # exec
	# ---- the inbound §5.2 ladder (as serve_register): depth, 401 auth, 403 capability ----
	mov  %r12, %rdi
	call chain_depth_check
	test %rax, %rax
	jnz  .Lsdo_ret
	mov  %r12, %rdi
	call verify_get_auth
	test %rax, %rax
	jnz  .Lsdo_ret
	mov  %r12, %rdi
	call verify_get_cap
	test %rax, %rax
	jnz  .Lsdo_ret
	# ---- params.data ----
	mov  %r12, %rdi
	lea  k_params(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsdo_400
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsdo_400
	mov  %rax, %r13                  # pd
	# target (text). Absent → 400 invalid_params (recipe C13: no code is ruled for it; this peer
	# used to answer NOTHING, which §4.9(c) forbids). Bounded: it is copied into fixed scratch.
	mov  %r13, %rdi
	lea  k_target(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsdo_400
	mov  %rax, %rdi
	call read_head                   # rax = bytes, rcx = major, rdx = len
	cmp  $3, %rcx
	jne  .Lsdo_400
	cmp  $512, %rdx
	ja   .Lsdo_400
	mov  %rax, g_dtarget_ptr(%rip)
	mov  %rdx, g_dtarget_len(%rip)
	# value — its full encoded span becomes the outbound params entity's DATA. R2: `value`
	# missing is its OWN 400 invalid_params, separate from the credential ladder.
	mov  %r13, %rdi
	lea  k_value(%rip), %rsi
	mov  $5, %rdx
	call find_raw                    # rax = value ptr, rdx = span
	test %rax, %rax
	jz   .Lsdo_400
	cmp  $12288, %rdx                # b_eparams / b_edata are fixed scratch
	ja   .Lsdo_400
	mov  %rax, g_dvalue_ptr(%rip)
	mov  %rdx, g_dvalue_len(%rip)
	# the operation to relay. Defaults to `echo`, the scaffold's own downstream op, but an
	# explicit params.operation is honoured, BECAUSE THE GATE MUST AUTHORIZE WHAT ACTUALLY
	# LEAVES (recipe C31): this body used to send `echo` unconditionally, and gating on an
	# operation the wire cannot vary makes Dimension 2's BYPASS row undrivable from a census.
	lea  va_echo(%rip), %rax
	mov  %rax, g_dop_ptr(%rip)
	movq $4, g_dop_len(%rip)
	mov  %r13, %rdi
	lea  k_op(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsdo_op_done
	mov  %rax, %rdi
	call read_head
	cmp  $3, %rcx
	jne  .Lsdo_400
	test %rdx, %rdx
	jz   .Lsdo_400
	cmp  $256, %rdx
	ja   .Lsdo_400
	mov  %rax, g_dop_ptr(%rip)
	mov  %rdx, g_dop_len(%rip)
.Lsdo_op_done:
	# ---- R1: the three in-band authority carriers, PLURAL first, singular as a list of one ----
	movq $0, g_drcap(%rip)
	movq $0, g_dcapch(%rip)
	mov  %r13, %rdi
	lea  k_reentry_capability(%rip), %rsi
	mov  $18, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsdo_cap_done
	mov  %rax, %rbx
	mov  %rax, %rdi
	call ent_ch                      # a credential that does not decode is ABSENT
	test %rax, %rax
	jz   .Lsdo_cap_done
	mov  %rbx, g_drcap(%rip)
	mov  %rax, g_dcapch(%rip)
.Lsdo_cap_done:
	mov  %r13, %rdi
	lea  k_reentry_granters(%rip), %rsi
	mov  $16, %rdx
	lea  k_reentry_granter(%rip), %rcx
	mov  $15, %r8
	lea  g_gr_tab(%rip), %r9
	call ent_list_field
	mov  %rax, g_dngr(%rip)
	mov  %r13, %rdi
	lea  k_reentry_cap_signatures(%rip), %rsi
	mov  $22, %rdx
	lea  k_reentry_cap_signature(%rip), %rcx
	mov  $21, %r8
	lea  g_sig_tab(%rip), %r9
	call ent_list_field
	mov  %rax, g_dnsig(%rip)
	# ---- R2: the credential triple is ALL-OR-NONE ----
	# 3 present → the PRESENTED arm. 0 → the AMBIENT arm. 1 or 2 → 400 invalid_params. A partial
	# credential is MALFORMED, NOT AMBIENT: reading it as ambient would silently downgrade a
	# caller's intent. An EMPTY array counts as absent. Nothing in the pinned 778-check set
	# drives this input; tools/pd2-test.c does (r2_*).
	xor  %ebx, %ebx
	cmpq $0, g_drcap(%rip)
	je   1f
	inc  %rbx
1:	cmpq $0, g_dngr(%rip)
	je   2f
	inc  %rbx
2:	cmpq $0, g_dnsig(%rip)
	je   3f
	inc  %rbx
3:	movq $0, g_dhascred(%rip)
	test %rbx, %rbx
	jz   .Lsdo_arm_done
	cmp  $3, %rbx
	jne  .Lsdo_400
	movq $1, g_dhascred(%rip)
.Lsdo_arm_done:
	# ---- R3: Dimension 1's pattern AND the resource target both derive from the PEER-RELATIVE
	#          target. The validator sends the SCHEMED form; a grant names handlers.
	mov  g_dtarget_ptr(%rip), %rdi
	mov  g_dtarget_len(%rip), %rsi
	lea  b_drel(%rip), %rdx
	call peer_relative_of
	mov  %rax, g_drel_len(%rip)
	lea  b_dres(%rip), %rdi
	lea  p_hnd_slash(%rip), %rsi     # "system/handler/"
	mov  $15, %rdx
	call mcpy
	mov  %rax, %rdi
	lea  b_drel(%rip), %rsi
	mov  g_drel_len(%rip), %rdx
	call mcpy
	lea  b_dres(%rip), %rcx
	sub  %rcx, %rax
	mov  %rax, g_dres_len(%rip)
	# ---- R11: target_peer = extract_peer(uri, local), with the CONNECTION'S REMOTE as the
	#           fallback. On a peer-relative uri there is no peer in it, so the naive derivation
	#           answers the LOCAL peer and Dimension 4 passes VACUOUSLY on the default
	#           {include:[local]} — "the exemption would then never be exercised and a bypass
	#           would read as a compose." The §6.11 seam's actual destination is the peer this
	#           connection greeted us with (record_hello_peer's latch). Derived HERE and passed
	#           in: the gate predicate has no business knowing about connections.
	mov  g_dtarget_ptr(%rip), %rdi
	mov  g_dtarget_len(%rip), %rsi
	lea  b_dtp(%rip), %rdx
	lea  g_dtpl(%rip), %rcx
	call extract_peer_of
	mov  g_dtpl(%rip), %rcx
	cmp  g_peerid_len(%rip), %rcx
	jne  .Lsdo_tp_done
	lea  b_dtp(%rip), %rdi
	lea  g_peerid(%rip), %rsi
	call memeq
	test %rax, %rax
	jz   .Lsdo_tp_done
	mov  g_hello_peer_len(%rip), %rdx
	test %rdx, %rdx
	jz   .Lsdo_tp_done
	lea  b_dtp(%rip), %rdi
	lea  b_hello_peer(%rip), %rsi
	call mcpy
	mov  g_hello_peer_len(%rip), %rax
	mov  %rax, g_dtpl(%rip)
.Lsdo_tp_done:
	# ---- R4 + R5: the EXECUTING handler's OWN grant; ABSENT or NOT OURS → REFUSE ----
	# §6.8 [MUST]: "Row 1's ceiling is the executing handler's OWN GRANT, and it is never absent
	# [MUST]… treats a missing or invalid one as permission_denied, and FORBIDS FALLING BACK TO
	# THE CALLER'S CAPABILITY. A handler with no valid grant does not run."
	# This peer's dispatch layer resolves only the CALLER's capability, so there is no resolved
	# handler grant to carry down and a store read is the sole option (recipe C7(b)).
	lea  s_pat_dout(%rip), %rdi
	mov  $33, %rsi
	lea  b_dgpath(%rip), %rdx
	call grant_path_for
	lea  b_dgpath(%rip), %rsi
	mov  %rax, %rcx
	call store_get                   # rax = grant entity | 0
	test %rax, %rax
	jz   .Lsdo_403
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsdo_403
	mov  %rax, g_dgtd(%rip)
	# ...and NOT SELF-ISSUED → REFUSE. A handler's own grant is one WE minted, so its `granter`
	# is our identity hash; anything else at this path is not our grant (§6.8 "missing OR
	# INVALID"). This is the check that makes recipe C32 OBSERVABLE: without it a grant minted
	# before identity derivation (granted by all zeroes) gates exactly like the real one, and
	# the census cannot tell — measured on wasm-wat 2026-10-25. It checks the granter only, not
	# the grant's signature (recipe C7(a): no peer verifies that, and neither does this one).
	mov  %rax, %rdi
	lea  ka_granter(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsdo_403
	mov  %rax, %rdi
	call read_head
	cmp  $2, %rcx
	jne  .Lsdo_403
	cmp  $33, %rdx
	jne  .Lsdo_403
	mov  %rax, %rdi
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jz   .Lsdo_403
	# ---- R6 + R9: the merged in-band bundle, and the relaxation over it ----
	# COMPUTED FIRST, CONSULTED LAST (inside the gate, at Dimension 4 and nowhere else). Reset
	# here because on the AMBIENT arm the callee never runs and the gate must not be handed a
	# previous request's scope. The bundle is built ONLY on the presented arm.
	movq $0, g_relaxp(%rip)
	movq $0, g_dhaverelax(%rip)
	cmpq $0, g_dhascred(%rip)
	je   .Lsdo_gate
	lea  b_req(%rip), %rdi
	lea  ka_included(%rip), %rsi
	mov  $8, %rdx
	call map_find                    # rax = envelope included | 0
	mov  %rax, %rdi
	mov  g_drcap(%rip), %rsi
	mov  g_dcapch(%rip), %rdx
	mov  g_dngr(%rip), %rcx
	mov  g_dnsig(%rip), %r8
	call merge_bundle
	test %rax, %rax
	jz   .Lsdo_403                   # over-size → REFUSE, never truncate
	mov  %rax, %rdi
	mov  g_dcapch(%rip), %rsi
	lea  b_dtp(%rip), %rdx
	mov  g_dtpl(%rip), %rcx
	call target_minted_relax
	mov  %rax, g_dhaverelax(%rip)
.Lsdo_gate:
	# ---- R10 + R13: the four-dimension gate, BEFORE the sub-dispatch leaves the peer ----
	# R13 — the refusal is an AUTHORIZATION verdict and surfaces as 403 capability_denied, never
	# a transport- or gateway-class code. (This peer has no `no_outbound_seam` code at all: the
	# seam is the inbound connection itself and is live by construction — recipe C30.)
	lea  g_cosd_args(%rip), %rsi
	lea  b_drel(%rip), %rax
	mov  %rax, 0(%rsi)
	mov  g_drel_len(%rip), %rax
	mov  %rax, 8(%rsi)
	mov  g_dop_ptr(%rip), %rax
	mov  %rax, 16(%rsi)
	mov  g_dop_len(%rip), %rax
	mov  %rax, 24(%rsi)
	lea  b_dres(%rip), %rax
	mov  %rax, 32(%rsi)
	mov  g_dres_len(%rip), %rax
	mov  %rax, 40(%rsi)
	lea  b_dtp(%rip), %rax
	mov  %rax, 48(%rsi)
	mov  g_dtpl(%rip), %rax
	mov  %rax, 56(%rsi)
	mov  g_dhaverelax(%rip), %rax
	mov  %rax, 64(%rsi)
	mov  g_relaxp(%rip), %rax
	mov  %rax, 72(%rsi)
	mov  g_dgtd(%rip), %rdi
	call check_outbound_sub_dispatch
	test %rax, %rax
	jz   .Lsdo_403
	# ==== the gate ALLOWED: author and emit the outbound EXECUTE ====
	# ---- echo params entity {data:<value>, type:primitive/any, content_hash} ----
	lea  t_prim_any(%rip), %rdi
	mov  $13, %rsi
	mov  g_dvalue_ptr(%rip), %rdx
	mov  g_dvalue_len(%rip), %rcx
	lea  eparams_ch(%rip), %r8
	call ec_content_hash
	lea  b_eparams(%rip), %r15
	lea  t_prim_any(%rip), %rdi
	mov  g_dvalue_ptr(%rip), %rsi
	mov  g_dvalue_len(%rip), %rdx
	lea  eparams_ch(%rip), %rcx
	call w_entity
	lea  b_eparams(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_eplen(%rip)
	# ---- EXECUTE data {uri, author, params, operation, [capability,] request_id} ----
	# R12 — ON THE AMBIENT ARM THE EXECUTE CARRIES NO `capability` FIELD AT ALL, and AN EMPTY
	# HASH WILL NOT DO: §5.2 makes a present field resolving to nothing an UNRESOLVABLE
	# capability (401 unresolvable_grantee), a different verdict from an absent one. Dropping
	# the pair keeps the canonical key order intact — uri(3) < author(6) < params(6) <
	# operation(9) < capability(10) < request_id(10).
	call gen_erid
	lea  b_edata(%rip), %r15
	mov  $5, %sil
	cmpq $0, g_dhascred(%rip)
	je   4f
	mov  $6, %sil
4:	call w_map
	lea  k_uri(%rip), %rdi
	call w_cstr
	mov  g_dtarget_ptr(%rip), %rsi
	mov  g_dtarget_len(%rip), %rdx
	call w_txt
	lea  k_author(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_params(%rip), %rdi
	call w_cstr
	lea  b_eparams(%rip), %rsi
	mov  g_eplen(%rip), %rdx
	call w_raw
	lea  k_op(%rip), %rdi
	call w_cstr
	mov  g_dop_ptr(%rip), %rsi
	mov  g_dop_len(%rip), %rdx
	call w_txt
	cmpq $0, g_dhascred(%rip)
	je   5f
	lea  k_capability(%rip), %rdi
	call w_cstr
	mov  g_dcapch(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
5:	lea  k_rid(%rip), %rdi
	call w_cstr
	lea  b_erid(%rip), %rsi
	mov  g_erid_len(%rip), %rdx
	call w_txt
	lea  b_edata(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_edlen(%rip)
	lea  t_execute(%rip), %rdi
	mov  $23, %rsi
	lea  b_edata(%rip), %rdx
	mov  g_edlen(%rip), %rcx
	lea  edata_ch(%rip), %r8
	call ec_content_hash
	# ---- our PoP signature over the EXECUTE hash ----
	lea  g_seed(%rip), %rdi
	lea  edata_ch(%rip), %rsi
	mov  $33, %rdx
	lea  esig_bytes(%rip), %rcx
	call ec_ed25519_sign
	lea  b_esig(%rip), %r15
	mov  $4, %sil
	call w_map
	lea  ka_signer(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_target(%rip), %rdi
	call w_cstr
	lea  edata_ch(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_algo(%rip), %rdi
	call w_cstr
	lea  v_ed25519(%rip), %rdi
	call w_cstr
	lea  ka_sig(%rip), %rdi
	call w_cstr
	lea  esig_bytes(%rip), %rsi
	mov  $64, %rdx
	call w_bstr
	lea  b_esig(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, %r14                  # esig data len
	lea  ta_sig(%rip), %rdi
	mov  $16, %rsi
	lea  b_esig(%rip), %rdx
	mov  %r14, %rcx
	lea  esig_ch(%rip), %r8
	call ec_content_hash
	# ---- included: our peer + our PoP signature always; the credential bundle (verbatim
	#      nested entities, deduplicated by key) only on the PRESENTED arm ----
	lea  do_incl_tab(%rip), %rbx
	lea  g_identity_hash(%rip), %rax
	mov  %rax, 0(%rbx)
	lea  ta_peer(%rip), %rax
	mov  %rax, 8(%rbx)
	lea  b_peerdata(%rip), %rax
	mov  %rax, 16(%rbx)
	mov  g_peerdata_len(%rip), %rax
	mov  %rax, 24(%rbx)
	lea  g_identity_hash(%rip), %rax
	mov  %rax, 32(%rbx)
	lea  esig_ch(%rip), %rax
	mov  %rax, 40(%rbx)
	lea  ta_sig(%rip), %rax
	mov  %rax, 48(%rbx)
	lea  b_esig(%rip), %rax
	mov  %rax, 56(%rbx)
	mov  %r14, 64(%rbx)
	lea  esig_ch(%rip), %rax
	mov  %rax, 72(%rbx)
	movq $2, g_dincl_n(%rip)
	movq $0, g_dincl_bytes(%rip)
	cmpq $0, g_dhascred(%rip)
	je   .Lsdo_incl_done
	mov  g_dcapch(%rip), %rdi
	mov  g_drcap(%rip), %rsi
	call incl_add_raw
	lea  g_gr_tab(%rip), %rdi
	mov  g_dngr(%rip), %rsi
	call incl_add_tab
	lea  g_sig_tab(%rip), %rdi
	mov  g_dnsig(%rip), %rsi
	call incl_add_tab
	cmpq $OUT_INCL_CAP, g_dincl_bytes(%rip)
	ja   .Lsdo_403                   # a credential bundle too large to relay is not relayed
.Lsdo_incl_done:
	# ---- envelope {root:<EXECUTE entity>, included} ----
	lea  b_do_env(%rip), %r15
	mov  $2, %sil
	call w_map
	lea  k_root(%rip), %rdi
	call w_cstr
	lea  t_execute(%rip), %rdi
	lea  b_edata(%rip), %rsi
	mov  g_edlen(%rip), %rdx
	lea  edata_ch(%rip), %rcx
	call w_entity
	lea  ka_included(%rip), %rdi
	call w_cstr
	mov  g_dincl_n(%rip), %rdi
	lea  do_incl_tab(%rip), %rsi
	call emit_sorted_included
	# ---- frame + send to the target on this connection ----
	lea  b_do_env(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14
	mov  %r14d, %eax
	bswap %eax
	mov  %eax, b_hdr(%rip)
	mov  g_connfd(%rip), %rdi
	lea  b_hdr(%rip), %rsi
	mov  $4, %rdx
	call write_all
	mov  g_connfd(%rip), %rdi
	lea  b_do_env(%rip), %rsi
	mov  %r14, %rdx
	call write_all
	# ---- record pending {echo_rid → dispatch request_id} ----
	mov  pending_n(%rip), %rax
	cmp  $16, %rax
	jae  .Lsdo_ret                   # table full — drop
	imul $80, %rax, %rcx
	lea  pending_tab(%rip), %rbx
	add  %rcx, %rbx                  # entry
	lea  b_erid(%rip), %rsi
	mov  %rbx, %rdi
	mov  g_erid_len(%rip), %rdx
	call mcpy
	mov  g_erid_len(%rip), %rax
	mov  %rax, 32(%rbx)
	lea  40(%rbx), %rdi
	mov  g_rid_ptr(%rip), %rsi
	mov  g_rid_len(%rip), %rdx
	cmp  $32, %rdx                   # the slot holds 32 bytes of request_id
	jbe  6f
	mov  $32, %rdx
6:	mov  %rdx, 72(%rbx)
	call mcpy
	incq pending_n(%rip)
	jmp  .Lsdo_ret
.Lsdo_400:
	mov  $400, %rdi
	lea  ec_invalid_params(%rip), %rsi
	call send_error
	jmp  .Lsdo_ret
.Lsdo_403:
	mov  $403, %rdi
	lea  ec_cap_denied(%rip), %rsi
	call send_error
.Lsdo_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# incl_add_raw(rdi = content hash33, rsi = nested entity) — append a VERBATIM nested entity to
# do_incl_tab (type slot 0 = raw; emit_sorted_included copies the span) unless an entry with the
# same key is already there: a duplicate key would make the relayed `included` non-canonical.
	.equ OUT_INCL_CAP, 98304
	.equ OUT_INCL_MAX, 24
	.type incl_add_raw, @function
incl_add_raw:
	push %rbx
	push %r12
	push %r13
	push %r14
	mov  %rdi, %r12                  # key
	mov  %rsi, %r13                  # entity
	xor  %r14d, %r14d
.Liar_l:
	cmp  g_dincl_n(%rip), %r14
	jae  .Liar_add
	imul $40, %r14, %rax
	lea  do_incl_tab(%rip), %rbx
	mov  (%rbx,%rax), %rdi
	mov  %r12, %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jnz  .Liar_ret                   # already present
	inc  %r14
	jmp  .Liar_l
.Liar_add:
	cmp  $OUT_INCL_MAX, %r14
	jae  .Liar_ret
	mov  %r13, %rdi
	call skip_value
	sub  %r13, %rax                  # span
	add  %rax, g_dincl_bytes(%rip)
	imul $40, %r14, %rcx
	lea  do_incl_tab(%rip), %rbx
	add  %rcx, %rbx
	mov  %r12, 0(%rbx)
	movq $0, 8(%rbx)
	mov  %r13, 16(%rbx)
	mov  %rax, 24(%rbx)
	mov  %r12, 32(%rbx)
	incq g_dincl_n(%rip)
.Liar_ret:
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# incl_add_tab(rdi = {entity, hash} table, rsi = count) — incl_add_raw over a carrier table.
	.type incl_add_tab, @function
incl_add_tab:
	push %rbx
	push %r12
	push %r13
	mov  %rdi, %rbx
	mov  %rsi, %r12
	xor  %r13d, %r13d
.Liat_l:
	cmp  %r12, %r13
	jae  .Liat_d
	mov  %r13, %rax
	shl  $4, %rax
	mov  8(%rbx,%rax), %rdi
	mov  (%rbx,%rax), %rsi
	call incl_add_raw
	inc  %r13
	jmp  .Liat_l
.Liat_d:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# handle_dispatch_response(rdi = response root.data map = {result, status, request_id}) —
# match the echo reply's request_id to a pending dispatch-outbound and emit its 200 response
# {result:{type:primitive/any, data:{result:<echo result>, status:<echo status>}}, status:200}.
	.type handle_dispatch_response, @function
handle_dispatch_response:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r12                  # response data
	# request_id → find pending entry
	mov  %r12, %rdi
	lea  k_rid(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lhdr_ret
	mov  %rax, %rdi
	call get_text                    # rax=erid ptr, rdx=erid len
	mov  %rax, %r13                  # erid ptr
	mov  %rdx, %r14                  # erid len
	lea  pending_tab(%rip), %rbx
	mov  pending_n(%rip), %r15
	xor  %r10, %r10
.Lhdr_scan:
	cmp  %r15, %r10
	jae  .Lhdr_ret                   # no match (unknown response)
	mov  %r10, %rax
	imul $80, %rax, %rax
	lea  pending_tab(%rip), %rbx
	add  %rax, %rbx
	mov  32(%rbx), %rax              # entry.erid_len
	cmp  %rax, %r14
	jne  .Lhdr_next
	mov  %rbx, %rdi
	mov  %r13, %rsi
	mov  %r14, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lhdr_found
.Lhdr_next:
	inc  %r10
	jmp  .Lhdr_scan
.Lhdr_found:
	# save the dispatch request_id (rbx+40, len rbx+72) into g_rid so send helpers echo it
	lea  40(%rbx), %rax
	mov  %rax, g_rid_ptr(%rip)
	mov  72(%rbx), %rax
	mov  %rax, g_rid_len(%rip)
	# echo result entity (raw span) = response.result
	mov  %r12, %rdi
	lea  k_result(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lhdr_ret
	mov  %rax, %r13                  # echo result entity ptr
	mov  %rax, %rdi
	call skip_value
	sub  %r13, %rax
	mov  %rax, %r14                  # echo result len
	# ---- inner {result:<echo result>, status:200} ----
	lea  b_do_inner(%rip), %r15
	mov  $2, %sil
	call w_map
	lea  k_result(%rip), %rdi
	call w_cstr
	mov  %r13, %rsi
	mov  %r14, %rdx
	call w_raw
	lea  k_status(%rip), %rdi
	call w_cstr
	mov  $200, %rsi
	call w_uint
	lea  b_do_inner(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, %r14                  # inner len
	lea  t_prim_any(%rip), %rdi
	mov  $13, %rsi
	lea  b_do_inner(%rip), %rdx
	mov  %r14, %rcx
	lea  do_inner_ch(%rip), %r8
	call ec_content_hash
	# ---- response data {result:<outer result entity>, status:200, request_id} ----
	lea  b_do_data(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_result(%rip), %rdi
	call w_cstr
	lea  t_prim_any(%rip), %rdi
	lea  b_do_inner(%rip), %rsi
	mov  %r14, %rdx
	lea  do_inner_ch(%rip), %rcx
	call w_entity
	lea  k_status(%rip), %rdi
	call w_cstr
	mov  $200, %rsi
	call w_uint
	lea  k_rid(%rip), %rdi
	call w_cstr
	mov  g_rid_ptr(%rip), %rsi
	mov  g_rid_len(%rip), %rdx
	call w_txt
	lea  b_do_data(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14                  # response data len
	lea  t_resp(%rip), %rdi
	mov  $32, %rsi
	lea  b_do_data(%rip), %rdx
	mov  %r14, %rcx
	lea  do_data_ch(%rip), %r8
	call ec_content_hash
	# ---- envelope {root:<response entity>} ----
	lea  b_do_env(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  k_root(%rip), %rdi
	call w_cstr
	lea  t_resp(%rip), %rdi
	lea  b_do_data(%rip), %rsi
	mov  %r14, %rdx
	lea  do_data_ch(%rip), %rcx
	call w_entity
	lea  b_do_env(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14
	mov  %r14d, %eax
	bswap %eax
	mov  %eax, b_hdr(%rip)
	mov  g_connfd(%rip), %rdi
	lea  b_hdr(%rip), %rsi
	mov  $4, %rdx
	call write_all
	mov  g_connfd(%rip), %rdi
	lea  b_do_env(%rip), %rsi
	mov  %r14, %rdx
	call write_all
.Lhdr_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# store_delete(rdi = path ptr, rsi = path len) — canonicalize, remove the matching store entry
# (swap-with-last, decrement count). No-op if absent.
	.globl store_delete
	.type store_delete, @function
store_delete:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rsi, %rcx
	mov  %rdi, %rsi
	call canon_path                  # rax=canon, rdx=len
	mov  %rax, %r13
	mov  %rdx, %r14
	lea  store_idx(%rip), %rbx
	mov  store_count(%rip), %r12
.Lsdl_scan:
	test %r12, %r12
	jz   .Lsdl_ret
	mov  8(%rbx), %rax
	cmp  %rax, %r14
	jne  .Lsdl_next
	mov  0(%rbx), %rdi
	mov  %r13, %rsi
	mov  %r14, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lsdl_found
.Lsdl_next:
	add  $32, %rbx
	dec  %r12
	jmp  .Lsdl_scan
.Lsdl_found:
	mov  store_count(%rip), %rax
	dec  %rax
	shl  $5, %rax
	lea  store_idx(%rip), %rcx
	add  %rax, %rcx                  # rcx = last entry
	mov  0(%rcx), %rax
	mov  %rax, 0(%rbx)
	mov  8(%rcx), %rax
	mov  %rax, 8(%rbx)
	mov  16(%rcx), %rax
	mov  %rax, 16(%rbx)
	mov  24(%rcx), %rax
	mov  %rax, 24(%rbx)
	decq store_count(%rip)
.Lsdl_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# serve_tree_listing(rdi = raw prefix ptr, rsi = raw prefix len) — a trailing-slash tree get.
# Scans the per-fork store for canonical keys under /{localPeerID}/{prefix} (or under an
# absolute prefix verbatim), groups by immediate child segment, and emits a 200
# system/tree/listing {path, count, offset, entries:{seg→{hash, has_children}}}. Empty →
# falls back to the read-only typestore listing (system/type/) else a 200 empty listing.
	.type serve_tree_listing, @function
serve_tree_listing:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, g_lprefix_ptr(%rip)
	mov  %rsi, g_lprefix_len(%rip)
	mov  %rsi, %rcx
	mov  %rdi, %rsi
	call canon_path                  # rax=cprefix ptr, rdx=cprefix len
	mov  %rax, g_cpref_ptr(%rip)
	mov  %rdx, g_cpref_len(%rip)
	movq $0, listing_n(%rip)
	lea  store_idx(%rip), %rbx
	mov  store_count(%rip), %r12
.Lstl_scan:
	test %r12, %r12
	jz   .Lstl_emit
	mov  8(%rbx), %r13               # Klen
	mov  g_cpref_len(%rip), %rax
	cmp  %rax, %r13
	jb   .Lstl_next                  # key shorter than prefix
	mov  0(%rbx), %rdi
	mov  g_cpref_ptr(%rip), %rsi
	mov  g_cpref_len(%rip), %rcx
	call memeq
	test %rax, %rax
	jz   .Lstl_next
	mov  0(%rbx), %r14
	add  g_cpref_len(%rip), %r14      # rest ptr
	mov  %r13, %r15
	sub  g_cpref_len(%rip), %r15      # restlen
	test %r15, %r15
	jz   .Lstl_next                  # exact prefix (the node itself)
	xor  %rcx, %rcx                  # j = index of first '/'
.Lstl_slash:
	cmp  %r15, %rcx
	jae  .Lstl_slashdone
	cmpb $0x2f, (%r14,%rcx)
	je   .Lstl_slashdone
	inc  %rcx
	jmp  .Lstl_slash
.Lstl_slashdone:
	# §6.3's LISTING FILTER (0.8.2.21/.22): every entry of a multi-entry result is checked
	# individually, entries that DENY are omitted, and `count` reflects the filtered total.
	# Filtering at ADD time is what makes the count follow by construction rather than by a
	# second pass that could disagree with it.
	#
	# The subject is the CHILD path — the canonical prefix plus this segment — which for a
	# write-store key is just a prefix of the key itself, already canonical. 0.8.2.21 refused
	# to carve reads out of this rule, and the read path at its highest volume is exactly
	# where a listing discloses a binding the caller's own capability excludes.
	mov  %rcx, %r13                  # seg len (r13's Klen is finished with)
	mov  0(%rbx), %rdi               # the canonical key
	mov  g_cpref_len(%rip), %rsi
	add  %r13, %rsi                  # prefix + segment = the child path
	call check_path_permission
	test %rax, %rax
	jz   .Lstl_next
	mov  %r14, %rdi                  # seg ptr
	mov  %r13, %rsi                  # seg len (= j)
	xor  %r8, %r8
	cmp  %r15, %rsi                  # j < restlen → has deeper segment
	jae  .Lstl_add
	mov  $1, %r8
.Lstl_add:
	mov  16(%rbx), %rdx              # blob ptr (leaf hash source)
	call add_listing_entry
.Lstl_next:
	add  $32, %rbx
	dec  %r12
	jmp  .Lstl_scan
.Lstl_emit:
	mov  listing_n(%rip), %rax
	test %rax, %rax
	jnz  .Lstl_build
	# no store children — fall back to the read-only typestore listing key, else 200 empty.
	mov  g_lprefix_ptr(%rip), %rsi
	mov  g_lprefix_len(%rip), %rcx
	call typestore_lookup
	test %rax, %rax
	jz   .Lstl_typescan              # no canned listing at this key → enumerate the table
	mov  %rax, %rdi
	mov  %rdx, %rsi
	call send_get_ok
	jmp  .Lstl_done
.Lstl_typescan:
	# ENUMERATE THE READ-ONLY TYPESTORE. Only reached when the write store has no children
	# here AND no canned listing blob is filed at this key, so `system/type/` keeps
	# answering its pre-rendered blob byte-for-byte and nothing already measured moves.
	#
	# Without this the peer enumerated NOTHING under `system/type/primitive/` — 42 of 45
	# peers name its children and these three did not, which is a directory `get` answering
	# an empty listing for a directory that plainly has contents. §6.9a's own worked example
	# uses a trailing-slash get to enumerate, so an empty answer here is a missing feature,
	# not a scoping choice.
	#
	# DISCLOSED, because it is the same rule failing one branch over: the canned-blob arm
	# above is NOT filtered. It serves bytes harvested from the reference peer as a unit,
	# so there is no per-entry subject for check_path_permission to be asked about without
	# re-rendering it. Scoped here rather than fixed, and named rather than left to be
	# discovered.
	lea  type_table(%rip), %rbx
	mov  type_table_count(%rip), %r12
.Lstl_ts:
	test %r12, %r12
	jz   .Lstl_build
	mov  8(%rbx), %r13               # entry.path_len
	mov  g_lprefix_len(%rip), %rax   # the RAW prefix: the typestore keeps raw keys
	cmp  %rax, %r13
	jb   .Lstl_ts_next
	mov  0(%rbx), %rdi
	mov  g_lprefix_ptr(%rip), %rsi
	mov  g_lprefix_len(%rip), %rcx
	call memeq
	test %rax, %rax
	jz   .Lstl_ts_next
	mov  0(%rbx), %r14
	add  g_lprefix_len(%rip), %r14   # rest ptr
	mov  %r13, %r15
	sub  g_lprefix_len(%rip), %r15   # rest len
	test %r15, %r15
	jz   .Lstl_ts_next               # the node itself
	xor  %rcx, %rcx
.Lstl_ts_slash:
	cmp  %r15, %rcx
	jae  .Lstl_ts_done
	cmpb $0x2f, (%r14,%rcx)
	je   .Lstl_ts_done
	inc  %rcx
	jmp  .Lstl_ts_slash
.Lstl_ts_done:
	mov  %rcx, %r13                  # seg len
	# The typestore's keys are RAW, so the child path has to be canonicalized before it can
	# be matched against a capability's canonical patterns.
	mov  0(%rbx), %rsi
	mov  g_lprefix_len(%rip), %rcx
	add  %r13, %rcx
	call canon_path                  # rax = canon ptr, rdx = canon len
	mov  %rax, %rdi
	mov  %rdx, %rsi
	call check_path_permission
	test %rax, %rax
	jz   .Lstl_ts_next
	mov  %r14, %rdi
	mov  %r13, %rsi
	xor  %r8, %r8
	cmp  %r15, %rsi
	jae  .Lstl_ts_add
	mov  $1, %r8
.Lstl_ts_add:
	mov  16(%rbx), %rdx              # blob ptr (leaf hash source)
	call add_listing_entry
.Lstl_ts_next:
	add  $32, %rbx
	dec  %r12
	jmp  .Lstl_ts
.Lstl_build:
	call emit_listing
.Lstl_done:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# add_listing_entry(rdi=seg ptr, rsi=seg len, rdx=blob ptr, r8=has_child) — insert-or-merge a
# child segment into listing_ents. A segment seen as both leaf and parent becomes has_children
# with a null hash (matching the reference: intermediate nodes carry hash:null).
	.type add_listing_entry, @function
add_listing_entry:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rdi, %r13                  # seg ptr
	mov  %rsi, %r14                  # seg len
	mov  %rdx, %r15                  # blob ptr
	mov  %r8, %r12                   # has_child
	# §6.3 — a leaf bound to a system/deletion-marker is omitted from listings.
	test %r12, %r12
	jnz  .Lale_notmarker
	mov  %r15, %rdi
	lea  k_type(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lale_notmarker
	mov  %rax, %rdi
	call get_text                    # rax=type ptr, rdx=len
	cmp  $22, %rdx
	jne  .Lale_notmarker
	mov  %rax, %rdi
	lea  t_deletion_marker(%rip), %rsi
	mov  $22, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lale_ret                   # deletion-marker leaf → skip
.Lale_notmarker:
	lea  listing_ents(%rip), %rbx
	mov  listing_n(%rip), %r10
.Lale_scan:
	test %r10, %r10
	jz   .Lale_new
	mov  8(%rbx), %rax
	cmp  %rax, %r14
	jne  .Lale_scannext
	mov  0(%rbx), %rdi
	mov  %r13, %rsi
	mov  %r14, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lale_found
.Lale_scannext:
	add  $32, %rbx
	dec  %r10
	jmp  .Lale_scan
.Lale_found:
	test %r12, %r12
	jz   .Lale_ret                   # existing entry already covers this segment
	movq $1, 24(%rbx)                # promote to parent
	movq $0, 16(%rbx)                # parent hash is null
	jmp  .Lale_ret
.Lale_new:
	mov  listing_n(%rip), %rax
	cmp  $384, %rax
	jae  .Lale_ret                   # cap guard
	shl  $5, %rax
	lea  listing_ents(%rip), %rbx
	add  %rax, %rbx
	mov  %r13, 0(%rbx)
	mov  %r14, 8(%rbx)
	test %r12, %r12
	jnz  .Lale_parent
	# leaf: hash = blob's content_hash field
	mov  %r15, %rdi
	lea  k_chash(%rip), %rsi
	mov  $12, %rdx
	call map_find
	test %rax, %rax
	jz   .Lale_hashnull
	mov  %rax, %rdi
	call get_text                    # rax = chash ptr
	mov  %rax, 16(%rbx)
	jmp  .Lale_setchild
.Lale_hashnull:
	movq $0, 16(%rbx)
	jmp  .Lale_setchild
.Lale_parent:
	movq $0, 16(%rbx)
.Lale_setchild:
	mov  %r12, 24(%rbx)
	incq listing_n(%rip)
.Lale_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# sort_listing — bubble-sort listing_ents by (seg_len, then bytewise) for canonical map order.
	.type sort_listing, @function
sort_listing:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  listing_n(%rip), %r12
	cmp  $2, %r12
	jb   .Lsl_ret
.Lsl_outer:
	xor  %r13, %r13                  # i
	xor  %r14, %r14                  # swapped flag
	lea  listing_ents(%rip), %rbx
.Lsl_inner:
	mov  %r12, %rax
	dec  %rax
	cmp  %rax, %r13
	jae  .Lsl_outer_end
	# compare entry[i] (rbx) vs entry[i+1] (rbx+32)
	mov  8(%rbx), %rdi               # a.len
	mov  40(%rbx), %rsi              # b.len
	cmp  %rsi, %rdi
	ja   .Lsl_swap                   # a longer → a after b
	jb   .Lsl_noswap
	# equal length → bytewise compare a vs b
	mov  0(%rbx), %rdi
	mov  32(%rbx), %rsi
	mov  8(%rbx), %rcx
	call mcmp_lex                    # rax = -1/0/1
	cmp  $0, %eax
	jg   .Lsl_swap
	jmp  .Lsl_noswap
.Lsl_swap:
	# swap the two 32-byte entries via a stack scratch
	mov  0(%rbx),  %rax ; mov 32(%rbx), %rcx ; mov %rcx, 0(%rbx)  ; mov %rax, 32(%rbx)
	mov  8(%rbx),  %rax ; mov 40(%rbx), %rcx ; mov %rcx, 8(%rbx)  ; mov %rax, 40(%rbx)
	mov  16(%rbx), %rax ; mov 48(%rbx), %rcx ; mov %rcx, 16(%rbx) ; mov %rax, 48(%rbx)
	mov  24(%rbx), %rax ; mov 56(%rbx), %rcx ; mov %rcx, 24(%rbx) ; mov %rax, 56(%rbx)
	mov  $1, %r14
.Lsl_noswap:
	add  $32, %rbx
	inc  %r13
	jmp  .Lsl_inner
.Lsl_outer_end:
	test %r14, %r14
	jnz  .Lsl_outer
.Lsl_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# mcmp_lex(rdi=a, rsi=b, rcx=len) -> eax = -1 if a<b, 0 if equal, 1 if a>b (bytewise).
	.type mcmp_lex, @function
mcmp_lex:
.Lmcl:	test %rcx, %rcx
	jz   .Lmcl_eq
	movzbl (%rdi), %eax
	movzbl (%rsi), %edx
	cmp  %edx, %eax
	jb   .Lmcl_lt
	ja   .Lmcl_gt
	inc  %rdi
	inc  %rsi
	dec  %rcx
	jmp  .Lmcl
.Lmcl_eq:
	xor  %eax, %eax
	ret
.Lmcl_lt:
	mov  $-1, %eax
	ret
.Lmcl_gt:
	mov  $1, %eax
	ret

# w_map_hdr(rsi = count) — emit a CBOR map header (major 5) for an arbitrary count via r15.
	.type w_map_hdr, @function
w_map_hdr:
	cmp  $24, %rsi
	jae  .Lwmh_1
	mov  %sil, %al
	or   $0xa0, %al
	mov  %al, (%r15)
	inc  %r15
	ret
.Lwmh_1:
	cmp  $256, %rsi
	jae  .Lwmh_2
	movb $0xb8, (%r15)
	inc  %r15
	mov  %sil, (%r15)
	inc  %r15
	ret
.Lwmh_2:
	movb $0xb9, (%r15)
	inc  %r15
	mov  %si, %ax
	xchg %al, %ah
	mov  %ax, (%r15)
	add  $2, %r15
	ret

# emit_listing — sort listing_ents, build the system/tree/listing entity, send it (200) by
# reusing send_get_ok (which wraps a verbatim entity blob as the response result).
	.type emit_listing, @function
emit_listing:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	call sort_listing
	# ---- listing data {path, count, offset, entries} ----
	lea  b_list_data(%rip), %r15
	mov  $4, %sil
	call w_map
	lea  k_path(%rip), %rdi
	call w_cstr
	mov  g_lprefix_ptr(%rip), %rsi
	mov  g_lprefix_len(%rip), %rdx
	call w_txt
	lea  k_count(%rip), %rdi
	call w_cstr
	mov  listing_n(%rip), %rsi
	call w_uint
	lea  k_offset(%rip), %rdi
	call w_cstr
	xor  %rsi, %rsi
	call w_uint
	lea  k_entries(%rip), %rdi
	call w_cstr
	mov  listing_n(%rip), %rsi
	call w_map_hdr
	xor  %r12, %r12                  # i
.Lel_loop:
	cmp  listing_n(%rip), %r12
	jae  .Lel_donemap
	mov  %r12, %rax
	shl  $5, %rax
	lea  listing_ents(%rip), %r13
	add  %rax, %r13                  # entry
	mov  0(%r13), %rsi
	mov  8(%r13), %rdx
	call w_txt                       # key = segment
	mov  $2, %sil
	call w_map
	lea  k_hash(%rip), %rdi
	call w_cstr
	mov  16(%r13), %rax
	test %rax, %rax
	jz   .Lel_null
	mov  %rax, %rsi
	mov  $33, %rdx
	call w_bstr
	jmp  .Lel_haschild
.Lel_null:
	movb $0xf6, (%r15)               # CBOR null
	inc  %r15
.Lel_haschild:
	lea  k_has_children(%rip), %rdi
	call w_cstr
	mov  24(%r13), %rax
	test %rax, %rax
	jz   .Lel_false
	movb $0xf5, (%r15)               # true
	inc  %r15
	jmp  .Lel_next
.Lel_false:
	movb $0xf4, (%r15)               # false
	inc  %r15
.Lel_next:
	inc  %r12
	jmp  .Lel_loop
.Lel_donemap:
	lea  b_list_data(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14                  # data len
	lea  t_listing(%rip), %rdi
	mov  $19, %rsi
	lea  b_list_data(%rip), %rdx
	mov  %r14, %rcx
	lea  list_data_ch(%rip), %r8
	call ec_content_hash
	# ---- build the listing entity blob, hand to send_get_ok ----
	lea  b_list_env(%rip), %r15
	lea  t_listing(%rip), %rdi
	lea  b_list_data(%rip), %rsi
	mov  %r14, %rdx
	lea  list_data_ch(%rip), %rcx
	call w_entity
	lea  b_list_env(%rip), %rax
	mov  %r15, %rsi
	sub  %rax, %rsi                  # entity len
	lea  b_list_env(%rip), %rdi
	call send_get_ok
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# emit_sorted_included(edi = count, rsi = table ptr) — emit an `included` CBOR map whose
# entries are sorted by their 33-byte key (ECF §4.2 canonical order). Each table entry is
# 40 bytes: [0]=key_ptr [8]=type_cstr [16]=data_ptr [24]=data_len [32]=chash_ptr.
# Emits via the global r15 cursor (w_map/w_bstr/w_entity), so r15 is left as the cursor.
	.type emit_sorted_included, @function
emit_sorted_included:
	push %rbx
	push %r12
	push %r13
	push %r14
	mov  %rsi, %r12                  # table ptr
	movzbl %dil, %r13d               # count
	# ---- bubble sort by 33-byte key ----
	mov  %r13d, %ecx                 # n
.Lesi_outer:
	cmp  $1, %ecx
	jle  .Lesi_sorted
	xor  %ebx, %ebx                  # j = 0
.Lesi_inner:
	mov  %ecx, %eax
	dec  %eax                        # n-1
	cmp  %eax, %ebx
	jae  .Lesi_outer_dec
	mov  %rbx, %rax
	imul $40, %rax
	lea  (%r12,%rax), %r14           # &entry[j]
	mov  0(%r14), %rdi               # key[j]
	mov  40(%r14), %rsi              # key[j+1]
	call mcmp33                      # eax = signed byte diff (clobbers rax,r10,r11 only)
	test %eax, %eax                  # 32-bit test: a negative diff sets bit31, which a
	jle  .Lesi_noswap                # 64-bit test on rax would misread as positive.
	# swap the two 40-byte entries (5 quads)
	mov  0(%r14),  %rax ; mov 40(%r14), %rdx ; mov %rdx, 0(%r14)  ; mov %rax, 40(%r14)
	mov  8(%r14),  %rax ; mov 48(%r14), %rdx ; mov %rdx, 8(%r14)  ; mov %rax, 48(%r14)
	mov  16(%r14), %rax ; mov 56(%r14), %rdx ; mov %rdx, 16(%r14) ; mov %rax, 56(%r14)
	mov  24(%r14), %rax ; mov 64(%r14), %rdx ; mov %rdx, 24(%r14) ; mov %rax, 64(%r14)
	mov  32(%r14), %rax ; mov 72(%r14), %rdx ; mov %rdx, 32(%r14) ; mov %rax, 72(%r14)
.Lesi_noswap:
	inc  %ebx
	jmp  .Lesi_inner
.Lesi_outer_dec:
	dec  %ecx
	jmp  .Lesi_outer
.Lesi_sorted:
	# ---- emit map(count) then each entry ----
	mov  %r13, %rsi
	call w_map_hdr
	xor  %ebx, %ebx                  # i = 0
.Lesi_emit:
	cmp  %r13d, %ebx
	jae  .Lesi_done
	mov  %rbx, %rax
	imul $40, %rax
	lea  (%r12,%rax), %r14           # &entry[i]
	mov  0(%r14), %rsi               # key ptr
	mov  $33, %rdx
	call w_bstr
	# type slot 0 = a VERBATIM nested entity (incl_add_raw): [16] its span, [24] its length.
	cmpq $0, 8(%r14)
	jne  .Lesi_built
	mov  16(%r14), %rsi
	mov  24(%r14), %rdx
	call w_raw
	inc  %ebx
	jmp  .Lesi_emit
.Lesi_built:
	mov  8(%r14), %rdi               # type cstr
	mov  16(%r14), %rsi              # data ptr
	mov  24(%r14), %rdx              # data len
	mov  32(%r14), %rcx              # chash ptr
	call w_entity
	inc  %ebx
	jmp  .Lesi_emit
.Lesi_done:
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# check_hello_negotiation(rdi = exec data map) -> rax = 1 if the hello was rejected (a 400
# was sent), else 0. Rejects when params.data.hash_formats excludes "ecfv1-sha256" or
# params.data.key_types excludes "ed25519" (§4.5). Absent fields are not rejected (the
# happy path advertises our sets); this only fires on an explicit disjoint advertisement.
	.type check_hello_negotiation, @function
check_hello_negotiation:
	push %rbx
	push %r12
	push %r13                        # 3 pushes (odd) → 16B-align calls into send_error/FFI
	mov  %rdi, %r12                  # exec data map
	# params = map_find(exec, "params", 6)
	lea  k_params(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lhn_ok
	# pdata = map_find(params, "data", 4)
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lhn_ok
	mov  %rax, %rbx                  # pdata
	# hash_formats present? require "ecfv1-sha256"
	mov  %rbx, %rdi
	lea  k_hfmts(%rip), %rsi
	mov  $12, %rdx
	call map_find
	test %rax, %rax
	jz   .Lhn_kt                     # absent → skip (don't reject)
	mov  %rax, %rdi
	lea  v_ecfv1(%rip), %rsi
	mov  $12, %rdx
	call array_contains
	test %rax, %rax
	jnz  .Lhn_kt
	mov  $400, %rdi
	lea  ec_incompat_hf(%rip), %rsi
	call send_error
	mov  $1, %eax
	jmp  .Lhn_ret
.Lhn_kt:
	# key_types present? require "ed25519"
	mov  %rbx, %rdi
	lea  k_ktypes(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Lhn_pid                    # absent → still classify the peer_id's key-type
	mov  %rax, %rdi
	lea  v_ed25519(%rip), %rsi
	mov  $7, %rdx
	call array_contains
	test %rax, %rax
	jnz  .Lhn_pid
	mov  $400, %rdi
	lea  ec_unsup_kt(%rip), %rsi
	call send_error
	mov  $1, %eax
	jmp  .Lhn_ret
.Lhn_pid:
	# §4.4/§7.1 agility: the hello's peer_id encodes its key-type as a multihash varint
	# prefix. Parse it; anything but ed25519 (key_type 1) — or an unparseable id — is an
	# unsupported algorithm → 400 unsupported_key_type (AGILITY-UNKNOWN-1, key_type 0xFD).
	mov  %rbx, %rdi                  # pdata
	lea  k_peerid(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lhn_ok                     # no peer_id → nothing to classify
	mov  %rax, %rdi
	call get_text                    # rax = ptr, rdx = len
	mov  %rax, %rdi
	mov  %rdx, %rsi
	lea  g_pid_kt(%rip), %rdx
	lea  g_pid_ht(%rip), %rcx
	lea  b_pid_digest(%rip), %r8
	lea  g_pid_dlen(%rip), %r9
	call ec_peerid_parse
	test %eax, %eax
	jnz  .Lhn_bad_kt                 # parse failure → unsupported
	cmpq $1, g_pid_kt(%rip)          # 1 = ed25519 (the core floor)
	je   .Lhn_proto
.Lhn_bad_kt:
	mov  $400, %rdi
	lea  ec_unsup_kt(%rip), %rsi
	call send_error
	mov  $1, %eax
	jmp  .Lhn_ret
.Lhn_proto:
	# §4.5 `protocols` — the one negotiated field Required with NO default, so unlike the
	# two sets above ABSENT is not lenient here, and the field carries TWO §4.7 rows:
	#   absent or EMPTY    → 400 invalid_request      (a peer that names no version has made
	#                                                  no incompatible-VERSION claim; the
	#                                                  request is malformed, not incompatible)
	#   non-empty disjoint → 400 incompatible_protocol (row 1)
	#
	# ORDERED AFTER THE key_type GATE ABOVE, AND THAT ORDER IS THE POINT (F56):
	# AGILITY-UNKNOWN-1 sends key_type 0xFD **and** protocols ["entity-core/v7"] in ONE
	# hello, so both gates match and whichever runs first names the failure. §4.5 fixes no
	# precedence between them, so the choice is stated here rather than left to the order
	# these blocks happen to sit in.
	mov  %rbx, %rdi                  # pdata
	lea  k_protos(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Lhn_bad_proto              # ABSENT → 400 invalid_request (no default)
	mov  %rax, %r13                  # the protocols array node
	mov  %r13, %rdi
	call read_head                   # rax = after-head, rcx = major(4), rdx = element count
	cmp  $4, %rcx
	jne  .Lhn_bad_proto              # not an array → malformed
	test %rdx, %rdx
	jz   .Lhn_bad_proto              # EMPTY → 400 invalid_request, same row as absent
	mov  %r13, %rdi
	lea  v_ecore(%rip), %rsi
	mov  $15, %rdx                   # "entity-core/1.0"
	call array_contains
	test %rax, %rax
	jnz  .Lhn_ok
	mov  $400, %rdi
	lea  ec_incompat_proto(%rip), %rsi
	call send_error
	mov  $1, %eax
	jmp  .Lhn_ret
.Lhn_bad_proto:
	mov  $400, %rdi
	lea  ec_invalid_request(%rip), %rsi
	call send_error
	mov  $1, %eax
	jmp  .Lhn_ret
.Lhn_ok:
	xor  %eax, %eax
.Lhn_ret:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# uri_is_connect(rdi = exec data map) -> rax = 1 if data.uri addresses the connect handler.
# A PREDICATE: it decides nothing, and §4.7's row 10 verdict stays at the call site.
#
# It accepts all three §1.4 spellings — bare peer-relative "system/protocol/connect",
# "/{peer}/system/protocol/connect", and "entity://{peer}/system/protocol/connect" —
# because the address gate has already established the peer segment is ours and the only
# question left is which handler is named. derive_handler is NOT reusable here: it strips
# the scheme form only and defaults everything else to system/tree, which is right for the
# scope check it feeds and wrong for this.
# uri_rel(rdi = exec data map) — set g_rel_ptr/g_rel_len to data.uri's PEER-RELATIVE
# handler path, accepting all three §1.4 spellings. g_rel_len = 0 when there is no usable
# path. Factored out of uri_is_connect so uri_handler_known below reads the same value:
# two predicates deriving the same path independently is how they drift.
	.type uri_rel, @function
uri_rel:
	push %rbx
	push %r12
	push %r13                        # 3 (odd) → keep calls 16B-aligned
	movq $0, g_rel_len(%rip)
	lea  k_uri(%rip), %rsi
	mov  $3, %rdx
	call map_find                    # rdi = exec (preserved)
	test %rax, %rax
	jz   .Luic_ret
	mov  %rax, %rdi
	call get_text                    # rax = ptr, rdx = len
	mov  %rax, %rbx                  # cursor
	mov  %rdx, %r12                  # remaining
	cmp  $9, %r12
	jb   .Luic_slash
	mov  %rbx, %rdi
	lea  s_entity_scheme(%rip), %rsi
	mov  $9, %rcx
	call memeq
	test %rax, %rax
	jz   .Luic_slash
	add  $9, %rbx                    # past "entity://" → "{peer}/rest"
	sub  $9, %r12
	jmp  .Luic_scan
.Luic_slash:
	test %r12, %r12
	jz   .Luic_ret
	cmpb $0x2f, (%rbx)
	jne  .Luic_cmp                   # no leading '/' and no scheme → already peer-relative
	inc  %rbx                        # "/{peer}/rest"
	dec  %r12
.Luic_scan:
	test %r12, %r12
	jz   .Luic_ret                   # one segment, no '/' → not a handler path
	cmpb $0x2f, (%rbx)
	je   .Luic_skip
	inc  %rbx
	dec  %r12
	jmp  .Luic_scan
.Luic_skip:
	inc  %rbx                        # past the '/' that ends the peer segment
	dec  %r12
.Luic_cmp:
	mov  %rbx, g_rel_ptr(%rip)
	mov  %r12, g_rel_len(%rip)
.Luic_ret:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# uri_is_connect(rdi = exec data map) -> rax = 1 if data.uri addresses the connect handler.
# A PREDICATE: §4.7's row 10 verdict stays at the call site.
	.type uri_is_connect, @function
uri_is_connect:
	push %rbx                        # 1 (odd)
	call uri_rel
	cmpq $23, g_rel_len(%rip)        # "system/protocol/connect"
	jne  .Luisc_no
	mov  g_rel_ptr(%rip), %rdi
	lea  va_sysconnect(%rip), %rsi
	mov  $23, %rcx
	call memeq
	pop  %rbx
	ret
.Luisc_no:
	xor  %eax, %eax
	pop  %rbx
	ret

# rel_covered_by(rdi = pattern ptr, rsi = pattern len) -> rax = 1 if the path in
# g_rel_ptr/g_rel_len IS that pattern or sits UNDER it (pattern + '/'). §6.6 longest-prefix
# containment, reduced to the membership test the 404 row needs.
	.type rel_covered_by, @function
rel_covered_by:
	push %rbx
	push %r12
	push %r13                        # 3 (odd)
	mov  %rdi, %r12                  # pattern ptr
	mov  %rsi, %r13                  # pattern len
	mov  g_rel_len(%rip), %rbx
	cmp  %r13, %rbx
	jb   .Lrcb_no                    # shorter than the pattern → cannot be covered
	mov  g_rel_ptr(%rip), %rdi
	mov  %r12, %rsi
	mov  %r13, %rcx
	call memeq
	test %rax, %rax
	jz   .Lrcb_no
	cmp  %r13, %rbx
	je   .Lrcb_yes                   # exact hit
	mov  g_rel_ptr(%rip), %rax
	add  %r13, %rax
	cmpb $0x2f, (%rax)               # the next byte must be '/', or this is a longer NAME
	jne  .Lrcb_no
.Lrcb_yes:
	mov  $1, %eax
	jmp  .Lrcb_ret
.Lrcb_no:
	xor  %eax, %eax
.Lrcb_ret:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# uri_handler_known(rdi = exec data map) -> rax = 1 if SOME handler of this peer governs
# data.uri's path. A PREDICATE; the 404 verdict stays at the call site.
#
# §3.3's 404 row (0.8.2.7) and §6.5's resolution-first order: an unregistered path answers
# 404 handler_not_found and an unknown operation on a REGISTERED one answers 501
# unsupported_operation, and the oracle's check asserts BOTH with a discrimination control.
# This peer dispatches by OPERATION rather than by a §6.6 tree walk, so before this existed
# it had no way to tell the two apart and answered 501 for everything — which the oracle
# SKIPped under its 0.8.2.8 total-handler exception (it reads a peer that answers 501
# everywhere as one that registers a catch-all). A skip counts as a failure here, so the
# posture is closed rather than disclosed: the set below is exactly the handler set this
# peer publishes as system/handler/* interface entities.
	.type uri_handler_known, @function
uri_handler_known:
	push %rbx                        # 1 (odd)
	call uri_rel
	cmpq $0, g_rel_len(%rip)
	je   .Luhk_yes                   # no usable path → not our call to refuse here
	lea  va_sysconnect(%rip), %rdi
	mov  $23, %rsi
	call rel_covered_by
	test %rax, %rax
	jnz  .Luhk_yes
	lea  va_systree(%rip), %rdi
	mov  $11, %rsi
	call rel_covered_by
	test %rax, %rax
	jnz  .Luhk_yes
	lea  va_syscap(%rip), %rdi
	mov  $17, %rsi
	call rel_covered_by
	test %rax, %rax
	jnz  .Luhk_yes
	lea  s_systype_pfx(%rip), %rdi
	mov  $11, %rsi                   # "system/type"
	call rel_covered_by
	test %rax, %rax
	jnz  .Luhk_yes
	lea  s_syshand_pfx(%rip), %rdi
	mov  $14, %rsi                   # "system/handler"
	call rel_covered_by
	test %rax, %rax
	jnz  .Luhk_yes
	lea  s_pat_echo(%rip), %rdi
	mov  $20, %rsi                   # "system/validate/echo"
	call rel_covered_by
	test %rax, %rax
	jnz  .Luhk_yes
	lea  s_pat_dout(%rip), %rdi
	mov  $32, %rsi                   # "system/validate/dispatch-outbound"
	call rel_covered_by
	test %rax, %rax
	jnz  .Luhk_yes
	xor  %eax, %eax
	pop  %rbx
	ret
.Luhk_yes:
	mov  $1, %eax
	pop  %rbx
	ret

# store_handler_at(rsi = path ptr, rcx = path len) -> rax = 1 if a `system/handler` entity is
# bound at the §1.4 CANONICAL form of that path. The canonicalization is what makes this ask the
# same question the register op answered: reg_store canon_path's every write, so a wire register
# at pattern `p` lands at /{peer}/p and a probe of the bare `p` would miss it.
#
# The TYPE test is load-bearing and is not a formality. The same register op writes a
# system/handler/INTERFACE entity — the manifest — at system/handler/<pattern>, and a manifest is
# a description of a handler, not a dispatch target. Accepting any entity here would make every
# published manifest path dispatchable.
	.type store_handler_at, @function
store_handler_at:
	push %rbx
	push %r12
	push %r13                        # 3 (odd) → keep calls 16B-aligned
	call canon_path                  # rsi/rcx = path → rax=canon ptr, rdx=canon len
	mov  %rax, %rsi
	mov  %rdx, %rcx
	call store_get                   # rax=blob|0, rdx=blob len
	test %rax, %rax
	jz   .Lsha_no
	mov  %rax, %rdi                  # entity map
	lea  k_type(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lsha_no
	mov  %rax, %rdi
	call read_head                   # rax=after head, rcx=major, rdx=arg
	cmp  $3, %rcx                    # text?
	jne  .Lsha_no
	cmp  $14, %rdx                   # len("system/handler") — excludes the 24-byte interface
	jne  .Lsha_no
	mov  %rax, %rdi
	lea  t_handler(%rip), %rsi
	mov  $14, %rcx
	call memeq                       # rax = 1/0
	jmp  .Lsha_ret
.Lsha_no:
	xor  %eax, %eax
.Lsha_ret:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# uri_handler_in_tree(rdi = exec data map) -> rax = 1 if SOME prefix of data.uri's peer-relative
# path carries a system/handler entity in the store. A PREDICATE; the verdict stays at the call
# site, as with its two neighbours.
#
# This IS §6.6's resolve_handler: walk backward through the path segments, longest prefix first,
# and stop at the first one bound to a system/handler entity. uri_handler_known above is the
# INDEX — the set of patterns this peer routes natively — and §6.6 requires the two to agree.
# They could not: the index is a compile-time list and a third party installs a handler at run
# time. Equivalence in the direction that matters is what this restores — everything the walk
# finds, dispatch now finds. (The reverse direction is not yet true and is not this repair:
# system/type and system/handler are in the index and carry no dispatch entity in the store,
# which is a §6.2 publication gap on paths this peer does route, not a resolution defect.)
	.type uri_handler_in_tree, @function
uri_handler_in_tree:
	push %rbx
	push %r12
	push %r13                        # 3 (odd)
	call uri_rel                     # rdi = exec → g_rel_ptr/g_rel_len
	mov  g_rel_ptr(%rip), %r12
	mov  g_rel_len(%rip), %r13       # current prefix length
.Luhit_loop:
	test %r13, %r13
	jz   .Luhit_no
	mov  %r12, %rsi
	mov  %r13, %rcx
	call store_handler_at
	test %rax, %rax
	jnz  .Luhit_yes
	mov  %r13, %rbx
	dec  %rbx                        # index of the prefix's last byte
.Luhit_scan:
	test %rbx, %rbx
	jz   .Luhit_no                   # no separator strictly inside → nothing shorter to try
	cmpb $0x2f, (%r12,%rbx)
	je   .Luhit_next
	dec  %rbx
	jmp  .Luhit_scan
.Luhit_next:
	mov  %rbx, %r13                  # new length = the '/' index, i.e. the '/' is dropped
	jmp  .Luhit_loop
.Luhit_yes:
	mov  $1, %eax
	jmp  .Luhit_ret
.Luhit_no:
	xor  %eax, %eax
.Luhit_ret:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# record_hello_peer(rdi = exec data map) — latch the accepted-hello state for §4.7 rows 8/9.
# Called ONLY past every refusal, from the one site that is about to build a 200: a rejected
# hello must leave the connection fresh so the caller may retry with a conformant one, and a
# latch set at parse time would forbid that retry.
# Records params.data.peer_id (row 8's second input) when the hello names one; absent leaves
# g_hello_peer_len at 0, which the authenticate-side comparison reads as "nothing to compare".
	.type record_hello_peer, @function
record_hello_peer:
	push %rbx
	push %r12
	push %r13                        # 3 (odd) → keep calls 16B-aligned
	movq $0, g_hello_peer_len(%rip)
	lea  k_params(%rip), %rsi
	mov  $6, %rdx
	call map_find                    # rdi = exec (preserved)
	test %rax, %rax
	jz   .Lrhp_done
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrhp_done
	mov  %rax, %rdi
	lea  k_peerid(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lrhp_done
	mov  %rax, %rdi
	call get_text                    # rax = ptr, rdx = len
	cmp  $128, %rdx                  # b_hello_peer is 128 bytes — a longer id is not one
	ja   .Lrhp_done
	mov  %rdx, %r12
	mov  %rax, %rsi
	lea  b_hello_peer(%rip), %rdi
	mov  %r12, %rdx
	call mcpy
	mov  %r12, g_hello_peer_len(%rip)
.Lrhp_done:
	movq $1, g_hello_done(%rip)
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# array_contains(rdi = array value ptr, rsi = needle ptr, rdx = needle len) -> rax = 1|0.
# Iterates a CBOR text array; matches by exact bytes. (Elements assumed text — true for
# hash_formats / key_types; a non-text element just won't match.)
	.type array_contains, @function
array_contains:
	push %rbx
	push %r12
	push %r13
	push %r14
	mov  %rsi, %r13                  # needle ptr
	mov  %rdx, %r14                  # needle len
	call read_head                   # rax=after-head, rcx=major(4), rdx=count
	mov  %rax, %r12                  # cursor
	mov  %rdx, %rbx                  # remaining count
.Lac_l:
	test %rbx, %rbx
	jz   .Lac_no
	mov  %r12, %rdi
	call read_head                   # rax=text start, rdx=len (major 3)
	mov  %rax, %r8                   # element start (survives memeq)
	lea  (%rax,%rdx), %r12           # advance cursor past element text
	cmp  %r14, %rdx
	jne  .Lac_next
	mov  %r13, %rdi
	mov  %r8, %rsi
	mov  %r14, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lac_yes
.Lac_next:
	dec  %rbx
	jmp  .Lac_l
.Lac_yes:
	mov  $1, %eax
	jmp  .Lac_ret
.Lac_no:
	xor  %eax, %eax
.Lac_ret:
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# verify_get_auth(rdi = exec data map) -> rax = 0 authorized, 1 rejected (401 sent).
# §5.2 auth-class (401) stage: the request must carry an `author`, that author's system/peer
# entity must be in `included` (→ its public_key), and `included` must hold a system/signature
# with signer=author and target=root.content_hash that Ed25519-verifies over that 33-byte
# hash. A missing author / unresolvable pubkey / absent-or-bad signature → 401
# authentication_failed. (Capability-class 403 checks are a separate, later stage.)
	.type verify_get_auth, @function
verify_get_auth:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5 pushes (odd) → 16B-align the send_error/FFI calls
	mov  %rdi, %r15                  # exec data map
	# A. author present?
	mov  %r15, %rdi
	lea  k_author(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvga_401
	mov  %rax, %rdi
	call get_text                    # rax=author ptr, rdx=33
	mov  %rax, %rbx                  # author ptr
	# B. included present?
	lea  b_req(%rip), %rdi
	lea  ka_included(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvga_401
	mov  %rax, %r12                  # included map
	# C. author's peer entity in included → public_key
	mov  %r12, %rdi
	mov  %rbx, %rsi
	call included_find_by_key
	test %rax, %rax
	jz   .Lvga_401
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvga_401
	mov  %rax, %rdi
	lea  ka_pubkey(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvga_401
	mov  %rax, %rdi
	call get_text                    # rax=pubkey ptr, rdx=32
	mov  %rax, %r14                  # pubkey ptr
	# D. root.content_hash
	lea  b_req(%rip), %rdi
	lea  k_root(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvga_401
	mov  %rax, %rdi
	lea  k_chash(%rip), %rsi
	mov  $12, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvga_401
	mov  %rax, %rdi
	call get_text                    # rax=root_ch ptr, rdx=33
	mov  %rax, %r13                  # root_ch ptr
	# E. request signature: signer==author, target==root_ch
	mov  %r12, %rdi
	mov  %rbx, %rsi
	mov  %r13, %rdx
	call find_req_sig                # rax = 64-byte signature ptr | 0
	test %rax, %rax
	jz   .Lvga_401
	# F. Ed25519 verify over root_ch
	mov  %r14, %rdi                  # pubkey
	mov  %r13, %rsi                  # message = root_ch
	mov  $33, %rdx
	mov  %rax, %rcx                  # signature
	call ec_ed25519_verify
	test %eax, %eax
	jnz  .Lvga_401
	xor  %eax, %eax                  # authorized
	jmp  .Lvga_ret
.Lvga_401:
	mov  $401, %rdi
	lea  ec_auth_failed(%rip), %rsi
	call send_error
	mov  $1, %eax
.Lvga_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# §5.5a canonicalization + §5.6 attenuation — the delegation-chain interior.
# =====================================================================
#
# peerid_of(rdi = included, rsi = hash33, rdx = out ptr, rcx = out_len ptr) -> rax = 1|0.
# The §5.5a canonicalization FRAME for a link is its granter's peer_id, which is NOT on the
# wire: it is derived from the granter's system/peer entity in `included` — the same entity
# the link's signature is verified against — by re-running the base58 peer-id format over its
# public_key.
	.type peerid_of, @function
peerid_of:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5 (odd) → 16B-align the ec_peerid_format call
	mov  %rdx, %r13                  # out
	mov  %rcx, %r14                  # out_len ptr
	call included_find_by_key        # rdi = included, rsi = hash33
	test %rax, %rax
	jz   .Lpio_no
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lpio_no
	mov  %rax, %rdi
	lea  ka_pubkey(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lpio_no
	mov  %rax, %rdi
	call get_text                    # rax = pubkey ptr, rdx = len
	cmp  $32, %rdx
	jne  .Lpio_no
	mov  %rax, %r15
	mov  $1, %edi                    # key_type = ed25519
	xor  %esi, %esi                  # hash_type = 0 (identity)
	mov  %r15, %rdx
	mov  $32, %rcx
	mov  %r13, %r8
	mov  $128, %r9
	sub  $16, %rsp                   # arg7 at [rsp] + 8 pad, alignment preserved
	mov  %r14, (%rsp)
	call ec_peerid_format
	add  $16, %rsp
	test %eax, %eax
	jnz  .Lpio_no
	mov  $1, %eax
	jmp  .Lpio_ret
.Lpio_no:
	xor  %eax, %eax
.Lpio_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# canon(rdi = pattern, rsi = len, rdx = frame, rcx = frame len, r8 = out) -> rax = out len.
# §5.5a: a leading "/" means the pattern already names a peer position — copy verbatim;
# anything else is peer-RELATIVE and becomes "/" + frame + "/" + pattern.
# Bare "*" gets NO special case and deliberately must not: it falls out of the general rule
# as "/{frame}/*", which is exactly what §5.5a says it means — the granter's own namespace,
# never a universal cross-peer wildcard. Special-casing it is how the bare-star-is-universal
# defect (A-PD-017, and swift/sql's frame over-scoping) gets built.
	.type canon, @function
canon:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rdi, %r12                  # pattern
	mov  %rsi, %r13                  # pattern len
	mov  %rdx, %r14                  # frame
	mov  %rcx, %r15                  # frame len
	mov  %r8,  %rbx                  # out
	# §5.4 (0.8.2.20): canonicalize is TOTAL. The three reserved prefixes — "./", "../"
	# and "*/" — have no canonical form, and this used to fall through to the peer-relative
	# arm and emit "/{frame}/../nope": a literal that matches nothing.
	#
	# MATCHING NOTHING IS THE RIGHT ANSWER IN AN INCLUDE AND THE OPPOSITE OF IT IN AN
	# EXCLUDE. A grant whose resources exclude is `../nope` carved out NOTHING, so the grant
	# was silently wider than its author wrote — measured on this peer 2026-09-15, 200 where
	# 0.8.2.21 requires a denial. The sentinel is what lets the exclude-reading call sites
	# tell the two positions apart; the matcher stays uniform over its operands.
	cmp  $2, %r13
	jb   .Lcn_notsent
	movzbl (%r12), %eax
	cmp  $0x2a, %al                  # '*'
	je   .Lcn_slash2
	cmp  $0x2e, %al                  # '.'
	jne  .Lcn_notsent
	cmpb $0x2f, 1(%r12)              # "./"
	je   .Lcn_sentinel
	cmpb $0x2e, 1(%r12)              # ".."
	jne  .Lcn_notsent
	cmp  $3, %r13
	jb   .Lcn_notsent
	cmpb $0x2f, 2(%r12)              # "../"
	je   .Lcn_sentinel
	jmp  .Lcn_notsent
.Lcn_slash2:
	cmpb $0x2f, 1(%r12)              # "*/"
	jne  .Lcn_notsent
.Lcn_sentinel:
	mov  %rbx, %rdi
	lea  s_never_match(%rip), %rsi
	mov  $NEVER_LEN, %rdx
	call mcpy
	mov  $NEVER_LEN, %rax
	jmp  .Lcn_ret
.Lcn_notsent:
	test %r13, %r13
	jz   .Lcn_rel
	cmpb $0x2f, (%r12)
	jne  .Lcn_rel
	mov  %rbx, %rdi
	mov  %r12, %rsi
	mov  %r13, %rdx
	call mcpy
	mov  %r13, %rax
	jmp  .Lcn_ret
.Lcn_rel:
	movb $0x2f, (%rbx)
	lea  1(%rbx), %rdi
	mov  %r14, %rsi
	mov  %r15, %rdx
	call mcpy                        # rax = dst + frame len
	movb $0x2f, (%rax)
	lea  1(%rax), %rdi
	mov  %r12, %rsi
	mov  %r13, %rdx
	call mcpy
	sub  %rbx, %rax                  # total canonical length
.Lcn_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# pat_covers(rdi = child pat, rsi = child len, rdx = parent pat, rcx = parent len) -> rax=1|0.
# Both canonical, both absolute. Segment-wise:
#   parent "*" as the LAST segment → covers everything remaining
#   parent "*" mid-pattern         → covers exactly one child segment, whatever it is
#   parent literal                 → the child segment must be that literal; a child "*" here
#                                    is BROADER than the parent and is refused
# Both exhausted together → covered; either alone → not covered.
	.type pat_covers, @function
pat_covers:
	push %rbx
	push %rbp
	push %r12
	push %r13
	push %r14
	push %r15
	sub  $40, %rsp                   # [0]=ps [8]=pl [16]=cs [24]=cl  (+8 pad → 16B-aligned)
	mov  %rdi, %r12                  # child ptr
	mov  %rsi, %r13                  # child len
	mov  %rdx, %r14                  # parent ptr
	mov  %rcx, %r15                  # parent len
	# THE SENTINEL NEVER MATCHES, IN EITHER OPERAND (§5.4, 0.8.2.20) — and it is a MATCHER
	# RULE, asked FIRST, rather than a property the value happens to have. The segment walk
	# below answers TRUE for a bare "*" parent, so safety must not rest on "/never-match"
	# merely looking unmatchable to a reader.
	cmp  $NEVER_LEN, %r13
	jne  .Lpc_chk_parent
	mov  %r12, %rdi
	lea  s_never_match(%rip), %rsi
	mov  $NEVER_LEN, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lpc_no
.Lpc_chk_parent:
	cmp  $NEVER_LEN, %r15
	jne  .Lpc_sent_ok
	mov  %r14, %rdi
	lea  s_never_match(%rip), %rsi
	mov  $NEVER_LEN, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lpc_no
.Lpc_sent_ok:
	test %r13, %r13
	jz   .Lpc_no
	test %r15, %r15
	jz   .Lpc_no
	cmpb $0x2f, (%r12)
	jne  .Lpc_no
	cmpb $0x2f, (%r14)
	jne  .Lpc_no
	mov  $1, %rbx                    # ci
	mov  $1, %rbp                    # pi
.Lpc_loop:
	cmp  %r15, %rbp
	jb   .Lpc_pseg
	cmp  %r13, %rbx                  # parent exhausted → covered iff child is too
	jae  .Lpc_yes
	jmp  .Lpc_no
.Lpc_pseg:
	# Read the PARENT segment BEFORE testing whether the child is exhausted: a trailing "*"
	# covers the remainder INCLUDING the empty one. "/{peer}/*" authorizes that peer's
	# namespace, and listing the namespace's own root ("/{peer}/") is inside it, not above
	# it. Testing child-exhaustion first refuses every root listing while every deeper path
	# still works, which reads as a permissions bug rather than a matcher bug.
	lea  (%r14,%rbp), %rax
	mov  %rax, (%rsp)                # ps
	xor  %rcx, %rcx                  # pl
.Lpc_pscan:
	lea  (%rbp,%rcx), %rax
	cmp  %r15, %rax
	jae  .Lpc_pdone
	mov  (%rsp), %rdx
	cmpb $0x2f, (%rdx,%rcx)
	je   .Lpc_pdone
	inc  %rcx
	jmp  .Lpc_pscan
.Lpc_pdone:
	mov  %rcx, 8(%rsp)               # pl
	cmp  $1, %rcx
	jne  .Lpc_child
	mov  (%rsp), %rdx
	cmpb $0x2a, (%rdx)
	jne  .Lpc_child
	lea  (%rbp,%rcx), %rax
	cmp  %r15, %rax
	jae  .Lpc_yes                    # trailing "*" — covers the rest, empty included
.Lpc_child:
	cmp  %r13, %rbx
	jae  .Lpc_no                     # child exhausted under a non-trailing-star parent
	lea  (%r12,%rbx), %rax
	mov  %rax, 16(%rsp)              # cs
	xor  %rcx, %rcx                  # cl
.Lpc_cscan:
	lea  (%rbx,%rcx), %rax
	cmp  %r13, %rax
	jae  .Lpc_cdone
	mov  16(%rsp), %rdx
	cmpb $0x2f, (%rdx,%rcx)
	je   .Lpc_cdone
	inc  %rcx
	jmp  .Lpc_cscan
.Lpc_cdone:
	mov  %rcx, 24(%rsp)              # cl
	cmpq $1, 8(%rsp)
	jne  .Lpc_literal
	mov  (%rsp), %rdx
	cmpb $0x2a, (%rdx)
	je   .Lpc_advance                # mid-pattern "*" — matches this one child segment
.Lpc_literal:
	cmpq $1, 24(%rsp)
	jne  .Lpc_cmp
	mov  16(%rsp), %rdx
	cmpb $0x2a, (%rdx)
	je   .Lpc_no                     # a "*" child under a literal parent is BROADER
.Lpc_cmp:
	mov  24(%rsp), %rax
	cmp  8(%rsp), %rax
	jne  .Lpc_no
	mov  16(%rsp), %rdi
	mov  (%rsp), %rsi
	mov  %rax, %rcx
	call memeq
	test %rax, %rax
	jz   .Lpc_no
.Lpc_advance:
	mov  24(%rsp), %rax
	lea  1(%rbx,%rax), %rbx
	mov  8(%rsp), %rax
	lea  1(%rbp,%rax), %rbp
	jmp  .Lpc_loop
.Lpc_yes:
	mov  $1, %eax
	jmp  .Lpc_ret
.Lpc_no:
	xor  %eax, %eax
.Lpc_ret:
	add  $40, %rsp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbp
	pop  %rbx
	ret

# arr_subset_framed(rdi = sub array, rsi = super array) -> rax = 1 if every element of `sub`
# is covered by some element of `super` under §5.5a framing. The two sides canonicalize
# against DIFFERENT frames — g_sfr_ptr/len for `sub`, g_qfr_ptr/len for `super` — which the
# caller sets, so the exclude direction reverses them without copying a frame.
	.type arr_subset_framed, @function
arr_subset_framed:
	push %rbx
	push %rbp
	push %r12
	push %r13
	push %r14
	push %r15
	sub  $40, %rsp                   # [0]=sub cursor [8]=sub n [16]=super array [24]=clen
	mov  %rsi, 16(%rsp)
	call read_head                   # rdi = sub array
	cmp  $4, %rcx
	jne  .Lasf_no
	mov  %rax, (%rsp)
	mov  %rdx, 8(%rsp)
.Lasf_outer:
	cmpq $0, 8(%rsp)
	jz   .Lasf_yes
	mov  (%rsp), %rdi
	call read_head                   # rax = elem bytes, rdx = elem len
	mov  %rax, %r12
	mov  %rdx, %r13
	lea  (%rax,%rdx), %rax
	mov  %rax, (%rsp)
	decq 8(%rsp)
	mov  %r12, %rdi
	mov  %r13, %rsi
	mov  g_sfr_ptr(%rip), %rdx
	mov  g_sfr_len(%rip), %rcx
	lea  b_canon_a(%rip), %r8
	call canon
	mov  %rax, 24(%rsp)              # canonical child length
	mov  16(%rsp), %rdi
	call read_head
	cmp  $4, %rcx
	jne  .Lasf_no
	mov  %rax, %r14                  # super cursor
	mov  %rdx, %r15                  # super remaining
.Lasf_inner:
	test %r15, %r15
	jz   .Lasf_no                    # no super element covers this sub element
	mov  %r14, %rdi
	call read_head
	mov  %rax, %rbx
	mov  %rdx, %rbp
	lea  (%rax,%rdx), %r14
	dec  %r15
	mov  %rbx, %rdi
	mov  %rbp, %rsi
	mov  g_qfr_ptr(%rip), %rdx
	mov  g_qfr_len(%rip), %rcx
	lea  b_canon_b(%rip), %r8
	call canon
	mov  %rax, %rcx
	lea  b_canon_a(%rip), %rdi
	mov  24(%rsp), %rsi
	lea  b_canon_b(%rip), %rdx
	call pat_covers
	test %rax, %rax
	jnz  .Lasf_outer
	jmp  .Lasf_inner
.Lasf_yes:
	mov  $1, %eax
	jmp  .Lasf_ret
.Lasf_no:
	xor  %eax, %eax
.Lasf_ret:
	add  $40, %rsp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbp
	pop  %rbx
	ret

# dim_subset(rdi = child scope map, rsi = parent scope map, rdx = framed) -> rax = 1|0.
# One scope dimension, child ⊆ parent. `framed` selects §5.5a canonicalization, which scopes
# the RESOURCE dimension ONLY — handlers/operations/peers are id-scope and take no frame.
# Over-applying the frame is the swift/sql defect: a universal parent grant stops covering
# any child grant the moment the two have different granters, and every delegated cap 403s.
# Both halves of the spec's scope_subset are here: child includes covered by parent includes,
# AND every parent exclude inherited by some child exclude.
	.type dim_subset, @function
dim_subset:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rdi, %rbx                  # child scope
	mov  %rsi, %r12                  # parent scope
	mov  %rdx, %r13                  # framed
	mov  %rbx, %rdi
	lea  ka_include(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lds_no
	mov  %rax, %r14                  # child include
	mov  %r12, %rdi
	lea  ka_include(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lds_no
	mov  %rax, %r15                  # parent include
	test %r13, %r13
	jz   .Lds_inc_plain
	call set_frames_cp               # sub ← child frame, super ← parent frame
	mov  %r14, %rdi
	mov  %r15, %rsi
	call arr_subset_framed
	jmp  .Lds_inc_done
.Lds_inc_plain:
	mov  %r14, %rdi
	mov  %r15, %rsi
	call array_subset_star
.Lds_inc_done:
	test %rax, %rax
	jz   .Lds_no
	# Exclude inheritance runs in the REVERSE direction from includes: each PARENT exclude
	# must be covered by some CHILD exclude, because the child must exclude at least as much
	# as its parent did. A child that simply drops the parent's exclude widens itself.
	mov  %r12, %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lds_yes                    # parent excludes nothing → nothing to inherit
	mov  %rax, %r15                  # parent exclude
	mov  %rbx, %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lds_no                     # parent excluded, child does not → widened
	mov  %rax, %r14                  # child exclude
	test %r13, %r13
	jz   .Lds_exc_plain
	call set_frames_pc               # sub ← parent frame, super ← child frame
	mov  %r15, %rdi
	mov  %r14, %rsi
	call arr_subset_framed
	jmp  .Lds_ret
.Lds_exc_plain:
	mov  %r15, %rdi
	mov  %r14, %rsi
	call array_subset_star
	jmp  .Lds_ret
.Lds_yes:
	mov  $1, %eax
	jmp  .Lds_ret
.Lds_no:
	xor  %eax, %eax
.Lds_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# set_frames_cp / set_frames_pc — point the sub/super frame pair at the child/parent frames
# in the given order. Clobbers rax only.
	.type set_frames_cp, @function
set_frames_cp:
	lea  g_cfr(%rip), %rax
	mov  %rax, g_sfr_ptr(%rip)
	mov  g_cfrlen(%rip), %rax
	mov  %rax, g_sfr_len(%rip)
	lea  g_pfr(%rip), %rax
	mov  %rax, g_qfr_ptr(%rip)
	mov  g_pfrlen(%rip), %rax
	mov  %rax, g_qfr_len(%rip)
	ret
	.type set_frames_pc, @function
set_frames_pc:
	lea  g_pfr(%rip), %rax
	mov  %rax, g_sfr_ptr(%rip)
	mov  g_pfrlen(%rip), %rax
	mov  %rax, g_sfr_len(%rip)
	lea  g_cfr(%rip), %rax
	mov  %rax, g_qfr_ptr(%rip)
	mov  g_cfrlen(%rip), %rax
	mov  %rax, g_qfr_len(%rip)
	ret

# map_attenuated(rdi = from map | 0, rsi = to map | 0) -> rax = 1|0.
# Every key of `from` must appear in `to` with a byte-identical value. Used twice, in
# opposite directions: CONSTRAINTS (every parent key must survive on the child — a dropped
# key widens it) and ALLOWANCES (every child key must already exist on the parent — an added
# key widens it). Absent `from` → vacuously attenuated.
	.type map_attenuated, @function
map_attenuated:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	sub  $16, %rsp                   # [0] = child value length
	test %rdi, %rdi
	jz   .Lma_yes
	mov  %rsi, %r15                  # to
	call read_head                   # rdi = from
	cmp  $5, %rcx
	jne  .Lma_no
	mov  %rax, %r12                  # cursor
	mov  %rdx, %rbx                  # pair count
	test %rbx, %rbx
	jz   .Lma_yes
	test %r15, %r15
	jz   .Lma_no
.Lma_loop:
	test %rbx, %rbx
	jz   .Lma_yes
	mov  %r12, %rdi
	call read_head                   # rax = key bytes, rdx = key len
	mov  %rax, %r13
	mov  %rdx, %r14
	lea  (%rax,%rdx), %r12           # value ptr
	mov  %r15, %rdi
	mov  %r13, %rsi
	mov  %r14, %rdx
	call map_find
	test %rax, %rax
	jz   .Lma_no
	mov  %rax, %r13                  # the counterpart value
	mov  %r12, %rdi
	call skip_value
	mov  %rax, %r14                  # next pair
	sub  %r12, %rax
	mov  %rax, (%rsp)                # this value's byte length
	mov  %r13, %rdi
	call skip_value
	sub  %r13, %rax
	cmp  (%rsp), %rax
	jne  .Lma_no
	mov  %r12, %rdi
	mov  %r13, %rsi
	mov  %rax, %rcx
	call memeq
	test %rax, %rax
	jz   .Lma_no
	mov  %r14, %r12
	dec  %rbx
	jmp  .Lma_loop
.Lma_yes:
	mov  $1, %eax
	jmp  .Lma_ret
.Lma_no:
	xor  %eax, %eax
.Lma_ret:
	add  $16, %rsp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# grant_subset_framed(rdi = child grant, rsi = parent grant) -> rax = 1|0.
# All four §5.6 scope dimensions plus constraints and allowances. Only RESOURCES is framed.
	.type grant_subset_framed, @function
grant_subset_framed:
	push %rbx
	push %r12
	push %r13
	mov  %rdi, %rbx                  # child grant
	mov  %rsi, %r12                  # parent grant
	# handlers — id-scope, no frame
	mov  %rbx, %rdi
	lea  ka_handlers(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgsf_no
	mov  %rax, %r13
	mov  %r12, %rdi
	lea  ka_handlers(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgsf_no
	mov  %r13, %rdi
	mov  %rax, %rsi
	xor  %edx, %edx
	call dim_subset
	test %rax, %rax
	jz   .Lgsf_no
	# operations — id-scope, no frame
	mov  %rbx, %rdi
	lea  ka_operations(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgsf_no
	mov  %rax, %r13
	mov  %r12, %rdi
	lea  ka_operations(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgsf_no
	mov  %r13, %rdi
	mov  %rax, %rsi
	xor  %edx, %edx
	call dim_subset
	test %rax, %rax
	jz   .Lgsf_no
	# resources — THE framed dimension, and the only one
	mov  %rbx, %rdi
	lea  ka_resources(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgsf_peers                 # child names no resources → nothing to bound
	mov  %rax, %r13
	mov  %r12, %rdi
	lea  ka_resources(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgsf_no
	mov  %r13, %rdi
	mov  %rax, %rsi
	mov  $1, %edx
	call dim_subset
	test %rax, %rax
	jz   .Lgsf_no
.Lgsf_peers:
	# peers — id-scope; absent defaults to {include:[local_peer_id]} on BOTH sides, so an
	# absent-vs-absent pair is trivially a subset and needs no synthesised map.
	mov  %rbx, %rdi
	lea  ka_peers(%rip), %rsi
	mov  $5, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgsf_maps
	mov  %rax, %r13
	mov  %r12, %rdi
	lea  ka_peers(%rip), %rsi
	mov  $5, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgsf_no
	mov  %r13, %rdi
	mov  %rax, %rsi
	xor  %edx, %edx
	call dim_subset
	test %rax, %rax
	jz   .Lgsf_no
.Lgsf_maps:
	# constraints: every parent key retained on the child, byte-equal
	mov  %r12, %rdi
	lea  ka_constraints(%rip), %rsi
	mov  $11, %rdx
	call map_find
	mov  %rax, %r13
	mov  %rbx, %rdi
	lea  ka_constraints(%rip), %rsi
	mov  $11, %rdx
	call map_find
	mov  %r13, %rdi
	mov  %rax, %rsi
	call map_attenuated
	test %rax, %rax
	jz   .Lgsf_no
	# allowances: every child key pre-existing on the parent, byte-equal
	mov  %rbx, %rdi
	lea  ka_allowances(%rip), %rsi
	mov  $10, %rdx
	call map_find
	mov  %rax, %r13
	mov  %r12, %rdi
	lea  ka_allowances(%rip), %rsi
	mov  $10, %rdx
	call map_find
	mov  %r13, %rdi
	mov  %rax, %rsi
	call map_attenuated
	jmp  .Lgsf_ret
.Lgsf_no:
	xor  %eax, %eax
.Lgsf_ret:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# is_attenuated(rdi = child token data, rsi = parent token data) -> rax = 1|0.
# §5.6 with the per-link §5.5a frames already in g_cfr / g_pfr: every child grant covered by
# some parent grant, then the expiration rule.
	.type is_attenuated, @function
is_attenuated:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	sub  $16, %rsp                   # [0] = parent grants array, [8] = child grants remaining
	mov  %rdi, %r14                  # child token data
	mov  %rsi, %r15                  # parent token data
	mov  %r14, %rdi
	lea  ka_grants(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lia_no
	mov  %rax, %r12                  # child grants array
	mov  %r15, %rdi
	lea  ka_grants(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lia_no
	mov  %rax, (%rsp)
	mov  %r12, %rdi
	call read_head
	cmp  $4, %rcx
	jne  .Lia_no
	mov  %rax, %r12                  # child grant cursor
	mov  %rdx, 8(%rsp)               # child grants remaining
.Lia_child:
	cmpq $0, 8(%rsp)
	jz   .Lia_expiry
	mov  (%rsp), %rdi
	call read_head
	cmp  $4, %rcx
	jne  .Lia_no
	mov  %rax, %rbx                  # parent cursor
	mov  %rdx, %r13                  # parent grants remaining
.Lia_parent:
	test %r13, %r13
	jz   .Lia_no                     # this child grant is covered by no parent grant
	mov  %r12, %rdi
	mov  %rbx, %rsi
	call grant_subset_framed
	test %rax, %rax
	jnz  .Lia_covered
	mov  %rbx, %rdi
	call skip_value
	mov  %rax, %rbx
	dec  %r13
	jmp  .Lia_parent
.Lia_covered:
	mov  %r12, %rdi
	call skip_value
	mov  %rax, %r12
	decq 8(%rsp)
	jmp  .Lia_child
.Lia_expiry:
	# §5.6 expiration, nil-vs-finite: a child with NO expires_at is INFINITE, and infinite
	# exceeds any finite parent. The permissive reading — treat the absent child field as
	# "inherits the parent's" — is the one a reader reaches by accident and is explicitly
	# non-conformant.
	mov  %r15, %rdi
	lea  ka_expires(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lia_yes                    # parent never expires → nothing to bound
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx
	jnz  .Lia_no                     # not a uint64 → unusable, never "absent"
	mov  %rdx, %rbx                  # parent expiry
	mov  %r14, %rdi
	lea  ka_expires(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lia_no                     # infinite child under a finite parent
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx
	jnz  .Lia_no
	cmp  %rbx, %rdx
	ja   .Lia_no
.Lia_yes:
	mov  $1, %eax
	jmp  .Lia_ret
.Lia_no:
	xor  %eax, %eax
.Lia_ret:
	add  $16, %rsp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# caveats_ok(rdi = parent token data, rsi = child token data, rdx = depth) -> rax = 1|0.
# §5.5 check_delegation_caveats. An absent block means there is nothing to enforce.
	.type caveats_ok, @function
caveats_ok:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rsi, %r14                  # child token data
	mov  %rdx, %r15                  # depth
	lea  ka_deleg_caveats(%rip), %rsi
	mov  $18, %rdx
	call map_find                    # rdi = parent token data
	test %rax, %rax
	jz   .Lco_yes
	mov  %rax, %r12                  # caveats map
	# no_delegation
	mov  %r12, %rdi
	lea  ka_no_delegation(%rip), %rsi
	mov  $13, %rdx
	call map_find
	test %rax, %rax
	jz   .Lco_depth
	cmpb $0xf5, (%rax)               # CBOR true
	je   .Lco_no
.Lco_depth:
	# max_delegation_depth — denied when depth >= limit
	mov  %r12, %rdi
	lea  ka_max_deleg_depth(%rip), %rsi
	mov  $20, %rdx
	call map_find
	test %rax, %rax
	jz   .Lco_ttl
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx
	jnz  .Lco_no
	cmp  %rdx, %r15
	jae  .Lco_no
.Lco_ttl:
	# max_delegation_ttl — an infinite child exceeds any finite limit
	mov  %r12, %rdi
	lea  ka_max_deleg_ttl(%rip), %rsi
	mov  $18, %rdx
	call map_find
	test %rax, %rax
	jz   .Lco_yes
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx
	jnz  .Lco_no
	mov  %rdx, %rbx                  # limit
	mov  %r14, %rdi
	lea  ka_expires(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lco_no                     # child never expires → unbounded ttl
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx
	jnz  .Lco_no
	mov  %rdx, %r13                  # child expires_at
	mov  %r14, %rdi
	lea  ka_created(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lco_no
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx
	jnz  .Lco_no
	cmp  %rdx, %r13
	jb   .Lco_yes                    # already expired at birth — bounded by anything
	sub  %rdx, %r13
	cmp  %rbx, %r13
	ja   .Lco_no
.Lco_yes:
	mov  $1, %eax
	jmp  .Lco_ret
.Lco_no:
	xor  %eax, %eax
.Lco_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# link_temporal_ok(rdi = token data) -> rax = 1|0, against g_now (§5.5 `t`, sampled once).
#
# The CAP-6a REPRESENTABILITY test runs FIRST and is the whole point: an accessor that
# answers "nothing" for both an ABSENT field and a PRESENT-but-not-uint64 one collapses
# MALFORMED into ABSENT — and absent means "no expiry", so that reading hands an immortal
# capability to whoever sent the malformed value. Here the two are distinguishable by
# construction: map_find answers ABSENT, read_head's major answers REPRESENTABLE. CAP-6a
# covers THREE fields, and created_at is the one an audit shaped around expiry checks
# misses. (A bignum can only reach a peer as a major-type-6 tag and is refused at decode;
# what arrives here is the negative form, major type 1.)
	.type link_temporal_ok, @function
link_temporal_ok:
	push %rbx
	push %r12
	mov  %rdi, %r12
	lea  ka_created(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Llt_nb
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx
	jnz  .Llt_no
.Llt_nb:
	mov  %r12, %rdi
	lea  ka_notbefore(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Llt_exp
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx
	jnz  .Llt_no
	cmp  %rdx, g_now(%rip)
	jb   .Llt_no                     # now < not_before
.Llt_exp:
	mov  %r12, %rdi
	lea  ka_expires(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Llt_yes
	mov  %rax, %rdi
	call read_head
	test %rcx, %rcx
	jnz  .Llt_no
	# §5.6 CAP-6: expiry is an EXCLUSIVE upper bound — expired when now >= expires_at. This
	# pairs with ttl_ms:0 minting expires_at == created_at, which must be expired at every
	# observable instant rather than valid for one and racing.
	cmp  %rdx, g_now(%rip)
	jae  .Llt_no
.Llt_yes:
	mov  $1, %eax
	jmp  .Llt_ret
.Llt_no:
	xor  %eax, %eax
.Llt_ret:
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# verify_get_cap(rdi = exec data map) -> rax = 0 authorized, 1 rejected (403/401 sent).
# §5.2 capability-class + §5.5 delegation-chain verification.
#
# Walks capability → parent → … → root, validating EVERY link: content-hash integrity,
# revocation, grantee resolution, temporal validity (CAP-6a representability first), and the
# granter's signature. For every non-root link it additionally checks the parent linkage
# (parent.grantee == child.granter), §5.6 attenuation under §5.5a per-link granter frames,
# and the parent's delegation caveats. The ROOT's granter must be this peer — that check has
# not gone away, it has moved to the END of the walk where it belongs instead of standing in
# for the walk. A fail-closed root-trust gate answers about ten reject-direction chain
# vectors correctly for a reason unrelated to what they test, and refuses CAP-5/CAP-6/CAP-6a
# two gates before the mint they are named after.
# verify_multisig_granter(rdi = granter map, rsi = cap_hash ptr, rdx = included) -> rax = 0
# accept / 1 reject. §5.5 M3/M4/M6: threshold ≥ 2, N ≥ 2, 2 ≤ threshold ≤ N, parent null,
# signers distinct, THIS peer ∈ signers, and ≥ threshold distinct signers each hold a valid
# Ed25519 signature over the token hash. Fail-closed on any structural miss.
	.type verify_multisig_granter, @function
verify_multisig_granter:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5
	mov  %rsi, %r13                  # cap_hash
	mov  %rdx, %r12                  # included
	mov  %rdi, %rbx                  # granter map
	# threshold
	lea  ka_threshold(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvms_reject
	mov  %rax, %rdi
	call read_head                   # rdx = threshold
	mov  %rdx, g_ms_thresh(%rip)
	cmp  $2, %rdx
	jb   .Lvms_reject                # threshold < 2
	# (M3's root-only rule is enforced by the caller, against the TOKEN's `parent` field —
	# testing the GRANTER map for a `parent` key is vacuous, since {signers, threshold}
	# never carries one.)
	# signers array
	mov  %rbx, %rdi
	lea  ka_signers(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvms_reject
	mov  %rax, %rdi
	call read_head                   # rax=first elem, rcx=major, rdx=count
	cmp  $4, %rcx
	jne  .Lvms_reject
	mov  %rdx, %r15                  # N
	mov  %rax, %r14                  # signer cursor
	cmp  $2, %r15
	jb   .Lvms_reject                # N < 2
	cmp  $32, %r15
	ja   .Lvms_reject                # bound the scratch array
	mov  g_ms_thresh(%rip), %rax
	cmp  %r15, %rax
	ja   .Lvms_reject                # threshold > N
	# collect signer-hash pointers into g_ms_sigs[0..N)
	xor  %rbx, %rbx                  # i
.Lvms_collect:
	cmp  %r15, %rbx
	jae  .Lvms_collected
	mov  %r14, %rdi
	call get_text                    # rax = signer ptr (33)
	lea  g_ms_sigs(%rip), %rcx
	mov  %rax, (%rcx,%rbx,8)
	mov  %r14, %rdi
	call skip_value
	mov  %rax, %r14
	inc  %rbx
	jmp  .Lvms_collect
.Lvms_collected:
	# distinctness — reject if any two signers are equal
	xor  %rbx, %rbx                  # i
.Lvms_di:
	cmp  %r15, %rbx
	jae  .Lvms_distinct_ok
	lea  1(%rbx), %r14               # j = i+1
.Lvms_dj:
	cmp  %r15, %r14
	jae  .Lvms_di_next
	lea  g_ms_sigs(%rip), %rcx
	mov  (%rcx,%rbx,8), %rdi
	mov  (%rcx,%r14,8), %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lvms_reject                # duplicate signer
	inc  %r14
	jmp  .Lvms_dj
.Lvms_di_next:
	inc  %rbx
	jmp  .Lvms_di
.Lvms_distinct_ok:
	movq $0, g_ms_valid(%rip)
	movq $0, g_ms_local(%rip)
	xor  %rbx, %rbx                  # i
.Lvms_vloop:
	cmp  %r15, %rbx
	jae  .Lvms_counted
	lea  g_ms_sigs(%rip), %rcx
	mov  (%rcx,%rbx,8), %r14         # signer i ptr
	# local ∈ signers?
	mov  %r14, %rdi
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jz   .Lvms_notlocal
	movq $1, g_ms_local(%rip)
.Lvms_notlocal:
	# a valid signature by signer i over cap_hash?
	mov  %r12, %rdi
	mov  %r14, %rsi
	mov  %r13, %rdx
	call find_req_sig                # rax = 64-byte sig ptr | 0
	test %rax, %rax
	jz   .Lvms_vnext
	mov  %rax, g_ms_sigptr(%rip)
	# signer i public_key from its system/peer in included
	mov  %r12, %rdi
	mov  %r14, %rsi
	call included_find_by_key
	test %rax, %rax
	jz   .Lvms_vnext
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvms_vnext
	mov  %rax, %rdi
	lea  ka_pubkey(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvms_vnext
	mov  %rax, %rdi
	call get_text                    # rax = pubkey ptr
	mov  %rax, %rdi
	mov  %r13, %rsi
	mov  $33, %rdx
	mov  g_ms_sigptr(%rip), %rcx
	call ec_ed25519_verify
	test %eax, %eax
	jnz  .Lvms_vnext                 # invalid signature
	incq g_ms_valid(%rip)
.Lvms_vnext:
	inc  %rbx
	jmp  .Lvms_vloop
.Lvms_counted:
	cmpq $0, g_ms_local(%rip)
	je   .Lvms_reject                # THIS peer must be a co-signer
	mov  g_ms_valid(%rip), %rax
	cmp  g_ms_thresh(%rip), %rax
	jb   .Lvms_reject                # fewer than threshold valid signatures
	xor  %eax, %eax                  # accept
	jmp  .Lvms_ret
.Lvms_reject:
	mov  $1, %eax
.Lvms_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# verify_get_cap(rdi = exec data map) -> rax = 0 authorized, 1 rejected (error already sent).
# §5.2 cap-class (403 / 401 unresolvable_grantee) + §5.5 delegation-chain verification — the
# UNCHANGED inbound caller of verify_cap_rooted_at below: leaf grantee = the request AUTHOR,
# root granter = the LOCAL peer, `included` = the envelope's. It is the only place a verdict
# from the walk becomes a frame on the wire; the walk itself emits nothing (see below).
	.type verify_get_cap, @function
verify_get_cap:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5 pushes (odd) → align send_error/FFI calls
	mov  %rdi, %r15                  # exec data map
	mov  %r15, %rdi
	lea  k_capability(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgc_403
	mov  %rax, %rdi
	call get_text                    # rax = cap_hash ptr (33)
	cmp  $33, %rdx
	jne  .Lvgc_403
	mov  %rax, %r12                  # the presented capability hash
	# author (verify_get_auth already ensured present)
	mov  %r15, %rdi
	lea  k_author(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgc_403
	mov  %rax, %rdi
	call get_text
	mov  %rax, %r13                  # author ptr
	lea  b_req(%rip), %rdi
	lea  ka_included(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgc_403
	mov  %r12, %rdi                  # cap hash
	mov  %r13, %rsi                  # leaf grantee must be the author
	mov  %rax, %rdx                  # the envelope's included
	lea  g_peerid(%rip), %rcx        # rooted at US
	mov  g_peerid_len(%rip), %r8
	call verify_cap_rooted_at
	test %rax, %rax
	jz   .Lvgc_ret
	cmp  $2, %rax
	je   .Lvgc_grantee_401
.Lvgc_403:
	mov  $403, %rdi
	lea  ec_cap_denied(%rip), %rsi
	call send_error
	mov  $1, %eax
	jmp  .Lvgc_ret
.Lvgc_grantee_401:
	mov  $401, %rdi
	lea  ec_unresolvable_grantee(%rip), %rsi
	call send_error
	mov  $1, %eax
.Lvgc_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# verify_cap_rooted_at(rdi = leaf capability hash33, rsi = the identity hash the LEAF's
#   grantee must equal, rdx = the `included` map to resolve links out of, rcx = the peer_id
#   the ROOT's granter must resolve to, r8 = its length)
#   -> rax = 0 the chain verifies · 1 refuse (403 class) · 2 unresolvable grantee (401 class).
#
# R7 / §1.4 [MUST] (0.8.2.18) — THE SAME §5.5 WALK, PARAMETERIZED BY THE EXPECTED ROOT FRAME.
# verify_get_cap above is the unchanged caller (rooted at local, leaf = author, included =
# the envelope's). R9's reentry path (target_minted_relax) is the second caller: leaf grantee
# = US, root granter = the TARGET, included = the merged in-band bundle. §1.4 requires a
# presented credential to be "evaluated end to end in the granter's — the target's — frame",
# and §5.5's root-trust rule as written ("the single-sig root's granter must be the local
# peer") rejects every target-minted root outright. PARAMETERIZED, NOT FORKED: a second copy
# of a chain walk is a second copy that drifts.
#
# IT EMITS NOTHING, and that is recipe C15 rather than tidiness. The §5.2 401 carve-out
# (unresolvable grantee) is a VERDICT (rax = 2) here, never a frame: on the reentry path a
# failed clause "relaxes nothing" and the dispatch is decided on the handler grant alone, so
# a walk that wrote its own 401 would leak `unresolvable_grantee` out of a relaxation
# (cohort finding F89). Only verify_get_cap turns a verdict into a frame.
	.globl verify_cap_rooted_at
	.type verify_cap_rooted_at, @function
verify_cap_rooted_at:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5 pushes + 64 → FFI calls 16B-aligned
	sub  $64, %rsp                   # [0]=included [8]=leaf grantee [16]=cur hash [24]=depth
					 # [32]=ctd [40]=rootpid [48]=rootpid len [56]=rootlocal
	mov  %rdx, (%rsp)
	mov  %rsi, 8(%rsp)
	mov  %rdi, 16(%rsp)
	movq $0, 24(%rsp)
	movq $0, 32(%rsp)
	mov  %rcx, 40(%rsp)
	mov  %r8,  48(%rsp)
	movq $0, 56(%rsp)
	# Is the expected root frame OUR frame? Computed ONCE and named, because "changing what a
	# shared parameter MEANS re-scopes every check that reads it, and those readers are
	# listed nowhere" — R8's guard and the local-frame belt below both turn on it.
	cmp  g_peerid_len(%rip), %r8
	jne  .Lvcr_rl_done
	mov  %rcx, %rdi
	lea  g_peerid(%rip), %rsi
	mov  %r8, %rcx
	call memeq
	mov  %rax, 56(%rsp)
.Lvcr_rl_done:
	# §5.5 v7.76: `t` is sampled ONCE per verdict and never re-sampled per link — otherwise
	# the verdict depends on wall-clock drift within a single walk.
	call now_ms
	mov  %rax, g_now(%rip)
# ---------------------------------------------------------------- the walk
.Lvcr_walk:
	mov  (%rsp), %rdi
	mov  16(%rsp), %rsi
	call included_find_by_key
	test %rax, %rax
	jz   .Lvcr_403                   # capability_not_in_included
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvcr_403
	mov  %rax, %r12                  # td — this link's token data map
	# integrity: the link's data must hash to the hash we followed to reach it. A token whose
	# bytes were altered after signing no longer hashes to its key → 403.
	mov  %r12, %rdi
	call skip_value
	sub  %r12, %rax                  # data byte length
	lea  ta_token(%rip), %rdi
	mov  $23, %rsi
	mov  %r12, %rdx
	mov  %rax, %rcx
	lea  g_link_ch(%rip), %r8
	call ec_content_hash
	lea  g_link_ch(%rip), %rdi
	mov  16(%rsp), %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jz   .Lvcr_403                   # recomputed hash ≠ the key we followed → substituted
	# §6.9a — revocation is PER LINK: revoking an intermediate kills everything under it.
	mov  16(%rsp), %rdi
	call is_revoked
	test %rax, %rax
	jnz  .Lvcr_403
	# grantee present, 33 bytes, and resolving to a present system/peer — per link, not just
	# at the leaf. An unresolvable grantee is the §5.2 / PR-3 single-401 carve-out, NOT 403.
	mov  %r12, %rdi
	lea  ka_grantee(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvcr_403
	mov  %rax, %rdi
	call get_text
	cmp  $33, %rdx
	jne  .Lvcr_403
	mov  %rax, %r13                  # grantee ptr
	mov  (%rsp), %rdi
	mov  %r13, %rsi
	call included_find_by_key
	test %rax, %rax
	jz   .Lvcr_401
	mov  %rax, %rdi
	lea  k_type(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvcr_401
	mov  %rax, %rdi
	call get_text
	cmp  $11, %rdx
	jne  .Lvcr_401
	mov  %rax, %rdi
	lea  ta_peer(%rip), %rsi
	mov  $11, %rcx
	call memeq
	test %rax, %rax
	jz   .Lvcr_401
	# linkage: the LEAF is granted to the request author; every parent is granted to the
	# granter of the link below it (g_pgee carries that hash across the hop).
	mov  %r13, %rdi
	cmpq $0, 24(%rsp)
	jne  .Lvcr_link_parent
	mov  8(%rsp), %rsi               # author
	jmp  .Lvcr_link_cmp
.Lvcr_link_parent:
	lea  g_pgee(%rip), %rsi
.Lvcr_link_cmp:
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jz   .Lvcr_403                   # grantee_author_mismatch / broken chain linkage
	# temporal validity of THIS link (CAP-6a representability first)
	mov  %r12, %rdi
	call link_temporal_ok
	test %rax, %rax
	jz   .Lvcr_403
	# granter
	mov  %r12, %rdi
	lea  ka_granter(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvcr_403
	mov  %rax, %r13                  # granter value ptr
	mov  %r13, %rdi
	call read_head                   # rcx = major type
	cmp  $5, %rcx
	jne  .Lvcr_single_granter
	# §3.6 K-of-N multi-granter. M3 structural validity runs BEFORE any signature check, so a
	# violation surfaces as 403 capability_denied rather than as a signature failure.
	# Multi-sig is ROOT-ONLY: a multi-granter link carrying a parent is structurally invalid.
	mov  %r12, %rdi
	lea  ka_parent(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvcr_ms_root
	cmpb $0xf6, (%rax)               # CBOR null is "no parent"
	jne  .Lvcr_403
.Lvcr_ms_root:
	# A quorum root has no single granter peer_id, so §5.5a has no frame to canonicalize its
	# resource patterns against. Rather than invent one, a K-of-N root is accepted only when
	# it is the capability actually PRESENTED (depth 0), where no attenuation comparison is
	# needed. A chain whose ROOT is K-of-N is refused, and that limit is written here rather
	# than left to be discovered.
	cmpq $0, 24(%rsp)
	jne  .Lvcr_403
	# R8 / §1.4 [MUST] (0.8.2.19) — A MULTI-SIGNATURE ROOT NEVER RELAXES DIMENSION 4. In a
	# FOREIGN root frame the quorum arm is refused OUTRIGHT, before the quorum validation
	# runs: "minted by the target" means the target SOLELY minted it — a single-signature
	# root whose granter resolves to the target. A K-of-N root is a GROUP's authority.
	#
	# ⛔ A COMPOSITION BUG, NOT A CODING ERROR, and this peer's own parameter opens it:
	# verify_multisig_granter's M6 accepts a root when "THIS peer is among the signers and
	# has signed" — correct for a peer verifying its OWN group root in the LOCAL frame. R7
	# repurposes the frame, so a K-of-2 credential co-signed by the target would otherwise
	# pass and relax Dimension 4. The discriminating input is a CO-SIGNED root (tools/
	# pd2-test.c r8_*): planting this guard away must redden r8_quorum_refused_in_target_frame
	# while r8_quorum_verifies_in_local_frame (the antecedent) stays green.
	cmpq $0, 56(%rsp)
	je   .Lvcr_403
	mov  %r13, %rdi
	mov  16(%rsp), %rsi
	mov  (%rsp), %rdx
	call verify_multisig_granter
	test %rax, %rax
	jnz  .Lvcr_403
	jmp  .Lvcr_ok                    # quorum met — the chain terminates here
.Lvcr_single_granter:
	mov  %r13, %rdi
	call get_text
	cmp  $33, %rdx
	jne  .Lvcr_403
	mov  %rax, %r13                  # granter hash
	# signature over THIS link, by THIS link's granter
	mov  (%rsp), %rdi
	mov  %r13, %rsi
	call included_find_by_key
	test %rax, %rax
	jz   .Lvcr_403
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvcr_403
	mov  %rax, %rdi
	lea  ka_pubkey(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvcr_403
	mov  %rax, %rdi
	call get_text
	mov  %rax, %r14                  # granter pubkey (survives find_req_sig)
	mov  (%rsp), %rdi
	mov  %r13, %rsi
	mov  16(%rsp), %rdx
	call find_req_sig                # rax = 64-byte sig ptr | 0
	test %rax, %rax
	jz   .Lvcr_403                   # unsigned / forged
	mov  %r14, %rdi
	mov  16(%rsp), %rsi
	mov  $33, %rdx
	mov  %rax, %rcx
	call ec_ed25519_verify
	test %eax, %eax
	jnz  .Lvcr_403
	# this link's §5.5a frame = its granter's peer_id
	mov  (%rsp), %rdi
	mov  %r13, %rsi
	lea  g_pfr(%rip), %rdx
	lea  g_pfrlen(%rip), %rcx
	call peerid_of
	test %rax, %rax
	jz   .Lvcr_403
	# attenuation + caveats against the child we arrived from
	cmpq $0, 24(%rsp)
	je   .Lvcr_rootcheck
	mov  32(%rsp), %rdi              # ctd
	mov  %r12, %rsi
	call is_attenuated
	test %rax, %rax
	jz   .Lvcr_403
	mov  %r12, %rdi
	mov  32(%rsp), %rsi
	mov  24(%rsp), %rdx
	dec  %rdx
	call caveats_ok
	test %rax, %rax
	jz   .Lvcr_403
.Lvcr_rootcheck:
	mov  %r12, %rdi
	lea  ka_parent(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvcr_root
	cmpb $0xf6, (%rax)               # an explicit null parent is a root
	je   .Lvcr_root
	mov  %rax, %r14                  # parent hash value ptr
	# carry the child state across the hop: its data, its granter, and its frame
	mov  %r12, 32(%rsp)              # ctd = this link
	lea  g_pgee(%rip), %rdi
	mov  %r13, %rsi
	mov  $33, %rdx
	call mcpy
	lea  g_cfr(%rip), %rdi
	lea  g_pfr(%rip), %rsi
	mov  $128, %rdx
	call mcpy
	mov  g_pfrlen(%rip), %rax
	mov  %rax, g_cfrlen(%rip)
	mov  %r14, %rdi
	call get_text
	cmp  $33, %rdx
	jne  .Lvcr_403
	mov  %rax, 16(%rsp)              # cur = parent
	incq 24(%rsp)
	# §5.5 collect_authority_chain bounds depth at 64. chain_depth_check already answers 400
	# chain_depth_exceeded ahead of this walk, so this is the belt to that braces — it exists
	# so the loop cannot run unbounded if the walk is ever reached by another path.
	cmpq $64, 24(%rsp)
	ja   .Lvcr_403
	jmp  .Lvcr_walk
.Lvcr_root:
	# R7 / §5.5 ROOT TRUST, in the frame this walk was asked for: the chain must terminate
	# at a capability THE ROOT FRAME'S PEER granted — the local peer on the ordinary inbound
	# path, the TARGET on the §1.4 reentry path.
	#
	# ⚠ The tell for getting this wrong: "an implementation that passes its own peer id on
	# this path has an arm that LOOKS IMPLEMENTED AND DENIES EVERYTHING". Before this peer
	# had a chain walk at all, ~10 security chain vectors passed because it refused every
	# chain — this peer's own recorded green-for-the-wrong-reason case — so the local suite
	# drives BOTH arms (r7_*).
	#
	# In the LOCAL frame the original identity-hash compare is kept: it is the exact test that
	# frame has on hand, and keeping it is what makes the parameterization unable to widen the
	# default path. It is a BELT, not a measured check: peer_id and identity_hash are in
	# bijection over an ed25519 key, so deleting it reddens nothing by construction. The
	# peer_id compare below IS measured — delete it and r7_third_party_root_refused_in_target_
	# frame (wasm-wat's case 55, a chain minted by a THIRD peer walked in the target's frame)
	# goes red while its antecedent stays green.
	cmpq $0, 56(%rsp)
	je   .Lvcr_root_frame
	mov  %r13, %rdi
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jz   .Lvcr_403
.Lvcr_root_frame:
	# peerid_of wrote this link's granter peer_id to g_pfr above (its §5.5a frame), so the
	# root comparison needs no second derivation.
	mov  g_pfrlen(%rip), %rcx
	cmp  48(%rsp), %rcx
	jne  .Lvcr_403
	lea  g_pfr(%rip), %rdi
	mov  40(%rsp), %rsi
	call memeq
	test %rax, %rax
	jz   .Lvcr_403
.Lvcr_ok:
	xor  %eax, %eax                  # the chain verifies in the requested frame
	jmp  .Lvcr_ret
.Lvcr_403:
	mov  $1, %eax
	jmp  .Lvcr_ret
.Lvcr_401:
	mov  $2, %eax
.Lvcr_ret:
	add  $64, %rsp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# ═══════════════ §1.4's PD-2 gate on the outbound sub-dispatch seam ═══════════════
#
# ONE ARC, NOT TEN FUNCTIONS. Everything from here to check_outbound_sub_dispatch is one
# mechanism: §1.4's requirement that `check_permission` run with ALL FOUR dimensions BEFORE a
# locally-originated sub-dispatch leaves the peer, plus the two things that make it
# non-vacuous (§6.8's narrow scaffold grant, minted by mint_own_grant) and drivable (§7a.1's
# plural carriers, read by ent_list_field). Ported from the verified wasm-wat structure
# (src/dispatch.wat) so the three hand-authored ISA peers and the WAT peer read alike.
#
# ⛔ THE DEFECT IT CLOSES IS WIRE-INVISIBLE AND THE ORACLE DOES NOT SEE IT. §6.8: "the defect
# is wire-invisible, because both readings produce a well-formed response and differ only in
# which authority was consulted." The oracle's dispatch_outbound_reentry check going green is
# NOT evidence for any of this. tools/pd2-test.c is, and run-s2.sh reads its exit code and
# its case count.
#
# Scratch is process-global .bss (b_drel … g_sig_tab, below) for the reason the rest of this
# file uses globals: the peer forks per connection and a child serves ONE frame at a time.
# =====================================================================

# peer_relative_of(rdi = target ptr, rsi = len, rdx = out) -> rax = length written to out.
# R3 / §1.4 [MUST] (0.8.2.18) — Dimension 1's handler pattern (and the resource target derived
# from it) is the PEER-RELATIVE path of the target uri. §1.4 admits three spellings of one
# address — `system/tree`, `/{peer}/system/tree`, `entity://{peer}/system/tree` — and a grant
# names HANDLERS, which never carry a peer segment. "Leaving the substitute to the
# implementation is a silent-ALLOW divergence: one that is too permissive passes every probe."
#
# THE ORDER IS normalize scheme → test leading slash → test first segment → drop the slash
# (recipe C18), and THE TWO SPELLINGS ARE NOT ONE CONDITIONAL (C18(c)):
#   entity://X/p  the authority X is stripped UNCONDITIONALLY — it is the authority by URI
#                 grammar, not a segment that happens to look like a peer-id;
#   /X/p          the first segment is stripped ONLY IF it is peer-id-shaped, and the leading
#                 '/' comes off either way (keeping it yields an absolute value that matches no
#                 concrete grant — silent over-denial);
#   p             already peer-relative → itself.
# ⚠ The third arm is an EARLY RETURN, so f("system/protocol/connect") alone is an INERT test of
# the conditional strip (C1). tools/pd2-test.c pins all three arms separately (r3_*).
	.globl peer_relative_of
	.type peer_relative_of, @function
peer_relative_of:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rdi, %r12                  # p
	mov  %rsi, %r13                  # len
	mov  %rdx, %r14                  # out
	cmp  $9, %r13
	jb   .Lpro_noscheme
	mov  %r12, %rdi
	lea  s_entity_scheme(%rip), %rsi
	mov  $9, %rcx
	call memeq
	test %rax, %rax
	jz   .Lpro_noscheme
	add  $9, %r12
	sub  $9, %r13
	xor  %ebx, %ebx                  # the authority runs to the next '/'
.Lpro_auth:
	cmp  %r13, %rbx
	jae  .Lpro_empty                 # entity://X with no path → nothing peer-relative
	cmpb $0x2f, (%r12,%rbx)
	je   .Lpro_auth_end
	inc  %rbx
	jmp  .Lpro_auth
.Lpro_auth_end:
	lea  1(%rbx), %rax
	add  %rax, %r12
	sub  %rax, %r13
	jmp  .Lpro_copy
.Lpro_noscheme:
	test %r13, %r13
	jz   .Lpro_empty
	cmpb $0x2f, (%r12)
	jne  .Lpro_copy                  # already peer-relative — THE EARLY RETURN (C1)
	inc  %r12                        # absolute: drop the leading '/' first
	dec  %r13
	xor  %ebx, %ebx
.Lpro_seg:
	cmp  %r13, %rbx
	jae  .Lpro_seg_end
	cmpb $0x2f, (%r12,%rbx)
	je   .Lpro_seg_end
	inc  %rbx
	jmp  .Lpro_seg
.Lpro_seg_end:
	mov  %r12, %rdi
	mov  %rbx, %rsi
	call is_peer_id
	test %rax, %rax
	jz   .Lpro_copy                  # THE CONDITIONAL STRIP: not a peer-id → keep it
	cmp  %r13, %rbx
	jae  .Lpro_empty                 # "/{peer}" alone
	lea  1(%rbx), %rax
	add  %rax, %r12
	sub  %rax, %r13
.Lpro_copy:
	mov  %r14, %rdi
	mov  %r12, %rsi
	mov  %r13, %rdx
	call mcpy
	mov  %r13, %rax
	jmp  .Lpro_ret
.Lpro_empty:
	xor  %eax, %eax
.Lpro_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# grant_path_for(rdi = pattern ptr, rsi = len, rdx = out) -> rax = length of the store key.
# R4 / §6.8 — the store key of a handler's OWN grant, tolerant of the pattern arriving
# ABSOLUTE ("/{local}/P", what §6.6's tree walk answers, because store keys are absolute) or
# PEER-RELATIVE ("P", what R3 answers). Concatenating the wrong spelling yields a DOUBLED PEER
# SEGMENT whose lookup misses, fails closed as "no handler grant", and is indistinguishable at
# the wire from a genuine authority refusal; the local suite asserts both spellings map to one
# key (r4_*).
#
# Built in THIS PEER'S OWN STORE SPELLING (recipe C29): store keys here are ABSOLUTE —
# reg_store runs every path through canon_path, which writes "/{local}/" + path — so the key
# is "/{local}/system/capability/grants/{P}", byte-identical to what mint_own_grant's
# reg_store binds.
	.globl grant_path_for
	.type grant_path_for, @function
grant_path_for:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rdi, %r12                  # pattern
	mov  %rsi, %r13                  # len
	mov  %rdx, %r14                  # out
	mov  g_peerid_len(%rip), %rbx
	lea  2(%rbx), %rax               # "/" + pid + "/"
	cmp  %rax, %r13
	jb   .Lgpf_build
	cmpb $0x2f, (%r12)
	jne  .Lgpf_build
	lea  1(%r12), %rdi
	lea  g_peerid(%rip), %rsi
	mov  %rbx, %rcx
	call memeq
	test %rax, %rax
	jz   .Lgpf_build
	cmpb $0x2f, 1(%r12,%rbx)
	jne  .Lgpf_build
	lea  2(%rbx), %rax
	add  %rax, %r12
	sub  %rax, %r13
.Lgpf_build:
	movb $0x2f, (%r14)
	lea  1(%r14), %rdi
	lea  g_peerid(%rip), %rsi
	mov  g_peerid_len(%rip), %rdx
	call mcpy
	movb $0x2f, (%rax)
	lea  1(%rax), %rdi
	lea  p_cap_grants(%rip), %rsi
	mov  $25, %rdx
	call mcpy
	mov  %rax, %rdi
	mov  %r12, %rsi
	mov  %r13, %rdx
	call mcpy
	sub  %r14, %rax
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# extract_peer_of(rdi = target ptr, rsi = len, rdx = out (128), rcx = out-length ptr).
# R11 / §1.4 — target_peer = extract_peer(uri, local_peer_id): the schemed form's authority,
# or an absolute form's first segment when it is peer-id-shaped, else the LOCAL peer. The
# connection-remote fallback is NOT here — it belongs to the call site (serve_dispatch_
# outbound), because "the predicate has no business knowing about connections".
# Separate from derive_handler, which answers this for `data.uri` only in the schemed spelling.
	.globl extract_peer_of
	.type extract_peer_of, @function
extract_peer_of:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rdi, %r12
	mov  %rsi, %r13
	mov  %rdx, %r14
	mov  %rcx, %r15
	cmp  $9, %r13
	jb   .Lepo_noscheme
	mov  %r12, %rdi
	lea  s_entity_scheme(%rip), %rsi
	mov  $9, %rcx
	call memeq
	test %rax, %rax
	jz   .Lepo_noscheme
	add  $9, %r12
	sub  $9, %r13
	jmp  .Lepo_seg                   # the authority, unconditionally (C18(c))
.Lepo_noscheme:
	test %r13, %r13
	jz   .Lepo_local
	cmpb $0x2f, (%r12)
	jne  .Lepo_local                 # peer-relative → no peer in it
	inc  %r12
	dec  %r13
	call .Lepo_measure
	mov  %r12, %rdi
	mov  %rbx, %rsi
	call is_peer_id
	test %rax, %rax
	jz   .Lepo_local
	jmp  .Lepo_copy
.Lepo_seg:
	call .Lepo_measure
.Lepo_copy:
	test %rbx, %rbx
	jz   .Lepo_local
	cmp  $128, %rbx
	ja   .Lepo_local
	mov  %r14, %rdi
	mov  %r12, %rsi
	mov  %rbx, %rdx
	call mcpy
	mov  %rbx, (%r15)
	jmp  .Lepo_ret
.Lepo_local:
	mov  %r14, %rdi
	lea  g_peerid(%rip), %rsi
	mov  g_peerid_len(%rip), %rdx
	call mcpy
	mov  g_peerid_len(%rip), %rax
	mov  %rax, (%r15)
.Lepo_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret
.Lepo_measure:                           # rbx = length of the segment at r12 (to '/' or end)
	xor  %ebx, %ebx
.Lepo_ml:
	cmp  %r13, %rbx
	jae  .Lepo_md
	cmpb $0x2f, (%r12,%rbx)
	je   .Lepo_md
	inc  %rbx
	jmp  .Lepo_ml
.Lepo_md:
	ret

# ent_ch(rdi = value ptr) -> rax = its 33-byte content_hash ptr if the value DECODES as a
# nested entity ({data, type, content_hash: bstr(33)}), else 0. The decodability test R1
# needs, and the only one this substrate can ask: there is no typed decoder to fail, only a
# shape to check.
	.globl ent_ch
	.type ent_ch, @function
ent_ch:
	push %rbx
	mov  %rdi, %rbx
	call read_head
	cmp  $5, %rcx
	jne  .Lech_no
	mov  %rbx, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lech_no
	mov  %rbx, %rdi
	lea  k_type(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lech_no
	mov  %rbx, %rdi
	lea  k_chash(%rip), %rsi
	mov  $12, %rdx
	call map_find
	test %rax, %rax
	jz   .Lech_no
	mov  %rax, %rdi
	call read_head                   # rax = bytes, rcx = major, rdx = len
	cmp  $2, %rcx
	jne  .Lech_no
	cmp  $33, %rdx
	jne  .Lech_no
	jmp  .Lech_ret
.Lech_no:
	xor  %eax, %eax
.Lech_ret:
	pop  %rbx
	ret

# ent_list_field(rdi = params.data, rsi = plural key, rdx = its len, rcx = singular key,
#   r8 = its len, r9 = table (MAX_CRED slots × 16 B: {entity_ptr, content_hash_ptr}))
#   -> rax = member count; 0 means ABSENT.
#
# R1 / GUIDE-CONFORMANCE §7a.1 (0.8.2.19) — one reentry credential carrier read as an ARRAY of
# nested entities. The PLURAL key is read first; where it is absent the SINGULAR spelling is
# accepted as a LIST OF ONE. The reason the plural exists is in the core text: §1.4's
# multi-signature-root rule cannot be driven with a single-credential carrier, because "a
# K-of-N root is a GROUP's authority: its co-signers authorized it too".
#
# ⛔ THE SINGULAR FALLBACK IS TRANSITIONAL AND ITS EXIT CONDITION IS NAMED, AGAINST BOTH ORACLES
# (recipe C24). The PINNED oracle (78db4a9, executed set 7aa6f3de…) sends the SINGULAR names;
# entity-core-go HEAD sends the PLURAL ones. A plural-only peer reads the triple as absent
# under the pinned oracle, takes the ambient arm and refuses — measured on the `go` vanguard as
# 2 of 778 severities moving PASS → FAIL. Delete the fallback when tools/oracle-pin.env's `ref`
# names an oracle whose dispatch-outbound probe sends the plural carriers, AND NOT BEFORE.
#
# An array whose members do not ALL decode is ABSENT, never a silently shorter list: a short
# list would let a caller drop the one link the chain needs and have the peer answer on the
# remainder. THREE independent branches reach that answer — not an array · empty · a member
# that does not decode (plus the over-cap case) — and one malformed shape drives one branch,
# so the local suite has one input per branch, and its "shorter list" case is ONE GOOD MEMBER
# PLUS ONE BAD ONE (recipe C6: a one-member malformed array answers the empty list under both
# readings).
	.equ MAX_CRED, 8
	.globl ent_list_field
	.type ent_list_field, @function
ent_list_field:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	push %rbp
	sub  $8, %rsp                    # [0] = n
	mov  %rdi, %rbx                  # pd
	mov  %rcx, %r12                  # singular key
	mov  %r8,  %r13                  # singular len
	mov  %r9,  %r14                  # table
	call map_find                    # (pd, plural key, len)
	test %rax, %rax
	jz   .Lelf_singular
	mov  %rax, %rdi
	call read_head                   # rax = first member, rcx = major, rdx = n
	cmp  $4, %rcx
	jne  .Lelf_absent                # not an array
	test %rdx, %rdx
	jz   .Lelf_absent                # empty → absent
	cmp  $MAX_CRED, %rdx
	ja   .Lelf_absent                # over the cap → absent, never truncated
	mov  %rdx, (%rsp)
	mov  %rax, %r15                  # member cursor
	xor  %ebp, %ebp
.Lelf_l:
	cmp  (%rsp), %rbp
	jae  .Lelf_done
	mov  %r15, %rdi
	call ent_ch
	test %rax, %rax
	jz   .Lelf_absent                # a member that does not decode
	mov  %rbp, %rcx
	shl  $4, %rcx
	mov  %r15, (%r14,%rcx)
	mov  %rax, 8(%r14,%rcx)
	mov  %r15, %rdi
	call skip_value
	mov  %rax, %r15
	inc  %rbp
	jmp  .Lelf_l
.Lelf_done:
	mov  (%rsp), %rax
	jmp  .Lelf_ret
.Lelf_singular:
	# TRANSITIONAL — see the header. A list of one.
	mov  %rbx, %rdi
	mov  %r12, %rsi
	mov  %r13, %rdx
	call map_find
	test %rax, %rax
	jz   .Lelf_absent
	mov  %rax, %r15
	mov  %rax, %rdi
	call ent_ch
	test %rax, %rax
	jz   .Lelf_absent
	mov  %r15, (%r14)
	mov  %rax, 8(%r14)
	mov  $1, %eax
	jmp  .Lelf_ret
.Lelf_absent:
	xor  %eax, %eax
.Lelf_ret:
	add  $8, %rsp
	pop  %rbp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# merge_bundle(rdi = the envelope's `included` map | 0, rsi = credential entity, rdx = its
#   content hash, rcx = granter count, r8 = signature count) -> rax = b_bundle | 0 (too large).
# The granter and signature entities are read from g_gr_tab / g_sig_tab.
#
# R6 / GUIDE-CONFORMANCE §7a.2a — the merged in-band bundle the chain walk resolves links out
# of. The credential, its granters and its signatures arrive NESTED IN PARAMS (ratified shape
# (a)), not in envelope.included; §5.5 resolves chain links out of `included` BY HASH, so a
# verifier handed the bare envelope cannot resolve a single link and EVERY credential reads as
# invalid — the legitimate reentry is then refused.
#
# ⚠ A GREP CANNOT TELL YOU THIS IS RIGHT AND THE WIRE CANNOT EITHER: the validator also carries
# credential material in the parent envelope, so a peer that builds the bundle with the WRONG
# KEYS still passes the wire probe, working off a copy nobody put there (the `python` vanguard).
# Here the key discipline is ENFORCED, not trusted — §1.8 mechanism (b): included_find_by_key
# recomputes content_hash(type, data) at the single read site and a mis-keyed entry is a MISS,
# so the mis-keying failure mode is unrepresentable (recipe C8). The MERGE half is what the
# local suite pins (r6_*): drop the cap signature from the bundle and the chain must become
# unverifiable.
#
# ⛔ THE LOCAL PEER'S OWN IDENTITY IS A BUNDLE MEMBER (recipe C20). §5.5's per-link grantee
# check resolves the leaf's grantee — US — out of `included`, and nothing in R6's enumeration
# (envelope + credential + granters + signatures) is guaranteed to carry our system/peer. It is
# added HERE, not to the store, because the store route would also let an INBOUND cap rooted at
# us verify with its granter entity absent from `included` — a loosening nobody asked for.
#
# The in-band members are written FIRST: included_find_by_key answers the FIRST key match, so a
# params entity wins over an envelope entry under the same key. The map is NOT canonically
# ordered and MAY carry a duplicate key; it is never hashed and never emitted, and both readers
# over it scan linearly.
#
# ⚠ BOUNDED before the first byte is written, because the envelope half is caller-controlled:
# an over-size bundle answers 0 and the caller refuses (403) — authorizing against a bundle that
# did not fit would be deciding on links nobody supplied.
	.equ BUNDLE_CAP, 1048576
	.globl merge_bundle
	.type merge_bundle, @function
merge_bundle:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	sub  $48, %rsp                   # [0]=incl [8]=cred [16]=credch [24]=ngr [32]=nsig [40]=n
	mov  %rdi, (%rsp)
	mov  %rsi, 8(%rsp)
	mov  %rdx, 16(%rsp)
	mov  %rcx, 24(%rsp)
	mov  %r8,  32(%rsp)
	movq $0, 40(%rsp)
	xor  %r12d, %r12d                # envelope pairs start
	xor  %r13d, %r13d                # envelope pairs byte length
	test %rdi, %rdi
	jz   .Lmb_sized_env
	call read_head                   # rax = first pair, rcx = major, rdx = n
	cmp  $5, %rcx
	jne  .Lmb_sized_env              # not a map → contributes nothing
	cmp  $60000, %rdx
	ja   .Lmb_toobig
	mov  %rdx, 40(%rsp)
	mov  %rax, %r12
	mov  (%rsp), %rdi
	call skip_value
	sub  %r12, %rax
	mov  %rax, %r13
.Lmb_sized_env:
	# need = envelope pairs + (34 + span) per in-band member + our peer + header slack
	lea  128(%r13), %rbx
	add  g_peerdata_len(%rip), %rbx
	mov  8(%rsp), %rdi
	call skip_value
	sub  8(%rsp), %rax
	lea  34(%rbx,%rax), %rbx
	xor  %r14d, %r14d
.Lmb_size_gr:
	cmp  24(%rsp), %r14
	jae  .Lmb_size_sig0
	mov  %r14, %rcx
	shl  $4, %rcx
	lea  g_gr_tab(%rip), %rdx
	mov  (%rdx,%rcx), %rdi
	mov  %rdi, %r15
	call skip_value
	sub  %r15, %rax
	lea  34(%rbx,%rax), %rbx
	inc  %r14
	jmp  .Lmb_size_gr
.Lmb_size_sig0:
	xor  %r14d, %r14d
.Lmb_size_sig:
	cmp  32(%rsp), %r14
	jae  .Lmb_size_done
	mov  %r14, %rcx
	shl  $4, %rcx
	lea  g_sig_tab(%rip), %rdx
	mov  (%rdx,%rcx), %rdi
	mov  %rdi, %r15
	call skip_value
	sub  %r15, %rax
	lea  34(%rbx,%rax), %rbx
	inc  %r14
	jmp  .Lmb_size_sig
.Lmb_size_done:
	cmp  $BUNDLE_CAP, %rbx
	ja   .Lmb_toobig
	# ---- write ----
	lea  b_bundle(%rip), %r15
	mov  40(%rsp), %rsi
	add  24(%rsp), %rsi
	add  32(%rsp), %rsi
	add  $2, %rsi                    # + the credential + our own peer
	call w_map_hdr
	mov  16(%rsp), %rsi              # the credential, keyed by ITS content hash
	mov  $33, %rdx
	call w_bstr
	mov  8(%rsp), %rbx
	mov  %rbx, %rdi
	call skip_value
	sub  %rbx, %rax
	mov  %rbx, %rsi
	mov  %rax, %rdx
	call w_raw
	lea  g_gr_tab(%rip), %rdi
	mov  24(%rsp), %rsi
	call .Lmb_emit_tab
	lea  g_sig_tab(%rip), %rdi
	mov  32(%rsp), %rsi
	call .Lmb_emit_tab
	lea  g_identity_hash(%rip), %rsi # C20 — our own identity
	mov  $33, %rdx
	call w_bstr
	lea  ta_peer(%rip), %rdi
	lea  b_peerdata(%rip), %rsi
	mov  g_peerdata_len(%rip), %rdx
	lea  g_identity_hash(%rip), %rcx
	call w_entity
	mov  %r12, %rsi                  # the envelope's pairs, verbatim
	mov  %r13, %rdx
	call w_raw
	lea  b_bundle(%rip), %rax
	jmp  .Lmb_ret
.Lmb_toobig:
	xor  %eax, %eax
.Lmb_ret:
	add  $48, %rsp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret
.Lmb_emit_tab:                           # rdi = table, rsi = count; preserves r12/r13
	push %rbx
	push %r14
	push %rbp
	mov  %rdi, %rbx
	mov  %rsi, %rbp
	xor  %r14d, %r14d
.Lmbe_l:
	cmp  %rbp, %r14
	jae  .Lmbe_d
	mov  %r14, %rcx
	shl  $4, %rcx
	mov  8(%rbx,%rcx), %rsi          # key = the member's own content hash
	mov  $33, %rdx
	call w_bstr
	mov  %r14, %rcx
	shl  $4, %rcx
	mov  (%rbx,%rcx), %rdi
	push %rdi
	call skip_value
	pop  %rsi
	mov  %rax, %rdx
	sub  %rsi, %rdx
	call w_raw
	inc  %r14
	jmp  .Lmbe_l
.Lmbe_d:
	pop  %rbp
	pop  %r14
	pop  %rbx
	ret

# id_scope_ok(rdi = a scope MAP {include, exclude?}, rsi = id, rdx = len) -> rax = 1|0.
# §5.2 ID-scope match against an explicit scope map: `include` is required, `exclude` wins,
# "*" honoured — the same array_contains_star reading the inbound Dimension 4 uses
# (grants_permit). Split out because R9's relaxation hands the gate a `peers` scope lifted out
# of a CREDENTIAL, where there is no grant entry to look it up in; ONE matcher for both is what
# keeps the grant's Dimension 4 and the credential's relaxation from drifting apart.
	.globl id_scope_ok
	.type id_scope_ok, @function
id_scope_ok:
	push %rbx
	push %r12
	push %r13
	mov  %rdi, %rbx
	mov  %rsi, %r12
	mov  %rdx, %r13
	call read_head
	cmp  $5, %rcx
	jne  .Liso_no                    # not a scope map → matches nothing
	mov  %rbx, %rdi
	lea  ka_include(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Liso_no
	mov  %rax, %rdi
	mov  %r12, %rsi
	mov  %r13, %rdx
	call array_contains_star
	test %rax, %rax
	jz   .Liso_no
	mov  %rbx, %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Liso_yes
	mov  %rax, %rdi
	mov  %r12, %rsi
	mov  %r13, %rdx
	call array_contains_star
	test %rax, %rax
	jnz  .Liso_no
.Liso_yes:
	mov  $1, %eax
	jmp  .Liso_ret
.Liso_no:
	xor  %eax, %eax
.Liso_ret:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# target_minted_relax(rdi = merged bundle, rsi = credential hash33, rdx = target_peer, rcx =
#   its len) -> rax = 1 when EVERY clause holds (g_relaxp is then the relaxation), else 0.
#
# R9 / §1.4 — "what `peers` scope does this credential relax Dimension 4 to, if any."
# FAILING A CLAUSE RELAXES NOTHING. It is NOT an error and it does NOT refuse the dispatch —
# "a credential failing any of these is not presented authority, and the sub-dispatch is
# decided on the handler's grant alone, unrelaxed."
#
# THE BOOLEAN AND THE SCOPE ARE SEPARATE ON PURPOSE. g_relaxp = 0 is a legitimate RESULT —
# "relaxes to the granter", the ordinary reentry shape "you may dispatch back to me" — so a lone
# pointer return would collapse it into "relaxes nothing": the absent-vs-present conflation in
# the direction that REFUSES A VALID REENTRY.
#
# The clauses:
#   1  target_peer != local_peer. ⚠ UNOBSERVABLE WITH A FOREIGN-MINTED FIXTURE (recipe C4): at
#      target == local the root frame is local too, so root trust already refuses a foreign
#      chain. The discriminating fixture is a SELF-MINTED credential that VERIFIES in the local
#      frame (r9_self_minted_*, with its antecedent — C26(b)).
#   2  the chain verifies END TO END IN THE TARGET'S FRAME (R7), which also refuses a
#      multi-signature root there (R8). The walk's 401 is a VERDICT, not a frame, so an
#      unresolvable per-link grantee reads as "relaxes nothing" and cannot leak out as
#      `401 unresolvable_grantee` (recipe C15, cohort F89).
#   3  not revoked — DISCHARGED INSIDE CLAUSE 2, and said so here rather than re-checked
#      (recipe C27): the walk checks revocation PER LINK, the leaf included (is_revoked). A
#      second check site would be a dead guard whose removal reddens nothing (the C3 shape).
#   4  the LEAF's grantee resolves to the LOCAL peer — that is what passing our identity hash
#      as the walk's leaf-grantee argument asserts at depth 0; the walk also requires it to
#      resolve to a present system/peer (C20 puts ours in the bundle).
#   5  the credential carries at least one grant entry, or there is nothing to relax TO.
# The relaxation VALUE is that entry's `peers` scope, or ABSENT → the granter, i.e. the target.
#
# ⚠ ONE [MUST] IS DELIBERATELY ABSENT. §1.4 also requires a relaxing credential to "authorize
# the request on its own four dimensions". NO peer in the cohort implements it, and adding it
# unilaterally would partition the cohort — the mistake entity-core-py already corrected this
# repo on. Registered upstream as F86 (recipe C5); it lands when the cohort moves together.
	.globl target_minted_relax
	.type target_minted_relax, @function
target_minted_relax:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5 → FFI (inside the walk) aligned
	mov  %rdi, %rbx                  # bundle
	mov  %rsi, %r12                  # credential hash
	mov  %rdx, %r13                  # target_peer
	mov  %rcx, %r14                  # its len
	movq $0, g_relaxp(%rip)
	# 1 — nothing to relax when the target IS us.
	cmp  g_peerid_len(%rip), %r14
	jne  .Ltmr_c2
	mov  %r13, %rdi
	lea  g_peerid(%rip), %rsi
	mov  %r14, %rcx
	call memeq
	test %rax, %rax
	jnz  .Ltmr_no
.Ltmr_c2:
	# 2 (+3 +4) — the walk, rooted at the TARGET, leaf granted to US.
	mov  %r12, %rdi
	lea  g_identity_hash(%rip), %rsi
	mov  %rbx, %rdx
	mov  %r13, %rcx
	mov  %r14, %r8
	call verify_cap_rooted_at
	test %rax, %rax
	jnz  .Ltmr_no
	# 5 — at least one grant entry.
	mov  %rbx, %rdi
	mov  %r12, %rsi
	call included_find_by_key
	test %rax, %rax
	jz   .Ltmr_no
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Ltmr_no
	mov  %rax, %rdi
	lea  ka_grants(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Ltmr_no
	mov  %rax, %rdi
	call read_head                   # rax = first entry, rcx = major, rdx = n
	cmp  $4, %rcx
	jne  .Ltmr_no
	test %rdx, %rdx
	jz   .Ltmr_no
	mov  %rax, %r15
	mov  %rax, %rdi
	call read_head
	cmp  $5, %rcx
	jne  .Ltmr_no
	# The VALUE: the entry's `peers`, or absent → 0 meaning "the target". §1.4 on why the
	# default must be the target and not the dispatcher: evaluated in the dispatcher's frame,
	# "the arm REFUSES EVERY CREDENTIAL IT EXISTS TO ACCEPT", a target-minted grant ordinarily
	# carrying no `peers` field at all.
	mov  %r15, %rdi
	lea  ka_peers(%rip), %rsi
	mov  $5, %rdx
	call map_find
	mov  %rax, g_relaxp(%rip)
	mov  $1, %eax
	jmp  .Ltmr_ret
.Ltmr_no:
	movq $0, g_relaxp(%rip)
	xor  %eax, %eax
.Ltmr_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# check_outbound_sub_dispatch(rdi = the EXECUTING handler's own grant (token data map),
#   rsi = args block: [0] handler pattern [8] len · [16] operation [24] len · [32] resource
#   target [40] len · [48] target_peer [56] len · [64] have-relaxation (0/1) · [72] the
#   relaxation scope map, 0 meaning "the target itself") -> rax = 1 allow | 0 refuse.
#
# R10 / §1.4 "The enforcement point" [MUST] (0.8.2.17, corrected 0.8.2.19) — check_permission
# with ALL FOUR DIMENSIONS, on the handler's OWN grant (§6.8), in the LOCAL frame, BEFORE the
# sub-dispatch leaves the peer. A PURE predicate (recipe C12, ruby's shape): the store reads,
# the clock and the revocation read all belong to the caller, which is what makes every row of
# the local suite drivable with no store and no socket.
#
# ONE GATE AND ONE EXEMPTION. The handler's grant is the gate on all four dimensions; a valid
# capability minted BY THE TARGET relaxes Dimension 4 and ONLY Dimension 4. "The target answers
# WHERE; the handler's grant still answers WHAT." The relaxation is consulted at Dimension 4 and
# nowhere else, after 1–3 have passed, so no credential can stand in for Dimensions 1–3.
#
# ⭐ THE DISCRIMINATING VECTOR: "a VALID CREDENTIAL presented to a handler whose own grant does
# NOT cover the request → MUST refuse." ⛔ AND ONE BYPASS ROW IS NOT ENOUGH — there is one PER
# DIMENSION in the local suite (recipe C2/C16), each with a positive antecedent through the SAME
# call (C26): the resource target is derived from the same peer-relative target as the handler
# pattern, so a gate missing Dimension 1 entirely still answers every operation-shaped bypass.
#
# The dimension→matcher mapping is §3.6's NORMATIVE one (recipe C23), not this peer's inbound
# convention: `handlers` and `resources` are PATH-scope (patterns_cover_local — canon + segment
# cover, both frames local, plus the §5.4 unmatchable-exclude rule); `operations` and `peers`
# are ID-scope (array_contains_star, literal or "*"). (The inbound grants_permit matches
# `handlers` include with the ID matcher; logged as A-ASM-021, not fixed inside this sweep.)
	.globl check_outbound_sub_dispatch
	.type check_outbound_sub_dispatch, @function
check_outbound_sub_dispatch:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	push %rbp
	sub  $8, %rsp                    # [0] = current exclude array | 0
	mov  %rsi, %rbx                  # args
	lea  ka_grants(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcos_no
	mov  %rax, %rdi
	call read_head
	cmp  $4, %rcx
	jne  .Lcos_no
	mov  %rax, %r12                  # grant entry cursor
	mov  %rdx, %r13                  # remaining
.Lcos_loop:
	test %r13, %r13
	jz   .Lcos_no
	# ---- Dimension 1 — `handlers` vs the PEER-RELATIVE target pattern (R3), PATH-scope ----
	mov  %r12, %rdi
	lea  ka_handlers(%rip), %rsi
	mov  $8, %rdx
	mov  $0, %rbp                    # dimension offset into args: 0 = handler pattern
	call .Lcos_path_dim
	test %rax, %rax
	jz   .Lcos_next
	# ---- Dimension 2 — `operations` vs the operation relayed, ID-scope ----
	mov  %r12, %rdi
	lea  ka_operations(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcos_next
	mov  %rax, %r14
	mov  %r14, %rdi
	lea  ka_include(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcos_next
	mov  %rax, %rdi
	mov  16(%rbx), %rsi
	mov  24(%rbx), %rdx
	call array_contains_star
	test %rax, %rax
	jz   .Lcos_next
	mov  %r14, %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcos_d3
	mov  %rax, %rdi
	mov  16(%rbx), %rsi
	mov  24(%rbx), %rdx
	call array_contains_star
	test %rax, %rax
	jnz  .Lcos_next
.Lcos_d3:
	# ---- Dimension 3 — `resources` vs system/handler/{rel}, PATH-scope ----
	mov  %r12, %rdi
	lea  ka_resources(%rip), %rsi
	mov  $9, %rdx
	mov  $32, %rbp                   # args offset 32 = resource target
	call .Lcos_path_dim
	test %rax, %rax
	jz   .Lcos_next
	# ---- Dimension 4 — `peers` vs target_peer. An ABSENT `peers` defaults to
	# {include:[local_peer_id]} and IS STILL CHECKED: §1.4 forbids concluding from the inbound
	# path's invariant that the dimension is inert — skipping it "authorizes a foreign
	# namespace under a grant nobody scoped for one."
	mov  %r12, %rdi
	lea  ka_peers(%rip), %rsi
	mov  $5, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcos_d4_default
	mov  %rax, %rdi
	mov  48(%rbx), %rsi
	mov  56(%rbx), %rdx
	call id_scope_ok
	test %rax, %rax
	jnz  .Lcos_yes
	jmp  .Lcos_relax
.Lcos_d4_default:
	mov  56(%rbx), %rcx
	cmp  g_peerid_len(%rip), %rcx
	jne  .Lcos_relax
	mov  48(%rbx), %rdi
	lea  g_peerid(%rip), %rsi
	call memeq
	test %rax, %rax
	jnz  .Lcos_yes
.Lcos_relax:
	# ...or the target-minted relaxation covers it. CONSULTED HERE AND ONLY HERE.
	cmpq $0, 64(%rbx)
	je   .Lcos_next
	mov  72(%rbx), %rdi
	test %rdi, %rdi
	jz   .Lcos_yes                   # peers absent on the credential → the target → allow
	mov  48(%rbx), %rsi
	mov  56(%rbx), %rdx
	call id_scope_ok
	test %rax, %rax
	jnz  .Lcos_yes
.Lcos_next:
	mov  %r12, %rdi
	call skip_value
	mov  %rax, %r12
	dec  %r13
	jmp  .Lcos_loop
.Lcos_yes:
	mov  $1, %eax
	jmp  .Lcos_ret
.Lcos_no:
	xor  %eax, %eax
.Lcos_ret:
	add  $8, %rsp
	pop  %rbp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret
# .Lcos_path_dim — rdi = grant entry, rsi/rdx = dimension key, rbp = args offset of the subject
# (0 handler pattern · 32 resource target), rbx = args. -> rax = 1 the dimension passes.
# PATH-scope, both frames local: the include must cover the subject; an exclude that is
# UNMATCHABLE (§5.4 sentinel) excludes everything — on the GRANT arm the sentinel denies — and an
# exclude that covers the subject refuses.
.Lcos_path_dim:
	call map_find
	test %rax, %rax
	jz   .Lcpd_no
	mov  %rax, %r14                  # the scope map
	mov  %r14, %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	mov  %rax, 8(%rsp)               # [0] of the caller's frame (one return address above)
	test %rax, %rax
	jz   .Lcpd_inc
	mov  %rax, %rdi
	lea  g_peerid(%rip), %rsi
	mov  g_peerid_len(%rip), %rdx
	call excl_unmatchable
	test %rax, %rax
	jnz  .Lcpd_no
.Lcpd_inc:
	mov  %r14, %rdi
	lea  ka_include(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lcpd_no
	mov  %rax, %rdi
	mov  (%rbx,%rbp), %rsi
	mov  8(%rbx,%rbp), %rdx
	call patterns_cover_local
	test %rax, %rax
	jz   .Lcpd_no
	mov  8(%rsp), %rdi
	test %rdi, %rdi
	jz   .Lcpd_yes
	mov  (%rbx,%rbp), %rsi
	mov  8(%rbx,%rbp), %rdx
	call patterns_cover_local
	test %rax, %rax
	jnz  .Lcpd_no
.Lcpd_yes:
	mov  $1, %eax
	ret
.Lcpd_no:
	xor  %eax, %eax
	ret

# mint_own_grant(rdi = handler pattern cstr, rsi = 1 narrow | 0 empty) — R14 / §6.8: mint and
# bind the handler's OWN grant at system/capability/grants/{pattern}, plus its §3.5 signature
# at system/signature/{hex(hash)} (the pair serve_register writes, so anything that walks this
# grant AS A CHAIN resolves its root signature instead of failing closed on a missing one).
#
# R14 IS A CREATE, NOT A NARROW (recipe C19): before this sweep NO built-in handler here had a
# grant entity at all — system/capability/grants/{pattern} was written only by serve_register.
#
# A TABLE, NOT A SPECIAL CASE: EMPTY grants for a handler that never dispatches onward
# (system/validate/echo), and for system/validate/dispatch-outbound the NARROW grant
# GUIDE-CONFORMANCE §7a.1's scaffold contract requires:
#     handlers   = {include:["system/validate/echo"]}
#     resources  = {include:["system/handler/system/validate/echo"]}
#     operations = {include:["echo"]}
#     peers      = ABSENT
# ⭐ `peers` ABSENT IS THE LOAD-BEARING LINE (recipe C28): Dimension 4 then defaults to
# {include:[local]} and is still checked, which is what makes a target-minted credential the
# only way a FOREIGN target passes — i.e. what makes the exemption observable at all. Writing
# peers = {include:["*"]} leaves every gate row green with the dimension silently unmeasured.
# ⚠ AN EMPTY GRANT AND A WIDE GRANT FAIL IN OPPOSITE DIRECTIONS AND BOTH LOOK FINE: empty → the
# legitimate reentry is refused (loud); WIDE → consulting the grant and skipping it give the same
# answer on every input, the BYPASS rows cannot fire, and a bypass reads as conformant. The
# second is the one that ships.
#
# ⛔ CALLED AFTER THE IDENTITY EXISTS (recipe C32). The grant names granter/grantee = our
# identity hash and is signed with our seed; seed_dispatch_entities (its only caller) runs per
# connection from conn_serve, which host.s reaches only after ec_ed25519_seed_to_pubkey,
# ec_peerid_format and peer_bootstrap. Move this call ahead of those and it mints a grant
# granted by all zeroes that EXISTS, satisfies §6.8's "never absent", and authorizes nothing —
# which is why serve_dispatch_outbound refuses a grant whose granter is not us (R5).
	.type mint_own_grant, @function
mint_own_grant:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5 → FFI aligned
	mov  %rdi, %r12                  # pattern cstr
	mov  %rsi, %r13                  # narrow?
	call now_ms
	mov  %rax, %rbx                  # created_at
	# token data {grants, grantee, granter, created_at} — the same shape and canonical key
	# order serve_register's WRITE 3 uses.
	lea  b_og_data(%rip), %r15
	mov  $4, %sil
	call w_map
	lea  ka_grants(%rip), %rdi
	call w_cstr
	test %r13, %r13
	jz   .Lmog_empty
	mov  $1, %sil
	call w_arr
	mov  $3, %sil                    # canonical: handlers(8) < resources(9) < operations(10)
	call w_map
	lea  ka_handlers(%rip), %rdi
	lea  s_pat_echo(%rip), %rsi
	call .Lmog_scope1
	lea  ka_resources(%rip), %rdi
	lea  s_iface_echo(%rip), %rsi
	call .Lmog_scope1
	lea  ka_operations(%rip), %rdi
	lea  va_echo(%rip), %rsi
	call .Lmog_scope1
	jmp  .Lmog_parties
.Lmog_empty:
	xor  %esi, %esi
	call w_arr                       # []
.Lmog_parties:
	lea  ka_grantee(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_granter(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_created(%rip), %rdi
	call w_cstr
	mov  %rbx, %rsi
	call w_uint
	lea  b_og_data(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx
	lea  ta_token(%rip), %rdi
	mov  $23, %rsi
	lea  b_og_data(%rip), %rdx
	lea  og_ch(%rip), %r8
	call mk_entity                   # rax = entlen, entity in b_ent_scratch
	mov  %rax, %r14
	mov  %r12, %rdi
	call strlen
	lea  p_cap_grants(%rip), %rdi
	mov  $25, %rsi
	mov  %r12, %rdx
	mov  %rax, %rcx
	call pcat                        # rax = b_hpath, rdx = len
	mov  %rax, %rdi
	mov  %rdx, %rsi
	lea  b_ent_scratch(%rip), %rdx
	mov  %r14, %rcx
	call reg_store
	# ---- its signature {signer, target, algorithm, signature} ----
	lea  g_seed(%rip), %rdi
	lea  og_ch(%rip), %rsi
	mov  $33, %rdx
	lea  og_sig(%rip), %rcx
	call ec_ed25519_sign
	lea  b_og_sig(%rip), %r15
	mov  $4, %sil
	call w_map
	lea  ka_signer(%rip), %rdi
	call w_cstr
	lea  g_identity_hash(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_target(%rip), %rdi
	call w_cstr
	lea  og_ch(%rip), %rsi
	mov  $33, %rdx
	call w_bstr
	lea  ka_algo(%rip), %rdi
	call w_cstr
	lea  v_ed25519(%rip), %rdi
	call w_cstr
	lea  ka_sig(%rip), %rdi
	call w_cstr
	lea  og_sig(%rip), %rsi
	mov  $64, %rdx
	call w_bstr
	lea  b_og_sig(%rip), %rax
	mov  %r15, %rcx
	sub  %rax, %rcx
	lea  ta_sig(%rip), %rdi
	mov  $16, %rsi
	lea  b_og_sig(%rip), %rdx
	lea  og_sig_ch(%rip), %r8
	call mk_entity
	mov  %rax, %r14
	lea  og_ch(%rip), %rdi
	lea  b_hex(%rip), %rsi
	call hexenc
	lea  p_sig_slash(%rip), %rdi
	mov  $17, %rsi
	lea  b_hex(%rip), %rdx
	mov  $66, %rcx
	call pcat
	mov  %rax, %rdi
	mov  %rdx, %rsi
	lea  b_ent_scratch(%rip), %rdx
	mov  %r14, %rcx
	call reg_store
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret
.Lmog_scope1:                            # rdi = dimension key cstr, rsi = the one value cstr
	push %rsi                        # → key: {include: [value]}
	call w_cstr
	mov  $1, %sil
	call w_map
	lea  ka_include(%rip), %rdi
	call w_cstr
	mov  $1, %sil
	call w_arr
	pop  %rdi
	call w_cstr
	ret

# =====================================================================
# is_peer_id(rdi = ptr, rsi = len) -> rax = 1 if len >= 46 and every byte is in the Base58
# alphabet (§5.4 is_peer_id: Base58(key_type||hash_type||digest), 46 chars is the minimum
# for the smallest supported algorithm — Ed25519+SHA-256), else 0. Used by extract_peer
# (derive_handler below) to decide whether a uri's first path segment is a real peer id.
	.globl is_peer_id
	.type is_peer_id, @function
is_peer_id:
	cmp  $46, %rsi
	jb   .Lipi_no
	push %rbx
	push %r12
	push %r13
	push %r14
	mov  %rdi, %r12                  # ptr
	mov  %rsi, %r13                  # len
	xor  %r14d, %r14d                # i
.Lipi_loop:
	cmp  %r13, %r14
	jae  .Lipi_yes
	movzbl (%r12,%r14), %ebx
	lea  s_base58_alpha(%rip), %rdx
	xor  %eax, %eax
.Lipi_scan:
	cmp  $58, %eax
	jae  .Lipi_no_pop
	cmpb %bl, (%rdx,%rax)
	je   .Lipi_found
	inc  %eax
	jmp  .Lipi_scan
.Lipi_found:
	inc  %r14
	jmp  .Lipi_loop
.Lipi_no_pop:
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	xor  %eax, %eax
	ret
.Lipi_yes:
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	mov  $1, %eax
	ret
.Lipi_no:
	xor  %eax, %eax
	ret

# =====================================================================
# derive_handler(rdi = exec data map) — set g_handler_ptr/g_handler_len to the request's
# target handler, parsed from data.uri by stripping the "entity://<peer_id>/" prefix (scheme
# + authority). Falls back to system/tree when uri is absent or lacks the scheme, so the
# get path (uri = entity://<peer>/system/tree) and unrouted ops both scope-check the real
# handler namespace instead of a hardcoded one. Closes handler_scope_denied.
# Also sets g_target_peer_ptr/g_target_peer_len (§5.2 extract_peer, F-peers): the uri's first
# path segment when it validates as a real peer id (is_peer_id above), else the default —
# this peer's own g_peerid/g_peerid_len — exactly extract_peer's local-peer fallback. Every
# early-return path below leaves that default in place, matching extract_peer's short-form/
# no-scheme/no-slash cases (all of which mean "no peer prefix" -> local peer).
	.globl derive_handler
	.type derive_handler, @function
derive_handler:
	push %rbx
	push %r12
	push %r13
	push %r14
	lea  va_systree(%rip), %rax       # default handler = system/tree
	mov  %rax, g_handler_ptr(%rip)
	movq $11, g_handler_len(%rip)
	lea  g_peerid(%rip), %rax         # default target_peer = local peer id
	mov  %rax, g_target_peer_ptr(%rip)
	mov  g_peerid_len(%rip), %rax
	mov  %rax, g_target_peer_len(%rip)
	lea  k_uri(%rip), %rsi
	mov  $3, %rdx
	call map_find                     # rdi = exec (preserved)
	test %rax, %rax
	jz   .Ldh_ret
	mov  %rax, %rdi
	call get_text                     # rax = uri ptr, rdx = uri len
	mov  %rax, %r12
	mov  %rdx, %r13
	cmp  $9, %r13                     # "entity://" = 9 bytes
	jb   .Ldh_ret
	mov  %r12, %rdi
	lea  s_entity_scheme(%rip), %rsi
	mov  $9, %rcx
	call memeq
	test %rax, %rax
	jz   .Ldh_ret
	lea  9(%r12), %rbx                # cursor past the scheme
	mov  %rbx, %r14                   # first-segment start (candidate target_peer)
	mov  %r13, %r12
	sub  $9, %r12                     # remaining len (the "<peer>/<handler>" authority+path)
.Ldh_scan:
	test %r12, %r12
	jz   .Ldh_ret                     # no '/', keep defaults (handler + target_peer)
	cmpb $0x2f, (%rbx)
	je   .Ldh_found
	inc  %rbx
	dec  %r12
	jmp  .Ldh_scan
.Ldh_found:
	# candidate peer-id segment = [r14, rbx) — validate before adopting it as target_peer
	# (extract_peer only trusts a first segment that is_peer_id).
	mov  %rbx, %rax
	sub  %r14, %rax                   # segment length
	mov  %r14, %rdi
	mov  %rax, %rsi
	call is_peer_id
	test %rax, %rax
	jz   .Ldh_not_peer
	mov  %r14, g_target_peer_ptr(%rip)
	mov  %rbx, %rax
	sub  %r14, %rax
	mov  %rax, g_target_peer_len(%rip)
.Ldh_not_peer:
	inc  %rbx                         # skip the '/'
	dec  %r12
	mov  %rbx, g_handler_ptr(%rip)
	mov  %r12, g_handler_len(%rip)
.Ldh_ret:
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# uri_targets_local(rdi = exec data map) -> rax = 0 local / 1 foreign (400 already sent).
#
# §1.4 / §6.5 step 3 — the ADDRESS gate, and it is the companion of derive_handler directly
# above: that routine strips "entity://<peer_id>/" UNCONDITIONALLY, which IS the bug. §6.5
# step 3 forbids exactly that route — drop a FOREIGN peer id, resolve OUR handler at the
# remaining path, and let §5.2 Dimension 4 decide — because the presented grant's `peers`
# scope then authorizes a foreign namespace. Measured before this gate: status 200, the live
# foreign-namespace privilege escalation.
#
# The refusal is on the ADDRESS, so it is 400 invalid_request and never 403/404: a 404 would
# assert "this peer has no such handler", which is false of a peer that HAS it and is
# refusing the address, and a 403 would make it an authz verdict when no capability question
# was asked. Called from `dispatch` before the op ladder — i.e. before this peer resolves
# anything — since the ladder is where an asm peer's handler resolution actually happens.
#
# derive_handler defaults g_target_peer_* to our own peer id whenever the uri is absent,
# carries no "entity://" scheme, or has no peer-id-shaped first segment, so every one of
# those passes the gate untouched — hello/authenticate carry no uri and are unaffected. Only
# a first segment that is_peer_id accepts can ever differ from ours, which is what makes
# this a gate on a real foreign address rather than on a malformed one.
	.type uri_targets_local, @function
uri_targets_local:
	push %rbx                        # 1 push (odd) → 16B-align the send_error call
	call derive_handler              # rdi = exec (→ g_target_peer_ptr/len)
	mov  g_target_peer_len(%rip), %rax
	cmp  g_peerid_len(%rip), %rax
	jne  .Lutl_foreign               # lengths differ → not us
	mov  g_target_peer_ptr(%rip), %rdi
	lea  g_peerid(%rip), %rsi
	mov  %rax, %rcx
	call memeq
	test %rax, %rax
	jz   .Lutl_foreign
	xor  %eax, %eax                  # local
	pop  %rbx
	ret
.Lutl_foreign:
	mov  $400, %rdi
	lea  ec_invalid_request(%rip), %rsi
	call send_error
	mov  $1, %eax
	pop  %rbx
	ret

# =====================================================================
# verify_get_scope(rdi = exec data map) -> rax = 0 authorized, 1 rejected (403 sent).
# §5.2 grant-scope stage, after verify_get_cap: the presented token must carry a grant that
# permits (operation, handler [from uri], resource-target). No matching grant → 403
# capability_denied (default-deny).
	.type verify_get_scope, @function
verify_get_scope:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5 (odd) → align send_error
	mov  %rdi, %r15                  # exec
	# §6.3's handler-level check needs the SAME token this stage authorized against, and
	# the handler runs after this function has returned. Cleared first: an open-grants run
	# presents no capability at all, and a stale pointer from an earlier request on this
	# connection would be a check against somebody else's authority.
	movq $0, g_tok_data(%rip)
	# derive the request's handler namespace from data.uri (→ g_handler_ptr/len).
	call derive_handler              # rdi = exec
	# capability → token → token data map
	mov  %r15, %rdi
	lea  k_capability(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgsc_ok                   # (verify_get_cap already enforced presence)
	mov  %rax, %rdi
	call get_text
	mov  %rax, %rbx                  # cap hash
	lea  b_req(%rip), %rdi
	lea  ka_included(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgsc_ok
	mov  %rax, %rdi
	mov  %rbx, %rsi
	call included_find_by_key
	test %rax, %rax
	jz   .Lvgsc_ok
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgsc_ok
	mov  %rax, %r14                  # token data map
	mov  %r14, g_tok_data(%rip)
	# ---- §5.5a frame for the DISPATCH surface: the presented cap's own granter ----
	# Derived here rather than assumed to be the local peer — they are byte-identical for
	# every self-issued capability, which is exactly why framing against the verifier stays
	# latent until a foreign-granted cap arrives.
	mov  %r14, %rdi
	lea  ka_granter(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgsc_403
	mov  %rax, %r12
	mov  %r12, %rdi
	call read_head
	cmp  $5, %rcx
	jne  .Lvgsc_single_frame
	# §3.6 K-of-N root: there is no single granter, so §5.5a has no granter peer_id to frame
	# against. The local peer is the CORRECT frame here and not a fallback — M6 already
	# required that the local peer be in the signer set AND have signed, and §5.5 says a
	# quorum cap's "subsequent use is locally rooted". The quorum authorized issuance; the
	# namespace its patterns name is this peer's.
	lea  g_dfr(%rip), %rdi
	lea  g_peerid(%rip), %rsi
	mov  g_peerid_len(%rip), %rdx
	mov  %rdx, g_dfrlen(%rip)
	call mcpy
	jmp  .Lvgsc_frame_ok
.Lvgsc_single_frame:
	mov  %r12, %rdi
	call get_text
	mov  %rax, %r12                  # granter hash
	lea  b_req(%rip), %rdi
	lea  ka_included(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgsc_403
	mov  %rax, %rdi
	mov  %r12, %rsi
	lea  g_dfr(%rip), %rdx
	lea  g_dfrlen(%rip), %rcx
	call peerid_of
	test %rax, %rax
	jz   .Lvgsc_403
.Lvgsc_frame_ok:
	# ---- token temporal validity (only fires if the fields are present) ----
	call now_ms                      # rax = wall-clock ms
	mov  %rax, %r12                  # now
	# expires_at present and now > it → expired
	mov  %r14, %rdi
	lea  ka_expires(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgsc_nb
	mov  %rax, %rdi
	call read_head                   # rdx = expires_at (uint ms)
	cmp  %rdx, %r12
	ja   .Lvgsc_403                  # now > expires_at
.Lvgsc_nb:
	# not_before present and now < it → not yet valid
	mov  %r14, %rdi
	lea  ka_notbefore(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgsc_temporal_ok
	mov  %rax, %rdi
	call read_head                   # rdx = not_before (uint ms)
	cmp  %rdx, %r12
	jb   .Lvgsc_403                  # now < not_before
.Lvgsc_temporal_ok:
	# operation
	mov  %r15, %rdi
	lea  k_op(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvgsc_403
	mov  %rax, %rdi
	call get_text
	mov  %rax, %r12                  # op ptr
	mov  %rdx, %r13                  # op len
	# §5.2 evaluates the EFFECTIVE set, so this stage takes the caller's whole `resource`
	# map — targets AND the caller's own exclude — rather than targets[0]. Reading
	# targets[0] here authorizes an entry the handler may not act on, and vice versa; that
	# gap IS the hole §6.3 means by "not a secondary check".
	#
	# AN ABSENT `resource` IS NOT A DENIAL. §5.2 asks the resources dimension only of a
	# request that carries one, and `get` with no resource is the root listing
	# (EXTENSION-TREE §2.2a). This used to 403 outright, which made the absent case
	# unreachable and the §3.3 ladder's first arm dead code.
	mov  %r15, %rdi
	lea  k_resource(%rip), %rsi
	mov  $8, %rdx
	call map_find
	mov  %r14, %rdi
	mov  %rax, %rsi                  # resource map | 0
	mov  %r12, %rcx
	mov  %r13, %r8
	call check_permission_scope
	test %rax, %rax
	jnz  .Lvgsc_ok
.Lvgsc_403:
	mov  $403, %rdi
	lea  ec_cap_denied(%rip), %rsi
	call send_error
	mov  $1, %eax
	jmp  .Lvgsc_ret
.Lvgsc_ok:
	xor  %eax, %eax
.Lvgsc_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# =====================================================================
# grant_scope_ok(rdi=token data map, rsi=target ptr, rdx=target len, rcx=op ptr, r8=op len)
#   -> rax = 1 if some grant permits (operation ∈ operations.include) ∧ (handler ∈
#      handlers.include) ∧ (target matches resources.include), else 0. "*" wildcards honored.
# The handler is g_handler_ptr/len, parsed from data.uri by derive_handler.
	.globl grant_scope_ok
	.type grant_scope_ok, @function
grant_scope_ok:
	# The SINGLE-CONCRETE-TARGET entry point (§6.3's shape, and the one
	# tools/peers-scope-test.c drives). Clears the resource-map channel so a stale value
	# from a previous request can never widen this one.
	movq $0, g_res_map(%rip)
	mov  %rsi, g_gs_tgt_ptr(%rip)
	mov  %rdx, g_gs_tgt_len(%rip)
	jmp  grants_permit

	.globl check_permission_scope
	.type check_permission_scope, @function
# check_permission_scope(rdi = token data, rsi = exec `resource` map | 0, rcx = op ptr,
#   r8 = op len) -> rax = 1 if some grant permits the request.
#
# §5.2's dispatch boundary, and it differs from grant_scope_ok in the resources dimension
# ONLY: here the subject is the caller's whole `resource` map — targets AND the caller's
# own `exclude` — because §5.2 evaluates the EFFECTIVE set, not resource.targets[0].
check_permission_scope:
	mov  %rsi, g_res_map(%rip)
	movq $0, g_gs_tgt_ptr(%rip)
	movq $0, g_gs_tgt_len(%rip)
	jmp  grants_permit

	.type grants_permit, @function
# The shared per-grant loop. Both entry points above set the resource channel and fall in
# here; there is deliberately not a second copy of the four dimensions, because a second
# copy is a second thing that drifts and only one of them would be on the wire path.
grants_permit:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	push %rbp
	mov  %rcx, %r15                  # op ptr
	mov  %r8,  %rbp                  # op len
	# grants = map_find(token_data, "grants", 6)
	lea  ka_grants(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgs_no
	mov  %rax, %rdi
	call read_head                   # rax=first elem, rcx=4, rdx=count
	mov  %rax, %r12                  # cursor (grant map ptr)
	mov  %rdx, %rbx                  # grant count
.Lgs_loop:
	test %rbx, %rbx
	jz   .Lgs_no
	# ---- operations (ID-SCOPE, §3.6/F40: literal, no §5.4 transforms) ----
	mov  %r12, %rdi
	lea  ka_operations(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgs_next
	mov  %rax, %r13                  # operations scope map
	mov  %r13, %rdi
	lea  ka_include(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgs_next
	mov  %rax, %rdi
	mov  %r15, %rsi
	mov  %rbp, %rdx
	call array_contains_star
	test %rax, %rax
	jz   .Lgs_next
	mov  %r13, %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgs_ops_ok
	mov  %rax, %rdi
	mov  %r15, %rsi
	mov  %rbp, %rdx
	call array_contains_star
	test %rax, %rax
	jnz  .Lgs_next                   # excluded → this grant does not permit
.Lgs_ops_ok:
	# ---- handlers (PATH-SCOPE) ----
	mov  %r12, %rdi
	lea  ka_handlers(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgs_next
	mov  %rax, %r13                  # handlers scope map
	mov  %r13, %rdi
	lea  ka_include(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgs_next
	mov  %rax, %rdi
	mov  g_handler_ptr(%rip), %rsi   # request handler (parsed from data.uri)
	mov  g_handler_len(%rip), %rdx
	call array_contains_star
	test %rax, %rax
	jz   .Lgs_next
	mov  %r13, %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgs_hnd_ok
	mov  %rax, %r13                  # handlers exclude array
	mov  %rax, %rdi
	lea  g_dfr(%rip), %rsi
	mov  g_dfrlen(%rip), %rdx
	call excl_unmatchable            # PATH-scope, so the sentinel applies here
	test %rax, %rax
	jnz  .Lgs_next
	mov  %r13, %rdi
	mov  g_handler_ptr(%rip), %rsi
	mov  g_handler_len(%rip), %rdx
	call resources_cover_target
	test %rax, %rax
	jnz  .Lgs_next
.Lgs_hnd_ok:
	# ---- peers (ID-SCOPE, Dimension 4) ----
	# grant.peers defaults to {include:[local_peer_id]} when the grant omits the field.
	mov  %r12, %rdi
	lea  ka_peers(%rip), %rsi
	mov  $5, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgs_peers_default
	mov  %rax, %r13                  # peers scope map
	mov  %r13, %rdi
	lea  ka_include(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgs_peers_default
	mov  %rax, %rdi
	mov  g_target_peer_ptr(%rip), %rsi
	mov  g_target_peer_len(%rip), %rdx
	call array_contains_star
	test %rax, %rax
	jz   .Lgs_next
	# The EXCLUDE arm of Dimension 4, on the INBOUND path. A grant whose `peers` excludes
	# this peer authorizes nothing here — and an exclude only NARROWS, so §6.2's mint-time
	# subset check cannot refuse such a grant: if this arm is missing, the mint succeeds and
	# the use succeeds, which is a grant strictly wider than its author wrote. Measured on
	# this peer 2026-09-15: 200 where §1.4/§5.2 D4 require 403.
	mov  %r13, %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgs_peers_ok
	mov  %rax, %rdi
	mov  g_target_peer_ptr(%rip), %rsi
	mov  g_target_peer_len(%rip), %rdx
	call array_contains_star
	test %rax, %rax
	jnz  .Lgs_next
	jmp  .Lgs_peers_ok
.Lgs_peers_default:
	mov  g_target_peer_len(%rip), %rax
	cmp  g_peerid_len(%rip), %rax
	jne  .Lgs_next
	mov  g_target_peer_ptr(%rip), %rdi
	lea  g_peerid(%rip), %rsi
	mov  %rax, %rcx
	call memeq
	test %rax, %rax
	jz   .Lgs_next
.Lgs_peers_ok:
	# ---- resources (PATH-SCOPE) ----
	mov  %r12, %rdi
	call grant_resources_ok
	test %rax, %rax
	jnz  .Lgs_yes
.Lgs_next:
	mov  %r12, %rdi
	call skip_value                  # advance past this grant map
	mov  %rax, %r12
	dec  %rbx
	jmp  .Lgs_loop
.Lgs_yes:
	mov  $1, %eax
	jmp  .Lgs_ret
.Lgs_no:
	xor  %eax, %eax
.Lgs_ret:
	pop  %rbp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# op_scope_ok(rdi = token data, rsi = op ptr, rdx = op len) -> rax = 1 if some grant permits
# (operation ∈ operations.include) ∧ (handler ∈ handlers.include) ∧ (target peer ∈ peers).
# The RESOURCE dimension is absent by construction: these are the capability-vocabulary ops
# that carry no resource.targets, so there is no target to match and asking for one would
# deny every one of them.
	.type op_scope_ok, @function
op_scope_ok:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rsi, %r14                  # op ptr
	mov  %rdx, %r15                  # op len
	lea  ka_grants(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Los_no
	mov  %rax, %rdi
	call read_head
	cmp  $4, %rcx
	jne  .Los_no
	mov  %rax, %r12                  # grant cursor
	mov  %rdx, %rbx                  # grant count
.Los_loop:
	test %rbx, %rbx
	jz   .Los_no
	mov  %r12, %rdi
	lea  ka_operations(%rip), %rsi
	mov  $10, %rdx
	call get_include
	test %rax, %rax
	jz   .Los_next
	mov  %rax, %rdi
	mov  %r14, %rsi
	mov  %r15, %rdx
	call array_contains_star
	test %rax, %rax
	jz   .Los_next
	mov  %r12, %rdi
	lea  ka_handlers(%rip), %rsi
	mov  $8, %rdx
	call get_include
	test %rax, %rax
	jz   .Los_next
	mov  %rax, %rdi
	mov  g_handler_ptr(%rip), %rsi
	mov  g_handler_len(%rip), %rdx
	call array_contains_star
	test %rax, %rax
	jz   .Los_next
	mov  %r12, %rdi
	lea  ka_peers(%rip), %rsi
	mov  $5, %rdx
	call get_include
	test %rax, %rax
	jz   .Los_peers_default
	mov  %rax, %rdi
	mov  g_target_peer_ptr(%rip), %rsi
	mov  g_target_peer_len(%rip), %rdx
	call array_contains_star
	test %rax, %rax
	jz   .Los_next
	jmp  .Los_yes
.Los_peers_default:
	mov  g_target_peer_len(%rip), %rax
	cmp  g_peerid_len(%rip), %rax
	jne  .Los_next
	mov  g_target_peer_ptr(%rip), %rdi
	lea  g_peerid(%rip), %rsi
	mov  %rax, %rcx
	call memeq
	test %rax, %rax
	jz   .Los_next
	jmp  .Los_yes
.Los_next:
	mov  %r12, %rdi
	call skip_value
	mov  %rax, %r12
	dec  %rbx
	jmp  .Los_loop
.Los_yes:
	mov  $1, %eax
	jmp  .Los_ret
.Los_no:
	xor  %eax, %eax
.Los_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# verify_op_scope(rdi = exec data map) -> rax = 0 authorized, 1 rejected (403 sent).
# §5.2 operation-scope gate for a capability-vocabulary op with no resource.targets. Without
# it a peer that authenticates a caller then routes straight into the handler never asks
# whether the presented capability covers this op on this handler at all — and a floor cap
# (capability:request only) would reach configure/revoke unchecked.
	.type verify_op_scope, @function
verify_op_scope:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15                        # 5 (odd) → align send_error
	mov  %rdi, %r15                  # exec
	call derive_handler              # rdi = exec (→ g_handler_ptr/len, g_target_peer_*)
	mov  %r15, %rdi
	lea  k_capability(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvos_403
	mov  %rax, %rdi
	call get_text
	mov  %rax, %rbx                  # cap hash
	lea  b_req(%rip), %rdi
	lea  ka_included(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvos_403
	mov  %rax, %rdi
	mov  %rbx, %rsi
	call included_find_by_key
	test %rax, %rax
	jz   .Lvos_403
	mov  %rax, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvos_403
	mov  %rax, %r14                  # token data
	call now_ms
	mov  %rax, %r12                  # now
	mov  %r14, %rdi
	lea  ka_expires(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvos_nb
	mov  %rax, %rdi
	call read_head
	cmp  %rdx, %r12
	ja   .Lvos_403                   # now > expires_at
.Lvos_nb:
	mov  %r14, %rdi
	lea  ka_notbefore(%rip), %rsi
	mov  $10, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvos_op
	mov  %rax, %rdi
	call read_head
	cmp  %rdx, %r12
	jb   .Lvos_403                   # now < not_before
.Lvos_op:
	mov  %r15, %rdi
	lea  k_op(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Lvos_403
	mov  %rax, %rdi
	call get_text
	mov  %rax, %r12
	mov  %rdx, %r13
	mov  %r14, %rdi
	mov  %r12, %rsi
	mov  %r13, %rdx
	call op_scope_ok
	test %rax, %rax
	jnz  .Lvos_ok
.Lvos_403:
	mov  $403, %rdi
	lea  ec_cap_denied(%rip), %rsi
	call send_error
	mov  $1, %eax
	jmp  .Lvos_ret
.Lvos_ok:
	xor  %eax, %eax
.Lvos_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# array_contains_star(rdi=array, rsi=needle, rdx=needle len) -> rax = 1 if the array
# contains the needle OR a bare "*". Reuses array_contains twice.
	.type array_contains_star, @function
array_contains_star:
	push %rbx
	push %r12
	push %r13
	push %r14                        # even count OK — no FFI/send below
	mov  %rdi, %r12                  # array
	mov  %rsi, %r13                  # needle
	mov  %rdx, %r14                  # needle len
	call array_contains              # (rdi=array, rsi=needle, rdx=len)
	test %rax, %rax
	jnz  .Lacs_yes
	mov  %r12, %rdi
	lea  s_star(%rip), %rsi
	mov  $1, %rdx
	call array_contains
	test %rax, %rax
	jnz  .Lacs_yes
	xor  %eax, %eax
	jmp  .Lacs_ret
.Lacs_yes:
	mov  $1, %eax
.Lacs_ret:
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# resources_cover_target(rdi = resources.include array, rsi = target ptr, rdx = target len)
#   -> rax = 1 if some pattern covers the request target under §5.5a.
#
# §5.5a surface 1, the DISPATCH boundary. The two sides canonicalize against DIFFERENT
# frames, and that asymmetry is the rule: a cap's resource patterns are the GRANTER's to
# write, so they canonicalize against the granter's peer_id (g_dfr, derived in
# verify_get_scope); the request target is a path into THIS peer's namespace, so it
# canonicalizes against the local peer_id. Frame both against the local peer and a
# foreign-granted bare "*" silently becomes "/{verifier}/*" and authorizes the verifier's
# own namespace — which is what captok_form_dispatch_minted_pl_presented_xpeer exists to
# catch, and which stays invisible for as long as the peer refuses foreign-granted caps
# outright (a vacuous pass that the chain walk converts into a real one).
# resources_cover_target(rdi = array, rsi = target ptr, rdx = target len) -> rax.
# The GRANT-pattern frame: patterns canonicalize against the granter (g_dfr). One line, so
# that the frame choice is made in exactly one place per call site and never inherited by
# accident — a frame argument on the wrong call site is how swift and sql each shipped the
# §5.5a over-scoping, in opposite directions.
	.type resources_cover_target, @function
resources_cover_target:
	lea  g_dfr(%rip), %rcx
	mov  g_dfrlen(%rip), %r8
	jmp  patterns_cover

# patterns_cover_local(rdi = array, rsi = target ptr, rdx = target len) -> rax.
# The CALLER-pattern frame. A `resource.exclude` is written in the REQUEST, by the caller,
# about paths in THIS peer's namespace — §5.5a's granter frame governs a cap's grant
# patterns and does not reach it. Framing a caller exclude against the granter is the same
# defect as framing a grant pattern against the verifier, one operand over.
	.type patterns_cover_local, @function
patterns_cover_local:
	lea  g_peerid(%rip), %rcx
	mov  g_peerid_len(%rip), %r8
	jmp  patterns_cover

# patterns_cover(rdi = array, rsi = target ptr, rdx = target len,
#                rcx = pattern frame ptr, r8 = pattern frame len) -> rax = 1 if some
# pattern covers the target. The TARGET always canonicalizes against the LOCAL peer; only
# the PATTERN frame varies, which is why it is the only parameter.
	.type patterns_cover, @function
patterns_cover:
	push %rbx
	push %rbp
	push %r12
	push %r13
	push %r14
	push %r15
	sub  $40, %rsp                   # [0]=canon target len [8]=frame ptr [16]=frame len
	mov  %rdi, %r12                  # pattern array
	mov  %rcx, 8(%rsp)
	mov  %r8,  16(%rsp)
	mov  %rsi, %rdi
	mov  %rdx, %rsi
	lea  g_peerid(%rip), %rdx
	mov  g_peerid_len(%rip), %rcx
	lea  b_canon_a(%rip), %r8
	call canon
	mov  %rax, (%rsp)
	mov  %r12, %rdi
	call read_head
	cmp  $4, %rcx
	jne  .Lrct_no
	mov  %rax, %r14                  # pattern cursor
	mov  %rdx, %r15                  # remaining
.Lrct_loop:
	test %r15, %r15
	jz   .Lrct_no
	mov  %r14, %rdi
	call read_head                   # rax = pattern bytes, rdx = len
	mov  %rax, %rbx
	mov  %rdx, %rbp
	lea  (%rax,%rdx), %r14
	dec  %r15
	mov  %rbx, %rdi
	mov  %rbp, %rsi
	mov  8(%rsp), %rdx
	mov  16(%rsp), %rcx
	lea  b_canon_b(%rip), %r8
	call canon
	mov  %rax, %rcx
	lea  b_canon_a(%rip), %rdi
	mov  (%rsp), %rsi
	lea  b_canon_b(%rip), %rdx
	call pat_covers
	test %rax, %rax
	jz   .Lrct_loop
	mov  $1, %eax
	jmp  .Lrct_ret
.Lrct_no:
	xor  %eax, %eax
.Lrct_ret:
	add  $40, %rsp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbp
	pop  %rbx
	ret

# effective_target(rdi = exec data map) -> rax = verdict. On verdict 0, g_eff_ptr/g_eff_len
# hold the ONE effective target, in the CALLER'S OWN SPELLING — 0.8.2.21 is explicit that
# effective_targets yields RAW survivors, and it is load-bearing here because the value
# flows on to canon_path and to the typestore, which canonicalize for themselves.
#
#   0  exactly one effective target
#   1  no `resource`, or no `targets` inside it — the ABSENT case
#   2  present and effectively empty → 400 path_required
#   3  more than one                 → 400 ambiguous_resource
#
# THE TWO EMPTIES ARE DIFFERENT REQUESTS, not two spellings of one (0.8.2.24 N7, 0.8.2.25
# N10). §3.3's "an empty effective list IS the absent case" is scoped to an operation that
# REQUIRES a resource; `get` does not, and EXTENSION-TREE §2.2a declares it resource-OPTIONAL
# and BROAD-RESULT — absent answers the root listing, self-excluded answers path_required,
# because serving the root listing to a caller who excluded the one path it named answers
# something WIDER than the request. Collapsing the two here would delete the discriminator
# before any handler could read it, and the refusal arm would become dead code that only a
# wire drive could detect.
	.type effective_target, @function
effective_target:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	sub  $16, %rsp                   # [0] = current target length
	movq $0, g_eff_ptr(%rip)
	movq $0, g_eff_len(%rip)
	lea  k_resource(%rip), %rsi
	mov  $8, %rdx
	call map_find
	test %rax, %rax
	jz   .Let_absent
	mov  %rax, %r12                  # resource map
	mov  %r12, %rdi
	lea  k_targets(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Let_absent
	mov  %rax, %rdi
	call read_head                   # rax = first element, rcx = major, rdx = count
	cmp  $4, %rcx
	jne  .Let_absent
	mov  %rax, %rbx                  # element cursor
	mov  %rdx, %r13                  # remaining
	xor  %r14, %r14                  # survivors
.Let_l:
	test %r13, %r13
	jz   .Let_done
	mov  %rbx, %rdi
	call read_head                   # rax = target bytes, rdx = len
	mov  %rax, %r15
	mov  %rdx, (%rsp)
	lea  (%rax,%rdx), %rbx
	dec  %r13
	mov  %r12, %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Let_keep
	mov  %rax, %rdi
	mov  %r15, %rsi
	mov  (%rsp), %rdx
	call patterns_cover_local        # the caller's exclude, on the caller's own frame.
					 # Fail-OPEN on the sentinel and that is correct HERE:
					 # §5.4's table rules the caller arm separately from the
					 # grant arm, so an unmatchable CALLER exclude carves out
					 # nothing while an unmatchable GRANT exclude denies.
					 # The asymmetry is inherited from canon/pat_covers
					 # rather than restated.
	test %rax, %rax
	jnz  .Let_l
.Let_keep:
	inc  %r14
	cmp  $1, %r14
	jne  .Let_l
	mov  %r15, g_eff_ptr(%rip)
	mov  (%rsp), %rax
	mov  %rax, g_eff_len(%rip)
	jmp  .Let_l
.Let_done:
	test %r14, %r14
	jz   .Let_empty
	cmp  $1, %r14
	ja   .Let_ambig
	xor  %eax, %eax
	jmp  .Let_ret
.Let_absent:
	mov  $1, %eax
	jmp  .Let_ret
.Let_empty:
	mov  $2, %eax
	jmp  .Let_ret
.Let_ambig:
	mov  $3, %eax
.Let_ret:
	add  $16, %rsp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# has_star(rdi = ptr, rsi = len) -> rax = 1 if the path carries a '*' anywhere.
# §3.3 (0.8.2.20): a resource-requiring operation takes a CONCRETE path, so a pattern that
# survives as the single effective target is 400 malformed_resource — not a 404 for a
# literal key spelled with a star, which is what this peer answered before.
	.type has_star, @function
has_star:
	xor  %rcx, %rcx
.Lhs_l:
	cmp  %rsi, %rcx
	jae  .Lhs_no
	cmpb $0x2a, (%rdi,%rcx)
	je   .Lhs_yes
	inc  %rcx
	jmp  .Lhs_l
.Lhs_yes:
	mov  $1, %eax
	ret
.Lhs_no:
	xor  %eax, %eax
	ret

# check_path_permission(rdi = canonical path ptr, rsi = path len) -> rax = 1 permitted.
#
# §6.3, AND IT IS NOT A SECONDARY CHECK (0.8.2.20). It is the enforcement wherever the
# subject is derived after dispatch, because the dispatch-level check can be made VACUOUS
# by caller-controlled input: a caller who excludes the one target its capability does not
# cover removes that target from check_permission's view entirely.
#
# Three dimensions and the LOCAL frame, both from §6.3's own signature —
# matches_scope(canonical_path, grant.resources, "path-scope", local_peer_id) has no granter
# parameter to pass. `peers` is not consulted: the path is local by construction here, since
# §1.4's inbound rule refused a foreign namespace at §6.5 step 3 before any handler ran.
#
# No presented capability (an open-grants run) → permitted: there is no caller authority to
# check the subject against, and the dispatch stage already decided the request.
	.type check_path_permission, @function
check_path_permission:
	push %rbx
	push %r12
	mov  %rdi, %r12
	mov  %rsi, %rbx
	cmpq $0, g_tok_data(%rip)
	je   .Lcpp_yes
	mov  g_tok_data(%rip), %rdi
	mov  %r12, %rsi
	mov  %rbx, %rdx
	lea  va_get(%rip), %rcx
	mov  $3, %r8
	call grant_scope_ok
	jmp  .Lcpp_ret
.Lcpp_yes:
	mov  $1, %eax
.Lcpp_ret:
	pop  %r12
	pop  %rbx
	ret

# grant_resources_ok(rdi = one grant map) -> rax = 1 if THIS grant's resources dimension
# permits the request.
#
# Two shapes, selected by g_res_map, and they are the same rule asked of a different subject:
#
#   g_res_map == 0  the subject is ONE concrete path (g_gs_tgt_ptr/len) — §6.3's shape, and
#                   the shape tools/peers-scope-test.c drives.
#   g_res_map != 0  the subject is the caller's whole `resource` map — §5.2's dispatch
#                   boundary, which evaluates the EFFECTIVE set. A target the CALLER
#                   excluded is ADMITTED rather than checked: the caller narrowed it out of
#                   its own request, so there is nothing there to authorize. That is what
#                   lets `targets:[qA] exclude:[qA]` reach the handler and be answered
#                   400 path_required instead of 403.
#
# Note what the second shape does NOT do: it does not pick a target. Selecting the subject
# is the handler's job (effective_target), and a dispatch check that authorized targets[0]
# while the handler acted on a different entry is precisely the hole §6.3 calls "not a
# secondary check".
	.type grant_resources_ok, @function
grant_resources_ok:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rdi, %r12                  # grant map
	lea  ka_resources(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgro_no                    # a grant with no resources scope covers no path
	mov  %rax, %r13                  # resources scope map
	# §5.4 / 0.8.2.21 — an unmatchable GRANT exclude DENIES, and it is asked FIRST, before
	# any target: the coverage tests below are correct in isolation and are simply never
	# reached on a sentinel, because pat_covers answers false for it.
	mov  %r13, %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	mov  %rax, %r14                  # grant exclude array | 0
	test %rax, %rax
	jz   .Lgro_incl
	mov  %rax, %rdi
	lea  g_dfr(%rip), %rsi
	mov  g_dfrlen(%rip), %rdx
	call excl_unmatchable
	test %rax, %rax
	jnz  .Lgro_no
.Lgro_incl:
	mov  %r13, %rdi
	lea  ka_include(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgro_no
	mov  %rax, %r15                  # grant include array
	cmpq $0, g_res_map(%rip)
	jne  .Lgro_map
	# ---- single concrete subject ----
	mov  %r15, %rdi
	mov  g_gs_tgt_ptr(%rip), %rsi
	mov  g_gs_tgt_len(%rip), %rdx
	call resources_cover_target
	test %rax, %rax
	jz   .Lgro_no
	test %r14, %r14
	jz   .Lgro_yes
	mov  %r14, %rdi
	mov  g_gs_tgt_ptr(%rip), %rsi
	mov  g_gs_tgt_len(%rip), %rdx
	call resources_cover_target
	test %rax, %rax
	jnz  .Lgro_no
	jmp  .Lgro_yes
.Lgro_map:
	# ---- the caller's whole resource map ----
	mov  g_res_map(%rip), %rdi
	lea  k_targets(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgro_no                    # `resource` present with no `targets` — deny. An
					 # ABSENT resource never reaches here: the caller passes
					 # 0 and this dimension is not asked at all.
	mov  %rax, %rdi
	call read_head                   # rax = first element, rcx = major, rdx = count
	cmp  $4, %rcx
	jne  .Lgro_no
	test %rdx, %rdx
	jz   .Lgro_no                    # a present-but-empty targets list authorizes nothing
	mov  %rax, %rbx                  # target cursor
	mov  %rdx, %r13                  # remaining targets (r13 is free again here)
.Lgro_t:
	test %r13, %r13
	jz   .Lgro_yes                   # every survivor was covered
	mov  %rbx, %rdi
	call read_head                   # rax = target bytes, rdx = len
	mov  %rax, %rdi
	mov  %rdx, %rsi
	lea  (%rax,%rdx), %rbx           # advance now; the calls below clobber rax/rdx
	mov  %rdi, g_gro_t_ptr(%rip)
	mov  %rsi, g_gro_t_len(%rip)
	dec  %r13
	# caller-excluded → ADMITTED, not checked
	mov  g_res_map(%rip), %rdi
	lea  ka_exclude(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgro_t_check
	mov  %rax, %rdi
	mov  g_gro_t_ptr(%rip), %rsi
	mov  g_gro_t_len(%rip), %rdx
	call patterns_cover_local        # the CALLER's frame, never the granter's
	test %rax, %rax
	jnz  .Lgro_t                     # carved out by the caller itself
.Lgro_t_check:
	mov  %r15, %rdi
	mov  g_gro_t_ptr(%rip), %rsi
	mov  g_gro_t_len(%rip), %rdx
	call resources_cover_target
	test %rax, %rax
	jz   .Lgro_no
	test %r14, %r14
	jz   .Lgro_t
	mov  %r14, %rdi
	mov  g_gro_t_ptr(%rip), %rsi
	mov  g_gro_t_len(%rip), %rdx
	call resources_cover_target
	test %rax, %rax
	jnz  .Lgro_no
	jmp  .Lgro_t
.Lgro_yes:
	mov  $1, %eax
	jmp  .Lgro_ret
.Lgro_no:
	xor  %eax, %eax
.Lgro_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# excl_unmatchable(rdi = exclude array, rsi = frame ptr, rdx = frame len) -> rax = 1 if any
# pattern in it canonicalizes to the §5.4 sentinel.
#
# AN UNMATCHABLE EXCLUDE EXCLUDES EVERYTHING (0.8.2.21). The sentinel is fail-CLOSED in an
# include (covers nothing → the grant grants nothing) and fail-OPEN in an exclude (carves
# out nothing), so the reading has to be chosen where the POSITION is known — here — and
# the matcher stays uniform over its operands.
#
# EVERY CALL SITE MUST GUARD THIS ON PATH-SCOPE (0.8.2.24, N2/N3). The sentinel is a §5.4
# PATH-canonicalization artifact and has no meaning on an id-scope dimension, whose patterns
# are literals §5.2 forbids putting through the §5.4 transforms. Asked of `operations`, an
# exclude of "*/apply" — an ordinary namespaced operation name, a literal that matches
# nothing under the id-scope grammar — canonicalizes to the sentinel and would deny EVERY
# operation. Over-denial, and invisible on any well-formed grant.
	.type excl_unmatchable, @function
excl_unmatchable:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rsi, %r14                  # frame ptr
	mov  %rdx, %r15                  # frame len
	call read_head                   # rdi = array → rax = first elem, rcx = major, rdx = n
	cmp  $4, %rcx
	jne  .Lexu_no
	mov  %rax, %r12                  # cursor
	mov  %rdx, %rbx                  # remaining
.Lexu_l:
	test %rbx, %rbx
	jz   .Lexu_no
	mov  %r12, %rdi
	call read_head                   # rax = pattern bytes, rdx = len
	mov  %rax, %rdi
	mov  %rdx, %rsi
	lea  (%rax,%rdx), %r13           # next cursor
	mov  %r14, %rdx
	mov  %r15, %rcx
	lea  b_canon_b(%rip), %r8
	call canon                       # rax = canonical length
	mov  %r13, %r12
	dec  %rbx
	cmp  $NEVER_LEN, %rax
	jne  .Lexu_l
	lea  b_canon_b(%rip), %rdi
	lea  s_never_match(%rip), %rsi
	mov  $NEVER_LEN, %rcx
	call memeq
	test %rax, %rax
	jz   .Lexu_l
	mov  $1, %eax
	jmp  .Lexu_ret
.Lexu_no:
	xor  %eax, %eax
.Lexu_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# resource_matches(rdi=include array, rsi=target ptr, rdx=target len) -> rax = 1 if any
# pattern matches. Patterns: bare "*" (any); trailing "/*" (prefix match on everything up to
# and including the slash); otherwise an exact match. Used for the §6.2 mint-time subset,
# where both sides are the LOCAL peer's and no frame translation applies.
	.type resource_matches, @function
resource_matches:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	push %rbp
	mov  %rsi, %r13                  # target ptr
	mov  %rdx, %r14                  # target len
	call read_head                   # rdi=array → rax=first elem, rdx=count
	mov  %rax, %r12                  # cursor
	mov  %rdx, %rbx                  # pattern count
.Lrm_l:
	test %rbx, %rbx
	jz   .Lrm_no
	mov  %r12, %rdi
	call read_head                   # pattern text: rax=ptr, rdx=len
	mov  %rax, %r15                  # pattern ptr
	mov  %rdx, %rbp                  # pattern len
	lea  (%rax,%rdx), %r12           # advance cursor past pattern
	dec  %rbx
	# case bare "*"
	cmp  $1, %rbp
	jne  .Lrm_check_suffix
	cmpb $0x2a, (%r15)
	je   .Lrm_yes
	jmp  .Lrm_l
.Lrm_check_suffix:
	# trailing "/*" ? (plen>=2 and last two bytes are '/','*')
	cmp  $2, %rbp
	jb   .Lrm_exact
	mov  %rbp, %rax
	cmpb $0x2a, -1(%r15,%rax)
	jne  .Lrm_exact
	cmpb $0x2f, -2(%r15,%rax)
	jne  .Lrm_exact
	# prefix = pattern[0 .. plen-1] (through the slash, i.e. plen-1 bytes); target must be
	# at least that long and share the prefix bytes.
	mov  %rbp, %rcx
	dec  %rcx                        # prefix len (keep the '/')
	cmp  %rcx, %r14
	jb   .Lrm_l                      # target shorter than prefix → no match
	mov  %r15, %rdi
	mov  %r13, %rsi
	call memeq                       # rcx = prefix len
	test %rax, %rax
	jnz  .Lrm_yes
	jmp  .Lrm_l
.Lrm_exact:
	cmp  %rbp, %r14
	jne  .Lrm_l
	mov  %r15, %rdi
	mov  %r13, %rsi
	mov  %rbp, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lrm_yes
	jmp  .Lrm_l
.Lrm_yes:
	mov  $1, %eax
	jmp  .Lrm_ret
.Lrm_no:
	xor  %eax, %eax
.Lrm_ret:
	pop  %rbp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# get_include(rdi = grant map, rsi = field cstr, rdx = field len) -> rax = <field>.include
# array value ptr | 0.  grant[field]["include"].
	.type get_include, @function
get_include:
	push %rbx
	call map_find
	test %rax, %rax
	jz   .Lgi_no
	mov  %rax, %rdi
	lea  ka_include(%rip), %rsi
	mov  $7, %rdx
	call map_find
	test %rax, %rax
	jz   .Lgi_no
	pop  %rbx
	ret
.Lgi_no:
	xor  %eax, %eax
	pop  %rbx
	ret

# array_subset_star(rdi = req array value, rsi = caller array value) -> rax = 1 if every
# text element of req appears in caller (a bare "*" in caller matches any element). An empty
# req array is a vacuous subset (1).
	.type array_subset_star, @function
array_subset_star:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rsi, %r15                  # caller array value
	call read_head                   # rdi = req array → rax=first elem, rdx=count
	mov  %rax, %r12                  # cursor
	mov  %rdx, %rbx                  # remaining count
.Lss_loop:
	test %rbx, %rbx
	jz   .Lss_yes
	mov  %r12, %rdi
	call read_head                   # element text: rax=ptr, rdx=len
	mov  %rax, %r13                  # elem ptr
	mov  %rdx, %r14                  # elem len
	lea  (%rax,%rdx), %r12           # advance cursor past this element
	dec  %rbx
	mov  %r15, %rdi                  # caller array
	mov  %r13, %rsi
	mov  %r14, %rdx
	call array_contains_star
	test %rax, %rax
	jnz  .Lss_loop                   # covered → next req element
	xor  %eax, %eax                  # some element not covered → not a subset
	jmp  .Lss_ret
.Lss_yes:
	mov  $1, %eax
.Lss_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# resources_subset(rdi = req resources.include, rsi = caller resources.include) -> rax = 1 if
# every req resource is matched by a caller pattern (resource_matches: "*", trailing "/*",
# exact). Empty req → 1.
	.type resources_subset, @function
resources_subset:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rsi, %r15                  # caller resources array
	call read_head                   # rdi = req array → rax=first, rdx=count
	mov  %rax, %r12
	mov  %rdx, %rbx
.Lrs_loop:
	test %rbx, %rbx
	jz   .Lrs_yes
	mov  %r12, %rdi
	call read_head                   # req resource text: rax=ptr, rdx=len
	mov  %rax, %r13
	mov  %rdx, %r14
	lea  (%rax,%rdx), %r12
	dec  %rbx
	mov  %r15, %rdi                  # caller resources array
	mov  %r13, %rsi
	mov  %r14, %rdx
	call resource_matches
	test %rax, %rax
	jnz  .Lrs_loop
	xor  %eax, %eax
	jmp  .Lrs_ret
.Lrs_yes:
	mov  $1, %eax
.Lrs_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# grant_covers(rdi = caller grant map, rsi = req grant map) -> rax = 1 if the caller grant
# authorizes everything the req grant asks for: req.operations ⊆ caller.operations,
# req.handlers ⊆ caller.handlers, req.resources all matched by caller.resources.
	.type grant_covers, @function
grant_covers:
	push %rbx
	push %r12
	push %r13                        # 3 (odd)
	mov  %rdi, %r12                  # caller grant
	mov  %rsi, %r13                  # req grant
	# operations
	mov  %r13, %rdi
	lea  ka_operations(%rip), %rsi
	mov  $10, %rdx
	call get_include
	test %rax, %rax
	jz   .Lgc_no                     # req without operations.include → treat as uncoverable
	mov  %rax, %rbx                  # req.ops
	mov  %r12, %rdi
	lea  ka_operations(%rip), %rsi
	mov  $10, %rdx
	call get_include
	test %rax, %rax
	jz   .Lgc_no
	mov  %rbx, %rdi
	mov  %rax, %rsi
	call array_subset_star
	test %rax, %rax
	jz   .Lgc_no
	# handlers
	mov  %r13, %rdi
	lea  ka_handlers(%rip), %rsi
	mov  $8, %rdx
	call get_include
	test %rax, %rax
	jz   .Lgc_no
	mov  %rax, %rbx
	mov  %r12, %rdi
	lea  ka_handlers(%rip), %rsi
	mov  $8, %rdx
	call get_include
	test %rax, %rax
	jz   .Lgc_no
	mov  %rbx, %rdi
	mov  %rax, %rsi
	call array_subset_star
	test %rax, %rax
	jz   .Lgc_no
	# resources (req resources ⊆ caller resources by pattern match); absent req resources → ok
	mov  %r13, %rdi
	lea  ka_resources(%rip), %rsi
	mov  $9, %rdx
	call get_include
	test %rax, %rax
	jz   .Lgc_yes                    # no resources requested → nothing to bound
	mov  %rax, %rbx
	mov  %r12, %rdi
	lea  ka_resources(%rip), %rsi
	mov  $9, %rdx
	call get_include
	test %rax, %rax
	jz   .Lgc_no                     # req asks resources but caller grant has none
	mov  %rbx, %rdi
	mov  %rax, %rsi
	call resources_subset
	test %rax, %rax
	jz   .Lgc_no
.Lgc_yes:
	mov  $1, %eax
	jmp  .Lgc_ret
.Lgc_no:
	xor  %eax, %eax
.Lgc_ret:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# grants_attenuated(rdi = requested grants array value, rsi = caller token data map) ->
# rax = 1 if every requested grant is covered by some caller grant (i.e. the request does
# not widen scope beyond the caller's authority). Empty requested set → 1.
	.type grants_attenuated, @function
grants_attenuated:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	mov  %rsi, %r15                  # caller token data
	call read_head                   # rdi = req grants → rax=first, rdx=count
	mov  %rax, %r13                  # req cursor
	mov  %rdx, %r14                  # req count
.Lga_req:
	test %r14, %r14
	jz   .Lga_yes
	mov  %r13, %rbx                  # this requested grant map
	# walk the caller grants, seeking one that covers this requested grant
	mov  %r15, %rdi
	lea  ka_grants(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lga_no
	mov  %rax, %rdi
	call read_head                   # caller grants → rax=first, rdx=count
	mov  %rax, %r12                  # caller cursor
	push %r14
	mov  %rdx, %r14                  # caller count (reuse r14 within inner loop)
.Lga_caller:
	test %r14, %r14
	jz   .Lga_uncovered
	mov  %r12, %rdi
	mov  %rbx, %rsi
	call grant_covers
	test %rax, %rax
	jnz  .Lga_covered
	mov  %r12, %rdi
	call skip_value
	mov  %rax, %r12
	dec  %r14
	jmp  .Lga_caller
.Lga_uncovered:
	pop  %r14
	jmp  .Lga_no
.Lga_covered:
	pop  %r14                        # restore outer req count
	# advance req cursor past this grant
	mov  %r13, %rdi
	call skip_value
	mov  %rax, %r13
	dec  %r14
	jmp  .Lga_req
.Lga_yes:
	mov  $1, %eax
	jmp  .Lga_ret
.Lga_no:
	xor  %eax, %eax
.Lga_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# included_key_binds(rdi = entity value ptr, rsi = key33) -> rax = 1 if the entity
# actually hashes to the key it is filed under, else 0.
#
# §3.1 RESOLUTION INTEGRITY. The key is wire-supplied and so is the value, so a byte
# compare on the key alone makes `included` an attacker-chosen address book: whoever
# knows a victim's identity hash files their OWN system/peer under it, signs with
# their own key, and is attributed the victim's authority — every signature in the
# exchange genuine. Measured on the wire 2026-09-14: this peer answered 200.
#
# Fails CLOSED on anything it cannot check (no type, no data, FFI error): an entry
# that cannot be verified is not a resolution.
	.type included_key_binds, @function
included_key_binds:
	push %rbp
	mov  %rsp, %rbp
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	and  $-16, %rsp                  # 16B-align the ec_content_hash FFI call OURSELVES.
                                         # The file's usual "odd number of pushes" idiom
                                         # couples a callee's correctness to its caller's
                                         # frame; included_find_by_key pushes four (even),
                                         # and a future edit there must not be able to
                                         # silently misalign an FFI call here.
	mov  %rdi, %rbx                  # entity
	mov  %rsi, %r15                  # key33
	# type
	mov  %rbx, %rdi
	lea  k_type(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Likb_no
	mov  %rax, %rdi
	call get_text                    # rax = bytes, rdx = len
	mov  %rax, %r12
	mov  %rdx, %r13
	# data (verbatim canonical span)
	mov  %rbx, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Likb_no
	mov  %rax, %r14
	mov  %rax, %rdi
	call skip_value
	sub  %r14, %rax                  # rax = data len
	# ec_content_hash(type, tlen, data, dlen, out33)
	mov  %r12, %rdi
	mov  %r13, %rsi
	mov  %r14, %rdx
	mov  %rax, %rcx
	lea  ch_bind(%rip), %r8
	call ec_content_hash
	test %eax, %eax
	jnz  .Likb_no
	lea  ch_bind(%rip), %rdi
	mov  %r15, %rsi
	mov  $33, %rcx
	call memeq                       # rax = 1 | 0
	jmp  .Likb_ret
.Likb_no:
	xor  %eax, %eax
.Likb_ret:
	lea  -40(%rbp), %rsp             # undo the alignment AND, restoring the push area
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	pop  %rbp
	ret

# included_find_by_key(rdi = included map, rsi = key33 ptr) -> rax = value entity ptr | 0.
# `included` is keyed by 33-byte content hashes; returns the value whose key bytes match
# AND which actually hashes to that key (§3.1 — see included_key_binds).
#
# The bind is HERE, at the single read site all ten callers go through, rather than as a
# separate envelope-wide rung. That is mechanism (b) of §1.8 — discard the key, resolve
# by validated content_hash — so a forged address produces a MISS rather than a new
# refusal class, and each caller's existing rung answers the §5.2a row that lookup
# already owns. 0.8.2.23 ruled that a uniform verdict MUST NOT be required.
	.globl included_find_by_key
	.type included_find_by_key, @function
included_find_by_key:
	push %rbx
	push %r12
	push %r13
	push %r14
	mov  %rsi, %r13                  # key
	call read_head                   # rdi=included → rax=after, rcx=5, rdx=count
	mov  %rax, %r12                  # cursor
	mov  %rdx, %rbx                  # remaining pairs
.Lifk_l:
	test %rbx, %rbx
	jz   .Lifk_no
	mov  %r12, %rdi
	call read_head                   # key bstr: rax=bytes, rdx=len
	mov  %rax, %r14                  # key bytes
	lea  (%rax,%rdx), %r12           # cursor → value
	cmp  $33, %rdx
	jne  .Lifk_skipval
	mov  %r14, %rdi
	mov  %r13, %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lifk_found
.Lifk_skipval:
	mov  %r12, %rdi
	call skip_value                  # skip value entity
	mov  %rax, %r12
	dec  %rbx
	jmp  .Lifk_l
.Lifk_found:
	mov  %r12, %rdi                  # value entity ptr
	mov  %r13, %rsi                  # key33
	call included_key_binds          # §3.1
	test %rax, %rax
	jz   .Lifk_no                    # mis-keyed → MISS, not a second refusal class
	mov  %r12, %rax                  # value ptr (cursor sits at value)
	jmp  .Lifk_ret
.Lifk_no:
	xor  %eax, %eax
.Lifk_ret:
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# find_req_sig(rdi = included map, rsi = author33, rdx = root_ch33) -> rax = 64-byte
# signature ptr | 0. Scans `included` for a system/signature with signer==author and
# target==root_ch. (Pure reader — no FFI — so 16B alignment is irrelevant here.)
	.type find_req_sig, @function
find_req_sig:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	push %rbp
	mov  %rsi, %r13                  # author
	mov  %rdx, %r14                  # root_ch
	call read_head                   # rdi=included → rax=after, rdx=count
	mov  %rax, %r12                  # cursor
	mov  %rdx, %rbx                  # remaining pairs
.Lfrs_l:
	test %rbx, %rbx
	jz   .Lfrs_no
	mov  %r12, %rdi
	call read_head                   # key bstr: rax=bytes, rdx=len
	lea  (%rax,%rdx), %r15           # value entity ptr
	mov  %r15, %rdi
	call skip_value                  # advance cursor to next pair NOW
	mov  %rax, %r12
	dec  %rbx
	# value.type == "system/signature"?
	mov  %r15, %rdi
	lea  k_type(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lfrs_l
	mov  %rax, %rdi
	call get_text
	cmp  $16, %rdx
	jne  .Lfrs_l
	mov  %rax, %rdi
	lea  ta_sig(%rip), %rsi
	mov  $16, %rcx
	call memeq
	test %rax, %rax
	jz   .Lfrs_l
	# data map
	mov  %r15, %rdi
	lea  k_data(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lfrs_l
	mov  %rax, %rbp                  # sig data map
	# signer == author?
	mov  %rbp, %rdi
	lea  ka_signer(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lfrs_l
	mov  %rax, %rdi
	call get_text
	cmp  $33, %rdx
	jne  .Lfrs_l
	mov  %rax, %rdi
	mov  %r13, %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jz   .Lfrs_l
	# target == root_ch?
	mov  %rbp, %rdi
	lea  ka_target(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lfrs_l
	mov  %rax, %rdi
	call get_text
	cmp  $33, %rdx
	jne  .Lfrs_l
	mov  %rax, %rdi
	mov  %r14, %rsi
	mov  $33, %rcx
	call memeq
	test %rax, %rax
	jz   .Lfrs_l
	# match → return signature bytes (64)
	mov  %rbp, %rdi
	lea  ka_sig(%rip), %rsi
	mov  $9, %rdx
	call map_find
	test %rax, %rax
	jz   .Lfrs_l
	mov  %rax, %rdi
	call get_text                    # rax = sig ptr, rdx = 64
	jmp  .Lfrs_ret
.Lfrs_no:
	xor  %eax, %eax
.Lfrs_ret:
	pop  %rbp
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# mcmp33(rdi=a, rsi=b) -> rax = a[i]-b[i] at first differing byte over 33 bytes (0 if equal).
# Sign gives bytewise order. Clobbers only rax, r10, r11.
	.type mcmp33, @function
mcmp33:
	xor  %r10d, %r10d
.Lmc_l:
	cmp  $33, %r10d
	jae  .Lmc_eq
	movzbl (%rdi,%r10), %eax
	movzbl (%rsi,%r10), %r11d
	sub  %r11d, %eax
	jnz  .Lmc_ret
	inc  %r10d
	jmp  .Lmc_l
.Lmc_eq:
	xor  %eax, %eax
.Lmc_ret:
	ret

# find_sig_entity(rdi=included map ptr) -> rax = the system/signature entity ptr | 0
	.type find_sig_entity, @function
find_sig_entity:
	push %rbx
	push %r12
	push %r13
	call read_head                   # rax=cursor, rdx=count
	mov  %rax, %r12
	mov  %rdx, %rbx
.Lfse_loop:
	test %rbx, %rbx
	jz   .Lfse_none
	mov  %r12, %rdi
	call skip_value                  # skip key (33-byte hash)
	mov  %rax, %r12
	mov  %r12, %r13                  # value entity ptr
	mov  %r13, %rdi
	lea  k_type(%rip), %rsi
	mov  $4, %rdx
	call map_find
	test %rax, %rax
	jz   .Lfse_skipval
	mov  %rax, %rdi
	call get_text
	cmp  $16, %rdx
	jne  .Lfse_skipval
	mov  %rax, %rdi
	lea  ta_sig(%rip), %rsi
	mov  $16, %rcx
	call memeq
	test %rax, %rax
	jnz  .Lfse_found
.Lfse_skipval:
	mov  %r13, %rdi
	call skip_value
	mov  %rax, %r12
	dec  %rbx
	jmp  .Lfse_loop
.Lfse_found:
	mov  %r13, %rax
	jmp  .Lfse_ret
.Lfse_none:
	xor  %eax, %eax
.Lfse_ret:
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

# build_echo_response(rdi = exec data map) — system/validate/echo: return the params
# entity verbatim as the result (the §6.11(b) request_id round-trip probe).
	.type build_echo_response, @function
build_echo_response:
	push %rbx
	push %r12
	push %r13
	push %r14
	push %r15
	# params entity ptr + byte length
	lea  ka_params(%rip), %rsi
	mov  $6, %rdx
	call map_find
	test %rax, %rax
	jz   .Lecho_ret
	mov  %rax, %r12                  # params entity ptr
	mov  %rax, %rdi
	call skip_value
	sub  %r12, %rax
	mov  %rax, %r13                  # params entity byte length
	# resp data {result: <params entity raw>, status:200, request_id}
	lea  b_ar_resp(%rip), %r15
	mov  $3, %sil
	call w_map
	lea  k_result(%rip), %rdi
	call w_cstr
	mov  %r12, %rsi
	mov  %r13, %rdx
	call w_raw                       # embed the params entity verbatim
	lea  k_status(%rip), %rdi
	call w_cstr
	mov  $200, %rsi
	call w_uint
	lea  k_rid(%rip), %rdi
	call w_cstr
	mov  g_rid_ptr(%rip), %rsi
	mov  g_rid_len(%rip), %rdx
	call w_txt
	lea  b_ar_resp(%rip), %rax
	mov  %r15, %rdx
	sub  %rax, %rdx
	mov  %rdx, g_ardlen(%rip)
	lea  t_resp(%rip), %rdi
	mov  $32, %rsi
	lea  b_ar_resp(%rip), %rdx
	mov  g_ardlen(%rip), %rcx
	lea  resp_ch2(%rip), %r8
	call ec_content_hash
	# envelope {root: resp}
	lea  b_ar_env(%rip), %r15
	mov  $1, %sil
	call w_map
	lea  k_root(%rip), %rdi
	call w_cstr
	lea  t_resp(%rip), %rdi
	lea  b_ar_resp(%rip), %rsi
	mov  g_ardlen(%rip), %rdx
	lea  resp_ch2(%rip), %rcx
	call w_entity
	lea  b_ar_env(%rip), %rax
	mov  %r15, %r14
	sub  %rax, %r14
	mov  %r14d, %eax
	bswap %eax
	mov  %eax, b_hdr(%rip)
	mov  g_connfd(%rip), %rdi
	lea  b_hdr(%rip), %rsi
	mov  $4, %rdx
	call write_all
	mov  g_connfd(%rip), %rdi
	lea  b_ar_env(%rip), %rsi
	mov  %r14, %rdx
	call write_all
.Lecho_ret:
	pop  %r15
	pop  %r14
	pop  %r13
	pop  %r12
	pop  %rbx
	ret

	.section .note.GNU-stack,"",@progbits

	.section .note.GNU-stack,"",@progbits

