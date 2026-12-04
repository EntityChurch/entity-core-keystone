! entity-core-protocol-fortran — test/s3_selftest.f90 (offline foundation self-test).
!
! Exercises the S3 peer-layer foundation with NO network: the content store + entity tree,
! materialized-entity content_hash + wire round-trip (§1.8 fidelity), L1 identity
! sign/verify, base64 keystore round-trip, and the full §5.2 capability verify-request
! chain on a hand-built authenticated envelope (A grants to B; B's request ALLOWs; a
! tampered signature DENIES). This is the accept-path coverage the rejection-only oracle
! categories cannot reach (the "conformance-green can be vacuous" lesson).
!
! ⛔ IT IS ALSO THE ONLY THING THAT MEASURES §1.4's PD-2 OUTBOUND SUB-DISPATCH GATE.
! §6.8 states the reason in terms: "the defect is wire-invisible, because both readings
! produce a well-formed response and differ only in which authority was consulted." The
! oracle's `dispatch_outbound_reentry` and `concurrency.t1_2` checks going green is NOT
! evidence for the gate, and `tools/arc-probe` files the PD-2 arm under `notDriven` ("needs a
! second peer"). So deleting the five test_pd2_* subroutines below does not turn a
! conformance number red -- it SILENTLY STOPS MEASURING A SECURITY RULE. Two mechanisms keep
! that from happening quietly: this program exits 1 on any failure and `make selftest` /
! run-s3.sh propagate the code, and run-s3.sh additionally asserts a PASS-COUNT FLOOR, so a
! silently-dropped test fails the gate even though nothing went red.
program s3_selftest
  use, intrinsic :: iso_fortran_env, only : int8, int64, output_unit
  use entity_core_status
  use entity_core_cbor
  use entity_core_val
  use entity_core_ent
  use entity_core_store
  use entity_core_identity
  use entity_core_capability
  use entity_core_wire
  use entity_core_keystore
  use entity_core_peer, only : peer_own_grants_for
  implicit none

  integer :: npass, nfail
  npass = 0; nfail = 0

  call test_keystore()
  call test_store()
  call test_entity_roundtrip()
  call test_sign_verify()
  call test_capability_chain()
  ! §1.4 PD-2 (0.8.2.17/.18/.19) — see the header note: wire-invisible, so local-only.
  call test_pd2_uri_helpers()        ! R3 peer_relative_of · R4 grant_path_for
  call test_pd2_carriers()           ! R1 plural carriers · R2 all-or-none arms
  call test_pd2_quorum_root()        ! R7 rooted-at frame · R8 quorum never relaxes D4
  call test_pd2_relaxation()         ! R9 per-clause fail-closed · R6 merged bundle
  call test_pd2_gate()               ! R10 four dimensions · R14 narrow scaffold grant

  write(output_unit, '(a)') ''
  if (nfail > 0) then
    write(output_unit, '(a,i0,a,i0,a)') 'SELFTEST: FAIL (', npass, '/', npass+nfail, ')'
    stop 1
  end if
  write(output_unit, '(a,i0,a,i0,a)') 'SELFTEST: PASS (', npass, '/', npass+nfail, ')'

contains

  subroutine check(name, cond)
    character(len=*), intent(in) :: name
    logical,          intent(in) :: cond
    if (cond) then; npass = npass + 1; write(output_unit,'(a,a)') '  [PASS] ', name
    else; nfail = nfail + 1; write(output_unit,'(a,a)') '  [FAIL] ', name; end if
  end subroutine check

  subroutine test_keystore()
    integer(int8) :: seed(32), rt(32)
    character(len=:), allocatable :: b64, known
    integer(int8), allocatable :: dec(:)
    integer :: i
    do i = 1, 32; seed(i) = int(iand(i*7, 255), int8); end do
    b64 = b64_encode(seed)
    dec = b64_decode(b64)
    call check('base64 round-trip (32-byte seed)', size(dec) == 32)
    if (size(dec) == 32) then; rt = dec(1:32); call check('base64 preserves bytes', all(rt == seed)); end if
    known = b64_encode(keystore_seed_of_hexbyte('11'))
    call check('seed 0x11 x32 == known base64 ERER...', known(1:8) == 'ERERERER')
  end subroutine test_keystore

  subroutine test_store()
    type(store_t) :: s
    type(entity_t) :: a, b, got
    s = store_new()
    a = ent_make('primitive/string', v_text('alpha'))
    b = ent_make('primitive/string', v_text('beta'))
    call store_bind(s, '/x/a', a)
    call store_bind(s, '/x/b', b)
    got = store_get_at(s, '/x/a')
    call check('store bind/get round-trip', got%present .and. ent_type(got) == 'primitive/string')
    got = store_get_by_hash(s, ent_hash(b))
    call check('store get by hash', got%present)
    got = store_get_at(s, '/x/missing')
    call check('store miss -> absent', .not. got%present)
    call store_unbind(s, '/x/a')
    got = store_get_at(s, '/x/a')
    call check('store unbind', .not. got%present)
  end subroutine test_store

  subroutine test_entity_roundtrip()
    type(entity_t) :: e, dec
    type(ecf_value_t) :: wire, decoded
    integer(int8), allocatable :: bytes(:)
    integer :: consumed, stat
    type(ecf_value_t) :: m
    m = v_map_put(v_map_put(v_map_empty(), 'k', v_uint(42_int64)), 'name', v_text('z'))
    e = ent_make('system/peer', m)
    wire = ent_to_cbor(e)
    call cbor_encode(wire, bytes, stat)
    call check('entity wire encode ok', stat == EC_OK)
    call cbor_decode(bytes, decoded, consumed, stat)
    call check('entity wire decode ok', stat == EC_OK .and. consumed == size(bytes))
    call ent_of_cbor(decoded, dec, stat)
    call check('entity of_cbor recomputes hash', stat == EC_OK .and. dec%present)
    if (dec%present) call check('content_hash stable across round-trip', all(ent_hash(dec) == ent_hash(e)))
  end subroutine test_entity_roundtrip

  subroutine test_sign_verify()
    type(id_t) :: id
    type(entity_t) :: target, sig
    integer(int8) :: seed(32)
    seed = keystore_seed_of_hexbyte('11')
    id = id_of_seed(seed)
    call check('peer_id is base58', cap_is_peer_id(id%peer_id))
    target = ent_make('primitive/string', v_text('sign me'))
    sig = id_sign(id, target)
    call check('signature verifies against signer peer', id_verify_signature(sig, id%peer_entity))
    block
      type(id_t) :: other
      other = id_of_seed(keystore_seed_of_hexbyte('22'))
      call check('signature FAILS against wrong peer', .not. id_verify_signature(sig, other%peer_entity))
    end block
  end subroutine test_sign_verify

  subroutine test_capability_chain()
    type(id_t) :: a, b
    type(store_t) :: store
    type(entity_t) :: token, cap_sig, exec, exec_sig
    type(entity_t), allocatable :: inc(:)
    type(envelope_t) :: env
    type(ecf_value_t) :: tm, grants, absent
    integer :: verdict
    logical :: unresolvable
    absent%vkind = EV_ABSENT
    a = id_of_seed(keystore_seed_of_hexbyte('aa'))    ! responder / granter (local)
    b = id_of_seed(keystore_seed_of_hexbyte('bb'))    ! requester / grantee (author)
    store = store_new()
    call store_put_entity(store, a%peer_entity)
    call store_put_entity(store, b%peer_entity)
    ! A mints a token granting system/tree:get to B
    grants = v_arr_add(v_arr_empty(), cap_grant('system/tree', 'system/type/*', 'get', ''))
    tm = v_map_empty()
    tm = v_map_put(tm, 'granter', v_bytes(a%id_hash))
    tm = v_map_put(tm, 'grantee', v_bytes(b%id_hash))
    tm = v_map_put(tm, 'grants', grants)
    tm = v_map_put(tm, 'created_at', v_uint(cap_now_ms()))
    token = ent_make('system/capability/token', tm)
    cap_sig = id_sign(a, token)
    ! B authors an EXECUTE against A's system/tree
    exec = wire_make_execute('r1', '/' // a%peer_id // '/system/tree', 'get', &
                             wire_empty_params(), b%id_hash, ent_hash(token), absent)
    exec_sig = id_sign(b, exec)
    allocate(inc(5))
    inc(1) = token; inc(2) = a%peer_entity; inc(3) = b%peer_entity; inc(4) = cap_sig; inc(5) = exec_sig
    env = env_make(exec, inc)
    verdict = cap_verify_request(a%peer_id, store, env, unresolvable)
    call check('verify_request ALLOWs a valid delegated request', verdict == CV_ALLOW .and. .not. unresolvable)
    call check('permission check ALLOWs system/tree:get', &
      cap_check_permission(a%peer_id, a%peer_id, exec, token, '/' // a%peer_id // '/system/tree'))
    call check('chain-depth pre-check: single token is within bound', &
      .not. cap_chain_exceeds_depth(store, token, inc))
    ! tamper: swap in a signature over the wrong target -> AUTHN_FAIL
    block
      type(entity_t) :: bad_exec, bad_sig
      type(entity_t), allocatable :: inc2(:)
      type(envelope_t) :: env2
      integer :: v2
      logical :: u2
      bad_exec = wire_make_execute('r2', '/' // a%peer_id // '/system/tree', 'get', &
                                   wire_empty_params(), b%id_hash, ent_hash(token), absent)
      bad_sig = id_sign(a, bad_exec)     ! signed by A, but author claims B -> signer!=author
      allocate(inc2(5))
      inc2(1) = token; inc2(2) = a%peer_entity; inc2(3) = b%peer_entity; inc2(4) = cap_sig; inc2(5) = bad_sig
      env2 = env_make(bad_exec, inc2)
      v2 = cap_verify_request(a%peer_id, store, env2, u2)
      call check('verify_request DENIES a mis-signed request (401 authn)', v2 == CV_AUTHN_FAIL)
    end block
  end subroutine test_capability_chain

  ! ══════════════════ §1.4 PD-2 — shared fixture builders ══════════════════

  ! the narrow reentry grant shape: handlers/operations/resources for system/validate/echo,
  ! `peers` ABSENT (so §5.2's Dimension-4 default is {include: [local]} and is still checked).
  function echo_grants() result(g)
    type(ecf_value_t) :: g
    g = v_arr_add(v_arr_empty(), cap_grant('system/validate/echo', &
                                           'system/handler/system/validate/echo', 'echo', ''))
  end function echo_grants

  ! the same grant with an explicit `peers` include list.
  function echo_grants_peers(peer) result(g)
    character(len=*), intent(in) :: peer
    type(ecf_value_t) :: g
    g = v_arr_add(v_arr_empty(), cap_grant('system/validate/echo', &
                                           'system/handler/system/validate/echo', 'echo', peer))
  end function echo_grants_peers

  ! a SINGLE-SIGNATURE capability token minted by `granter` for `grantee_hash`.
  function mk_token(granter, grantee_hash, grants) result(t)
    type(id_t),        intent(in) :: granter
    integer(int8),     intent(in) :: grantee_hash(:)
    type(ecf_value_t), intent(in) :: grants
    type(entity_t) :: t
    type(ecf_value_t) :: tm
    tm = v_map_empty()
    tm = v_map_put(tm, 'granter', v_bytes(granter%id_hash))
    tm = v_map_put(tm, 'grantee', v_bytes(grantee_hash))
    tm = v_map_put(tm, 'grants', grants)
    tm = v_map_put(tm, 'created_at', v_uint(cap_now_ms()))
    t = ent_make('system/capability/token', tm)
  end function mk_token

  ! a MULTI-SIGNATURE (K-of-N) root: `granter` is the §3.6 union {signers, threshold}.
  function mk_quorum_token(s1, s2, threshold, grantee_hash, grants) result(t)
    integer(int8),     intent(in) :: s1(:), s2(:), grantee_hash(:)
    integer(int64),    intent(in) :: threshold
    type(ecf_value_t), intent(in) :: grants
    type(entity_t) :: t
    type(ecf_value_t) :: tm, gm, arr
    arr = v_arr_add(v_arr_add(v_arr_empty(), v_bytes(s1)), v_bytes(s2))
    gm = v_map_put(v_map_put(v_map_empty(), 'signers', arr), 'threshold', v_uint(threshold))
    tm = v_map_put(v_map_empty(), 'granter', gm)
    tm = v_map_put(tm, 'grantee', v_bytes(grantee_hash))
    tm = v_map_put(tm, 'grants', grants)
    tm = v_map_put(tm, 'created_at', v_uint(cap_now_ms()))
    t = ent_make('system/capability/token', tm)
  end function mk_quorum_token

  ! ══════════════════ R3 / R4 — the PD-2 string helpers ══════════════════
  subroutine test_pd2_uri_helpers()
    type(id_t) :: a
    character(len=:), allocatable :: pid
    a = id_of_seed(keystore_seed_of_hexbyte('aa'))
    pid = a%peer_id
    ! R3 — §1.4's THREE SPELLINGS of one address, onto the peer-relative form.
    call check('R3 peer_relative_of: a peer-relative path passes through', &
      cap_peer_relative_of('system/tree') == 'system/tree')
    call check('R3 peer_relative_of: /{peer}/system/tree -> system/tree', &
      cap_peer_relative_of('/' // pid // '/system/tree') == 'system/tree')
    call check('R3 peer_relative_of: entity://{peer}/system/tree -> system/tree', &
      cap_peer_relative_of('entity://' // pid // '/system/tree') == 'system/tree')
    ! ⛔ THE DISCRIMINATING INPUT: an ABSOLUTE path whose first segment is NOT a peer-id keeps
    ! every segment and loses only the leading '/'. An UNCONDITIONAL strip answers
    ! 'protocol/connect' here, which makes every self-minted grant unusable while the handshake
    ! stays green -- the standing defect on smalltalk and forth.
    call check('R3 peer_relative_of: a NON-peer-id first segment is NOT stripped', &
      cap_peer_relative_of('/system/protocol/connect') == 'system/protocol/connect')
    ! ⚠ LABELLED INERT ON PURPOSE. This is the case the sweep recipe originally named for R3,
    ! and it returns at the leading-'/' guard one line ABOVE the conditional strip -- so it
    ! stays green with the strip made unconditional and proves nothing about it. Kept as
    ! corroboration, never as the evidence.
    call check('R3 peer_relative_of: relative system/protocol/connect unchanged (INERT case)', &
      cap_peer_relative_of('system/protocol/connect') == 'system/protocol/connect')
    call check('R3 peer_relative_of: a bare /{peer} -> the empty path', &
      cap_peer_relative_of('/' // pid) == '')
    ! R4 — §6.6's tree walk answers an ABSOLUTE pattern (resolve_handler does exactly that)
    ! while the grant path is built from the peer-relative one. BOTH spellings must land on the
    ! same store key: the wrong concatenation doubles the peer segment, misses, and fails
    ! closed as "no handler grant" -- indistinguishable at the wire from a real refusal.
    call check('R4 grant_path_for: peer-relative pattern -> the §6.8 grant key', &
      cap_grant_path_for(pid, 'system/validate/dispatch-outbound') == &
      '/' // pid // '/system/capability/grants/system/validate/dispatch-outbound')
    call check('R4 grant_path_for: ABSOLUTE pattern does not double the peer segment', &
      cap_grant_path_for(pid, '/' // pid // '/system/validate/dispatch-outbound') == &
      cap_grant_path_for(pid, 'system/validate/dispatch-outbound'))
  end subroutine test_pd2_uri_helpers

  ! ══════════════════ R1 / R2 — the reentry carriers and the arms ══════════════════
  subroutine test_pd2_carriers()
    type(id_t) :: a, b
    type(entity_t) :: holder
    type(entity_t), allocatable :: got(:)
    type(ecf_value_t) :: arr, bad
    integer(int8) :: z33(33)
    a = id_of_seed(keystore_seed_of_hexbyte('aa'))
    b = id_of_seed(keystore_seed_of_hexbyte('bb'))
    z33 = 0_int8
    ! R1 — the PLURAL carrier is an ARRAY of nested entities.
    arr = v_arr_add(v_arr_add(v_arr_empty(), ent_to_cbor(a%peer_entity)), ent_to_cbor(b%peer_entity))
    holder = ent_make('primitive/any', v_map_put(v_map_empty(), 'reentry_granters', arr))
    call ent_entity_list_field(holder, 'reentry_granters', 'reentry_granter', got)
    call check('R1 plural carrier: a 2-member array decodes to 2 entities', size(got) == 2)
    ! ⛔ ONE GOOD MEMBER PLUS ONE BAD ONE. With a single malformed member both readings --
    ! "reject the array" and "skip the bad member" -- answer the empty list, so a one-member
    ! fixture cannot distinguish them. THIS one can: a silently shorter list answers 1.
    arr = v_arr_add(v_arr_add(v_arr_empty(), ent_to_cbor(a%peer_entity)), v_uint(1_int64))
    holder = ent_make('primitive/any', v_map_put(v_map_empty(), 'reentry_granters', arr))
    call ent_entity_list_field(holder, 'reentry_granters', 'reentry_granter', got)
    call check('R1 plural carrier: GOOD + NOT-A-MAP -> absent, never a shorter list', size(got) == 0)
    ! the third rejection branch, driven separately: a member that IS a map and does not
    ! DECODE (a mis-carried content_hash -> EC_HASH_MISMATCH). One malformed shape drives only
    ! one branch, so each gets its own case.
    bad = v_map_put(v_map_put(v_map_put(v_map_empty(), 'type', v_text('system/peer')), &
                              'data', v_map_empty()), 'content_hash', v_bytes(z33))
    arr = v_arr_add(v_arr_add(v_arr_empty(), ent_to_cbor(a%peer_entity)), bad)
    holder = ent_make('primitive/any', v_map_put(v_map_empty(), 'reentry_granters', arr))
    call ent_entity_list_field(holder, 'reentry_granters', 'reentry_granter', got)
    call check('R1 plural carrier: GOOD + UNDECODABLE map -> absent', size(got) == 0)
    ! a PRESENT-but-EMPTY array is absent, which is what makes the arm count (R2) right.
    holder = ent_make('primitive/any', v_map_put(v_map_empty(), 'reentry_granters', v_arr_empty()))
    call ent_entity_list_field(holder, 'reentry_granters', 'reentry_granter', got)
    call check('R1 plural carrier: an EMPTY array is absent', size(got) == 0)
    ! the TRANSITIONAL singular fallback: a list of one. Removed only when the oracle pin moves.
    holder = ent_make('primitive/any', &
      v_map_put(v_map_empty(), 'reentry_granter', ent_to_cbor(a%peer_entity)))
    call ent_entity_list_field(holder, 'reentry_granters', 'reentry_granter', got)
    call check('R1 singular fallback: reentry_granter reads as a list of ONE', size(got) == 1)
    holder = ent_make('primitive/any', v_map_put(v_map_empty(), 'other', v_uint(1_int64)))
    call ent_entity_list_field(holder, 'reentry_granters', 'reentry_granter', got)
    call check('R1 both spellings absent -> empty list', size(got) == 0)
    ! R2 — the triple is ALL-OR-NONE. 3 -> presented, 0 -> ambient, 1 or 2 -> malformed.
    call check('R2 arm: all three present -> PRESENTED', &
      cap_reentry_arm(.true., 1, 1) == RA_PRESENTED)
    call check('R2 arm: none present -> AMBIENT', &
      cap_reentry_arm(.false., 0, 0) == RA_AMBIENT)
    call check('R2 arm: capability alone -> INVALID (400, not ambient)', &
      cap_reentry_arm(.true., 0, 0) == RA_INVALID)
    call check('R2 arm: capability + granters, no signatures -> INVALID', &
      cap_reentry_arm(.true., 1, 0) == RA_INVALID)
    call check('R2 arm: granters + signatures, no capability -> INVALID', &
      cap_reentry_arm(.false., 1, 1) == RA_INVALID)
    call check('R2 arm: an EMPTY granter array counts as absent -> INVALID', &
      cap_reentry_arm(.true., 0, 1) == RA_INVALID)
  end subroutine test_pd2_carriers

  ! ══════════════════ R7 / R8 — the root frame, and the quorum that never relaxes ══════════
  !
  ! THREE CASES, because without (a) and (c) the test cannot distinguish "correctly refuses a
  ! quorum in a foreign frame" from "refuses everything" -- and an arm that denies everything
  ! is exactly what §1.4 warns R7 produces when the frame is passed wrongly.
  !
  ! The fixture has BOTH the local peer and the target as signers, both signing, K=2 of N=2.
  ! A quorum co-signed by the target but NOT including the local peer is refused by §5.5's M6
  ! anyway and would prove nothing about the frame guard.
  subroutine test_pd2_quorum_root()
    type(id_t) :: a, b
    type(store_t) :: store
    type(entity_t) :: qtok, stok
    type(entity_t), allocatable :: incq(:), incs(:)
    integer :: v
    logical :: u
    a = id_of_seed(keystore_seed_of_hexbyte('aa'))    ! LOCAL
    b = id_of_seed(keystore_seed_of_hexbyte('bb'))    ! TARGET
    store = store_new()
    call store_put_entity(store, a%peer_entity)
    call store_put_entity(store, b%peer_entity)
    qtok = mk_quorum_token(a%id_hash, b%id_hash, 2_int64, a%id_hash, echo_grants())
    allocate(incq(5))
    incq(1) = qtok; incq(2) = a%peer_entity; incq(3) = b%peer_entity
    incq(4) = id_sign(a, qtok); incq(5) = id_sign(b, qtok)
    ! (a) ANTECEDENT: the same quorum DOES verify in the LOCAL frame. Without this the refusal
    ! below is satisfied by a fixture that was never valid.
    v = cap_verify_chain_rooted_at(a%peer_id, a%peer_id, store, qtok, incq, u)
    call check('R8(a) a K-of-2 quorum root VERIFIES in the local frame', v == CV_ALLOW)
    ! (b) THE RULE: the same quorum rooted at the TARGET is refused OUTRIGHT. §1.4: "A
    ! multi-signature root NEVER relaxes Dimension 4 -- a K-of-N root is a GROUP's authority."
    ! ⛔ This is the case that reddens when the frame guard is PLANTED AWAY; (a) and (c) do not.
    v = cap_verify_chain_rooted_at(a%peer_id, b%peer_id, store, qtok, incq, u)
    call check('R8(b) the SAME quorum rooted at the TARGET is refused', v == CV_AUTHZ_DENY)
    ! (c) ACCEPTANCE: a SINGLE-signature root minted by the target DOES verify in the target
    ! frame. Without this, "refuses everything" passes (a) and (b).
    stok = mk_token(b, a%id_hash, echo_grants())
    allocate(incs(4))
    incs(1) = stok; incs(2) = a%peer_entity; incs(3) = b%peer_entity; incs(4) = id_sign(b, stok)
    v = cap_verify_chain_rooted_at(a%peer_id, b%peer_id, store, stok, incs, u)
    call check('R8(c) a SINGLE-sig root minted by the target DOES verify in its frame', v == CV_ALLOW)
    ! R7 — the frame parameter is actually READ: the same target-minted root is refused in the
    ! LOCAL frame by §5.5's root-trust rule, which is the behaviour cap_verify_chain keeps.
    v = cap_verify_chain_rooted_at(a%peer_id, a%peer_id, store, stok, incs, u)
    call check('R7 a target-minted root is refused in the LOCAL frame', v == CV_AUTHZ_DENY)
    call check('R7 cap_verify_chain still means "rooted at local"', &
      cap_verify_chain(a%peer_id, store, stok, incs, u) == CV_AUTHZ_DENY)
  end subroutine test_pd2_quorum_root

  ! ══════════════════ R9 / R6 — the relaxation, per clause, and the merged bundle ══════════
  subroutine test_pd2_relaxation()
    type(id_t) :: a, b, c
    type(store_t) :: store, store2, empty
    type(entity_t) :: cred, cred_self, cred_other, cred_peers, qtok, marker
    type(entity_t), allocatable :: bundle(:), bundle_self(:), bundle_other(:), bundle_peers(:)
    type(entity_t), allocatable :: no_sig(:), no_granter(:), bad_sig(:), incq(:)
    type(ecf_value_t) :: scope, rm
    logical :: verified, u
    a = id_of_seed(keystore_seed_of_hexbyte('aa'))    ! LOCAL
    b = id_of_seed(keystore_seed_of_hexbyte('bb'))    ! TARGET
    c = id_of_seed(keystore_seed_of_hexbyte('cc'))    ! a third peer
    store = store_new()
    call store_put_entity(store, a%peer_entity)
    empty = store_new()
    ! the ordinary reentry credential: minted BY the target, naming THIS peer as grantee, with
    ! NO `peers` scope -- absent means the granter, i.e. "you may dispatch back to me".
    cred = mk_token(b, a%id_hash, echo_grants())
    allocate(bundle(4))
    bundle(1) = cred; bundle(2) = b%peer_entity; bundle(3) = a%peer_entity
    bundle(4) = id_sign(b, cred)
    ! R6 POSITIVE — §7a.2a: the credential arrives NESTED IN PARAMS, so the chain verifier must
    ! be handed the MERGED bundle. Resolved against an EMPTY store, so this answers about the
    ! bundle and not about what the store happened to hold.
    call check('R6 the credential resolves OUT OF the merged bundle (empty store)', &
      cap_resolve(bundle, empty, ent_hash(cred))%present)
    call check('R6 the cap SIGNATURE resolves out of the merged bundle', &
      cap_find_signature(ent_hash(cred), bundle)%present)
    call cap_target_minted_relaxation(a%peer_id, b%peer_id, store, cred, bundle, verified, scope)
    ! ⛔ THE PAIR IS THE POINT: `verified` is .true. AND `scope` is absent, and the absent scope
    ! is a RESULT ("relaxes to the target"), not "relaxes nothing". A lone scope return
    ! collapses the two and REFUSES A VALID REENTRY.
    call check('R9 a target-minted credential verifies', verified)
    call check('R9 an ABSENT `peers` scope is a RESULT, not a refusal', &
      verified .and. scope%vkind /= EV_MAP)
    ! R6 NEGATIVE — drop the cap signature and the chain must become unverifiable.
    allocate(no_sig(3))
    no_sig(1) = cred; no_sig(2) = b%peer_entity; no_sig(3) = a%peer_entity
    call cap_target_minted_relaxation(a%peer_id, b%peer_id, store, cred, no_sig, verified, scope)
    call check('R6 dropping the cap signature makes the chain unverifiable', .not. verified)
    ! R6 NEGATIVE — drop the GRANTER identity and the root cannot resolve to the target.
    allocate(no_granter(3))
    no_granter(1) = cred; no_granter(2) = a%peer_entity; no_granter(3) = id_sign(b, cred)
    call cap_target_minted_relaxation(a%peer_id, b%peer_id, store, cred, no_granter, verified, scope)
    call check('R6 dropping the granter identity relaxes NOTHING', .not. verified)
    ! R9 clause 2, two distinct failures that a single fixture would conflate. Neither is an
    ! ERROR: both relax NOTHING and the dispatch is then decided on the handler grant alone.
    !
    ! (i) the §5.2 signer BINDING — the signature is valid, by the wrong peer.
    allocate(bad_sig(4))
    bad_sig(1) = cred; bad_sig(2) = b%peer_entity; bad_sig(3) = a%peer_entity
    bad_sig(4) = id_sign(c, cred)          ! a real signature, signer /= granter
    call cap_target_minted_relaxation(a%peer_id, b%peer_id, store, cred, bad_sig, verified, scope)
    call check('R9 a root signature whose signer is not the granter relaxes NOTHING', .not. verified)
    ! (ii) the Ed25519 verification itself — `signer` IS the granter and the 64 bytes are
    ! another key's. Without this case the check above passes a peer that compares hashes and
    ! never calls verify at all.
    block
      type(entity_t), allocatable :: forged(:)
      type(ecf_value_t) :: sm
      sm = v_map_put(v_map_empty(), 'target', v_bytes(ent_hash(cred)))
      sm = v_map_put(sm, 'signer', v_bytes(b%id_hash))
      sm = v_map_put(sm, 'algorithm', v_text('ed25519'))
      sm = v_map_put(sm, 'signature', v_bytes(ent_bytes(id_sign(c, cred), 'signature')))
      allocate(forged(4))
      forged(1) = cred; forged(2) = b%peer_entity; forged(3) = a%peer_entity
      forged(4) = ent_make('system/signature', sm)
      call cap_target_minted_relaxation(a%peer_id, b%peer_id, store, cred, forged, verified, scope)
      call check('R9 a credential whose signature does not VERIFY relaxes NOTHING', .not. verified)
    end block
    ! R9 clause 4 — granted to SOMEONE ELSE relaxes nothing (the LEAF `grantee` must be local).
    cred_other = mk_token(b, c%id_hash, echo_grants())
    allocate(bundle_other(5))
    bundle_other(1) = cred_other; bundle_other(2) = b%peer_entity
    bundle_other(3) = a%peer_entity; bundle_other(4) = c%peer_entity
    bundle_other(5) = id_sign(b, cred_other)
    call cap_target_minted_relaxation(a%peer_id, b%peer_id, store, cred_other, bundle_other, &
                                      verified, scope)
    call check('R9 a credential granted to SOMEONE ELSE relaxes nothing', .not. verified)
    ! R9 clause 1 — ⛔ UNOBSERVABLE WITH A FOREIGN-MINTED FIXTURE, so this one is SELF-minted:
    ! rooted at the local peer it verifies on every OTHER clause, and only `target == local`
    ! refuses it. A B-minted credential with target == local would be refused by root trust and
    ! would say nothing about clause 1.
    cred_self = mk_token(a, a%id_hash, echo_grants())
    allocate(bundle_self(3))
    bundle_self(1) = cred_self; bundle_self(2) = a%peer_entity; bundle_self(3) = id_sign(a, cred_self)
    call check('R9 clause-1 antecedent: the SELF-minted credential is chain-valid locally', &
      cap_verify_chain(a%peer_id, store, cred_self, bundle_self, u) == CV_ALLOW)
    call cap_target_minted_relaxation(a%peer_id, a%peer_id, store, cred_self, bundle_self, &
                                      verified, scope)
    call check('R9 clause 1: target == local relaxes nothing (self-minted fixture)', .not. verified)
    ! R9 clause 3 — a REVOKED credential relaxes nothing. Same bundle, a store carrying the
    ! §5.1 marker.
    store2 = store_new()
    call store_put_entity(store2, a%peer_entity)
    rm = v_map_put(v_map_put(v_map_empty(), 'token', v_bytes(ent_hash(cred))), &
                   'revoked_at', v_uint(cap_now_ms()))
    marker = ent_make('system/capability/revocation', rm)
    call store_bind(store2, '/' // a%peer_id // '/system/capability/revocations/' // &
                    hexlc(ent_hash(cred)), marker)
    call cap_target_minted_relaxation(a%peer_id, b%peer_id, store2, cred, bundle, verified, scope)
    call check('R9 clause 3: a REVOKED credential relaxes nothing', .not. verified)
    ! R9 clause 5 / the scope value — a credential carrying an explicit `peers` scope relaxes
    ! to THAT scope, and the pair says so (verified .true. AND scope a map).
    cred_peers = mk_token(b, a%id_hash, echo_grants_peers(b%peer_id))
    allocate(bundle_peers(4))
    bundle_peers(1) = cred_peers; bundle_peers(2) = b%peer_entity
    bundle_peers(3) = a%peer_entity; bundle_peers(4) = id_sign(b, cred_peers)
    call cap_target_minted_relaxation(a%peer_id, b%peer_id, store, cred_peers, bundle_peers, &
                                      verified, scope)
    call check('R9 an explicit `peers` scope comes back as the relaxation', &
      verified .and. scope%vkind == EV_MAP)
    ! R8 + R9 together: a QUORUM-rooted credential relaxes NOTHING -- relaxTo == none. This is
    ! the input the gate's fourth row then refuses.
    qtok = mk_quorum_token(a%id_hash, b%id_hash, 2_int64, a%id_hash, echo_grants())
    allocate(incq(5))
    incq(1) = qtok; incq(2) = a%peer_entity; incq(3) = b%peer_entity
    incq(4) = id_sign(a, qtok); incq(5) = id_sign(b, qtok)
    call cap_target_minted_relaxation(a%peer_id, b%peer_id, store, qtok, incq, verified, scope)
    call check('R8 a K-of-N-rooted credential relaxes NOTHING (relaxTo == none)', .not. verified)
  end subroutine test_pd2_relaxation

  ! ══════════════════ R10 / R14 — the four-dimension gate, and the narrow grant ══════════
  !
  ! ⭐ THE DISCRIMINATING VECTOR IS THE BYPASS ROW: a VALID credential presented to a handler
  ! whose OWN grant does not cover the request MUST refuse. The two obvious vectors -- both
  ! sources agree -> allow, no source -> refuse -- are exactly the two that pass a peer whose
  ! credential path bypasses the grant.
  !
  ! ⛔ AND ONE BYPASS ROW PER DIMENSION, FOUR AND NOT ONE, WITH THE PATTERN AND THE RESOURCE
  ! DECOUPLED. In the handler the resource target is DERIVED from the same peer-relative target
  ! as the handler pattern, so a single bypass row leaves whole dimensions unmeasured: deleting
  ! Dimension 1 entirely stays green when Dimension 3 answers for both. These rows pass the two
  ! independently, which no wire probe can do.
  subroutine test_pd2_gate()
    type(id_t) :: a, b, c
    type(entity_t) :: hgrant, hgrant_peers, absent_grant
    type(ecf_value_t) :: res_echo, res_other, absent, relax_b
    a = id_of_seed(keystore_seed_of_hexbyte('aa'))    ! LOCAL
    b = id_of_seed(keystore_seed_of_hexbyte('bb'))    ! TARGET
    c = id_of_seed(keystore_seed_of_hexbyte('cc'))    ! a third peer
    absent%vkind = EV_ABSENT
    absent_grant%present = .false.
    hgrant       = mk_token(a, a%id_hash, echo_grants())
    hgrant_peers = mk_token(a, a%id_hash, echo_grants_peers(b%peer_id))
    res_echo  = wire_resource_target('system/handler/system/validate/echo')
    res_other = wire_resource_target('system/handler/system/validate/other')
    relax_b   = m_submap(arr_item(echo_grants_peers(b%peer_id), 1), 'peers')
    ! COMPOSE — a valid credential and a handler grant that covers the request.
    call check('R10 COMPOSE: credential + covering grant -> ALLOW', &
      cap_check_outbound_sub_dispatch(a%peer_id, b%peer_id, 'system/validate/echo', 'echo', &
                                      hgrant, res_echo, .true., absent))
    ! BYPASS × Dimension 1 — the handler pattern is not covered; the RESOURCE still is.
    call check('R10 BYPASS D1: handlers does not cover the pattern -> REFUSE', &
      .not. cap_check_outbound_sub_dispatch(a%peer_id, b%peer_id, 'system/validate/other', 'echo', &
                                           hgrant, res_echo, .true., absent))
    ! BYPASS × Dimension 2 — the operation is not covered. The credential is the SAME one.
    call check('R10 BYPASS D2: operations does not cover the operation -> REFUSE', &
      .not. cap_check_outbound_sub_dispatch(a%peer_id, b%peer_id, 'system/validate/echo', 'put', &
                                           hgrant, res_echo, .true., absent))
    ! BYPASS × Dimension 3 — the resource is not covered; the PATTERN still is.
    call check('R10 BYPASS D3: resources does not cover the target -> REFUSE', &
      .not. cap_check_outbound_sub_dispatch(a%peer_id, b%peer_id, 'system/validate/echo', 'echo', &
                                           hgrant, res_other, .true., absent))
    ! BYPASS × Dimension 4 — the credential relaxes to B and the dispatch targets C.
    call check('R10 BYPASS D4: the relaxation does not cover the target -> REFUSE', &
      .not. cap_check_outbound_sub_dispatch(a%peer_id, c%peer_id, 'system/validate/echo', 'echo', &
                                           hgrant, res_echo, .true., relax_b))
    ! AMBIENT — no credential, a foreign target, and a grant naming no peers.
    call check('R10 AMBIENT: no credential + foreign target -> REFUSE', &
      .not. cap_check_outbound_sub_dispatch(a%peer_id, b%peer_id, 'system/validate/echo', 'echo', &
                                           hgrant, res_echo, .false., absent))
    ! The quorum row: R8 answered relaxTo == none, which reaches the gate as have_relax .false.
    call check('R10 quorum row: relaxTo == none -> REFUSE', &
      .not. cap_check_outbound_sub_dispatch(a%peer_id, b%peer_id, 'system/validate/echo', 'echo', &
                                           hgrant, res_echo, .false., absent))
    ! ACCEPT-PATH GUARDS, so none of the refusals above is satisfied by a gate that denies
    ! everything. §1.4: an absent `peers` scope defaults to {include: [local]} and is STILL
    ! CHECKED -- which means it must also still ALLOW a local target.
    call check('R10 D4 default: an absent `peers` scope ALLOWS the local target', &
      cap_check_outbound_sub_dispatch(a%peer_id, a%peer_id, 'system/validate/echo', 'echo', &
                                      hgrant, res_echo, .false., absent))
    call check('R10 D4: a grant that NAMES the target in `peers` allows it unrelaxed', &
      cap_check_outbound_sub_dispatch(a%peer_id, b%peer_id, 'system/validate/echo', 'echo', &
                                      hgrant_peers, res_echo, .false., absent))
    ! §6.8: "a handler with no valid grant does not run" -- and never falls back to the
    ! credential, however good it is.
    call check('R10 no handler grant -> REFUSE even with a valid credential', &
      .not. cap_check_outbound_sub_dispatch(a%peer_id, b%peer_id, 'system/validate/echo', 'echo', &
                                           absent_grant, res_echo, .true., absent))
    ! R14 — the scaffold grant must be NARROW. ⚠ An empty grant and a WIDE grant fail in
    ! opposite directions and both look fine: empty turns the legitimate probe red immediately
    ! (loud), wide makes the gate accept everything so the BYPASS rows above cannot fire
    ! (silent). The second is the one that ships, so the narrowness is asserted directly.
    block
      type(ecf_value_t) :: g
      type(str_t), allocatable :: ops(:)
      g = peer_own_grants_for('system/validate/dispatch-outbound')
      call check('R14 dispatch-outbound carries exactly one grant entry', arr_count(g) == 1)
      ops = text_list(m_array(m_submap(arr_item(g, 1), 'operations'), 'include'))
      call check('R14 its operations include list carries exactly ONE entry (not empty)', &
        size(ops) == 1)
      ! and that one entry is `echo`, NOT `*` -- a wide grant also has size 1, so the pair
      ! of assertions is what makes the narrowness claim real.
      if (size(ops) == 1) call check('R14 the one operation is `echo`, not `*`', ops(1)%s == 'echo')
      call check('R14 a handler that never dispatches onward keeps an EMPTY grant', &
        arr_count(peer_own_grants_for('system/tree')) == 0)
    end block
  end subroutine test_pd2_gate

end program s3_selftest
