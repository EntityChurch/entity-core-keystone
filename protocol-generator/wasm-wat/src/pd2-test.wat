;; pd2-test.wat — the offline gate for §1.4's PD-2 rule on the outbound sub-dispatch seam.
;;
;; ⛔ THIS IS THE ONLY THING THAT MEASURES THE RULE. §6.8 says the defect PD-2 closes is
;; WIRE-INVISIBLE: "both readings produce a well-formed response and differ only in which
;; authority was consulted." The conformance oracle's dispatch_outbound_* checks going green is
;; NOT evidence for any assertion in this file, and tools/arc-probe files the PD-2 arm under
;; `notDriven` ("needs a second peer"). Deleting the `pd2-test` step from run-s2.sh does not turn
;; a number red — it silently stops measuring a security rule.
;;
;; It is wired into run-s2.sh through `run_gate pd2-test`, which READS THE EXIT CODE (a step
;; whose rc is printed and not tested is a gate that cannot go red). This peer has no run-s3.sh
;; — it is one of seven without one — so run-s2.sh is the harness that exists here, and the
;; per-gate rc discipline was already its shape.
;;
;; No live socket and no oracle: the module builds real Ed25519-signed fixtures over the codec
;; seam and calls dispatch.wat's exported predicates directly. Three identities are derived from
;; fixed seeds — L (the LOCAL peer), T (the TARGET), C (a third party) — so "minted by the
;; target", "minted by us" and "granted to someone else" are all constructible.
;;
;; WHAT EACH BLOCK IS FOR, because a test that cannot say what it discriminates is decoration:
;;
;;   R3   the CONDITIONAL strip. The obvious test — f("system/protocol/connect") == itself — is
;;        INERT: it returns at the leading-'/' guard and never reaches the strip, so an
;;        unconditional strip passes it too. Case 11 is the discriminator.
;;   R4   both pattern spellings map to ONE key, with no doubled peer segment.
;;   R11  extract_peer, including the two inputs that must answer the LOCAL peer.
;;   R10  COMPOSE + a BYPASS row PER DIMENSION. One bypass row is not enough: the resource
;;        target is derived from the same peer-relative target as the handler pattern, so a gate
;;        missing Dimension 1 entirely still answers an operation-shaped bypass correctly through
;;        Dimension 3 and a four-case table stays green over the hole (measured twice in this
;;        cohort). Rows 41-44 decouple the pattern from the resource for exactly that reason.
;;   R7   BOTH arms. A refusal test alone passes a stub that denies everything — which is this
;;        peer's OWN recorded failure: before it had a chain walk, ~10 `security` chain vectors
;;        passed because it refused EVERY chain.
;;   R8   all THREE cases. (a) the quorum DOES verify in the local frame; (b) the same quorum is
;;        refused in the target frame; (c) a single-signature target-minted root DOES relax.
;;        Without (a) and (c) the test cannot tell "correctly refuses quorum" from "refuses
;;        everything". Verify the guard by PLANTING IT AWAY: case 54 must go red while 53 stays
;;        green. The quorum here is CO-SIGNED BY THE TARGET — a root T genuinely signed alongside
;;        L — because a probe that only drives "listed but not signed" finds it refused by §5.5's
;;        M6 and wrongly concludes the branch is sound.
;;   R9   a clause per case, including the one the wire cannot reach (clause 1 needs a SELF-minted
;;        credential: with target == local the root frame is local too, so root trust already
;;        refuses a foreign-minted chain and the clause changes no verdict).
;;   R6   the negative: drop the cap signature from the bundle and the chain MUST become
;;        unverifiable. A grep cannot check the bundle and neither can the wire — the validator
;;        also carries the credential in the parent envelope, so a peer building the bundle with
;;        the wrong keys still passes the wire probe, working off a copy nobody put there.
;;
;; EXIT CODES (0 = PASS; the code IS the assert id). On PASS the module's last line is
;; `pd2-test: CASES <n>`, every expect having counted itself; run-s2.sh holds n to a FLOOR, so a
;; DELETED case reddens the gate as surely as a broken one (recipe C10 — both mechanisms).
;;    1  fixture: seed_to_pubkey / format_peer_id / identity_hash failed
;;   10  R3 peer-relative input not returned unchanged            [INERT — see header]
;;   11  R3 ABSOLUTE non-peer-id first segment was stripped       [THE DISCRIMINATOR]
;;   12  R3 "/{pidT}/system/tree" did not answer "system/tree"
;;   13  R3 "entity://{pidT}/system/tree" did not answer "system/tree"
;;   14  R3 "/{pidT}/system/protocol/connect" lost "system"
;;   15  R3 "entity://host/system/tree" kept its NON-peer-id authority   [C18(c)]
;;   20  R4 peer-relative pattern built the wrong key
;;   21  R4 ABSOLUTE pattern built a different key (doubled peer segment)
;;   30  R11 schemed absolute uri did not answer the target peer
;;   31  R11 peer-relative uri did not answer the LOCAL peer
;;   32  R11 absolute non-peer-id first segment did not answer the LOCAL peer
;;   33  R11 "entity://host/system/tree" did not answer the LOCAL peer (§1.4 extract_peer's
;;       is_peer_id test applies to the authority — reasoning at the case)
;;   40  R10 COMPOSE refused          (valid credential + the grant covers)
;;   41  R10 BYPASS Dimension 1 allowed (handler pattern the grant does not cover)
;;   42  R10 BYPASS Dimension 2 allowed (operation the grant does not cover)
;;   43  R10 BYPASS Dimension 3 allowed (resource the grant does not cover)
;;   44  R10 BYPASS Dimension 4 allowed (credential relaxes to a DIFFERENT peer)
;;   45  R10 AMBIENT arm allowed       (no credential, foreign target, grant names no peers)
;;   46  R10 ambient LOCAL target refused (D4's absent default is {include:[local]} and PASSES)
;;   47  R10 relaxation naming the target did not allow
;;   48  R10 grant whose own `peers` names the target did not allow
;;   50  R7/R8(c) single-sig TARGET-minted root refused in the target frame   [ACCEPTANCE]
;;   51  R7 foreign root accepted where the LOCAL peer was expected           [REFUSAL]
;;   52  R7 self-minted root refused in the LOCAL frame  [the default path must still accept]
;;   53  R8(a) the quorum did NOT verify in the LOCAL frame  [ANTECEDENT]
;;   54  R8(b) the quorum was ACCEPTED in the TARGET frame   [THE RULE]
;;   55  R7 a THIRD-PARTY-minted root (C→L) was accepted in the TARGET frame   [ROOT TRUST]
;;   60  R9 clause 1: target == local relaxed something
;;   61  R9 a valid target-minted credential relaxed nothing
;;   62  R9 absent `peers` did not answer "the target itself" (scope should be 0)
;;   63  R9 clause 4: a credential granted to SOMEONE ELSE relaxed something
;;   64  R6/R9 a chain whose cap signature is missing from the bundle relaxed something
;;   65  R9 clause 2: a THIRD-PARTY-minted credential (C→L) relaxed Dimension 4 toward T

(module
  (import "codec" "memory" (memory 17))
  (import "codec" "ec_content_hash"   (func $content_hash (param i32 i32 i32 i32 i32) (result i32)))
  (import "codec" "ec_ed25519_sign"   (func $ed_sign      (param i32 i32 i32 i32) (result i32)))
  (import "wire" "w_map"   (func $w_map   (param i64)))
  (import "wire" "w_array" (func $w_array (param i64)))
  (import "wire" "w_uint"  (func $w_uint  (param i64)))
  (import "wire" "w_text"  (func $w_text  (param i32 i32)))
  (import "wire" "w_bstr"  (func $w_bstr  (param i32 i32)))
  (import "wire" "w_bytes" (func $w_bytes (param i32 i32)))
  (import "wire" "streq"   (func $streq   (param i32 i32 i32 i32) (result i32)))
  (import "wire" "g_wp"    (global $g_wp (mut i32)))
  (import "identity" "id_init"         (func $id_init))
  (import "identity" "seed_to_pubkey"  (func $seed_to_pubkey  (param i32 i32) (result i32)))
  (import "identity" "identity_hash"   (func $identity_hash   (param i32 i32) (result i32)))
  (import "identity" "format_peer_id"  (func $format_peer_id  (param i32 i32 i32 i32) (result i32)))
  (import "identity" "build_peer_data" (func $build_peer_data (param i32 i32) (result i32)))
  (import "dispatch" "disp_init"          (func $disp_init))
  (import "dispatch" "peer_relative_of"   (func $peer_relative_of (param i32 i32 i32) (result i32)))
  (import "dispatch" "grant_path_for"     (func $grant_path_for   (param i32 i32 i32) (result i32)))
  (import "dispatch" "extract_peer_of"    (func $extract_peer_of  (param i32 i32 i32 i32)))
  (import "dispatch" "target_minted_relax" (func $target_minted_relax (param i32 i32 i32 i32) (result i32)))
  (import "dispatch" "g_relaxp"           (global $g_relaxp (mut i32)))
  (import "dispatch" "verify_cap_rooted_at"
          (func $verify_rooted (param i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "dispatch" "check_outbound_sub_dispatch"
          (func $gate (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_snapshot_preview1" "fd_write"  (func $fd_write (param i32 i32 i32 i32) (result i32)))

  ;; Three distinct seeds → three distinct identities. L is the LOCAL peer (it takes the peer's
  ;; own 0x420000/0x420200/0x440000 slots, exactly as host.wat sets them at startup).
  (data $seedL "\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11\11")
  (data $seedT "\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22\22")
  (data $seedC "\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33\33")
  (data $u_conn   "system/protocol/connect")                      ;; 23
  (data $u_atree  "/system/tree")                                 ;; 12
  (data $u_tree   "system/tree")                                  ;; 11
  (data $u_other  "system/validate/other")                        ;; 21
  (data $u_hother "system/handler/system/tree")                   ;; 26
  (data $u_put    "put")                                          ;; 3
  (data $u_gkey   "system/capability/grants/system/validate/echo") ;; 45
  (data $u_cases  "pd2-test: CASES ")                             ;; 16
  (data $u_host   "host")                                         ;; 4  (a NON-peer-id authority)

  ;; ── memory map, all inside 0x470000..0x47FFFF (between dispatch's rodata, which ends at
  ;; ── 0x466D40, and host.wat's event-loop tables at 0x480000 — neither of which this unit
  ;; ── instantiates). dispatch's own scratch at 0x900000+ and its store at 0xA00000+ are used
  ;; ── by the code under test and are NOT touched here.
  ;;   0x470000 seedL   0x470020 seedT   0x470040 seedC
  ;;   0x470100 pubT    0x470120 pubC
  ;;   0x470200 idhashT 0x470240 idhashC          (idhashL is the peer's own, at 0x440000)
  ;;   0x470300 pidT (+len @0x4703C0)   0x470400 pidC (+len @0x4704C0)
  ;;   0x470500 peerL entity (+len @0x4705C0)
  ;;   0x470600 peerT entity (+len @0x4706C0)
  ;;   0x470700 peerC entity (+len @0x4707C0)
  ;;   content hashes + lengths of the chain fixtures (each entity lives in its own 1 KiB slot
  ;;   in 0x479000.., below):
  ;;     credT (T→L) ch @0x470900 len @0x470940     sigT  ch @0x470B00 len @0x470B40
  ;;     credL (L→L) ch @0x470D00 len @0x470D40     sigL  ch @0x470F00 len @0x470F40
  ;;     credQ (K-of-2 [L,T] → L) ch @0x471100 len @0x471140
  ;;     sigQL ch @0x471300 len @0x471340           sigQT ch @0x471500 len @0x471540
  ;;     credX (T→C) ch @0x471700 len @0x471740     sigX  ch @0x471900 len @0x471940
  ;;     credC (C→L) ch @0x471B00 len @0x471B40     sigC  ch @0x471D00 len @0x471D40
  ;;   ⚠ TWO LAYOUT DEFECTS, found 2026-10-25 by the first ASSEMBLED run (the sweep authored this
  ;;   file from static analysis only, which cannot see either). Both made case 50 fail at the
  ;;   very first link, with $included_find_by_key MISSING because the bundle filed the leaf
  ;;   under a key it no longer hashed to:
  ;;     (1) each length was stored at ch+4 — INSIDE its own 33-byte content hash — so storing
  ;;         the length overwrote hash bytes 4..7 after the hash had been computed;
  ;;     (2) each entity sat 0x100 below its hash (credT at 0x470800), and a capability token
  ;;         entity is ~313 bytes (credQ more), so writing it overran the hash too.
  ;;   Lengths now live at ch+0x40 and entities in their own 1 KiB slots.
  ;;   0x472000 bundle build table (12 B/slot)
  ;;   0x472100 bundleT   0x473000 bundleL   0x474000 bundleQ   0x475000 bundleX   0x476000 bundleNS
  ;;   0x477000 narrow grant   0x477400 grant with an explicit `peers`
  ;;   0x477800 relax scope {include:[pidT]}   0x477C00 relax scope {include:[pidC]}
  ;;   0x478000 uri/path literals   0x478200.. runtime-built uris (4 × 0x200)
;;   0x478180 "host" (4)   0x478A00 runtime-built "entity://host/system/tree" (25, own slot)
  ;;   0x479000 credT  0x479400 sigT  0x479800 credL  0x479C00 sigL
  ;;   0x47A000 credQ  0x47A400 sigQL 0x47A800 sigQT  0x47AC00 credX  0x47B000 sigX   (1 KiB each)
  ;;   0x47B400 credC  0x47B800 sigC   0x47C000 bundleCF (L, C, credC, sigC)
  ;;   0x47D000 peer_relative_of out   0x47D400 / 0x47D800 grant_path_for outs
  ;;   0x47DC00 extract_peer_of out (+len @0x47DC80)
  ;;   0x47E000 mk_peer staging   0x47E400 sig64 staging   0x47E800 mk_sig staging
  ;;   0x47EC00 mk_cred staging   0x47F000 verify_cap_rooted_at throwaway `out`
  ;;   0x47FC00 the CASES report line   0x47FD00 its iovec

  ;; the {data,type,content_hash} nested-entity shape, byte-identical to dispatch's $w_entity
  ;; (which is internal). Canonical key order: data(4) < type(4) < content_hash(12).
  (func $w_ent (param $tp i32) (param $tl i32) (param $dp i32) (param $dl i32) (param $ch i32)
    (call $w_map (i64.const 3))
    (call $w_text (i32.const 0x460010) (i32.const 4))  (call $w_bytes (local.get $dp) (local.get $dl))
    (call $w_text (i32.const 0x460020) (i32.const 4))  (call $w_text  (local.get $tp) (local.get $tl))
    (call $w_text (i32.const 0x460030) (i32.const 12)) (call $w_bstr  (local.get $ch) (i32.const 33)))

  ;; THE CASE COUNT — the second of R16's two mechanisms (recipe C10). The exit code catches a
  ;; case that BREAKS; it cannot catch a case that is DELETED, because nothing goes red and the
  ;; module still exits 0. So every expect counts itself, and _start's last act is to print
  ;;   pd2-test: CASES <n>
  ;; which run-s2.sh holds to a FLOOR. The floor lives in the harness, not here (C33): a floor
  ;; in the file whose cases it counts is edited in the same diff that deletes the case.
  (global $cases (mut i32) (i32.const 0))
  (func $expect_eq (param $got i32) (param $gl i32) (param $want i32) (param $wl i32) (param $code i32)
    (global.set $cases (i32.add (global.get $cases) (i32.const 1)))
    (if (i32.eqz (call $streq (local.get $got) (local.get $gl) (local.get $want) (local.get $wl)))
      (then (call $exit (local.get $code)))))
  (func $expect1 (param $v i32) (param $code i32)
    (global.set $cases (i32.add (global.get $cases) (i32.const 1)))
    (if (i32.eqz (local.get $v)) (then (call $exit (local.get $code)))))
  (func $expect0 (param $v i32) (param $code i32)
    (global.set $cases (i32.add (global.get $cases) (i32.const 1)))
    (if (local.get $v) (then (call $exit (local.get $code)))))

  ;; write "pd2-test: CASES <n>\n" to stdout (n < 1000). Staging at 0x47FC00, iovec at 0x47FD00.
  (func $report_cases
    (local $p i32) (local $n i32)
    (memory.init $u_cases (i32.const 0x47FC00) (i32.const 0) (i32.const 16))
    (local.set $p (i32.const 0x47FC10))
    (local.set $n (global.get $cases))
    (if (i32.ge_u (local.get $n) (i32.const 100))
      (then (i32.store8 (local.get $p) (i32.add (i32.const 0x30) (i32.div_u (local.get $n) (i32.const 100))))
            (local.set $p (i32.add (local.get $p) (i32.const 1)))))
    (if (i32.ge_u (local.get $n) (i32.const 10))
      (then (i32.store8 (local.get $p) (i32.add (i32.const 0x30)
                          (i32.rem_u (i32.div_u (local.get $n) (i32.const 10)) (i32.const 10))))
            (local.set $p (i32.add (local.get $p) (i32.const 1)))))
    (i32.store8 (local.get $p) (i32.add (i32.const 0x30) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.add (local.get $p) (i32.const 1)) (i32.const 0x0a))
    (i32.store (i32.const 0x47FD00) (i32.const 0x47FC00))
    (i32.store (i32.const 0x47FD04) (i32.sub (i32.add (local.get $p) (i32.const 2)) (i32.const 0x47FC00)))
    (drop (call $fd_write (i32.const 1) (i32.const 0x47FD00) (i32.const 1) (i32.const 0x47FD08))))

  ;; system/peer ENTITY for the pubkey at $pub: identity hash → $idh (33), entity → $ent.
  ;; Returns the entity length. The key `included` will file it under IS $idh, so
  ;; $included_key_binds's recomputation binds by construction.
  (func $mk_peer (param $pub i32) (param $idh i32) (param $ent i32) (result i32)
    (local $dl i32)
    (local.set $dl (call $build_peer_data (local.get $pub) (i32.const 0x47E000)))
    (if (call $identity_hash (local.get $pub) (local.get $idh)) (then (call $exit (i32.const 1))))
    (global.set $g_wp (local.get $ent))
    (call $w_ent (i32.const 0x4614c0) (i32.const 11) (i32.const 0x47E000) (local.get $dl) (local.get $idh))
    (i32.sub (global.get $g_wp) (local.get $ent)))

  ;; system/signature ENTITY: $seed signs the 33 bytes at $target33; `signer` is $signer.
  ;; Canonical key order: signer(6) < target(6) < algorithm(9) < signature(9).
  (func $mk_sig (param $seed i32) (param $signer i32) (param $target33 i32)
                (param $ch i32) (param $ent i32) (result i32)
    (local $dl i32)
    (drop (call $ed_sign (local.get $seed) (local.get $target33) (i32.const 33) (i32.const 0x47E400)))
    (global.set $g_wp (i32.const 0x47E800))
    (call $w_map (i64.const 4))
    (call $w_text (i32.const 0x461100) (i32.const 6))  (call $w_bstr (local.get $signer) (i32.const 33))
    (call $w_text (i32.const 0x461140) (i32.const 6))  (call $w_bstr (local.get $target33) (i32.const 33))
    (call $w_text (i32.const 0x461180) (i32.const 9))  (call $w_text (i32.const 0x461600) (i32.const 7))
    (call $w_text (i32.const 0x4610c0) (i32.const 9))  (call $w_bstr (i32.const 0x47E400) (i32.const 64))
    (local.set $dl (i32.sub (global.get $g_wp) (i32.const 0x47E800)))
    (drop (call $content_hash (i32.const 0x461500) (i32.const 16) (i32.const 0x47E800) (local.get $dl) (local.get $ch)))
    (global.set $g_wp (local.get $ent))
    (call $w_ent (i32.const 0x461500) (i32.const 16) (i32.const 0x47E800) (local.get $dl) (local.get $ch))
    (i32.sub (global.get $g_wp) (local.get $ent)))

  ;; system/capability/token ENTITY, root (no `parent`). grants = ONE narrow reentry entry with
  ;; NO `peers` field — the ordinary target-minted shape, which is why R9's absent-`peers`
  ;; default has to mean "the granter" and not "the dispatcher".
  ;; $quorum != 0 makes the granter the K-of-2 map {signers:[$q1,$q2], threshold:2} instead of
  ;; the bare 33-byte hash in $gtr.
  ;; Canonical key order: grants(6) < grantee(7) < granter(7) < created_at(10).
  (func $mk_cred (param $gee i32) (param $gtr i32) (param $quorum i32) (param $q1 i32) (param $q2 i32)
                 (param $ch i32) (param $ent i32) (result i32)
    (local $dl i32)
    (global.set $g_wp (i32.const 0x47EC00))
    (call $w_map (i64.const 4))
    (call $w_text (i32.const 0x4611c0) (i32.const 6))                                    ;; grants
    (call $w_array (i64.const 1))
    (call $w_map (i64.const 3))
    (call $w_text (i32.const 0x461300) (i32.const 8))                                    ;; handlers
    (call $w_map (i64.const 1)) (call $w_text (i32.const 0x4613c0) (i32.const 7))
    (call $w_array (i64.const 1)) (call $w_text (i32.const 0x466a00) (i32.const 20))
    (call $w_text (i32.const 0x461340) (i32.const 9))                                    ;; resources
    (call $w_map (i64.const 1)) (call $w_text (i32.const 0x4613c0) (i32.const 7))
    (call $w_array (i64.const 1)) (call $w_text (i32.const 0x466a80) (i32.const 35))
    (call $w_text (i32.const 0x461380) (i32.const 10))                                   ;; operations
    (call $w_map (i64.const 1)) (call $w_text (i32.const 0x4613c0) (i32.const 7))
    (call $w_array (i64.const 1)) (call $w_text (i32.const 0x466b20) (i32.const 4))
    (call $w_text (i32.const 0x461200) (i32.const 7)) (call $w_bstr (local.get $gee) (i32.const 33))  ;; grantee
    (call $w_text (i32.const 0x461240) (i32.const 7))                                    ;; granter
    (if (local.get $quorum)
      (then
        (call $w_map (i64.const 2))
        (call $w_text (i32.const 0x464080) (i32.const 7))                                ;; signers
        (call $w_array (i64.const 2))
        (call $w_bstr (local.get $q1) (i32.const 33)) (call $w_bstr (local.get $q2) (i32.const 33))
        (call $w_text (i32.const 0x4640c0) (i32.const 9)) (call $w_uint (i64.const 2)))  ;; threshold
      (else (call $w_bstr (local.get $gtr) (i32.const 33))))
    (call $w_text (i32.const 0x461280) (i32.const 10)) (call $w_uint (i64.const 0))       ;; created_at
    (local.set $dl (i32.sub (global.get $g_wp) (i32.const 0x47EC00)))
    (drop (call $content_hash (i32.const 0x461540) (i32.const 23) (i32.const 0x47EC00) (local.get $dl) (local.get $ch)))
    (global.set $g_wp (local.get $ent))
    (call $w_ent (i32.const 0x461540) (i32.const 23) (i32.const 0x47EC00) (local.get $dl) (local.get $ch))
    (i32.sub (global.get $g_wp) (local.get $ent)))

  ;; stage one {key33, entity_ptr, entity_len} triple into the bundle table at 0x472000.
  (func $bt (param $i i32) (param $key i32) (param $ent i32) (param $len i32)
    (local $s i32) (local.set $s (i32.add (i32.const 0x472000) (i32.mul (local.get $i) (i32.const 12))))
    (i32.store (local.get $s) (local.get $key))
    (i32.store (i32.add (local.get $s) (i32.const 4)) (local.get $ent))
    (i32.store (i32.add (local.get $s) (i32.const 8)) (local.get $len)))

  ;; assemble an `included`-shaped map at $out from the first $n table slots. Not canonically
  ;; ordered, deliberately: $included_find_by_key and $find_req_sig both scan linearly, and the
  ;; peer's own $merge_bundle builds the real one the same way and for the same reason.
  (func $mk_bundle (param $n i32) (param $out i32) (result i32)
    (local $i i32) (local $s i32)
    (global.set $g_wp (local.get $out))
    (call $w_map (i64.extend_i32_u (local.get $n)))
    (block $d (loop $l
      (br_if $d (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $s (i32.add (i32.const 0x472000) (i32.mul (local.get $i) (i32.const 12))))
      (call $w_bstr (i32.load (local.get $s)) (i32.const 33))
      (call $w_bytes (i32.load (i32.add (local.get $s) (i32.const 4)))
                     (i32.load (i32.add (local.get $s) (i32.const 8))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $l)))
    (local.get $out))

  ;; a handler-grant TOKEN DATA map {grants:[{[peers,] handlers, resources, operations}]} at $out.
  ;; $pl == 0 omits `peers` entirely — which is the shape R14 mints, so Dimension 4 falls to
  ;; §5.2's {include:[local_peer_id]} default and is STILL CHECKED.
  ;; Canonical key order inside the entry: peers(5) < handlers(8) < resources(9) < operations(10).
  (func $mk_grant (param $h i32) (param $hl i32) (param $r i32) (param $rl i32)
                  (param $o i32) (param $ol i32) (param $p i32) (param $pl i32)
                  (param $out i32) (result i32)
    (global.set $g_wp (local.get $out))
    (call $w_map (i64.const 1))
    (call $w_text (i32.const 0x4611c0) (i32.const 6))                                    ;; grants
    (call $w_array (i64.const 1))
    (call $w_map (if (result i64) (local.get $pl) (then (i64.const 4)) (else (i64.const 3))))
    (if (local.get $pl)
      (then
        (call $w_text (i32.const 0x461980) (i32.const 5))                                ;; peers
        (call $w_map (i64.const 1)) (call $w_text (i32.const 0x4613c0) (i32.const 7))
        (call $w_array (i64.const 1)) (call $w_text (local.get $p) (local.get $pl))))
    (call $w_text (i32.const 0x461300) (i32.const 8))                                    ;; handlers
    (call $w_map (i64.const 1)) (call $w_text (i32.const 0x4613c0) (i32.const 7))
    (call $w_array (i64.const 1)) (call $w_text (local.get $h) (local.get $hl))
    (call $w_text (i32.const 0x461340) (i32.const 9))                                    ;; resources
    (call $w_map (i64.const 1)) (call $w_text (i32.const 0x4613c0) (i32.const 7))
    (call $w_array (i64.const 1)) (call $w_text (local.get $r) (local.get $rl))
    (call $w_text (i32.const 0x461380) (i32.const 10))                                   ;; operations
    (call $w_map (i64.const 1)) (call $w_text (i32.const 0x4613c0) (i32.const 7))
    (call $w_array (i64.const 1)) (call $w_text (local.get $o) (local.get $ol))
    (local.get $out))

  ;; a bare id-scope map {include:[$v]} at $out — stands in for a credential's `peers` scope.
  (func $mk_scope (param $v i32) (param $vl i32) (param $out i32) (result i32)
    (global.set $g_wp (local.get $out))
    (call $w_map (i64.const 1)) (call $w_text (i32.const 0x4613c0) (i32.const 7))
    (call $w_array (i64.const 1)) (call $w_text (local.get $v) (local.get $vl))
    (local.get $out))

  ;; "/{pid}/{tail}" at $out; returns the length.
  (func $mk_abs (param $pid i32) (param $pidl i32) (param $tail i32) (param $taill i32) (param $out i32) (result i32)
    (global.set $g_wp (local.get $out))
    (i32.store8 (global.get $g_wp) (i32.const 0x2f)) (global.set $g_wp (i32.add (global.get $g_wp) (i32.const 1)))
    (call $w_bytes (local.get $pid) (local.get $pidl))
    (i32.store8 (global.get $g_wp) (i32.const 0x2f)) (global.set $g_wp (i32.add (global.get $g_wp) (i32.const 1)))
    (call $w_bytes (local.get $tail) (local.get $taill))
    (i32.sub (global.get $g_wp) (local.get $out)))

  ;; "entity://{pid}/{tail}" at $out; returns the length.
  (func $mk_scheme (param $pid i32) (param $pidl i32) (param $tail i32) (param $taill i32) (param $out i32) (result i32)
    (global.set $g_wp (local.get $out))
    (call $w_bytes (i32.const 0x462380) (i32.const 9))                                   ;; "entity://"
    (call $w_bytes (local.get $pid) (local.get $pidl))
    (i32.store8 (global.get $g_wp) (i32.const 0x2f)) (global.set $g_wp (i32.add (global.get $g_wp) (i32.const 1)))
    (call $w_bytes (local.get $tail) (local.get $taill))
    (i32.sub (global.get $g_wp) (local.get $out)))

  (func (export "_start")
    (local $n i32) (local $m i32) (local $lpl i32) (local $tpl i32) (local $cpl i32)
    (local $bT i32) (local $bL i32) (local $bQ i32) (local $bX i32) (local $bNS i32)
    (local $gN i32) (local $gP i32) (local $sT i32) (local $sC i32)
    (local $uA i32) (local $uB i32) (local $uC i32) (local $uD i32) (local $k i32) (local $bCF i32) (local $uH i32)
    ;; 256 pages = 16 MiB. COUPLED TO dispatch.wat's MEMORY MAP: it keeps its store index at
    ;; 0xA00000 and grows the entity arena upward from 0xA10000, so a smaller grow runs off the
    ;; end on the first store write with an out-of-bounds trap that has no code-table entry and
    ;; reads as a broken merge. (host.wat grows to 5632 pages for its per-connection buffers;
    ;; this unit imports the same dispatch.wasm with none of that.)
    (if (i32.lt_u (memory.size) (i32.const 256))
      (then (drop (memory.grow (i32.sub (i32.const 256) (memory.size))))))
    (call $id_init)

    ;; ── identities ───────────────────────────────────────────────────────────────────────
    ;; L takes the peer's own slots, exactly as host.wat's _start sets them: seed 0x420000,
    ;; pubkey 0x420100, peer_id 0x420200 (+len 0x4202F0), identity hash 0x440000.
    (memory.init $seedL (i32.const 0x420000) (i32.const 0) (i32.const 32))
    (memory.init $seedT (i32.const 0x470020) (i32.const 0) (i32.const 32))
    (memory.init $seedC (i32.const 0x470040) (i32.const 0) (i32.const 32))
    (if (call $seed_to_pubkey (i32.const 0x420000) (i32.const 0x420100)) (then (call $exit (i32.const 1))))
    (if (call $seed_to_pubkey (i32.const 0x470020) (i32.const 0x470100)) (then (call $exit (i32.const 1))))
    (if (call $seed_to_pubkey (i32.const 0x470040) (i32.const 0x470120)) (then (call $exit (i32.const 1))))
    (if (call $format_peer_id (i32.const 0x420100) (i32.const 0x420200) (i32.const 128) (i32.const 0x4202F0))
      (then (call $exit (i32.const 1))))
    (if (call $format_peer_id (i32.const 0x470100) (i32.const 0x470300) (i32.const 128) (i32.const 0x4703C0))
      (then (call $exit (i32.const 1))))
    (if (call $format_peer_id (i32.const 0x470120) (i32.const 0x470400) (i32.const 128) (i32.const 0x4704C0))
      (then (call $exit (i32.const 1))))
    (local.set $lpl (i32.load (i32.const 0x4202F0)))
    (local.set $tpl (i32.load (i32.const 0x4703C0)))
    (local.set $cpl (i32.load (i32.const 0x4704C0)))
    ;; disp_init AFTER the identity, so nothing reads a half-built one. (It does not in fact
    ;; touch the identity slots — store_init publishes rodata-only handler interfaces — but the
    ;; ordering is the one host.wat now uses and the one $mint_own_grant depends on.)
    (call $disp_init)
    (i32.store (i32.const 0x4705C0) (call $mk_peer (i32.const 0x420100) (i32.const 0x440000) (i32.const 0x470500)))
    (i32.store (i32.const 0x4706C0) (call $mk_peer (i32.const 0x470100) (i32.const 0x470200) (i32.const 0x470600)))
    (i32.store (i32.const 0x4707C0) (call $mk_peer (i32.const 0x470120) (i32.const 0x470240) (i32.const 0x470700)))

    ;; ── R3 · peer_relative_of ────────────────────────────────────────────────────────────
    ;; 10 — the peer-relative form is returned unchanged.
    ;; ⚠ THIS CASE IS INERT AS A TEST OF THE CONDITIONAL STRIP and is kept only as a regression
    ;; guard on the early return itself: it exits at the leading-'/' guard and never reaches the
    ;; strip, so planting the strip unconditional leaves it GREEN. Case 11 is the one that fires.
    (memory.init $u_conn (i32.const 0x478000) (i32.const 0) (i32.const 23))
    (local.set $n (call $peer_relative_of (i32.const 0x478000) (i32.const 23) (i32.const 0x47D000)))
    (call $expect_eq (i32.const 0x47D000) (local.get $n) (i32.const 0x478000) (i32.const 23) (i32.const 10))
    ;; 11 — THE DISCRIMINATOR. An ABSOLUTE path whose first segment is NOT a peer-id keeps that
    ;; segment: "/system/tree" → "system/tree", never "tree". An unconditional strip turns a
    ;; peer-relative `system/protocol/connect` into `protocol/connect` and makes every
    ;; self-minted grant unusable while the handshake stays green.
    (memory.init $u_atree (i32.const 0x478040) (i32.const 0) (i32.const 12))
    (memory.init $u_tree  (i32.const 0x478060) (i32.const 0) (i32.const 11))
    (local.set $n (call $peer_relative_of (i32.const 0x478040) (i32.const 12) (i32.const 0x47D000)))
    (call $expect_eq (i32.const 0x47D000) (local.get $n) (i32.const 0x478060) (i32.const 11) (i32.const 11))
    ;; 12 — "/{pidT}/system/tree" → "system/tree"   (a peer-id first segment IS stripped)
    (local.set $uA (call $mk_abs (i32.const 0x470300) (local.get $tpl) (i32.const 0x478060) (i32.const 11) (i32.const 0x478200)))
    (local.set $n (call $peer_relative_of (i32.const 0x478200) (local.get $uA) (i32.const 0x47D000)))
    (call $expect_eq (i32.const 0x47D000) (local.get $n) (i32.const 0x478060) (i32.const 11) (i32.const 12))
    ;; 13 — the schemed spelling of the same address
    (local.set $uB (call $mk_scheme (i32.const 0x470300) (local.get $tpl) (i32.const 0x478060) (i32.const 11) (i32.const 0x478400)))
    (local.set $n (call $peer_relative_of (i32.const 0x478400) (local.get $uB) (i32.const 0x47D000)))
    (call $expect_eq (i32.const 0x47D000) (local.get $n) (i32.const 0x478060) (i32.const 11) (i32.const 13))
    ;; 14 — stripping the peer segment must not also eat `system`
    (local.set $uC (call $mk_abs (i32.const 0x470300) (local.get $tpl) (i32.const 0x478000) (i32.const 23) (i32.const 0x478600)))
    (local.set $n (call $peer_relative_of (i32.const 0x478600) (local.get $uC) (i32.const 0x47D000)))
    (call $expect_eq (i32.const 0x47D000) (local.get $n) (i32.const 0x478000) (i32.const 23) (i32.const 14))
    ;; 15 — recipe C18(c): THE TWO SPELLINGS ARE NOT ONE CONDITIONAL. On `entity://X/p` the
    ;;      authority X is stripped UNCONDITIONALLY — it is the authority by URI grammar, not a
    ;;      segment that happens to look like a peer-id. Normalizing `entity://X` to `/X` and then
    ;;      applying the peer-id test keeps a non-base58 authority: "host/system/tree". Case 13 is
    ;;      this case's ANTECEDENT (a peer-id-shaped authority still strips), so a peer that strips
    ;;      nothing reddens 13 and a peer that peer-id-tests the authority reddens only 15.
    (memory.init $u_host (i32.const 0x478180) (i32.const 0) (i32.const 4))
    (local.set $uH (call $mk_scheme (i32.const 0x478180) (i32.const 4) (i32.const 0x478060) (i32.const 11) (i32.const 0x478A00)))
    (local.set $n (call $peer_relative_of (i32.const 0x478A00) (local.get $uH) (i32.const 0x47D000)))
    (call $expect_eq (i32.const 0x47D000) (local.get $n) (i32.const 0x478060) (i32.const 11) (i32.const 15))

    ;; ── R4 · grant_path_for ──────────────────────────────────────────────────────────────
    ;; Both spellings must land on ONE key. §6.6's tree walk answers an ABSOLUTE pattern because
    ;; store keys are absolute, while the grant path is built from the peer-relative one;
    ;; concatenating the wrong one yields a doubled peer segment whose lookup MISSES, fails
    ;; closed as "no handler grant", and is indistinguishable at the wire from a real refusal.
    (memory.init $u_gkey (i32.const 0x478100) (i32.const 0) (i32.const 45))
    (local.set $n (call $grant_path_for (i32.const 0x466a00) (i32.const 20) (i32.const 0x47D400)))
    (call $expect_eq (i32.const 0x47D400) (local.get $n) (i32.const 0x478100) (i32.const 45) (i32.const 20))
    (local.set $uD (call $mk_abs (i32.const 0x420200) (local.get $lpl) (i32.const 0x466a00) (i32.const 20) (i32.const 0x478800)))
    (local.set $m (call $grant_path_for (i32.const 0x478800) (local.get $uD) (i32.const 0x47D800)))
    (call $expect_eq (i32.const 0x47D800) (local.get $m) (i32.const 0x47D400) (local.get $n) (i32.const 21))

    ;; ── R11 · extract_peer_of ────────────────────────────────────────────────────────────
    ;; 30 — the schemed absolute form names the target
    (call $extract_peer_of (i32.const 0x478400) (local.get $uB) (i32.const 0x47DC00) (i32.const 0x47DC80))
    (call $expect_eq (i32.const 0x47DC00) (i32.load (i32.const 0x47DC80)) (i32.const 0x470300) (local.get $tpl) (i32.const 30))
    ;; 31 — a PEER-RELATIVE uri names no peer, so the answer is the LOCAL peer. That is exactly
    ;;      the input R11's connection-remote fallback exists for: without it Dimension 4 is
    ;;      tested against the local peer and passes VACUOUSLY on {include:[local]}.
    (call $extract_peer_of (i32.const 0x478060) (i32.const 11) (i32.const 0x47DC00) (i32.const 0x47DC80))
    (call $expect_eq (i32.const 0x47DC00) (i32.load (i32.const 0x47DC80)) (i32.const 0x420200) (local.get $lpl) (i32.const 31))
    ;; 32 — an ABSOLUTE uri whose first segment is not a peer-id also answers the local peer
    (call $extract_peer_of (i32.const 0x478040) (i32.const 12) (i32.const 0x47DC00) (i32.const 0x47DC80))
    (call $expect_eq (i32.const 0x47DC00) (i32.load (i32.const 0x47DC80)) (i32.const 0x420200) (local.get $lpl) (i32.const 32))
    ;; 33 — a SCHEMED uri whose authority is NOT peer-id-shaped answers the LOCAL peer. This is
    ;;      DELIBERATELY not C18(c)'s unconditional strip: C18 corrects R3 (the handler PATTERN,
    ;;      where the authority must come off whatever it looks like), while R11 is §1.4's
    ;;      `extract_peer`, whose normative pseudocode (v0.8.2.31 ENTITY-CORE-PROTOCOL.md) is
    ;;      `first = first_segment(uri); if is_peer_id(first): return first; return local_peer_id`
    ;;      — the peer-id test IS the rule there. Answering LOCAL is what lets R11's call-site
    ;;      fallback test Dimension 4 against the connection's remote, which is where the frame
    ;;      actually goes. Case 30 is the antecedent (a peer-id authority names the target).
    (call $extract_peer_of (i32.const 0x478A00) (local.get $uH) (i32.const 0x47DC00) (i32.const 0x47DC80))
    (call $expect_eq (i32.const 0x47DC00) (i32.load (i32.const 0x47DC80)) (i32.const 0x420200) (local.get $lpl) (i32.const 33))

    ;; ── R10 · the four-dimension gate ────────────────────────────────────────────────────
    ;; The grant under test is the one R14 mints: handlers=[system/validate/echo],
    ;; resources=[system/handler/system/validate/echo], operations=[echo], NO `peers`.
    (memory.init $u_other  (i32.const 0x478080) (i32.const 0) (i32.const 21))
    (memory.init $u_hother (i32.const 0x4780A0) (i32.const 0) (i32.const 26))
    (memory.init $u_put    (i32.const 0x4780E0) (i32.const 0) (i32.const 3))
    (local.set $gN (call $mk_grant (i32.const 0x466a00) (i32.const 20)
                                   (i32.const 0x466a80) (i32.const 35)
                                   (i32.const 0x466b20) (i32.const 4)
                                   (i32.const 0) (i32.const 0) (i32.const 0x477000)))
    (local.set $sT (call $mk_scope (i32.const 0x470300) (local.get $tpl) (i32.const 0x477800)))
    (local.set $sC (call $mk_scope (i32.const 0x470400) (local.get $cpl) (i32.const 0x477C00)))
    ;; 40 — COMPOSE: a valid credential relaxing to the target, and the grant covers 1-3.
    ;;      relax = (1, 0): "0" is the credential's `peers` being ABSENT, which means the
    ;;      GRANTER — i.e. the target. That NULL is a legitimate result, not "relaxes nothing".
    (call $expect1 (call $gate (local.get $gN)
                               (i32.const 0x466a00) (i32.const 20)
                               (i32.const 0x466b20) (i32.const 4)
                               (i32.const 0x466a80) (i32.const 35)
                               (i32.const 0x470300) (local.get $tpl)
                               (i32.const 1) (i32.const 0)) (i32.const 40))
    ;; 41-44 — ONE BYPASS ROW PER DIMENSION, with the pattern and the resource DECOUPLED. The
    ;; same valid credential each time; only the dimension under test is moved outside the
    ;; grant. A single bypass row cannot find a gate that omits Dimension 1, because on this
    ;; peer the resource target is derived from the same peer-relative target as the pattern and
    ;; Dimension 3 answers for both.
    (call $expect0 (call $gate (local.get $gN)
                               (i32.const 0x478080) (i32.const 21)          ;; D1: an uncovered pattern
                               (i32.const 0x466b20) (i32.const 4)
                               (i32.const 0x466a80) (i32.const 35)          ;; resource STILL covered
                               (i32.const 0x470300) (local.get $tpl)
                               (i32.const 1) (i32.const 0)) (i32.const 41))
    (call $expect0 (call $gate (local.get $gN)
                               (i32.const 0x466a00) (i32.const 20)
                               (i32.const 0x4780E0) (i32.const 3)           ;; D2: an uncovered operation
                               (i32.const 0x466a80) (i32.const 35)
                               (i32.const 0x470300) (local.get $tpl)
                               (i32.const 1) (i32.const 0)) (i32.const 42))
    (call $expect0 (call $gate (local.get $gN)
                               (i32.const 0x466a00) (i32.const 20)
                               (i32.const 0x466b20) (i32.const 4)
                               (i32.const 0x4780A0) (i32.const 26)          ;; D3: an uncovered resource
                               (i32.const 0x470300) (local.get $tpl)
                               (i32.const 1) (i32.const 0)) (i32.const 43))
    (call $expect0 (call $gate (local.get $gN)
                               (i32.const 0x466a00) (i32.const 20)
                               (i32.const 0x466b20) (i32.const 4)
                               (i32.const 0x466a80) (i32.const 35)
                               (i32.const 0x470300) (local.get $tpl)
                               (i32.const 1) (local.get $sC)) (i32.const 44))  ;; D4: relaxes to C, not T
    ;; 45 — AMBIENT: no credential at all, a foreign target, and a grant naming no peers.
    (call $expect0 (call $gate (local.get $gN)
                               (i32.const 0x466a00) (i32.const 20)
                               (i32.const 0x466b20) (i32.const 4)
                               (i32.const 0x466a80) (i32.const 35)
                               (i32.const 0x470300) (local.get $tpl)
                               (i32.const 0) (i32.const 0)) (i32.const 45))
    ;; 46 — THE ANTECEDENT FOR 44/45, and without it they pass a gate that refuses everything:
    ;;      the same ambient input aimed at the LOCAL peer must ALLOW, because §5.2's default for
    ;;      an absent `peers` is {include:[local_peer_id]} and it is checked rather than skipped.
    (call $expect1 (call $gate (local.get $gN)
                               (i32.const 0x466a00) (i32.const 20)
                               (i32.const 0x466b20) (i32.const 4)
                               (i32.const 0x466a80) (i32.const 35)
                               (i32.const 0x420200) (local.get $lpl)
                               (i32.const 0) (i32.const 0)) (i32.const 46))
    ;; 47 — a relaxation that names the target explicitly allows (the non-absent scope arm).
    (call $expect1 (call $gate (local.get $gN)
                               (i32.const 0x466a00) (i32.const 20)
                               (i32.const 0x466b20) (i32.const 4)
                               (i32.const 0x466a80) (i32.const 35)
                               (i32.const 0x470300) (local.get $tpl)
                               (i32.const 1) (local.get $sT)) (i32.const 47))
    ;; 48 — and the grant's OWN Dimension 4 still works with no credential in sight, which is
    ;;      what keeps 44/45 from passing a gate that hardcodes a refusal on a foreign target.
    (local.set $gP (call $mk_grant (i32.const 0x466a00) (i32.const 20)
                                   (i32.const 0x466a80) (i32.const 35)
                                   (i32.const 0x466b20) (i32.const 4)
                                   (i32.const 0x470300) (local.get $tpl) (i32.const 0x477400)))
    (call $expect1 (call $gate (local.get $gP)
                               (i32.const 0x466a00) (i32.const 20)
                               (i32.const 0x466b20) (i32.const 4)
                               (i32.const 0x466a80) (i32.const 35)
                               (i32.const 0x470300) (local.get $tpl)
                               (i32.const 0) (i32.const 0)) (i32.const 48))

    ;; ── R7 / R8 · the chain, in two frames ───────────────────────────────────────────────
    ;; credT: minted BY T, granted TO L — the genuine reentry credential.
    (i32.store (i32.const 0x470940) (call $mk_cred (i32.const 0x440000) (i32.const 0x470200) (i32.const 0)
                                                   (i32.const 0) (i32.const 0)
                                                   (i32.const 0x470900) (i32.const 0x479000)))
    (i32.store (i32.const 0x470B40) (call $mk_sig (i32.const 0x470020) (i32.const 0x470200) (i32.const 0x470900)
                                                  (i32.const 0x470B00) (i32.const 0x479400)))
    (call $bt (i32.const 0) (i32.const 0x440000) (i32.const 0x470500) (i32.load (i32.const 0x4705C0)))   ;; peer L
    (call $bt (i32.const 1) (i32.const 0x470200) (i32.const 0x470600) (i32.load (i32.const 0x4706C0)))   ;; peer T
    (call $bt (i32.const 2) (i32.const 0x470900) (i32.const 0x479000) (i32.load (i32.const 0x470940)))   ;; credT
    (call $bt (i32.const 3) (i32.const 0x470B00) (i32.const 0x479400) (i32.load (i32.const 0x470B40)))   ;; sigT
    (local.set $bT (call $mk_bundle (i32.const 4) (i32.const 0x472100)))
    ;; 50 — THE ACCEPTANCE ARM. Rooted at T, the target-minted chain verifies end to end. Without
    ;;      this case the refusal at 51 is satisfied by a stub that denies everything — the arm
    ;;      §1.4 calls "looks implemented and denies everything", and the exact shape this peer
    ;;      shipped before it had a chain walk.
    (call $expect0 (call $verify_rooted (i32.const 0x470900) (i32.const 0x440000) (local.get $bT)
                                        (i32.const 0x470300) (local.get $tpl)
                                        (i32.const 0x47F000) (i32.const 0x462400) (i32.const 0)) (i32.const 50))
    ;; 51 — THE REFUSAL ARM. The same chain rooted at L: §5.5's root trust must reject a
    ;;      target-minted root when the LOCAL peer is the expected frame.
    (call $expect1 (call $verify_rooted (i32.const 0x470900) (i32.const 0x440000) (local.get $bT)
                                        (i32.const 0x420200) (local.get $lpl)
                                        (i32.const 0x47F000) (i32.const 0x462400) (i32.const 0)) (i32.const 51))
    ;; 52 — and the DEFAULT path is unchanged: a self-minted root still verifies in the local
    ;;      frame. This is the regression guard on the parameterization itself.
    (i32.store (i32.const 0x470D40) (call $mk_cred (i32.const 0x440000) (i32.const 0x440000) (i32.const 0)
                                                   (i32.const 0) (i32.const 0)
                                                   (i32.const 0x470D00) (i32.const 0x479800)))
    (i32.store (i32.const 0x470F40) (call $mk_sig (i32.const 0x420000) (i32.const 0x440000) (i32.const 0x470D00)
                                                  (i32.const 0x470F00) (i32.const 0x479C00)))
    (call $bt (i32.const 2) (i32.const 0x470D00) (i32.const 0x479800) (i32.load (i32.const 0x470D40)))
    (call $bt (i32.const 3) (i32.const 0x470F00) (i32.const 0x479C00) (i32.load (i32.const 0x470F40)))
    (local.set $bL (call $mk_bundle (i32.const 4) (i32.const 0x473000)))
    (call $expect0 (call $verify_rooted (i32.const 0x470D00) (i32.const 0x440000) (local.get $bL)
                                        (i32.const 0x420200) (local.get $lpl)
                                        (i32.const 0x47F000) (i32.const 0x462400) (i32.const 0)) (i32.const 52))
    ;; credQ: a K-of-2 root over {L, T}, threshold 2, granted to L, and BOTH SIGN.
    ;; ⭐ The target GENUINELY CO-SIGNED this root. That is the discriminating input: a probe that
    ;; only drives "listed but not signed" finds the root refused by §5.5's M6 and wrongly
    ;; concludes the R8 branch is sound.
    (i32.store (i32.const 0x471140) (call $mk_cred (i32.const 0x440000) (i32.const 0) (i32.const 1)
                                                   (i32.const 0x440000) (i32.const 0x470200)
                                                   (i32.const 0x471100) (i32.const 0x47A000)))
    (i32.store (i32.const 0x471340) (call $mk_sig (i32.const 0x420000) (i32.const 0x440000) (i32.const 0x471100)
                                                  (i32.const 0x471300) (i32.const 0x47A400)))
    (i32.store (i32.const 0x471540) (call $mk_sig (i32.const 0x470020) (i32.const 0x470200) (i32.const 0x471100)
                                                  (i32.const 0x471500) (i32.const 0x47A800)))
    (call $bt (i32.const 2) (i32.const 0x471100) (i32.const 0x47A000) (i32.load (i32.const 0x471140)))
    (call $bt (i32.const 3) (i32.const 0x471300) (i32.const 0x47A400) (i32.load (i32.const 0x471340)))
    (call $bt (i32.const 4) (i32.const 0x471500) (i32.const 0x47A800) (i32.load (i32.const 0x471540)))
    (local.set $bQ (call $mk_bundle (i32.const 5) (i32.const 0x474000)))
    ;; 53 — (a) THE ANTECEDENT: the same quorum DOES verify in the LOCAL frame. §5.5's M6 is
    ;;      satisfied — the frame peer is among the signers and has signed.
    (call $expect0 (call $verify_rooted (i32.const 0x471100) (i32.const 0x440000) (local.get $bQ)
                                        (i32.const 0x420200) (local.get $lpl)
                                        (i32.const 0x47F000) (i32.const 0x462400) (i32.const 0)) (i32.const 53))
    ;; 54 — (b) THE RULE: the SAME quorum rooted at the TARGET is refused. "A K-of-N root is a
    ;;      GROUP's authority: its co-signers authorized it too, so it is not the target's sole
    ;;      decision, and treating a constituent as the granter would let any one signer's target
    ;;      confer the group's grant."
    ;;      ⭐ PLANT THE GUARD AWAY TO VERIFY THIS PAIR: delete the $rootlocal test in
    ;;      $verify_cap_rooted_at's multi-signature arm and 54 must go RED while 53 stays GREEN.
    ;;      If 53 goes red too, the fixture is proving nothing but "refuses everything".
    (call $expect1 (call $verify_rooted (i32.const 0x471100) (i32.const 0x440000) (local.get $bQ)
                                        (i32.const 0x470300) (local.get $tpl)
                                        (i32.const 0x47F000) (i32.const 0x462400) (i32.const 0)) (i32.const 54))
    ;; 55 — ROOT TRUST IN THE TARGET FRAME, which nothing above isolates. 51 refuses a foreign root
    ;;      only in the LOCAL frame, where $verify_cap_rooted_at keeps a second, redundant test (the
    ;;      identity-hash compare under $rootlocal), so deleting the peer_id root compare left 50-54
    ;;      ALL GREEN — measured 2026-10-25 by planting it away. The discriminating input is a chain
    ;;      that is valid in every other respect, minted by a THIRD party C and granted to us, walked
    ;;      in T's frame: only the root compare can refuse it. 50 is its antecedent (same shape,
    ;;      minted by T, accepted).
    (i32.store (i32.const 0x471B40) (call $mk_cred (i32.const 0x440000) (i32.const 0x470240) (i32.const 0)
                                                   (i32.const 0) (i32.const 0)
                                                   (i32.const 0x471B00) (i32.const 0x47B400)))
    (i32.store (i32.const 0x471D40) (call $mk_sig (i32.const 0x470040) (i32.const 0x470240) (i32.const 0x471B00)
                                                  (i32.const 0x471D00) (i32.const 0x47B800)))
    (call $bt (i32.const 0) (i32.const 0x440000) (i32.const 0x470500) (i32.load (i32.const 0x4705C0)))   ;; peer L
    (call $bt (i32.const 1) (i32.const 0x470240) (i32.const 0x470700) (i32.load (i32.const 0x4707C0)))   ;; peer C
    (call $bt (i32.const 2) (i32.const 0x471B00) (i32.const 0x47B400) (i32.load (i32.const 0x471B40)))   ;; credC
    (call $bt (i32.const 3) (i32.const 0x471D00) (i32.const 0x47B800) (i32.load (i32.const 0x471D40)))   ;; sigC
    (local.set $bCF (call $mk_bundle (i32.const 4) (i32.const 0x47C000)))
    (call $expect1 (call $verify_rooted (i32.const 0x471B00) (i32.const 0x440000) (local.get $bCF)
                                        (i32.const 0x470300) (local.get $tpl)
                                        (i32.const 0x47F000) (i32.const 0x462400) (i32.const 0)) (i32.const 55))

    ;; ── R9 · the relaxation, clause by clause ────────────────────────────────────────────
    ;; 60 — clause 1: target == local relaxes NOTHING. ⚠ UNOBSERVABLE WITH A FOREIGN-MINTED
    ;;      FIXTURE, which is why this one uses the SELF-minted credL: with a T-minted chain the
    ;;      root frame would be local here and root trust would refuse it anyway, so the clause
    ;;      would look implemented whether or not it existed.
    (call $expect0 (call $target_minted_relax (local.get $bL) (i32.const 0x470D00)
                                              (i32.const 0x420200) (local.get $lpl)) (i32.const 60))
    ;; 61 — a genuine target-minted credential relaxes.
    (call $expect1 (call $target_minted_relax (local.get $bT) (i32.const 0x470900)
                                              (i32.const 0x470300) (local.get $tpl)) (i32.const 61))
    ;; 62 — and its relaxation VALUE is "the target itself": the credential carries no `peers`
    ;;      field, so the scope is 0. Collapsing that into "relaxes nothing" is the absent-vs-
    ;;      present conflation in the direction that REFUSES A VALID REENTRY.
    (call $expect0 (global.get $g_relaxp) (i32.const 62))
    ;; 63 — clause 4: a credential minted by T but granted to C relaxes NOTHING for us.
    (i32.store (i32.const 0x471740) (call $mk_cred (i32.const 0x470240) (i32.const 0x470200) (i32.const 0)
                                                   (i32.const 0) (i32.const 0)
                                                   (i32.const 0x471700) (i32.const 0x47AC00)))
    (i32.store (i32.const 0x471940) (call $mk_sig (i32.const 0x470020) (i32.const 0x470200) (i32.const 0x471700)
                                                  (i32.const 0x471900) (i32.const 0x47B000)))
    (call $bt (i32.const 2) (i32.const 0x471700) (i32.const 0x47AC00) (i32.load (i32.const 0x471740)))
    (call $bt (i32.const 3) (i32.const 0x471900) (i32.const 0x47B000) (i32.load (i32.const 0x471940)))
    (call $bt (i32.const 4) (i32.const 0x470240) (i32.const 0x470700) (i32.load (i32.const 0x4707C0)))  ;; peer C
    (local.set $bX (call $mk_bundle (i32.const 5) (i32.const 0x475000)))
    (call $expect0 (call $target_minted_relax (local.get $bX) (i32.const 0x471700)
                                              (i32.const 0x470300) (local.get $tpl)) (i32.const 63))
    ;; 64 — R6's NEGATIVE, and the only sound check on the merged bundle: drop the cap signature
    ;;      and the chain MUST become unverifiable. The wire cannot ask this — the validator also
    ;;      carries the credential in the parent envelope, so a peer that builds the bundle with
    ;;      the wrong keys still passes the wire probe, working off a copy nobody put there.
    (call $bt (i32.const 0) (i32.const 0x440000) (i32.const 0x470500) (i32.load (i32.const 0x4705C0)))
    (call $bt (i32.const 1) (i32.const 0x470200) (i32.const 0x470600) (i32.load (i32.const 0x4706C0)))
    (call $bt (i32.const 2) (i32.const 0x470900) (i32.const 0x479000) (i32.load (i32.const 0x470940)))
    (local.set $bNS (call $mk_bundle (i32.const 3) (i32.const 0x476000)))
    (call $expect0 (call $target_minted_relax (local.get $bNS) (i32.const 0x470900)
                                              (i32.const 0x470300) (local.get $tpl)) (i32.const 64))
    ;; 65 — 55's consequence at the relaxation: a C-minted credential granted to us is not "minted
    ;;      by the target" and relaxes NOTHING toward T. 61 is its antecedent (T-minted → relaxes).
    (call $expect0 (call $target_minted_relax (local.get $bCF) (i32.const 0x471B00)
                                              (i32.const 0x470300) (local.get $tpl)) (i32.const 65))

    (call $report_cases)
    (call $exit (i32.const 0)))
)
