#!/usr/bin/env python3
"""pd2-plants — prove tools/pd2-test.c ASKS something: plant a named defect, watch a NAMED case go red.

A green suite proves nothing about a rule until removing the rule turns it red (recipe C3/C26: a
guard whose removal reddens nothing is a dead guard, and a fixture that only proves "refuses
everything" passes every refusal row). Each plant below is one textual edit to a SCRATCH COPY of
src/dispatch.s; the copy is built and pd2-test is run against it. A plant PASSES when every case it
names goes FAIL and every ANTECEDENT it names stays PASS (C26c). The unplanted copy is run first and must be all-PASS — otherwise every plant would
"redden" for the wrong reason.

Runs INSIDE the asm-arm64-toolchain container (the repo mounted at /work), never on the host:
    podman run --security-opt label=disable <caps> --rm --network=none -v "$PWD":/work \\
      entity-core-keystone/asm-arm64-toolchain:latest \\
      python3 /work/protocol-generator/asm-arm64/tools/pd2-plants.py
The tracked tree is never written: the copy lives in the container's /tmp and dies with it.
Exit 0 only if the control is clean AND every plant reddened every case it names.
"""
import os
import re
import shutil
import subprocess
import sys

PEER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(os.path.dirname(PEER))
CODEC_SRC = os.path.join(REPO, "ffi-generator/c-abi/entity-core-codec-ffi-c")
INC_DIR = os.path.join(REPO, "ffi-generator/c-abi/spec")
SCRATCH = "/tmp/pd2-plant"


def region(src, start_label, end_label):
    a = src.index("\n" + start_label + ":\n")
    b = src.index("\n" + end_label + ":\n", a)
    return a, b


def sub_in(start_label, end_label, old, new):
    """replace `old` (exactly once) inside the function body [start_label, end_label)"""
    def f(src):
        a, b = region(src, start_label, end_label)
        body = src[a:b]
        if body.count(old) != 1:
            raise ValueError(f"plant anchor not unique/found in {start_label}: {old!r}")
        return src[:a] + body.replace(old, new) + src[b:]
    return f


def chain(*fs):
    def f(src):
        for g in fs:
            src = g(src)
        return src
    return f


GATE = ("check_outbound_sub_dispatch", "mint_own_grant")
WALK = ("verify_cap_rooted_at", "is_peer_id")
RELAX = ("target_minted_relax", "id_scope_ok")
SDO = ("serve_dispatch_outbound", "handle_dispatch_response")

PLANTS = [
    ("drop Dimension 1 (handlers)",
     sub_in(*GATE, "\tldr  x4, [x19, #16]\n\tbl   path_dim_ok\n\tcbz  x0, .Lcos_next\n",
            "\tldr  x4, [x19, #16]\n\tbl   path_dim_ok\n"),
     ["r10.bypass_dimension_1_handlers_refuses"],
     ["r10.compose_all_four_dimensions_covered_allows"]),
    ("drop Dimension 2 (operations)",
     sub_in(*GATE, "\tbl   id_scope_ok\n\tcbz  x0, .Lcos_next\n", "\tbl   id_scope_ok\n"),
     ["r10.bypass_dimension_2_operations_refuses", "e2e.bypass_dimension_2_via_params_operation_is_403"]),
    ("drop Dimension 3 (resources)",
     sub_in(*GATE, "\tldr  x4, [x19, #48]\n\tbl   path_dim_ok\n\tcbz  x0, .Lcos_next\n",
            "\tldr  x4, [x19, #48]\n\tbl   path_dim_ok\n"),
     ["r10.bypass_dimension_3_resources_refuses"],
     ["r10.compose_all_four_dimensions_covered_allows"]),
    ("Dimension 4 relaxes unconditionally (haverelax ignored)",
     sub_in(*GATE, "\tldr  x9, [x19, #72]\n\tcbz  x9, .Lcos_next\n", "\tldr  x9, [x19, #72]\n"),
     ["r10.ambient_foreign_target_refuses", "e2e.ambient_foreign_target_is_403_capability_denied"]),
    ("ignore the relaxation's own peers scope (C16)",
     sub_in(*GATE, "\tldr  x0, [x19, #80]\n\tcbz  x0, .Lcos_yes ", "\tldr  x0, [x19, #80]\n\tb    .Lcos_yes "),
     ["r10.bypass_dimension_4_relaxation_names_a_third_peer_refuses"],
     ["r10.d4_relaxation_scope_naming_the_target_allows"]),
    ("drop the peer_id(root granter) == root frame compare (R7)",
     lambda s: re.sub(r"(\n\.Lvr_root_pid:\n).*?(\n\.Lvr_ok:\n)", r"\1\t// PLANTED AWAY\2", s, count=1, flags=re.S),
     ["r7.third_party_root_refused_in_the_target_frame",
      "r9.third_party_minted_credential_relaxes_nothing_toward_the_target",
      "e2e.third_party_minted_credential_is_403"],
     ["r7.third_party_root_accepted_in_its_own_frame", "r7.target_minted_accepted_in_the_target_frame"]),
    ("drop the R8 rootlocal guard on the quorum arm",
     sub_in(*WALK, "\tcbz  x28, .Lvr_403\n\tmov  x0, x26\n\tmov  x1, x21\n\tmov  x2, x19\n\tbl   verify_multisig_granter\n",
            "\tmov  x0, x26\n\tmov  x1, x21\n\tmov  x2, x19\n\tbl   verify_multisig_granter\n"),
     ["r8.quorum_refused_in_the_target_frame", "r8.quorum_credential_relaxes_nothing",
      "e2e.co_signed_quorum_credential_is_403"],
     ["r8.quorum_verifies_in_the_local_frame"]),
    ("drop R9 clause 1 (target != local)",
     sub_in(*RELAX, "\tbl   memeq\n\tcbnz x0, .Ltm_no\n", "\tbl   memeq\n"),
     ["r9c1.self_minted_credential_with_target_local_relaxes_nothing"],
     ["r9c1.antecedent_self_minted_chain_verifies_in_the_local_frame"]),
    ("inbound: dispatch-outbound skips verify_get_auth (A-ARM64-004's closed finding)",
     sub_in(*SDO, "\tmov  x0, x19\n\tbl   verify_get_auth\n\tcbnz x0, .Lsdo_ret\n", ""),
     ["e2e.inbound_no_author_is_401_authentication_failed",
      "e2e.inbound_root_signature_by_another_key_is_401_authentication_failed"],
     ["e2e.presented_target_minted_singular_carriers_emit_the_execute",
      "e2e.inbound_antecedent_authorized_caller_still_emits"]),
    ("inbound: dispatch-outbound skips verify_get_cap (the caller's capability)",
     sub_in(*SDO, "\tmov  x0, x19\n\tbl   verify_get_cap\n\tcbnz x0, .Lsdo_ret\n", ""),
     ["e2e.inbound_no_caller_capability_is_403_capability_denied",
      "e2e.inbound_caller_capability_not_rooted_at_us_is_403_capability_denied"],
     ["e2e.presented_target_minted_singular_carriers_emit_the_execute",
      "e2e.inbound_antecedent_authorized_caller_still_emits"]),
    ("R2: a partial triple read as presented",
     sub_in(*SDO, "\tcmp  x9, #3\n\tb.ne .Lsdo_400\n", "\tcmp  x9, #3\n"),
     ["e2e.r2_credential_alone_is_400_invalid_params", "e2e.r2_two_of_three_is_400_invalid_params"]),
    ("R1: a bad member yields a SHORTER list",
     sub_in("ent_list_field", "merge_bundle",
            "\tcbz  x0, .Lelf_zero               // branch 3: a member that does not decode\n",
            "\tcbnz x0, 9f\n\tmov  x26, x20\n\tb    .Lelf_done\n9:\n"),
     ["r1.one_good_plus_one_bad_is_absent_never_shorter"]),
    ("R3: strip the absolute first segment unconditionally",
     sub_in("peer_relative_of", "grant_path_for", "\tbl   is_peer_id\n\tcbz  x0, .Lpr_copy\n", "\tbl   is_peer_id\n"),
     ["r3_non_peer_id_first_segment_is_not_stripped"]),
    ("R3: no scheme normalization",
     sub_in("peer_relative_of", "grant_path_for", "\tcbz  x0, .Lpr_abs\n\tadd  x19, x19, #9\n",
            "\tb    .Lpr_abs\n\tadd  x19, x19, #9\n"),
     ["r3_scheme_and_authority_are_stripped", "r3.schemed_authority_is_stripped_unconditionally"]),
    ("R4: no tolerance of the absolute pattern",
     sub_in("grant_path_for", "extract_peer_of", "\tcmp  x20, x9\n\tb.lo .Lgp_build\n", "\tb    .Lgp_build\n"),
     ["r4.absolute_pattern_does_not_double_the_peer_segment"]),
    ("R6/C20: the local identity omitted from the bundle",
     chain(sub_in("merge_bundle", "target_minted_relax",
                  "\tadd  x9, x9, #2                  // + the credential + our own peer\n",
                  "\tadd  x9, x9, #1\n"),
           sub_in("merge_bundle", "target_minted_relax", "5:\t// C20 — our own identity\n", "5:\tb    9f\n"),
           sub_in("merge_bundle", "target_minted_relax", "\tadr_l x0, b_bundle\n\tb    .Lmb_ret\n",
                  "9:\tadr_l x0, b_bundle\n\tb    .Lmb_ret\n")),
     # The e2e presented row USED to be named here too. Since dispatch-outbound authenticates its
     # caller (2026-10-25), an e2e request that reaches the gate at all carries a session capability
     # granted by US, whose verification needs our system/peer entity in the envelope's `included`
     # (measured: drop it and every authorized e2e row goes 403). So on the end-to-end path the
     # envelope already supplies our identity and C20's bundle member is redundant there; the
     # property is now observable only through the direct merge_bundle row, which still reddens.
     ["r6.credential_resolves_out_of_the_merged_bundle_with_our_identity_in_it"]),
    ("R6: verify against the bare envelope, no merge",
     sub_in(*SDO, "\tbl   merge_bundle\n", "\tmov  x0, x0\n"),
     ["e2e.presented_target_minted_singular_carriers_emit_the_execute",
      "e2e.presented_target_minted_plural_carriers_emit_the_execute"]),
    ("R11: no connection-remote fallback",
     sub_in(*SDO, "\tcbz  x22, .Lsdo_r5\n", "\tb    .Lsdo_r5\n"),
     ["e2e.r11_peer_relative_target_falls_back_to_the_connection_remote"]),
    ("R12: the ambient arm carries a capability field",
     chain(sub_in(*SDO, "\tadd  x1, x1, x9                  // 6 on the presented arm, 5 on the ambient one\n",
                  "\tmov  x1, #6\n"),
           sub_in(*SDO, "\tcbz  x9, .Lsdo_nocap\n\tadr_l x0, k_capability\n\tbl   w_cstr\n\tmov  x1, x25\n",
                  "\tadr_l x0, k_capability\n\tbl   w_cstr\n\tadr_l x1, g_identity_hash\n")),
     ["e2e.r12_ambient_local_execute_carries_no_capability_field"]),
    ("R5: the handler grant's granter is not checked",
     sub_in(*SDO, "\tadr_l x1, g_identity_hash\n\tmov  x2, #33\n\tbl   memeq\n\tcbz  x0, .Lsdo_403\n",
            "\tadr_l x1, g_identity_hash\n\tmov  x2, #33\n\tbl   memeq\n"),
     ["e2e.r5_grant_not_granted_by_us_is_403"]),
    ("C32: the scaffold grant minted with no identity (granter all-zero)",
     chain(lambda s: s.replace("\t.lcomm g_rootpid_len, 8\n", "\t.lcomm g_rootpid_len, 8\n\t.lcomm plant_zero, 64\n", 1),
           lambda s: (lambda a, b: s[:a] + s[a:b].replace("g_identity_hash", "plant_zero") + s[b:])(*region(s, "mint_own_grant", "fill_incl_ent"))),
     ["r14.grant_is_granted_by_our_identity",
      "e2e.presented_target_minted_singular_carriers_emit_the_execute"]),
]


def run(src_text):
    if os.path.exists(SCRATCH):
        shutil.rmtree(SCRATCH)
    os.makedirs(SCRATCH)
    for d in ("src", "tools"):
        shutil.copytree(os.path.join(PEER, d), os.path.join(SCRATCH, d))
    shutil.copy(os.path.join(PEER, "Makefile"), SCRATCH)
    with open(os.path.join(SCRATCH, "src/dispatch.s"), "w") as f:
        f.write(src_text)
    p = subprocess.run(["make", "-s", "pd2-test", f"CODEC_SRC={CODEC_SRC}", f"INC_DIR={INC_DIR}"],
                       cwd=SCRATCH, capture_output=True, text=True)
    out = p.stdout + p.stderr
    res = {name: verdict for verdict, name in re.findall(r"^(PASS|FAIL) (\S+)$", out, flags=re.M)}
    return p.returncode, res, out


def main():
    with open(os.path.join(PEER, "src/dispatch.s")) as f:
        clean = f.read()
    rc, res, out = run(clean)
    n_fail = sum(1 for v in res.values() if v == "FAIL")
    print(f"control (unplanted): rc={rc} cases={len(res)} fail={n_fail}")
    if rc != 0 or n_fail or not res:
        print(out)
        print("CONTROL NOT CLEAN — every plant below would redden for the wrong reason")
        return 1
    bad = 0
    for plant in PLANTS:
        name, edit, cases = plant[:3]
        # C26(c): planting a guard away must turn its rule case red WHILE ITS ANTECEDENT STAYS
        # GREEN — if both redden, the fixture only ever proved "refuses everything".
        antecedents = plant[3] if len(plant) > 3 else []
        try:
            planted = edit(clean)
        except ValueError as e:
            bad += 1
            print(f"MISSED  {name}\n        (the plant could not be applied: {e})")
            continue
        if planted == clean:
            bad += 1
            print(f"MISSED  {name}\n        (the plant changed nothing)")
            continue
        rc, res, out = run(planted)
        built = bool(res)
        missing = [c for c in cases if res.get(c) != "FAIL"]
        missing += [f"antecedent {c} went red" for c in antecedents if res.get(c) != "PASS"]
        reds = sorted(c for c, v in res.items() if v == "FAIL")
        ok = built and not missing
        bad += not ok
        print(f"{'CAUGHT' if ok else 'MISSED'}  {name}")
        print(f"        rc={rc} named={cases}")
        print(f"        red ({len(reds)}): {reds}")
        if not built:
            print("        (did not build/run:)\n" + "\n".join("          " + l for l in out.splitlines()[-15:]))
        elif missing:
            print(f"        NOT red: {missing}")
    print(f"pd2-plants: {len(PLANTS) - bad}/{len(PLANTS)} caught")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
