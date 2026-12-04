# ed448-strict — changelog

## 2026-11-01 — first issue

Twenty-five vectors: `valid`; `s_plus_l`; `noncanonical_{R,A}_{last_octet_low_bit,y_ge_p,sign_bit}`;
`no_point_R`, `no_point_A`; `small_order_A_{identity,order4_x1,order2,order4_xm1}`; `identity_A_and_R_S0`;
`small_order_R_{identity,order4_x1,order2,order4_xm1}`; `mixed_order_A_order4_k_multiple_of_4` and
`mixed_order_A_order2_k_even` (both accept); `mixed_order_A_cofactored_only`; `mixed_order_R`;
`context_nonempty`; `ed448ph`. The rule is post-0.8.3.30 C DRAFT 9 item 7, which is not yet folded. If the
fold changes the set, this corpus changes with it and the change is recorded here.
