# ed25519-strict — changelog

## 2026-10-25 — first issue

Eleven vectors: `valid`, `s_plus_l`, `small_order_R`, `noncanonical_R`, `noncanonical_R_sign_bit`,
`small_order_A`, `identity_A_and_R_S0`, `noncanonical_A`, `mixed_order_A_cofactored_only`,
`mixed_order_A_k_multiple_of_8` (accept) and `mixed_order_R`. The rule is post-0.8.3.30 C DRAFT 5 item 7,
which is not yet folded. If the fold changes the set, this corpus changes with it and the change is
recorded here.
