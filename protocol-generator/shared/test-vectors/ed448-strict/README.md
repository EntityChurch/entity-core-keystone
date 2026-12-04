# ed448-strict — known answers for exact Ed448 verification

The Ed448 twin of `../ed25519-strict/`: one vector per refusal in the exact strict-verification
set, each with its inputs stated for Ed448, plus controls. A verifier conforms when it returns
`expect` for every vector. Accepting a `refuse` vector is too lenient, and refusing an `accept`
vector is too strict. Both are non-conformant, because the point of an exact set is that two
verifiers agree on every byte string.

**The variant:** pure Ed448 with an empty context (RFC 8032 §5.2), not Ed448ph. Public keys are
57 octets and signatures 114.

**The set:**
- refuse `S ≥ L`;
- refuse an encoding of `A` or `R` that is not canonical: a low bit of its last octet set,
  `y ≥ p`, or `x = 0` with the sign bit set. An encoding that decodes to no point is refused too;
- refuse `A` or `R` of small order, meaning `[4]P` is the identity. Those are exactly the four
  points `(0, 1)`, `(0, −1)`, `(1, 0)` and `(−1, 0)`;
- refuse when the cofactorless equation `[S]B = R + [k]A` does not hold.

Accept everything else. A mixed-order key, meaning a genuine key plus a torsion point, is not
refused for its order. `S = 0` is not a refusal of its own.

**Kind:** keystone-authored and rule-derived. The verdicts follow from the text of the rule and
not from any library's behaviour. The vectors are produced by a dependency-free generator
(`tools/vectors/ed448_strict_gen.py`) using RFC 8032 reference arithmetic. Every run checks that
its signer reproduces RFC 8032 §7.4's first Ed448 test, and checks every verdict against a
reference verifier of the set. The rule is a proposal that has not folded yet (see
`CHANGELOG.md`).

**The vectors worth knowing about:**
- `mixed_order_A_order4_k_multiple_of_4` and `mixed_order_A_order2_k_even` are both **accept**.
  Each public key is a genuine key plus a torsion point, and the hash scalar kills the torsion
  component, so the cofactorless equation holds. A verifier that tests prime-order subgroup
  membership refuses them, which refuses more than the set allows. This pair is what tells the
  exact reading apart from a subgroup-checking one.
- `mixed_order_A_cofactored_only` and `mixed_order_R` verify under the cofactored equation
  `[4][S]B = [4]R + [4][k]A` and not under the cofactorless one. RFC 8032 §5.2.7 permits the
  cofactored check, so a verifier that follows the RFC alone accepts them. The set refuses them.
- `small_order_R_*` other than the identity are built with a mixed-order `A`. With a prime-order
  key, no small-order `R` other than the identity can satisfy the cofactorless equation. With the
  mixed-order key, the equation holds and only the small-order check refuses the vector.
- `context_nonempty` and `ed448ph` are genuine signatures by the same key over the same message,
  under a non-empty context and under Ed448ph. Neither is the variant the rule admits.

`refusal` names the first failing check in the order `S`, encodings, small order, equation, and
`noncanonical_*` covers an encoding that decodes to no point. The rule itself does not order its
checks, and every `refuse` vector is refused whichever check runs first.
`lenient_cofactorless_accepts` and `cofactored_accepts` are diagnostics showing what a modelled
lenient verifier would answer. They are not verdicts.

## What common libraries answer

Measured 2026-11-01 by verifying every vector with the library's own Ed448 verify call and
nothing in front of it:

| library | wrong verdicts | which |
|---|---|---|
| OpenSSL 3.5.4 (through Python `cryptography` 46.0.3) | 6 lenient | `small_order_A_order4_x1`, `small_order_A_order4_xm1`, `small_order_R_order4_x1`, `small_order_R_order4_xm1`, `mixed_order_A_cofactored_only`, `mixed_order_R` |
| `github.com/cloudflare/circl/sign/ed448` | 8 lenient | `noncanonical_A_last_octet_low_bit`, the four `small_order_A_*`, `identity_A_and_R_S0`, `small_order_R_identity`, `mixed_order_A_cofactored_only` |
| `ed448-goldilocks` 0.14.0-pre.15 (Rust) | 2 too strict | the two mixed-order accept vectors, refused when the key is decoded |

None of the three is exact on its own. Checks in front of a library can fix leniency on
encodings and small order. They cannot fix `mixed_order_A_cofactored_only` or `mixed_order_R`,
because those need the cofactorless equation itself. They also cannot undo a library refusing
too much. Both implementations of this repository's codec C-ABI are exact on all 25 vectors.
Each one evaluates the checks and the cofactorless equation itself, on the untwisted curve,
and calls its library only for field or point-addition arithmetic and for reduction modulo `L`
(C-ABI §3.8).
