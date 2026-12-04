# ed25519-strict — known answers for exact Ed25519 verification

One vector per refusal in the exact strict-verification set, plus controls. A verifier
conforms when it returns `expect` for every vector: accepting a `refuse` vector is too
lenient, and refusing an `accept` vector is too strict. Both are non-conformant, because the
point of an exact set is that two verifiers agree on every byte string.

**The set:** refuse `S ≥ L`; refuse a non-canonical encoding of `A` or `R` (`y ≥ p`, or
`x = 0` with the sign bit set); refuse `A` or `R` of small order (`[8]P` is the identity);
refuse when the cofactorless equation `[S]B = R + [k]A` does not hold. Accept everything else.

**Kind:** keystone-authored and rule-derived. The verdicts follow from the text of the rule
and not from any library's behaviour. The vectors are produced by a dependency-free generator
using RFC 8032 reference arithmetic, and its signer reproduces RFC 8032 §7.1 test 1. The rule
is a proposal that has not folded yet (see `CHANGELOG.md`).

**Two vectors worth knowing about:**
- `identity_A_and_R_S0`: two widely used libraries disagree on it.
- `mixed_order_A_k_multiple_of_8`: an **accept**. The public key is a genuine key plus an
  order-8 point, and it is neither small-order nor non-canonical. The hash scalar is a multiple
  of 8, so the cofactorless equation holds. A verifier that also checks prime-order subgroup
  membership refuses it, and in doing so refuses more than the set allows.

`refusal` names the first failing check in the order `S`, encodings, small order, equation. The
rule itself does not order its checks, and every `refuse` vector is refused whichever check runs
first. `lenient_cofactorless_accepts` and `cofactored_accepts` are diagnostics showing what a
lenient verifier would answer. They are not verdicts.

Ed448 has its own corpus, `../ed448-strict/`.
