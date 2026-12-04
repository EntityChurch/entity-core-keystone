/-
  Track B — amendment DRAFT 2 (post-0.8.3.28), the two order-independence rulings.

  * **D-4 (F134)** — the receive boundary answers "the first failing CAUSE's code", cause-
    major, so that *"two conformant responders never answer one input with two codes"*. A
    map-order implementation was measured answering one frame two ways. `boundaryCause_perm`
    states the property the ruling exists for: the verdict over an envelope's `included`
    entries is a function of the entry SET — invariant under every permutation of them.
  * **D-5 (F136)**, widened by 0.8.3.29 F159 and post-0.8.3.29 DRAFT 2 F160 to every check by a
    named signer — "any signature with that `target` and that `signer` that verifies suffices;
    other signatures are ignored". `authorSigned_perm`: `signatureVerifies` is invariant under
    every permutation of `included`, so no signature anyone adds, wherever it sorts, changes
    it; `authorSigned_extra` is the security half — ADDING any entry never turns a holding
    check into a refusal.

  Core-Lean tactics only. `verifySignature` is an opaque FFI constant here: every statement
  is generic in it.
-/
import EntityCore.Peer

namespace EntityCore.Boundary.Proofs

open EntityCore (Value)
open EntityCore.Model

/-- **D-4: the receive-boundary verdict does not depend on the order of `included`.** -/
theorem boundaryCause_perm (r : Value) {l l' : List (Value × Value)} (h : l.Perm l') :
    boundaryCause r l = boundaryCause r l' := by
  unfold boundaryCause
  simp only [h.any_eq, h.all_eq]

/-- **D-5 / 0.8.3.29 F159 / post-0.8.3.29 DRAFT 2 F160: `signature_verifies` does not depend
on the order of `included`.** Restated (K-33-1) over `signatureVerifies`, the one predicate every
check by a named signer now is — the author's signature over the root (D-5, the original
statement, over the deleted `findSignaturesBySigner`), each chain link (F159), each multi-sig
constituent, the session proof both ways and a response's signature (F160). Generic in the
target, the signer id and the signer, so it is the property of every one of those sites. -/
theorem authorSigned_perm (target signerId : ByteArray) (signer : Entity)
    {l l' : List (ByteArray × Entity)} (h : l.Perm l') :
    EntityCore.Peer.signatureVerifies { root := default, included := l } target signerId signer
      = EntityCore.Peer.signatureVerifies { root := default, included := l' } target signerId signer := by
  unfold EntityCore.Peer.signatureVerifies
  exact h.any_eq

/-- **The security half: a signature anyone adds never denies.** Prepending ANY entry to
`included` cannot turn a holding `signature_verifies` into a failing one: first-match (by
target, by signer, by position) would have let a third party deny by adding one that sorts
first — the F159 defect at the chain link and the F160 class. -/
theorem authorSigned_extra (target signerId : ByteArray) (signer : Entity)
    (extra : ByteArray × Entity) (l : List (ByteArray × Entity))
    (h : EntityCore.Peer.signatureVerifies { root := default, included := l } target signerId signer = true) :
    EntityCore.Peer.signatureVerifies { root := default, included := extra :: l } target signerId signer = true := by
  unfold EntityCore.Peer.signatureVerifies at *
  rw [List.any_cons, h, Bool.or_true]

#print axioms boundaryCause_perm
#print axioms authorSigned_perm
#print axioms authorSigned_extra

end EntityCore.Boundary.Proofs
