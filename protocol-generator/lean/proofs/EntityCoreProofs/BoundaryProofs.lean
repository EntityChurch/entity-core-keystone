/-
  Track B — amendment DRAFT 2 (post-0.8.3.28), the two order-independence rulings.

  * **D-4 (F134)** — the receive boundary answers "the first failing CAUSE's code", cause-
    major, so that *"two conformant responders never answer one input with two codes"*. A
    map-order implementation was measured answering one frame two ways. `boundaryCause_perm`
    states the property the ruling exists for: the verdict over an envelope's `included`
    entries is a function of the entry SET — invariant under every permutation of them.
  * **D-5 (F136)** — "any signature with `target` = root and `signer` = `author` that
    verifies suffices; other signatures over the root are ignored". `authorSigned_perm`: the
    author-signature test is invariant under every permutation of `included`, so no
    signature anyone adds, wherever it sorts, changes it; `authorSigned_extra` is the
    security half — ADDING any entry that is not an author signature over the root never
    turns a verifying request into a refusal.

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

/-- **D-5: the author-signature test does not depend on the order of `included`.** -/
theorem authorSigned_perm (target signer : ByteArray) (f : Entity → Bool)
    {l l' : List (ByteArray × Entity)} (h : l.Perm l') :
    (EntityCore.Peer.findSignaturesBySigner { root := default, included := l } target signer).any f
      = (EntityCore.Peer.findSignaturesBySigner { root := default, included := l' } target signer).any f := by
  unfold EntityCore.Peer.findSignaturesBySigner EntityCore.Peer.findSignatures
  exact (((h.filter _).map _).filter _).any_eq

/-- **D-5, the security half: a signature anyone adds never denies an honest request.**
Prepending ANY entry to `included` cannot turn a verifying author signature into none:
first-match would have let a third party deny by adding one that sorts first. -/
theorem authorSigned_extra (target signer : ByteArray) (f : Entity → Bool)
    (extra : ByteArray × Entity) (l : List (ByteArray × Entity))
    (h : (EntityCore.Peer.findSignaturesBySigner { root := default, included := l } target signer).any f = true) :
    (EntityCore.Peer.findSignaturesBySigner { root := default, included := extra :: l } target signer).any f = true := by
  unfold EntityCore.Peer.findSignaturesBySigner EntityCore.Peer.findSignatures at *
  have hs := (((List.sublist_cons_self extra l).filter (fun ke : ByteArray × Entity =>
      ke.2.typ == "system/signature"
      && (match bytesField ke.2 "target" with | some t => baEq t target | none => false))).map
      (fun x : ByteArray × Entity => x.2)).filter (fun s : Entity =>
      match bytesField s "signer" with | some sr => baEq sr signer | none => false)
  rw [List.any_eq_true] at h ⊢
  obtain ⟨x, hx, hf⟩ := h
  exact ⟨x, hs.subset hx, hf⟩

#print axioms boundaryCause_perm
#print axioms authorSigned_perm
#print axioms authorSigned_extra

end EntityCore.Boundary.Proofs
