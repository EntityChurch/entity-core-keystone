package org.entitycore.protocol.peer;

import java.util.Arrays;

import org.entitycore.protocol.codec.EcfValue;
import org.entitycore.protocol.crypto.Ed;
import org.entitycore.protocol.crypto.EdStrict;
import org.entitycore.protocol.crypto.EntityCryptoException;
import org.entitycore.protocol.crypto.PeerId.Curve;

/**
 * A peer's Ed25519 identity (§1.5): the seed, the raw public key, the canonical peer-id
 * (identity-multihash), and the {@code system/peer} entity — exactly {@code {public_key,
 * key_type}} and authored at the floor on every connection (§3.5, §4.5a item 1a).
 */
public final class Identity {
    private final byte[] seed;
    private final byte[] publicKey;
    private final String peerId;
    private final Entity peerEntity;

    private Identity(byte[] seed, byte[] publicKey) {
        this.seed = seed;
        this.publicKey = publicKey;
        this.peerId = PeerIds.derive(publicKey, 0x01);
        this.peerEntity = PeerIds.peerEntity(publicKey, "ed25519");
    }

    public static Identity ofSeed(byte[] seed) throws EntityCryptoException {
        byte[] s = seed.clone();
        return new Identity(s, Ed.rawPublicKeyFromSeed(s, Curve.ED25519));
    }

    public String peerId() {
        return peerId;
    }

    public byte[] publicKey() {
        return publicKey.clone();
    }

    public Entity peerEntity() {
        return peerEntity;
    }

    public byte[] identityHash() {
        return peerEntity.hash();
    }

    byte[] rawIdentityHash() {
        return peerEntity.rawHash();
    }

    /**
     * Sign an entity's full content hash (§7.3): a {@code system/signature} {@code {target,
     * signer, signature}} — no {@code algorithm} member (§3.5). A peer's key signs only the hash
     * of an entity it built and decided to sign.
     */
    public Entity sign(Entity target) {
        try {
            byte[] sig = Ed.sign(seed, target.rawHash(), Curve.ED25519);
            return Entity.make("system/signature", V.obj(
                    "target", target.rawHash(), "signer", peerEntity.rawHash(), "signature", sig));
        } catch (EntityCryptoException e) {
            throw new IllegalStateException("signing failed", e);
        }
    }

    // ── verification (§7.3, §5.2 signature_verifies) ──────────────────────────────────

    /**
     * Verify {@code sig}'s bytes over {@code target} under {@code signer}'s key, dispatched from
     * the signer's {@code key_type}; strict (§7.3). The signature entity's own fields decide
     * nothing (§3.5 *The key is the expected signer's*).
     */
    public static boolean verifyBytes(byte[] target, byte[] signatureBytes, Entity signer) {
        if (signer == null || !"system/peer".equals(signer.type())) {
            return false;
        }
        Long code = PeerIds.keyTypeCode(signer.text("key_type"));
        byte[] pk = signer.bytes("public_key");
        if (code == null || !PeerIds.verifies(code) || pk == null || signatureBytes == null) {
            return false;
        }
        return EdStrict.verify(pk, target, signatureBytes, PeerIds.curve(code));
    }

    /**
     * §5.2 {@code signature_verifies}: true when ANY {@code system/signature} the view carries
     * with this target AND this signer verifies under the signer's key. Order-independent and
     * fail-closed; no candidate is selected and then judged.
     */
    public static boolean signatureVerifies(byte[] target, byte[] signerId, Entity signer, Caps.Resolver view) {
        for (Entity e : view.entities()) {
            if (!"system/signature".equals(e.type())) {
                continue;
            }
            if (!Arrays.equals(e.bytes("target"), target) || !Arrays.equals(e.bytes("signer"), signerId)) {
                continue;
            }
            if (verifyBytes(target, e.bytes("signature"), signer)) {
                return true;
            }
        }
        return false;
    }

    /** The predicate {@link Caps#verifyChain} needs. */
    public static final Caps.Crypto CRYPTO = Identity::signatureVerifies;

    /** Read a signature's raw bytes. */
    static byte[] signatureOf(EcfValue sig) {
        return V.bytes(sig, "signature");
    }
}
