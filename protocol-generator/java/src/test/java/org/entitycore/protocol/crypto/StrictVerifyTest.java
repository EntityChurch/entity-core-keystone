package org.entitycore.protocol.crypto;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import org.entitycore.protocol.conformance.Json;
import org.entitycore.protocol.crypto.PeerId.Curve;
import org.junit.jupiter.api.Test;

/**
 * Both strict-verification corpora (core §7.3 *Verification*) through the peer's own verify
 * function, {@link EdStrict} — the one every signature check in the peer calls. Every vector's
 * verdict must match, and the first failing check is named as the corpus names it (A-JAVA-017).
 */
final class StrictVerifyTest {

    private static void corpus(String file, Curve curve, int expectCount) throws Exception {
        Map<String, Object> c = Json.obj(Json.parse(Files.readString(Path.of(file))));
        int n = 0;
        int accepted = 0;
        StringBuilder bad = new StringBuilder();
        for (Object o : Json.arr(c.get("vectors"))) {
            Map<String, Object> v = Json.obj(o);
            n++;
            String got = EdStrict.judge(Json.hex(v.get("public_key")), Json.hex(v.get("message")),
                    Json.hex(v.get("signature")), curve);
            String want = "accept".equals(v.get("expect")) ? EdStrict.ACCEPT : (String) v.get("refusal");
            if (got.equals(EdStrict.ACCEPT)) {
                accepted++;
            }
            if (!got.equals(want)) {
                bad.append("  ").append(v.get("name")).append(": want ").append(want).append(", got ").append(got).append('\n');
            }
        }
        if (bad.length() > 0) {
            fail(file + ":\n" + bad);
        }
        assertEquals(expectCount, n, "vector count");
        System.out.println("STRICT " + curve + ": " + n + " vectors, " + accepted + " accept, "
                + (n - accepted) + " refuse — every verdict matches");
    }

    @Test
    void ed25519StrictCorpus() throws Exception {
        corpus("../shared/test-vectors/ed25519-strict/ed25519-strict-vectors.json", Curve.ED25519, 11);
    }

    @Test
    void ed448StrictCorpus() throws Exception {
        corpus("../shared/test-vectors/ed448-strict/ed448-strict-vectors.json", Curve.ED448, 25);
    }
}
