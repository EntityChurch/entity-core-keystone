package org.entitycore.protocol.session;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * The {@code ecs} channel binding (ENTITY-CHANNEL-ECS): the two flights of §2 from either end,
 * then {@link Channel} for §3's transport messages.
 *
 * <p>Everything this class refuses, it refuses by throwing {@link NoByte}: the caller closes the
 * transport and sends nothing (ECS §2 "closed with no byte"; core §4.0).
 */
public final class Ecs {
    private Ecs() { }

    /** The session ends with no byte sent. */
    public static final class NoByte extends IOException {
        private static final long serialVersionUID = 1L;
        public NoByte(String why) {
            super(why);
        }
    }

    /** The established channel: the two keys and the binding value {@code h} (ECS §2 *Keys*). */
    public record Keys(byte[] sendKey, byte[] recvKey, byte[] binding) { }

    /** Fixed ephemerals, for replaying the session corpus; null fields are drawn fresh. */
    public record Fixed(byte[] x25519Private, byte[] mlkemSeedDz, byte[] encapsM) {
        public static final Fixed NONE = new Fixed(null, null, null);
    }

    /** The offer as sent: {@code "ECS" 0x01 ‖ n ‖ n × (len ‖ name)}. */
    public static byte[] offer(List<String> suites) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write('E');
        o.write('C');
        o.write('S');
        o.write(0x01);
        o.write(suites.size());
        for (String s : suites) {
            byte[] b = s.getBytes(StandardCharsets.US_ASCII);
            o.write(b.length);
            o.write(b, 0, b.length);
        }
        return o.toByteArray();
    }

    static byte[] prologue(byte[] offer, Integer retry) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(Noise.PROLOGUE_TAG, 0, Noise.PROLOGUE_TAG.length);
        o.write(offer, 0, offer.length);
        if (retry != null) {
            o.write(retry);
        }
        return o.toByteArray();
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // the two Noise messages, as pure functions (the corpus replays these)
    // ═════════════════════════════════════════════════════════════════════════════════

    /** The initiator's state between M1 and M2. */
    public static final class InitiatorState {
        final Noise.Symmetric sym;
        final byte[] e;
        final Noise.KemPair kem;
        public final byte[] m1;

        InitiatorState(Noise.Symmetric sym, byte[] e, Noise.KemPair kem, byte[] m1) {
            this.sym = sym;
            this.e = e;
            this.kem = kem;
            this.m1 = m1;
        }

        public byte[] h() {
            return sym.h.clone();
        }
    }

    /** {@code -> e, e1} with an empty payload. */
    public static InitiatorState writeM1(byte[] prologue, Fixed f) {
        Noise.Symmetric sym = new Noise.Symmetric(Noise.SUITE);
        sym.mixHash(prologue);
        byte[] e = f.x25519Private() != null ? f.x25519Private() : Noise.random(32);
        byte[] epub = Noise.x25519Public(e);
        sym.mixHash(epub);
        Noise.KemPair kem = Noise.kemKeyGen(f.mlkemSeedDz() != null ? f.mlkemSeedDz() : Noise.random(64));
        byte[] ekc = sym.encryptAndHash(kem.ek());
        byte[] payload = sym.encryptAndHash(new byte[0]);
        byte[] m1 = concat(epub, ekc, payload);
        return new InitiatorState(sym, e, kem, m1);
    }

    /** The responder's result of {@code <- e, ee, ekem1}: M2, and the established keys. */
    public record ResponderResult(byte[] m2, Keys keys, byte[] hAfterM1) { }

    /** Reads M1 and writes M2; {@link NoByte} on any failure. */
    public static ResponderResult respondM2(byte[] prologue, byte[] m1, Fixed f) throws NoByte {
        if (m1.length != Noise.M1_LEN) {
            throw new NoByte("M1 length");
        }
        Noise.Symmetric sym = new Noise.Symmetric(Noise.SUITE);
        sym.mixHash(prologue);
        byte[] re = Arrays.copyOfRange(m1, 0, 32);
        sym.mixHash(re);
        byte[] ek = sym.decryptAndHash(Arrays.copyOfRange(m1, 32, Noise.M1_LEN));
        byte[] payload = sym.decryptAndHash(new byte[0]);
        if (ek == null || payload == null) {
            throw new NoByte("M1");
        }
        byte[] hAfterM1 = sym.h.clone();
        byte[] e = f.x25519Private() != null ? f.x25519Private() : Noise.random(32);
        byte[] epub = Noise.x25519Public(e);
        sym.mixHash(epub);
        byte[] dh = Noise.x25519(e, re);
        if (dh == null) {
            throw new NoByte("all-zero X25519 output");
        }
        sym.mixKey(dh);
        if (!Noise.ekCheck(ek)) {
            throw new NoByte("encapsulation-key check");
        }
        byte[][] ssct = Noise.kemEncaps(ek, f.encapsM() != null ? f.encapsM() : Noise.random(32));
        byte[] ctc = sym.encryptAndHash(ssct[1]);
        sym.mixKey(ssct[0]);
        byte[] tag = sym.encryptAndHash(new byte[0]);
        byte[] m2 = concat(epub, ctc, tag);
        byte[][] k = sym.split();
        return new ResponderResult(m2, new Keys(k[1], k[0], sym.h.clone()), hAfterM1);
    }

    /** Reads M2; {@link NoByte} on any failure. The initiator processes all of M2. */
    public static Keys readM2(InitiatorState st, byte[] m2) throws NoByte {
        if (m2.length != Noise.M2_LEN) {
            throw new NoByte("M2 length");
        }
        Noise.Symmetric sym = st.sym;
        byte[] re = Arrays.copyOfRange(m2, 0, 32);
        sym.mixHash(re);
        byte[] dh = Noise.x25519(st.e, re);
        if (dh == null) {
            throw new NoByte("all-zero X25519 output");
        }
        sym.mixKey(dh);
        byte[] ct = sym.decryptAndHash(Arrays.copyOfRange(m2, 32, 32 + Noise.CT_LEN + 16));
        if (ct == null) {
            throw new NoByte("M2 ciphertext tag");
        }
        byte[] ss;
        try {
            ss = Noise.kemDecaps(st.kem.priv(), ct);
        } catch (RuntimeException ex) {
            throw new NoByte("decapsulation");
        }
        sym.mixKey(ss);
        byte[] payload = sym.decryptAndHash(Arrays.copyOfRange(m2, 32 + Noise.CT_LEN + 16, Noise.M2_LEN));
        if (payload == null || payload.length != 0) {
            throw new NoByte("M2 payload tag");
        }
        byte[][] k = sym.split();
        return new Keys(k[0], k[1], sym.h.clone());
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // the flights over a byte stream
    // ═════════════════════════════════════════════════════════════════════════════════

    /**
     * The responder's side of §2, reading byte by byte so a stream that is not this protocol is
     * refused at the first byte that differs from {@code "ECS" 0x01}.
     */
    public static Keys respond(InputStream in, OutputStream out, Fixed f) throws IOException {
        byte[] magic = {'E', 'C', 'S', 0x01};
        ByteArrayOutputStream offer = new ByteArrayOutputStream();
        for (byte m : magic) {
            int b = in.read();
            if (b != (m & 0xff)) {
                throw new NoByte("not ECS");
            }
            offer.write(b);
        }
        int n = readByte(in);
        offer.write(n);
        if (n < 1 || n > 16) {
            throw new NoByte("offer count");
        }
        List<String> names = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < n; i++) {
            int len = readByte(in);
            offer.write(len);
            if (len < 1 || len > 64) {
                throw new NoByte("suite name length");
            }
            byte[] name = readFully(in, len);
            for (byte c : name) {
                if ((c & 0xff) < 0x21 || (c & 0xff) > 0x7e) {
                    throw new NoByte("suite name byte");
                }
            }
            offer.write(name, 0, len);
            String s = new String(name, StandardCharsets.US_ASCII);
            if (!seen.add(s)) {
                throw new NoByte("duplicate suite name");
            }
            names.add(s);
        }
        byte[] offerBytes = offer.toByteArray();
        int pick = names.indexOf(Noise.SUITE);
        if (pick == 0) {
            int len = readLen16(in);
            if (len != Noise.M1_LEN) {
                throw new NoByte("M1 length under a supported offer[0]");
            }
            byte[] m1 = readFully(in, len);
            ResponderResult r = respondM2(prologue(offerBytes, null), m1, f);
            writeFlight2(out, r.m2());
            return r.keys();
        }
        // An unsupported offer[0]: skip M1 by its len16, then a retry or 0xFF.
        int skip = readLen16(in);
        readFully(in, skip);
        if (pick < 0 || pick > 15) {
            out.write(0xFF);
            out.flush();
            throw new NoByte("no offered suite is supported");
        }
        out.write(pick);
        out.flush();
        int len = readLen16(in);
        if (len != Noise.M1_LEN) {
            throw new NoByte("M1' length");
        }
        byte[] m1 = readFully(in, len);
        ResponderResult r = respondM2(prologue(offerBytes, pick), m1, f);
        writeFlight2(out, r.m2());
        return r.keys();
    }

    private static void writeFlight2(OutputStream out, byte[] m2) throws IOException {
        byte[] head = {0x00, (byte) (m2.length >>> 8), (byte) m2.length};
        out.write(head);
        out.write(m2);
        out.flush();
    }

    /** The initiator's side of §2: offer {@link Noise#SUITE} alone. */
    public static Keys initiate(InputStream in, OutputStream out, Fixed f) throws IOException {
        byte[] offerBytes = offer(List.of(Noise.SUITE));
        InitiatorState st = writeM1(prologue(offerBytes, null), f);
        out.write(offerBytes);
        out.write(new byte[] {(byte) (st.m1.length >>> 8), (byte) st.m1.length});
        out.write(st.m1);
        out.flush();
        int b = in.read();
        if (b != 0x00) {
            // a retry to an index we did not offer (we offered one), 0xFF, EOF, or any other byte
            throw new NoByte("responder refused the offer");
        }
        int len = readLen16(in);
        if (len != Noise.M2_LEN) {
            throw new NoByte("M2 length");
        }
        return readM2(st, readFully(in, len));
    }

    static int readByte(InputStream in) throws IOException {
        int b = in.read();
        if (b < 0) {
            throw new NoByte("truncated flight");
        }
        return b;
    }

    static int readLen16(InputStream in) throws IOException {
        return (readByte(in) << 8) | readByte(in);
    }

    static byte[] readFully(InputStream in, int n) throws IOException {
        byte[] b = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(b, off, n - off);
            if (r < 0) {
                throw new NoByte("truncated flight");
            }
            off += r;
        }
        return b;
    }

    static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] out = new byte[n];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }

    // ═════════════════════════════════════════════════════════════════════════════════
    // §3 transport messages
    // ═════════════════════════════════════════════════════════════════════════════════

    public static final int DATA = 0x01;
    public static final int CLOSE = 0x02;
    /** 65,535 less the 16-byte tag and the type byte (ECS §1). */
    public static final int MAX_DATA_BODY = 65_518;

    /** One decrypted transport message: {@code type ‖ body}. */
    public record Message(int type, byte[] body) { }

    /**
     * Protected transport messages {@code len16 ‖ ciphertext}, a nonce per direction, empty
     * associated data. Encrypt-and-write is one step under one lock, in nonce order (ECS §3, core
     * §6.11 (a′)).
     */
    public static final class Channel {
        private final InputStream in;
        private final OutputStream out;
        private final Keys keys;
        private final Object writeLock = new Object();
        private long sendN;
        private long recvN;

        public Channel(InputStream in, OutputStream out, Keys keys) {
            this.in = in;
            this.out = out;
            this.keys = keys;
        }

        public byte[] binding() {
            return keys.binding().clone();
        }

        /** Seal and write one transport message. */
        public void send(int type, byte[] body) throws IOException {
            byte[] pt = new byte[body.length + 1];
            pt[0] = (byte) type;
            System.arraycopy(body, 0, pt, 1, body.length);
            synchronized (writeLock) {
                if (sendN == -1L) {
                    throw new NoByte("send nonce exhausted");
                }
                byte[] ct = Noise.seal(keys.sendKey(), sendN, new byte[0], pt);
                sendN++;
                out.write(new byte[] {(byte) (ct.length >>> 8), (byte) ct.length});
                out.write(ct);
                out.flush();
            }
        }

        /** Send a frame's bytes split into DATA bodies; atomic as a whole. */
        public void sendFrame(byte[] frame) throws IOException {
            synchronized (writeLock) {
                int off = 0;
                do {
                    int n = Math.min(MAX_DATA_BODY, frame.length - off);
                    send(DATA, Arrays.copyOfRange(frame, off, off + n));
                    off += n;
                } while (off < frame.length);
            }
        }

        /**
         * The next message, or null at a clean transport end between messages. {@link NoByte} for
         * a message that fails its protection, a truncated message, or an unknown type — each
         * ends the session with no byte sent (core §4.0).
         */
        public Message receive() throws IOException {
            int b0 = in.read();
            if (b0 < 0) {
                return null;
            }
            int b1 = in.read();
            if (b1 < 0) {
                throw new EOFException("truncated transport message");
            }
            int len = (b0 << 8) | b1;
            if (len < 17) {
                throw new NoByte("transport message too short");
            }
            byte[] ct = new byte[len];
            int off = 0;
            while (off < len) {
                int r = in.read(ct, off, len - off);
                if (r < 0) {
                    throw new EOFException("truncated transport message");
                }
                off += r;
            }
            if (recvN == -1L) {
                throw new NoByte("receive nonce exhausted");
            }
            byte[] pt = Noise.open(keys.recvKey(), recvN, new byte[0], ct);
            if (pt == null) {
                throw new NoByte("transport message failed its protection");
            }
            recvN++;
            int type = pt[0] & 0xff;
            if (type != DATA && type != CLOSE) {
                throw new NoByte("unknown transport message type");
            }
            return new Message(type, Arrays.copyOfRange(pt, 1, pt.length));
        }
    }
}
