package org.entitycore.protocol.peer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;

/**
 * The runnable host: an {@code ecs} listener over TCP (§4.0a: a listening peer accepts {@code ecs}
 * over TCP). Prints {@code LISTENING <port>} and {@code PEER <peer_id>}, then serves until killed.
 *
 * <pre>
 *   --port N             listen on 127.0.0.1:N (0 = any)
 *   --name NAME          identity from ~/.entity/peers/NAME/keypair (base64 32-byte seed)
 *   --seed B             identity from 32 bytes of value B (default 1)
 *   --validate           install the GUIDE-CONFORMANCE §7a system/validate/* handlers (off by default)
 *   --debug-open-grants  declare the seed policy default → * (§6.9a, a declared wide policy)
 * </pre>
 */
public final class Host {
    private Host() { }

    /** A running listener. */
    public static final class Listener implements AutoCloseable {
        private final ServerSocket server;

        Listener(ServerSocket server) {
            this.server = server;
        }

        public int port() {
            return server.getLocalPort();
        }

        @Override public void close() {
            try {
                server.close();
            } catch (IOException ignored) {
                // best effort
            }
        }
    }

    /** Bind a loopback listener and serve each connection on its own virtual thread. */
    public static Listener listen(Peer peer, int port) throws IOException {
        ServerSocket server = new ServerSocket();
        server.setReuseAddress(true);
        server.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 256);
        Thread.ofPlatform().name("ec-accept").daemon(true).start(() -> {
            while (!server.isClosed()) {
                Socket c;
                try {
                    c = server.accept();
                } catch (IOException e) {
                    break;
                }
                Thread.ofVirtual().start(() -> Session.serve(peer, c));
            }
        });
        return new Listener(server);
    }

    public static void main(String[] args) throws Exception {
        int port = 0;
        int seedByte = 1;
        String name = null;
        boolean openGrants = false;
        boolean validate = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--port" -> port = Integer.parseInt(args[++i]);
                case "--seed" -> seedByte = Integer.parseInt(args[++i]);
                case "--name" -> name = args[++i];
                case "--debug-open-grants" -> openGrants = true;
                case "--validate" -> validate = true;
                default -> {
                    System.err.println("unknown flag: " + args[i]);
                    System.exit(2);
                }
            }
        }
        byte[] seed;
        if (name != null) {
            seed = loadSeedFromName(name);
        } else {
            seed = new byte[32];
            Arrays.fill(seed, (byte) seedByte);
        }
        Peer.Config def = Peer.Config.defaults();
        Peer peer = Peer.create(seed, new Peer.Config(openGrants, validate, def.skewMs(), def.maxFrame()));
        Listener l = listen(peer, port);
        System.out.println("LISTENING " + l.port());
        System.out.println("PEER " + peer.localPeer());
        System.out.flush();
        Thread.currentThread().join();
    }

    static byte[] loadSeedFromName(String name) {
        String home = System.getProperty("user.home");
        if (home == null || home.isEmpty()) {
            home = System.getenv("HOME");
        }
        Path path = Path.of(home == null || home.isEmpty() ? "/root" : home, ".entity", "peers", name, "keypair");
        try {
            StringBuilder body = new StringBuilder();
            for (String line : Files.readAllLines(path)) {
                if (!line.startsWith("-")) {
                    body.append(line.trim());
                }
            }
            byte[] seed = Base64.getDecoder().decode(body.toString());
            if (seed.length != 32) {
                System.err.println("error: --name " + name + ": expected a 32-byte seed, got " + seed.length);
                System.exit(2);
            }
            return seed;
        } catch (IOException | IllegalArgumentException e) {
            System.err.println("error: --name " + name + ": " + e.getMessage());
            System.exit(2);
            throw new IllegalStateException("unreachable");
        }
    }
}
