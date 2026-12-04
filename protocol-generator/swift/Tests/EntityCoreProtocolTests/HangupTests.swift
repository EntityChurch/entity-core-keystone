// HangupTests.swift — R-S1 of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19: a peer survives a client
// that hangs up while the peer still owes it a frame. Not a spec rule; a crash.
//
// The test restores SIGPIPE's DEFAULT action for its own duration. `socketPair()` sets
// SIG_IGN process-wide, and that is exactly why the suite never saw this defect: any
// earlier test that touched the helper masked it for every later one. Under SIG_DFL a
// writer without MSG_NOSIGNAL kills the test process, so the suite reddens by dying —
// the PLANT (`send` back to `write` in `Socket.writeAll`) is caught that way.

import XCTest
#if canImport(Glibc)
import Glibc
#endif
@testable import EntityCoreProtocol

final class HangupTests: XCTestCase {
    func testWriteToAClosedPeerFailsWithoutKillingTheProcess() {
        let previous = signal(SIGPIPE, SIG_DFL)
        defer { signal(SIGPIPE, previous) }

        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, Int32(SOCK_STREAM.rawValue), 0, &fds), 0)
        let peerEnd = Socket(fd: fds[0])
        Glibc.close(fds[1])  // the client is gone before the peer answers

        // Two writes, as in the probe: the first may be absorbed by the kernel, the
        // second meets the reset. Neither may end the process.
        let first = peerEnd.writeAll([0, 0, 0, 1, 0xA0])
        let second = peerEnd.writeAll([0, 0, 0, 1, 0xA0])
        XCTAssertFalse(first && second, "a write to a closed peer reported success twice")
        peerEnd.close()
    }
}
