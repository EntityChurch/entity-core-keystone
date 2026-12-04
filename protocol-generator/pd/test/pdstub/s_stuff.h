/* s_stuff.h — host stub. See test/pdstub/m_pd.h for why these exist.
 *
 * ecodec.c owns the peer's TCP transport (A-PD-002: stock [netreceive] BROADCASTS replies and
 * carries no per-connection id), and registers its listening + per-connection fds with Pd's
 * scheduler through these three. The offline KAT never opens a socket — it drives the
 * outbound ladder's rungs directly over a frame it built in memory — so the registry is a
 * no-op that records nothing. Anything the KAT asserted about polling would be an assertion
 * about this file rather than about the peer. */
#ifndef EC_PDSTUB_S_STUFF_H
#define EC_PDSTUB_S_STUFF_H

#include <unistd.h>
#include "m_pd.h"

static void sys_addpollfn(int fd, t_fdpollfn fn, void *ptr) { (void)fd; (void)fn; (void)ptr; }
static void sys_rmpollfn(int fd)                            { (void)fd; }
static void sys_closesocket(int fd)                         { if (fd >= 0) close(fd); }

#endif /* EC_PDSTUB_S_STUFF_H */
