# pd2-support.s — the host.s leaves tools/pd2-test.c links in place of host.s itself.
#
# host.s carries `main` and the accept loop, so the PD-2 unit cannot link it. These are the
# same routines with the same register discipline — that matters, because hand-written
# callers in dispatch.s rely on mcpy/strlen touching ONLY t0-t2 (a C replacement compiled by
# gcc may clobber any caller-saved register, and a peer whose test harness changes the
# clobber set of a helper is measuring a different program). Two differences, both stated:
#   write_all  does NOT write to a socket: it APPENDS to cap_buf so the test can read back
#              every frame the peer would have sent (status, error code, the outbound EXECUTE).
#   data       g_seed / g_pubkey / g_peerid / g_peerid_len / g_opengrants are defined here,
#              at host.s's sizes, for the test to fill with the local identity.
	.include "macros.s"

	.bss
	.globl g_seed, g_pubkey, g_peerid, g_peerid_len, g_opengrants, cap_buf, cap_len
	.lcomm g_seed, 64
	.lcomm g_pubkey, 64
	.lcomm g_peerid, 128
	.lcomm g_peerid_len, 8
	.lcomm g_opengrants, 8
	.equ CAP_BUF_SIZE, 1048576
	.lcomm cap_buf, 1048576
	.lcomm cap_len, 8

	.text
# strlen(a0) -> a0   (host.s's, verbatim)
	.globl strlen
	.type strlen, @function
strlen:
	li   t0, 0
.Lsl:
	add  t2, a0, t0
	lbu  t1, 0(t2)
	beqz t1, .Lsl_done
	addi t0, t0, 1
	j    .Lsl
.Lsl_done:
	mv   a0, t0
	ret

# mcpy(a0=dst, a1=src, a2=len) -> a0 = dst+len   (host.s's, verbatim)
	.globl mcpy
	.type mcpy, @function
mcpy:
	li   t0, 0
.Lmc:
	bge  t0, a2, .Lmc_done
	add  t2, a1, t0
	lbu  t1, 0(t2)
	add  t2, a0, t0
	sb   t1, 0(t2)
	addi t0, t0, 1
	j    .Lmc
.Lmc_done:
	add  a0, a0, a2
	ret

# write_all(a0=fd, a1=buf, a2=len) — CAPTURES instead of writing. Leaf, t0-t3 only. A capture
# that would overflow is dropped whole and cap_len is set to all-ones, which the test reads as
# a failed case rather than as a short frame.
	.globl write_all
	.type write_all, @function
write_all:
	lla  t0, cap_len
	ld   t1, 0(t0)
	li   t2, -1
	beq  t1, t2, .Lwa_done
	add  t2, t1, a2
	li   t3, CAP_BUF_SIZE
	bgtu t2, t3, .Lwa_over
	lla  t3, cap_buf
	add  t3, t3, t1
	li   t2, 0
.Lwa_c:
	bgeu t2, a2, .Lwa_end
	add  t0, a1, t2
	lbu  t0, 0(t0)
	add  t1, t3, t2
	sb   t0, 0(t1)
	addi t2, t2, 1
	j    .Lwa_c
.Lwa_end:
	lla  t0, cap_len
	ld   t1, 0(t0)
	add  t1, t1, a2
	sd   t1, 0(t0)
	ret
.Lwa_over:
	li   t2, -1
	sd   t2, 0(t0)
.Lwa_done:
	ret
