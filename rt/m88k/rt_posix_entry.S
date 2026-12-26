/*
 * Motorola 88000 POSIX user-mode payload entry stub (MIT License).
 *
 * Called from rt/posix/rt_posix.c on OpenBSD/mvme88k or SysV/88 as:
 *   uint64_t _start(const struct og_rt_ops *ops)
 * Uses rt->trap_try to safely probe 88110-only mulu.d to distinguish
 * MC88100 vs MC88110 without privileged ldcr.
 */

.text
.align 2
.globl _start
_start:
	subu	r31, r31, 32
	st	r1, r31, 0
	st	r25, r31, 4
	st	r2, r31, 8

	bsr	1f
1:	or.u	r25, r0, hi16(1b - _image_start)
	or	r25, r25, lo16(1b - _image_start)
	subu	r25, r1, r25

	/* Copy 40-byte og_rt_ops and install rt_detect_user */
	ldaddr	r3, m88k_posix_ops
	ld	r4, r2, 0;  st r4, r3, 0
	ld	r4, r2, 4;  st r4, r3, 4
	ld	r4, r2, 8;  st r4, r3, 8
	ld	r4, r2, 12; st r4, r3, 12
	ld	r4, r2, 16; st r4, r3, 16
	ld	r4, r2, 20; st r4, r3, 20
	ld	r4, r2, 24; st r4, r3, 24
	ld	r4, r2, 28; st r4, r3, 28
	ldaddr	r4, rt_detect_user
	st	r4, r3, 32
	ld	r4, r2, 36; st r4, r3, 36

	mov	r2, r3
	ldaddr	r3, og_m88k_suite
	bsr	og_run_suite

	ld	r1, r31, 0
	ld	r25, r31, 4
	addu	r31, r31, 32
	jmp	r1

probe_88110_op:
	mulu.d	r2, r0, r0
	jmp	r1

rt_detect_user:
	subu	r31, r31, 96
	st	r1, r31, 0
	st	r25, r31, 4
	st	r2, r31, 8

	bsr	2f
2:	or.u	r25, r0, hi16(2b - _image_start)
	or	r25, r25, lo16(2b - _image_start)
	subu	r25, r1, r25

	/* Probe 88110 via posix trap_try(probe_88110_op, ctx, trap) */
	ldaddr	r5, m88k_posix_ops
	ld	r12, r5, 36			/* trap_try */
	ldaddr	r2, probe_88110_op
	addu	r3, r31, 16			/* dummy ctx */
	addu	r4, r31, 16			/* trap_info (64 bytes at sp+16..79) */
	st	r0, r4, 0
	st	r0, r4, 4
	jsr	r12				/* returns r3=0 if 88110, r3=1 if SIGILL */

	bsr	3f
3:	or.u	r25, r0, hi16(3b - _image_start)
	or	r25, r25, lo16(3b - _image_start)
	subu	r25, r1, r25

	ld	r2, r31, 8			/* info ptr */
	st	r0, r2, 16; st r0, r2, 20	/* raw_id0 = 0 (unprivileged) */
	st	r0, r2, 24; st r0, r2, 28	/* raw_id1 = 0 */
	st	r0, r2, 32; st r0, r2, 36	/* mode = OG_MODE_USER (0) */
	st	r0, r2, 40; st r0, r2, 44	/* mask_rev = 0 */
	st	r0, r2, 48
	or	r4, r0, 32; st r4, r2, 52	/* word_bits = 32 */
	st	r0, r2, 56
	or	r4, r0, 1;  st r4, r2, 60	/* endian_be = 1 */
	ldaddr	r4, str_arch_m88k_u
	st	r4, r2, 64
	ldaddr	r4, str_board_posix_u
	st	r4, r2, 72

	bcnd	ne0, r3, 4f
	/* 88110 detected */
	st	r0, r2, 0
	or	r4, r0, 0x87			/* BASE|FPU|88110|TRAPS */
	st	r4, r2, 4
	st	r0, r2, 8; st r0, r2, 12	/* quirks = 0 */
	ldaddr	r4, str_cpu_88110_u
	st	r4, r2, 68
	br	5f
4:
	/* 88100 detected */
	st	r0, r2, 0
	or	r4, r0, 0x83			/* BASE|FPU|TRAPS */
	st	r4, r2, 4
	st	r0, r2, 8
	or	r4, r0, 1; st r4, r2, 12	/* QUIRK_88100_DIV_NEG_TRAPS */
	ldaddr	r4, str_cpu_88100_u
	st	r4, r2, 68
5:
	ld	r1, r31, 0
	ld	r25, r31, 4
	addu	r31, r31, 96
	jmp	r1

.rodata
str_arch_m88k_u:  .asciz "m88k"
str_board_posix_u:.asciz "posix-user"
str_cpu_88100_u:  .asciz "mc88100"
str_cpu_88110_u:  .asciz "mc88110"

.bss
.align 4
m88k_posix_ops:
	.space 64
