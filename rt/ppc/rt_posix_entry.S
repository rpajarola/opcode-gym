/*
 * PowerPC 32-bit POSIX user-mode payload entry stub (MIT License).
 * Probes PPC601 (via SIGILL-protected `mfspr r3, mq`) in user mode so
 * AIX on IBM 7011-250 (PPC601) and PowerMac/Linux/BSD auto-detect cleanly!
 */

.text
.align 2
.globl _start
_start:
	mflr	r0
	stwu	r1, -32(r1)
	stw	r0, 16(r1)
	stw	r30, 20(r1)

	bl	1f
1:	mflr	r30
	ld32	r11, 1b - _image_start
	subf	r30, r11, r30

	ldaddr	r4, ppc_posix_ops
	lwz	r5, 0(r3);  stw r5, 0(r4)
	lwz	r5, 4(r3);  stw r5, 4(r4)
	lwz	r5, 8(r3);  stw r5, 8(r4)
	lwz	r5, 12(r3); stw r5, 12(r4)
	lwz	r5, 16(r3); stw r5, 16(r4)
	lwz	r5, 20(r3); stw r5, 20(r4)
	lwz	r5, 24(r3); stw r5, 24(r4)
	lwz	r5, 28(r3); stw r5, 28(r4)
	ldaddr	r5, rt_detect_user
	stw	r5, 32(r4)
	lwz	r5, 36(r3); stw r5, 36(r4)

	mr	r3, r4
	ldaddr	r4, og_ppc_suite
	bl	og_run_suite

	lwz	r0, 16(r1)
	lwz	r30, 20(r1)
	mtlr	r0
	addi	r1, r1, 32
	blr

probe_ppc601_mq:
	mfspr	r3, mq
	blr

rt_detect_user:
	mflr	r0
	stwu	r1, -96(r1)
	stw	r0, 80(r1)
	stw	r30, 84(r1)
	stw	r3, 88(r1)

	bl	2f
2:	mflr	r30
	ld32	r11, 2b - _image_start
	subf	r30, r11, r30

	/* Probe PPC601 via posix trap_try(probe_ppc601_mq, dummy, trap) */
	ldaddr	r6, ppc_posix_ops
	lwz	r12, 36(r6)
	mtctr	r12
	ldaddr	r3, probe_ppc601_mq
	addi	r4, r1, 16
	addi	r5, r1, 16
	li	r7, 0
	stw	r7, 0(r5); stw r7, 4(r5)
	bctrl
	mr	r20, r4				/* 0 if PPC601, 1 if SIGILL */

	bl	3f
3:	mflr	r30
	ld32	r11, 3b - _image_start
	subf	r30, r11, r30

	lwz	r3, 88(r1)
	li	r5, 0
	stw	r5, 8(r3); stw r5, 12(r3)
	stw	r5, 16(r3); stw r5, 20(r3)
	stw	r5, 24(r3); stw r5, 28(r3)
	stw	r5, 32(r3); stw r5, 36(r3)	/* OG_MODE_USER */
	stw	r5, 40(r3); stw r5, 44(r3)
	stw	r5, 48(r3); li r6, 32; stw r6, 52(r3)
	stw	r5, 56(r3); li r6, 1;  stw r6, 60(r3)
	ldaddr	r6, str_arch_ppc_p;  stw r6, 64(r3)
	ldaddr	r6, str_board_ppc_p; stw r6, 72(r3)

	cmpwi	r20, 0
	bne	4f
	stw	r5, 0(r3); li r6, 0x87; stw r6, 4(r3)	/* BASE|FPU|PPC601|TRAPS */
	ldaddr	r6, str_cpu_601_p; stw r6, 68(r3)
	b	5f
4:
	stw	r5, 0(r3); li r6, 0x83; stw r6, 4(r3)	/* BASE|FPU|TRAPS */
	ldaddr	r6, str_cpu_ppc_p; stw r6, 68(r3)
5:
	lwz	r0, 80(r1)
	lwz	r30, 84(r1)
	mtlr	r0
	addi	r1, r1, 96
	blr

.rodata
str_arch_ppc_p:  .asciz "ppc"
str_board_ppc_p: .asciz "posix-user"
str_cpu_601_p:   .asciz "ppc601"
str_cpu_ppc_p:   .asciz "ppc-classic"

.bss
.align 4
ppc_posix_ops:
	.space 64
