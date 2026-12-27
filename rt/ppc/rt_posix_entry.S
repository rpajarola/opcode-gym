/*
 * POWER / PowerPC 32-bit POSIX user-mode payload entry stub (MIT License).
 *
 * Uses ONLY POWER1/POWER2/PowerPC Common Mode instructions in the entry &
 * detection code, and probes CPU capabilities via SIGILL-protected helpers:
 *   - mfspr r3, mq       -> CAP_POWER (POWER1, POWER2, MPC601)
 *   - subf r3, r3, r3    -> CAP_PPC_ISA (PowerPC 601/603/604/750/7400/970)
 *   - fsqrt f0, f0       -> CAP_FSQRT (POWER2, PPC970; + CAP_POWER2 if !PPC_ISA)
 *   - fsel f0, f0, f0, f0 -> CAP_PPC_OPT_GFX (PowerPC 603/604/750/7400/970)
 *   - mftb r3            -> CAP_PPC_TB (PowerPC 603/604/750/7400/970)
 *
 * Auto-detects IBM RS/6000 POWER1/POWER2/PPC601 (AIX) and PowerMac/Linux/BSD!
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
	subfc	r30, r11, r30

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

probe_power_mq:
	mfspr	r3, mq
	blr

probe_ppc_isa:
	subf	r3, r3, r3
	blr

probe_fsqrt:
	fsub	f0, f0, f0
	fsqrt	f0, f0
	blr

probe_opt_gfx:
	fsub	f0, f0, f0
	fsel	f0, f0, f0, f0
	blr

probe_mftb:
	mftb	r3
	blr

/* Helper: call posix trap_try(r3=probe_fn) -> r3 = 1 if succeeded, 0 if trapped */
run_probe:
	mflr	r0
	stwu	r1, -96(r1)
	stw	r0, 80(r1)
	stw	r30, 84(r1)
	mr	r10, r3

	bl	1f
1:	mflr	r30
	ld32	r11, 1b - _image_start
	subfc	r30, r11, r30

	ldaddr	r6, ppc_posix_ops
	lwz	r12, 36(r6)
	mtctr	r12
	mr	r3, r10
	addi	r4, r1, 16
	addi	r5, r1, 16
	li	r7, 0
	stw	r7, 0(r5); stw r7, 4(r5)
	bctrl
	/* trap_try returns (r3=0, r4=0) on success, (r3=0, r4=1) on SIGILL */
	cmpwi	r4, 0
	li	r3, 1
	beq	2f
	li	r3, 0
2:
	lwz	r0, 80(r1)
	lwz	r30, 84(r1)
	mtlr	r0
	addi	r1, r1, 96
	blr

rt_detect_user:
	mflr	r0
	stwu	r1, -48(r1)
	stw	r0, 32(r1)
	stw	r30, 36(r1)
	stw	r20, 40(r1)
	stw	r3, 44(r1)

	bl	2f
2:	mflr	r30
	ld32	r11, 2b - _image_start
	subfc	r30, r11, r30

	/* Base caps = CAP_PPC_BASE (1) | CAP_PPC_FPU (2) | CAP_PPC_TRAPS (0x80) */
	li	r20, 0x83

	ldaddr	r3, probe_power_mq
	bl	run_probe
	cmpwi	r3, 0
	beq	10f
	ori	r20, r20, 0x0004		/* CAP_POWER */
10:
	ldaddr	r3, probe_ppc_isa
	bl	run_probe
	cmpwi	r3, 0
	beq	11f
	ori	r20, r20, 0x0020		/* CAP_PPC_ISA */
11:
	ldaddr	r3, probe_fsqrt
	bl	run_probe
	cmpwi	r3, 0
	beq	12f
	ori	r20, r20, 0x0200		/* CAP_FSQRT */
	/* POWER2 = CAP_POWER (0x04) && !CAP_PPC_ISA (0x20) && CAP_FSQRT */
	andi.	r4, r20, 0x0024
	cmplwi	r4, 0x0004
	bne	12f
	ori	r20, r20, 0x0100		/* CAP_POWER2 */
12:
	ldaddr	r3, probe_opt_gfx
	bl	run_probe
	cmpwi	r3, 0
	beq	13f
	ori	r20, r20, 0x0008		/* CAP_PPC_OPT_GFX */
13:
	ldaddr	r3, probe_mftb
	bl	run_probe
	cmpwi	r3, 0
	beq	14f
	ori	r20, r20, 0x0010		/* CAP_PPC_TB */
14:
	lwz	r3, 44(r1)
	li	r5, 0
	stw	r5, 0(r3); stw r20, 4(r3)	/* caps */
	stw	r5, 8(r3); stw r5, 12(r3)
	stw	r5, 16(r3); stw r5, 20(r3)
	stw	r5, 24(r3); stw r5, 28(r3)
	stw	r5, 32(r3); stw r5, 36(r3)	/* OG_MODE_USER */
	stw	r5, 40(r3); stw r5, 44(r3)
	stw	r5, 48(r3); li r6, 32; stw r6, 52(r3)
	stw	r5, 56(r3); li r6, 1;  stw r6, 60(r3)
	ldaddr	r6, str_arch_ppc_p;  stw r6, 64(r3)
	ldaddr	r6, str_board_ppc_p; stw r6, 72(r3)

	/* Choose CPU name from probed capabilities */
	andi.	r4, r20, 0x0100			/* CAP_POWER2? */
	beq	20f
	ldaddr	r6, str_cpu_power2_p
	b	29f
20:
	andi.	r4, r20, 0x0024			/* POWER + PPC_ISA? */
	cmplwi	r4, 0x0004
	bne	21f
	ldaddr	r6, str_cpu_power1_p
	b	29f
21:
	cmplwi	r4, 0x0024
	bne	22f
	ldaddr	r6, str_cpu_601_p
	b	29f
22:
	ldaddr	r6, str_cpu_ppc_p
29:
	stw	r6, 68(r3)

	lwz	r0, 32(r1)
	lwz	r30, 36(r1)
	lwz	r20, 40(r1)
	mtlr	r0
	addi	r1, r1, 48
	blr

.rodata
str_arch_ppc_p:   .asciz "ppc"
str_board_ppc_p:  .asciz "posix-user"
str_cpu_power1_p: .asciz "power1"
str_cpu_power2_p: .asciz "power2"
str_cpu_601_p:    .asciz "ppc601"
str_cpu_ppc_p:    .asciz "ppc-classic"

.bss
.align 4
ppc_posix_ops:
	.space 64
