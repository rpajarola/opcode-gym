/*
 * PowerPC bare-metal PReP (IBM 40P / 7020) runtime for QEMU/LEMU & hardware (MIT License).
 *
 * Linked at 0x00010000 (entered from reset vector trampoline at 0xfff00100).
 * Uses ISA 16550 UART COM1 at PReP PCI I/O base 0x800003f8.
 * Enables MSR.FP (0x2000), clears MSR.IP (0x40), and installs exception
 * handlers at 0x0300 (DSI), 0x0600 (Alignment), 0x0700 (Program),
 * 0x0800 (FP Unavailable), and 0x0c00 (System Call).
 */

.equ UART_COM1,       0x800003f8
.equ OG_TRAP_ARITH,   1
.equ OG_TRAP_ILLEGAL, 2
.equ OG_TRAP_UNALIGN, 3
.equ OG_TRAP_FEN,     4
.equ OG_TRAP_MEM,     5
.equ OG_TRAP_OTHER,   7

.text
.align 2
.globl _start
_start:
	bl	1f
1:
	mflr	r30
	ld32	r11, 1b - _image_start
	subf	r30, r11, r30
	ldaddr	r1, prep_stack_top

	/* Enable FPU (MSR.FP = 0x2000) & AltiVec (MSR.VEC = 0x02000000), clear MSR.IP (0x40 -> vectors at 0x0000) */
	mfmsr	r3
	ori	r3, r3, 0x2000
	oris	r3, r3, 0x0200
	ld32	r4, 0xffffffbf
	and	r3, r3, r4
	mtmsr	r3
	isync

	/* Install exception vector trampolines at 0x0300, 0x0600, 0x0700, 0x0800, 0x0c00, 0x0d00, 0x2000 */
	ldaddr	r3, prep_exc_dsi;   li r4, 0x0300; bl install_prep_vec
	ldaddr	r3, prep_exc_align; li r4, 0x0600; bl install_prep_vec
	ldaddr	r3, prep_exc_prog;  li r4, 0x0700; bl install_prep_vec
	ldaddr	r3, prep_exc_fpu;   li r4, 0x0800; bl install_prep_vec
	ldaddr	r3, prep_exc_sc;    li r4, 0x0c00; bl install_prep_vec
	ldaddr	r3, prep_exc_trace; li r4, 0x0d00; bl install_prep_vec
	ldaddr	r3, prep_exc_rmode; li r4, 0x2000; bl install_prep_vec

	/* Build struct og_rt_ops (40 bytes) */
	ldaddr	r3, prep_ops_buf
	li	r5, 0
	stw	r5, 0(r3)
	li	r5, 4				/* OG_FLAG_PRIVILEGED */
	stw	r5, 4(r3)
	li	r5, 0
	stw	r5, 8(r3)
	ldaddr	r5, prep_scratch_buf
	stw	r5, 12(r3)
	li	r5, 0
	stw	r5, 16(r3)
	li	r5, 4096
	stw	r5, 20(r3)
	ldaddr	r5, rt_putc
	stw	r5, 24(r3)
	ldaddr	r5, rt_exit
	stw	r5, 28(r3)
	ldaddr	r5, rt_detect_cpu
	stw	r5, 32(r3)
	ldaddr	r5, rt_trap_try
	stw	r5, 36(r3)

	ldaddr	r4, og_ppc_suite
	bl	og_run_suite
	bl	rt_exit

install_prep_vec:
	rlwinm	r5, r3, 16, 16, 31
	ld32	r6, 0x3d600000			/* lis r11, 0 */
	or	r6, r6, r5
	stw	r6, 0(r4)
	andi.	r5, r3, 0xffff
	ld32	r6, 0x616b0000			/* ori r11, r11, 0 */
	or	r6, r6, r5
	stw	r6, 4(r4)
	ld32	r6, 0x7d6903a6			/* mtctr r11 */
	stw	r6, 8(r4)
	ld32	r6, 0x4e800420			/* bctr */
	stw	r6, 12(r4)
	sync
	isync
	blr

rt_putc:
	ld32	r5, UART_COM1
9:	lbz	r6, 5(r5)
	andi.	r6, r6, 0x20
	beq	9b
	stb	r4, 0(r5)
	eieio
	blr

rt_exit:
2:	b	2b

rt_detect_cpu:
	mflr	r0
	stwu	r1, -32(r1)
	stw	r0, 16(r1)
	stw	r3, 20(r1)
	stw	r30, 24(r1)
	bl	ppc_detect_priv
	bl	3f
3:	mflr	r30
	ld32	r11, 3b - _image_start
	subf	r30, r11, r30
	lwz	r3, 20(r1)
	/* Add CAP_PPC_PRIV (0x40) | CAP_PPC_TRAPS (0x80) */
	lwz	r4, 4(r3)
	ori	r4, r4, 0xc0
	stw	r4, 4(r3)
	li	r4, 0
	stw	r4, 32(r3)
	li	r4, 1				/* OG_MODE_STANDALONE */
	stw	r4, 36(r3)
	ldaddr	r4, str_board_prep
	stw	r4, 72(r3)
	lwz	r0, 16(r1)
	lwz	r30, 24(r1)
	mtlr	r0
	addi	r1, r1, 32
	blr

rt_trap_try:
	mflr	r0
	stwu	r1, -96(r1)
	stw	r0, 88(r1)
	stw	r14, 16(r1); stw r15, 20(r1); stw r16, 24(r1); stw r17, 28(r1)
	stw	r18, 32(r1); stw r19, 36(r1); stw r20, 40(r1); stw r21, 44(r1)
	stw	r22, 48(r1); stw r23, 52(r1); stw r24, 56(r1); stw r25, 60(r1)
	stw	r26, 64(r1); stw r27, 68(r1); stw r28, 72(r1); stw r29, 76(r1)
	stw	r30, 80(r1); stw r31, 84(r1)

	bl	4f
4:	mflr	r30
	ld32	r11, 4b - _image_start
	subf	r30, r11, r30

	ldaddr	r6, prep_trap_ctrl
	li	r7, 1
	stw	r7, 0(r6)
	stw	r5, 4(r6)
	ldaddr	r7, prep_trap_recovered
	stw	r7, 8(r6)
	stw	r1, 12(r6)
	mtspr	sprg0, r6

	mtctr	r3
	mr	r3, r4
	bctrl

	mfspr	r6, sprg0
	li	r7, 0
	stw	r7, 0(r6)
	li	r3, 0
	li	r4, 0
	b	prep_try_done

prep_trap_recovered:
	mfspr	r6, sprg0
	lwz	r1, 12(r6)
	li	r3, 0
	li	r4, 1

prep_try_done:
	lwz	r14, 16(r1); lwz r15, 20(r1); lwz r16, 24(r1); lwz r17, 28(r1)
	lwz	r18, 32(r1); lwz r19, 36(r1); lwz r20, 40(r1); lwz r21, 44(r1)
	lwz	r22, 48(r1); lwz r23, 52(r1); lwz r24, 56(r1); lwz r25, 60(r1)
	lwz	r26, 64(r1); lwz r27, 68(r1); lwz r28, 72(r1); lwz r29, 76(r1)
	lwz	r30, 80(r1); lwz r31, 84(r1)
	lwz	r0, 88(r1)
	mtlr	r0
	addi	r1, r1, 96
	blr

prep_exc_dsi:   li r3, 0x0300; li r4, OG_TRAP_MEM;     b prep_exc_common
prep_exc_align: li r3, 0x0600; li r4, OG_TRAP_UNALIGN; b prep_exc_common
prep_exc_prog:  li r3, 0x0700; li r4, OG_TRAP_ILLEGAL; b prep_exc_common
prep_exc_fpu:   li r3, 0x0800; li r4, OG_TRAP_FEN;     b prep_exc_common
prep_exc_sc:    li r3, 0x0c00; li r4, OG_TRAP_OTHER;   b prep_exc_common
prep_exc_trace: li r3, 0x0d00; li r4, OG_TRAP_OTHER;   b prep_exc_common
prep_exc_rmode: li r3, 0x2000; li r4, OG_TRAP_OTHER;   b prep_exc_common

prep_exc_common:
	mfspr	r6, sprg0
	cmpwi	r6, 0
	beq	prep_exc_fatal
	lwz	r7, 0(r6)
	cmpwi	r7, 0
	beq	prep_exc_fatal
	li	r7, 0
	stw	r7, 0(r6)

	lwz	r5, 4(r6)
	li	r7, 0
	stw	r7, 0(r5)
	li	r8, 1
	stw	r8, 4(r5)
	stw	r7, 8(r5)
	stw	r4, 12(r5)
	stw	r7, 16(r5)
	stw	r3, 20(r5)
	mfspr	r8, srr0
	stw	r7, 24(r5)
	stw	r8, 28(r5)
	mfspr	r8, dar
	stw	r7, 32(r5)
	stw	r8, 36(r5)
	mfspr	r8, srr1
	stw	r7, 40(r5)
	stw	r8, 44(r5)

	lwz	r8, 8(r6)
	mtspr	srr0, r8
	li	r8, 0x2000
	mtspr	srr1, r8
	rfi

prep_exc_fatal:
5:	b	5b

.rodata
str_board_prep:
	.asciz "prep-40p"

.bss
.align 4
prep_trap_ctrl:
	.space 32
prep_ops_buf:
	.space 64
.align 4
prep_scratch_buf:
	.space 4096
.align 4
	.space 65536
prep_stack_top:
