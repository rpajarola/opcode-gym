/*
 * PowerPC 32-bit Linux user-mode static ELF runtime (MIT License).
 * Uses raw Linux PPC syscalls (SYS_exit = 1, SYS_write = 4) via `sc`.
 * Runs directly under qemu-ppc or Linux/PowerPC.
 */

.equ SYS_exit,  1
.equ SYS_write, 4

.text
.align 2
.globl _start
_start:
	bl	1f
1:
	mflr	r30
	ld32	r11, 1b - _image_start
	subfc	r30, r11, r30
	ldaddr	r1, lnx_stack_top

	ldaddr	r3, lnx_ops_buf
	li	r5, 0
	stw	r5, 0(r3)
	stw	r5, 4(r3)
	stw	r5, 8(r3)
	ldaddr	r5, lnx_scratch_buf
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
	li	r5, 0
	stw	r5, 36(r3)

	ldaddr	r4, og_ppc_suite
	bl	og_run_suite
	bl	rt_exit

rt_putc:
	mflr	r0
	stwu	r1, -32(r1)
	stw	r0, 16(r1)
	stw	r30, 20(r1)
	mr	r10, r4				/* ch */

	bl	2f
2:	mflr	r30
	ld32	r11, 2b - _image_start
	subfc	r30, r11, r30

	ldaddr	r5, lnx_outpos
	lwz	r6, 0(r5)
	ldaddr	r7, lnx_outbuf
	stbx	r10, r7, r6
	addi	r6, r6, 1
	stw	r6, 0(r5)

	cmpwi	r10, 10
	beq	3f
	cmplwi	r6, 512
	blt	4f
3:
	bl	rt_flush
4:
	lwz	r0, 16(r1)
	lwz	r30, 20(r1)
	mtlr	r0
	addi	r1, r1, 32
	blr

rt_flush:
	mflr	r0
	stwu	r1, -32(r1)
	stw	r0, 16(r1)
	stw	r30, 20(r1)
	bl	5f
5:	mflr	r30
	ld32	r11, 5b - _image_start
	subfc	r30, r11, r30

	ldaddr	r6, lnx_outpos
	lwz	r5, 0(r6)
	cmpwi	r5, 0
	beq	6f
	li	r3, 1				/* stdout */
	ldaddr	r4, lnx_outbuf
	li	r0, SYS_write
	sc
	ldaddr	r6, lnx_outpos
	li	r5, 0
	stw	r5, 0(r6)
6:
	lwz	r0, 16(r1)
	lwz	r30, 20(r1)
	mtlr	r0
	addi	r1, r1, 32
	blr

rt_exit:
	mr	r20, r4
	bl	rt_flush
	mr	r3, r20
	li	r0, SYS_exit
	sc
7:	b	7b

rt_detect_cpu:
	mflr	r0
	stwu	r1, -32(r1)
	stw	r0, 16(r1)
	stw	r30, 20(r1)
	bl	8f
8:	mflr	r30
	ld32	r11, 8b - _image_start
	subfc	r30, r11, r30

	li	r5, 0
	stw	r5, 0(r3)
	li	r6, 0x23			/* CAP_PPC_BASE | CAP_PPC_FPU | CAP_PPC_ISA */
	stw	r6, 4(r3)
	stw	r5, 8(r3); stw r5, 12(r3)
	stw	r5, 16(r3); stw r5, 20(r3)
	stw	r5, 24(r3); stw r5, 28(r3)
	stw	r5, 32(r3); stw r5, 36(r3)	/* OG_MODE_USER */
	stw	r5, 40(r3); stw r5, 44(r3)
	stw	r5, 48(r3)
	li	r6, 32; stw r6, 52(r3)
	stw	r5, 56(r3)
	li	r6, 1; stw r6, 60(r3)		/* big-endian */
	ldaddr	r6, str_arch_ppc_l;  stw r6, 64(r3)
	ldaddr	r6, str_cpu_ppc_l;   stw r6, 68(r3)
	ldaddr	r6, str_board_ppc_l; stw r6, 72(r3)

	lwz	r0, 16(r1)
	lwz	r30, 20(r1)
	mtlr	r0
	addi	r1, r1, 32
	blr

.rodata
str_arch_ppc_l:  .asciz "ppc"
str_cpu_ppc_l:   .asciz "ppc-user"
str_board_ppc_l: .asciz "linux-user"

.bss
.align 4
lnx_outpos:     .space 8
lnx_ops_buf:    .space 64
.align 4
lnx_outbuf:     .space 1024
.align 4
lnx_scratch_buf:.space 4096
.align 4
	.space 65536
lnx_stack_top:
