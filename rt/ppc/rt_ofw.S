/*
 * PowerPC OpenFirmware standalone runtime (PowerMac / CHRP / PReP) (MIT License).
 *
 * Linked at 0x00100000. OpenFirmware passes client interface entry in r5.
 * Calls finddevice("/chosen") -> getprop("stdout") -> write() -> exit().
 */

.text
.align 2
.globl _start
_start:
	mr	r20, r5				/* save OFW entry point */
	bl	1f
1:
	mflr	r30
	ld32	r11, 1b - _image_start
	subf	r30, r11, r30
	ldaddr	r1, ofw_stack_top

	/* Enable FPU (MSR.FP = 0x2000) and AltiVec (MSR.VEC = 0x02000000) */
	mfmsr	r3
	ori	r3, r3, 0x2000
	oris	r3, r3, 0x0200
	mtmsr	r3
	isync

	ldaddr	r3, ofw_entry
	stw	r20, 0(r3)

	/* OFW finddevice("/chosen") */
	ldaddr	r3, ofw_args
	ldaddr	r4, str_ofw_finddev; stw r4, 0(r3)
	li	r4, 1;               stw r4, 4(r3)
	li	r4, 1;               stw r4, 8(r3)
	ldaddr	r4, str_ofw_chosen;  stw r4, 12(r3)
	li	r4, 0;               stw r4, 16(r3)
	mtctr	r20
	bctrl
	ldaddr	r3, ofw_args
	lwz	r21, 16(r3)			/* chosen phandle */

	/* OFW getprop(chosen, "stdout", &ofw_stdout, 4) */
	ldaddr	r4, str_ofw_getprop; stw r4, 0(r3)
	li	r4, 4;               stw r4, 4(r3)
	li	r4, 1;               stw r4, 8(r3)
	stw	r21, 12(r3)
	ldaddr	r4, str_ofw_stdout;  stw r4, 16(r3)
	ldaddr	r4, ofw_stdout;      stw r4, 20(r3)
	li	r4, 4;               stw r4, 24(r3)
	mtctr	r20
	bctrl

	/* Build struct og_rt_ops */
	ldaddr	r3, ofw_ops_buf
	li	r5, 0
	stw	r5, 0(r3)
	stw	r5, 4(r3)			/* flags = 0 */
	stw	r5, 8(r3)
	ldaddr	r5, ofw_scratch_buf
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
	bl	2f
2:	mflr	r30
	ld32	r11, 2b - _image_start
	subf	r30, r11, r30

	ldaddr	r5, ofw_chbuf
	stb	r4, 0(r5)
	ldaddr	r3, ofw_args
	ldaddr	r6, str_ofw_write; stw r6, 0(r3)
	li	r6, 3;             stw r6, 4(r3)
	li	r6, 1;             stw r6, 8(r3)
	ldaddr	r6, ofw_stdout
	lwz	r6, 0(r6);         stw r6, 12(r3)
	stw	r5, 16(r3)
	li	r6, 1;             stw r6, 20(r3)
	ldaddr	r6, ofw_entry
	lwz	r6, 0(r6)
	mtctr	r6
	bctrl

	lwz	r0, 16(r1)
	lwz	r30, 20(r1)
	mtlr	r0
	addi	r1, r1, 32
	blr

rt_exit:
	bl	3f
3:	mflr	r30
	ld32	r11, 3b - _image_start
	subf	r30, r11, r30
	ldaddr	r3, ofw_args
	ldaddr	r4, str_ofw_exit; stw r4, 0(r3)
	li	r4, 0;            stw r4, 4(r3)
	li	r4, 0;            stw r4, 8(r3)
	ldaddr	r4, ofw_entry
	lwz	r4, 0(r4)
	mtctr	r4
	bctrl
4:	b	4b

rt_detect_cpu:
	mflr	r0
	stwu	r1, -32(r1)
	stw	r0, 16(r1)
	stw	r3, 20(r1)
	stw	r30, 24(r1)
	bl	ppc_detect_priv
	bl	5f
5:	mflr	r30
	ld32	r11, 5b - _image_start
	subf	r30, r11, r30
	lwz	r3, 20(r1)
	li	r4, 0; stw r4, 32(r3)
	li	r4, 1; stw r4, 36(r3)
	ldaddr	r4, str_board_ofw; stw r4, 72(r3)
	lwz	r0, 16(r1)
	lwz	r30, 24(r1)
	mtlr	r0
	addi	r1, r1, 32
	blr

.rodata
str_ofw_finddev: .asciz "finddevice"
str_ofw_chosen:  .asciz "/chosen"
str_ofw_getprop: .asciz "getprop"
str_ofw_stdout:  .asciz "stdout"
str_ofw_write:   .asciz "write"
str_ofw_exit:    .asciz "exit"
str_board_ofw:   .asciz "ppc-openfirmware"

.bss
.align 4
ofw_entry:      .space 8
ofw_stdout:     .space 8
ofw_chbuf:      .space 16
ofw_args:       .space 64
ofw_ops_buf:    .space 64
.align 4
ofw_scratch_buf:.space 4096
.align 4
	.space 65536
ofw_stack_top:
