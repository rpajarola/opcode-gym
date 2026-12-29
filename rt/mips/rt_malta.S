/*
 * MIPS standalone runtime for QEMU/LEMU "malta" machine (MIT License).
 *
 * Linked in KSEG0 at 0x80100000 (ELF32 for 32-bit CPUs, ELF64 0xffffffff80100000
 * for 64-bit CPUs). Uses Malta 16550 UART COM1 at KSEG1 0xb80003f8.
 * Installs exception trampolines at 0x80000080 (R3000) and 0x80000180 (R4000+).
 */

.equ UART_COM1_KSEG1, 0xb80003f8
.equ OG_TRAP_ARITH,   1
.equ OG_TRAP_ILLEGAL, 2
.equ OG_TRAP_UNALIGN, 3
.equ OG_TRAP_MEM,     5
.equ OG_TRAP_OTHER,   7

.text
.align 2
.globl _start
_start:
	bal	1f
	nop
1:
	lui	$s7, hi16(1b - _image_start)
	ori	$s7, $s7, lo16(1b - _image_start)
	subu	$s7, $ra, $s7
	ldaddr	$sp, malta_stack_top

	/* Clear CP0 Status.FR (bit 26 -> O32 FP pairs) & BEV (bit 22), disable IE, enable CU1 (bit 29) */
	mfc0	$t0, $12
	nop
	ld32	$t1, 0xfbbffff0
	and	$t0, $t0, $t1
	ld32	$t1, 0x20000000
	or	$t0, $t0, $t1
	mtc0	$t0, $12
	nop
	nop

	/* Install exception vector trampoline at 0x80000080 (R3000) and 0x80000180 (R4000+) */
	ldaddr	$t0, malta_exc_handler
	ld32	$t1, 0x80000080
	bal	install_malta_vec
	nop
	ldaddr	$t0, malta_exc_handler
	ld32	$t1, 0x80000180
	bal	install_malta_vec
	nop

	/* Build struct og_rt_ops (40 bytes) */
	ldaddr	$a0, malta_ops_buf
	sw	$zero, 0 + HI_OFF($a0)
	addiu	$t0, $zero, 4			/* OG_FLAG_PRIVILEGED */
	sw	$t0, 0 + LO_OFF($a0)
	sw	$zero, 8 + HI_OFF($a0)
	ldaddr	$t0, malta_scratch_buf
	sw	$t0, 8 + LO_OFF($a0)
	sw	$zero, 16 + HI_OFF($a0)
	addiu	$t0, $zero, 4096
	sw	$t0, 16 + LO_OFF($a0)
	ldaddr	$t0, rt_putc
	sw	$t0, 24($a0)
	ldaddr	$t0, rt_exit
	sw	$t0, 28($a0)
	ldaddr	$t0, rt_detect_cpu
	sw	$t0, 32($a0)
	ldaddr	$t0, rt_trap_try
	sw	$t0, 36($a0)

	ldaddr	$a1, og_mips_suite
	bal	og_run_suite
	nop
	bal	rt_exit
	nop

install_malta_vec:
	srl	$t2, $t0, 16
	ld32	$t3, 0x3c1a0000			/* lui $k0, 0 */
	or	$t3, $t3, $t2
	sw	$t3, 0($t1)
	andi	$t2, $t0, 0xffff
	ld32	$t3, 0x375a0000			/* ori $k0, $k0, 0 */
	or	$t3, $t3, $t2
	sw	$t3, 4($t1)
	ld32	$t3, 0x03400008			/* jr $k0 */
	sw	$t3, 8($t1)
	sw	$zero, 12($t1)			/* nop */
	jr	$ra
	nop

rt_putc:
	ld32	$t0, UART_COM1_KSEG1
9:	lbu	$t1, 5($t0)
	andi	$t1, $t1, 0x20
	beq	$t1, $zero, 9b
	nop
	sb	ARG_U64_LO, 0($t0)
	jr	$ra
	nop

rt_exit:
2:	b	2b
	nop

rt_detect_cpu:
	addiu	$sp, $sp, -32
	sw	$ra, 16($sp)
	sw	$a0, 20($sp)
	sw	$s7, 24($sp)
	bal	mips_detect_priv
	nop
	bal	3f
	nop
3:	lui	$s7, hi16(3b - _image_start)
	ori	$s7, $s7, lo16(3b - _image_start)
	subu	$s7, $ra, $s7
	lw	$a0, 20($sp)
	nop
	lw	$t0, 0 + LO_OFF($a0)
	nop
	ori	$t0, $t0, 0x80			/* CAP_MIPS_TRAPS */
	sw	$t0, 0 + LO_OFF($a0)
	sw	$zero, 32 + HI_OFF($a0)
	addiu	$t0, $zero, 1			/* OG_MODE_STANDALONE */
	sw	$t0, 32 + LO_OFF($a0)
	ldaddr	$t0, str_board_malta
	sw	$t0, 72($a0)
	lw	$ra, 16($sp)
	lw	$s7, 24($sp)
	nop
	addiu	$sp, $sp, 32
	jr	$ra
	nop

rt_trap_try:
	addiu	$sp, $sp, -64
	sw	$ra, 16($sp)
	sw	$s0, 20($sp)
	sw	$s1, 24($sp)
	sw	$s2, 28($sp)
	sw	$s3, 32($sp)
	sw	$s4, 36($sp)
	sw	$s5, 40($sp)
	sw	$s6, 44($sp)
	sw	$s7, 48($sp)
	sw	$fp, 52($sp)

	bal	4f
	nop
4:	lui	$s7, hi16(4b - _image_start)
	ori	$s7, $s7, lo16(4b - _image_start)
	subu	$s7, $ra, $s7

	ldaddr	$k1, malta_trap_ctrl
	addiu	$t0, $zero, 1
	sw	$t0, 0($k1)
	sw	$a2, 4($k1)
	ldaddr	$t0, malta_trap_recovered
	sw	$t0, 8($k1)
	sw	$sp, 12($k1)

	move	$t9, $a0
	move	$a0, $a1
	jalr	$ra, $t9
	nop

	sw	$zero, 0($k1)
	move	$v0, $zero
	move	$v1, $zero
	b	malta_try_done
	nop

malta_trap_recovered:
	lw	$sp, 12($k1)
	nop
	move	RET_U64_HI, $zero
	addiu	RET_U64_LO, $zero, 1

malta_try_done:
	lw	$ra, 16($sp)
	lw	$s0, 20($sp)
	lw	$s1, 24($sp)
	lw	$s2, 28($sp)
	lw	$s3, 32($sp)
	lw	$s4, 36($sp)
	lw	$s5, 40($sp)
	lw	$s6, 44($sp)
	lw	$s7, 48($sp)
	lw	$fp, 52($sp)
	nop
	addiu	$sp, $sp, 64
	jr	$ra
	nop

malta_exc_handler:
	beq	$k1, $zero, malta_exc_fatal
	nop
	lw	$t0, 0($k1)
	nop
	beq	$t0, $zero, malta_exc_fatal
	nop
	sw	$zero, 0($k1)

	lw	$t4, 4($k1)
	nop
	sw	$zero, 0 + HI_OFF($t4)
	addiu	$t0, $zero, 1
	sw	$t0, 0 + LO_OFF($t4)

	mfc0	$t1, $13
	mfc0	$t2, $14
	mfc0	$t3, $8
	nop
	srl	$t0, $t1, 2
	andi	$t0, $t0, 0x1f
	move	$t5, $t0

	bgez	$t1, .Lno_bd
	nop
	ori	$t5, $t5, 0x100
	lw	$t6, 24 + LO_OFF($a0)
	nop
	bne	$t2, $t6, .Lno_bd
	nop
	ori	$t5, $t5, 0x200
.Lno_bd:
	addiu	$t6, $zero, 11
	bne	$t0, $t6, .Lno_cpu
	nop
	srl	$t6, $t1, 28
	andi	$t6, $t6, 3
	sll	$t6, $t6, 12
	or	$t5, $t5, $t6
	mfc0	$t6, $12
	nop
	lui	$t7, 0x2000
	or	$t6, $t6, $t7
	mtc0	$t6, $12
	nop
	nop
.Lno_cpu:

	sw	$zero, 16 + HI_OFF($t4)
	sw	$t5, 16 + LO_OFF($t4)
	sw	$zero, 24 + HI_OFF($t4)
	sw	$t2, 24 + LO_OFF($t4)
	sw	$zero, 32 + HI_OFF($t4)
	sw	$t3, 32 + LO_OFF($t4)
	sw	$zero, 40 + HI_OFF($t4)
	sw	$t1, 40 + LO_OFF($t4)

	addiu	$t2, $zero, OG_TRAP_OTHER
	addiu	$t3, $zero, 4
	beq	$t0, $t3, .Lk_unalign
	addiu	$t3, $zero, 5
	beq	$t0, $t3, .Lk_unalign
	addiu	$t3, $zero, 10
	beq	$t0, $t3, .Lk_illegal
	addiu	$t3, $zero, 12
	beq	$t0, $t3, .Lk_arith
	addiu	$t3, $zero, 15
	beq	$t0, $t3, .Lk_arith
	nop
	b	.Lk_store
	nop
.Lk_unalign:
	addiu	$t2, $zero, OG_TRAP_UNALIGN
	b	.Lk_store
	nop
.Lk_illegal:
	addiu	$t2, $zero, OG_TRAP_ILLEGAL
	b	.Lk_store
	nop
.Lk_arith:
	addiu	$t2, $zero, OG_TRAP_ARITH
.Lk_store:
	sw	$zero, 8 + HI_OFF($t4)
	sw	$t2, 8 + LO_OFF($t4)

	lw	$k0, 8($k1)
	mfc0	$t0, $15
	nop
	srl	$t0, $t0, 8
	andi	$t0, $t0, 0xff
	sltiu	$t1, $t0, 4
	bne	$t1, $zero, .Lret_r3k
	nop
	mtc0	$k0, $14
	nop
	nop
	eret
	nop
.Lret_r3k:
	jr	$k0
	rfe

malta_exc_fatal:
5:	b	5b
	nop

.rodata
str_board_malta:
	.asciz "mips-malta"

.bss
.align 4
malta_trap_ctrl:
	.space 32
malta_ops_buf:
	.space 64
.align 4
malta_scratch_buf:
	.space 4096
.align 4
	.space 65536
malta_stack_top:
