/*
 * MIPS standalone runtime for gxemul "testmips" machine (MIT License).
 *
 * Linked in KSEG0 at 0x80010000. Console device (dev_cons) at KSEG1 0xb0000000.
 * Installs exception trampolines at BOTH 0x80000080 (R2000/R3000) and
 * 0x80000180 (R4000/R4400+) and clears CP0 Status.BEV + enables CU1 (FPU).
 */

.equ DEV_CONS_KSEG1,  0xb0000000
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
	ldaddr	$sp, mips_stack_top

	/* Clear CP0 Status.FR (bit 26 -> O32 32-bit FP pairs) & BEV (bit 22), disable IE, enable CU1 (bit 29) */
	mfc0	$t0, $12
	nop
	ld32	$t1, 0xfbbffff0
	and	$t0, $t0, $t1
	ld32	$t1, 0x20000000			/* CU1 = 1 (enable FPU) */
	or	$t0, $t0, $t1
	mtc0	$t0, $12
	nop
	nop

	/* Install exception vector trampoline at 0x80000080 (R3000) and 0x80000180 (R4000) */
	ldaddr	$t0, mips_exc_handler
	ld32	$t1, 0x80000080
	bal	install_exc_vec
	nop
	ldaddr	$t0, mips_exc_handler
	ld32	$t1, 0x80000180
	bal	install_exc_vec
	nop

	/* Build struct og_rt_ops (40 bytes) */
	ldaddr	$a0, mips_ops_buf
	sw	$zero, 0 + HI_OFF($a0)
	addiu	$t0, $zero, 4			/* OG_FLAG_PRIVILEGED */
	sw	$t0, 0 + LO_OFF($a0)
	sw	$zero, 8 + HI_OFF($a0)
	ldaddr	$t0, mips_scratch_buf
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

/* Write 4-instruction trampoline at $t1 jumping to handler $t0:
 *   lui $k0, hi16(handler); ori $k0, $k0, lo16(handler); jr $k0; nop */
install_exc_vec:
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
	ld32	$t0, DEV_CONS_KSEG1
	sb	ARG_U64_LO, 0($t0)
	jr	$ra
	nop

rt_exit:
	ld32	$t0, DEV_CONS_KSEG1
	sb	$zero, 0x10($t0)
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
	/* Add CAP_MIPS_TRAPS (0x80) */
	lw	$t0, 0 + LO_OFF($a0)
	nop
	ori	$t0, $t0, 0x80
	sw	$t0, 0 + LO_OFF($a0)
	/* mode = OG_MODE_STANDALONE (1) */
	sw	$zero, 32 + HI_OFF($a0)
	addiu	$t0, $zero, 1
	sw	$t0, 32 + LO_OFF($a0)
	ldaddr	$t0, str_board_testmips
	sw	$t0, 72($a0)
	lw	$ra, 16($sp)
	lw	$s7, 24($sp)
	nop
	addiu	$sp, $sp, 32
	jr	$ra
	nop

/* uint64_t rt_trap_try($a0=fn, $a1=ctx, $a2=trap_info) */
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

	/* Store trap control block address in $k1 ($27) for instant handler access */
	ldaddr	$k1, mips_trap_ctrl
	addiu	$t0, $zero, 1
	sw	$t0, 0($k1)			/* active = 1 */
	sw	$a2, 4($k1)			/* trap_info ptr */
	ldaddr	$t0, mips_trap_recovered
	sw	$t0, 8($k1)			/* recover_pc */
	sw	$sp, 12($k1)			/* saved_sp */

	/* Call fn(ctx) */
	move	$t9, $a0
	move	$a0, $a1
	jalr	$ra, $t9
	nop

	/* Normal return: clear active, return 0 */
	sw	$zero, 0($k1)
	move	$v0, $zero
	move	$v1, $zero
	b	mips_try_done
	nop

mips_trap_recovered:
	lw	$sp, 12($k1)
	nop
	move	RET_U64_HI, $zero
	addiu	RET_U64_LO, $zero, 1

mips_try_done:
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

/* Exception handler (uses $k0, $k1, $t0..$t4; recovers via saved frame in rt_trap_try) */
mips_exc_handler:
	beq	$k1, $zero, mips_exc_fatal
	nop
	lw	$t0, 0($k1)			/* active? */
	nop
	beq	$t0, $zero, mips_exc_fatal
	nop
	sw	$zero, 0($k1)			/* clear active */

	lw	$t4, 4($k1)			/* $t4 = struct og_trap_info * */
	nop
	/* occurred = 1 */
	sw	$zero, 0 + HI_OFF($t4)
	addiu	$t0, $zero, 1
	sw	$t0, 0 + LO_OFF($t4)

	/* Read CP0 Cause ($13), EPC ($14), BadVAddr ($8) */
	mfc0	$t1, $13
	mfc0	$t2, $14
	mfc0	$t3, $8
	nop
	srl	$t0, $t1, 2
	andi	$t0, $t0, 0x1f			/* ExcCode = Cause<6:2> */
	move	$t5, $t0			/* $t5 = encoded vector */

	/* If Cause.BD (bit 31) is set, record bit 8 (0x100) and check EPC == ctx->out0 (bit 9, 0x200) */
	bgez	$t1, .Lno_bd
	nop
	ori	$t5, $t5, 0x100
	lw	$t6, 24 + LO_OFF($a0)
	nop
	bne	$t2, $t6, .Lno_bd
	nop
	ori	$t5, $t5, 0x200
.Lno_bd:
	/* If ExcCode == 11 (CpU), record Cause.CE (bits 29:28) in bits 13:12 and re-enable Status.CU1 */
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

	/* vector = encoded ExcCode (+16) */
	sw	$zero, 16 + HI_OFF($t4)
	sw	$t5, 16 + LO_OFF($t4)
	/* pc = EPC (+24), addr = BadVAddr (+32), status = Cause (+40) */
	sw	$zero, 24 + HI_OFF($t4)
	sw	$t2, 24 + LO_OFF($t4)
	sw	$zero, 32 + HI_OFF($t4)
	sw	$t3, 32 + LO_OFF($t4)
	sw	$zero, 40 + HI_OFF($t4)
	sw	$t1, 40 + LO_OFF($t4)

	/* Map ExcCode -> OG_TRAP_* kind:
	 *   4 (AdEL), 5 (AdES) -> OG_TRAP_UNALIGN (3)
	 *   10 (RI)            -> OG_TRAP_ILLEGAL (2)
	 *   12 (Ov), 15 (FPE)  -> OG_TRAP_ARITH (1)
	 *   8 (Sys), 9 (Bp)    -> OG_TRAP_OTHER (7)
	 */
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

	/* Clear Status.EXL (bit 1) on R4000+ and restore KU/IE on R3000 via rfe */
	lw	$k0, 8($k1)			/* recover_pc */
	mfc0	$t0, $15			/* PRId */
	nop
	srl	$t0, $t0, 8
	andi	$t0, $t0, 0xff
	sltiu	$t1, $t0, 4			/* R2000/R3000 have Imp < 4 */
	bne	$t1, $zero, .Lret_r3k
	nop
	/* R4000+: mtc0 EPC, eret */
	mtc0	$k0, $14
	nop
	nop
	eret
	nop
.Lret_r3k:
	jr	$k0
	rfe

mips_exc_fatal:
	ld32	$t0, DEV_CONS_KSEG1
	sb	$zero, 0x10($t0)
5:	b	5b
	nop

.rodata
str_board_testmips:
	.asciz "gxemul-testmips"

.bss
.align 4
mips_trap_ctrl:
	.space 32
mips_ops_buf:
	.space 64
.align 4
mips_scratch_buf:
	.space 4096
.align 4
	.space 65536
mips_stack_top:
