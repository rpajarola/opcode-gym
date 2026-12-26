/*
 * DECstation 3100 (KN01) and DECstation 5000/240 (REX) PROM runtime (MIT License).
 *
 * Linked in KSEG0 at 0x80030000 (standard DECstation ECOFF netboot load addr).
 * Auto-detects REX (a2 == 0x30464354, a3 = callv) vs KN01 PROM jump table
 * (0xbfc00068 putchar, 0xbfc00010 restart).
 */

.equ DEC_REX_MAGIC,     0x30464354
.equ KN01_PUTCHAR,      0xbfc00068
.equ KN01_RESTART,      0xbfc00010

.text
.align 2
.globl _start
_start:
	/* Save incoming PROM args ($a2 = magic, $a3 = callv) in $s0, $s1 */
	move	$s0, $a2
	move	$s1, $a3

	bal	1f
	nop
1:
	lui	$s7, hi16(1b - _image_start)
	ori	$s7, $s7, lo16(1b - _image_start)
	subu	$s7, $ra, $s7
	ldaddr	$sp, dec_stack_top

	/* Record REX callv pointer if magic matches, else 0 (KN01) */
	ldaddr	$t0, dec_rex_callv
	ld32	$t1, DEC_REX_MAGIC
	bne	$s0, $t1, 2f
	nop
	sw	$s1, 0($t0)
	b	3f
	nop
2:
	sw	$zero, 0($t0)
3:
	/* Enable CU1 (FPU) while keeping PROM's BEV/vectors intact */
	mfc0	$t0, $12
	nop
	ld32	$t1, 0x20000000
	or	$t0, $t0, $t1
	mtc0	$t0, $12
	nop
	nop

	/* Build struct og_rt_ops */
	ldaddr	$a0, dec_ops_buf
	sw	$zero, 0 + HI_OFF($a0)
	addiu	$t0, $zero, 4			/* OG_FLAG_PRIVILEGED */
	sw	$t0, 0 + LO_OFF($a0)
	sw	$zero, 8 + HI_OFF($a0)
	ldaddr	$t0, dec_scratch_buf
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
	sw	$zero, 36($a0)			/* trap_try = NULL (preserves PROM vectors) */

	ldaddr	$a1, og_mips_suite
	bal	og_run_suite
	nop
	bal	rt_exit
	nop

/* rt_putc: calls REX callv->_printf("%c", ch) or KN01 0xbfc00068(ch) */
rt_putc:
	addiu	$sp, $sp, -32
	sw	$ra, 16($sp)
	sw	$s7, 20($sp)
	sw	ARG_U64_LO, 24($sp)

	bal	4f
	nop
4:	lui	$s7, hi16(4b - _image_start)
	ori	$s7, $s7, lo16(4b - _image_start)
	subu	$s7, $ra, $s7

	ldaddr	$t0, dec_rex_callv
	lw	$t1, 0($t0)
	nop
	bne	$t1, $zero, .Lrex_putc
	nop
	/* KN01 putchar(ch) */
	lw	$a0, 24($sp)
	nop
	addiu	$t2, $zero, 10
	bne	$a0, $t2, 5f
	nop
	addiu	$a0, $zero, 13
	ld32	$t9, KN01_PUTCHAR
	jalr	$ra, $t9
	nop
	lw	$a0, 24($sp)
	nop
5:	ld32	$t9, KN01_PUTCHAR
	jalr	$ra, $t9
	nop
	b	.Lputc_done
	nop

.Lrex_putc:
	/* REX callv->_printf is at offset 0x30 in struct callback */
	lw	$t9, 0x30($t1)
	lw	$a1, 24($sp)
	nop
	ldaddr	$a0, str_fmt_char
	jalr	$ra, $t9
	nop

.Lputc_done:
	lw	$ra, 16($sp)
	lw	$s7, 20($sp)
	nop
	addiu	$sp, $sp, 32
	jr	$ra
	nop

rt_exit:
	bal	6f
	nop
6:	lui	$s7, hi16(6b - _image_start)
	ori	$s7, $s7, lo16(6b - _image_start)
	subu	$s7, $ra, $s7
	ldaddr	$t0, dec_rex_callv
	lw	$t1, 0($t0)
	nop
	bne	$t1, $zero, .Lrex_exit
	nop
	ld32	$t9, KN01_RESTART
	jalr	$ra, $t9
	nop
.Lrex_exit:
	/* REX callv->_rex('h') at offset 0x9c */
	lw	$t9, 0x9c($t1)
	addiu	$a0, $zero, 0x68		/* 'h' = halt to >> prompt */
	jalr	$ra, $t9
	nop
7:	b	7b
	nop

rt_detect_cpu:
	addiu	$sp, $sp, -32
	sw	$ra, 16($sp)
	sw	$a0, 20($sp)
	sw	$s7, 24($sp)
	bal	mips_detect_priv
	nop
	bal	8f
	nop
8:	lui	$s7, hi16(8b - _image_start)
	ori	$s7, $s7, lo16(8b - _image_start)
	subu	$s7, $ra, $s7
	lw	$a0, 20($sp)
	nop
	sw	$zero, 32 + HI_OFF($a0)
	addiu	$t0, $zero, 1			/* OG_MODE_STANDALONE */
	sw	$t0, 32 + LO_OFF($a0)
	ldaddr	$t0, str_board_dec
	sw	$t0, 72($a0)
	lw	$ra, 16($sp)
	lw	$s7, 24($sp)
	nop
	addiu	$sp, $sp, 32
	jr	$ra
	nop

.rodata
str_board_dec:  .asciz "decstation-prom"
str_fmt_char:   .asciz "%c"

.bss
.align 4
dec_rex_callv:
	.space 8
dec_ops_buf:
	.space 64
.align 4
dec_scratch_buf:
	.space 4096
.align 4
	.space 65536
dec_stack_top:
