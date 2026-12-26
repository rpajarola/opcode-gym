/*
 * MIPS O32 POSIX user-mode payload entry stub (MIT License).
 * Works for both big-endian (IRIX / NetBSD sgimips) and little-endian
 * (Ultrix / NetBSD pmax / Linux mipsel).
 */

.text
.align 2
.globl _start
_start:
	addiu	$sp, $sp, -32
	sw	$ra, 16($sp)
	sw	$s7, 20($sp)
	sw	$a0, 24($sp)

	bal	1f
	nop
1:	lui	$s7, hi16(1b - _image_start)
	ori	$s7, $s7, lo16(1b - _image_start)
	subu	$s7, $ra, $s7

	/* Copy 40-byte og_rt_ops and install rt_detect_user */
	ldaddr	$t0, mips_posix_ops
	lw	$t1, 0($a0);  nop; sw $t1, 0($t0)
	lw	$t1, 4($a0);  nop; sw $t1, 4($t0)
	lw	$t1, 8($a0);  nop; sw $t1, 8($t0)
	lw	$t1, 12($a0); nop; sw $t1, 12($t0)
	lw	$t1, 16($a0); nop; sw $t1, 16($t0)
	lw	$t1, 20($a0); nop; sw $t1, 20($t0)
	lw	$t1, 24($a0); nop; sw $t1, 24($t0)
	lw	$t1, 28($a0); nop; sw $t1, 28($t0)
	ldaddr	$t1, rt_detect_user
	sw	$t1, 32($t0)
	lw	$t1, 36($a0); nop; sw $t1, 36($t0)

	move	$a0, $t0
	ldaddr	$a1, og_mips_suite
	bal	og_run_suite
	nop

	lw	$ra, 16($sp)
	lw	$s7, 20($sp)
	nop
	addiu	$sp, $sp, 32
	jr	$ra
	nop

probe_mips3:
	daddu	$t0, $zero, $zero
	jr	$ra
	nop

rt_detect_user:
	addiu	$sp, $sp, -96
	sw	$ra, 80($sp)
	sw	$s7, 84($sp)
	sw	$a0, 88($sp)

	bal	2f
	nop
2:	lui	$s7, hi16(2b - _image_start)
	ori	$s7, $s7, lo16(2b - _image_start)
	subu	$s7, $ra, $s7

	/* Probe MIPS III via posix trap_try(probe_mips3, dummy, trap) */
	ldaddr	$t0, mips_posix_ops
	lw	$t9, 36($t0)
	nop
	ldaddr	$a0, probe_mips3
	addiu	$a1, $sp, 16
	addiu	$a2, $sp, 16
	sw	$zero, 0($a2)
	sw	$zero, 4($a2)
	jalr	$ra, $t9
	nop
	move	$t8, RET_U64_LO			/* 0 if MIPS III, 1 if SIGILL */

	bal	3f
	nop
3:	lui	$s7, hi16(3b - _image_start)
	ori	$s7, $s7, lo16(3b - _image_start)
	subu	$s7, $ra, $s7

	lw	$a0, 88($sp)
	nop
	sw	$zero, 8 + HI_OFF($a0);  sw $zero, 8 + LO_OFF($a0)
	sw	$zero, 16 + HI_OFF($a0); sw $zero, 16 + LO_OFF($a0)
	sw	$zero, 24 + HI_OFF($a0); sw $zero, 24 + LO_OFF($a0)
	sw	$zero, 32 + HI_OFF($a0); sw $zero, 32 + LO_OFF($a0)
	sw	$zero, 40 + HI_OFF($a0); sw $zero, 40 + LO_OFF($a0)
	sw	$zero, 48 + HI_OFF($a0)
	addiu	$t0, $zero, 32;          sw $t0, 48 + LO_OFF($a0)
	sw	$zero, 56 + HI_OFF($a0)
	addiu	$t0, $zero, BE_MODE;     sw $t0, 56 + LO_OFF($a0)
	ldaddr	$t0, str_arch_mips_p;    sw $t0, 64($a0)
	ldaddr	$t0, str_board_posix_p;  sw $t0, 72($a0)

	bne	$t8, $zero, 4f
	nop
	sw	$zero, 0 + HI_OFF($a0)
	addiu	$t0, $zero, 0x87		/* BASE|FPU|MIPS3|TRAPS */
	sw	$t0, 0 + LO_OFF($a0)
	ldaddr	$t0, str_cpu_mips3_p;    sw $t0, 68($a0)
	b	5f
	nop
4:
	sw	$zero, 0 + HI_OFF($a0)
	addiu	$t0, $zero, 0x83		/* BASE|FPU|TRAPS */
	sw	$t0, 0 + LO_OFF($a0)
	ldaddr	$t0, str_cpu_mips1_p;    sw $t0, 68($a0)
5:
	lw	$ra, 80($sp)
	lw	$s7, 84($sp)
	nop
	addiu	$sp, $sp, 96
	jr	$ra
	nop

.rodata
str_arch_mips_p:   .asciz "mips"
str_board_posix_p: .asciz "posix-user"
str_cpu_mips1_p:   .asciz "mips1-r2k-r3k"
str_cpu_mips3_p:   .asciz "mips3-r4k+"

.bss
.align 4
mips_posix_ops:
	.space 64
