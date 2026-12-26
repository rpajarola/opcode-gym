/*
 * MIPS O32 Linux user-mode static ELF runtime (MIT License).
 *
 * Works for BOTH big-endian (qemu-mips) and little-endian (qemu-mipsel).
 * Uses raw Linux MIPS O32 syscalls (SYS_exit = 4001, SYS_write = 4004).
 */

.equ SYS_exit,  4001
.equ SYS_write, 4004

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
	ldaddr	$sp, lnx_stack_top

	/* Request O32 FR=0 (32-bit FP register pairs) via prctl(PR_SET_FP_MODE=45, 0) */
	addiu	$a0, $zero, 45
	move	$a1, $zero
	addiu	$v0, $zero, 4192		/* SYS_prctl on Linux MIPS O32 */
	syscall

	ldaddr	$a0, lnx_ops_buf
	sw	$zero, 0 + HI_OFF($a0)
	sw	$zero, 0 + LO_OFF($a0)		/* flags = 0 */
	sw	$zero, 8 + HI_OFF($a0)
	ldaddr	$t0, lnx_scratch_buf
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
	sw	$zero, 36($a0)

	ldaddr	$a1, og_mips_suite
	bal	og_run_suite
	nop
	bal	rt_exit
	nop

rt_putc:
	addiu	$sp, $sp, -32
	sw	$ra, 16($sp)
	sw	$s7, 20($sp)
	move	$t8, ARG_U64_LO

	bal	2f
	nop
2:	lui	$s7, hi16(2b - _image_start)
	ori	$s7, $s7, lo16(2b - _image_start)
	subu	$s7, $ra, $s7

	ldaddr	$t0, lnx_outpos
	lw	$t1, 0($t0)
	nop
	ldaddr	$t2, lnx_outbuf
	addu	$t2, $t2, $t1
	sb	$t8, 0($t2)
	addiu	$t1, $t1, 1
	sw	$t1, 0($t0)

	addiu	$t3, $zero, 10
	beq	$t8, $t3, 3f
	nop
	sltiu	$t3, $t1, 512
	bne	$t3, $zero, 4f
	nop
3:
	bal	rt_flush
	nop
4:
	lw	$ra, 16($sp)
	lw	$s7, 20($sp)
	nop
	addiu	$sp, $sp, 32
	jr	$ra
	nop

rt_flush:
	addiu	$sp, $sp, -16
	sw	$ra, 0($sp)
	sw	$s7, 4($sp)
	bal	5f
	nop
5:	lui	$s7, hi16(5b - _image_start)
	ori	$s7, $s7, lo16(5b - _image_start)
	subu	$s7, $ra, $s7

	ldaddr	$t0, lnx_outpos
	lw	$a2, 0($t0)
	nop
	beq	$a2, $zero, 6f
	nop
	addiu	$a0, $zero, 1			/* stdout */
	ldaddr	$a1, lnx_outbuf
	addiu	$v0, $zero, SYS_write
	syscall
	ldaddr	$t0, lnx_outpos
	sw	$zero, 0($t0)
6:
	lw	$ra, 0($sp)
	lw	$s7, 4($sp)
	nop
	addiu	$sp, $sp, 16
	jr	$ra
	nop

rt_exit:
	move	$s0, ARG_U64_LO
	bal	rt_flush
	nop
	move	$a0, $s0
	addiu	$v0, $zero, SYS_exit
	syscall
7:	b	7b
	nop

rt_detect_cpu:
	addiu	$sp, $sp, -32
	sw	$ra, 16($sp)
	sw	$s7, 20($sp)
	bal	8f
	nop
8:	lui	$s7, hi16(8b - _image_start)
	ori	$s7, $s7, lo16(8b - _image_start)
	subu	$s7, $ra, $s7

	/* User-mode safe baseline: CAP_MIPS_BASE | CAP_MIPS_FPU | CAP_MIPS_II (0xb on MIPS32 QEMU/Linux) */
	sw	$zero, 0 + HI_OFF($a0)
	addiu	$t0, $zero, 0xb
	sw	$t0, 0 + LO_OFF($a0)
	sw	$zero, 8 + HI_OFF($a0)
	sw	$zero, 8 + LO_OFF($a0)
	sw	$zero, 16 + HI_OFF($a0)
	sw	$zero, 16 + LO_OFF($a0)
	sw	$zero, 24 + HI_OFF($a0)
	sw	$zero, 24 + LO_OFF($a0)
	sw	$zero, 32 + HI_OFF($a0)
	sw	$zero, 32 + LO_OFF($a0)		/* OG_MODE_USER */
	sw	$zero, 40 + HI_OFF($a0)
	sw	$zero, 40 + LO_OFF($a0)
	sw	$zero, 48 + HI_OFF($a0)
	addiu	$t0, $zero, 32
	sw	$t0, 48 + LO_OFF($a0)
	sw	$zero, 56 + HI_OFF($a0)
	addiu	$t0, $zero, BE_MODE
	sw	$t0, 56 + LO_OFF($a0)
	ldaddr	$t0, str_arch_mips_l
	sw	$t0, 64($a0)
	ldaddr	$t0, str_cpu_user_l
	sw	$t0, 68($a0)
	ldaddr	$t0, str_board_linux_l
	sw	$t0, 72($a0)

	lw	$ra, 16($sp)
	lw	$s7, 20($sp)
	nop
	addiu	$sp, $sp, 32
	jr	$ra
	nop

.rodata
str_arch_mips_l:  .asciz "mips"
str_cpu_user_l:   .asciz "mips-user"
str_board_linux_l:.asciz "linux-user"

.bss
.align 4
lnx_outpos:
	.space 8
lnx_ops_buf:
	.space 64
.align 4
lnx_outbuf:
	.space 1024
.align 4
lnx_scratch_buf:
	.space 4096
.align 4
	.space 65536
lnx_stack_top:
