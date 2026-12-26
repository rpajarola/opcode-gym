/*
 * Alpha Linux user-mode static ELF runtime (MIT License).
 *
 * Uses raw Linux Alpha syscalls (SYS_write = 4, SYS_exit = 1) via call_pal 0x83
 * and EV4-safe byte stores into a small stdout buffer. Runs directly under
 * qemu-alpha or Linux/Alpha with zero libc dependency.
 */

.equ SYS_exit,  1
.equ SYS_write, 4

.text
.align 2
.globl _start
_start:
	br	$29, 1f
1:
	ldah	$29, hi(_image_start - 1b)($29)
	lda	$29, lo(_image_start - 1b)($29)
	ldaddr	$30, lnx_stack_top

	ldaddr	$16, lnx_ops_buf
	stq	$31, 0($16)			/* flags = 0 */
	ldaddr	$1, lnx_scratch_buf
	stq	$1, 8($16)			/* scratch_ptr */
	ldiq	$1, 4096
	stq	$1, 16($16)			/* scratch_size */
	ldaddr	$1, rt_putc
	stq	$1, 24($16)
	ldaddr	$1, rt_exit
	stq	$1, 32($16)
	ldaddr	$1, rt_detect_cpu
	stq	$1, 40($16)
	stq	$31, 48($16)			/* trap_try = NULL in raw-syscall mode */

	ldaddr	$17, og_alpha_suite
	bsr	$26, og_run_suite
	mov	$0, $16
	bsr	$26, rt_exit

rt_putc:
	lda	$30, -32($30)
	stq	$26, 0($30)
	stq	$29, 8($30)
	stq	$16, 16($30)

	br	$29, 2f
2:
	ldah	$29, hi(_image_start - 2b)($29)
	lda	$29, lo(_image_start - 2b)($29)

	ldaddr	$1, lnx_outpos
	ldq	$2, 0($1)
	ldaddr	$3, lnx_outbuf
	addq	$3, $2, $3
	ldq_u	$4, 0($3)
	mskbl	$4, $3, $4
	insbl	$16, $3, $5
	bis	$4, $5, $4
	stq_u	$4, 0($3)
	addq	$2, 1, $2
	stq	$2, 0($1)

	/* Flush on newline or when buffer reaches 512 bytes */
	cmpeq	$16, 10, $4
	bne	$4, 3f
	ldiq	$5, 512
	cmpult	$2, $5, $4
	bne	$4, 4f
3:
	bsr	$26, rt_flush
4:
	ldq	$26, 0($30)
	ldq	$29, 8($30)
	lda	$30, 32($30)
	ret	$31, ($26), 1

rt_flush:
	lda	$30, -16($30)
	stq	$29, 0($30)
	br	$29, 5f
5:
	ldah	$29, hi(_image_start - 5b)($29)
	lda	$29, lo(_image_start - 5b)($29)

	ldaddr	$1, lnx_outpos
	ldq	$18, 0($1)
	beq	$18, 6f
	ldaddr	$17, lnx_outbuf
	lda	$16, 1($31)			/* fd = stdout */
	lda	$0, SYS_write($31)
	call_pal 0x83
	ldaddr	$1, lnx_outpos
	stq	$31, 0($1)
6:
	ldq	$29, 0($30)
	lda	$30, 16($30)
	ret	$31, ($26), 1

rt_exit:
	mov	$16, $9
	bsr	$26, rt_flush
	mov	$9, $16
	lda	$0, SYS_exit($31)
	call_pal 0x83
7:	br	$31, 7b

rt_detect_cpu:
	lda	$30, -16($30)
	stq	$26, 0($30)
	stq	$16, 8($30)
	bsr	$26, alpha_detect_common
	ldq	$16, 8($30)
	stq	$31, 32($16)			/* OG_MODE_USER = 0 */
	br	$29, 8f
8:	ldah	$29, hi(_image_start - 8b)($29)
	lda	$29, lo(_image_start - 8b)($29)
	ldaddr	$1, str_board_linux
	stq	$1, 80($16)
	ldq	$26, 0($30)
	lda	$30, 16($30)
	ret	$31, ($26), 1

.rodata
str_board_linux:
	.asciz "linux-user"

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
