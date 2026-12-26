/*
 * Alpha standalone runtime for gxemul "testalpha" machine (MIT License).
 * Linked in KSEG at 0xfffffc0000010000. Console device is at 0xfffffc0010000000.
 */

.text
.align 2
.globl _start
_start:
	br	$29, 1f
1:
	ldah	$29, hi(_image_start - 1b)($29)
	lda	$29, lo(_image_start - 1b)($29)
	ldaddr	$30, rt_stack_top

	/* Build struct og_rt_ops in rt_ops_buf */
	ldaddr	$16, rt_ops_buf
	stq	$31, 0($16)			/* flags = 0 (no PAL trap vectors) */
	ldaddr	$1, rt_scratch_buf
	stq	$1, 8($16)			/* scratch_ptr */
	ldiq	$1, 4096
	stq	$1, 16($16)			/* scratch_size */
	ldaddr	$1, rt_putc
	stq	$1, 24($16)			/* putc */
	ldaddr	$1, rt_exit
	stq	$1, 32($16)			/* exit */
	ldaddr	$1, rt_detect_cpu
	stq	$1, 40($16)			/* detect */
	stq	$31, 48($16)			/* trap_try = NULL (testalpha uses fake PAL) */

	ldaddr	$17, og_alpha_suite
	bsr	$26, og_run_suite
	mov	$0, $16
	bsr	$26, rt_exit

rt_cons_base:
	lda	$0, -1024($31)			/* 0xfffffffffffffc00 */
	sll	$0, 32, $0			/* 0xfffffc0000000000 */
	ldah	$0, 0x1000($0)			/* + 0x10000000 */
	ret	$31, ($26), 1

.globl rt_putc
rt_putc:
	mov	$26, $1
	bsr	$26, rt_cons_base
	mov	$1, $26
	stl	$16, 0($0)
	ret	$31, ($26), 1

.globl rt_exit
rt_exit:
	bsr	$26, rt_cons_base
	stl	$31, 0x10($0)			/* DEV_CONS_HALT */
2:	br	$31, 2b

rt_detect_cpu:
	lda	$30, -16($30)
	stq	$26, 0($30)
	stq	$16, 8($30)
	bsr	$26, alpha_detect_common
	ldq	$16, 8($30)
	lda	$1, 1($31)			/* OG_MODE_STANDALONE */
	stq	$1, 32($16)
	br	$29, 3f
3:	ldah	$29, hi(_image_start - 3b)($29)
	lda	$29, lo(_image_start - 3b)($29)
	ldaddr	$1, str_board_testalpha
	stq	$1, 80($16)			/* board_name (+64 + 2*8 = +80) */
	ldq	$26, 0($30)
	lda	$30, 16($30)
	ret	$31, ($26), 1

.rodata
str_board_testalpha:
	.asciz "gxemul-testalpha"

.bss
.align 4
rt_ops_buf:
	.space 64
.align 4
rt_scratch_buf:
	.space 4096
.align 4
	.space 65536
rt_stack_top:
