/*
 * Alpha POSIX user-mode payload entry stub (MIT License).
 *
 * Called from rt/posix/rt_posix.c as:
 *   uint64_t _start(const struct og_rt_ops *ops)
 * Plugs in our arch-specific detect callback and runs og_run_suite().
 */

.text
.align 2
.globl _start
_start:
	lda	$30, -32($30)
	stq	$26, 0($30)
	stq	$29, 8($30)
	stq	$16, 16($30)

	br	$29, 1f
1:
	ldah	$29, hi(_image_start - 1b)($29)
	lda	$29, lo(_image_start - 1b)($29)

	/* Copy ops struct to local mutable copy and install rt_detect_cpu */
	ldaddr	$1, posix_ops_copy
	ldq	$2, 0($16)
	stq	$2, 0($1)
	ldq	$2, 8($16)
	stq	$2, 8($1)
	ldq	$2, 16($16)
	stq	$2, 16($1)
	ldq	$2, 24($16)
	stq	$2, 24($1)
	ldq	$2, 32($16)
	stq	$2, 32($1)
	ldaddr	$2, rt_detect_cpu
	stq	$2, 40($1)			/* detect */
	ldq	$2, 48($16)
	stq	$2, 48($1)			/* trap_try (POSIX signal handler) */

	mov	$1, $16
	ldaddr	$17, og_alpha_suite
	bsr	$26, og_run_suite

	ldq	$26, 0($30)
	ldq	$29, 8($30)
	lda	$30, 32($30)
	ret	$31, ($26), 1

rt_detect_cpu:
	lda	$30, -16($30)
	stq	$26, 0($30)
	stq	$16, 8($30)
	bsr	$26, alpha_detect_common
	ldq	$16, 8($30)
	/* Add CAP_ALPHA_TRAPS (bit 7 = 0x80) because rt_posix provides signal trap_try */
	ldq	$1, 0($16)
	bis	$1, 0x80, $1
	stq	$1, 0($16)
	stq	$31, 32($16)			/* OG_MODE_USER = 0 */
	br	$29, 2f
2:	ldah	$29, hi(_image_start - 2b)($29)
	lda	$29, lo(_image_start - 2b)($29)
	ldaddr	$1, str_board_posix
	stq	$1, 80($16)
	ldq	$26, 0($30)
	lda	$30, 16($30)
	ret	$31, ($26), 1

.rodata
str_board_posix:
	.asciz "posix-user"

.bss
.align 4
posix_ops_copy:
	.space 64
