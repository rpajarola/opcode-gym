/*
 * Alpha standalone PALcode runtime for gxemul "testalphapal" machine (MIT License).
 *
 * Linked at KSEG 0xfffffc0000000000 (= physical 0). Installs real 21064 PAL
 * exception vectors so rt_trap_try catches ARITH (0x0060), D_FAULT (0x01e0),
 * UNALIGN (0x11e0), OPCDEC (0x13e0), and FEN (0x17e0), populates struct
 * og_trap_info, and resumes cleanly in native KSEG kernel mode.
 */

/* 21064 IPRs */
.equ PT0,       0x80
.equ PT1,       0x81
.equ PT2,       0x82
.equ PT3,       0x83
.equ PT4,       0x84
.equ PT5,       0x85
.equ ICCSR,     0x22
.equ EXC_ADDR,  0x24
.equ ITBZAP,    0x26
.equ PS,        0x29
.equ EXC_SUM,   0x2a
.equ PAL_BASE,  0x2b
.equ MM_CSR,    0x44
.equ VA,        0x45
.equ DTBZAP,    0x46
.equ ABOX_CTL,  0x4e

/* pal_ctrl layout (physical):
 *   +0: active (1 if inside rt_trap_try)
 *   +8: trap_info physical ptr
 *  +16: recover_pc (KSEG)
 */
.equ PC_ACTIVE,   0
.equ PC_TRAP_PA,  8
.equ PC_RECOVER, 16

/* High-level OG_TRAP_* kinds */
.equ OG_TRAP_ARITH,   1
.equ OG_TRAP_ILLEGAL, 2
.equ OG_TRAP_UNALIGN, 3
.equ OG_TRAP_FEN,     4
.equ OG_TRAP_MEM,     5
.equ OG_TRAP_OTHER,   7

.text

/* Vector 0x0020: MCHK */
.org 0x0020
	hw_mtpr	$1, PT0
	hw_mtpr	$2, PT1
	lda	$1, 0x0020($31)
	lda	$2, OG_TRAP_OTHER($31)
	br	$31, pal_common

/* Vector 0x0060: ARITH */
.org 0x0060
	hw_mtpr	$1, PT0
	hw_mtpr	$2, PT1
	lda	$1, 0x0060($31)
	lda	$2, OG_TRAP_ARITH($31)
	br	$31, pal_common

/* Vector 0x01e0: D_FAULT */
.org 0x01e0
	hw_mtpr	$1, PT0
	hw_mtpr	$2, PT1
	lda	$1, 0x01e0($31)
	lda	$2, OG_TRAP_MEM($31)
	br	$31, pal_common

/* Vector 0x08e0: DTB_MISS native */
.org 0x08e0
	hw_mtpr	$1, PT0
	hw_mtpr	$2, PT1
	lda	$1, 0x08e0($31)
	lda	$2, OG_TRAP_MEM($31)
	br	$31, pal_common

/* Vector 0x11e0: UNALIGN */
.org 0x11e0
	hw_mtpr	$1, PT0
	hw_mtpr	$2, PT1
	lda	$1, 0x11e0($31)
	lda	$2, OG_TRAP_UNALIGN($31)
	br	$31, pal_common

/* Vector 0x13e0: OPCDEC */
.org 0x13e0
	hw_mtpr	$1, PT0
	hw_mtpr	$2, PT1
	lda	$1, 0x13e0($31)
	lda	$2, OG_TRAP_ILLEGAL($31)
	br	$31, pal_common

/* Vector 0x17e0: FEN */
.org 0x17e0
	hw_mtpr	$1, PT0
	hw_mtpr	$2, PT1
	lda	$1, 0x17e0($31)
	lda	$2, OG_TRAP_FEN($31)
	br	$31, pal_common

/* Vector 0x3180: CALL_PAL IMB (fn 0x86 -> 0x3000 + (6 << 6)) */
.org 0x3180
	hw_rei

/* Common PAL exception handler: r1 = vector, r2 = OG_TRAP_* kind */
.org 0x3800
pal_common:
	hw_mtpr	$3, PT2
	hw_mtpr	$4, PT3
	hw_mtpr	$5, PT4
	hw_mtpr	$6, PT5

	br	$3, 1f
1:
	lda	$3, (pal_ctrl - 1b)($3)		/* r3 = physical address of pal_ctrl */
	hw_ldq_p $4, PC_ACTIVE($3)
	beq	$4, pal_unexpected

	/* Clear active so nested traps don't loop */
	hw_stq_p $31, PC_ACTIVE($3)
	hw_ldq_p $4, PC_TRAP_PA($3)		/* r4 = physical ptr to og_trap_info */

	lda	$5, 1($31)
	hw_stq_p $5, 0($4)			/* occurred = 1 */
	hw_stq_p $2, 8($4)			/* kind */
	hw_stq_p $1, 16($4)			/* vector */
	hw_mfpr	$5, EXC_ADDR
	hw_stq_p $5, 24($4)			/* pc = EXC_ADDR */

	/* Collect status / VA depending on vector */
	hw_stq_p $31, 32($4)			/* addr = 0 */
	hw_stq_p $31, 40($4)			/* status = 0 */
	lda	$5, -0x0060($1)
	beq	$5, pal_do_arith
	lda	$5, -0x11e0($1)
	beq	$5, pal_do_dstream
	lda	$5, -0x01e0($1)
	beq	$5, pal_do_dstream
	lda	$5, -0x08e0($1)
	beq	$5, pal_do_dstream
	br	$31, pal_recover

pal_do_arith:
	hw_mfpr	$5, EXC_SUM
	srl	$5, 2, $5
	and	$5, 0x7f, $5
	sll	$5, 2, $5
	hw_stq_p $5, 40($4)			/* status = EXC_SUM<8:2> */
	hw_mtpr	$31, EXC_SUM			/* clear EXC_SUM */
	br	$31, pal_recover

pal_do_dstream:
	hw_mfpr	$5, MM_CSR
	hw_mfpr	$6, VA				/* unlocks VA + MM_CSR */
	hw_stq_p $6, 32($4)			/* addr = VA */
	hw_stq_p $5, 40($4)			/* status = MM_CSR */
	br	$31, pal_recover

pal_recover:
	hw_ldq_p $5, PC_RECOVER($3)
	hw_mtpr	$5, EXC_ADDR
	hw_mfpr	$1, PT0
	hw_mfpr	$2, PT1
	hw_mfpr	$3, PT2
	hw_mfpr	$4, PT3
	hw_mfpr	$5, PT4
	hw_mfpr	$6, PT5
	hw_rei

pal_unexpected:
	/* Unexpected trap outside rt_trap_try: halt immediately */
	lda	$1, 0x1000($31)
	sll	$1, 16, $1			/* 0x10000000 physical DEV_CONS */
	hw_stq_p $31, 0x10($1)
2:	br	$31, 2b

/* Reset entry point at 0x4000 (PALmode, physical) */
.org 0x4000
.globl _start
_start:
	hw_mtpr	$31, DTBZAP
	hw_mtpr	$31, ITBZAP
	hw_mtpr	$31, EXC_SUM
	hw_mtpr	$31, PAL_BASE
	hw_mtpr	$31, PS

	/* Enable FPE + MAP in ICCSR (bits 42:41) */
	lda	$1, 3($31)
	sll	$1, 41, $1
	hw_mtpr	$1, ICCSR

	/* Enable KSEG superpage (ABOX_CTL<SPE_2> = 0x20) */
	lda	$1, 0x20($31)
	hw_mtpr	$1, ABOX_CTL

	/* Jump into KSEG native kernel mode at pal_native_main */
	br	$10, 1f
1:
	lda	$1, (pal_native_main - 1b)($10)
	lda	$2, -1024($31)
	sll	$2, 32, $2			/* 0xfffffc0000000000 */
	bis	$1, $2, $1
	hw_mtpr	$1, EXC_ADDR
	hw_mfpr	$31, 0
	hw_rei

.align 3
pal_ctrl:
	.quad 0, 0, 0

.align 4
pal_native_main:
	br	$29, 1f
1:
	ldah	$29, hi(_image_start - 1b)($29)
	lda	$29, lo(_image_start - 1b)($29)
	ldaddr	$30, pal_stack_top

	/* Build struct og_rt_ops */
	ldaddr	$16, pal_ops_buf
	lda	$1, 4($31)			/* OG_FLAG_PRIVILEGED */
	stq	$1, 0($16)
	ldaddr	$1, pal_scratch_buf
	stq	$1, 8($16)
	ldiq	$1, 4096
	stq	$1, 16($16)
	ldaddr	$1, rt_putc
	stq	$1, 24($16)
	ldaddr	$1, rt_exit
	stq	$1, 32($16)
	ldaddr	$1, rt_detect_cpu
	stq	$1, 40($16)
	ldaddr	$1, rt_trap_try
	stq	$1, 48($16)

	ldaddr	$17, og_alpha_suite
	bsr	$26, og_run_suite
	mov	$0, $16
	bsr	$26, rt_exit

/* uint64_t rt_trap_try(a0=fn, a1=ctx, a2=trap_info) */
rt_trap_try:
	lda	$30, -80($30)
	stq	$26, 0($30)
	stq	$29, 8($30)
	stq	$9, 16($30)
	stq	$10, 24($30)
	stq	$11, 32($30)
	stq	$12, 40($30)
	stq	$13, 48($30)
	stq	$14, 56($30)
	stq	$15, 64($30)

	br	$29, 1f
1:
	ldah	$29, hi(_image_start - 1b)($29)
	lda	$29, lo(_image_start - 1b)($29)

	/* Save sp in pal_saved_sp so trap recovery restores stack cleanly */
	ldaddr	$1, pal_saved_sp
	stq	$30, 0($1)

	/* Populate pal_ctrl (strip KSEG top bits for physical trap pointer) */
	ldaddr	$1, pal_ctrl
	lda	$2, -1024($31)
	sll	$2, 32, $2			/* 0xfffffc0000000000 */
	bic	$18, $2, $3			/* physical address of trap_info */
	stq	$3, PC_TRAP_PA($1)
	ldaddr	$3, pal_trap_recovered
	stq	$3, PC_RECOVER($1)
	lda	$3, 1($31)
	stq	$3, PC_ACTIVE($1)
	mb

	/* Call fn(ctx): a0 = ctx, pv = fn */
	mov	$16, $27
	mov	$17, $16
	jsr	$26, ($27), 0
	trapb					/* force any pending ARITH trap now */

	/* No trap occurred */
	br	$29, 2f
2:
	ldah	$29, hi(_image_start - 2b)($29)
	lda	$29, lo(_image_start - 2b)($29)
	ldaddr	$1, pal_ctrl
	stq	$31, PC_ACTIVE($1)
	mov	$31, $0				/* return 0 */
	br	$31, pal_try_done

pal_trap_recovered:
	br	$29, 3f
3:
	ldah	$29, hi(_image_start - 3b)($29)
	lda	$29, lo(_image_start - 3b)($29)
	ldaddr	$1, pal_saved_sp
	ldq	$30, 0($1)
	lda	$0, 1($31)			/* return 1 */

pal_try_done:
	ldq	$26, 0($30)
	ldq	$29, 8($30)
	ldq	$9, 16($30)
	ldq	$10, 24($30)
	ldq	$11, 32($30)
	ldq	$12, 40($30)
	ldq	$13, 48($30)
	ldq	$14, 56($30)
	ldq	$15, 64($30)
	lda	$30, 80($30)
	ret	$31, ($26), 1

rt_cons_base:
	lda	$0, -1024($31)
	sll	$0, 32, $0
	ldah	$0, 0x1000($0)
	ret	$31, ($26), 1

rt_putc:
	mov	$26, $1
	bsr	$26, rt_cons_base
	mov	$1, $26
	stl	$16, 0($0)
	ret	$31, ($26), 1

rt_exit:
	bsr	$26, rt_cons_base
	stl	$31, 0x10($0)
4:	br	$31, 4b

rt_detect_cpu:
	lda	$30, -16($30)
	stq	$26, 0($30)
	stq	$16, 8($30)
	bsr	$26, alpha_detect_common
	ldq	$16, 8($30)
	/* Add CAP_ALPHA_TRAPS (bit 7 = 0x80) */
	ldq	$1, 0($16)
	bis	$1, 0x80, $1
	stq	$1, 0($16)
	lda	$1, 1($31)			/* OG_MODE_STANDALONE */
	stq	$1, 32($16)
	br	$29, 5f
5:	ldah	$29, hi(_image_start - 5b)($29)
	lda	$29, lo(_image_start - 5b)($29)
	ldaddr	$1, str_board_pal
	stq	$1, 80($16)
	ldq	$26, 0($30)
	lda	$30, 16($30)
	ret	$31, ($26), 1

.rodata
str_board_pal:
	.asciz "gxemul-testalphapal"

.bss
.align 4
pal_saved_sp:
	.space 16
.align 4
pal_ops_buf:
	.space 64
.align 4
pal_scratch_buf:
	.space 4096
.align 4
	.space 65536
pal_stack_top:
