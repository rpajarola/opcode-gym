/*
 * Alpha SRM standalone boot runtime for real hardware (DEC 3000/400, AXPVME)
 * and gxemul SRM-emulated machines (MIT License).
 *
 * Linked at SRM bootstrap virtual address 0x20000000.
 * Uses HWRPB at 0x10000000 -> CRB (+0xc0) -> crb_v_dispatch (+0x00) for
 * PROM_R_PUTS (0x02) console output, and PAL_halt (call_pal 0x00) to return
 * cleanly to the SRM >>> prompt.
 */

.equ HWRPB_ADDR,    0x10000000
.equ RPB_PCS_OFF,   0xa0
.equ RPB_CRB_OFF,   0xc0
.equ PROM_R_PUTS,   0x02
.equ PAL_halt,      0x00
.equ PAL_OSF1_wrent,0x34
.equ PAL_OSF1_wrfen,0x2b

.text
.align 2
.globl _start
_start:
	br	$29, 1f
1:
	ldah	$29, hi(_image_start - 1b)($29)
	lda	$29, lo(_image_start - 1b)($29)
	ldaddr	$30, srm_stack_top

	/* Enable FPU under OSF/1 PALcode (wrfen(1)) */
	lda	$16, 1($31)
	call_pal PAL_OSF1_wrfen

	/* Cache SRM CRB dispatch procedure descriptor */
	ldiq	$1, HWRPB_ADDR
	ldq	$2, RPB_CRB_OFF($1)
	addq	$1, $2, $2			/* $2 = CRB virtual address */
	ldq	$3, 0($2)			/* $3 = crb_v_dispatch (proc desc) */
	ldaddr	$4, srm_dispatch_pd
	stq	$3, 0($4)

	/* Build struct og_rt_ops */
	ldaddr	$16, srm_ops_buf
	stq	$31, 0($16)			/* flags = 0 (SRM runs under OSF/1 PAL) */
	ldaddr	$1, srm_scratch_buf
	stq	$1, 8($16)			/* scratch_ptr */
	ldiq	$1, 4096
	stq	$1, 16($16)			/* scratch_size */
	ldaddr	$1, rt_putc
	stq	$1, 24($16)			/* putc */
	ldaddr	$1, rt_exit
	stq	$1, 32($16)			/* exit */
	ldaddr	$1, rt_detect_cpu
	stq	$1, 40($16)			/* detect */
	stq	$31, 48($16)			/* trap_try = NULL (safe default on SRM) */

	ldaddr	$17, og_alpha_suite
	bsr	$26, og_run_suite
	mov	$0, $16
	bsr	$26, rt_exit

/* rt_putc(a0 = char): buffers line and writes via SRM PROM_R_PUTS */
rt_putc:
	lda	$30, -48($30)
	stq	$26, 0($30)
	stq	$29, 8($30)
	stq	$16, 16($30)
	stq	$9, 24($30)
	stq	$10, 32($30)

	br	$29, 2f
2:
	ldah	$29, hi(_image_start - 2b)($29)
	lda	$29, lo(_image_start - 2b)($29)

	/* Convert '\n' to "\r\n" for real serial SRM consoles */
	cmpeq	$16, 10, $1
	beq	$1, 3f
	lda	$16, 13($31)
	bsr	$26, srm_buf_char
	lda	$16, 10($31)
	bsr	$26, srm_buf_char
	bsr	$26, srm_flush
	br	$31, 4f
3:
	bsr	$26, srm_buf_char
4:
	ldq	$26, 0($30)
	ldq	$29, 8($30)
	ldq	$9, 24($30)
	ldq	$10, 32($30)
	lda	$30, 48($30)
	ret	$31, ($26), 1

/* Append one byte a0 to srm_outbuf (EV4-safe byte store); flush if >= 120 */
srm_buf_char:
	lda	$30, -16($30)
	stq	$26, 0($30)
	ldaddr	$1, srm_outpos
	ldq	$2, 0($1)
	ldaddr	$3, srm_outbuf
	addq	$3, $2, $3
	ldq_u	$4, 0($3)
	mskbl	$4, $3, $4
	insbl	$16, $3, $5
	bis	$4, $5, $4
	stq_u	$4, 0($3)
	addq	$2, 1, $2
	stq	$2, 0($1)
	cmpult	$2, 120, $4
	bne	$4, 5f
	bsr	$26, srm_flush
5:
	ldq	$26, 0($30)
	lda	$30, 16($30)
	ret	$31, ($26), 1

/* Flush srm_outbuf via SRM PROM_R_PUTS(a0=2, a1=0, a2=buf, a3=len) */
srm_flush:
	lda	$30, -32($30)
	stq	$26, 0($30)
	stq	$29, 8($30)

	br	$29, 6f
6:
	ldah	$29, hi(_image_start - 6b)($29)
	lda	$29, lo(_image_start - 6b)($29)

	ldaddr	$1, srm_outpos
	ldq	$19, 0($1)			/* a3 = len */
	beq	$19, 7f
	stq	$31, 0($1)			/* reset outpos before call */

	lda	$16, PROM_R_PUTS($31)		/* a0 = PROM_R_PUTS (2) */
	mov	$31, $17			/* a1 = channel 0 */
	ldaddr	$18, srm_outbuf			/* a2 = buf ptr */
	ldaddr	$1, srm_dispatch_pd
	ldq	$27, 0($1)			/* pv = dispatch proc desc */
	ldq	$1, 8($27)			/* code address = 8(pd) */
	jsr	$26, ($1), 0
7:
	ldq	$26, 0($30)
	ldq	$29, 8($30)
	lda	$30, 32($30)
	ret	$31, ($26), 1

rt_exit:
	bsr	$26, srm_flush
	call_pal PAL_halt
8:	br	$31, 8b

rt_detect_cpu:
	lda	$30, -16($30)
	stq	$26, 0($30)
	stq	$16, 8($30)
	bsr	$26, alpha_detect_common
	ldq	$16, 8($30)
	lda	$1, 1($31)			/* OG_MODE_STANDALONE */
	stq	$1, 32($16)
	br	$29, 9f
9:	ldah	$29, hi(_image_start - 9b)($29)
	lda	$29, lo(_image_start - 9b)($29)
	ldaddr	$1, str_board_srm
	stq	$1, 80($16)
	ldq	$26, 0($30)
	lda	$30, 16($30)
	ret	$31, ($26), 1

.rodata
str_board_srm:
	.asciz "alpha-srm"

.bss
.align 4
srm_dispatch_pd:
	.space 8
srm_outpos:
	.space 8
srm_ops_buf:
	.space 64
.align 4
srm_outbuf:
	.space 256
.align 4
srm_scratch_buf:
	.space 4096
.align 4
	.space 65536
srm_stack_top:
