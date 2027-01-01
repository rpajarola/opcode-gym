/*
 * Motorola MVME187 / MVME188 / MVME197 BUG standalone runtime (MIT License).
 *
 * Linked at 0x00020000 (standard MVME BUG download RAM above BUG workspace).
 * Uses Motorola 187-Bug/188-Bug/197-Bug trap vector 496 (.OUTCHR = 0x20,
 * .RETURN = 0x63) for console I/O and clean return to the BUG prompt.
 *
 * Swaps VBR to our trap table ONLY inside rt_trap_try and immediately
 * restores BUG's VBR on return/recovery so all BUG services stay intact.
 */

.equ MVME_VEC,        496
.equ MVME_OUTCHR,     0x20
.equ MVME_EXIT,       0x63
.equ OG_TRAP_ARITH,   1
.equ OG_TRAP_ILLEGAL, 2
.equ OG_TRAP_UNALIGN, 3
.equ OG_TRAP_MEM,     5
.equ OG_TRAP_PRIV,    6
.equ OG_TRAP_OTHER,   7

.text
.align 2
.globl _start
_start:
	bsr	1f
1:
	or.u	r25, r0, hi16(1b - _image_start)
	or	r25, r25, lo16(1b - _image_start)
	subu	r25, r1, r25

	ldaddr	r31, mvme_stack_top

	/* Save BUG's original VBR */
	ldcr	r2, vbr
	ldaddr	r3, mvme_bug_vbr
	st	r2, r3, 0

	/* Enable SFU1 (FPU) & SFU2 (88110), clear SFRZ, disable interrupts */
	ldcr	r2, psr
	clr	r2, r2, 1<0>
	clr	r2, r2, 1<3>
	clr	r2, r2, 1<4>
	set	r2, r2, 1<1>
	set	r2, r2, 1<31>
	stcr	r2, psr
	tb1	0, r0, 0

	/* Build struct og_rt_ops */
	ldaddr	r2, mvme_ops_buf
	st	r0, r2, 0
	or	r3, r0, 4			/* OG_FLAG_PRIVILEGED */
	st	r3, r2, 4
	st	r0, r2, 8
	ldaddr	r3, mvme_scratch_buf
	st	r3, r2, 12
	st	r0, r2, 16
	or	r3, r0, 4096
	st	r3, r2, 20
	ldaddr	r3, rt_putc
	st	r3, r2, 24
	ldaddr	r3, rt_exit
	st	r3, r2, 28
	ldaddr	r3, rt_detect_cpu
	st	r3, r2, 32
	ldaddr	r3, rt_trap_try
	st	r3, r2, 36

	ldaddr	r3, og_m88k_suite
	bsr	og_run_suite
	bsr	rt_exit

/* rt_putc(r2:r3 = ch): BUG .OUTCHR (r9 = 0x20, r2 = ch, tb0 0,r0,496) */
rt_putc:
	subu	r31, r31, 16
	st	r1, r31, 0
	st	r9, r31, 4
	st	r3, r31, 8
	/* Send CR before LF on real serial terminals */
	cmp	r4, r3, 10
	bb0	eq, r4, 2f
	or	r2, r0, 13
	or	r9, r0, MVME_OUTCHR
	tb0	0, r0, MVME_VEC
	ld	r3, r31, 8
2:
	mov	r2, r3
	or	r9, r0, MVME_OUTCHR
	tb0	0, r0, MVME_VEC
	ld	r1, r31, 0
	ld	r9, r31, 4
	addu	r31, r31, 16
	jmp	r1

/* rt_exit(): restore BUG VBR and return to BUG prompt (.RETURN = 0x63) */
rt_exit:
	bsr	3f
3:	or.u	r25, r0, hi16(3b - _image_start)
	or	r25, r25, lo16(3b - _image_start)
	subu	r25, r1, r25
	ldaddr	r2, mvme_bug_vbr
	ld	r2, r2, 0
	stcr	r2, vbr
	or	r9, r0, MVME_EXIT
	tb0	0, r0, MVME_VEC
4:	br	4b

rt_detect_cpu:
	subu	r31, r31, 16
	st	r1, r31, 0
	st	r2, r31, 4
	st	r25, r31, 8
	bsr	m88k_detect_priv
	bsr	5f
5:	or.u	r25, r0, hi16(5b - _image_start)
	or	r25, r25, lo16(5b - _image_start)
	subu	r25, r1, r25
	ld	r2, r31, 4
	ld	r3, r2, 4
	or	r3, r3, 0x80			/* CAP_M88K_TRAPS */
	st	r3, r2, 4
	st	r0, r2, 32
	or	r3, r0, 1			/* OG_MODE_STANDALONE */
	st	r3, r2, 36
	ldaddr	r3, str_board_mvme
	st	r3, r2, 72
	ld	r1, r31, 0
	ld	r25, r31, 8
	addu	r31, r31, 16
	jmp	r1

/* rt_trap_try(r2=fn, r3=ctx, r4=trap_info) */
rt_trap_try:
	subu	r31, r31, 64
	st	r1, r31, 0
	st	r25, r31, 4
	st	r14, r31, 8
	st	r15, r31, 12
	st	r16, r31, 16
	st	r17, r31, 20
	st	r18, r31, 24
	st	r19, r31, 28
	st	r20, r31, 32
	st	r21, r31, 36
	st	r22, r31, 40
	st	r23, r31, 44
	st	r24, r31, 48
	st	r30, r31, 52

	bsr	6f
6:	or.u	r25, r0, hi16(6b - _image_start)
	or	r25, r25, lo16(6b - _image_start)
	subu	r25, r1, r25

	ldaddr	r5, mvme_trap_ctrl
	or	r6, r0, 1
	st	r6, r5, 0
	st	r4, r5, 4
	ldaddr	r6, mvme_trap_recovered
	st	r6, r5, 8
	st	r31, r5, 12
	stcr	r5, sr0

	/* Switch to our VBR for the protected thunk */
	ldaddr	r6, mvme_vbr
	stcr	r6, vbr

	mov	r12, r2
	mov	r2, r3
	jsr	r12

	/* Restore BUG VBR immediately */
	bsr	7f
7:	or.u	r25, r0, hi16(7b - _image_start)
	or	r25, r25, lo16(7b - _image_start)
	subu	r25, r1, r25
	ldaddr	r6, mvme_bug_vbr
	ld	r6, r6, 0
	stcr	r6, vbr
	ldcr	r5, sr0
	st	r0, r5, 0
	or	r2, r0, r0
	or	r3, r0, r0
	br	mvme_try_done

mvme_trap_recovered:
	bsr	8f
8:	or.u	r25, r0, hi16(8b - _image_start)
	or	r25, r25, lo16(8b - _image_start)
	subu	r25, r1, r25
	ldaddr	r6, mvme_bug_vbr
	ld	r6, r6, 0
	stcr	r6, vbr
	ldcr	r5, sr0
	ld	r31, r5, 12
	or	r2, r0, r0
	or	r3, r0, 1

mvme_try_done:
	ld	r1, r31, 0
	ld	r25, r31, 4
	ld	r14, r31, 8
	ld	r15, r31, 12
	ld	r16, r31, 16
	ld	r17, r31, 20
	ld	r18, r31, 24
	ld	r19, r31, 28
	ld	r20, r31, 32
	ld	r21, r31, 36
	ld	r22, r31, 40
	ld	r23, r31, 44
	ld	r24, r31, 48
	ld	r30, r31, 52
	addu	r31, r31, 64
	jmp	r1

mvme_trap_common:
	ldcr	r5, sr0
	bcnd	eq0, r5, mvme_trap_fatal
	ld	r6, r5, 0
	bcnd	eq0, r6, mvme_trap_fatal
	st	r0, r5, 0

	ld	r4, r5, 4
	st	r0, r4, 0
	or	r6, r0, 1
	st	r6, r4, 4
	st	r0, r4, 8
	st	r3, r4, 12
	st	r0, r4, 16
	st	r2, r4, 20
	ldcr	r6, sxip
	clr	r6, r6, 2<0>
	st	r0, r4, 24
	st	r6, r4, 28
	cmp	r7, r2, 128
	bb0	eq, r7, .Lmv_no_dslot
	ldcr	r7, snip
	clr	r7, r7, 2<0>
	subu	r7, r7, r6
	cmp	r7, r7, 12
	bb0	eq, r7, .Lmv_no_dslot
	or	r2, r2, 0x1000
	st	r2, r4, 20
.Lmv_no_dslot:
	/* addr = DMA0 (88100) or DLAR (88110) */
	ldcr	r2, pid
	extu	r2, r2, 8<8>			/* r2 = ARN (0=88100, 1=88110) */
	bcnd	ne0, r2, 1f
	ldcr	r6, dma0
	br	2f
1:	ldcr	r6, dlar
2:
	st	r0, r4, 32
	st	r6, r4, 36
	ldcr	r6, epsr
	st	r0, r4, 40
	st	r6, r4, 44

	clr	r6, r6, 1<0>
	clr	r6, r6, 1<3>
	clr	r6, r6, 1<4>
	set	r6, r6, 1<1>
	set	r6, r6, 1<31>
	stcr	r6, epsr

	ld	r6, r5, 8
	stcr	r6, exip
	or	r7, r6, 2
	stcr	r7, snip
	bcnd	ne0, r2, 3f			/* 88110: no cr6 */
	addu	r7, r6, 4
	or	r7, r7, 2
	stcr	r7, sfip
3:	rte

mvme_trap_fatal:
	br	mvme_trap_fatal

mv_data:	or r2, r0, 3;   br.n mvme_trap_common; or r3, r0, OG_TRAP_MEM
mv_misalign:	or r2, r0, 4;   br.n mvme_trap_common; or r3, r0, OG_TRAP_UNALIGN
mv_unimp:	or r2, r0, 5;   br.n mvme_trap_common; or r3, r0, OG_TRAP_ILLEGAL
mv_priv:	or r2, r0, 6;   br.n mvme_trap_common; or r3, r0, OG_TRAP_PRIV
mv_bounds:	or r2, r0, 7;   br.n mvme_trap_common; or r3, r0, OG_TRAP_ARITH
mv_divzero:	or r2, r0, 8;   br.n mvme_trap_common; or r3, r0, OG_TRAP_ARITH
mv_intovf:	or r2, r0, 9;   br.n mvme_trap_common; or r3, r0, OG_TRAP_ARITH
mv_error:	or r2, r0, 10;  br.n mvme_trap_common; or r3, r0, OG_TRAP_OTHER
mv_sfu1p:	or r2, r0, 114; br.n mvme_trap_common; or r3, r0, OG_TRAP_ARITH
mv_sfu1i:	or r2, r0, 115; br.n mvme_trap_common; or r3, r0, OG_TRAP_ARITH
mv_t128:	or r2, r0, 128; br.n mvme_trap_common; or r3, r0, OG_TRAP_OTHER
mv_t129:	or r2, r0, 129; br.n mvme_trap_common; or r3, r0, OG_TRAP_OTHER
mv_t130:	or r2, r0, 130; br.n mvme_trap_common; or r3, r0, OG_TRAP_OTHER

.align 12
mvme_vbr:
	br mvme_trap_fatal; nop
	br mvme_trap_fatal; nop
	br mvme_trap_fatal; nop
	br mv_data;         nop
	br mv_misalign;     nop
	br mv_unimp;        nop
	br mv_priv;         nop
	br mv_bounds;       nop
	br mv_divzero;      nop
	br mv_intovf;       nop
	br mv_error;        nop
	.space 824
	br mv_sfu1p;        nop
	br mv_sfu1i;        nop
	.space 96
	br mv_t128;         nop
	br mv_t129;         nop
	br mv_t130;         nop
	.space 3048

.rodata
str_board_mvme:
	.asciz "mvme-bug"

.bss
.align 4
mvme_bug_vbr:
	.space 8
mvme_trap_ctrl:
	.space 32
mvme_ops_buf:
	.space 64
.align 4
mvme_scratch_buf:
	.space 4096
.align 4
	.space 65536
mvme_stack_top:
