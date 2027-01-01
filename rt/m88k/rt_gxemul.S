/*
 * Motorola 88000 standalone runtime for gxemul "testm88k" machine (MIT License).
 *
 * Linked at 0x00010000. Console device (dev_cons) at 0x10000000.
 * Installs a VBR exception table so rt_trap_try catches misaligned (4),
 * unimplemented opcode (5), privilege (6), bounds (7), illegal divide (8),
 * integer overflow (9), and SFU1 FPU (114/115) exceptions.
 */

.equ DEV_CONS,        0x10000000
.equ OG_TRAP_ARITH,   1
.equ OG_TRAP_ILLEGAL, 2
.equ OG_TRAP_UNALIGN, 3
.equ OG_TRAP_MEM,     5
.equ OG_TRAP_PRIV,    6
.equ OG_TRAP_OTHER,   7

/* m88k_trap_ctrl layout:
 *   +0:  active (0/1)
 *   +4:  trap_info ptr
 *   +8:  recover_pc
 *  +12:  saved_sp
 */

.text
.align 2
.globl _start
_start:
	/* Compute PIC base r25 = _image_start */
	bsr	1f
1:
	or.u	r25, r0, hi16(1b - _image_start)
	or	r25, r25, lo16(1b - _image_start)
	subu	r25, r1, r25

	ldaddr	r31, m88k_stack_top

	/* Clear PSR.SFRZ (bit 0) and PSR.SFD1 (bit 3) so FPU & exceptions work,
	 * keeping MODE=1 (supervisor) and IND=1 (interrupts disabled). */
	ldcr	r2, psr
	clr	r2, r2, 1<0>			/* SFRZ = 0 */
	clr	r2, r2, 1<3>			/* SFD1 = 0 (enable SFU1/FPU) */
	clr	r2, r2, 1<4>			/* SFD2 = 0 (enable SFU2 on 88110) */
	set	r2, r2, 1<1>			/* IND = 1 */
	set	r2, r2, 1<31>			/* MODE = 1 */
	stcr	r2, psr
	tb1	0, r0, 0			/* serializing barrier (never traps) */

	/* Install our VBR table */
	ldaddr	r2, m88k_vbr
	stcr	r2, vbr

	/* Build struct og_rt_ops (32-bit ptrs: flags+0, scratch_ptr+8, scratch_size+16,
	 * putc+24, exit+28, detect+32, trap_try+36) */
	ldaddr	r2, m88k_ops_buf
	st	r0, r2, 0
	or	r3, r0, 4			/* OG_FLAG_PRIVILEGED */
	st	r3, r2, 4
	st	r0, r2, 8
	ldaddr	r3, m88k_scratch_buf
	st	r3, r2, 12			/* scratch_ptr (u64 lo) */
	st	r0, r2, 16
	or	r3, r0, 4096
	st	r3, r2, 20			/* scratch_size (u64 lo) */
	ldaddr	r3, rt_putc
	st	r3, r2, 24			/* putc */
	ldaddr	r3, rt_exit
	st	r3, r2, 28			/* exit */
	ldaddr	r3, rt_detect_cpu
	st	r3, r2, 32			/* detect */
	ldaddr	r3, rt_trap_try
	st	r3, r2, 36			/* trap_try */

	ldaddr	r3, og_m88k_suite
	bsr	og_run_suite
	bsr	rt_exit

/* rt_putc(r2:r3 = uint64_t ch) -> write r3 low byte to DEV_CONS */
rt_putc:
	ld32	r4, DEV_CONS
	st.b	r3, r4, 0
	jmp	r1

/* rt_exit(r2:r3 = uint64_t code) -> halt via DEV_CONS + 0x10 */
rt_exit:
	ld32	r4, DEV_CONS
	st.b	r0, r4, 0x10
2:	br	2b

/* rt_detect_cpu(r2 = struct og_cpu_info *info) */
rt_detect_cpu:
	subu	r31, r31, 16
	st	r1, r31, 0
	st	r2, r31, 4
	st	r25, r31, 8
	bsr	m88k_detect_priv
	bsr	3f
3:	or.u	r25, r0, hi16(3b - _image_start)
	or	r25, r25, lo16(3b - _image_start)
	subu	r25, r1, r25
	ld	r2, r31, 4
	/* Add CAP_M88K_TRAPS (0x80) to caps (+4 lo word) */
	ld	r3, r2, 4
	or	r3, r3, 0x80
	st	r3, r2, 4
	/* mode = OG_MODE_STANDALONE (1) at +32 (+36 lo) */
	st	r0, r2, 32
	or	r3, r0, 1
	st	r3, r2, 36
	/* board_name at +64 + 2*4 = +72 */
	ldaddr	r3, str_board_testm88k
	st	r3, r2, 72
	ld	r1, r31, 0
	ld	r25, r31, 8
	addu	r31, r31, 16
	jmp	r1

/* uint64_t rt_trap_try(r2=fn, r3=ctx, r4=trap_info) -> (r2:r3 = 0 or 1) */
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

	bsr	4f
4:	or.u	r25, r0, hi16(4b - _image_start)
	or	r25, r25, lo16(4b - _image_start)
	subu	r25, r1, r25

	/* Populate m88k_trap_ctrl and publish pointer in sr0 (cr17) */
	ldaddr	r5, m88k_trap_ctrl
	or	r6, r0, 1
	st	r6, r5, 0			/* active = 1 */
	st	r4, r5, 4			/* trap_info ptr */
	ldaddr	r6, m88k_trap_recovered
	st	r6, r5, 8			/* recover_pc */
	st	r31, r5, 12			/* saved_sp */
	stcr	r5, sr0

	/* Call fn(ctx): r2 = ctx, jump via r12 = fn */
	mov	r12, r2
	mov	r2, r3
	jsr	r12

	/* Normal return: clear active, return 0 */
	ldcr	r5, sr0
	st	r0, r5, 0
	or	r2, r0, r0
	or	r3, r0, r0
	br	m88k_try_done

m88k_trap_recovered:
	ldcr	r5, sr0
	ld	r31, r5, 12			/* restore saved_sp */
	or	r2, r0, r0
	or	r3, r0, 1			/* return 1 */

m88k_try_done:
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

/* Common exception handler: r2 = vector, r3 = OG_TRAP_* kind */
m88k_trap_common:
	ldcr	r5, sr0				/* r5 = m88k_trap_ctrl */
	bcnd	eq0, r5, m88k_trap_fatal
	ld	r6, r5, 0			/* active? */
	bcnd	eq0, r6, m88k_trap_fatal
	st	r0, r5, 0			/* clear active */

	ld	r4, r5, 4			/* r4 = struct og_trap_info * */
	/* occurred = 1 (+0..+7) */
	st	r0, r4, 0
	or	r6, r0, 1
	st	r6, r4, 4
	/* kind (+8..+15) */
	st	r0, r4, 8
	st	r3, r4, 12
	/* vector (+16..+23) */
	st	r0, r4, 16
	st	r2, r4, 20
	/* pc = SXIP & ~3 (+24..+31); detect .n delay-slot jump target (SNIP - SXIP == 12) */
	ldcr	r6, sxip
	clr	r6, r6, 2<0>
	st	r0, r4, 24
	st	r6, r4, 28
	cmp	r7, r2, 128
	bb0	eq, r7, .Lno_dslot
	ldcr	r7, snip
	clr	r7, r7, 2<0>
	subu	r7, r7, r6
	cmp	r7, r7, 12
	bb0	eq, r7, .Lno_dslot
	or	r2, r2, 0x1000
	st	r2, r4, 20
.Lno_dslot:
	/* addr = DMA0 (88100) or DLAR (88110) (+32..+39) */
	ldcr	r2, pid
	extu	r2, r2, 8<8>			/* r2 = ARN (0=88100, 1=88110) */
	bcnd	ne0, r2, 1f
	ldcr	r6, dma0
	br	2f
1:	ldcr	r6, dlar
2:
	st	r0, r4, 32
	st	r6, r4, 36
	/* status = EPSR (+40..+47) */
	ldcr	r6, epsr
	st	r0, r4, 40
	st	r6, r4, 44

	/* Restore EPSR with SFRZ=0, SFD1=0, SFD2=0, MODE=1, IND=1 */
	clr	r6, r6, 1<0>
	clr	r6, r6, 1<3>
	clr	r6, r6, 1<4>
	set	r6, r6, 1<1>
	set	r6, r6, 1<31>
	stcr	r6, epsr

	/* Resume at recover_pc (handle both 88100 SNIP/SFIP and 88110 EXIP) */
	ld	r6, r5, 8			/* recover_pc */
	stcr	r6, exip			/* 88110 EXIP (cr4) */
	or	r7, r6, 2			/* M88K_NIP_V */
	stcr	r7, snip			/* 88100 SNIP (cr5) */
	bcnd	ne0, r2, 3f			/* 88110: no cr6 */
	addu	r7, r6, 4
	or	r7, r7, 2			/* M88K_FIP_V */
	stcr	r7, sfip			/* 88100 SFIP (cr6) */
3:	rte

m88k_trap_fatal:
	ld32	r4, DEV_CONS
	st.b	r0, r4, 0x10
5:	br	5b

/* Vector stubs (each jumps to m88k_trap_common with r2=vec, r3=kind) */
v_data:		or r2, r0, 3;   br.n m88k_trap_common; or r3, r0, OG_TRAP_MEM
v_misalign:	or r2, r0, 4;   br.n m88k_trap_common; or r3, r0, OG_TRAP_UNALIGN
v_unimp:	or r2, r0, 5;   br.n m88k_trap_common; or r3, r0, OG_TRAP_ILLEGAL
v_priv:		or r2, r0, 6;   br.n m88k_trap_common; or r3, r0, OG_TRAP_PRIV
v_bounds:	or r2, r0, 7;   br.n m88k_trap_common; or r3, r0, OG_TRAP_ARITH
v_divzero:	or r2, r0, 8;   br.n m88k_trap_common; or r3, r0, OG_TRAP_ARITH
v_intovf:	or r2, r0, 9;   br.n m88k_trap_common; or r3, r0, OG_TRAP_ARITH
v_error:	or r2, r0, 10;  br.n m88k_trap_common; or r3, r0, OG_TRAP_OTHER
v_sfu1p:	or r2, r0, 114; br.n m88k_trap_common; or r3, r0, OG_TRAP_ARITH
v_sfu1i:	or r2, r0, 115; br.n m88k_trap_common; or r3, r0, OG_TRAP_ARITH
v_t128:		or r2, r0, 128; br.n m88k_trap_common; or r3, r0, OG_TRAP_OTHER
v_t129:		or r2, r0, 129; br.n m88k_trap_common; or r3, r0, OG_TRAP_OTHER
v_t130:		or r2, r0, 130; br.n m88k_trap_common; or r3, r0, OG_TRAP_OTHER

/* 4 KiB-aligned VBR table (8 bytes = 2 instructions per vector) */
.align 12
m88k_vbr:
	br m88k_trap_fatal; nop			/* 0: reset */
	br m88k_trap_fatal; nop			/* 1: interrupt */
	br m88k_trap_fatal; nop			/* 2: instr access */
	br v_data;          nop			/* 3: data access */
	br v_misalign;      nop			/* 4: misaligned access */
	br v_unimp;         nop			/* 5: unimplemented opcode */
	br v_priv;          nop			/* 6: privilege violation */
	br v_bounds;        nop			/* 7: bounds check */
	br v_divzero;       nop			/* 8: illegal integer divide */
	br v_intovf;        nop			/* 9: integer overflow */
	br v_error;         nop			/* 10: error (SFRZ=1) */
	/* Vectors 11..113: 103 * 8 = 824 bytes */
	.space 824
	br v_sfu1p;         nop			/* 114: SFU1 precise */
	br v_sfu1i;         nop			/* 115: SFU1 imprecise */
	/* Vectors 116..127: 12 * 8 = 96 bytes */
	.space 96
	br v_t128;          nop			/* 128: user trap tb0 */
	br v_t129;          nop			/* 129: user trap tb1 */
	br v_t130;          nop			/* 130: user trap tcnd */
	.space 3048

.rodata
str_board_testm88k:
	.asciz "gxemul-testm88k"

.bss
.align 4
m88k_trap_ctrl:
	.space 32
m88k_ops_buf:
	.space 64
.align 4
m88k_scratch_buf:
	.space 4096
.align 4
	.space 65536
m88k_stack_top:
