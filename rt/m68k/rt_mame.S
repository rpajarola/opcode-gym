/*
 * Motorola 68000-family Bare-Metal Supervisor-Mode Runtime (MIT License).
 *
 * Image layout (relocatable to any load_addr via relocs32):
 *   +0x0000 .. +0x03FF : 256-entry M68000 exception vector table
 *                        (loaded into VBR on 68010+, mirrored into ROM at 0x0 on 68000)
 *   +0x0400            : _start entry point (4-byte jump to real_start)
 *   +0x0410            : console ring header (4 x u32):
 *                          +0x0410: con_ptr  (pointer to console buffer)
 *                          +0x0414: con_len  (bit 31 = done flag, bits 30:0 = byte count)
 *                          +0x0418: exit_code
 *                          +0x041C: board_hint (1=68ksbc 68000, 2=3b1 68010,
 *                                               3=next 68030, 4=mvme162 68040)
 *
 * Runs full Supervisor Mode tests (VBR/MOVEC, MOVE SR, MOVE USP, Privilege
 * Violation via User-Mode bounce, Trace T1 single-step, Address Error,
 * exact M68000 exception vector numbers & 68010+ stack frame format words).
 */

.text
.org 0x0000
_vec_table:
	.long	mame_stack_top		/* Vec 0: Initial SSP */
	.long	_start			/* Vec 1: Initial PC */
	.long	vec_02			/* Vec 2: Bus Error */
	.long	vec_03			/* Vec 3: Address Error */
	.long	vec_04			/* Vec 4: Illegal Instruction */
	.long	vec_05			/* Vec 5: Zero Divide */
	.long	vec_06			/* Vec 6: CHK / CHK2 */
	.long	vec_07			/* Vec 7: TRAPV / TRAPcc */
	.long	vec_08			/* Vec 8: Privilege Violation */
	.long	vec_09			/* Vec 9: Trace */
	.long	vec_10			/* Vec 10: Line 1010 (Line-A) */
	.long	vec_11			/* Vec 11: Line 1111 (Line-F) */
	.long	vec_other		/* Vec 12 */
	.long	vec_13			/* Vec 13: Coprocessor Protocol Violation */
	.long	vec_14			/* Vec 14: Format Error */
	.long	vec_other		/* Vec 15 */
	/* Vectors 16..31 */
	.long	vec_other, vec_other, vec_other, vec_other
	.long	vec_other, vec_other, vec_other, vec_other
	.long	vec_other, vec_other, vec_other, vec_other
	.long	vec_other, vec_other, vec_other, vec_other
	/* Vectors 32..47: TRAP #0 .. TRAP #15 */
	.long	vec_32, vec_33, vec_34, vec_35
	.long	vec_36, vec_37, vec_38, vec_39
	.long	vec_40, vec_41, vec_42, vec_43
	.long	vec_44, vec_45, vec_46, vec_47
	/* Vectors 48..63: FPCP / PMMU exceptions */
	.long	vec_48, vec_49, vec_50, vec_51
	.long	vec_52, vec_53, vec_54, vec_55
	.long	vec_other, vec_other, vec_other, vec_other
	.long	vec_other, vec_other, vec_other, vec_other

.org 0x0400
.globl _start
_start:
	bra.w	mame_real_start
	nop

.org 0x0410
mame_con_ptr:		.long 0
mame_con_len:		.long 0
mame_exit_code:		.long 0
mame_board_hint:	.long 0

mame_real_start:
	move	#0x2700, sr			/* Supervisor, interrupts masked */
	movea.l	#mame_stack_top, sp

	/* Initialize console header */
	movea.l	#mame_con_ptr, a0
	move.l	#mame_con_buf, 0(a0)
	clr.l	4(a0)
	clr.l	8(a0)

	/* On 68010+ (board_hint != 1), point VBR at our _vec_table! */
	move.l	12(a0), d0			/* board_hint */
	cmpi.l	#1, d0
	beq.s	.Lskip_vbr
	movea.l	#_vec_table, a1
	movec	a1, vbr
.Lskip_vbr:

	/* Populate struct og_rt_ops (40 bytes) with OG_FLAG_PRIVILEGED (4) */
	movea.l	#mame_ops_buf, a2
	clr.l	0(a2)
	move.l	#4, 4(a2)			/* OG_FLAG_PRIVILEGED */
	clr.l	8(a2)
	move.l	#mame_scratch_buf, 12(a2)
	clr.l	16(a2)
	move.l	#4096, 20(a2)
	move.l	#rt_putc, 24(a2)
	move.l	#rt_exit, 28(a2)
	move.l	#rt_detect_cpu, 32(a2)
	move.l	#rt_trap_try, 36(a2)

	move.l	#og_m68k_suite, -(sp)
	move.l	a2, -(sp)
	movea.l	#og_run_suite, a0
	jsr	(a0)
	addq.l	#8, sp

	move.l	d1, -(sp)
	move.l	d0, -(sp)
	movea.l	#rt_exit, a0
	jsr	(a0)

/* ---- Exception Vector Trampolines ---- */
vec_02:	move.w	#2, -(sp)
	bra.w	mame_exc_common
vec_03:	move.w	#3, -(sp)
	bra.w	mame_exc_common
vec_04:	move.w	#4, -(sp)
	bra.w	mame_exc_common
vec_05:	move.w	#5, -(sp)
	bra.w	mame_exc_common
vec_06:	move.w	#6, -(sp)
	bra.w	mame_exc_common
vec_07:	move.w	#7, -(sp)
	bra.w	mame_exc_common
vec_08:	move.w	#8, -(sp)
	bra.w	mame_exc_common
vec_09:	move.w	#9, -(sp)
	bra.w	mame_exc_common
vec_10:	move.w	#10, -(sp)
	bra.w	mame_exc_common
vec_11:	move.w	#11, -(sp)
	bra.w	mame_exc_common
vec_13:	move.w	#13, -(sp)
	bra.w	mame_exc_common
vec_14:	move.w	#14, -(sp)
	bra.w	mame_exc_common
vec_32:	move.w	#32, -(sp)
	bra.w	mame_exc_common
vec_33:	move.w	#33, -(sp)
	bra.w	mame_exc_common
vec_34:	move.w	#34, -(sp)
	bra.w	mame_exc_common
vec_35:	move.w	#35, -(sp)
	bra.w	mame_exc_common
vec_36:	move.w	#36, -(sp)
	bra.w	mame_exc_common
vec_37:	move.w	#37, -(sp)
	bra.w	mame_exc_common
vec_38:	move.w	#38, -(sp)
	bra.w	mame_exc_common
vec_39:	move.w	#39, -(sp)
	bra.w	mame_exc_common
vec_40:	move.w	#40, -(sp)
	bra.w	mame_exc_common
vec_41:	move.w	#41, -(sp)
	bra.w	mame_exc_common
vec_42:	move.w	#42, -(sp)
	bra.w	mame_exc_common
vec_43:	move.w	#43, -(sp)
	bra.w	mame_exc_common
vec_44:	move.w	#44, -(sp)
	bra.w	mame_exc_common
vec_45:	move.w	#45, -(sp)
	bra.w	mame_exc_common
vec_46:	move.w	#46, -(sp)
	bra.w	mame_exc_common
vec_47:	move.w	#47, -(sp)
	bra.w	mame_exc_common
vec_48:	move.w	#48, -(sp)
	bra.w	mame_exc_common
vec_49:	move.w	#49, -(sp)
	bra.w	mame_exc_common
vec_50:	move.w	#50, -(sp)
	bra.w	mame_exc_common
vec_51:	move.w	#51, -(sp)
	bra.w	mame_exc_common
vec_52:	move.w	#52, -(sp)
	bra.w	mame_exc_common
vec_53:	move.w	#53, -(sp)
	bra.w	mame_exc_common
vec_54:	move.w	#54, -(sp)
	bra.w	mame_exc_common
vec_55:	move.w	#55, -(sp)
	bra.w	mame_exc_common
vec_other:
	move.w	#255, -(sp)
	/* fall through */

mame_exc_common:
	/* Ensure trace is off and interrupts masked */
	move	#0x2700, sr
	moveq	#0, d0
	move.w	(sp)+, d0			/* vector number */

	movea.l	#mame_trap_active, a0
	tst.l	(a0)
	beq.w	.Lexc_hang
	clr.l	(a0)

	movea.l	#mame_exc_vec, a1
	move.l	d0, 0(a1)			/* vec */

	/* Distinguish 68000 Group 0 frame (vec 2 or 3 when board_hint == 1):
	 *   0(sp): func/rw (2B), 2(sp): fault addr (4B), 6(sp): IR (2B),
	 *   8(sp): SR (2B), 10(sp): PC (4B)
	 * Otherwise standard frame:
	 *   0(sp): SR (2B), 2(sp): PC (4B), [6(sp): fmt/vec (2B) on 68010+] */
	movea.l	#mame_board_hint, a0
	cmpi.l	#1, (a0)
	bne.s	.Lexc_std
	cmpi.l	#2, d0
	beq.s	.Lexc_g0
	cmpi.l	#3, d0
	bne.s	.Lexc_std68k
.Lexc_g0:
	moveq	#0, d1
	move.w	8(sp), d1
	move.l	d1, 4(a1)			/* SR */
	move.l	10(sp), 8(a1)			/* PC */
	move.l	2(sp), 12(a1)			/* fault addr */
	clr.l	16(a1)				/* fmt/vec = 0 on 68000 */
	bra.s	.Lexc_recover
.Lexc_std68k:
	moveq	#0, d1
	move.w	0(sp), d1
	move.l	d1, 4(a1)			/* SR */
	move.l	2(sp), 8(a1)			/* PC */
	clr.l	12(a1)
	clr.l	16(a1)
	bra.s	.Lexc_recover
.Lexc_std:
	moveq	#0, d1
	move.w	0(sp), d1
	move.l	d1, 4(a1)			/* SR */
	move.l	2(sp), 8(a1)			/* PC */
	clr.l	12(a1)
	moveq	#0, d1
	move.w	6(sp), d1
	move.l	d1, 16(a1)			/* 68010+ format/vector word */

.Lexc_recover:
	movea.l	#mame_jmpbuf, a0
	movem.l	0(a0), d2-d7/a2-a6
	movea.l	44(a0), sp
	movea.l	#mame_trap_resume, a0
	jmp	(a0)

.Lexc_hang:
	bra.s	.Lexc_hang

/* void rt_putc(uint64_t ch) -> 4(sp)=hi, 8(sp)=lo */
rt_putc:
	move.l	8(sp), d0
	movea.l	#mame_con_len, a0
	move.l	(a0), d1
	cmpi.l	#65500, d1
	bge.s	1f
	movea.l	#mame_con_buf, a1
	move.b	d0, 0(a1, d1.l)
	addq.l	#1, d1
	move.l	d1, (a0)
1:	rts

/* void rt_exit(uint64_t code) -> 4(sp)=hi, 8(sp)=lo */
rt_exit:
	move.l	8(sp), d0
	movea.l	#mame_exit_code, a0
	move.l	d0, (a0)
	movea.l	#mame_con_len, a0
	ori.l	#0x80000000, (a0)
1:	bra.s	1b

/* uint64_t rt_trap_try(og_eval_fn fn, struct og_eval_ctx *ctx, struct og_trap_info *trap) */
rt_trap_try:
	link.w	a6, #0
	movem.l	d2-d7/a2-a5, -(sp)
	movea.l	8(a6), a2			/* fn */
	movea.l	12(a6), a3			/* ctx */
	movea.l	16(a6), a4			/* trap */

	movea.l	a4, a0
	moveq	#15, d0
1:	clr.l	(a0)+
	dbf	d0, 1b

	movea.l	#mame_jmpbuf, a0
	movem.l	d2-d7/a2-a6, 0(a0)
	move.l	sp, 44(a0)
	movea.l	#mame_trap_active, a0
	move.l	#1, (a0)

	move.l	a3, -(sp)
	jsr	(a2)
	addq.l	#4, sp

	move	#0x2700, sr
	movea.l	#mame_trap_active, a0
	clr.l	(a0)
	moveq	#0, d0
	moveq	#0, d1
	movem.l	(sp)+, d2-d7/a2-a5
	unlk	a6
	rts

mame_trap_resume:
	move.l	#1, 4(a4)			/* occurred = 1 */
	movea.l	#mame_exc_vec, a0
	move.l	0(a0), d0			/* vec */
	move.l	d0, 20(a4)			/* trap->vector */
	move.l	8(a0), 28(a4)			/* trap->pc */
	move.l	12(a0), 36(a4)			/* trap->addr */
	move.l	4(a0), 44(a4)			/* trap->status = SR */
	move.l	16(a0), 52(a4)			/* trap->extra0 = fmt/vec word */
	/* For TRAP #4 (vec 36), pack 68010+ format/vector word into upper 16 bits of trap->vector */
	cmpi.l	#36, d0
	bne.s	1f
	move.l	16(a0), d1
	swap	d1
	or.l	d0, d1
	move.l	d1, 20(a4)
1:

	/* Map M68k vector -> OG_TRAP_* */
	moveq	#7, d1				/* OG_TRAP_OTHER */
	cmpi.l	#3, d0				/* Address Error */
	bne.s	2f
	moveq	#3, d1				/* OG_TRAP_UNALIGN */
	bra.s	8f
2:	cmpi.l	#4, d0				/* Illegal */
	beq.s	3f
	cmpi.l	#10, d0				/* Line-A */
	beq.s	3f
	cmpi.l	#11, d0				/* Line-F */
	bne.s	4f
3:	moveq	#2, d1				/* OG_TRAP_ILLEGAL */
	bra.s	8f
4:	cmpi.l	#5, d0				/* Zero Divide */
	beq.s	5f
	cmpi.l	#6, d0				/* CHK / CHK2 */
	beq.s	5f
	cmpi.l	#7, d0				/* TRAPV / TRAPcc */
	bne.s	6f
5:	moveq	#1, d1				/* OG_TRAP_ARITH */
	bra.s	8f
6:	cmpi.l	#8, d0				/* Privilege Violation */
	bne.s	7f
	moveq	#6, d1				/* OG_TRAP_PRIV */
	bra.s	8f
7:	cmpi.l	#2, d0				/* Bus Error */
	bne.s	8f
	moveq	#5, d1				/* OG_TRAP_MEM */
8:	move.l	d1, 12(a4)			/* trap->kind */
	moveq	#0, d0
	moveq	#1, d1
	movem.l	(sp)+, d2-d7/a2-a5
	unlk	a6
	rts

/* ---- Runtime Probes (Supervisor) ---- */
probe_68010:
	move	ccr, d0
	rtd	#0

probe_68020:
	moveq	#1, d0
	bfextu	d0{#0:#1}, d0
	rts

probe_68020_full:
	movea.l	4(sp), a0
	movea.l	44(a0), a1
	clr.l	0(a1)
	clr.l	4(a1)
	lea	4(a1), a0
	moveq	#0, d0
	moveq	#0, d1
	moveq	#1, d2
	moveq	#2, d3
	cas2.l	d0:d1, d2:d3, (a1):(a0)
	movep.w	0(a1), d0
	rts

probe_68040_move16:
	movea.l	4(sp), a0
	movea.l	44(a0), a0
	lea	16(a0), a1
	move16	(a0)+, (a1)+
	rts

probe_68060_pcr:
	movec	pcr, d0
	rts

probe_fpu:
	fmove.l	#1, fp0
	fmove.l	fp0, d0
	rts

probe_fpu_68881:
	fmovecr	#0x00, fp0
	fsin.x	fp0, fp1
	rts

probe_fpu_68040:
	fmove.l	#1, fp0
	fmove.l	#2, fp1
	fdadd.x	fp1, fp0
	rts

mame_run_probe:
	move.l	#mame_probe_trap, -(sp)
	move.l	#mame_probe_ctx, -(sp)
	move.l	a2, -(sp)
	bsr.w	rt_trap_try
	adda.l	#12, sp
	tst.l	d1
	bne.s	1f
	or.l	d4, d5
1:	rts

rt_detect_cpu:
	link.w	a6, #0
	movem.l	d2-d7/a2-a5, -(sp)
	movea.l	8(a6), a3

	movea.l	a3, a0
	moveq	#18, d0
1:	clr.l	(a0)+
	dbf	d0, 1b

	movea.l	#mame_probe_ctx, a0
	clr.l	40(a0)
	move.l	#mame_scratch_buf, 44(a0)

	move.l	#0x100, d5			/* CAP_SUPERVISOR */

	movea.l	#probe_68010, a2
	moveq	#1, d4
	bsr.w	mame_run_probe

	movea.l	#probe_68020, a2
	moveq	#2, d4
	bsr.w	mame_run_probe

	btst	#1, d5
	beq.s	.Mm_no020
	movea.l	#probe_68020_full, a2
	moveq	#4, d4
	bsr.w	mame_run_probe

	movea.l	#probe_68040_move16, a2
	moveq	#8, d4
	bsr.w	mame_run_probe

	movea.l	#probe_68060_pcr, a2
	moveq	#0x10, d4
	bsr.w	mame_run_probe
.Mm_no020:

	movea.l	#probe_fpu, a2
	moveq	#0x20, d4
	bsr.w	mame_run_probe
	btst	#5, d5
	beq.s	.Mm_nofpu

	movea.l	#probe_fpu_68881, a2
	moveq	#0x40, d4
	bsr.w	mame_run_probe

	/* MAME v0.264 calls fatalerror() on 68040 opmode 0x66 (FDADD); only probe on real HW */
	movea.l	#mame_board_hint, a0
	tst.l	(a0)
	bne.s	.Mm_nofpu
	movea.l	#probe_fpu_68040, a2
	move.l	#0x80, d4
	bsr.w	mame_run_probe
.Mm_nofpu:

	/* Board name from mame_board_hint */
	movea.l	#mame_board_hint, a0
	move.l	(a0), d0
	movea.l	#str_brd_bare, a1
	cmpi.l	#1, d0
	bne.s	2f
	movea.l	#str_brd_68ksbc, a1
	bra.s	5f
2:	cmpi.l	#2, d0
	bne.s	3f
	movea.l	#str_brd_3b1, a1
	bra.s	5f
3:	cmpi.l	#3, d0
	bne.s	4f
	movea.l	#str_brd_next, a1
	bra.s	5f
4:	cmpi.l	#4, d0
	bne.s	5f
	movea.l	#str_brd_mvme162, a1
5:

	/* CPU name */
	movea.l	#str_mcpu_68000, a0
	btst	#4, d5
	bne.s	.Mn_060
	btst	#3, d5
	bne.s	.Mn_040
	btst	#1, d5
	bne.s	.Mn_020
	btst	#0, d5
	bne.s	.Mn_010
	bra.s	.Mn_set
.Mn_010:
	movea.l	#str_mcpu_68010, a0
	bra.s	.Mn_set
.Mn_020:
	movea.l	#str_mcpu_68020, a0
	cmpi.l	#3, d0
	bne.s	.Mn_set
	movea.l	#str_mcpu_68030, a0
	bra.s	.Mn_set
.Mn_040:
	movea.l	#str_mcpu_68040, a0
	bra.s	.Mn_set
.Mn_060:
	movea.l	#str_mcpu_68060, a0
.Mn_set:

	move.l	d5, 4(a3)			/* caps */
	move.l	#1, 36(a3)			/* mode = OG_MODE_STANDALONE */
	move.l	#32, 52(a3)			/* word_bits = 32 */
	move.l	#1, 60(a3)			/* endian_be = 1 */
	move.l	#str_march_m68k, 64(a3)
	move.l	a0, 68(a3)
	move.l	a1, 72(a3)

	movem.l	(sp)+, d2-d7/a2-a5
	unlk	a6
	rts

.rodata
.align 2
str_march_m68k:		.asciz "m68k"
str_mcpu_68000:		.asciz "mc68000"
str_mcpu_68010:		.asciz "mc68010"
str_mcpu_68020:		.asciz "mc68020"
str_mcpu_68030:		.asciz "mc68030-68882"
str_mcpu_68040:		.asciz "mc68040"
str_mcpu_68060:		.asciz "mc68060"
str_brd_bare:		.asciz "bare-metal"
str_brd_68ksbc:		.asciz "mame-68ksbc"
str_brd_3b1:		.asciz "mame-3b1"
str_brd_next:		.asciz "mame-next"
str_brd_mvme162:	.asciz "mame-mvme162"

.bss
.align 4
mame_scratch_buf:	.zero 4096
mame_ops_buf:		.zero 40
mame_jmpbuf:		.zero 64
mame_trap_active:	.zero 4
mame_exc_vec:		.zero 24
mame_probe_ctx:		.zero 56
mame_probe_trap:	.zero 64
mame_con_buf:		.zero 65536
			.zero 16384
mame_stack_top:
