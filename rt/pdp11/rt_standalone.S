/*
 * DEC PDP-11 standalone runtime for real hardware (DL11 console 177564/177566)
 * and headless MAME (pdp11ub T11, bk0010 K1801VM1, uknc K1801VM2) (MIT License).
 *
 * Linked at 0x0200 (octal 001000), right above the PDP-11 vector area 0000..0777.
 * Pure base PDP-11/20 instructions only in startup/runtime; dynamically probes
 * LEIS, MARK, EIS, MXPS, MFPT, SPL, FIS, FP11, and Appendix B family quirks.
 */

.equ OG_TRAP_ARITH,   1
.equ OG_TRAP_ILLEGAL, 2
.equ OG_TRAP_UNALIGN, 3
.equ OG_TRAP_MEM,     5
.equ OG_TRAP_OTHER,   7

.equ CAP_PDP11_BASE,  0x0001
.equ CAP_PDP11_LEIS,  0x0002
.equ CAP_PDP11_MARK,  0x0004
.equ CAP_PDP11_EIS,   0x0008
.equ CAP_PDP11_MXPS,  0x0010
.equ CAP_PDP11_MFPT,  0x0020
.equ CAP_PDP11_SPL,   0x0040
.equ CAP_PDP11_FIS,   0x0080
.equ CAP_PDP11_FP11,  0x0100
.equ CAP_PDP11_TRAPS, 0x0200
.equ CAP_PDP11_ODDT,  0x0400

.equ QUIRK_MOV_RN_INC_NEW, 0x0001
.equ QUIRK_JMP_RN_VEC4,    0x0002
.equ QUIRK_SWAB_KEEPS_V,   0x0004
.equ QUIRK_JMP_INC_NEW,    0x0008

.text
.align 1
/* Fixed 16-byte header at 0x0200: */
.globl _hdr_entry
_hdr_entry:
	jmp	@#_start		/* +0x00 (4B) */
.globl _hdr_done_flag
_hdr_done_flag:
	.word	0			/* +0x04: 1=done, 99=fatal trap */
.globl _hdr_tx_word
_hdr_tx_word:
	.word	0			/* +0x06: bit15=1 -> char in lo byte (MAME mailbox) */
.globl _hdr_mode
_hdr_mode:
	.word	0			/* +0x08: 0=DL11 UART (177564/177566), 1=MAME mailbox */
.globl _hdr_board_hint
_hdr_board_hint:
	.word	0			/* +0x0a: 0=real, 1=pdp11ub, 2=bk0010, 3=uknc */
	.word	0, 0			/* +0x0c..+0x0f: reserved */

.globl _start
_start:
	mov	#_pdp_stack_top, sp
	clr	r5
	clr	@#_pdp_trap_active

	/* Install live trap vectors (PC, PSW=0340 priority 7, T=0) */
	mov	#_vec_004, @#0o004
	mov	#0o340,    @#0o006
	mov	#_vec_010, @#0o010
	mov	#0o340,    @#0o012
	mov	#_vec_014, @#0o014
	mov	#0o340,    @#0o016
	mov	#_vec_020, @#0o020
	mov	#0o340,    @#0o022
	mov	#_vec_030, @#0o030
	mov	#0o340,    @#0o032
	mov	#_vec_034, @#0o034
	mov	#0o340,    @#0o036
	mov	#_vec_100, @#0o100	/* Q-Bus BEVNT / KW11-L line clock: ignore */
	mov	#0o340,    @#0o102
	mov	#_vec_244, @#0o244
	mov	#0o340,    @#0o246

	/* Build struct og_rt_ops (32 bytes for ptr_size=2):
	 *   +0  flags(u64) = OG_FLAG_PRIVILEGED (4)
	 *   +8  scratch_ptr(u64) = _pdp_scratch_buf
	 *   +16 scratch_size(u64) = 512
	 *   +24 putc, +26 exit, +28 detect, +30 trap_try */
	mov	#_pdp_ops_buf, r0
	mov	#4, (r0)
	clr	2(r0)
	clr	4(r0)
	clr	6(r0)
	mov	#_pdp_scratch_buf, 8(r0)
	clr	10(r0)
	clr	12(r0)
	clr	14(r0)
	mov	#512, 16(r0)
	clr	18(r0)
	clr	20(r0)
	clr	22(r0)
	mov	#rt_putc, 24(r0)
	mov	#rt_exit, 26(r0)
	mov	#rt_detect_cpu, 28(r0)
	mov	#rt_trap_try, 30(r0)

	/* og_run_suite(ops, &og_pdp11_suite) */
	mov	#og_pdp11_suite, -(sp)
	mov	#_pdp_ops_buf, -(sp)
	jsr	pc, og_run_suite
	add	#4, sp

	clr	-(sp)
	clr	-(sp)
	clr	-(sp)
	clr	-(sp)
	jsr	pc, rt_exit
	add	#8, sp
1:	br	1b

/* void rt_putc(uint64_t ch) — arg at 2(sp); preserves r4, r5 */
rt_putc:
	mov	2(sp), r0
	bic	#0xff00, r0
	tst	@#_hdr_mode
	bne	.Lputc_mame
	/* Real hardware / DL11 console at 177564 (XCSR) / 177566 (XBUF) */
	cmp	#10, r0			/* '\n' -> emit '\r' first */
	bne	1f
2:	tstb	@#0o177564
	bpl	2b
	mov	#13, @#0o177566
1:	tstb	@#0o177564
	bpl	1b
	mov	r0, @#0o177566
	rts	pc

.Lputc_mame:
	/* MAME Lua write-tap on _hdr_tx_word (0x0206) captures each byte instantaneously */
	mov	r0, @#_hdr_tx_word
	rts	pc

/* void rt_exit(uint64_t code) */
rt_exit:
	mov	#1, @#_hdr_done_flag
	tst	@#_hdr_mode
	bne	1f
	halt
1:	br	1b

/* uint64_t rt_trap_try(og_eval_fn fn, void *ctx, struct og_trap_info *trap)
 * Stack at entry: 2(sp)=fn, 4(sp)=ctx, 6(sp)=trap_info; preserves r4, r5 */
rt_trap_try:
	mov	r5, -(sp)
	mov	sp, r5
	mov	r4, -(sp)
	/* Args now at 4(r5)=fn, 6(r5)=ctx, 8(r5)=trap_info */
	mov	8(r5), @#_pdp_trap_info
	mov	sp, @#_pdp_saved_sp
	mov	r4, @#_pdp_saved_r4
	mov	r5, @#_pdp_saved_r5
	mov	#1, @#_pdp_trap_active

	/* Call fn(ctx) */
	mov	6(r5), -(sp)
	mov	4(r5), r0
	jsr	pc, (r0)
	tst	(sp)+

	/* Normal return: disarm and return 0 */
	clr	@#_pdp_trap_active
	clr	r0
	br	.Ltry_done

_pdp_trap_recovered:
	mov	#1, r0

.Ltry_done:
	clr	r1
	clr	r2
	clr	r3
	mov	-2(r5), r4
	mov	r5, sp
	mov	(sp)+, r5
	rts	pc

/* Trap vector entry stubs */
_vec_004:
	mov	#0o004, @#_pdp_tvec
	mov	#OG_TRAP_UNALIGN, @#_pdp_tkind
	br	_pdp_trap_common
_vec_010:
	mov	#0o010, @#_pdp_tvec
	mov	#OG_TRAP_ILLEGAL, @#_pdp_tkind
	br	_pdp_trap_common
_vec_014:
	mov	#0o014, @#_pdp_tvec
	mov	#OG_TRAP_OTHER, @#_pdp_tkind
	br	_pdp_trap_common
_vec_020:
	mov	#0o020, @#_pdp_tvec
	mov	#OG_TRAP_OTHER, @#_pdp_tkind
	br	_pdp_trap_common
_vec_030:
	mov	#0o030, @#_pdp_tvec
	mov	#OG_TRAP_OTHER, @#_pdp_tkind
	br	_pdp_trap_common
_vec_034:
	mov	#0o034, @#_pdp_tvec
	mov	#OG_TRAP_OTHER, @#_pdp_tkind
	br	_pdp_trap_common
_vec_100:
	rti
_vec_244:
	mov	#0o244, @#_pdp_tvec
	mov	#OG_TRAP_ARITH, @#_pdp_tkind

_pdp_trap_common:
	tst	@#_pdp_trap_active
	beq	_pdp_trap_fatal
	clr	@#_pdp_trap_active

	mov	(sp)+, r0		/* faulting PC */
	mov	(sp)+, r1		/* faulting PSW */
	mov	@#_pdp_trap_info, r2
	beq	1f
	/* Fill struct og_trap_info (zero all 64 bytes first, then set fields) */
	mov	r2, r3
	mov	#32, -(sp)
2:	clr	(r3)+
	dec	(sp)
	bne	2b
	tst	(sp)+
	mov	#1, (r2)		/* occurred = 1 (+0) */
	mov	@#_pdp_tkind, 8(r2)	/* kind (+8) */
	mov	@#_pdp_tvec, 16(r2)	/* vector (+16) */
	mov	r0, 24(r2)		/* pc (+24) */
	mov	r1, 40(r2)		/* status = PSW (+40) */
1:
	mov	@#_pdp_saved_sp, sp
	mov	@#_pdp_saved_r4, r4
	mov	@#_pdp_saved_r5, r5
	/* Return cleanly with PSW=0 (T=0, priority 0) via RTI */
	clr	-(sp)
	mov	#_pdp_trap_recovered, -(sp)
	rti

_pdp_trap_fatal:
	mov	#99, @#_hdr_done_flag
9:	br	9b

/* --- Internal probe helper: _probe_call(r0=fn) -> r0=0 if OK, 1 if trapped --- */
_probe_call:
	mov	#_pdp_probe_trap, -(sp)
	clr	-(sp)
	mov	r0, -(sp)
	jsr	pc, rt_trap_try
	add	#6, sp
	rts	pc

/* Individual capability probe thunks (each takes unused ctx at 2(sp)) */
_prb_leis:
	clr	r0
	xor	r0, r0
	sxt	r0
	mov	#1, r1
	sob	r1, .
	rts	pc

_prb_mark:
	/* Safe MARK 0 probe: MARK 0 does SP <- PC(=1f); PC <- R5(=2f); R5 <- (1f)+ */
	mov	sp, r1
	mov	r5, r2
	mov	#2f, r5
	mark	0
1:	.word	0x1234
2:	mov	r1, sp
	mov	r2, r5
	rts	pc

_prb_eis:
	mov	#3, r0
	mul	#4, r0
	mov	#1, r1
	ash	#1, r1
	rts	pc

_prb_mxps:
	mfps	r0
	rts	pc

_prb_mfpt:
	clr	r0
	mfpt
	mov	r0, @#_pdp_mfpt_val
	rts	pc

_prb_spl:
	spl	0
	rts	pc

_prb_fis:
	/* FADD r0 on a valid 8-byte stack buffer of zeros */
	clr	-(sp)
	clr	-(sp)
	clr	-(sp)
	clr	-(sp)
	mov	sp, r0
	fadd	r0
	add	#8, sp
	rts	pc

_prb_fp11:
	setf
	clrf	ac0
	cfcc
	rts	pc

_prb_jmp_rn:
	.word	0o000100		/* jmp r0 -> traps to vec 004 or 010 */
	rts	pc

_prb_odd_addr:
	mov	#(_pdp_scratch_buf + 1), r0
	mov	(r0), r1
	rts	pc

/* void rt_detect_cpu(struct og_cpu_info *info) — arg at 2(sp); preserves r4, r5 */
rt_detect_cpu:
	mov	r5, -(sp)
	mov	sp, r5
	mov	r4, -(sp)
	mov	4(r5), r4		/* r4 = struct og_cpu_info * */

	/* Zero first 64 bytes (8 u64s) */
	mov	r4, r1
	mov	#32, r2
1:	clr	(r1)+
	dec	r2
	bne	1b

	/* Start caps = BASE | TRAPS */
	mov	#(CAP_PDP11_BASE | CAP_PDP11_TRAPS), -(sp)	/* -4(r5) = caps */
	clr	-(sp)						/* -6(r5) = quirks */
	mov	#0xffff, @#_pdp_mfpt_val

	/* Probe LEIS */
	mov	#_prb_leis, r0
	jsr	pc, _probe_call
	tst	r0
	bne	2f
	bis	#CAP_PDP11_LEIS, -4(r5)
2:
	/* Probe MARK (NOTE: on T-11 MARK traps vec 010!) */
	mov	#_prb_mark, r0
	jsr	pc, _probe_call
	tst	r0
	bne	3f
	bis	#CAP_PDP11_MARK, -4(r5)
3:
	/* Probe EIS */
	mov	#_prb_eis, r0
	jsr	pc, _probe_call
	tst	r0
	bne	4f
	bis	#CAP_PDP11_EIS, -4(r5)
4:
	/* Probe MXPS */
	mov	#_prb_mxps, r0
	jsr	pc, _probe_call
	tst	r0
	bne	5f
	bis	#CAP_PDP11_MXPS, -4(r5)
5:
	/* Probe MFPT */
	mov	#_prb_mfpt, r0
	jsr	pc, _probe_call
	tst	r0
	bne	6f
	bis	#CAP_PDP11_MFPT, -4(r5)
6:
	/* Probe SPL */
	mov	#_prb_spl, r0
	jsr	pc, _probe_call
	tst	r0
	bne	7f
	bis	#CAP_PDP11_SPL, -4(r5)
7:
	/* Probe FIS */
	mov	#_prb_fis, r0
	jsr	pc, _probe_call
	tst	r0
	bne	8f
	bis	#CAP_PDP11_FIS, -4(r5)
8:
	/* Probe FP11 */
	mov	#_prb_fp11, r0
	jsr	pc, _probe_call
	tst	r0
	bne	9f
	bis	#CAP_PDP11_FP11, -4(r5)
9:
	/* Probe odd-address word trap (App. B Item 15: traps vec 004 on 11/20,34,40,44,45,60,70,J-11; ignored on LSI-11, F-11, T-11) */
	mov	#_prb_odd_addr, r0
	jsr	pc, _probe_call
	tst	r0
	beq	19f
	bis	#CAP_PDP11_ODDT, -4(r5)
19:
	/* --- Probe Appendix B Family Quirks --- */
	/* Quirk 0: MOV R0, (R0)+ writes original R0 or R0+2? */
	mov	#_pdp_scratch_buf, r0
	mov	r0, (r0)+
	cmp	#_pdp_scratch_buf, @#_pdp_scratch_buf
	beq	10f
	bis	#QUIRK_MOV_RN_INC_NEW, -6(r5)
10:
	/* Quirk 1: JMP R0 traps to vector 004 vs 010? */
	mov	#_prb_jmp_rn, r0
	jsr	pc, _probe_call
	cmp	#0o004, @#(_pdp_probe_trap + 16)
	bne	11f
	bis	#QUIRK_JMP_RN_VEC4, -6(r5)
11:
	/* Quirk 2: SWAB preserves V=1 (11/20) vs clears V? */
	mov	#0x1234, r0
	sev
	swab	r0
	bvc	12f
	bis	#QUIRK_SWAB_KEEPS_V, -6(r5)
12:
	/* Quirk 3: JMP (R0)+ jumps to original R0 or R0+2? */
	mov	#13f, r0
	jmp	(r0)+
13:	br	14f			/* original R0 landed here */
	bis	#QUIRK_JMP_INC_NEW, -6(r5) /* R0+2 landed here! */
14:
	/* Store caps (+0), quirks (+8), raw_id0=MFPT (+16), mode=STANDALONE (+32), word_bits=16 (+48) */
	mov	-4(r5), (r4)
	mov	-6(r5), 8(r4)
	mov	@#_pdp_mfpt_val, 16(r4)
	mov	#1, 32(r4)
	mov	#16, 48(r4)

	/* Select arch_name (+64), cpu_name (+66), board_name (+68) */
	mov	#str_arch_pdp11, 64(r4)

	/* Board name from _hdr_board_hint */
	mov	@#_hdr_board_hint, r0
	cmp	#1, r0
	bne	20f
	mov	#str_board_pdp11ub, 68(r4)
	br	23f
20:	cmp	#2, r0
	bne	21f
	mov	#str_board_bk0010, 68(r4)
	br	23f
21:	cmp	#3, r0
	bne	22f
	mov	#str_board_uknc, 68(r4)
	br	23f
22:	mov	#str_board_real, 68(r4)
23:
	/* CPU name: MFPT code first, else board hint / caps */
	mov	@#_pdp_mfpt_val, r0
	bic	#0xff00, r0
	cmp	#1, r0
	bne	30f
	mov	#str_cpu_1144, 66(r4)
	br	39f
30:	cmp	#3, r0
	bne	31f
	mov	#str_cpu_f11, 66(r4)
	br	39f
31:	cmp	#4, r0
	bne	32f
	mov	#str_cpu_t11, 66(r4)
	br	39f
32:	cmp	#5, r0
	bne	33f
	mov	#str_cpu_j11, 66(r4)
	br	39f
33:	cmp	#2, @#_hdr_board_hint
	bne	34f
	mov	#str_cpu_vm1, 66(r4)
	br	39f
34:	cmp	#3, @#_hdr_board_hint
	bne	35f
	mov	#str_cpu_vm2, 66(r4)
	br	39f
35:	bit	#CAP_PDP11_EIS, -4(r5)
	beq	36f
	mov	#str_cpu_eis, 66(r4)
	br	39f
36:	bit	#CAP_PDP11_LEIS, -4(r5)
	beq	37f
	mov	#str_cpu_leis, 66(r4)
	br	39f
37:	mov	#str_cpu_1120, 66(r4)
39:
	mov	-2(r5), r4
	mov	r5, sp
	mov	(sp)+, r5
	rts	pc

.rodata
str_arch_pdp11:   .asciz "pdp11"
str_cpu_1120:     .asciz "pdp11-20"
str_cpu_leis:     .asciz "pdp11-leis"
str_cpu_eis:      .asciz "pdp11-eis"
str_cpu_1144:     .asciz "pdp11-44"
str_cpu_f11:      .asciz "f11"
str_cpu_t11:      .asciz "t11"
str_cpu_j11:      .asciz "j11"
str_cpu_vm1:      .asciz "k1801vm1"
str_cpu_vm2:      .asciz "k1801vm2"
str_board_real:   .asciz "pdp11-dl11"
str_board_pdp11ub:.asciz "mame-pdp11ub"
str_board_bk0010: .asciz "mame-bk0010"
str_board_uknc:   .asciz "mame-uknc"

.bss
.align 1
_pdp_trap_active: .space 2
_pdp_trap_info:   .space 2
_pdp_saved_sp:    .space 2
_pdp_saved_r4:    .space 2
_pdp_saved_r5:    .space 2
_pdp_tvec:        .space 2
_pdp_tkind:       .space 2
_pdp_mfpt_val:    .space 2
_pdp_probe_trap:  .space 64
_pdp_ops_buf:     .space 32
_pdp_scratch_buf: .space 512
.align 1
	.space 1536
_pdp_stack_top:
