/*
 * NS32000 bare-metal standalone runtime for MAME (db32016, ceres1, pc532)
 * and generic flat-RAM boards (MIT License).
 *
 * 100% position-independent: a single flat binary self-relocates at startup
 * and runs identically at any RAM base address (e.g. 0x00008000 on db32016,
 * 0x00e00000 on ceres1, 0x00008000 on pc532).
 *
 * Header layout at _image_start (offset 0):
 *   +0x00: br _start (padded to 8 bytes)
 *   +0x08: reloc_table_off  (patched by tools/build.py)
 *   +0x0c: reloc_count      (patched by tools/build.py)
 *   +0x10: mailbox putc     (byte write tapped by MAME Lua)
 *   +0x14: mailbox exit     (dword write tapped by MAME Lua)
 *   +0x18: mod_addr_hint    (if non-zero, 16-bit MOD entry address < 64K;
 *                            used on ceres1 where RAM is at 0x00e00000 and
 *                            dummy EPROM holds the Module Table at 0x0020)
 *   +0x1c: board_hint       (0=generic, 1=db32016, 2=ceres1, 3=pc532)
 *   +0x20: 16-byte Module Table entry (SB, LB, PB, reserved) when base < 64K
 */

.text
.globl _start

/* Offset 0x00: entry jump */
_hdr_entry:
	br	_start
.org 0x08
_hdr_reloc_off:		.long 0
_hdr_reloc_cnt:		.long 0
_hdr_mbox_putc:		.long 0
_hdr_mbox_exit:		.long 0
_hdr_mod_hint:		.long 0
_hdr_board_hint:	.long 0
/* Offset 0x20: 16-byte Module Table entry (SB, LB, PB, resv) */
_hdr_mod_table:
	.long 0, 0, 0, 0

/*
 * Interrupt Dispatch Table trap entry stubs (offsets ~0x30..0x100, well < 32K
 * so Non-Direct Exception 16-bit PB-relative offsets always fit!).
 */
vec_0:	movqd	0, r0;	br trap_common
vec_1:	movqd	1, r0;	br trap_common
vec_2:	movqd	2, r0;	br trap_common
vec_3:	movqd	3, r0;	br trap_common
vec_4:	movqd	4, r0;	br trap_common
vec_5:	movqd	5, r0;	br trap_common
vec_6:	movqd	6, r0;	br trap_common
vec_7:	movqd	7, r0;	br trap_common
vec_8:	movd	$8, r0;	br trap_common
vec_9:	movd	$9, r0;	br trap_common
vec_10:	movd	$10, r0; br trap_common
vec_11:	movd	$11, r0; br trap_common
vec_12:	movd	$12, r0; br trap_common
vec_13:	movd	$13, r0; br trap_common
vec_14:	movd	$14, r0; br trap_common
vec_15:	movd	$15, r0; br trap_common

_start:
	/* Ensure clean Supervisor mode (SP0, interrupts off, trace off, V off) */
	lprw	psr, $0

	/* Compute runtime base address r6 = &_image_start */
	addr	_image_start(pc), r6

	/* Apply self-relocation table before zeroing BSS */
	movd	8(r6), r2		/* reloc_table_off */
	movd	12(r6), r3		/* reloc_count */
	cmpqd	0, r3
	beq	.Lreloc_done
	addd	r6, r2			/* r2 = &relocs[0] */
.Lreloc_loop:
	movd	0(r2), r4		/* offset within image */
	addd	r6, r4			/* address of 32-bit pointer to fix */
	addd	r6, 0(r4)		/* *ptr += base */
	addqd	4, r2
	acbd	-1, r3, .Lreloc_loop
.Lreloc_done:

	/* Zero BSS (_bss_start .. _bss_end) */
	addr	_bss_start(pc), r2
	addr	_bss_end(pc), r3
.Lbss_loop:
	cmpd	r2, r3
	bhs	.Lbss_done
	movqd	0, 0(r2)
	addqd	4, r2
	br	.Lbss_loop
.Lbss_done:

	/* Set up Supervisor Stack Pointer (SP0) and User Stack Pointer (SP1)
	 * Universal NS32016/NS32032/NS32532 sequence (LPRD USP is NS32532-only). */
	addr	_og_stack_top(pc), r0
	lprd	sp, r0
	addr	_og_ustack_top(pc), r1
	bispsrw	$0x0200
	lprd	sp, r1
	bicpsrw	$0x0200

	/* Save runtime image base & publish console buffer address at +0x10 */
	movd	r6, _og_base(pc)
	addr	_og_con_buf(pc), r0
	movd	r0, 16(r6)
	movqd	0, 20(r6)

	/* Set up Module Table & INTBASE for Non-Direct Exception traps (CFG.DE=0) */
	movd	24(r6), r5		/* _hdr_mod_hint */
	cmpqd	0, r5
	bne	.Lmod_ready
	/* Default: use embedded Module Table at _image_start + 0x20 */
	addr	_hdr_mod_table(pc), r5
	movd	r6, 0(r5)		/* SB = base */
	movqd	0, 4(r5)		/* LB = 0 */
	movd	r6, 8(r5)		/* PB = base */
	movqd	0, 12(r5)
.Lmod_ready:
	lprw	mod, r5
	lprd	sb, r6

	/* Populate 16-entry Interrupt Dispatch Table: entry = (mod16) | (vec_off << 16) */
	addr	_og_idt(pc), r2
	addr	_vec_off_tbl(pc), r3
	movd	$16, r4
	movzwd	r5, r5			/* r5 = mod16 */
.Lidt_loop:
	movd	0(r3), r0		/* 32-bit offset of vec_N from _image_start */
	lshd	$16, r0
	ord	r5, r0
	movd	r0, 0(r2)
	addqd	4, r2
	addqd	4, r3
	acbd	-1, r4, .Lidt_loop

	addr	_og_idt(pc), r0
	lprd	intbase, r0

	/* Enable FPU in CFG (safe even if FPU absent; we probe it under trap_try) */
	setcfg	[f]

	/* Populate struct og_rt_ops in BSS */
	addr	_og_rt_ops(pc), r4
	movqd	4, 0(r4)		/* flags.lo = OG_FLAG_PRIVILEGED */
	movqd	0, 4(r4)
	addr	_og_scratch(pc), r0
	movd	r0, 8(r4)		/* scratch_ptr.lo */
	movqd	0, 12(r4)
	movd	$4096, 16(r4)		/* scratch_size.lo */
	movqd	0, 20(r4)
	addr	rt_putc(pc), r0;	movd r0, 24(r4)
	addr	rt_exit(pc), r0;	movd r0, 28(r4)
	addr	rt_detect(pc), r0;	movd r0, 32(r4)
	addr	rt_trap_try(pc), r0;	movd r0, 36(r4)

	/* Call og_run_suite(&rt_ops, &og_ns32k_suite) */
	addr	og_ns32k_suite(pc), r0
	movd	r0, tos
	movd	r4, tos
	bsr	og_run_suite
	adjspb	$-8

	/* Exit via mailbox */
	movd	r1, tos
	movd	r0, tos
	bsr	rt_exit
	adjspb	$-8
.Lhalt:
	br	.Lhalt

/* Vector offsets relative to _image_start (non-relocatable differences) */
.align 2
_vec_off_tbl:
	.long vec_0  - _image_start
	.long vec_1  - _image_start
	.long vec_2  - _image_start
	.long vec_3  - _image_start
	.long vec_4  - _image_start
	.long vec_5  - _image_start
	.long vec_6  - _image_start
	.long vec_7  - _image_start
	.long vec_8  - _image_start
	.long vec_9  - _image_start
	.long vec_10 - _image_start
	.long vec_11 - _image_start
	.long vec_12 - _image_start
	.long vec_13 - _image_start
	.long vec_14 - _image_start
	.long vec_15 - _image_start

/*
 * Common trap handler (r0 = vector 0..15).
 * On entry (Non-Direct Exception mode, SP0):
 *   0(sp) = 32-bit return PC
 *   4(sp) = 16-bit saved MOD
 *   6(sp) = 16-bit saved PSR
 */
trap_common:
	movd	0(sp), r1		/* saved PC */
	movzwd	6(sp), r2		/* saved PSR */
	adjspb	$-8			/* pop trap frame from SP0 */

	/* Check if inside rt_trap_try */
	cmpqd	0, _og_trap_active(pc)
	beq	.Ltrap_unhandled

	movqd	0, _og_trap_active(pc)
	movd	_og_trap_info(pc), r3	/* struct og_trap_info * */
	cmpqd	0, r3
	beq	.Ltrap_longjmp

	/* occurred = 1 */
	movqd	1, 0(r3)
	movqd	0, 4(r3)
	/* vector = r0 */
	movd	r0, 16(r3)
	movqd	0, 20(r3)
	/* pc = r1 */
	movd	r1, 24(r3)
	movqd	0, 28(r3)
	/* status = saved PSR */
	movd	r2, 40(r3)
	movqd	0, 44(r3)

	/* Map NS32k vector -> OG_TRAP_* kind */
	movqd	7, r4			/* default OG_TRAP_OTHER */
	cmpqd	3, r0			/* FPU/SLAVE */
	beq	.Lkind_fpu
	cmpqd	6, r0			/* DVZ */
	beq	.Lkind_arith
	cmpqd	7, r0			/* FLG */
	beq	.Lkind_arith
	cmpd	$13, r0			/* OVF */
	beq	.Lkind_arith
	cmpqd	4, r0			/* ILL */
	beq	.Lkind_priv
	cmpd	$10, r0			/* UND */
	beq	.Lkind_ill
	cmpqd	2, r0			/* ABT */
	beq	.Lkind_mem
	br	.Lkind_store
.Lkind_fpu:
	/* Save FSR in extra0 for FPU trap diagnostics */
	sfsr	48(r3)
	movqd	0, 52(r3)
.Lkind_arith:
	movqd	1, r4			/* OG_TRAP_ARITH */
	br	.Lkind_store
.Lkind_priv:
	movqd	6, r4			/* OG_TRAP_PRIV */
	br	.Lkind_store
.Lkind_ill:
	movqd	2, r4			/* OG_TRAP_ILLEGAL */
	br	.Lkind_store
.Lkind_mem:
	movqd	5, r4			/* OG_TRAP_MEM */
.Lkind_store:
	movd	r4, 8(r3)
	movqd	0, 12(r3)

.Ltrap_longjmp:
	/* Restore clean Supervisor PSR, FP, and SP0 saved by rt_trap_try */
	lprw	psr, $0
	movd	_og_trap_fp(pc), r0
	lprd	fp, r0
	movd	_og_trap_sp(pc), r0
	lprd	sp, r0
	/* Ensure FPU stays enabled in CFG if a test cleared it */
	cmpqd	0, _og_has_fpu(pc)
	beq	1f
	setcfg	[f]
1:
	movqd	1, r0			/* return 1 (trapped) */
	movqd	0, r1
	exit	[r3, r4, r5, r6, r7]
	ret	0

.Ltrap_unhandled:
	/* Unexpected fatal trap: emit '!' and exit(99) */
	movd	$0x21, tos
	movqd	0, tos
	/* note: putc takes u64 -> push hi=0 then lo='!' */
	adjspb	$-8
	movqd	0, tos
	movd	$0x21, tos
	bsr	rt_putc
	adjspb	$-8
	movqd	0, tos
	movd	$99, tos
	bsr	rt_exit
	br	.Lhalt

/* void rt_putc(uint64_t ch) -> 8(fp)=ch_lo
 * Appends to 8 KB RAM console buffer (_hdr_con_ptr at +0x10, _hdr_con_len at +0x14). */
rt_putc:
	enter	[], 0
	movd	_og_base(pc), r1
	movd	20(r1), r0		/* current length */
	andd	$0x7fffffff, r0
	cmpd	r0, $8192
	bhs	1f
	movd	16(r1), r2		/* buffer ptr */
	movb	8(fp), 0(r2)[r0:b]
	addqd	1, r0
	movd	r0, 20(r1)
1:
	exit	[]
	ret	0

/* void rt_exit(uint64_t code) -> sets bit 31 of _hdr_con_len (+0x14) to signal done */
rt_exit:
	enter	[], 0
	movd	_og_base(pc), r1
	ord	$0x80000000, 20(r1)
	exit	[]
	ret	0

/*
 * uint64_t rt_trap_try(og_eval_fn fn, struct og_eval_ctx *ctx, struct og_trap_info *trap)
 *   8(fp)  = fn
 *   12(fp) = ctx
 *   16(fp) = trap
 */
rt_trap_try:
	enter	[r3, r4, r5, r6, r7], 0
	/* Zero struct og_trap_info (64 bytes) if non-NULL */
	movd	16(fp), r3
	movd	r3, _og_trap_info(pc)
	cmpqd	0, r3
	beq	.Ltt_nozero
	movd	$16, r4
.Ltt_zloop:
	movqd	0, 0(r3)
	addqd	4, r3
	acbd	-1, r4, .Ltt_zloop
.Ltt_nozero:
	/* Save FP and SP0 for trap longjmp */
	sprd	fp, r0
	movd	r0, _og_trap_fp(pc)
	sprd	sp, r0
	movd	r0, _og_trap_sp(pc)
	movqd	1, _og_trap_active(pc)

	/* Invoke fn(ctx) */
	movd	12(fp), tos
	movd	8(fp), r2
	jsr	0(r2)
	adjspb	$-4

	/* Returned normally without trapping */
	movqd	0, _og_trap_active(pc)
	movqd	0, r0
	movqd	0, r1
	exit	[r3, r4, r5, r6, r7]
	ret	0

/* ---- Hardware capability probes (run via rt_trap_try) ---- */

/* Probe NS32081/NS32381 FPU presence: SFSR r0 */
_probe_fpu:
	enter	[], 0
	setcfg	[f]
	sfsr	r0
	exit	[]
	ret	0

/* Probe NS32381 FPU via official FSR[16] RMB (Register Model Bit):
 * 0 on NS32081 (4x64b even pairs), 1 on NS32381 (8x64b f0..f7).
 * Executes one benign double op first so MAME's ns32381 refreshes FSR.RMB. */
_probe_32381:
	enter	[], 0
	lfsr	$0
	movdl	$1, f0
	sfsr	r0
	movd	r0, _og_probe_val(pc)
	exit	[]
	ret	0

/* Probe NS32532 via SPRD CFG (traps UND on NS32016/NS32032, succeeds on NS32532). */
_probe_32532_cfg:
	enter	[], 0
	sprd	cfg, r0
	movd	r0, _og_probe_val(pc)
	exit	[]
	ret	0

/* Helper: call rt_trap_try(fn) -> r0 = 1 if succeeded (no trap), 0 if trapped;
 * r1 = trap vector if trapped. */
_run_probe:
	enter	[], 64			/* 64-byte local og_trap_info at -64(fp) */
	addr	-64(fp), r0
	movd	r0, tos			/* arg2: trap */
	movqd	0, tos			/* arg1: ctx = NULL */
	movd	8(fp), tos		/* arg0: fn */
	bsr	rt_trap_try
	adjspb	$-12
	cmpqd	0, r0
	beq	1f
	/* Trapped */
	movqd	0, r0
	movd	-48(fp), r1		/* trap.vector at +16 */
	exit	[]
	ret	0
1:
	movqd	1, r0
	movqd	0, r1
	exit	[]
	ret	0

/*
 * void rt_detect(struct og_cpu_info *info)
 *
 * Capability bits (arch/ns32k):
 *   bit 0 (0x01): CAP_NS32K_BASE
 *   bit 1 (0x02): CAP_NS32K_FPU   (NS32081 / NS32381)
 *   bit 2 (0x04): CAP_NS32381     (NS32381 extended FPU + f0..f7 doubles)
 *   bit 3 (0x08): CAP_NS32532     (NS32532: PSR[V]/OVF, SPRD CFG, CINV, DE)
 *   bit 4 (0x10): CAP_NS32K_TRAPS (INTBASE trap dispatch working)
 *   bit 5 (0x20): CAP_NS32K_PRIV  (Supervisor mode + PSR[U] ILL trap)
 */
rt_detect:
	enter	[r3, r4, r5], 0
	movd	8(fp), r3		/* r3 = info */
	/* Base caps = BASE (1) | TRAPS (0x10) | PRIV (0x20) = 0x31 */
	movd	$0x31, r4

	/* 1. Probe FPU */
	addr	_probe_fpu(pc), r0
	movd	r0, tos
	bsr	_run_probe
	adjspb	$-4
	cmpqd	0, r0
	beq	.Ldet_no_fpu
	ord	$0x02, r4		/* CAP_NS32K_FPU */
	movqd	1, _og_has_fpu(pc)

	/* 2. Probe NS32381 via FSR[16] RMB bit */
	addr	_probe_32381(pc), r0
	movd	r0, tos
	bsr	_run_probe
	adjspb	$-4
	cmpqd	0, r0
	beq	.Ldet_no_fpu
	movd	_og_probe_val(pc), r0
	tbitd	$16, r0			/* FSR.RMB == 1 -> NS32381 */
	bfc	.Ldet_no_fpu
	ord	$0x04, r4		/* CAP_NS32381 */
.Ldet_no_fpu:

	/* 3. Probe NS32532 via SPRD CFG (traps UND on NS32016/NS32032) */
	addr	_probe_32532_cfg(pc), r0
	movd	r0, tos
	bsr	_run_probe
	adjspb	$-4
	cmpqd	0, r0
	beq	.Ldet_no_532
	ord	$0x08, r4		/* CAP_NS32532 */
.Ldet_no_532:

	/* Populate struct og_cpu_info */
	movd	r4, 0(r3);	movqd 0, 4(r3)		/* caps */
	movqd	0, 8(r3);	movqd 0, 12(r3)		/* quirks */
	/* raw_id0 = CFG (read via sprd cfg if NS32532, else 0xf2 if FPU else 0xf0) */
	movd	r4, r0
	andd	$0x08, r0
	cmpqd	0, r0
	beq	1f
	sprd	cfg, r0
	br	2f
1:
	movd	$0xf0, r0
	cmpqd	0, _og_has_fpu(pc)
	beq	2f
	ord	$0x02, r0
2:
	movd	r0, 16(r3);	movqd 0, 20(r3)		/* raw_id0 */
	movqd	0, 24(r3);	movqd 0, 28(r3)		/* raw_id1 */
	movqd	1, 32(r3);	movqd 0, 36(r3)		/* mode = OG_MODE_STANDALONE */
	movqd	0, 40(r3);	movqd 0, 44(r3)		/* mask_rev */
	movd	$32, 48(r3);	movqd 0, 52(r3)		/* word_bits = 32 */
	movqd	0, 56(r3);	movqd 0, 60(r3)		/* endian_be = 0 (LE) */

	addr	str_arch_ns32k(pc), r0
	movd	r0, 64(r3)				/* arch_name */

	/* Select cpu_name and board_name using board_hint + live probes */
	movd	_og_base(pc), r5
	movd	28(r5), r5				/* _hdr_board_hint */
	cmpqd	1, r5
	beq	.Lbrd_db32016
	cmpqd	2, r5
	beq	.Lbrd_ceres1
	cmpqd	3, r5
	beq	.Lbrd_pc532

	/* Generic hardware: choose CPU name from probes */
	addr	str_board_generic(pc), r0
	movd	r0, 72(r3)
	movd	r4, r0
	andd	$0x08, r0
	cmpqd	0, r0
	beq	3f
	addr	str_cpu_32532(pc), r0
	br	4f
3:
	addr	str_cpu_32032(pc), r0
4:
	movd	r0, 68(r3)
	br	.Ldet_done

.Lbrd_db32016:
	addr	str_cpu_32016(pc), r0;	movd r0, 68(r3)
	addr	str_board_db32016(pc), r0; movd r0, 72(r3)
	br	.Ldet_done
.Lbrd_ceres1:
	addr	str_cpu_32032(pc), r0;	movd r0, 68(r3)
	addr	str_board_ceres1(pc), r0; movd r0, 72(r3)
	br	.Ldet_done
.Lbrd_pc532:
	addr	str_cpu_32532(pc), r0;	movd r0, 68(r3)
	addr	str_board_pc532(pc), r0; movd r0, 72(r3)

.Ldet_done:
	exit	[r3, r4, r5]
	ret	0

.rodata
str_arch_ns32k:		.asciz "ns32k"
str_cpu_32016:		.asciz "ns32016+ns32081"
str_cpu_32032:		.asciz "ns32032+ns32081"
str_cpu_32532:		.asciz "ns32532+ns32381"
str_board_db32016:	.asciz "mame-db32016"
str_board_ceres1:	.asciz "mame-ceres1"
str_board_pc532:	.asciz "mame-pc532"
str_board_generic:	.asciz "standalone"

.bss
.align 4
_og_base:		.space 4
_og_has_fpu:		.space 4
_og_probe_val:		.space 4
_og_trap_active:	.space 4
_og_trap_info:		.space 4
_og_trap_fp:		.space 4
_og_trap_sp:		.space 4
.align 4
_og_rt_ops:		.space 64
.align 4
_og_idt:		.space 64
.align 4
_og_con_buf:		.space 8192
.align 4
_og_scratch:		.space 4096
.align 4
_og_ustack_bot:		.space 1024
_og_ustack_top:
.align 4
_og_stack_bot:		.space 8192
_og_stack_top:
