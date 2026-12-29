/*
 * Bare-metal Sun4c SPARCstation 1 (MAME `sun4_60`, SPARC V7) runtime
 * (MIT License).
 *
 * Linked at VA 0x00000000 and loaded as the 128 KiB PROM image `ss1v29.rom`.
 * Layout:
 *   0x00000000 .. 0x00000FFF: 4 KiB SPARC V7 Trap Table (TBR = 0x00000000)
 *     - tt=0x00 (Reset): jumps to _start (initializes Sun4c MMU, copies
 *       PROM via ASI 9 to 512 KiB RAM at VA 0x00000000, disables boot mode!)
 *     - tt=0x05 (Window Overflow) & tt=0x06 (Window Underflow): full real
 *       SPARC register-window spill/fill handlers supporting NWINS=7 or 8!
 *     - All other hardware/software traps (tt=0x01..0xFF): dispatch to
 *       _trap_common for rt_trap_try recovery!
 *   0x00070000 .. 0x0007DFFF: 56 KiB console output ring buffer
 *   0x0007E000:               initial Supervisor stack top
 *   0x0007F000:               MAME Lua header: [0]=con_ptr, [4]=con_len, [8]=done
 */

.text
.align 2
/* =========================================================================
 * 4 KiB SPARC V7 Trap Table (256 entries x 16 bytes = 0x1000 bytes)
 * ========================================================================= */
_trap_table:
	/* tt=0x00: Reset */
	ba	_start
	nop
	nop
	nop
	/* tt=0x01: instruction_access_exception */
	ba	_trap_common; mov 0x01, %l3; nop; nop
	/* tt=0x02: illegal_instruction */
	ba	_trap_common; mov 0x02, %l3; nop; nop
	/* tt=0x03: privileged_instruction */
	ba	_trap_common; mov 0x03, %l3; nop; nop
	/* tt=0x04: fp_disabled */
	ba	_trap_common; mov 0x04, %l3; nop; nop
	/* tt=0x05: window_overflow */
	ba	_win_overflow; nop; nop; nop
	/* tt=0x06: window_underflow */
	ba	_win_underflow; nop; nop; nop
	/* tt=0x07: mem_address_not_aligned */
	ba	_trap_common; mov 0x07, %l3; nop; nop
	/* tt=0x08: fp_exception */
	ba	_trap_common; mov 0x08, %l3; nop; nop
	/* tt=0x09: data_access_exception */
	ba	_trap_common; mov 0x09, %l3; nop; nop
	/* tt=0x0a: tag_overflow */
	ba	_trap_common; mov 0x0a, %l3; nop; nop
	/* tt=0x0b..0x29 */
	.org 0x02a0
	/* tt=0x2a: division_by_zero */
	ba	_trap_common; mov 0x2a, %l3; nop; nop
	/* tt=0x2b..0x87 */
	.org 0x0880
	/* tt=0x88: TA 8 software trap test */
	ba	_trap_common; mov 0x88, %l3; nop; nop
	/* tt=0x89..0xFF */
	.org 0x1000

.globl _start
_start:
	/* Disable traps while initializing Sun4c MMU */
	rd	%psr, %g1
	andn	%g1, 0x20, %g1		/* ET = 0 */
	wr	%g1, 0, %psr
	nop; nop; nop

	/* 1. Sun4c MMU: Context = 0 (ASI=2, addr=0x30000000) */
	set	0x30000000, %g1
	stba	%g0, [%g1] 2

	/* 2. Map 512 KiB at VA 0x00000000..0x0007FFFF (2 segments: PMEG 0 and PMEG 1) */
	stba	%g0, [%g0] 3		/* VA 0x00000000 -> PMEG 0 */
	set	0x00040000, %g1
	mov	1, %g2
	stba	%g2, [%g1] 3		/* VA 0x00040000 -> PMEG 1 */

	/* 3. Populate 128 4KiB PTEs (VA 0x00000000..0x0007F000 -> phys RAM PFN 0..127) */
	set	0xf0000000, %g2		/* V=1, W=1, S=1, Type=0 (RAM), PFN=0 */
	mov	0, %g3
	mov	128, %g4
	set	4096, %g5
1:	sta	%g2, [%g3] 4
	add	%g2, 1, %g2
	add	%g3, %g5, %g3
	subcc	%g4, 1, %g4
	bne	1b
	nop

	/* 4. Copy entire 128 KiB PROM image (ASI 9) into RAM at 0x00000000 (ASI 11) */
	mov	0, %g1
	set	131072, %g2
2:	lda	[%g1] 9, %g3
	st	%g3, [%g1]
	add	%g1, 4, %g1
	cmp	%g1, %g2
	bl	2b
	nop

	/* 5. Turn OFF Sun4c Boot Mode (System Enable Reg bit 0 = NOT_BOOT at ASI 2, 0x40000000) */
	set	0x40000000, %g1
	mov	1, %g2
	stba	%g2, [%g1] 2
	nop; nop; nop

	/* 6. Zero BSS + console header (0x7F000) */
	set	0x0007f000, %g1
	set	0x00070000, %g2
	st	%g2, [%g1 + 0]		/* con_ptr = 0x70000 */
	st	%g0, [%g1 + 4]		/* con_len = 0 */
	st	%g0, [%g1 + 8]		/* done_flag = 0 */

	/* 7. Auto-detect NWINS via WIM bitmask (write -1, read back, count 1-bits) */
	set	0xffffffff, %g1
	wr	%g1, 0, %wim
	nop; nop; nop
	rd	%wim, %g2
	mov	0, %g3
3:	andcc	%g2, 1, %g0
	be	4f
	nop
	add	%g3, 1, %g3
	ba	3b
	srl	%g2, 1, %g2
4:	set	mame_nwins, %g4
	st	%g3, [%g4]		/* NWINS (7 or 8) */

	/* 8. Set TBR = 0x00000000, CWP = 0, WIM = (1 << 1) = 2, PSR.EF=1, PSR.S=1, PSR.ET=1, PIL=15 */
	wr	%g0, 0, %tbr
	mov	2, %g1			/* WIM = bit 1 (window 1 invalid -> 6/7 usable windows) */
	wr	%g1, 0, %wim
	set	0x00001fe0, %g1		/* EF=1 (0x1000) | PIL=15 (0x0f00) | S=1 (0x80) | PS=1 (0x40) | ET=1 (0x20) | CWP=0 */
	wr	%g1, 0, %psr
	nop; nop; nop

	/* 9. Set stack pointer & PIC base %l7 = 0 */
	set	0x0007e000, %sp
	mov	%sp, %fp
	mov	0, %l7

	/* Populate struct og_rt_ops (40 bytes) */
	set	mame_ops, %l0
	st	%g0, [%l0 + 0]
	mov	4, %g1			/* OG_FLAG_PRIVILEGED */
	st	%g1, [%l0 + 4]
	st	%g0, [%l0 + 8]
	set	mame_scratch, %g1
	st	%g1, [%l0 + 12]
	st	%g0, [%l0 + 16]
	set	4096, %g1
	st	%g1, [%l0 + 20]
	set	rt_putc, %g1
	st	%g1, [%l0 + 24]
	set	rt_exit, %g1
	st	%g1, [%l0 + 28]
	set	rt_detect, %g1
	st	%g1, [%l0 + 32]
	set	rt_trap_try, %g1
	st	%g1, [%l0 + 36]

	mov	%l0, %o0
	set	og_sparc_suite, %o1
	call	og_run_suite
	nop

	call	rt_exit
	nop

/* =========================================================================
 * Real SPARC V7 Hardware Register-Window Overflow (tt=0x05) & Underflow (tt=0x06)
 * ========================================================================= */
_win_overflow:
	/* Trap entered with CWP = (CWP_before_save - 1). Rotate WIM right by 1 mod NWINS! */
	mov	%g1, %l5		/* save %g1, %g2 in trap window locals */
	mov	%g2, %l6
	set	mame_nwins, %g1
	ld	[%g1], %g1		/* g1 = NWINS */
	sub	%g1, 1, %g2		/* g2 = NWINS - 1 */
	rd	%wim, %l3
	srl	%l3, 1, %l4
	sll	%l3, %g2, %g2		/* bit 0 wraps to bit (NWINS - 1) */
	or	%l4, %g2, %l4		/* new WIM */
	/* Also mask to NWINS bits */
	mov	1, %g2
	sll	%g2, %g1, %g2
	sub	%g2, 1, %g2
	and	%l4, %g2, %l4
	/* Increment overflow counter for supervisor test verification */
	set	og_win_ovf_cnt, %g1
	ld	[%g1], %g2
	add	%g2, 1, %g2
	st	%g2, [%g1]
	/* Enter the window to spill (one more save) */
	save
	wr	%g0, 0, %wim		/* temporarily clear WIM while spilling */
	nop; nop; nop
	std	%l0, [%sp + 0]
	std	%l2, [%sp + 8]
	std	%l4, [%sp + 16]
	std	%l6, [%sp + 24]
	std	%i0, [%sp + 32]
	std	%i2, [%sp + 40]
	std	%i4, [%sp + 48]
	std	%i6, [%sp + 56]
	restore				/* back to trap window */
	wr	%l4, 0, %wim		/* install rotated WIM */
	nop; nop; nop
	mov	%l5, %g1
	mov	%l6, %g2
	jmp	%l1			/* re-execute trapping SAVE! */
	rett	%l2

_win_underflow:
	/* Rotate WIM left by 1 mod NWINS and fill the target window! */
	mov	%g1, %l5
	mov	%g2, %l6
	set	mame_nwins, %g1
	ld	[%g1], %g1
	sub	%g1, 1, %g2
	rd	%wim, %l3
	sll	%l3, 1, %l4
	srl	%l3, %g2, %g2		/* bit (NWINS - 1) wraps to bit 0 */
	or	%l4, %g2, %l4
	mov	1, %g2
	sll	%g2, %g1, %g2
	sub	%g2, 1, %g2
	and	%l4, %g2, %l4
	set	og_win_unf_cnt, %g1
	ld	[%g1], %g2
	add	%g2, 1, %g2
	st	%g2, [%g1]
	wr	%l4, 0, %wim
	nop; nop; nop
	restore				/* back to trapping window */
	restore				/* into window to refill! */
	ldd	[%sp + 0], %l0
	ldd	[%sp + 8], %l2
	ldd	[%sp + 16], %l4
	ldd	[%sp + 24], %l6
	ldd	[%sp + 32], %i0
	ldd	[%sp + 40], %i2
	ldd	[%sp + 48], %i4
	ldd	[%sp + 56], %i6
	save
	save				/* back to trap window */
	mov	%l5, %g1
	mov	%l6, %g2
	jmp	%l1			/* re-execute trapping RESTORE! */
	rett	%l2

/* =========================================================================
 * Common Hardware/Software Trap Handler (%l1=PC, %l2=nPC, %l3=tt)
 * ========================================================================= */
_trap_common:
	set	mame_trap_state, %l4
	ld	[%l4 + 16], %l5		/* trap_active */
	cmp	%l5, 0
	be	.Ltc_halt
	nop
	st	%g0, [%l4 + 16]		/* trap_active = 0 */

	ld	[%l4 + 12], %l6		/* trap_info */
	cmp	%l6, 0
	be	.Ltc_resume
	nop
	mov	1, %l5
	st	%l5, [%l6 + 4]		/* occurred = 1 */
	st	%l3, [%l6 + 20]		/* vector = tt */
	st	%l1, [%l6 + 28]		/* pc = trapped PC */
	rd	%psr, %l5
	st	%l5, [%l6 + 44]		/* status = PSR */

	/* Classify SPARC tt -> OG_TRAP_* */
	mov	7, %l5			/* OG_TRAP_OTHER */
	cmp	%l3, 0x0a		/* tag_overflow -> ARITH (1) */
	be	.Ltc_k; mov 1, %l5
	cmp	%l3, 0x2a		/* div0 -> ARITH (1) */
	be	.Ltc_k; mov 1, %l5
	cmp	%l3, 0x08		/* fp_exception -> ARITH (1) */
	be	.Ltc_k; mov 1, %l5
	cmp	%l3, 0x02		/* illegal_instruction -> ILLEGAL (2) */
	be	.Ltc_k; mov 2, %l5
	cmp	%l3, 0x07		/* mem_address_not_aligned -> UNALIGN (3) */
	be	.Ltc_k; mov 3, %l5
	cmp	%l3, 0x04		/* fp_disabled -> FEN (4) */
	be	.Ltc_k; mov 4, %l5
	cmp	%l3, 0x09		/* data_access_exception -> MEM (5) */
	be	.Ltc_k; mov 5, %l5
	cmp	%l3, 0x03		/* privileged_instruction -> PRIV (6) */
	be	.Ltc_k; mov 6, %l5
	mov	7, %l5
.Ltc_k:
	st	%l5, [%l6 + 12]		/* kind */

.Ltc_resume:
	/* Ensure PSR.EF=1, PSR.S=1, PSR.PS=1 so RETT returns cleanly to supervisor mode with FPU on! */
	rd	%psr, %l5
	set	0x000010c0, %l6		/* EF=1 | S=1 | PS=1 */
	or	%l5, %l6, %l5
	wr	%l5, 0, %psr
	nop; nop; nop
	set	_trap_recover, %l1
	add	%l1, 4, %l2
	jmp	%l1
	rett	%l2

.Ltc_halt:
	ba	.Ltc_halt
	nop

/* Runs with ET=1 in supervisor mode right after RETT from _trap_common */
_trap_recover:
	/* Restore clean WIM & CWP from saved rt_trap_try state! */
	set	mame_trap_state, %g2
	ld	[%g2 + 20], %g3		/* saved PSR (with original CWP & EF=1 & ET=1) */
	andn	%g3, 0x20, %g4		/* temporarily ET=0 while restoring CWP & WIM */
	wr	%g4, 0, %psr
	nop; nop; nop
	ld	[%g2 + 24], %g4		/* saved WIM */
	wr	%g4, 0, %wim
	nop; nop; nop
	wr	%g3, 0, %psr		/* re-enable ET=1 at exact original CWP! */
	nop; nop; nop
	ld	[%g2 + 0], %sp
	ld	[%g2 + 4], %fp
	ld	[%g2 + 8], %i7
	mov	0, %i0
	mov	1, %i1
	ret
	restore

/* =========================================================================
 * Runtime ops: rt_putc, rt_exit, rt_trap_try, rt_detect
 * ========================================================================= */
rt_putc:
	save	%sp, -96, %sp
	set	0x0007f000, %l0
	ld	[%l0 + 4], %l1		/* con_len */
	set	56000, %l2
	cmp	%l1, %l2
	bge	1f
	nop
	ld	[%l0 + 0], %l3		/* con_ptr */
	stb	%i1, [%l3 + %l1]
	add	%l1, 1, %l1
	st	%l1, [%l0 + 4]
1:	ret
	restore

rt_exit:
	save	%sp, -96, %sp
	set	0x0007f000, %l0
	mov	1, %g1
	st	%g1, [%l0 + 8]		/* done_flag = 1 */
1:	ba	1b
	nop

rt_trap_try:
	save	%sp, -128, %sp
	cmp	%i2, 0
	be	1f
	nop
	mov	0, %l0
2:	st	%g0, [%i2 + %l0]
	add	%l0, 4, %l0
	cmp	%l0, 64
	bl	2b
	nop
1:	set	mame_trap_state, %l1
	st	%sp, [%l1 + 0]
	st	%fp, [%l1 + 4]
	st	%i7, [%l1 + 8]
	st	%i2, [%l1 + 12]
	rd	%psr, %g1
	st	%g1, [%l1 + 20]
	rd	%wim, %g1
	st	%g1, [%l1 + 24]
	mov	1, %g1
	st	%g1, [%l1 + 16]		/* trap_active = 1 */

	mov	%i1, %o0
	jmpl	%i0 + 0, %o7
	nop

	set	mame_trap_state, %l1
	st	%g0, [%l1 + 16]
	mov	0, %i0
	mov	0, %i1
	ret
	restore

rt_detect:
	save	%sp, -128, %sp
	mov	0, %l0
1:	st	%g0, [%i0 + %l0]
	add	%l0, 4, %l0
	cmp	%l0, 80
	bl	1b
	nop

	rd	%psr, %l1
	st	%l1, [%i0 + 20]		/* raw_id0 = PSR */
	srl	%l1, 24, %l2
	and	%l2, 0xf, %l2
	st	%l2, [%i0 + 44]		/* mask_rev = PSR.ver */
	st	%fsr, [%sp + 96]
	ld	[%sp + 96], %g1
	st	%g1, [%i0 + 28]		/* raw_id1 = FSR */

	/* Base: V7 (1) | FPU (2) | TRAPS (0x40) | SUP (0x80) = 0xc3 */
	mov	0xc3, %l3
	/* Probe FSQRTs safely via rt_trap_try */
	set	mame_probe_fsqrt, %o0
	set	mame_probe_ctx, %o1
	set	mame_scratch, %g1
	st	%g1, [%o1 + 44]
	set	mame_probe_trap, %o2
	call	rt_trap_try
	nop
	cmp	%o1, 0
	bne	2f
	nop
	or	%l3, 0x10, %l3		/* CAP_SPARC_V8_FSQRT */
2:
	st	%l3, [%i0 + 4]
	mov	1, %g1
	st	%g1, [%i0 + 36]		/* OG_MODE_STANDALONE */
	mov	32, %g1
	st	%g1, [%i0 + 52]
	mov	1, %g1
	st	%g1, [%i0 + 60]		/* endian_be = 1 */
	set	str_m_arch, %g1; st %g1, [%i0 + 64]
	set	str_m_cpu, %g1;  st %g1, [%i0 + 68]
	set	str_m_brd, %g1;  st %g1, [%i0 + 72]
	ret
	restore

mame_probe_fsqrt:
	ld	[%o0 + 44], %g1
	st	%g0, [%g1]
	ld	[%g1], %f0
	fsqrts	%f0, %f2
	retl
	nop

.rodata
.align 2
str_m_arch:	.asciz "sparc"
str_m_cpu:	.asciz "mb86901-v7"
str_m_brd:	.asciz "mame-sun4_60"

.bss
.align 3
.globl mame_nwins
.globl og_win_ovf_cnt
.globl og_win_unf_cnt
mame_nwins:	.space 4
og_win_ovf_cnt:	.space 4
og_win_unf_cnt:	.space 4
mame_trap_state:.space 32
mame_ops:	.space 64
mame_probe_ctx:	.space 64
mame_probe_trap:.space 64
.align 3
mame_scratch:	.space 4096
