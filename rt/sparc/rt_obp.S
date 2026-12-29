/*
 * SPARC standalone OpenBoot PROM (Sun4c / Sun4m) runtime (MIT License).
 *
 * Loaded as Sun a.out OMAGIC (0x01030107) at 0x4000 via `ok boot net`.
 * Receives OpenBoot PROM romvec pointer in %o0; prints via romvec->pv_putchar
 * (OBP v0/v2/v3 compatible) and returns cleanly to the `ok` prompt on exit.
 */

.text
.align 2
.globl _start
_start:
	save	%sp, -128, %sp
.Lobp_pic:
	call	.Lobp_pic + 8
	nop
	set	.Lobp_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	/* Save OBP romvec pointer (%i0) and return frame */
	ldaddr	obp_romvec, %l0
	st	%i0, [%l0]

	/* Populate struct og_rt_ops (40 bytes) */
	ldaddr	obp_ops, %l1
	st	%g0, [%l1 + 0]
	mov	4, %g1			/* OG_FLAG_PRIVILEGED */
	st	%g1, [%l1 + 4]
	st	%g0, [%l1 + 8]
	ldaddr	obp_scratch, %g1
	st	%g1, [%l1 + 12]
	st	%g0, [%l1 + 16]
	set	4096, %g1
	st	%g1, [%l1 + 20]
	ldaddr	obp_putc, %g1
	st	%g1, [%l1 + 24]
	ldaddr	obp_exit, %g1
	st	%g1, [%l1 + 28]
	ldaddr	obp_detect, %g1
	st	%g1, [%l1 + 32]
	st	%g0, [%l1 + 36]		/* trap_try = NULL (keep OBP trap table) */

	mov	%l1, %o0
	ldaddr	og_sparc_suite, %o1
	call	og_run_suite
	nop

	ret
	restore

/* void obp_putc(uint64_t ch) -> %i1 = low 32 bits of ch */
obp_putc:
	save	%sp, -128, %sp
.Lpc_pic:
	call	.Lpc_pic + 8
	nop
	set	.Lpc_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	obp_romvec, %l0
	ld	[%l0], %l0
	tst	%l0
	be	2f
	nop
	/* OBP romvec v0/v2/v3: offset 0x48 = pv_putchar(int ch) (v0) or v2_write */
	ld	[%l0 + 4], %l1		/* pv_romvec_vers */
	cmp	%l1, 2
	bge	1f
	nop
	ld	[%l0 + 0x48], %l2	/* v0 pv_putchar */
	tst	%l2
	be	2f
	mov	%i1, %o0
	jmpl	%l2 + 0, %o7
	nop
	ba	2f
	nop
1:	/* OBP v2/v3: pv_v2devops.v2_write(stdout_ihandle, buf, 1) */
	ld	[%l0 + 0x80], %l2	/* pv_v2bootargs? No: stdout handle at +0x78, v2_write at +0x90 */
	ld	[%l0 + 0x78], %o0	/* *pv_v2devops.v2_stdout */
	ld	[%o0], %o0
	stb	%i1, [%sp + 96]
	add	%sp, 96, %o1
	mov	1, %o2
	ld	[%l0 + 0x90], %l2	/* v2_write */
	tst	%l2
	be	2f
	nop
	jmpl	%l2 + 0, %o7
	nop
2:	ret
	restore

obp_exit:
	save	%sp, -128, %sp
.Lex_pic:
	call	.Lex_pic + 8
	nop
	set	.Lex_pic - _image_start, %g1
	sub	%o7, %g1, %l7
	ldaddr	obp_romvec, %l0
	ld	[%l0], %l0
	tst	%l0
	be	1f
	nop
	ld	[%l0 + 0x74], %l1	/* pv_halt */
	tst	%l1
	be	1f
	nop
	jmpl	%l1 + 0, %o7
	nop
1:	ba	1b
	nop

obp_detect:
	save	%sp, -128, %sp
.Ldt_pic:
	call	.Ldt_pic + 8
	nop
	set	.Ldt_pic - _image_start, %g1
	sub	%o7, %g1, %l7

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

	/* Enable FPU if PSR.EF (0x1000) is set or enableable */
	mov	0x01, %l3		/* CAP_SPARC_V7 */
	set	0x1000, %g1
	andcc	%l1, %g1, %g0
	be	2f
	nop
	or	%l3, 0x02, %l3		/* CAP_SPARC_FPU */
	st	%fsr, [%sp + 96]
	ld	[%sp + 96], %g1
	st	%g1, [%i0 + 28]		/* raw_id1 = FSR */
2:
	/* Check PSR.impl (bits 31..28): TI SuperSPARC/MicroSPARC (4), Fujitsu MB86904 (0, ver>=4), Ross HyperSPARC (1, ver>=14) */
	srl	%l1, 28, %l4
	ldaddr	str_obp_v7, %l5
	cmp	%l4, 4			/* TI MicroSPARC / SuperSPARC */
	bne	3f
	nop
	or	%l3, 0x14, %l3		/* V8_MULDIV | FSQRT */
	ldaddr	str_obp_v8, %l5
	cmp	%l2, 1			/* MicroSPARC I omits FSMULD */
	be	3f
	nop
	or	%l3, 0x08, %l3		/* V8_FSMULD */
3:
	st	%l3, [%i0 + 4]
	mov	1, %g1
	st	%g1, [%i0 + 36]		/* OG_MODE_STANDALONE */
	mov	32, %g1
	st	%g1, [%i0 + 52]
	mov	1, %g1
	st	%g1, [%i0 + 60]		/* endian_be = 1 */
	ldaddr	str_obp_arch, %g1; st %g1, [%i0 + 64]
	st	%l5, [%i0 + 68]
	ldaddr	str_obp_brd, %g1; st %g1, [%i0 + 72]
	ret
	restore

.rodata
.align 2
str_obp_arch:	.asciz "sparc"
str_obp_brd:	.asciz "sun-obp"
str_obp_v7:	.asciz "sparc-v7"
str_obp_v8:	.asciz "sparc-v8"

.bss
.align 3
.globl og_win_ovf_cnt
.globl og_win_unf_cnt
og_win_ovf_cnt:	.space 4
og_win_unf_cnt:	.space 4
obp_romvec:	.space 8
obp_ops:	.space 64
.align 3
obp_scratch:	.space 4096
