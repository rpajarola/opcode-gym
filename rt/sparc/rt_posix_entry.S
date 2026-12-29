/*
 * SPARC 32-bit POSIX user-mode payload entry stub (MIT License).
 *
 * 100% pure SPARC V7 entry & detection code; probes V8/FSMULD/FSQRT/V9
 * capabilities safely via POSIX SIGILL-protected trap_try so the same
 * opcode-gym-sparc-posix.c runs on SunOS 4, Solaris, NetBSD/sparc,
 * OpenBSD/sparc, and Linux/sparc across SPARC V7, V8, and UltraSPARC V8+.
 */

.text
.align 2
.globl _start
_start:
	save	%sp, -128, %sp
.Lpx_pic:
	call	.Lpx_pic + 8
	nop
	set	.Lpx_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	/* Copy host og_rt_ops (40 bytes) from %i0 into sparc_posix_ops */
	ldaddr	sparc_posix_ops, %l0
	mov	0, %l1
1:	ld	[%i0 + %l1], %g1
	st	%g1, [%l0 + %l1]
	add	%l1, 4, %l1
	cmp	%l1, 40
	bl	1b
	nop

	/* Install our SPARC capability detector */
	ldaddr	rt_detect_user, %g1
	st	%g1, [%l0 + 32]

	mov	%l0, %o0
	ldaddr	og_sparc_suite, %o1
	call	og_run_suite
	nop

	mov	%o0, %i0
	mov	%o1, %i1
	ret
	restore

/* Probe thunks (each pure leaf; triggers SIGILL if unsupported) */
probe_v8_mul:
	umul	%g0, %g0, %g1
	retl
	nop

probe_v8_fsmuld:
	ld	[%o0 + 44], %g1
	st	%g0, [%g1]
	ld	[%g1], %f0
	fsmuld	%f0, %f0, %f2
	retl
	nop

probe_v8_fsqrt:
	ld	[%o0 + 44], %g1
	st	%g0, [%g1]
	ld	[%g1], %f0
	fsqrts	%f0, %f2
	retl
	nop

probe_v9_mulx:
	mulx	%g0, %g0, %g1
	retl
	nop

probe_sparclite:
	divscc	%g0, %g0, %g1
	retl
	nop

probe_leon3_casa:
	ld	[%o0 + 44], %g1
	st	%g0, [%g1]
	casa	[%g1] 10, %g0, %g0
	retl
	nop

probe_vis1:
	fzero	%f0
	retl
	nop

probe_vis2:
	bmask	%g0, %g0, %g0
	retl
	nop

probe_fpu_quad:
	ld	[%o0 + 44], %g1
	st	%g0, [%g1 + 0]; st %g0, [%g1 + 4]
	ldd	[%g1], %f0; ldd [%g1], %f2
	ldd	[%g1], %f4; ldd [%g1], %f6
	faddq	%f0, %f4, %f8
	retl
	nop

/* run_probe(%o0=probe_fn) -> %o0 = 1 if ok, 0 if SIGILL */
run_probe:
	save	%sp, -192, %sp
.Lrp_pic:
	call	.Lrp_pic + 8
	nop
	set	.Lrp_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	sparc_posix_ops, %l0
	ld	[%l0 + 36], %l1		/* trap_try */
	/* Prepare minimal ctx at [%sp + 96] with scratch at offset +44 */
	ld	[%l0 + 12], %g1		/* scratch_ptr lo */
	st	%g0, [%sp + 96 + 40]
	st	%g1, [%sp + 96 + 44]
	mov	%i0, %o0
	add	%sp, 96, %o1		/* ctx */
	add	%sp, 144, %o2		/* trap_info */
	jmpl	%l1 + 0, %o7
	nop
	/* trap_try returns (hi=%o0, lo=%o1): 0 = no trap, 1 = trapped */
	cmp	%o1, 0
	be	1f
	mov	1, %i0
	mov	0, %i0
1:	ret
	restore

rt_detect_user:
	save	%sp, -128, %sp
.Ldu_pic:
	call	.Ldu_pic + 8
	nop
	set	.Ldu_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	/* Zero struct og_cpu_info (80 bytes) */
	mov	0, %l0
1:	st	%g0, [%i0 + %l0]
	add	%l0, 4, %l0
	cmp	%l0, 80
	bl	1b
	nop

	/* Start with CAP_SPARC_V7 (1) | CAP_SPARC_FPU (2) | CAP_SPARC_TRAPS (0x40) */
	mov	0x43, %l2
	ldaddr	str_cpu_v7, %l3

	ldaddr	probe_v8_mul, %o0
	call	run_probe
	nop
	cmp	%o0, 0
	be	2f
	nop
	or	%l2, 0x04, %l2		/* CAP_SPARC_V8_MULDIV */
	ldaddr	str_cpu_v8, %l3
2:
	ldaddr	probe_v8_fsmuld, %o0
	call	run_probe
	nop
	cmp	%o0, 0
	be	3f
	nop
	or	%l2, 0x08, %l2		/* CAP_SPARC_V8_FSMULD */
3:
	ldaddr	probe_v8_fsqrt, %o0
	call	run_probe
	nop
	cmp	%o0, 0
	be	4f
	nop
	or	%l2, 0x10, %l2		/* CAP_SPARC_V8_FSQRT */
4:
	ldaddr	probe_v9_mulx, %o0
	call	run_probe
	nop
	cmp	%o0, 0
	be	5f
	nop
	or	%l2, 0x20, %l2		/* CAP_SPARC_V9 */
	ldaddr	str_cpu_v9, %l3
	ldaddr	probe_vis1, %o0
	call	run_probe; nop
	cmp	%o0, 0; be 51f; nop
	set	0x0400, %g1; or %l2, %g1, %l2
51:	ldaddr	probe_vis2, %o0
	call	run_probe; nop
	cmp	%o0, 0; be 6f; nop
	set	0x0800, %g1; or %l2, %g1, %l2
	ba	6f
	nop
5:	ldaddr	probe_sparclite, %o0
	call	run_probe; nop
	cmp	%o0, 0; be 52f; nop
	set	0x0100, %g1; or %l2, %g1, %l2
	ldaddr	str_cpu_slite, %l3
52:	ldaddr	probe_leon3_casa, %o0
	call	run_probe; nop
	cmp	%o0, 0; be 6f; nop
	set	0x0200, %g1; or %l2, %g1, %l2
	ldaddr	str_cpu_leon3, %l3
6:	ldaddr	probe_fpu_quad, %o0
	call	run_probe; nop
	cmp	%o0, 0; be 7f; nop
	set	0x1000, %g1; or %l2, %g1, %l2
7:
	st	%l2, [%i0 + 4]		/* caps lo */
	mov	32, %g1
	st	%g1, [%i0 + 52]		/* word_bits = 32 */
	mov	1, %g1
	st	%g1, [%i0 + 60]		/* endian_be = 1 */
	ldaddr	str_arch_sparc, %g1
	st	%g1, [%i0 + 64]
	st	%l3, [%i0 + 68]
	ldaddr	str_brd_posix, %g1
	st	%g1, [%i0 + 72]
	ret
	restore

.rodata
.align 2
str_arch_sparc:	.asciz "sparc"
str_brd_posix:	.asciz "posix-user"
str_cpu_v7:	.asciz "sparc-v7"
str_cpu_v8:	.asciz "sparc-v8"
str_cpu_slite:	.asciz "sparclite"
str_cpu_leon3:	.asciz "leon3-v8e"
str_cpu_v9:	.asciz "sparc-v8plus"

.bss
.align 3
.globl og_win_ovf_cnt
.globl og_win_unf_cnt
og_win_ovf_cnt:		.space 4
og_win_unf_cnt:		.space 4
sparc_posix_ops:	.space 64
