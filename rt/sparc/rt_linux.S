/*
 * SPARC 32-bit Linux user-mode static ELF runtime (MIT License).
 *
 * Uses raw Linux/sparc32 syscalls (`ta 0x10`: SYS_exit=1, SYS_write=4,
 * SYS_rt_sigaction=102) and SPARC window-flushing signal recovery (`ta 3`).
 * Runs identically under qemu-sparc (V7 / MicroSPARC / SuperSPARC / LEON3),
 * qemu-sparc32plus (UltraSPARC V8+/V9), and real Linux/sparc.
 */

.text
.align 2
.globl _start
_start:
	save	%sp, -128, %sp
.Llnx_pic:
	call	.Llnx_pic + 8
	nop
	set	.Llnx_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	/* Install signal handlers for SPARC Linux signals:
	 * SIGILL(4), SIGTRAP(5), SIGEMT(7), SIGFPE(8), SIGBUS(10), SIGSEGV(11) */
	ldaddr	lnx_sa_buf, %l0
	ldaddr	lnx_sig_handler, %g1
	st	%g1, [%l0 + 0]		/* sa_handler */
	mov	0x20, %g1		/* SA_NODEFER on SPARC Linux */
	st	%g1, [%l0 + 4]		/* sa_flags */
	st	%g0, [%l0 + 8]		/* sa_restorer */
	st	%g0, [%l0 + 12]		/* sa_mask hi */
	st	%g0, [%l0 + 16]		/* sa_mask lo */

	ldaddr	lnx_sig_list, %l1
.Lsig_lp:
	ld	[%l1], %o0
	cmp	%o0, 0
	be	.Lsig_done
	nop
	mov	%l0, %o1		/* act */
	mov	0, %o2			/* oldact */
	mov	0, %o3			/* restorer */
	mov	8, %o4			/* sigsetsize */
	mov	102, %g1		/* SYS_rt_sigaction */
	ta	0x10
	ba	.Lsig_lp
	add	%l1, 4, %l1
.Lsig_done:

	/* Populate struct og_rt_ops (40 bytes) */
	ldaddr	lnx_ops_buf, %l2
	st	%g0, [%l2 + 0]
	st	%g0, [%l2 + 4]
	st	%g0, [%l2 + 8]
	ldaddr	lnx_scratch_buf, %g1
	st	%g1, [%l2 + 12]
	st	%g0, [%l2 + 16]
	set	4096, %g1
	st	%g1, [%l2 + 20]
	ldaddr	rt_putc, %g1
	st	%g1, [%l2 + 24]
	ldaddr	rt_exit, %g1
	st	%g1, [%l2 + 28]
	ldaddr	rt_detect_cpu, %g1
	st	%g1, [%l2 + 32]
	ldaddr	rt_trap_try, %g1
	st	%g1, [%l2 + 36]

	mov	%l2, %o0
	ldaddr	og_sparc_suite, %o1
	call	og_run_suite
	nop

	/* rt_exit(uint64_t code = (%o0, %o1)) */
	call	rt_exit
	nop

/* void rt_putc(uint64_t ch) -> %i1 = low 32 bits */
rt_putc:
	save	%sp, -128, %sp
.Lpc_pic:
	call	.Lpc_pic + 8
	nop
	set	.Lpc_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	lnx_outpos, %l0
	ld	[%l0], %l1
	ldaddr	lnx_outbuf, %l2
	stb	%i1, [%l2 + %l1]
	add	%l1, 1, %l1
	st	%l1, [%l0]

	cmp	%i1, 10
	be	1f
	nop
	cmp	%l1, 512
	bl	2f
	nop
1:	call	rt_flush
	nop
2:	ret
	restore

rt_flush:
	save	%sp, -128, %sp
.Lfl_pic:
	call	.Lfl_pic + 8
	nop
	set	.Lfl_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	lnx_outpos, %l0
	ld	[%l0], %o2
	cmp	%o2, 0
	be	1f
	nop
	mov	1, %o0			/* stdout */
	ldaddr	lnx_outbuf, %o1
	mov	4, %g1			/* SYS_write */
	ta	0x10
	st	%g0, [%l0]
1:	ret
	restore

rt_exit:
	save	%sp, -128, %sp
	call	rt_flush
	nop
	mov	%i1, %o0
	mov	1, %g1			/* SYS_exit */
	ta	0x10
1:	ba	1b
	nop

/*
 * uint64_t rt_trap_try(og_eval_fn fn, struct og_eval_ctx *ctx, struct og_trap_info *trap)
 *   %i0 = fn, %i1 = ctx, %i2 = trap
 */
rt_trap_try:
	save	%sp, -128, %sp
.Ltt_pic:
	call	.Ltt_pic + 8
	nop
	set	.Ltt_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	/* Zero struct og_trap_info (64 bytes) if non-NULL */
	cmp	%i2, 0
	be	.Ltt_nz
	nop
	mov	0, %l0
1:	st	%g0, [%i2 + %l0]
	add	%l0, 4, %l0
	cmp	%l0, 64
	bl	1b
	nop
.Ltt_nz:
	ldaddr	lnx_trap_state, %l1
	st	%sp, [%l1 + 0]
	st	%fp, [%l1 + 4]
	st	%i7, [%l1 + 8]
	st	%i2, [%l1 + 12]
	mov	1, %g1
	st	%g1, [%l1 + 16]		/* trap_active = 1 */

	/* Flush caller's window onto stack so signal recovery `restore` is always valid */
	ta	3

	mov	%i1, %o0
	jmpl	%i0 + 0, %o7
	nop

	/* Returned normally without trapping */
	ldaddr	lnx_trap_state, %l1
	st	%g0, [%l1 + 16]
	mov	0, %i0
	mov	0, %i1
	ret
	restore

/* Signal handler: %o0 = signum */
lnx_sig_handler:
	ta	3			/* ST_FLUSH_WINDOWS */
	mov	%o0, %g5		/* save signum across PIC call */
.Lsh_pic:
	call	.Lsh_pic + 8
	nop
	set	.Lsh_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	lnx_trap_state, %g2
	ld	[%g2 + 16], %g3		/* trap_active */
	cmp	%g3, 0
	be	.Lsh_fatal
	nop
	st	%g0, [%g2 + 16]

	ld	[%g2 + 12], %g4		/* trap_info */
	cmp	%g4, 0
	be	.Lsh_resume
	nop
	mov	1, %g1
	st	%g1, [%g4 + 4]		/* occurred = 1 */
	st	%g5, [%g4 + 20]		/* vector = signum */

	/* Classify SPARC Linux signum -> OG_TRAP_* */
	mov	7, %g1			/* OG_TRAP_OTHER */
	cmp	%g5, 8			/* SIGFPE -> ARITH (1) */
	be	.Lsh_set
	mov	1, %g1
	cmp	%g5, 7			/* SIGEMT (tag_overflow on SPARC!) -> ARITH (1) */
	be	.Lsh_set
	mov	1, %g1
	cmp	%g5, 4			/* SIGILL -> ILLEGAL (2) */
	be	.Lsh_set
	mov	2, %g1
	cmp	%g5, 10			/* SIGBUS -> UNALIGN (3) */
	be	.Lsh_set
	mov	3, %g1
	cmp	%g5, 11			/* SIGSEGV -> MEM (5) */
	be	.Lsh_set
	mov	5, %g1
	mov	7, %g1
.Lsh_set:
	st	%g1, [%g4 + 12]		/* kind */

.Lsh_resume:
	/* Restore rt_trap_try window SP/FP/I7 and return (0, 1) to rt_trap_try's caller! */
	ld	[%g2 + 0], %sp
	ld	[%g2 + 4], %fp
	ld	[%g2 + 8], %i7
	mov	0, %i0
	mov	1, %i1
	ret
	restore

.Lsh_fatal:
	mov	99, %o0
	mov	1, %g1
	ta	0x10

/* Capability probes (pure leaf, trigger SIGILL if unsupported) */
probe_v8_mul:
	umul	%g0, %g0, %g1
	retl
	nop

probe_v8_fsmuld:
	ld	[%o0 + 44], %g1		/* scratch lo */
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
	save	%sp, -224, %sp
.Lrp_pic:
	call	.Lrp_pic + 8
	nop
	set	.Lrp_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	lnx_scratch_buf, %g1
	st	%g0, [%sp + 96 + 40]
	st	%g1, [%sp + 96 + 44]
	mov	%i0, %o0
	add	%sp, 96, %o1
	add	%sp, 152, %o2
	call	rt_trap_try
	nop
	cmp	%o1, 0
	be	1f
	mov	1, %i0
	mov	0, %i0
1:	ret
	restore

rt_detect_cpu:
	save	%sp, -128, %sp
.Ldc_pic:
	call	.Ldc_pic + 8
	nop
	set	.Ldc_pic - _image_start, %g1
	sub	%o7, %g1, %l7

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
	/* Probe VIS 1 & VIS 2 on V9 */
	ldaddr	probe_vis1, %o0
	call	run_probe; nop
	cmp	%o0, 0; be 51f; nop
	set	0x0400, %g1; or %l2, %g1, %l2	/* CAP_SPARC_VIS1 */
51:	ldaddr	probe_vis2, %o0
	call	run_probe; nop
	cmp	%o0, 0; be 6f; nop
	set	0x0800, %g1; or %l2, %g1, %l2	/* CAP_SPARC_VIS2 */
	ba	6f
	nop
5:	/* Non-V9: probe SPARClite (DIVScc) & LEON3 (CASA ASI 10) */
	ldaddr	probe_sparclite, %o0
	call	run_probe; nop
	cmp	%o0, 0; be 52f; nop
	set	0x0100, %g1; or %l2, %g1, %l2	/* CAP_SPARC_SPARCLITE */
	ldaddr	str_cpu_slite, %l3
52:	ldaddr	probe_leon3_casa, %o0
	call	run_probe; nop
	cmp	%o0, 0; be 6f; nop
	set	0x0200, %g1; or %l2, %g1, %l2	/* CAP_SPARC_LEON3 */
	ldaddr	str_cpu_leon3, %l3
6:	/* Probe 128-bit Quad FPU on all CPUs */
	ldaddr	probe_fpu_quad, %o0
	call	run_probe; nop
	cmp	%o0, 0; be 7f; nop
	set	0x1000, %g1; or %l2, %g1, %l2	/* CAP_SPARC_FPU_QUAD */
7:
	st	%l2, [%i0 + 4]
	mov	32, %g1
	st	%g1, [%i0 + 52]
	mov	1, %g1
	st	%g1, [%i0 + 60]		/* endian_be = 1 */
	ldaddr	str_arch_sparc, %g1; st %g1, [%i0 + 64]
	st	%l3, [%i0 + 68]
	ldaddr	str_brd_linux, %g1; st %g1, [%i0 + 72]
	ret
	restore

.rodata
.align 2
lnx_sig_list:
	.word 4, 5, 7, 8, 10, 11, 0
str_arch_sparc:	.asciz "sparc"
str_brd_linux:	.asciz "linux-user"
str_cpu_v7:	.asciz "sparc-v7"
str_cpu_v8:	.asciz "sparc-v8"
str_cpu_slite:	.asciz "sparclite"
str_cpu_leon3:	.asciz "leon3-v8e"
str_cpu_v9:	.asciz "sparc-v8plus"

.bss
.align 3
.globl og_win_ovf_cnt
.globl og_win_unf_cnt
og_win_ovf_cnt:	.space 4
og_win_unf_cnt:	.space 4
lnx_sa_buf:	.space 32
lnx_trap_state:	.space 32
lnx_outpos:	.space 8
lnx_ops_buf:	.space 64
.align 3
lnx_outbuf:	.space 1024
.align 3
lnx_scratch_buf:.space 4096
