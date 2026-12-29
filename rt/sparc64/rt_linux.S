/*
 * Native 64-bit SPARC V9 (LP64, BIAS=2047) Linux user-mode static ELF64 runtime
 * (MIT License).
 *
 * Uses raw Linux/sparc64 syscalls (`ta 0x6d`: SYS_exit=1, SYS_write=4,
 * SYS_rt_sigaction=102) and FLUSHW window-safe signal recovery.
 * Runs directly under qemu-sparc64 (UltraSPARC I/III/T1/T2, Fujitsu SPARC64 V)
 * and real 64-bit Linux/sparc64.
 */

.text
.align 2
.globl _start
_start:
	save	%sp, -256, %sp
.Ls64_pic:
	call	.Ls64_pic + 8
	nop
	set	.Ls64_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	/* Install signal handlers for SPARC64 Linux signals:
	 * SIGILL(4), SIGTRAP(5), SIGEMT(7), SIGFPE(8), SIGBUS(10), SIGSEGV(11) */
	ldaddr	s64_sa_buf, %l0
	ldaddr	s64_sig_handler, %g1
	stx	%g1, [%l0 + 0]		/* sa_handler */
	mov	0x20, %g1		/* SA_NODEFER on SPARC64 Linux */
	stx	%g1, [%l0 + 8]		/* sa_flags */
	stx	%g0, [%l0 + 16]		/* sa_restorer */
	stx	%g0, [%l0 + 24]		/* sa_mask */

	ldaddr	s64_sig_list, %l1
.Lsig_lp:
	lduw	[%l1], %o0
	brz	%o0, .Lsig_done
	nop
	mov	%l0, %o1
	mov	0, %o2
	mov	0, %o3
	mov	8, %o4
	mov	102, %g1		/* SYS_rt_sigaction */
	ta	0x6d
	ba	.Lsig_lp
	add	%l1, 4, %l1
.Lsig_done:

	/* Populate struct og_rt_ops (56 bytes, ptr_size=8) */
	ldaddr	s64_ops_buf, %l2
	stx	%g0, [%l2 + 0]		/* flags = 0 */
	ldaddr	s64_scratch_buf, %g1
	stx	%g1, [%l2 + 8]		/* scratch_ptr */
	set	4096, %g1
	stx	%g1, [%l2 + 16]		/* scratch_size */
	ldaddr	rt_putc, %g1
	stx	%g1, [%l2 + 24]		/* putc */
	ldaddr	rt_exit, %g1
	stx	%g1, [%l2 + 32]		/* exit */
	ldaddr	rt_detect_cpu, %g1
	stx	%g1, [%l2 + 40]		/* detect */
	ldaddr	rt_trap_try, %g1
	stx	%g1, [%l2 + 48]		/* trap_try */

	mov	%l2, %o0
	ldaddr	og_sparc64_suite, %o1
	call	og_run_suite
	nop

	call	rt_exit
	nop

rt_putc:
	save	%sp, -256, %sp
.Lpc_pic:
	call	.Lpc_pic + 8
	nop
	set	.Lpc_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	s64_outpos, %l0
	ldx	[%l0], %l1
	ldaddr	s64_outbuf, %l2
	stb	%i0, [%l2 + %l1]
	add	%l1, 1, %l1
	stx	%l1, [%l0]

	cmp	%i0, 10
	be	%xcc, 1f
	nop
	cmp	%l1, 512
	bl	%xcc, 2f
	nop
1:	call	rt_flush
	nop
2:	ret
	restore

rt_flush:
	save	%sp, -256, %sp
.Lfl_pic:
	call	.Lfl_pic + 8
	nop
	set	.Lfl_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	s64_outpos, %l0
	ldx	[%l0], %o2
	brz	%o2, 1f
	nop
	mov	1, %o0
	ldaddr	s64_outbuf, %o1
	mov	4, %g1			/* SYS_write */
	ta	0x6d
	stx	%g0, [%l0]
1:	ret
	restore

rt_exit:
	save	%sp, -256, %sp
	call	rt_flush
	nop
	mov	%i0, %o0
	mov	1, %g1			/* SYS_exit */
	ta	0x6d
1:	ba	1b
	nop

/* uint64_t rt_trap_try(fn=%i0, ctx=%i1, trap=%i2) */
rt_trap_try:
	save	%sp, -256, %sp
.Ltt_pic:
	call	.Ltt_pic + 8
	nop
	set	.Ltt_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	brz	%i2, .Ltt_nz
	nop
	mov	0, %l0
1:	stx	%g0, [%i2 + %l0]
	add	%l0, 8, %l0
	cmp	%l0, 64
	bl	%xcc, 1b
	nop
.Ltt_nz:
	ldaddr	s64_trap_state, %l1
	stx	%sp, [%l1 + 0]
	stx	%fp, [%l1 + 8]
	stx	%i7, [%l1 + 16]
	stx	%i2, [%l1 + 24]
	mov	1, %g1
	stx	%g1, [%l1 + 32]		/* trap_active = 1 */
	flushw

	mov	%i1, %o0
	jmpl	%i0 + 0, %o7
	nop

	ldaddr	s64_trap_state, %l1
	stx	%g0, [%l1 + 32]
	mov	0, %i0
	ret
	restore

s64_sig_handler:
	flushw
	mov	%o0, %g5		/* signum */
.Lsh_pic:
	call	.Lsh_pic + 8
	nop
	set	.Lsh_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	s64_trap_state, %g2
	ldx	[%g2 + 32], %g3
	brz	%g3, .Lsh_fatal
	nop
	stx	%g0, [%g2 + 32]

	ldx	[%g2 + 24], %g4
	brz	%g4, .Lsh_resume
	nop
	mov	1, %g1
	stx	%g1, [%g4 + 0]		/* occurred = 1 */
	stx	%g5, [%g4 + 16]		/* vector = signum */

	mov	7, %g1
	cmp	%g5, 8;  move %xcc, 1, %g1	/* SIGFPE -> ARITH */
	cmp	%g5, 7;  move %xcc, 1, %g1	/* SIGEMT -> ARITH */
	cmp	%g5, 4;  move %xcc, 2, %g1	/* SIGILL -> ILLEGAL */
	cmp	%g5, 10; move %xcc, 3, %g1	/* SIGBUS -> UNALIGN */
	cmp	%g5, 11; move %xcc, 5, %g1	/* SIGSEGV -> MEM */
	stx	%g1, [%g4 + 8]		/* kind */

.Lsh_resume:
	ldx	[%g2 + 0], %sp
	ldx	[%g2 + 8], %fp
	ldx	[%g2 + 16], %i7
	mov	1, %i0
	ret
	restore

.Lsh_fatal:
	mov	99, %o0
	mov	1, %g1
	ta	0x6d

/* Capability probes */
probe64_popc:
	popc	%g0, %g1
	retl
	nop

probe64_vis1:
	fzero	%f0
	retl
	nop

probe64_vis2:
	bmask	%g0, %g0, %g0
	retl
	nop

probe64_quad:
	ldx	[%o0 + 40], %g1
	stx	%g0, [%g1]
	ldd	[%g1], %f0; ldd [%g1], %f2
	ldd	[%g1], %f4; ldd [%g1], %f6
	faddq	%f0, %f4, %f8
	retl
	nop

run_probe64:
	save	%sp, -384, %sp
.Lrp_pic:
	call	.Lrp_pic + 8
	nop
	set	.Lrp_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	/* ctx at %sp + 2047 + 240, trap_info at %sp + 2047 + 304 */
	ldaddr	s64_scratch_buf, %g1
	stx	%g1, [%sp + 2047 + 240 + 40]
	mov	%i0, %o0
	add	%sp, 2047 + 240, %o1
	add	%sp, 2047 + 304, %o2
	call	rt_trap_try
	nop
	cmp	%o0, 0
	mov	0, %i0
	move	%xcc, 1, %i0
	ret
	restore

rt_detect_cpu:
	save	%sp, -256, %sp
.Ldc_pic:
	call	.Ldc_pic + 8
	nop
	set	.Ldc_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	mov	0, %l0
1:	stx	%g0, [%i0 + %l0]
	add	%l0, 8, %l0
	cmp	%l0, 88
	bl	%xcc, 1b
	nop

	/* Base: V9 (1) | FPU (2) | TRAPS (4) = 0x07 */
	mov	0x07, %l2
	ldaddr	str_cpu_v9, %l3

	ldaddr	probe64_popc, %o0
	call	run_probe64; nop
	brz	%o0, 2f; nop
	or	%l2, 0x08, %l2		/* CAP_V9_POPC */
2:	ldaddr	probe64_vis1, %o0
	call	run_probe64; nop
	brz	%o0, 3f; nop
	or	%l2, 0x10, %l2		/* CAP_V9_VIS1 */
	ldaddr	str_cpu_us1, %l3
3:	ldaddr	probe64_vis2, %o0
	call	run_probe64; nop
	brz	%o0, 4f; nop
	or	%l2, 0x20, %l2		/* CAP_V9_VIS2 */
	ldaddr	str_cpu_us3, %l3
4:	ldaddr	probe64_quad, %o0
	call	run_probe64; nop
	brz	%o0, 5f; nop
	or	%l2, 0x40, %l2		/* CAP_V9_QUAD */
5:
	stx	%l2, [%i0 + 0]
	mov	64, %g1; stx %g1, [%i0 + 48]	/* word_bits = 64 */
	mov	1, %g1;  stx %g1, [%i0 + 56]	/* endian_be = 1 */
	ldaddr	str_arch_s64, %g1; stx %g1, [%i0 + 64]
	stx	%l3, [%i0 + 72]
	ldaddr	str_brd_lnx, %g1;  stx %g1, [%i0 + 80]
	ret
	restore

.rodata
.align 2
s64_sig_list:
	.word 4, 5, 7, 8, 10, 11, 0
str_arch_s64:	.asciz "sparc64"
str_brd_lnx:	.asciz "linux64-user"
str_cpu_v9:	.asciz "sparc64-v9"
str_cpu_us1:	.asciz "ultrasparc-vis1"
str_cpu_us3:	.asciz "ultrasparc-vis2"

.bss
.align 3
s64_sa_buf:	.space 64
s64_trap_state:	.space 64
s64_outpos:	.space 8
s64_ops_buf:	.space 64
.align 3
s64_outbuf:	.space 1024
.align 3
s64_scratch_buf:.space 4096
