/*
 * Native 64-bit SPARC V9 (LP64, BIAS=2047) POSIX user-mode payload entry stub
 * (MIT License).
 *
 * Portable across 64-bit Solaris, NetBSD/sparc64, OpenBSD/sparc64, and
 * Linux/sparc64 on UltraSPARC I/II/III/IV/T1/T2 and Fujitsu SPARC64.
 */

.text
.align 2
.globl _start
_start:
	save	%sp, -256, %sp
.Lpx64_pic:
	call	.Lpx64_pic + 8
	nop
	set	.Lpx64_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	s64_posix_ops, %l0
	mov	0, %l1
1:	ldx	[%i0 + %l1], %g1
	stx	%g1, [%l0 + %l1]
	add	%l1, 8, %l1
	cmp	%l1, 56
	bl	%xcc, 1b
	nop

	ldaddr	rt_detect_user64, %g1
	stx	%g1, [%l0 + 40]

	mov	%l0, %o0
	ldaddr	og_sparc64_suite, %o1
	call	og_run_suite
	nop

	mov	%o0, %i0
	ret
	restore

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
.Lrp64_pic:
	call	.Lrp64_pic + 8
	nop
	set	.Lrp64_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	ldaddr	s64_posix_ops, %l0
	ldx	[%l0 + 48], %l1		/* host trap_try */
	ldx	[%l0 + 8], %g1		/* scratch_ptr */
	stx	%g1, [%sp + 2047 + 240 + 40]
	mov	%i0, %o0
	add	%sp, 2047 + 240, %o1
	add	%sp, 2047 + 304, %o2
	jmpl	%l1 + 0, %o7
	nop
	cmp	%o0, 0
	mov	0, %i0
	move	%xcc, 1, %i0
	ret
	restore

rt_detect_user64:
	save	%sp, -256, %sp
.Ldu64_pic:
	call	.Ldu64_pic + 8
	nop
	set	.Ldu64_pic - _image_start, %g1
	sub	%o7, %g1, %l7

	mov	0, %l0
1:	stx	%g0, [%i0 + %l0]
	add	%l0, 8, %l0
	cmp	%l0, 88
	bl	%xcc, 1b
	nop

	mov	0x07, %l2
	ldaddr	str_u64_v9, %l3

	ldaddr	probe64_popc, %o0
	call	run_probe64; nop
	brz	%o0, 2f; nop
	or	%l2, 0x08, %l2
2:	ldaddr	probe64_vis1, %o0
	call	run_probe64; nop
	brz	%o0, 3f; nop
	or	%l2, 0x10, %l2
	ldaddr	str_u64_us1, %l3
3:	ldaddr	probe64_vis2, %o0
	call	run_probe64; nop
	brz	%o0, 4f; nop
	or	%l2, 0x20, %l2
	ldaddr	str_u64_us3, %l3
4:	ldaddr	probe64_quad, %o0
	call	run_probe64; nop
	brz	%o0, 5f; nop
	or	%l2, 0x40, %l2
5:
	stx	%l2, [%i0 + 0]
	mov	64, %g1; stx %g1, [%i0 + 48]
	mov	1, %g1;  stx %g1, [%i0 + 56]
	ldaddr	str_u64_arch, %g1; stx %g1, [%i0 + 64]
	stx	%l3, [%i0 + 72]
	ldaddr	str_u64_brd, %g1;  stx %g1, [%i0 + 80]
	ret
	restore

.rodata
.align 2
str_u64_arch:	.asciz "sparc64"
str_u64_brd:	.asciz "posix64-user"
str_u64_v9:	.asciz "sparc64-v9"
str_u64_us1:	.asciz "ultrasparc-vis1"
str_u64_us3:	.asciz "ultrasparc-vis2"

.bss
.align 3
s64_posix_ops:	.space 64
