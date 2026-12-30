/*
 * Intel i860 POSIX user-mode payload entry stub (MIT License).
 *
 * Linked at 0x00000000 and embedded in opcode-gym-i860-posix.c for real i860
 * Unix / SVR4 / Mach / NeXTdimension hosts. Relocated at runtime by rt_posix.c;
 * 100% PIC via r15.
 */

.text
.align 2
.globl _start
_start:
	adds	-32, r2, r2
	st.l	r1, 0(r2)
	st.l	r15, 4(r2)
	st.l	r16, 8(r2)		/* save host og_rt_ops * */

	call	1f
	nop
1:	orh	hi16(1b - _image_start), r0, r15
	or	lo16(1b - _image_start), r15, r15
	subu	r1, r15, r15

	/* Copy host struct og_rt_ops (40 bytes) into _px_ops_buf */
	ld.l	8(r2), r28
	ldaddr	r29, _px_ops_buf
	adds	10, r0, r30
2:	ld.l	0(r28), r31
	st.l	r31, 0(r29)
	addu	4, r28, r28
	addu	4, r29, r29
	adds	-1, r30, r30
	btne	0, r30, 2b

	/* Install our user-mode i860 detector */
	ldaddr	r16, _px_ops_buf
	ldaddr	r28, rt_detect_user
	st.l	r28, 32(r16)

	ldaddr	r17, og_i860_suite
	call	og_run_suite
	nop

	ld.l	0(r2), r1
	ld.l	4(r2), r15
	adds	32, r2, r2
	bri	r1
	nop

/* void rt_detect_user(struct og_cpu_info *info) -> r16 = info */
rt_detect_user:
	adds	-16, r2, r2
	st.l	r1, 0(r2)
	st.l	r15, 4(r2)

	call	3f
	nop
3:	orh	hi16(3b - _image_start), r0, r15
	or	lo16(3b - _image_start), r15, r15
	subu	r1, r15, r15

	/* Read user-readable EPSR for PT (1=XR, 2=XP) and stepping */
	ld.c	epsr, r28
	st.l	r28, 16(r16)
	st.l	r0, 20(r16)
	st.l	r0, 24(r16)
	st.l	r0, 28(r16)
	st.l	r0, 8(r16)
	st.l	r0, 12(r16)
	st.l	r0, 32(r16)		/* OG_MODE_USER (0) */
	st.l	r0, 36(r16)
	shr	8, r28, r30
	and	0x1f, r30, r30
	st.l	r30, 40(r16)
	st.l	r0, 44(r16)
	adds	32, r0, r30
	st.l	r30, 48(r16)
	st.l	r0, 52(r16)
	st.l	r0, 56(r16)
	st.l	r0, 60(r16)

	/* User-mode safe caps: BASE(1) | FPU(2) | GFX(4) | DIM(8) = 0x0f */
	adds	0x0f, r0, r30
	ldaddr	r31, str_cpu_i860xr_u
	and	0xff, r28, r29
	btne	2, r29, 4f
	or	0x10, r30, r30
	ldaddr	r31, str_cpu_i860xp_u
4:	st.l	r30, 0(r16)
	st.l	r0, 4(r16)
	st.l	r31, 68(r16)

	ldaddr	r30, str_arch_i860_u
	st.l	r30, 64(r16)
	ldaddr	r30, str_board_posix_u
	st.l	r30, 72(r16)

	ld.l	0(r2), r1
	ld.l	4(r2), r15
	adds	16, r2, r2
	bri	r1
	nop

.rodata
str_arch_i860_u:   .asciz "i860"
str_cpu_i860xr_u:  .asciz "i860xr"
str_cpu_i860xp_u:  .asciz "i860xp"
str_board_posix_u: .asciz "posix-user"

.bss
.align 4
_px_ops_buf:
	.space 64
