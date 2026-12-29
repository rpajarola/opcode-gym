/*
 * Motorola 68000-family POSIX user-mode payload entry stub (MIT License).
 *
 * 100% pure MC68000 entry & detection code; probes 68010/68020/68040/68060
 * and MC68881/68882/68040 FPU capabilities safely via POSIX SIGILL-protected
 * trap_try so opcode-gym-m68k-posix.c runs on Linux/m68k, NetBSD/m68k,
 * OpenBSD/m68k, SunOS 3/4, A/UX, and NeXTSTEP.
 */

.text
.align 2
.globl _start
_start:
	link.w	a6, #0
	movem.l	d2-d7/a2-a5, -(sp)

	/* Copy host struct og_rt_ops (40 bytes) from 8(a6) into m68k_posix_ops */
	movea.l	8(a6), a0
	movea.l	#m68k_posix_ops, a1
	moveq	#9, d0
1:	move.l	(a0)+, (a1)+
	dbf	d0, 1b

	/* Install our M68k capability detector */
	movea.l	#m68k_posix_ops, a2
	move.l	#rt_detect_user, 32(a2)

	move.l	#og_m68k_suite, -(sp)
	move.l	a2, -(sp)
	movea.l	#og_run_suite, a0
	jsr	(a0)
	addq.l	#8, sp

	movem.l	(sp)+, d2-d7/a2-a5
	unlk	a6
	rts

/* Probe thunks */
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

px_run_probe:
	/* a2 = probe fn, d4 = cap bit, d5 = caps, a4 = host trap_try */
	move.l	#px_probe_trap, -(sp)
	move.l	#px_probe_ctx, -(sp)
	move.l	a2, -(sp)
	jsr	(a4)
	adda.l	#12, sp
	tst.l	d1
	bne.s	1f
	or.l	d4, d5
1:	rts

/* void rt_detect_user(struct og_cpu_info *info) -> 4(sp)=info */
rt_detect_user:
	link.w	a6, #0
	movem.l	d2-d7/a2-a5, -(sp)
	movea.l	8(a6), a3

	movea.l	a3, a0
	moveq	#18, d0
1:	clr.l	(a0)+
	dbf	d0, 1b

	movea.l	#m68k_posix_ops, a0
	movea.l	36(a0), a4			/* host trap_try */
	move.l	12(a0), d0			/* host scratch_ptr */
	movea.l	#px_probe_ctx, a1
	clr.l	40(a1)
	move.l	d0, 44(a1)

	moveq	#0, d5
	movea.l	#probe_68010, a2
	moveq	#1, d4
	bsr.w	px_run_probe

	movea.l	#probe_68020, a2
	moveq	#2, d4
	bsr.w	px_run_probe

	btst	#1, d5
	beq.s	.Lpx_no020
	movea.l	#probe_68020_full, a2
	moveq	#4, d4
	bsr.w	px_run_probe

	movea.l	#probe_68040_move16, a2
	moveq	#8, d4
	bsr.w	px_run_probe

	btst	#2, d5
	bne.s	.Lpx_no020
	ori.l	#0x10, d5
.Lpx_no020:

	movea.l	#probe_fpu, a2
	moveq	#0x20, d4
	bsr.w	px_run_probe
	btst	#5, d5
	beq.s	.Lpx_nofpu

	movea.l	#probe_fpu_68881, a2
	moveq	#0x40, d4
	bsr.w	px_run_probe

	movea.l	#probe_fpu_68040, a2
	move.l	#0x80, d4
	bsr.w	px_run_probe
.Lpx_nofpu:

	movea.l	#px_cpu_68000, a0
	btst	#4, d5
	bne.s	.Lpn_060
	btst	#3, d5
	bne.s	.Lpn_040
	btst	#1, d5
	bne.s	.Lpn_020
	btst	#0, d5
	bne.s	.Lpn_010
	bra.s	.Lpn_set
.Lpn_010:
	movea.l	#px_cpu_68010, a0
	bra.s	.Lpn_set
.Lpn_020:
	movea.l	#px_cpu_68020, a0
	btst	#5, d5
	beq.s	.Lpn_set
	movea.l	#px_cpu_68020_fpu, a0
	bra.s	.Lpn_set
.Lpn_040:
	movea.l	#px_cpu_68040, a0
	bra.s	.Lpn_set
.Lpn_060:
	movea.l	#px_cpu_68060, a0
.Lpn_set:

	move.l	d5, 4(a3)
	move.l	#32, 52(a3)
	move.l	#1, 60(a3)
	move.l	#px_arch_m68k, 64(a3)
	move.l	a0, 68(a3)
	move.l	#px_board_posix, 72(a3)

	movem.l	(sp)+, d2-d7/a2-a5
	unlk	a6
	rts

.rodata
.align 2
px_arch_m68k:		.asciz "m68k"
px_board_posix:		.asciz "posix-user"
px_cpu_68000:		.asciz "mc68000"
px_cpu_68010:		.asciz "mc68010"
px_cpu_68020:		.asciz "mc68020"
px_cpu_68020_fpu:	.asciz "mc68020-68881"
px_cpu_68040:		.asciz "mc68040"
px_cpu_68060:		.asciz "mc68060"

.bss
.align 4
m68k_posix_ops:		.zero 40
px_probe_ctx:		.zero 56
px_probe_trap:		.zero 64
