/*
 * Motorola 68000-family Linux user-mode static ELF32 runtime (MIT License).
 *
 * Uses raw Linux/m68k syscalls (`trap #0`: SYS_exit=1, SYS_write=4,
 * SYS_rt_sigaction=174) and SA_NODEFER signal recovery.
 * Uses ONLY classic MC68000 instructions in the runtime itself so the exact
 * same binary runs under qemu-m68k across m68000, m68010, m68020, m68030,
 * m68040, and m68060, as well as real Linux/m68k hardware.
 */

.text
.align 2
.globl _start
_start:
	/* Install signal handlers for Linux/m68k signals:
	 * SIGILL(4), SIGTRAP(5), SIGBUS(7), SIGFPE(8), SIGSEGV(11) */
	movea.l	#lnx_sa_buf, a2
	move.l	#lnx_sig_handler, 0(a2)		/* sa_handler */
	move.l	#0x40000000, 4(a2)		/* sa_flags = SA_NODEFER */
	clr.l	8(a2)				/* sa_restorer */
	clr.l	12(a2)				/* sa_mask hi */
	clr.l	16(a2)				/* sa_mask lo */

	movea.l	#lnx_sig_list, a3
.Lsig_lp:
	move.l	(a3)+, d1
	beq.s	.Lsig_done
	move.l	a2, d2				/* act */
	moveq	#0, d3				/* oldact */
	moveq	#8, d4				/* sigsetsize */
	move.l	#174, d0			/* SYS_rt_sigaction */
	trap	#0
	bra.s	.Lsig_lp
.Lsig_done:

	/* Populate struct og_rt_ops (40 bytes) */
	movea.l	#lnx_ops_buf, a2
	clr.l	0(a2)				/* flags hi */
	clr.l	4(a2)				/* flags lo = 0 (user) */
	clr.l	8(a2)				/* scratch_ptr hi */
	move.l	#lnx_scratch_buf, 12(a2)	/* scratch_ptr lo */
	clr.l	16(a2)				/* scratch_size hi */
	move.l	#4096, 20(a2)			/* scratch_size lo */
	move.l	#rt_putc, 24(a2)
	move.l	#rt_exit, 28(a2)
	move.l	#rt_detect_cpu, 32(a2)
	move.l	#rt_trap_try, 36(a2)

	/* Call og_run_suite(rt_ops, &og_m68k_suite) */
	move.l	#og_m68k_suite, -(sp)
	move.l	a2, -(sp)
	movea.l	#og_run_suite, a0
	jsr	(a0)
	addq.l	#8, sp

	/* rt_exit(uint64_t code = (d0, d1)) */
	move.l	d1, -(sp)
	move.l	d0, -(sp)
	movea.l	#rt_exit, a0
	jsr	(a0)

/* void rt_putc(uint64_t ch) -> 4(sp)=hi, 8(sp)=lo */
rt_putc:
	move.l	8(sp), d0
	movea.l	#lnx_outpos, a0
	move.l	(a0), d1
	movea.l	#lnx_outbuf, a1
	move.b	d0, 0(a1, d1.l)
	addq.l	#1, d1
	move.l	d1, (a0)
	cmpi.l	#10, d0
	beq.s	.Lpc_fl
	cmpi.l	#512, d1
	blt.s	.Lpc_dn
.Lpc_fl:
	bsr.w	rt_flush
.Lpc_dn:
	rts

rt_flush:
	movem.l	d2-d3, -(sp)
	movea.l	#lnx_outpos, a0
	move.l	(a0), d3
	beq.s	.Lfl_dn
	moveq	#1, d1				/* stdout */
	move.l	#lnx_outbuf, d2
	moveq	#4, d0				/* SYS_write */
	trap	#0
	movea.l	#lnx_outpos, a0
	clr.l	(a0)
.Lfl_dn:
	movem.l	(sp)+, d2-d3
	rts

/* void rt_exit(uint64_t code) -> 4(sp)=hi, 8(sp)=lo */
rt_exit:
	bsr.w	rt_flush
	move.l	8(sp), d1
	moveq	#1, d0				/* SYS_exit */
	trap	#0
1:	bra.s	1b

/* Signal handler: Linux/m68k passes signum at 4(sp) */
lnx_sig_handler:
	move.l	4(sp), d0
	movea.l	#lnx_trap_active, a0
	tst.l	(a0)
	beq.s	.Lsig_fatal
	clr.l	(a0)
	movea.l	#lnx_trap_vec, a0
	move.l	d0, (a0)
	movea.l	#lnx_jmpbuf, a0
	movem.l	0(a0), d2-d7/a2-a6
	movea.l	44(a0), sp
	movea.l	#lnx_trap_resume, a0
	jmp	(a0)
.Lsig_fatal:
	moveq	#99, d1
	moveq	#1, d0
	trap	#0

/* uint64_t rt_trap_try(og_eval_fn fn, struct og_eval_ctx *ctx, struct og_trap_info *trap)
 * Stack: 4(sp)=fn, 8(sp)=ctx, 12(sp)=trap */
rt_trap_try:
	link.w	a6, #0
	movem.l	d2-d7/a2-a5, -(sp)
	movea.l	8(a6), a2			/* fn */
	movea.l	12(a6), a3			/* ctx */
	movea.l	16(a6), a4			/* trap */

	/* Zero struct og_trap_info (64 bytes = 16 longs) */
	movea.l	a4, a0
	moveq	#15, d0
1:	clr.l	(a0)+
	dbf	d0, 1b

	/* Save recovery context in lnx_jmpbuf */
	movea.l	#lnx_jmpbuf, a0
	movem.l	d2-d7/a2-a6, 0(a0)
	move.l	sp, 44(a0)
	movea.l	#lnx_trap_active, a0
	move.l	#1, (a0)

	/* Invoke fn(ctx) */
	move.l	a3, -(sp)
	jsr	(a2)
	addq.l	#4, sp

	/* Normal return (no trap) */
	movea.l	#lnx_trap_active, a0
	clr.l	(a0)
	moveq	#0, d0
	moveq	#0, d1
	movem.l	(sp)+, d2-d7/a2-a5
	unlk	a6
	rts

lnx_trap_resume:
	/* a4 = trap, lnx_trap_vec = signal number */
	move.l	#1, 4(a4)			/* trap->occurred = 1 */
	movea.l	#lnx_trap_vec, a0
	move.l	(a0), d0
	move.l	d0, 20(a4)			/* trap->vector = signum */

	/* Map POSIX signal -> OG_TRAP_* */
	moveq	#7, d1				/* OG_TRAP_OTHER */
	cmpi.l	#4, d0				/* SIGILL */
	bne.s	2f
	moveq	#2, d1				/* OG_TRAP_ILLEGAL */
	bra.s	6f
2:	cmpi.l	#8, d0				/* SIGFPE */
	bne.s	3f
	moveq	#1, d1				/* OG_TRAP_ARITH */
	bra.s	6f
3:	cmpi.l	#7, d0				/* SIGBUS */
	bne.s	4f
	moveq	#3, d1				/* OG_TRAP_UNALIGN */
	bra.s	6f
4:	cmpi.l	#11, d0				/* SIGSEGV */
	bne.s	6f
	moveq	#5, d1				/* OG_TRAP_MEM */
6:	move.l	d1, 12(a4)			/* trap->kind */
	moveq	#0, d0
	moveq	#1, d1				/* return 1 (uint64_t) */
	movem.l	(sp)+, d2-d7/a2-a5
	unlk	a6
	rts

/* ---- Runtime Capability Probes ---- */
probe_68010:
	move	ccr, d0
	rtd	#0

probe_68020:
	moveq	#1, d0
	bfextu	d0{#0:#1}, d0
	rts

probe_68020_full:
	/* Probe 68020/030/040 CAS2 + MOVEP (unimplemented on real 68060) */
	movea.l	4(sp), a0
	movea.l	44(a0), a1			/* ctx->scratch */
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
	movea.l	44(a0), a0			/* ctx->scratch (16-byte aligned) */
	lea	16(a0), a1
	move16	(a0)+, (a1)+
	rts

probe_fpu:
	fmove.l	#1, fp0
	fmove.l	fp0, d0
	rts

probe_fpu_68881:
	fmovecr	#0x00, fp0			/* pi from 68881/68882 ROM */
	fsin.x	fp0, fp1
	rts

probe_fpu_68040:
	fmove.l	#1, fp0
	fmove.l	#2, fp1
	fdadd.x	fp1, fp0
	rts

/* Helper: try probe fn in a2, set bit d4 in d5 if no trap */
lnx_run_probe:
	move.l	#lnx_probe_trap, -(sp)
	move.l	#lnx_probe_ctx, -(sp)
	move.l	a2, -(sp)
	bsr.w	rt_trap_try
	adda.l	#12, sp
	tst.l	d1
	bne.s	1f
	or.l	d4, d5
1:	rts

/* void rt_detect_cpu(struct og_cpu_info *info) -> 4(sp)=info */
rt_detect_cpu:
	link.w	a6, #0
	movem.l	d2-d7/a2-a5, -(sp)
	movea.l	8(a6), a3			/* info */

	/* Zero struct og_cpu_info (76 bytes = 19 longs) */
	movea.l	a3, a0
	moveq	#18, d0
1:	clr.l	(a0)+
	dbf	d0, 1b

	/* Init lnx_probe_ctx.scratch */
	movea.l	#lnx_probe_ctx, a0
	clr.l	40(a0)
	move.l	#lnx_scratch_buf, 44(a0)

	moveq	#0, d5				/* caps accumulator */

	/* 1. CAP_68010 (0x001) */
	movea.l	#probe_68010, a2
	moveq	#1, d4
	bsr.w	lnx_run_probe

	/* 2. CAP_68020 (0x002) */
	movea.l	#probe_68020, a2
	moveq	#2, d4
	bsr.w	lnx_run_probe

	/* 3. CAP_68020_FULL (0x004) - only if CAP_68020 */
	btst	#1, d5
	beq.s	.Lno_020
	movea.l	#probe_68020_full, a2
	moveq	#4, d4
	bsr.w	lnx_run_probe

	/* 4. CAP_68040 (0x008) */
	movea.l	#probe_68040_move16, a2
	moveq	#8, d4
	bsr.w	lnx_run_probe

	/* 5. If CAP_68020 and NOT CAP_68020_FULL -> CAP_68060 (0x010) */
	btst	#2, d5
	bne.s	.Lno_020
	ori.l	#0x10, d5
.Lno_020:

	/* 6. CAP_FPU (0x020) */
	movea.l	#probe_fpu, a2
	moveq	#0x20, d4
	bsr.w	lnx_run_probe
	btst	#5, d5
	beq.s	.Lno_fpu

	/* 7. CAP_FPU_68881 (0x040) */
	movea.l	#probe_fpu_68881, a2
	moveq	#0x40, d4
	bsr.w	lnx_run_probe

	/* 8. CAP_FPU_68040 (0x080) */
	movea.l	#probe_fpu_68040, a2
	move.l	#0x80, d4
	bsr.w	lnx_run_probe
.Lno_fpu:

	/* Choose cpu_name string based on detected caps */
	movea.l	#str_cpu_68000, a0
	btst	#4, d5
	bne.s	.Lnm_060
	btst	#3, d5
	bne.s	.Lnm_040
	btst	#1, d5
	bne.s	.Lnm_020
	btst	#0, d5
	bne.s	.Lnm_010
	bra.s	.Lnm_set
.Lnm_010:
	movea.l	#str_cpu_68010, a0
	bra.s	.Lnm_set
.Lnm_020:
	movea.l	#str_cpu_68020, a0
	btst	#5, d5
	beq.s	.Lnm_set
	movea.l	#str_cpu_68020_fpu, a0
	bra.s	.Lnm_set
.Lnm_040:
	movea.l	#str_cpu_68040, a0
	bra.s	.Lnm_set
.Lnm_060:
	movea.l	#str_cpu_68060, a0
.Lnm_set:

	move.l	d5, 4(a3)			/* info->caps */
	move.l	#32, 52(a3)			/* info->word_bits = 32 */
	move.l	#1, 60(a3)			/* info->endian_be = 1 */
	move.l	#str_arch_m68k, 64(a3)		/* info->arch_name */
	move.l	a0, 68(a3)			/* info->cpu_name */
	move.l	#str_board_linux, 72(a3)	/* info->board_name */

	movem.l	(sp)+, d2-d7/a2-a5
	unlk	a6
	rts

.rodata
.align 2
lnx_sig_list:
	.long	4, 5, 7, 8, 11, 0

str_arch_m68k:		.asciz "m68k"
str_board_linux:	.asciz "linux-user"
str_cpu_68000:		.asciz "mc68000"
str_cpu_68010:		.asciz "mc68010"
str_cpu_68020:		.asciz "mc68020"
str_cpu_68020_fpu:	.asciz "mc68020-68881"
str_cpu_68040:		.asciz "mc68040"
str_cpu_68060:		.asciz "mc68060"

.bss
.align 4
lnx_scratch_buf:	.zero 4096
lnx_ops_buf:		.zero 40
lnx_sa_buf:		.zero 32
lnx_jmpbuf:		.zero 64
lnx_trap_active:	.zero 4
lnx_trap_vec:		.zero 4
lnx_outpos:		.zero 4
lnx_outbuf:		.zero 544
lnx_probe_ctx:		.zero 56
lnx_probe_trap:		.zero 64
