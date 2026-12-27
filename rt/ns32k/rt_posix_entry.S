/*
 * NS32000 POSIX user-mode payload entry stub (MIT License).
 *
 * Called from rt/posix/rt_posix.c as:
 *   uint64_t _start(const struct og_rt_ops *ops);
 *
 * Auto-detects NS32081 vs NS32381 FPU via SIGILL-protected probe (`logbf`).
 */

.text
.globl _start
_start:
	enter	[r3, r4], 0
	movd	8(fp), r3		/* caller struct og_rt_ops * */
	addr	ns32k_posix_ops(pc), r4
	/* Copy 40 bytes (10 dwords) of struct og_rt_ops */
	movd	0(r3), 0(r4)
	movd	4(r3), 4(r4)
	movd	8(r3), 8(r4)
	movd	12(r3), 12(r4)
	movd	16(r3), 16(r4)
	movd	20(r3), 20(r4)
	movd	24(r3), 24(r4)
	movd	28(r3), 28(r4)
	addr	rt_detect_user(pc), r0
	movd	r0, 32(r4)		/* override detect */
	movd	36(r3), 36(r4)		/* trap_try */

	addr	og_ns32k_suite(pc), r0
	movd	r0, tos
	movd	r4, tos
	bsr	og_run_suite
	adjspb	$-8
	exit	[r3, r4]
	ret	0

_probe_fpu_u:
	enter	[], 0
	sfsr	r0
	movd	r0, _og_fsr_u(pc)
	exit	[]
	ret	0

_run_probe_u:
	enter	[], 64
	addr	ns32k_posix_ops(pc), r1
	movd	36(r1), r2		/* trap_try */
	addr	-64(fp), r0
	movd	r0, tos
	movqd	0, tos
	movd	8(fp), tos
	jsr	0(r2)
	adjspb	$-12
	cmpqd	0, r0
	seqd	r0			/* 1 if did not trap, 0 if trapped */
	exit	[]
	ret	0

rt_detect_user:
	enter	[r3, r4], 0
	movd	8(fp), r3		/* struct og_cpu_info * */
	movqd	1, r4			/* CAP_NS32K_BASE */

	addr	_probe_fpu_u(pc), r0
	movd	r0, tos
	bsr	_run_probe_u
	adjspb	$-4
	cmpqd	0, r0
	beq	1f
	ord	$0x02, r4		/* CAP_NS32K_FPU */
	movd	_og_fsr_u(pc), r0
	tbitd	$16, r0			/* FSR[16] RMB == 1 -> NS32381 */
	bfc	1f
	ord	$0x04, r4		/* CAP_NS32381 */
1:
	movd	r4, 0(r3);	movqd 0, 4(r3)		/* caps */
	movqd	0, 8(r3);	movqd 0, 12(r3)		/* quirks */
	movqd	0, 16(r3);	movqd 0, 20(r3)		/* raw_id0 */
	movqd	0, 24(r3);	movqd 0, 28(r3)		/* raw_id1 */
	movqd	0, 32(r3);	movqd 0, 36(r3)		/* OG_MODE_USER */
	movqd	0, 40(r3);	movqd 0, 44(r3)		/* mask_rev */
	movd	$32, 48(r3);	movqd 0, 52(r3)		/* word_bits */
	movqd	0, 56(r3);	movqd 0, 60(r3)		/* endian_be = 0 */
	addr	str_arch_u(pc), r0;  movd r0, 64(r3)
	addr	str_board_u(pc), r0; movd r0, 72(r3)
	movd	r4, r0
	andd	$0x04, r0
	cmpqd	0, r0
	beq	2f
	addr	str_cpu_532_u(pc), r0
	br	3f
2:
	addr	str_cpu_032_u(pc), r0
3:
	movd	r0, 68(r3)
	exit	[r3, r4]
	ret	0

.rodata
str_arch_u:	.asciz "ns32k"
str_board_u:	.asciz "posix-user"
str_cpu_032_u:	.asciz "ns32032+ns32081"
str_cpu_532_u:	.asciz "ns32532+ns32381"

.bss
.align 4
_og_fsr_u:
	.space 4
ns32k_posix_ops:
	.space 64
