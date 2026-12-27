/*
 * NS32532 standalone runtime for real PC532 hardware (MIT License).
 *
 * Uses SCN2681 DUART Channel 0 at 0x28000000 (standard PC532 console port:
 * +1 = SRA status register bit 2 TxRDY, +3 = THRA transmit holding register).
 * Linked at 0x00008000 (RAM below 64K so Non-Direct Exception MOD fits in 16 bits).
 */

.text
.globl _start

_hdr_entry:
	br	_start
.org 0x20
_hdr_mod_table:
	.long 0, 0, 0, 0

vec_0:	movqd	0, r0;	br trap_common
vec_1:	movqd	1, r0;	br trap_common
vec_2:	movqd	2, r0;	br trap_common
vec_3:	movqd	3, r0;	br trap_common
vec_4:	movqd	4, r0;	br trap_common
vec_5:	movqd	5, r0;	br trap_common
vec_6:	movqd	6, r0;	br trap_common
vec_7:	movqd	7, r0;	br trap_common
vec_8:	movd	$8, r0;	br trap_common
vec_9:	movd	$9, r0;	br trap_common
vec_10:	movd	$10, r0; br trap_common
vec_11:	movd	$11, r0; br trap_common
vec_12:	movd	$12, r0; br trap_common
vec_13:	movd	$13, r0; br trap_common
vec_14:	movd	$14, r0; br trap_common
vec_15:	movd	$15, r0; br trap_common

_start:
	lprw	psr, $0
	addr	_image_start(pc), r6

	/* Zero BSS */
	addr	_bss_start(pc), r2
	addr	_bss_end(pc), r3
.Lbss_loop:
	cmpd	r2, r3
	bhs	.Lbss_done
	movqd	0, 0(r2)
	addqd	4, r2
	br	.Lbss_loop
.Lbss_done:

	addr	_og_stack_top(pc), r0
	lprd	sp, r0
	addr	_og_ustack_top(pc), r1
	lprd	usp, r1

	/* Set up Module Table & INTBASE */
	addr	_hdr_mod_table(pc), r5
	movd	r6, 0(r5)
	movqd	0, 4(r5)
	movd	r6, 8(r5)
	movqd	0, 12(r5)
	lprw	mod, r5
	lprd	sb, r6

	addr	_og_idt(pc), r2
	addr	_vec_off_tbl(pc), r3
	movd	$16, r4
	movzwd	r5, r5
.Lidt_loop:
	movd	0(r3), r0
	lshd	$16, r0
	ord	r5, r0
	movd	r0, 0(r2)
	addqd	4, r2
	addqd	4, r3
	acbd	-1, r4, .Lidt_loop

	addr	_og_idt(pc), r0
	lprd	intbase, r0
	setcfg	[f]

	addr	_og_rt_ops(pc), r4
	movqd	4, 0(r4);	movqd 0, 4(r4)
	addr	_og_scratch(pc), r0
	movd	r0, 8(r4);	movqd 0, 12(r4)
	movd	$4096, 16(r4);	movqd 0, 20(r4)
	addr	rt_putc(pc), r0;	movd r0, 24(r4)
	addr	rt_exit(pc), r0;	movd r0, 28(r4)
	addr	rt_detect(pc), r0;	movd r0, 32(r4)
	addr	rt_trap_try(pc), r0;	movd r0, 36(r4)

	addr	og_ns32k_suite(pc), r0
	movd	r0, tos
	movd	r4, tos
	bsr	og_run_suite
	adjspb	$-8
.Lhalt:
	br	.Lhalt

.align 2
_vec_off_tbl:
	.long vec_0  - _image_start
	.long vec_1  - _image_start
	.long vec_2  - _image_start
	.long vec_3  - _image_start
	.long vec_4  - _image_start
	.long vec_5  - _image_start
	.long vec_6  - _image_start
	.long vec_7  - _image_start
	.long vec_8  - _image_start
	.long vec_9  - _image_start
	.long vec_10 - _image_start
	.long vec_11 - _image_start
	.long vec_12 - _image_start
	.long vec_13 - _image_start
	.long vec_14 - _image_start
	.long vec_15 - _image_start

trap_common:
	movd	0(sp), r1
	movzwd	6(sp), r2
	adjspb	$-8
	cmpqd	0, _og_trap_active(pc)
	beq	.Lhalt
	movqd	0, _og_trap_active(pc)
	movd	_og_trap_info(pc), r3
	cmpqd	0, r3
	beq	.Ltrap_longjmp
	movqd	1, 0(r3);	movqd 0, 4(r3)
	movd	r0, 16(r3);	movqd 0, 20(r3)
	movd	r1, 24(r3);	movqd 0, 28(r3)
	movd	r2, 40(r3);	movqd 0, 44(r3)
	movqd	7, r4
	cmpqd	3, r0;	beq .Lkind_fpu
	cmpqd	6, r0;	beq .Lkind_arith
	cmpqd	7, r0;	beq .Lkind_arith
	cmpd	$13, r0; beq .Lkind_arith
	cmpqd	4, r0;	beq .Lkind_priv
	cmpd	$10, r0; beq .Lkind_ill
	cmpqd	2, r0;	beq .Lkind_mem
	br	.Lkind_store
.Lkind_fpu:
	sfsr	48(r3);	movqd 0, 52(r3)
.Lkind_arith:
	movqd	1, r4;	br .Lkind_store
.Lkind_priv:
	movqd	6, r4;	br .Lkind_store
.Lkind_ill:
	movqd	2, r4;	br .Lkind_store
.Lkind_mem:
	movqd	5, r4
.Lkind_store:
	movd	r4, 8(r3);	movqd 0, 12(r3)
.Ltrap_longjmp:
	lprw	psr, $0
	movd	_og_trap_fp(pc), r0;	lprd fp, r0
	movd	_og_trap_sp(pc), r0;	lprd sp, r0
	setcfg	[f]
	movqd	1, r0
	movqd	0, r1
	exit	[r3, r4, r5, r6, r7]
	ret	0

/* SCN2681 DUART Ch.0 at 0x28000000: +1 = SRA (bit 2 = TxRDY), +3 = THRA */
rt_putc:
	enter	[], 0
	movd	$0x28000000, r1
	movb	8(fp), r0
	cmpb	$10, r0
	bne	1f
2:	tbitb	$2, 1(r1)
	bfc	2b
	movb	$13, 3(r1)
1:	tbitb	$2, 1(r1)
	bfc	1b
	movb	r0, 3(r1)
	exit	[]
	ret	0

rt_exit:
	br	.Lhalt

rt_trap_try:
	enter	[r3, r4, r5, r6, r7], 0
	movd	16(fp), r3
	movd	r3, _og_trap_info(pc)
	cmpqd	0, r3
	beq	1f
	movd	$16, r4
2:	movqd	0, 0(r3)
	addqd	4, r3
	acbd	-1, r4, 2b
1:	sprd	fp, r0;	movd r0, _og_trap_fp(pc)
	sprd	sp, r0;	movd r0, _og_trap_sp(pc)
	movqd	1, _og_trap_active(pc)
	movd	12(fp), tos
	movd	8(fp), r2
	jsr	0(r2)
	adjspb	$-4
	movqd	0, _og_trap_active(pc)
	movqd	0, r0
	movqd	0, r1
	exit	[r3, r4, r5, r6, r7]
	ret	0

rt_detect:
	enter	[], 0
	movd	8(fp), r2
	/* PC532: NS32532 + NS32381 = 0x3f */
	movd	$0x3f, 0(r2);	movqd 0, 4(r2)
	movqd	0, 8(r2);	movqd 0, 12(r2)
	sprd	cfg, r0
	movd	r0, 16(r2);	movqd 0, 20(r2)
	movqd	0, 24(r2);	movqd 0, 28(r2)
	movqd	1, 32(r2);	movqd 0, 36(r2)
	movqd	0, 40(r2);	movqd 0, 44(r2)
	movd	$32, 48(r2);	movqd 0, 52(r2)
	movqd	0, 56(r2);	movqd 0, 60(r2)
	addr	str_arch_p(pc), r0;  movd r0, 64(r2)
	addr	str_cpu_p(pc), r0;   movd r0, 68(r2)
	addr	str_board_p(pc), r0; movd r0, 72(r2)
	exit	[]
	ret	0

.rodata
str_arch_p:	.asciz "ns32k"
str_cpu_p:	.asciz "ns32532+ns32381"
str_board_p:	.asciz "pc532"

.bss
.align 4
_og_trap_active:	.space 4
_og_trap_info:		.space 4
_og_trap_fp:		.space 4
_og_trap_sp:		.space 4
.align 4
_og_rt_ops:		.space 64
.align 4
_og_idt:		.space 64
.align 4
_og_scratch:		.space 4096
.align 4
_og_ustack_bot:		.space 1024
_og_ustack_top:
.align 4
_og_stack_bot:		.space 8192
_og_stack_top:
