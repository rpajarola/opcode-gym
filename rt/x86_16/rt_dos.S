/*
 * 16-bit x86 MS-DOS MZ .EXE runtime for real 8086/8088/186/V20/V30/286/386+ PCs
 * (MIT License).
 *
 * Uses DOS INT 21h AH=02h for console output, INT 21h AH=4Ch for exit,
 * saves & restores IVT exception vectors (0..13) cleanly on exit.
 * Runs all Real-Mode tests (8086/186/V30/286/8087/80287); skips Ring-0
 * 80286 Protected-Mode transition (CAP_X86_286_PM=0) so DOS stays intact.
 */

.text
.globl _start
.globl og_enter_286_pm
.globl og_pm_active
.globl _pm_ring0_gate

_start:
	/* MZ loader sets SS = data segment, SP = 0xFFFE, CS = code segment */
	mov	ax, ss
	mov	ds, ax
	mov	es, ax
	cld

	/* Zero BSS */
	mov	di, offset _bss_start
	mov	cx, offset _bss_end
	sub	cx, di
	shr	cx, 1
	xor	ax, ax
	rep stosw

	/* Save original DOS IVT vectors 0,1,3,4,5,6,7,12,13 and install ours */
	call	_dos_hook_ivt

	/* Populate struct og_rt_ops */
	mov	bx, offset _og_rt_ops
	mov	word ptr [bx+0], 0		/* flags = user/DOS mode */
	mov	word ptr [bx+8], offset _og_scratch
	mov	word ptr [bx+16], 2048
	mov	word ptr [bx+24], offset rt_putc
	mov	word ptr [bx+26], offset rt_exit
	mov	word ptr [bx+28], offset rt_detect
	mov	word ptr [bx+30], offset rt_trap_try

	mov	ax, offset og_x86_16_suite
	push	ax
	mov	ax, offset _og_rt_ops
	push	ax
	call	og_run_suite
	add	sp, 4

	push	dx; push cx; push bx; push ax
	call	rt_exit
	add	sp, 8

og_enter_286_pm:
_pm_ring0_gate:
	ret

_dos_hook_ivt:
	push	es
	cli
	xor	ax, ax
	mov	es, ax
	mov	si, offset _dos_vec_nums
	mov	di, offset _dos_saved_ivt
	mov	bx, offset _dos_vec_stubs
	mov	cx, 9
.Ldh_lp:
	push	cx
	mov	cl, [si]
	xor	ch, ch
	shl	cx, 1
	shl	cx, 1			/* IVT byte offset = vec * 4 */
	push	si
	mov	si, cx
	mov	ax, es:[si]
	mov	[di], ax
	mov	ax, es:[si+2]
	mov	[di+2], ax
	mov	ax, [bx]
	mov	es:[si], ax
	mov	es:[si+2], cs
	pop	si
	inc	si
	add	di, 4
	add	bx, 2
	pop	cx
	loop	.Ldh_lp
	sti
	pop	es
	ret

_dos_restore_ivt:
	push	es
	cli
	xor	ax, ax
	mov	es, ax
	mov	si, offset _dos_vec_nums
	mov	di, offset _dos_saved_ivt
	mov	cx, 9
.Ldr_lp:
	push	cx
	mov	cl, [si]
	xor	ch, ch
	shl	cx, 1
	shl	cx, 1
	push	si
	mov	si, cx
	mov	ax, [di]
	mov	es:[si], ax
	mov	ax, [di+2]
	mov	es:[si+2], ax
	pop	si
	inc	si
	add	di, 4
	pop	cx
	loop	.Ldr_lp
	sti
	pop	es
	ret

_dv_0:  push ax; mov al, 0;  jmp _dos_trap
_dv_1:  push ax; mov al, 1;  jmp _dos_trap
_dv_3:  push ax; mov al, 3;  jmp _dos_trap
_dv_4:  push ax; mov al, 4;  jmp _dos_trap
_dv_5:  push ax; mov al, 5;  jmp _dos_trap
_dv_6:  push ax; mov al, 6;  jmp _dos_trap
_dv_7:  push ax; mov al, 7;  jmp _dos_trap
_dv_12: push ax; mov al, 12; jmp _dos_trap
_dv_13: push ax; mov al, 13; jmp _dos_trap

_dos_trap:
	mov	ah, 0
	mov	dx, ss
	mov	ds, dx
	mov	es, dx
	mov	bp, sp
	mov	cx, [bp+2]
	mov	dx, [bp+6]
	cmp	word ptr [_og_trap_active], 0
	je	.Ldt_fatal
	mov	word ptr [_og_trap_active], 0
	mov	di, [_og_trap_info]
	test	di, di
	jz	.Ldt_lj
	mov	word ptr [di+0], 1
	mov	[di+16], ax
	mov	[di+24], cx
	mov	[di+48], dx
	mov	bx, 7
	cmp	al, 0;  je .Ldk_a
	cmp	al, 4;  je .Ldk_a
	cmp	al, 5;  je .Ldk_a
	cmp	al, 6;  je .Ldk_i
	cmp	al, 7;  je .Ldk_f
	cmp	al, 12; je .Ldk_m
	cmp	al, 13; je .Ldk_p
	jmp	.Ldk_s
.Ldk_a: mov bx, 1; jmp .Ldk_s
.Ldk_i: mov bx, 2; jmp .Ldk_s
.Ldk_f: mov bx, 4; jmp .Ldk_s
.Ldk_m: mov bx, 5; jmp .Ldk_s
.Ldk_p: mov bx, 6
.Ldk_s: mov [di+8], bx
.Ldt_lj:
	mov	ss, [_og_trap_ss]
	mov	sp, [_og_trap_sp]
	mov	bp, [_og_trap_bp]
	mov	ds, [_og_trap_ss]
	mov	es, [_og_trap_ss]
	cld
	sti
	mov	ax, 1
	xor	bx, bx
	xor	cx, cx
	xor	dx, dx
	pop	di
	pop	si
	mov	sp, bp
	pop	bp
	ret
.Ldt_fatal:
	call	_dos_restore_ivt
	mov	ax, 0x4c63
	int	0x21

rt_putc:
	push	bp
	mov	bp, sp
	mov	dl, [bp+4]
	cmp	dl, 10
	jne	1f
	mov	dl, 13
	mov	ah, 0x02
	int	0x21
	mov	dl, 10
1:	mov	ah, 0x02
	int	0x21
	pop	bp
	ret

rt_exit:
	push	bp
	mov	bp, sp
	call	_dos_restore_ivt
	mov	al, [bp+4]
	mov	ah, 0x4c
	int	0x21

rt_trap_try:
	push	bp
	mov	bp, sp
	push	si
	push	di
	mov	di, [bp+8]
	mov	[_og_trap_info], di
	test	di, di
	jz	1f
	mov	cx, 32
	xor	ax, ax
	rep stosw
1:	mov	[_og_trap_ss], ss
	mov	[_og_trap_sp], sp
	mov	[_og_trap_bp], bp
	mov	word ptr [_og_trap_active], 1
	push	word ptr [bp+6]
	mov	ax, [bp+4]
	call	ax
	add	sp, 2
	mov	word ptr [_og_trap_active], 0
	xor	ax, ax
	xor	bx, bx
	xor	cx, cx
	xor	dx, dx
	pop	di
	pop	si
	mov	sp, bp
	pop	bp
	ret

rt_detect:
	push	bp
	mov	bp, sp
	push	si
	push	di
	mov	di, [bp+4]
	push	di
	mov	cx, 32
	xor	ax, ax
	rep stosw
	pop	di

	mov	si, 0x0081		/* BASE | TRAPS */
	xor	bx, bx

	pushf
	xor	ax, ax
	push	ax
	popf
	pushf
	pop	ax
	popf
	and	ax, 0xf000
	cmp	ax, 0xf000
	je	.Ld_pre286

	/* 80286 vs 386+ under DOS: no CAP_X86_286_PM (stay in DOS Real Mode) */
	pushf
	mov	ax, 0x7000
	push	ax
	popf
	pushf
	pop	ax
	popf
	or	si, 0x000a		/* CAP_X86_186 | CAP_X86_286 */
	mov	word ptr [di+16], 0x0286
	test	ax, 0x7000
	jz	1f
	mov	word ptr [di+16], 0x0386
1:	mov	dx, offset str_d_286
	jmp	.Ld_fpu

.Ld_pre286:
	or	bx, 0x002a
	mov	ax, 1
	mov	cl, 32
	shl	ax, cl
	test	ax, ax
	jnz	.Ld_186
	or	bx, 0x0011
	mov	word ptr [di+16], 0x0086
	mov	dx, offset str_d_8086
	jmp	.Ld_fpu
.Ld_186:
	or	si, 0x0002
	mov	ax, 0x0102
	aad	16
	cmp	al, 0x0c
	je	.Ld_nec
	mov	word ptr [di+16], 0x0186
	mov	dx, offset str_d_186
	jmp	.Ld_fpu
.Ld_nec:
	or	si, 0x0004
	or	bx, 0x0004
	mov	word ptr [di+16], 0x0030
	mov	dx, offset str_d_v30

.Ld_fpu:
	mov	word ptr [_og_fpu_tmp], 0x55aa
	fninit
	nop
	nop
	fnstsw	[_og_fpu_tmp]
	cmp	word ptr [_og_fpu_tmp], 0
	jne	.Ld_nofpu
	mov	word ptr [_og_fpu_tmp], 0
	fnstcw	[_og_fpu_tmp]
	mov	ax, [_og_fpu_tmp]
	and	ax, 0x103f
	cmp	ax, 0x003f
	jne	.Ld_nofpu
	or	si, 0x0020		/* CAP_X86_FPU */
	fninit
	fndisi
	fnstcw	[_og_fpu_tmp]
	fwait
	test	word ptr [_og_fpu_tmp], 0x0080
	jz	.Ld_fpu_inf
	or	bx, 0x0040		/* QUIRK_8087_IEM */
.Ld_fpu_inf:
	cmp	word ptr [di+16], 0x0386
	je	.Ld_fpu_done
	or	bx, 0x0080		/* QUIRK_8087_PROJ_INF */
.Ld_fpu_done:
	fninit
	test	si, 0x0008
	jz	.Ld_nofpu
	or	si, 0x0040		/* CAP_X86_287 */
.Ld_nofpu:
	mov	[di+0], si
	mov	[di+8], bx
	mov	word ptr [di+32], 0	/* OG_MODE_USER (DOS) */
	mov	word ptr [di+48], 16
	mov	word ptr [di+56], 0
	mov	word ptr [di+64], offset str_d_arch
	mov	[di+66], dx
	mov	word ptr [di+68], offset str_d_brd
	pop	di
	pop	si
	pop	bp
	ret

.rodata
_dos_vec_nums:	.byte 0, 1, 3, 4, 5, 6, 7, 12, 13
.align 1
_dos_vec_stubs:
	.short _dv_0, _dv_1, _dv_3, _dv_4, _dv_5, _dv_6, _dv_7, _dv_12, _dv_13
str_d_arch:	.asciz "x86_16"
str_d_brd:	.asciz "ms-dos"
str_d_8086:	.asciz "i8086/8088"
str_d_186:	.asciz "i80186/80188"
str_d_v30:	.asciz "nec-v20/v30"
str_d_286:	.asciz "i80286+"

.bss
.align 1
_og_fpu_tmp:		.space 2
_og_trap_active:	.space 2
_og_trap_info:		.space 2
_og_trap_ss:		.space 2
_og_trap_sp:		.space 2
_og_trap_bp:		.space 2
og_pm_active:		.space 2
.globl _og_r3_ret_ss
.globl _og_r3_ret_sp
.globl _og_r3_ret_bp
.globl _og_r3_ret_ip
_og_r3_ret_ss:		.space 2
_og_r3_ret_sp:		.space 2
_og_r3_ret_bp:		.space 2
_og_r3_ret_ip:		.space 2
_dos_saved_ivt:		.space 36
.align 2
_og_rt_ops:		.space 32
_og_scratch:		.space 2048
