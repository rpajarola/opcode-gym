/*
 * 16-bit x86 bootable PC BIOS runtime for real 8086/8088/186/V20/V30/286 hardware
 * (MIT License).
 *
 * Loaded by our 512-byte boot sector at CS=0x1000, DS=ES=SS=0x2000.
 * Outputs simultaneously to COM1 serial (0x3F8, 9600-8N1) AND VGA/CGA/MDA text
 * (0xB8000 via Real-Mode segment 0xB800 or 286 Protected-Mode GDT selector 0x68),
 * so output continues cleanly even after entering 80286 Protected Mode!
 */

.text
.globl _start
.globl og_enter_286_pm
.globl og_pm_active
.globl _pm_ring0_gate

_start:
	cli
	mov	ax, 0x2000
	mov	ds, ax
	mov	es, ax
	mov	ss, ax
	mov	sp, 0xfffe
	cld

	/* Zero BSS */
	mov	di, offset _bss_start
	mov	cx, offset _bss_end
	sub	cx, di
	shr	cx, 1
	xor	ax, ax
	rep stosw

	/* Init COM1 0x3F8 @ 9600 8N1 (best-effort; skips wait if no UART present) */
	mov	dx, 0x3f9; xor al, al; out dx, al	/* IER = 0 */
	mov	dx, 0x3fb; mov al, 0x80; out dx, al	/* DLAB = 1 */
	mov	dx, 0x3f8; mov al, 12; out dx, al	/* 9600 baud lo */
	mov	dx, 0x3f9; xor al, al; out dx, al	/* hi */
	mov	dx, 0x3fb; mov al, 0x03; out dx, al	/* 8N1 */
	mov	dx, 0x3fc; mov al, 0x03; out dx, al	/* DTR|RTS */

	call	_install_rm_ivt

	mov	bx, offset _og_rt_ops
	mov	word ptr [bx+0], 4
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
.Lhalt:
	cli
	hlt
	jmp	.Lhalt

_install_rm_ivt:
	push	es
	xor	ax, ax
	mov	es, ax
	mov	si, offset _rm_vec_tbl
	mov	cx, 14
	xor	di, di
1:	mov	ax, [si]
	mov	es:[di], ax
	mov	es:[di+2], cs
	add	si, 2
	add	di, 4
	loop	1b
	pop	es
	ret

_vec_0:  push ax; mov al, 0;  jmp _trap_noerr
_vec_1:  push ax; mov al, 1;  jmp _trap_noerr
_vec_2:  push ax; mov al, 2;  jmp _trap_noerr
_vec_3:  push ax; mov al, 3;  jmp _trap_noerr
_vec_4:  push ax; mov al, 4;  jmp _trap_noerr
_vec_5:  push ax; mov al, 5;  jmp _trap_noerr
_vec_6:  push ax; mov al, 6;  jmp _trap_noerr
_vec_7:  push ax; mov al, 7;  jmp _trap_noerr
_vec_8:  push ax; mov al, 8;  jmp _trap_noerr
_vec_9:  push ax; mov al, 9;  jmp _trap_noerr
_vec_10: push ax; mov al, 10; jmp _trap_noerr
_vec_11: push ax; mov al, 11; jmp _trap_noerr
_vec_12: push ax; mov al, 12; jmp _trap_noerr
_vec_13: push ax; mov al, 13; jmp _trap_noerr

_trap_noerr:
	mov	ah, 0
	mov	bx, cs
	cmp	bx, 0x0008
	je	1f
	mov	dx, 0x2000
	jmp	2f
1:	mov	dx, 0x0010
2:	mov	ds, dx
	mov	es, dx
	mov	bp, sp
	mov	cx, [bp+2]
	mov	dx, [bp+6]
	xor	si, si
	jmp	_trap_dispatch

_pm_vec_8:  push ax; mov al, 8;  jmp _trap_pm_err
_pm_vec_10: push ax; mov al, 10; jmp _trap_pm_err
_pm_vec_11: push ax; mov al, 11; jmp _trap_pm_err
_pm_vec_12: push ax; mov al, 12; jmp _trap_pm_err
_pm_vec_13: push ax; mov al, 13; jmp _trap_pm_err

_trap_pm_err:
	mov	ah, 0
	mov	dx, 0x0010
	mov	ds, dx
	mov	es, dx
	mov	bp, sp
	mov	si, [bp+2]
	mov	cx, [bp+4]
	mov	dx, [bp+8]

_trap_dispatch:
	cmp	word ptr [_og_trap_active], 0
	je	.Lhalt
	mov	word ptr [_og_trap_active], 0
	mov	di, [_og_trap_info]
	test	di, di
	jz	.Ltlj
	mov	word ptr [di+0], 1
	mov	[di+16], ax
	mov	[di+24], cx
	mov	[di+40], si
	mov	[di+48], dx
	mov	bx, 7
	cmp	al, 0;  je .Lka
	cmp	al, 4;  je .Lka
	cmp	al, 5;  je .Lka
	cmp	al, 6;  je .Lki
	cmp	al, 7;  je .Lkf
	cmp	al, 11; je .Lkm
	cmp	al, 12; je .Lkm
	cmp	al, 13; je .Lkp
	jmp	.Lks
.Lka: mov bx, 1; jmp .Lks
.Lki: mov bx, 2; jmp .Lks
.Lkf: mov bx, 4; jmp .Lks
.Lkm: mov bx, 5; jmp .Lks
.Lkp: mov bx, 6
.Lks: mov [di+8], bx
.Ltlj:
	mov	ss, [_og_trap_ss]
	mov	sp, [_og_trap_sp]
	mov	bp, [_og_trap_bp]
	mov	ds, [_og_trap_ss]
	mov	es, [_og_trap_ss]
	cli
	cld
	mov	ax, 1
	xor	bx, bx
	xor	cx, cx
	xor	dx, dx
	pop	di
	pop	si
	mov	sp, bp
	pop	bp
	ret

/* Same 80286 PM setup as rt_mame.S, plus selector 0x68 = VGA text 0x0B8000 */
og_enter_286_pm:
	push	bp
	mov	bp, sp
	push	si
	push	di
	push	es
	cli
	mov	ax, 0x3000
	mov	es, ax
	xor	di, di
	mov	cx, 4096
	xor	ax, ax
	rep stosw

	/* 0x08..0x60 identical to rt_mame.S */
	mov	word ptr es:[0x08+0], 0xffff; mov word ptr es:[0x08+2], 0x0000; mov byte ptr es:[0x08+4], 0x01; mov byte ptr es:[0x08+5], 0x9a
	mov	word ptr es:[0x10+0], 0xffff; mov word ptr es:[0x10+2], 0x0000; mov byte ptr es:[0x10+4], 0x02; mov byte ptr es:[0x10+5], 0x92
	mov	word ptr es:[0x18+0], 0x00ff; mov word ptr es:[0x18+2], 0x2000; mov byte ptr es:[0x18+4], 0x03; mov byte ptr es:[0x18+5], 0x92
	mov	word ptr es:[0x20+0], 0x00ff; mov word ptr es:[0x20+2], 0x2000; mov byte ptr es:[0x20+4], 0x03; mov byte ptr es:[0x20+5], 0x90
	mov	word ptr es:[0x28+0], 0x00ff; mov word ptr es:[0x28+2], 0x2000; mov byte ptr es:[0x28+4], 0x03; mov byte ptr es:[0x28+5], 0x12
	mov	word ptr es:[0x30+0], 0x003f; mov word ptr es:[0x30+2], 0x1000; mov byte ptr es:[0x30+4], 0x03; mov byte ptr es:[0x30+5], 0x82
	mov	word ptr es:[0x38+0], 0x002b; mov word ptr es:[0x38+2], 0x1200; mov byte ptr es:[0x38+4], 0x03; mov byte ptr es:[0x38+5], 0x81
	mov	word ptr es:[0x40+0], 0xffff; mov word ptr es:[0x40+2], 0x0000; mov byte ptr es:[0x40+4], 0x01; mov byte ptr es:[0x40+5], 0xfa
	mov	word ptr es:[0x48+0], 0xffff; mov word ptr es:[0x48+2], 0x0000; mov byte ptr es:[0x48+4], 0x02; mov byte ptr es:[0x48+5], 0xf2
	mov	word ptr es:[0x50+0], offset _pm_ring0_gate; mov word ptr es:[0x50+2], 0x0008; mov byte ptr es:[0x50+5], 0xe4
	mov	word ptr es:[0x58+0], 0x00ff; mov word ptr es:[0x58+2], 0x3000; mov byte ptr es:[0x58+4], 0x03; mov byte ptr es:[0x58+5], 0x96
	mov	word ptr es:[0x60+0], 0x3fff; mov word ptr es:[0x60+2], 0x0000; mov byte ptr es:[0x60+4], 0x03; mov byte ptr es:[0x60+5], 0x92
	/* 0x68: VGA text buffer (phys 0x0B8000, limit 0x0FFF) */
	mov	word ptr es:[0x68+0], 0x0fff; mov word ptr es:[0x68+2], 0x8000; mov byte ptr es:[0x68+4], 0x0b; mov byte ptr es:[0x68+5], 0x92
	/* 0x70: 2nd Available 286 TSS (phys 0x031300, limit 0x002B, type=1) */
	mov	word ptr es:[0x70+0], 0x002b; mov word ptr es:[0x70+2], 0x1300; mov byte ptr es:[0x70+4], 0x03; mov byte ptr es:[0x70+5], 0x81
	/* 0x78: 286 Task Gate -> TSS2 0x0070 (P=1 DPL=0 type=5) */
	mov	word ptr es:[0x78+2], 0x0070; mov byte ptr es:[0x78+5], 0x85

	/* LDT[0] & TSS */
	mov	word ptr es:[0x1000+0], 0x01ff; mov word ptr es:[0x1000+2], 0x2200; mov byte ptr es:[0x1000+4], 0x03; mov byte ptr es:[0x1000+5], 0x92
	mov	word ptr es:[0x1200+2], 0xef00; mov word ptr es:[0x1200+4], 0x0010

	/* PM IDT */
	mov	si, offset _pm_vec_tbl
	mov	di, 0x0800
	mov	cx, 14
1:	mov	ax, [si]
	mov	word ptr es:[di+0], ax
	mov	word ptr es:[di+2], 0x0008
	mov	byte ptr es:[di+5], 0x86
	add	si, 2
	add	di, 8
	loop	1b

	mov	word ptr [_og_gdtr+0], 0x007f
	mov	word ptr [_og_gdtr+2], 0x0000
	mov	byte ptr [_og_gdtr+4], 0x03
	lgdt	[_og_gdtr]
	mov	word ptr [_og_idtr+0], 0x006f
	mov	word ptr [_og_idtr+2], 0x0800
	mov	byte ptr [_og_idtr+4], 0x03
	lidt	[_og_idtr]

	smsw	ax
	or	ax, 1
	lmsw	ax
	jmp	0x0008:.Lpm_ok
.Lpm_ok:
	mov	ax, 0x0010
	mov	ds, ax; mov es, ax; mov ss, ax
	mov	ax, 0x0030; lldt ax
	mov	ax, 0x0038; ltr ax
	mov	word ptr [og_pm_active], 1
	add	sp, 2
	pop	di; pop si; pop bp
	ret

_pm_ring0_gate:
	mov	ax, 0x0010; mov ds, ax; mov es, ax
	mov	ax, 0x2860
	mov	ss, [_og_r3_ret_ss]
	mov	sp, [_og_r3_ret_sp]
	mov	bp, [_og_r3_ret_bp]
	jmp	word ptr [_og_r3_ret_ip]

/* Output to COM1 (0x3F8) and CGA/VGA text buffer (0xB8000) */
rt_putc:
	push	bp
	mov	bp, sp
	push	es
	push	di
	mov	al, [bp+4]
	/* COM1 serial (bounded poll so missing UART never hangs) */
	push	ax
	mov	cx, 4096
	mov	dx, 0x3fd
1:	in	al, dx
	test	al, 0x20
	jnz	2f
	loop	1b
	jmp	3f
2:	pop	ax
	push	ax
	mov	dx, 0x3f8
	out	dx, al
3:	pop	ax

	/* VGA text screen (80x25 at 0xB8000) */
	mov	bx, 0xb800
	cmp	word ptr [og_pm_active], 0
	je	4f
	mov	bx, 0x0068
4:	mov	es, bx
	mov	di, [_vga_pos]
	cmp	al, 10
	jne	5f
	/* Newline: advance to next 80-col row */
	mov	ax, di
	xor	dx, dx
	mov	bx, 160
	div	bx
	inc	ax
	cmp	ax, 25
	jb	6f
	xor	ax, ax
6:	mul	bx
	mov	[_vga_pos], ax
	jmp	7f
5:	mov	ah, 0x07
	mov	es:[di], ax
	add	di, 2
	cmp	di, 4000
	jb	8f
	xor	di, di
8:	mov	[_vga_pos], di
7:	pop	di
	pop	es
	pop	bp
	ret

rt_exit:
	jmp	.Lhalt

rt_trap_try:
	push	bp; mov bp, sp; push si; push di
	mov	di, [bp+8]
	mov	[_og_trap_info], di
	test	di, di
	jz	1f
	mov	cx, 32; xor ax, ax; rep stosw
1:	mov	[_og_trap_ss], ss
	mov	[_og_trap_sp], sp
	mov	[_og_trap_bp], bp
	mov	word ptr [_og_trap_active], 1
	push	word ptr [bp+6]
	mov	ax, [bp+4]
	call	ax
	add	sp, 2
	mov	word ptr [_og_trap_active], 0
	xor	ax, ax; xor bx, bx; xor cx, cx; xor dx, dx
	pop	di; pop si; mov sp, bp; pop bp
	ret

rt_detect:
	push	bp; mov bp, sp; push si; push di
	mov	di, [bp+4]
	push	di; mov cx, 32; xor ax, ax; rep stosw; pop di
	mov	si, 0x0081; xor bx, bx
	pushf; xor ax, ax; push ax; popf; pushf; pop ax; popf
	and	ax, 0xf000
	cmp	ax, 0xf000
	je	1f
	or	si, 0x001a
	mov	word ptr [di+16], 0x0286
	pushf; mov ax, 0x7000; push ax; popf; pushf; pop ax; popf
	test	ax, 0x7000
	jz	10f
	mov	word ptr [di+16], 0x0386
10:	mov	dx, offset str_b_286
	jmp	3f
1:	or	bx, 0x002a
	mov	ax, 1; mov cl, 32; shl ax, cl
	test	ax, ax
	jnz	2f
	or	bx, 0x0011
	mov	word ptr [di+16], 0x0086
	mov	dx, offset str_b_8086
	jmp	3f
2:	or	si, 0x0002
	mov	ax, 0x0102; aad 16
	cmp	al, 0x0c
	je	22f
	mov	word ptr [di+16], 0x0186
	mov	dx, offset str_b_186
	jmp	3f
22:	or	si, 0x0004; or bx, 0x0004
	mov	word ptr [di+16], 0x0030
	mov	dx, offset str_b_v30
3:	mov	word ptr [_og_fpu_tmp], 0x55aa
	fninit; nop; nop
	fnstsw	[_og_fpu_tmp]
	cmp	word ptr [_og_fpu_tmp], 0
	jne	4f
	mov	word ptr [_og_fpu_tmp], 0
	fnstcw	[_og_fpu_tmp]
	mov	ax, [_og_fpu_tmp]
	and	ax, 0x103f
	cmp	ax, 0x003f
	jne	4f
	or	si, 0x0020
	fninit; fndisi; fnstcw [_og_fpu_tmp]; fwait
	test	word ptr [_og_fpu_tmp], 0x0080
	jz	31f
	or	bx, 0x0040
31:	cmp	word ptr [di+16], 0x0386
	je	32f
	or	bx, 0x0080
32:	fninit
	test	si, 0x0008
	jz	4f
	or	si, 0x0040
4:	mov	[di+0], si; mov [di+8], bx
	mov	word ptr [di+32], 1
	mov	word ptr [di+48], 16
	mov	word ptr [di+56], 0
	mov	word ptr [di+64], offset str_b_arch
	mov	[di+66], dx
	mov	word ptr [di+68], offset str_b_brd
	pop	di; pop si; pop bp
	ret

.rodata
_rm_vec_tbl:
	.short _vec_0, _vec_1, _vec_2, _vec_3, _vec_4, _vec_5, _vec_6, _vec_7
	.short _vec_8, _vec_9, _vec_10, _vec_11, _vec_12, _vec_13
_pm_vec_tbl:
	.short _vec_0, _vec_1, _vec_2, _vec_3, _vec_4, _vec_5, _vec_6, _vec_7
	.short _pm_vec_8, _vec_9, _pm_vec_10, _pm_vec_11, _pm_vec_12, _pm_vec_13
str_b_arch:	.asciz "x86_16"
str_b_brd:	.asciz "pc-bios"
str_b_8086:	.asciz "i8086/8088"
str_b_186:	.asciz "i80186/80188"
str_b_v30:	.asciz "nec-v20/v30"
str_b_286:	.asciz "i80286"

.bss
.align 1
_vga_pos:		.space 2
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
_og_gdtr:		.space 6
_og_idtr:		.space 6
.align 2
_og_rt_ops:		.space 32
_og_scratch:		.space 2048
