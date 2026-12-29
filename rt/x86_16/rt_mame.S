/*
 * 16-bit x86 bare-metal standalone runtime for MAME (8088 ibm5150, 8086+8087 m24,
 * 80186 clxvme186, NEC V30 comdesk, 80286 at) (MIT License).
 *
 * Split Small Model:
 *   CS = 0x1000 (phys 0x10000..0x1FFFF, 64 KiB code)
 *   DS = ES = SS = 0x2000 (phys 0x20000..0x2FFFF, 64 KiB data/bss/stack/console)
 *
 * Data segment mailbox header at DS:0x0000 (phys 0x20000):
 *   +0x00: con_ptr    (u16 offset in DS of 8 KiB console buffer)
 *   +0x02: con_len    (u16 byte count written)
 *   +0x04: done_flag  (u16 non-zero when suite finishes)
 *   +0x06: board_hint (u16 set by MAME Lua: 1=ibm5150, 2=m24, 3=clxvme186, 4=comdesk, 5=at)
 *
 * Also supports 80286 Protected Mode transition via `og_enter_286_pm`:
 *   GDT at phys 0x30000, PM IDT at phys 0x30800, LDT at phys 0x31000, TSS at phys 0x31200.
 *   In Protected Mode:
 *     CS = 0x0008 (DPL 0, 64 KiB code at 0x010000)
 *     DS = ES = SS = 0x0010 (DPL 0, 64 KiB data at 0x020000)
 *   so C harness (`og_run_suite`), `rt_putc`, `rt_exit`, and `rt_trap_try` continue
 *   working seamlessly in 80286 Protected Mode!
 */

.rodata
/* DS:0x0000 mailbox header (must be first in .rodata so it lands at DS:0x0000!) */
_hdr_con_ptr:		.short 0
_hdr_con_len:		.short 0
_hdr_done_flag:		.short 0
_hdr_board_hint:	.short 0

.text
.globl _start
.globl og_enter_286_pm
.globl og_pm_active

/* Offset 0x0000 in CS (phys 0x10000) */
_start:
	cli
	mov	ax, 0x2000
	mov	ds, ax
	mov	es, ax
	mov	ss, ax
	mov	sp, 0xfffe
	cld

	/* Zero BSS (_bss_start .. _bss_end) */
	mov	di, offset _bss_start
	mov	cx, offset _bss_end
	sub	cx, di
	shr	cx, 1
	xor	ax, ax
	rep stosw

	/* Publish console buffer pointer in DS:0x0000 mailbox */
	mov	word ptr [_hdr_con_ptr], offset _og_con_buf
	mov	word ptr [_hdr_con_len], 0
	mov	word ptr [_hdr_done_flag], 0

	/* Install Real-Mode IVT exception stubs at 0000:0000 */
	call	_install_rm_ivt

	/* Populate struct og_rt_ops (32 bytes, ptr_size=2) */
	mov	bx, offset _og_rt_ops
	mov	word ptr [bx+0], 4		/* flags = OG_FLAG_PRIVILEGED */
	mov	word ptr [bx+8], offset _og_scratch
	mov	word ptr [bx+16], 2048		/* scratch_size = 2048 */
	mov	word ptr [bx+24], offset rt_putc
	mov	word ptr [bx+26], offset rt_exit
	mov	word ptr [bx+28], offset rt_detect
	mov	word ptr [bx+30], offset rt_trap_try

	/* Call og_run_suite(&_og_rt_ops, &og_x86_16_suite) */
	mov	ax, offset og_x86_16_suite
	push	ax
	mov	ax, offset _og_rt_ops
	push	ax
	call	og_run_suite
	add	sp, 4

	/* Signal completion via mailbox */
	push	dx
	push	cx
	push	bx
	push	ax
	call	rt_exit
	add	sp, 8
.Lhalt:
	cli
	hlt
	jmp	.Lhalt

/* ---- Real-Mode IVT setup ---- */
_install_rm_ivt:
	push	es
	xor	ax, ax
	mov	es, ax
	mov	si, offset _rm_vec_tbl
	mov	cx, 14
	xor	di, di
.Livt_lp:
	mov	ax, [si]
	mov	es:[di], ax
	mov	es:[di+2], cs
	add	si, 2
	add	di, 4
	loop	.Livt_lp
	pop	es
	ret

/* Vector entry stubs (no error code in Real Mode, or PM vectors 0..7) */
_vec_0:  push ax; mov al, 0;  jmp _trap_noerr
_vec_1:  push ax; mov al, 1;  jmp _trap_noerr
_vec_2:  push ax; mov al, 2;  jmp _trap_noerr
_vec_3:  push ax; mov al, 3;  jmp _trap_noerr
_vec_4:  push ax; mov al, 4;  jmp _trap_noerr
_vec_5:  push ax; mov al, 5;  jmp _trap_noerr
_vec_6:  push ax; mov al, 6;  jmp _trap_noerr
_vec_7:  push ax; mov al, 7;  jmp _trap_noerr
_vec_8:  push ax; mov al, 8;  jmp _trap_rm_or_err
_vec_9:  push ax; mov al, 9;  jmp _trap_noerr
_vec_10: push ax; mov al, 10; jmp _trap_rm_or_err
_vec_11: push ax; mov al, 11; jmp _trap_rm_or_err
_vec_12: push ax; mov al, 12; jmp _trap_rm_or_err
_vec_13: push ax; mov al, 13; jmp _trap_rm_or_err

/*
 * Common trap entry:
 *   Stack on entry to _trap_noerr:
 *     [sp+0] = saved AX, [sp+2] = IP, [sp+4] = CS, [sp+6] = FLAGS
 *   Stack on entry to _trap_rm_or_err in Protected Mode (error code pushed!):
 *     [sp+0] = saved AX, [sp+2] = ERR, [sp+4] = IP, [sp+6] = CS, [sp+8] = FLAGS
 */
_trap_rm_or_err:
	/* Reload DS safely before checking _og_pm_active */
	push	bx
	mov	bx, 0x2000
	/* Can't load 0x2000 in PM -> check MSW.PE via smsw if 286? Simpler:
	 * PM IDT points vectors 8,10,11,12,13 directly to _pm_vec_N! */
	pop	bx
_trap_noerr:
	/* Ensure DS points to our data segment (0x2000 in RM, 0x0010 in PM) */
	mov	ah, 0			/* ax = vector */
	mov	bx, cs
	cmp	bx, 0x0008
	je	.Ltr_pm_ds
	mov	dx, 0x2000
	jmp	.Ltr_set_ds
.Ltr_pm_ds:
	mov	dx, 0x0010
.Ltr_set_ds:
	mov	ds, dx
	mov	es, dx
	mov	bp, sp
	mov	cx, [bp+2]		/* saved IP */
	mov	dx, [bp+6]		/* saved FLAGS */
	xor	si, si			/* error code = 0 */
	jmp	_trap_dispatch

/* Protected-Mode error-code stubs (vectors 8, 10, 11, 12, 13) */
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
	mov	si, [bp+2]		/* 16-bit error code! */
	mov	cx, [bp+4]		/* saved IP */
	mov	dx, [bp+8]		/* saved FLAGS */

_trap_dispatch:
	/* ax = vector, cx = IP, dx = FLAGS, si = error_code */
	cmp	word ptr [_og_trap_active], 0
	je	.Ltrap_fatal
	mov	word ptr [_og_trap_active], 0

	mov	di, [_og_trap_info]
	test	di, di
	jz	.Ltrap_longjmp

	/* occurred = 1 (+0) */
	mov	word ptr [di+0], 1
	/* vector (+16) */
	mov	[di+16], ax
	/* pc = IP (+24) */
	mov	[di+24], cx
	/* status = error_code in PM err traps, else FLAGS (+40) */
	mov	[di+40], si
	/* extra0 = FLAGS (+48) */
	mov	[di+48], dx

	/* Map x86 vector -> OG_TRAP_* kind (+8) */
	mov	bx, 7			/* default OG_TRAP_OTHER */
	cmp	al, 0			/* #DE */
	je	.Lk_arith
	cmp	al, 4			/* #OF */
	je	.Lk_arith
	cmp	al, 5			/* #BR */
	je	.Lk_arith
	cmp	al, 6			/* #UD */
	je	.Lk_ill
	cmp	al, 7			/* #NM */
	je	.Lk_fen
	cmp	al, 11			/* #NP */
	je	.Lk_mem
	cmp	al, 12			/* #SS */
	je	.Lk_mem
	cmp	al, 13			/* #GP */
	je	.Lk_priv
	jmp	.Lk_done
.Lk_arith: mov bx, 1; jmp .Lk_done	/* OG_TRAP_ARITH */
.Lk_ill:   mov bx, 2; jmp .Lk_done	/* OG_TRAP_ILLEGAL */
.Lk_fen:   mov bx, 4; jmp .Lk_done	/* OG_TRAP_FEN */
.Lk_mem:   mov bx, 5; jmp .Lk_done	/* OG_TRAP_MEM */
.Lk_priv:  mov bx, 6			/* OG_TRAP_PRIV */
.Lk_done:
	mov	[di+8], bx

.Ltrap_longjmp:
	/* Restore clean SS, SP, BP saved by rt_trap_try (clears TF/IF/DF too!) */
	mov	ss, [_og_trap_ss]
	mov	sp, [_og_trap_sp]
	mov	bp, [_og_trap_bp]
	mov	ds, [_og_trap_ss]
	mov	es, [_og_trap_ss]
	cli
	cld
	/* Return (1, 0, 0, 0) from rt_trap_try */
	mov	ax, 1
	xor	bx, bx
	xor	cx, cx
	xor	dx, dx
	pop	di
	pop	si
	mov	sp, bp
	pop	bp
	ret

.Ltrap_fatal:
	mov	ax, 0x21		/* '!' */
	push	ax
	call	rt_putc
	add	sp, 2
	mov	word ptr [_hdr_done_flag], 99
	jmp	.Lhalt

/*
 * void og_enter_286_pm(void)
 * Builds 80286 GDT (phys 0x30000), IDT (phys 0x30800), LDT (phys 0x31000),
 * and Ring-0/Ring-3 TSS (phys 0x31200), then enters 80286 Protected Mode
 * with CS=0x0008 (phys 0x10000), DS=ES=SS=0x0010 (phys 0x20000)!
 */
og_enter_286_pm:
	push	bp
	mov	bp, sp
	push	si
	push	di
	push	es
	cli

	/* 1. Zero 0x3000:0000 .. 0x3000:1FFF (8 KiB for GDT/IDT/LDT/TSS) */
	mov	ax, 0x3000
	mov	es, ax
	xor	di, di
	mov	cx, 4096
	xor	ax, ax
	rep stosw

	/* 2. Populate 80286 GDT at 0x3000:0000 (phys 0x30000)
	 *    8-byte 286 descriptor: limit(u16), base_lo(u16), base_hi(u8), access(u8), resv(u16=0)
	 *
	 *  0x00: Null
	 *  0x08: Ring-0 Code (base=0x010000, limit=0xFFFF, access=0x9A: P=1 DPL=0 S=1 Exec/Read)
	 *  0x10: Ring-0 Data (base=0x020000, limit=0xFFFF, access=0x92: P=1 DPL=0 S=1 RW Data)
	 *  0x18: Test RW Data (base=0x032000, limit=0x00FF, access=0x92: 256-byte RW segment!)
	 *  0x20: Test RO Data (base=0x032000, limit=0x00FF, access=0x90: Read-Only Data!)
	 *  0x28: Test Not-Present Data (base=0x032000, limit=0x00FF, access=0x12: P=0!)
	 *  0x30: LDT Descriptor (base=0x031000, limit=0x003F, access=0x82: P=1 DPL=0 S=0 type=2 LDT)
	 *  0x38: TSS Descriptor (base=0x031200, limit=0x002B, access=0x81: P=1 DPL=0 S=0 type=1 avail 286 TSS)
	 *  0x40: Ring-3 Code (base=0x010000, limit=0xFFFF, access=0xFA: P=1 DPL=3 S=1 Exec/Read)
	 *  0x48: Ring-3 Data (base=0x020000, limit=0xFFFF, access=0xF2: P=1 DPL=3 S=1 RW Data)
	 *  0x50: Call Gate to Ring-0 (dest=0x0008:_pm_ring0_gate, access=0xEC: P=1 DPL=3 type=4 286 Call Gate)
	 *  0x58: Expand-Down Stack (base=0x033000, limit=0x00FF, access=0x96: P=1 DPL=0 Expand-Down RW)
	 *  0x60: Tables RW Window (base=0x030000, limit=0x3FFF, access=0x92: Ring-0 window to GDT/LDT/TSS)
	 */
	/* 0x08: Ring-0 Code */
	mov	word ptr es:[0x08+0], 0xffff
	mov	word ptr es:[0x08+2], 0x0000
	mov	byte ptr es:[0x08+4], 0x01
	mov	byte ptr es:[0x08+5], 0x9a

	/* 0x10: Ring-0 Data */
	mov	word ptr es:[0x10+0], 0xffff
	mov	word ptr es:[0x10+2], 0x0000
	mov	byte ptr es:[0x10+4], 0x02
	mov	byte ptr es:[0x10+5], 0x92

	/* 0x18: Test 256-byte RW Data (phys 0x032000, limit 0x00FF) */
	mov	word ptr es:[0x18+0], 0x00ff
	mov	word ptr es:[0x18+2], 0x2000
	mov	byte ptr es:[0x18+4], 0x03
	mov	byte ptr es:[0x18+5], 0x92

	/* 0x20: Test 256-byte RO Data (phys 0x032000, limit 0x00FF, access 0x90) */
	mov	word ptr es:[0x20+0], 0x00ff
	mov	word ptr es:[0x20+2], 0x2000
	mov	byte ptr es:[0x20+4], 0x03
	mov	byte ptr es:[0x20+5], 0x90

	/* 0x28: Test Not-Present Data (P=0, access 0x12) */
	mov	word ptr es:[0x28+0], 0x00ff
	mov	word ptr es:[0x28+2], 0x2000
	mov	byte ptr es:[0x28+4], 0x03
	mov	byte ptr es:[0x28+5], 0x12

	/* 0x30: LDT (phys 0x031000, limit 0x003F, type=2) */
	mov	word ptr es:[0x30+0], 0x003f
	mov	word ptr es:[0x30+2], 0x1000
	mov	byte ptr es:[0x30+4], 0x03
	mov	byte ptr es:[0x30+5], 0x82

	/* 0x38: Available 286 TSS (phys 0x031200, limit 0x002B, type=1) */
	mov	word ptr es:[0x38+0], 0x002b
	mov	word ptr es:[0x38+2], 0x1200
	mov	byte ptr es:[0x38+4], 0x03
	mov	byte ptr es:[0x38+5], 0x81

	/* 0x40: Ring-3 Code (DPL=3, access=0xFA) */
	mov	word ptr es:[0x40+0], 0xffff
	mov	word ptr es:[0x40+2], 0x0000
	mov	byte ptr es:[0x40+4], 0x01
	mov	byte ptr es:[0x40+5], 0xfa

	/* 0x48: Ring-3 Data (DPL=3, access=0xF2) */
	mov	word ptr es:[0x48+0], 0xffff
	mov	word ptr es:[0x48+2], 0x0000
	mov	byte ptr es:[0x48+4], 0x02
	mov	byte ptr es:[0x48+5], 0xf2

	/* 0x50: 286 Call Gate (DPL=3, 0 params, target 0x0008:_pm_ring0_gate) */
	mov	word ptr es:[0x50+0], offset _pm_ring0_gate
	mov	word ptr es:[0x50+2], 0x0008
	mov	byte ptr es:[0x50+4], 0x00
	mov	byte ptr es:[0x50+5], 0xe4

	/* 0x58: Expand-Down Data/Stack (limit 0x00FF -> valid offsets 0x0100..0xFFFF) */
	mov	word ptr es:[0x58+0], 0x00ff
	mov	word ptr es:[0x58+2], 0x3000
	mov	byte ptr es:[0x58+4], 0x03
	mov	byte ptr es:[0x58+5], 0x96

	/* 0x60: Tables RW Window (phys 0x030000, limit 0x3FFF) */
	mov	word ptr es:[0x60+0], 0x3fff
	mov	word ptr es:[0x60+2], 0x0000
	mov	byte ptr es:[0x60+4], 0x03
	mov	byte ptr es:[0x60+5], 0x92

	/* 0x70: 2nd Available 286 TSS (phys 0x031300, limit 0x002B, type=1) */
	mov	word ptr es:[0x70+0], 0x002b
	mov	word ptr es:[0x70+2], 0x1300
	mov	byte ptr es:[0x70+4], 0x03
	mov	byte ptr es:[0x70+5], 0x81

	/* 0x78: 286 Task Gate -> TSS2 0x0070 (P=1 DPL=0 type=5) */
	mov	word ptr es:[0x78+0], 0x0000
	mov	word ptr es:[0x78+2], 0x0070
	mov	byte ptr es:[0x78+4], 0x00
	mov	byte ptr es:[0x78+5], 0x85

	/* 3. Populate LDT entry 0x04 (offset 0x00 in LDT at 0x3000:0x1000):
	 *    LDT[0] (selector 0x0004): 512-byte RW data at phys 0x032200, limit 0x01FF */
	mov	word ptr es:[0x1000+0], 0x01ff
	mov	word ptr es:[0x1000+2], 0x2200
	mov	byte ptr es:[0x1000+4], 0x03
	mov	byte ptr es:[0x1000+5], 0x92

	/* 4. Populate 286 TSS at 0x3000:0x1200 (SP0 at +2, SS0 at +4) */
	mov	word ptr es:[0x1200+2], 0xef00		/* Ring-0 interrupt/call-gate SP0 */
	mov	word ptr es:[0x1200+4], 0x0010		/* Ring-0 SS0 */

	/* 5. Populate 80286 PM IDT at 0x3000:0x0800 (vectors 0..13, 286 Interrupt Gates: access=0x86) */
	mov	si, offset _pm_vec_tbl
	mov	di, 0x0800
	mov	cx, 14
.Lpm_idt_lp:
	mov	ax, [si]
	mov	word ptr es:[di+0], ax			/* offset */
	mov	word ptr es:[di+2], 0x0008		/* selector CS=0x0008 */
	mov	byte ptr es:[di+4], 0x00
	mov	byte ptr es:[di+5], 0x86		/* P=1 DPL=0 286 Interrupt Gate (type 6) */
	add	si, 2
	add	di, 8
	loop	.Lpm_idt_lp

	/* 6. Load GDTR & IDTR from DS descriptor buffers */
	mov	word ptr [_og_gdtr+0], 0x007f		/* limit = 16 entries * 8 - 1 */
	mov	word ptr [_og_gdtr+2], 0x0000		/* base low = 0x0000 */
	mov	byte ptr [_og_gdtr+4], 0x03		/* base high = 0x03 -> 0x030000 */
	mov	byte ptr [_og_gdtr+5], 0x00
	lgdt	[_og_gdtr]

	mov	word ptr [_og_idtr+0], 0x006f		/* 14 entries * 8 - 1 */
	mov	word ptr [_og_idtr+2], 0x0800
	mov	byte ptr [_og_idtr+4], 0x03		/* 0x030800 */
	mov	byte ptr [_og_idtr+5], 0x00
	lidt	[_og_idtr]

	/* 7. Enter 80286 Protected Mode (MSW.PE = 1) + far jump to flush prefetch & load CS=0x0008 */
	smsw	ax
	or	ax, 1
	lmsw	ax
	jmp	0x0008:.Lpm_entered
.Lpm_entered:
	mov	ax, 0x0010
	mov	ds, ax
	mov	es, ax
	mov	ss, ax

	/* Load LDTR = 0x0030 and TR = 0x0038 */
	mov	ax, 0x0030
	lldt	ax
	mov	ax, 0x0038
	ltr	ax
	mov	word ptr [og_pm_active], 1

	/* Restore saved registers (drop saved Real-Mode ES!) */
	add	sp, 2
	pop	di
	pop	si
	pop	bp
	ret

/* Ring-3 -> Ring-0 Call Gate landing stub (invoked via `call 0x0050:0x0000`):
 * Sets AX = 0x2860, restores DS=ES=0x0010, and longjmps cleanly back to test! */
.globl _pm_ring0_gate
_pm_ring0_gate:
	mov	ax, 0x0010
	mov	ds, ax
	mov	es, ax
	mov	ax, 0x2860
	/* Return directly to caller's saved Ring-0 stack frame */
	mov	ss, [_og_r3_ret_ss]
	mov	sp, [_og_r3_ret_sp]
	mov	bp, [_og_r3_ret_bp]
	jmp	word ptr [_og_r3_ret_ip]

/* void rt_putc(uint64_t ch) -> [bp+4] = ch_lo */
rt_putc:
	push	bp
	mov	bp, sp
	push	di
	mov	bx, [_hdr_con_len]
	cmp	bx, 8192
	jae	1f
	mov	di, [_hdr_con_ptr]
	add	di, bx
	mov	al, [bp+4]
	mov	[di], al
	inc	bx
	mov	[_hdr_con_len], bx
1:
	pop	di
	pop	bp
	ret

/* void rt_exit(uint64_t code) */
rt_exit:
	push	bp
	mov	bp, sp
	mov	word ptr [_hdr_done_flag], 1
	pop	bp
	ret

/*
 * uint64_t rt_trap_try(og_eval_fn fn, struct og_eval_ctx *ctx, struct og_trap_info *trap)
 *   [bp+4] = fn (near offset in CS)
 *   [bp+6] = ctx (near offset in DS)
 *   [bp+8] = trap (near offset in DS)
 */
rt_trap_try:
	push	bp
	mov	bp, sp
	push	si
	push	di

	/* Zero struct og_trap_info (64 bytes) if non-NULL */
	mov	di, [bp+8]
	mov	[_og_trap_info], di
	test	di, di
	jz	.Ltt_nz
	mov	cx, 32
	xor	ax, ax
	rep stosw
.Ltt_nz:
	mov	[_og_trap_ss], ss
	mov	[_og_trap_sp], sp
	mov	[_og_trap_bp], bp
	mov	word ptr [_og_trap_active], 1

	/* Call fn(ctx) */
	push	word ptr [bp+6]
	mov	ax, [bp+4]
	call	ax
	add	sp, 2

	/* Returned normally without trapping */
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

/*
 * void rt_detect(struct og_cpu_info *info)
 *
 * Auto-detects exact 16-bit x86 generation & FPU using classic Intel AP-485 tests:
 *   1. FLAGS[12:15] stuck 1 -> 8086/8088/80186/NEC V30; stuck 0 -> 80286
 *   2. Shift count masking (CL=32) -> 8086/8088 (unmasked) vs 80186/V30 (masked)
 *   3. AAD 16 -> 0x12 (Intel 80186) vs 0x0c (NEC V20/V30 hardcoded base 10)
 *   4. FNINIT + FNSTSW + FNSTCW -> 8087 / 80287 FPU presence
 */
rt_detect:
	push	bp
	mov	bp, sp
	push	si
	push	di
	mov	di, [bp+4]		/* di = info */

	/* Zero first 64 bytes of info */
	push	di
	mov	cx, 32
	xor	ax, ax
	rep stosw
	pop	di

	/* si = caps, bx = quirks */
	mov	si, 0x0081		/* CAP_X86_8086 (1) | CAP_X86_TRAPS (0x80) */
	xor	bx, bx

	/* Step 1: Test FLAGS[12:15] */
	pushf
	xor	ax, ax
	push	ax
	popf
	pushf
	pop	ax
	popf
	and	ax, 0xf000
	cmp	ax, 0xf000
	je	.Ldet_pre286

	/* 80286 vs 386+: try setting FLAGS bits 12..14 (0x7000) in Real Mode!
	 * On 80286 Real Mode they stay 0; on 386+ they stick non-zero. */
	pushf
	mov	ax, 0x7000
	push	ax
	popf
	pushf
	pop	ax
	popf
	test	ax, 0x7000
	jnz	.Ldet_386plus
	or	si, 0x001a		/* CAP_X86_186(2) | CAP_X86_286(8) | CAP_X86_286_PM(0x10) */
	mov	word ptr [di+16], 0x0286
	mov	dx, offset str_cpu_286
	jmp	.Ldet_fpu
.Ldet_386plus:
	or	si, 0x001a
	mov	word ptr [di+16], 0x0386
	mov	dx, offset str_cpu_286
	jmp	.Ldet_fpu

.Ldet_pre286:
	/* Pre-286: FLAGS[12:15]=0xF000, PUSH SP pushes decremented SP, #DE pushes next IP */
	or	bx, 0x002a		/* QUIRK_8086_PUSH_SP(2) | FLAGS_HI1(8) | DE_NEXT_IP(0x20) */

	/* Step 2: Test shift count masking (CL=32) */
	mov	ax, 1
	mov	cl, 32
	shl	ax, cl
	test	ax, ax
	jnz	.Ldet_186_or_nec

	/* Intel 8086 / 8088 */
	or	bx, 0x0011		/* QUIRK_8086_SHIFT_UNMASK(1) | QUIRK_8086_IDIV_MIN(0x10) */
	mov	word ptr [di+16], 0x0086
	mov	dx, offset str_cpu_8086
	jmp	.Ldet_fpu

.Ldet_186_or_nec:
	or	si, 0x0002		/* CAP_X86_186 */
	/* Step 3: Test AAD 16 (Intel 80186 -> 0x12, NEC V20/V30 -> 0x0c) */
	mov	ax, 0x0102
	aad	16
	cmp	al, 0x0c
	je	.Ldet_nec

	mov	word ptr [di+16], 0x0186
	mov	dx, offset str_cpu_186
	jmp	.Ldet_fpu

.Ldet_nec:
	or	si, 0x0004		/* CAP_X86_NECV */
	or	bx, 0x0004		/* QUIRK_NECV_AAD_BASE10 */
	mov	word ptr [di+16], 0x0030
	mov	dx, offset str_cpu_v30

.Ldet_fpu:
	/* Step 4: Probe 8087 / 80287 FPU (pure 8086-safe: FNINIT + FNSTSW + FNSTCW) */
	mov	word ptr [_og_fpu_tmp], 0x55aa
	fninit
	nop
	nop
	fnstsw	[_og_fpu_tmp]
	cmp	word ptr [_og_fpu_tmp], 0
	jne	.Ldet_no_fpu
	mov	word ptr [_og_fpu_tmp], 0
	fnstcw	[_og_fpu_tmp]
	mov	ax, [_og_fpu_tmp]
	and	ax, 0x103f
	cmp	ax, 0x003f
	jne	.Ldet_no_fpu
	or	si, 0x0020		/* CAP_X86_FPU */
	/* Probe 8087 IEM bit (FNDISI sets CW bit 7 on 8087, NOP on 80287+) */
	fninit
	fndisi
	fnstcw	[_og_fpu_tmp]
	fwait
	test	word ptr [_og_fpu_tmp], 0x0080
	jz	.Ldet_fpu_inf
	or	bx, 0x0040		/* QUIRK_8087_IEM */
.Ldet_fpu_inf:
	/* 8087 and 80287 (CPU <= 80286) architecturally use projective infinity at reset (IC=0) */
	cmp	word ptr [di+16], 0x0386
	je	.Ldet_fpu_done
	or	bx, 0x0080		/* QUIRK_8087_PROJ_INF */
.Ldet_fpu_done:
	fninit
	test	si, 0x0008		/* 80286 -> 80287 */
	jz	.Ldet_8087_name
	or	si, 0x0040		/* CAP_X86_287 */
	jmp	.Ldet_no_fpu
.Ldet_8087_name:
	cmp	word ptr [di+16], 0x0086
	jne	.Ldet_no_fpu
	mov	dx, offset str_cpu_8086_87

.Ldet_no_fpu:
	mov	[di+0], si		/* caps */
	mov	[di+8], bx		/* quirks */
	mov	word ptr [di+32], 1	/* OG_MODE_STANDALONE */
	mov	word ptr [di+48], 16	/* word_bits = 16 */
	mov	word ptr [di+56], 0	/* endian_be = 0 (LE) */
	mov	word ptr [di+64], offset str_arch_x86
	mov	[di+66], dx		/* cpu_name */

	/* Board name from _hdr_board_hint */
	mov	ax, [_hdr_board_hint]
	cmp	ax, 1
	je	.Lb_5150
	cmp	ax, 2
	je	.Lb_m24
	cmp	ax, 3
	je	.Lb_186
	cmp	ax, 4
	je	.Lb_v30
	cmp	ax, 5
	je	.Lb_at
	mov	word ptr [di+68], offset str_brd_gen
	jmp	.Lb_done
.Lb_5150:
	mov	word ptr [di+66], offset str_cpu_8088
	mov	word ptr [di+68], offset str_brd_5150
	jmp	.Lb_done
.Lb_m24:
	mov	word ptr [di+68], offset str_brd_m24
	jmp	.Lb_done
.Lb_186:
	mov	word ptr [di+68], offset str_brd_186
	jmp	.Lb_done
.Lb_v30:
	mov	word ptr [di+68], offset str_brd_v30
	jmp	.Lb_done
.Lb_at:
	mov	word ptr [di+68], offset str_brd_at
.Lb_done:
	pop	di
	pop	si
	pop	bp
	ret

.rodata
_rm_vec_tbl:
	.short _vec_0, _vec_1, _vec_2, _vec_3, _vec_4, _vec_5, _vec_6, _vec_7
	.short _vec_8, _vec_9, _vec_10, _vec_11, _vec_12, _vec_13

_pm_vec_tbl:
	.short _vec_0, _vec_1, _vec_2, _vec_3, _vec_4, _vec_5, _vec_6, _vec_7
	.short _pm_vec_8, _vec_9, _pm_vec_10, _pm_vec_11, _pm_vec_12, _pm_vec_13

str_arch_x86:		.asciz "x86_16"
str_cpu_8088:		.asciz "i8088"
str_cpu_8086:		.asciz "i8086"
str_cpu_8086_87:	.asciz "i8086+i8087"
str_cpu_186:		.asciz "i80186"
str_cpu_v30:		.asciz "nec-v30"
str_cpu_286:		.asciz "i80286"
str_brd_5150:		.asciz "mame-ibm5150"
str_brd_m24:		.asciz "mame-m24"
str_brd_186:		.asciz "mame-clxvme186"
str_brd_v30:		.asciz "mame-comdesk"
str_brd_at:		.asciz "mame-at"
str_brd_gen:		.asciz "standalone"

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
_og_gdtr:		.space 6
_og_idtr:		.space 6
.align 2
_og_rt_ops:		.space 32
_og_scratch:		.space 2048
_og_con_buf:		.space 8192
