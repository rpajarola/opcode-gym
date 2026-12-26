"""
Exact Fraction-based IEEE-754 and VAX floating-point reference model (MIT License).

Generalized from gxemul's test/alpha/fpmodel.py so every architecture in
opcode-gym can compute exact expected FP results and rounding behavior
independent of host FPU quirks.
"""

from fractions import Fraction
from gen.corpus import MASK64, sext


class FpTrap(Exception):
    """Raised when an operation produces an FP trap/exceptional condition."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


RND_CHOPPED = 0   # RZ (toward zero)
RND_MINUS = 1     # RM (toward -infinity)
RND_NORMAL = 2    # RN (nearest, ties to even)
RND_PLUS = 3      # RP (toward +infinity)
RND_VAX = 4       # VAX round half away from zero


def round_to(r: Fraction, p: int, mode: int) -> tuple[bool, int, int]:
    """Round exact Fraction r to p significant bits.
    Returns (negative, significand_n, shift) with |result| = n * 2^shift,
    2^(p-1) <= n < 2^p, or n == 0 for zero.
    """
    neg = r < 0
    a = -r if neg else r
    if a == 0:
        return neg, 0, 0
    e = a.numerator.bit_length() - a.denominator.bit_length()
    if a < Fraction(2) ** e:
        e -= 1
    shift = e - p + 1
    scaled = a / (Fraction(2) ** shift)
    n = scaled.numerator // scaled.denominator
    rem = scaled - n
    up = False
    if mode == RND_CHOPPED:
        up = False
    elif mode == RND_MINUS:
        up = neg and rem > 0
    elif mode == RND_PLUS:
        up = (not neg) and rem > 0
    elif mode == RND_NORMAL:
        up = rem > Fraction(1, 2) or (rem == Fraction(1, 2) and (n & 1) != 0)
    elif mode == RND_VAX:
        up = rem >= Fraction(1, 2)
    if up:
        n += 1
        if n == (1 << p):
            n >>= 1
            shift += 1
    return neg, n, shift


def ieee_t_decode(x: int) -> tuple[Fraction, int]:
    """Decode IEEE-754 binary64 (Alpha T-float) bits into (value, sign)."""
    s = (x >> 63) & 1
    e = (x >> 52) & 0x7ff
    f = x & ((1 << 52) - 1)
    if e == 0x7ff:
        raise FpTrap("inf/nan")
    if e == 0:
        if f != 0:
            raise FpTrap("denormal")
        return Fraction(0), s
    v = Fraction((1 << 52) | f) * (Fraction(2) ** (e - 1023 - 52))
    return (-v if s else v), s


def ieee_pack_t_layout(
    r: Fraction,
    single: bool,
    mode: int,
    zero_sign: int,
    underflow_trap: bool = False,
    underflow_keeps_sign: bool = False,
) -> int:
    """Round exact Fraction r to S (24b) or T (53b) in Alpha 64-bit register layout."""
    p = 24 if single else 53
    emin, emax = (-126, 127) if single else (-1022, 1023)
    neg, n, shift = round_to(r, p, mode)
    if n == 0:
        return zero_sign << 63
    E = shift + p - 1
    if E > emax:
        raise FpTrap("overflow")
    if E < emin:
        if underflow_trap:
            raise FpTrap("underflow")
        return (1 << 63) if (underflow_keeps_sign and neg) else 0
    frac = (n - (1 << (p - 1))) << (53 - p)
    return ((1 if neg else 0) << 63) | ((E + 1023) << 52) | frac


def ieee_arith_alpha(
    op: str,
    single: bool,
    a_bits: int,
    b_bits: int,
    mode: int,
    underflow_trap: bool = False,
    underflow_keeps_sign: bool = False,
) -> int:
    a, sa = ieee_t_decode(a_bits)
    b, sb = ieee_t_decode(b_bits)
    if op == "add":
        r = a + b
    elif op == "sub":
        r = a - b
    elif op == "mul":
        r = a * b
    elif op == "div":
        if b == 0:
            raise FpTrap("divzero")
        r = a / b
    else:
        raise ValueError(f"unknown op {op}")

    if r == 0:
        if op in ("mul", "div"):
            zs = sa ^ sb
        else:
            bs = sb ^ (1 if op == "sub" else 0)
            if a == 0 and b == 0 and sa == bs:
                zs = sa
            else:
                zs = 1 if mode == RND_MINUS else 0
    else:
        zs = 0
    return ieee_pack_t_layout(
        r,
        single=single,
        mode=mode,
        zero_sign=zs,
        underflow_trap=underflow_trap,
        underflow_keeps_sign=underflow_keeps_sign,
    )


def round_to_int(r: Fraction, mode: int) -> int:
    fl = r.numerator // r.denominator
    rem = r - fl
    if rem == 0:
        return fl
    if mode == RND_CHOPPED:
        return fl if r >= 0 else fl + 1
    if mode == RND_MINUS:
        return fl
    if mode == RND_PLUS:
        return fl + 1
    if mode == RND_NORMAL:
        if rem > Fraction(1, 2) or (rem == Fraction(1, 2) and (fl & 1) != 0):
            return fl + 1
        return fl
    if mode == RND_VAX:
        a = abs(r)
        q = a.numerator // a.denominator
        if a - q >= Fraction(1, 2):
            q += 1
        return -q if r < 0 else q
    raise ValueError(f"unknown mode {mode}")


def alpha_cvttq(x: int, mode: int) -> int:
    a, _ = ieee_t_decode(x)
    q = round_to_int(a, mode)
    if q < -(1 << 63) or q >= (1 << 63):
        raise FpTrap("int_overflow")
    return q & MASK64


def alpha_cvtq_ieee(x: int, single: bool, mode: int) -> int:
    return ieee_pack_t_layout(Fraction(sext(x, 64)), single=single, mode=mode, zero_sign=0)


def alpha_cvtts(x: int, mode: int) -> int:
    a, s = ieee_t_decode(x)
    return ieee_pack_t_layout(a, single=True, mode=mode, zero_sign=s)


def alpha_cvtlq(x: int) -> int:
    v = (((x >> 62) & 3) << 30) | ((x >> 29) & 0x3fffffff)
    return sext(v, 32) & MASK64


def alpha_cvtql(x: int) -> int:
    return (((x >> 30) & 3) << 62) | ((x & 0x3fffffff) << 29)


def alpha_lds_reg(m: int) -> int:
    sign = (m >> 31) & 1
    exp = (m >> 23) & 0xff
    emsb = exp >> 7
    if emsb:
        mid = 7 if exp == 0xff else 0
    else:
        mid = 7 if exp != 0 else 0
    return (sign << 63) | (emsb << 62) | (mid << 59) | ((m & 0x3fffffff) << 29)


def alpha_sts_mem(fa: int) -> int:
    return (((fa >> 62) & 3) << 30) | ((fa >> 29) & 0x3fffffff)


def alpha_ldf_reg(m: int) -> int:
    """SRM v6 §4.8.1 & Table 2-1: LDF 32-bit memory word -> 64-bit FP register."""
    m &= 0xffffffff
    sign = (m >> 15) & 1
    exp8 = (m >> 7) & 0xff
    frac_hi7 = m & 0x7f
    frac_lo16 = (m >> 16) & 0xffff
    if exp8 == 0:
        exp11 = 0
    elif exp8 & 0x80:
        exp11 = 0x400 | (exp8 & 0x7f)  # Note: 0xff maps to 0x47f (normal in VAX F!)
    else:
        exp11 = 0x380 | (exp8 & 0x7f)
    return (sign << 63) | (exp11 << 52) | (frac_hi7 << 45) | (frac_lo16 << 29)


def alpha_stf_mem(fa: int) -> int:
    """SRM v6 §4.8.5: STF 64-bit FP register -> 32-bit memory word."""
    return ((((fa >> 29) & 0xffff) << 16)
            | (((fa >> 62) & 3) << 14)
            | ((fa >> 45) & 0x3fff))


def alpha_ldg_reg(m: int) -> int:
    """SRM v6 §4.8.2 & §4.8.6: LDG/STG four 16-bit word-swap (self-inverse)."""
    m &= MASK64
    return (((m & 0xffff) << 48)
            | (((m >> 16) & 0xffff) << 32)
            | (((m >> 32) & 0xffff) << 16)
            | ((m >> 48) & 0xffff))


alpha_stg_mem = alpha_ldg_reg


def vax_f_decode(x: int) -> Fraction:
    s = (x >> 63) & 1
    e11 = (x >> 52) & 0x7ff
    e = ((e11 >> 10) << 7) | (e11 & 0x7f)
    f = (x >> 29) & ((1 << 23) - 1)
    if e == 0:
        if s:
            raise FpTrap("reserved_operand")
        return Fraction(0)
    v = Fraction((1 << 23) | f) * (Fraction(2) ** (e - 128 - 24))
    return -v if s else v


def vax_g_decode(x: int) -> Fraction:
    s = (x >> 63) & 1
    e = (x >> 52) & 0x7ff
    f = x & ((1 << 52) - 1)
    if e == 0:
        if s:
            raise FpTrap("reserved_operand")
        return Fraction(0)
    v = Fraction((1 << 52) | f) * (Fraction(2) ** (e - 1024 - 53))
    return -v if s else v


def vax_d_decode(x: int) -> Fraction:
    s = (x >> 63) & 1
    e = (x >> 55) & 0xff
    f = x & ((1 << 55) - 1)
    if e == 0:
        if s:
            raise FpTrap("reserved_operand")
        return Fraction(0)
    v = Fraction((1 << 55) | f) * (Fraction(2) ** (e - 128 - 56))
    return -v if s else v


def alpha_cvtgq(x: int, mode: int = RND_VAX) -> int:
    a = vax_g_decode(x)
    q = round_to_int(a, mode)
    if q < -(1 << 63) or q >= (1 << 63):
        raise FpTrap("int_overflow")
    return q & MASK64


def vax_pack(r: Fraction, fmt: str, mode: int = RND_VAX) -> int:
    p = {"f": 24, "g": 53, "d": 56}[fmt]
    neg, n, shift = round_to(r, p, mode)
    if n == 0:
        return 0
    if fmt == "f":
        e = shift + p + 128
        if e < 1 or e > 255:
            raise FpTrap("vax_range")
        e11 = (0x400 | (e & 0x7f)) if (e & 0x80) else (0x380 | (e & 0x7f))
        return ((1 if neg else 0) << 63) | (e11 << 52) | ((n - (1 << 23)) << 29)
    if fmt == "d":
        e = shift + p + 128
        if e < 1 or e > 255:
            raise FpTrap("vax_range")
        return ((1 if neg else 0) << 63) | (e << 55) | (n - (1 << 55))
    e = shift + p + 1024
    if e < 1 or e > 2047:
        raise FpTrap("vax_range")
    return ((1 if neg else 0) << 63) | (e << 52) | (n - (1 << 52))
