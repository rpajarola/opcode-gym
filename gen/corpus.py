"""
Shared operand corpora for opcode-gym (MIT License).

Provides deterministic edge-case and seeded-PRNG operand sets for 32-bit
and 64-bit integer, shift/bitfield, and IEEE-754 floating-point tests.
"""

import random
import struct

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def sext(x: int, bits: int) -> int:
    x &= (1 << bits) - 1
    return x - (1 << bits) if x >> (bits - 1) else x


INT64_EDGE = [
    0,
    1,
    2,
    0x7f,
    0x80,
    0xff,
    0x100,
    0x7fff,
    0x8000,
    0xffff,
    0x7fffffff,
    0x80000000,
    0xffffffff,
    0x100000000,
    0x7fffffffffffffff,
    0x8000000000000000,
    MASK64,
    MASK64 - 1,
    0x0123456789abcdef,
    0xfedcba9876543210,
    0x00ff00ff00ff00ff,
    0x8080808080808080,
    0x7f7f7f7f7f7f7f7f,
]

INT32_EDGE = [
    0,
    1,
    2,
    0x7f,
    0x80,
    0xff,
    0x100,
    0x7fff,
    0x8000,
    0xffff,
    0x7fffffff,
    0x80000000,
    0xfffffffe,
    0xffffffff,
    0x01234567,
    0xfedcba98,
    0x55555555,
    0xaaaaaaaa,
]

SHIFT_EDGE = [0, 1, 7, 8, 15, 16, 31, 32, 33, 62, 63, 64, 65, 127, 255]


def int64_values(rng: random.Random, extra: int = 24) -> list[int]:
    vals = list(INT64_EDGE)
    for _ in range(extra):
        kind = rng.randrange(4)
        if kind == 0:
            vals.append(rng.getrandbits(64))
        elif kind == 1:
            vals.append(sext(rng.getrandbits(32), 32) & MASK64)
        elif kind == 2:
            vals.append(rng.getrandbits(rng.randrange(1, 64)))
        else:
            vals.append(rng.choice(INT64_EDGE) ^ (1 << rng.randrange(64)))
    return vals


def int32_values(rng: random.Random, extra: int = 24) -> list[int]:
    vals = list(INT32_EDGE)
    for _ in range(extra):
        kind = rng.randrange(3)
        if kind == 0:
            vals.append(rng.getrandbits(32))
        elif kind == 1:
            vals.append(rng.getrandbits(rng.randrange(1, 32)))
        else:
            vals.append(rng.choice(INT32_EDGE) ^ (1 << rng.randrange(32)))
    return vals


def f64_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def f32_bits(x: float) -> int:
    return struct.unpack("<I", struct.pack("<f", x))[0]


def f32_as_f64_bits(x: float) -> int:
    """Single-precision value widened to IEEE-754 double (Alpha S-in-reg format)."""
    f = struct.unpack("<f", struct.pack("<f", x))[0]
    return f64_bits(f)


FP_NORMAL_FLOATS = [
    0.0,
    -0.0,
    1.0,
    -1.0,
    2.0,
    -2.0,
    0.5,
    3.0,
    10.0,
    0.1,
    -0.1,
    1.5,
    1.0 / 3.0,
    2.0 / 3.0,
    1e5,
    -1e5,
    1e-5,
    1.0 + 2.0**-23,
    1.0 + 2.0**-52,
    4096.0,
    16777215.0,
    16777217.0,
]


def fp_normal_values(rng: random.Random, single: bool, extra: int = 12) -> list[int]:
    vals = list(FP_NORMAL_FLOATS)
    for _ in range(extra):
        m = rng.uniform(1.0, 2.0)
        e = rng.randrange(-18, 19)
        v = m * (2.0**e)
        if rng.randrange(2):
            v = -v
        vals.append(v)
    conv = f32_as_f64_bits if single else f64_bits
    return [conv(v) for v in vals]
