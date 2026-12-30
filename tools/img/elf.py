"""
ELF32/ELF64 static executable emitter for opcode-gym (MIT License).

Directly emits static executables with a single RWX PT_LOAD segment plus
.symtab/.strtab/.shstrtab so emulator debuggers (like gxemul) resolve symbols.
"""

from __future__ import annotations

import struct

EM_ALPHA = 0x9026
EM_68K = 4
EM_860 = 7
EM_MIPS = 8
EM_PPC = 20
EM_88K = 5
EM_NS32K = 97
EM_SPARC = 2
EM_SPARC32PLUS = 18
EM_SPARCV9 = 43


def build_elf64(
    image: bytes,
    bss_size: int,
    base_vaddr: int,
    entry_offset: int,
    relocs64: list[int],
    symbols: dict[str, int],
    machine: int = EM_ALPHA,
    big_endian: bool = False,
    relocs32: list[int] | None = None,
) -> bytes:
    """Emit a static ELF64 executable with base_vaddr applied to all relocs64/relocs32."""
    end = ">" if big_endian else "<"
    ei_data = 2 if big_endian else 1

    buf = bytearray(image)
    for off in relocs64:
        (val,) = struct.unpack_from(end + "Q", buf, off)
        struct.pack_into(end + "Q", buf, off, (val + base_vaddr) & 0xffffffffffffffff)
    if relocs32:
        base32 = base_vaddr & 0xffffffff
        for off in relocs32:
            (val,) = struct.unpack_from(end + "I", buf, off)
            struct.pack_into(end + "I", buf, off, (val + base32) & 0xffffffff)

    # File layout:
    #   0x0000: ELF64 header (64 bytes)
    #   0x0040: 1 PT_LOAD program header (56 bytes)
    #   0x10000: payload bytes (64 KiB aligned for Alpha/PPC/MIPS 8k/64k pages)
    file_off = 0x10000
    filesz = len(buf)
    memsz = filesz + bss_size

    # Build .strtab, .symtab, .shstrtab after payload
    strtab = bytearray(b"\x00")
    symtab = bytearray(24)  # null symbol entry
    for name, off in sorted(symbols.items(), key=lambda kv: kv[1]):
        if name.startswith("."):
            continue
        name_off = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        st_info = (1 << 4) | 0  # STB_GLOBAL, STT_NOTYPE
        st_value = (base_vaddr + off) & 0xffffffffffffffff
        symtab.extend(struct.pack(end + "IBBHQQ", name_off, st_info, 0, 1, st_value, 0))

    shstrtab = bytearray(b"\x00")
    sh_names: dict[str, int] = {}
    for sname in (".text", ".strtab", ".symtab", ".shstrtab"):
        sh_names[sname] = len(shstrtab)
        shstrtab.extend(sname.encode("ascii") + b"\x00")

    def align8(n: int) -> int:
        return (n + 7) & ~7

    strtab_off = align8(file_off + filesz)
    symtab_off = align8(strtab_off + len(strtab))
    shstrtab_off = align8(symtab_off + len(symtab))
    shdr_off = align8(shstrtab_off + len(shstrtab))

    # ELF64 header
    e_ident = struct.pack(
        "16B",
        0x7f, ord("E"), ord("L"), ord("F"),
        2,        # ELFCLASS64
        ei_data,  # LSB / MSB
        1,        # EV_CURRENT
        0, 0, 0, 0, 0, 0, 0, 0, 0,
    )
    ehdr = e_ident + struct.pack(
        end + "HHIQQQIHHHHHH",
        2,                          # ET_EXEC
        machine,
        1,                          # EV_CURRENT
        (base_vaddr + entry_offset) & 0xffffffffffffffff,
        64,                         # e_phoff
        shdr_off,                   # e_shoff
        0,                          # e_flags
        64,                         # e_ehsize
        56,                         # e_phentsize
        1,                          # e_phnum
        64,                         # e_shentsize
        5,                          # e_shnum (null, .text, .strtab, .symtab, .shstrtab)
        4,                          # e_shstrndx
    )

    # Program header: PT_LOAD (PF_R | PF_W | PF_X = 7)
    phdr = struct.pack(
        end + "IIQQQQQQ",
        1,          # PT_LOAD
        7,          # PF_R|PF_W|PF_X
        file_off,
        base_vaddr & 0xffffffffffffffff,
        base_vaddr & 0xffffffffffffffff,
        filesz,
        memsz,
        0x10000,
    )

    # Section headers
    shdrs = bytearray()
    shdrs.extend(b"\x00" * 64)  # 0: SHT_NULL
    # 1: .text (PROGBITS, ALLOC|EXECINSTR|WRITE)
    shdrs.extend(struct.pack(
        end + "IIQQQQIIQQ",
        sh_names[".text"], 1, 7, base_vaddr & 0xffffffffffffffff,
        file_off, filesz, 0, 0, 16, 0,
    ))
    # 2: .strtab (SHT_STRTAB = 3)
    shdrs.extend(struct.pack(
        end + "IIQQQQIIQQ",
        sh_names[".strtab"], 3, 0, 0,
        strtab_off, len(strtab), 0, 0, 1, 0,
    ))
    # 3: .symtab (SHT_SYMTAB = 2, link = 2)
    shdrs.extend(struct.pack(
        end + "IIQQQQIIQQ",
        sh_names[".symtab"], 2, 0, 0,
        symtab_off, len(symtab), 2, 1, 8, 24,
    ))
    # 4: .shstrtab (SHT_STRTAB = 3)
    shdrs.extend(struct.pack(
        end + "IIQQQQIIQQ",
        sh_names[".shstrtab"], 3, 0, 0,
        shstrtab_off, len(shstrtab), 0, 0, 1, 0,
    ))

    out = bytearray()
    out.extend(ehdr)
    out.extend(phdr)
    out.extend(b"\x00" * (file_off - len(out)))
    out.extend(buf)
    out.extend(b"\x00" * (strtab_off - len(out)))
    out.extend(strtab)
    out.extend(b"\x00" * (symtab_off - len(out)))
    out.extend(symtab)
    out.extend(b"\x00" * (shstrtab_off - len(out)))
    out.extend(shstrtab)
    out.extend(b"\x00" * (shdr_off - len(out)))
    out.extend(shdrs)
    return bytes(out)


def build_elf32(
    image: bytes,
    bss_size: int,
    base_vaddr: int,
    entry_offset: int,
    relocs32: list[int],
    symbols: dict[str, int],
    machine: int = EM_88K,
    big_endian: bool = True,
    page_align: int = 0x1000,
) -> bytes:
    """Emit a static ELF32 executable with base_vaddr applied to all relocs32."""
    end = ">" if big_endian else "<"
    ei_data = 2 if big_endian else 1

    buf = bytearray(image)
    for off in relocs32:
        (val,) = struct.unpack_from(end + "I", buf, off)
        struct.pack_into(end + "I", buf, off, (val + base_vaddr) & 0xffffffff)

    file_off = page_align
    filesz = len(buf)
    memsz = filesz + bss_size

    strtab = bytearray(b"\x00")
    symtab = bytearray(16)  # null symbol entry
    for name, off in sorted(symbols.items(), key=lambda kv: kv[1]):
        if name.startswith("."):
            continue
        name_off = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        st_info = (1 << 4) | 0
        st_value = (base_vaddr + off) & 0xffffffff
        symtab.extend(struct.pack(end + "IIIBBH", name_off, st_value, 0, st_info, 0, 1))

    shstrtab = bytearray(b"\x00")
    sh_names: dict[str, int] = {}
    for sname in (".text", ".strtab", ".symtab", ".shstrtab"):
        sh_names[sname] = len(shstrtab)
        shstrtab.extend(sname.encode("ascii") + b"\x00")

    def align4(n: int) -> int:
        return (n + 3) & ~3

    strtab_off = align4(file_off + filesz)
    symtab_off = align4(strtab_off + len(strtab))
    shstrtab_off = align4(symtab_off + len(symtab))
    shdr_off = align4(shstrtab_off + len(shstrtab))

    e_ident = struct.pack(
        "16B",
        0x7f, ord("E"), ord("L"), ord("F"),
        1,        # ELFCLASS32
        ei_data,
        1,
        0, 0, 0, 0, 0, 0, 0, 0, 0,
    )
    ehdr = e_ident + struct.pack(
        end + "HHIIIIIHHHHHH",
        2,          # ET_EXEC
        machine,
        1,
        (base_vaddr + entry_offset) & 0xffffffff,
        52,         # e_phoff
        shdr_off,
        0,
        52,         # e_ehsize
        32,         # e_phentsize
        1,          # e_phnum
        40,         # e_shentsize
        5,          # e_shnum
        4,          # e_shstrndx
    )
    phdr = struct.pack(
        end + "IIIIIIII",
        1,          # PT_LOAD
        file_off,
        base_vaddr & 0xffffffff,
        base_vaddr & 0xffffffff,
        filesz,
        memsz,
        7,          # PF_R|PF_W|PF_X
        page_align,
    )

    shdrs = bytearray()
    shdrs.extend(b"\x00" * 40)  # 0: SHT_NULL
    shdrs.extend(struct.pack(
        end + "IIIIIIIIII",
        sh_names[".text"], 1, 7, base_vaddr & 0xffffffff,
        file_off, filesz, 0, 0, 16, 0,
    ))
    shdrs.extend(struct.pack(
        end + "IIIIIIIIII",
        sh_names[".strtab"], 3, 0, 0,
        strtab_off, len(strtab), 0, 0, 1, 0,
    ))
    shdrs.extend(struct.pack(
        end + "IIIIIIIIII",
        sh_names[".symtab"], 2, 0, 0,
        symtab_off, len(symtab), 2, 1, 4, 16,
    ))
    shdrs.extend(struct.pack(
        end + "IIIIIIIIII",
        sh_names[".shstrtab"], 3, 0, 0,
        shstrtab_off, len(shstrtab), 0, 0, 1, 0,
    ))

    out = bytearray()
    out.extend(ehdr)
    out.extend(phdr)
    out.extend(b"\x00" * (file_off - len(out)))
    out.extend(buf)
    out.extend(b"\x00" * (strtab_off - len(out)))
    out.extend(strtab)
    out.extend(b"\x00" * (symtab_off - len(out)))
    out.extend(symtab)
    out.extend(b"\x00" * (shstrtab_off - len(out)))
    out.extend(shstrtab)
    out.extend(b"\x00" * (shdr_off - len(out)))
    out.extend(shdrs)
    return bytes(out)
