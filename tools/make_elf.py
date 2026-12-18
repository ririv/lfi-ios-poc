#!/usr/bin/env python3
"""Create a tiny, unsigned, little-endian ELF64/AArch64 PT_LOAD fixture.
No external toolchain, relocation, interpreter, libc, or syscall is involved.
"""
import pathlib
import struct
import sys

PAGE = 0x4000
CODE = struct.pack("<II", 0x52800540, 0xD65F03C0)  # mov w0,#42; ret

def make_elf():
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    ehdr = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, 183, 1,
                       PAGE, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, PAGE, PAGE, PAGE, len(CODE), len(CODE), PAGE)
    return (ehdr + phdr).ljust(PAGE, b"\0") + CODE.ljust(PAGE, b"\0")

if __name__ == "__main__":
    pathlib.Path(sys.argv[1]).write_bytes(make_elf())
