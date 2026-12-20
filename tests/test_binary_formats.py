"""Mach-O and PE symbol-table parsing (C2), on synthetic binaries built here."""

from __future__ import annotations

import random
import struct

import pytest

from app.models import TECH_BINARY_STRING, TECH_BINARY_SYMBOL
from app.scanners import binary


def macho64(names: list[str]) -> bytes:
    strtab = b"\0" + b"".join(b"_" + n.encode() + b"\0" for n in names)
    stroff = 32 + 24
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 1, 24, 0, 0)
    symtab = struct.pack("<IIIIII", 2, 24, 0, 0, stroff, len(strtab))
    return hdr + symtab + strtab


def fat(*slices: bytes) -> bytes:
    out = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    off = 0x1000
    body = bytearray()
    for sl in slices:
        out += struct.pack(">iiIII", 0x01000007, 3, off + len(body), len(sl), 12)
        body += sl + b"\0" * (-len(sl) % 16)
    out += b"\0" * (off - len(out))
    return bytes(out + body)


def pe64(imports: list[str], exports: list[str] = (), extra: bytes = b"") -> bytes:
    img = bytearray(0x400)
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x40)
    img[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", img, 0x44, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = 0x58
    struct.pack_into("<H", img, opt, 0x20B)
    struct.pack_into("<I", img, opt + 108, 16)
    sec = opt + 0xF0
    img[sec:sec + 8] = b".idata\0\0"
    struct.pack_into("<IIII", img, sec + 8, 0x200, 0x1000, 0x200, 0x200)

    def put(rva, b):
        img[0x200 + rva - 0x1000: 0x200 + rva - 0x1000 + len(b)] = b

    # Import descriptor -> ILT at 0x1040, DLL name at 0x1080, names from 0x1090.
    struct.pack_into("<II", img, opt + 112 + 8, 0x1000, 40)
    put(0x1000, struct.pack("<IIIII", 0x1040, 0, 0, 0x1080, 0x1040))
    put(0x1080, b"libcrypto-3-x64.dll\0")
    at, ilt = 0x1090, []
    for n in imports:
        put(at, b"\0\0" + n.encode() + b"\0")
        ilt.append(at)
        at += 2 + len(n) + 1 + 1
    ilt.append((1 << 63) | 5)          # an import by ordinal: no name to read
    put(0x1040, b"".join(struct.pack("<Q", x) for x in ilt) + b"\0" * 8)
    if exports:
        struct.pack_into("<II", img, opt + 112, 0x1100, 40)
        hdr = bytearray(40)
        struct.pack_into("<I", hdr, 24, len(exports))
        struct.pack_into("<I", hdr, 32, 0x1130)
        put(0x1100, bytes(hdr))
        at = 0x1140
        rvas = []
        for n in exports:
            put(at, n.encode() + b"\0")
            rvas.append(at)
            at += len(n) + 1
        put(0x1130, b"".join(struct.pack("<I", r) for r in rvas))
    return bytes(img) + extra


def _symbol_hits(data, kind):
    return {(f.evidence[0].symbol, f.evidence[0].technique, f.evidence[0].context)
            for f in binary.analyse_bytes(data, "x", kind) if f.rule_id == "bin.symbol"}


def test_macho_symbol_table_is_read():
    d = macho64(["RSA_sign", "ECDSA_do_sign", "printf"])
    assert binary.file_kind(d[:8], __import__("pathlib").Path("a")) == "macho"
    hits = _symbol_hits(d, "macho")
    assert ("RSA_sign", TECH_BINARY_SYMBOL, "Mach-O symbol table (LC_SYMTAB)") in hits
    assert ("ECDSA_do_sign", TECH_BINARY_SYMBOL, "Mach-O symbol table (LC_SYMTAB)") in hits


def test_universal_binary_reads_every_slice():
    d = fat(macho64(["RSA_sign"]), macho64(["ECDSA_do_sign"]))
    syms = {h[0] for h in _symbol_hits(d, "macho")}
    assert {"RSA_sign", "ECDSA_do_sign"} <= syms


def test_java_class_file_is_not_parsed_as_universal():
    cls = struct.pack(">IHH", 0xCAFEBABE, 0, 52) + b"\0" * 64
    assert binary._macho_string_tables(cls) == []


def test_pe_imports_and_exports_are_read():
    d = pe64(["RSA_sign", "CreateFileW"], exports=["RSA_verify"])
    assert binary._pe_symbols(d) == {"RSA_sign", "CreateFileW", "RSA_verify"}
    hits = _symbol_hits(d, "pe")
    assert ("RSA_sign", TECH_BINARY_SYMBOL, "PE import and export tables") in hits
    assert ("RSA_verify", TECH_BINARY_SYMBOL, "PE import and export tables") in hits


def test_pe_stray_string_is_not_reported_when_the_table_was_read():
    # The import table is read and names no crypto routine; a stray string
    # elsewhere in the file is not linkage and must not be reported as such.
    d = pe64(["CreateFileW"], extra=b"\0RSA_sign\0")
    assert _symbol_hits(d, "pe") == set()


def test_unparseable_pe_falls_back_to_strings_at_reduced_confidence():
    d = b"MZ" + b"\0" * 100 + b"RSA_sign\0"
    hits = [f for f in binary.analyse_bytes(d, "x", "pe") if f.rule_id == "bin.symbol"]
    assert hits and hits[0].evidence[0].technique == TECH_BINARY_STRING
    assert hits[0].evidence[0].confidence < 0.9


@pytest.mark.parametrize("build,kind", [
    (lambda: macho64(["RSA_sign"]), "macho"),
    (lambda: fat(macho64(["RSA_sign"])), "macho"),
    (lambda: pe64(["RSA_sign"], exports=["RSA_verify"]), "pe"),
])
def test_truncated_and_mutated_inputs_never_raise(build, kind):
    good = build()
    for cut in range(0, len(good), 7):
        binary.analyse_bytes(good[:cut], "x", kind)
    rng = random.Random(1234)
    for _ in range(300):
        b = bytearray(good)
        for _ in range(rng.randint(1, 8)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        binary.analyse_bytes(bytes(b), "x", kind)


def test_huge_counts_are_bounded():
    d = bytearray(macho64(["RSA_sign"]))
    struct.pack_into("<I", d, 16, 0xFFFFFFFF)      # ncmds
    assert binary._macho_string_tables(bytes(d)) == []
    f = bytearray(fat(macho64(["RSA_sign"])))
    struct.pack_into(">I", f, 4, 10_000)           # nfat_arch
    assert binary._macho_string_tables(bytes(f)) == []
