"""Binary and firmware scanner.

This is the sensor that reaches where source-code analysis cannot: vendor
appliances, SCADA firmware, statically linked blobs, anything shipped without
source. Critical infrastructure is full of such code, and an inventory that
covers only first-party source is not an inventory.

Three techniques, in descending order of confidence:

* **ELF symbol tables.** We parse the section headers and read ``.dynstr`` /
  ``.strtab`` directly, so a symbol match is genuine evidence rather than an
  incidental byte sequence.
* **Constant matching.** S-boxes and round-constant tables sit verbatim in
  read-only data and survive stripping.
* **Version banners.** Pin the exact library build and therefore its known
  weaknesses.

Pure Python, no external tooling, so it runs anywhere the console runs.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Iterator, Optional

from .. import completeness as C
from .. import config, fspolicy
from ..fspolicy import FsPolicy
from ..knowledge import rules_binary as rb
from ..knowledge import algorithms as K
from ..models import (
    ASSET_ALGORITHM, ASSET_LIBRARY, ASSURANCE_CAPABILITY, ASSURANCE_USED,
    Evidence, Finding,
    TECH_BINARY_CONST, TECH_BINARY_STRING, TECH_BINARY_SYMBOL,
)

SCANNER = "binary"

ELF_MAGIC = b"\x7fELF"
PE_MAGIC = b"MZ"
MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
}

# Extensions that are binaries even when the magic is unusual (firmware images).
BINARY_EXTS = {".so", ".dylib", ".dll", ".exe", ".bin", ".elf", ".o", ".a",
               ".ko", ".img", ".rom", ".fw", ".efi"}

_PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")

# Only version-control and cache directories are skipped; a binary scanner
# that skips site-packages or vendor/ misses most of what it exists to find.
BINARY_SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", ".mypy_cache"}


def file_kind(head: bytes, path: Path) -> Optional[str]:
    if head.startswith(ELF_MAGIC):
        return "elf"
    if head.startswith(PE_MAGIC):
        return "pe"
    if head[:4] in MACHO_MAGICS:
        return "macho"
    if path.suffix.lower() in BINARY_EXTS:
        return "raw"
    return None


def iter_binaries(root: Path, max_files: int = 4000,
                  policy: Optional[FsPolicy] = None,
                  coverage: Optional[dict] = None,
                  state: Optional[dict] = None) -> Iterator[tuple[Path, str]]:
    count = 0
    for dirpath, dirnames, filenames in fspolicy.walk(root, policy):
        if policy and policy.exhausted():
            return
        # Deliberately *not* config.SKIP_DIRS: shipped binaries live inside
        # site-packages, vendor and node_modules, which the source walker skips.
        fspolicy.filter_dirnames(dirpath, dirnames, BINARY_SKIP_DIRS, root, policy)
        for name in filenames:
            if policy and not policy.count_entry():
                return
            p = Path(dirpath) / name
            if policy and not fspolicy.readable(p, root, policy):
                continue
            try:
                st = p.stat()
                if st.st_size < 512:
                    continue                      # too small to be a binary
                head = fspolicy.open_checked(p, root, 8)
            except (OSError, fspolicy.PathRefused):
                continue                          # not known to be a binary
            kind = file_kind(head, p)
            if kind is None:
                continue
            if st.st_size > config.MAX_BINARY_BYTES:
                C.count(coverage, "not_inspected",
                        f"binary larger than {config.MAX_BINARY_BYTES:,} bytes")
                continue
            if count >= max_files:
                if state is not None:
                    state["capped"] = True
                return
            yield p, kind
            count += 1


# --------------------------------------------------------------------------
# ELF parsing
# --------------------------------------------------------------------------

def _elf_string_sections(data: bytes) -> list[tuple[str, bytes]]:
    """Return the (name, bytes) of an ELF's string tables.

    Parses the ELF header and section headers directly. Returns an empty list
    for anything malformed rather than raising -- a scanner must never die on
    one odd file.
    """
    try:
        if len(data) < 64 or not data.startswith(ELF_MAGIC):
            return []
        is64 = data[4] == 2
        little = data[5] == 1
        end = "<" if little else ">"

        if is64:
            e_shoff, = struct.unpack_from(end + "Q", data, 0x28)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 0x3A)
        else:
            e_shoff, = struct.unpack_from(end + "I", data, 0x20)
            e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(end + "HHH", data, 0x2E)

        if not e_shoff or not e_shnum or e_shnum > 4096:
            return []

        def section(i: int):
            off = e_shoff + i * e_shentsize
            if off + e_shentsize > len(data):
                return None
            if is64:
                sh_name, sh_type = struct.unpack_from(end + "II", data, off)
                sh_offset, sh_size = struct.unpack_from(end + "QQ", data, off + 0x18)
            else:
                sh_name, sh_type = struct.unpack_from(end + "II", data, off)
                sh_offset, sh_size = struct.unpack_from(end + "II", data, off + 0x10)
            return sh_name, sh_type, sh_offset, sh_size

        shstr = section(e_shstrndx)
        if not shstr:
            return []
        _, _, str_off, str_size = shstr
        shstrtab = data[str_off:str_off + str_size]

        out: list[tuple[str, bytes]] = []
        for i in range(e_shnum):
            s = section(i)
            if not s:
                continue
            sh_name, sh_type, sh_offset, sh_size = s
            if sh_type != 3:               # SHT_STRTAB
                continue
            nul = shstrtab.find(b"\0", sh_name)
            name = shstrtab[sh_name:nul if nul != -1 else None].decode("ascii", "ignore")
            if name in (".dynstr", ".strtab"):
                blob = data[sh_offset:sh_offset + sh_size]
                if blob:
                    out.append((name, blob))
        return out
    except (struct.error, IndexError, ValueError):
        return []


def _symbols_from_strtab(blob: bytes) -> set[str]:
    return {s.decode("ascii", "ignore") for s in blob.split(b"\0") if 2 < len(s) < 96}


# --------------------------------------------------------------------------
# Mach-O (audit C2)
#
# The symbol string table named by LC_SYMTAB is read directly, as .strtab is
# for ELF. Universal ("fat") files are walked slice by slice. Every count and
# offset is bounded by the bytes actually present; malformed input yields an
# empty result, never an exception.
# --------------------------------------------------------------------------

_LC_SYMTAB = 0x2
_MAX_LOAD_COMMANDS = 4096
_MAX_FAT_ARCHS = 30          # Java class files share 0xcafebabe; their
                             # "count" is the class version, always >= 45.


def _macho_thin_strtab(data: bytes, base: int, end: int) -> Optional[bytes]:
    head = data[base:base + 4]
    if head in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        bo = ">"
    elif head in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        bo = "<"
    else:
        return None
    is64 = head in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    ncmds, sizeofcmds = struct.unpack_from(bo + "II", data, base + 16)
    if ncmds > _MAX_LOAD_COMMANDS:
        return None
    off = base + (32 if is64 else 28)
    limit = min(end, off + sizeofcmds)
    for _ in range(ncmds):
        if off + 8 > limit:
            return None
        cmd, cmdsize = struct.unpack_from(bo + "II", data, off)
        if cmdsize < 8:
            return None
        if cmd == _LC_SYMTAB and off + 24 <= limit:
            _symoff, _nsyms, stroff, strsize = struct.unpack_from(bo + "IIII", data, off + 8)
            start = base + stroff
            if stroff and strsize and start + strsize <= end:
                return data[start:start + strsize]
            return None
        off += cmdsize
    return None


def _macho_string_tables(data: bytes) -> list[bytes]:
    try:
        if data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
            is64 = data[3] == 0xBF
            nfat, = struct.unpack_from(">I", data, 4)
            if not 0 < nfat <= _MAX_FAT_ARCHS:
                return []
            out = []
            entry = 32 if is64 else 20
            for i in range(nfat):
                at = 8 + i * entry
                if is64:
                    off, size = struct.unpack_from(">QQ", data, at + 8)
                else:
                    off, size = struct.unpack_from(">II", data, at + 8)
                if off + size > len(data) or size < 32:
                    continue
                blob = _macho_thin_strtab(data, off, off + size)
                if blob:
                    out.append(blob)
            return out
        blob = _macho_thin_strtab(data, 0, len(data))
        return [blob] if blob else []
    except (struct.error, IndexError, ValueError, OverflowError):
        return []


def _macho_symbols(data: bytes) -> set[str]:
    out: set[str] = set()
    for blob in _macho_string_tables(data):
        for name in _symbols_from_strtab(blob):
            # C symbols carry one leading underscore in Mach-O.
            out.add(name[1:] if name.startswith("_") else name)
    return out


# --------------------------------------------------------------------------
# PE / COFF (audit C2)
#
# Imported names (the import directory's hint/name entries) and exported
# names (the export directory). An import is genuine linkage: the loader
# resolves it. Delay-load imports are not read; see LIMITATIONS.md.
# --------------------------------------------------------------------------

_MAX_PE_SECTIONS = 96
_MAX_PE_DLLS = 4096
_MAX_PE_NAMES = 200_000


def _cstr(data: bytes, off: int, cap: int = 256) -> str:
    if not 0 <= off < len(data):
        return ""
    nul = data.find(b"\0", off, off + cap)
    if nul < 0:
        return ""
    return data[off:nul].decode("ascii", "ignore")


def _pe_symbols(data: bytes) -> set[str]:
    try:
        if not data.startswith(PE_MAGIC) or len(data) < 0x40:
            return set()
        lfanew, = struct.unpack_from("<I", data, 0x3C)
        if data[lfanew:lfanew + 4] != b"PE\0\0":
            return set()
        coff = lfanew + 4
        nsect, = struct.unpack_from("<H", data, coff + 2)
        opt_size, = struct.unpack_from("<H", data, coff + 16)
        opt = coff + 20
        magic, = struct.unpack_from("<H", data, opt)
        if magic == 0x10B:
            pe64, dd = False, opt + 96
        elif magic == 0x20B:
            pe64, dd = True, opt + 112
        else:
            return set()
        if nsect > _MAX_PE_SECTIONS:
            return set()
        sections = []
        st = opt + opt_size
        for i in range(nsect):
            o = st + i * 40
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
            sections.append((vaddr, max(vsize, rawsize), rawptr, rawsize))

        def rva(r: int) -> int:
            for vaddr, span, rawptr, rawsize in sections:
                if vaddr <= r < vaddr + span:
                    off = rawptr + (r - vaddr)
                    return off if off < len(data) and r - vaddr < rawsize else -1
            return -1

        names: set[str] = set()
        exp_rva, _ = struct.unpack_from("<II", data, dd)
        imp_rva, _ = struct.unpack_from("<II", data, dd + 8)

        # Imports.
        d = rva(imp_rva) if imp_rva else -1
        for _ in range(_MAX_PE_DLLS if d >= 0 else 0):
            oft, _ts, _fw, name_rva, ft = struct.unpack_from("<IIIII", data, d)
            if not (oft or name_rva or ft):
                break
            t = rva(oft or ft)
            step, high = (8, 1 << 63) if pe64 else (4, 1 << 31)
            while t >= 0 and len(names) < _MAX_PE_NAMES:
                entry, = struct.unpack_from("<Q" if pe64 else "<I", data, t)
                if not entry:
                    break
                if not entry & high:                 # by name, not ordinal
                    n = _cstr(data, rva(entry & 0x7FFFFFFF) + 2)
                    if n:
                        names.add(n)
                t += step
            d += 20

        # Exports.
        e = rva(exp_rva) if exp_rva else -1
        if e >= 0:
            count, names_rva = struct.unpack_from("<I", data, e + 24)[0], \
                struct.unpack_from("<I", data, e + 32)[0]
            arr = rva(names_rva)
            for i in range(min(count, _MAX_PE_NAMES) if arr >= 0 else 0):
                n = _cstr(data, rva(struct.unpack_from("<I", data, arr + 4 * i)[0]))
                if n:
                    names.add(n)
        return names
    except (struct.error, IndexError, ValueError, OverflowError):
        return set()


def _symbol_table_names(data: bytes, kind: str) -> tuple[set[str], str]:
    """Names from the format's real symbol tables, and where they came from."""
    if kind == "elf":
        names: set[str] = set()
        for _, blob in _elf_string_sections(data):
            names |= _symbols_from_strtab(blob)
        return names, "ELF symbol string table"
    if kind == "macho":
        return _macho_symbols(data), "Mach-O symbol table (LC_SYMTAB)"
    if kind == "pe":
        return _pe_symbols(data), "PE import and export tables"
    return set(), ""


# --------------------------------------------------------------------------
# Scanning one binary
# --------------------------------------------------------------------------

def scan_binary(path: Path, root: Path, kind: str,
                coverage: Optional[dict] = None) -> list[Finding]:
    try:
        data = fspolicy.open_checked(path, root, config.MAX_BINARY_BYTES)
    except (OSError, fspolicy.PathRefused):
        C.count(coverage, "not_inspected", "binary could not be read")
        return []

    try:
        rel = str(path.relative_to(root))
    except ValueError:
        rel = str(path)

    return analyse_bytes(data, rel, kind)


def analyse_bytes(data: bytes, rel: str, kind: str) -> list[Finding]:
    """Run all three techniques over a binary held in memory.

    Split out of ``scan_binary`` so the container sensor analyses a layer
    member with the same code that analyses a file on disk. The technique and
    confidence recorded still depend on the format, so a Mach-O inside an
    image is reported exactly as weakly as one outside it.
    """
    findings: list[Finding] = []
    seen_algorithms: set[str] = set()

    # ---- 1. symbols ------------------------------------------------------
    #
    # For ELF we parse the section headers and read the real string tables, so
    # a hit is genuine linkage. For Mach-O and PE we fall back to scanning
    # printable strings: the symbol names are still present, but we cannot
    # prove they came from a symbol table, so both the technique and the
    # confidence are reported differently. Overstating this would be the
    # easiest thing in the world and the first thing a reviewer would catch.
    # A table that was read but names no crypto routine is itself evidence:
    # it is not a reason to fall back to the weaker string search.
    symbol_names, table = _symbol_table_names(data, kind)
    technique = TECH_BINARY_SYMBOL
    conf_scale = 1.0

    if not symbol_names:
        technique = TECH_BINARY_STRING
        conf_scale = 0.8
        for match in _PRINTABLE.finditer(data):
            token = match.group(0).decode("ascii", "ignore")
            if token in rb.SYMBOLS:
                symbol_names.add(token)

    origin = (table if technique == TECH_BINARY_SYMBOL
              else f"{kind} printable strings")

    for sym in sorted(symbol_names):
        hit = rb.SYMBOLS.get(sym)
        if not hit:
            continue
        alg, label, conf = hit
        findings.append(Finding(
            algorithm=alg, asset_type=ASSET_ALGORITHM, scanner=SCANNER,
            title=f"{label} via linked symbol",
            detail=(f"Recovered from the {table}, so the binary references "
                    "the routine by symbol rather than merely mentioning it."
                    if technique == TECH_BINARY_SYMBOL else
                    "Recovered from printable strings: no symbol table naming it "
                    "could be read, so the name could in principle appear without "
                    "the routine being called. Reported at reduced confidence."),
            rule_id="bin.symbol",
            purpose=rb.SYMBOL_PURPOSE.get(sym) or K.default_purpose(alg),
            purpose_evidence=(
                f"the symbol name {sym!r} states the operation"
                if sym in rb.SYMBOL_PURPOSE else
                "implied by the algorithm; a linked symbol names the routine "
                "but not what the caller does with it"),
            evidence=[Evidence(location=rel, symbol=sym, technique=technique,
                               confidence=round(conf * conf_scale, 2), context=origin,
                               assurance=ASSURANCE_USED)],
        ))
        seen_algorithms.add(alg)

    # ---- 2. constants ----------------------------------------------------
    for sig in rb.CONSTANTS:
        idx = data.find(sig.pattern)
        if idx < 0:
            continue
        # A short signature needs corroboration before we report it loudly.
        conf = sig.confidence
        if len(sig.pattern) <= 4 and sig.algorithm not in seen_algorithms:
            conf = min(conf, 0.4)
        findings.append(Finding(
            algorithm=sig.algorithm, asset_type=ASSET_ALGORITHM, scanner=SCANNER,
            title=f"{sig.name} found in binary data",
            detail=sig.note,
            rule_id="bin.constant",
            purpose=K.default_purpose(sig.algorithm),
            evidence=[Evidence(location=rel, symbol=sig.name,
                               technique=TECH_BINARY_CONST, confidence=conf,
                               context=f"offset 0x{idx:x}, {len(sig.pattern)} byte signature",
                               assurance=ASSURANCE_USED)],
        ))
        seen_algorithms.add(sig.algorithm)

    # ---- 3. version banners ---------------------------------------------
    for label, pattern, libkey in rb.VERSION_PATTERNS:
        m = pattern.search(data)
        if not m:
            continue
        version = m.group(1).decode("ascii", "ignore")
        note = rb.version_note(libkey, version)
        findings.append(Finding(
            algorithm="unknown", asset_type=ASSET_LIBRARY, scanner=SCANNER,
            title=f"{label} {version} embedded",
            detail=note or f"{label} {version} statically identified from its build banner.",
            rule_id="bin.version",
            evidence=[Evidence(location=rel, symbol=f"{label} {version}",
                               technique=TECH_BINARY_STRING, confidence=0.9,
                               context=m.group(0).decode("ascii", "ignore")[:120],
                               # An embedded build banner identifies the library
                               # that is present. What it is used for is not in
                               # evidence, so this is capability.
                               assurance=ASSURANCE_CAPABILITY)],
            extra={"library": libkey, "version": version},
        ))

    return findings


def scan(root: str | Path, max_files: int = 4000,
         on_progress=None,
         policy: Optional[FsPolicy] = None) -> tuple[list[Finding], dict]:
    """Scan every recognised binary under ``root``.

    Sequential by design. The deadline is checked between binaries, so a scan
    can overrun its budget by the time it takes to read one binary (at most
    ``MAX_BINARY_BYTES``).
    """
    root = Path(root).resolve()
    findings: list[Finding] = []
    counts: dict[str, int] = {}
    coverage = C.new_coverage()
    walk: dict = {}
    # Materialised so there is a real denominator to report against; the walk
    # itself is cheap next to reading and pattern-matching each binary.
    targets = list(iter_binaries(root, max_files, policy, coverage, walk))
    total = len(targets)
    stats: dict = {"binaries_scanned": 0, "binary_kinds": counts,
                   "coverage": {"binary": coverage}}
    if walk.get("capped"):
        stats["binary_cap_incomplete"] = (
            f"binary file limit reached ({max_files:,}); more binaries exist")
    if on_progress:
        on_progress(0, total, "binaries")
    for n, (path, kind) in enumerate(targets, 1):
        if policy and policy.expired():
            stats["binaries_scanned"] = n - 1
            stats["binary_incomplete"] = (
                f"stopped after {n - 1:,} of {total:,} binaries: scan deadline reached")
            return findings, stats
        counts[kind] = counts.get(kind, 0) + 1
        findings.extend(scan_binary(path, root, kind, coverage))
        if on_progress and (n % 5 == 0 or n == total):
            on_progress(n, total, "binaries")
    stats["binaries_scanned"] = total
    return findings, stats
