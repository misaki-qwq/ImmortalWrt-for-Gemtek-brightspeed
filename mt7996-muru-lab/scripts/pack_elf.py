#!/usr/bin/env python3
"""
Package extracted MT7996 WM RAM dumps into a 32-bit little-endian RISC-V
(EM_RISCV, RV32IMC) ELF with exact PT_LOAD segments for all 9 mt7996_wm.bin
regions plus complementary on-chip ROM/ROM-patch/RAM windows for clean xrefs.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import struct
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DUMPS_DIR = ROOT / "dumps"
ORIG_FW = DUMPS_DIR / "orig" / "mt7996_wm.bin"
DEFAULT_ELF = DUMPS_DIR / "mt7996_wm_20260721.elf"
STAGED_ELF = Path("/root/zword/samples/mt7996-muru/mt7996_wm_20260721.elf")
SHA_FILE = DUMPS_DIR / "SHA256SUMS"

# ELF32 constants
ET_EXEC = 2
EM_RISCV = 243
EV_CURRENT = 1
EF_RISCV_RVC = 0x0001

PT_LOAD = 1
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_STRTAB = 3

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

PAGE_ALIGN = 0x1000

ANCHORS: list[tuple[int, tuple[int, ...]]] = [
    (
        0xE00FD630,
        (
            0x45019782,
            0x92C89324,
            0x893284AA,
            0x1097C62E,
            0x80E72083,
            0x45B23140,
        ),
    ),
    (
        0x00923BC8,
        (
            0xFCE696E3,
            0x00A4C683,
        ),
    ),
]


@dataclass(frozen=True)
class FwRegion:
    index: int
    addr: int
    length: int
    feature_set: int
    region_type: int


@dataclass(frozen=True)
class ElfSegmentSpec:
    name: str
    vaddr: int
    length: int
    p_flags: int
    sh_flags: int
    source_kind: str  # "wm_region" or "ram_window"
    region_index: int | None = None


def parse_wm_bin_regions(fw_path: Path) -> tuple[str, list[FwRegion]]:
    data = fw_path.read_bytes()
    trailer = data[-36:]
    chip_id, eco, n_region, fmt_ver, fmt_flag = struct.unpack("<BBBBB", trailer[:5])
    build_date = trailer[17:32].split(b"\x00", 1)[0].decode("ascii")
    if chip_id != 0x16 or n_region != 9:
        raise RuntimeError(
            f"unexpected mt7996_wm.bin trailer: chip_id=0x{chip_id:x}, n_region={n_region}"
        )
    off = len(data) - 36 - n_region * 40
    regions: list[FwRegion] = []
    for i in range(n_region):
        _, _, _, _, addr, rlen, feat, rtype = struct.unpack_from("<IIIIIIBB", data, off + i * 40)
        regions.append(FwRegion(i, addr, rlen, feat, rtype))
    return build_date, regions


def load_ram_windows(dumps_dir: Path) -> list[tuple[str, int, bytes]]:
    cram = (dumps_dir / "CRAM0.bin").read_bytes() + (dumps_dir / "CRAM1.bin").read_bytes()
    return [
        ("SRAM", 0x00400000, (dumps_dir / "SRAM.bin").read_bytes()),
        ("ULM0", 0x00800000, (dumps_dir / "ULM0.bin").read_bytes()),
        ("ULM1", 0x00900000, (dumps_dir / "ULM1.bin").read_bytes()),
        ("ULM2", 0x02200000, (dumps_dir / "ULM2.bin").read_bytes()),
        ("CRAM", 0xE0000000, cram),
    ]


def slice_ram(windows: list[tuple[str, int, bytes]], vaddr: int, length: int) -> bytes:
    for _, base, buf in windows:
        if base <= vaddr and vaddr + length <= base + len(buf):
            off = vaddr - base
            return buf[off : off + length]
    raise KeyError(f"range 0x{vaddr:08x}+0x{length:x} not covered by dumped RAM windows")


def build_segment_specs(fw_regions: list[FwRegion], include_ram_gaps: bool) -> list[ElfSegmentSpec]:
    # Exact metadata per firmware region index (empirically verified via RV32IMC code density)
    region_meta: dict[int, tuple[str, int, int]] = {
        0: (".wm.reg0_ulm1_text", PF_R | PF_X, SHF_ALLOC | SHF_EXECINSTR),
        1: (".wm.reg1_sram_init", PF_R | PF_W, SHF_ALLOC | SHF_WRITE),
        2: (".wm.reg2_cram0_text", PF_R | PF_X, SHF_ALLOC | SHF_EXECINSTR),
        3: (".wm.reg3_cram_rodata", PF_R | PF_W, SHF_ALLOC | SHF_WRITE),
        4: (".wm.reg4_cram1_data", PF_R | PF_W, SHF_ALLOC | SHF_WRITE),
        5: (".wm.reg5_ulm2_data", PF_R | PF_W, SHF_ALLOC | SHF_WRITE),
        6: (".wm.reg6_sram_init", PF_R | PF_W, SHF_ALLOC | SHF_WRITE),
        7: (".wm.reg7_cram0_data", PF_R | PF_W, SHF_ALLOC | SHF_WRITE),
        8: (".wm.reg8_cram0_text", PF_R | PF_X, SHF_ALLOC | SHF_EXECINSTR),
    }

    specs: list[ElfSegmentSpec] = []
    for r in fw_regions:
        name, p_flags, sh_flags = region_meta[r.index]
        specs.append(
            ElfSegmentSpec(
                name=name,
                vaddr=r.addr,
                length=r.length,
                p_flags=p_flags,
                sh_flags=sh_flags,
                source_kind="wm_region",
                region_index=r.index,
            )
        )

    if include_ram_gaps:
        # Non-overlapping on-chip ROM, ROM patch, and runtime RAM windows for xref completeness
        specs.extend(
            [
                ElfSegmentSpec(
                    ".ram.sram_lo",
                    0x00400000,
                    0x00004000,
                    PF_R | PF_W,
                    SHF_ALLOC | SHF_WRITE,
                    "ram_window",
                ),
                ElfSegmentSpec(
                    ".ram.sram_hi",
                    0x0040F1D0,
                    0x00058E30,
                    PF_R | PF_W,
                    SHF_ALLOC | SHF_WRITE,
                    "ram_window",
                ),
                ElfSegmentSpec(
                    ".ram.ulm0_rom",
                    0x00800000,
                    0x00050000,
                    PF_R | PF_X,
                    SHF_ALLOC | SHF_EXECINSTR,
                    "ram_window",
                ),
                ElfSegmentSpec(
                    ".ram.ulm1_rompatch",
                    0x00900000,
                    0x00016400,
                    PF_R | PF_X,
                    SHF_ALLOC | SHF_EXECINSTR,
                    "ram_window",
                ),
                ElfSegmentSpec(
                    ".ram.ulm2_lo",
                    0x02200000,
                    0x0000E800,
                    PF_R | PF_W,
                    SHF_ALLOC | SHF_WRITE,
                    "ram_window",
                ),
                ElfSegmentSpec(
                    ".ram.ulm2_hi",
                    0x0222ABD0,
                    0x00015430,
                    PF_R | PF_W,
                    SHF_ALLOC | SHF_WRITE,
                    "ram_window",
                ),
                ElfSegmentSpec(
                    ".ram.cram0_lo",
                    0xE0000000,
                    0x00031800,
                    PF_R | PF_W,
                    SHF_ALLOC | SHF_WRITE,
                    "ram_window",
                ),
                ElfSegmentSpec(
                    ".ram.cram0_gap",
                    0xE007FFD0,
                    0x00008030,
                    PF_R | PF_W,
                    SHF_ALLOC | SHF_WRITE,
                    "ram_window",
                ),
            ]
        )

    specs.sort(key=lambda s: s.vaddr)

    # Verify strict non-overlap
    for a, b in zip(specs, specs[1:]):
        if a.vaddr + a.length > b.vaddr:
            raise RuntimeError(
                f"overlapping segments: {a.name} [0x{a.vaddr:08x}, 0x{a.vaddr+a.length:08x}) "
                f"vs {b.name} [0x{b.vaddr:08x}, 0x{b.vaddr+b.length:08x})"
            )

    return specs


def build_elf32_riscv(
    specs: list[ElfSegmentSpec],
    windows: list[tuple[str, int, bytes]],
    entry_addr: int,
) -> tuple[bytes, list[tuple[ElfSegmentSpec, int, str]]]:
    ehdr_size = 52
    phdr_size = 32
    shdr_size = 40
    n_ph = len(specs)
    phoff = ehdr_size

    out = bytearray(ehdr_size + n_ph * phdr_size)
    phdrs: list[bytes] = []
    placed: list[tuple[ElfSegmentSpec, int, str]] = []

    for spec in specs:
        payload = slice_ram(windows, spec.vaddr, spec.length)
        # Align p_offset mod PAGE_ALIGN == p_vaddr mod PAGE_ALIGN
        cur = len(out)
        pad = ((spec.vaddr & (PAGE_ALIGN - 1)) - (cur & (PAGE_ALIGN - 1))) & (PAGE_ALIGN - 1)
        if pad:
            out.extend(b"\x00" * pad)
        p_offset = len(out)
        out.extend(payload)

        phdr = struct.pack(
            "<IIIIIIII",
            PT_LOAD,
            p_offset,
            spec.vaddr,
            spec.vaddr,
            spec.length,
            spec.length,
            spec.p_flags,
            PAGE_ALIGN,
        )
        phdrs.append(phdr)
        sha = hashlib.sha256(payload).hexdigest()
        placed.append((spec, p_offset, sha))

    # Build .shstrtab
    shstrtab = bytearray(b"\x00")
    sec_name_offs: list[int] = []
    for spec in specs:
        sec_name_offs.append(len(shstrtab))
        shstrtab.extend(spec.name.encode("ascii") + b"\x00")
    shstrtab_name_off = len(shstrtab)
    shstrtab.extend(b".shstrtab\x00")

    shstrtab_offset = len(out)
    out.extend(shstrtab)

    # Align section header table to 4 bytes
    if len(out) & 3:
        out.extend(b"\x00" * (4 - (len(out) & 3)))
    shoff = len(out)

    # Section headers: NULL + N segments + .shstrtab
    shdrs: list[bytes] = [struct.pack("<IIIIIIIIII", 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0)]
    for (spec, p_offset, _), name_off in zip(placed, sec_name_offs):
        sh_align = 2 if (spec.sh_flags & SHF_EXECINSTR) else 4
        shdrs.append(
            struct.pack(
                "<IIIIIIIIII",
                name_off,
                SHT_PROGBITS,
                spec.sh_flags,
                spec.vaddr,
                p_offset,
                spec.length,
                0,
                0,
                sh_align,
                0,
            )
        )
    shstrndx = len(shdrs)
    shdrs.append(
        struct.pack(
            "<IIIIIIIIII",
            shstrtab_name_off,
            SHT_STRTAB,
            0,
            0,
            shstrtab_offset,
            len(shstrtab),
            0,
            0,
            1,
            0,
        )
    )
    for sh in shdrs:
        out.extend(sh)

    # Write ELF header and program headers
    e_ident = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        e_ident,
        ET_EXEC,
        EM_RISCV,
        EV_CURRENT,
        entry_addr,
        phoff,
        shoff,
        EF_RISCV_RVC,
        ehdr_size,
        phdr_size,
        n_ph,
        shdr_size,
        len(shdrs),
        shstrndx,
    )
    out[0:ehdr_size] = ehdr
    pos = phoff
    for ph in phdrs:
        out[pos : pos + phdr_size] = ph
        pos += phdr_size

    return bytes(out), placed


def verify_elf_anchors(elf_bytes: bytes, placed: list[tuple[ElfSegmentSpec, int, str]]) -> None:
    for addr, expected in ANCHORS:
        found = False
        for spec, p_offset, _ in placed:
            if spec.vaddr <= addr and addr + len(expected) * 4 <= spec.vaddr + spec.length:
                off = p_offset + (addr - spec.vaddr)
                got = struct.unpack_from(f"<{len(expected)}I", elf_bytes, off)
                if got != expected:
                    raise RuntimeError(f"ELF anchor mismatch at 0x{addr:08x}: {got} != {expected}")
                print(
                    f"[elf-anchor] OK 0x{addr:08x} in {spec.name} (file+0x{off:x}): "
                    + " ".join(f"0x{w:08x}" for w in got)
                )
                found = True
                break
        if not found:
            raise RuntimeError(f"ELF does not map anchor 0x{addr:08x}")


def write_sha256sums(dumps_dir: Path, elf_path: Path) -> None:
    files = [
        dumps_dir / "orig" / "mt7996_wm.bin",
        dumps_dir / "SRAM.bin",
        dumps_dir / "ULM0.bin",
        dumps_dir / "ULM1.bin",
        dumps_dir / "ULM2.bin",
        dumps_dir / "CRAM0.bin",
        dumps_dir / "CRAM1.bin",
        elf_path,
    ]
    lines: list[str] = []
    for p in files:
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        rel = p.relative_to(dumps_dir).as_posix()
        lines.append(f"{digest}  {rel}")
    SHA_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[sha256sums] wrote {len(lines)} entries to {SHA_FILE}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build RV32IMC ELF from extracted MT7996 WM RAM dumps")
    ap.add_argument("--out", type=Path, default=DEFAULT_ELF, help="Output ELF path")
    ap.add_argument("--stage", type=Path, default=STAGED_ELF, help="Stage ELF copy for zword")
    ap.add_argument("--no-stage", action="store_true", help="Do not copy to zword samples dir")
    ap.add_argument(
        "--wm-only",
        action="store_true",
        help="Include only the 9 mt7996_wm.bin regions (omit ROM/ROM-patch/RAM gap windows)",
    )
    args = ap.parse_args()

    build_date, fw_regions = parse_wm_bin_regions(ORIG_FW)
    print(f"[orig-fw] build_date={build_date} regions={len(fw_regions)}")
    entry_addr = fw_regions[0].addr  # reg0 has FW_FEATURE_OVERRIDE_ADDR (0x21)

    windows = load_ram_windows(DUMPS_DIR)
    specs = build_segment_specs(fw_regions, include_ram_gaps=not args.wm_only)
    elf_bytes, placed = build_elf32_riscv(specs, windows, entry_addr)
    verify_elf_anchors(elf_bytes, placed)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(elf_bytes)
    elf_sha = hashlib.sha256(elf_bytes).hexdigest()
    print(f"[elf] wrote {args.out} ({len(elf_bytes)} bytes, {len(placed)} PT_LOAD segments, sha256={elf_sha})")

    for spec, p_offset, sha in placed:
        tag = f"reg{spec.region_index}" if spec.region_index is not None else "ram "
        fl = ("R" if spec.p_flags & PF_R else "-") + ("W" if spec.p_flags & PF_W else "-") + ("X" if spec.p_flags & PF_X else "-")
        print(
            f"  [{tag}] {spec.name:20s} vaddr=0x{spec.vaddr:08x}..0x{spec.vaddr+spec.length:08x} "
            f"len=0x{spec.length:06x} off=0x{p_offset:06x} {fl} sha256={sha[:16]}..."
        )

    write_sha256sums(DUMPS_DIR, args.out)

    if not args.no_stage:
        args.stage.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(args.out, args.stage)
        staged_sha = hashlib.sha256(args.stage.read_bytes()).hexdigest()
        if staged_sha != elf_sha:
            raise RuntimeError("staged ELF SHA256 mismatch")
        print(f"[stage] copied to {args.stage} (sha256 verified)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
