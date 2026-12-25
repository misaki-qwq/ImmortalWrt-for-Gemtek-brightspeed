"""MT7996 firmware container parser and pure-Python ELF32 (EM_RISCV) reader."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
from pathlib import Path
import struct
import zlib

FW_FEATURE_SET_ENCRYPT = 1 << 0
FW_FEATURE_SET_KEY_IDX = 0x6
FW_FEATURE_ENCRY_MODE = 1 << 4
FW_FEATURE_OVERRIDE_ADDR = 1 << 5
FW_FEATURE_NON_DL = 1 << 6

TRAILER_FMT = "<BBBBB2s10s15sI"
TRAILER_SIZE = struct.calcsize(TRAILER_FMT)  # 36 bytes
REGION_FMT = "<III4sIIBB14s"
REGION_SIZE = struct.calcsize(REGION_FMT)  # 40 bytes


@dataclass(frozen=True)
class FwTrailer:
    chip_id: int
    eco_code: int
    n_region: int
    format_ver: int
    format_flag: int
    reserved: bytes
    fw_ver: str
    build_date: str
    crc: int
    computed_crc: int

    @property
    def crc_valid(self) -> bool:
        return self.crc == self.computed_crc


@dataclass(frozen=True)
class FwRegion:
    index: int
    file_offset: int
    addr: int
    length: int
    feature_set: int
    region_type: int
    decomp_crc: int
    decomp_len: int
    decomp_blk_sz: int
    entropy: float

    @property
    def end_addr(self) -> int:
        return self.addr + self.length

    @property
    def is_encrypted(self) -> bool:
        return bool(self.feature_set & FW_FEATURE_SET_ENCRYPT)

    @property
    def is_override_addr(self) -> bool:
        return bool(self.feature_set & FW_FEATURE_OVERRIDE_ADDR)


@dataclass(frozen=True)
class FwExtraMetadata:
    file_offset: int
    length: int
    inner_len: int
    entries: tuple[tuple[int, int, str], ...]
    raw: bytes


@dataclass(frozen=True)
class FwContainer:
    path: Path
    size: int
    sha256: str
    trailer: FwTrailer
    regions: tuple[FwRegion, ...]
    extra_metadata: FwExtraMetadata | None

    def find_region(self, addr: int, size: int = 1) -> FwRegion | None:
        for r in self.regions:
            if r.addr <= addr and (addr + size) <= r.end_addr:
                return r
        return None


def shannon_entropy(buf: bytes) -> float:
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    n = len(buf)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def _parse_extra_metadata(raw: bytes, file_offset: int) -> FwExtraMetadata:
    if len(raw) < 36 or not raw.startswith(b"#" * 16) or not raw.endswith(b"#" * 16):
        return FwExtraMetadata(file_offset, len(raw), 0, (), raw)
    inner_len = struct.unpack_from("<I", raw, 16)[0]
    pos = 20
    end = min(len(raw) - 16, 20 + inner_len)
    entries: list[tuple[int, int, str]] = []
    while pos + 4 <= end:
        slen, sub_a, sub_b = struct.unpack_from("<HBB", raw, pos)
        pos += 4
        # Strings are NUL-terminated and 4-byte padded inside the metadata block
        raw_val = raw[pos : pos + slen]
        text = raw_val.rstrip(b"\x00").decode("ascii", errors="replace")
        entries.append((sub_a, sub_b, text))
        # Advance past slen + NUL padding to next 4-byte aligned TLV entry
        step = slen
        while pos + step < end and raw[pos + step] == 0:
            step += 1
        pos += step
    return FwExtraMetadata(file_offset, len(raw), inner_len, tuple(entries), raw)


def parse_fw_container(path: str | Path) -> FwContainer:
    p = Path(path)
    data = p.read_bytes()
    size = len(data)
    if size < TRAILER_SIZE:
        raise ValueError(f"Firmware too small: {size} bytes")

    chip_id, eco_code, n_region, fmt_ver, fmt_flag, rsv, fw_ver_b, build_date_b, crc = (
        struct.unpack_from(TRAILER_FMT, data, size - TRAILER_SIZE)
    )
    computed_crc = zlib.crc32(data[:-4]) & 0xFFFFFFFF
    trailer = FwTrailer(
        chip_id=chip_id,
        eco_code=eco_code,
        n_region=n_region,
        format_ver=fmt_ver,
        format_flag=fmt_flag,
        reserved=rsv,
        fw_ver=fw_ver_b.rstrip(b"\x00").decode("ascii", errors="replace"),
        build_date=build_date_b.rstrip(b"\x00").decode("ascii", errors="replace"),
        crc=crc,
        computed_crc=computed_crc,
    )

    regions_base = size - TRAILER_SIZE - n_region * REGION_SIZE
    if regions_base < 0:
        raise ValueError(f"Invalid n_region={n_region} for file size {size}")

    regions: list[FwRegion] = []
    file_off = 0
    for i in range(n_region):
        r_off = regions_base + i * REGION_SIZE
        dcrc, dlen, dblk, _rrsv, addr, rlen, feat, rtype, _rrsv1 = struct.unpack_from(
            REGION_FMT, data, r_off
        )
        if file_off + rlen > regions_base:
            raise ValueError(f"Region {i} exceeds payload area")
        chunk = data[file_off : file_off + rlen]
        regions.append(
            FwRegion(
                index=i,
                file_offset=file_off,
                addr=addr,
                length=rlen,
                feature_set=feat,
                region_type=rtype,
                decomp_crc=dcrc,
                decomp_len=dlen,
                decomp_blk_sz=dblk,
                entropy=shannon_entropy(chunk),
            )
        )
        file_off += rlen

    extra: FwExtraMetadata | None = None
    if file_off < regions_base:
        extra = _parse_extra_metadata(data[file_off:regions_base], file_off)

    return FwContainer(
        path=p,
        size=size,
        sha256=hashlib.sha256(data).hexdigest(),
        trailer=trailer,
        regions=tuple(regions),
        extra_metadata=extra,
    )


# ---------------------------------------------------------------------------
# Pure-Python ELF32 (EM_RISCV) Reader
# ---------------------------------------------------------------------------

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFDATA2LSB = 1
EM_RISCV = 243
PT_LOAD = 1


@dataclass(frozen=True)
class ElfSegment:
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    flags: int
    file_offset: int
    data: bytes

    @property
    def end_vaddr(self) -> int:
        return self.vaddr + self.filesz


class Elf32Image:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        raw = self.path.read_bytes()
        if len(raw) < 52 or raw[:4] != ELF_MAGIC:
            raise ValueError(f"Not an ELF file: {self.path}")
        if raw[4] != ELFCLASS32 or raw[5] != ELFDATA2LSB:
            raise ValueError(f"Expected ELF32 little-endian, got class={raw[4]} data={raw[5]}")
        e_type, e_machine, _e_ver, e_entry, e_phoff, _e_shoff, e_flags, _e_ehsize, e_phentsize, e_phnum = (
            struct.unpack_from("<HHIIIIIHHH", raw, 16)
        )
        if e_machine != EM_RISCV:
            raise ValueError(f"Expected EM_RISCV ({EM_RISCV}), got {e_machine}")
        self.e_type = e_type
        self.e_machine = e_machine
        self.e_entry = e_entry
        self.e_flags = e_flags

        segs: list[ElfSegment] = []
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, _p_align = (
                struct.unpack_from("<IIIIIIII", raw, off)
            )
            if p_type == PT_LOAD and p_filesz > 0:
                segs.append(
                    ElfSegment(
                        vaddr=p_vaddr,
                        paddr=p_paddr,
                        filesz=p_filesz,
                        memsz=p_memsz,
                        flags=p_flags,
                        file_offset=p_offset,
                        data=raw[p_offset : p_offset + p_filesz],
                    )
                )
        self.segments: tuple[ElfSegment, ...] = tuple(segs)

    def read_bytes(self, vaddr: int, length: int) -> bytes:
        for seg in self.segments:
            if seg.vaddr <= vaddr and (vaddr + length) <= seg.end_vaddr:
                rel = vaddr - seg.vaddr
                return seg.data[rel : rel + length]
        raise KeyError(f"Address range [0x{vaddr:08x}, 0x{vaddr + length:08x}) not mapped in {self.path.name}")

    def read_u32(self, vaddr: int) -> int:
        if vaddr & 3:
            raise ValueError(f"Unaligned 32-bit read at 0x{vaddr:08x}")
        return struct.unpack("<I", self.read_bytes(vaddr, 4))[0]

    def read_u16(self, vaddr: int) -> int:
        if vaddr & 1:
            raise ValueError(f"Unaligned 16-bit read at 0x{vaddr:08x}")
        return struct.unpack("<H", self.read_bytes(vaddr, 2))[0]
