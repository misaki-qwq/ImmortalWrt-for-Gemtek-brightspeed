"""Patch specification schema, 32-bit MMIO word synthesis, and verifier."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import struct
from typing import Iterable

from fw_container import Elf32Image, FwContainer
from rv32imc import DecodedInsn, disassemble, format_diff


@dataclass(frozen=True)
class WordPatch:
    addr: int
    orig: int
    patched: int

    def __post_init__(self) -> None:
        if self.addr & 3:
            raise ValueError(f"MMIO word patch address must be 4-byte aligned: 0x{self.addr:08x}")
        if not (0 <= self.orig <= 0xFFFFFFFF and 0 <= self.patched <= 0xFFFFFFFF):
            raise ValueError("Word values must be unsigned 32-bit integers")
        if self.orig == self.patched:
            raise ValueError(f"No-op word patch at 0x{self.addr:08x}: 0x{self.orig:08x}")


@dataclass(frozen=True)
class PatchSite:
    name: str
    function: str
    addr: int
    orig_bytes: bytes
    patched_bytes: bytes
    rationale: str = ""
    context_before: int = 8
    context_after: int = 8

    def __post_init__(self) -> None:
        if self.addr & 1:
            raise ValueError(f"Patch site {self.name} addr 0x{self.addr:08x} is not 2-byte aligned")
        if len(self.orig_bytes) == 0 or len(self.orig_bytes) % 2 != 0:
            raise ValueError(f"Patch site {self.name} orig_bytes length must be even and non-empty")
        if len(self.orig_bytes) != len(self.patched_bytes):
            raise ValueError(
                f"Patch site {self.name} size mismatch: orig={len(self.orig_bytes)} vs patched={len(self.patched_bytes)}"
            )
        if self.orig_bytes == self.patched_bytes:
            raise ValueError(f"Patch site {self.name} is a no-op")


@dataclass(frozen=True)
class PatchSpec:
    patch_id: str
    bit_mask: int
    issue: str
    target_chip_id: int
    target_fw_ver: str
    target_build_date: str
    sites: tuple[PatchSite, ...]


def load_patch_spec(path: str | Path) -> PatchSpec:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    sites = tuple(
        PatchSite(
            name=s["name"],
            function=s["function"],
            addr=int(s["addr"], 16) if isinstance(s["addr"], str) else int(s["addr"]),
            orig_bytes=bytes.fromhex(s["orig_hex"]),
            patched_bytes=bytes.fromhex(s["patched_hex"]),
            rationale=s.get("rationale", ""),
            context_before=int(s.get("context_before", 8)),
            context_after=int(s.get("context_after", 8)),
        )
        for s in raw["sites"]
    )
    return PatchSpec(
        patch_id=raw["patch_id"],
        bit_mask=int(raw["bit_mask"], 0) if isinstance(raw["bit_mask"], str) else int(raw["bit_mask"]),
        issue=raw["issue"],
        target_chip_id=int(raw["target_chip_id"], 0)
        if isinstance(raw["target_chip_id"], str)
        else int(raw["target_chip_id"]),
        target_fw_ver=raw["target_fw_ver"],
        target_build_date=raw["target_build_date"],
        sites=sites,
    )


def synthesize_word_patches(sites: Iterable[PatchSite], elf: Elf32Image) -> list[WordPatch]:
    """Convert 16-bit-aligned instruction patches into sorted, deduplicated 32-bit MMIO words."""
    orig_words: dict[int, int] = {}
    patched_bytes_by_word: dict[int, bytearray] = {}

    for site in sites:
        start_word = site.addr & ~3
        end_word = (site.addr + len(site.orig_bytes) + 3) & ~3
        for waddr in range(start_word, end_word, 4):
            if waddr not in orig_words:
                raw_w = elf.read_bytes(waddr, 4)
                orig_words[waddr] = struct.unpack("<I", raw_w)[0]
                patched_bytes_by_word[waddr] = bytearray(raw_w)

        # Verify orig_bytes match the ELF before mutating
        elf_slice = elf.read_bytes(site.addr, len(site.orig_bytes))
        if elf_slice != site.orig_bytes:
            raise AssertionError(
                f"ELF mismatch at {site.name} (0x{site.addr:08x}): "
                f"expected {site.orig_bytes.hex()}, got {elf_slice.hex()}"
            )

        for i, b in enumerate(site.patched_bytes):
            byte_addr = site.addr + i
            waddr = byte_addr & ~3
            patched_bytes_by_word[waddr][byte_addr & 3] = b

    result: list[WordPatch] = []
    for waddr in sorted(orig_words):
        orig_u32 = orig_words[waddr]
        patched_u32 = struct.unpack("<I", bytes(patched_bytes_by_word[waddr]))[0]
        if orig_u32 != patched_u32:
            result.append(WordPatch(addr=waddr, orig=orig_u32, patched=patched_u32))
    return result


def verify_patch_site(
    site: PatchSite,
    elf: Elf32Image,
    container: FwContainer,
) -> tuple[list[DecodedInsn], list[DecodedInsn], str]:
    """Validate region membership, ELF byte match, instruction boundaries, and disassembly."""
    region = container.find_region(site.addr, len(site.orig_bytes))
    if region is None:
        raise AssertionError(
            f"Patch site {site.name} [0x{site.addr:08x}, 0x{site.addr + len(site.orig_bytes):08x}) "
            f"is outside all loadable mt7996_wm.bin regions"
        )

    elf_orig = elf.read_bytes(site.addr, len(site.orig_bytes))
    if elf_orig != site.orig_bytes:
        raise AssertionError(
            f"ELF orig_bytes mismatch at {site.name} 0x{site.addr:08x}: "
            f"spec={site.orig_bytes.hex()} elf={elf_orig.hex()}"
        )

    # Disassemble the exact patch window (must cleanly terminate on exact byte length)
    before_insns = disassemble(site.orig_bytes, site.addr)
    after_insns = disassemble(site.patched_bytes, site.addr)

    if sum(i.size for i in before_insns) != len(site.orig_bytes):
        raise AssertionError(f"Before instructions do not align to patch window at {site.name}")
    if sum(i.size for i in after_insns) != len(site.patched_bytes):
        raise AssertionError(f"After instructions do not align to patch window at {site.name}")

    for insn in after_insns:
        if insn.is_custom_or_unknown:
            raise AssertionError(f"Patched instruction decoded as unknown/custom: {insn.format_line()}")
        if insn.target is not None:
            if insn.target & 1:
                raise AssertionError(f"Unaligned branch target in {insn.format_line()}")
            if container.find_region(insn.target, 2) is None:
                raise AssertionError(f"Branch target outside loadable firmware regions: {insn.format_line()}")

    diff = format_diff(before_insns, after_insns)
    return before_insns, after_insns, diff


_C_WORD_PATCH_RE = re.compile(
    r"\{\s*(?:(?:\.addr\s*=\s*)?)(0x[0-9a-fA-F]+)\s*,\s*"
    r"(?:(?:\.orig\s*=\s*)?)(0x[0-9a-fA-F]+)\s*,\s*"
    r"(?:(?:\.patched\s*=\s*)?)(0x[0-9a-fA-F]+)\s*,?\s*\}"
)


def parse_c_patch_words(patch_text: str) -> list[WordPatch]:
    """Extract { addr, orig, patched } entries from added lines of a unified C patch."""
    added = "\n".join(
        line[1:] for line in patch_text.splitlines() if line.startswith("+") and not line.startswith("+++")
    )
    words: list[WordPatch] = []
    for m in _C_WORD_PATCH_RE.finditer(added):
        words.append(
            WordPatch(
                addr=int(m.group(1), 16),
                orig=int(m.group(2), 16),
                patched=int(m.group(3), 16),
            )
        )
    return words
