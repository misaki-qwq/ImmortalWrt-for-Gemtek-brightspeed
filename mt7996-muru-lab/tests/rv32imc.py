"""Spec-exact RV32IMC instruction encoder, decoder, and disassembler.

Zero external dependencies. Implements the RISC-V Unprivileged ISA
(RV32I + M + C) encodings and branch displacement mathematics for offline
verification of MT7996 WM firmware patches.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Iterable

REG_NAMES: tuple[str, ...] = (
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2",
    "s0", "s1", "a0", "a1", "a2", "a3", "a4", "a5",
    "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7",
    "s8", "s9", "s10", "s11", "t3", "t4", "t5", "t6",
)

REG_MAP: dict[str, int] = {name: i for i, name in enumerate(REG_NAMES)}
REG_MAP["fp"] = 8
for _i in range(32):
    REG_MAP[f"x{_i}"] = _i


def reg_num(reg: int | str) -> int:
    if isinstance(reg, int):
        if not 0 <= reg <= 31:
            raise ValueError(f"Register out of range: {reg}")
        return reg
    key = reg.strip().lower()
    if key not in REG_MAP:
        raise ValueError(f"Unknown RISC-V register: {reg!r}")
    return REG_MAP[key]


def reg_name(r: int) -> str:
    if not 0 <= r <= 31:
        raise ValueError(f"Register index out of range: {r}")
    return REG_NAMES[r]


def sign_extend(val: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    mask = (1 << bits) - 1
    val &= mask
    return (val ^ sign_bit) - sign_bit


def check_signed_range(val: int, bits: int, step: int = 1, label: str = "imm") -> None:
    if val % step != 0:
        raise ValueError(f"{label}={val} is not aligned to {step} bytes")
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - step
    if not (lo <= val <= hi):
        raise ValueError(f"{label}={val} out of range [{lo}, {hi}]")


def check_unsigned_range(val: int, bits: int, step: int = 1, label: str = "uimm") -> None:
    if val % step != 0:
        raise ValueError(f"{label}={val} is not aligned to {step} bytes")
    hi = (1 << bits) - step
    if not (0 <= val <= hi):
        raise ValueError(f"{label}={val} out of range [0, {hi}]")


@dataclass(frozen=True)
class DecodedInsn:
    addr: int
    raw: bytes
    size: int
    mnemonic: str
    operands: str
    target: int | None = None
    is_custom_or_unknown: bool = False

    @property
    def text(self) -> str:
        return f"{self.mnemonic} {self.operands}".strip()

    @property
    def raw_int(self) -> int:
        if self.size == 2:
            return struct.unpack("<H", self.raw)[0]
        return struct.unpack("<I", self.raw)[0]

    def format_line(self) -> str:
        if self.size == 2:
            hex_col = f"{self.raw_int:04x}    "
        else:
            hex_col = f"{self.raw_int:08x}"
        return f"0x{self.addr:08x}:  {hex_col}  {self.text}"


# ---------------------------------------------------------------------------
# Branch / Jump displacement helpers
# ---------------------------------------------------------------------------


def branch_offset(pc: int, target: int) -> int:
    """Compute signed PC-relative byte displacement (target - pc)."""
    if (pc & 1) or (target & 1):
        raise ValueError(f"Unaligned PC/target: pc=0x{pc:x}, target=0x{target:x}")
    return target - pc


# ---------------------------------------------------------------------------
# 32-bit RV32IM Encoders
# ---------------------------------------------------------------------------


def _pack32(word: int) -> bytes:
    return struct.pack("<I", word & 0xFFFFFFFF)


def _pack16(hw: int) -> bytes:
    return struct.pack("<H", hw & 0xFFFF)


def encode_r(opcode: int, rd: int | str, funct3: int, rs1: int | str, rs2: int | str, funct7: int) -> bytes:
    word = (
        ((funct7 & 0x7F) << 25)
        | (reg_num(rs2) << 20)
        | (reg_num(rs1) << 15)
        | ((funct3 & 0x7) << 12)
        | (reg_num(rd) << 7)
        | (opcode & 0x7F)
    )
    return _pack32(word)


def encode_i(opcode: int, rd: int | str, funct3: int, rs1: int | str, imm: int) -> bytes:
    check_signed_range(imm, 12, 1, "I-imm")
    word = (
        ((imm & 0xFFF) << 20)
        | (reg_num(rs1) << 15)
        | ((funct3 & 0x7) << 12)
        | (reg_num(rd) << 7)
        | (opcode & 0x7F)
    )
    return _pack32(word)


def encode_s(opcode: int, funct3: int, rs1: int | str, rs2: int | str, imm: int) -> bytes:
    check_signed_range(imm, 12, 1, "S-imm")
    u = imm & 0xFFF
    word = (
        (((u >> 5) & 0x7F) << 25)
        | (reg_num(rs2) << 20)
        | (reg_num(rs1) << 15)
        | ((funct3 & 0x7) << 12)
        | ((u & 0x1F) << 7)
        | (opcode & 0x7F)
    )
    return _pack32(word)


def encode_b(funct3: int, rs1: int | str, rs2: int | str, offset: int) -> bytes:
    check_signed_range(offset, 13, 2, "B-offset")
    u = offset & 0x1FFF
    b12 = (u >> 12) & 0x1
    b11 = (u >> 11) & 0x1
    b10_5 = (u >> 5) & 0x3F
    b4_1 = (u >> 1) & 0xF
    word = (
        (b12 << 31)
        | (b10_5 << 25)
        | (reg_num(rs2) << 20)
        | (reg_num(rs1) << 15)
        | ((funct3 & 0x7) << 12)
        | (b4_1 << 8)
        | (b11 << 7)
        | 0x63
    )
    return _pack32(word)


def encode_u(opcode: int, rd: int | str, imm20: int) -> bytes:
    """Encode U-type instruction; imm20 is the upper 20-bit field (value >> 12)."""
    if not (-0x80000 <= imm20 <= 0xFFFFF):
        raise ValueError(f"U-imm20 out of range: {imm20}")
    word = ((imm20 & 0xFFFFF) << 12) | (reg_num(rd) << 7) | (opcode & 0x7F)
    return _pack32(word)


def encode_j(rd: int | str, offset: int) -> bytes:
    check_signed_range(offset, 21, 2, "J-offset")
    u = offset & 0x1FFFFF
    b20 = (u >> 20) & 0x1
    b10_1 = (u >> 1) & 0x3FF
    b11 = (u >> 11) & 0x1
    b19_12 = (u >> 12) & 0xFF
    word = (
        (b20 << 31)
        | (b10_1 << 21)
        | (b11 << 20)
        | (b19_12 << 12)
        | (reg_num(rd) << 7)
        | 0x6F
    )
    return _pack32(word)


# Convenience RV32I encoders
def enc_nop() -> bytes:
    return encode_i(0x13, "zero", 0, "zero", 0)


def enc_addi(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x13, rd, 0, rs1, imm)


def enc_slti(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x13, rd, 2, rs1, imm)


def enc_sltiu(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x13, rd, 3, rs1, imm)


def enc_xori(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x13, rd, 4, rs1, imm)


def enc_ori(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x13, rd, 6, rs1, imm)


def enc_andi(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x13, rd, 7, rs1, imm)


def enc_slli(rd: int | str, rs1: int | str, shamt: int) -> bytes:
    check_unsigned_range(shamt, 5, 1, "shamt")
    return encode_r(0x13, rd, 1, rs1, shamt, 0x00)


def enc_srli(rd: int | str, rs1: int | str, shamt: int) -> bytes:
    check_unsigned_range(shamt, 5, 1, "shamt")
    return encode_r(0x13, rd, 5, rs1, shamt, 0x00)


def enc_srai(rd: int | str, rs1: int | str, shamt: int) -> bytes:
    check_unsigned_range(shamt, 5, 1, "shamt")
    return encode_r(0x13, rd, 5, rs1, shamt, 0x20)


def enc_add(rd: int | str, rs1: int | str, rs2: int | str) -> bytes:
    return encode_r(0x33, rd, 0, rs1, rs2, 0x00)


def enc_sub(rd: int | str, rs1: int | str, rs2: int | str) -> bytes:
    return encode_r(0x33, rd, 0, rs1, rs2, 0x20)


def enc_and(rd: int | str, rs1: int | str, rs2: int | str) -> bytes:
    return encode_r(0x33, rd, 7, rs1, rs2, 0x00)


def enc_or(rd: int | str, rs1: int | str, rs2: int | str) -> bytes:
    return encode_r(0x33, rd, 6, rs1, rs2, 0x00)


def enc_xor(rd: int | str, rs1: int | str, rs2: int | str) -> bytes:
    return encode_r(0x33, rd, 4, rs1, rs2, 0x00)


def enc_lui(rd: int | str, imm20: int) -> bytes:
    return encode_u(0x37, rd, imm20)


def enc_auipc(rd: int | str, imm20: int) -> bytes:
    return encode_u(0x17, rd, imm20)


def enc_jal(rd: int | str, offset: int) -> bytes:
    return encode_j(rd, offset)


def enc_j(offset: int) -> bytes:
    return encode_j("zero", offset)


def enc_jalr(rd: int | str, rs1: int | str, imm: int = 0) -> bytes:
    return encode_i(0x67, rd, 0, rs1, imm)


def enc_beq(rs1: int | str, rs2: int | str, offset: int) -> bytes:
    return encode_b(0, rs1, rs2, offset)


def enc_bne(rs1: int | str, rs2: int | str, offset: int) -> bytes:
    return encode_b(1, rs1, rs2, offset)


def enc_blt(rs1: int | str, rs2: int | str, offset: int) -> bytes:
    return encode_b(4, rs1, rs2, offset)


def enc_bge(rs1: int | str, rs2: int | str, offset: int) -> bytes:
    return encode_b(5, rs1, rs2, offset)


def enc_bltu(rs1: int | str, rs2: int | str, offset: int) -> bytes:
    return encode_b(6, rs1, rs2, offset)


def enc_bgeu(rs1: int | str, rs2: int | str, offset: int) -> bytes:
    return encode_b(7, rs1, rs2, offset)


def enc_lb(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x03, rd, 0, rs1, imm)


def enc_lh(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x03, rd, 1, rs1, imm)


def enc_lw(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x03, rd, 2, rs1, imm)


def enc_lbu(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x03, rd, 4, rs1, imm)


def enc_lhu(rd: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_i(0x03, rd, 5, rs1, imm)


def enc_sb(rs2: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_s(0x23, 0, rs1, rs2, imm)


def enc_sh(rs2: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_s(0x23, 1, rs1, rs2, imm)


def enc_sw(rs2: int | str, rs1: int | str, imm: int) -> bytes:
    return encode_s(0x23, 2, rs1, rs2, imm)


# ---------------------------------------------------------------------------
# 16-bit RVC Encoders
# ---------------------------------------------------------------------------


def _creg(reg: int | str) -> int:
    r = reg_num(reg)
    if not (8 <= r <= 15):
        raise ValueError(f"RVC compressed register must be x8..x15 (s0-a5), got {reg_name(r)}")
    return r - 8


def enc_c_nop() -> bytes:
    return _pack16(0x0001)


def enc_c_addi(rd: int | str, nzimm: int) -> bytes:
    r = reg_num(rd)
    if r == 0 or nzimm == 0:
        raise ValueError("c.addi requires rd != x0 and nzimm != 0")
    check_signed_range(nzimm, 6, 1, "c.addi nzimm")
    u = nzimm & 0x3F
    hw = (0b000 << 13) | (((u >> 5) & 1) << 12) | (r << 7) | ((u & 0x1F) << 2) | 0b01
    return _pack16(hw)


def enc_c_li(rd: int | str, imm: int) -> bytes:
    r = reg_num(rd)
    if r == 0:
        raise ValueError("c.li requires rd != x0")
    check_signed_range(imm, 6, 1, "c.li imm")
    u = imm & 0x3F
    hw = (0b010 << 13) | (((u >> 5) & 1) << 12) | (r << 7) | ((u & 0x1F) << 2) | 0b01
    return _pack16(hw)


def enc_c_lui(rd: int | str, nzimm20: int) -> bytes:
    r = reg_num(rd)
    if r in (0, 2) or nzimm20 == 0:
        raise ValueError("c.lui requires rd not in {x0, x2} and nzimm != 0")
    check_signed_range(nzimm20, 6, 1, "c.lui nzimm20")
    u = nzimm20 & 0x3F
    hw = (0b011 << 13) | (((u >> 5) & 1) << 12) | (r << 7) | ((u & 0x1F) << 2) | 0b01
    return _pack16(hw)


def enc_c_addi16sp(nzimm: int) -> bytes:
    if nzimm == 0:
        raise ValueError("c.addi16sp requires nzimm != 0")
    check_signed_range(nzimm, 10, 16, "c.addi16sp nzimm")
    u = nzimm & 0x3FF
    b9 = (u >> 9) & 1
    b4 = (u >> 4) & 1
    b6 = (u >> 6) & 1
    b8_7 = (u >> 7) & 3
    b5 = (u >> 5) & 1
    hw = (0b011 << 13) | (b9 << 12) | (2 << 7) | (b4 << 6) | (b6 << 5) | (b8_7 << 3) | (b5 << 2) | 0b01
    return _pack16(hw)


def enc_c_addi4spn(rd: int | str, nzuimm: int) -> bytes:
    if nzuimm == 0:
        raise ValueError("c.addi4spn requires nzuimm != 0")
    check_unsigned_range(nzuimm, 10, 4, "c.addi4spn nzuimm")
    cr = _creg(rd)
    b5_4 = (nzuimm >> 4) & 3
    b9_6 = (nzuimm >> 6) & 0xF
    b2 = (nzuimm >> 2) & 1
    b3 = (nzuimm >> 3) & 1
    hw = (0b000 << 13) | (b5_4 << 11) | (b9_6 << 7) | (b2 << 6) | (b3 << 5) | (cr << 2) | 0b00
    return _pack16(hw)


def _enc_cj(funct3: int, offset: int) -> bytes:
    check_signed_range(offset, 12, 2, "CJ-offset")
    u = offset & 0xFFF
    b11 = (u >> 11) & 1
    b4 = (u >> 4) & 1
    b9_8 = (u >> 8) & 3
    b10 = (u >> 10) & 1
    b6 = (u >> 6) & 1
    b7 = (u >> 7) & 1
    b3_1 = (u >> 1) & 7
    b5 = (u >> 5) & 1
    hw = (
        (funct3 << 13)
        | (b11 << 12)
        | (b4 << 11)
        | (b9_8 << 9)
        | (b10 << 8)
        | (b6 << 7)
        | (b7 << 6)
        | (b3_1 << 3)
        | (b5 << 2)
        | 0b01
    )
    return _pack16(hw)


def enc_c_j(offset: int) -> bytes:
    return _enc_cj(0b101, offset)


def enc_c_jal(offset: int) -> bytes:
    return _enc_cj(0b001, offset)


def _enc_cb(funct3: int, rs1: int | str, offset: int) -> bytes:
    check_signed_range(offset, 9, 2, "CB-offset")
    cr = _creg(rs1)
    u = offset & 0x1FF
    b8 = (u >> 8) & 1
    b4_3 = (u >> 3) & 3
    b7_6 = (u >> 6) & 3
    b2_1 = (u >> 1) & 3
    b5 = (u >> 5) & 1
    hw = (
        (funct3 << 13)
        | (b8 << 12)
        | (b4_3 << 10)
        | (cr << 7)
        | (b7_6 << 5)
        | (b2_1 << 3)
        | (b5 << 2)
        | 0b01
    )
    return _pack16(hw)


def enc_c_beqz(rs1: int | str, offset: int) -> bytes:
    return _enc_cb(0b110, rs1, offset)


def enc_c_bnez(rs1: int | str, offset: int) -> bytes:
    return _enc_cb(0b111, rs1, offset)


def enc_c_andi(rd: int | str, imm: int) -> bytes:
    cr = _creg(rd)
    check_signed_range(imm, 6, 1, "c.andi imm")
    u = imm & 0x3F
    hw = (0b100 << 13) | (((u >> 5) & 1) << 12) | (0b10 << 10) | (cr << 7) | ((u & 0x1F) << 2) | 0b01
    return _pack16(hw)


def enc_c_srli(rd: int | str, shamt: int) -> bytes:
    cr = _creg(rd)
    if shamt == 0:
        raise ValueError("c.srli requires shamt != 0")
    check_unsigned_range(shamt, 5, 1, "c.srli shamt")
    hw = (0b100 << 13) | (0b00 << 10) | (cr << 7) | (shamt << 2) | 0b01
    return _pack16(hw)


def enc_c_srai(rd: int | str, shamt: int) -> bytes:
    cr = _creg(rd)
    if shamt == 0:
        raise ValueError("c.srai requires shamt != 0")
    check_unsigned_range(shamt, 5, 1, "c.srai shamt")
    hw = (0b100 << 13) | (0b01 << 10) | (cr << 7) | (shamt << 2) | 0b01
    return _pack16(hw)


def enc_c_slli(rd: int | str, shamt: int) -> bytes:
    r = reg_num(rd)
    if r == 0 or shamt == 0:
        raise ValueError("c.slli requires rd != x0 and shamt != 0")
    check_unsigned_range(shamt, 5, 1, "c.slli shamt")
    hw = (0b000 << 13) | (r << 7) | (shamt << 2) | 0b10
    return _pack16(hw)


def enc_c_mv(rd: int | str, rs2: int | str) -> bytes:
    r_d, r_2 = reg_num(rd), reg_num(rs2)
    if r_d == 0 or r_2 == 0:
        raise ValueError("c.mv requires rd != x0 and rs2 != x0")
    hw = (0b100 << 13) | (0 << 12) | (r_d << 7) | (r_2 << 2) | 0b10
    return _pack16(hw)


def enc_c_add(rd: int | str, rs2: int | str) -> bytes:
    r_d, r_2 = reg_num(rd), reg_num(rs2)
    if r_d == 0 or r_2 == 0:
        raise ValueError("c.add requires rd != x0 and rs2 != x0")
    hw = (0b100 << 13) | (1 << 12) | (r_d << 7) | (r_2 << 2) | 0b10
    return _pack16(hw)


def enc_c_jr(rs1: int | str) -> bytes:
    r = reg_num(rs1)
    if r == 0:
        raise ValueError("c.jr requires rs1 != x0")
    hw = (0b100 << 13) | (0 << 12) | (r << 7) | 0b10
    return _pack16(hw)


def enc_c_jalr(rs1: int | str) -> bytes:
    r = reg_num(rs1)
    if r == 0:
        raise ValueError("c.jalr requires rs1 != x0")
    hw = (0b100 << 13) | (1 << 12) | (r << 7) | 0b10
    return _pack16(hw)


def enc_c_lw(rd: int | str, rs1: int | str, uimm: int) -> bytes:
    check_unsigned_range(uimm, 7, 4, "c.lw uimm")
    b5_3 = (uimm >> 3) & 7
    b2 = (uimm >> 2) & 1
    b6 = (uimm >> 6) & 1
    hw = (0b010 << 13) | (b5_3 << 10) | (_creg(rs1) << 7) | (b2 << 6) | (b6 << 5) | (_creg(rd) << 2) | 0b00
    return _pack16(hw)


def enc_c_sw(rs2: int | str, rs1: int | str, uimm: int) -> bytes:
    check_unsigned_range(uimm, 7, 4, "c.sw uimm")
    b5_3 = (uimm >> 3) & 7
    b2 = (uimm >> 2) & 1
    b6 = (uimm >> 6) & 1
    hw = (0b110 << 13) | (b5_3 << 10) | (_creg(rs1) << 7) | (b2 << 6) | (b6 << 5) | (_creg(rs2) << 2) | 0b00
    return _pack16(hw)


def enc_c_lwsp(rd: int | str, uimm: int) -> bytes:
    r = reg_num(rd)
    if r == 0:
        raise ValueError("c.lwsp requires rd != x0")
    check_unsigned_range(uimm, 8, 4, "c.lwsp uimm")
    b5 = (uimm >> 5) & 1
    b4_2 = (uimm >> 2) & 7
    b7_6 = (uimm >> 6) & 3
    hw = (0b010 << 13) | (b5 << 12) | (r << 7) | (b4_2 << 4) | (b7_6 << 2) | 0b10
    return _pack16(hw)


def enc_c_swsp(rs2: int | str, uimm: int) -> bytes:
    check_unsigned_range(uimm, 8, 4, "c.swsp uimm")
    b5_2 = (uimm >> 2) & 0xF
    b7_6 = (uimm >> 6) & 3
    hw = (0b110 << 13) | (b5_2 << 9) | (b7_6 << 7) | (reg_num(rs2) << 2) | 0b10
    return _pack16(hw)


def enc_c_sub(rd: int | str, rs2: int | str) -> bytes:
    return _pack16((0b100 << 13) | (0b11 << 10) | (_creg(rd) << 7) | (0b00 << 5) | (_creg(rs2) << 2) | 0b01)


def enc_c_xor(rd: int | str, rs2: int | str) -> bytes:
    return _pack16((0b100 << 13) | (0b11 << 10) | (_creg(rd) << 7) | (0b01 << 5) | (_creg(rs2) << 2) | 0b01)


def enc_c_or(rd: int | str, rs2: int | str) -> bytes:
    return _pack16((0b100 << 13) | (0b11 << 10) | (_creg(rd) << 7) | (0b10 << 5) | (_creg(rs2) << 2) | 0b01)


def enc_c_and(rd: int | str, rs2: int | str) -> bytes:
    return _pack16((0b100 << 13) | (0b11 << 10) | (_creg(rd) << 7) | (0b11 << 5) | (_creg(rs2) << 2) | 0b01)


# ---------------------------------------------------------------------------
# RV32IMC Decoder
# ---------------------------------------------------------------------------


def _decode_rvc(addr: int, hw: int) -> DecodedInsn:
    raw = _pack16(hw)
    op = hw & 0x3
    f3 = (hw >> 13) & 0x7

    if op == 0b00:
        if hw == 0:
            return DecodedInsn(addr, raw, 2, ".hword", "0x0000", is_custom_or_unknown=True)
        rd_c = 8 + ((hw >> 2) & 0x7)
        rs1_c = 8 + ((hw >> 7) & 0x7)
        if f3 == 0b000:
            nzuimm = (
                (((hw >> 11) & 3) << 4)
                | (((hw >> 7) & 0xF) << 6)
                | (((hw >> 6) & 1) << 2)
                | (((hw >> 5) & 1) << 3)
            )
            if nzuimm != 0:
                return DecodedInsn(addr, raw, 2, "c.addi4spn", f"{reg_name(rd_c)}, sp, {nzuimm}")
        elif f3 == 0b010:
            uimm = (((hw >> 10) & 7) << 3) | (((hw >> 6) & 1) << 2) | (((hw >> 5) & 1) << 6)
            return DecodedInsn(addr, raw, 2, "c.lw", f"{reg_name(rd_c)}, {uimm}({reg_name(rs1_c)})")
        elif f3 == 0b110:
            uimm = (((hw >> 10) & 7) << 3) | (((hw >> 6) & 1) << 2) | (((hw >> 5) & 1) << 6)
            return DecodedInsn(addr, raw, 2, "c.sw", f"{reg_name(rd_c)}, {uimm}({reg_name(rs1_c)})")

    elif op == 0b01:
        rd = (hw >> 7) & 0x1F
        imm6 = sign_extend((((hw >> 12) & 1) << 5) | ((hw >> 2) & 0x1F), 6)
        if f3 == 0b000:
            if rd == 0 and imm6 == 0:
                return DecodedInsn(addr, raw, 2, "c.nop", "")
            if rd != 0 and imm6 != 0:
                return DecodedInsn(addr, raw, 2, "c.addi", f"{reg_name(rd)}, {imm6}")
        elif f3 in (0b001, 0b101):
            imm = (
                (((hw >> 12) & 1) << 11)
                | (((hw >> 11) & 1) << 4)
                | (((hw >> 9) & 3) << 8)
                | (((hw >> 8) & 1) << 10)
                | (((hw >> 7) & 1) << 6)
                | (((hw >> 6) & 1) << 7)
                | (((hw >> 3) & 7) << 1)
                | (((hw >> 2) & 1) << 5)
            )
            off = sign_extend(imm, 12)
            tgt = (addr + off) & 0xFFFFFFFF
            mnem = "c.jal" if f3 == 0b001 else "c.j"
            return DecodedInsn(addr, raw, 2, mnem, f"0x{tgt:08x} ({off:+d})", target=tgt)
        elif f3 == 0b010:
            if rd != 0:
                return DecodedInsn(addr, raw, 2, "c.li", f"{reg_name(rd)}, {imm6}")
        elif f3 == 0b011:
            if rd == 2:
                imm = (
                    (((hw >> 12) & 1) << 9)
                    | (((hw >> 6) & 1) << 4)
                    | (((hw >> 5) & 1) << 6)
                    | (((hw >> 3) & 3) << 7)
                    | (((hw >> 2) & 1) << 5)
                )
                off = sign_extend(imm, 10)
                if off != 0:
                    return DecodedInsn(addr, raw, 2, "c.addi16sp", f"sp, {off}")
            elif rd != 0 and imm6 != 0:
                return DecodedInsn(addr, raw, 2, "c.lui", f"{reg_name(rd)}, 0x{imm6 & 0xFFFFF:x}")
        elif f3 == 0b100:
            sub = (hw >> 10) & 3
            rd_c = 8 + ((hw >> 7) & 7)
            b12 = (hw >> 12) & 1
            if sub == 0b00 and b12 == 0:
                shamt = (hw >> 2) & 0x1F
                return DecodedInsn(addr, raw, 2, "c.srli", f"{reg_name(rd_c)}, {shamt}")
            elif sub == 0b01 and b12 == 0:
                shamt = (hw >> 2) & 0x1F
                return DecodedInsn(addr, raw, 2, "c.srai", f"{reg_name(rd_c)}, {shamt}")
            elif sub == 0b10:
                return DecodedInsn(addr, raw, 2, "c.andi", f"{reg_name(rd_c)}, {imm6}")
            elif sub == 0b11 and b12 == 0:
                sub2 = (hw >> 5) & 3
                rs2_c = 8 + ((hw >> 2) & 7)
                mnem = ("c.sub", "c.xor", "c.or", "c.and")[sub2]
                return DecodedInsn(addr, raw, 2, mnem, f"{reg_name(rd_c)}, {reg_name(rs2_c)}")
        elif f3 in (0b110, 0b111):
            rs1_c = 8 + ((hw >> 7) & 7)
            imm = (
                (((hw >> 12) & 1) << 8)
                | (((hw >> 10) & 3) << 3)
                | (((hw >> 5) & 3) << 6)
                | (((hw >> 3) & 3) << 1)
                | (((hw >> 2) & 1) << 5)
            )
            off = sign_extend(imm, 9)
            tgt = (addr + off) & 0xFFFFFFFF
            mnem = "c.beqz" if f3 == 0b110 else "c.bnez"
            return DecodedInsn(addr, raw, 2, mnem, f"{reg_name(rs1_c)}, 0x{tgt:08x} ({off:+d})", target=tgt)

    elif op == 0b10:
        rd = (hw >> 7) & 0x1F
        rs2 = (hw >> 2) & 0x1F
        b12 = (hw >> 12) & 1
        if f3 == 0b000 and b12 == 0 and rd != 0:
            shamt = (hw >> 2) & 0x1F
            return DecodedInsn(addr, raw, 2, "c.slli", f"{reg_name(rd)}, {shamt}")
        elif f3 == 0b010 and rd != 0:
            uimm = (b12 << 5) | (((hw >> 4) & 7) << 2) | (((hw >> 2) & 3) << 6)
            return DecodedInsn(addr, raw, 2, "c.lwsp", f"{reg_name(rd)}, {uimm}(sp)")
        elif f3 == 0b100:
            if b12 == 0:
                if rd != 0 and rs2 == 0:
                    return DecodedInsn(addr, raw, 2, "c.jr", reg_name(rd))
                if rd != 0 and rs2 != 0:
                    return DecodedInsn(addr, raw, 2, "c.mv", f"{reg_name(rd)}, {reg_name(rs2)}")
            else:
                if rd == 0 and rs2 == 0:
                    return DecodedInsn(addr, raw, 2, "c.ebreak", "")
                if rd != 0 and rs2 == 0:
                    return DecodedInsn(addr, raw, 2, "c.jalr", reg_name(rd))
                if rd != 0 and rs2 != 0:
                    return DecodedInsn(addr, raw, 2, "c.add", f"{reg_name(rd)}, {reg_name(rs2)}")
        elif f3 == 0b110:
            uimm = (((hw >> 9) & 0xF) << 2) | (((hw >> 7) & 3) << 6)
            return DecodedInsn(addr, raw, 2, "c.swsp", f"{reg_name(rs2)}, {uimm}(sp)")

    return DecodedInsn(addr, raw, 2, ".hword", f"0x{hw:04x}", is_custom_or_unknown=True)


def _decode_rv32(addr: int, word: int) -> DecodedInsn:
    raw = _pack32(word)
    opcode = word & 0x7F
    rd = (word >> 7) & 0x1F
    f3 = (word >> 12) & 0x7
    rs1 = (word >> 15) & 0x1F
    rs2 = (word >> 20) & 0x1F
    f7 = (word >> 25) & 0x7F

    if opcode == 0x37:
        imm20 = (word >> 12) & 0xFFFFF
        return DecodedInsn(addr, raw, 4, "lui", f"{reg_name(rd)}, 0x{imm20:x}")
    if opcode == 0x17:
        imm20 = (word >> 12) & 0xFFFFF
        return DecodedInsn(addr, raw, 4, "auipc", f"{reg_name(rd)}, 0x{imm20:x}")
    if opcode == 0x6F:
        imm = (
            (((word >> 31) & 1) << 20)
            | (((word >> 21) & 0x3FF) << 1)
            | (((word >> 20) & 1) << 11)
            | (((word >> 12) & 0xFF) << 12)
        )
        off = sign_extend(imm, 21)
        tgt = (addr + off) & 0xFFFFFFFF
        return DecodedInsn(addr, raw, 4, "jal", f"{reg_name(rd)}, 0x{tgt:08x} ({off:+d})", target=tgt)
    if opcode == 0x67 and f3 == 0:
        imm = sign_extend(word >> 20, 12)
        return DecodedInsn(addr, raw, 4, "jalr", f"{reg_name(rd)}, {imm}({reg_name(rs1)})")
    if opcode == 0x63:
        b_mnems = {0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}
        if f3 in b_mnems:
            imm = (
                (((word >> 31) & 1) << 12)
                | (((word >> 25) & 0x3F) << 5)
                | (((word >> 8) & 0xF) << 1)
                | (((word >> 7) & 1) << 11)
            )
            off = sign_extend(imm, 13)
            tgt = (addr + off) & 0xFFFFFFFF
            return DecodedInsn(
                addr, raw, 4, b_mnems[f3], f"{reg_name(rs1)}, {reg_name(rs2)}, 0x{tgt:08x} ({off:+d})", target=tgt
            )
    if opcode == 0x03:
        l_mnems = {0: "lb", 1: "lh", 2: "lw", 4: "lbu", 5: "lhu"}
        if f3 in l_mnems:
            imm = sign_extend(word >> 20, 12)
            return DecodedInsn(addr, raw, 4, l_mnems[f3], f"{reg_name(rd)}, {imm}({reg_name(rs1)})")
    if opcode == 0x23:
        s_mnems = {0: "sb", 1: "sh", 2: "sw"}
        if f3 in s_mnems:
            imm = sign_extend((((word >> 25) & 0x7F) << 5) | ((word >> 7) & 0x1F), 12)
            return DecodedInsn(addr, raw, 4, s_mnems[f3], f"{reg_name(rs2)}, {imm}({reg_name(rs1)})")
    if opcode == 0x13:
        imm = sign_extend(word >> 20, 12)
        if f3 == 0:
            if word == 0x00000013:
                return DecodedInsn(addr, raw, 4, "nop", "")
            return DecodedInsn(addr, raw, 4, "addi", f"{reg_name(rd)}, {reg_name(rs1)}, {imm}")
        i_mnems = {2: "slti", 3: "sltiu", 4: "xori", 6: "ori", 7: "andi"}
        if f3 in i_mnems:
            return DecodedInsn(addr, raw, 4, i_mnems[f3], f"{reg_name(rd)}, {reg_name(rs1)}, {imm}")
        if f3 == 1 and f7 == 0x00:
            return DecodedInsn(addr, raw, 4, "slli", f"{reg_name(rd)}, {reg_name(rs1)}, {rs2}")
        if f3 == 5 and f7 == 0x00:
            return DecodedInsn(addr, raw, 4, "srli", f"{reg_name(rd)}, {reg_name(rs1)}, {rs2}")
        if f3 == 5 and f7 == 0x20:
            return DecodedInsn(addr, raw, 4, "srai", f"{reg_name(rd)}, {reg_name(rs1)}, {rs2}")
    if opcode == 0x33:
        if f7 == 0x00:
            r_mnems = {0: "add", 1: "sll", 2: "slt", 3: "sltu", 4: "xor", 5: "srl", 6: "or", 7: "and"}
            return DecodedInsn(addr, raw, 4, r_mnems[f3], f"{reg_name(rd)}, {reg_name(rs1)}, {reg_name(rs2)}")
        if f7 == 0x20 and f3 in (0, 5):
            mnem = "sub" if f3 == 0 else "sra"
            return DecodedInsn(addr, raw, 4, mnem, f"{reg_name(rd)}, {reg_name(rs1)}, {reg_name(rs2)}")
        if f7 == 0x01:
            m_mnems = {0: "mul", 1: "mulh", 2: "mulhsu", 3: "mulhu", 4: "div", 5: "divu", 6: "rem", 7: "remu"}
            return DecodedInsn(addr, raw, 4, m_mnems[f3], f"{reg_name(rd)}, {reg_name(rs1)}, {reg_name(rs2)}")
    if opcode == 0x0F:
        if f3 == 0:
            return DecodedInsn(addr, raw, 4, "fence", "")
        if f3 == 1:
            return DecodedInsn(addr, raw, 4, "fence.i", "")
    if opcode == 0x73:
        if word == 0x00000073:
            return DecodedInsn(addr, raw, 4, "ecall", "")
        if word == 0x00100073:
            return DecodedInsn(addr, raw, 4, "ebreak", "")
        if word == 0x30200073:
            return DecodedInsn(addr, raw, 4, "mret", "")
        if word == 0x10500073:
            return DecodedInsn(addr, raw, 4, "wfi", "")
        csr = (word >> 20) & 0xFFF
        csr_mnems = {1: "csrrw", 2: "csrrs", 3: "csrrc"}
        csri_mnems = {5: "csrrwi", 6: "csrrsi", 7: "csrrci"}
        if f3 in csr_mnems:
            return DecodedInsn(addr, raw, 4, csr_mnems[f3], f"{reg_name(rd)}, 0x{csr:03x}, {reg_name(rs1)}")
        if f3 in csri_mnems:
            return DecodedInsn(addr, raw, 4, csri_mnems[f3], f"{reg_name(rd)}, 0x{csr:03x}, {rs1}")
    if opcode in (0x0B, 0x2B, 0x5B, 0x7B):
        return DecodedInsn(addr, raw, 4, f"nds.custom{opcode:02x}", f"0x{word:08x}", is_custom_or_unknown=True)

    return DecodedInsn(addr, raw, 4, ".word", f"0x{word:08x}", is_custom_or_unknown=True)


def decode_one(data: bytes, offset: int, pc: int) -> DecodedInsn:
    """Decode a single RV32IMC instruction starting at data[offset]."""
    if offset + 2 > len(data):
        raise ValueError(f"Truncated instruction at offset {offset} (len={len(data)})")
    lo = struct.unpack_from("<H", data, offset)[0]
    if (lo & 0x3) != 0x3:
        return _decode_rvc(pc, lo)
    if offset + 4 > len(data):
        raise ValueError(f"Truncated 32-bit instruction at offset {offset} (len={len(data)})")
    hi = struct.unpack_from("<H", data, offset + 2)[0]
    return _decode_rv32(pc, lo | (hi << 16))


def disassemble(data: bytes, base_addr: int) -> list[DecodedInsn]:
    """Disassemble a contiguous byte buffer into RV32IMC instructions."""
    if len(data) % 2 != 0:
        raise ValueError(f"RV32IMC buffer length must be even, got {len(data)}")
    insns: list[DecodedInsn] = []
    pos = 0
    while pos < len(data):
        insn = decode_one(data, pos, base_addr + pos)
        insns.append(insn)
        pos += insn.size
    return insns


def format_diff(before: Iterable[DecodedInsn], after: Iterable[DecodedInsn]) -> str:
    """Render a side-by-side/unified before/after disassembly diff."""
    lines = ["--- BEFORE ---"]
    lines.extend(f"- {i.format_line()}" for i in before)
    lines.append("+++ AFTER +++")
    lines.extend(f"+ {i.format_line()}" for i in after)
    return "\n".join(lines)
