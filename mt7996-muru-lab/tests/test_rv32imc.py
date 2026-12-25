"""Unit tests for RV32IMC instruction encoding, decoding, and branch displacement math."""

import struct
import pytest

from rv32imc import (
    branch_offset,
    decode_one,
    disassemble,
    enc_add,
    enc_addi,
    enc_and,
    enc_andi,
    enc_auipc,
    enc_beq,
    enc_bge,
    enc_bgeu,
    enc_blt,
    enc_bltu,
    enc_bne,
    enc_c_add,
    enc_c_addi,
    enc_c_addi16sp,
    enc_c_addi4spn,
    enc_c_and,
    enc_c_andi,
    enc_c_beqz,
    enc_c_bnez,
    enc_c_j,
    enc_c_jal,
    enc_c_jalr,
    enc_c_jr,
    enc_c_li,
    enc_c_lui,
    enc_c_lw,
    enc_c_lwsp,
    enc_c_mv,
    enc_c_nop,
    enc_c_or,
    enc_c_slli,
    enc_c_srai,
    enc_c_srli,
    enc_c_sub,
    enc_c_sw,
    enc_c_swsp,
    enc_c_xor,
    enc_j,
    enc_jal,
    enc_jalr,
    enc_lb,
    enc_lbu,
    enc_lh,
    enc_lhu,
    enc_lui,
    enc_lw,
    enc_nop,
    enc_or,
    enc_ori,
    enc_sb,
    enc_sh,
    enc_slli,
    enc_slti,
    enc_sltiu,
    enc_srai,
    enc_srli,
    enc_sub,
    enc_sw,
    enc_xor,
    enc_xori,
    format_diff,
)


def test_rv32i_alu_and_mem_roundtrip() -> None:
    cases = [
        (enc_nop(), "nop"),
        (enc_addi("a0", "a1", -16), "addi a0, a1, -16"),
        (enc_addi("a5", "zero", 15), "addi a5, zero, 15"),
        (enc_andi("a3", "a3", -3), "andi a3, a3, -3"),
        (enc_ori("a4", "a4", 2), "ori a4, a4, 2"),
        (enc_xori("t0", "t1", 1), "xori t0, t1, 1"),
        (enc_slti("a0", "a1", -1), "slti a0, a1, -1"),
        (enc_sltiu("a0", "a1", 16), "sltiu a0, a1, 16"),
        (enc_slli("a0", "a1", 3), "slli a0, a1, 3"),
        (enc_srli("a0", "a1", 4), "srli a0, a1, 4"),
        (enc_srai("a0", "a1", 5), "srai a0, a1, 5"),
        (enc_add("a0", "a1", "a2"), "add a0, a1, a2"),
        (enc_sub("a0", "a1", "a2"), "sub a0, a1, a2"),
        (enc_and("a0", "a1", "a2"), "and a0, a1, a2"),
        (enc_or("a0", "a1", "a2"), "or a0, a1, a2"),
        (enc_xor("a0", "a1", "a2"), "xor a0, a1, a2"),
        (enc_lui("a0", 0x12345), "lui a0, 0x12345"),
        (enc_auipc("t0", 0x00010), "auipc t0, 0x10"),
        (enc_lb("a0", "s0", -4), "lb a0, -4(s0)"),
        (enc_lh("a1", "s1", 2), "lh a1, 2(s1)"),
        (enc_lw("a2", "sp", 12), "lw a2, 12(sp)"),
        (enc_lbu("a3", "s1", 10), "lbu a3, 10(s1)"),
        (enc_lhu("a4", "s2", 8), "lhu a4, 8(s2)"),
        (enc_sb("a0", "s0", 7), "sb a0, 7(s0)"),
        (enc_sh("a1", "s1", 4), "sh a1, 4(s1)"),
        (enc_sw("a2", "sp", 16), "sw a2, 16(sp)"),
        (enc_jalr("zero", "ra", 0), "jalr zero, 0(ra)"),
    ]
    for raw, expected in cases:
        insn = decode_one(raw, 0, 0xE00FD600)
        assert insn.size == 4
        assert insn.text == expected


def test_rvc_roundtrip() -> None:
    cases = [
        (enc_c_nop(), "c.nop"),
        (enc_c_addi("a0", -1), "c.addi a0, -1"),
        (enc_c_addi("a5", 31), "c.addi a5, 31"),
        (enc_c_li("a0", 0), "c.li a0, 0"),
        (enc_c_li("a5", -32), "c.li a5, -32"),
        (enc_c_lui("a1", 5), "c.lui a1, 0x5"),
        (enc_c_addi16sp(-32), "c.addi16sp sp, -32"),
        (enc_c_addi16sp(496), "c.addi16sp sp, 496"),
        (enc_c_addi4spn("a0", 24), "c.addi4spn a0, sp, 24"),
        (enc_c_andi("a3", -3), "c.andi a3, -3"),
        (enc_c_srli("a4", 2), "c.srli a4, 2"),
        (enc_c_srai("a5", 3), "c.srai a5, 3"),
        (enc_c_slli("t0", 1), "c.slli t0, 1"),
        (enc_c_mv("a0", "s1"), "c.mv a0, s1"),
        (enc_c_add("a0", "a1"), "c.add a0, a1"),
        (enc_c_jr("ra"), "c.jr ra"),
        (enc_c_jalr("a5"), "c.jalr a5"),
        (enc_c_lw("a0", "a1", 12), "c.lw a0, 12(a1)"),
        (enc_c_sw("a2", "a3", 64), "c.sw a2, 64(a3)"),
        (enc_c_lwsp("ra", 28), "c.lwsp ra, 28(sp)"),
        (enc_c_swsp("s0", 24), "c.swsp s0, 24(sp)"),
        (enc_c_sub("a0", "a1"), "c.sub a0, a1"),
        (enc_c_xor("a0", "a1"), "c.xor a0, a1"),
        (enc_c_or("a0", "a1"), "c.or a0, a1"),
        (enc_c_and("a0", "a1"), "c.and a0, a1"),
    ]
    for raw, expected in cases:
        insn = decode_one(raw, 0, 0xE00FD636)
        assert insn.size == 2
        assert insn.text == expected


@pytest.mark.parametrize("off", [-4096, -38, -2, 0, 2, 16, 4094])
def test_b_type_branch_displacement(off: int) -> None:
    pc = 0xE00FD700
    for fn, mnem in [
        (enc_beq, "beq"),
        (enc_bne, "bne"),
        (enc_blt, "blt"),
        (enc_bge, "bge"),
        (enc_bltu, "bltu"),
        (enc_bgeu, "bgeu"),
    ]:
        raw = fn("a3", "a4", off)
        insn = decode_one(raw, 0, pc)
        assert insn.mnemonic == mnem
        assert insn.target == pc + off
        assert branch_offset(pc, insn.target) == off


@pytest.mark.parametrize("off", [-1048576, -1234, -2, 0, 4, 512, 1048574])
def test_j_type_displacement(off: int) -> None:
    pc = 0xE0100000
    raw = enc_jal("ra", off)
    insn = decode_one(raw, 0, pc)
    assert insn.mnemonic == "jal"
    assert insn.target == pc + off
    raw_j = enc_j(off)
    insn_j = decode_one(raw_j, 0, pc)
    assert insn_j.target == pc + off


@pytest.mark.parametrize("off", [-2048, -126, -2, 0, 2, 34, 2046])
def test_cj_type_displacement(off: int) -> None:
    pc = 0xE00FD640
    for fn, mnem in [(enc_c_j, "c.j"), (enc_c_jal, "c.jal")]:
        raw = fn(off)
        insn = decode_one(raw, 0, pc)
        assert insn.size == 2
        assert insn.mnemonic == mnem
        assert insn.target == pc + off


@pytest.mark.parametrize("off", [-256, -42, -2, 0, 2, 18, 254])
def test_cb_type_displacement(off: int) -> None:
    pc = 0xE00FD642
    for fn, mnem in [(enc_c_beqz, "c.beqz"), (enc_c_bnez, "c.bnez")]:
        raw = fn("a5", off)
        insn = decode_one(raw, 0, pc)
        assert insn.size == 2
        assert insn.mnemonic == mnem
        assert insn.target == pc + off


def test_branch_range_and_alignment_rejection() -> None:
    with pytest.raises(ValueError):
        enc_beq("a0", "a1", 3)  # odd displacement
    with pytest.raises(ValueError):
        enc_beq("a0", "a1", 4096)  # +4096 overflows 13-bit signed
    with pytest.raises(ValueError):
        enc_beq("a0", "a1", -4098)  # -4098 underflows
    with pytest.raises(ValueError):
        enc_c_beqz("a0", 256)  # +256 overflows 9-bit signed
    with pytest.raises(ValueError):
        enc_c_beqz("t0", 4)  # t0 is not a compressed reg (x8..x15)
    with pytest.raises(ValueError):
        enc_c_j(2048)  # +2048 overflows 12-bit signed
    with pytest.raises(ValueError):
        enc_j(1048576)  # +1MiB overflows 21-bit signed


def test_verified_live_anchors_from_architecture_md() -> None:
    """Decode the verified on-chip spot-read anchors cited in docs/ARCHITECTURE.md."""
    # Anchor 1: BFR_Validate @ 0x00923bc8 -> 0xfce696e3, 0x00a4c683
    bfr_bytes = struct.pack("<II", 0xFCE696E3, 0x00A4C683)
    bfr_insns = disassemble(bfr_bytes, 0x00923BC8)
    assert len(bfr_insns) == 2
    assert bfr_insns[0].mnemonic == "bne"
    assert bfr_insns[0].target == 0x00923BC8 - 0x34
    assert bfr_insns[0].raw == enc_bne("a3", "a4", -0x34)
    assert bfr_insns[1].text == "lbu a3, 10(s1)"
    assert bfr_insns[1].raw == enc_lbu("a3", "s1", 10)

    # Anchor 2: 0xe00fd630 -> 0x45019782 (c.jalr a5; c.li a0, 0)
    muru_lead = struct.pack("<I", 0x45019782)
    lead_insns = disassemble(muru_lead, 0xE00FD630)
    assert [i.text for i in lead_insns] == ["c.jalr a5", "c.li a0, 0"]
    assert lead_insns[0].raw == enc_c_jalr("a5")
    assert lead_insns[1].raw == enc_c_li("a0", 0)

    # Diff formatting sanity
    diff = format_diff(bfr_insns[:1], [decode_one(enc_nop(), 0, 0x00923BC8)])
    assert "--- BEFORE ---" in diff and "+++ AFTER +++" in diff
    assert "bne a3, a4" in diff and "nop" in diff
