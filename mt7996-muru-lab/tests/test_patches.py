"""End-to-end offline patch verification tests against ELF and C driver patches."""

from pathlib import Path
import struct

from fw_container import Elf32Image, parse_fw_container
from patch_spec import (
    PatchSite,
    load_patch_spec,
    parse_c_patch_words,
    synthesize_word_patches,
    verify_patch_site,
)
from rv32imc import (
    branch_offset,
    enc_addi,
    enc_beq,
    enc_c_beqz,
    enc_c_j,
    enc_c_li,
    enc_c_nop,
    enc_lbu,
    enc_nop,
    enc_ori,
    enc_sh,
)

LAB_ROOT = Path(__file__).resolve().parent.parent
WM_BIN = LAB_ROOT / "dumps" / "orig" / "mt7996_wm.bin"
WM_ELF = LAB_ROOT / "dumps" / "mt7996_wm_20260721.elf"
PATCHES_DIR = LAB_ROOT / "patches"


def _load_elf() -> Elf32Image:
    assert WM_ELF.exists(), f"Missing extracted ELF: {WM_ELF}"
    return Elf32Image(WM_ELF)


def test_elf_anchors_match_architecture_md() -> None:
    elf = _load_elf()
    assert elf.read_u32(0x00923BC8) == 0xFCE696E3
    assert elf.read_u32(0x00923BCC) == 0x00A4C683
    expected_muru = [
        0x45019782,
        0x92C89324,
        0x893284AA,
        0x1097C62E,
        0x80E72083,
        0x45B23140,
    ]
    actual_muru = [elf.read_u32(0xE00FD630 + 4 * i) for i in range(len(expected_muru))]
    assert actual_muru == expected_muru


def test_unaligned_16bit_word_synthesis_math() -> None:
    """Verify 16-bit RV32IMC patches spanning 32-bit word boundaries synthesize exact MMIO words."""
    elf = _load_elf()
    site = PatchSite(
        name="synthetic_rvc_halfword",
        function="anchor_test",
        addr=0xE00FD632,
        orig_bytes=struct.pack("<H", 0x4501),
        patched_bytes=enc_c_nop(),
    )
    words = synthesize_word_patches([site], elf)
    assert len(words) == 1
    assert words[0].addr == 0xE00FD630
    assert words[0].orig == 0x45019782
    assert words[0].patched == 0x00019782

    site4 = PatchSite(
        name="synthetic_rv32_word",
        function="BFR_Validate",
        addr=0x00923BC8,
        orig_bytes=struct.pack("<I", 0xFCE696E3),
        patched_bytes=enc_nop(),
    )
    words4 = synthesize_word_patches([site4], elf)
    assert len(words4) == 1
    assert words4[0].addr == 0x00923BC8
    assert words4[0].orig == 0xFCE696E3
    assert words4[0].patched == 0x00000013


def test_patch_1220_instruction_exact_encoding_and_disassembly() -> None:
    elf = _load_elf()
    fw = parse_fw_container(WM_BIN)
    spec = load_patch_spec(PATCHES_DIR / "patch_1220_eht_muru.json")
    assert spec.bit_mask == 0x1
    assert len(spec.sites) == 1
    site = spec.sites[0]

    # Independently re-assemble every instruction from scratch using rv32imc encoders
    expected_patched = b"".join([
        enc_c_li("a1", 0),
        enc_c_li("a4", 0),
        enc_c_li("a5", 0),
        enc_lbu("a6", "s3", 0x2),
        enc_beq("a6", "zero", branch_offset(0xE00FD7B2, 0xE00FD7BC)),
        enc_addi("a5", "zero", 0x20),
        enc_c_li("a6", 1),
        enc_lbu("a3", "s3", 0x3),
        enc_c_beqz("a3", branch_offset(0xE00FD7C0, 0xE00FD7C6)),
        enc_ori("a5", "a5", 0x80),
        enc_sh("a5", "s0", 0xE),
        enc_c_li("a5", 0),
        enc_c_j(branch_offset(0xE00FD7CC, 0xE00FD702)),
    ])
    assert len(expected_patched) == 38
    assert site.patched_bytes == expected_patched

    before, after, _diff = verify_patch_site(site, elf, fw)
    assert len(before) == 11
    assert len(after) == 13
    assert after[-1].mnemonic == "c.j"
    assert after[-1].target == 0xE00FD702

    words = synthesize_word_patches(spec.sites, elf)
    assert len(words) == 10
    # Upper halfword of 0xe00fd7cc belongs to 0xe00fd7ce (lbu a1, 2(s3)) and must be untouched
    assert (words[-1].orig >> 16) == 0xC583
    assert (words[-1].patched >> 16) == 0xC583


def test_patch_1204_instruction_exact_encoding_and_disassembly() -> None:
    elf = _load_elf()
    fw = parse_fw_container(WM_BIN)
    spec = load_patch_spec(PATCHES_DIR / "patch_1204_dl_ofdma.json")
    assert spec.bit_mask == 0x2
    assert len(spec.sites) == 1
    site = spec.sites[0]

    expected_patched = enc_c_j(branch_offset(0xE0134860, 0xE013487E))
    assert site.patched_bytes == expected_patched == bytes.fromhex("39a8")

    before, after, _diff = verify_patch_site(site, elf, fw)
    assert len(before) == 1 and before[0].mnemonic == "c.beqz" and before[0].target == 0xE013487E
    assert len(after) == 1 and after[0].mnemonic == "c.j" and after[0].target == 0xE013487E

    words = synthesize_word_patches(spec.sites, elf)
    assert len(words) == 1
    assert words[0].addr == 0xE0134860
    assert words[0].orig == 0x77B7CE99
    assert words[0].patched == 0x77B7A839


def test_all_patch_specs_and_c_patches_consistent() -> None:
    spec_files = sorted(PATCHES_DIR.glob("*.json"))
    assert len(spec_files) == 2

    elf = _load_elf()
    fw = parse_fw_container(WM_BIN)

    all_spec_words = []
    seen_addrs: set[int] = set()
    for spec_path in spec_files:
        spec = load_patch_spec(spec_path)
        assert spec.target_chip_id == fw.trailer.chip_id
        assert spec.target_fw_ver == fw.trailer.fw_ver
        assert spec.target_build_date == fw.trailer.build_date
        assert len(spec.sites) > 0

        for site in spec.sites:
            verify_patch_site(site, elf, fw)

        words = synthesize_word_patches(spec.sites, elf)
        assert len(words) > 0
        for w in words:
            assert w.addr not in seen_addrs, f"Overlapping word patch at 0x{w.addr:08x}"
            seen_addrs.add(w.addr)
        all_spec_words.extend(words)

    p1 = PATCHES_DIR / "0001-mt7996-wm-muru-hotpatch.patch"
    p2 = PATCHES_DIR / "0002-mt7996-dl-ofdma-knob.patch"
    assert p1.exists() and p2.exists()

    p1_text = p1.read_text(encoding="utf-8")
    p2_text = p2.read_text(encoding="utf-8")

    # Safety guards in 0001
    for required in (
        "20260721003035",
        "____000000",
        "hdr->chip_id != 0x16",
        "MT7996_RAM_TYPE_WM",
        "is_mt7996",
        "mt76_rr",
        "mt76_wr",
        "mt7996_mcu_drain_fwdl_queue",
        "wm_hotpatch_mask",
        "rolling back",
    ):
        assert required in p1_text, f"Missing safety guard {required!r} in {p1.name}"

    # Complementary knob in 0002
    assert "module_param(dl_ofdma" in p2_text
    assert "muru->cfg.ofdma_dl_en = dl_ofdma;" in p2_text

    # Exact 1:1 word table correspondence between JSON specs and C driver patch
    c_words = parse_c_patch_words(p1_text)
    assert len(c_words) == 11
    assert sorted(c_words, key=lambda w: w.addr) == sorted(all_spec_words, key=lambda w: w.addr)
