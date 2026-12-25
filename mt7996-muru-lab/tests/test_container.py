"""Verification tests for dumps/orig/mt7996_wm.bin container structure."""

from pathlib import Path

from fw_container import (
    FW_FEATURE_OVERRIDE_ADDR,
    FW_FEATURE_SET_ENCRYPT,
    parse_fw_container,
)

LAB_ROOT = Path(__file__).resolve().parent.parent
WM_BIN = LAB_ROOT / "dumps" / "orig" / "mt7996_wm.bin"

EXPECTED_REGIONS = (
    (0, 0x00916400, 0x00021910, 0x21),
    (1, 0x00407200, 0x00007FD0, 0x01),
    (2, 0xE0088000, 0x000B3BD0, 0x01),
    (3, 0xE013BC00, 0x000C2FD0, 0x01),
    (4, 0xE01FEC00, 0x0007CFD0, 0x01),
    (5, 0x0220E800, 0x0001C3D0, 0x01),
    (6, 0x00404000, 0x000031D0, 0x01),
    (7, 0xE005C400, 0x00023BD0, 0x01),
    (8, 0xE0031800, 0x0002A6D0, 0x01),
)


def test_wm_bin_trailer_and_crc() -> None:
    fw = parse_fw_container(WM_BIN)
    assert fw.size == 2_666_168
    assert fw.sha256 == "99020e57ff91fdee09b833f9d35f97ff70722d0ef32fa8b02f70c8d3c6f95592"
    assert fw.trailer.chip_id == 0x16
    assert fw.trailer.eco_code == 0x00
    assert fw.trailer.n_region == 9
    assert fw.trailer.format_ver == 0x02
    assert fw.trailer.format_flag == 0x01
    assert fw.trailer.fw_ver == "____000000"
    assert fw.trailer.build_date == "20260721003035"
    assert fw.trailer.crc == 0x1DF04002
    assert fw.trailer.crc_valid


def test_wm_bin_regions_and_encryption() -> None:
    fw = parse_fw_container(WM_BIN)
    assert len(fw.regions) == 9
    for idx, exp_addr, exp_len, exp_feat in EXPECTED_REGIONS:
        r = fw.regions[idx]
        assert r.index == idx
        assert r.addr == exp_addr
        assert r.length == exp_len
        assert r.feature_set == exp_feat
        assert r.is_encrypted
        assert bool(r.feature_set & FW_FEATURE_SET_ENCRYPT)
        assert r.entropy > 7.98
        if idx == 0:
            assert r.is_override_addr
            assert bool(r.feature_set & FW_FEATURE_OVERRIDE_ADDR)
        else:
            assert not r.is_override_addr


def test_wm_bin_extra_metadata_block() -> None:
    fw = parse_fw_container(WM_BIN)
    assert fw.extra_metadata is not None
    meta = fw.extra_metadata
    assert meta.file_offset == 0x28AC90
    assert meta.length == 156
    assert meta.inner_len == 0x78
    assert meta.raw.startswith(b"#" * 16)
    assert meta.raw.endswith(b"#" * 16)
    texts = [e[2] for e in meta.entries]
    assert any("MT7990_MT7988D_BE13500_MP5_2ADIE-20260721002612" in t for t in texts)
    assert "CMD_VER:0001.0000.0000.0000" in texts


def test_known_symbols_inside_loadable_regions() -> None:
    fw = parse_fw_container(WM_BIN)
    r_bfr = fw.find_region(0x00923BC8, 8)
    assert r_bfr is not None and r_bfr.index == 0
    r_muru = fw.find_region(0xE00FD636, 4)
    assert r_muru is not None and r_muru.index == 2
    r_mum = fw.find_region(0xE00FBE78, 4)
    assert r_mum is not None and r_mum.index == 2
