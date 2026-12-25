# Research Patches: SDO / WA / WM Init Parity (`openwrt/mt76@d51a5f8f`)

These draft patches are staged strictly for offline research & future A/B evaluation against `openwrt/mt76@d51a5f8f` on MT7996 WM `20260721003035` (see `docs/SDK_SDO_DIFF.md`). They are **NOT** part of the Phase 6 `#1220/#1204` production patch set (`patches/0001-*`, `patches/0002-*`).

## Included Patches (100% WM-Binary-Verified, Zero WA Exposure)

1. **`0001-mt7996-wm-red-disable-parity.patch`**
   - Target: `MCU_WM_UNI_CMD(VOW)` (`0x37`), `UNI_VOW_RED_ENABLE` (`0x18`), 8-byte TLV (`+0x04 enable = 0`).
   - Verified in `dumps/mt7996_wm_20260721.elf` at `0xe0141e7c[24] -> 0xe00dd2be -> 0xe00dd21c`.
   - Purpose: Resolves the live-RAM-confirmed WM/WA RED split-brain where WM boots with `u4RedEnable @ 0x02224ff0 == 1` (`acmHwRedTimerHandler` active at `0xe01d133d == 1`) while `openwrt/mt76` explicitly disables WA RED (`MCU_WA_PARAM_RED = 0`).

2. **`0002-mt7996-sta-tx-cap-ampdu-limit.patch`**
   - Target: `MCU_WM_UNI_CMD(STA_REC_UPDATE)` (`0x03`), `STA_REC_TX_CAP` (`0x2f`), 8-byte TLV (`+0x04 ampdu_limit_en = 1`).
   - Verified in `dumps/mt7996_wm_20260721.elf` at `0xe013fcb0[36] -> 0xe0092d0a -> 0xe00f21c8` (`sb s0, 0x12(a0)` on MLD table `0xe01dd5f0`).
   - Purpose: Backports `softmac_mt76`'s `ampdu_limit_en` for 3x3/4x4 MLO peers operating simultaneously on 160 MHz + 320 MHz links (`buf_size >= 1024`).

## Intentionally Excluded (Safety Gate)

- **`UNI_CMD_SDO_*` (`0x88`)**: MT7990-only WA-replacement commands; `0x88` is absent from MT7996 WM `20260721`.
- **`UNI_WSYS_CONFIG_PLE_FLUSH_PEER` (`0x0b` / `tag = 13`)**: Absent from WM `20260721` (`0xe0143684`); would be a silent no-op.
- **`MCU_WA_PARAM_RED_CONFIG (0x40)` / `MCU_WA_EXT_CMD(AUTO_BA = 0x51)` / `MCU_WA_EXT_CMD(PKT_BUDGET_CTRL = 0x6c)` / `UNI_CMD_PEER_MLD_BA (0x83 / 0x04, WM+WA)`**: WA binary (`mt7996_wa.bin`) is not in `dumps/orig/`; excluded until WA-side TLV struct parity is verified.
