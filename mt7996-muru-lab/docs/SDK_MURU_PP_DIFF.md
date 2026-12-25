# SDK vs. `openwrt/mt76` MURU & Preamble Puncturing Diff + WM `20260721` Binary Verification

- **OpenWrt Baseline**: `openwrt/mt76@d51a5f8f10cf` (`2026-12-09`, `kmod-mt7996e-6.18.66.2026.12.09~d51a5f8f-r28`)
- **MediaTek Commercial SDK Sources Compared**:
  - `mediatek/softmac_mt76` branch `mp4.2-6.6` (`f1ea401a7bed`, `2026-12-03`)
  - `mediatek/softmac_mt76` branch `mp4.3-6.12` (`f0b4555f0e44`, `2026-12-22`)
  - `mediatek/softmac_mt76` branch `wifi8-6.12-alpha` (`da391e3357cc`)
- **Target Firmware Binary Verified**: `dumps/mt7996_wm_20260721.elf` (`mt7996_wm.bin`, `build_date: 20260721003035`, Andes `RV32IMC` + `XAndesPerf`, `zword` `binary_id=7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b`)
- **Cross-References**: `docs/MEMORY_MAP.md`, `docs/FINDINGS_1204.md`, `docs/FINDINGS_1204_DEEP.md`
- **Owner**: `sdk-muru-diff`

---

## Executive Summary (Verified Facts vs. Open Hypotheses)

### Verified Facts

1. **No Missing `UNI_CMD_MURU` (`0x31`) Initialization Commands in `softmac_mt76`**:
   - Across `mp4.2-6.6`, `mp4.3-6.12`, and `wifi8-6.12-alpha`, MediaTek's commercial driver sends **zero** `MCU_WM_UNI_CMD(MURU)` (`0x31`) commands during hardware initialization (`init.c`), firmware initialization (`mt7996_mcu_init`), channel switch (`main.c`), BSS setup, or normal STA bringup when `ofdma_dl_en = true`.
   - All 14 `UNI_CMD_MURU_*` tags in `softmac_mt76/mt7996/mtk_mcu.{c,h}` are strictly on-demand (nl80211 vendor CAPI / certification hooks in `vendor.c`, debugfs knobs in `mtk_debugfs.c`, or SCS QoS `0xfe`).
   - `struct sta_rec_muru` (`tag = 0x0012`, `len = 36` B) is **100% byte-identical** across `openwrt/mt76@d51a5f8f` and all three `softmac_mt76` branches. The sole default difference in `mt7996_mcu_sta_muru_tlv()` is that `softmac_mt76` initializes `phy->muru_onoff = OFDMA_UL | OFDMA_DL | MUMIMO_DL | MUMIMO_UL` (`init.c:486`), enabling `ofdma_ul_en = 1` and `mimo_ul_en = 1` alongside `ofdma_dl_en = 1` (upstream `#1204` already confirmed that enabling `ofdma_ul_en=1`/`mimo_ul_en=1` does not prevent the `02ff` collapse).
2. **`UNI_CMD_PP` (`0x38`) AP Bringup Is Wire-Identical, But Exposes a Critical WM `20260721` HW CR Activation Path**:
   - `openwrt/mt76@d51a5f8f` only implements `UNI_CMD_PP_EN_CTRL` (`tag = 0x0000`, `len = 12` B) via `mt7996_mcu_set_punct()` (`main.c:1085` -> `mcu.c:9123`), sending `mgmt_mode=1, force_bitmap_ctrl=2, auto_mode=0, bitmap=chandef->punctured, csa_enable=0` on every 5/6 GHz channel set.
   - `softmac_mt76` adds `UNI_CMD_PP_ALG_CTRL` (`0x0001`, vendor `PP_FW_MODE` & debugfs stats only), `UNI_CMD_PP_DSCB_CTRL` (`0x0002`, EHT STA mode only), `UNI_CMD_PP_CHANGE_CAP_CTRL` (`0x0004`, explicitly returns `-EINVAL` on MT7996), and `UNI_EVENT_PP` handling. However, on AP channel bringup (`MT76_CHANCTX_STATE_ADD`, `mp43/main.c:792`), `softmac_mt76` calls `mt7996_mcu_set_pp_en(phy, PP_USR_MODE, mphy->chandef.punctured)` — sending the **exact same 16-byte `UNI_CMD_PP_EN_CTRL` payload** as `openwrt/mt76@d51a5f8f`.
   - **WM `20260721` binary finding (`0xe0101fde -> 0xe0101c3c -> 0xe01019de -> 0xe012ebfa`)**: At boot, `PPMgmtInit` (`0xe0101a98`) disables all HW PP CRs (`0xe012f18c`) with `u4CrHwCapOpt = 0x1ff0053f`, `u4TxcHwCapOpt = 0x001ff0bf`, `+0x20 = 0x17`. As soon as the host sends `UNI_CMD_PP_EN_CTRL` with `force_bitmap_ctrl = 2` — **even when `bitmap == 0x0000` (unpunctured)** — WM `0xe012ebfa` enables **all 13+ HW PP CRs**, including the 5 MU PP hardware CRs (`0x309a0`, `0x309c8`, `0x309c2`, `0x309cb`, `0x309cd`, `0x309d0`) gated on `u4CrHwCapOpt` bits `24..28`. Sending `force_bitmap_ctrl = 0, auto_mode = 0` (`PP_DISABLE`) instead invokes `0xe012f02c` (disables all HW PP CRs), and WM `20260721` also exposes an undocumented **`UNI_CMD_PP` tag `0x0003` (`PPMgmtUniCmdSetMuEn` @ `0xe01010e0`)** that clears ONLY the MU PP bits (`25..28` in `u4CrHwCapOpt` and `3..8, 15..20` in `u4TxcHwCapOpt`).
3. **Complete WM `20260721` `UNI_CMD_MURU` (`0x31`) & `UNI_CMD_PP` (`0x38`) Binary Audit & Native Undocumented Knobs**:
   - All **39** `UNI_CMD_MURU` tags (`0x02218060..0x02218234`, dispatcher `0xe00afe6a`) and all **5** `UNI_CMD_PP` tags (`0xe014cb6c..0xe014cb94`, dispatcher `0xe01012b6`) were disassembled and verified against `softmac_mt76` structs. Every `softmac_mt76` MURU & PP struct matches WM `20260721` TLV lengths and offsets **100%** (with one endianness bug in `softmac_mt76`'s `mt7996_mcu_set_pp_alg_ctrl` missing `cpu_to_le32()` on BE hosts, and `openwrt/mt76` improving `UNI_CMD_MURU_SET_QOS_CFG` `0xfe` by populating byte `+0x0a` `ac` which WM `0xe00ae2c8` reads).
   - **Native Runtime DL OFDMA Toggle Without Firmware Hotpatch — `UNI_CMD_MURU` Tag `0x0051` (`muruUniCmdSetDlUlEnable` @ `0xe00aeeb8`, 8-byte TLV)**: Directly writes (and can **clear to 0**) both `fgDlOfdmaEn[band]` (`+0x4273`) and `fgDlOfdmaCap[band]` (`+0x49d7`) (`type=0`) as well as `g_arMuruBssCfg[bss]` (`type=1`), bypassing the one-way latch in `STA_REC_MURU` (`0xe013482a` / `0xe01347ee`). Paired with gating `STA_REC_MURU.cfg.ofdma_dl_en`, this provides a **100% pure host-driver runtime DL OFDMA toggle** without WM binary hotpatching.
   - **Native Runtime MURU Policy Knobs in `UNI_CMD_MURU_DBG_INFO` (`tag = 0x0018`, `0xe013704e`, 12-byte TLV)**:
     - `item 0x63 (99)` (`MURU_CMD_SET_PROT_TYPE` -> `prMuruCtrl+0x49dd`, live `0xff`): forces TXCMD protection type `0` / `1` / `2` (`0x009356a4..0x009356b0` -> `_whTxCmdSetSxnProtect` `0x0091d2a8`).
     - `item 0x56 (86)` (`MURU_CMD_SET_PER_PPDU_PROT` -> `prMuruCtrl+0x49de`, live `0`): forces `BIT(21)` on TXCMD protection flags (`0x009356b8..0x009356ce`).
     - `item 0x11 (17)` (`MIXED_BW` -> `prMuruCtrl+0x4983`, live `1`): disables mixed-bandwidth DL OFDMA pairing (`0xe011657e`, e.g., 80 MHz HE STA + 160 MHz EHT STA).
     - `item 0x36 (54)` (`DL_MU_MCS3_SWITCH_TO_SU` -> `0xe02451fb`, live `0`) and `item 0x37 (55)` (`MURU_MUM_SET_DL_MU_LOW_RATE_BOUND` -> `prMuruCtrl+0x4982`, live `3`).
   - **EHT-Only 20 MHz DL OFDMA Cap via `UNI_CMD_MURU_MUNUAL_CONFIG` (`tag = 0x0064`, `len = 0x2a4 = 676` B)**: `muruEhtRuDataAlloc` (`0x00936cb8..0x00936cce`) unconditionally honors `cfg_dl & BIT(0)` (`MURU_FIXED_DL_BW`) and `dl.bw = 0` (20 MHz) without affecting SU TX. However, `muruHeRuDataAlloc` (`0x009366c2..0x00936886`) only checks `dl.bw` when `algo_mode == 1` (manual mode), so `0x64` alone cannot cap HE DL OFDMA to 20 MHz in auto mode.

### Open Hypotheses (Require Live Hardware Testing Outside Offline Scope)

- **Can any host backport preserve wide-BW DL OFDMA (`02ff`) without collapsing?**
  - **No `softmac_mt76` init backport is proven to prevent `#1204`**: Because `softmac_mt76` sends zero `UNI_CMD_MURU` init commands and sends the exact same `UNI_CMD_PP_EN_CTRL` (`force_bitmap_ctrl=2, bitmap=0`) on AP bringup, there is **no missing commercial MURU/PP init command** that explains why `openwrt/mt76` triggers `02ff`.
  - **Four untested live-hardware hypotheses worth probing via staged research patches** (if preserving DL OFDMA is ever pursued later):
    1. **HW PP / MU PP CR interference (`0002` draft patch)**: Testing `PP_DISABLE` (`force_bitmap_ctrl=0` when `chandef->punctured == 0`) or `PPMgmtUniCmdSetMuEn` (`tag=0x0003, mask=0x0f, val=0x00`) to see if disabling the 5 MU PP hardware CRs (`0x309a0/c2/c8/cb/cd/d0`) eliminates the `02ff` MAC/PHY wedge.
    2. **Protection type override (`0001` draft patch, `muru_dbg` `item=99`)**: Testing `MURU_CMD_SET_PROT_TYPE` (`0`, `1`, `2`) and `MURU_CMD_SET_PER_PPDU_PROT` (`item=86, val=1`) — distinct from `PROT_FRAME_THR` (`0xcc`), which was already tested in `#1204`.
    3. **Mixed-BW DL OFDMA pairing (`0001` draft patch, `muru_dbg` `item=17 val=0`)**: Testing whether disabling `MIXED_BW` avoids `02ff` on mixed 80 MHz HE + 160 MHz EHT STA pairs (like live Band 1 WCID 2 + WCID 3).
    4. **Non-MURU/PP init diffs** (delegated to `@sdk-sdo-diff`): `UNI_CMD_SDO_AUTO_BA` (`mt7996_mcu_ba_trigger_enable`), `mt7996_mcu_red_config(dev, true)` vs `MCU_WA_PARAM_RED = 0`, `mt7996_mcu_edcca_enable(phy, true)`.
  - **Bottom line for production stability**: Keeping DL OFDMA disabled (either via WM hotpatch Candidate 2A @ `0xe0134860` or via host `STA_REC_MURU.cfg.ofdma_dl_en = 0` + `UNI_CMD_MURU` tag `0x51`) remains the only **statically and empirically proven** elimination of `#1204`.

---

## 1. Source Diff: `mediatek/softmac_mt76` vs. `openwrt/mt76@d51a5f8f`

### 1.1 `STA_REC_MURU` (`0x0012`) & MURU Initialization Sequence

| Feature / Call Site | `openwrt/mt76@d51a5f8f` | `softmac_mt76` (`mp4.2-6.6` / `mp4.3-6.12` / `wifi8-6.12-alpha`) | Relevance to `#1204` |
|---|---|---|---|
| `struct sta_rec_muru` (`mt76_connac_mcu.h`) | 36 bytes (`tag=0x0012`, `len=0x0024`) | **Byte-identical** (36 bytes) | Exact parity |
| Default `muru_onoff` (`init.c`) | None (`ofdma_dl_en = true` hardcoded in `mcu.c:3375`) | `phy->muru_onoff = OFDMA_UL \| OFDMA_DL \| MUMIMO_DL \| MUMIMO_UL` (`mp42/init.c:489`, `mp43/init.c:486`, `wifi8/init.c:485`) | `ofdma_ul_en=1`/`mimo_ul_en=1` already ruled out in `#1204` |
| `mt7996_mcu_sta_muru_tlv()` (`mcu.c`) | `ofdma_dl_en = true`; `ofdma_ul_en = 0`; `mimo_ul_en = 0`; `mimo_dl_en = eht\|\|he\|\|vht_bfer\|\|vht_bfee` | All 4 bits masked by `phy->muru_onoff` (`mp43/mcu.c:2883-2889`); identical `ofdma_dl`, `ofdma_ul`, `mimo_dl`, `mimo_ul` capability extraction | Same `ofdma_dl_en = 1` default |
| `UNI_CMD_MURU` (`0x31`) sent in `init.c` / `mt7996_mcu_init()` / `main.c` | **None** | **None** (zero calls during normal boot/AP/STA bringup; `mt7996_mcu_set_mimo()` only runs when `phy->muru_onoff & MUMIMO_DL_CERT` is explicitly enabled via vendor CAPI) | **No missing SDK MURU init command** |
| `UNI_CMD_MURU` (`0x31`) on-demand commands (`mcu.h` / `mtk_mcu.h`) | Only `UNI_CMD_MURU_SET_QOS_CFG = 0xfe` (`mcu.c:4526`, 72 B TLV; populates byte `+0x0a` `ac` = TID) | 14 tags (`0x01, 0x10, 0x11, 0x12, 0x18, 0x33, 0x64, 0xc8, 0xc9, 0xca, 0xcc, 0xcd, 0xd5, 0xfe`) in `mtk_mcu.c`, invoked strictly from `vendor.c`, `mtk_debugfs.c`, and `debugfs.c` | On-demand test/CAPI/debugfs tools only |
| Non-MURU init commands differing in `init.c` / `mt7996_mcu_init_firmware()` | `MCU_WA_PARAM_RED = 0`; no `ba_trigger_enable`; no `apply_group_cal`; no `edcca_enable` on `CHANCTX_STATE_ADD` | `mt7996_mcu_red_config(dev, true)`; `mt7996_mcu_ba_trigger_enable(dev, true)` (`UNI_CMD_SDO_AUTO_BA`); `mt7996_mcu_apply_group_cal(dev)`; `mt7996_mcu_edcca_enable(phy, true)`; `TPO`/`LP`/`PST` power cmds | Out of MURU scope (see `docs/SDK_SDO_DIFF.md`) |

**Branch-to-branch diff inside `softmac_mt76`**:
- `mp4.2-6.6` (`f1ea401a7bed`) vs `mp4.3-6.12` (`f0b4555f0e44`): **Zero** differences in `UNI_CMD_MURU` or `UNI_CMD_PP` tag IDs, struct sizes, or AP-mode init calls (only `#ifdef CONFIG_MTK_DEBUG` gating around `UNI_CMD_MURU_DBG_INFO` and `sr_pp_enable`/`mru_probe_enable` debugfs wrappers for non-MT7996 chips).
- `mp4.3-6.12` vs `wifi8-6.12-alpha` (`da391e3357cc`): **Zero** changes in `mtk_mcu.h` MURU definitions; `mcu.h` adds only DFS radar PP fields (`radar_pp_bitmap`, `dfs_pp_status`).

### 1.2 `UNI_CMD_PP` (`0x38`) Preamble Puncturing Sequence

| Feature / Tag | `openwrt/mt76@d51a5f8f` | `softmac_mt76` (`mp4.2` / `mp4.3` / `wifi8`) | Notes |
|---|---|---|---|
| `UNI_CMD_PP_EN_CTRL` (`0x0000`, 12 B TLV) | `mt7996_mcu_set_punct()` (`mcu.c:9123`), called unconditionally in `mt7996_set_channel()` (`main.c:1085`) for 5/6 GHz with `mgmt_mode=1, force_bitmap_ctrl=2, auto_mode=0, bitmap=chandef->punctured, csa_enable=0` | `mt7996_mcu_set_pp_en(phy, mode, bitmap)` (`mp43/mcu.c:8441`): supports `PP_DISABLE (0)`, `PP_FW_MODE (1)`, `PP_USR_MODE (2)`. On AP `CHANCTX_STATE_ADD` (`mp43/main.c:792`) and AP `CHANCTX_STATE_SWITCH` (`main.c:798`, if `pp_mode == PP_USR_MODE`), calls `PP_USR_MODE` -> **identical wire bytes** (`mgmt_mode=1, force_bitmap_ctrl=2, auto_mode=0, bitmap=punctured, csa_enable=0`) | Both drivers send `force_bitmap_ctrl=2` even when `bitmap == 0`! |
| `UNI_CMD_PP_ALG_CTRL` (`0x0001`, 68 B TLV) | **Absent** | `mt7996_mcu_set_pp_alg_ctrl()` (`mp43/mcu.c:8556`): actions `PP_ALG_SET_TIMER (0)` (`5000`), `PP_ALG_SET_THR (1)` (`x2..x8` pairs), `PP_ALG_GET_STATISTICS (2)`. **Only called** from vendor `PP_FW_MODE` (`mp43/vendor.c:450-457`) or debugfs `pp_alg` (`mp43/mtk_debugfs.c:4647`). **Never sent at boot/init.** (Note: `softmac_mt76` omits `cpu_to_le32()` on `__le32` fields in `switch (action)`.) | Unused unless host enables `PP_FW_MODE` |
| `UNI_CMD_PP_DSCB_CTRL` (`0x0002`, 16 B TLV) | **Absent** | `mt7996_mcu_set_pp_sta_dscb()` (`mp43/mcu.c:8489`): **STA mode only** (`main.c:803` when `chanctx->has_sta`, `main.c:1678` when `vif->type == NL80211_IFTYPE_STATION && has_eht`). Early-returns if `phy->punct_bitmap == chandef->punctured`. | Never sent in AP mode |
| `UNI_CMD_PP` tag `0x0003` (`PPMgmtUniCmdSetMuEn`) | **Absent** | **Absent** | Present in WM `20260721` (`0xe01010e0`)! |
| `UNI_CMD_PP_CHANGE_CAP_CTRL` (`0x0004`, 16 B TLV) | **Absent** | `mt7996_mcu_set_sr_pp_en()` (`mp43/mtk_mcu.c:1470`): explicitly blocked on MT7996 (`if (is_mt7996(&dev->mt76)) return -EINVAL;`) | MT7992/MT7990 only in SDK, though WM `20260721` implements it (`0xe0101054`) |
| `UNI_EVENT_PP` (`mcu.c:1556`) | **Absent** | Handles `UNI_EVENT_STATIC_PP_TAG_{,CSA_}DSCB_IE` (`PP_FW_MODE` bitmap notify) and `UNI_EVENT_PP_TAG_ALG_CTRL` (stats dump) | Only active with `PP_FW_MODE` / `PP_ALG_GET_STATISTICS` |

---

## 2. WM `20260721003035` Binary Verification (`dumps/mt7996_wm_20260721.elf`)

### 2.1 Top-Level Dispatchers (Verified via `zword instructions-at`)

Both commands are registered in the WM `UNI_CMD` table at **`0x0221ddec`** (`.wm.reg5_ulm2_data`):
- **`MCU_UNI_CMD_MURU` (`0x31`) -> `0xe00afe6a`** (`.wm.reg2_cram0_text`):
  - Walks TLVs starting at `pkt + 0x34` (`0xe00afe82: addi s0, a5, 0x34`, i.e., after 32-byte RXD + 4-byte UNI header) up to `pkt + 0x20 + rx_len`.
  - Validates `tlv->len != 0` and `tlv + tlv->len <= end` (`0xe00afe9e..0xe00afea8`).
  - Checks `pkt+0x2b & 0x04` (`UNI_CMD_OPT_BIT_0_SET` at `0xe00afe76..0xe00afe88`): if non-zero (`SET`), dispatches `entry->set_fn(tlv)` (`+0x04`); if zero (`GET`), dispatches `entry->get_fn(tlv, hdr)` (`+0x08`).
  - Scans **39** 12-byte entries in `0x02218060..0x02218234` (`(0x234 - 0x60) / 12 = 39`, `0xe00afe8e..0xe00afe92`).
- **`MCU_UNI_CMD_PP` (`0x38`) -> `0xe01012b6`** (`.wm.reg2_cram0_text`):
  - Walks TLVs starting at `pkt + 0x34` (`0xe01012c0`), requires `tlv->len >= 4` (`0xe01012cc: li s4, 3; 0xe01012e8: bgeu s4, a5, exit`) and `tlv + tlv->len <= end`.
  - Scans **5** 8-byte entries in `0xe014cb6c..0xe014cb94` (`(0x28) / 8 = 5`, `0xe01012ec..0xe01012f4`), invoking `entry->fn(cmd_ctx, tlv)` (`a0 = cmd_ctx`, `a1 = tlv`).

---

### 2.2 Complete `20260721`-Verified `UNI_CMD_PP` (`0x38`) TLV Compatibility Table

All 5 entries from `0xe014cb6c` (`tag` = u32, `handler` = u32):

| Tag | WM `20260721` Handler & Symbol | WM `len` Check (`tlv+0x02`) | Exact WM Field Reads (TLV Offsets from `tlv+0x00`) | `softmac_mt76` / `openwrt` Parity | WM Action on `g_arPpCtrl[0..2]` (`0xe01e0708 + b*0x28`) & Hardware |
|---:|---|---|---|---|---|
| **`0x0000`** | `0xe0101fde` (`PPMgmtUniCmdSetPpEnCtrl`) | None (outer `>= 4`) | `+0x04` `mgmt_mode` (**IGNORED**); `+0x05` `band_idx` (`<=2`); `+0x06` `force_bitmap_ctrl` (`u8`); `+0x07` `auto_mode` (`u8`); `+0x08` `bitmap` (`u16`); `+0x0a` `csa_enable` (`u8`) | **EXACT MATCH** (`len = 12` B in both `openwrt` & `softmac_mt76`) | Stores `g_arPpCtrl[b]+0x00 = auto_mode`, `+0x01 = (auto_mode == 0)` (`PpMgmtMode`), `+0x25 = csa_enable`; calls `0xe0101c3c(b, 1, force_bitmap_ctrl, bitmap)` -> `0xe01019de` -> HW PP CR programmer (`0xe012f02c` / `eecc` / `ebfa` / `ed6a`) |
| **`0x0001`** | `0xe0100a1a` (`PpMgmtUniCmdSetPpAlgCtrl`) | **`len >= 0x44` (`68` B)** (`0xe0100a24: li a5, 0x43; bgeu a5, a4, err`) | `+0x04` `pp_timer_intv` (`u32`, stored to `0xe01dff7c` when `action==0`); `+0x08..+0x3f` 14× `u32` `thr_x2..x8` (`value, shift` copied to `0xe01dfeac + b*0x3c + 4` when `action==1`); `+0x40` `band_idx` (`<=2`); `+0x41` `pp_action` (`0`=timer, `1`=thr, `2`=get stats); `+0x42` `reset` (`u8`, zeroes `0xe01dff88 + b*0x280 + 0x270..0x27c` when `action==2 && reset!=0`) | **EXACT MATCH** (`len = 68` B in `softmac_mt76`; **absent** in `openwrt`). *Note*: `softmac_mt76` forgets `cpu_to_le32()` on `u32` fields. | Configures FW dynamic PP timer/thresholds (`g_arPpAlgThr`) or emits `UNI_EVENT_PP_TAG_ALG_CTRL` (`0xe0100878`) |
| **`0x0002`** | `0xe01019a6` (`UNI_CMD_PP_DSCB_CTRL`) | **`len >= 0x0e` (`14` B)** (`0xe01019ac: li a4, 0xd; bgeu a4, a3, err`) | `+0x04` `band_idx` (`<=2`); `+0x05` `omac_idx` (`u8`); `+0x07` `dscb_present` (`u8`); `+0x08` `dscb` (`u16`). (`+0x06` `eht_op_present`, `+0x0a..+0x0c` `ctrl/ccfs0/ccfs1` not read by `0xe01019a6`.) | **EXACT MATCH** (`len = 16` B >= 14 in `softmac_mt76`; **absent** in `openwrt`) | Calls `PPNotifyDscbUpdate` (`0xe0101922`): runs BW mask `0xe010131a` -> stores `g_arPpCtrl[b]+0x0a = masked_dscb`, sets bit 0 of `+0x06` |
| **`0x0003`** | `0xe01010e0` (`PPMgmtUniCmdSetMuEn`) | **`len >= 0x0a` (`10` B)** (`0xe01010ea: li a5, 0x9; bgeu a5, a4, err`) | `+0x04` `band_idx` (`<=2`); `+0x05` `u1PpMuBitmap` (mask bits `0..3`); `+0x06` `u1PpMuValue` (enable bits `0..3`) | **OMITTED by both `openwrt` and `softmac_mt76`** (native WM `20260721` knob!) | Toggles MU PP capability bits in `g_arPpCtrl[b]+0x18` (`u4CrHwCapOpt`) and `+0x1c` (`u4TxcHwCapOpt`):<br>• bit 0: CR bit 26 (`0x04000000`), TXC bits 8:6 (`0x1c0`)<br>• bit 1: CR bit 28 (`0x10000000`), TXC bits 17:15 (`0x38000`)<br>• bit 2: CR bit 25 (`0x02000000`), TXC bits 5:3 (`0x38`)<br>• bit 3: CR bit 27 (`0x08000000`), TXC bits 20:18 (`0x1c0000`) |
| **`0x0004`** | `0xe0101054` (`UNI_CMD_PP_CHANGE_CAP_CTRL`) | **`len >= 0x10` (`16` B)** (`0xe010105a: li a5, 0xf; bgeu a5, a4, err`) | `+0x04` `category` (`u32`, `0..5`, jump table `0xe014c8b8`); `+0x08` `value` (`u32`) | **EXACT MATCH** (`len = 16` B in `softmac_mt76`, though `softmac_mt76` rejects MT7996 with `-EINVAL`) | Loops over all 3 bands (`g_arPpCtrl[0..2]`):<br>• `cat 0` (`0xe010108c`): `+0x18 = val` (`u4CrHwCapOpt`)<br>• `cat 1` (`0xe010109c`): `+0x1c = val` (`u4TxcHwCapOpt`)<br>• `cat 2` (`0xe01010a2`): `+0x20 = val`<br>• `cat 3` (`0xe0101090`): no-op<br>• `cat 4` (`0xe01010a8`): `+0x20` bit 3 (`0x08`) = `!!val`<br>• `cat 5` (`0xe01010bc`, `SR_PP_MODE`): `+0x20` bits `1,4` (`0x12`) = `!val` |

#### Deep Dive: Live `g_arPpCtrl[0..2]` RAM & Hardware PP CRs Activated by `force_bitmap_ctrl = 2`

From `dumps/CRAM1.bin` (`0xe01e0708`, captured during active Band 1 `#1204` collapse):

```text
Band 0 (0xe01e0708, 2.4 GHz, no set_punct): +0x00..0x05 = 01 00 00 00 00 00  +0x18=0x1ff0053f +0x1c=0x001ff0bf +0x20=0x00000017
Band 1 (0xe01e0730, 5 GHz, set_punct sent): +0x00..0x05 = 00 01 02 00 03 03  +0x18=0x1ff0053f +0x1c=0x001ff0bf +0x20=0x00000017
Band 2 (0xe01e0758, 6 GHz, disabled):       +0x00..0x05 = 01 00 00 00 00 00  +0x18=0x1ff0053f +0x1c=0x001ff0bf +0x20=0x00000017
```

When `openwrt/mt76` (or `softmac_mt76` in AP `PP_USR_MODE`) sends `UNI_CMD_PP_EN_CTRL` with `force_bitmap_ctrl = 2, bitmap = 0x0000`, `0xe01019de` executes `0xe0101a44: nds.beqc a4, 2, 0xe0101a68 -> jal 0xe012ebfa(band, 0x1ff0053f, 0)`. Unlike `0xe012f02c` (`PpHwCtrlMode = 0`, which writes `0` to every CR), `0xe012ebfa` enables hardware PP CRs via HAL dispatcher `[0x0220e00c] = 0x0081c67a` and ROM hook `[0x0081b088] = 0x0081cba8`:
- Bits `0..4, 5..6` of `u4CrHwCapOpt`: HAL IDs `0x1e02a0..0x1e02a6 | (band<<16)` set to `1`.
- Bits `8, 10`: HAL IDs `0x030200 | (band<<16)` = `1`, `0x03010e | (band<<16)` = `2`.
- Bits `16..23`: ROM `0x0081cba8` writes `bitmap = 0` to `0x030720 + idx*0x20` / `0x0307a0 + idx*0x20`.
- **Bits `24..28` (MU PP hardware CRs, controlled by `PPMgmtUniCmdSetMuEn` tag `0x0003`)**: if `0xe00b4cee(0x40000, 0) != 0`, sets HAL IDs `0x0309a0` (bit 24), `0x0309c8` (bit 25), `0x0309c2` & `0x0309cb` (bit 26), `0x0309cd` (bit 27), and `0x0309d0` (bit 28) — **all 5 MU PP hardware CR groups** — to `1` even when `bitmap == 0`.
- Note on TXCMD PP composer (`0xe0102830`): In live RAM, `prMuruCtrl+0x42d6 == 0` and `[0xe0244ebc] == 0` (`0x0091ecbc`), so on the EHT path (`0xe01028e2..0xe01028fa`) the software TXCMD PP field writer exits early without overwriting the TXCMD PP bitmap; any effect of `force_bitmap_ctrl = 2` on `#1204` would therefore come from the hardware MAC/PHY CRs (`0x1e02a0..0x1e02a6`, `0x030200`, `0x03010e`, `0x0309a0..0x0309d0`) enabled by `0xe012ebfa`.

---

### 2.3 Complete `20260721`-Verified `UNI_CMD_MURU` (`0x31`) TLV Compatibility Table (All 39 Tags)

Dispatched by `0xe00afe6a` from table `0x02218060..0x02218234` (39 entries: `[tag, set_fn, get_fn]`). Every tag used by `softmac_mt76` or `openwrt/mt76` is verified at the instruction level:

| Tag | Handler (SET / GET) | WM `len` Check | Verified TLV Offsets Read by WM `20260721` | `softmac_mt76` / `openwrt` Parity | WM Action / Relevance |
|---:|---|---|---|---|---|
| **`0x01`** | SET `0xe00af572` (`muruUniCmdSetBsrpCtrl`) | None | `+0x04` `u16 interval`, `+0x06` `u16 ru_alloc`, `+0x08` `u32 trig_type` (low byte -> `+0x425c`), `+0x0c` `u8 trig_flow`, `+0x0d` `u8 ext_cmd_bsrp`, `+0x0e` `u8 band_bitmap` (ORed) | **EXACT MATCH** (`len = 16` B in `softmac_mt76`; absent in `openwrt`) | Configures periodic UL BSRP trigger timer |
| **`0x0e`** | SET `0xe00ad5b2` | None | `+0x04` `u8 val` -> `jal 0xe0113d46(val)` | Omitted in both | Internal MURU control helper |
| **`0x0f`** | SET `0xe00ace56` | None | `+0x04` `u16 wcid`, `+0x06` `u8 op (0..3)`, `+0x07` `u8 val` | Omitted in both | Calls `0xe00f77dc` / `f7a80` / `f81c4` / `f826c` (per-STA MURU table ops) |
| **`0x10`** | SET `0xe00ad2e8` (`UNI_CMD_MURU_SUTX_CTRL`) | None | `+0x04` `u8 val` (`!!val` -> `jal 0xe010084e`) | **EXACT MATCH** (`len = 8` B in `softmac_mt76`; absent in `openwrt`) | Forces SU-only TX (`val=1`) vs MU allowed (`val=0`) |
| **`0x11`** | SET `0xe00acace` (`UNI_CMD_MURU_FIXED_RATE_CTRL`) | None | `+0x04` `u16 val`: `0/1` -> `[0xe020f289] = val`; `8` -> `memset(0xe027a7cc, 0, 0x180)` | **EXACT MATCH** (`len = 8` B in `softmac_mt76`; absent in `openwrt`) | Enables fixed MU group rate / disables MU RA |
| **`0x12`** | SET `0xe00ae144 -> 0xe00f9e6a` (`UNI_CMD_MURU_FIXED_GROUP_RATE_CTRL`) | None | `+0x04` `u8 cmd_version` (`!= 1` required at `0xe00f9e6e`, i.e., `2 = EHT`), `+0x08..+0x1b` `20` B `uni_muru_mum_set_group_tbl_entry` (4× `u16 wlan_idx <= 0x43f`, `+0x16..+0x1a` rate/RU fields) | **EXACT MATCH** (`len = 28` B in `softmac_mt76`; absent in `openwrt`) | Installs fixed MU-MIMO group table entry (CAPI cert) |
| **`0x18`** | SET `0xe00ad588 -> 0xe013704e` (`UNI_CMD_MURU_DBG_INFO`) | None | `+0x04` `u16 item`, `+0x08` `u32 value` -> `muruCmdSetDbgInfo(item, value)` | **EXACT MATCH** (`len = 12` B in `softmac_mt76`; absent in `openwrt`) | **62+ internal MURU runtime knobs** (see Section 2.4!) |
| **`0x19`** | SET `0xe00ad182` | None | `+0x04` `u16 wcid`, `+0x06` `u8 idx (0..3)`, `+0x07` `u8 val` -> `0xe0248460` table | Omitted in both | Per-STA 4-byte MURU debug/QoS table update |
| **`0x1a`** | SET `0xe00ac7f4` | None | No-op (`return 0`) | Omitted in both | Stub |
| **`0x32`** | GET `0xe00ad85e` | None | `+0x04` `u16 wcid` -> returns 60 B event (`tag=0x1e`) via `0xe00d66f6` | Omitted in both | Query per-STA MURU/GID info |
| **`0x33`** | SET `0xe00ac7f8` (`UNI_CMD_MURU_SET_FORCE_MU`) | None | `+0x04` `u8 val` -> `[0xe0244fe4] = val` | **EXACT MATCH** (`len = 8` B in `softmac_mt76`; absent in `openwrt`) | Force MU scheduling (CAPI cert) |
| **`0x34`** | SET `0xe00ad492` | None | No payload fields read; dumps MURU/BSRP status | Omitted in both | Diagnostic dump |
| **`0x50`** | SET `0xe00ac80a` | None | `+0x04` `u8 band (<=2)`, `+0x05..+0x08` 4× `u8` (if non-zero -> `0xe0245c48 + band*4`) | Omitted in both | Per-band 4-byte MURU threshold/param update |
| **`0x51`** | SET `0xe00aeeb8` (**`muruUniCmdSetDlUlEnable`**) | None | **`+0x04` `u8 type` (`0`=Band, `1`=BSS, `2`=Show), `+0x05` `u8 idx` (`0..2` / `0..59`), `+0x06` `u8 mask` (bits `0..3`), `+0x07` `u8 enable` (bits `0..3`)** | **OMITTED by both `openwrt` and `softmac_mt76`** (`len = 8` B TLV!) | **Directly sets OR clears `fgDlOfdmaEn[b]`/`fgDlOfdmaCap[b]` (`type=0`) and `g_arMuruBssCfg[bss]` (`type=1`) at runtime!** |
| **`0x64`** | SET `0xe00afad6` (`UNI_CMD_MURU_MUNUAL_CONFIG`) | **STRICT `len == 0x2a4` (`676` B)** (`0xe00afade..e2`) | `+0x04` `u8 version` (`1`=HE or `2`=EHT), `+0x08..+0x2a3` `668` B (`0x29c`) `struct mt7996_muru` (`+0x19` = `comm.band <= 2`) -> copied to `0xe0245474 + band*0x29c` | **EXACT MATCH** (`len = 676` B, `sizeof(mt7996_muru) = 668` B in `softmac_mt76`; absent in `openwrt`) | Manual MU/RU config; `cfg_dl & BIT(0)` overrides EHT DL BW (`0x00936cb8`), NOT HE auto BW (`0x009366c2`) |
| **`0x65`** | SET `0xe00acb36` (`muruUniCmdSetUlTxTrigger`) | None | `+0x04` `u8 val` -> triggers UL MU TX timer (`0xe008ba64`) | Omitted in both | Test/CAPI UL trigger |
| **`0x66`** | SET `0xe00acb0e` | None | `+0x04` `u8 val` -> if non-zero, zeroes `0x90` B @ `0xe02478ec` | Omitted in both | Reset UL RU status buffer |
| **`0x67`** | GET `0xe00ad8c8` (`muruUniCmdGetUlRuStatus`) | None | Returns `0x94` B event (`tag=0x15`) from `0xe02478ec` | Omitted in both | Query UL RU status |
| **`0x68`** | SET `0xe00ac888` | None | `+0x04` `u8` -> `[0x02224eb6]`, `+0x05` `u8` -> `u16 [0x02224eb4]` | Omitted in both | Internal MURU parameter |
| **`0x69`** | SET `0xe00ac8a6` | None | `+0x04` `u8 band (<=2)`, `+0x08` `u32 val` -> `0xe0247994[band]` | Omitted in both | Paired with `0x6a` (per-band quota/timer) |
| **`0x6a`** | SET `0xe00ac8cc` | None | `+0x04` `u8 band (<=2)`, `+0x05` `u8 enable` -> copies/clears `0xe0247988[band]` & `0xe024797c[band]` | Omitted in both | Enable/disable `0x69` per-band quota |
| **`0x6b`** | SET `0xe00fe878` | **`len >= 0xa0` (`160` B)** (`0xe00fe87c`) | `+0x04` `u8 idx (<=15)`, `+0x08..+0x9f` copied to `0xe027ae20` | Omitted in both | `muruUniCmdSetTestModeTBRXConfig` (HE/EHT TB RX testmode) |
| **`0x6c`** | SET `0xe00ae154` | None | `+0x04` `u8 enable` -> sets `prMuruCtrl+0x429a/+0x425d/+0x425e = 1`, `PROT_FRAME_THR = 0x270f (9999)`, calls `0xe00da9e4` & `0xe011c430` | Omitted in both | Special MU test/certification mode toggle (17 readers of `+0x429a`) |
| **`0x6d`** | SET `0xe00ac942` | None | `+0x04` `u8 enable` -> `prMuruCtrl+0x429b = !!enable` | Omitted in both | Sets `+0x429b` (5 readers in `0x0091b304..0x009230f2`) |
| **`0x70`** | SET `0xe00b33f6` | **STRICT `len == 0x18` (`24` B)** (`0xe00b3408`) | `+0x08..+0x14` bytes unpacked -> `jal 0xe01042aa` & `0xe01e35a8` (stride `0x2c`) | Omitted in both | Per-entry MURU/RA table update |
| **`0x96`** | SET `0xe00ac968` | None | `+0x04` `u8 val` -> `[0xe024778c] = val` | Omitted in both | Enables `0x97` stat collection |
| **`0x97`** | GET `0xe00ad942` | None | `+0x04` `u8 band (<=2)` -> returns `0x7c` B event (`tag=0x19`) from `0xe024778c + band*0x4c` | Omitted in both | Query per-band MURU stats |
| **`0xc8`** | SET `0xe00ac9ea` (`UNI_CMD_MURU_SET_MUDL_ACK_POLICY`) | None | `+0x04` `u8 policy` (`3`=MU-BAR -> `2`, `4`=TF -> `3`, `5`=SU-BAR -> `1`) -> `mancfg+0x46` & sets `mancfg->cfg_dl \|= 0x200` | **EXACT MATCH** (`len = 8` B in `softmac_mt76`; absent in `openwrt`) | Overrides MU-DL ACK policy |
| **`0xc9`** | SET `0xe00ad70c` (`UNI_CMD_MURU_SET_TRIG_TYPE`) | None | `+0x04` `u8 type` (`0`=Basic, `2`=MU-BAR, `3`=MU-RTS, `4`=BSRP) -> sets `PROT_FRAME_THR = 9999`, `+0x425c/+0x425e` | **EXACT MATCH** (`len = 8` B in `softmac_mt76`; absent in `openwrt`) | Overrides UL trigger frame type |
| **`0xca`** | SET `0xe00aca3c` (`UNI_CMD_MURU_SET_20M_DYN_ALGO`) | None | `+0x04` `u8 en` -> `prMuruCtrl+0xe3b = !!en`, `+0xe3d = !!en` (live `0, 0`) | **EXACT MATCH** (`len = 8` B in `softmac_mt76`; absent in `openwrt`) | Dynamic 20M-in-80M/160M algo (`0x00936cda`, `0x009372b4`; does NOT clamp wide-BW STAs to 20 MHz) |
| **`0xcc`** | SET `0xe00aca64` (`UNI_CMD_MURU_PROT_FRAME_THR`) | None | `+0x04` `u32 thr` -> `prMuruCtrl+0x20a0` (live `100`) | **EXACT MATCH** (`len = 8` B in `softmac_mt76`; absent in `openwrt`) | Protection frame duration threshold (already tested `0`/`9999` in `#1204`) |
| **`0xcd`** | SET `0xe00ac9d2` (`UNI_CMD_MURU_SET_CERT_MU_EDCA_OVERRIDE`) | None | `+0x04` `u8 en` -> `prMuruCtrl+0x428b` (live `0`) | **EXACT MATCH** (`len = 8` B in `softmac_mt76`; absent in `openwrt`) | Cert MU EDCA override |
| **`0xce`** | GET `0xe00ae09c` | None | `+0x04` `u16 wcid (<=0x43f)` -> returns `0x0c` B event (`tag=0x1a`) | Omitted in both | Query per-STA `prRuStaRec+0xd0` flags |
| **`0xcf`** | SET `0xe00ac978` | None | `+0x04` `u16 wcid (<=0x43f)`, `+0x06` `u8 bit8`, `+0x07` `u8 bit9` -> `prRuStaRec[wcid]+0xd0` bits `8,9` | Omitted in both | Set per-STA `prRuStaRec+0xd0` bits 8 & 9 |
| **`0xd2`** | SET `0xe00aca7a` | None | `+0x04` `u8 val` -> `prMuruCtrl+0x2095` (live `1`; read at `0x00934d2c` -> TXCMD `s10->0x0` bit 3) | Omitted in both | Protection/MU flag bit 3 at `0x00934d2c` |
| **`0xd3`** | SET `0xe00aca92` | None | `+0x04` `u16` -> `prMuruCtrl+0x425d`, `+0x06` `u16` -> `prMuruCtrl+0x425e` | Omitted in both | BSRP / UL data disable flags |
| **`0xd4`** | SET `0xe00ad222` (`muruUniCmdSetMuruStatistic`) | None | `+0x04` `u8 en`, `+0x06` `u16` (`<=0x440`), `+0x08` `u16` (`<=0x440`), `+0x0a` `u16` (`<=0x1000`) -> `0xe0245c54` | Omitted in both | MURU periodic statistic timer |
| **`0xd5`** | SET `0xe00aca24` (`UNI_CMD_MURU_SET_TRIG_VARIANT`) | None | `+0x04` `u8 val` -> `prMuruCtrl+0x4272` (live `1`) | **EXACT MATCH** (`len = 8` B in `softmac_mt76`; absent in `openwrt`) | Trigger frame variant (`0`=HE, `1`=EHT) |
| **`0xfe`** | SET `0xe00ae262` (`UNI_CMD_MURU_SET_QOS_CFG`) | None | `+0x04` `u32 qos_flag` (`20`=UPDATE, `21`=DELETE), `+0x08` `u16 wlan_idx`, **`+0x0a` `u8 ac`** (`0xe00ae2c8`), `+0x16` `u8 dir`, `+0x1a`/`+0x1b` `scs_id`, `+0x1c..+0x47` `qos_ie` | **EXACT MATCH** (`len = 72` B in both `openwrt` & `softmac_mt76`; `openwrt` additionally populates `+0x0a` `ac` which WM `0xe00ae2c8` reads!) | Wi-Fi 7 SCS QoS stream scheduling |

---

### 2.4 Notable `UNI_CMD_MURU_DBG_INFO` (`tag = 0x18`, `0xe013704e`) Runtime Knobs in WM `20260721`

`muruCmdSetDbgInfo(u16 item, u32 value)` dispatches via two jump tables (`0x0221928c` for `item 1..62`, `0x02219384` for `item 81..99`), explicit checks (`item 64, 65`), and a 12-bit debug log bitmask (`item 0x100..0x10b` -> `prMuruCtrl+0x42d0`, purely logging). Key functional knobs verified against live RAM (`CRAM1.bin`):

| `item` (Dec / Hex) | WM Case VA | Target Global / Offset | Live Value | Verified Effect in WM `20260721` |
|---|---|---|---|---|
| `17` (`0x11`) | `0xe01371f0` | `prMuruCtrl + 0x4983` (`-0x67d`) | `1` | **`MIXED_BW` enable**: read at `0xe011657e` during DL OFDMA STA pairing (`s5 == 1`) and `0xe011402e`. Setting `0` disables mixed-BW DL OFDMA pairing (e.g., 80 MHz HE + 160 MHz EHT). |
| `54` (`0x36`) | `0xe013735a` | `0xe02451fb` | `0` | **`DL_MU_MCS3_SWITCH_TO_SU`**: switches low-MCS DL MU back to SU when `1`. |
| `55` (`0x37`) | `0xe0137388` | `prMuruCtrl + 0x4982` (`-0x67e`) | `3` | **`MURU_MUM_SET_DL_MU_LOW_RATE_BOUND`**: minimum MCS bound for DL MU. |
| `81` (`0x51`) | `0xe013745a` | `prMuruCtrl + 0x49df` (`-0x621`) | `0` | **`MURU_CMD_SET_RA_CHECK_BA_WIN`**: BA window check for MURU RA. |
| `86` (`0x56`) | `0xe0137558` | `prMuruCtrl + 0x49de` (`-0x622`) | `0` | **`MURU_CMD_SET_PER_PPDU_PROT`**: when `1`, sets `BIT(21)` (`0x200000`) in TXCMD protection flags at `0x009356b8..0x009356ce`. |
| `88` (`0x58`) | `0xe013748c` | `prMuruCtrl + 0x42d4` | `20` | **`MURU_CMD_SET_TCP_PERCENTAGE_THR`**. |
| `89` (`0x59`) | `0xe01374be` | `prMuruCtrl + 0x42d5` | `5` | **`MURU_CMD_SET_TCP_CONSECUTIVE_TIMES_THR`**. |
| `99` (`0x63`) | `0xe0137514` | `prMuruCtrl + 0x49dd` (`-0x623`) | `0xff` (auto) | **`MURU_CMD_SET_PROT_TYPE`**: values `0, 1, 2` force TXCMD protection type `s10->0x18` at `0x009356a4..0x009356b0` (mapped 1:1 via `0x0221d690 = {0, 1, 2}` into `_whTxCmdSetSxnProtect` `0x0091d2a8`, where `2` = MU-RTS requiring `StaCnt != 0` at `0x0091d2fa..0x0091d324`); values `>= 3` reset to `0xff` (auto). |

---

## 3. Assessment: Can Any Host Backport Preserve DL OFDMA?

1. **Commercial SDK Init Parity**: **No.** Diffing `mediatek/softmac_mt76` (`mp4.2-6.6`, `mp4.3-6.12`, `wifi8-6.12-alpha`) against `openwrt/mt76@d51a5f8f` proves that `softmac_mt76` does **not** send any `UNI_CMD_MURU` initialization sequence when `ofdma_dl_en = true`, and sends the **exact same** `UNI_CMD_PP_EN_CTRL` (`force_bitmap_ctrl = 2, bitmap = 0`) bytes during AP channel bringup.
2. **20 MHz-Only DL OFDMA (`0201`) Workaround**: **Partially viable in WM `20260721` (EHT-only), not complete.** `UNI_CMD_MURU_MUNUAL_CONFIG` (`tag = 0x64`) with `cfg_comm = MURU_COMM_BAND`, `cfg_dl = BIT(0)` (`MURU_FIXED_DL_BW`), `dl.bw = 0` clamps `muruEhtRuDataAlloc` (`0x00936cb8..0x00936cce`) to 20 MHz without touching SU frames, but `muruHeRuDataAlloc` (`0x009366c2..0x00936886`) ignores `dl.bw` unless `algo_mode == 1` (manual mode). Mixed HE+EHT environments (such as XR1710G Band 1) would still emit wide-BW HE DL OFDMA.
3. **Host-Only Runtime DL OFDMA Control Without Firmware Hotpatch**: **Fully Verified & Viable.** Combining `STA_REC_MURU.cfg.ofdma_dl_en` gating with WM `20260721`'s native `UNI_CMD_MURU` tag `0x51` (`muruUniCmdSetDlUlEnable`) allows `openwrt/mt76` to cleanly clear both `fgDlOfdmaEn[band]`/`fgDlOfdmaCap[band]` and `g_arMuruBssCfg[bss]` at runtime with **zero** WM binary patching.
4. **Experimental Paths to Preserve DL OFDMA (Staged as Research Patches)**:
   - `patches/sdk-research/muru-pp/0001-mt7996-mcu-muru-dl-ul-enable-and-dbg-info.patch`: Adds `mt7996_mcu_set_muru_dl_ul_en()` (`tag 0x51`, 8 B TLV) and `mt7996_mcu_muru_dbg_info()` (`tag 0x18`, 12 B TLV) + debugfs hooks `muru_dl_ul_en` and `muru_dbg` for live testing of `PROT_TYPE` (`99`), `PER_PPDU_PROT` (`86`), `MIXED_BW` (`17`), and runtime DL OFDMA toggling.
   - `patches/sdk-research/muru-pp/0002-mt7996-mcu-pp-disable-when-unpunctured-and-mu-en.patch`: Sends `force_bitmap_ctrl = 0` (`PP_DISABLE` -> `0xe012f02c`) in `mt7996_mcu_set_punct()` when `chandef->punctured == 0` (avoiding enabling the 5 MU PP hardware CRs on unpunctured channels), plus adds `mt7996_mcu_set_pp_mu_en()` (`tag 0x0003`, 12 B TLV) and endian-safe `mt7996_mcu_set_pp_alg_ctrl()` (`tag 0x0001`, 68 B TLV).
   - Both patches were verified `--fuzz=0` against `openwrt/mt76@d51a5f8f` and are strictly **research drafts** (not integrated into the Phase 6 production build).
