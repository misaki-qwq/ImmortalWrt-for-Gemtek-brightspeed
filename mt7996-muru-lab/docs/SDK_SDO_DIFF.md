# SDK vs. `openwrt/mt76` SDO (Smart Data Offload) & Init-Sequence Diff Analysis

- **Baseline Host Driver**: `openwrt/mt76` commit `d51a5f8f` (`d51a5f8f10cf69823c7a7711f8b856d868edade4`)
- **Vendor SDK References Inspected**:
  - `mediatek/softmac_mt76` branch `mp4.2-6.6` (`f1ea401a7bed712db2d08286f9c6a030fde2fae7`)
  - `mediatek/softmac_mt76` branch `mp4.3-6.12` (`f0b4555f0e447b6c3282ba608b033ee51a10e25a`)
  - `mediatek/softmac_mt76` branch `wifi8-6.12-alpha` (`da391e3357cc72eb7ebf0c784c3e8c7864998515`)
- **Target Device & Firmware**: Brightspeed/Gemtek XR1710G (`Airoha AN7581` + `MT7996` PCI ID `0x7990`), WM firmware `20260721003035` (`dumps/mt7996_wm_20260721.elf`, `zword` `binary_id=7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b`)
- **Binary Coverage Boundary (Honest Scope)**:
  - **WM RAM (`mt7996_wm.bin`, `20260721003035`)**: Present in `dumps/orig/mt7996_wm.bin` and live-extracted into `dumps/mt7996_wm_20260721.elf` — **100% instruction-byte and live-RAM verified via `zword`**.
  - **WA RAM (`mt7996_wa.bin`)**: **NOT present** in `dumps/orig/` or `dumps/`. All WA-targeted commands (`MCU_WA_EXT_CMD`, `MCU_WA_PARAM_CMD`, `MCU_WA_UNI_CMD(SDO)`, and the WA half of `MCU_WMWA_UNI_CMD`) are explicitly marked **`unverified-in-WA-binary`** so no unverified WA struct assumptions are ever shipped blind.

---

## Executive Summary

### Verified Facts (Source + WM `20260721` Disassembly + Live RAM)
1. **`UNI_CMD_SDO_*` (`MCU_UNI_CMD_SDO = 0x88`) is MT7990-Only & WA-Only — Absent from MT7996 WM `20260721`**:
   - Across `mp4.2-6.6`, `mp4.3-6.12`, and `wifi8-6.12-alpha`, **100%** of `UNI_CMD_SDO_*` commands target **`MCU_WA_UNI_CMD(SDO)`** (`__MCU_CMD_FIELD_WA`) and are gated on `!mt7996_has_wa(dev)` / `is_mt7990(&dev->mt76)` (`chip == 0x7993`), where the hardware SDO engine replaces the WA coprocessor.
   - **XR1710G is MT7996 (`chip == 0x7990`, `mt7996_has_wa(dev) == true`)**. It uses **WA** (`mt7996_wa.bin`), not SDO.
   - Binary inspection of `dumps/mt7996_wm_20260721.elf` proves the Master `UNI_CMD` table at `0x0221dd14` has exactly **`66` (`0x42`) entries** (verified via live RAM count `*(uint32_t *)0x02224ea8 == 66`, checked by dispatcher `0xe00aa48c..0xe00aa4e2`) spanning IDs `0x01`..`0x83`. **`0x88` (`MCU_UNI_CMD_SDO`) is absent** from WM `20260721` and returns `0xc00000bb` (`STATUS_NOT_SUPPORTED`).
2. **MT7996 WA-Path Gaps in `openwrt/mt76@d51a5f8f` (1-to-1 Equivalents of SDO Commands)**:
   - Every `UNI_CMD_SDO_*` function in `softmac_mt76` has a dual-path MT7996 WA implementation (`MCU_WA_EXT_CMD` / `MCU_WA_PARAM_CMD`). Four WA/SDO subsystems present in `softmac_mt76` are missing or inverted in `openwrt/mt76@d51a5f8f`:
     - **RED**: `softmac_mt76` enables RED on both WM (`UNI_VOW_RED_ENABLE = 0x18`, `enable = 2`) and WA (`MCU_WA_PARAM_RED_EN = 0x0e`, `1` + `MCU_WA_PARAM_RED_CONFIG = 0x40`, 640 B). `openwrt/mt76@d51a5f8f` sends ONLY WA `MCU_WA_PARAM_RED = 0` (disable) and **never sends `UNI_VOW_RED_ENABLE = 0` to WM**.
     - **AUTO_BA**: `MCU_WA_EXT_CMD(AUTO_BA = 0x51)` + unsolicited `MCU_EXT_EVENT_BA_TRIGGER (0x4e)` — missing in `openwrt/mt76`.
     - **WMM Packet Budget Control (PBC)**: `MCU_WA_PARAM_BSS_ACQ_PKT_CNT (0x12)` + `MCU_EXT_EVENT_BSS_ACQ_PKT_CNT (0x52)` + `MCU_WA_EXT_CMD(PKT_BUDGET_CTRL = 0x6c)` — missing in `openwrt/mt76`.
3. **Live-RAM Discovery — WM/WA RED Split-Brain on `openwrt/mt76@d51a5f8f`**:
   - In WM `20260721`, `UNI_VOW_RED_ENABLE` (`MCU_UNI_CMD_VOW = 0x37`, `tag = 0x18` @ `0xe0141e7c[24] -> 0xe00dd2be`) reads `enable` at TLV `+0x04`, writes `u4RedEnable` to `0x02224ff0`, and calls `acmHwRedEnable` (`0xe00dd21c`).
   - All 6 readers of `0x02224ff0` (`0xe00dd24e`, `0xe00dd2f4`, `0xe00dd4d2`, `0xe00dd512`, `0xe00dd56a`, `0xe00e1160`) test `beqz` (`0` vs non-zero).
   - **Live XR1710G RAM** shows `*(u32 *)0x02224ff0 = 0x00000001`, `*(u8 *)0xe01cf2a0 = 0x01`, and `*(u8 *)0xe01d133d = 0x01` (**WM `acmHwRedTimerHandler` is actively running** even though `openwrt/mt76` explicitly turned WA RED off via `MCU_WA_PARAM_RED = 0`!).
4. **WM-Targeted Init / BA / MLD Diffs Verified Byte-by-Byte Against WM `20260721`**:
   - **`UNI_CMD_PEER_MLD_BA` (`MCU_WMWA_UNI_CMD(PEER_MLD = 0x83)`, `tag = 0x04`)**: **PRESENT & EXACT MATCH in WM `20260721`** (`0xe00f4eac` -> `0xe014c550[4]` -> `0xe00f1e10` -> loops all 3 MLD link WCIDs calling `STA_REC_BA` `0xe0094afa` with exact 16-byte TLV). Added in `softmac-mp43`, missing in `openwrt/mt76@d51a5f8f`. However, because `mt7996_mcu_peer_mld_ba()` targets `MCU_WMWA_UNI_CMD`, WA-side tag `0x04` support is **unverified-in-WA-binary**.
   - **`STA_REC_TX_CAP` (`MCU_WM_UNI_CMD(STA_REC_UPDATE = 0x03)`, `tag = 0x2f`)**: **PRESENT & EXACT MATCH in WM `20260721`** (`0xe013fcb0[36]` -> `0xe0092d0a` -> `0xe00f21c8` -> `sb s0, 0x12(a0)` on `0xe01dd5f0`, WM-only!). Only activates for 3×3/4×4 MLO clients with simultaneous 160+320 MHz links (`buf_size >= 1024`), so it does not trigger for 2×2 iPhones.
   - **`UNI_WSYS_CONFIG_PLE_FLUSH_PEER` (`MCU_WM_UNI_CMD(WSYS_CONFIG = 0x0b)`, `tag = 13 / 0x0d`)**: **ABSENT FROM WM `20260721`!** `softmac-mp43`'s `mt7996_flush_pending_token()` sends tag `13` (`0x0d`), but WM `20260721`'s `WSYS_CONFIG` subtag table (`0xe0143684`, 9 entries + inline tags `2, 6, 7`) has **no tag `13`** (tag `10 / 0x0a` `0xe00aa1a4` is `wsysCfgChipUniCmdFlushPsPleSetFlushNum` taking a single `u16`). Backporting `mt7996_mcu_flush_ple()` to `20260721` would be a silent no-op.
   - **`MCU_WM_UNI_CMD(SCS = 0x26)` (MediaTek Smart Carrier Sense)**: **PRESENT & EXACT MATCH in WM `20260721`** (`0xe010bce6` -> tag `0` `0xe010ab88`, tag `3` `0xe010bc1a`). Dynamic CCA/PD RX tuning; unrelated to TX stalls.
   - **`STA_REC_CLEAR_TX_AIRTIME` (`tag = 0x5a`)**: Sent by `openwrt/mt76@d51a5f8f`, **ABSENT** from WM `20260721`'s `STA_REC_UPDATE` table (`0xe013fcb0`, max tag `0x60`, no `0x5a`).
5. **Feasibility Verdict for `#1204`, `#148`, and `#143`**:
   - **`openwrt/mt76#1204` (DL OFDMA collapse)**: **No SDO/WA/init backport resolves or preserves DL OFDMA.** Verified fix remains `patches/0001-mt7996-wm-muru-hotpatch.patch` (Candidate 2A @ `0xe0134860`) + `patches/0002-mt7996-dl-ofdma-knob.patch`.
   - **`naoki66#148` (6 GHz single-link weak-signal TXFREE stall)**: Already isolated by single-variable bisection to a downstream `naoki66` patch overwriting `MT_AGG_HEPDR[31:16]` (`0x060` HI) from firmware default `5464 µs` (`0x1558`) to `650 µs` (`0x028a`). Neither `openwrt/mt76` nor `softmac_mt76` touches `MT_AGG_HEPDR`.
   - **`naoki66#143` (MLO TID-0 backlog / AQL 12,000 µs stall)**: Two WM-verified research patches are staged under `patches/sdk-research/sdo/` (`0001-mt7996-wm-red-disable-parity.patch` for WM/WA RED parity; `0002-mt7996-sta-tx-cap-ampdu-limit.patch` for WM-only `STA_REC_TX_CAP`). `UNI_CMD_PEER_MLD_BA` (`tag = 0x04`) is WM-verified and structurally relevant to atomic MLO BA updates, but is **not** staged for blind application until WA `20260721` support for tag `0x04` is verified against `mt7996_wa.bin` or a live probe.

---

## 1. SDO (`UNI_CMD_SDO_*`) vs. WA Architecture & Full Command Diff

### 1.1 Chip-ID Routing (`mt76_connac.h` & `mt7996/mt7996.h`)

Both `openwrt/mt76@d51a5f8f` and `mediatek/softmac_mt76` (`mp4.2-6.6`, `mp4.3-6.12`, `wifi8-6.12-alpha`) define the exact same chip split:

| Chip Family | PCI Device ID(s) | `mt7996_has_wa(dev)` (`!is_mt7990`) | Offload Engine | Firmware Image |
|---|---|---:|---|---|
| **MT7996 (XR1710G)** | `0x7990`, `0x7991` | **`true`** | **WA coprocessor** | `mt7996_wa.bin` |
| MT7992 | `0x7992`, `0x799a` | `true` | WA coprocessor | `mt7992_wa.bin` |
| MT7990 | `0x7993`, `0x799b` | `false` | **SDO (Smart Data Offload)** | `""` (no WA binary) |

Consequently, every `UNI_CMD_SDO_*` sub-command (`MCU_UNI_CMD_SDO = 0x88`) in `softmac_mt76` is wrapped in a chip branch:
- **`is_mt7990` (`!mt7996_has_wa`)**: sends `MCU_WA_UNI_CMD(SDO)` (`0x88 | __MCU_CMD_FIELD_WA`).
- **`MT7996` / `MT7992` (`mt7996_has_wa`)**: sends the legacy WA equivalent (`MCU_WA_EXT_CMD(...)` or `MCU_WA_PARAM_CMD(...)`).

### 1.2 Complete `UNI_CMD_SDO_*` / MT7996 WA Counterpart Diff (`openwrt/mt76@d51a5f8f` vs. `softmac_mt76`)

| SDO Tag (MT7990) | Tag ID | MT7996 WA Counterpart | Target MCU | `openwrt/mt76@d51a5f8f` | `softmac_mt76` (`mp4.2` / `mp4.3` / `wifi8`) | Init / Runtime Call Site in `softmac_mt76` |
|---|---:|---|---|---|---|---|
| `UNI_CMD_SDO_SET` | `1` | `MCU_WA_PARAM_CMD(SET)` (`0xc4`, sub `1`) | **WA** | Present (`mt7996_mcu_wa_cmd`) | Present (`mt7996_mcu_wa_cmd`) | `HIF_VER`, `RED_EN`, `PDMA_RX` |
| `UNI_CMD_SDO_QUERY` | `2` | `MCU_WA_PARAM_CMD(QUERY)` (`0xc4`, sub `0`) | **WA** | Present (`mt7996_mcu_wa_cmd`, sets `MT76_MCU_CMD_READ`) | Present (`mt7996_mcu_wa_cmd`) | `CPU_UTIL`, `BSS_ACQ_PKT_CNT` |
| `UNI_CMD_SDO_AUTO_BA` | `3` | `MCU_WA_EXT_CMD(AUTO_BA)` (`0x51`) | **WA** | **MISSING** | Present (`mt7996_mcu_ba_trigger_enable`, `timeout=1000`) | `mt7996_init_work_reset()` (`init.c:1032`); receives `MCU_EXT_EVENT_BA_TRIGGER (0x4e)` -> `mt7996_mac_ba_trigger()` -> `mt7996_tx_check_aggr()` |
| `UNI_CMD_SDO_SET_QOS_MAP` | `4` | `MCU_WA_EXT_CMD(SET_QOS_MAP)` (`0xb4`) | **WA** | Present (`mt7996_mcu_set_qos_map`, called in `add_interface`, `wait_resp=true`) | Present (`mt7996_mcu_set_qos_map`, called in `.set_qos_map`, supports `cfg80211_qos_map`, `wait_resp=false`) | Per-BSS QoS map setup |
| `UNI_CMD_SDO_HOTSPOT` | `5` | *(enum only)* | **WA** | Absent | Enum only (`mcu.h:1725`), unused in `.c` | None |
| `UNI_CMD_SDO_CP_MODE` | `6` | `MCU_WA_EXT_CMD(CP_SUPPORT)` (`0x75`) | **WA** | Present (`mt7996_mcu_cp_support`, skipped for `is_mt7996`) | Present (`mt7996_mcu_cp_support`, skipped for `is_mt7996`) | `mt7996_start()` (`!is_mt7996` only) |
| `UNI_CMD_SDO_RED_SETTING` | `7` | `MCU_WA_PARAM_CMD(SET)` `RED_CONFIG (0x40)` + `RED_EN (0x0e)` (+ **WM** `UNI_VOW_RED_ENABLE 0x18`) | **WA** (+ **WM** `VOW`) | **INVERTED**: sends ONLY WA `MCU_WA_PARAM_RED (0x0e) = 0`; never sends `RED_CONFIG` or WM `UNI_VOW_RED_ENABLE` | Calls `mt7996_mcu_red_config(dev, true)`: WM `UNI_VOW_RED_ENABLE=2`, WA `RED_EN=1`, WA `RED_CONFIG` (`RED_TOKEN_CONFIG=2`, 640 B on MT7996 / 1152 B on MT7990) | `mt7996_mcu_init_firmware()` (`mcu.c:5674`) |
| `UNI_CMD_SDO_PKT_BUDGET_CTRL_CFG` | `8` | `MCU_WA_EXT_CMD(PKT_BUDGET_CTRL)` (`0x6c`) | **WA** | **MISSING** | Present (`mt7996_mcu_wmm_pbc_work`) | Triggered dynamically when `>= 2` ACs exceed `WMM_PBC_PKT_THRESHOLD (200)` or `WMM_PBC_PG_THRESHOLD (64)` |
| `UNI_CMD_SDO_GET_BSS_ACQ_PKT_NUM` | `9` | `MCU_WA_PARAM_CMD(QUERY)` `BSS_ACQ_PKT_CNT (0x12)` | **WA** | **MISSING** | Present (`mt7996_mcu_get_bss_acq_pkt_cnt`) | Polled every `10 * 100 ms = 1 s` in `mt7996_mac_work()` (`mac.c:3367`); receives `MCU_EXT_EVENT_BSS_ACQ_PKT_CNT (0x52)` |
| `UNI_CMD_SDO_OVERRIDE_CTRL` | `10` | *(enum only)* | **WA** | Absent | Enum only (`mcu.h:1730`), unused in `.c` | None |

> **SDK Branch Delta Note (`mp4.2-6.6` vs. `mp4.3-6.12` vs. `wifi8-6.12-alpha`)**:
> - `UNI_CMD_SDO_*` enum values (`1..10`) and struct payloads are **100% identical** across all three `softmac_mt76` branches.
> - Minor `mp4.2` -> `mp4.3` refinement: `wmm_pbc_work` moved from per-device (`dev->wmm_pbc_work`) to per-PHY (`phy->wmm_pbc_work` with explicit `band_idx`); `mt7996_mcu_wa_red_config()` switched `token_per_src[0..2]` from `MT7996_TOKEN_SIZE` to `MT7996_WED_TOKEN_SIZE` (note `req->token_per_src[3] = dev->mt76.token_size` omits `cpu_to_le16()` in all three SDK branches, harmless on little-endian ARM64).

---

## 2. Non-SDO Host-to-WM/WA Init & TX-Scheduling Diffs

Comparing `mt7996_init_hardware()`, `mt7996_mcu_init_firmware()`, `mt7996_init_work()`, `mt7996_mac_init()`, `mt7996_mac_init_band()`, `mt7996_start()`, `mt7996_start_phy()`, `mt7996_vow_init()`, `mt7996_mcu_add_bss_info()`, `mt7996_mcu_add_sta()`, `mt7996_mcu_add_tx_ba()`, `mt7996_mcu_add_rx_ba()`, `mt7996_mcu_set_tx()`, and `mt7996_mac_work()` between `openwrt/mt76@d51a5f8f` and `softmac_mt76`:

| Subsystem / Command | Target MCU | `openwrt/mt76@d51a5f8f` | `softmac_mt76` (`mp4.2` / `mp4.3`) | Impact on TX / BA / AQL / Stalls |
|---|---|---|---|---|
| **`UNI_CMD_PEER_MLD_BA`** (`MCU_UNI_CMD_PEER_MLD = 0x83`, tag `0x04`) | **WM+WA** (`MCU_WMWA_UNI_CMD`) | **MISSING** — loops per-link calling `mt7996_mcu_sta_ba()` (`STA_REC_BA`) | Present in `mp4.3` & `wifi8` (`mcu.c:2485`, `2651`, `2668`); absent in `mp4.2` | Atomically programs TX/RX BA across all MLD link WCIDs in WM (relevant to `#143` MLO BA sync; WA side unverified) |
| **`STA_REC_TX_CAP`** (`MCU_UNI_CMD_STA_REC_UPDATE = 0x03`, tag `0x2f`) | **WM** (`MCU_WM_UNI_CMD`) | **MISSING** | Present in `mp4.2` & `mp4.3` (`mcu.c:2583`): sets `ampdu_limit_en = true` for `buf_size >= 1024`, simultaneous 160+320 MHz MLO links, `min(ap_nss, sta_nss) > 2` | Limits A-MPDU for 3×3/4×4 dual-wide-BW MLO clients; does not trigger on 2×2 iPhones (`min <= 2`) |
| **`UNI_WSYS_CONFIG_PLE_FLUSH_PEER`** (`MCU_UNI_CMD_WSYS_CONFIG = 0x0b`, tag `13`) | **WM** (`MCU_WM_UNI_CMD`) | **MISSING** | Present in `mp4.3` (`mac.c:3300`, `mcu.c:9207`): every 5 min flushes WCIDs with `used_token > 128` idle for 5 min | **INCOMPATIBLE WITH WM `20260721`** (tag `13` absent from WM `20260721` `WSYS_CONFIG` table — see §3.4) |
| **`MCU_WM_UNI_CMD(SCS = 0x26)`** (`ENABLE = 3`, `SEND_DATA = 0`) | **WM** | **MISSING** (`openwrt/mt76`'s `mt7996_mcu_set_scs` is 802.11aa Stream Classification via `MURU_SET_QOS_CFG`, unrelated) | Present in `mp4.2` & `mp4.3` (`main.c:49`, `mcu.c:8674`, `8773`): Smart Carrier Sense enabled at PHY start + 1 s `min_rssi` polling | RX PD/CCA dynamic threshold only; not TX BA/AQL |
| **`MT_AGG_ACR4(band) |= MT_AGG_ACR_PPDU_TXS2H`** | Direct MAC MMIO | **SET** (`init.c:628`) | **NOT set** (`init.c:626..662`) | Enables PPDU-format TXS2H in `openwrt/mt76` for host rate/airtime stats |
| **`UNI_RRO_SET_BYPASS_MODE`** (`MCU_UNI_CMD_RRO = 0x57`, tag `4`) | **WM** | Sends `1` (BMC bypass) on MT7996 when HW RRO is on (`init.c:679`) | Sends `0` (`MT7996_RRO_ALL_NOT_BYPASS`) on MT7996 (`init.c:710`) | RX reorder path only; both modes verified in WM `20260721` (`0xe0090a5e`) |
| **VoW / ATF (`mt7996_vow_init` & `mt7996_mcu_sta_init_vow`)** | **WM** (`MCU_UNI_CMD_VOW = 0x37`) | Always runs `mt7996_vow_init(phy)` + per-STA `mt7996_mcu_sta_init_vow()` (`mcu.c:5278`) | Runs `mt7996_vow_init()` only when `!AIRTIME_FAIRNESS \|\| WED`; `#if 0` disables `mt7996_mcu_sta_init_vow()` (`mcu.c:3965`) | Already ruled out for `#1204` (`docs/FINDINGS_1204.md` §1.3); VoW/ATF toggleable via debugfs `vow_atf` |
| **`UNI_CMD_RA_OPTION_CTRL`** (`MCU_UNI_CMD_RA = 0x2f`, tag `4`, `UBA_TYPE = 3`) | **WM** | **MISSING** | Present in `mtk_mcu.c:1496`, explicitly returns `-EINVAL` for `is_mt7996()` | MT7992/MT7990 only; not applicable to MT7996 |
| **`MCU_WM_UNI_CMD(TPO = 0x8b)`** (`UNI_CMD_TPO_CTRL = 0`) | **WM** | **MISSING** | Present in `init.c:995`, guarded by `if (!is_mt7990) return;` | MT7990 low-power only; absent from MT7996 WM `20260721` |
| **`STA_REC_CLEAR_TX_AIRTIME`** (`tag = 0x5a`) | **WM+WA** | Present (`mt76_connac_mcu.h:873`) | Absent in `softmac_mt76` | **Absent from WM `20260721`** `STA_REC_UPDATE` table (`0xe013fcb0`) |
| **`UNI_CMD_MURU_*` & `UNI_CMD_PP_*`** | **WM** | Partial | Full vendor suite | Owned separately by `@sdk-muru-diff` (`docs/SDK_MURU_PP_DIFF.md`) |

> **Init-Sequence Parity Confirmed Identical**: `mt7996_mcu_set_tx()` (`MCU_WM_UNI_CMD(EDCA_UPDATE)`), `mt7996_mcu_init_rx_airtime()` (`UNI_VOW_RX_AT_AIRTIME_{CLR_,}EN`), `mt7996_mcu_set_dup_wtbl()` (`UNI_CHIP_CONFIG_DUP_WTBL`, 80 entries), `mt7996_mcu_set_mwds(dev, 1)`, `MCU_WA_PARAM_HW_PATH_HIF_VER = 0x21`, `mt7996_mcu_add_bss_info()` core TLV sequence, and `mt7996_mcu_sta_ba()` (`STA_REC_BA`) payload layout are identical between `openwrt/mt76@d51a5f8f` and `softmac-mp43`.

---

## 3. Byte-Cited WM `20260721003035` Binary Verification (`zword`)

All addresses, raw bytes, RV32IMC/XAndes instructions, and live RAM words below were verified directly against `dumps/mt7996_wm_20260721.elf` (`zword` `binary_id=7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b`).

### 3.1 Master `UNI_CMD` Dispatch Table (`0x0221dd14`) — Proof `0x88` (SDO) & `0x8b` (TPO) Are Absent

Dispatcher at `0xe00aa48c..0xe00aa4e2` (`.wm.reg2_cram0_text`):
```text
0xe00aa496: b7572202   lui   a5, 0x2225
0xe00aa49a: 37e72102   lui   a4, 0x221e
0xe00aa49e: 03a687ea   lw    a2, -0x158(a5)    ; a2 = *(u32 *)0x02224ea8 == 66 (0x42) [LIVE VERIFIED]
0xe00aa4a2: 130747d1   addi  a4, a4, -0x2ec    ; a4 = 0x0221dd14 (Master UniCmd Table, stride 8)
0xe00aa4a6: 8147       li    a5, 0x0
0xe00aa4a8: 63e0c702   bltu  a5, a2, 0xe00aa4c8
...
0xe00aa4b6: b70500c0   lui   a1, 0xc0000
0xe00aa4ba: 9385b50b   addi  a1, a1, 0xbb      ; 0xc00000bb = STATUS_NOT_SUPPORTED if not found
0xe00aa4c8: db06f70e   <XAndes32 0x0ef706db>   ; a3 = a4 + (a5 << 3)
0xe00aa4cc: 03d52402   lhu   a0, 0x22(s1)      ; incoming unified cmd_id
0xe00aa4d0: 83d50600   lhu   a1, 0x0(a3)       ; table[i].cmd_id
0xe00aa4d4: 6314b500   bne   a0, a1, 0xe00aa4dc
0xe00aa4d8: c042       lw    s0, 0x4(a3)       ; table[i].handler
```

Key verified entries in `0x0221dd14` (`66` entries total, ending at `[64] 0x82 -> 0xe00f4df6` and `[65] 0x83 -> 0xe00f4eac`; bytes at `0x0221df24` are `3c 00 04 00 80 34 1a e0`, a different structure):
- `0x03` (`STA_REC_UPDATE`) -> `0xe00959d0` (subtag table `0xe013fcb0`, 41 entries)
- `0x0b` (`WSYS_CONFIG`) -> `0xe00ab41e` (subtag table `0xe0143684`, 9 entries + inline tags `2, 6, 7`)
- `0x0e` (`CHIP_CONFIG`) -> `0xe00aa0ee` (tags `3` -> `0xe00a9ba2`, `4` -> `0xe00a9c30`)
- `0x26` (`SCS`) -> `0xe010bce6` (tags `0, 1, 2, 3`)
- `0x2f` (`RA`) -> `0x0092a696` (subtag table `0xe014b07c`, 13 entries)
- `0x37` (`VOW`) -> `0xe009e370` (subtag table `0xe0141e7c`, 26 entries)
- `0x57` (`RRO`) -> `0xe00908da` (jump table `0xe013e700`, tags `1..7`)
- `0x83` (`PEER_MLD`) -> `0xe00f4eac` (subtag table `0xe014c550`, 5 entries `0x00..0x04`)
- **`0x88` (`MCU_UNI_CMD_SDO`)**: **NOT REGISTERED**
- **`0x8b` (`MCU_UNI_CMD_TPO`)**: **NOT REGISTERED**

---

### 3.2 `UNI_VOW_RED_ENABLE` (`MCU_UNI_CMD_VOW = 0x37`, `tag = 0x18` @ `0xe00dd2be`) + Live RAM Split-Brain Proof

VOW subtag table `0xe0141e7c[24]` maps `tag = 0x18` -> `0xe00dd2be`:
```text
; UNI_VOW_RED_ENABLE handler (0xe00dd2be)
0xe00dd2be: 85c5       beqz  a1, 0xe00dd2e6        ; if (!tlv_len) return 0xc00000bb
0xe00dd2c0: c090       <XAndes16 0x90c0>           ; push25
0xe00dd2c2: 83474500   lbu   a5, 0x4(a0)           ; a5 = req->enable (TLV offset +0x04; total TLV len = 8 B)
0xe00dd2c6: 37c51ce0   lui   a0, 0xe01cc
0xe00dd2ca: 37542202   lui   s0, 0x2225
0xe00dd2ce: 130505a4   addi  a0, a0, -0x5c0        ; a0 = 0xe01cba40 (g_rAcmRedCtrl)
0xe00dd2d2: 2328f4fe   sw    a5, -0x10(s0)         ; *(u32 *)0x02224ff0 (u4RedEnable) = enable
0xe00dd2d6: ef10001e   jal   0xe00de4b6            ; reset RED counters in g_rAcmRedCtrl
0xe00dd2da: 034504ff   lbu   a0, -0x10(s0)         ; reload u4RedEnable
0xe00dd2de: eff0fff3   jal   0xe00dd21c            ; acmHwRedEnable()
0xe00dd2e2: 0145       li    a0, 0x0               ; return STATUS_SUCCESS
0xe00dd2e4: a090       <XAndes16 0x90a0>           ; pop25 + ret

; acmHwRedEnable (0xe00dd21c)
0xe00dd21c: b7f71ce0   lui   a5, 0xe01cf
0xe00dd220: 83c7072a   lbu   a5, 0x2a0(a5)         ; *(u8 *)0xe01cf2a0 == 0x01 [LIVE VERIFIED]
0xe00dd224: c1cf       beqz  a5, 0xe00dd2bc
...
0xe00dd24a: b7572202   lui   a5, 0x2225
0xe00dd24e: 83a707ff   lw    a5, -0x10(a5)         ; u4RedEnable @ 0x02224ff0
0xe00dd25e: b9c3       beqz  a5, 0xe00dd2a4        ; 0 -> stop acmHwRedTimer & clear *(u8 *)0xe01d133d = 0
0xe00dd260..0xe00dd29e:                            ; != 0 -> set *(u8 *)0xe01d133d = 1 & start acmHwRedTimer
```

- **Live RAM Verification (`zword read-native-bytes`)**:
  - `0x02224ff0`: `01 00 00 00` (`u4RedEnable == 1`, WM boot default)
  - `0xe01cf2a0`: `01` (`acmHwRed` initialized flag = active)
  - `0xe01d133d` (`0xe01d1a40 - 0x703`): `01` (`acmHwRedTimerHandler` **currently running** on XR1710G!)
- **Exhaustive Reader Audit**: All 6 readers of `0x02224ff0` (`0xe00dd24e`, `0xe00dd2f4`, `0xe00dd4d2`, `0xe00dd512`, `0xe00dd56a`, `0xe00e1160`) branch strictly on `beqz` (`0` vs. non-zero). Thus WM treats `enable = 1` and `enable = 2` (`RED_BY_WA_ENABLE`) identically, while `enable = 0` cleanly stops `acmHwRedTimerHandler` (`0xe00dd2a4..0xe00dd2b6`).
- **TLV Compatibility**: **EXACT MATCH** (`tag = 0x18`, `len = 8`, `enable` at `+0x04`, `rsv[3]` at `+0x05..+0x07`).

---

### 3.3 `UNI_CMD_PEER_MLD_BA` (`MCU_UNI_CMD_PEER_MLD = 0x83`, `tag = 0x04` @ `0xe00f1e10`)

Dispatcher `0xe00f4eac` (`MldUniCmdPeerMld`):
- `0xe00f4f10`: `addi s5, s3, 0x30` -> `struct peer_mld_req_hdr` (12 bytes: `+0x00 ver`, `+0x01..+0x06 peer_mld_addr[6]`, `+0x07 rsv`, `+0x08..+0x09 fw_mld_idx`, `+0x0a..+0x0b flag`).
- `0xe00f4f16`: `addi s1, s3, 0x3c` -> first TLV starts at `+0x3c` (`+0x0c` past `hdr`).
- `0xe00f4f1e`: `li s7, 0x4` -> max valid tag is **`4`** (`0x00..0x04`), indexed into table `0xe014c550`:
  - `0x00 -> 0xe00f174e` (`UNI_CMD_PEER_MLD_TTLM_REQ`)
  - `0x01 -> 0xe00f1962` (`UNI_CMD_PEER_MLD_INFO`)
  - `0x02 -> 0xe00f1c0a` (`UNI_CMD_PEER_MLD_CAP`)
  - `0x03 -> 0xe00f1cfe` (`UNI_CMD_PEER_MLD_DEL_LINKS`)
  - **`0x04 -> 0xe00f1e10` (`UNI_CMD_PEER_MLD_BA`)**
- `0xe00f4fe0..0xe00f4fe8`: calls `handler(a0 = hdr->fw_mld_idx, a1 = tlv, a2 = hdr)`.

Handler `0xe00f1e10` (`UNI_CMD_PEER_MLD_BA`):
```text
0xe00f1e14: ae89       add   s3, zero, a1          ; s3 = struct peer_mld_ba *tlv
0xe00f1e16: 3289       add   s2, zero, a2          ; s2 = struct peer_mld_req_hdr *hdr
0xe00f1e1a: 130a1600   addi  s4, a2, 0x1           ; s4 = hdr->peer_mld_addr (+0x01)
0xe00f1e1e: 930a0022   li    s5, 0x220             ; scan 544 MLD records (0xe0092fe6)
0xe00f1e3a..0xe00f1e46: memcmp(mld_rec, hdr+0x1, 6) via 0x00917394
...
0xe00f1e62: 13094401   addi  s2, s0, 0x14          ; s2 = &mld_rec->link_wcid[0]
0xe00f1e68: 6904       addi  s0, s0, 0x1a          ; 3 links (6 bytes: +0x14, +0x16, +0x18)
0xe00f1e6a: 035a0900   lhu   s4, 0x0(s2)           ; s4 = link_wcid
0xe00f1e70: efd009f8   jal   0xe008f5f0            ; sta_rec = get_sta_rec(link_wcid)
0xe00f1e76: 83450500   lbu   a1, 0x0(a0)           ; a1 = bss_idx
0xe00f1e7a: 8146       li    a3, 0x0               ; a3 = is_query = 0
0xe00f1e7c: 4e86       add   a2, zero, s3          ; a2 = tlv (struct peer_mld_ba *)
0xe00f1e7e: 5285       add   a0, zero, s4          ; a0 = link_wcid
0xe00f1e80: ef20bac7   jal   0xe0094afa            ; DIRECTLY CALLS STA_REC_BA!
```

And `STA_REC_BA` (`0xe0094afa`) reads the exact offsets of `struct peer_mld_ba` (`16` bytes, identical to `struct sta_rec_ba_uni`):
- `+0x02` (`lhu 0x2(s1)` @ `0xe0094c42`): `len` (checked `> 12` before reading `+0x0c`)
- `+0x04` (`lbu 0x4(s1)` @ `0xe0094b70`, `0xe0094bf4`): `tid`
- `+0x05` (`lbu 0x5(s1)` @ `0xe0094b60`): `ba_type` (`1 = ORIGINATOR`, `2 = RECIPIENT`)
- `+0x07` (`lbu 0x7(s1)` @ `0xe0094b88`, `0xe0094bfa`): `ba_en` (`enable << tid`)
- `+0x0a` (`lhu 0xa(s1)` @ `0xe0094b78`, `0xe0094c12`): `winsize`
- `+0x0c` (`lbu 0xc(s1)` @ `0xe0094c4c`): `ba_add_rro` (RX RRO BA session add when `len > 12`)

- **WM Compatibility**: **EXACT MATCH**.
- **WA Compatibility**: **`unverified-in-WA-binary`** (caller uses `MCU_WMWA_UNI_CMD(PEER_MLD)`).

---

### 3.4 `STA_REC_TX_CAP` (`MCU_UNI_CMD_STA_REC_UPDATE = 0x03`, `tag = 0x2f` @ `0xe0092d0a`)

`STA_REC_UPDATE` subtag table `0xe013fcb0` (41 entries, stride 8) entry `[36]` maps `tag = 0x2f` -> `0xe0092d0a`:
```text
0xe0092d0a: 99ea       bnez  a3, 0xe0092d20        ; query -> return 0
0xe0092d0c: b287       add   a5, zero, a2          ; a5 = struct sta_rec_tx_cap *
0xe0092d0e: 19ca       beqz  a2, 0xe0092d24        ; NULL -> 0x10003
0xe0092d10: 4090       <XAndes16 0x9040>
0xe0092d12: 83c54700   lbu   a1, 0x4(a5)           ; a1 = tlv->ampdu_limit_en (+0x04; total TLV len = 8 B)
0xe0092d16: 0146       li    a2, 0x0
0xe0092d18: eff0054b   jal   0xe00f21c8            ; set_tx_cap(wcid=a0, ampdu_limit_en=a1, 0)
0xe0092d1c: 0145       li    a0, 0x0
0xe0092d1e: 2090       <XAndes16 0x9020>

; 0xe00f21c8 -> 0xe00f063c (lookup WCID in MLD table 0xe01dd5f0, stride 0x144)
0xe00f21ce: efe0efc6   jal   0xe00f063c
0xe00f21d2: 19c1       beqz  a0, 0xe00f21d8
0xe00f21d4: 23098500   sb    s0, 0x12(a0)          ; mld_entry->ampdu_limit_en = ampdu_limit_en
```
- **WM Compatibility**: **EXACT MATCH** (`MCU_WM_UNI_CMD(STA_REC_UPDATE)`, WM-only — zero WA exposure!).

---

### 3.5 `UNI_WSYS_CONFIG_PLE_FLUSH_PEER` (`MCU_UNI_CMD_WSYS_CONFIG = 0x0b`, `tag = 13`) — **MISMATCH / ABSENT**

In `MCU_UNI_CMD_WSYS_CONFIG` (`0xe00ab41e`):
- Inline checks (`0xe00ab472..0xe00ab494`): `tag = 2`, `tag = 6` (`UNI_CMD_CERT_CFG`, `lb 0x4(s0)` -> `0xe0244ebc`), `tag = 7` (`UNI_WSYS_CONFIG_FW_TIME_SYNC`, `lw 0x4(s0)`, `lw 0x8(s0)`).
- Table lookup (`0xe00ab4be..0xe00ab4da`): table at `0xe0143684`, length `0x48` (**9 entries**, stride 8):
  - `0x00 -> 0xe00aa722`, `0x01 -> 0xe00aa810`, `0x03 -> 0xe00aa0c4`, `0x04 -> 0xe00aa15c`, `0x08 -> 0xe00aa168`, `0x0a -> 0xe00aa1a4`, `0x09 -> 0xe00aa2a2`, `0x0c -> 0xe00aa296`, `0x0f -> 0xe00aa26c`.
- **Tag `13` (`0x0d`, `UNI_WSYS_CONFIG_PLE_FLUSH_PEER`) IS ABSENT.**
- Note: Tag `0x0a` (`0xe00aa1a4`, logging `[wsysCfgChipUniCmdFlushPsPleSetFlushNum]`) reads only a single `lhu a5, 0x4(a0)` into `*(u16 *)0x02224e98` (PS PLE flush count threshold), NOT the 148-byte `sta_bitmap` peer-flush TLV from `softmac-mp43`.

---

### 3.6 Other WM-Verified Commands (`SCS`, `RA`, `RRO`)

- **`MCU_UNI_CMD_SCS` (`0x26` @ `0xe010bce6`)**:
  - `band_idx = *(u8 *)(msg + 0x30)` (checked `<= 2`), TLVs at `+0x34`.
  - Tag `0` (`UNI_CMD_SCS_SEND_DATA`, `0xe010ab88`): requires `len >= 12` (`bltu 0xb, a4`), reads `lb a5, 0xa(a1)` (`min_rssi` at TLV `+0x0a`, **exact match** to `softmac-mp43` 12-byte TLV).
  - Tag `3` (`UNI_CMD_SCS_ENABLE`, `0xe010bc1a`): reads `lbu a5, 0x4(a1)` (`scs_enable` at TLV `+0x04`, valid `0..4`, **exact match** to `softmac-mp43` 8-byte TLV).
- **`MCU_UNI_CMD_RA` (`0x2f` @ `0x0092a696`)**:
  - Subtag table `0xe014b07c` (13 entries, `0x68` B) maps `tag = 4` (`UNI_CMD_RA_OPTION_CTRL`) -> `0xe01321c8`, reading `option_type` (`+0x04`) and `val` (`+0x05`). However, `softmac_mt76` explicitly forbids `UBA_TYPE = 3` on `is_mt7996()`.
- **`MCU_UNI_CMD_RRO` (`0x57` @ `0xe00908da`)**:
  - Jump table `0xe013e700` supports tags `1..7`. Tag `4` (`UNI_RRO_SET_BYPASS_MODE`, `0xe0090a5e`) accepts `0..3` (`0` = all not bypass -> `0xe011b338(0,0)`, `1` = BMC bypass -> `0xe011b338(1,0)`, `2` = BMC bypass + UC WTBL -> `0xe011b338(1,1)`, `3` = all bypass).

---

## 4. Complete `20260721` TLV Compatibility & Verification Matrix

| Command / TLV | Cmd ID / Tag | Target MCU | TLV Byte Len (excl. 4B hdr) | Key Field Offsets (from TLV `tag`) | WM `20260721` Status | WA `20260721` Status | Safe to Backport to `openwrt/mt76@d51a5f8f`? |
|---|---|---|---|---|---|---|---|
| `UNI_CMD_SDO_SET` / `QUERY` | `0x88` / `1, 2` | **WA** (MT7990) | `16` | `+0x04 args[3]` | **ABSENT** (`0x88` not in `0x0221dd14`) | `unverified-in-WA-binary` (not used on MT7996) | Already in `openwrt/mt76` for MT7990 |
| `UNI_CMD_SDO_AUTO_BA` | `0x88` / `3` | **WA** (MT7990) | `12` | `+0x04 en`, `+0x05 tgt`, `+0x08 timeout` | **ABSENT** | `unverified-in-WA-binary` | **NO** (MT7990-only) |
| `MCU_WA_EXT_CMD(AUTO_BA)` | `0xed` / `0x51` | **WA** (MT7996) | `8` (raw ext) | `+0x00 en`, `+0x01 tgt`, `+0x04 timeout` | N/A (WA-only) | `unverified-in-WA-binary` (verified-in-SDK) | **DO NOT SHIP BLIND** (needs WA binary/probe) |
| `UNI_CMD_SDO_SET_QOS_MAP` / `EXT(SET_QOS_MAP)` | `0x88`/`4`, `0xb4` | **WA** | `72` / `68` | `+0x04 bss`, `+0x05 en`, `+0x08 up[64]` | **ABSENT** (WA-only) | `unverified-in-WA-binary` (already active in `openwrt/mt76`) | Already present in `openwrt/mt76` |
| `UNI_CMD_SDO_CP_MODE` / `EXT(CP_SUPPORT)` | `0x88`/`6`, `0x75` | **WA** | `8` / `4` | `+0x04 cp_mode` | **ABSENT** (WA-only) | Skipped on `is_mt7996` in both trees | Already present (skipped on MT7996) |
| `UNI_CMD_SDO_RED_SETTING` / `WA_PARAM(RED_CONFIG)` | `0x88`/`7`, `0x40` | **WA** | `1148` / `640` | `mode=2, tcp_ofs=200, prio_ofs=255, tokens[4]` | **ABSENT** (WA-only) | **`unverified-in-WA-binary`** (fixed 604 B padding!) | **DO NOT SHIP BLIND** (high struct-len risk in WA) |
| **`UNI_VOW_RED_ENABLE`** | **`0x37` / `0x18`** | **WM** | **`8`** | **`+0x04 enable` (`0`=off, `2`=WA)** | **VERIFIED EXACT** (`0xe00dd2be`, live `0x02224ff0=1`) | N/A (WM-only) | **YES (Research Patch `0001`, `enable=0` parity)** |
| `UNI_CMD_SDO_PKT_BUDGET_CTRL_CFG` / `EXT(PKT_BUDGET_CTRL)` | `0x88`/`8`, `0x6c` | **WA** | `32` / `28` | `bss, qnum, wcid, band, bound[5]{lo,hi}` | **ABSENT** (WA-only) | `unverified-in-WA-binary` (verified-in-SDK) | **DO NOT SHIP BLIND** (multi-AC WMM only) |
| `UNI_CMD_SDO_GET_BSS_ACQ_PKT_NUM` / `WA_PARAM(0x12)` | `0x88`/`9`, `0x12` | **WA** | `16` / `12` | `bitmap[3]` / `arg1=ALL\|READ_CLR` | **ABSENT** (WA-only) | `unverified-in-WA-binary` (verified-in-SDK) | **DO NOT SHIP BLIND** (pairs with PBC) |
| **`UNI_CMD_PEER_MLD_BA`** | **`0x83` / `0x04`** | **WM+WA** | **`16`** (+12B hdr) | `+0x04 tid, +0x05 type, +0x06 amsdu, +0x07 en, +0x08 ssn, +0x0a win, +0x0c rro` | **VERIFIED EXACT** (`0xe00f1e10` -> `0xe0094afa`) | **`unverified-in-WA-binary`** | **HOLD PENDING WA VERIFICATION** (`MCU_WMWA_UNI_CMD`) |
| **`STA_REC_TX_CAP`** | **`0x03` / `0x2f`** | **WM** | **`8`** | **`+0x04 ampdu_limit_en`** | **VERIFIED EXACT** (`0xe0092d0a` -> `0xe00f21c8`) | N/A (WM-only) | **YES (Research Patch `0002`, 3×3/4×4 MLO only)** |
| `UNI_WSYS_CONFIG_PLE_FLUSH_PEER` | `0x0b` / `0x0d` | **WM** | `148` | `threshold, sta_cnt, band, sta_bitmap[137]` | **INCOMPATIBLE / ABSENT** (not in `0xe0143684`) | N/A | **REJECTED** (silent no-op on WM `20260721`) |
| `UNI_CMD_SCS_ENABLE` / `SEND_DATA` | `0x26` / `3, 0` | **WM** | `8` / `12` | `+0x04 scs_en` / `+0x0a min_rssi` | **VERIFIED EXACT** (`0xe010bc1a`, `0xe010ab88`) | N/A (WM-only) | Optional (RX CCA tuning; irrelevant to `#1204`/`#148`/`#143`) |
| `UNI_CMD_TPO_CTRL` | `0x8b` / `0` | **WM** (MT7990) | `8` | `type, val` | **ABSENT** (`0x8b` not in `0x0221dd14`) | N/A | **REJECTED** (MT7990-only) |

---

## 5. Concrete Feasibility Assessment (`#1204`, `#148`, `#143`)

1. **`openwrt/mt76#1204` (MT7996 DL OFDMA Radio-Wide Rate Collapse)**:
   - **Feasibility via SDO / WA / Init backports: ZERO.**
   - Every `UNI_CMD_SDO_*` command is WA-targeted and MT7990-only (`0x88` does not exist in MT7996 WM `20260721`). None of the missing MT7996 WA commands (`AUTO_BA`, `PKT_BUDGET_CTRL`, `RED_CONFIG`) or WM init commands (`SCS`, `STA_REC_TX_CAP`, `PEER_MLD_BA`) prevent or clear the wide-BW (`02ff`) DL OFDMA MAC/PHY hardware wedge documented in `docs/FINDINGS_1204.md` and `docs/FINDINGS_1204_DEEP.md`.
   - **Action**: Keep `patches/0001-mt7996-wm-muru-hotpatch.patch` (Candidate 2A @ `0xe0134860`) + `patches/0002-mt7996-dl-ofdma-knob.patch` as the production fix for `#1204`.
2. **`naoki66#148` (6 GHz EHT320 Single-Link Downlink Stall > 65 s, NPU Off Still Reproduces)**:
   - **Root cause is NOT missing SDO/WA init commands.** Single-variable bisection in `#148` already locked the weak-signal `TXFREE` token stall to the downstream `naoki66` `650 µs` override clobbering `MT_AGG_HEPDR[31:16]` (`0x060` high halfword, firmware default `5464 µs` / `0x1558` -> `650 µs` / `0x028a`). Neither `openwrt/mt76` nor `softmac_mt76` writes `MT_AGG_HEPDR`, `MT_AGG_WPDR`, or `MT_AGG_PLRPDR`. Keeping `HEPDR_HI` at firmware default (`5464 µs`) completely prevented the stall across `+2.57M` frames (`tokens=0`).
3. **`naoki66#143` (MLO Single-Station Downlink Stall: TID 0 Backlog + BE AQL 12,000 µs)**:
   - **WM/WA RED Split-Brain (`UNI_VOW_RED_ENABLE`)**: Currently on `openwrt/mt76@d51a5f8f`, WM `acmHwRedTimerHandler` is actively running (`u4RedEnable @ 0x02224ff0 == 1`, `[0xe01d133d] == 1`) while WA RED is explicitly disabled (`MCU_WA_PARAM_RED = 0`). Staged research patch `patches/sdk-research/sdo/0001-mt7996-wm-red-disable-parity.patch` cleanly aligns WM RED off (`UNI_VOW_RED_ENABLE = 0`) using a 100% WM-binary-verified 8-byte TLV for future A/B soak testing.
   - **Atomic MLO BA (`UNI_CMD_PEER_MLD_BA`)**: WM `20260721` implements `tag = 0x04` (`0xe00f1e10 -> 0xe0094afa`) with byte-exact parity to `softmac-mp43`, atomically updating BA across all 3 MLD link WCIDs instead of sequential per-link `STA_REC_BA` updates. However, because it uses `MCU_WMWA_UNI_CMD(PEER_MLD)`, **extracting/verifying `mt7996_wa.bin` (or an explicit coordinator-approved live probe)** is mandatory before staging a `PEER_MLD_BA` patch.
   - **High-NSS MLO A-MPDU Cap (`STA_REC_TX_CAP`)**: 100% WM-binary-verified (`0xe0092d0a -> 0xe00f21c8`, WM-only), staged as `patches/sdk-research/sdo/0002-mt7996-sta-tx-cap-ampdu-limit.patch`. Note it only activates for 3×3/4×4 dual-wide-BW MLO clients (`min(ap_nss, sta_nss) > 2`), not 2×2 iPhones.
   - **Stale-Token PLE Flush (`UNI_WSYS_CONFIG_PLE_FLUSH_PEER`, tag `13`)**: **Not viable on WM `20260721`** (tag `13` absent from `0xe0143684`).

---

## 6. Staged Research Patches (`patches/sdk-research/sdo/`)

Only **100% WM-binary-verified, zero-WA-risk** research patches are staged (tested `git apply --check` clean with zero fuzz against `openwrt/mt76@d51a5f8f`; **not** added to Phase 6 production build):

1. `patches/sdk-research/sdo/0001-mt7996-wm-red-disable-parity.patch` — Adds `UNI_VOW_RED_ENABLE = 0x18` (`enable = 0`) in `mt7996_mcu_init_firmware()` to eliminate the verified WM/WA RED split-brain (`0x02224ff0 = 1` vs. WA `RED = 0`).
2. `patches/sdk-research/sdo/0002-mt7996-sta-tx-cap-ampdu-limit.patch` — Adds WM-only `STA_REC_TX_CAP = 0x2f` (`ampdu_limit_en = true` for `buf_size >= 1024`, 160+320 MHz, `>2` NSS MLO peers) in `mt7996_mcu_add_tx_ba()`.
