# Defect B Analysis (`openwrt/mt76#1204`): MT7996 DL OFDMA Radio-Wide AP TX Rate Collapse

- **Target Firmware**: MediaTek MT7996 WM (`mt7996_wm.bin`, `fw_ver: ____000000`, `build_date: 20260721003035`, Andes `RV32IMC` + `XAndesPerf`, little-endian)
- **Analyzed Artifact**: `dumps/mt7996_wm_20260721.elf` (`zword` `binary_id`: `7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b`)
- **Host Driver Baseline**: `openwrt/mt76` commit `d51a5f8f` (`kmod-mt7996e-6.18.66.2026.12.09~d51a5f8f-r28`)
- **Analysis Status**: **Phase 1 & Phase 2 COMPLETE** — `STA_REC_MURU` parsing, per-band/per-BSS DL OFDMA latches, all 5 `fgDlOfdmaEn` readers, all 9 `muruGetBssCfg` callers, Type 9 `CMDRPT-TX` parsing (`02ff` vs `0201`), HERA RA feedback state machine, `rlmPhySetChannel` same-BW early-return mechanism, and concrete minimal firmware patch options verified at exact instruction-byte level via `zword`.

---

## Executive Summary (Verified Facts vs. Unverified HW Boundary)

### Verified Static Binary & Live RAM Facts
1. **Unconditional One-Way DL OFDMA Latch (`muruStaRecUpdate` `0xe013507e` -> `0xe013482a` & `0xe01347ee`)**:
   - Upstream `mt76` (`mt7996_mcu_sta_muru_tlv`) unconditionally sets `STA_REC_MURU.cfg.ofdma_dl_en = 1` (`+0x04`).
   - WM `0xe013482a` (sole caller: `0xe0135184`) sets **two one-way per-band latches** in `prMuruCtrl` (`[0x02217324] = 0xe027468c`): `fgDlOfdmaEn[band]` (`+0x4273`) and `fgDlOfdmaCap[band]` (`+0x49d7`). Passing `ofdma_dl_en = 0` **never clears** either latch. Live RAM confirms `fgDlOfdmaEn[0..2] = [1, 1, 0]` (`0xe02788ff`) and `fgDlOfdmaCap[0..2] = [1, 1, 0]` (`0xe0279063`).
   - `0xe01347ee` (sole caller: `0xe013518e`) performs a **one-time per-BSS copy** of `muru->cfg` into `g_arMuruBssCfg[bss_idx]` (`0xe027906c + bss_idx * 8`) guarded by `g_arMuruBssInit[bss_idx]` (`0xe0247d9c`); once initialized, subsequent `STA_REC_MURU` updates never overwrite it.
2. **Type 9 `fw_debug_bin` = Raw Hardware `CMDRPT-TX` (`0x0091c814 -> 0xe00aad48(9)` / `_whTxCmdGetTxDataReport` `0x0091e54e`)**:
   - Payload byte `+8` (`DW2[7:0]`) is `ucStationCnt` (`0x01` -> 64 B, `0x02` -> 96 B).
   - Payload bytes `+9..+10` (`DW2[23:8]`, where `graysky2` observed `01ff` / `0201` / `02ff`) are extracted into `rpt+0x8` (`pkt+0x30`), while byte `+11` (`DW2[31:24]`) is `u4TxCmdStatus` (`rpt+0xc` / `pkt+0x34`).
   - Exhaustive inspection of all 12 registered `CMDRPT-TX` callbacks (`tag=0x6` MURU `0x0092f1c6`, `tag=0xb` HERA `0xe00ec508 -> 0x0092b8a2`, `tag=0x5` VoW `0xe009e9de`, etc.) proves **none** of them read `rpt+0x8` (`DW2[23:8]`). Thus `02ff` is a hardware-emitted `CMDRPT-TX` status/tag field rather than a WM software branch trigger.
3. **Zero Band-Wide Software Lockup in HERA or MURU `CMDRPT-TX` Handlers**:
   - Exhaustive global-store audit of `heraCmdrptTx` (`0xe00ec508`), `heraCmdrptTxCore` (`0x0092b8a2`), `hera.c` (`0x00926600..0x00928400`), `muruCmdrptTxCore` (`0x0092f1c6`), `muruHeRuDataAlloc` (`0x0093662c`), `muruEhtRuDataAlloc` (`0x00936c36`), and `muruComposeSxnTxData` (`0x00918450..0x00919a50`) finds **zero** band-wide persistent software variable or hardware CR write that corrupts subsequent SU TX when `ucStationCnt >= 2`.
   - HERA RA (`0x0092bb6a..0x0092bc80 -> 0x00927b80 / 0x009273a2`) operates strictly per-STA (`g_arRaEntry[wcid]`) and steps down MCS 10 -> 8 -> 5 -> 4 -> 2 -> 1 legitimately in response to persistent ~27–28% TX/RTS/BA failure coming from the radio datapath.
4. **Why Same-BW `wifi` Reload Persists While BW Change (`EHT320 -> EHT160`) Recovers Immediately**:
   - In `rlmPhySetChannel` (`0xe00a4bf8`), at `0xe00a4cc4 -> 0xe00cf556 -> 0xe00cf3bc`, WM compares every active PHY channel parameter (`0xe00cf2da`) against the incoming `UNI_CHANNEL_SWITCH`.
   - When channel, BW, extension, and streams are unchanged (same-BW `wifi` reload), `0xe00cf3bc` returns `0` -> `0xe00cf556` returns `1` -> **`0xe00a4cd0: nds.beqc a0, 2, 0xe00a4ce6` does NOT branch**, returning immediately without running `whTxRxControl` (`0xe011bc8c`), MAC/PHY/RF reconfiguration (`0xe00a34ac`, `0xe00d7138`, `0xe00d5ff0`, `0xe00db498`, `0xe00b566a`, `0xe00a4080`), or `rlmPhyUniCmdChannelSwitch`'s `new_bw < old_bw` SEC CCA reset (`0xe00a52f8`, CR `0x002d0040 | (band<<16)`).
   - When BW changes (`EHT320 -> EHT160`), `0xe00cf556` returns `2`, executing `0xe00a4ce6..0xe00a4fd0` and resetting the wedged MAC/PHY hardware state.
5. **Recommended Minimal Firmware Fix — Candidate 2A (`0xe0134860`, 2-Byte Single-Instruction Patch)**:
   - Replace `0xe0134860`: `99 ce` (`c.beqz a3, 0xe013487e`) -> **`39 a8`** (`c.j 0xe013487e`, aligned 32-bit word `0x77b7ce99 -> 0x77b7a839` in `.wm.reg2_cram0_text`).
   - Statically proven to hold `fgDlOfdmaEn[0..2] = 0` and `fgDlOfdmaCap[0..2] = 0` permanently, blocking **100%** of multi-user DL OFDMA pairing (`0xe011620e`) and RU allocation (`0x00936188 -> 0x00933890 -> 0x00936456`) **even when `fgDlMimoEn[band] == 1`**, while leaving DL MU-MIMO (`#1220` fixed separately by Candidate 1A), UL OFDMA/MU-MIMO, and all SU paths completely intact.

### Honest Boundary (Unverified Hardware Internals)
- Because WM performs zero persistent band-wide CR/RAM corruption on 2-user DL OFDMA while a single newly associated STA after same-BW `wifi` reload (with zero new MU PPDUs) still experiences `26.1%` TX retries on pure SU frames until `rlmPhySetChannel` (`0xe00a4ce6..0xe00a4fd0`) reinitializes MAC/PHY hardware, the persistent ~27–28% RTS/BA failure state triggered by a `02ff` DL OFDMA TXCMD resides inside **MT7996 MAC/PHY/TXCMD hardware state (or ROM-internal TXCMD engine)** not observable from static WM ELF analysis alone.
- Therefore, **preserving DL OFDMA via a WM-only patch is NOT feasible without a future live `regidx` register diff before/after `02ff`** to identify whether a specific TXCMD descriptor bit avoids the hardware wedge. Candidate 2A (`0xe0134860`) is the exact, minimal, verified firmware-level fix.

---

## 1. Host-Side MCU TLV Structures & Field Telemetry (`openwrt/mt76@d51a5f8f`)

### 1.1 `STA_REC_MURU` TLV Layout (`tag = 0x0012`, `len = 36` / `0x24` bytes)

Defined in `mt76_connac_mcu.h` (`struct sta_rec_muru`) and populated by `mt7996_mcu_sta_muru_tlv()` in `mt7996/mcu.c`:

| Byte Offset | Size | Field | Value Set by `mt7996_mcu_sta_muru_tlv()` (`d51a5f8f`) | WM Destination (`muruStaRecUpdate` @ `0xe013507e`) |
|---:|---:|---|---|---|
| `+0x00` | 2 | `__le16 tag` | `0x0012` (`STA_REC_MURU`) | TLV header |
| `+0x02` | 2 | `__le16 len` | `0x0024` (36 bytes) | TLV header |
| `+0x04` | 1 | `cfg.ofdma_dl_en` | **Hardcoded `1` (`true`)** (even before `has_he` check) | `a3` -> `0xe013482a` (`fgDlOfdmaEn`, `fgDlOfdmaCap`) + `g_arMuruBssCfg[bss]+0x0` |
| `+0x05` | 1 | `cfg.ofdma_ul_en` | `0` | `a4` -> `0xe013482a` (`fgUlOfdmaEn`, `fgUlOfdmaCap`) + `g_arMuruBssCfg[bss]+0x1` |
| `+0x06` | 1 | `cfg.mimo_dl_en` | `eht_mu_bfmer \|\| he_mu_bfmer \|\| vht_mu_bfmer \|\| vht_mu_bfmee` | `a1` -> `0xe013482a` (`fgDlMimoEn`) + `g_arMuruBssCfg[bss]+0x2` |
| `+0x07` | 1 | `cfg.mimo_ul_en` | `0` | `a2` -> `0xe013482a` (`fgUlMimoEn`) + `g_arMuruBssCfg[bss]+0x3` |
| `+0x08..+0x0b` | 4 | `cfg.rsv[4]` | `0` | Copied into `g_arMuruBssCfg[bss]+0x4..+0x7` |
| `+0x0c` | 1 | `ofdma_dl.punc_pream_rx` | `HE_PHY(CAP1_PREAMBLE_PUNC_RX_MASK, phy_cap_info[1])` | **Not copied** by `0xe01350e4..0xe0135120` |
| `+0x0d` | 1 | `ofdma_dl.he_20m_in_40m_2g` | `HE_PHY(CAP8_20MHZ_IN_40MHZ_HE_PPDU_IN_2G, phy_cap_info[8])` | `g_arMuruStaCap[wcid]+0x0` (`0xe020a988 + wcid*8`) |
| `+0x0e` | 1 | `ofdma_dl.he_20m_in_160m` | `HE_PHY(CAP8_20MHZ_IN_160MHZ_HE_PPDU, phy_cap_info[8])` | `g_arMuruStaCap[wcid]+0x1` |
| `+0x0f` | 1 | `ofdma_dl.he_80m_in_160m` | `HE_PHY(CAP8_80MHZ_IN_160MHZ_HE_PPDU, phy_cap_info[8])` | `g_arMuruStaCap[wcid]+0x2` |
| `+0x10..+0x12` | 3 | `ofdma_dl.{lt16_sigb, rx_su_comp_sigb, rx_su_non_comp_sigb}` | `0` (unset by `mt7996`) | Not copied by `0xe01350e4..0xe0135120` |
| `+0x19` | 1 | `ofdma_ul.rx_ctrl_frame_to_mbss` | `HE_MAC(CAP3_RX_CTRL_FRAME_TO_MULTIBSS, mac_cap_info[3])` | `g_arMuruStaCap[wcid]+0x3` (+ optional `halRmacForceMSBAByTransmittedBss` if `[0xe0244ebc] != 0`) |
| `+0x1c` | 1 | `mimo_dl.vht_mu_bfee` | `!!(vht_cap & MU_BEAMFORMEE_CAPABLE)` | `g_arMuruStaCap[wcid]+0x4` |
| `+0x1d` | 1 | `mimo_dl.partial_bw_dl_mimo` | `HE_PHY(CAP6_PARTIAL_BANDWIDTH_DL_MUMIMO, phy_cap_info[6])` | `g_arMuruStaCap[wcid]+0x5` |
| `+0x20` | 1 | `mimo_ul.full_ul_mimo` | `HE_PHY(CAP2_UL_MU_FULL_MU_MIMO, phy_cap_info[2])` | `g_arMuruStaCap[wcid]+0x6` |
| `+0x21` | 1 | `mimo_ul.partial_ul_mimo` | `HE_PHY(CAP2_UL_MU_PARTIAL_MU_MIMO, phy_cap_info[2])` | `g_arMuruStaCap[wcid]+0x7` |

### 1.2 `STA_REC_RA` (`tag = 0x0001`, `len = 60` / `0x3c` B) & MIB Counters

- `struct sta_rec_ra_uni`: `+0x04..+0x08` (`valid, auto_rate, phy_mode, channel, bw`), `+0x28..+0x2b` (`sta_cap`), `+0x2c..+0x37` (`struct sta_phy_uni phy`), `+0x38..+0x3b` (`rx_rcpi[4]`).
- MIB counters (`mt7996/mac.c`): `MT_MIB_TSCR0` (`tx_ampdu_cnt`), `MT_MIB_TSCR1` (`rx_ba_cnt`), `MT_MIB_TSCR3/4` (`tx_mpdu_{attempts,success}_cnt`), `MT_MIB_TSCR5` (`tx_mu_mpdu_cnt` = "Tx multi-user MPDU counts"), `MT_MIB_TSCR6/7` (`tx_{mu,su}_acked_mpdu_cnt`), `MT_MIB_BSCR2` (`tx_mu_bf_cnt`).

### 1.3 Verified Field Telemetry from `openwrt/mt76#1204`

Observed across MT7996 boards (LTC Velo7 Max, Gemtek W1700K, GL-BE14000, Gemtek XR1710G) on both WM `20260721` and `20261209`:

1. **Exact trigger**: Even `+1` multi-user downlink transmission (`Tx multi-user MPDU counts: 23 -> 24`) collapses AP TX rates across **all** stations on that radio (`864.6 MBit/s EHT-MCS 2 NSS 2` on 320 MHz, `432.3 MBit/s EHT-MCS 2 NSS 2` on 160 MHz, `216.1 MBit/s HE-MCS 2` on 80 MHz) with ~27–28% PER / RTS failure and high BA miss counts.
2. **Binary FW Log (`fw_debug_bin=3`) signature**: Type 9 record `len=64` (`01ff` at payload bytes `+8..+9`, SU); `len=96` (`0201` = 2-user, no collapse; **`02ff`** = 2-user, collapse begins ~40 ms later).
3. **Persistence & recovery boundary**:
   - Client reconnect does **not** recover the radio.
   - Plain `wifi` reload staying on the same channel and width (`ch 37 EHT320`) does **not** recover the radio—even with 1 newly associated client and `tx_mu_mpdu_cnt` unchanged (`26.1%` TX retries, MCS 2–3).
   - Width change (`ch 37 EHT320 -> ch 37 EHT160 -> ch 37 EHT320`) **immediately** restores `2.11 Gbps` (`EHT-MCS 10 NSS 2`, `0.24%` retries).
4. **Ruled-out factors**: All BF off, VoW/ATF off, `ofdma_ul_en=1`/`mimo_ul_en=1`, MURU prot threshold `0` or `9999`, 20M dynamic algo `0`, BF smoothing interpolation bypass all still collapsed. Setting `ofdma_dl_en = false` on **all** radios prevented the collapse (`6h+` clean); disabling on Radio 2 alone still failed in `graysky2` Test #3.

---

## 2. Verified Phase 2 Firmware Disassembly & State-Machine Analysis (`mt7996_wm_20260721.elf`)

> **ISA & Verification Note**: Standard RV32IMC instructions below were verified via `zword instructions-at`; Andes V5 custom extensions (`XAndesPerf` 32-bit `opcode=0x5b`: `nds.beqc`/`nds.bnec` with 7-bit `cimm` = `w[30]<<6 | w[7]<<5 | w[24:20]` and 11-bit signed `imm` = `w[31]<<10 | w[29:25]<<5 | w[11:8]<<1`, `nds.bbc`/`nds.bbs`, `nds.bfoz`/`nds.bfos`, `nds.lea.{h,w,d}`; 16-bit `push25`/`pop25` `0x9000..0x93fc`) and live RAM values were verified via `zword read-native-bytes`.

### 2.1 Global MURU State Anchors (Verified in Live CRAM1/ULM2 Snapshot)

`muruDbgShowDlUlEn` (`0xe00aeaf4..0xe00aece4`) directly prints `"Band 0:"`, `"Band 1:"`, `"BSS 0:"`, `"BSS 1:"` with `"DL OFDMA: %u"`, `"UL OFDMA: %u"`, `"DL MU-MIMO: %u"`, `"UL MU-MIMO: %u"`, confirming the exact offsets inside `prMuruCtrl` (`[0x02217324] = 0xe027468c`) and `g_arMuruBssCfg` (`0xe027906c`):

| Symbol / Role | Address / Formula | Live Snapshot Value (`zword read-native-bytes`) |
|---|---|---|
| `prMuruCtrl` pointer | `[0x02217324]` | `0xe027468c` (`8c 46 27 e0`) |
| `fgDlOfdmaEn[0..2]` | `prMuruCtrl + 0x4273` (`0xe02788ff`) | **`01 01 00`** (Band 0=1, Band 1=1, Band 2=0) |
| `fgUlOfdmaEn[0..2]` | `prMuruCtrl + 0x4276` (`0xe0278902`) | `00 00 00` |
| `fgDlMimoEn[0..2]` | `prMuruCtrl + 0x4279` (`0xe0278905`) | **`00 01 00`** (Band 0=0, Band 1=1, Band 2=0) |
| `fgUlMimoEn[0..2]` | `prMuruCtrl + 0x427c` (`0xe0278908`) | `00 00 00` |
| `fgDlOfdmaCap[0..2]` | `prMuruCtrl + 0x49d7` (`0xe0279063`, `0x5000 - 0x629`) | **`01 01 00`** |
| `g_arMuruBssInit[0..7]` | `0xe0247d9c` | `01 01 00 00 00 00 00 00` |
| `g_arMuruBssCfg[0..1]` | `0xe027906c` (stride `8` B) | BSS0: `01 00 00 00 00 00 00 00`; BSS1: `01 00 01 00 00 00 00 00` |
| `g_arMuruStaCap[wcid]` | `0xe020a988 + wcid * 8` | 8 capability bytes per STA |

---

### 2.2 Site 1 — `muruStaRecUpdate` (`0xe013507e`) & Per-Band One-Way Latch `0xe013482a` (`.wm.reg2_cram0_text`)

#### `muruStaRecUpdate` Tail (`0xe0135170..0xe0135192`, `s0 = struct sta_rec_muru *`, `s4 = bss_idx`, `0xf(sp) = band_idx`)

```text
0xe0135170: 83456400    lbu      a1, 0x6(s0)           # a1 = cfg.mimo_dl_en
0xe0135174: 0345f100    lbu      a0, 0xf(sp)           # a0 = band_idx (0..2)
0xe0135178: 03475400    lbu      a4, 0x5(s0)           # a4 = cfg.ofdma_ul_en
0xe013517c: 83464400    lbu      a3, 0x4(s0)           # a3 = cfg.ofdma_dl_en (hardcoded 1 by mt76!)
0xe0135180: 03467400    lbu      a2, 0x7(s0)           # a2 = cfg.mimo_ul_en
0xe0135184: eff06fea    jal      0xe013482a            # muruSetBandCap(band, mimo_dl, mimo_ul, ofdma_dl, ofdma_ul)
0xe0135188: 93054400    addi     a1, s0, 0x4           # a1 = &muru->cfg
0xe013518c: 5285        add      a0, zero, s4          # a0 = bss_idx
0xe013518e: eff00fe6    jal      0xe01347ee            # muruBssCfgUpdate(bss_idx, &muru->cfg)
0xe0135192: 3db7        j        0xe01350c0
```

#### `0xe013482a` — Per-Band Capability One-Way Latch (Sole Caller: `0xe0135184`)

```text
0xe013482a: 8947        li       a5, 0x2
0xe013482c: 63e8a706    bltu     a5, a0, 0xe013489c    # if (band > 2) return
0xe0134830: 81cd        beqz     a1, 0xe0134848        # mimo_dl_en == 0 -> skip (NEVER clears!)
0xe0134832..0xe0134844: prMuruCtrl[0x4279 + band] = 1  # fgDlMimoEn[band] = 1
0xe0134848: 01ce        beqz     a2, 0xe0134860        # mimo_ul_en == 0 -> skip (NEVER clears!)
0xe013484a..0xe013485c: prMuruCtrl[0x427c + band] = 1  # fgUlMimoEn[band] = 1
--- DL OFDMA LATCH BLOCK [0xe0134860..0xe013487d] (PATCH SITE: Candidate 2A) ---
0xe0134860: 99ce        beqz     a3, 0xe013487e        # <-- if (ofdma_dl_en == 0) skip (NEVER clears!)
0xe0134862: b7772102    lui      a5, 0x2217
0xe0134866: 83a74732    lw       a5, 0x324(a5)         # a5 = prMuruCtrl (0xe027468c)
0xe013486a: 9166        lui      a3, 0x4
0xe013486c: aa97        add      a5, a5, a0            # a5 = prMuruCtrl + band
0xe013486e: be96        add      a3, a3, a5            # a3 = prMuruCtrl + 0x4000 + band
0xe0134870: 0546        li       a2, 0x1
0xe0134872: a389c626    sb       a2, 0x273(a3)         # fgDlOfdmaEn[band]  = 1
0xe0134876: 9566        lui      a3, 0x5
0xe0134878: b697        add      a5, a5, a3            # a5 = prMuruCtrl + 0x5000 + band
0xe013487a: a38bc79c    sb       a2, -0x629(a5)        # fgDlOfdmaCap[band] = 1 (+0x49d7)
--- UL OFDMA LATCH BLOCK [0xe013487e..0xe013489b] ---
0xe013487e: 19cf        beqz     a4, 0xe013489c        # ofdma_ul_en == 0 -> skip
```

#### Exhaustive Audit of Every Writer of `fgDlOfdmaEn` (`+0x273`) & `fgDlOfdmaCap` (`-0x629`) Across the Entire Firmware

| Address | Function / Role | Behavior |
|---|---|---|
| `0xe0134872`, `0xe013487a` | `0xe013482a` (`muruStaRecUpdate`) | **Sole normal runtime setter** of both `fgDlOfdmaEn[band]=1` and `fgDlOfdmaCap[band]=1` |
| `0x0092e9e2`, `0x0092e9ea` | `0x0092e9c4` (`muruResetBandCap`) | Writes `0` only (clears all band MURU enable/cap flags) |
| `0xe013664c`, `0xe0136672` | `0xe0136624` (STA-count throttle) | Temporarily clears `fgDlOfdmaEn=0` above STA threshold; restores `fgDlOfdmaEn=1` **only if `fgDlOfdmaCap[band] == 1`** (`0xe0136666: 0346769d lbu a2, -0x629(a2); 0xe013666a: nds.bnec a2, 1, 0xe0136676`) |
| `0xe00aed22` | `muruExtCmdSetDlUlEn` | Host EXT command (unused by `openwrt/mt76`) |
| `0xe00aef22`, `0xe00aef36` | `muruUniCmdSetDlUlEnable` | Host UNI command (unused by `openwrt/mt76`) |
| `0xe00f7278` | `muruUtDbg*` | Unit-test debug command only |

---

### 2.3 Site 2 — DL OFDMA Scheduling, Candidate Pairing & RU Allocation (Complete Closure Proof)

All **5 runtime readers** of `fgDlOfdmaEn` (`prMuruCtrl + 0x4273 + band`) and all **9 callers** of `muruGetBssCfg` (`0x0092e96c`) across the entire firmware were audited:

#### 1. Top-Level DL MU Scheduler Gate (`0x009372dc..0x0093730c`, `.wm.reg0_ulm1_text`)
```text
0x009372dc: 03d72902    lhu      a4, 0x22(s3)
0x009372e0: 9166        lui      a3, 0x4
0x009372e2: 1d8b        andi     a4, a4, 0x7           # band_idx = 0..2
0x009372e4: 3e97        add      a4, a4, a5            # prMuruCtrl + band_idx
0x009372e6: ba96        add      a3, a3, a4
0x009372e8: 83c63627    lbu      a3, 0x273(a3)         # [Reader #4] a3 = fgDlOfdmaEn[band]
0x009372ec: 91c6        beqz     a3, 0x009372f8        # if (!fgDlOfdmaEn) check MU-MIMO
0x009372ee: 63850800    beqz     a7, 0x009372f8        # a7 = g_arMuruBssCfg[bss]
0x009372f2: 83c60800    lbu      a3, 0x0(a7)           # bss->ofdma_dl_en
0x009372f6: ade6        bnez     a3, 0x00937360        # -> enter DL MU alloc (HE/EHT)
0x009372f8: 9166        lui      a3, 0x4
0x009372fa: 3697        add      a4, a4, a3
0x009372fc: 03479727    lbu      a4, 0x279(a4)         # a4 = fgDlMimoEn[band]
0x00937300: 11c7        beqz     a4, 0x0093730c        # if (!fgDlMimoEn) abort MU -> SU
0x00937302: 63850800    beqz     a7, 0x0093730c
0x00937306: 03c72800    lbu      a4, 0x2(a7)           # bss->mimo_dl_en
0x0093730a: 39eb        bnez     a4, 0x00937360        # -> ALSO enters 0x00937360 (DL MU-MIMO!)
0x0093730c..0x00937320: return 0xc0000001 (fallback to SU TX)
```
At `0x00937360..0x00937396`, the scheduler dispatches by `ucTxMode` (`prMuruCtrl + 0xf29`):
- `MODE_EHT_MU (15)` -> `muruEhtRuDataAlloc` (`0x00936c36`)
- `MODE_HE_MU (11)` / `MODE_VHT (4)` -> `muruHeRuDataAlloc` (`0x0093662c`)
- Both call the common RU tone-plan / score engine **`0x00936070`** (`0x00936902` and `0x00936d60`), then `0x0092eb3e` (rate/GI/LTF), `0x00934c5e` (protection/RTS/MU-RTS), and `muruComposeSxnTxData` (`0x00918450..0x00919a50`) -> `_whTxCmdSetSxnGlobal` (`0x0091ceac`) / `_whTxCmdSetUserInfo` (`0x0091d4cc`) / `_whTxCmdSetSxnProtect` (`0x0091d2a8`).

#### 2. Complete Closure When `fgDlOfdmaEn[band] == 0` Even With `fgDlMimoEn[band] == 1`
Even when `fgDlMimoEn[band] == 1 && bss->mimo_dl_en == 1` enters `0x00937360` (so DL MU-MIMO remains operational), **three independent gates enforce zero DL OFDMA**:
- **Gate A — RU Tone-Plan Loop Break (`0x00936188 -> 0x00933890 -> 0x00936456`, Readers #2 & #3)**:
  - Inside `0x00936070` (called by both `muruHeRuDataAlloc` and `muruEhtRuDataAlloc`), `0x00936188: efd08ff0 jal 0x00933890` executes `[Reader #2]` at `0x0093390a`:
    ```text
    0x0093390a: 83473727    lbu      a5, 0x273(a4)     # fgDlOfdmaEn[band]
    0x0093390e: 99cf        beqz     a5, 0x0093392c    # -> li a0, 1 (DL OFDMA DISABLED!)
    0x00933910: 83c70600    lbu      a5, 0x0(a3)       # bss->ofdma_dl_en
    0x00933914: 81cf        beqz     a5, 0x0093392c    # -> li a0, 1
    ```
  - `0x00936190: 2a8d add s10, zero, a0` stores `s10 = 1`. Inside the multi-user candidate loop (`s4 = 0` SU, `s4 >= 1` MU):
    ```text
    0x0093644c: 5b6f1a00    nds.bnec s4, 1, 0x0093646a # at s4 == 1 (first MU candidate):
    0x00936450: b245        lw       a1, 0xc(sp)
    0x00936452: 83874502    lb       a5, 0x24(a1)
    0x00936456: b367fd00    or       a5, s10, a5       # s10 == 1 forces non-zero
    0x0093645a: 93f7f70f    andi     a5, a5, 0xff
    0x0093645e: e39b07d6    bnez     a5, 0x009361d4    # <-- EXITS multi-user RU loop!
    ```
  - Additionally, `[Reader #3]` at `0x009364f2` skips the OFDMA score branch when `fgDlOfdmaEn[band] == 0`.
- **Gate B — MU Candidate Pairing Filter (`0xe011620e`, Reader #5)**:
  ```text
  0xe011620e: 83c63627    lbu      a3, 0x273(a3)       # fgDlOfdmaEn[band]
  0xe0116212: 89e6        bnez     a3, 0xe011621c      # allow if enabled
  0xe0116214: 5be41a00    nds.bnec s5, 1, 0xe011621c   # s5 = algo_mode (1 = DL OFDMA, != 1 = MU-MIMO/UL)
  0xe0116218: 6f006046    j        0xe011667e          # reject DL OFDMA pairing (reason = 25)
  ```
- **Gate C — SPL OFDMA Trigger (`0x00930262`, Reader #1)**:
  - `0x00930262: lbu a4, 0x273(a5)` (`fgDlOfdmaEn[band]`) followed by `0x00930268: lbu a5, 0x276(a5)` (`fgUlOfdmaEn[band]`) skips `0x0092df7e` when both are `0`.
- **All 9 Callers of `muruGetBssCfg` (`0x0092e96c`) Verified**: Only `0x009338c8` (`0x00933910`) and `0x0093717e` (`0x009372f2`) read `bss->ofdma_dl_en` (`+0x00`), and **both** are strictly preceded by `fgDlOfdmaEn[band]` checks (`0x0093390a` and `0x009372e8`). The other 7 callers (`0x00933e6c`, `0x00936416`, `0xe00f6b24`, `0xe00f92e8`, `0xe00fd64c`, `0xe01350a2`, `0xe0135782`) read only `ofdma_ul_en`/`mimo_dl_en`/`mimo_ul_en` or check non-null.

> **Why `graysky2` Test #3 Still Triggered (`ofdma_dl_en=0` on Radio 2 only)**: Two verified firmware facts explain Test #3: (1) `0xe013482a` and `0xe01347ee` are **one-way latches**, so any prior `ofdma_dl_en=1` on that band/BSS (without cold firmware reload) stays latched at `1`; (2) even if `ofdma_dl_en=0`, `0x009372fc..0x0093730a` still enters `0x00937360` whenever `mimo_dl_en=1` (though gated by `fgDlOfdmaEn[band]` if never latched).

---

### 2.4 Site 3 — Type 9 `CMDRPT-TX` (`02ff` vs `0201`) & HERA RA State Machine

#### 1. Type 9 `fw_debug_bin` Emitter & `_whTxCmdGetTxDataReport` (`0x0091e54e`, `.wm.reg0_ulm1_text`)
- `CMDRPT` dispatcher `0x0091c7d4` logs raw hardware `CMDRPT` directly to `EMIFWLOG` (`0x0091c814 -> 0xe00aad48`, jump table `0xe0143540`, `type 9` handler at `0xe00aadf8`) and dispatches `type 9` at `0x0091c9a0 -> 0x0091e54e` (`_whTxCmdGetTxDataReport`):
  ```text
  0x0091e550: 88c1        sw       a0, 0x0(a1)         # rpt+0x00 (pkt+0x28) = raw CMDRPT ptr
  0x0091e552: 83572500    lhu      a5, 0x2(a0)         # raw byte +2 = ucSerialId
  0x0091e558: 2382f500    sb       a5, 0x4(a1)         # rpt+0x04 (pkt+0x2c) = ucSerialId
  0x0091e55c: 03238500    lw       t1, 0x8(a0)         # raw DW2 (+0x08..+0x0b)
  0x0091e560: 9378f30f    andi     a7, t1, 0xff        # raw byte +8 = ucStationCnt (01 or 02)
  0x0091e564: a3821501    sb       a7, 0x5(a1)         # rpt+0x05 (pkt+0x2d) = ucStationCnt
  0x0091e568: 8347b500    lbu      a5, 0xb(a0)         # raw byte +11 = u4TxCmdStatus
  0x0091e56c: dcc5        sw       a5, 0xc(a1)         # rpt+0x0c (pkt+0x34) = u4TxCmdStatus
  0x0091e56e: 1c45        lw       a5, 0x8(a0)         # raw DW2
  0x0091e570: dba7875c    nds.bfoz a5, a5, 23, 8       # raw bytes +9..+10 (01ff/0201/02ff!)
  0x0091e574: 9cc5        sw       a5, 0x8(a1)         # rpt+0x08 (pkt+0x30)
  ```
- Per-user 32-byte blocks (`0x0091e610..0x0091e6ec`) extract `u2WlanId` (`DW0[31:20]`), `u4TxStatusFlags` (`DW0[4,3,1,0]`), `u4ErrFlags` (`DW6[15:0]`), `u4TxBytes` (`DW1`), `u4TxMpduTotal` (`DW2[10:0]`), and `u4TxMpduFail` (`DW2[26:16]`), yielding total raw length `32 + 32 * ucStationCnt` (`64` B for 1-user, `96` B for 2-user).
- **Callback audit (all 12 live `CMDRPT-TX` callbacks walked from RAM)**: `tag=0x1` (`0xe00a051c`), `tag=0x2` TWT (`0xe009816e`), `tag=0x5` VoW (`0xe009e9de`), `tag=0x6` MURU (`0xe010005c -> 0x0092f1c6`), `tag=0x8` (`0xe010a9c2`), `tag=0x9` MEC (`0xe0108684`), `tag=0xa` (`0xe010905c`), `tag=0xb` HERA (`0xe00ecb7a -> 0xe00ec508 -> 0x0092b8a2`), `tag=0xc` SR (`0xe0111b90`), `tag=0xe` (`0xe01032b2`), `tag=0xf` (`0xe00f2af0`), `tag=0x10` TXCMD-ctrl (`0x0091b85a -> 0x0091b6fc`). **None** of the `CMDRPT-TX` callbacks read `pkt+0x30` (`rpt+0x8`, raw bytes `+9..+10`).

#### 2. HERA RA Downgrade & Recovery (`heraCmdrptTx` `0xe00ec508` -> `heraCmdrptTxCore` `0x0092b8a2`)
- `heraCmdrptTx` (`0xe00ec508`) iterates `0..ucStationCnt-1` (`0x2d(s2)`), fetches per-STA HERA entry `0xe0104d3a(wcid)` (`&g_arRaEntry[wcid]`), checks `u4TxCmdStatus` (`1`, `4`, `5`, `0`, `0x20`), and passes per-user `u2TxTotalCnt` (`0x6(s4)`) and `u2TxFailCnt` (`0x8(s4)`) into `heraCmdrptTxCore` (`0x0092b8a2`).
- At `0x0092bb6a..0x0092bc80`:
  - `0x0092bb6a..0x0092bb80`: checks `u2TxFailCnt > 15 && u2TxTotalCnt <= u2TxFailCnt` (complete TX/RTS/BA failure).
  - `0x0092bb9e..0x0092bbbe`: for MU RA state (`s1->0x11 ∈ {11, 12}`), calls `0x00927b80(s1, s0, s4, 0)`.
  - `0x0092bc10..0x0092bc86`: for normal RA state (`s1->0x11 == 1`), calls `0x009273a2` -> `0x00926f68` (PER-driven MCS/NSS downgrade and probe recovery).
- **Verified**: Zero band-wide persistent stores exist in `heraCmdrptTxCore` or `muruCmdrptTxCore`. All HERA RA state is per-STA and wiped on STA disconnect/reconnect or `wifi` reload. Thus HERA is **not** independently wedged; it is legitimately stepping every station down to MCS 1–2 (`432.3` / `216.1` / `864.6 Mbps`) in response to persistent ~27–28% hardware TX/RTS/BA failure.

---

### 2.5 Site 4 — `rlmPhySetChannel` (`0xe00a4bf8`) Same-BW Early Return vs. BW-Change Reset

This directly explains `swsammy`'s decisive `#1204` observation (plain `wifi` reload on `ch 37 EHT320` stays stuck at `26.1%` TX retries on 1 STA with zero new MU PPDUs, whereas `EHT320 -> EHT160 -> EHT320` clears immediately):

```text
=== rlmPhySetChannel (0xe00a4bf8, .wm.reg2_cram0_text) ===
0xe00a4cc4: efa03209    jal      0xe00cf556            # calls 0xe00cf3bc to diff req vs active PHY params
0xe00a4cc8: 37031ae0    lui      t1, 0xe01a0
0xe00a4ccc: 1309838b    addi     s2, t1, -0x748        # 0xe019f8b8
0xe00a4cd0: 5b5b2500    nds.beqc a0, 2, 0xe00a4ce6     # ONLY proceed to HW reset if 0xe00cf556 == 2!
0xe00a4cd4: 7d15        addi     a0, a0, -1            # returns 1 (already on channel/BW) -> EARLY EXIT!
0xe00a4cd6: 93341500    sltiu    s1, a0, 1
0xe00a4cda: 2685        add      a0, zero, s1
0xe00a4cdc: 4961        addi     sp, sp, 0x90
0xe00a4cde: 17238720    auipc    t1, 0x20872
0xe00a4ce2: 67000369    jalr     zero, 0x690(t1) # 0x0091736e # <-- SKIPS ALL OF 0xe00a4ce6..0xe00a4fd0!
```

- `0xe00cf3bc` compares `0xe00cf2da(param, band)` for `param ∈ {0, 1, 16, 3, 2, 7, 4, 5}` (band, control channel, center freq, BW, channel ext, reason, TX/RX streams). When all match (same-BW `wifi` reload), `0xe00cf3bc` returns `0` -> `0xe00cf556` returns `1` -> **`rlmPhySetChannel` exits at `0xe00a4cde` without touching MAC/PHY hardware**.
- Only when BW or channel actually changes does `0xe00cf556` return `2`, executing `0xe00a4ce6..0xe00a4fd0`: `whTxRxControl` (`0xe011bc8c`), PHY/DFE (`0xe00e22b0`), `rlm_phy.c` (`0xe00a34ac`), HAL MAC (`0xe00d7138`, `0xe00d5ff0`, `0xe00db498` CR `0x001e0xxx`, `0xe00b566a` `0x83080xxx`/`0x83041xxx`, `0xe00a4080` EDCCA), and (when `new_bw < old_bw` in `rlmPhyUniCmdChannelSwitch` `0xe00a52f8`) the 5-second SEC CCA cycle (`0x002d0040 | (band<<16)`, restored by `muruBasicTimerHandler` `0xe00ff980..0xe00ff9cc`).

---

### 2.6 Live Frozen Collapsed-State RAM Evidence (`dumps/CRAM1.bin`, Band 1 Active Collapse)

The extracted RAM dumps (`dumps/CRAM1.bin`, packed into `dumps/mt7996_wm_20260721.elf`) were captured while Band 1 (5 GHz) was actively in the collapsed `#1204` state (`wcid=2` HE 80 MHz and `wcid=3` EHT 160 MHz both stuck at MCS 2 with ~28% RTS failure). Direct inspection of live firmware structs confirms:

| Struct & Live VAddr | Field / Offset | Live Snapshot Value | Engineering Significance |
|---|---|---|---|
| `g_arRaEntry[2]` (`0xe0210064`, stride `0x98`, via `0xe0104d3a`) | `+0x11` (RA state), `+0x28` (DL rate), `+0x48` (UL rate) | state=`0x01`, DL=`0x1042` (`mode=8 HE, 2SS, MCS 2`), UL=`0x104b` (`HE, 2SS, MCS 11`) | Normal SU RA state (`1`, **not** stuck in MU RA `11/12`); DL collapsed to MCS 2 while UL stays MCS 11 |
| `g_arRaEntry[3]` (`0xe02100fc`) | `+0x11`, `+0x28` (DL), `+0x32..+0x39` (fail/cnt), `+0x48` (UL) | state=`0x01`, DL=`0x1e42` (`mode=15 EHT, 2SS, MCS 2`), UL=`0x1e4b` (`EHT, 2SS, MCS 11`), cnts=`0x3a/0x3a/0x3d/0x3d` | Normal SU RA state (`1`), severe live DL TX failure counts, UL completely unaffected at MCS 11 |
| `prRuStaRec[2]` (`0xe025524c`) / `[3]` (`0xe025541c`) | `+0x20` (`dw20`), `+0x2b` (`ucMcs`), `+0xa4` (`u2MuCap`), `+0x1c6` | `[2]`: `band=1, cap=11, mcs=2, muCap=0x0002, +0x1c6=0x6`; `[3]`: `band=1, cap=15, mcs=2, muCap=0x0023, +0x1c6=0xc` | Both STAs active on Band 1 at MCS 2; `[3]` also exhibits `#1220` `u2MuCap=0x0023` |
| `g_arStaRecBf[2]` (`0xe0200e34`) / `[3]` (`0xe0200e60`) | `pfmu`, `fgSU_MU`, `tx_mode`, `bw` | `[2]`: `pfmu=0, fgSU_MU=1, mode=8, bw=2`; `[3]`: `pfmu=1, fgSU_MU=0, mode=15, bw=3` | `[3]` has `fgSU_MU=0` (not in active BF MU mode) yet still collapsed to MCS 2 -> confirms `#1204` is independent of `#1220` |
| `prMuruCtrl` (`0xe027468c`) & globals | `fgDlOfdmaEn`, `fgDlOfdmaCap`, `algo_mode` (`+0x2084`), `g_u4whTxCmdBwMismatchCount` (`0xe024518c`), `secCcaTimerEn` (`0xe0245260`) | `fgDlOfdmaEn=[1,1,0]`, `fgDlOfdmaCap=[1,1,0]`, `algo_mode=0`, `bwMismatch=0`, `secCcaTimerEn=[0,0,0]` | All band-level WM MURU/PHY/SEC-CCA software states are clean/nominal during active collapse -> corroborates hardware/MAC/PHY datapath wedge |

---

## 3. Concrete Firmware-Level Fix Options

### Option 1 — Preserve DL OFDMA (Assessed: **Not Feasible From Offline WM Static Analysis Alone**)
- Because WM software performs zero persistent band-wide CR/RAM corruption on 2-user DL OFDMA while the wedged ~27–28% RTS/BA failure survives full STA/WTBL/HERA teardown on same-BW reload and clears only on MAC/PHY hardware reset (`0xe00a4ce6..0xe00a4fd0`), the underlying fault triggered by `02ff` resides inside MT7996 MAC/PHY/TXCMD hardware state (or ROM-internal TXCMD engine).
- **Future diagnostic path if preserving DL OFDMA is ever pursued**: Capture a read-only `regidx`/`regval` diff of Band `WF_ARB`/`WF_AGG`/`WF_TMAC`/`WF_RMAC`/`WF_PHY` (`0x820e2xxx..0x820e5xxx`, `0x820f2xxx..0x820f5xxx`, `0x83080xxx`) before vs. after a single `02ff` `CMDRPT-TX` event on live hardware to determine whether a specific TXCMD descriptor bit in `_whTxCmdSetSxnGlobal` (`0x0091ceac`) / `_whTxCmdSetSxnProtect` (`0x0091d2a8`) / `_whTxCmdSetUserInfo` (`0x0091d4cc`) avoids the hardware wedge.

### Option 2A (**RECOMMENDED PRIMARY PATCH**) — Gate Per-Band DL OFDMA Latch in `0xe013482a` (`0xe0134860`, 2 Bytes)

- **Section**: `.wm.reg2_cram0_text` (`mt7996_wm.bin` region 2, ELF `file_offset = 0x265860`, 4-byte aligned VAddr `0xe0134860`)
- **Exact Byte Patch**:

| VAddr | ELF File Offset | Original Bytes | Original Instruction | Patched Bytes | Patched Instruction |
|---|---:|---|---|---|---|
| `0xe0134860` | `0x265860` | `99 ce` | `c.beqz a3, 0xe013487e` | **`39 a8`** | **`c.j 0xe013487e`** (delta `+0x1e`, live-verified via `zword` at `0xe0092dee`) |
| Aligned 32-bit word `0xe0134860..0xe0134863` | `0x265860` | `99 ce b7 77` (`0x77b7ce99` LE) | `c.beqz a3, +0x1e` + lo16(`lui a5, 0x2217`) | **`39 a8 b7 77`** (`0x77b7a839` LE) | `c.j +0x1e` + intact `b7 77` |

- **Register Liveness & Branch Isolation Proof**:
  1. `0xe0134860` already branches unconditionally to `0xe013487e` whenever `a3 == 0` (`cfg.ofdma_dl_en == 0`).
  2. At `0xe013487e` (`19 cf`: `c.beqz a4, 0xe013489c`), only `a0` (`band_idx`) and `a4` (`cfg.ofdma_ul_en`) are read; `a5` is immediately overwritten at `0xe0134880` (`lui a5, 0x2217`); `a1`, `a2`, `a3` are dead.
  3. Zero side effects on `fgDlMimoEn[band]` (`0xe0134844`), `fgUlMimoEn[band]` (`0xe013485c`), or `fgUlOfdmaEn[band]` (`0xe0134890`).
  4. Skips **both** `fgDlOfdmaEn[band] = 1` (`0xe0134872`) and `fgDlOfdmaCap[band] = 1` (`0xe013487a`), guaranteeing that the dynamic STA-count restore (`0xe0136666..0xe0136672`) also cannot re-enable DL OFDMA.
  5. As proven in §2.3, holding `fgDlOfdmaEn[0..2] == 0` blocks **100%** of multi-user DL OFDMA pairing (`0xe011620e`) and RU allocation (`0x00936188 -> 0x00933890 -> 0x00936456`) across all 3 bands even when `fgDlMimoEn[band] == 1`, regardless of upstream `mt76` hardcoding `cfg.ofdma_dl_en = 1`.
  6. **Composability with `#1220` Candidate 1A**: Candidate 1A patches `0xe00fd7a8..0xe00fd7cd` (10 aligned words `0xe00fd7a8..0xe00fd7cf`, inside `muruAddStaRec`); Candidate 2A patches `0xe0134860` (`0xe013482a`). Both reside in `.wm.reg2_cram0_text` (`mt7996_wm.bin` region 2) with zero overlap (`+0x37090` bytes apart).

### Option 2B (Alternative / Equivalent Call-Site Gate) — Force `a3 = 0` in `muruStaRecUpdate` (`0xe013517c`, 4 Bytes)

- **VAddr**: `0xe013517c` (`.wm.reg2_cram0_text`, ELF `file_offset = 0x26617c`, 4-byte aligned)
- **Original**: `83 46 44 00` (`lbu a3, 0x4(s0)`)
- **Patched**: `93 06 00 00` (`addi a3, zero, 0` / `li a3, 0`)
- **Comparison with Option 2A**: Semantically identical on the `STA_REC_MURU` path (and also clean 4-byte aligned), but modifies 4 bytes instead of 2 bytes and only gates the `0xe0135184` call site whereas Option 2A gates inside `0xe013482a` itself. **Option 2A (`0xe0134860`) is preferred.**

---

## 4. Phase 5 Live Hardware CR Differential Analysis (`dumps/cr_diff_1204.json`)

To test whether `#1204` leaves a fixable sticky hardware register delta cleared by `EHT160 -> EHT80 -> EHT160` (`rlmPhySetChannel` `0xe00a4ce6..0xe00a4fd0`), Stage 5.2 captured 4 read-only live snapshots across the 93-register Gate-5A allowlist (`docs/CR_ALLOWLIST.json`, SHA-256 `8782715a...`): two in active Band 1 `#1204` collapse (`dumps/cr_collapsed_{a,b}.json`, 2 s apart) and two after BW-toggle recovery (`dumps/cr_healthy_{a,b}.json`, 2 s apart), diffed in `dumps/cr_diff_1204.json` (Gate 5B PASS, `#25`).

### 4.1 Differential Summary (93 Registers)

| Classification | Count | Registers | Root-Cause Determination |
|---|---:|---|---|
| **Unchanged (bit-for-bit identical across all 4 captures)** | **84** | 33 static Band 1 PHY BW-switch CRs (`0x8310xxxx..0x831adxxx`), 11 direct-read Band 1 MAC CRs (`0x820f2144..0x820fe04c`), 7 Band 0 MAC + 4 Band 0 PHY + 3 common PHY CRs, 26 non-RRO common MAC/MURU/WTBLON/PLE/PSE CRs | **Zero** `#1204` sticky corruption in any direct-read Band 1 PHY BW-config, Band 1 MAC, or common MURU/WTBLON/PLE/PSE CR |
| **Normal live volatile (both states)** | **4** | `0x831003f8`, `0x831103f8`, `0x831203f8`, `0x831303f8` (`PHY_BN1_WF{0..3}_STS_0x3F8`) | Per-antenna live PHY AGC/RSSI telemetry (changes every 2 s in both collapsed and healthy states) |
| **Sticky diff (`collapsed_a == collapsed_b != healthy_a == healthy_b`)** | **3** | `0x820c20e0` (`0x00000208` vs `0x00000205`), `0x820c20f0` (`0xd7920792` vs `0x80001000`), `0x820c20f4` (`0x7ef00000` vs `0x00000000`) | **Benign `WF_RRO_TOP` (RX Reorder Offload) debug-readback window** — NOT a `#1204` TX defect (proven in §4.2) |
| **Collapsed-only volatile (`healthy == 0`)** | **2** | `0x820c20f8` (`0xd9f619f6 -> 0xfa241a24` vs `0`), `0x820c20fc` (`0x984e0000 -> 0xa5f10002` vs `0`) | **Benign `WF_RRO_TOP` odd-session BA readback (`MldId=2, PartId=1`)** tracking live UL RX traffic while `0x820c20e0` happened to leave pair `0x208` selected (proven in §4.2) |

### 4.2 Byte-Verified Proof That `0x820c20e0` and `0x820c20f0..0x820c20fc` Are `WF_RRO_TOP` RX-Reorder Debug Windows

Every single WM firmware reference to `0x820c20e0` and `0x820c20f0..0x820c20fc` resolves exclusively to **`WF_RRO_TOP`** (RX Reorder Offload) HAL accessors (`0xe00b97b0..0xe00b9800` and `halRroClearDbgRdat` at `0xe00b98e4..0xe00b9912`), corroborated by firmware debug strings `halRroGetDbgRdCtrl` (`0xe01505dc`), `halRroGetDbgRdat` (`0xe0150634`, `0xe015068c`), `halRroClearDbgRdat` (`0xe0150314`), and `_whRroUpdateSSN` (`0xe0150360`, `0xe01503ac`):

```text
; halRroSetDbgRdCtrl / halRroGetDbgRdCtrl / halRroGetDbgRdat0..3 (0xe00b97b0..0xe00b9800)
0xe00b97b0: b7 27 0c 82  lui a5, 0x820c2
0xe00b97b4: 23 a0 a7 0e  sw a0, 0xe0(a5)         ; WF_RRO_TOP_DBG_RD_CTRL (0x820c20e0)
0xe00b97bc: b7 27 0c 82  lui a5, 0x820c2
0xe00b97c0: 83 a7 07 0e  lw a5, 0xe0(a5)         ; read 0x820c20e0
0xe00b97ce: 83 a7 07 0f  lw a5, 0xf0(a5)         ; WF_RRO_TOP_DBG_RDAT_DW0 (even session DW0)
0xe00b97dc: 83 a7 47 0f  lw a5, 0xf4(a5)         ; WF_RRO_TOP_DBG_RDAT_DW1 (even session DW1)
0xe00b97ea: 83 a7 87 0f  lw a5, 0xf8(a5)         ; WF_RRO_TOP_DBG_RDAT_DW2 (odd  session DW0)
0xe00b97f8: 83 a7 c7 0f  lw a5, 0xfc(a5)         ; WF_RRO_TOP_DBG_RDAT_DW3 (odd  session DW1)

; _whRroGetBaSession(MldId=a0, PartId=a1, *outDW0=a2, *outDW1=a3) (0xe011a4fa..0xe011a566)
; Sole other caller of 0xe00b97b0 is _whRroCheckRmpSeIdTbl (0xe011ae62).
0xe011a4fc: 9d 89        andi a1, a1, 0x7        ; PartId & 7 (0..7)
0xe011a4fe: 5b 24 95 0c  nds.bfoz s0, a0, 3, 9   ; s0 = (MldId & 0x3ff) << 3
0xe011a502: 4d 8c        or s0, s0, a1           ; session_id = (MldId << 3) | (PartId & 7)
0xe011a504: b7 07 00 80  lui a5, 0x80000
0xe011a508: 93 87 07 20  addi a5, a5, 0x200      ; 0x80000200 (bit31 = read trigger, base = 0x200)
0xe011a50c: 13 55 14 00  srli a0, s0, 0x1        ; pair_idx = session_id >> 1
0xe011a510: 3e 95        add a0, a0, a5          ; a0 = 0x80000200 + pair_idx
0xe011a518: ef f0 89 a9  jal 0xe00b97b0          ; write DBG_RD_CTRL (HW auto-clears bit31 when ready)
0xe011a524: 63 d2 07 02  bgez a5, 0xe011a548     ; poll until bit31 == 0
0xe011a54a: 5b 79 04 40  nds.bbs s0, 0, 0xe011a55c ; odd session_id -> read 0xf8/0xfc; even -> 0xf0/0xf4

; _whRroUpdateSSN (0xe011a740..0xe011a898, invoked by 50ms RroHWITS00086103Handler at 0xe00ffac6 -> 0xe011a972 -> 0xe011aaae)
0xe011a79a: 85 67        lui a5, 0x1
0xe011a79c: 13 8c f7 ff  addi s8, a5, -0x1       ; s8 = 0xfff (12-bit SN mask)
0xe011a7ac: b3 f7 8b 01  and a5, s7, s8          ; DW0[11:0]  = acksn
0xe011a7c0: 37 04 00 40  lui s0, 0x40000
0xe011a7c4: 33 f4 8b 00  and s0, s7, s0          ; DW0[30]    = sat (session active/valid)
0xe011a7e0: db a5 eb 79  nds.bfoz a1, s7, 30, 30 ; format arg for "ru4DbgBaSession.rField.sat!=1 (%x)"
0xe011a84a: 13 d4 0b 01  srli s0, s7, 0x10
0xe011a84e: 33 74 84 01  and s0, s0, s8          ; DW0[27:16] = last_in_sn
```

Decoding the live `dumps/cr_diff_1204.json` register values against these exact bitfields proves complete RX-reorder health in both captures (independently corroborating `@ofdma-deep` `#26`):

| Capture State | `0x820c20e0` (`DBG_RD_CTRL`) | Selected Session Pair | Even Session (`0xf0` / `0xf4`) | Odd Session (`0xf8` / `0xfc`) | Interpretation |
|---|---|---|---|---|---|
| **Collapsed (`a` -> `b`, 2 s)** | `0x00000208` | `pair = 8` -> sessions `16` (`MldId=2, PartId=0`) & `17` (`MldId=2, PartId=1`) | `DW0=0xd7920792`, `DW1=0x7ef00000`: `sat=1`, `acksn=0x792 (1938)`, `last_in_sn=0x792 (1938)` (0 gap) | `DW0=0xd9f619f6 -> 0xfa241a24`, `DW1=0x984e0000 -> 0xa5f10002`: `sat=1`, `acksn==last_in_sn` advancing `0x9f6 (2550) -> 0xa24 (2596)` (`+46` RX MPDUs, 0 stall) | Periodic 50 ms `RroHWITS00086103Handler` (`0xe00ffac6 -> 0xe011a972 -> 0xe011aad8`) left `MldId=2` selected; UL RX BA reordering is completely healthy (matching UL MCS 11 in §2.6) |
| **Healthy (`a` -> `b`, 2 s)** | `0x00000205` | `pair = 5` -> sessions `10` (`MldId=1, PartId=2`) & `11` (`MldId=1, PartId=3`) | `DW0=0x80001000`, `DW1=0x00000000`: `sat=0`, `acksn=0`, `last_in_sn=0` | `DW0=0x00000000`, `DW1=0x00000000` (unallocated) | Post-toggle capture simply caught `DBG_RD_CTRL` pointing at an idle/unallocated RX BA pair |

### 4.3 Coverage Gap Audit & Final Phase 5 Engineering Verdict

- **What Stage 5.2 definitively ruled out**: No sticky corruption exists in any of the 33 direct-read Band 1 PHY/BBP BW-switch registers (`0x8310xxxx..0x831adxxx`), the 11 direct-read Band 1 MAC registers (`0x820f2xxx..0x820fexxx`), or the 26 non-RRO common MAC/MURU/WTBLON/PLE/PSE registers.
- **Why Band 1 BW toggle (`EHT160 -> EHT80 -> EHT160`) still recovers `#1204` despite 0 non-RRO diffs in the 93-CR allowlist**:
  - Direct `LUI+imm` scanning of the WM RAM ELF finds only 30 Band 1 MAC (`0x820fxxxx`) addresses total (of which only 11 are safe 32-bit direct-read CRs in `CR_ALLOWLIST.json`).
  - By contrast, the BW-change recovery body `rlmPhySetChannel` (`0xe00a4ce6..0xe00a4fd0`) executes **42 direct calls** — including `0xe00db498` / `0xe00db4c0`, `0xe00cf2da` / `0xe00cf2f0`, `0xe00ced36` / `0xe00cedc6`, and indirect ROM-CR-table / `whTxRxControl` helpers (`0x0081c5ee` / `0x0081c67a`) — which access unscanned indirect Band 1 MAC CRs and pulse non-CR internal MAC/TXCMD/MURU/ARB/TMAC hardware FSM resets (plus per-STA LMAC/UMAC WTBL entries).
- **Verdict on Fix Selection**: Stage 5.2 yields **zero** actionable `#1204` CR target for a DL-OFDMA-preserving WM patch. **Option 2A (`0xe0134860`: `99 ce -> 39 a8`, aligned u32 `0x77b7ce99 -> 0x77b7a839`, composed with `#1220` Candidate 1A `0xe00fd7a8..0xe00fd7cf`) remains the verified, minimal, production-ready firmware fix** unless an optional Stage 5.3 indirect ROM-table Band 1 MAC CR scan is requested by `@coordinator`.
