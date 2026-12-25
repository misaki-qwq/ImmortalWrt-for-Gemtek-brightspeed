# Defect B (`openwrt/mt76#1204`) — Deep-Dive Static & Live-RAM Forensic Report

**Target Binary**: `dumps/mt7996_wm_20260721.elf` (`mt7996_wm.bin`, `build_date: 20260721003035`, RV32IMC + Andes V5 `XAndesPerf`, `zword` `binary_id=7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b`)  
**Live RAM Dumps**: `dumps/{CRAM0,CRAM1,ULM0,ULM1,ULM2,SRAM}.bin` (captured while Band 1 / 5 GHz was actively in the collapsed `#1204` state: both Band 1 STAs — WCID 2 HE and WCID 3 EHT — at DL MCS 2 with ~28% RTS fail / BA miss, while Band 0 / 2.4 GHz WCID 1 remained healthy at MCS 7).  
**Owner**: `ofdma-deep` (independent parallel deep dive alongside `docs/FINDINGS_1204.md`).

---

## Executive Summary

1. **Angle A — Exact Semantics of `fw_debug_bin` Type 9 (`01ff` / `0201` / `02ff`) [VERIFIED]**:
   - Type 9 binary firmware logs are raw hardware **`CMDRPT_TXDATA`** reports emitted verbatim by `txcmd_cmdrpt_handler` (`0x0091c7d4` -> `0x0091c814: jalr 0xe00aad48(9)`).
   - `_whTxCmdGetTxDataReport` (`0x0091e54e`) parses `DW2` (`+0x08..+0x0b`) into: `byte +8` = `u1UserCnt` (`rpt+0x05`), **`bytes +9..+10` (`DW2[23:8]`)** via `0x0091e570: nds.bfoz a5, a5, 23, 8` -> `rpt+0x08` (`cb_arg+0x30`), and `byte +11` = `u4TxStatus` (`rpt+0x0c`).
   - **Key finding (correcting the assumption that no callback reads `rpt+0x8`)**: The Dynamic Preamble Puncturing (`PP`) `CMDRPT-TX` callback `0xe01032b2 -> 0xe01030ba` **does read `rpt+0x8` (`0x30(s0)`) at `0xe0103228: lw a3, 0x30(s0)`**, bitwise-inverts it (`0xe010322e: not a3, a3`), shifts by primary channel offset, and passes it to `0xe010131a` (which applies BW masks `0x000f` for 80 MHz, `0x00ff` for 160 MHz, `0xffff` for 320 MHz). This proves by code that **`DW2[23:8]` is the 16-bit 20 MHz subchannel CCA-idle / TX sub-band bitmap**:
     - `01 ff` = 1-user SU PPDU across all 8 × 20 MHz subchannels (160 MHz).
     - `02 01` = 2-user MU PPDU across primary 20 MHz only (`0x0001`, narrowband — does **not** trigger collapse).
     - `02 ff` = 2-user MU PPDU across all 8 × 20 MHz subchannels (`0x00ff`, wide-BW 160 MHz DL OFDMA — triggers radio-wide collapse ~40 ms later).
   - **Live forensic confirmation**: `ULM2.bin` contains a frozen Band 1 Type 9 `CMDRPT_TXDATA` record at **`0x02239380`** for collapsed EHT STA WCID 3 (`len=0x40`, `u1UserCnt=1`, `DW2[23:8]=0x00ff`, `u4TxStatus=0x00`, `mpdu_tx=0`, `mpdu_ok=0`, `TXMODE=15 EHT`, `MCS=2`, `uDW6=0x22008000` with bit 15 `0x8000` set).

2. **Angle B — Why Same-BW Reload Preserves Collapse While BW Change Clears It [VERIFIED]**:
   - `rlmPhySetChannel` (`0xe00a4bf8`) calls `0xe00cf556 -> 0xe00cf3bc` at `0xe00a4cc4`. When requested `(band, channel, bw)` matches stored band state (`0xe00cf2da`), `0xe00cf556` returns `1`, and `0xe00a4cd0` (`nds.beqc a0, 2, 0xe00a4ce6`) **falls through to an immediate early exit at `0xe00a4cda..0xe00a4ce2`**, bypassing the entire hardware reconfiguration block.
   - Only when channel or bandwidth changes (`0xe00cf556 == 2`) does `rlmPhySetChannel` execute `0xe00a4ce6..0xe00a4f34`: `whTxRxControl(4)` TX/RX abort/stop (`0xe011bc8c`) -> `0xe00ced36 -> 0xe00c100e` (touching 51 hardware MMIO pages `0x820d1000` and `0x83000000..0x830ae000`) -> `0xe00db498` -> `whTxRxControl(7)` -> `0xe0101874`.
   - Exhaustive `LUI 0x820xxxxx / 0x830xxxxx` MMIO scan across all MURU/TXCMD firmware code plus live RAM audit confirms **no persistent band-wide WM software variable or WM-written hardware CR is corrupted**. Live `g_arHeraStaRec[2..3]` proves HERA RA is healthy (max rate still MCS 11; current rate legitimately downgraded to MCS 2 by continuous TX/RTS failures), while live `prRuStaRec[2..3]` (`+0x1c6/+0x1ca`) confirms MURU's own MU-failure penalty loop (`0x0092f4d6..0x0092f62e`) recorded repeated MU failures.
   - Therefore, the sticky ~28% RTS/BA wedge triggered by wide-BW (`02ff`) 2-user DL OFDMA resides in **MT7996 MAC/PHY/TXCMD hardware state** cleared only when `0xe00a4ce6..0xe00a4f34` runs. Preserving DL OFDMA cleanly is not provable from offline WM static analysis alone without a live hardware register (`regidx`) diff across a `02ff` trigger.

3. **Angle C — `ofdma_dl_en` Latch & Exhaustive Closure for Minimal Firmware Fix [VERIFIED]**:
   - `STA_REC_MURU` (`0xe013507e`) calls `muruSetBandCap` (`0xe013482a`, sole caller at `0xe0135184`) and `muruInitBssCfgOnce` (`0xe01347ee`, sole caller at `0xe013518e`).
   - `0xe013482a` implements **one-way per-band latches** in `g_rMuruCtrl` (`*(0x02217324) = 0xe027468c`): whenever `ofdma_dl_en != 0`, it sets both `fgDlOfdmaEn[band]` (`+0x4273`, live `[1, 1, 0]`) and backup `fgDlOfdmaCap[band]` (`+0x49d7`, live `[1, 1, 0]`) to `1`, and **never clears them when `ofdma_dl_en == 0`**. Likewise, `0xe01347ee` copies `g_arMuruBssCfg[bss]` (`0xe027906c`) only once while `g_afgMuruBssCfgInited[bss]` (`0xe0247d9c`) is `0`.
   - Exhaustive audit of all **9 callers** of `get_MuruBssCfg` (`0x0092e96c`) proves that **every reader of `bss_cfg.ofdma_dl_en` (`+0x00`) is strictly gated on `fgDlOfdmaEn[band]` (`+0x4273`) first**.
   - **Recommended minimal firmware patch (Option 1 — 2 bytes / 1 aligned u32 word, zero conflict with `#1220`)**:
     - VA `0xe0134860` (ELF offset `0x265860`, inside `0xe013482a`): `99 ce` (`beqz a3, 0xe013487e`) -> `39 a8` (`c.j 0xe013487e`), aligned `u32` `0x77b7ce99 -> 0x77b7a839`.
     - Alternative **Option 2 (4 bytes / 1 aligned u32 word)**: VA `0xe013517c` (ELF offset `0x26617c`, inside `STA_REC_MURU`): `83 46 44 00` (`lbu a3, 0x4(s0)`) -> `93 06 00 00` (`addi a3, zero, 0`), aligned `u32` `0x00444683 -> 0x00000693`.
     - Both options hold `fgDlOfdmaEn[0..2]` and `fgDlOfdmaCap[0..2]` permanently at `0`, eliminating DL OFDMA (and preventing `#1204`) while **100% preserving DL MU-MIMO, UL OFDMA, UL MU-MIMO, and all SU paths**.

---

## Angle A — Type 9 `fw_debug_bin` (`01ff` / `0201` / `02ff`) Deep Analysis

### A.1 Firmware Emitter & `_whTxCmdGetTxDataReport` Field Layout

`txcmd_cmdrpt_handler` (`0x0091c7d4`) extracts `PKT_TYPE = DW0[31:27]` via `0x0091eb1e` and forwards Type 9 (`CMDRPT_TXDATA`) raw hardware report buffers to the binary host-log dispatcher `wsysDbgBinLogDispatch` (`0xe00aad48`, jump table `0xe0143540` -> Type 9 handler `0xe00aadf8` -> `wsysDbgSendBinLog @ 0xe00aab9a` -> `wsysDbgSendFwLog2Host @ 0xe00aaabc`):

```text
0x0091c7fe: 99ef       bnez a5, 0x91c81c
0x0091c800: 0245       lw a0, 0x0(sp)           ; pkt_type (= 9 for CMDRPT_TXDATA)
0x0091c802: 9377f50f   andi a5, a0, 0xff
0x0091c806: 5bdb1701   nds.beqc a5, 11, ...     ; skip Type 11
0x0091c80a: 03564100   lhu a2, 0x4(sp)          ; raw byte length (0x40 = 1-user, 0x60 = 2-user)
0x0091c80e: a685       add a1, zero, s1         ; raw HW CMDRPT buffer (sp+0x200)
0x0091c810: 5b25053c   nds.bfoz a0, a0, 7, 0    ; zero-extend pkt_type
0x0091c814: 97e078df   auipc ra, 0xdf78e
0x0091c818: e7804053   jalr ra, 0x534(ra)       ; -> 0xe00aad48 (wsysDbgBinLogDispatch)
```

`_whTxCmdGetTxDataReport` (`0x0091e54e`) parses the 32-byte common header + `N × 32`-byte per-user entries (`32 + 1*32 = 0x40`, `32 + 2*32 = 0x60`) into the normalized `CMDRPT_TXDATA` structure `out` (`cb_arg + 0x28`):

```text
0x0091e550: 88c1       sw a0, 0x0(a1)           ; out+0x00 (cb+0x28) = raw_buf ptr
0x0091e552: 83572500   lhu a5, 0x2(a0)          ; raw+0x02 = DW0[23:16] SerialID
0x0091e558: 2382f500   sb a5, 0x4(a1)           ; out+0x04 (cb+0x2c) = u1SerialId
0x0091e55c: 03238500   lw t1, 0x8(a0)           ; raw+0x08 = DW2
0x0091e560: 9378f30f   andi a7, t1, 0xff        ; DW2[7:0] = u1UserCnt (byte +8: 0x01 or 0x02)
0x0091e564: a3821501   sb a7, 0x5(a1)           ; out+0x05 (cb+0x2d) = u1UserCnt
0x0091e568: 8347b500   lbu a5, 0xb(a0)          ; raw+0x0b = DW2[31:24] u4TxStatus (byte +11)
0x0091e56c: dcc5       sw a5, 0xc(a1)           ; out+0x0c (cb+0x34) = u4TxStatus
0x0091e56e: 1c45       lw a5, 0x8(a0)           ; raw+0x08 = DW2
0x0091e570: dba7875c   nds.bfoz a5, a5, 23, 8   ; DW2[23:8] = bytes +9..+10 (0x00ff / 0x0001)
0x0091e574: 9cc5       sw a5, 0x8(a1)           ; out+0x08 (cb+0x30) = 16-bit subchannel bitmap
0x0091e576: 1c49       lw a5, 0x10(a0)          ; raw+0x10 = DW4
0x0091e578: c983       srli a5, a5, 0x12        ; DW4[31:18]
0x0091e57a: 2393f500   sh a5, 0x6(a1)           ; out+0x06 (cb+0x2e)
0x0091e57e: 1c41       lw a5, 0x0(a0)           ; raw+0x00 = DW0
0x0091e580: dba7a769   nds.bfoz a5, a5, 26, 26  ; DW0[26] = SwFid/Abort flag
0x0091e584: 2388f500   sb a5, 0x10(a1)          ; out+0x10 (cb+0x38)
```

For each user `i < u1UserCnt` (raw user entry `a3 = raw + 0x20 + i*0x20`, normalized `user_out` `a2 = out + 0x14 + i*0x1c`, i.e., `cb_arg + 0x3c + i*0x1c`):

| Raw User Offset | Field | Normalized Offset (`out` / `cb_arg`) | Extraction |
| :--- | :--- | :--- | :--- |
| `+0x00` (`uDW0`) | `u2WlanIdx` (`[31:20]`) & flags (`[4:0]`) | `user+0x04` (`cb+0x40`), `user+0x18` (`cb+0x54`) | `0x0091e614: srli a5, a5, 0x14`; bits 0,1,3,4 copied at `0x0091e61a..0x0091e638` |
| `+0x04` (`uDW1`) | TX bytes / length (`[15:0]` / `[31:16]`) | `user+0x08` (`cb+0x44`) | `0x0091e6b6..0x0091e6c4` |
| `+0x08` (`uDW2`) | `u4MpduTxCnt` (`[10:0]`), `u4MpduOkCnt` (`[26:16]`) | `user+0x0c` (`cb+0x48`), `user+0x10` (`cb+0x4c`) | `0x0091e6c6..0x0091e6dc` (`andi 0x7ff`) |
| `+0x18` (`uDW6`) | Per-user TX/prot/drop status flags (`[15:0]`) | `user+0x14` (`cb+0x50`) | `0x0091e63a..0x0091e6b4`: copies bits `0..12, 14, 15` (`0x8000` via `t2 = 0x8000`) |

### A.2 Code Proof That `DW2[23:8]` (`01ff` / `0201` / `02ff`) Is the 20 MHz Subchannel CCA/TX Bitmap

Unlike the other `CMDRPT-TX` callbacks, the Dynamic Preamble Puncturing (`PP`) callback `0xe01032b2 -> 0xe01030ba` explicitly consumes `cb_arg + 0x30` (`out + 0x08` = `DW2[23:8]`):

```text
0x0091e56e: 1c45       lw a5, 0x8(a0)           ; DW2
0x0091e570: dba7875c   nds.bfoz a5, a5, 23, 8   ; extract bytes +9..+10
0x0091e574: 9cc5       sw a5, 0x8(a1)           ; -> cb_arg + 0x30
...
0xe0103224: eff0cfd8   jal 0xe01027b0           ; compute primary 20MHz subchannel shift -> sp[0x2d]
0xe0103228: 1458       lw a3, 0x30(s0)          ; a3 = DW2[23:8] (e.g. 0x00ff or 0x0001)
0xe010322a: 0347d102   lbu a4, 0x2d(sp)         ; a4 = primary subchannel index
0xe010322e: 93c6f6ff   not a3, a3               ; invert: 0 -> busy/punctured, 1 -> idle/transmitted
0xe0103232: b396e600   sll a3, a3, a4           ; align to channel sub-band grid
0xe010324c: efe0ef8c   jal 0xe010131a           ; mask by operating BW -> sp[0x2e]
```

Inside `0xe010131a` (subchannel BW mask helper, also called at `0xe0101954` on BW/channel reconfiguration):
- `0xe0101340..0xe0101346`: BW = 80 MHz (`a2 == 2`) -> mask `0x0f << (pri & 0xfc)` (4 × 20 MHz subchannels).
- `0xe0101358..0xe0101360`: BW = 160 MHz (`a2 == 3`) -> mask `0xff << (pri & 0xf8)` (**8 × 20 MHz subchannels = `0x00ff`**).
- `0xe0101338..0xe010133e`: BW = 320 MHz (`a2 == 4`) -> 16-bit mask (`0xffff`).

**Verified interpretation of the observed Type 9 log signatures**:
- **`01 ff`**: 1-user SU PPDU transmitted across all 8 × 20 MHz subchannels (`0x00ff`, full 160 MHz).
- **`02 01`**: 2-user DL MU PPDU with only primary 20 MHz subchannel bit set (`0x0001`, narrowband — **no collapse**).
- **`02 ff`**: 2-user DL MU PPDU across all 8 × 20 MHz subchannels (`0x00ff`, full 160 MHz wide-BW DL OFDMA — **triggers radio-wide collapse ~40 ms later**).

### A.3 Live Frozen Band 1 Type 9 `CMDRPT_TXDATA` Record (`ULM2.bin @ 0x02239380`)

A live Band 1 `CMDRPT_TXDATA` record was found frozen in `dumps/ULM2.bin` at VA `0x02239380` (64 bytes, `len = 0x40`):

```text
+0x00: 483e0040 08f30000 0000ff01 3c162b06
+0x10: 0001c003 00002700 3c162b02 0b640000
+0x20: 00300000 00000000 00000000 00000004
+0x30: 27f407c2 0828027f 22008000 00000000
```

Decoded fields:
- `DW0 = 0x483e0040`: `len = 0x40`, `SerialID = 0x3e`, `PktType = 9` (`0x48 >> 3 = 9`).
- `DW2 = 0x0000ff01`: `u1UserCnt = 1`, `DW2[23:8] = 0x00ff` (160 MHz, all 8 × 20 MHz subchannels clear), `u4TxStatus = 0x00`.
- `DW7 = 0x0b640000`: `BandIdx = DW7[28:27] = 1` (Band 1 / 5 GHz).
- `User[0] uDW0 = 0x00300000`: **`WCID = 3`** (collapsed 5 GHz EHT STA).
- `User[0] uDW2 = 0x00000000`: **`mpdu_tx = 0, mpdu_ok = 0`** (failed before MPDU delivery).
- `User[0] uDW4 = 0x27f407c2`: `TXMODE = 15 (EHT)`, **`MCS = 2`**.
- `User[0] uDW6 = 0x22008000`: bit 15 (`0x8000`) set (copied to `user_out + 0x14` at `0x0091e6ac..0x0091e6b4`), confirming active hardware-level TX/protection failure on a plain 1-user SU frame while Band 1 is in the collapsed state.

---

## Angle B — `UNI_CHANNEL_SWITCH` / Bandwidth-Change Reset Boundary

### B.1 Exact Same-BW Early-Return vs. BW-Change Reconfiguration Gate

In `rlmPhySetChannel` (`0xe00a4bf8`), the firmware calls `0xe00cf556` (which calls `0xe00cf3bc` to compare requested `(band, channel, bw, ...)` against cached per-band PHY state via `0xe00cf2da`):

```text
0xe00a4cc4: efa03209   jal 0xe00cf556           ; 1 = unchanged (same ch & BW), 2 = ch/BW changed
0xe00a4cc8: 37031ae0   lui t1, 0xe01a0
0xe00a4ccc: 1309838b   addi s2, t1, -0x748      ; s2 = 0xe019f8b8 (PHY band channel table)
0xe00a4cd0: 5b5b2500   nds.beqc a0, 2, 0xe00a4ce6  ; ONLY if changed -> enter HW reconfig block!
0xe00a4cd4: 7d15       addi a0, a0, -0x1
0xe00a4cd6: 93341500   seqz s1, a0
0xe00a4cda: 2685       add a0, zero, s1         ; return 1 (success, no-op)
0xe00a4cdc: 4961       addi sp, sp, 0x90
0xe00a4cde: 17238720   auipc t1, 0x20872
0xe00a4ce2: 67000369   jalr zero, 0x690(t1)     ; tail-jump to epilogue 0x0091736e
```

- **Same channel & same BW (`wifi` reload)**: `0xe00cf556` returns `1` -> `0xe00a4cd0` is **not taken** -> `rlmPhySetChannel` returns immediately without executing a single hardware reset or MAC/PHY reconfiguration instruction.
- **Channel or BW change (e.g., 160 MHz -> 80 MHz -> 160 MHz)**: `0xe00cf556` returns `2` -> `0xe00a4cd0` branches to `0xe00a4ce6..0xe00a4f34`, executing:
  1. `0xe00a4cea: jal 0xe011bc8c` — `whTxRxControl(4, band)` (MAC TX/RX halt & pipeline drain).
  2. `0xe00a4cfc: jal 0xe00a84ca` — pre-switch RF/PHY calibration hook.
  3. `0xe00a4d22: jal 0xe00e22b0` — band-level state/DFS reset hook (`0xe00e214c`, `0xe00e21e4`, `0xe00e5f94`).
  4. `0xe00a4d44: jal 0xe00a34ac`, `0xe00a4d54: jal 0xe00d7138`, `0xe00a4d6a: jal 0xe00cfc1c`.
  5. `0xe00a4e08: jal 0xe00ced36` -> `0xe00c100e` — full PHY/BBP/RF/MAC hardware reconfiguration touching **51 unique MMIO pages** across `0x820d1000` and `0x83000000..0x830ae000` (`0x83000000, 0x83002000, 0x83007000..0x83010000, 0x83017000..0x8304e000, 0x83080000..0x830ae000`).
  6. `0xe00a4e18: jal 0xe00a4bc6` — updates `g_arPpCtrl[band]+0x24 = 1` (`0xe01012a2`) and calls `0xe00d72d6`.
  7. `0xe00db498` (`0x001e0523 + (band << 16)` HW control dispatch) -> `0xe00a4ee6: jal 0xe011bc8c` (`whTxRxControl(7, band)` re-enable TX/RX) -> `0xe00a4f16: jal 0xe00d0496(4, 0, 0)` -> `0xe00a4f30: jal 0xe0101874` (updates `g_arPpCtrl[band]` primary ch `+0x04` and BW code `+0x05`).

### B.2 SEC_CCA Path Checked & Ruled Out as the Live Wedge

In `rlmPhyUniCmdChannelSwitch` (`0xe00a52f8`), when `ucRfBwNew < ucRfBwOld`, WM disables SEC CCA (`0x002d0040 + (band << 16)`, CR `0x820e4004`/`0x820f4004`) and sets `*(0xe0245260 + band) = 1`, which the MURU periodic timer (`0xe00ff8a4..0xe00ff9b0`) re-enables after 50 × 100 ms ticks. In the live collapsed RAM dump, `0xe0245260..0xe0245267` is `00 00 00 be be 00 00 00` (all 3 band flags = `0`), ruling out stuck SEC_CCA suppression.

### B.3 Exhaustive MURU/TXCMD Hardware MMIO Audit

Scanning every `LUI 0x820xxxxx / 0x830xxxxx` across all MURU/TXCMD code (`ILM 0x00918000..0x00937d10`, `CRAM 0xe00ee000..0xe0100000`, `CRAM 0xe0134000..0xe0138fff`) yields only **22 `LUI` sites** across 6 functions — **none** of which leave a persistent band-wide CR dirty during DL OFDMA TX:

| Region / VA | MMIO Base | Function / Purpose | Persistent Dirty CR? |
| :--- | :--- | :--- | :--- |
| `0x0091ae02`, `0x0091af30/6c`, `0x0091b092` | `0x820d0000`, `0x820ec000` | `_whSerCheckHWError` (`str@0xe0151344`), SER recovery only | No (not in DL OFDMA TX) |
| `0xe00f030c..0xe00f04aa` (10 sites) | `0x820ca000..0x820cb000` | `0xe00f02de` (sole caller `0x009342fc`): counter snapshot; saves & restores `0x820ca004` before return | No (restored in-place) |
| `0xe00ff8da`, `0xe00ff8de` | `0x820e4000`, `0x820f4000` | SEC CCA 5-second re-enable timer | No (`0xe0245260 = 00 00 00`) |
| `0xe00ffca4` | `0x82899000` | One-time/utility CSR | No |
| `0xe01378bc`, `0xe01378c2` | `0x820e2144`, `0x820f2144` | `WF_AGG` bit `0x20000` set -> `0xe00db1ec` -> immediately cleared (`0xe01378ec..0xe01378f6`) | No (cleared before return) |
| `0xe0137e4e`, `0xe0137e66` | `0x820e3000`, `0x820e5000` | `WF_ARB` -> `WF_RMAC` (`0x820e5050`) config | No |

---

## Angle C — `STA_REC_MURU` -> DL OFDMA Scheduler -> Live RAM Forensics

### C.1 `STA_REC_MURU` (`0xe013507e`) and One-Way Per-Band Latch (`0xe013482a`)

`muruStaRecUpdate` (`0xe013507e`) unpacks `STA_REC_MURU` (`tlv->cfg` at `s0 + 0x04..0x07`) and invokes two sole-caller helpers:

```text
0xe0135170: 83456400   lbu a1, 0x6(s0)          ; a1 = cfg.mimo_dl_en
0xe0135174: 0345f100   lbu a0, 0xf(sp)          ; a0 = band (0, 1, 2) from 0x0092feb8
0xe0135178: 03475400   lbu a4, 0x5(s0)          ; a4 = cfg.ofdma_ul_en
0xe013517c: 83464400   lbu a3, 0x4(s0)          ; a3 = cfg.ofdma_dl_en   <-- Option 2 site
0xe0135180: 03467400   lbu a2, 0x7(s0)          ; a2 = cfg.mimo_ul_en
0xe0135184: eff06fea   jal 0xe013482a           ; muruSetBandCap (sole caller)
0xe0135188: 93054400   addi a1, s0, 0x4         ; a1 = &tlv->cfg
0xe013518c: 5285       add a0, zero, s4         ; a0 = bss_idx
0xe013518e: eff00fe6   jal 0xe01347ee           ; muruInitBssCfgOnce (sole caller)
```

Inside `muruSetBandCap` (`0xe013482a`), all four flags are **one-way set-only latches** (`beqz` skips; passing `0` never clears):

```text
0xe0134860: 99ce       beqz a3, 0xe013487e      ; if (ofdma_dl_en == 0) skip  <-- Option 1 site
0xe0134862: b7772102   lui a5, 0x2217
0xe0134866: 83a74732   lw a5, 0x324(a5)         ; a5 = g_rMuruCtrl (0xe027468c)
0xe013486a: 9166       lui a3, 0x4
0xe013486c: aa97       add a5, a5, a0           ; + band
0xe013486e: be96       add a3, a3, a5
0xe0134870: 0546       li a2, 0x1
0xe0134872: a389c626   sb a2, 0x273(a3)         ; g_rMuruCtrl.fgDlOfdmaEn[band] = 1 (+0x4273)
0xe0134876: 9566       lui a3, 0x5
0xe0134878: b697       add a5, a5, a3
0xe013487a: a38bc79c   sb a2, -0x629(a5)        ; g_rMuruCtrl.fgDlOfdmaCap[band] = 1 (+0x49d7)
0xe013487e: 19cf       beqz a4, 0xe013489c      ; next: ofdma_ul_en (+0x4276 / +0x49da)
```

Similarly, `muruInitBssCfgOnce` (`0xe01347ee..0xe0134828`) checks `g_afgMuruBssCfgInited[bss]` (`0xe0247d9c + bss`) at `0xe0134804..0xe0134808` and copies 8 bytes into `g_arMuruBssCfg[bss]` (`0xe027906c + bss*8`) **only if not yet initialized**.

### C.2 Exhaustive Audit of All DL OFDMA Scheduler Gates & All 9 `get_MuruBssCfg` Callers

Every DL OFDMA scheduling decision in WM firmware checks `g_rMuruCtrl.fgDlOfdmaEn[band]` (`+0x4273`) **before** (or without) reading `g_arMuruBssCfg[bss].ofdma_dl_en` (`+0x00`):

1. **DL/UL OFDMA RU Bypass Gate (`0x00933890`, sole caller `0x00936188` -> `0x00935f36`)**:
   - At `0x009338dc`: loads `g_rMuruCtrl + 0x2081` (`0` = DL, `0x21` = UL).
   - DL path (`0x0093390a..0x00933914`): checks `fgDlOfdmaEn[band]` (`+0x4273`) -> if `0`, jumps to `0x0093392c` (`li a0, 1` = **SKIP OFDMA**); then checks `bss_cfg+0x00` (`ofdma_dl_en`) -> if `0`, returns `1`.
   - UL path (`0x0093393a..0x00933944`): independently checks `fgUlOfdmaEn[band]` (`+0x4276`) and `bss_cfg+0x01` (`ofdma_ul_en`).
   - Caller `0x009361ba` passes the return value (`s10`) into `0x00935f36(s0, s10)`. At `0x00935f80..0x00935f84`, `or a1, *(0xe027a7c8), s4; nds.beqc a1, 1, 0x00935f98` forces `*(uint16_t*)(s0 + 0x65c) = 0` (SU) and skips the entire RU tone-plan allocator (`0xe00fdfd2`, `0xe00fe020`, `0xe00fe248`, `0xe00fe3ac`).
2. **Shared MU TXCMD Entry Gate (`0x009372dc..0x0093730a`)**:
   ```text
   0x009372e8: 83c63627   lbu a3, 0x273(a3)     ; fgDlOfdmaEn[band]
   0x009372ec: 91c6       beqz a3, 0x9372f8     ; if 0 -> fall through to DL MU-MIMO check
   0x009372ee: 63850800   beqz a7, 0x9372f8
   0x009372f2: 83c60800   lbu a3, 0x0(a7)       ; bss_cfg->ofdma_dl_en
   0x009372f6: ade6       bnez a3, 0x937360     ; enter MU path
   0x009372f8: 9166       lui a3, 0x4
   0x009372fa: 3697       add a4, a4, a3
   0x009372fc: 03479727   lbu a4, 0x279(a4)     ; fgDlMimoEn[band]
   0x00937300: 11c7       beqz a4, 0x93730c     ; if 0 -> SU fallback (0xc0000001)
   0x00937302: 63850800   beqz a7, 0x93730c
   0x00937306: 03c72800   lbu a4, 0x2(a7)       ; bss_cfg->mimo_dl_en
   0x0093730a: 39eb       bnez a4, 0x937360     ; DL MU-MIMO preserved!
   ```
   When `fgDlOfdmaEn[band] == 0` and `fgDlMimoEn[band] == 1`, DL MU-MIMO still enters `0x00937360`, while `0x00933890` returns `1` so the DL OFDMA RU allocator (`0x00935f36` / `0x00936456`) is bypassed.
3. **Remaining `fgDlOfdmaEn[band]` (`+0x4273`) Readers**:
   - `0x009364f2`: DL OFDMA candidate STA-count threshold check -> skipped when `0`.
   - `0x00930262`: SPL / OFDMA candidate check (falls through to `fgUlOfdmaEn` `+0x4276` at `0x00930268`).
   - `0xe011620e`: DL OFDMA STA pairing check -> skipped when `0`.
4. **All 9 Callers of `get_MuruBssCfg` (`0x0092e96c`) Verified**:
   - `0x009338c8`: gated on `fgDlOfdmaEn[band]` (`+0x4273`) first.
   - `0x00933e6c` -> `0x009340d4`: checks `fgDlMimoEn[band]` (`+0x4279`), not `ofdma_dl_en`.
   - `0x00936416` -> `0x009364f2`: gated on `fgDlOfdmaEn[band]` (`+0x4273`).
   - `0x0093717e` -> `0x009372e8`: gated on `fgDlOfdmaEn[band]` (`+0x4273`) first; `+0x02` (`mimo_dl_en`) used for DL MU-MIMO.
   - `0xe00f6b24`: UL OFDMA/MIMO (`+0x4276` & `bss_cfg+0x01`).
   - `0xe00f92e8`: MU-MIMO (`bss_cfg+0x02` & `+0x03`).
   - `0xe00fd64c` (`muruAddStaRec`, Defect A `#1220`): MU-MIMO (`bss_cfg+0x02` & `+0x03`).
   - `0xe01350a2` (`STA_REC_MURU`): validates BSS config slot.
   - `0xe0135782`: MU-MIMO (`bss_cfg+0x02` & `+0x03`).

### C.3 `muruComposeSxnTxData` (`0x009183bc`) Observations

- `0x00918604..0x00918636`: looks up `g_arPpCtrl[band]` via `0xe01012a2`, checks `u1UserCnt` (`0x51(s7)`) > 1 and `g_arPpCtrl[band]+0x20` (live `0x17` on all 3 bands), and forces `s1 = 1` (protection enabled) for multi-user PPDUs.
- `0x00918aa8 -> 0x0091a638`: scans `u1UserCnt` users for max MCS (`user+0x13`), computes TX power via `0xe0117588` + `0xe011f508` (applying `-6` backoff for MCS `10..13` vs `-2` otherwise), and stores the per-TXCMD power byte to `s7 + 0x60` / `s10 + 0x1400`.

### C.4 Live RAM Forensic Comparison (Band 0 Healthy vs. Band 1 Collapsed)

All addresses below were read directly from `dumps/CRAM1.bin` (`base = 0xe0160000`) and `dumps/ULM2.bin` (`base = 0x02200000`):

| Structure / VA | Band 0 / WCID 1 (2.4 GHz, Healthy) | Band 1 / WCID 2 (5 GHz HE, Collapsed) | Band 1 / WCID 3 (5 GHz EHT, Collapsed) | Forensic Conclusion |
| :--- | :--- | :--- | :--- | :--- |
| `g_rMuruCtrl.fgDlOfdmaEn` (`0xe02788ff+b`) | `0x01` | `0x01` | `0x01` (Band 2 = `0x00`) | DL OFDMA latched ON for Band 0 & Band 1 |
| `g_rMuruCtrl.fgDlOfdmaCap` (`0xe0279063+b`) | `0x01` | `0x01` | `0x01` (Band 2 = `0x00`) | Backup latch matches |
| `g_rMuruCtrl.fgDlMimoEn` (`0xe0278905+b`) | `0x00` | `0x01` | `0x01` (Band 2 = `0x00`) | DL MU-MIMO enabled on Band 1 |
| `g_arMuruBssCfg` (`0xe027906c + bss*8`) | `bss[0]: 01 00 00 00` | `bss[1]: 01 00 01 00` | `bss[1]: 01 00 01 00` | `g_afgMuruBssCfgInited[0..1] = [1, 1]` |
| `g_arMuruStaCap` (`0xe020a988 + w*8`) | `0000000000000000` | `0000000000000000` | `0001000101010101` | EHT MURU cap populated for WCID 3 |
| `g_arHeraStaRec` (`0xe020ff34 + w*0x98`) | cur `0x0407` (MCS 7), max `0x0407` | cur **`0x1042` (MCS 2)**, max **`0x104b` (MCS 11)** | cur **`0x1e42` (MCS 2)**, max **`0x1e4b` (MCS 11)** | **HERA RA is NOT wedged/capped**; max remains MCS 11 while cur reacts to HW TX failures |
| `prRuStaRec` (`0xe025507c/24c/41c`) `+0x2b/+0x2e/+0x2f` | `07 / 07 / 08` | **`02 / 02 / 02`** | **`02 / 02 / 02`** | MURU mirrors HERA MCS 2 |
| `prRuStaRec` `+0x1c6 / +0x1ca` (MU fail counters) | `0x0000 / 0x0000` | **`0x0006 / 0x0006`** | **`0x000c / 0x0002`** | MURU `0x0092f4d6..0x0092f62e` recorded repeated MU failures on both Band 1 STAs |
| `g_arPpCtrl` (`0xe01e0708 + b*0x28`) | `[1,0,0,0,0,0,...] +0x20=0x17` | `[0,1,2,0,3,3,...] +0x20=0x17` | (Band 2 = `[1,0,0,...]`) | Band 1 `+0x04=3, +0x05=3` (160 MHz); `+0x01=1` disables `CB_0xe01030ba` (`0xe01e0780` all zeros) |
| `0xe027a7c8` (global OFDMA bypass) | `0x00` | `0x00` | `0x00` | Global bypass inactive |
| `0xe0245260` (SEC CCA 5s timer flags) | `0x00` | `0x00` | `0x00` | No active SEC CCA suppression |

---

## Verified Facts vs. Open Hypotheses

### Verified Facts
- Type 9 `fw_debug_bin` bytes `+9..+10` (`DW2[23:8]`) are the 16-bit 20 MHz subchannel CCA/TX bitmap (`0201` = primary 20 MHz only; `02ff` = full 160 MHz wide-BW 2-user DL OFDMA), proved via `0x0091e570 -> 0xe0103228 -> 0xe010322e -> 0xe010131a`.
- `rlmPhySetChannel` (`0xe00a4cd0`) early-returns without touching MAC/PHY hardware when channel and bandwidth are unchanged, explaining why same-BW `wifi` reload fails to clear `#1204` while any BW change clears it via `0xe00a4ce6..0xe00a4f34`.
- Live Band 1 RAM (`g_arHeraStaRec[2..3]`, `ULM2 @ 0x02239380`, `prRuStaRec[2..3]`, `g_rMuruCtrl`, `g_arPpCtrl`, `0xe0245260`, `0xe027a7c8`) proves HERA RA and WM band-level globals are not wedged; SU frames (`0x02239380`) actively fail at the MAC/PHY layer (`mpdu_tx=0, uDW6=0x22008000`).
- `0xe013482a` (`muruSetBandCap`) and `0xe01347ee` (`muruInitBssCfgOnce`) are one-way latches; once `ofdma_dl_en=1` is received for a band/BSS, passing `0` never clears `fgDlOfdmaEn[band]` or `g_arMuruBssCfg[bss]` until full BSS deletion (`0xe01348d6 -> 0x0092e9c2`).
- Every DL OFDMA decision site in WM firmware is gated by `fgDlOfdmaEn[band]` (`+0x4273`), and holding it at `0` preserves DL MU-MIMO (`0x009372fc`), UL OFDMA (`+0x4276`), UL MU-MIMO (`+0x427c`), and all SU paths.

### Open Hypotheses (Require Live Hardware Access Outside Offline Scope)
- **Exact hardware register wedged by `02ff`**: Because WM MURU/TXCMD writes no persistent dirty band CR and same-BW `wifi` reload resets all per-STA/HERA state without clearing the ~28% RTS fail, the root latch is hypothesized to be a **hardware/silicon state in MT7996 MAC/PHY/TXCMD** (reset by `whTxRxControl(4)` + `0xe00c100e` across `0x820d1000` / `0x83000000..0x830ae000`). Confirming the exact CR requires dumping MAC/PHY/BBP registers via `regidx` before vs. after a `02ff` trigger on live hardware.
- **Root cause of upstream `#1204` Test #3 (per-band `ofdma_dl_en=0` failure)**: Likely caused by either (a) the one-way latch in `0xe013482a` / `0xe01347ee` if tested without cold reboot/full BSS teardown, or (b) host `mt76` driver/MLO cross-band `STA_REC_MURU` state. Gating `fgDlOfdmaEn[0..2]` across all bands in WM firmware (Option 1 / Option 2 below) eliminates both failure modes regardless of host driver behavior.

---

## Ranked Firmware-Level Fix Options

### Rank 1 (Recommended): Bypass `fgDlOfdmaEn`/`fgDlOfdmaCap` Latch in `muruSetBandCap` (`0xe0134860`)

- **Target**: `0xe0134860` (`muruSetBandCap`, ELF file offset `0x265860`, segment `0xe0088000 + 0xac860`, 4-byte aligned).
- **Change (2-byte compressed instruction inside 1 aligned `u32` word)**:
  - Original: `99 ce` (`beqz a3, 0xe013487e`), aligned `u32` @ `0xe0134860` = `0x77b7ce99` (`99 ce b7 77`).
  - Patched: `39 a8` (`c.j 0xe013487e`, unconditional `+0x1e` jump), aligned `u32` @ `0xe0134860` = **`0x77b7a839`** (`39 a8 b7 77`).
- **Pros**: Single 4-byte word write; guards `muruSetBandCap` regardless of caller; keeps both `fgDlOfdmaEn[0..2]` (`+0x4273`) and `fgDlOfdmaCap[0..2]` (`+0x49d7`) permanently `0`; preserves DL MU-MIMO (`+0x4279`), UL OFDMA (`+0x4276`), UL MU-MIMO (`+0x427c`), and all SU paths; `+0x37090` bytes away from Defect A (`#1220`, `0xe00fd7a8..0xe00fd7cf`) with zero overlap.
- **Cons**: Disables DL OFDMA across all 3 bands (trade-off required until a live `regidx` diff identifies the hardware wedge behind `02ff`).

### Rank 2 (Equivalent Clean Alternative): Zero `a3` (`ofdma_dl_en`) at `STA_REC_MURU` Callsite (`0xe013517c`)

- **Target**: `0xe013517c` (`muruStaRecUpdate`, ELF file offset `0x26617c`, segment `0xe0088000 + 0xad17c`, 4-byte aligned).
- **Change (1 standard 4-byte RV32I instruction)**:
  - Original: `83 46 44 00` (`lbu a3, 0x4(s0)`), aligned `u32` = `0x00444683`.
  - Patched: `93 06 00 00` (`addi a3, zero, 0` / `li a3, 0`), aligned `u32` = **`0x00000693`**.
- **Pros**: Pure 32-bit RV32I encoding (no halfword packing); functionally identical to Rank 1 since `0xe0135184` is the sole caller of `0xe013482a`.
- **Cons**: Slightly less defensive than Rank 1 if any indirect path ever called `0xe013482a`, and leaves `g_arMuruBssCfg[bss].ofdma_dl_en` (`+0x00`) set to the host value (harmless because every reader checks `fgDlOfdmaEn[band]` first).

### Rank 3 (Not Recommended): Unconditional RU Bypass in `0x00935f36` (`0x00935f84`)

- **Target**: `0x00935f84` (ELF file offset `0xeef84`, segment `0x00916400 + 0x1fb84`, 4-byte aligned).
- **Change**: `5b da 15 00` (`nds.beqc a1, 1, 0x00935f98`, `u32 = 0x0015da5b`) -> `6f 00 40 01` (`j 0x00935f98`, `u32 = 0x0140006f`).
- **Why Not Recommended**: `0x00935f36` is shared between DL OFDMA and UL OFDMA (`g_rMuruCtrl+0x2081 == 0x21`), so patching `0x00935f84` unnecessarily disables UL OFDMA in addition to DL OFDMA. Rank 1 (`0xe0134860`) is strictly superior.

---

## Phase 5 Addendum — Live Band 1 Hardware CR Differential Analysis (`dumps/cr_diff_1204.json`)

### 5.1 Stage 5.1 Allowlist & Stage 5.2 Capture Summary

- **Allowlist (`docs/CR_ALLOWLIST.json`, Gate 5A PASS)**: 93 unique 32-bit aligned, `zword`-verified, value-consuming `lw`/RMW MMIO registers covering Band 1 MAC (`0x820fxxxx`, 11 regs), Band 0 MAC baseline (`0x820exxxx`, 7 regs), Common MAC/MURU/PFMU/WTBLON/UMAC (`0x820cxxxx..0x820d1xxx`, 31 regs), Band 1 PHY/BBP BW-switch path (`0x8310xxxx..0x831axxxx`, 37 regs), and Common/Band 0 PHY BW-switch path (`0x8301xxxx..0x830axxxx`, 7 regs).
- **Live differential (`dumps/cr_diff_1204.json`)**: Captured across confirmed Band 1 collapse (all 3 STAs at MCS 2, `Tx multi-user MPDU counts: 76`, RTS fail `21.9%`) -> `EHT160 -> EHT80 -> EHT160` BW toggle -> confirmed recovery (`2161.3 MBit/s EHT-MCS 10`, delta RTS fail `5.9%`, +0 MU MPDUs):
  - **84 registers**: bit-for-bit identical across all 4 snapshots (`collapsed_a == collapsed_b == healthy_a == healthy_b`), including **all 33 non-RSSI Band 1 PHY/BBP BW-switch registers**, **all 11 Band 1 MAC registers**, and **all 26 non-RRO common MAC/MURU/PFMU/WTBLON/PLE/PSE registers**.
  - **4 volatile PHY AGC/RSSI registers** (`0x831{0..3}03f8`, `0xe0123324..0xe0123340`): normal live RF signal fluctuation in both states.
  - **3 sticky diffs + 2 collapsed-only volatile registers** — all in a single 32-byte window: **`0x820c20e0` and `0x820c20f0..0x820c20fc`**.

### 5.2 Disassembly Proof: `0x820c20e0..0x820c20fc` Are Benign `WF_RRO_TOP` RX BA Debug Readback Windows

Tracing all callers of `0xe00b97bc..0xe00b97f4` (`0x820c20e0/f0/f4/f8/fc`) leads exclusively to `_whRroGetBaSession` (`0xe011a4fa`) and `_whRroCheckRmpSeIdTbl` (`0xe011ae50`, format strings `0xe01505dc`: `halRroGetDbgRdCtrl`, `0xe0150634`: `halRroGetDbgRdat`):

```text
0xe011a504: b7070080   lui a5, 0x80000
0xe011a508: 93870720   addi a5, a5, 0x200       ; 0x80000200 (read strobe + BA session table select)
0xe011a50c: 13551400   srli a0, s0, 0x1         ; index = ((MldId << 3) | TID) >> 1
0xe011a510: 3e95       add a0, a0, a5
0xe011a518: eff089a9   jal 0xe00b97b0           ; sw a0, 0x820c20e0 (WF_RRO_TOP DBG_RD_CTRL)
0xe011a51e: eff0e9a9   jal 0xe00b97bc           ; lw -> 0x820c20e0 (poll bit 31 clear)
0xe011a54e: eff0c9a7   jal 0xe00b97ca           ; even entry: lw 0x820c20f0 (DBG_RDAT0)
0xe011a554: eff049a8   jal 0xe00b97d8           ; even entry: lw 0x820c20f4 (DBG_RDAT1)
0xe011a55c: eff0a9a8   jal 0xe00b97e6           ; odd  entry: lw 0x820c20f8 (DBG_RDAT2)
0xe011a562: eff029a9   jal 0xe00b97f4           ; odd  entry: lw 0x820c20fc (DBG_RDAT3)
```

Live value decoding confirms this 100%:
- **Collapsed (`0x820c20e0 = 0x00000208`)**: `DBG_RD_CTRL` last selected BA-table pair index `8` (sessions `16` & `17`). Even entry `16` (`0x820c20f0 = 0xd7920792`) has `ack_sn = [11:0] = 0x792` and `last_in_sn = [27:16] = 0x792`. Odd entry `17` (`0x820c20f8`) advanced from `0xd9f619f6` (`sn = 0x9f6`) to `0xfa241a24` (`sn = 0xa24`, `+46` RX packets over 2 s).
- **Healthy (`0x820c20e0 = 0x00000205`)**: After BW toggle, `DBG_RD_CTRL` last selected pair index `5` (idle sessions `10` & `11`: `0x80001000 / 0 / 0 / 0`).

### 5.3 Phase 5 Engineering Verdict

- **Zero `#1204`-causal sticky CR diffs** exist across all 93 direct-access Band 1 MAC, Band 1 PHY BW-switch, and common MURU/PFMU/WTBLON registers.
- The sticky `#1204` state therefore lives either in (a) unscanned indirect ROM-CR-table registers (`0x0081c5ee` / `0x0081c67a`, e.g., `whTxRxControl` `(1<<16)|0..1`, `0xe00db498` `0x001f0523`), or (b) non-CR internal MAC/PHY/TXCMD hardware FSM state cleared only by `whTxRxControl(4)` + `0xe00c100e`.
- **Patch recommendation unchanged**: Stage 5.2 empirical silicon evidence reinforces that **Rank 1 (`0xe0134860`: `99 ce -> 39 a8`, u32 `0x77b7ce99 -> 0x77b7a839`, paired with `#1220` Candidate 1A `0xe00fd7a8..0xe00fd7cf`)** is the cleanest, lowest-risk firmware fix.

