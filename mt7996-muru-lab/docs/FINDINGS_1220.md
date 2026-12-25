# Defect A (`openwrt/mt76#1220`) — Mixed EHT/HE MU Group Beamforming & PFMU Tag1 State Analysis

- **Target Firmware**: MediaTek MT7996 WM (`mt7996_wm.bin`, `build_date: 20260721003035`, Andes `RV32IMC` + `XAndesPerf`, little-endian)
- **Analyzed Artifact**: `dumps/mt7996_wm_20260721.elf` (`zword` `binary_id`: `7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b`)
- **Target Host Driver**: OpenWrt `mt76` (`kmod-mt7996e-6.18.66.2026.12.09~d51a5f8f-r28`, upstream commit `d51a5f8f`)
- **Analysis Status**: **Phase 1 & Phase 2 COMPLETE** — all 4 target sites (`muruAddStaRec`, `muruMumAddUser`, `BFSetSuMu`, `BFR_Validate` + PFMU Tag1 parser/writer) verified at exact instruction-byte level.

---

## 1. Host-Side MCU TLV Structures (`openwrt/mt76@d51a5f8f`)

### 1.1 `MCU_WMWA_UNI_CMD(STA_REC_UPDATE)` TLV Ordering (`mt7996/mcu.c:mt7996_mcu_add_sta`)

On `CONN_STATE_CONNECT`, the host driver emits station-record TLVs in strict firmware dependency order:

1. `STA_REC_BASIC` (`0x00`) -> `STA_REC_HDR_TRANS` (`0x2B`) -> `STA_REC_TX_PROC` (`0x08`) -> `STA_REC_HDRT` (`0x28`)
2. `STA_REC_BF` (`0x04`) — sets `tx_mode = MT_PHY_TYPE_EHT_MU (15)` for EHT STAs, `MT_PHY_TYPE_HE_SU (8)` for HE STAs, `MT_PHY_TYPE_VHT (4)` for VHT STAs; leaves `su_mu = 0` (SU).
3. `STA_REC_BFEE` (`0x14`)
4. `STA_REC_HT` (`0x09`) -> `STA_REC_VHT` (`0x0A`) -> `STA_REC_APPS` (`0x0B`) -> `STA_REC_HW_AMSDU` (`0x0F`) -> `STA_REC_HE` / `STA_REC_HE_V2` (`0x0E`/`0x19`) -> `STA_REC_HE_6G` (`0x17`) -> `STA_REC_EHT` (`0x22`)
5. `STA_REC_MURU` (`0x12`) — processed **after** `STA_REC_BF`, `STA_REC_HE`, and `STA_REC_EHT`, triggering `muruAddStaRec` (`0xe00fd636`).

### 1.2 `MT_PHY_TYPE_*` Values (`mt76.h`)

| Enum | Value | Notes |
|---|---:|---|
| `MT_PHY_TYPE_VHT` | `4` (`0x04`) | `mt7996_mcu_sta_bfer_vht` |
| `MT_PHY_TYPE_HE_SU` | `8` (`0x08`) | `mt7996_mcu_sta_bfer_he` (stored in `g_arStaRecBf[wcid].ucTxMode`) |
| `MT_PHY_TYPE_HE_MU` | `11` (`0x0b`) | `prRuStaRec->ucCapMode` for HE STAs |
| `MT_PHY_TYPE_EHT_MU` | `15` (`0x0f`) | `mt7996_mcu_sta_bfer_eht` & `prRuStaRec->ucCapMode` for EHT STAs |

### 1.3 Exact TLV Payload Offsets (`mt76_connac_mcu.h`, all `__packed`)

- **`struct sta_rec_bf`** (`STA_REC_BF = 0x04`, 48 bytes total, **44-byte (`0x2c`) payload matching WM `g_arStaRecBf` stride `0x2c`**):
  - TLV `0x04` / payload `+0x00`: `__le16 pfmu` (`0xffff` = `MT7996_BF_PFMU_NONE`)
  - TLV `0x06` / payload **`+0x02`**: `bool su_mu` (`0`=SU, `1`=MU -> **WM `StaRecBf.fgSU_MU`**)
  - TLV `0x07` / payload `+0x03`: `u8 bf_cap` (`BIT(0)=EBF_MODE`, `BIT(1)=IBF_MODE`)
  - TLV `0x08..0x0b` / payload `+0x04..+0x07`: `sounding_phy`, `ndpa_rate`, `ndp_rate`, `rept_poll_rate`
  - TLV `0x0c` / payload **`+0x08`**: `u8 tx_mode` (`15` for EHT, `8` for HE, `4` for VHT)
  - TLV `0x0d` / payload **`+0x09`**: `u8 ncol` (WM `u1Nc`)
  - TLV `0x0e` / payload **`+0x0a`**: `u8 nrow` (WM `u1Nr`)
  - TLV `0x0f` / payload `+0x0b`: `u8 bw` (`0`=20M, `1`=40M, `2`=80M, `3`=160M, `4`=320M)
  - TLV `0x10..0x19` / payload `+0x0c..+0x15`: `mem_total`, `mem_20m`, `mem[4]` (8 bytes)
  - TLV `0x1a..0x2f` / payload `+0x16..+0x2b`: `smart_ant`, `se_idx`, `auto_sounding`, `ibf_*`, `nrow/ncol_gt_bw80`, `ru_*`, `trigger_{su,mu}`, `ng16_*`, `codebook*`, `he_ltf`, `rsv[3]`
- **`struct sta_rec_muru`** (`STA_REC_MURU = 0x12`, 36 bytes total, 32-byte payload):
  - TLV `0x04` / payload `+0x00`: `cfg.ofdma_dl_en` (unconditionally `1`)
  - TLV `0x05` / payload `+0x01`: `cfg.ofdma_ul_en` (`0`)
  - TLV `0x06` / payload **`+0x02`**: `cfg.mimo_dl_en` (`eht_mu_beamformer || he_mu_beamformer || vht_mu_beamformer || vht_mu_beamformee`)
  - TLV `0x07` / payload **`+0x03`**: `cfg.mimo_ul_en` (`0`)
  - TLV `0x0c..0x1b` / payload `+0x08..+0x17`: `ofdma_dl` (8B), `ofdma_ul` (8B)
  - TLV `0x1c` / payload **`+0x18`**: `mimo_dl.vht_mu_bfee` (copied to WM `g_arMuruStaCap[wcid]+0x4`)
  - TLV `0x1d` / payload `+0x19`: `mimo_dl.partial_bw_dl_mimo`
  - TLV `0x20..0x21` / payload `+0x1c..+0x1d`: `mimo_ul.{full,partial}_ul_mimo`
- **`struct sta_rec_bfee`** (`STA_REC_BFEE = 0x14`, 8 bytes total):
  - TLV `0x04` / payload `+0x00`: `bool fb_identity_matrix`; TLV `0x05` / payload `+0x01`: `bool ignore_feedback`.

---

## 2. Verified Firmware Root-Cause Disassembly (`mt7996_wm_20260721.elf`)

> **ISA Note**: The WM CPU executes RV32IMC plus Andes V5 custom extensions (`XAndesPerf` 32-bit `opcode=0x5b`: `nds.beqc`, `nds.bnec`, `nds.bbc`, `nds.bbs`, `nds.bfoz`, `nds.bfos`, `nds.lea.{h,w,d}`; and 16-bit Andes stack push/pop `0x9000..0x93fc`). Standard RV32IMC instructions below are verified via `zword instructions-at`; Andes custom words are verified via `zword read-native-bytes` and bit-exact decoding.

### 2.1 Site 1 — `muruAddStaRec` (`0xe00fd636..0xe00fd851`, `.wm.reg2_cram0_text`)

- **Sole Caller**: `0xe013545c` (`jal 0xe00fd636`), right after logging `0x022186fc` (`"%s, wlanId = %d, prRuStaRec ucCapMode = %d u1Bw = %d eBand = %d BSS BW = %d\n"` with `%s = 0x0221961c "muruAddStaRec"`).
- **Key Arguments & Resolved Structs**:
  - `a0 -> s1`: `u16 wcid` (`<= 0x43f`)
  - `a1`: `u8 bss_idx` (`<= 0x3b`)
  - `a2 -> s2`: `u8 band_idx` (`0..2`)
  - `s5 = 0x0092e952(wcid)`: `&g_arMuruStaCap[wcid]` (`0xe020a988 + wcid * 8`); `+0x4` = `vht_mu_bfee`, `+0x6` = HE UL MU cap.
  - `s3 = 0x0092e96c(wcid, bss_idx)`: `&g_arMuruBssCfg[bss_idx]` (`0xe027906c + bss_idx * 8`); **`+0x2` = `mimo_dl_en`**, **`+0x3` = `mimo_ul_en`**.
  - `s4`: `prRuStaRec` loaded via `*(u32*)(*(u32*)0x02217324 + (wcid + 0x3cc) * 4 + 4)` (`0xe00fd660..0xe00fd670`).
    - **`0x23(s4) & 0x1f`** (equivalently bits `[28:24]` of `0x20(s4)`): **`prRuStaRec->ucCapMode`** (`4`=VHT, `11`=HE_MU, `15`=EHT_MU).
    - **`0xa4(s4)`** (`u16`): **`prRuStaRec->u2MuCap`** (stored from `0xe(s0)` at `0xe00fd780`).
  - `s0 = 0xe020e708` (`a2 = 0xe020e000`): global MURU manager struct (`g_rMuruMgr`); **`0xe(s0)`** = staging `u16 u2Cap`.

#### Exact Switch & Missing-`break` Fall-Through (`0xe00fd6d6..0xe00fd82f`)

```text
0xe00fd6d6: 37e620e0    lui      a2, 0xe020e
0xe00fd6da: 93078670    addi     a5, a2, 0x708          # a5 = 0xe020e708
0xe00fd6de: 23970700    sh       zero, 0xe(a5)          # g_rMuruMgr.u2Cap = 0
0xe00fd6e2: 83473a02    lbu      a5, 0x23(s4)           # prRuStaRec->ucCapMode byte
0xe00fd6e6: 13048670    addi     s0, a2, 0x708          # s0 = 0xe020e708
0xe00fd6ea: fd8b        andi     a5, a5, 0x1f           # a5 = ucCapMode (5-bit)
0xe00fd6ec: 5bdbb712    nds.beqc a5, 11, 0xe00fd822     # case MODE_HE_MU (11)
0xe00fd6f0: 5bdcf70a    nds.beqc a5, 15, 0xe00fd7a8     # case MODE_EHT_MU (15)
0xe00fd6f4: 8146        li       a3, 0x0                # fgEhtUlMu = 0
0xe00fd6f6: 5bd94712    nds.beqc a5, 4,  0xe00fd828     # case MODE_VHT (4)
0xe00fd6fa: 8147        li       a5, 0x0                # default: fgHeUlMu = 0
0xe00fd6fc: 0148        li       a6, 0x0                # fgEhtDlMu = 0
0xe00fd6fe: 8145        li       a1, 0x0                # fgHeDlMu = 0
0xe00fd700: 0147        li       a4, 0x0                # fgVhtDlMu = 0
0xe00fd702: 33e50501    or       a0, a1, a6             # <-- MERGE POINT (requires a1,a3,a4,a5,a6 init)
...
# Common merge [0xe00fd702..0xe00fd7a6]:
#   if (a1 | a6)          inc DL HE/EHT MU STA count  [band*0x46 + 0xe8c]
#   if (a5 | a3)          inc UL HE/EHT MU STA count  [band*0x46 + 0xe8e]
#   if (a4)               inc DL VHT MU STA count     [band*0x46 + 0xe88]
#   prRuStaRec->u2MuCap (0xa4(s4)) = g_rMuruMgr.u2Cap (0xe(s0))           @ 0xe00fd780
#   if (a3|a6|a4|a1|a5) {
#       if (0xe00fd188(wcid, band, 0xe020e708) == 0 && *(u8*)(0xc(s0)) <= 7)
#           0xe00fd13c(wcid, 1);  // dispatches muruMumAddUser(wcid) @ 0xe00fbe78
#   }

=== case MODE_EHT_MU (15) [0xe00fd7a8..0xe00fd7cd] ===
0xe00fd7a8: 03c82900    lbu      a6, 0x2(s3)            # a6 = cfg.mimo_dl_en
0xe00fd7ac: 63070800    beqz     a6, 0xe00fd7ba
0xe00fd7b0: 93070002    li       a5, 0x20               # BIT(5) = 0x20 (EHT DL MU)
0xe00fd7b4: 0548        li       a6, 0x1                # fgEhtDlMu = 1
0xe00fd7b6: 2317f400    sh       a5, 0xe(s0)            # u2Cap = 0x20
0xe00fd7ba: 83c63900    lbu      a3, 0x3(s3)            # a3 = cfg.mimo_ul_en
0xe00fd7be: 81ca        beqz     a3, 0xe00fd7ce         # <-- FALLS THROUGH TO case 11!
0xe00fd7c0: 8317e400    lh       a5, 0xe(s0)
0xe00fd7c4: 8546        li       a3, 0x1                # fgEhtUlMu = 1
0xe00fd7c6: 93e70708    ori      a5, a5, 0x80           # BIT(7) = 0x80 (EHT UL MU)
0xe00fd7ca: 2317f400    sh       a5, 0xe(s0)            # <-- FALLS THROUGH TO case 11!

=== case MODE_HE_MU (11) [entry 0xe00fd822 -> 0xe00fd7ce..0xe00fd7ff] ===
0xe00fd7ce: 83c52900    lbu      a1, 0x2(s3)            # a1 = cfg.mimo_dl_en
0xe00fd7d2: 81c9        beqz     a1, 0xe00fd7e2
0xe00fd7d4: 8317e400    lh       a5, 0xe(s0)
0xe00fd7d8: 8545        li       a1, 0x1                # fgHeDlMu = 1
0xe00fd7da: 93e72700    ori      a5, a5, 0x2            # BIT(1) = 0x02 (HE DL MU)  <-- DEFECT!
0xe00fd7de: 2317f400    sh       a5, 0xe(s0)            # EHT STA now has u2Cap |= 0x02!
0xe00fd7e2: 83876a00    lb       a5, 0x6(s5)            # HE UL MU cap
0xe00fd7e6: 03873900    lb       a4, 0x3(s3)            # cfg.mimo_ul_en
0xe00fd7ea: f98f        and      a5, a5, a4
0xe00fd7ec: 93f7f70f    andi     a5, a5, 0xff
0xe00fd7f0: 81cb        beqz     a5, 0xe00fd800         # <-- ALSO FALLS THROUGH TO case 4!
0xe00fd7f2: 8317e400    lh       a5, 0xe(s0)
0xe00fd7f6: 93e78700    ori      a5, a5, 0x8            # BIT(3) = 0x08 (HE UL MU)
0xe00fd7fa: 2317f400    sh       a5, 0xe(s0)
0xe00fd7fe: 8547        li       a5, 0x1                # fgHeUlMu = 1

=== case MODE_VHT (4) [entry 0xe00fd828 -> 0xe00fd800..0xe00fd821] ===
0xe00fd800: 03874a00    lb       a4, 0x4(s5)            # mimo_dl.vht_mu_bfee
0xe00fd804: 03852900    lb       a0, 0x2(s3)            # cfg.mimo_dl_en
0xe00fd808: 698f        and      a4, a4, a0
0xe00fd80a: 1377f70f    andi     a4, a4, 0xff
0xe00fd80e: e30a07ee    beqz     a4, 0xe00fd702
0xe00fd812: 0317e400    lh       a4, 0xe(s0)
0xe00fd816: 13671700    ori      a4, a4, 0x1            # BIT(0) = 0x01 (VHT DL MU) <-- ALSO SET ON EHT!
0xe00fd81a: 2317e400    sh       a4, 0xe(s0)
0xe00fd81e: 0547        li       a4, 0x1                # fgVhtDlMu = 1
0xe00fd820: cdb5        j        0xe00fd702

=== case 11 / case 4 entry stubs ===
0xe00fd822: 8146        li       a3, 0x0                # case 11: fgEhtUlMu = 0
0xe00fd824: 0148        li       a6, 0x0                #          fgEhtDlMu = 0
0xe00fd826: 65b7        j        0xe00fd7ce
0xe00fd828: 8147        li       a5, 0x0                # case 4:  fgHeUlMu = 0
0xe00fd82a: 0148        li       a6, 0x0                #          fgEhtDlMu = 0
0xe00fd82c: 8145        li       a1, 0x0                #          fgHeDlMu = 0
0xe00fd82e: c9bf        j        0xe00fd800
```

- **Verified Live RAM Evidence**: In the extracted live CRAM1 snapshot (`dumps/CRAM1.bin`), `g_rMuruMgr` (`0xe020e708`) holds `u2Cap` at offset `+0xe` = **`0x0023`** (`23 00` LE = `0x20 | 0x02 | 0x01`), directly proving that the live EHT client on XR1710G was registered with **EHT DL MU (`0x20`) + HE DL MU (`0x02`) + VHT DL MU (`0x01`)** simultaneously!
- **Per-Capability Queue Insertion (`0xe00fd188`)**: Tests each bit `b` of `prRuStaRec->u2MuCap` (`0xa4(s4)`) with `nds.bbc a5, b, ...` (`0xe00fd22a` bit 0, `0xe00fd290` bit 1, `0xe00fd300` bit 2, `0xe00fd370` bit 3, `0xe00fd3e6` bit 4, `0xe00fd45c` bit 5, ...) and enqueues the STA into each matching `(cap_idx, band_idx)` list inside `g_rMuruMgr` (`0xe020e708 + 0x10 + cap_idx*0x24 + band*0xc`).

---

### 2.2 Site 2 — `muruMumAddUser` (`0xe00fbe78..0xe00fcexx`, `.wm.reg2_cram0_text`)

Dispatched by `0xe00fd13c(wcid, 1)` -> `0xe00fd15e: jal 0xe00fbe78`.

1. **Capability Loop (`0xe00fbf24..0xe00fbf64`, `0xe00fccac..0xe00fccb6`)**:
   - Iterates `i = 0..4` over static capability table `0x02225134`: **`{5, 7, 1, 3, 0}`** (EHT DL MU, EHT UL MU, HE DL MU, HE UL MU, VHT DL MU).
   - At `0xe00fbf58..0xe00fbf64`:
     ```text
     0xe00fbf58: 8357e400    lhu      a5, 0xe(s0)          # g_rMuruMgr.u2Cap
     0xe00fbf5c: b3d79700    srl      a5, a5, s1           # bit s1 = cap_order_tbl[i]
     0xe00fbf60: 5bf40740    nds.bbs  a5, 0, 0xe00fbf68    # enter group formation if bit set
     0xe00fbf64: 6f009054    j        0xe00fccac           # next i
     ```
   - When an EHT client (`u2Cap = 0x22` or `0x23`) joins first, it is placed in the active MU user list (`s0 + 0x154 + cap_idx*0x24 + band*0xc`) for `cap_idx = 5` (EHT DL), **`cap_idx = 1` (HE DL)**, and (if `vht_mu_bfee`) `cap_idx = 0` (VHT DL). No group is formed while it is alone (`0x3c(sp) == 0`).
   - When an HE client (`u2Cap = 0x02` or `0x03`) joins second on the same band, `muruMumAddUser` reaches `cap_idx = 1` (HE DL MU) and finds the existing EHT client already present in the `(cap_idx=1, band)` active user list (`0xe00fc06a: lw a4, 0x15c(a4)` is non-zero).

2. **Pairwise BF Compatibility Check (`0xe00f842e`, called at `0xe00fc884`, `0xe00fcb90`, `0xe00fce46`)**:
   - Checks `0xe00f82a0(cap_idx)` (returns `1` iff `cap_idx ∈ {7, 3}` from `0x0222512c = {0x07, 0x03}`, i.e., UL MU).
   - For DL MU (`cap_idx ∈ {5, 1, 0}`), fetches `g_arStaRecBf[wcid]` via `BFGetStaRecBf` (`0xe00ea5e4`: `0xe0200ddc + wcid * 0x2c`) for both users and **only compares `u1Nr` (`0xa(a0)` at `0xe00f8458` / `0xe00f8490`)** and cumulative NSS <= max TX antennas (`0xe00f84f8`).
   - **Never checks `StaRecBf->ucTxMode` (`+0x08`) or `prRuStaRec->ucCapMode`!** Thus `{EHT, HE}` passes as a valid 2-user **HE DL MU (`cap_idx = 1`)** group.

3. **Group Entry Encoding (`0xe00f8908`, called at `0xe00fc696`, `0xe00fc8e8`, `0xe00fcbde`)**:
   - Stores `s1 = cap_idx` in `g_rMuruMgr+0x4` (`0xe00fbf74: sw s1, 0x4(s0)`).
   - `0xe00f8950..0xe00f8968`: sets `DW0[8] = (cap_idx != 0)` (`1` for HE/EHT, `0` for VHT), encodes user MU IDs into `DW0[13:9]` and `DW0[18:14]`, and registers the mixed `{EHT, HE}` group under `cap_idx = 1` (HE DL MU) via `0xe00f97cc`.

4. **`StaRecBf[wcid].fgSU_MU = 1` Mutation (`0xe00fccba..0xe00fcde8`)**:
   - Once any MU group is created (`0x3c(sp) != 0`), `muruMumAddUser` loops over all 8 MU user slots (`0..7` in `0x304(s0)` bitmask). For every user in `>= 1` group (including **both** the EHT and HE STAs):
     ```text
     0xe00fcd00: 2685        add      a0, zero, s1         # a0 = wcid
     0xe00fcd02: efd03e8e    jal      0xe00ea5e4           # a0 = BFGetStaRecBf(wcid) (&g_arStaRecBf[wcid])
     0xe00fcd06: 61e5        bnez     a0, 0xe00fcdce
     ...
     0xe00fcdce: 83472500    lbu      a5, 0x2(a0)          # a5 = StaRecBf->fgSU_MU
     0xe00fcdd2: b1f3        bnez     a5, 0xe00fcd16       # already MU -> skip
     0xe00fcdd4: 2685        add      a0, zero, s1         # a0 = wcid
     0xe00fcdd6: 8545        li       a1, 0x1              # a1 = 1 (MU)
     0xe00fcdd8: 97408220    auipc    ra, 0x20824
     0xe00fcddc: e780a00d    jalr     ra, 0xda(ra) # 0x920eb2  # BFSetSuMu(wcid, 1)!!
     0xe00fcde0: a545        li       a1, 0x9
     0xe00fcde2: 2685        add      a0, zero, s1
     0xe00fcde4: efe0ceca    jal      0xe00eb290           # updates BF sounding params
     0xe00fcde8: 3db7        j        0xe00fcd16
     ```

---

### 2.3 Site 3 — `BFSetSuMu` (`0x00920eb2..0x00920f43`, `.wm.reg0_ulm1_text`) & Complete Caller Audit

```text
0x00920eb2: 4892        <ANDES16 push>
0x00920eb4: aa84        add      s1, zero, a0             # s1 = wcid
0x00920eb6: ae89        add      s3, zero, a1             # s3 = fgSuMu (0=SU, 1=MU)
...
0x00920ed6: 97907cdf    auipc    ra, 0xdf7c9
0x00920eda: e780e070    jalr     ra, 0x70e(ra) # 0xe00ea5e4  # a0 = BFGetStaRecBf(wcid)
0x00920ede: 2a84        add      s0, zero, a0
...
0x00920eea: 23013501    sb       s3, 0x2(a0)              # g_arStaRecBf[wcid].fgSU_MU = fgSuMu
...
0x00920f04: 97d080df    auipc    ra, 0xdf80d
0x00920f08: e780e09e    jalr     ra, -0x612(ra) # 0xe012d8f2 # HW PFMU Tag1 READ -> sp+0x4
0x00920f0c: 83472400    lbu      a5, 0x2(s0)              # StaRecBf->fgSU_MU
0x00920f10: 8176        lui      a3, 0xfffe0
0x00920f12: 5ba71701    nds.bfoz a4, a5, 0, 17            # insert bit 0 at bit 17 (Tag1.SU_MU)
0x00920f16: 9247        lw       a5, 0x4(sp)              # Tag1.DW0
0x00920f18: fd16        addi     a3, a3, -0x1             # a3 = 0xfffdffff (~BIT(17))
0x00920f1a: f58f        and      a5, a5, a3
0x00920f1c: d98f        or       a5, a5, a4
0x00920f1e: 3ec2        sw       a5, 0x4(sp)
...
0x00920f2e: 97d080df    auipc    ra, 0xdf80d
0x00920f32: e780409c    jalr     ra, -0x63c(ra) # 0xe012d8f2 # HW PFMU Tag1 WRITE back
```

- **Exhaustive Firmware-Wide Caller Audit of `BFSetSuMu` (`0x00920eb2`)** (full scan of `ULM0`, `ULM1`, `CRAM0` for all `jal` and `auipc+jalr` targets):
  1. `0xe00fcdd8` (`muruMumAddUser`): `0xe00fcdd6: 8545  li a1, 0x1` -> **`BFSetSuMu(wcid, 1)`**
  2. `0x00924ff8` (`ULM1` sounding/MU list): `0x00924ff6: 8545  li a1, 0x1` -> **`BFSetSuMu(wcid, 1)`**
  3. `0x00925300` (`ULM1` sounding/MU init): `0x009252fe: 8545  li a1, 0x1` -> **`BFSetSuMu(wcid, 1)`**
- **Verified Fact**: **Zero call sites in the entire firmware ever call `BFSetSuMu(wcid, 0)`!**
- **Teardown Audit (`muruMumDelUser` @ `0xe00fcf24..0xe00fd13b`)**: When the HE client disconnects, `muruMumDelUser` tears down the `{EHT, HE}` group via `0xe00fae12` -> `0xe00fabfa` and removes the HE client from `0x304(s0)`, but **never calls `BFSetSuMu(wcid_eht, 0)`** and never clears `g_arStaRecBf[wcid_eht].fgSU_MU`. The only instruction in CRAM0 that writes `0` to `StaRecBf+0x2` is STA teardown/reset (`0xe013679a: 23810400  sb zero, 0x2(s1)`), which only runs when the EHT client itself disconnects/reassociates.

---

### 2.4 Site 4 — `BFR_Validate` (`0x00923b8c..0x00923d4b`, `.wm.reg0_ulm1_text`) & PFMU Tag1 `LM` Programming

#### PFMU Tag1 `DW0` Bitfield Layout (Verified in `0xe012dcaa`, `0x00923b8c`, `0x00924266`)

| Bits (`Tag1.DW0`) | Field | Encoding / Evidence |
|---:|---|---|
| `[9:0]` | `PFMU_ID` | `0x00923bf8: andi a5, a5, 0x3ff` |
| `[10]` | `Valid` | `0x00923bfe: ori a5, a5, 0x400` |
| `[13:11]` | `DBW` | `slli << 0xb` in `0xe012dcaa` |
| **`[16:14]`** | **`LM` (Link Mode)** | **`1`=HT** (`0xe012dd16: lui 0x4`), **`2`=VHT** (`0xe012dd90: lui 0x8`), **`3`=HE** (`0xe012de14: lui 0xc`, Cat 30 Act 0), **`4`=EHT** (`0xe012df2e: lui 0x10`, Cat 36 Act 0) |
| **`[17]`** | **`SU_MU`** | `0`=SU, `1`=MU; parsed at `0xe012de1a` (HE) / `0xe012df34` (EHT); checked at **`0x00923bc4`** |
| `[20:18]` | `Nr` | Checked at `0x00923bd0..0x00923bd4` against `StaRecBf+0xa` |
| `[23:21]` | `Nc` | Checked at `0x00923be2..0x00923be6` against `StaRecBf+0x9` |

#### `BFR_Validate` Exact Drop Path (`0x00923b8c..0x00923be9`)

```text
# a0 (s1) = prStaRecBf (&g_arStaRecBf[wcid])
# a1 (s2) = prBfrInfo  (raw received BFR Action frame buffer at +0x8)
# a2 (s0) = prPfmuTag1 (28-byte output Tag1 buffer)
0x00923b94: 1d45        li       a0, 0x7                  # RETURN 7 = DROP BFR
0x00923b96: a491        <ANDES16 pop/ret>
...
0x00923bae: 97a080df    auipc    ra, 0xdf80a
0x00923bb2: e780c00f    jalr     ra, 0xfc(ra) # 0xe012dcaa # Parse BFR frame -> Tag1 (sets LM & SU_MU)
...
0x00923bbe: 1c40        lw       a5, 0x0(s0)              # a5 = Tag1.DW0
0x00923bc0: 83c62400    lbu      a3, 0x2(s1)              # a3 = prStaRecBf->fgSU_MU
0x00923bc4: 5ba71745    nds.bfoz a4, a5, 17, 17           # a4 = Tag1.DW0[17] (Tag1.SU_MU)
0x00923bc8: e396e6fc    bne      a3, a4, 0x923b94         # IF fgSU_MU != Tag1.SU_MU -> DROP (return 7)!
0x00923bcc: 83c6a400    lbu      a3, 0xa(s1)              # a3 = prStaRecBf->u1Nr
0x00923bd0: 5ba72751    nds.bfoz a4, a5, 20, 18           # a4 = Tag1.DW0[20:18] (Tag1.Nr)
0x00923bd4: e390e6fc    bne      a3, a4, 0x923b94         # IF Nr mismatch -> DROP (return 7)
0x00923bd8: 0347f100    lbu      a4, 0xf(sp)
0x00923bdc: 19e7        bnez     a4, 0x923bea
0x00923bde: 03c79400    lbu      a4, 0x9(s1)              # a4 = prStaRecBf->u1Nc
0x00923be2: dba7575d    nds.bfoz a5, a5, 23, 21           # a5 = Tag1.DW0[23:21] (Tag1.Nc)
0x00923be6: e367f7fa    bltu     a4, a5, 0x923b94         # IF u1Nc < Tag1.Nc -> DROP (return 7)
...
0x00923d48: 1945        li       a0, 0x6                  # RETURN 6 = VALID
```

- **Downstream HW PFMU Tag1 Programming (`0x00924222..0x00924272`, BFR_Validate caller 2)**:
  - Only executes when `BFR_Validate` returns `6` (`0x00924226: nds.bnec a0, 6, 0x924380`).
  - At `0x0092425e..0x00924272`: extracts `a2 = Tag1.DW0[16:14]` (`Tag1.LM` via `0x00924266: 5b26e640 nds.bfoz a2, a2, 16, 14`) and calls `0xe012da14` to commit the new `Tag1` (including `LM`) and CSI matrix into hardware PFMU.

---

## 3. Complete Verified Causal Chain

1. **EHT client associates alone**: `STA_REC_BF` initializes `g_arStaRecBf[eht]` with `ucTxMode = 15 (EHT_MU)` and `fgSU_MU = 0 (SU)`. `muruAddStaRec` (`0xe00fd636`) switches on `ucCapMode = 15` (`0xe00fd6f0` -> `0xe00fd7a8`), sets `BIT(5) = 0x20` (EHT DL MU), then **falls through with no `break`** into `case 11 (MODE_HE_MU)` at `0xe00fd7ce` (`u2Cap |= 0x02`) and `case 4 (MODE_VHT)` at `0xe00fd800` (`u2Cap |= 0x01` if `vht_mu_bfee`). `0xe00fd188` registers the EHT STA in the `cap_idx = 5` (EHT DL), **`cap_idx = 1` (HE DL)**, and `cap_idx = 0` (VHT DL) lists. Alone, EHT SU sounding writes `PFMU Tag1: LM = 4 (EHT), SU_MU = 0` and eBF operates normally.
2. **HE client associates on the same 5 GHz BSS**: `muruAddStaRec` registers the HE STA with `BIT(1) = 0x02`. `muruMumAddUser` (`0xe00fbe78`) iterates `cap_order_tbl = {5, 7, 1, 3, 0}`; at `cap_idx = 1` (HE DL MU) it finds the EHT STA in the HE DL MU list, passes `0xe00f842e` (which only checks `u1Nr` and antenna count, not `ucTxMode`), creates a bogus mixed `{EHT, HE}` HE DL MU group, and calls **`BFSetSuMu(wcid_eht, 1)`** (`0xe00fcdd8` -> `0x00920eb2`), setting `g_arStaRecBf[eht].fgSU_MU = 1` and `Tag1.SU_MU = 1`.
3. **HE MU sounding corrupts EHT PFMU Tag1 `LM`**: The AP sounds the `{EHT, HE}` group with an HE MU NDPA/NDP. The EHT client replies with an HE MU BFR (Category `30`, Action `0`, `SU_MU = 1`). `0xe012dcaa` parses `LM = 3 (HE), SU_MU = 1`; `BFR_Validate` accepts it (`fgSU_MU 1 == 1`), and `0x00924272` (`0xe012da14`) overwrites the EHT client's hardware PFMU Tag1 from **`LM = 4 (EHT)` -> `LM = 3 (HE)`**.
4. **HE client disconnects -> permanent eBF stall**: `muruMumDelUser` (`0xe00fcf24`) deletes the `{EHT, HE}` group but never calls `BFSetSuMu(wcid_eht, 0)` (no code in firmware ever calls `BFSetSuMu(_, 0)`). Every subsequent EHT SU BFR (Category `36`, `LM = 4`, `SU_MU = 0`) is rejected at **`0x00923bc8: bne a3, a4, 0x923b94`** (`fgSU_MU=1 != Tag1.SU_MU=0`, returns `7`). The hardware PFMU Tag1 stays permanently pinned at `LM = 3 (HE)` while downlink EHT frames require `LM = 4 (EHT)`, stalling hardware eBF until the EHT client disconnects and reconnects.

---

## 4. Minimal Root-Cause Instruction Fix Candidates

### 4.1 Primary Candidate 1A (Recommended): In-Place `break;` in `muruAddStaRec` `case MODE_EHT_MU` (`0xe00fd7a8..0xe00fd7cd`)

- **Strategy**: Rewrite the `38`-byte `case MODE_EHT_MU (15)` body (`0xe00fd7a8..0xe00fd7cd`) in-place using **100% standard RV32IMC** (zero Andes custom opcodes, zero code cave, zero trampoline) so it:
  1. Preserves both EHT DL MU (`BIT(5) = 0x20`) and EHT UL MU (`BIT(7) = 0x80`) verbatim;
  2. Initializes `a1 = 0` (`fgHeDlMu`), `a4 = 0` (`fgVhtDlMu`), and `a5 = 0` (`fgHeUlMu`) required by the merge block at `0xe00fd702`;
  3. Terminates with `c.j 0xe00fd702` (`break;`), preventing fall-through into **both** `case MODE_HE_MU` (`0xe00fd7ce`, bit `0x02`/`0x08`) and `case MODE_VHT` (`0xe00fd800`, bit `0x01`).
- **Control-Flow & Liveness Safety Proof**:
  - Branch target audit across all of `muruAddStaRec` (`0xe00fd636..0xe00fd851`) confirms the **only** external entry into `[0xe00fd7a8..0xe00fd7cd]` is `0xe00fd6f0` (`nds.beqc a5, 15, 0xe00fd7a8`).
  - `case MODE_HE_MU` (`0xe00fd7ce`, entered from `0xe00fd826`) and `case MODE_VHT` (`0xe00fd800`, entered from `0xe00fd82e`) remain **byte-for-byte untouched**.
  - Register liveness at `0xe00fd702`: `a1=0`, `a4=0`, `a5=0`, `a6∈{0,1}` (`mimo_dl_en`), `a3∈{0,mimo_ul_en}` (all downstream checks at `0xe00fd728`/`0xe00fd77c` test only non-zero via `or`+`beqz`); `a2` (`0xe020e000`), `s0` (`0xe020e708`), `s1..s5` are preserved untouched.
  - Pure **EHT + EHT** DL/UL MU-MIMO (`cap_idx = 5, 7`) and pure **HE + HE** DL/UL MU-MIMO (`cap_idx = 1, 3`) remain 100% functional.

#### Exact Patched RV32IMC Instruction Stream (`0xe00fd7a8..0xe00fd7cd`, 38 bytes)

| VAddr | Size | Raw Bytes (LE) | Decoded RV32IMC | Semantics |
|---|---:|---|---|---|
| `0xe00fd7a8` | 2 | `8145` | `c.li a1, 0` | `fgHeDlMu = 0` |
| `0xe00fd7aa` | 2 | `0147` | `c.li a4, 0` | `fgVhtDlMu = 0` |
| `0xe00fd7ac` | 2 | `8147` | `c.li a5, 0` | `u2Cap_tmp = 0` |
| `0xe00fd7ae` | 4 | `03c82900` | `lbu a6, 0x2(s3)` | `a6 = cfg.mimo_dl_en` |
| `0xe00fd7b2` | 4 | `63050800` | `beq a6, zero, 0xe00fd7bc` (`+10`) | skip `0x20` if `!mimo_dl_en` |
| `0xe00fd7b6` | 4 | `93070002` | `addi a5, zero, 0x20` | `u2Cap_tmp = BIT(5)` (EHT DL MU) |
| `0xe00fd7ba` | 2 | `0548` | `c.li a6, 1` | `fgEhtDlMu = 1` |
| `0xe00fd7bc` | 4 | `83c63900` | `lbu a3, 0x3(s3)` | `a3 = cfg.mimo_ul_en` |
| `0xe00fd7c0` | 2 | `99c2` | `c.beqz a3, 0xe00fd7c6` (`+6`) | skip `0x80` if `!mimo_ul_en` |
| `0xe00fd7c2` | 4 | `93e70708` | `ori a5, a5, 0x80` | `u2Cap_tmp \|= BIT(7)` (EHT UL MU) |
| `0xe00fd7c6` | 4 | `2317f400` | `sh a5, 0xe(s0)` | `g_rMuruMgr.u2Cap = u2Cap_tmp` |
| `0xe00fd7ca` | 2 | `8147` | `c.li a5, 0` | `fgHeUlMu = 0` |
| `0xe00fd7cc` | 2 | `1dbf` | `c.j 0xe00fd702` (`-202` / `-0xca`) | `break;` -> common merge point |

#### Exact 32-Bit Aligned CRAM0 Patch Table (`10` Words, `0xe00fd7a8..0xe00fd7cf`)

*(Note: `0xe00fd7cc` upper halfword `0xc583` is the preserved low halfword of `0xe00fd7ce: lbu a1, 0x2(s3)` = `0x0029c583`.)*

| CRAM0 VAddr | Original u32 (LE) | Patched u32 (LE) |
|---|---|---|
| `0xe00fd7a8` | `0x0029c803` | `0x47014581` |
| `0xe00fd7ac` | `0x00080763` | `0xc8034781` |
| `0xe00fd7b0` | `0x02000793` | `0x05630029` |
| `0xe00fd7b4` | `0x17234805` | `0x07930008` |
| `0xe00fd7b8` | `0xc68300f4` | `0x48050200` |
| `0xe00fd7bc` | `0xca810039` | `0x0039c683` |
| `0xe00fd7c0` | `0x00e41783` | `0xe793c299` |
| `0xe00fd7c4` | `0xe7934685` | `0x17230807` |
| `0xe00fd7c8` | `0x17230807` | `0x478100f4` |
| `0xe00fd7cc` | `0xc58300f4` | `0xc583bf1d` |

### 4.2 Evaluated Alternatives (Not Recommended as Primary)

- **Bypassing `BFR_Validate` `SU_MU` check (`0x00923bc8: e396e6fc` -> `nop`)**: Rejected as primary fix. Does not prevent mixed `{EHT, HE}` group formation while the HE client is connected (HE MU sounding and EHT SU sounding would continuously overwrite `Tag1.LM` between `3` and `4`), and weakens validation for legitimate MU-MIMO sessions.
- **Disabling `case 15` branch at `0xe00fd6f0`**: Rejected because it disables EHT DL/UL MU-MIMO (`0x20`/`0x80`) completely rather than fixing the fall-through.
- **Observed Parallel Pattern (`case MODE_HE_MU` -> `case MODE_VHT` fall-through at `0xe00fd7fe` -> `0xe00fd800`)**: Verified directly in disassembly that HE STAs with `vht_mu_bfee == 1` also fall through into VHT DL MU (`BIT(0) = 0x01`). Out of scope for `#1220` (EHT+HE), noted for awareness if an HE+VHT mixed-group issue is ever pursued.

---

## 5. Verified Facts vs. Runtime Hypotheses

- **Verified Facts (directly observed in `mt7996_wm_20260721.elf` / `dumps/` bytes)**:
  - All addresses, raw bytes, RV32IMC/XAndesPerf decodes, struct offsets (`prRuStaRec+0x23/+0xa4`, `g_rMuruMgr+0xe`, `g_arStaRecBf+0x02/+0x08/+0x09/+0x0a`, `Tag1.DW0[16:14]/[17]`), and call graphs in Sections 2–4.
  - Live RAM observation on XR1710G: `g_rMuruMgr.u2Cap` (`0xe020e716`) = `0x0023` (`0x20|0x02|0x01`), confirming EHT fall-through occurs in production.
  - Exhaustive scan confirming zero calls to `BFSetSuMu(wcid, 0)` in `ULM0`/`ULM1`/`CRAM0`.
- **Pending Runtime Verification (after pre-`FW_START` patch deployment)**:
  - Runtime confirmation that Candidate 1A keeps `g_rMuruMgr.u2Cap == 0x0020` for EHT clients, keeps `g_arStaRecBf[eht].fgSU_MU == 0` and `Tag1.LM == 4` when an HE client associates/disconnects on 5 GHz, and preserves `tx_stats` eBF counter growth and EHT downlink throughput.
  - Runtime confirmation that pure EHT+EHT (`>=2` EHT clients) DL MU-MIMO still forms `cap_idx = 5` groups normally (note: if a second EHT client disconnects leaving 1 EHT client with `fgSU_MU == 1` and `LM == 4`, whether single-client EHT MU sounding continues cleanly or also drops EHT SU BFR is a separate follow-up hypothesis outside the mixed EHT/HE `#1220` defect).
