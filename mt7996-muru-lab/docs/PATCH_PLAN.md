# MT7996 WM Firmware & Loader Patch Plan (`PATCH_PLAN.md`)

> **Status**: Phase 1 & Phase 2 COMPLETE — Container Analysis, Pre-`FW_START` Atomic Delivery Architecture, Verified RV32IMC Specifications (`#1220` + `#1204`), Zero-Fuzz `openwrt/mt76@d51a5f8f` Kernel Patches (`patches/0001-*`, `patches/0002-*`), and 100% Green Offline Verification Suite (`tests/`).

---

## 1. `mt7996_wm.bin` Container Structure (Verified Facts)

Target stock binary: `dumps/orig/mt7996_wm.bin`
- **File size**: `2,666,168` bytes (`0x28aeb8`)
- **SHA-256**: `99020e57ff91fdee09b833f9d35f97ff70722d0ef32fa8b02f70c8d3c6f95592`

### 1.1 File Layout

```text
0x000000 .. 0x28ac90  (2,665,616 B)  9 contiguous encrypted region payloads
0x28ac90 .. 0x28ad2c  (      156 B)  Extra ASCII/TLV build metadata block (###...###)
0x28ad2c .. 0x28ae94  (      360 B)  9 x 40-byte struct mt7996_fw_region descriptors
0x28ae94 .. 0x28aeb8  (       36 B)  struct mt7996_fw_trailer (ends with IEEE CRC32)
```

### 1.2 Global Trailer (`0x28ae94`, 36 bytes — `struct mt7996_fw_trailer`)

| Field | Offset | Size | Verified Value |
|---|---:|---:|---|
| `chip_id` | `+0x00` | 1 | `0x16` (MT7996) |
| `eco_code` | `+0x01` | 1 | `0x00` |
| `n_region` | `+0x02` | 1 | `9` |
| `format_ver` | `+0x03` | 1 | `0x02` |
| `format_flag` | `+0x04` | 1 | `0x01` |
| `reserved[2]` | `+0x05` | 2 | `00 00` |
| `fw_ver[10]` | `+0x07` | 10 | `"____000000"` |
| `build_date[15]` | `+0x11` | 15 | `"20260721003035\0"` |
| `crc` (`__le32`) | `+0x20` | 4 | `0x1df04002` — **exact match** to `zlib.crc32(file[0 : size - 4])` |

### 1.3 Region Table (`0x28ad2c`, 9 × 40 bytes — `struct mt7996_fw_region`)

| Region | File Offset | Load Address | Length | `feature_set` | Flags | Entropy | Target Window |
|---:|---:|---:|---:|---:|---|---:|---|
| 0 | `0x000000` | `0x00916400` | `0x021910` (137,488 B) | `0x21` | `ENCRYPT \| OVERRIDE_ADDR` | `7.9988` | ULM1 (entry `override=0x00916400`, `BFR_Validate`) |
| 1 | `0x021910` | `0x00407200` | `0x007fd0` (32,720 B) | `0x01` | `ENCRYPT` | `7.9944` | SRAM |
| 2 | `0x0298e0` | `0xe0088000` | `0x0b3bd0` (736,208 B) | `0x01` | `ENCRYPT` | `7.9997` | CRAM0 (`muruAddStaRec`, `muruMumAddUser`) |
| 3 | `0x0dd4b0` | `0xe013bc00` | `0x0c2fd0` (798,672 B) | `0x01` | `ENCRYPT` | `7.9998` | CRAM0 / CRAM1 |
| 4 | `0x1a0480` | `0xe01fec00` | `0x07cfd0` (511,952 B) | `0x01` | `ENCRYPT` | `7.9997` | CRAM1 |
| 5 | `0x21d450` | `0x0220e800` | `0x01c3d0` (115,664 B) | `0x01` | `ENCRYPT` | `7.9983` | ULM2 |
| 6 | `0x239820` | `0x00404000` | `0x0031d0` (12,752 B) | `0x01` | `ENCRYPT` | `7.9867` | SRAM |
| 7 | `0x23c9f0` | `0xe005c400` | `0x023bd0` (146,384 B) | `0x01` | `ENCRYPT` | `7.9986` | CRAM0 |
| 8 | `0x2605c0` | `0xe0031800` | `0x02a6d0` (173,776 B) | `0x01` | `ENCRYPT` | `7.9990` | CRAM0 |

- All 9 regions have `decomp_crc = decomp_len = decomp_blk_sz = 0`, `key_idx = 0`, `encry_mode = 0`, and `FW_FEATURE_SET_ENCRYPT = 1`.
- Notice that `mt76_connac2_fw_check()` (`mt76_connac_mcu.c:3122`) validates only region bounds against `fw->size - sizeof(*hdr) - n_region * sizeof(*region)` and does not parse the 156-byte metadata gap or `hdr->crc`.

### 1.4 Extra Metadata Block (`0x28ac90..0x28ad2c`, 156 bytes)

Framed by 16-byte `################` header/footer delimiters with inner length `0x00000078` (120 bytes):
- Entry 1 (`len=0x0052`, flags `0x02 0x01`): `t-neptune-main-7990-7992-7993-2443-MT7990_MT7988D_BE13500_MP5_2ADIE-20260721002612`
- Entry 2 (`len=0x001b`, flags `0x01 0x03`): `CMD_VER:0001.0000.0000.0000`

---

## 2. Upstream `openwrt/mt76@d51a5f8f` Firmware Download & MMIO Remap Flow

### 2.1 Call Chain (MT7996-Specific Path)

Important driver fact verified against `openwrt/mt76@d51a5f8f`: MT7996 uses its own **`mt7996_mcu_send_ram_firmware()`** in `mt7996/mcu.c:8317` (not the generic `mt76_connac_mcu_send_ram_firmware()` in `mt76_connac_mcu.c:3156`, which is used by MT7915/MT7921/MT7925):

```text
mt7996_mcu_init()                        [mt7996/mcu.c:8699]
 └─ mt7996_mcu_init_firmware()           [mt7996/mcu.c:8653]
     └─ mt7996_load_firmware()           [mt7996/mcu.c:8460]
         ├─ mt7996_firmware_state(FW_STATE_FW_DOWNLOAD)
         ├─ mt7996_load_patch()          [mt7996/mcu.c:8226]  (ROM patch)
         ├─ mt7996_load_ram()            [mt7996/mcu.c:8406]
         │   ├─ __mt7996_load_ram("WM",  ..., MT7996_RAM_TYPE_WM)
         │   │   ├─ mt76_connac2_fw_check(fw, NULL)
         │   │   └─ mt7996_mcu_send_ram_firmware(dev, hdr, fw->data, MT7996_RAM_TYPE_WM)
         │   │       ├─ for i in 0..8:
         │   │       │   ├─ mt76_connac_mcu_gen_dl_mode(dev, region->feature_set, false)
         │   │       │   ├─ mt76_connac_mcu_init_download(dev, addr, len, mode)   [wait_resp=true]
         │   │       │   └─ __mt76_mcu_send_firmware(dev, FW_SCATTER, ..., 4096)  [wait_resp=false]
         │   │       ├─ >>> [PRIMARY HOTPATCH INJECTION HOOK HERE] <<<
         │   │       └─ mt76_connac_mcu_start_firmware(dev, override=0x00916400, FW_START_OVERRIDE)
         │   ├─ __mt7996_load_ram("DSP", ..., MT7996_RAM_TYPE_DSP)
         │   └─ __mt7996_load_ram("WA",  ..., MT7996_RAM_TYPE_WA)
         ├─ mt7996_firmware_state(FW_STATE_RDY)
         └─ mt76_queue_tx_cleanup(dev, q_mcu[MT_MCUQ_FWDL], false)
```

### 2.2 Critical Hardware Timing Subtlety (`FW_SCATTER` Queue Drain)

In `mcu.c:159`, `__mt76_mcu_send_firmware()` sends each 4 KiB `MCU_CMD(FW_SCATTER)` chunk over `MT_MCUQ_FWDL` with **`wait_resp = false`**.
- For regions `0..7`, the next iteration's `mt76_connac_mcu_init_download()` sends `TARGET_ADDRESS_LEN_REQ` with `wait_resp = true`, implicitly synchronizing the PDA decryption engine.
- For the final region (`i == 8`), returning from `__mt76_mcu_send_firmware()` does **not** guarantee that WFDMA has completed transferring the last TX descriptor or that the PDA engine has flushed its final decrypted words into CRAM0.
- Therefore, the injection hook MUST:
  1. Drain `dev->mt76.q_mcu[MT_MCUQ_FWDL]` via `mt76_queue_tx_cleanup()` until `q->queued == 0` (bounded timeout, e.g., 200 ms); AND
  2. Poll the first expected original word via `mt76_rr()` in a short bounded loop (e.g., up to 50 ms, `usleep_range(500, 1000)`) so any remaining PDA write-buffer flush settles before Phase-A verification begins.

### 2.3 MMIO Address Translation (`mt76_rr` / `mt76_wr`)

Verified against `mt7996/mmio.c:170-434` and `mt7996/regs.h:698-722`:
- `SRAM` (`0x00400000..0x0040ffff`): matched directly by `mt7996_reg_map[]` (`mapped = 0x80000`).
- `ULM0/1/2` (`0x00800000+`, `0x00900000+`, `0x02200000+`) and `CRAM0/1` (`0xe0000000..0xe027bfff`): fall through `__mt7996_reg_addr()` and `__mt7996_reg_remap_addr()` (since `< MT_CBTOP2_PHY_START = 0xf0000000`) into **`mt7996_reg_map_l2()`** (`HIF_REMAP_L2 = 0x1b4`, 4 KiB window at `HIF_REMAP_BASE_L2 = 0x1000`), serialized under `spin_lock_bh(&dev->reg_lock)`.
- **Strict 32-bit alignment rule**: All `mt76_rr()` / `mt76_wr()` accesses MUST be 4-byte aligned (`(addr & 3) == 0`). Because RV32IMC compressed 16-bit instructions and 32-bit instructions may begin at `addr % 4 == 2`, any instruction patch is compiled into a minimal set of 32-bit aligned `(addr, orig_u32, patched_u32)` entries covering all touched 4-byte words while preserving untouched adjacent halfwords.

---

## 3. Primary Patch Delivery Mechanism: Pre-`FW_START` Atomic CRAM/ULM Hotpatch

### 3.1 Design Overview

A small, self-contained, auditable helper `mt7996_mcu_apply_wm_hotpatch(dev, hdr)` invoked inside `mt7996_mcu_send_ram_firmware()` immediately after the region download loop finishes and **before** `mt76_connac_mcu_start_firmware(&dev->mt76, override, option)` starts the WM RISC-V CPU.

### 3.2 Safety Invariants

1. **Strict Target Gate**:
   - Only runs when `type == MT7996_RAM_TYPE_WM` and `is_mt7996(&dev->mt76)`.
   - Verifies `hdr->chip_id == 0x16`, `memcmp(hdr->fw_ver, "____000000", 10) == 0`, and `memcmp(hdr->build_date, "20260721003035", 14) == 0`.
   - On any firmware upgrade/mismatch: logs one `dev_info()` line ("WM build mismatch, skipping hotpatch") and boots the unmodified firmware normally. Zero brick risk.
2. **Independent Feature Bitmask Kill-Switch**:
   - `static unsigned int wm_hotpatch_mask = 0x3;` (default adjusted in Phase 2 to match verified patch set)
   - `module_param(wm_hotpatch_mask, uint, 0644);`
   - `BIT(0)` = Defect A (`#1220` EHT/HE MU group fix), `BIT(1)` = Defect B (`#1204` DL OFDMA RA fix), `0` = completely bypassed. Allows instant A/B testing or rollback via `/etc/modules.d/mt7996e` without recompiling the kmod.
3. **Two-Phase Atomic Pre-Check & Readback Commit (Per Patch Group)**:
   - **Phase A (Read-Only Verify)**: For every `(addr, orig, patched)` entry in the group, verify `(addr & 3) == 0` and `mt76_rr(dev, addr) == orig`. If **any** word mismatches, abort the group **before writing a single word**, emit `dev_warn()` with `addr/expected/actual`, and continue with stock bytes.
   - **Phase B (Write + Readback Verify)**: Only after 100% of `orig` words match, execute `mt76_wr(dev, addr, patched)` followed immediately by `rb = mt76_rr(dev, addr)`. If `rb != patched`, roll back all previously written words in that group to `orig` via `mt76_wr()`, log `dev_err()`, and leave stock bytes intact.
4. **I-Cache / D-Cache Coherency Guarantee**:
   - Because `mt76_connac_mcu_start_firmware()` has not yet been issued, the WM Andes RISC-V CPU is still executing out of ROM in `FW_STATE_FW_DOWNLOAD` and has never fetched instructions or data from the newly downloaded ULM1/CRAM0/CRAM1 regions. Therefore, no stale instruction-cache lines exist and no runtime race with WM execution is possible.

---

## 4. Fallback & Complementary Mechanisms

### 4.1 Complementary Driver Knob: `dl_ofdma` (`mt7996/mcu.c`)

In upstream `openwrt/mt76@d51a5f8f`, `mt7996_mcu_sta_muru_tlv()` (`mt7996/mcu.c:3375`) hardcodes:
```c
muru->cfg.ofdma_dl_en = true;
```
We provide a clean complementary knob following the existing `sr_scene_detect` convention (`mt7996/mcu.c:107`):
```c
static bool dl_ofdma = true;
module_param(dl_ofdma, bool, 0644);
MODULE_PARM_DESC(dl_ofdma, "Enable DL OFDMA in STA_REC_MURU");
```
And inside `mt7996_mcu_sta_muru_tlv()`:
```c
muru->cfg.ofdma_dl_en = dl_ofdma;
```
- **Role**: Provides an immediate runtime/boot fallback (`dl_ofdma=0`) for `#1204` isolation and A/B testing (writable at `/sys/module/mt7996e/parameters/dl_ofdma` for newly associating stations, or persistent in `/etc/modules.d/mt7996e`), while leaving DL OFDMA enabled (`true`) by default when the WM firmware root-cause fix is active.
- **Limitation**: Disabling `dl_ofdma` avoids `#1204` by sacrificing multi-user DL OFDMA entirely, and does **not** fix `#1220` (mixed EHT/HE MU beamforming PFMU Tag1 state defect).

### 4.2 Evaluation of Unencrypted Region Download (`feature_set = 0x00` Repacked `mt7996_wm.bin`)

**Verdict: REJECTED as primary or fallback delivery mechanism.**

| Evaluation Dimension | Analysis (Facts vs. Hardware Constraints) |
|---|---|
| **Hardware ROM / eFuse Policy** | `mt76_connac_mcu_gen_dl_mode()` (`mt76_connac_mcu.h:2007`) translates `FW_FEATURE_SET_ENCRYPT` into `DL_MODE_ENCRYPT \| DL_MODE_RESET_SEC_IV` in `TARGET_ADDRESS_LEN_REQ`. On production Connac3 silicon with Secure Boot / PDA eFuses blown, the MT7996 ROM bootloader can enforce encrypted-only download and reject `DL_MODE_ENCRYPT=0` (`Download request failed` or hang before `FW_STATE_RDY`). Whether a specific retail XR1710G sample has that eFuse blown is unverified without a risky live boot failure. |
| **Live-Dump `.data`/`.bss` Contamination** | Plaintext memory extracted from a running router (`regidx`/`regval` post-boot) reflects **mutated runtime state** (initialized locks, STA tables, heap pointers, dynamic calibration/state flags inside `SRAM`/`CRAM`/`ULM`), NOT clean cold-boot initializers. Repacking a post-boot dump into a plaintext `mt7996_wm.bin` risks boot-time crashes or silent state corruption. |
| **Blob Maintenance & Licensing** | Shipping a 2.66 MiB modified proprietary firmware binary forks upstream `mt7996-firmware`, creates redistribution/licensing friction, and breaks silently when OpenWrt updates the firmware package. |
| **Comparison vs. Pre-`FW_START` MMIO Patch** | Letting the hardware PDA engine decrypt the **untouched stock `mt7996_wm.bin`** guarantees pristine initial RAM for all 2.66 MiB while our ~60-line C hook modifies only the exact verified `.text` instruction words with `build_date` + `orig` guards and instant rollback. |

---

## 5. Phase 2 Verified Firmware Patch Specifications (`patches/`)

Both patches reside in `.wm.reg2_cram0_text` (`mt7996_wm.bin` region 2: `0xe0088000..0xe013bbd0`), are separated by `0x37090` bytes (`0xe0134860 - 0xe00fd7d0`, zero overlap), use **100% standard RV32IMC** (zero Andes custom opcodes, zero code cave, zero trampoline), and are independently toggleable via `wm_hotpatch_mask`.

### 5.1 Patch Group 0 (`BIT(0)` — `openwrt/mt76#1220`, `patches/patch_1220_eht_muru.json`)

- **Target Function**: `muruAddStaRec` (`0xe00fd636`), `case MODE_EHT_MU (15)` (`0xe00fd7a8..0xe00fd7cd`, 38 bytes)
- **Root Cause (`docs/FINDINGS_1220.md`, Gate 2 PASS)**: Missing `break;` at `0xe00fd7be`/`0xe00fd7ca` falls through into `case MODE_HE_MU` (`0xe00fd7ce`, setting `BIT(1)=0x02`) and `case MODE_VHT` (`0xe00fd800`, setting `BIT(0)=0x01`), causing EHT STAs to pair into mixed `{EHT, HE}` HE DL MU groups (`muruMumAddUser` -> `BFSetSuMu(wcid, 1)`), permanently stalling EHT eBF (`Tag1.LM=3`, `BFR_Validate` drops Cat 36 SU BFRs at `0x00923bc8`).
- **Fix (Candidate 1A)**: In-place 38-byte RV32IMC rewrite preserving EHT DL MU (`0x20`) and EHT UL MU (`0x80`), initializing `a1=a4=a5=0` for the merge block at `0xe00fd702`, and terminating with `c.j 0xe00fd702` (`-202` / `-0xca`, `1d bf`).

| VAddr | Size | Original RV32IMC | Patched RV32IMC | Bytes (LE) |
|---|---:|---|---|---|
| `0xe00fd7a8` | 2 | `lbu a6, 2(s3)` (4B) | `c.li a1, 0` | `81 45` |
| `0xe00fd7aa` | 2 | *(hi16 of above)* | `c.li a4, 0` | `01 47` |
| `0xe00fd7ac` | 2 | `beq a6, zero, +14` (4B) | `c.li a5, 0` | `81 47` |
| `0xe00fd7ae` | 4 | *(hi16 + lo16)* | `lbu a6, 2(s3)` | `03 c8 29 00` |
| `0xe00fd7b2` | 4 | *(hi16 + c.li)* | `beq a6, zero, 0xe00fd7bc (+10)` | `63 05 08 00` |
| `0xe00fd7b6` | 4 | `sh a5, 14(s0)` | `addi a5, zero, 32` | `93 07 00 02` |
| `0xe00fd7ba` | 2 | `lbu a3, 3(s3)` (4B) | `c.li a6, 1` | `05 48` |
| `0xe00fd7bc` | 4 | *(hi16 + c.beqz)* | `lbu a3, 3(s3)` | `83 c6 39 00` |
| `0xe00fd7c0` | 2 | `lh a5, 14(s0)` (4B) | `c.beqz a3, 0xe00fd7c6 (+6)` | `99 c2` |
| `0xe00fd7c2` | 4 | *(hi16 + c.li)* | `ori a5, a5, 128` | `93 e7 07 08` |
| `0xe00fd7c6` | 4 | `ori a5, a5, 128` | `sh a5, 14(s0)` | `23 17 f4 00` |
| `0xe00fd7ca` | 2 | `sh a5, 14(s0)` (4B) | `c.li a5, 0` | `81 47` |
| `0xe00fd7cc` | 2 | *(hi16 of above)* | `c.j 0xe00fd702 (-202)` | `1d bf` |

**Aligned 32-Bit CRAM0 Word Table (`mt7996_wm_patch_1220[]`, 10 words; upper halfword `0xc583` at `0xe00fd7ce` preserved intact)**:

| CRAM0 VAddr | Original u32 | Patched u32 |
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

- **Liveness & Control-Flow Proof**: Sole branch targeting `[0xe00fd7a8..0xe00fd7cd]` across `muruAddStaRec` is `0xe00fd6f0` (`nds.beqc a5, 15, 0xe00fd7a8`). At `0xe00fd702`, `a1=0`, `a4=0`, `a5=0`, `a6 ∈ {0,1}`, `a3 = mimo_ul_en` (all merge checks at `0xe00fd702`/`0xe00fd728`/`0xe00fd74e`/`0xe00fd770..0xe00fd784` test only non-zero); `a2`, `s0..s5` preserved untouched. Pure EHT+EHT and HE+HE MU-MIMO remain intact.

### 5.2 Patch Group 1 (`BIT(1)` — `openwrt/mt76#1204`, `patches/patch_1204_dl_ofdma.json`)

- **Target Function**: `muruSetBandCap` (`0xe013482a`), DL OFDMA one-way latch entry (`0xe0134860..0xe0134861`, 2 bytes)
- **Root Cause (`docs/FINDINGS_1204.md`)**: `muruStaRecUpdate` (`0xe013507e`) calls `0xe013482a`, which one-way latches `fgDlOfdmaEn[band]` (`prMuruCtrl+0x4273`) and `fgDlOfdmaCap[band]` (`prMuruCtrl+0x49d7`) to `1` whenever `STA_REC_MURU.cfg.ofdma_dl_en != 0`. Multi-user DL OFDMA (`CMDRPT-TX` Type 9 `02ff`) wedges MAC/PHY/TXCMD hardware state into ~27–28% RTS/BA failure (causing HERA RA to collapse all stations on the radio to MCS 1–2 until `rlmPhySetChannel` executes a full BW-change hardware reset at `0xe00a4ce6`).
- **Fix (Option 2A)**: Replace `0xe0134860: 99 ce` (`c.beqz a3, 0xe013487e (+30)`) with `39 a8` (`c.j 0xe013487e (+30)`).

| CRAM0 VAddr | Original u32 | Patched u32 | Before -> After RV32IMC |
|---|---|---|---|
| `0xe0134860` | `0x77b7ce99` | `0x77b7a839` | `c.beqz a3, 0xe013487e (+30)` -> `c.j 0xe013487e (+30)` (preserves upper halfword `0x77b7` of `lui a5, 0x2217`) |

- **Liveness & Closure Proof**: `0xe0134860` is the existing zero-skip branch to `0xe013487e` (where only `a0` and `a4` are live; `a1/a2/a3` are dead and `a5` is overwritten at `0xe0134880`). Keeping both `fgDlOfdmaEn[0..2]` and `fgDlOfdmaCap[0..2]` at `0` blocks STA-count restore (`0xe0136666`), DL OFDMA pairing (`0xe011620e`), SPL (`0x00930262`), and RU tone-plan allocation (`0x00936188 -> 0x00933890 -> 0x00936456`) even while `fgDlMimoEn[band] == 1` (preserving DL MU-MIMO, UL OFDMA/MU-MIMO, and all SU paths).

### 5.3 Kernel Patch Series (`patches/`)

Both unified diffs target `openwrt/mt76` commit `d51a5f8f` (`mt7996/mcu.c`) and apply sequentially with **zero fuzz**:
1. `patches/0001-mt7996-wm-muru-hotpatch.patch` — Pre-`FW_START` atomic CRAM0 hotpatch engine (`wm_hotpatch_mask` default `0x3`, `chip_id=0x16` + `fw_ver="____000000"` + `build_date="20260721003035"` guard, `MT_MCUQ_FWDL` drain, 50 ms PDA settle poll, Phase-A read-only verify across all words, Phase-B write + readback verify with automatic rollback).
2. `patches/0002-mt7996-dl-ofdma-knob.patch` — Complementary `dl_ofdma` bool `module_param` (default `true`) wired to `muru->cfg.ofdma_dl_en` in `mt7996_mcu_sta_muru_tlv()` for host-side A/B testing (`wm_hotpatch_mask=1 dl_ofdma=0` vs `wm_hotpatch_mask=3 dl_ofdma=1`).

---

## 6. Offline Verification Suite & Rollback Criteria

### 6.1 Offline Verification Suite (`tests/`)

Run locally with `pytest -v tests/`:
- `tests/test_container.py`: Verifies `dumps/orig/mt7996_wm.bin` SHA-256, trailer fields, IEEE CRC-32 (`0x1df04002`), all 9 regions' load addresses/lengths/flags/entropy, and the 156-byte metadata block.
- `tests/test_rv32imc.py`: Validates RV32I/M/C instruction encoder/decoder round-trips, signed branch displacement math (`B`/`J`/`CB`/`CJ` edge cases & range rejection), and verified live spot-read anchors from `docs/ARCHITECTURE.md`.
- `tests/test_patches.py`: Validates `dumps/mt7996_wm_20260721.elf` anchors, 16-bit-to-32-bit word synthesis math, every Phase-2 `patches/*.json` specification against the ELF and container bounds, before/after RV32IMC disassembly diffs, and 1:1 correspondence with the C word tables and safety guards in `patches/*.patch`.

### 6.2 Deployment & Rollback Criteria

1. **Immediate Runtime Rollback (No Reflash / No Recompile)**:
   - Set `options mt7996e wm_hotpatch_mask=0` (and optionally `dl_ofdma=0`) in `/etc/modules.d/mt7996e`, then reload `mt7996e` or reboot.
2. **Package-Level Rollback**:
   - Reinstall the stock `kmod-mt7996e` package (`apk` / `opkg`) without touching `mt7996_wm.bin` (which remains completely unmodified).
3. **Automatic Fail-Safe Rollback**:
   - Any firmware update changing `build_date` (`!= "20260721003035"`) or altering any target word automatically skips hotpatching and boots stock firmware cleanly.
4. **Live Acceptance / Abort Triggers**:
   - Abort & roll back immediately if: `dmesg` reports any `WM hotpatch` pre-check/readback mismatch, `FW_STATE_RDY` times out, any radio fails to bring up AP BSS, or regression appears in MCS/RTS failure/BA-miss telemetry.
