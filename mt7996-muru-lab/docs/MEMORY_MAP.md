# MT7996 WM Firmware Memory Map (`20260721003035`)

## 1. Extraction Provenance & Verification

- **Source firmware container**: `dumps/orig/mt7996_wm.bin` (`2,666,168` bytes, SHA256 `99020e57ff91fdee09b833f9d35f97ff70722d0ef32fa8b02f70c8d3c6f95592`)
  - Parsed trailer: `chip_id=0x16`, `eco=0`, `n_region=9`, `format_ver=2`, `format_flag=1`, `fw_ver="____000000"`, `build_date="20260721003035"`, `crc=0x1df04002`.
- **Extraction method**: Read-only 32-bit aligned reads via `/sys/kernel/debug/ieee80211/phy0/mt76/{regidx,regval}` on `root@192.168.3.1` using freestanding static aarch64 reader [`scripts/mt76_regdump.c`](../scripts/mt76_regdump.c) orchestrated by [`scripts/extract_wm.py`](../scripts/extract_wm.py).
  - Total extracted: `3,850,240` bytes across all 6 verified `mt7996_coredump_get_mem_layout()` windows in `13.62 s` (`276.1 KiB/s`).
  - Hardware safety: Strictly `O_RDONLY` on `regval`; never touched `ple_info`, `pse_info`, `twt_stats`, `fw_wm_info`, or `rdd_monitor`; router temporary `/tmp/mt76_regdump` removed and verified absent.
- **Packaged ELF**:
  - Workspace path: `dumps/mt7996_wm_20260721.elf` (`3,854,328` bytes)
  - Staged `zword` path: `/root/zword/samples/mt7996-muru/mt7996_wm_20260721.elf`
  - SHA256: `7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b`
  - `zword` store `binary_id`: `7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b`
  - `zword` strings `index_id`: `542caa715d692100028f1ea48885f0081c3dba436786caebc62316ead9943b42` (`11,342` strings indexed, `0` warnings)

## 2. Live & ELF Anchor Verification

All 8 spot-read anchor words from `docs/ARCHITECTURE.md` matched verbatim during live pre-extraction verification, in the raw RAM dumps, in the packaged ELF, and via `zword read-native-bytes`:

| Anchor Range | Expected Words (LE u32) | Live / Dump / ELF Status | Section & ELF File Offset |
|---|---|---|---|
| `0xe00fd630..0xe00fd647` | `0x45019782 0x92c89324 0x893284aa 0x1097c62e 0x80e72083 0x45b23140` | **EXACT MATCH** | `.wm.reg2_cram0_text` (`file+0x22e630`) |
| `0x00923bc8..0x00923bcf` | `0xfce696e3 0x00a4c683` | **EXACT MATCH** | `.wm.reg0_ulm1_text` (`file+0x0dcbc8`) |

## 3. Raw On-Chip RAM Window Dumps (`dumps/*.bin`)

All 6 contiguous `mt7996_mem_regions` windows were extracted and recorded in `dumps/SHA256SUMS`:

| File | Base VAddr | End VAddr (Excl.) | Size | SHA256 |
|---|---|---|---:|---|
| `dumps/SRAM.bin` | `0x00400000` | `0x00468000` | `0x068000` (`425,984`) | `68a71b91bae1d2fbe3075e7f03c59dbcfba45c26c50df2988172d0b0bd8896bd` |
| `dumps/ULM0.bin` | `0x00800000` | `0x00850000` | `0x050000` (`327,680`) | `cb1fccc3f6a15efdb38aa0c34af7f151f20bdccea7b6c9d6c9dac7f7a01ee76e` |
| `dumps/ULM1.bin` | `0x00900000` | `0x00938000` | `0x038000` (`229,376`) | `108e026a6d79d6cf23c0bb67603093dae2136cc2ce8bfd332da89855619e9c24` |
| `dumps/ULM2.bin` | `0x02200000` | `0x02240000` | `0x040000` (`262,144`) | `fbcdc847570594a57fe46016e5ccf01a1c4245a472aa6159e04a43edfcbf53b6` |
| `dumps/CRAM0.bin` | `0xe0000000` | `0xe0160000` | `0x160000` (`1,441,792`) | `8431c3a8ccbe9a7436d10438efb5786b48d238ab1b1cbbf1124c60fd19bfcd67` |
| `dumps/CRAM1.bin` | `0xe0160000` | `0xe027c000` | `0x11c000` (`1,163,264`) | `3cc64682dab25302e6e3b1cbf19b6d7501c1999d7cb17350ade87201e3a37705` |

## 4. Packaged ELF Layout (`dumps/mt7996_wm_20260721.elf`)

- **ELF Header**: `ELF32`, little-endian (`ELFDATA2LSB`), `ET_EXEC`, `EM_RISCV` (`243`), `e_entry = 0x00916400` (`reg0` `FW_FEATURE_OVERRIDE_ADDR`), `e_flags = 0x00000001` (`EF_RISCV_RVC`, soft-float ABI).
- **Segment Structure**: `17` strictly non-overlapping `PT_LOAD` segments sorted by ascending `p_vaddr` (`p_align = 0x1000`, with `p_offset % 0x1000 == p_vaddr % 0x1000` for every segment):
  - All **9 exact `mt7996_wm.bin` loadable regions** are preserved verbatim as dedicated 1-to-1 `PT_LOAD` segments (exact `p_vaddr` and `p_filesz == p_memsz`).
  - **8 complementary non-overlapping RAM/ROM windows** (`ULM0` on-chip ROM, `ULM1` ROM patch, `ULM2` low/high, `SRAM` low/high, `CRAM0` low/gap) are mapped as separate segments so calls to ROM helpers (`0x0080xxxx`, `0x0081acxx`), ROM patch hooks (`0x0090xxxx`), and DLM/SRAM/CRAM globals resolve cleanly in `zword`.
  - Tiny 48-byte (`0x30`) inter-region alignment/crypto-trailer gaps (`0x004071d0`, `0xe013bbd0`, `0xe01febd0`) and small tail pads (`0x00937d10..0x00938000`, `0xe005bed0..0xe005c400`, `0xe027bbd0..0xe027c000`) are omitted from `PT_LOAD` (still preserved verbatim in the raw `dumps/*.bin` dumps).

### 4.1 Complete `PT_LOAD` / Section Map

| Phdr | Source | Section Name | VAddr Start | VAddr End | Size | File Offset | Flags | Empirical Content / Role |
|---:|---|---|---|---:|---:|---:|---|---|
| 0 | `ram` | `.ram.sram_lo` | `0x00400000` | `0x00404000` | `0x004000` | `0x001000` | `RW-` | Low SRAM runtime data (`92.7%` non-zero) |
| 1 | **`reg6`** | `.wm.reg6_sram_init` | `0x00404000` | `0x004071d0` | `0x0031d0` | `0x005000` | `RW-` | `mt7996_wm.bin` reg 6 (`feat=0x01`); zeroed on chip post-boot (`0.0%` non-zero) |
| 2 | **`reg1`** | `.wm.reg1_sram_init` | `0x00407200` | `0x0040f1d0` | `0x007fd0` | `0x008200` | `RW-` | `mt7996_wm.bin` reg 1 (`feat=0x01`); zeroed on chip post-boot (`0.0%` non-zero) |
| 3 | `ram` | `.ram.sram_hi` | `0x0040f1d0` | `0x00468000` | `0x058e30` | `0x0101d0` | `RW-` | High SRAM runtime buffers/tables (`94.9%` non-zero) |
| 4 | `ram` | `.ram.ulm0_rom` | `0x00800000` | `0x00850000` | `0x050000` | `0x069000` | `R-X` | On-chip WM ROM (`cos_task_rom.c`, `intrCtrl_rom.c`, `sys_api_rom.c`, `1,942` `c.ret`) |
| 5 | `ram` | `.ram.ulm1_rompatch` | `0x00900000` | `0x00916400` | `0x016400` | `0x0b9000` | `R-X` | On-chip ROM patch (`sys_patch_mcu.c`, `Feature_Patch_init`, `105` `c.ret`) |
| 6 | **`reg0`** | `.wm.reg0_ulm1_text` | `0x00916400` | `0x00937d10` | `0x021910` | `0x0cf400` | `R-X` | `mt7996_wm.bin` reg 0 (`feat=0x21 OVERRIDE_ADDR`); entry `0x00916400`, ULM1 hot `.text` (`BFR_Validate @ 0x00923bc8`, `281` `c.ret`) |
| 7 | `ram` | `.ram.ulm2_lo` | `0x02200000` | `0x0220e800` | `0x00e800` | `0x0f1000` | `RW-` | ULM2 low DLM globals (`EMIFWLOG`, `timesync`, sleep state `0x02208298`) |
| 8 | **`reg5`** | `.wm.reg5_ulm2_data` | `0x0220e800` | `0x0222abd0` | `0x01c3d0` | `0x0ff800` | `RW-` | `mt7996_wm.bin` reg 5 (`feat=0x01`); ULM2 `.rodata`/`.data` (`muruAddStaRec`, `muruMumAddUser`, `OFDMA`, `TxcmdDepot` strings & tables) |
| 9 | `ram` | `.ram.ulm2_hi` | `0x0222abd0` | `0x02240000` | `0x015430` | `0x11bbd0` | `RW-` | ULM2 high DLM runtime BSS/heap/stack (`18.9%` non-zero) |
| 10 | `ram` | `.ram.cram0_lo` | `0xe0000000` | `0xe0031800` | `0x031800` | `0x131000` | `RW-` | CRAM0 low runtime data (`0xcc221101` header, `35.3%` non-zero) |
| 11 | **`reg8`** | `.wm.reg8_cram0_text` | `0xe0031800` | `0xe005bed0` | `0x02a6d0` | `0x162800` | `R-X` | `mt7996_wm.bin` reg 8 (`feat=0x01`); CRAM0 lower `.text` (`225` `c.ret`) |
| 12 | **`reg7`** | `.wm.reg7_cram0_data` | `0xe005c400` | `0xe007ffd0` | `0x023bd0` | `0x18d400` | `RW-` | `mt7996_wm.bin` reg 7 (`feat=0x01`); CRAM0 `.rodata`/`.data` (`WFSUBMIT9`, `WFDUMPCR`, LUTs) |
| 13 | `ram` | `.ram.cram0_gap` | `0xe007ffd0` | `0xe0088000` | `0x008030` | `0x1b0fd0` | `RW-` | CRAM0 inter-region window (`98.3%` non-zero) |
| 14 | **`reg2`** | `.wm.reg2_cram0_text` | `0xe0088000` | `0xe013bbd0` | `0x0b3bd0` | `0x1b9000` | `R-X` | `mt7996_wm.bin` reg 2 (`feat=0x01`); CRAM0 main Wi-Fi `.text` (`muruAddStaRec @ 0xe00fd636`, `muruMumAddUser @ 0xe00fbe78`, `2,293` `c.ret`) |
| 15 | **`reg3`** | `.wm.reg3_cram_rodata` | `0xe013bc00` | `0xe01febd0` | `0x0c2fd0` | `0x26cc00` | `RW-` | `mt7996_wm.bin` reg 3 (`feat=0x01`, spans CRAM0/CRAM1); `.rodata` (`0xe013bc00..~0xe015bxxx`, `1,761` strings incl. `wsys_init.c`, `PFMU`, `UniCmd*`) + `.data`/tables |
| 16 | **`reg4`** | `.wm.reg4_cram1_data` | `0xe01fec00` | `0xe027bbd0` | `0x07cfd0` | `0x32fc00` | `RW-` | `mt7996_wm.bin` reg 4 (`feat=0x01`); CRAM1 `.data`/BSS/tables (`g_arDfsCalStatus`) |

### 4.2 Notable Observations on Memory Regions

1. **Zeroed SRAM regions (`reg6` `0x00404000..0x004071d0`, `reg1` `0x00407200..0x0040f1d0`)**:
   - Both regions read as all zeros (`0x00000000`) on live chip after boot, while adjacent SRAM (`0x00400000..0x00404000`, the 48-byte `0x004071d0..0x00407200` gap, and `0x0040f1d0..0x00468000`) is `92–98%` non-zero. These two regions are exact firmware init/bootstrap sections cleared post-boot (or zero-initialized buffers); they are still mapped at their exact `mt7996_wm.bin` `PT_LOAD` bounds.
2. **Entrypoint (`0x00916400`)**:
   - `reg0` carries `FW_FEATURE_OVERRIDE_ADDR` (`0x21`). `0x00916400` executes `auipc t0, 0x1; addi t0, t0, 0x478; jr t0` -> `0x00917878`, which calls ROM hooks via pointers at `0x0081ac7c..0x0081ac84`, runs the ULM2 copy helper at `0x0091640a`, and calls into `.wm.reg2_cram0_text` (`0xe008809a`, `0xe00880bc`, `0xe008898e`, `0xe00aaab2`).
3. **Key String Anchors in `zword`**:
   - `muruAddStaRec`: `0x0221961c` (`.wm.reg5_ulm2_data`)
   - `muruMumAddUser`: `0x0221c8dc` (`.wm.reg5_ulm2_data`)
   - `DL OFDMA: %u\n`: `0x02217cd8` (`.wm.reg5_ulm2_data`)
   - `UL OFDMA: %u\n`: `0x02217ce8` (`.wm.reg5_ulm2_data`)
   - `PFMU` log strings: `0xe014a015`, `0xe014a155`, `0xe014a164`, `0xe014a191`, `0xe0153215` (`.wm.reg3_cram_rodata`)

## 5. `zword` & Andes V5 RV32IMC Disassembly Notes

- **Verified `zword` CLI commands**:
  - `zword instructions-at 7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b 0x00923bc8 --store /root/zword/store --count 10`
    - `0x00923bc8`: `e396e6fc` -> `bne a3, a4, 0x923b94`
    - `0x00923bcc`: `83c6a400` -> `lbu a3, 0xa(s1)`
  - `zword instructions-at 7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b 0xe00fd638 --store /root/zword/store --count 10`
    - `0xe00fd638`: `aa84` -> `add s1, zero, a0`
    - `0xe00fd63a`: `3289` -> `add s2, zero, a2`
    - `0xe00fd63c`: `2ec6` -> `sw a1, 0xc(sp)`
    - `0xe00fd63e` + `0xe00fd642`: `auipc ra, 0x20831; jalr ra, 0x314(ra) # 0x92e952`
    - `0xe00fd646`: `b245` -> `lw a1, 0xc(sp)`
- **Andes V5 Custom Extensions (`XAndes`)**:
  - The MT7996 WM core executes standard `RV32IMC` plus **Andes V5 custom extensions**, which `zword`'s standard RISC-V decoder reports as `status: "partial", reason: "undecoded_instruction"` with exact byte spans:
    1. **16-bit C0 `funct3=100` (`0x9000..0x93fc`)** stack push/pop prologues/epilogues (e.g., `0xe00fd636` = `c892` (`0x92c8`) at `muruAddStaRec` entry; `0xe00fbe78` = `c093` (`0x93c0`) at `muruMumAddUser` entry; `0x00917878` = `4093` (`0x9340`)).
    2. **32-bit `custom-2` (`opcode=0x5b`)** Andes performance instructions (`XAndesPerf`, e.g., `0x00923bd0` = `5ba72751` (`0x5127a75b`) inside `BFR_Validate`; `0xe00fbe92` = `5b85a70c` (`0x0ca7855b`) inside `muruMumAddUser`).
  - **Analyst guidance**: When `zword instructions-at` or `analyze-id` halts at a 2-byte (`0x9xxx`) or 4-byte (`opcode=0x5b`) Andes custom instruction, advance by `size` bytes (e.g., `0xe00fd638`, `0xe00fbe7a`, `0x00923bd4`) to resume standard RV32IMC decoding, and use `zword read-native-bytes` to inspect raw bytes of custom instructions.

## 6. Reproduction Commands

```sh
# 1. Read-only live extraction from XR1710G (cleans up /tmp/mt76_regdump automatically)
python3 scripts/extract_wm.py

# 2. Offline RV32IMC ELF packaging, SHA256SUMS generation, and zword staging
python3 scripts/pack_elf.py

# 3. Verify all checksums
(cd dumps && sha256sum -c SHA256SUMS)
```
