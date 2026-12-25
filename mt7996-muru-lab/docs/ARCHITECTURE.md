# Architecture & Technical Reference (`mt7996-muru-lab`)

## 1. Target Firmware Profile

- **Chipset**: MediaTek MT7996 (Connac3, Tri-Band Wi-Fi 7)
- **WM Firmware**: `mt7996_wm.bin` (`fw_ver: ____000000`, `build_date: 20260721003035`, size `2,666,168` bytes)
- **Host Driver**: `kmod-mt7996e-6.18.66.2026.12.09~d51a5f8f-r28` (OpenWrt `mt76` base `d51a5f8f`)
- **WM CPU Architecture**: Andes RISC-V 32-bit (`RV32IMC`, little-endian, compressed 16-bit + 32-bit instructions)
- **On-Disk Encryption**: All 9 loadable regions carry `FW_FEATURE_SET_ENCRYPT` (`feature_set = 0x01` / `0x21`), entropy `~7.9997 bits/byte`.
- **On-Chip Plaintext Access**: Once decrypted by the MT7996 PDA engine into on-chip RAM, regions are readable via `mt7996_rr()` (`regidx`/`regval` -> PCIe L2 remap).

## 2. Encrypted `mt7996_wm.bin` Region Table (Parsed)

| Region | Load Address | Length | Feature Set | Notes |
|---:|---|---:|---:|---|
| 0 | `0x00916400` | `0x00021910` | `0x21` (`ENCRYPT\|OVERRIDE_ADDR`) | ULM1 (`BFR_Validate @ 0x00923bc8`) |
| 1 | `0x00407200` | `0x00007fd0` | `0x01` (`ENCRYPT`) | SRAM |
| 2 | `0xe0088000` | `0x000b3bd0` | `0x01` (`ENCRYPT`) | CRAM0 (`muruAddStaRec @ 0xe00fd636`, `muruMumAddUser @ 0xe00fbe78`) |
| 3 | `0xe013bc00` | `0x000c2fd0` | `0x01` (`ENCRYPT`) | CRAM0 / CRAM1 boundary |
| 4 | `0xe01fec00` | `0x0007cfd0` | `0x01` (`ENCRYPT`) | CRAM1 |
| 5 | `0x0220e800` | `0x0001c3d0` | `0x01` (`ENCRYPT`) | ULM2 |
| 6 | `0x00404000` | `0x000031d0` | `0x01` (`ENCRYPT`) | SRAM |
| 7 | `0xe005c400` | `0x00023bd0` | `0x01` (`ENCRYPT`) | CRAM0 |
| 8 | `0xe0031800` | `0x0002a6d0` | `0x01` (`ENCRYPT`) | CRAM0 |

Note: `mt7996_coredump_get_mem_layout()` defines 6 contiguous physical/MCU RAM windows:
- `ULM0`: `0x00800000` (`len 0x0004ffff`)
- `ULM1`: `0x00900000` (`len 0x00037fff`)
- `ULM2`: `0x02200000` (`len 0x0003ffff`)
- `SRAM`: `0x00400000` (`len 0x00067fff`)
- `CRAM0`: `0xe0000000` (`len 0x0015ffff`)
- `CRAM1`: `0xe0160000` (`len 0x0011bfff`)

## 3. Verified Live Spot-Read Anchors

- `0xe00fd630`: `0x45019782 0x92c89324 0x893284aa 0x1097c62e 0x80e72083 0x45b23140`
- `0x00923bc8`: `0xfce696e3 0x00a4c683`

## 4. Pipeline Stages

1. **Stage 1 (Extraction & ELF Packaging)**: `extractor` dumps all 9 active firmware code/data regions (and key RAM windows if needed) via safe 32-bit `regidx`/`regval` reads, packages a proper multi-segment little-endian `EM_RISCV` (`RV32IMC`) ELF (`dumps/mt7996_wm_20260721.elf`), stages it to `/root/zword/samples/mt7996-muru/`, and computes `dumps/SHA256SUMS`.
2. **Stage 2 (Parallel Static Binary Analysis)**:
   - `eht-analyst` analyzes `#1220` (`muruAddStaRec`, `muruMumAddUser`, `BFR_Validate`, PFMU Tag1 LM field) in `zword` and writes `docs/FINDINGS_1220.md`.
   - `ofdma-analyst` analyzes `#1204` (`STA_REC_MURU` `ofdma_dl_en`, DL OFDMA scheduler / MU TX status / RA fallback state machine) in `zword` and writes `docs/FINDINGS_1204.md`.
3. **Stage 3 (Patch Architecture & Loader Design)**: `patch-designer` constructs minimal, instruction-exact RV32IMC patches for both verified root causes + designs the clean `mt76` pre-`FW_START` CRAM injection hook (and evaluates whether unencrypted region download `feature_set=0x00` is viable) + offline encoding tests in `tests/`.
4. **Stage 4 (Independent Verification)**: `verifier` audits ELF layout, byte citations, control-flow proofs, patch encodings, and side-effect safety, recording results in `reports/VERIFICATION.md`.
