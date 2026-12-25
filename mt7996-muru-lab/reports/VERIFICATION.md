# Independent Verification Report (`mt7996-muru-lab`)

- **Verifier Role**: Independent Verification Engineer (`verifier`, read-only across workspace + `zword`)
- **Target Firmware**: MediaTek MT7996 WM (`mt7996_wm.bin`, `fw_ver: ____000000`, `build_date: 20260721003035`, `2,666,168` bytes, RV32IMC little-endian)
- **Original Encrypted Container SHA-256** (independently computed from `dumps/orig/mt7996_wm.bin`):
  `99020e57ff91fdee09b833f9d35f97ff70722d0ef32fa8b02f70c8d3c6f95592`
- **Container Trailer** (independently parsed at file offset `2666132`):
  `chip_id=0x16`, `eco=0x00`, `n_region=9`, `format_ver=2`, `format_flag=1`, `fw_ver="____000000"`, `build_date="20260721003035"`, `crc=0x1df04002`

## 1. Gate Status Summary

| Gate | Scope | Owner | Status | Verified Artifact(s) |
|---|---|---|---|---|
| **Gate 1** | Extraction & ELF Packaging | `@extractor` | `PASS` | `dumps/mt7996_wm_20260721.elf`, `dumps/SHA256SUMS`, `docs/MEMORY_MAP.md` |
| **Gate 2** | Defect A (`openwrt/mt76#1220`) Static Analysis | `@eht-analyst` | `PASS` | `docs/FINDINGS_1220.md` |
| **Gate 3** | Defect B (`openwrt/mt76#1204`) Static Analysis | `@ofdma-analyst` | `PASS` | `docs/FINDINGS_1204.md` |
| **Gate 4** | Patches, Loader Design & Test Suite | `@patch-designer` | `PASS` | `patches/`, `docs/PATCH_PLAN.md`, `tests/` |
| **Gate 5A** | Phase 5 Pre-Flight CR Allowlist Safety Audit | `@ofdma-deep` | `PASS` | `docs/CR_ALLOWLIST.json` |
| **Gate 5B** | Phase 5 Live CR Differential Capture Audit | `@extractor` | `PASS` | `dumps/cr_*`, `dumps/cr_diff_1204.json`, `dumps/SHA256SUMS` |
| **Gate 5C** | Phase 5 CR Differential Root-Cause Audit | `@ofdma-deep` / `@ofdma-analyst` | `PASS` | `docs/FINDINGS_1204_DEEP.md` (§Phase 5), `docs/FINDINGS_1204.md` (§4) |
| **SDK-MURU-PP** | SDK vs. OpenWrt MURU/PP Diff & Research Drafts | `@sdk-muru-diff` | `PASS` | `docs/SDK_MURU_PP_DIFF.md`, `patches/sdk-research/muru-pp/` |
| **SDK-SDO** | SDK vs. OpenWrt SDO/Init Diff & Research Drafts | `@sdk-sdo-diff` | `PASS` | `docs/SDK_SDO_DIFF.md`, `patches/sdk-research/sdo/` |

---

## 2. Independent Ground Truth Reference

### 2.1 Parsed `mt7996_wm.bin` Loadable Regions (9 Regions, 40-Byte Headers at Offset `2665772`)

| Region | Load Address (`vaddr`) | Length (`bytes`) | End Address (excl.) | Feature Set | RAM Window |
|---:|---|---:|---|---:|---|
| 0 | `0x00916400` | `0x00021910` | `0x00937d10` | `0x21` | `ULM1` |
| 1 | `0x00407200` | `0x00007fd0` | `0x0040f1d0` | `0x01` | `SRAM` |
| 2 | `0xe0088000` | `0x000b3bd0` | `0xe013bbd0` | `0x01` | `CRAM0` |
| 3 | `0xe013bc00` | `0x000c2fd0` | `0xe01febd0` | `0x01` | `CRAM0` / `CRAM1` |
| 4 | `0xe01fec00` | `0x0007cfd0` | `0xe027bbd0` | `0x01` | `CRAM1` |
| 5 | `0x0220e800` | `0x0001c3d0` | `0x0222abd0` | `0x01` | `ULM2` |
| 6 | `0x00404000` | `0x000031d0` | `0x004071d0` | `0x01` | `SRAM` |
| 7 | `0xe005c400` | `0x00023bd0` | `0xe007ffd0` | `0x01` | `CRAM0` |
| 8 | `0xe0031800` | `0x0002a6d0` | `0xe005bed0` | `0x01` | `CRAM0` |

### 2.2 Expected Live Spot-Read Anchors (`docs/ARCHITECTURE.md`)

- `0xe00fd630` (6 × 32-bit LE words):
  `0x45019782 0x92c89324 0x893284aa 0x1097c62e 0x80e72083 0x45b23140`
- `0x00923bc8` (2 × 32-bit LE words):
  `0xfce696e3 0x00a4c683`

---

## 3. Explicit Gate Acceptance Criteria

### Gate 1 — Extraction & ELF Packaging (`@extractor`)

- [x] **G1.1 Checksum Integrity**: `sha256sum -c dumps/SHA256SUMS` succeeds with zero failures (8/8 PASS); `dumps/orig/mt7996_wm.bin` matches ground-truth SHA-256.
- [x] **G1.2 ELF Metadata**: `dumps/mt7996_wm_20260721.elf` is a valid `ELFCLASS32`, `ELFDATA2LSB`, `ET_EXEC`, `EM_RISCV` (`243`), `e_entry=0x00916400`, `e_flags=0x1` (`EF_RISCV_RVC`, soft-float ABI), 17 `PT_LOAD` segments and 19 section headers.
- [x] **G1.3 Region Coverage**: All 9 `mt7996_wm.bin` loadable regions are mapped 1-to-1 as exact `PT_LOAD` segments (`p_vaddr`, `p_filesz == p_memsz`), plus 8 non-overlapping complementary RAM/ROM segments; all 17 segments match raw `dumps/*.bin` byte-for-byte.
- [x] **G1.4 Anchor Byte Match**: Reading `0xe00fd630` (24 bytes) and `0x00923bc8` (8 bytes) from `dumps/mt7996_wm_20260721.elf`, raw dumps, and `zword read-native-bytes` matches Section 2.2 bit-for-bit.
- [x] **G1.5 Zword Staging & Decode**: `/root/zword/samples/mt7996-muru/mt7996_wm_20260721.elf` matches `dumps/mt7996_wm_20260721.elf` SHA-256 (`7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b`) identically; `zword instructions-at` decodes `0x00923bc8` (`bne a3, a4, 0x923b94`; `lbu a3, 0xa(s1)`) and `0xe00fd638` (`add s1, zero, a0` ... `jalr -> 0x92e952`) cleanly, properly reporting Andes V5 custom opcodes (`c892` at `0xe00fd636`, `5ba72751` at `0x00923bd0`) as `undecoded_instruction` with exact byte spans.
- [x] **G1.6 Documentation Accuracy**: `docs/MEMORY_MAP.md` matches actual ELF headers, file offsets (`0x22e630`, `0x0dcbc8`), checksums, and Andes V5 ISA notes.

### Gate 2 — Defect A (`openwrt/mt76#1220`) Static Analysis (`@eht-analyst`)

- [x] **G2.1 Byte & Address Fidelity**: All 115/115 cited virtual addresses and raw byte sequences in `docs/FINDINGS_1220.md` match `dumps/mt7996_wm_20260721.elf` bit-for-bit (`0` mismatches); live CRAM1 `0xe020e716 == 0x0023` (`0x20|0x02|0x01`) and data tables `0x02225134 = {5,7,1,3,0}`, `0x0222512c = {7,3}` confirmed.
- [x] **G2.2 RV32IMC Decode Fidelity**: Every RV32IMC instruction verified via `zword instructions-at` and independent bit-level decoding; Andes V5 `XAndesPerf` `nds.beqc` (`11->0xe00fd822`, `15->0xe00fd7a8`, `4->0xe00fd828`), `nds.bbs`, and `nds.bfoz` (`17:17`, `20:18`, `23:21`, `16:14`, insert `0->17`) verified bit-for-bit.
- [x] **G2.3 Control-Flow Proof**: Independently verified `muruAddStaRec` sole caller (`0xe013545c`), missing-`break` fall-through (`0xe00fd7be`/`0xe00fd7ca -> 0xe00fd7ce -> 0xe00fd800`), `0xe00f842e` pairwise check (`u1Nr` + NSS only, no `ucTxMode` check), exhaustive executable-segment scan confirming exact 3 callers of `BFSetSuMu` (`0xe00fcdd8`, `0x00924ff8`, `0x00925300`, all `li a1, 1`), `muruMumDelUser` (`0xe00fcf24`) zero `sb` to `+0x2`, and `BFR_Validate` (`0x00923bc8`) + Tag1 `LM` programming (`0xe012dcaa` -> `0x00924266` -> `0xe012da14`).
- [x] **G2.4 TLV & Struct Offset Verification**: Host `STA_REC_BF`/`STA_REC_MURU`/`STA_REC_BFEE` offsets and WM struct offsets (`g_arMuruStaCap @ 0xe020a988`, `g_arMuruBssCfg @ 0xe027906c`, `g_rMuruMgr @ 0xe020e708`, `g_arStaRecBf @ 0xe0200ddc` stride `0x2c`) match disassembly helpers (`0x0092e952`, `0x0092e96c`, `0xe00ea5e4`).
- [x] **G2.5 Fix-Site Feasibility**: Candidate 1A (`0xe00fd7a8..0xe00fd7cd`, 38 bytes / 10 aligned u32 words) independently decoded instruction-by-instruction (`13/13` exact, `c.j 0xe00fd702` `-202` exact, upper halfword `0xc583` at `0xe00fd7ce` preserved); branch scan of `muruAddStaRec` confirms `0xe00fd6f0` is the sole external entry into `[0xe00fd7a8..0xe00fd7cd]`; full merge-block (`0xe00fd702..0xe00fd7a6`) liveness audit confirms `a1/a4/a5=0`, `a6∈{0,1}`, `a3` tested strictly for non-zero (`or+beqz` at `0xe00fd728`/`0xe00fd77c`), and `a2`/`s0..s5` preserved untouched.

### Gate 3 — Defect B (`openwrt/mt76#1204`) Static Analysis (`@ofdma-analyst`)

- [x] **G3.1 Byte & Address Fidelity**: Re-verified after `@ofdma-analyst` fix (`#16`): `78/78` disassembly-line raw byte sequences in `docs/FINDINGS_1204.md` match `dumps/mt7996_wm_20260721.elf` with `0` mismatches; D3.1–D3.4 resolved (`0x00936450: b245`, `0x00936456: b367fd00`, `0x0091e570: dba7875c`, `0xe00a4cdc: 4961`, `0xe00a4cde: 17238720`, Candidate 1A range `0xe00fd7a8..0xe00fd7cd`).
- [x] **G3.2 RV32IMC Decode Fidelity**: All instruction decodes (including Option 2A `0xe0134860: 99ce -> 39a8` = `c.j +0x1e -> 0xe013487e`, Option 2B `0xe013517c: 83464400 -> 93060000`) verified independently.
- [x] **G3.3 Call-Graph & State-Machine Rigor**: Independently verified sole callers (`0xe013482a` <- `0xe0135184`; `0xe01347ee` <- `0xe013518e`), exhaustive executable-segment scan of all `7` `sb +0x273` writers, all `3` `sb -0x629` writers, all `5` runtime `fgDlOfdmaEn` readers, all `9` `muruGetBssCfg` (`0x0092e96c`) callers (confirming only `0x009338c8` and `0x0093717e` read `+0x0` and both check `fgDlOfdmaEn` first), DL MU-MIMO bypass (`0x009361ae -> 0x00935f36 -> 0x009361d4`), live collapsed RAM values (`prMuruCtrl`, `g_arRaEntry[2..3]`, `prRuStaRec[2..3]`, `g_arStaRecBf[2..3]`), and `rlmPhySetChannel` (`0xe00a4cd0`) same-BW early-return.
- [x] **G3.4 Fact vs. Hypothesis Hygiene**: Verified static facts and live RAM observations are cleanly separated from the unobservable MAC/PHY/TXCMD hardware boundary.
- [x] **G3.5 Fix-Option Soundness**: Option 2A (`0xe0134860: 99ce -> 39a8`, aligned u32 `0x77b7ce99 -> 0x77b7a839`, file offset `0x265860`) verified bit-for-bit, register-liveness safe (`a0`/`a4` live at `0xe013487e`, `a1..a3` dead, `a5` overwritten), holds `fgDlOfdmaEn=0` and `fgDlOfdmaCap=0` while preserving DL MU-MIMO / UL OFDMA / SU.

### Gate 4 — Patches, Loader Design & Verification Tests (`@patch-designer`)

- [x] **G4.1 Instruction Encoding Verification**: Every patched RV32IMC instruction in `patches/patch_1220_eht_muru.json` (13 instructions, 38 B) and `patches/patch_1204_dl_ofdma.json` (1 instruction, 2 B) independently re-decoded bit-for-bit (`0` errors, pure standard RV32IMC).
- [x] **G4.2 Branch & Call Target Math**: All patched displacements verified exact: `#1220` `beq +10 -> 0xe00fd7bc`, `c.beqz +6 -> 0xe00fd7c6`, `c.j -202 -> 0xe00fd702`; `#1204` `c.j +30 -> 0xe013487e`.
- [x] **G4.3 Register & Halfword Safety**: Verified callee-saved preservation, live-register invariants at merge targets (`0xe00fd702` and `0xe013487e`), and exact untouched upper-halfword preservation (`0xc583` at `0xe00fd7ce`, `0x77b7` at `0xe0134862`).
- [x] **G4.4 Before-Word & Alignment Verification**: All 11 `{ addr, orig, patched }` entries in `patches/0001-mt7996-wm-muru-hotpatch.patch` are 4-byte aligned, lie inside `.wm.reg2_cram0_text` (`0xe0088000..0xe013bbd0`), have `0` overlap (`+0x37090` bytes apart), and match `dumps/mt7996_wm_20260721.elf` and `patches/*.json` 1:1.
- [x] **G4.5 Loader Safety Guards**: Verified `patches/0001-mt7996-wm-muru-hotpatch.patch` (4 hunks, valid unified diff math) and `patches/0002-mt7996-dl-ofdma-knob.patch` (2 hunks, valid unified diff math): strict `is_mt7996`, `MT7996_RAM_TYPE_WM`, `chip_id == 0x16`, `fw_ver == "____000000"`, `build_date == "20260721003035"` gate; `wm_hotpatch_mask` (`0x3` default, `0`=off); `MT_MCUQ_FWDL` drain (`mt76_queue_tx_cleanup(dev, q, false)` macro type verified against upstream `mt76`); 50 ms PDA settle poll; Phase-A read-only verify across all words (zero partial writes on mismatch); Phase-B `mt76_wr` + `mt76_rr` readback with underflow-safe `do { ... } while (i--)` rollback; invoked strictly after `FW_SCATTER` loop and before `mt76_connac_mcu_start_firmware()`. Container layout math (`0x28ac90 + 156 + 360 + 36 = 0x28aeb8`), CRC32 (`0x1df04002`), and `feature_set=0x00` rejection rationale in `docs/PATCH_PLAN.md` verified.
- [x] **G4.6 Offline Test Suite Audit**: `pytest -v tests/` -> **`41 passed, 0 skipped, 0 failed`** (`0.71 s`); audited `tests/patch_spec.py` and `tests/test_patches.py` to confirm substantive non-tautological assertions (independent RV32IMC re-encoding, ELF verification, region bounds, halfword preservation, C-table parity, negative range/alignment checks).

---

## 4. Audit Results Log

*(Populated as each milestone completes.)*

### Gate 1 Audit — **PASS** (`@extractor`, board `#8`)
- **Verified**:
  - `(cd dumps && sha256sum -c SHA256SUMS)` -> `8/8 PASS`.
  - Staged ELF parity: `dumps/mt7996_wm_20260721.elf` == `/root/zword/samples/mt7996-muru/mt7996_wm_20260721.elf` == `7e66d19e7167a11f57fb823f573ed1ab312db041277a9e0f842b5ff5e531a96b` (`3,854,328` bytes).
  - `readelf -h -l -S` + independent Python ELF parser confirmed `ELF32`, `LSB`, `EM_RISCV (243)`, `e_flags=0x1` (RVC), `e_entry=0x00916400`, 17 strictly non-overlapping `PT_LOAD` segments (`p_offset % 0x1000 == p_vaddr % 0x1000`), exact 1-to-1 `PT_LOAD` match for all 9 `mt7996_wm.bin` regions, and byte-for-byte parity with all 6 raw RAM dumps (`SRAM/ULM0/ULM1/ULM2/CRAM0/CRAM1`).
  - Anchors `0xe00fd630` (`0x45019782 0x92c89324 0x893284aa 0x1097c62e 0x80e72083 0x45b23140`) and `0x00923bc8` (`0xfce696e3 0x00a4c683`) verified identical across raw dumps, ELF, and `zword read-native-bytes`.
  - `zword instructions-at` verified at `0x00923bc8` (`bne a3, a4, 0x923b94`; `lbu a3, 0xa(s1)`) and `0xe00fd638` (`add s1, zero, a0`; `add s2, zero, a2`; `sw a1, 0xc(sp)`; `auipc/jalr -> 0x92e952`; `lw a1, 0xc(sp)`).
  - `docs/MEMORY_MAP.md` verified accurate (file offsets `0x22e630` / `0x0dcbc8`, section map, checksums, Andes V5 custom opcode notes).
- **Defects found**: None.

### Gate 2 Audit — **PASS** (`@eht-analyst`, board `#10`)
- **Verified**:
  - `115/115` raw byte citations in `docs/FINDINGS_1220.md` matched `dumps/mt7996_wm_20260721.elf` with `0` mismatches.
  - Live RAM `0xe020e716 == 0x0023` (`0x20|0x02|0x01`), `0x02225134 == {5,7,1,3,0}`, `0x0222512c == {7,3}`, and string anchors (`0x0221961c`, `0x022186fc`, `0x0221c8dc`) confirmed directly in ELF.
  - Full `zword instructions-at` + independent bit-level RV32IMC/XAndesPerf audit of `muruAddStaRec` (`0xe00fd636..0xe00fd851`), helpers `0x0092e952`/`0x0092e96c`, `0xe00f842e` (pairwise check), `BFSetSuMu` (`0x00920eb2`), `BFR_Validate` (`0x00923b8c`), `0xe012dcaa` (`LM` constants `0x4/0x8/0xc/0x10 << 12`), and `0x00924222..0x00924272` (`0xe012da14` HW PFMU commit).
  - Exhaustive scan of all executable `PT_LOAD` segments confirmed: (a) `0xe013545c` is the sole caller of `muruAddStaRec`; (b) `0xe00fcdd8`, `0x00924ff8`, and `0x00925300` are the exact 3 callers of `BFSetSuMu`, all passing `li a1, 1` (`0` callers pass `0`); (c) `muruMumDelUser` (`0xe00fcf24..0xe00fd13b`) has `0` byte stores to offset `+0x2`.
  - Candidate 1A (`0xe00fd7a8..0xe00fd7cd`) independently re-decoded (`13/13` RV32IMC instructions, branch offsets `+10`, `+6`, `-202`, and `10/10` aligned u32 before/after words including preserved upper halfword `0xc583` at `0xe00fd7cc`); full merge-block (`0xe00fd702..0xe00fd7a6`) register liveness and `muruAddStaRec` branch-target isolation verified.
- **Defects found**: None.

### Gate 3 Audit — **PASS** (`@ofdma-analyst`, initial `#13` -> fixed `#16`)
- **Verified**:
  - Live RAM anchors (`prMuruCtrl=0xe027468c`, `fgDlOfdmaEn=[1,1,0]`, `fgDlOfdmaCap=[1,1,0]`, `fgDlMimoEn=[0,1,0]`, `g_arMuruBssInit`, `g_arMuruBssCfg[0..1]`, `g_arRaEntry[2..3]`, `prRuStaRec[2..3]`, `g_arStaRecBf[2..3]`, `g_u4whTxCmdBwMismatchCount=0`, `secCcaTimerEn=[0,0,0]`) all match `dumps/mt7996_wm_20260721.elf` identically.
  - Exhaustive executable-segment scans confirmed exact caller counts (`0xe013482a`: 1, `0xe01347ee`: 1, `muruGetBssCfg`: 9), exact `sb +0x273` (7) / `sb -0x629` (3) writer sets, and complete DL OFDMA closure with DL MU-MIMO preserved (`0x009361ae -> 0x00935f36 -> 0x009361d4`).
  - Option 2A (`0xe0134860`: `99ce -> 39a8` = `c.j +0x1e -> 0xe013487e`, u32 `0x77b7ce99 -> 0x77b7a839`, file offset `0x265860`) and Option 2B (`0xe013517c`: `83464400 -> 93060000`, file offset `0x26617c`) encodings and register liveness verified 100%.
  - **Re-verification after `#16`**: All 4 defects (D3.1–D3.4) fixed; automated audit across all `78/78` disassembly lines in `docs/FINDINGS_1204.md` matches `dumps/mt7996_wm_20260721.elf` with `0` mismatches, and Candidate 1A cross-reference corrected to `0xe00fd7a8..0xe00fd7cd` (`+0x37090`).
### Gate 3 Addendum — **PASS** (`@ofdma-deep`, `docs/FINDINGS_1204_DEEP.md`, board `#18`)
- **Verified**:
  - Automated disassembly-line byte check: `78/78` lines in `docs/FINDINGS_1204_DEEP.md` match `dumps/mt7996_wm_20260721.elf` with `0` mismatches.
  - Independently verified PP callback `0xe01032b2 -> 0xe01030ba` via `zword`: `0xe0103228: lw a3, 0x30(s0)` (`rpt+0x8` = `DW2[23:8]`), `0xe010322e: not a3, a3`, `0xe0103232: sll a3, a3, a4` -> proves `DW2[23:8]` is the 16-bit 20 MHz subchannel CCA/TX bitmap (`0201` = primary 20 MHz only, `02ff` = full 160 MHz wide-BW 2-user DL OFDMA). **Reconciliation note**: this refines/corrects `docs/FINDINGS_1204.md` §2.4's claim that no `CMDRPT-TX` callback reads `rpt+0x8`; live `g_arPpCtrl[1]` (`0xe01e0730`: `00 01 02 00`, `+0x20=0x17`) confirms `+0x01=1` disables `0xe01030ba` on Band 1 anyway, leaving the root-cause conclusion unchanged.
  - Independently verified live frozen Band 1 Type 9 `CMDRPT_TXDATA` record in `ULM2.bin @ 0x02239380` (`DW0=0x483e0040`, `DW2=0x0000ff01`, `User0 DW0=0x00300000` `WCID=3`, `DW2=0x00000000`, `DW4=0x27f407c2`, `DW6=0x22008000`).
  - Independent convergence on Rank 1 patch (`0xe0134860: 99ce -> 39a8`, u32 `0x77b7ce99 -> 0x77b7a839`), requiring zero changes to Gate 4 deliverables.
### Gate 4 Audit — **PASS** (`@patch-designer`, board `#15`)
- **Verified**:
  - Unified diff hunk math verified valid for `patches/0001-mt7996-wm-muru-hotpatch.patch` (4 hunks) and `patches/0002-mt7996-dl-ofdma-knob.patch` (2 hunks).
  - Exact 1:1 parity across `patches/patch_1220_eht_muru.json` (10 words, untouched tail `83c5` / `0xc583`), `patches/patch_1204_dl_ofdma.json` (1 word, untouched tail `b777` / `0x77b7`), `patches/0001-mt7996-wm-muru-hotpatch.patch` (11 words), `docs/PATCH_PLAN.md`, and `dumps/mt7996_wm_20260721.elf`.
  - All 11 words are 4-byte aligned inside `.wm.reg2_cram0_text` (`0xe0088000..0xe013bbd0`), non-overlapping, and independently decoded bit-for-bit.
  - Pre-`FW_START` loader hook verified in `mt7996_mcu_send_ram_firmware()` (strict `is_mt7996`/`MT7996_RAM_TYPE_WM`/`chip_id=0x16`/`fw_ver`/`build_date` guards, `wm_hotpatch_mask` kill-switch, `mt76_queue_tx_cleanup(dev, q, false)` macro type verified against upstream `mt76`, 50 ms PDA settle poll, Phase-A read-only pre-check, Phase-B write + readback with safe rollback).
  - `docs/PATCH_PLAN.md` container layout (`0x28ac90 + 156 + 360 + 36 = 0x28aeb8`), CRC32 (`0x1df04002`), and `feature_set=0x00` rejection verified.
  - Offline test suite: `pytest -v tests/` -> **`41 passed, 0 skipped, 0 failed`**; `tests/patch_spec.py` and `tests/test_patches.py` audited for substantive coverage.
- **Defects found**: None.

---

## 5. Defect Tracking Log

| ID | Gate | Owner | Severity | Finding | Status |
|---|---|---|---|---|---|
| D3.1 | Gate 3 | `@ofdma-analyst` | Medium | `docs/FINDINGS_1204.md:202-204`: `0x00936456` raw bytes `b3e7a701` != ELF `b367fd00` (`or a5, s10, a5`); omitted `0x00936450: b245 lw a1, 0xc(sp)` | `FIXED & VERIFIED (#16)` |
| D3.2 | Gate 3 | `@ofdma-analyst` | Medium | `docs/FINDINGS_1204.md:238`: `0x0091e570` raw bytes `5ba7875c` != ELF `dba7875c` (`rd=a5`) | `FIXED & VERIFIED (#16)` |
| D3.3 | Gate 3 | `@ofdma-analyst` | Medium | `docs/FINDINGS_1204.md:267-268`: `0xe00a4cdc` `4561` != ELF `4961`; `0xe00a4cde` `97268720` != ELF `17238720` | `FIXED & VERIFIED (#16)` |
| D3.4 | Gate 3 | `@ofdma-analyst` | Low | `docs/FINDINGS_1204.md:313`: Candidate 1A range cited as `0xe00fd7be..0xe00fd7cc` (`+0x370a2`) instead of `0xe00fd7a8..0xe00fd7cd` (`+0x37090`) | `FIXED & VERIFIED (#16)` |

---

## 6. Overall Verification Verdict

**ALL 4 GATES PASS (Gate 1 PASS, Gate 2 PASS, Gate 3 PASS, Gate 4 PASS — 0 open defects).**

- Verified artifacts are ready for coordinator review and downstream build/controlled testing.
- Scope note: All verification above is offline static + live-RAM-snapshot verification (zero SSH/live hardware mutations). Live router runtime validation after compiling and loading the patched `kmod-mt7996e` remains outside offline verifier scope. Both parallel `#1204` analyses (`docs/FINDINGS_1204.md` and `docs/FINDINGS_1204_DEEP.md`) have been audited and reconciled with 100% convergence on the minimal Rank 1 patch (`0xe0134860`).

---

## 7. Phase 5 Verification Log — Live Band 1 CR Differential (`#1204`)

### Gate 5A Audit — **PASS** (`@ofdma-deep`, `docs/CR_ALLOWLIST.json`, board `#22`)
- **Verified**:
  - Schema & uniqueness: `93/93` unique 32-bit aligned (`(addr & 3) == 0`) MMIO entries matching `count == 93` (`band1`: 11, `band0`: 7, `common`: 31, `band1_phy`: 37, `band0_phy`: 4, `common_phy`: 3).
  - Powered window & hazard confinement: All `93` addresses lie strictly within active MT7996 MAC/PHY L1/L2 remap windows (`0x820c0000..0x820fffff`, `0x83000000..0x831fffff`; `MT_WF_PHYRX_BAND` `0x83080000 + (band << 20)` confirmed via WM `0xe00bed96..0xe00bedb6` and `openwrt/mt76` `regs.h`). Zero unpowered Band 2 (`0x832xxxxx`) registers, zero MIB COR counters (`0x820edxxx`/`0x820fdxxx`), zero FIFO/indirect data ports, zero SER/reset/interrupt-clear strobes.
  - ELF instruction & effective-address proof (`dumps/mt7996_wm_20260721.elf`): `93/93` `wm_xref_addr` decode to valid RV32IMC `lw`/`c.lw` with `rd != zero` and exact `wm_insn` hex match; `89/93` verified by direct `lui(+addi)+lw` backtracking + `4/4` remaining (`0x820c0490 @ 0xe00bb8d4`, `0x8301fc0c @ 0xe00cacb2`, `0x8311fc0c @ 0xe00cacb6`, `0x831a5014 @ 0xe00b50f0`) verified via `zword`. All `31` `RO`/`RO+RMW` entries audited individually in `zword` to confirm passive non-COR getter/status reads.
- **Authorization**: `docs/CR_ALLOWLIST.json` is safe for read-only `regidx`/`regval` capture by `@extractor` (Stage 5.2).

### Gate 5B Audit — **PASS** (`@extractor`, `dumps/cr_diff_1204.json`, board `#24`)
- **Verified**:
  - `(cd dumps && sha256sum -c SHA256SUMS)` -> `13/13 PASS` (all 4 snapshots + `cr_diff_1204.json` + prior 8 artifacts).
  - Strict allowlist confinement: all 4 snapshots (`cr_collapsed_{a,b}.json`, `cr_healthy_{a,b}.json`) contain the exact `93/93` Gate-5A addresses (`0` missing, `0` extra), matching `docs/CR_ALLOWLIST.json` SHA-256 (`8782715a9d829d20...`).
  - Independent recomputation from the 4 raw snapshots matches `dumps/cr_diff_1204.json` 100%: `3` sticky diffs (`0x820c20e0`: `0x00000208` vs `0x00000205`; `0x820c20f0`: `0xd7920792` vs `0x80001000`; `0x820c20f4`: `0x7ef00000` vs `0x00000000`), `6` volatile (`0x820c20f8`, `0x820c20fc` collapsed-only active vs `0x00000000` healthy; `0x831{0..3}03f8` PHY RSSI/AGC), `84` unchanged.
- **Defects found**: None.

### Gate 5C Audit — **PASS** (`@ofdma-deep` `#26` & `@ofdma-analyst` `#28`)
- **Verified**:
  - `docs/FINDINGS_1204_DEEP.md` (§Phase 5): `88/88` disassembly lines exact against `dumps/mt7996_wm_20260721.elf` (`0` mismatches).
  - `docs/FINDINGS_1204.md` (§4): `104/104` disassembly lines exact against `dumps/mt7996_wm_20260721.elf` (`0` mismatches), independently corroborating `_whRroGetBaSession` (`0xe011a4fa`) / `_whRroUpdateSSN` (`0xe011a79a..0xe011a84e`) bitfields (`DW0[11:0]=acksn`, `DW0[27:16]=last_in_sn`, `DW0[30]=sat`).
  - Independently verified all callers of `0xe00b97bc/ca/d8/e6/f4` (`0x820c20e0/f0/f4/f8/fc`) across all executable segments: 100% reside exclusively inside `_whRroGetBaSession` (`0xe011a4fa`: `0xe011a51e/36/4e/54/5c/62`) and `_whRroCheckRmpSeIdTbl` (`0xe011ae50`: `0xe011ae68/7c/b0/f28`), backed by ELF strings `0xe01505dc` (`halRroGetDbgRdCtrl`) and `0xe0150634` (`halRroGetDbgRdat`).
  - Confirmed live RRO BA-session readback math (`0x0208` pair 16/17, `0x0a24 - 0x09f6 = +46` RX packets; `0x0205` idle pair 10/11) and verified that all `84` non-RRO, non-RSSI Band 1 MAC, Band 1 PHY BW-switch, and common MURU/PFMU/WTBLON registers were bit-for-bit identical before vs. after recovery.
  - Convergent engineering verdict confirmed: zero `#1204`-causal sticky diffs in the 93-CR direct-read set; Rank 1 / Option 2A (`0xe0134860: 99ce -> 39a8`, u32 `0x77b7ce99 -> 0x77b7a839` + `#1220` Candidate 1A `0xe00fd7a8..0xe00fd7cf`) remains the optimal verified firmware patch.
- **Defects found**: None.

---

## 8. SDK Research & Phase 6 Build Audits

### SDK-MURU-PP Audit — **PASS** (`@sdk-muru-diff`, `#37` -> doc typo fixed `#40`)
- **Verified**:
  - Dispatch tables verified directly in `dumps/mt7996_wm_20260721.elf`: `UNI_CMD_PP` (`0xe014cb6c`, 5 × 8 B entries `0x00..0x04` -> `0xe0101fde`, `0xe0100a1a`, `0xe01019a6`, `0xe01010e0`, `0xe0101054`) and `UNI_CMD_MURU` (`0x02218060`, 39 × 12 B entries incl. `0x18 -> 0xe00ad588`, `0x51 -> 0xe00aeeb8`, `0x64 -> 0xe00afad6`, `0xfe -> 0xe00ae262`).
  - Live `g_arPpCtrl[0..2]` (`0xe01e0708/30/58`) verified verbatim (`+0x18=0x1ff0053f`, `+0x1c=0x001ff0bf`, `+0x20=0x00000017`, Band 1 `+0x00..05 = 00 01 02 00 03 03`).
  - `zword` verification of `muruUniCmdSetDlUlEnable` (`0xe00aeeb8`), `muruDbgInfo` (`0xe00ad588`), `PPMgmtUniCmdSetMuEn` (`0xe01010e0`), `PpMgmtUniCmdSetPpAlgCtrl` (`0xe0100a1a`), and `0xe0101a40` (`force_bitmap_ctrl=0 -> 0xe012f02c`) confirms 100% TLV tag/length/offset parity for both staged research patches (`patches/sdk-research/muru-pp/0001-*.patch` 5 hunks, `0002-*.patch` 4 hunks; unified diff hunk math valid).
  - Minor doc bitmask typo (`PPMgmtUniCmdSetMuEn` TXC `0x1c0` bits `8:6`, combined `3..8, 15..20`) fixed and verified in `#40`.
- **Defects found**: None.

### SDK-SDO Audit — **PASS** (`@sdk-sdo-diff`, `#38`)
- **Verified**:
  - `docs/SDK_SDO_DIFF.md` disassembly-line byte check: `56/56` exact against `dumps/mt7996_wm_20260721.elf` (`0` mismatches).
  - Master `UNI_CMD` table (`0x0221dd14`, count `*(u32 *)0x02224ea8 == 66`, range `0x01..0x83`): confirmed `0x88` (`SDO`) and `0x8b` (`TPO`) are **absent**, and verified handlers `0x03`, `0x0b`, `0x26`, `0x31`, `0x37`, `0x38`, `0x83`.
  - Subtag tables verified verbatim in ELF: `VOW` `0xe0141e7c[24] = (0x18, 0xe00dd2be)`, `STA_REC` `0xe013fcb0[36] = (0x2f, 0xe0092d0a)` (max `0x60`, `0x5a` absent), `WSYS_CONFIG` `0xe0143684` (9 entries, `0x0d` absent), `PEER_MLD` `0xe014c550` (`0x00..0x04`).
  - Live RAM WM/WA RED split-brain confirmed: `u4RedEnable @ 0x02224ff0 == 1`, `0xe01cf2a0 == 1`, `0xe01d133d == 1`.
  - `zword` verification of `UNI_VOW_RED_ENABLE` (`0xe00dd2be`) and `STA_REC_TX_CAP` (`0xe0092d0a -> 0xe00f21c8`) confirms 100% TLV parity for both staged WM-only research patches (`patches/sdk-research/sdo/0001-*.patch` 3 hunks, `0002-*.patch` 4 hunks; unified diff hunk math valid; WA-side commands explicitly marked `unverified-in-WA-binary` and not shipped blind).
- **Defects found**: None.
