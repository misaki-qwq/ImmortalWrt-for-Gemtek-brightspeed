# MT7996 WM Firmware MURU & Rate-Control Diagnostics Lab (`mt7996-muru-lab`)

Dedicated engineering workspace for static binary analysis, root-cause verification, and firmware/loader patch engineering for MediaTek MT7996 Wireless Management (WM) firmware (`Build Time: 20260721003035`, Andes RISC-V `RV32IMC`) running on Gemtek XR1710G (`Airoha AN7581` + `MT7996E`, `kmod-mt7996e-6.18.66.2026.12.09~d51a5f8f-r28`).

## Scope & Target Issues

1. **Defect A (Upstream `openwrt/mt76#1220` — Mixed EHT/HE MU Group PFMU Tag1 State Defect)**
   - Symptom: When an HE (Wi-Fi 6) client associates to the same 5 GHz BSS as an EHT (Wi-Fi 7) client, the EHT client's explicit beamforming (`eBF`) stops applying and throughput drops persistently even after the HE client disconnects.
   - Known entry anchors on WM `20260721003035`: `muruAddStaRec` (`0xe00fd636`), `muruMumAddUser` (`0xe00fbe78`), `BFR_Validate` (`0x00923bc8`).
2. **Defect B (Upstream `openwrt/mt76#1204` — Multi-User DL OFDMA Rate-Adaptation Collapse)**
   - Symptom: Once >= 2 HE/EHT clients share a radio and trigger DL OFDMA (`Tx multi-user MPDU counts` increments), AP TX rate adaptation collapses to MCS 1–2 (`432.3 MBit/s` EHT-160 / `216.1 MBit/s` HE-80) across all stations on that radio with ~28% RTS failure and elevated BA miss counts until radio reset.
   - Goal: Trace the exact WM firmware control flow & state transition triggered by DL OFDMA / `STA_REC_MURU` (`ofdma_dl_en=1`) and determine whether a minimal, clean WM firmware patch (or combined loader + firmware patch) fixes the root cause rather than disabling DL OFDMA altogether.

## Directory Layout

- `AGENTS.md` — Mandatory visibility confinement, hardware safety, and role ownership rules.
- `docs/` — Architecture, memory map, disassembly findings (`FINDINGS_1220.md`, `FINDINGS_1204.md`), and `PATCH_PLAN.md`.
- `scripts/` — Read-only memory extraction scripts, RV32IMC ELF packager, checksum & offline patch verification tools.
- `dumps/` — Extracted plaintext memory regions (`CRAM0`, `CRAM1`, `ULM0`, `ULM1`, `ULM2`, `SRAM`), packaged ELF, `SHA256SUMS`, and original encrypted `dumps/orig/mt7996_wm.bin`.
- `patches/` — Candidate firmware instruction patches, `mt76` loader injection patches, and verification test vectors.
- `tests/` — Offline disassembly/encoding/checksum verification tests.
- `reports/` — Independent verifier audit report (`VERIFICATION.md`).

## Acceptance Criteria

1. Complete, checksum-verified plaintext RV32IMC ELF reconstructed from on-chip MT7996 WM RAM (`CRAM0/CRAM1/ULM0-2/SRAM`) matching all 9 loadable region bounds of `mt7996_wm.bin`.
2. Byte-cited, instruction-verified root-cause report for Defect A (`#1220`) and Defect B (`#1204`), audited by an independent verifier.
3. Minimal, encoding-verified patch design (both WM instruction patch and safe delivery path via `mt76` pre-`FW_START` CRAM write or verified alternative) with explicit rollback procedure and zero untested router mutations.
