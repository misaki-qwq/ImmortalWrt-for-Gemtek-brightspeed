# Workspace Rules & Visibility Boundaries (`mt7996-muru-lab`)

Every contributor and automated worker operating in this project MUST follow these rules without exception.

## 1. Strict Visibility Confinement

- **Allowed local filesystem root**: `/root/xr1710g/mt7996-muru-lab/` ONLY.
- **Allowed analysis staging path** (for `zword` users only): `/root/zword/samples/mt7996-muru/` and `/root/zword/store`.
- **Forbidden paths**: Do NOT list, read, grep, or modify anything outside `/root/xr1710g/mt7996-muru-lab/` (including `/root/xr1710g/backups/`, `/root/xr1710g/net-tune/`, parent directory files, other workspaces, or host system configs).
- **Network / device confinement**:
  - Static analysis, patch design, and offline verification roles MUST NOT open SSH connections to any router or network host.
  - Only the designated `extractor` role (and explicitly authorized read-only verification steps) may run read-only `regidx`/`regval` extraction over SSH against `root@192.168.3.1`.
  - **Zero unauthorized live writes**: No worker may write to router registers, modify UCI configs, reload Wi-Fi, or flash binaries without explicit coordinator authorization.

## 2. MT7996 Hardware & Kernel Safety Rules

- **NEVER read the 5 broken `mt76` debugfs nodes** on `kmod-mt7996e-6.18.66.2026.12.09~d51a5f8f-r28`:
  - `ple_info`, `pse_info`, `twt_stats`, `fw_wm_info`, `rdd_monitor`
  - Reading any of these 5 nodes triggers an ARM64 kernel Oops and reboots the router.
- **Verified-safe debugfs nodes**: `regidx`, `regval`, `tx_stats`, `vow_atf`, `max_ppdu_us`, `implicit_txbf`, `napi_threaded`, `tx_nokey_drops`.
- When reading on-chip WM RAM via `regidx`/`regval`, perform strictly 32-bit aligned reads within the verified `mt7996_mem_regions` ranges (`ULM0/1/2`, `SRAM`, `CRAM0/1`) and throttle gently if needed to keep router load minimal.

## 3. Role Ownership Matrix (No File Collisions)

| Role | Exclusive Write Scope | Read Scope |
|---|---|---|
| `extractor` | `scripts/`, `dumps/`, `docs/MEMORY_MAP.md` | Project dir + read-only `regidx`/`regval` on `192.168.3.1` |
| `eht-analyst` | `docs/FINDINGS_1220.md` | Project dir + `zword` (`/root/zword/samples/mt7996-muru/`) |
| `ofdma-analyst` | `docs/FINDINGS_1204.md` | Project dir + `zword` (`/root/zword/samples/mt7996-muru/`) |
| `patch-designer` | `patches/`, `docs/PATCH_PLAN.md`, `tests/` | Project dir + `zword` + upstream `openwrt/mt76` source |
| `verifier` | `reports/VERIFICATION.md` | Read-only across entire project dir + `zword` + `tests/` |

## 4. Evidence & Terminology Standards

- Use neutral, precise systems-engineering terminology throughout code, docs, and board posts.
- Every disassembly finding must cite exact virtual address, raw instruction bytes, decoded RV32IMC instruction, and affected register/struct offset.
- Distinguish clearly between **verified facts** (directly observed in bytes/pseudocode/hardware) and **hypotheses** pending runtime confirmation.
