#!/usr/bin/env python3
"""
Phase 5.2 read-only hardware CR differential capture tool for mt7996-muru-lab.

Reads ONLY the Gate-5A-approved register allowlist from docs/CR_ALLOWLIST.json
via freestanding static aarch64 scripts/mt76_crdump.c over SSH (O_RDONLY regval),
captures back-to-back snapshots (default 2.0s apart) to separate volatile from
sticky registers, computes the collapsed-vs-healthy differential into
dumps/cr_diff_1204.json, and updates dumps/SHA256SUMS.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
DUMPS_DIR = ROOT / "dumps"
ALLOWLIST_PATH = ROOT / "docs" / "CR_ALLOWLIST.json"
C_SRC = SCRIPTS_DIR / "mt76_crdump.c"
SHA_FILE = DUMPS_DIR / "SHA256SUMS"


def load_allowlist(path: Path) -> tuple[str, list[dict[str, Any]]]:
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    doc = json.loads(raw.decode("utf-8"))
    regs = doc["registers"]
    seen: set[int] = set()
    validated: list[dict[str, Any]] = []
    for entry in regs:
        addr = int(entry["addr"], 16)
        if addr & 3:
            raise ValueError(f"unaligned address in allowlist: {entry['addr']}")
        if not ((0x820C0000 <= addr <= 0x820FFFFC) or (0x83000000 <= addr <= 0x831FFFFC)):
            raise ValueError(f"out-of-window address in allowlist: {entry['addr']}")
        if addr in seen:
            raise ValueError(f"duplicate address in allowlist: {entry['addr']}")
        seen.add(addr)
        validated.append(entry)
    return digest, validated


def build_crdump(out_path: Path) -> None:
    subprocess.check_call(
        [
            "aarch64-linux-gnu-gcc",
            "-nostdlib",
            "-static",
            "-O2",
            "-Wall",
            "-Wextra",
            "-fno-builtin",
            "-o",
            str(out_path),
            str(C_SRC),
        ]
    )


def run_single_snapshot(
    host: str,
    remote_bin: str,
    allowlist_sha: str,
    regs: list[dict[str, Any]],
    label: str,
) -> dict[str, Any]:
    stdin_payload = "".join(f"0x{int(r['addr'], 16):08x}\n" for r in regs).encode("ascii")
    t0 = time.monotonic()
    out = subprocess.check_output(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, remote_bin],
        input=stdin_payload,
    ).decode("ascii")
    dt = time.monotonic() - t0

    values: dict[str, str] = {}
    for line in out.strip().splitlines():
        parts = line.split()
        if len(parts) != 2:
            raise RuntimeError(f"unexpected output line: {line!r}")
        addr_s, val_s = parts[0].lower(), parts[1].lower()
        values[addr_s] = val_s

    if len(values) != len(regs):
        raise RuntimeError(f"expected {len(regs)} registers, got {len(values)}")

    entries: list[dict[str, Any]] = []
    for r in regs:
        key = f"0x{int(r['addr'], 16):08x}"
        if key not in values:
            raise RuntimeError(f"missing address in output: {key}")
        entries.append(
            {
                "addr": key,
                "value": values[key],
                "name_or_block": r.get("name_or_block", ""),
                "band_scope": r.get("band_scope", ""),
            }
        )

    return {
        "schema_version": 1,
        "label": label,
        "captured_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "duration_s": round(dt, 4),
        "allowlist_path": "docs/CR_ALLOWLIST.json",
        "allowlist_sha256": allowlist_sha,
        "count": len(entries),
        "values": values,
        "entries": entries,
    }


def capture_pair(
    host: str,
    out_a: Path,
    out_b: Path,
    label_prefix: str,
    gap_s: float,
    allowlist_path: Path,
) -> None:
    allowlist_sha, regs = load_allowlist(allowlist_path)
    remote_bin = "/tmp/mt76_crdump"
    with tempfile.TemporaryDirectory() as td:
        local_bin = Path(td) / "mt76_crdump"
        build_crdump(local_bin)
        subprocess.check_call(
            ["scp", "-q", "-o", "BatchMode=yes", str(local_bin), f"{host}:{remote_bin}"]
        )
        try:
            subprocess.check_call(
                ["ssh", "-o", "BatchMode=yes", host, f"chmod 700 {remote_bin}"]
            )
            snap_a = run_single_snapshot(host, remote_bin, allowlist_sha, regs, f"{label_prefix}_a")
            print(f"[snap] {label_prefix}_a: {snap_a['count']} CRs in {snap_a['duration_s']}s")
            time.sleep(gap_s)
            snap_b = run_single_snapshot(host, remote_bin, allowlist_sha, regs, f"{label_prefix}_b")
            print(f"[snap] {label_prefix}_b: {snap_b['count']} CRs in {snap_b['duration_s']}s")
        finally:
            subprocess.call(["ssh", "-o", "BatchMode=yes", host, f"rm -f {remote_bin}"])
            check = (
                subprocess.check_output(
                    ["ssh", "-o", "BatchMode=yes", host, f"test ! -e {remote_bin} && echo CLEAN"]
                )
                .decode()
                .strip()
            )
            print(f"[cleanup] router {remote_bin}: {check}")

    out_a.parent.mkdir(parents=True, exist_ok=True)
    out_a.write_text(json.dumps(snap_a, indent=2) + "\n", encoding="utf-8")
    out_b.write_text(json.dumps(snap_b, indent=2) + "\n", encoding="utf-8")

    volatile = [k for k in snap_a["values"] if snap_a["values"][k] != snap_b["values"][k]]
    print(f"[pair] wrote {out_a.name}, {out_b.name}; intra-pair volatile={len(volatile)}")


def compute_diff(
    collapsed_a_path: Path,
    collapsed_b_path: Path,
    healthy_a_path: Path,
    healthy_b_path: Path,
    allowlist_path: Path,
    out_path: Path,
) -> None:
    allowlist_sha, regs = load_allowlist(allowlist_path)
    ca = json.loads(collapsed_a_path.read_text(encoding="utf-8"))
    cb = json.loads(collapsed_b_path.read_text(encoding="utf-8"))
    ha = json.loads(healthy_a_path.read_text(encoding="utf-8"))
    hb = json.loads(healthy_b_path.read_text(encoding="utf-8"))

    sticky_diffs: list[dict[str, Any]] = []
    volatile_entries: list[dict[str, Any]] = []
    unchanged_count = 0

    for r in regs:
        addr = f"0x{int(r['addr'], 16):08x}"
        va0, va1 = int(ca["values"][addr], 16), int(cb["values"][addr], 16)
        vh0, vh1 = int(ha["values"][addr], 16), int(hb["values"][addr], 16)
        vol_c = va0 != va1
        vol_h = vh0 != vh1

        if vol_c or vol_h:
            volatile_entries.append(
                {
                    "addr": addr,
                    "name_or_block": r.get("name_or_block", ""),
                    "band_scope": r.get("band_scope", ""),
                    "wm_xref_addr": r.get("wm_xref_addr", ""),
                    "collapsed_a": f"0x{va0:08x}",
                    "collapsed_b": f"0x{va1:08x}",
                    "healthy_a": f"0x{vh0:08x}",
                    "healthy_b": f"0x{vh1:08x}",
                    "volatile_in_collapsed": vol_c,
                    "volatile_in_healthy": vol_h,
                }
            )
        elif va0 != vh0:
            xor_v = va0 ^ vh0
            sticky_diffs.append(
                {
                    "addr": addr,
                    "name_or_block": r.get("name_or_block", ""),
                    "band_scope": r.get("band_scope", ""),
                    "wm_xref_addr": r.get("wm_xref_addr", ""),
                    "wm_insn": r.get("wm_insn", ""),
                    "access_observed": r.get("access_observed", ""),
                    "collapsed": f"0x{va0:08x}",
                    "healthy": f"0x{vh0:08x}",
                    "xor_mask": f"0x{xor_v:08x}",
                    "bits_set_in_collapsed": f"0x{va0 & ~vh0:08x}",
                    "bits_cleared_in_collapsed": f"0x{vh0 & ~va0:08x}",
                    "changed_bit_indices": [b for b in range(32) if (xor_v >> b) & 1],
                }
            )
        else:
            unchanged_count += 1

    report = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "allowlist_sha256": allowlist_sha,
        "inputs": {
            "collapsed_a": collapsed_a_path.name,
            "collapsed_b": collapsed_b_path.name,
            "healthy_a": healthy_a_path.name,
            "healthy_b": healthy_b_path.name,
        },
        "summary": {
            "total_registers": len(regs),
            "sticky_diff_count": len(sticky_diffs),
            "volatile_count": len(volatile_entries),
            "unchanged_count": unchanged_count,
        },
        "sticky_diffs": sticky_diffs,
        "volatile": volatile_entries,
    }
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(
        f"[diff] total={len(regs)} sticky_diff={len(sticky_diffs)} "
        f"volatile={len(volatile_entries)} unchanged={unchanged_count} -> {out_path}"
    )
    for d in sticky_diffs:
        print(
            f"  STICKY {d['addr']} ({d['name_or_block']}, {d['band_scope']}): "
            f"collapsed={d['collapsed']} healthy={d['healthy']} xor={d['xor_mask']} bits={d['changed_bit_indices']}"
        )


def update_sha256sums(dumps_dir: Path) -> None:
    ordered = [
        "orig/mt7996_wm.bin",
        "SRAM.bin",
        "ULM0.bin",
        "ULM1.bin",
        "ULM2.bin",
        "CRAM0.bin",
        "CRAM1.bin",
        "mt7996_wm_20260721.elf",
        "cr_collapsed_a.json",
        "cr_collapsed_b.json",
        "cr_healthy_a.json",
        "cr_healthy_b.json",
        "cr_diff_1204.json",
    ]
    lines: list[str] = []
    for rel in ordered:
        p = dumps_dir / rel
        if p.exists():
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            lines.append(f"{digest}  {rel}")
    SHA_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[sha256sums] wrote {len(lines)} entries to {SHA_FILE}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Capture and diff Gate-5A-approved MT7996 CRs")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_cap = sub.add_parser("capture", help="Capture a back-to-back snapshot pair")
    p_cap.add_argument("--host", default="root@192.168.3.1")
    p_cap.add_argument("--label", required=True, choices=["collapsed", "healthy"])
    p_cap.add_argument("--gap", type=float, default=2.0)
    p_cap.add_argument("--allowlist", type=Path, default=ALLOWLIST_PATH)

    p_diff = sub.add_parser("diff", help="Compute collapsed vs healthy CR differential")
    p_diff.add_argument("--allowlist", type=Path, default=ALLOWLIST_PATH)
    p_diff.add_argument("--out", type=Path, default=DUMPS_DIR / "cr_diff_1204.json")

    sub.add_parser("checksums", help="Regenerate dumps/SHA256SUMS")

    args = ap.parse_args()
    if args.cmd == "capture":
        out_a = DUMPS_DIR / f"cr_{args.label}_a.json"
        out_b = DUMPS_DIR / f"cr_{args.label}_b.json"
        capture_pair(args.host, out_a, out_b, args.label, args.gap, args.allowlist)
    elif args.cmd == "diff":
        compute_diff(
            DUMPS_DIR / "cr_collapsed_a.json",
            DUMPS_DIR / "cr_collapsed_b.json",
            DUMPS_DIR / "cr_healthy_a.json",
            DUMPS_DIR / "cr_healthy_b.json",
            args.allowlist,
            args.out,
        )
        update_sha256sums(DUMPS_DIR)
    elif args.cmd == "checksums":
        update_sha256sums(DUMPS_DIR)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
