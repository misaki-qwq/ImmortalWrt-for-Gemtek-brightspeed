#!/usr/bin/env python3
"""
Read-only MT7996 WM RAM extractor for mt7996-muru-lab.

Compiles scripts/mt76_regdump.c as a freestanding static aarch64 binary,
uploads it to /tmp/mt76_regdump on the router, verifies the 8 live anchor
words, streams all 6 verified mt7996_mem_regions (SRAM, ULM0, ULM1, ULM2,
CRAM0, CRAM1) over SSH into dumps/*.bin, and unconditionally cleans up
/tmp/mt76_regdump on exit.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
DUMPS_DIR = ROOT / "dumps"
ORIG_FW = DUMPS_DIR / "orig" / "mt7996_wm.bin"
C_SRC = SCRIPTS_DIR / "mt76_regdump.c"

# Verified mt7996_coredump_get_mem_layout() RAM windows
MEM_REGIONS: list[tuple[str, int, int]] = [
    ("SRAM", 0x00400000, 0x00068000),
    ("ULM0", 0x00800000, 0x00050000),
    ("ULM1", 0x00900000, 0x00038000),
    ("ULM2", 0x02200000, 0x00040000),
    ("CRAM0", 0xE0000000, 0x00160000),
    ("CRAM1", 0xE0160000, 0x0011C000),
]

# Verified live spot-read anchors (docs/ARCHITECTURE.md)
ANCHORS: list[tuple[int, tuple[int, ...]]] = [
    (
        0xE00FD630,
        (
            0x45019782,
            0x92C89324,
            0x893284AA,
            0x1097C62E,
            0x80E72083,
            0x45B23140,
        ),
    ),
    (
        0x00923BC8,
        (
            0xFCE696E3,
            0x00A4C683,
        ),
    ),
]


def ssh_cmd(host: str, remote_cmd: str) -> bytes:
    return subprocess.check_output(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, remote_cmd]
    )


def build_reader(out_path: Path) -> None:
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


def read_range(host: str, remote_bin: str, addr: int, length: int, yield_words: int) -> bytes:
    data = ssh_cmd(
        host, f"{remote_bin} 0x{addr:08x} 0x{length:08x} {yield_words}"
    )
    if len(data) != length:
        raise RuntimeError(
            f"short read for 0x{addr:08x}+0x{length:x}: got {len(data)} bytes"
        )
    return data


def verify_anchors_live(host: str, remote_bin: str) -> None:
    for addr, expected in ANCHORS:
        raw = read_range(host, remote_bin, addr, len(expected) * 4, 0)
        got = struct.unpack(f"<{len(expected)}I", raw)
        if got != expected:
            exp_s = " ".join(f"0x{w:08x}" for w in expected)
            got_s = " ".join(f"0x{w:08x}" for w in got)
            raise RuntimeError(
                f"anchor mismatch at 0x{addr:08x}:\n  expected: {exp_s}\n  got:      {got_s}"
            )
        print(f"[anchor] OK 0x{addr:08x} ({len(expected)} words): " + " ".join(f"0x{w:08x}" for w in got))


def verify_anchors_in_dumps() -> None:
    cram0 = (DUMPS_DIR / "CRAM0.bin").read_bytes()
    ulm1 = (DUMPS_DIR / "ULM1.bin").read_bytes()
    windows = {
        "CRAM0": (0xE0000000, cram0),
        "ULM1": (0x00900000, ulm1),
    }
    for addr, expected in ANCHORS:
        matched = False
        for name, (base, buf) in windows.items():
            if base <= addr < base + len(buf):
                off = addr - base
                got = struct.unpack_from(f"<{len(expected)}I", buf, off)
                if got != expected:
                    raise RuntimeError(f"dump anchor mismatch in {name} at 0x{addr:08x}")
                print(f"[dump-check] OK {name}+0x{off:x} (0x{addr:08x}) matches all {len(expected)} words")
                matched = True
                break
        if not matched:
            raise RuntimeError(f"anchor 0x{addr:08x} not covered by dumps")


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract MT7996 WM RAM regions over read-only SSH")
    ap.add_argument("--host", default="root@192.168.3.1", help="Router SSH target")
    ap.add_argument("--yield-words", type=int, default=4096, help="100us yield interval in 32-bit words")
    ap.add_argument("--anchors-only", action="store_true", help="Only verify live anchors and exit")
    args = ap.parse_args()

    DUMPS_DIR.mkdir(parents=True, exist_ok=True)
    remote_bin = "/tmp/mt76_regdump"

    with tempfile.TemporaryDirectory() as td:
        local_bin = Path(td) / "mt76_regdump"
        build_reader(local_bin)
        subprocess.check_call(
            ["scp", "-q", "-o", "BatchMode=yes", str(local_bin), f"{args.host}:{remote_bin}"]
        )
        try:
            ssh_cmd(args.host, f"chmod 700 {remote_bin}")
            verify_anchors_live(args.host, remote_bin)
            if args.anchors_only:
                return 0

            # Spot-check start and end word of each RAM window before full stream
            for name, base, size in MEM_REGIONS:
                w0 = struct.unpack("<I", read_range(args.host, remote_bin, base, 4, 0))[0]
                w1 = struct.unpack("<I", read_range(args.host, remote_bin, base + size - 4, 4, 0))[0]
                print(f"[probe] {name:5s} 0x{base:08x}..0x{base+size:08x}: first=0x{w0:08x} last=0x{w1:08x}")

            t_all = time.monotonic()
            total_bytes = 0
            for name, base, size in MEM_REGIONS:
                t0 = time.monotonic()
                data = read_range(args.host, remote_bin, base, size, args.yield_words)
                dt = time.monotonic() - t0
                sha = hashlib.sha256(data).hexdigest()
                out_path = DUMPS_DIR / f"{name}.bin"
                tmp_path = DUMPS_DIR / f"{name}.bin.tmp"
                tmp_path.write_bytes(data)
                os.replace(tmp_path, out_path)
                total_bytes += len(data)
                print(
                    f"[dump] {name:5s} 0x{base:08x} len=0x{size:06x} ({size:7d} B) "
                    f"in {dt:5.2f}s ({size/dt/1024:6.1f} KiB/s) sha256={sha}"
                )

            dt_all = time.monotonic() - t_all
            print(f"[summary] extracted {total_bytes} bytes in {dt_all:.2f}s ({total_bytes/dt_all/1024:.1f} KiB/s)")
            verify_anchors_in_dumps()
        finally:
            # Unconditionally remove temporary binary from router /tmp
            subprocess.call(
                ["ssh", "-o", "BatchMode=yes", args.host, f"rm -f {remote_bin}"]
            )
            check = subprocess.check_output(
                ["ssh", "-o", "BatchMode=yes", args.host, f"test ! -e {remote_bin} && echo CLEAN"]
            ).decode().strip()
            print(f"[cleanup] router {remote_bin}: {check}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
