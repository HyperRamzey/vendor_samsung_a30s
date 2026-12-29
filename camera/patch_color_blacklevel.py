#!/usr/bin/env python3
"""patch_color_blacklevel.py -- remove stale tbl35 3.5x blue boost and set blackLevelPattern=64 on all sensors.

ROOT CAUSE (measured 2026-12-28 on SM-A307FN, live v0.8.9.1)
------------------------------------------------------------
1. Stale tbl35 blue over-boost (0xfcb18 -> cave 0xb6ad0, row2 x 7/2 = 3.5x):
   On 2026-10-21, AGC.apk (a91c9581) had a temporary `lib_gpu_rgb_blue_key` fallback
   of 0.47f (-53% blue) baked into `com/Globals$1$1.smali:275`. On 2026-10-27, tbl35
   was calibrated against that unprimed APK, multiplying COLOR_CORRECTION_TRANSFORM
   row 2 (blue) by 3.5x purely to cancel the forgotten 0.47f APK blue-cut. Once
   lib_gpu_rgb_blue_key=0 (or clean AGC.apk with 0.0f identity) runs, tbl35 turns
   every HDR+E and Night Sight capture violently neon blue (measured B/G = 2.44..4.98
   in HDR+E and 1.78..3.02 in Night Sight on low-light floor). Restoring the stock
   publish call `BL 0x18D42C` at 0xfcb18 immediately restores neutral white balance
   (measured R/G = 1.08..1.12, B/G = 0.91..0.98 across all luminance bands in both
   HDR+E and Night Sight, with zero pink toe).

2. Missing blackLevelPattern=[64,64,64,64] on aux & front sensors (ids 1, 2, 3, 4):
   All four physical sensors on A30s are 10-bit (whiteLevel=1023) with a ~64 black
   pedestal measured directly from delivered RAW16 frames on 8d85c5cb (auxnoraw=0):
     - id 0 IMX576 (Main Wide):   p1 = 60..66  (already patched at 0xc42a4: bl64)
     - id 2 HI1631 (Front 16MP):  p1 = 65      (HAL reported [0,0,0,0])
     - id 3 S5K4HA (Ultrawide):   p1 = 52..55, p5 = 58..60 (HAL reported [0,0,0,0])
     - id 4 GC5035 (Depth 5MP):   p1 = 63, p5 = 64 (HAL reported [0,0,0,0])
   With blackLevelPattern=[0,0,0,0], AGC HDR+ on id 3 Ultrawide washed out blacks to
   lum=79.8 with severe magenta/purple toe (R/G=5.22, B/G=9.08).

THE PATCH (idempotent, byte-verified, zero size change)
-------------------------------------------------------
- At 0xfcb18 (file 0xfbb18): restore stock `BL 0x18D42C` (`90f088fc`) from tbl35's
  `BL 0xB6AD0` (`b9f7daff`).
- In the freed dead cave at 0xb6ad0 (file 0xb5ad0, inside unreferenced
  dumpToFilePacked12): place a 10-byte Thumb-2 NEON helper:
      0xb6ad0: ef84 8050   vmov.i32 q4, #0x40
      0xb6ad4: f900 8acf   vst1.64  {d8, d9}, [r0]
      0xb6ad8: 4770        bx       lr
- Replace the 4-byte `vst1.64 {d8, d9}, [r0]` blackLevelPattern store (offset +0x4e8)
  in each of the three remaining sensor base constructors with a 4-byte `BL 0xb6ad0`.
  IDA verification confirmed LR is saved in PUSH and dead at all three sites, and Q4
  (D8-D9) is never read again before VPOP {D8-D9} in the epilogue:
    - ExynosCameraSensor4HABase    (0xc8760, file 0xc7760): 00f9cf8a -> eef7b6f9
    - ExynosCameraSensorHI1631Base (0xc9f46, file 0xc8f46): 00f9cf8a -> ecf7c3fd
    - ExynosCameraSensorGC5035Base (0xca4f0, file 0xc94f0): 00f9cf8a -> ecf7eefa

Usage:
    ./patch_color_blacklevel.py --check
    ./patch_color_blacklevel.py
    ./patch_color_blacklevel.py --in A.so --out B.so
"""

import argparse
import hashlib
import os
import struct
import sys
from pathlib import Path

TREE = Path("/mnt/aosp/rom/crdroid16/vendor/samsung/a30s/proprietary/vendor/lib/libexynoscamera3.so")
BASE_MD5 = "8d85c5cb643d55901d5c140de05b87e0"
TEXT_BIAS = 0x1000

CAVE_EA = 0xB6AD0
CAVE_OFF = CAVE_EA - TEXT_BIAS

HELPER_BYTES = bytes.fromhex(
    "84ef5080"  # vmov.i32 q4, #0x40
    "00f9cf8a"  # vst1.64 {d8, d9}, [r0]
    "7047"      # bx lr
)


def encode_thumb_bl(from_ea: int, to_ea: int) -> bytes:
    delta = to_ea - (from_ea + 4)
    if (delta & 1) != 0 or not (-0x1000000 <= delta < 0x1000000):
        raise ValueError(f"BL out of range: 0x{from_ea:x} -> 0x{to_ea:x}")
    s = (delta >> 24) & 1
    i1 = (delta >> 23) & 1
    i2 = (delta >> 22) & 1
    imm10 = (delta >> 12) & 0x3FF
    imm11 = (delta >> 1) & 0x7FF
    j1 = (i1 ^ s ^ 1) & 1
    j2 = (i2 ^ s ^ 1) & 1
    return struct.pack(
        "<HH",
        0xF000 | (s << 10) | imm10,
        0xD000 | (j1 << 13) | (j2 << 11) | imm11,
    )


EDITS = [
    (
        "translateColorMetaData: restore stock BL CameraMetadata::update (remove tbl35 x3.5 blue boost)",
        0xFCB18 - TEXT_BIAS,
        bytes.fromhex("b9f7daff"),
        encode_thumb_bl(0xFCB18, 0x18D42C),
    ),
    (
        "cave 0xb6ad0: install 10-byte bl64_store_q4 helper",
        CAVE_OFF,
        bytes.fromhex("10b50126d2f800c006fb"),  # first 10 bytes of tbl35 cave
        HELPER_BYTES,
    ),
    (
        "ExynosCameraSensor4HABase (id 3 Ultrawide): blackLevelPattern -> [64,64,64,64]",
        0xC8760 - TEXT_BIAS,
        bytes.fromhex("00f9cf8a"),
        encode_thumb_bl(0xC8760, CAVE_EA),
    ),
    (
        "ExynosCameraSensorHI1631Base (id 1/2 Front): blackLevelPattern -> [64,64,64,64]",
        0xC9F46 - TEXT_BIAS,
        bytes.fromhex("00f9cf8a"),
        encode_thumb_bl(0xC9F46, CAVE_EA),
    ),
    (
        "ExynosCameraSensorGC5035Base (id 4 Depth): blackLevelPattern -> [64,64,64,64]",
        0xCA4F0 - TEXT_BIAS,
        bytes.fromhex("00f9cf8a"),
        encode_thumb_bl(0xCA4F0, CAVE_EA),
    ),
]


def verify_anchors(data: bytes) -> bool:
    """Confirm surrounding instructions match the analysed 8d85c5cb binary."""
    checks = [
        (0xFCB10 - TEXT_BIAS, bytes.fromhex("06aa204601210923"), "translateColorMetaData head"),
        (0xC8758 - TEXT_BIAS, bytes.fromhex("04f59d60"), "4HABase ADD.W R0, R4, #0x4E8"),
        (0xC9F3C - TEXT_BIAS, bytes.fromhex("04f59d60"), "HI1631Base ADD.W R0, R4, #0x4E8"),
        (0xCA4E8 - TEXT_BIAS, bytes.fromhex("04f59d60"), "GC5035Base ADD.W R0, R4, #0x4E8"),
    ]
    for off, want, label in checks:
        got = data[off : off + len(want)]
        if got != want:
            print(f"ABORT: anchor mismatch at 0x{off:x} ({label}): got {got.hex()}, want {want.hex()}")
            return False
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="src", default=str(TREE))
    ap.add_argument("--out", dest="dst", default=None, help="default: patch --in in place")
    ap.add_argument("--check", action="store_true", help="report state and write nothing")
    ap.add_argument("--force", action="store_true", help="ignore base md5 guard")
    a = ap.parse_args()

    src = Path(a.src)
    data = bytearray(src.read_bytes())
    md5 = hashlib.md5(bytes(data), usedforsecurity=False).hexdigest()
    print(f"input   : {src} ({len(data)} B)")
    print(f"md5     : {md5}  (base {BASE_MD5})")

    if not verify_anchors(bytes(data)):
        return 1

    state = []
    for name, off, want, new in EDITS:
        cur = bytes(data[off : off + len(want)])
        if cur == new:
            state.append(("patched", name, off, cur, want, new))
        elif cur == want:
            state.append(("todo", name, off, cur, want, new))
        else:
            print(f"ABORT at 0x{off:x}: found {cur.hex()}, expected {want.hex()} or {new.hex()}")
            print(f"        {name}")
            return 1

    done = sum(1 for s in state if s[0] == "patched")
    todo = sum(1 for s in state if s[0] == "todo")
    for st, name, off, cur, _want, new in state:
        print(f"  [{st:<7}] off=0x{off:06x} {cur.hex()} -> {new.hex()}  {name}")

    if done == len(EDITS):
        print("already fully patched; nothing written")
        return 0
    if md5 != BASE_MD5 and not a.force:
        print(f"ABORT: md5 {md5} != {BASE_MD5}; pass --force if intentional")
        return 1
    if a.check:
        print(f"check only: {done} patched, {todo} pending")
        return 0

    for st, _name, off, _cur, _want, new in state:
        if st == "todo":
            data[off : off + len(new)] = new

    dst = Path(a.dst) if a.dst else src
    tmp = Path(str(dst) + ".patch_color_bl.tmp")
    tmp.write_bytes(bytes(data))
    os.replace(tmp, dst)
    os.utime(dst, None)

    back = dst.read_bytes()
    ok = len(back) == len(data) and all(back[o : o + len(n)] == n for _nm, o, _w, n in EDITS)
    print(f"wrote   : {dst} ({len(back)} B)  md5 {hashlib.md5(back, usedforsecurity=False).hexdigest()}")
    print(f"verify  : {'ALL PATCH SITES CORRECT' if ok else 'MISMATCH'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
