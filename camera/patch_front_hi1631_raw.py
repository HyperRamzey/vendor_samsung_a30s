#!/usr/bin/env python3
"""patch_front_hi1631_raw.py -- align front HI1631 (id 2) active-array & stream tables to 2304x1728.

ROOT CAUSE (measured 2026-12-28 on SM-A307FN, live v0.8.9.1)
------------------------------------------------------------
Front sensor HI1631 (public id 2) mirrors the exact IMX576 pre-v143 geometry lie:
  - ExynosCameraSensorHI1631Base advertises 4608x3456 for sensorMax, activeArray,
    pixelArray, and its top YUV/JPEG/RAW stream entries.
  - FIMC-IS actually streams 2x2-binned 2304x1728 10-bit GRBG Bayer into the top
    25% of the buffer (`oldCropSize(0,0,2304,1728)`, matching HI1631Base+0x1e0 =
    0x6C000000900), leaving 75% zeros.
  - Because of the 4608x3456 vs 2304x1728 mismatch, AGC Front HDR+ Enhanced
    (`isZsl=false`) fails in ~1.7 s (`shot_log: FAILED`).

THE PATCH (idempotent, byte-verified, zero size change)
-------------------------------------------------------
Verified in IDA Pro (`libexynoscamera3.so.i64`) against `ExynosCameraSensorHI1631Base`
(`0xc9b78`) and `ExynosCameraSensorHI1631` (`0xaa994`, which uses dedicated tables for
id 1 cropped selfie and inherits Base's unshared tables for id 2 full front):
  1. Literal pool at file 0x0c9080 / 0x0c9090 / 0x0c90b0 (`ea 0x0ca080..0x0ca0b7`):
     Rewrite HI1631Base `sensorMax`, `maxPic`, `activeArray`, and `maxPreview` from
     4608x3456 to 2304x1728 (leaving 0x0c90b8 `3824x2868` for id 1 untouched).
  2. HI1631Base stream tables (`+433` YUV `0x1b080c`, `+435` RAW `0x1b084c`,
     `+436` JPEG `0x1b085c`, `+438` extra `0x1b089c`):
     Halve each >2304-wide record in place (`4608x3456 -> 2304x1728`,
     `4608x2592 -> 2304x1296`, `4608x2552 -> 2304x1276`, `4608x2128 -> 2304x1064`,
     `3456x3456 -> 1728x1728`), keeping zero duplicate size tuples and zero table
     size change.

Usage:
    ./patch_front_hi1631_raw.py --check
    ./patch_front_hi1631_raw.py
    ./patch_front_hi1631_raw.py --in A.so --out B.so
"""

import argparse
import hashlib
import os
import struct
import sys
from pathlib import Path

TREE = Path("/mnt/aosp/rom/crdroid16/vendor/samsung/a30s/proprietary/vendor/lib/libexynoscamera3.so")
BASE_MD5 = "a9995ac5526d7c8974c017ac9f3ddcaa"


def pair(w: int, h: int) -> bytes:
    return struct.pack("<II", w, h)


EDITS = [
    # HI1631Base literal pool (ea = foff + 0x1000)
    ("HI1631Base +0x1d8 (qword_CA080 lo): 4608x3456 -> 2304x1728", 0x0C9080, pair(4608, 3456), pair(2304, 1728)),
    ("HI1631Base +0x1c8 (qword_CA090 lo): 4608x3456 -> 2304x1728", 0x0C9090, pair(4608, 3456), pair(2304, 1728)),
    ("HI1631Base +0x1d0 (qword_CA090 hi): 4608x3456 -> 2304x1728", 0x0C9098, pair(4608, 3456), pair(2304, 1728)),
    ("HI1631Base +0x1e8 (qword_CA0B0 lo): 4608x3456 -> 2304x1728", 0x0C90B0, pair(4608, 3456), pair(2304, 1728)),
    # HI1631Base +433 YUV/PRIVATE stream table (ea = foff + 0x3000)
    ("HI1631Base +433[0] YUV: 4608x3456 -> 2304x1728", 0x1B080C, pair(4608, 3456), pair(2304, 1728)),
    ("HI1631Base +433[1] YUV: 4608x2592 -> 2304x1296", 0x1B081C, pair(4608, 2592), pair(2304, 1296)),
    ("HI1631Base +433[2] YUV: 4608x2128 -> 2304x1064", 0x1B082C, pair(4608, 2128), pair(2304, 1064)),
    ("HI1631Base +433[3] YUV: 3456x3456 -> 1728x1728", 0x1B083C, pair(3456, 3456), pair(1728, 1728)),
    # HI1631Base +435 RAW/reproc table
    ("HI1631Base +435[0] RAW: 4608x3456 -> 2304x1728", 0x1B084C, pair(4608, 3456), pair(2304, 1728)),
    # HI1631Base +436 JPEG/BLOB table
    ("HI1631Base +436[0] JPEG: 4608x3456 -> 2304x1728", 0x1B085C, pair(4608, 3456), pair(2304, 1728)),
    ("HI1631Base +436[1] JPEG: 4608x2592 -> 2304x1296", 0x1B086C, pair(4608, 2592), pair(2304, 1296)),
    ("HI1631Base +436[2] JPEG: 4608x2128 -> 2304x1064", 0x1B087C, pair(4608, 2128), pair(2304, 1064)),
    ("HI1631Base +436[3] JPEG: 3456x3456 -> 1728x1728", 0x1B088C, pair(3456, 3456), pair(1728, 1728)),
    # HI1631Base +438 extra table (stride 20)
    ("HI1631Base +438[0] extra: 4608x3456 -> 2304x1728", 0x1B089C, pair(4608, 3456), pair(2304, 1728)),
    ("HI1631Base +438[1] extra: 4608x2552 -> 2304x1276", 0x1B08B0, pair(4608, 2552), pair(2304, 1276)),
    ("HI1631Base +438[2] extra: 4608x2128 -> 2304x1064", 0x1B08C4, pair(4608, 2128), pair(2304, 1064)),
    ("HI1631Base +438[3] extra: 3456x3456 -> 1728x1728", 0x1B08D8, pair(3456, 3456), pair(1728, 1728)),
]


def verify_anchors(data: bytes) -> bool:
    checks = [
        (0x0C9088, pair(2304, 1728), "HI1631Base +0x1e0 ISP Bayer 2304x1728"),
        (0x0C90B8, pair(3824, 2868), "HI1631Base id 1 crop 3824x2868"),
        (0x1B0814, struct.pack("<II", 33331760, 1), "HI1631Base +433[0] duration/flag"),
        (0x1B0864, struct.pack("<II", 50000000, 1), "HI1631Base +436[0] duration/flag"),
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
    tmp = Path(str(dst) + ".patch_hi1631.tmp")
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
