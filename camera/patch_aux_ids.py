#!/usr/bin/env python3
"""patch_aux_ids.py — publish the two unused rear sensors of the A30s as public cameras 3 and 4.

Device: Samsung A30s (SM-A307FN, exynos7885/7904), crDroid 16. Blob: vendor/lib/libexynoscamera3.so,
md5 3fbedd6da7e18560a3739afa4ee08b11 (tree copy == device copy, both measured).

What is actually wrong
----------------------
The HAL knows all the rear sensors and can open them. It just refuses to *enumerate* two of them:

    libexynoscamera3.so  getExynosCameraVendorDeviceInfoSize()            -> 7 rows
                         device-info table @ file offset 1671240, stride 24,
                         row.camInfoIndex = 0, 1, 2, 20, 23, 50, 52

    camera.exynos7904.so HAL_getNumberOfCameras()
        for (i = 0; i < 7; i++) {
            id = getExynosCameraDeviceInfoByCamIndex(i)->camInfoIndex;
            if (id <= 19 && getCameraIdInfo(&id) >= 1 && master != -1) count++;
        }

Only 0, 1, 2 are <= 19, so the count is 3 and 50/52 never become cameras. That filter is not the only
gate: the shim asks for public ids 0..count-1 contiguously, and getCameraIdInfo() resolves exactly
{0,1,2} in the low branch and {20,23,50,52} elsewhere - so even with the filter widened, ids 3..N-1
would fail and LegacyCameraProviderImpl_2_4::initialize() would not publish them. Registering the
extras from the provider instead is not reachable either: Samsung's prebuilt
android.hardware.camera.provider@2.4-legacy.so is older than its current header (no std::set<int>
mLegacyCameras in its symbol table), so a subclass compiled today reads base-class members at wrong
offsets and SIGSEGVs in addDeviceNames() (docs/projects/CAMERA.md §8ab.1), and replacing the whole
wrapper layer with the source-built AOSP shims makes AGC's HDR+ still path silently stop completing
(§8ab.7). The HAL's own enumeration is therefore the only lane that keeps Samsung's shims.

The patch
---------
Instead of adding cases, it retargets existing ones. getCameraIdInfo() dispatches

    0xaab16  CMP R1, #0x13 ; BLE loc_AAB36          ids <= 19  -> 0, 1, 2 handled, rest fail
    0xaab1e  CMP R1, #0x14 ; BEQ loc_AAB54          id 20 (logical dual wide+depth)
    0xaab22  CMP R1, #0x17 ; BNE fail               id 23 (logical dual wide+sub)
    0xaab46  CMP R1, #0x32 ; BEQ loc_AAB74          id 50 -> qword_AABD8 = {9,-1,2,-1}  camInfoIndex 9, master 2  (S5K4HA 8MP ultrawide, 1.42mm)
    0xaab4a  CMP R1, #0x34 ; (fall)                 id 52 -> qword_AABC8 = {11,-1,4,-1} camInfoIndex 11, master 4 (GC5035 5MP depth/sub, 1.90mm)

Public ids 20 and 23 are unreachable in practice - the count filter never exposes them and an app can
only open 0..count-1 - so their dispatch block is spent. It is retargeted to 3 and 4 and pointed at
the two existing aux bodies, and the low branch's "not 0/1/2 -> fail" is redirected into that block:

    0xaab1e  CMP R1, #3                       (was #0x14)
    0xaab20  BEQ loc_AAB74                    (was loc_AAB54; aux ultrawide body: R1=1, R3=&qword_AABD8)
    0xaab22  CMP R1, #4                       (was #0x17)
    0xaab24  BNE fail                         (unchanged)
    0xaab26  B   loc_AAB4E                    (was ADR R3, qword_AABA8; aux depth/sub body)
    0xaab3e  BNE loc_AAB1E                    (was loc_AAB88: ids 3..19 now reach the block above)
    table row 5 camInfoIndex 50 -> 3          (so the count loop sees 3 <= 19 and counts it)
    table row 6 camInfoIndex 52 -> 4

Result: count 5, public ids 0,1,2,3,4; 3 -> camInfoIndex 9 / master 2, 4 -> camInfoIndex 11 / master 4.
HAL_getCameraInfo() then reads static metadata from dword_8ACC[camInfoIndex], which is exactly the
path already proven to work for both sensors: with the unpatched blob, probing getCameraInfo(50) and
(52) returned facing=0 (BACK) and device_version=0x305, i.e. constructStaticInfo() succeeds for
camInfoIndex 9 and 11 (§8ab.4). No code is added, no cave, no new relocations - only 2-byte
branches and constants, every one of them disassembled back and checked in IDA.

Known, accepted loss: getCameraIdInfo() no longer resolves 20, 23, 50, 52. 20/23 were never
reachable; 50/52 were only ever reachable through this project's own probe property, which is now
inert (persist.vendor.camera.derp_extra_ids=none) and should use 3,4 from here on. Re-check after any
future blob update that nothing internal asks for the old numbers.

Encodings were derived, not guessed: T1 B<cond> is hi=D1/D0 and lo=imm8 with target = addr+4+imm8*2,
verified against the existing BNE at 0xaab24 (delta 96 -> 0x30 -> "30 d1") and BEQ at 0xaab20
(delta 48 -> 0x18 -> "18 d0").

Usage:
    ./patch_aux_ids.py                      # patch the tree blob in place
    ./patch_aux_ids.py --in A.so --out B.so
    ./patch_aux_ids.py --check              # report state, write nothing
"""
import argparse
import hashlib
import os

BASE_MD5 = "3fbedd6da7e18560a3739afa4ee08b11"
TREE = "/mnt/aosp/rom/crdroid16/vendor/samsung/a30s/proprietary/vendor/lib/libexynoscamera3.so"

# (name, file offset, bytes required before patching, bytes to write)
EDITS = [
    ("getCameraIdInfo: dispatch slot 1 tests public id 3 (was 20)",
     695070, bytes.fromhex("1429"), bytes.fromhex("0329")),
    ("getCameraIdInfo: id 3 -> aux ultrawide body @0xaab74 (was the id-20 body)",
     695072, bytes.fromhex("18d0"), bytes.fromhex("28d0")),
    ("getCameraIdInfo: dispatch slot 2 tests public id 4 (was 23)",
     695074, bytes.fromhex("1729"), bytes.fromhex("0429")),
    # 0xaab24 "BNE fail" is deliberately left alone: ids that are neither 3 nor 4 still fail.
    ("getCameraIdInfo: id 4 -> aux depth/sub body @0xaab4e (was ADR to the id-23 data)",
     695078, bytes.fromhex("20a3"), bytes.fromhex("12e0")),
    ("getCameraIdInfo: ids 3..19 route into the aux dispatch (was straight to fail)",
     695102, bytes.fromhex("23d1"), bytes.fromhex("eed1")),
    ("device-info row 5: camInfoIndex 50 -> 3, so HAL_getNumberOfCameras() counts it",
     1671360, (50).to_bytes(4, "little"), (3).to_bytes(4, "little")),
    ("device-info row 6: camInfoIndex 52 -> 4, so HAL_getNumberOfCameras() counts it",
     1671384, (52).to_bytes(4, "little"), (4).to_bytes(4, "little")),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="src", default=TREE)
    ap.add_argument("--out", dest="dst", default=None, help="default: patch --in in place")
    ap.add_argument("--check", action="store_true", help="report state and write nothing")
    ap.add_argument("--force", action="store_true", help="ignore the base md5 guard")
    a = ap.parse_args()

    with open(a.src, "rb") as fh:
        data = bytearray(fh.read())
    md5 = hashlib.md5(bytes(data)).hexdigest()
    print(f"input   : {a.src} ({len(data)} B)")
    print(f"md5     : {md5}  (base {BASE_MD5})")

    state = []
    for name, off, want, new in EDITS:
        cur = bytes(data[off:off + len(want)])
        if cur == new:
            state.append(("patched", name, off, cur, want, new))
        elif cur == want:
            state.append(("todo", name, off, cur, want, new))
        else:
            print(f"ABORT at offset {off}: found {cur.hex()}, expected {new.hex()} (patched) "
                  f"or {want.hex()} (pristine)")
            print(f"        {name}")
            return 1

    done = sum(1 for s in state if s[0] == "patched")
    todo = sum(1 for s in state if s[0] == "todo")
    for st, name, off, cur, _want, new in state:
        print(f"  [{st:<7}] off={off:<8} {cur.hex()} -> {new.hex()}   {name}")

    # Every site already carries the patched bytes, so this file *is* the output and re-running is
    # a no-op. That has to be decided before the base-md5 guard, otherwise a second run on our own
    # result would look like an unknown blob and abort.
    if done == len(EDITS):
        print("already fully patched; nothing written")
        return 0
    if md5 != BASE_MD5 and not a.force:
        # The offsets and branch displacements below are absolute. On a blob from another firmware
        # build they would silently corrupt unrelated bytes, which on a production phone means no
        # camera at all - so refuse unless --force says you re-derived them in IDA.
        print(f"ABORT: {todo} of {len(EDITS)} sites are neither pristine nor patched, and the md5 "
              "is not the analysed base blob; re-derive the offsets in IDA first")
        return 1

    if a.check:
        print(f"check only: {done} patched, {todo} pending")
        return 0
    if todo == 0:
        print("already fully patched; nothing written")
        return 0

    for st, _name, off, _cur, _want, new in state:
        if st == "todo":
            data[off:off + len(new)] = new

    dst = a.dst or a.src
    if dst == a.src:
        tmp = dst + ".patch_aux_ids.tmp"
        with open(tmp, "wb") as fh:
            fh.write(bytes(data))
        os.replace(tmp, dst)          # atomic: a killed write cannot leave a half-written HAL
    else:
        with open(dst, "wb") as fh:
            fh.write(bytes(data))

    with open(dst, "rb") as fh:
        back = fh.read()
    ok = all(back[o:o + len(n)] == n for _n2, o, _w, n in EDITS)
    print(f"wrote   : {dst} ({len(back)} B)  md5 {hashlib.md5(back).hexdigest()}")
    print(f"verify  : {'ALL PATCH SITES CORRECT' if ok else 'MISMATCH'} "
          f"({len(EDITS)} edits applied, byte-verified after write)")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
