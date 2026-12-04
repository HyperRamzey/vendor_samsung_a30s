#!/usr/bin/env python3
"""patch_fence_size.py -- fix the android::Fence heap overflow in libexynoscamera3.so.

ROOT CAUSE (measured, not inferred)
-----------------------------------
Two provider tombstones on this device (dropbox SYSTEM_TOMBSTONE@1793939574188 and
@1793939819682, threads both named m_mainPreviewTh) say, verbatim:

    signal 11 (SIGSEGV), code 2 (SEGV_ACCERR), fault addr 0xea6f4000 (write)
    Cause: [GWP-ASan]: Buffer Overflow, 0 bytes right of a 8-byte allocation at 0xea6f3ff8
      #00 android::Fence::Fence(int)+24                      libui.so
      #01 android::ExynosCameraFence::ExynosCameraFence(...)  libexynoscamera3.so  pc 0xe29c9
      #02 android::ServiceExynosCameraBufferManager::getBuffer(...)
      #03 android::ExynosCameraBufferSupplier::getBuffer(...)
      #04 android::ExynosCamera::m_setupPreviewFactoryBuffers(...)   (preview bring-up)
      #05 android::ExynosCamera::m_previewFrameHandler(...)

The older aux-RAW crash (hm_mod/log_audit/tombstone_aux_1233.txt) has the SAME #00-#03
chain, entered instead from m_selectBayer. It is one bug class, not two.

The blob's own disassembly (IDA, module-relative addresses == the pc values debuggerd
printed, so no rebasing guesswork) at the faulting return address:

    000e29b2 off=924082  0820  MOVS R0, #8            <- allocation size
    000e29b4 off=924084  aff0  BLX  _Znwj             <- operator new(8)
    000e29b8            0646  MOV  R6, R0
    000e29ba            4146  MOV  R1, R8             <- fence fd
    000e29bc            04e0  B    loc_E29C8
    000e29be off=924094  0820  MOVS R0, #8            <- same, second branch
    000e29c0            aff0  BLX  _Znwj
    000e29c6            4946  MOV  R1, R9
    000e29c8            aff0  BLX  _ZN7android5FenceC1Ei   <- return addr 0xe29c9 == tombstone pc

So the blob heap-allocates a STANDALONE android::Fence with new(8) and hands it to libui's
constructor. In this Android 16 tree frameworks/native/libs/ui/include/ui/Fence.h gives
Fence a vptr (it derives from the polymorphic Flattenable<Fence>), LightRefBase<Fence>'s
refcount, and one data member `base::unique_fd mFenceFd`:

    offset 0  vptr      (4)
    offset 4  mStrong   (4)
    offset 8  mFenceFd  (4)   -> sizeof(Fence) >= 12

The blob was built against headers that believed 8. libui's Fence(int) writes mFenceFd at
offset 8, which is the first byte past the 8-byte block -- exactly the address and cause
GWP-ASan reported. Whole-module scan: there is exactly ONE call site of Fence::Fence(int)
(0xe29c8) and it is fed by exactly these TWO new(8) branches, so these two instructions are
the entire fence-overflow class for both crash signatures.

WHY IT LOOKED INTERMITTENT
--------------------------
The overflow is 4 bytes of heap that GWP-ASan only detects when it *samples* that
allocation and lands it against a guard page. Unsampled, the write silently corrupts
adjacent heap and the Photo run "still passes" -- which is exactly the historical
observation. This is why "no new tombstone" was never proof of anything.

THE FIX
-------
Allocate 16 instead of 8 at both branches. 16 >= 12 covers what libui writes, and 16 is
scudo's own chunk class so there is no allocator-shape surprise. Two things were verified
before choosing this and they are what make it a fix rather than a crash-hider:
  * the object is a standalone allocation, not embedded in a blob struct, so enlarging it
    cannot overlap or shift any blob field -- the blob never reads offsets 8..15 itself;
  * the module does not reference sized delete (_ZdlPvj: zero xrefs; only _ZdlPv), so
    operator delete(void*) takes no size and the new/delete size asymmetry is harmless.

Idempotent, byte-verified, and refuses to run on a blob whose md5 it does not recognise
unless --force. Base is normally the aux-published blob c683ba9f... (what ships today);
the pre-aux 3fbedd6d... is accepted too because these edits are disjoint from
patch_aux_ids.py's (695070..695102, 1671360, 1671384) and from patch_twin_ids.py's.

USAGE
    ./patch_fence_size.py --check                     # report, write nothing
    ./patch_fence_size.py                             # patch the tree copy in place
    ./patch_fence_size.py --in A.so --out B.so        # patch a copy
"""

import argparse
import hashlib
import shutil
import sys
from pathlib import Path

# Absolute, like patch_aux_ids.py's TREE: the blob lives one level ABOVE this camera/
# directory, so a __file__-relative default here would point at a nonexistent path.
TREE = Path("/mnt/aosp/rom/crdroid16/vendor/samsung/a30s/proprietary/vendor/lib/libexynoscamera3.so")

# Blobs this patch is known-good against. 3fbedd6d = colour+JPEG-twin fix (3-camera
# rollback blob); c683ba9f = that plus patch_aux_ids.py (currently shipped).
ACCEPTED_MD5 = {
    "3fbedd6da7e18560a3739afa4ee08b11": "colour + twin-stream fix (pre-aux)",
    "c683ba9f6e1f87758931df5e55d8d6dc": "shipped five-camera blob (aux published)",
}

PRISTINE = bytes.fromhex("0820")   # MOVS R0, #8
PATCHED = bytes.fromhex("1020")    # MOVS R0, #16
NEXT = bytes.fromhex("aff0")       # BLX _Znwj -- the instruction the size feeds

OFFSETS = (924082, 924094)


def site_state(data: bytes, off: int) -> str:
    """Classify one site, asserting the surrounding instruction is really the operator new."""
    if data[off + 2 : off + 4] != NEXT:
        return f"UNKNOWN(next={data[off + 2 : off + 4].hex()})"
    b = data[off : off + 2]
    if b == PRISTINE:
        return "pristine"
    if b == PATCHED:
        return "patched"
    return f"UNKNOWN({b.hex()})"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="src", default=str(TREE))
    ap.add_argument("--out", dest="dst", default=None, help="default: patch --in in place")
    ap.add_argument("--check", action="store_true", help="report state and write nothing")
    ap.add_argument("--force", action="store_true", help="ignore the accepted-md5 guard")
    a = ap.parse_args()

    src = Path(a.src)
    data = bytearray(src.read_bytes())
    md5 = hashlib.md5(bytes(data)).hexdigest()
    print(f"in       : {src}")
    print(f"size     : {len(data)} B   md5 {md5}")

    states = [(o, site_state(data, o)) for o in OFFSETS]
    for o, s in states:
        print(f"  site {o}: {s}")
    if any(s.startswith("UNKNOWN") for _, s in states):
        print("ABORT: a site is neither pristine nor patched, or does not precede BLX _Znwj.")
        print("The blob is not one this patch was derived from. Do not guess offsets.")
        return 1

    todo = [o for o, s in states if s == "pristine"]
    if not todo:
        print("nothing to do: both fence allocations are already 16 bytes")
        return 0

    if a.check:
        print(f"--check  : {len(todo)} of {len(OFFSETS)} sites pending, writing nothing")
        return 0

    if md5 not in ACCEPTED_MD5 and not a.force:
        print(f"ABORT: md5 {md5} is not one of the accepted bases "
              f"{list(ACCEPTED_MD5)}; pass --force if this is intentional.")
        return 1

    dst = Path(a.dst) if a.dst else src
    if str(dst) != str(src):
        shutil.copyfile(src, dst)
    out = bytearray(dst.read_bytes())
    for o in todo:
        out[o : o + 2] = PATCHED
    if len(out) != len(data):
        print("ABORT: size changed -- a byte-level patch must not resize the blob.")
        return 1
    dst.write_bytes(bytes(out))

    back = dst.read_bytes()
    bad = [o for o in OFFSETS if back[o : o + 2] != PATCHED or back[o + 2 : o + 4] != NEXT]
    if bad:
        print(f"ABORT: byte readback failed at {bad}")
        return 1
    diff = sum(1 for i in range(len(back)) if back[i] != bytes(data)[i])
    print(f"wrote    : {dst} ({len(back)} B)  md5 {hashlib.md5(back).hexdigest()}")
    print(f"verified : {len(todo)} sites now MOVS R0,#16 + BLX _Znwj; {diff} byte(s) differ; size unchanged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
