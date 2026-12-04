#!/usr/bin/env python
"""
Let the twin stream id participate in still-capture bookkeeping in libexynoscamera3.so.

What breaks
-----------
ExynosCameraStreamManager keeps the HAL's own streams and the framework's streams in one
map keyed by a single small id space, with HAL_STREAM_ID_MAX = 19. When a BLOB (still)
output is configured, the manager also inserts the internal JPEG twin for it; that second
insert hits an occupied key and m_insert() re-keys it:

    INFO(m_insert[638]) "inserted stream and id is (3)"            <- framework BLOB
    INFO(m_insert[638]) "inserted stream and id is (4)"            <- preview
    WARN(m_insert[634]) "insert id is re-define id + HAL_STREAM_ID_MAX = (22)"
    INFO(m_insert[638]) "inserted stream and id is (22)"
    ERR(getOutputPortId[62]) "NOT YUV Stream ID 22"

The request/result bookkeeping then disagrees with the map: the request registered the
still output under the re-keyed 22, while the JPEG completion path asks with 3.

    m_handleJpegFrame   "Jpeg output done, jpeg size(179010)"      <- SMFC encoded it fine
    ERR(m_getStreamBufferStatus[1557]) "streamId(3) is mismatched"
    m_sendNotifyError   "[R1 F6 S22] BUFFER ERROR"
    m_callbackOpsNotify "msg frame(1) type(1) errorCode(4)"        <- CAMERA3_MSG_ERROR_BUFFER

The JPEG exists in memory and is never handed to the app: the Camera2 client gets an error
instead of a buffer. Measured on SM-A307FN, 2026-11-02, camera id 0, 2880x2156 BLOB +
1280x720 preview. Independent of the framework-side stream order and of the ids the
framework assigns: with persist.vendor.camera.halidbase set to asis/0/5/20 the HAL logged
the same 3 / 4 / 22 triple every time (hm_mod/jpeg_halorder_ab.sh), and it reproduced on a
freshly started camera provider, so it is intra-configure and blob-internal.

The patch
---------
Both guards that produce the mismatch are the second branch of an "is this id mine?" test,
and the branch they take on success already exists in the function: it uses the request's
aggregate status field instead of the per-stream slot.

    ExynosCameraRequest::m_setCallbackStreamDone    0xec3d4  CBZ R0, <log mismatch; return -2>
    ExynosCameraRequest::m_getStreamBufferStatus    0xec578  CBZ R0, <log mismatch; return 1>

NOP'ing the CBZ makes an unknown id fall through to the aggregate path (store / read of
this+0x2EF00 / this+0x2EF14) instead of failing the request. That is the same code the HAL
already runs when the id does match through the secondary predicate, so the only behaviour
that changes is: a still output whose twin got re-keyed is no longer treated as an error.

Result (bind-mounted 32-bit library, provider restarted, camprobe 'probe' on id 0):

    is mismatched 0   BUFFER ERROR 0   jpeg_captured=true
    saved=.../id0.jpg bytes=179010
    JPEG image data, Exif standard: model=SM-A307FN, 2880x2156, baseline, components 3

Only the 32-bit blob is patched. The camera provider on this device is
android.hardware.camera.provider@2.5-service.exynos7885, which is arm32 and maps
/vendor/lib/libexynoscamera3.so; /vendor/lib64 is not what the still path uses.

Usage (from the ROM tree root):
    python vendor/samsung/a30s/camera/patch_twin_ids.py            # patch
    python vendor/samsung/a30s/camera/patch_twin_ids.py --check    # report only
"""

import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BLOB = os.path.normpath(os.path.join(HERE, "..", "proprietary", "vendor", "lib",
                                     "libexynoscamera3.so"))
PRISTINE_MD5 = "05a5d77b1b4be74bafc943b691179699"
PATCHED_MD5 = "3fbedd6da7e18560a3739afa4ee08b11"

# (vaddr, current bytes, replacement, what it does)
SITES = [
    (0xEC3D4, bytes.fromhex("68b1"), bytes.fromhex("00bf"),
     "m_setCallbackStreamDone: CBZ -> NOP (unknown id writes the aggregate done flag)"),
    (0xEC578, bytes.fromhex("58b1"), bytes.fromhex("00bf"),
     "m_getStreamBufferStatus: CBZ -> NOP (unknown id reads the aggregate status)"),
]


def load_segments(data):
    """ELF32 PT_LOAD list of (vaddr, file_off, filesz)."""
    if data[:4] != b"\x7fELF" or data[4] != 1:
        raise SystemExit("not an ELF32 object - wrong blob?")
    phoff, = struct.unpack_from("<I", data, 0x1C)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x2A)
    segs = []
    for i in range(phnum):
        p_type, p_offset, p_vaddr, _, p_filesz, _, _, _ = struct.unpack_from(
            "<IIIIIIII", data, phoff + i * phentsize)
        if p_type == 1:
            segs.append((p_vaddr, p_offset, p_filesz))
    if not segs:
        raise SystemExit("no PT_LOAD found")
    return segs


def vaddr_to_off(segs, vaddr):
    for v, o, sz in segs:
        if v <= vaddr < v + sz:
            return o + (vaddr - v)
    raise SystemExit("vaddr 0x%x is not in any PT_LOAD" % vaddr)


def main():
    check_only = "--check" in sys.argv[1:]
    if not os.path.isfile(BLOB):
        raise SystemExit("blob not found: %s" % BLOB)

    data = bytearray(open(BLOB, "rb").read())
    md5_now = hashlib.md5(bytes(data)).hexdigest()
    segs = load_segments(data)
    print("blob  : %s (%d bytes)" % (BLOB, len(data)))
    print("md5   : %s" % md5_now)
    if md5_now == PATCHED_MD5:
        print("state : already patched (md5 matches the measured patched build)")
        return 0
    if md5_now != PRISTINE_MD5:
        print("state : UNEXPECTED - neither the pristine nor the patched blob; refusing")
        return 1

    changed = 0
    for vaddr, want, new, note in SITES:
        off = vaddr_to_off(segs, vaddr)
        got = bytes(data[off:off + len(want)])
        if got != want:
            print("FAIL  : 0x%x holds %s, expected %s (%s)" % (vaddr, got.hex(), want.hex(), note))
            return 1
        print("site  : vaddr 0x%x -> file 0x%x  %s -> %s   %s"
              % (vaddr, off, got.hex(), new.hex(), note))
        data[off:off + len(new)] = new
        changed += 1

    if check_only:
        print("check : %d site(s) patchable, file untouched" % changed)
        return 0

    tmp = BLOB + ".twin.tmp"
    with open(tmp, "wb") as fh:
        fh.write(bytes(data))
    os.replace(tmp, BLOB)
    os.utime(BLOB, None)  # PRODUCT_COPY_FILES staleness trap: keep the copy fresh
    print("done  : %d site(s) patched, new md5 %s"
          % (changed, hashlib.md5(bytes(open(BLOB, "rb").read())).hexdigest()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
