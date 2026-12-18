#!/usr/bin/env python3
"""Repack compiled OrangeFox recovery.img with PA23 QCDT v1 dt.img and update OrangeFox zip."""
import hashlib
import os
import struct
import sys
import zipfile

PAGE_SIZE = 2048
MAX_RECOVERY_SIZE = 26214400  # 25 MiB (mmcblk0p14 on Sharp 303SH)


def align(n, p=PAGE_SIZE):
    return ((n + p - 1) // p) * p


def pad(data, p=PAGE_SIZE):
    rem = len(data) % p
    return data if rem == 0 else data + b"\x00" * (p - rem)


def build_qcdt_v1(dtb_v20_path, dtb_v22_path):
    dtb_v20 = pad(open(dtb_v20_path, "rb").read())
    dtb_v22 = pad(open(dtb_v22_path, "rb").read())

    off_v20 = PAGE_SIZE
    off_v22 = PAGE_SIZE + len(dtb_v20)
    entries = [
        (126, 37, 0x20000, off_v20, len(dtb_v20)),
        (126, 37, 0x20002, off_v22, len(dtb_v22)),
        (185, 37, 0x20000, off_v20, len(dtb_v20)),
        (185, 37, 0x20002, off_v22, len(dtb_v22)),
        (186, 37, 0x20000, off_v20, len(dtb_v20)),
        (186, 37, 0x20002, off_v22, len(dtb_v22)),
    ]

    hdr = bytearray(struct.pack("<4sII", b"QCDT", 1, len(entries)))
    for chip, plat, rev, dtoff, dtsize in entries:
        hdr.extend(struct.pack("<5I", chip, plat, rev, dtoff, dtsize))
    hdr.extend(struct.pack("<I", 0))
    hdr = pad(bytes(hdr))
    assert len(hdr) == PAGE_SIZE
    dt_img = hdr + dtb_v20 + dtb_v22
    print(f"Built QCDT v1 dt.img: {len(dt_img)} bytes")
    return dt_img


def extract_ramdisk(img_path):
    raw = open(img_path, "rb").read()
    assert raw[:8] == b"ANDROID!", f"Bad boot magic in {img_path}"
    k_sz, _, r_sz, _, _, _, _, page_sz, _, _ = struct.unpack("<10I", raw[8:48])
    r_off = page_sz + align(k_sz, page_sz)
    ramdisk = raw[r_off : r_off + r_sz]
    print(f"Extracted OrangeFox ramdisk: {len(ramdisk)} bytes (magic={ramdisk[:4].hex()})")
    return ramdisk


def pack_recovery_img(kernel_bytes, ramdisk_bytes, dt_bytes, out_path):
    base = 0x00000000
    k_addr = base + 0x00008000
    r_addr = base + 0x02000000
    s_addr = base + 0x00F00000
    tags_addr = base + 0x01E00000
    cmdline = (
        "console=none vmalloc=340M androidboot.hardware=qcom user_debug=31 "
        "msm_rtb.filter=0x37 ehci-hcd.park=3 androidboot.bootdevice=msm_sdcc.1 "
        "androidboot.selinux=permissive"
    ).encode("ascii")

    sha = hashlib.sha1()
    sha.update(kernel_bytes)
    sha.update(struct.pack("<I", len(kernel_bytes)))
    sha.update(ramdisk_bytes)
    sha.update(struct.pack("<I", len(ramdisk_bytes)))
    sha.update(b"")
    sha.update(struct.pack("<I", 0))
    sha.update(dt_bytes)
    sha.update(struct.pack("<I", len(dt_bytes)))
    digest = sha.digest() + b"\x00" * 12

    header = bytearray()
    header.extend(b"ANDROID!")
    header.extend(
        struct.pack(
            "<10I",
            len(kernel_bytes),
            k_addr,
            len(ramdisk_bytes),
            r_addr,
            0,
            s_addr,
            tags_addr,
            PAGE_SIZE,
            len(dt_bytes),
            0,
        )
    )
    header.extend(b"\x00" * 16)
    header.extend(cmdline.ljust(512, b"\x00"))
    header.extend(digest)
    header.extend(b"\x00" * 1024)
    header = pad(bytes(header))
    assert len(header) == PAGE_SIZE

    img = header + pad(kernel_bytes) + pad(ramdisk_bytes) + pad(dt_bytes)
    print(f"Packed {out_path}: {len(img)} bytes (limit {MAX_RECOVERY_SIZE}, free {MAX_RECOVERY_SIZE - len(img)} bytes)")
    assert len(img) <= MAX_RECOVERY_SIZE, f"Recovery image {len(img)} exceeds 25 MiB partition!"
    with open(out_path, "wb") as f:
        f.write(img)
    return img


def update_orangefox_zip(in_zip, out_zip, new_recovery_bytes):
    replaced = False
    with zipfile.ZipFile(in_zip, "r") as zin, zipfile.ZipFile(
        out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
    ) as zout:
        for item in zin.infolist():
            if item.filename == "recovery.img":
                zout.writestr(item, new_recovery_bytes)
                replaced = True
            else:
                zout.writestr(item, zin.read(item.filename))
        if not replaced:
            zout.writestr("recovery.img", new_recovery_bytes)
    print(f"Updated OrangeFox zip: {out_zip} ({os.path.getsize(out_zip)} bytes, replaced_recovery={replaced})")


def main():
    if len(sys.argv) < 7:
        print("Usage: repack_qcdt_recovery.py <zImage> <dtb_v20> <dtb_v22> <in_recovery.img> <out_recovery.img> <in_zip_or_none> [out_zip]")
        sys.exit(1)
    zimage_path, dtb20, dtb22, in_rec, out_rec, in_zip = sys.argv[1:7]
    out_zip = sys.argv[7] if len(sys.argv) > 7 else None

    kernel_bytes = open(zimage_path, "rb").read()
    dt_bytes = build_qcdt_v1(dtb20, dtb22)
    ramdisk_bytes = extract_ramdisk(in_rec)
    new_rec = pack_recovery_img(kernel_bytes, ramdisk_bytes, dt_bytes, out_rec)

    if in_zip != "none" and os.path.isfile(in_zip) and out_zip:
        update_orangefox_zip(in_zip, out_zip, new_rec)


if __name__ == "__main__":
    main()
