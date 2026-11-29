#!/usr/bin/env python3
"""Pack an Android boot image v2 with a new kernel, reusing ramdisk, DTB,
cmdline and load addresses from a stock boot image.

usage: mkboot_v2.py <stock_boot.img> <kernel_image> <out_boot.img>
"""
import hashlib
import math
import struct
import sys

HDR_SIZE = 1660  # boot v2 header size


def pgup(size, pg):
    return math.ceil(size / pg) * pg if size else 0


def pad(data, pg):
    return data + b"\x00" * (pgup(len(data), pg) - len(data))


def read_stock(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:8] != b"ANDROID!":
        sys.exit("stock image: bad magic")

    hv = struct.unpack_from("<I", data, 40)[0]
    if hv != 2:
        sys.exit(f"stock image: header_version={hv}, script hanya untuk v2")

    pg = struct.unpack_from("<I", data, 36)[0]
    ks = struct.unpack_from("<I", data, 8)[0]
    ka = struct.unpack_from("<I", data, 12)[0]
    rs = struct.unpack_from("<I", data, 16)[0]
    ra = struct.unpack_from("<I", data, 20)[0]
    ss = struct.unpack_from("<I", data, 24)[0]
    sa = struct.unpack_from("<I", data, 28)[0]
    ta = struct.unpack_from("<I", data, 32)[0]
    hs = struct.unpack_from("<I", data, 1644)[0]
    ds = struct.unpack_from("<I", data, 1648)[0]
    da = struct.unpack_from("<Q", data, 1652)[0]
    cmdline = data[64:576].rstrip(b"\x00")
    extra = data[608:1632].rstrip(b"\x00")

    off_ramdisk = pgup(hs, pg) + pgup(ks, pg)
    off_second = off_ramdisk + pgup(rs, pg)
    off_dtb = off_second + pgup(ss, pg) + 0  # recovery_dtbo size = 0 on this image
    ramdisk = data[off_ramdisk:off_ramdisk + rs]
    dtb = data[off_dtb:off_dtb + ds]
    second = data[off_second:off_second + ss]

    if len(ramdisk) != rs or len(dtb) != ds or ds == 0 or rs == 0:
        sys.exit("stock image: ramdisk/dtb terpotong atau kosong")
    if dtb[:4] != b"\xd0\x0d\xfe\xed":
        sys.exit("stock image: DTB magic tidak ditemukan")

    return dict(pg=pg, ka=ka, ra=ra, sa=sa, ta=ta, da=da,
                cmdline=cmdline, extra=extra, second=second,
                ramdisk=ramdisk, dtb=dtb)


def build(stock, kernel):
    pg = stock["pg"]
    empty = b""
    h = hashlib.sha1()
    for blob in (kernel, ramdisk := stock["ramdisk"], stock["second"], empty,
                 stock["dtb"]):
        h.update(blob)
        h.update(struct.pack("<I", len(blob)))
    digest = h.digest() + b"\x00" * 12

    hdr = bytearray(HDR_SIZE)
    struct.pack_into("8s", hdr, 0, b"ANDROID!")
    struct.pack_into("<I", hdr, 8, len(kernel))
    struct.pack_into("<I", hdr, 12, stock["ka"])
    struct.pack_into("<I", hdr, 16, len(ramdisk))
    struct.pack_into("<I", hdr, 20, stock["ra"])
    struct.pack_into("<I", hdr, 24, len(stock["second"]))
    struct.pack_into("<I", hdr, 28, stock["sa"])
    struct.pack_into("<I", hdr, 32, stock["ta"])
    struct.pack_into("<I", hdr, 36, pg)
    struct.pack_into("<I", hdr, 40, 2)
    struct.pack_into("<I", hdr, 44, 0)
    hdr[64:64 + len(stock["cmdline"])] = stock["cmdline"]
    hdr[608:608 + len(stock["extra"])] = stock["extra"]
    struct.pack_into("<I", hdr, 1632, 0)   # recovery_dtbo_size
    struct.pack_into("<Q", hdr, 1636, 0)   # recovery_dtbo_offset
    struct.pack_into("<I", hdr, 1644, HDR_SIZE)
    struct.pack_into("<I", hdr, 1648, len(stock["dtb"]))
    struct.pack_into("<Q", hdr, 1652, stock["da"])
    hdr[576:608] = digest

    return (pad(bytes(hdr), pg)
            + pad(kernel, pg)
            + pad(ramdisk, pg)
            + pad(stock["dtb"], pg))


def verify(path, stock):
    with open(path, "rb") as f:
        d = f.read()
    pg = struct.unpack_from("<I", d, 36)[0]
    ks = struct.unpack_from("<I", d, 8)[0]
    rs = struct.unpack_from("<I", d, 16)[0]
    ds = struct.unpack_from("<I", d, 1648)[0]
    off_r = pgup(HDR_SIZE, pg) + pgup(ks, pg)
    off_d = off_r + pgup(rs, pg)
    assert d[:8] == b"ANDROID!"
    assert struct.unpack_from("<I", d, 40)[0] == 2
    assert d[off_r:off_r + rs] == stock["ramdisk"], "ramdisk beda dari stock"
    assert d[off_d:off_d + ds] == stock["dtb"], "dtb beda dari stock"
    assert d[off_d + ds:] == b"" or set(d[off_d + ds:]) == {0}
    print(f"verify OK: kernel={ks} ramdisk={rs} dtb={ds} total={len(d)}")


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    stock_path, kernel_path, out_path = sys.argv[1:]
    stock = read_stock(stock_path)
    with open(kernel_path, "rb") as f:
        kernel = f.read()
    img = build(stock, kernel)
    with open(out_path, "wb") as f:
        f.write(img)
    verify(out_path, stock)
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main()
