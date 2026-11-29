#!/usr/bin/env python3
"""
Repack Android boot image (header v2) with a new kernel.
Keeps the stock header, ramdisk and dtb; only the kernel section is replaced.

usage:
  repack_boot.py --stock boot/stock/boot.img --kernel out/arch/arm64/boot/Image.gz \
                 --out artifacts/boot.img [--append-cmdline "enforcing=0"]
"""
import argparse
import struct
import sys

MAGIC = b"ANDROID!"
CMDLINE_OFF, CMDLINE_LEN = 64, 512


def pad(n, page):
    return (n + page - 1) // page * page


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stock", required=True)
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--append-cmdline", default="")
    a = ap.parse_args()

    data = open(a.stock, "rb").read()
    if data[:8] != MAGIC:
        sys.exit("error: bukan android boot image")
    f = struct.unpack("<10I", data[8:48])
    page, header_version = f[7], f[8]
    if header_version != 2:
        sys.exit(f"error: header v{header_version} tidak didukung, perlu v2")

    ks, rs, ss = f[0], f[2], f[4]
    dtb_size = struct.unpack("<I", data[1648:1652])[0]
    dtbo_size, dtbo_off = struct.unpack("<IQ", data[1632:1644])

    ramdisk_off = page + pad(ks, page)
    second_off = ramdisk_off + pad(rs, page)
    dtb_off = second_off + pad(ss, page)

    ramdisk = data[ramdisk_off:ramdisk_off + rs]
    second = data[second_off:second_off + ss]
    dtb = data[dtb_off:dtb_off + dtb_size]
    dtbo = data[dtbo_off:dtbo_off + dtbo_size] if dtbo_size else b""

    kernel = open(a.kernel, "rb").read()
    if not kernel:
        sys.exit("error: kernel kosong")

    header = bytearray(data[:page])
    struct.pack_into("<I", header, 8, len(kernel))

    if a.append_cmdline:
        cmd = bytearray(header[CMDLINE_OFF:CMDLINE_OFF + CMDLINE_LEN])
        base = bytes(cmd).split(b"\0", 1)[0].decode()
        new = (base + " " + a.append_cmdline).strip().encode()
        if len(new) >= CMDLINE_LEN:
            sys.exit("error: cmdline terlalu panjang")
        header[CMDLINE_OFF:CMDLINE_OFF + CMDLINE_LEN] = new.ljust(CMDLINE_LEN, b"\0")

    out = bytearray(header)
    out += kernel + b"\0" * (pad(len(kernel), page) - len(kernel))
    out += ramdisk + b"\0" * (pad(rs, page) - rs)
    out += second + b"\0" * (pad(ss, page) - ss)
    out += dtb + b"\0" * (pad(dtb_size, page) - dtb_size)
    if dtbo_size:
        out += dtbo + b"\0" * (pad(dtbo_size, page) - dtbo_size)

    open(a.out, "wb").write(out)
    print(f"ok: {a.out} {len(out)} bytes | kernel={len(kernel)} ramdisk={rs} dtb={dtb_size}")


if __name__ == "__main__":
    main()
