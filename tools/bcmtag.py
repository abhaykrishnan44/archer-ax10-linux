#!/usr/bin/env python3
"""Parse, verify, and rebuild Broadcom bcmTag v7 images for Archer AX10 v2 (TP6750_AX1500V1).

Flash layout (16 MB Winbond W25Q128 SPI-NOR):
  0x000000 - 0x040000 (256 KB): CFE bootloader + NVRAM (never overwrite)
  0x040000 - 0x040100 (256 B) : bcmTag v7
  0x040100 - ...              : SquashFS 4.0 LE (XZ, 1M block) rootfs
  ...                         : Stock Linux 4.1.52 kernel blob (BRCM header)
  ...                         : Stock DTB (5,136 B)
  0xf00000 - 0x1000000        : product_info, TP-Link config, radio cal (never overwrite)
"""
import argparse, struct, sys, zlib

FLASH_IMAGE_OFFSET = 0x040000
FLASH_MAX_END      = 0xF00000
FLASH_MAX_TOTAL    = FLASH_MAX_END - FLASH_IMAGE_OFFSET - 0x100  # exclude 256B tag
TAG_LEN            = 256
ROOTFS_BASE_VADDR  = 3217293568  # 0xbfc40100 (from stock tag)


def brcm_crc32(data: bytes) -> int:
    # Broadcom CRC32: standard IEEE CRC32 without final XOR (raw inverted zlib.crc32)
    return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def cstr(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def put_cstr(buf: bytearray, off: int, size: int, val: str) -> None:
    enc = val.encode("ascii")[:size - 1]
    buf[off:off + size] = enc + b"\x00" * (size - len(enc))


def parse_tag(tag: bytes) -> dict:
    assert len(tag) == TAG_LEN
    return {
        "tag_version": cstr(tag[0x00:0x04]),
        "sign1":       cstr(tag[0x04:0x18]),
        "sign2":       cstr(tag[0x18:0x26]),
        "chip_id":     cstr(tag[0x26:0x2C]),
        "board_id":    cstr(tag[0x2C:0x3C]),
        "big_endian":  cstr(tag[0x3C:0x3E]),
        "total_len":   int(cstr(tag[0x3E:0x48]) or "0"),
        "cfe_addr":    int(cstr(tag[0x48:0x54]) or "0"),
        "cfe_len":     int(cstr(tag[0x54:0x5E]) or "0"),
        "rootfs_addr": int(cstr(tag[0x5E:0x6A]) or "0"),
        "rootfs_len":  int(cstr(tag[0x6A:0x74]) or "0"),
        "kernel_addr": int(cstr(tag[0x74:0x80]) or "0"),
        "kernel_len":  int(cstr(tag[0x80:0x8A]) or "0"),
        "image_seq":   cstr(tag[0x8A:0x8E]),
        "tag_valid":   cstr(tag[0x8E:0xA2]),
        "dtb_addr":    int(cstr(tag[0xAE:0xBA]) or "0"),
        "dtb_len":     int(cstr(tag[0xBA:0xC4]) or "0"),
        "image_crc":   struct.unpack_from("<I", tag, 0xD8)[0],
        "rootfs_crc":  struct.unpack_from("<I", tag, 0xDC)[0],
        "kernel_crc":  struct.unpack_from("<I", tag, 0xE0)[0],
        "dtb_crc":     struct.unpack_from("<I", tag, 0xE4)[0],
        "header_crc":  struct.unpack_from("<I", tag, 0xEC)[0],
    }


def build_tag(template_tag: bytes, rootfs: bytes, kernel: bytes, dtb: bytes) -> bytes:
    tag = bytearray(template_tag)
    assert len(tag) == TAG_LEN
    rlen = len(rootfs)
    klen = len(kernel)
    dlen = len(dtb)
    tlen = rlen + klen + dlen
    if tlen > FLASH_MAX_TOTAL:
        raise ValueError(f"Combined image {tlen} exceeds max safe size {FLASH_MAX_TOTAL} bytes!")

    raddr = ROOTFS_BASE_VADDR
    kaddr = raddr + rlen
    daddr = kaddr + klen

    put_cstr(tag, 0x3E, 10, str(tlen))
    put_cstr(tag, 0x5E, 12, str(raddr))
    put_cstr(tag, 0x6A, 10, str(rlen))
    put_cstr(tag, 0x74, 12, str(kaddr))
    put_cstr(tag, 0x80, 10, str(klen))
    put_cstr(tag, 0xAE, 12, str(daddr))
    put_cstr(tag, 0xBA, 10, str(dlen))

    # Zero CRC slots before computing header CRC (header covers 0x00..0xec)
    struct.pack_into("<I", tag, 0xD8, brcm_crc32(rootfs + kernel + dtb))
    struct.pack_into("<I", tag, 0xDC, brcm_crc32(rootfs))
    struct.pack_into("<I", tag, 0xE0, brcm_crc32(kernel))
    struct.pack_into("<I", tag, 0xE4, brcm_crc32(dtb))
    struct.pack_into("<I", tag, 0xEC, 0)
    struct.pack_into("<I", tag, 0xEC, brcm_crc32(bytes(tag[:0xEC])))
    return bytes(tag)


def verify_backup(path: str) -> None:
    with open(path, "rb") as f:
        flash = f.read()
    tag = flash[FLASH_IMAGE_OFFSET:FLASH_IMAGE_OFFSET + TAG_LEN]
    info = parse_tag(tag)
    print("Parsed bcmTag v7:")
    for k, v in info.items():
        if k.endswith("_crc"):
            print(f"  {k:12s}: 0x{v:08x}")
        else:
            print(f"  {k:12s}: {v!r}")

    base = FLASH_IMAGE_OFFSET + TAG_LEN
    rootfs = flash[base:base + info["rootfs_len"]]
    kernel = flash[base + info["rootfs_len"]:base + info["rootfs_len"] + info["kernel_len"]]
    dtb    = flash[base + info["rootfs_len"] + info["kernel_len"]:base + info["total_len"]]
    print(f"\nDTB magic: {dtb[:4].hex()} (expected d00dfeed)")
    print(f"RootFS magic: {rootfs[:4]!r}, Kernel BRCM tag: {kernel[12:16]!r}")

    rebuilt = build_tag(tag, rootfs, kernel, dtb)
    if rebuilt == tag:
        print("\nBYTE-FOR-BYTE MATCH: rebuilt bcmTag == stock 1.3.12 tag (256/256 bytes)!")
    else:
        diffs = [(i, tag[i], rebuilt[i]) for i in range(TAG_LEN) if tag[i] != rebuilt[i]]
        print(f"\nMISMATCH ({len(diffs)} bytes): {diffs[:16]}")
        sys.exit(1)


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("backup")
    x = sub.add_parser("extract")
    x.add_argument("backup")
    x.add_argument("outdir")
    b = sub.add_parser("pack")
    b.add_argument("--template", required=True)
    b.add_argument("--rootfs", required=True)
    b.add_argument("--kernel", required=True)
    b.add_argument("--dtb", required=True)
    b.add_argument("--out", required=True)
    args = p.parse_args()

    if args.cmd == "verify":
        verify_backup(args.backup)
    elif args.cmd == "extract":
        import os
        os.makedirs(args.outdir, exist_ok=True)
        with open(args.backup, "rb") as f:
            flash = f.read()
        tag = flash[FLASH_IMAGE_OFFSET:FLASH_IMAGE_OFFSET + TAG_LEN]
        info = parse_tag(tag)
        base = FLASH_IMAGE_OFFSET + TAG_LEN
        rootfs = flash[base:base + info["rootfs_len"]]
        kernel = flash[base + info["rootfs_len"]:base + info["rootfs_len"] + info["kernel_len"]]
        dtb    = flash[base + info["rootfs_len"] + info["kernel_len"]:base + info["total_len"]]
        for name, blob in [("tag.bin", tag), ("rootfs.sqfs", rootfs), ("kernel.bin", kernel), ("dtb.bin", dtb)]:
            out = os.path.join(args.outdir, name)
            with open(out, "wb") as o:
                o.write(blob)
            print(f"Wrote {out} ({len(blob)} bytes)")
    elif args.cmd == "pack":
        with open(args.template, "rb") as f: tpl = f.read()
        with open(args.rootfs, "rb") as f: rfs = f.read()
        with open(args.kernel, "rb") as f: krn = f.read()
        with open(args.dtb, "rb") as f: dtb = f.read()
        # Pad rootfs to 64KB sector alignment? Check stock: 13123584 % 65536 == 16384 (256B aligned + 16K!)
        # Actually bcm963xx_mtd expects kernel_addr - rootfs_addr == rootfs_len; align to 4KB or keep exact!
        pad = (-len(rfs)) % 4096
        if pad:
            rfs = rfs + b"\x00" * pad
        tag = build_tag(tpl, rfs, krn, dtb)
        with open(args.out, "wb") as o:
            o.write(tag + rfs + krn + dtb)
        print(f"Packed {args.out}: tag=256 rootfs={len(rfs)} kernel={len(krn)} dtb={len(dtb)} total={256+len(rfs)+len(krn)+len(dtb)} (max {FLASH_MAX_END - FLASH_IMAGE_OFFSET})")


if __name__ == "__main__":
    main()
