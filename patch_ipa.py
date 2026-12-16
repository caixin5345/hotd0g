#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_ipa.py — 把 HotdogTweak.dylib 注入到已有 IPA 的主二进制并重新打包。

用法:
    python3 patch_ipa.py <input.ipa> <HotdogTweak.dylib> [output.ipa]

原理:
    - 解析主二进制 Mach-O（支持 thin / FAT arm64）
    - 在 load commands 末尾（与第一个 segment 之间的 padding 区）插入一条
      LC_LOAD_DYLIB，指向 @executable_path/Frameworks/HotdogTweak.dylib
    - 更新 mach_header 的 ncmds / sizeofcmds
    - 把 dylib 放进 Payload/*.app/Frameworks/，删除失效的 _CodeSignature
    - 重新压缩为 IPA（签名由安装端完成：TrollStore / Sideloadly / ldid）

不移动任何 segment（不重算任何 file offset），安全无破坏；注入后必须重新签名。
"""

import argparse
import os
import plistlib
import struct
import sys
import zipfile

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
LC_LOAD_DYLIB = 0xC
CPU_TYPE_ARM64 = 0x0100000C

DYLIB_INSTALL_PATH = "@executable_path/Frameworks/HotdogTweak.dylib"


def build_load_dylib_cmd(path: str) -> bytes:
    """dylib_command: cmd(4) + cmdsize(4) + name_offset(4)=24 + ts(4) + cur(4) + compat(4) + name(8-aligned)"""
    name = path.encode("utf-8") + b"\x00"
    padded = (len(name) + 7) & ~7
    cmdsize = 24 + padded
    cmd = struct.pack("<IIIIII", LC_LOAD_DYLIB, cmdsize, 24, 2, 0x00010000, 0x00010000)
    cmd += name + b"\x00" * (padded - len(name))
    assert len(cmd) == cmdsize
    return cmd


def parse_macho(blob: bytes):
    """返回 (header_dict, load_commands, end_of_cmds)"""
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack(
        "<IIIIIIII", blob[:32])
    if magic not in (MH_MAGIC_64, MH_CIGAM_64):
        raise ValueError(f"not a 64-bit Mach-O: magic={magic:#x}")
    swap = magic == MH_CIGAM_64
    fmt = ">" if swap else "<"
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack(
        fmt + "IIIIII", blob[4:28])
    cmds = []
    p = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack(fmt + "II", blob[p:p + 8])
        cmds.append((p, cmd, cmdsize))
        p += cmdsize
    end_of_cmds = 32 + sizeofcmds
    return {"cputype": cputype, "ncmds": ncmds, "sizeofcmds": sizeofcmds,
            "filetype": filetype, "swap": swap}, cmds, end_of_cmds


def inject_into_blob(blob: bytes, install_path: str, verbose=True):
    """在单个 thin Mach-O blob 上注入 LC_LOAD_DYLIB，返回新 blob。"""
    hdr, cmds, end_of_cmds = parse_macho(blob)
    if hdr["cputype"] != CPU_TYPE_ARM64:
        raise ValueError(f"unsupported cputype {hdr['cputype']:#x} (want arm64)")

    # 头区之后第一个真正有数据的段（__TEXT fileoff=0 但头部就在它文件范围内，
    # 所以要比的是 fileoff > end_of_cmds 的段，即 padding 的边界）
    first_after = None
    for off, cmd, size in cmds:
        if cmd == 0x19:  # LC_SEGMENT_64
            vmaddr, vmsize, fileoff, filesize = struct.unpack("<QQQQ", blob[off + 24:off + 56])
            if fileoff > end_of_cmds and (first_after is None or fileoff < first_after):
                first_after = fileoff
    new_cmd = build_load_dylib_cmd(install_path)
    need = end_of_cmds + len(new_cmd)
    if first_after is not None and need > first_after:
        raise ValueError(
            f"no padding: end_of_cmds={end_of_cmds:#x}, next segment fileoff={first_after:#x}")

    out = bytearray(blob)
    # 写入新 load command（padding 区全是 0）
    out[end_of_cmds:end_of_cmds + len(new_cmd)] = new_cmd
    # 更新 header
    new_ncmds = hdr["ncmds"] + 1
    new_sizeofcmds = hdr["sizeofcmds"] + len(new_cmd)
    fmt = ">" if hdr["swap"] else "<"
    struct.pack_into(fmt + "II", out, 16, new_ncmds, new_sizeofcmds)
    if verbose:
        print(f"  [inject] {install_path}")
        print(f"  [inject] end_of_cmds={end_of_cmds:#x} +{len(new_cmd)} -> ncmds={new_ncmds} sizeofcmds={new_sizeofcmds}")
    return bytes(out)


def inject_into_file(path: str, install_path: str, verbose=True):
    data = open(path, "rb").read()
    magic = struct.unpack("<I", data[:4])[0]
    if magic in (MH_MAGIC_64, MH_CIGAM_64):
        return inject_into_blob(data, install_path, verbose)
    if magic in (FAT_MAGIC, FAT_CIGAM):
        swap = magic == FAT_MAGIC  # FAT is big-endian by spec
        fmt = ">" if swap else "<"
        nfat = struct.unpack(fmt + "I", data[4:8])[0]
        out = bytearray(data)
        done = 0
        for i in range(nfat):
            off = 8 + i * 20
            cputype, cpusubtype, offset, size, align = struct.unpack(fmt + "IIIII", data[off:off + 20])
            if cputype == CPU_TYPE_ARM64:
                if verbose:
                    print(f"  [fat] arm64 slice at {offset:#x} size {size:#x}")
                new_slice = inject_into_blob(data[offset:offset + size], install_path, verbose)
                out[offset:offset + size] = new_slice
                done += 1
        if not done:
            raise ValueError("no arm64 slice in FAT binary")
        return bytes(out)
    raise ValueError(f"not a Mach-O: magic={magic:#x}")


def verify_blob(blob: bytes):
    """重新解析并打印注入结果，验证结构完整性。"""
    hdr, cmds, end_of_cmds = parse_macho(blob)
    print(f"  [verify] ncmds={hdr['ncmds']} sizeofcmds={hdr['sizeofcmds']}")
    for off, cmd, size in cmds:
        if cmd == LC_LOAD_DYLIB:
            name_off = struct.unpack("<I", blob[off + 8:off + 12])[0]
            end = blob.index(b"\x00", off + name_off)
            print(f"  [verify] LC_LOAD_DYLIB -> {blob[off + name_off:end].decode()}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input_ipa")
    ap.add_argument("dylib")
    ap.add_argument("output_ipa", nargs="?", default=None)
    ap.add_argument("--keep-signature", action="store_true",
                    help="保留 _CodeSignature（默认删除，因为内容已失效）")
    ap.add_argument("--remove-provision", action="store_true",
                    help="删除 embedded.mobileprovision（默认保留，避免部分签名工具报错）")
    ap.add_argument("--bundle-id", default=None,
                    help="重写 Info.plist 的 CFBundleIdentifier（与你的描述文件匹配时用）")
    args = ap.parse_args()

    input_ipa = os.path.abspath(args.input_ipa)
    dylib = os.path.abspath(args.dylib)
    output_ipa = args.output_ipa or (os.path.splitext(input_ipa)[0] + "-hotd0g.ipa")
    output_ipa = os.path.abspath(output_ipa)

    if not os.path.isfile(input_ipa):
        sys.exit(f"input not found: {input_ipa}")
    if not os.path.isfile(dylib):
        sys.exit(f"dylib not found: {dylib}")

    work = os.path.join(os.path.dirname(output_ipa), ".patch_work")
    if os.path.isdir(work):
        import shutil
        shutil.rmtree(work)
    os.makedirs(work)

    print(f"[1/4] 解包 {input_ipa}")
    with zipfile.ZipFile(input_ipa) as zf:
        zf.extractall(work)

    payload = os.path.join(work, "Payload")
    apps = [d for d in os.listdir(payload)
            if d.endswith(".app") and os.path.isdir(os.path.join(payload, d))]
    if len(apps) != 1:
        sys.exit(f"expected exactly one .app in Payload, got {apps}")
    app_dir = os.path.join(payload, apps[0])
    print(f"  app: {apps[0]}")

    # 读取主可执行文件名
    info_path = os.path.join(app_dir, "Info.plist")
    with open(info_path, "rb") as f:
        info = plistlib.load(f)
    executable = info.get("CFBundleExecutable")
    if not executable:
        sys.exit("CFBundleExecutable missing")
    bin_path = os.path.join(app_dir, executable)
    print(f"  executable: {executable}")

    if args.bundle_id:
        old_bid = info.get("CFBundleIdentifier")
        info["CFBundleIdentifier"] = args.bundle_id
        with open(info_path, "wb") as f:
            plistlib.dump(info, f, fmt=plistlib.FMT_BINARY)
        print(f"  bundle id: {old_bid} -> {args.bundle_id}")

    print("[2/4] 注入 LC_LOAD_DYLIB")
    new_bin = inject_into_file(bin_path, DYLIB_INSTALL_PATH)
    with open(bin_path, "wb") as f:
        f.write(new_bin)
    verify_blob(new_bin)

    print("[3/4] 放入 dylib 并清理签名")
    frameworks = os.path.join(app_dir, "Frameworks")
    os.makedirs(frameworks, exist_ok=True)
    with open(dylib, "rb") as f:
        dylib_bytes = f.read()
    with open(os.path.join(frameworks, "HotdogTweak.dylib"), "wb") as f:
        f.write(dylib_bytes)
    sig_dir = os.path.join(app_dir, "_CodeSignature")
    if os.path.isdir(sig_dir) and not args.keep_signature:
        import shutil
        shutil.rmtree(sig_dir)
        print("  _CodeSignature 已删除（安装端会重新签名）")
    prov = os.path.join(app_dir, "embedded.mobileprovision")
    if os.path.isfile(prov) and args.remove_provision:
        os.remove(prov)
        print("  embedded.mobileprovision 已删除")
    elif os.path.isfile(prov):
        print("  embedded.mobileprovision 保留（签名工具会覆盖它）")

    print("[4/4] 重新打包")
    if os.path.exists(output_ipa):
        os.remove(output_ipa)
    with zipfile.ZipFile(output_ipa, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(work):
            for name in files:
                full = os.path.join(root, name)
                rel = os.path.relpath(full, work)
                zf.write(full, rel)
    print(f"✅ {output_ipa}")
    print("下一步：TrollStore 拖入安装（自动签名），或用 Sideloadly/AltStore 签名安装。")


if __name__ == "__main__":
    main()
