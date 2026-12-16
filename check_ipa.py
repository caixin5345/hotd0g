#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
check_ipa.py — 自检 IPA 是否是一个结构完好的 hotd0g 补丁包。

用法: python3 check_ipa.py <xxx.ipa>

检查项:
  1. Payload/*.app 结构、Info.plist（bundle id、可执行文件名）
  2. 主二进制 Mach-O：arch / ncmds / 是否已注入 LC_LOAD_DYLIB
  3. Frameworks/HotdogTweak.dylib 是否存在、是否为真 arm64 Mach-O dylib
     （占位文件会直接报错——这是签名失败最常见的原因之一）

全部 PASS 时，签名失败就只剩证书/描述文件侧的原因。
"""

import os
import plistlib
import struct
import sys
import zipfile

CPU_ARM64 = 0x0100000C
MH_DYLIB = 6
LC_LOAD_DYLIB = 0xC


def parse64(blob: bytes):
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, res = struct.unpack(
        "<IIIIIIII", blob[:32])
    cmds = []
    p = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", blob[p:p + 8])
        extra = ""
        if cmd == LC_LOAD_DYLIB:
            noff = struct.unpack("<I", blob[p + 8:p + 12])[0]
            end = blob.index(b"\x00", p + noff)
            extra = blob[p + noff:end].decode("utf-8", "replace")
        cmds.append((cmd, cmdsize, extra))
        p += cmdsize
    return {"cputype": cputype, "filetype": filetype, "ncmds": ncmds,
            "sizeofcmds": sizeofcmds, "cmds": cmds}


def macho_of(blob: bytes):
    magic = struct.unpack("<I", blob[:4])[0]
    if magic in (0xFEEDFACF, 0xCFFAEDFE):
        return [parse64(blob)]
    if magic in (0xCAFEBABE, 0xBEBAFECA):
        fmt = ">" if magic == 0xCAFEBABE else "<"
        nfat = struct.unpack(fmt + "I", blob[4:8])[0]
        out = []
        for i in range(nfat):
            off = 8 + i * 20
            cputype, cpusub, offset, size, align = struct.unpack(fmt + "IIIII", blob[off:off + 20])
            out.append((cputype, parse64(blob[offset:offset + size])))
        return out
    return None


def main():
    ipa = os.path.abspath(sys.argv[1])
    problems = []

    with zipfile.ZipFile(ipa) as zf:
        names = zf.namelist()
        apps = sorted({n.split("/")[1] for n in names
                       if n.startswith("Payload/") and ".app/" in n})
        if len(apps) != 1:
            problems.append(f"Payload 里应有恰好一个 .app，找到: {apps}")
        app = apps[0] if apps else "?"

        def read(path):
            return zf.read(path)

        # Info.plist
        info = None
        for candidate in (f"Payload/{app}/Info.plist",):
            if candidate in names:
                info = plistlib.loads(read(candidate))
        if info is None:
            problems.append("Info.plist 缺失")
            bid, exe = "?", "?"
        else:
            bid = info.get("CFBundleIdentifier", "?")
            exe = info.get("CFBundleExecutable", "?")
        print(f"app          : {app}")
        print(f"bundle id    : {bid}")
        print(f"executable   : {exe}")

        # 主二进制
        bin_path = f"Payload/{app}/{exe}"
        if bin_path not in names:
            problems.append(f"主二进制缺失: {bin_path}")
        else:
            slices = macho_of(read(bin_path))
            if not slices:
                problems.append("主二进制不是 Mach-O")
            else:
                for s in slices:
                    if isinstance(s, tuple):
                        cpu, info64 = s
                        print(f"  slice cputype={cpu:#x} -> ncmds={info64['ncmds']}")
                    else:
                        print(f"  ncmds={s['ncmds']} sizeofcmds={s['sizeofcmds']} cputype={s['cputype']:#x}")
                flat = [s[1] if isinstance(s, tuple) else s for s in slices]
                dylib_cmds = [c[2] for s in flat for c in s["cmds"] if c[0] == LC_LOAD_DYLIB]
                if "@executable_path/Frameworks/HotdogTweak.dylib" not in dylib_cmds:
                    problems.append("未注入 LC_LOAD_DYLIB（这个 IPA 没有打补丁）")

        # 注入 dylib
        dylib_path = f"Payload/{app}/Frameworks/HotdogTweak.dylib"
        if dylib_path not in names:
            problems.append("Frameworks/HotdogTweak.dylib 缺失")
        else:
            d = read(dylib_path)
            m = macho_of(d)
            if not m:
                problems.append(f"HotdogTweak.dylib 不是 Mach-O（占位文件？大小 {len(d)} 字节）")
            else:
                flat = [s[1] if isinstance(s, tuple) else s for s in m]
                bad_arch = [s for s in flat if s["cputype"] != CPU_ARM64]
                bad_type = [s for s in flat if s["filetype"] != MH_DYLIB]
                if bad_type:
                    problems.append(f"HotdogTweak.dylib filetype 异常: {[s['filetype'] for s in flat]}")
                if bad_arch and not any(s["cputype"] == CPU_ARM64 for s in flat):
                    problems.append("HotdogTweak.dylib 没有 arm64 slice")
                print(f"  HotdogTweak.dylib: {len(d)} bytes, "
                      f"slices={[(s['cputype'] if not isinstance(s, tuple) else s[0]) for s in m]}")

        # 签名残留
        has_sig = any(n.startswith(f"Payload/{app}/_CodeSignature/") for n in names)
        has_prov = f"Payload/{app}/embedded.mobileprovision" in names
        print(f"_CodeSignature: {'存在（已失效，签名工具需重签）' if has_sig else '无'}")
        print(f"mobileprovision: {'存在' if has_prov else '无'}")

    print()
    if problems:
        print("❌ 发现问题:")
        for p in problems:
            print("  -", p)
        sys.exit(1)
    print("✅ IPA 结构完好。若仍签名失败，问题在证书/描述文件侧（见 README 排查表）。")


if __name__ == "__main__":
    main()
