import struct, sys, plistlib, os

APP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "unpacked", "Payload", "FileHound.app")
BIN = os.path.join(APP, "FileHound")

# ---------- Info.plist ----------
with open(os.path.join(APP, "Info.plist"), "rb") as f:
    info = plistlib.load(f)
for k in ["CFBundleIdentifier", "CFBundleExecutable", "CFBundleDisplayName",
          "CFBundleName", "CFBundleShortVersionString", "CFBundleVersion",
          "MinimumOSVersion", "CFBundleSupportedPlatforms", "DTPlatformName",
          "UIDeviceFamily", "CFBundlePackageType", "LSApplicationQueriesSchemes"]:
    print(f"plist {k}: {info.get(k)}")
print()

# ---------- Mach-O ----------
data = open(BIN, "rb").read()
print("binary size:", len(data))
print("magic:", data[:4].hex())

if data[:4] == bytes.fromhex("cafebabe"):
    print("FAT binary, slices:")
    nfat = struct.unpack(">I", data[4:8])[0]
    off = 8
    slices = []
    for i in range(nfat):
        cputype, cpusubtype, offset, size, align = struct.unpack(">IIIII", data[off:off+20])
        slices.append((cputype, cpusubtype, offset, size))
        off += 20
    for s in slices:
        print("  slice", hex(s[0]), hex(s[1]), "off", s[2], "size", s[3])
    # analyze first arm64 slice
    cputype, cpusubtype, offset, size = slices[0]
    macho = data[offset:offset+size]
else:
    macho = data

magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack("<IIIIIIII", macho[:32])
print(f"magic={magic:#x} cputype={cputype:#x} cpusubtype={cpusubtype:#x} filetype={filetype} ncmds={ncmds} sizeofcmds={sizeofcmds} flags={flags:#x}")

cmds = []
p = 32
for i in range(ncmds):
    cmd, cmdsize = struct.unpack("<II", macho[p:p+8])
    name = {
        0x1: "LC_SEGMENT", 0x19: "LC_SEGMENT_64", 0x2: "LC_SYMTAB", 0x3: "LC_SYMSEG",
        0x4: "LC_THREAD", 0x5: "LC_UNIXTHREAD", 0x6: "LC_LOADFVMLIB", 0x7: "LC_IDFVMLIB",
        0x8: "LC_IDENT", 0x9: "LC_FVMFILE", 0xa: "LC_PREPAGE", 0xb: "LC_DYSYMTAB",
        0xc: "LC_LOAD_DYLIB", 0xd: "LC_ID_DYLIB", 0xe: "LC_LOAD_DYLINKER", 0xf: "LC_ID_DYLINKER",
        0x10: "LC_PREBOUND_DYLIB", 0x11: "LC_ROUTINES", 0x12: "LC_SUB_FRAMEWORK",
        0x13: "LC_SUB_UMBRELLA", 0x14: "LC_SUB_CLIENT", 0x15: "LC_SUB_LIBRARY",
        0x16: "LC_TWOLEVEL_HINTS", 0x17: "LC_PREBIND_CKSUM", 0x18: "LC_LOAD_WEAK_DYLIB",
        0x1b: "LC_UUID", 0x1c: "LC_RPATH", 0x1d: "LC_CODE_SIGNATURE", 0x1e: "LC_SEGMENT_SPLIT_INFO",
        0x1f: "LC_REEXPORT_DYLIB", 0x20: "LC_LAZY_LOAD_DYLIB", 0x21: "LC_ENCRYPTION_INFO",
        0x22: "LC_DYLD_INFO", 0x23: "LC_DYLD_INFO_ONLY", 0x24: "LC_LOAD_UPWARD_DYLIB",
        0x25: "LC_VERSION_MIN_MACOSX", 0x26: "LC_VERSION_MIN_IPHONEOS", 0x27: "LC_FUNCTION_STARTS",
        0x28: "LC_DYLD_ENVIRONMENT", 0x29: "LC_MAIN", 0x2a: "LC_DATA_IN_CODE",
        0x2b: "LC_SOURCE_VERSION", 0x2c: "LC_DYLIB_CODE_SIGN_DRS", 0x2d: "LC_ENCRYPTION_INFO_64",
        0x2e: "LC_LINKER_OPTION", 0x2f: "LC_LINKER_OPTIMIZATION_HINT", 0x30: "LC_VERSION_MIN_TVOS",
        0x31: "LC_VERSION_MIN_WATCHOS", 0x32: "LC_NOTE", 0x33: "LC_BUILD_VERSION",
        0x34: "LC_DYLD_EXPORTS_TRIE", 0x35: "LC_DYLD_CHAINED_FIXUPS", 0x36: "LC_FILESET_ENTRY",
    }.get(cmd, f"LC_UNKNOWN({cmd:#x})")
    extra = ""
    if cmd in (0xc, 0x18, 0x1f, 0x20, 0x24):
        namoff = struct.unpack("<I", macho[p+8:p+12])[0]
        end = macho.index(b"\x00", p + namoff)
        dylib = macho[p + namoff:end].decode("utf-8", "replace")
        extra = f" -> {dylib}"
    if cmd == 0x1d:  # code signature
        dataoff, datasize = struct.unpack("<II", macho[p+8:p+16])
        extra = f" dataoff={dataoff} size={datasize}"
    if cmd == 0x19:  # segment64
        segname = macho[p+8:p+24].split(b"\x00")[0].decode("utf-8", "replace")
        vmaddr, vmsize, fileoff, filesize = struct.unpack("<QQQQ", macho[p+24:p+56])
        extra = f" {segname} fileoff={fileoff} filesize={filesize} vmaddr={vmaddr:#x}"
    if cmd == 0x21:  # encryption_info
        cryptoff, cryptsize, cryptid = struct.unpack("<III", macho[p+8:p+20])
        extra = f" cryptid={cryptid}"
    if cmd == 0x2d:  # encryption_info_64
        cryptoff, cryptsize, cryptid, pad = struct.unpack("<IIII", macho[p+8:p+24])
        extra = f" cryptid={cryptid}"
    if cmd == 0x33:  # build version
        platform, minos, sdk = struct.unpack("<III", macho[p+8:p+20])
        extra = f" platform={platform} minos={minos} sdk={sdk}"
    cmds.append((p, cmd, cmdsize, name, extra))
    print(f"  [{i:2d}] off={p:#6x} {name} size={cmdsize}{extra}")
    p += cmdsize

end_of_cmds = 32 + sizeofcmds
print("end of load commands:", hex(end_of_cmds))
# find first __TEXT segment fileoff to compute padding
first_text = None
for off, cmd, size, name, extra in cmds:
    if cmd == 0x19:
        segname = macho[off+8:off+24].split(b"\x00")[0].decode("utf-8", "replace")
        fileoff = struct.unpack("<Q", macho[off+32:off+40])[0]
        if segname == "__TEXT":
            first_text = fileoff
            break
print("first __TEXT fileoff:", hex(first_text) if first_text else None)
if first_text:
    pad = first_text - end_of_cmds
    print("padding between load commands and __TEXT:", pad, "bytes ->", "enough for LC_LOAD_DYLIB" if pad >= 48 else "NOT enough")
