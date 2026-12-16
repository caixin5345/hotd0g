import struct, sys, os

path = sys.argv[1]
data = open(path, "rb").read()
magic = struct.unpack("<I", data[:4])[0]
print("magic:", hex(magic), "size:", len(data))
if magic == 0xFEEDFACF or magic == 0xCFFAEDFE:
    blob = data
else:
    # FAT: 取 arm64 slice
    fmt = ">" if magic == 0xCAFEBABE else "<"
    nfat = struct.unpack(fmt + "I", data[4:8])[0]
    for i in range(nfat):
        off = 8 + i * 20
        cputype, cpusubtype, offset, size, align = struct.unpack(fmt + "IIIII", data[off:off + 20])
        if cputype == 0x0100000C:
            blob = data[offset:offset + size]
            print("arm64 slice:", hex(offset), size)
            break
    else:
        sys.exit("no arm64 slice")

magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack("<IIIIIIII", blob[:32])
print(f"cputype={cputype:#x} filetype={filetype} ncmds={ncmds} sizeofcmds={sizeofcmds}")
cmds = []
p = 32
for i in range(ncmds):
    cmd, cmdsize = struct.unpack("<II", blob[p:p+8])
    extra = ""
    if cmd == 0xC:
        namoff = struct.unpack("<I", blob[p+8:p+12])[0]
        end = blob.index(b"\x00", p + namoff)
        extra = " -> " + blob[p + namoff:end].decode("utf-8", "replace")
    if cmd == 0x19:
        segname = blob[p+8:p+24].split(b"\x00")[0].decode("utf-8", "replace")
        fileoff = struct.unpack("<Q", blob[p+32:p+40])[0]
        extra = f" {segname} fileoff={fileoff:#x}"
    cmds.append((p, cmd, cmdsize, extra))
    p += cmdsize
print("end_of_cmds:", hex(32 + sizeofcmds))
for i, (off, cmd, size, extra) in enumerate(cmds):
    if cmd == 0xC or cmd == 0x19:
        print(f"  [{i:2d}] {hex(cmd)}{extra}")
