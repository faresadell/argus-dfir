"""SYNTHETIC Windows PE builder: fields known by construction (tests and demo evidence). Never real malware; nothing here is executable code
beyond a minimal import table."""
import struct


def build_pe(imports, section_flags=0xE0000020, ts=1700000000):
    """Minimal PE32 with one section holding an import table: dll 'kernel32.dll' -> imports. Layout computed, not guessed."""
    rva = 0x1000
    names = b""
    ilt_off = 40
    name_off = ilt_off + 4 * (len(imports) + 1)
    dll = b"kernel32.dll\0"
    hn_off = name_off + len(dll)
    hn_rvas = []
    for n in imports:
        hn_rvas.append(rva + hn_off + len(names))
        e = b"\0\0" + n.encode() + b"\0"
        names += e + (b"\0" if len(e) % 2 else b"")
    sec = bytearray(0x200)
    sec[0:20] = struct.pack("<IIIII", rva + ilt_off, 0, 0, rva + name_off, rva + ilt_off)
    for i, r in enumerate(hn_rvas):
        sec[ilt_off + 4 * i:ilt_off + 4 * i + 4] = struct.pack("<I", r)
    sec[name_off:name_off + len(dll)] = dll
    sec[hn_off:hn_off + len(names)] = names
    opt = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 1, 0, 0x200, 0, 0, rva, rva, rva, 0x400000, 0x1000, 0x200,
        4, 0, 0, 0, 4, 0, 0, 0x2000, 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    dirs = bytearray(128)
    dirs[8:16] = struct.pack("<II", rva, 40)                                # import directory
    coff = struct.pack("<HHIIIHH", 0x14C, 1, ts, 0, 0, len(opt) + len(dirs), 0x102)
    shdr = struct.pack("<8sIIIIIIHHI", b".text", 0x200, rva, 0x200, 0x200, 0, 0, 0, 0, section_flags)
    hdr = b"MZ" + b"\0" * 58 + struct.pack("<I", 0x40) + b"PE\0\0" + coff + opt + bytes(dirs) + shdr
    return hdr + b"\0" * (0x200 - len(hdr)) + bytes(sec)
