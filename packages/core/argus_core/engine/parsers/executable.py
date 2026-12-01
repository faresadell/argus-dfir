"""Static ELF and PE reader over BYTES (never executes, loads or maps anything). Every structure is bounds-checked; a structure that cannot be read is
recorded under `errors` and the rest is still reported. Limits are fixed constants so hostile headers cannot make the parse expensive."""
from __future__ import annotations

import math
import struct
from collections import Counter
from datetime import datetime, timezone
from typing import Optional

MAX_SECTIONS = 256
MAX_SEGMENTS = 256
MAX_SYMS = 500
MAX_DLLS = 128
MAX_IMPORTS = 3000
MAX_EXPORTS = 1000
MAX_NAME = 256
ENTROPY_CAP = 32 * 1024 * 1024


def entropy(b: bytes) -> Optional[float]:
    """Shannon entropy in bits per byte (0..8); None for an empty range."""
    if not b:
        return None
    n = len(b)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(b).values()), 4)


def _cstr(data: bytes, off: int, limit: int = MAX_NAME) -> Optional[str]:
    if off < 0 or off >= len(data):
        return None
    end = data.find(b"\0", off, min(len(data), off + limit))
    return data[off:len(data) if end < 0 else end][:limit].decode("latin-1") if end >= 0 or off + limit >= len(data) else data[off:off + limit].decode("latin-1")


def kind_of(head: bytes) -> Optional[str]:
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:2] == b"MZ":
        return "pe"
    return None


# ---------------------------------------------------------------------------------------------------------------- ELF
ELF_TYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
ELF_MACHINES = {3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 62: "x86-64", 183: "AArch64", 243: "RISC-V"}
SH_TYPES = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL", 11: "DYNSYM"}


def parse_elf(data: bytes) -> dict:
    errors: list = []
    if len(data) < 52 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ValueError("not a valid ELF header")
    is64, e = data[4] == 2, "<" if data[5] == 1 else ">"
    if is64:
        if len(data) < 64:
            raise ValueError("truncated ELF64 header")
        etype, mach, _v, entry, phoff, shoff, flags, _eh, phes, phn, shes, shn, shstr = struct.unpack(e + "HHIQQQIHHHHHH", data[16:64])
    else:
        etype, mach, _v, entry, phoff, shoff, flags, _eh, phes, phn, shes, shn, shstr = struct.unpack(e + "HHIIIIIHHHHHH", data[16:52])
    out = {"format": "elf", "class": 64 if is64 else 32, "endian": "little" if e == "<" else "big", "type": ELF_TYPES.get(etype, f"unknown({etype})"),
           "machine": ELF_MACHINES.get(mach, f"unknown({mach})"), "entry": entry, "segments": [], "sections": [], "needed": [], "interpreter": None,
           "imports": [], "exports": [], "stripped": None, "rpath": [], "soname": None, "errors": errors, "size": len(data)}
    # program headers
    if phn > MAX_SEGMENTS:
        errors.append(f"{phn} program headers declared; only the first {MAX_SEGMENTS} are read")
    for i in range(min(phn, MAX_SEGMENTS)):
        o = phoff + i * phes
        try:
            if is64:
                p_type, p_flags, p_off, p_va, _pa, p_fsz, p_msz, _al = struct.unpack(e + "IIQQQQQQ", data[o:o + 56])
            else:
                p_type, p_off, p_va, _pa, p_fsz, p_msz, p_flags, _al = struct.unpack(e + "IIIIIIII", data[o:o + 32])
        except struct.error:
            errors.append(f"program header {i} is outside the file")
            break
        out["segments"].append({"type": p_type, "flags": p_flags, "offset": p_off, "vaddr": p_va, "filesz": p_fsz, "memsz": p_msz,
                                "writable": bool(p_flags & 2), "executable": bool(p_flags & 1)})
        if p_type == 3 and p_off + p_fsz <= len(data):
            out["interpreter"] = _cstr(data, p_off)
    # sections
    secs: list = []
    if shoff and shn:
        if shn > MAX_SECTIONS:
            errors.append(f"{shn} section headers declared; only the first {MAX_SECTIONS} are read")
        for i in range(min(shn, MAX_SECTIONS)):
            o = shoff + i * shes
            try:
                if is64:
                    n, t, fl, addr, off, sz, link, info, _al, ent = struct.unpack(e + "IIQQQQIIQQ", data[o:o + 64])
                else:
                    n, t, fl, addr, off, sz, link, info, _al, ent = struct.unpack(e + "IIIIIIIIII", data[o:o + 40])
            except struct.error:
                errors.append(f"section header {i} is outside the file")
                break
            secs.append({"name_off": n, "type": t, "flags": fl, "addr": addr, "offset": off, "size": sz, "link": link, "entsize": ent})
        names = secs[shstr] if shstr < len(secs) else None
        for s in secs:
            nm = _cstr(data, names["offset"] + s["name_off"]) if names and names["offset"] + s["name_off"] < len(data) else None
            inside = s["type"] != 8 and s["offset"] + s["size"] <= len(data)
            s["name"] = nm or ""
            out["sections"].append({"name": s["name"], "type": SH_TYPES.get(s["type"], f"0x{s['type']:x}"), "addr": s["addr"], "offset": s["offset"], "size": s["size"],
                                    "writable": bool(s["flags"] & 1), "alloc": bool(s["flags"] & 2), "executable": bool(s["flags"] & 4),
                                    "entropy": entropy(data[s["offset"]:s["offset"] + min(s["size"], ENTROPY_CAP)]) if inside and s["size"] else None, "in_file": inside})
        out["stripped"] = not any(s["type"] == 2 for s in secs)
        # dynamic section, dynamic symbols
        for s in secs:
            if s["type"] == 6 and s["link"] < len(secs):
                strt = secs[s["link"]]
                step = 16 if is64 else 8
                for k in range(0, min(s["size"], 4096 * step), step):
                    try:
                        tag, val = struct.unpack(e + ("qQ" if is64 else "iI"), data[s["offset"] + k:s["offset"] + k + step])
                    except struct.error:
                        break
                    if tag == 0:
                        break
                    if tag in (1, 14, 15, 29):
                        v = _cstr(data, strt["offset"] + val)
                        if tag == 1 and v and len(out["needed"]) < MAX_DLLS:
                            out["needed"].append(v)
                        elif tag == 14:
                            out["soname"] = v
                        elif tag in (15, 29) and v:
                            out["rpath"].append(v)
            if s["type"] == 11 and s["link"] < len(secs):
                strt = secs[s["link"]]
                step = 24 if is64 else 16
                for k in range(step, min(s["size"], 100000 * step), step):                  # entry 0 is the reserved null symbol
                    try:
                        if is64:
                            st_name, st_info, _o, shndx, _v, _sz = struct.unpack(e + "IBBHQQ", data[s["offset"] + k:s["offset"] + k + 24])
                        else:
                            st_name, _v, _sz, st_info, _o, shndx = struct.unpack(e + "IIIBBH", data[s["offset"] + k:s["offset"] + k + 16])
                    except struct.error:
                        break
                    nm = _cstr(data, strt["offset"] + st_name)
                    if not nm:
                        continue
                    if shndx == 0 and len(out["imports"]) < MAX_SYMS:
                        out["imports"].append(nm)
                    elif shndx != 0 and (st_info >> 4) in (1, 2) and len(out["exports"]) < MAX_SYMS:
                        out["exports"].append(nm)
    out["rwx_segments"] = sum(1 for s in out["segments"] if s["writable"] and s["executable"])
    return out


# ----------------------------------------------------------------------------------------------------------------- PE
PE_MACHINES = {0x14c: "x86", 0x8664: "x86-64", 0x1c0: "ARM", 0xaa64: "AArch64", 0x200: "IA64", 0x1c4: "ARMNT"}
SUBSYSTEMS = {1: "native", 2: "windows_gui", 3: "windows_cui", 5: "os2_cui", 7: "posix_cui", 9: "windows_ce_gui", 10: "efi_application", 14: "xbox"}
DLL_CHARS = {0x40: "dynamic_base(ASLR)", 0x100: "nx_compat(DEP)", 0x20: "high_entropy_va", 0x400: "no_seh", 0x4000: "control_flow_guard"}


def _rva_to_off(secs: list, rva: int) -> Optional[int]:
    for s in secs:
        size = max(s["virtual_size"], s["raw_size"])
        if s["rva"] <= rva < s["rva"] + size:
            return s["raw_offset"] + (rva - s["rva"])
    return None


def parse_pe(data: bytes) -> dict:
    errors: list = []
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("not a DOS/PE header")
    lfa = struct.unpack("<I", data[60:64])[0]
    if lfa < 64 or lfa + 24 > len(data) or data[lfa:lfa + 4] != b"PE\0\0":
        raise ValueError("MZ file without a valid PE signature")
    mach, nsec, ts, _sp, _ns, optsz, chars = struct.unpack("<HHIIIHH", data[lfa + 4:lfa + 24])
    oh = lfa + 24
    magic = struct.unpack("<H", data[oh:oh + 2])[0] if oh + 2 <= len(data) else 0
    if magic not in (0x10b, 0x20b):
        raise ValueError(f"unknown optional header magic 0x{magic:x}")
    pe32p = magic == 0x20b
    try:
        entry = struct.unpack("<I", data[oh + 16:oh + 20])[0]
        if pe32p:
            image_base = struct.unpack("<Q", data[oh + 24:oh + 32])[0]
        else:
            image_base = struct.unpack("<I", data[oh + 28:oh + 32])[0]
        sec_align, file_align = struct.unpack("<II", data[oh + 32:oh + 40])
        size_img = struct.unpack("<I", data[oh + 56:oh + 60])[0]
        subsys, dllc = struct.unpack("<HH", data[oh + 68:oh + 72])
        ndd = struct.unpack("<I", data[oh + (108 if pe32p else 92):oh + (112 if pe32p else 96)])[0]
        ddo = oh + (112 if pe32p else 96)
        dirs = [struct.unpack("<II", data[ddo + 8 * i:ddo + 8 * i + 8]) for i in range(min(ndd, 16)) if ddo + 8 * i + 8 <= len(data)]
    except struct.error:
        raise ValueError("truncated PE optional header")
    secs: list = []
    so = oh + optsz
    if nsec > 96:
        errors.append(f"{nsec} sections declared; only the first 96 are read")
    for i in range(min(nsec, 96)):
        o = so + 40 * i
        if o + 40 > len(data):
            errors.append(f"section header {i} is outside the file")
            break
        nm = data[o:o + 8]
        vs, va, rs, ro = struct.unpack("<IIII", data[o + 8:o + 24])
        ch = struct.unpack("<I", data[o + 36:o + 40])[0]
        sec = {"name": nm.split(b"\0")[0].decode("latin-1")[:8], "virtual_size": vs, "rva": va, "raw_size": rs, "raw_offset": ro, "characteristics": ch,
               "executable": bool(ch & 0x20000000), "writable": bool(ch & 0x80000000), "readable": bool(ch & 0x40000000), "contains_code": bool(ch & 0x20)}
        inside = ro + rs <= len(data)
        sec["in_file"] = inside
        sec["entropy"] = entropy(data[ro:ro + min(rs, ENTROPY_CAP)]) if inside and rs else None
        secs.append(sec)
    imports: list = []
    dlls: list = []
    if len(dirs) > 1 and dirs[1][0]:
        off = _rva_to_off(secs, dirs[1][0])
        n_funcs = 0
        if off is None:
            errors.append("import directory RVA does not map into any section")
        else:
            for i in range(MAX_DLLS):
                d = data[off + 20 * i:off + 20 * i + 20]
                if len(d) < 20:
                    errors.append("import directory runs past the end of the file")
                    break
                oft, _t, _f, name_rva, ft = struct.unpack("<IIIII", d)
                if not (oft or name_rva or ft):
                    break
                no = _rva_to_off(secs, name_rva)
                dll = (_cstr(data, no) if no is not None else None) or "?"
                dlls.append(dll)
                t_off = _rva_to_off(secs, oft or ft)
                step = 8 if pe32p else 4
                if t_off is None:
                    errors.append(f"thunk table of {dll} does not map into any section")
                    continue
                for k in range(4096):
                    raw = data[t_off + step * k:t_off + step * k + step]
                    if len(raw) < step:
                        break
                    v = int.from_bytes(raw, "little")
                    if v == 0:
                        break
                    if n_funcs >= MAX_IMPORTS:
                        errors.append(f"import list truncated at {MAX_IMPORTS} entries")
                        break
                    if v >> (63 if pe32p else 31):
                        imports.append({"dll": dll, "name": None, "ordinal": v & 0xFFFF})
                    else:
                        no2 = _rva_to_off(secs, v & 0x7FFFFFFF)
                        nm2 = _cstr(data, no2 + 2) if no2 is not None else None
                        imports.append({"dll": dll, "name": nm2, "ordinal": None})
                    n_funcs += 1
    exports: list = []
    export_name = None
    if dirs and dirs[0][0]:
        off = _rva_to_off(secs, dirs[0][0])
        if off is not None and off + 40 <= len(data):
            if off + 40 > len(data):
                raise ValueError("truncated export directory")
            _c, _ts, _mj, _mn, name_rva, _base, _nf, nnames, _af, anames, _ao = struct.unpack("<IIHHIIIIIII", data[off:off + 40])
            export_name = _cstr(data, _rva_to_off(secs, name_rva) or -1)
            ano = _rva_to_off(secs, anames)
            for k in range(min(nnames, MAX_EXPORTS)):
                if ano is None or ano + 4 * k + 4 > len(data):
                    break
                nr = struct.unpack("<I", data[ano + 4 * k:ano + 4 * k + 4])[0]
                ename = _cstr(data, _rva_to_off(secs, nr) or -1)
                if ename:
                    exports.append(ename)
        else:
            errors.append("export directory RVA does not map into any section")
    raw_end = max((s["raw_offset"] + s["raw_size"] for s in secs), default=0)
    t = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if 631152000 <= ts <= 4102444800 else None
    return {"format": "pe", "pe_type": "PE32+" if pe32p else "PE32", "machine": PE_MACHINES.get(mach, f"unknown(0x{mach:x})"), "is_dll": bool(chars & 0x2000),
            "timestamp_raw": ts, "timestamp_utc": t, "entry_rva": entry, "image_base": image_base, "subsystem": SUBSYSTEMS.get(subsys, f"unknown({subsys})"),
            "dll_characteristics": sorted(n for b, n in DLL_CHARS.items() if dllc & b), "sections": secs, "imports": imports, "dlls": dlls, "exports": exports,
            "export_name": export_name, "overlay_bytes": max(0, len(data) - raw_end) if raw_end else None, "has_security_directory": bool(len(dirs) > 4 and dirs[4][0]),
            "errors": errors, "size": len(data), "section_alignment": sec_align, "file_alignment": file_align, "size_of_image": size_img}


def parse(data: bytes) -> dict:
    k = kind_of(data[:4])
    try:
        if k == "elf":
            return parse_elf(data)
        if k == "pe":
            return parse_pe(data)
    except (struct.error, IndexError, OverflowError) as e:           # a structure the bounds checks missed: reject cleanly, never crash the worker
        raise ValueError(f"malformed {str(k).upper()} structure: {type(e).__name__}")
    raise ValueError("neither ELF nor PE")
