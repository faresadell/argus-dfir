"""NTUSER.DAT and SYSTEM user-activity keys laid out from libyal winreg-kb (UserAssist, RunMRU, TypedPaths, BAM, services): SYNTHETIC test data,
not taken from a Windows system."""
import codecs
import struct

import winfix as W

EXPLORER = ["Software", "Microsoft", "Windows", "CurrentVersion", "Explorer"]
EXE_GUID = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"
LNK_GUID = "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}"


def ua_rec(count, last_ft, focus=1, focus_ms=1000):
    b = bytearray(72)
    struct.pack_into("<IIII", b, 0, 0, count, focus, focus_ms)
    struct.pack_into("<Q", b, 60, last_ft)
    return bytes(b)


def _chain(parts, leaf, ts):
    n = leaf
    for p in reversed(parts):
        n = {"name": p, "ts": ts, "children": [n]}
    return n


def ntuser(userassist=(), runmru=(), typed=(), ts=W.ft(2024, 6, 1, 3, 4, 5), xp_record=None):
    """userassist: [(guid, name, count, last_ft)] ; runmru: [commands, newest first] ; typed: [paths]."""
    kids = []
    if userassist or xp_record:
        guids = {}
        for g, name, count, last in userassist:
            guids.setdefault(g, []).append((codecs.encode(name, "rot13"), W.reg_bin(ua_rec(count, last))))
        if xp_record:
            guids.setdefault(EXE_GUID, []).append((codecs.encode(xp_record[0], "rot13"), W.reg_bin(xp_record[1])))
        guids.setdefault(EXE_GUID, []).append((codecs.encode("UEME_CTLSESSION", "rot13"), W.reg_bin(b"\0" * 72)))
        kids.append({"name": "UserAssist", "ts": ts, "children": [{"name": g, "ts": ts, "children": [{"name": "Count", "ts": ts, "values": v}]} for g, v in guids.items()]})
    if runmru:
        letters = "abcdefghijklmnopqrstuvwxyz"[:len(runmru)]
        vals = [(l, W.reg_sz(c + "\\1")) for l, c in zip(letters, runmru)] + [("MRUList", W.reg_sz(letters))]
        kids.append({"name": "RunMRU", "ts": ts, "values": vals})
    if typed:
        kids.append({"name": "TypedPaths", "ts": ts, "values": [(f"url{i + 1}", W.reg_sz(p)) for i, p in enumerate(typed)]})
    return W.build_hive({"name": "ROOT", "ts": ts, "children": [_chain(EXPLORER[:-1], {"name": "Explorer", "ts": ts, "children": kids}, ts)]}, name="NTUSER.DAT")


def system(bam_entries=(), services=(), current=1, ts=W.ft(2024, 6, 1, 3, 4, 5), legacy_bam=False):
    """bam_entries: [(sid, path, last_ft)] ; services: [(name, image_path, start)]."""
    sids = {}
    for sid, path, last in bam_entries:
        sids.setdefault(sid, []).append((path, W.reg_bin(struct.pack("<Q", last) + b"\0" * 16)))
    sid_nodes = [{"name": s, "ts": ts, "values": v + [("Version", W.reg_dword(1))]} for s, v in sids.items()]
    us = {"name": "UserSettings", "ts": ts, "children": sid_nodes}
    bam_node = {"name": "bam", "ts": ts, "children": [us] if legacy_bam else [{"name": "State", "ts": ts, "children": [us]}]}
    svc_nodes = [{"name": n, "ts": ts, "values": [("ImagePath", W.reg_sz(p)), ("Start", W.reg_dword(st)), ("Type", W.reg_dword(16))]} for n, p, st in services]
    cs = {"name": f"ControlSet{current:03d}", "ts": ts, "children": [{"name": "Services", "ts": ts, "children": ([bam_node] if bam_entries else []) + svc_nodes}]}
    sel = {"name": "Select", "ts": ts, "values": [("Current", W.reg_dword(current))]}
    return W.build_hive({"name": "ROOT", "ts": ts, "children": [cs, sel]}, name="SYSTEM")
