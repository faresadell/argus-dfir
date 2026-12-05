"""TEST-ONLY reference EVTX decoder (python-evtx, Apache-2.0, in its own virtualenv; never part of ARGUS). Separate process:
    <venv>/bin/python -I evtx_oracle.py FILE.evtx > records.json
Output: [{"record_id", "event_id", "time_created", "channel", "provider", "computer", "data": {name: text}}] parsed from python-evtx's XML."""
import json
import sys
import xml.etree.ElementTree as ET

import Evtx.Evtx as evtx

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def text(n):
    return "".join(n.itertext()) if n is not None else None


def main(path):
    out = []
    with evtx.Evtx(path) as log:
        for rec in log.records():
            try:
                root = ET.fromstring(rec.xml())
            except Exception as e:                                       # noqa: BLE001 - reported, not hidden
                out.append({"record_id": rec.record_num(), "error": f"{type(e).__name__}"})
                continue
            sy = root.find(f"{NS}System")
            g = lambda n: sy.find(f"{NS}{n}") if sy is not None else None  # noqa: E731
            eid = text(g("EventID"))
            data = {}
            ed = root.find(f"{NS}EventData")
            if ed is not None:
                for d in ed.findall(f"{NS}Data"):
                    if d.get("Name"):
                        data[d.get("Name")] = text(d) or ""
            ud = root.find(f"{NS}UserData")
            if ud is not None:                                           # leaf elements, namespace stripped (same convention as ARGUS)
                for el in ud.iter():
                    if el is not ud and len(el) == 0 and el.tag.split("}")[-1] != "Data":
                        data.setdefault(el.tag.split("}")[-1], el.text or "")
            tc = g("TimeCreated")
            out.append({"record_id": rec.record_num(), "event_id": int(eid) if eid and eid.strip().isdigit() else None,
                        "time_created": tc.get("SystemTime") if tc is not None else None, "channel": text(g("Channel")),
                        "provider": g("Provider").get("Name") if g("Provider") is not None else None, "computer": text(g("Computer")), "data": data})
    json.dump(out, sys.stdout)


if __name__ == "__main__":
    main(sys.argv[1])
