import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
import gate_equiv as ge
from verify_inpcb_offsets import parse_segments

KC = Path(r"C:\Users\keepa\Downloads\kernelcache_diff")

a = {"path": str(KC / "kc_1878_xs.decompressed")}
a["data"] = (KC / "kc_1878_xs.decompressed").read_bytes()
a["segs"] = parse_segments(a["data"])
b = {"path": str(KC / "kc_1871.decompressed")}
b["data"] = (KC / "kc_1871.decompressed").read_bytes()
b["segs"] = parse_segments(b["data"])

slot_a, slot_b = 0xFFFFFFF0079B6DD8, 0xFFFFFFF0079B2DD8
ba = ge.read_le(a["data"], a["segs"], slot_a, 8)
bb = ge.read_le(b["data"], b["segs"], slot_b, 8)
print("slot A", ba.hex() if ba else None)
print("slot B", bb.hex() if bb else None)
print("hdr A", hex(ge.header_vmaddr(a["segs"])), "hdr B", hex(ge.header_vmaddr(b["segs"])))
ta = ge.prelink_target(ba, ge.header_vmaddr(a["segs"]))
tb = ge.prelink_target(bb, ge.header_vmaddr(b["segs"]))
print("target A", hex(ta) if ta else None, "target B", hex(tb) if tb else None)
ra = ge.object_run(a, ta)
rb = ge.object_run(b, tb)
print("run A", len(ra) if ra else None, ra.hex() if ra else None)
print("run B", len(rb) if rb else None, rb.hex() if rb else None)
print("equal", ra == rb)
print("rel A", ge._object_relative(a["segs"], ta))
print("rel B", ge._object_relative(b["segs"], tb))
