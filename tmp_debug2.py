import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
import gate_equiv as ge
from verify_inpcb_offsets import parse_segments
from vm_map_gate import load_scan, pair

KC = Path(r"C:\Users\keepa\Downloads\kernelcache_diff")
pa, pb = KC / "kc_1878_xs.decompressed", KC / "kc_1871.decompressed"
A, B = load_scan(pa), load_scan(pb)

ta, tb = 0xFFFFFFF009ED6028, 0xFFFFFFF009ECDF98
sa, sb = A.func_of(ta), B.func_of(tb)
print("func_of A", hex(sa) if sa else None, "func_of B", hex(sb) if sb else None)
print("span A", A.span_of(ta), "span B", B.span_of(tb))
span_b, how = pair(A, B, sa) if sa is not None else (None, "none")
print("pair ->", span_b, how)
if span_b is not None:
    print("span_b[0]", hex(span_b[0]), "== start_b", span_b[0] == sb, type(span_b))

print()
print("adrp pages >")
a = {"data": pa.read_bytes(), "segs": parse_segments(pa.read_bytes())}
b = {"data": pb.read_bytes(), "segs": parse_segments(pb.read_bytes())}
for addr_a, addr_b in ((0xFFFFFFF0078FE000, 0xFFFFFFF0078FA000),):
    ba = ge.bytes_at(a["data"], a["segs"], addr_a, 64)
    bb = ge.bytes_at(b["data"], b["segs"], addr_b, 64)
    print(hex(addr_a), ba.hex() if ba else None)
    print(hex(addr_b), bb.hex() if bb else None)
    print("equal", ba == bb)
    ba2 = ge.bytes_at(a["data"], a["segs"], addr_a, 16)
    bb2 = ge.bytes_at(b["data"], b["segs"], addr_b, 16)
    print("first16 A", ba2.hex() if ba2 else None)
    print("first16 B", bb2.hex() if bb2 else None)
