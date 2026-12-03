#!/usr/bin/env python3
# Multiply flows in a pcap: K copies, each with a distinct source /16 so every
# copy is a fresh set of 5-tuples. Checksums left stale on purpose (Suricata -k none).
import struct, sys

src_path, out_path, K = sys.argv[1], sys.argv[2], int(sys.argv[3])
with open(src_path, "rb") as f:
    data = f.read()

gh = data[:24]
magic, = struct.unpack("<I", gh[:4])
assert magic in (0xa1b2c3d4, 0xd4c3b2a1), hex(magic)
le = magic == 0xa1b2c3d4
en = "<" if le else ">"
network, = struct.unpack(en + "I", gh[20:24])
assert network == 1, f"not ethernet linktype: {network}"

# parse records
recs = []
off = 24
while off + 16 <= len(data):
    ts_s, ts_us, incl, orig = struct.unpack(en + "IIII", data[off:off+16])
    pkt = data[off+16:off+16+incl]
    recs.append((ts_s, ts_us, orig, bytearray(pkt)))
    off += 16 + incl

out = bytearray(gh)
pkthdr = struct.Struct(en + "IIII")
for c in range(K):
    # unique source prefix per copy: 10.(c>>8).(c&255).x
    a, b = (c >> 8) & 0xff, c & 0xff
    tshift = c * 3600  # 1h apart so flows from different copies never coincide
    for ts_s, ts_us, orig, pkt in recs:
        p = bytearray(pkt)
        if len(p) >= 14 and p[12] == 0x08 and p[13] == 0x00 and len(p) >= 34:
            # IPv4 src at eth(14)+12 = 26 ; keep last octet, rewrite /24
            p[26] = 10; p[27] = a; p[28] = b
        out += pkthdr.pack(ts_s + tshift, ts_us, len(p), orig)
        out += p

with open(out_path, "wb") as f:
    f.write(out)
print(f"wrote {out_path}: {K} copies x {len(recs)} pkts = {len(recs)*K} packets")
