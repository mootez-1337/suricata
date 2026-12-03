#!/usr/bin/env python3
"""Adversarial pcap generator for the ml-detect behavioural detectors (no scapy).

Modes:
  beacon <cv> <seed>     12 UDP flows src->dst:8080, distinct sport each, fixed
                         payload, mean interval 10s, Gaussian interval jitter of
                         target cv. Prints the ACTUAL interval cv achieved.
  dga-count <n>          n distinct high-entropy (>=3.2 bits, >=12 char) domains
                         from one client, 1/s.
  dga-entropy <k> <seed> 15 distinct 12-char domains drawn from an alphabet of
                         size k (per-char entropy ~= log2(k)), 1/s. Prints the
                         mean per-label entropy.
"""
import collections, math, random, struct, sys

B32 = "abcdefghijklmnopqrstuvwxyz234567"
TLDS = ["com", "net", "org", "info", "biz"]


def entropy(s):
    c = collections.Counter(s)
    return -sum((k/len(s))*math.log2(k/len(s)) for k in c.values())


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b)//2), b))
    s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff


def ip4(a):
    return bytes(int(x) for x in a.split("."))


def udp(src, dst, sport, dport, payload):
    u = struct.pack("!HHHH", sport, dport, 8+len(payload), 0) + payload
    c = csum(ip4(src)+ip4(dst)+struct.pack("!BBH", 0, 17, len(u))+u)
    u = u[:6] + struct.pack("!H", c or 0xffff) + u[8:]
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(u), random.randint(0, 65535), 0, 64, 17, 0,
                    ip4(src), ip4(dst))
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00" + h + u


def qname(name):
    out = b""
    for lab in name.split("."):
        out += bytes([len(lab)]) + lab.encode()
    return out + b"\x00"


def dns_query(txid, name):
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname(name) + struct.pack("!HH", 1, 1)


def write(path, pkts):
    pkts.sort(key=lambda x: x[0])
    with open(path, "wb") as f:
        f.write(struct.pack("!IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ts, raw in pkts:
            sec = int(ts); usec = int(round((ts-sec)*1_000_000))
            f.write(struct.pack("!IIII", sec, usec, len(raw), len(raw)) + raw)


def mode_beacon(out, cv, seed):
    random.seed(seed)
    n, mean = 12, 10.0
    intervals = [max(0.5, random.gauss(mean, cv*mean)) for _ in range(n-1)]
    # report the actual achieved cv
    mu = sum(intervals)/len(intervals)
    sd = (sum((x-mu)**2 for x in intervals)/len(intervals))**0.5
    pkts = []; t = 1.0; txid = 0x2000
    for i in range(n):
        sport = 40000 + i
        pkts.append((t, udp("10.0.0.30", "10.0.0.80", sport, 8080, b"\x00"*20)))
        if i < n-1:
            t += intervals[i]
        txid += 1
    write(out, pkts)
    print(f"{sd/mu:.4f}")  # actual cv


def mode_dga_count(out, n):
    random.seed(1000+n)
    pkts = []; t = 0.0; txid = 0x1000; seen = set()
    while len(seen) < n:
        L = random.randint(12, 16)
        sld = "".join(random.choice(B32) for _ in range(L))
        if entropy(sld) < 3.2:
            continue
        d = sld + "." + random.choice(TLDS)
        if d in seen:
            continue
        seen.add(d)
        pkts.append((t, udp("10.0.0.30", "10.0.0.53", 40000, 53, dns_query(txid, d))))
        txid += 1; t += 1.0
    write(out, pkts)


def mode_dga_entropy(out, k, seed):
    random.seed(seed)
    alpha = B32[:k]
    pkts = []; t = 0.0; txid = 0x1000; seen = set(); ents = []
    tries = 0
    while len(seen) < 15 and tries < 100000:
        tries += 1
        sld = "".join(random.choice(alpha) for _ in range(20))
        d = sld + "." + random.choice(TLDS)
        if d in seen:
            continue
        seen.add(d); ents.append(entropy(sld))
        pkts.append((t, udp("10.0.0.30", "10.0.0.53", 40000, 53, dns_query(txid, d))))
        txid += 1; t += 1.0
    write(out, pkts)
    print(f"{sum(ents)/len(ents):.4f}")  # mean per-label entropy


if __name__ == "__main__":
    m = sys.argv[1]
    if m == "beacon":
        mode_beacon(sys.argv[2], float(sys.argv[3]), int(sys.argv[4]))
    elif m == "dga-count":
        mode_dga_count(sys.argv[2], int(sys.argv[3]))
    elif m == "dga-entropy":
        mode_dga_entropy(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
