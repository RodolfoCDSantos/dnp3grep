#!/usr/bin/env python3
"""Generate a synthetic DNP3-over-TCP capture (sample.pcap) for testing dnp3grep.

Usage: python3 tools/gen_sample_pcap.py [output.pcap]
"""
import struct
import sys

MASTER = (192, 168, 88, 201)
OUTST = (192, 168, 88, 31)


def crc(data):
    c = 0
    for b in data:
        c ^= b
        for _ in range(8):
            c = (c >> 1) ^ 0xA6BC if c & 1 else c >> 1
    return (~c) & 0xFFFF


def link_frame(ctrl, dst, src, user):
    hdr = bytes([0x05, 0x64, len(user) + 5, ctrl]) + struct.pack("<HH", dst, src)
    out = hdr + struct.pack("<H", crc(hdr))
    for i in range(0, len(user), 16):
        blk = user[i:i + 16]
        out += blk + struct.pack("<H", crc(blk))
    return out


def app_frames(app, master, dst, src):
    ctrl = 0xC4 if master else 0x44
    chunks = [app[i:i + 249] for i in range(0, len(app), 249)]
    out = b""
    for i, chunk in enumerate(chunks):
        th = ((i == 0) << 6) | ((i == len(chunks) - 1) << 7) | (i & 0x3F)
        out += link_frame(ctrl, dst, src, bytes([th]) + chunk)
    return out


def packet(ts, src, dst, sport, dport, payload):
    tcp = struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 65535, 0, 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 1, 0, 64, 6, 0,
                     bytes(src), bytes(dst))
    data = bytes(12) + b"\x08\x00" + ip + tcp + payload
    return struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(data), len(data)) + data


def main():
    out_file = sys.argv[1] if len(sys.argv) > 1 else "sample.pcap"
    pkts = []
    clock = [1_000_000.0]

    def to_outstation(app, corrupt=False):
        data = app_frames(app, True, 1, 1024)
        if corrupt:
            data = data[:-3] + bytes([data[-3] ^ 0xFF]) + data[-2:]
        clock[0] += 0.01
        pkts.append(packet(clock[0], MASTER, OUTST, 40000, 20000, data))

    def to_master(app, split=None):
        data = app_frames(app, False, 1024, 1)
        parts = [data] if split is None else [data[:split], data[split:]]
        for part in parts:
            clock[0] += 0.002
            pkts.append(packet(clock[0], OUTST, MASTER, 20000, 40000, part))

    to_outstation(bytes([0xC0, 0x01, 60, 1, 0x06]))
    to_master(bytes([0xC0, 0x81, 0x00, 0x00, 1, 2, 0x00, 0, 3, 0x81, 0x81, 0x01, 0x81]))
    to_outstation(bytes([0xC1, 0x01, 1, 2, 0x00, 0, 9, 30, 1, 0x06, 2, 2, 0x06]))
    to_master(bytes([0xC1, 0x81, 0x00, 0x00, 30, 1, 0x00, 0, 99]) + bytes(range(256)) + bytes(40), split=150)
    to_outstation(bytes([0xC2, 0x05, 12, 1, 0x17, 1, 3, 0x41, 1] + [0] * 10))
    to_master(bytes([0xC2, 0x81, 0x00, 0x04, 12, 1, 0x17, 1]))
    to_master(bytes([0xF0, 0x82, 0x80, 0x00, 2, 1, 0x28, 1, 0, 0, 0, 0x01]))
    to_outstation(bytes([0xD0, 0x00]))
    clock[0] += 0.01
    pkts.append(packet(clock[0], MASTER, OUTST, 40000, 20000, link_frame(0xC9, 1, 1024, b"")))
    clock[0] += 0.002
    pkts.append(packet(clock[0], OUTST, MASTER, 20000, 40000, link_frame(0x0B, 1024, 1, b"")))
    to_outstation(bytes([0xC3, 0x01, 60, 2, 0x06]), corrupt=True)

    with open(out_file, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        fh.write(b"".join(pkts))
    print("wrote", out_file)


if __name__ == "__main__":
    main()
