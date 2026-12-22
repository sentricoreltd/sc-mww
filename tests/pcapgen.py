"""Builds small Modbus/TCP captures for the tests (standard library only)."""
import socket
import struct

HMI, ENG, ROGUE, PLC = "192.0.2.21", "192.0.2.10", "192.0.2.66", "192.0.2.20"
T0 = 1797933600.0  # Tue 22 Dec 2026 10:00 UTC


def reg(a, v): return struct.pack(">BHH", 6, a, v)
def coil(a, v): return struct.pack(">BHH", 5, a, 0xFF00 if v else 0)
def regs(a, vs): return struct.pack(">BHHB", 16, a, len(vs), 2 * len(vs)) + b"".join(struct.pack(">H", v) for v in vs)
def read(a, n, fc=3): return struct.pack(">BHH", fc, a, n)
def mask(a, am, om): return struct.pack(">BHHH", 22, a, am, om)
def rw(ra, rn, a, vs): return struct.pack(">BHHHHB", 23, ra, rn, a, len(vs), 2 * len(vs)) + b"".join(struct.pack(">H", v) for v in vs)
def adu(tx, pdu, unit=1): return struct.pack(">HHHB", tx, 0, len(pdu) + 1, unit) + pdu


def packet(src, dst, sp, dp, seq, data=b"", flags=0x18, vlan=False, ack=0):
    tcp = struct.pack(">HHIIBBHHH", sp, dp, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 8192, 0, 0) + data
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0x4000, 64, 6, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return b"\x02" * 12 + (b"\x81\x00\x0c\x1d" if vlan else b"") + b"\x08\x00" + ip + tcp


def pcap(pkts):
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)]
    for ts, p in pkts:
        s = int(ts)
        out.append(struct.pack("<IIII", s, int(round((ts - s) * 1e6)) % 1000000, len(p), len(p)) + p)
    return b"".join(out)


class Conn:
    """A client connection to the PLC, with a PLC that answers."""
    BASE = [1, 0, 25, 20, 3200, 1800, 70, 5, 180, 48, 0, 1, 0, 0, 0] + [0] * 17

    def __init__(self, src, t=T0, port=40000, isn=0xFFFFFFF0, vlan=False, syn=True):
        self.src, self.t, self.port, self.vlan = src, t, port, vlan
        self.c, self.s, self.tx, self.pkts = isn, 5000, 0, []
        self.hr = list(self.BASE)
        if syn:
            self.pkts += [(t, packet(src, PLC, port, 502, self.c, flags=2, vlan=vlan)),
                          (t, packet(PLC, src, 502, port, self.s, flags=0x12, vlan=vlan, ack=self.c + 1))]
            self.c += 1
            self.s += 1
            self.pkts.append((t, packet(src, PLC, port, 502, self.c, flags=0x10, vlan=vlan, ack=self.s)))

    def raw(self, data):
        self.pkts.append((self.t, packet(self.src, PLC, self.port, 502, self.c, data, vlan=self.vlan, ack=self.s)))
        self.c += len(data)

    def answer(self, pdu, refuse=False):
        fc = pdu[0]
        if refuse:
            r = bytes([fc | 0x80, 2])
        elif fc == 3:
            a, n = struct.unpack(">HH", pdu[1:5])
            r = bytes([3, 2 * n]) + b"".join(struct.pack(">H", v) for v in self.hr[a:a + n])
        elif fc in (15, 16):
            r = pdu[:5]
        else:
            r = pdu
        if not refuse and fc == 6:
            a, v = struct.unpack(">HH", pdu[1:5])
            self.hr[a] = v
        d = adu(self.tx, r)
        self.pkts.append((self.t + 0.002, packet(PLC, self.src, 502, self.port, self.s, d, vlan=self.vlan, ack=self.c)))
        self.s += len(d)

    def ask(self, pdu, gap=1.0, refuse=False):
        self.t += gap
        self.tx = (self.tx + 1) & 0xFFFF
        self.raw(adu(self.tx, pdu))
        self.answer(pdu, refuse)
        return self
