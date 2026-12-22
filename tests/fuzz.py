#!/usr/bin/env python3
"""Feeds damaged packets to sc-mww. Any crash fails. Usage: fuzz.py SC-MWW SEED PACKETS"""
import os
import random
import struct
import subprocess
import sys

from pcapgen import *

exe, seed, total = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
r = random.Random(seed)
here = os.path.dirname(os.path.abspath(__file__))
pk, n = [], 0
while len(pk) < total:
    n += 1
    c = Conn(r.choice([HMI, ENG, ROGUE]), t=T0 + n, port=1024 + n % 60000, isn=r.getrandbits(32), vlan=r.random() < .2, syn=r.random() < .8)
    for _ in range(r.randint(1, 8)):
        k = r.random()
        if k < .4:
            c.ask(r.choice([reg(4, 3900), coil(1, 1), regs(0, [1, 2, 3]), read(0, 15), mask(4, 1, 2), rw(0, 2, 4, [1, 2])]), gap=.1)
        elif k < .7:
            c.raw(adu(r.getrandbits(16), bytes([r.choice([1, 2, 3, 4, 5, 6, 8, 15, 16, 21, 22, 23, 43, 90, r.getrandbits(8)])]) + r.randbytes(r.randint(0, 40))))
        else:
            c.raw(r.randbytes(r.randint(1, 300)))
    for ts, p in c.pkts:
        b = bytearray(p)
        if r.random() < .3:
            for _ in range(r.randint(1, 4)):
                b[r.randrange(len(b))] = r.getrandbits(8)
        if r.random() < .1:
            b = b[:r.randrange(len(b))]
        if r.random() < .05 and len(b) > 60:
            cut = 8 * r.randint(1, 3)
            for off, end, more in ((0, cut + r.choice([0, 0, 8]), 1), (cut, 999, r.random() < .1)):
                pk.append((ts, bytes(b[:16]) + struct.pack(">HHH", 20 + len(b[34:][off:end]), n & 65535, (0x2000 if more else 0) | off // 8) + bytes(b[22:34]) + bytes(b[34:][off:end])))
            continue
        pk.append((ts, bytes(b)))
    if r.random() < .2:
        tail = pk[-len(c.pkts):]
        r.shuffle(tail)
        pk[-len(c.pkts):] = tail
p = subprocess.run([exe, "-p", os.path.join(here, "test.policy"), "--format", "json", "--stats"], input=pcap(pk), capture_output=True)
print("seed", seed, "exit", p.returncode, p.stderr.decode()[-260:].strip())
sys.exit(p.returncode != 0)
