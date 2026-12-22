#!/usr/bin/env python3
"""End-to-end tests for sc-mww 0.2: real packets in, alerts out. Usage: test_sc_mww.py PATH_TO_SC-MWW"""
import collections
import json
import os
import subprocess
import sys
import tempfile
import unittest

import struct

from pcapgen import *

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = os.path.abspath(sys.argv.pop(1)) if len(sys.argv) > 1 else "sc-mww"


def run(pkts, raw=None, policy="test.policy", extra=()):
    p = subprocess.run([EXE, "-p", os.path.join(HERE, policy), "--format", "json", *extra],
                       input=raw if raw is not None else pcap(sorted(pkts, key=lambda x: x[0])), capture_output=True, timeout=60)
    return [json.loads(x) for x in p.stdout.splitlines()], p


def ids(pkts): return collections.Counter(a["rule"][4:] for a in run(pkts)[0])


def eng(*pdus, **k):
    c = Conn(ENG, **k)
    c.ask(read(0, 15))
    for p in pdus:
        c.ask(p)
    return c.pkts


A1 = [reg(0, 0), coil(2, 1), coil(3, 1), coil(0, 1), coil(1, 1)]


class Attacks(unittest.TestCase):
    """Harmful write sequences, all sent from the APPROVED engineering workstation."""
    def test_every_attack_that_writes(self):
        cases = {"a1": A1, "a2": [coil(14, 0)] + A1, "a4": [reg(1, 1)], "a5": [reg(4, 3900)], "a9": [reg(6, 250)],
                 "a10": [coil(14, 0), reg(6, 25), coil(12, 0)], "a11": [reg(0, 0), coil(2, 1), coil(0, 1), coil(0, 0)],
                 "a8": [reg(24, 1)] + A1, "a13": [reg(23, 1)] + A1, "a14": [reg(1, 1), reg(20, 1), reg(1, 0)],
                 "a15": [reg(25, 300)], "write-multi": [regs(4, [3600, 2200])],
                 "incident": [reg(4, 3900), reg(6, 30), reg(7, 2), coil(14, 0)]}
        for name, w in cases.items():
            with self.subTest(name):
                self.assertGreater(sum(ids(eng(*w)).values()), 0)

    def test_a5_says_what_changed(self):
        a = run(eng(reg(4, 3900)))[0]
        self.assertEqual([x["rule"] for x in a], ["MWW-RANGE"])
        self.assertEqual(a[0]["changes"], [{"table": "hr", "addr": 4, "name": "tank high setpoint", "old": 3200, "new": 3900}])

    def test_same_value_is_not_called_a_change(self):
        self.assertIn("wrote to hr 11, which was already 1,", run(eng(reg(11, 1)))[0][0]["what"])

    def test_a6_flood_is_one_burst_not_hundreds(self):
        c = Conn(ENG)
        for _ in range(600):
            c.ask(reg(11, 1), gap=0.1)
        n = ids(c.pkts)
        self.assertEqual((n["BURST"], n["BURST-END"]), (1, 1))
        self.assertLessEqual(sum(n.values()), 4)
        end = [a for a in run(c.pkts)[0] if a["rule"] == "MWW-BURST-END"][0]
        self.assertIn("600 writes", end["what"])


    def test_same_attack_twice_within_a_minute_is_not_hidden(self):
        a = run(eng(coil(0, 1), coil(0, 0), coil(0, 1)))[0]
        on = [x for x in a if x["changes"][0]["new"] == 1]
        self.assertEqual([x.get("repeats", 0) for x in on], [0, 1])

    def test_second_flood_is_reported_even_if_slow_writes_join_them(self):
        c = Conn(ENG)
        for _ in range(2):
            for _ in range(100):
                c.ask(reg(11, 1), gap=0.1)
            for _ in range(8):
                c.ask(reg(11, 1), gap=8)
        n = ids(c.pkts)
        self.assertEqual((n["BURST"], n["BURST-END"]), (2, 2))


class Normal(unittest.TestCase):
    def quiet(self, pkts): self.assertEqual(run(pkts)[0], [])
    def test_approved_change_and_back(self): self.quiet(eng(reg(4, 3250), reg(4, 3200)))
    def test_maintenance_example(self): self.quiet(eng(reg(13, 1), reg(8, 170), reg(13, 0)))
    def test_hmi_acknowledge(self): self.quiet(Conn(HMI).ask(coil(13, 1)).pkts)
    def test_day_of_polling(self):
        c = Conn(HMI)
        for _ in range(8640):
            c.ask(read(0, 15), gap=2)
        self.quiet(c.pkts)


class Policy(unittest.TestCase):
    def test_unknown_writer(self): self.assertEqual(ids(Conn(ROGUE).ask(reg(4, 3200)).pkts), {"UNKNOWN-WRITER": 1})
    def test_step(self): self.assertEqual(ids(eng(reg(4, 3350))), {"STEP": 1})
    def test_step_follows_accepted_writes(self): self.assertEqual(ids(eng(reg(4, 3300), reg(4, 3400))), {})
    def test_step_ignores_refused_writes(self):
        c = Conn(ENG).ask(read(0, 15)).ask(reg(4, 3300), refuse=True).ask(reg(4, 3400))
        self.assertEqual(ids(c.pkts), {"STEP": 1})
    def test_outside_hours(self): self.assertEqual(ids(eng(reg(4, 3250), t=T0 + 12 * 3600)), {"WINDOW": 1})
    def test_weekend(self): self.assertEqual(ids(eng(reg(4, 3250), t=T0 + 4 * 86400)), {"WINDOW": 1})
    def test_refused_write_is_reported(self):
        self.assertEqual(ids(Conn(ROGUE).ask(reg(4, 1), refuse=True).pkts), {"UNKNOWN-WRITER": 1, "REJECTED": 1})
    def test_bad_policies(self):
        for body in ("", "plc a 192.0.2.1\nallow x a hr 1\n", "plc a 192.0.2.999\n", "plc a 192.0.2.1\nwriter w 192.0.2.2\nallow w a hr 9-3\n",
                     "plc a 192.0.2.1 port 0\n", "plc a 192.0.2.1\nwriter w 192.0.2.2\nallow w a hr 1 window mon 18:00-08:00\n", "nonsense\n"):
            with tempfile.TemporaryDirectory() as d:
                f = os.path.join(d, "p")
                with open(f, "w") as o:
                    o.write(body)
                self.assertEqual(subprocess.run([EXE, "-p", f, "--check"], capture_output=True).returncode, 2, body)


class Evasion(unittest.TestCase):
    W = {"UNKNOWN-WRITER": 1}
    def test_function_22(self): self.assertEqual(ids(eng(mask(4, 0, 3900))), {"RANGE": 1})
    def test_function_23(self): self.assertEqual(ids(eng(rw(0, 1, 4, [3900]))), {"RANGE": 1})
    def test_one_byte_packets(self):
        c = Conn(ROGUE)
        for b in adu(1, reg(4, 1)):
            c.raw(bytes([b]))
        self.assertEqual(ids(c.pkts), self.W)
    def test_out_of_order_and_repeated(self):
        c = Conn(ROGUE)
        m = adu(1, reg(4, 1))
        c.raw(m[:5]); c.raw(m[5:9]); c.raw(m[9:])
        h, d = c.pkts[:3], c.pkts[3:]
        self.assertEqual(ids(h + [d[2], d[1], d[1], d[0], d[2]]), self.W)
    def test_write_hidden_behind_read(self):
        c = Conn(ROGUE)
        c.raw(adu(1, read(0, 1)) + adu(2, reg(4, 1)))
        self.assertEqual(ids(c.pkts), self.W)
    def test_joined_late(self): self.assertEqual(ids(Conn(ROGUE, syn=False).ask(reg(4, 1)).pkts), self.W)
    def test_vlan(self): self.assertEqual(ids(Conn(ROGUE, vlan=True).ask(reg(4, 1)).pkts), self.W)
    def test_garbage_first(self):
        c = Conn(ROGUE)
        c.raw(b"\xff" * 9 + adu(1, reg(4, 1)))
        n = ids(c.pkts)
        self.assertEqual((n["UNKNOWN-WRITER"], n["MALFORMED"]), (1, 1))
    def test_lost_packet_is_reported_and_watching_goes_on(self):
        c = Conn(ROGUE).ask(read(0, 5))
        c.raw(adu(9, reg(4, 1)))
        c.pkts.pop()
        c.ask(reg(5, 2), gap=1).ask(read(0, 5), gap=3)
        n = ids(c.pkts)
        self.assertEqual((n["GAP"], n["UNKNOWN-WRITER"]), (1, 1))
    def fragments(self, pieces):
        """The write as IP fragments. pieces: (first byte, last byte, more to come)"""
        c = Conn(ROGUE).ask(read(0, 1))
        c.raw(adu(9, reg(4, 1)))
        ts, p = c.pkts.pop()
        for k, (a, b, more) in enumerate(pieces):
            data = p[34:][a:b]
            h = p[14:16] + struct.pack(">HHH", 20 + len(data), 7, (0x2000 if more else 0) | a // 8) + p[22:34]
            c.pkts.append((ts + k / 1000, p[:14] + h + data))
        return ids(c.pkts)
    def test_ip_fragments_are_put_back_together(self):
        for pieces in ([(0, 24, 1), (24, 99, 0)], [(24, 99, 0), (0, 24, 1)], [(0, 8, 1), (16, 99, 0), (8, 16, 1)],
                       [(0, 24, 1), (0, 24, 1), (24, 99, 0)]):
            self.assertEqual(self.fragments(pieces), {"UNKNOWN-WRITER": 1}, pieces)
    def test_bad_fragments_are_reported(self):
        for pieces in ([(0, 24, 1)], [(24, 99, 0)], [(0, 24, 1), (16, 99, 0)]):
            self.assertEqual(self.fragments(pieces)["GAP"], 1, pieces)
    def reply_only(self, pdu, src=ROGUE):
        c = Conn(src).ask(read(0, 15))
        c.t += 1
        c.tx = 9
        c.c += 7 + len(pdu)
        c.answer(pdu)
        return run(c.pkts)[0]
    def test_write_seen_only_in_the_reply(self):
        for pdu in (reg(4, 3900), coil(1, 1), regs(4, [1, 2]), mask(4, 0, 5)):
            a = self.reply_only(pdu)
            self.assertEqual([x["rule"] for x in a], ["MWW-UNKNOWN-WRITER"])
            self.assertIn("PLC's reply", a[0]["why"])
        self.assertIsNone(self.reply_only(regs(4, [1, 2]))[0]["changes"][0]["new"])
        self.assertEqual(self.reply_only(reg(4, 3250), ENG), [])
    def test_other_unit_number_does_not_skip_the_step_check(self):
        c = Conn(ENG).ask(read(0, 15))
        c.raw(adu(7, reg(4, 3399), unit=2))
        self.assertEqual(ids(c.pkts), {"UNCHECKED": 1})
    def test_ipv6_with_extra_headers(self):
        tcp = struct.pack(">HHIIBBHHH", 40000, 502, 1, 0, 0x50, 0x18, 8192, 0, 0) + adu(1, reg(4, 1))
        for ext, first in ((b"", 6), (bytes([6, 0]) + b"\0" * 6, 0), (bytes([60, 0]) + b"\0" * 6 + bytes([6, 0]) + b"\0" * 6, 0)):
            ip = struct.pack(">IHBB", 6 << 28, len(ext + tcp), first, 64) + b"\x20" * 32
            self.assertEqual(ids([(T0, b"\x02" * 12 + b"\x86\xdd" + ip + ext + tcp)]), {"UNKNOWN-PLC": 1})
    def test_plc_control(self):
        for p in (bytes([8, 0, 4, 0, 0]), bytes([90, 0]), bytes([21, 7]) + b"\0" * 7):
            self.assertEqual(ids(eng(p))["CONTROL"], 1)


class Input(unittest.TestCase):
    def test_bad_files(self):
        good = pcap(Conn(ROGUE).ask(reg(4, 1)).pkts)
        for raw in (b"", b"abc", b"\x0a\x0d\x0d\x0a" + b"\0" * 40, b"x" * 100):
            self.assertEqual(run(None, raw)[1].returncode, 2)
        out, p = run(None, good[:-3])
        self.assertEqual((p.returncode, len(out)), (2, 1))        # damaged at the end: still reports what it saw


class KnownLimits(unittest.TestCase):
    """These are misses. They are tests so that the documentation stays honest."""
    def test_reading_everything_is_not_reported(self): self.assertEqual(ids(eng(read(0, 32), read(0, 110, 4))), {})
    def test_approved_change_from_hijacked_machine(self): self.assertEqual(ids(eng(reg(4, 3300))), {})


if __name__ == "__main__":
    unittest.main()
