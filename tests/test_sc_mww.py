"""Tests for sc-mww. Run: python -m unittest discover -s tests"""
import io
import json
import os
import unittest
from contextlib import redirect_stdout
from importlib.machinery import SourceFileLoader

HERE = os.path.dirname(os.path.abspath(__file__))
mww = SourceFileLoader("sc_mww", os.path.join(HERE, "..", "sc-mww")).load_module()
CONF = os.path.join(HERE, "test.conf")
LOG = os.path.join(HERE, "sample-modbus.log")


def run(*args):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = mww.main(list(args))
    return rc, buf.getvalue().splitlines()


class SampleLog(unittest.TestCase):
    def setUp(self):
        rc, lines = run("-c", CONF, "--format", "json", LOG)
        self.assertEqual(rc, 0)
        self.alerts = [json.loads(l) for l in lines]

    def test_exactly_two_alerts(self):
        self.assertEqual([a["rule"] for a in self.alerts],
                         ["MODBUS-UNEXPECTED-WRITER", "MODBUS-WRITE-BURST"])

    def test_unexpected_writer(self):
        a = self.alerts[0]
        self.assertEqual((a["src"], a["func"]), ("198.51.100.7", "WRITE_SINGLE_COIL"))
        for k in ("what", "why", "first_check"):
            self.assertTrue(a[k])

    def test_burst_from_allowed_writer(self):
        self.assertEqual(self.alerts[1]["src"], "192.0.2.11")

    def test_text_output(self):
        _, lines = run("-c", CONF, "--format", "text", LOG)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("ALERT MODBUS-UNEXPECTED-WRITER [high]"))


class Rules(unittest.TestCase):
    def watcher(self, **kw):
        cfg = {"allowed_writers": {"192.0.2.10"}, "burst_count": 5, "burst_window": 10.0}
        cfg.update(kw)
        return mww.Watcher(cfg)

    def rec(self, ts, src, func):
        return {"ts": ts, "id.orig_h": src, "id.resp_h": "192.0.2.50", "func": func}

    def test_reads_never_alert(self):
        w = self.watcher()
        for i in range(20):
            self.assertEqual(w.event(self.rec(i, "198.51.100.7", "READ_COILS")), [])

    def test_four_writes_quiet_fifth_alerts(self):
        w = self.watcher()
        for i in range(4):
            self.assertEqual(w.event(self.rec(i, "192.0.2.10", "WRITE_SINGLE_REGISTER")), [])
        out = w.event(self.rec(4, "192.0.2.10", "WRITE_SINGLE_REGISTER"))
        self.assertEqual([a["rule"] for a in out], ["MODBUS-WRITE-BURST"])

    def test_burst_resets_after_alert(self):
        w = self.watcher()
        for i in range(5):
            w.event(self.rec(i, "192.0.2.10", "WRITE_SINGLE_REGISTER"))
        self.assertEqual(w.event(self.rec(5, "192.0.2.10", "WRITE_SINGLE_REGISTER")), [])

    def test_unknown_writer_and_burst_together(self):
        w = self.watcher()
        rules = []
        for i in range(5):
            rules += [a["rule"] for a in w.event(self.rec(i, "198.51.100.7", "WRITE_SINGLE_COIL"))]
        self.assertEqual(rules.count("MODBUS-UNEXPECTED-WRITER"), 5)
        self.assertEqual(rules.count("MODBUS-WRITE-BURST"), 1)

    def test_bad_config(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False) as f:
            f.write("nonsense = 1\n")
        try:
            rc, _ = run("-c", f.name, LOG)
            self.assertEqual(rc, 2)
        finally:
            os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
