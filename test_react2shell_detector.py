import json
import tempfile
import unittest
from pathlib import Path

import react2shell_detector as d


class Tests(unittest.TestCase):
    def test_versions(self):
        for name, version, vulnerable in [
            ("react-server-dom-webpack", "19.1.1", True), ("react-server-dom-webpack", "19.1.2", False),
            ("next", "15.5.6", True), ("next", "15.5.7", False), ("next", "16.0.6", True), ("next", "14.2.30", False),
            ("next", "14.3.0-canary.77", True), ("next", "14.3.0-canary.76", False), ("react", "19.1.0", False)]:
            self.assertEqual(bool(d.check_package(name, version)), vulnerable, f"{name} {version}")

    def test_project_scan(self):
        with tempfile.TemporaryDirectory() as t:
            lock = {"packages": {"": {"version": "1.0.0"}, "node_modules/next": {"version": "15.4.7"},
                                 "node_modules/react": {"version": "19.1.0"}}}
            Path(t, "package-lock.json").write_text(json.dumps(lock))
            self.assertEqual([h["package"] for h in d.scan_project(t)], ["next"])

    def event(self, **extra):
        return {"method": "POST", "request_headers": {"Next-Action": "x"}, "status": 200, **extra}

    def test_http_levels(self):
        ref = "$1:aaa:bbb"
        self.assertEqual(d.scan_event(self.event(request_body=ref + " __proto__"))["severity"], "high")
        done = self.event(request_body=ref, status=500, response_body='1:E{"digest":"x"}')
        self.assertEqual(d.scan_event(done)["severity"], "critical")
        self.assertEqual(d.scan_event(self.event(request_body="__proto__"))["severity"], "medium")

    def test_normal_traffic(self):
        self.assertIsNone(d.scan_event(self.event(request_body='["hello"]')))
        self.assertIsNone(d.scan_event({"method": "GET", "request_body": "__proto__"}))


if __name__ == "__main__":
    unittest.main()
