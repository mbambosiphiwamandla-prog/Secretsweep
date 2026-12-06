import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from secretsweep.entropy import shannon
from secretsweep.report import to_json, to_sarif
from secretsweep.scanner import mask, scan_path, scan_text

AWS = "AKIA" + "IOSFODNN7EXAMPLE"
GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"[:36]
PEM = "-----BEGIN " + "RSA PRIVATE KEY-----"


class Tests(unittest.TestCase):
    def ids(self, text):
        return {f.rule_id for f in scan_text(text).findings}

    def test_aws(self):
        self.assertIn("SS001", self.ids(f"key = {AWS}"))

    def test_github(self):
        self.assertIn("SS002", self.ids(f"t={GH}"))

    def test_private_key(self):
        self.assertIn("SS003", self.ids(PEM))

    def test_url_credentials(self):
        self.assertIn("SS006", self.ids("u = postgres://bob:hunter22@db.local/x"))

    def test_hardcoded_password(self):
        self.assertIn("SS007", self.ids('password = "correcthorse"'))

    def test_placeholder_ignored(self):
        self.assertNotIn("SS007", self.ids('password = "changeme"'))

    def test_entropy(self):
        self.assertIn("SS008", self.ids("SERVICE_SECRET=x9Fq2LmZ8vTq4NwK7pRb3YcH"))

    def test_low_entropy_not_flagged(self):
        self.assertNotIn("SS008", self.ids("SERVICE_SECRET = 'aaaaaaaaaaaaaaaaaaaaaaaa'"))

    def test_ignore_marker(self):
        self.assertEqual(self.ids(f"k={AWS} # secretsweep:ignore"), set())

    def test_masking(self):
        self.assertNotIn(AWS, mask(AWS))
        r = scan_text(f"k={AWS}")
        self.assertNotIn(AWS, to_json([r]))

    def test_score_capped(self):
        r = scan_text("\n".join([PEM, f"k={AWS}", f"t={GH}"]))
        self.assertEqual(r.score, 100)

    def test_entropy_fn(self):
        self.assertEqual(shannon("aaaa"), 0)
        self.assertGreater(shannon("abcdefgh"), 2.9)

    def test_scan_dir_skips_binary_and_git(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "a.txt"), "w").write(f"k={AWS}")
            open(os.path.join(d, "b.bin"), "wb").write(b"\x00" + AWS.encode())
            os.makedirs(os.path.join(d, ".git"))
            open(os.path.join(d, ".git", "c"), "w").write(f"k={AWS}")
            res = scan_path(d)
            self.assertEqual(len(res), 1)

    def test_sarif_valid(self):
        s = json.loads(to_sarif([scan_text(f"k={AWS}", "f.py")]))
        self.assertEqual(s["version"], "2.1.0")
        self.assertEqual(s["runs"][0]["results"][0]["ruleId"], "SS001")


if __name__ == "__main__":
    unittest.main()
