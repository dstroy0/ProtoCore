"""Tests for gen_x509_fixture.py, which turns the OpenSSL certificates into the C fixture of the X.509 suite.

Usage: python tools/dev_env/gen_x509_fixture_test.py

The test writes stand-in DER files in build/test_gen_x509_fixture/. A stand-in replaces subprocess.run and answers
each openssl call with fixed dates and a fixed subject. Thus no test runs OpenSSL.
"""

import contextlib
import io
import os
import runpy
import subprocess
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
SCRIPT = os.path.join(HERE, "gen_x509_fixture.py")
WORK = os.path.join(ROOT, "build", "test_gen_x509_fixture")
STEMS = ("ca", "ed25519", "p256", "rsa", "ca_ed25519", "ca_p256", "ca_rsa")


def openssl(arguments, **options):
    answers = {
        "-startdate": "notBefore=Jan  1 00:00:00 2026 GMT",
        "-enddate": "notAfter=Jan  1 00:00:10 2026 GMT",
        "-subject": "subject=CN = test",
    }
    return types.SimpleNamespace(stdout=answers[arguments[-1]] + "\n", returncode=0)


def generate():
    """Runs the script over the stand-in files and gives its globals and the text it wrote."""
    os.makedirs(WORK, exist_ok=True)
    for stem in STEMS:
        with open(os.path.join(WORK, stem + ".der"), "wb") as handle:
            handle.write(bytes(range(19)))
    with open(os.path.join(WORK, "ed25519_key.der"), "wb") as handle:
        handle.write(bytes(16) + bytes(range(1, 33)))
    out = os.path.join(WORK, "x509_fixture.h")
    old = (sys.argv, subprocess.run)
    sys.argv = [SCRIPT, WORK, out]
    subprocess.run = openssl
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            loaded = runpy.run_path(SCRIPT, run_name="__main__")
    finally:
        sys.argv, subprocess.run = old
    with open(out, encoding="utf-8") as handle:
        return loaded, handle.read()


class TheFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded, cls.text = generate()

    def test_each_certificate_has_its_bytes_and_dates(self):
        for label in ("CA", "ED25519", "P256", "RSA", "CA_ED25519", "CA_P256", "CA_RSA"):
            self.assertIn("static const embed_u8 X509_%s_DER[] = {" % label, self.text)
            self.assertIn("#define X509_%s_NOT_BEFORE 1767225600ULL" % label, self.text)
            self.assertIn("#define X509_%s_NOT_AFTER 1767225610ULL" % label, self.text)
        self.assertIn("// subject=CN = test", self.text)
        self.assertTrue(self.text.endswith("#endif // PROTOCORE_TEST_X509_FIXTURE_H\n"))

    def test_the_seed_is_the_last_32_bytes_of_the_key(self):
        self.assertIn("X509_ED25519_LEAF_SEED", self.text)
        self.assertIn("0x01, 0x02", self.text)
        self.assertNotIn(
            "0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x01",
            self.text,
        )

    def test_an_array_wraps_at_18_bytes_and_leaves_no_empty_line(self):
        carray = self.loaded["carray"]
        full = carray("A", bytes(18))
        self.assertEqual(full.splitlines()[1:], ["    " + ", ".join(["0x00,"] * 18).replace(",,", ","), "};"])
        longer = carray("B", bytes(19)).splitlines()
        self.assertEqual(len(longer), 4)
        self.assertEqual(longer[2], "    0x00,")


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    sys.exit(0 if result.wasSuccessful() else 1)
