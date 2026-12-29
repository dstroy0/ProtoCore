#!/usr/bin/env python3
# ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for gen_rsn_vectors and gen_tls_record_kat: the generators of the vectors of the Wi-Fi key exchange, and of the
# TLS record.
#
#   Usage:  python tools/crypto/test_kat_generators.py

import contextlib
import io
import os
import runpy
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)

from tools.crypto import gen_rsn_vectors, gen_tls_record_kat

WORK = os.path.join(ROOT, "build", "test_kat_generators")


@contextlib.contextmanager
def patched(owner, **values):
    """Set each attribute of owner for the block, and put back the old value after it."""
    old = {name: getattr(owner, name) for name in values}
    for name, value in values.items():
        setattr(owner, name, value)
    try:
        yield
    finally:
        for name, value in old.items():
            setattr(owner, name, value)


def said(call, *args):
    """The status of call, and what it writes to stdout and stderr."""
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
        status = call(*args)
    return status, out.getvalue()


def run_as_main(path, *argv):
    """Run path as __main__ with argv, and return its exit status and what it writes."""
    old = sys.argv
    sys.argv = [path] + list(argv)
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
            try:
                runpy.run_path(path, None, "__main__")
            except SystemExit as stop:
                return stop.code, out.getvalue()
    finally:
        sys.argv = old
    return None, out.getvalue()


def the_file_and_its_check(test, module, out):
    """--check fails on a missing file, a run writes it, and --check then passes."""
    if os.path.exists(out):
        os.remove(out)
    with patched(module, OUT=out):
        status, text = said(module.main, ["--check"])
        test.assertEqual(1, status)
        test.assertIn("STALE: ", text)
        status, text = said(module.main, [])
        test.assertEqual(0, status)
        test.assertIn("wrote ", text)
        status, text = said(module.main, ["--check"])
        test.assertEqual(0, status)
        test.assertIn(": up to date", text)


class TheTlsRecordVector(unittest.TestCase):
    def test_hkdf_expand_gives_rfc5869_a1(self):
        prk = bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        okm = gen_tls_record_kat.hkdf_expand(prk, bytes(range(0xF0, 0xFA)), 42)
        self.assertEqual(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", okm.hex()
        )

    def test_expand_label_gives_the_rfc8448_iv(self):
        secret = bytes.fromhex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21")
        self.assertEqual("5bd3c71b836e0b76bb73265f", gen_tls_record_kat.expand_label(secret, b"iv", b"", 12).hex())

    def test_the_record_opens_to_the_plaintext(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        iv, wire = gen_tls_record_kat.record()
        key = gen_tls_record_kat.expand_label(gen_tls_record_kat.SECRET, b"key", b"", 16)
        nonce = iv[:-1] + bytes([iv[-1] ^ gen_tls_record_kat.SEQ])
        inner = AESGCM(key).decrypt(nonce, wire[5:], wire[:5])
        self.assertEqual(gen_tls_record_kat.PLAINTEXT + bytes([gen_tls_record_kat.CONTENT_TYPE]), inner)
        self.assertEqual(bytes([23, 3, 3, 0, len(inner) + 16]), wire[:5])

    def test_an_array_takes_twelve_octets_on_a_line(self):
        text = gen_tls_record_kat.emit_array("v", bytes(13))
        self.assertEqual(4, len(text.splitlines()))
        self.assertTrue(text.startswith("static const embed_u8 v[13] = {"))

    def test_the_file_and_its_check(self):
        the_file_and_its_check(self, gen_tls_record_kat, os.path.join(WORK, "tls_record_kat.inc"))

    def test_the_script_checks_the_tree(self):
        status, text = run_as_main(gen_tls_record_kat.__file__, "--check")
        self.assertEqual(0, status, text)


class TheVectorsOfTheWiFiKeyExchange(unittest.TestCase):
    def test_the_file_of_the_tree_is_the_output(self):
        self.assertEqual(said(gen_rsn_vectors.main, ["--check"]), (0, "gen_rsn_vectors: OK\n"))

    def test_a_file_that_differs_is_an_error(self):
        os.makedirs(WORK, exist_ok=True)
        path = os.path.join(WORK, "rsn_vectors.h")
        with patched(gen_rsn_vectors, OUT=path):
            self.assertEqual(said(gen_rsn_vectors.main, [])[0], 0)
            self.assertEqual(said(gen_rsn_vectors.main, ["--check"])[0], 0)
            with patched(gen_rsn_vectors, version=lambda: "99.0.0"):
                self.assertEqual(said(gen_rsn_vectors.main, ["--check"])[0], 0)
            with open(path, "a", encoding="utf-8") as target:
                target.write("changed")
            self.assertEqual(said(gen_rsn_vectors.main, ["--check"]), (1, "gen_rsn_vectors: the file differs\n"))

    def test_it_runs_as_a_program(self):
        path = os.path.join(ROOT, "tools", "crypto", "gen_rsn_vectors.py")
        self.assertEqual(run_as_main(path, "--check")[0], 0)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    unittest.main(verbosity=2)
