#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for gen_crypto_vectors, the generator of the known-answer tables of the C crypto tests.
#
#   Usage:  python tools/crypto/test_gen_crypto_vectors.py
#
# The test runs the generator over the vendored vectors in test/vectors/, and writes each table under build/. Each
# table must equal the table in the tree, byte for byte. The Format Code workflow gates on the same claim.

import contextlib
import io
import os
import subprocess
import sys
import unittest
import zlib
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)

from tools.crypto import gen_crypto_vectors, gen_ssh_inflate_vectors

WORK = os.path.join(ROOT, "build", "test_gen_crypto_vectors")
# A Python that links zlib-ng writes other deflate bytes, and the inflate generator refuses it.
ZLIB_NG = "zlib-ng" in zlib.ZLIB_RUNTIME_VERSION
OUTPUTS = ("OUT", "RSA_OUT", "BN_OUT", "HKDF384_OUT", "KS384_OUT")


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


class EachTableMatchesTheTree(unittest.TestCase):
    def test_each_table(self):
        os.makedirs(WORK, exist_ok=True)
        tracked = {name: getattr(gen_crypto_vectors, name) for name in OUTPUTS}
        try:
            for name in OUTPUTS:
                setattr(gen_crypto_vectors, name, os.path.join(WORK, os.path.basename(tracked[name])))
            with contextlib.redirect_stdout(io.StringIO()) as said:
                gen_crypto_vectors.main()
        finally:
            for name, path in tracked.items():
                setattr(gen_crypto_vectors, name, path)
        self.assertEqual(said.getvalue().count("wrote "), len(OUTPUTS))
        for name, path in tracked.items():
            made = os.path.join(WORK, os.path.basename(path))
            self.assertEqual(read(made), read(path), "%s differs from %s" % (made, path))

    def test_the_script_writes_the_tables_of_the_tree(self):
        # The script writes the tables in the tree. The test keeps the bytes of each table, and puts them back after
        # the run. Thus a run that writes other bytes changes no file of the tree.
        tracked = {getattr(gen_crypto_vectors, name): None for name in OUTPUTS}
        for path in tracked:
            tracked[path] = read(path)
        try:
            run = subprocess.run(
                [sys.executable, "-m", "tools.crypto.gen_crypto_vectors"], cwd=ROOT, capture_output=True, text=True
            )
            self.assertEqual(0, run.returncode, run.stderr)
            for path, before in tracked.items():
                self.assertEqual(before, read(path), "the script changed %s" % path)
        finally:
            for path, before in tracked.items():
                with open(path, "wb") as fh:
                    fh.write(before)

    def test_a_field_takes_its_kind(self):
        vector = {"result": "valid", "count": "7", "msg": "00ff"}
        self.assertEqual("1", gen_crypto_vectors.emit_field(vector, "result", "valid"))
        self.assertEqual("0", gen_crypto_vectors.emit_field({"result": "invalid"}, "result", "valid"))
        self.assertEqual("7", gen_crypto_vectors.emit_field(vector, "count", "int"))
        self.assertEqual("0", gen_crypto_vectors.emit_field({}, "count", "int"))
        self.assertEqual('"00ff"', gen_crypto_vectors.emit_field(vector, "msg", "hex"))
        self.assertEqual('""', gen_crypto_vectors.emit_field({}, "msg", "hex"))


class TheInflateVectors(unittest.TestCase):
    def main_into(self, out, *argv):
        tracked = gen_ssh_inflate_vectors.OUT
        gen_ssh_inflate_vectors.OUT = out
        try:
            with contextlib.redirect_stdout(io.StringIO()) as said, contextlib.redirect_stderr(said):
                status = gen_ssh_inflate_vectors.main(list(argv))
        finally:
            gen_ssh_inflate_vectors.OUT = tracked
        return status, said.getvalue()

    def test_each_packet_decompresses_to_its_plaintext(self):
        stream = zlib.decompressobj(15)
        for plain, packed in zip(
            gen_ssh_inflate_vectors.PACKETS, gen_ssh_inflate_vectors.compress(gen_ssh_inflate_vectors.PACKETS)
        ):
            self.assertEqual(plain, stream.decompress(packed))

    def test_an_empty_array_holds_one_zero(self):
        self.assertEqual("static const uint8_t v[1] = {0x00};\n", gen_ssh_inflate_vectors.c_array("v", b""))
        self.assertEqual(
            "static const uint8_t v[2] = {\n    0x01, 0x02,\n};\n", gen_ssh_inflate_vectors.c_array("v", b"\x01\x02")
        )

    def test_a_python_that_links_zlib_ng_is_refused(self):
        with mock.patch.object(gen_ssh_inflate_vectors.zlib, "ZLIB_RUNTIME_VERSION", "1.3.1.zlib-ng"):
            with self.assertRaisesRegex(SystemExit, "links zlib 1.3.1.zlib-ng"):
                gen_ssh_inflate_vectors.main([])

    def test_the_file_and_its_check(self):
        if ZLIB_NG:
            self.skipTest("this Python links zlib-ng, and the generator refuses it")
        out = os.path.join(WORK, "inflate", "ssh_inflate_vectors.inc")
        if os.path.exists(out):
            os.remove(out)
        status, text = self.main_into(out, "--check")
        self.assertEqual(1, status)
        self.assertIn("STALE: ", text)
        status, text = self.main_into(out)
        self.assertEqual(0, status)
        self.assertIn("(%d packets)" % len(gen_ssh_inflate_vectors.PACKETS), text)
        self.assertEqual(read(out), read(gen_ssh_inflate_vectors.OUT))
        status, text = self.main_into(out, "--check")
        self.assertEqual(0, status)
        self.assertIn(": up to date", text)

    def test_the_script_checks_the_tree(self):
        if ZLIB_NG:
            self.skipTest("this Python links zlib-ng, and the generator refuses it")
        run = subprocess.run(
            [sys.executable, "-m", "tools.crypto.gen_ssh_inflate_vectors", "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
