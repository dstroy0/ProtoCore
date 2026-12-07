#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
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

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)

from tools.crypto import gen_crypto_vectors

WORK = os.path.join(ROOT, "build", "test_gen_crypto_vectors")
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
        self.assertEqual(gen_crypto_vectors.emit_field(vector, "result", "valid"), "1")
        self.assertEqual(gen_crypto_vectors.emit_field({"result": "invalid"}, "result", "valid"), "0")
        self.assertEqual(gen_crypto_vectors.emit_field(vector, "count", "int"), "7")
        self.assertEqual(gen_crypto_vectors.emit_field({}, "count", "int"), "0")
        self.assertEqual(gen_crypto_vectors.emit_field(vector, "msg", "hex"), '"00ff"')
        self.assertEqual(gen_crypto_vectors.emit_field({}, "msg", "hex"), '""')


if __name__ == "__main__":
    unittest.main(verbosity=2)
