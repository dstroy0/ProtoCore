#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for the generators that run openssl and ssh-keygen: gen_ssh_host_key, gen_ssh_test_keys, gen_ssh_rsa_vectors,
# gen_rsa_pss_vectors and gen_hkdf_sha384_vectors.
#
#   Usage:  python tools/crypto/test_openssl_generators.py
#
# The tests run the real tools, and write each file under build/test_openssl_generators. A stand-in replaces a tool
# only where a test needs an answer that the real tool does not give.

import contextlib
import io
import json
import os
import runpy
import shutil
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_der_private_key

from tools.crypto import (
    gen_hkdf_sha384_vectors,
    gen_rsa_pss_vectors,
    gen_ssh_host_key,
    gen_ssh_rsa_vectors,
    gen_ssh_test_keys,
)

WORK = os.path.join(ROOT, "build", "test_openssl_generators")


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


@contextlib.contextmanager
def argv(*values):
    """sys.argv for the block."""
    old = sys.argv
    sys.argv = list(values)
    try:
        yield
    finally:
        sys.argv = old


def quiet(call, *args):
    """The result of call, and what it writes to stdout and stderr."""
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
        result = call(*args)
    return result, out.getvalue()


def run_as_main(path, *args):
    """Run path as __main__ with args, and return its exit status and what it writes."""
    with argv(path, *args), contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
        try:
            runpy.run_path(path, None, "__main__")
        except SystemExit as stop:
            return stop.code, out.getvalue()
    return None, out.getvalue()


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


def fresh(name):
    """An empty directory under WORK."""
    path = os.path.join(WORK, name)
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def pkcs8(n_octets):
    """A PKCS#8 shape around an RSA key whose modulus has n_octets octets. Only the shape is real."""
    der_len, der_int = gen_rsa_pss_vectors._der_len, gen_rsa_pss_vectors._der_int
    body = b"".join(der_int(v) for v in (0, (1 << (8 * n_octets - 1)) | 1, 65537, 3))
    key = b"\x30" + der_len(len(body)) + body
    inner = der_int(0) + b"\x30\x00" + b"\x04" + der_len(len(key)) + key
    return b"\x30" + der_len(len(inner)) + inner


class TheHostKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = fresh("host_key")
        cls.der = gen_ssh_host_key.gen_rsa(os.path.join(cls.dir, "rsa.pem"))

    def test_a_tlv_reads_the_short_and_the_long_form(self):
        self.assertEqual((0x04, b"ab", 4), gen_ssh_host_key._tlv(b"\x04\x02ab", 0))
        long_form = b"\x04\x81\x80" + bytes(128)
        self.assertEqual((0x04, bytes(128), 131), gen_ssh_host_key._tlv(long_form, 0))

    def test_the_parts_match_the_key_of_openssl(self):
        n, e, d = gen_ssh_host_key.rsa_parts(self.der)
        numbers = load_der_private_key(self.der, None).private_numbers()
        self.assertEqual(numbers.public_numbers.n.to_bytes(256, "big"), n)
        self.assertEqual(numbers.public_numbers.e.to_bytes(4, "big"), e)
        self.assertEqual(numbers.d.to_bytes(256, "big"), d)

    def test_the_pkcs1_key_is_the_one_inside(self):
        from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

        key = load_der_private_key(self.der, None)
        want = key.private_bytes(Encoding.DER, PrivateFormat.TraditionalOpenSSL, NoEncryption())
        self.assertEqual(want, gen_ssh_host_key.rsa_pkcs1(self.der))

    def test_a_key_that_is_not_rsa_2048_stops(self):
        key = pkcs8(384)
        with self.assertRaisesRegex(SystemExit, "not an RSA-2048 key"):
            gen_ssh_host_key.rsa_parts(key)

    def test_a_missing_tool_stops(self):
        self.assertIsNone(gen_ssh_host_key._need("openssl"))
        with self.assertRaisesRegex(SystemExit, "no-such-tool-here not found on PATH"):
            gen_ssh_host_key._need("no-such-tool-here")

    def test_a_short_ed25519_answer_stops(self):
        with patched(gen_ssh_host_key, _run=lambda cmd, **kw: type("Done", (), {"stdout": b"short"})()):
            with patched(gen_ssh_host_key, _write_key=lambda pem, cmd: None):
                with self.assertRaisesRegex(SystemExit, "could not extract the 32-byte Ed25519 seed"):
                    gen_ssh_host_key.gen_ed25519(os.path.join(self.dir, "none.pem"))

    def test_the_rsa_key_with_a_header(self):
        out = fresh("host_key_rsa")
        header = os.path.join(out, "key.h")
        with argv("gen", "--out-dir", out, "--header", header, "--symbol", "KEY"):
            _, text = quiet(gen_ssh_host_key.main)
        self.assertIn("generated rsa host key", text)
        self.assertIn("header  : ", text)
        der = read(os.path.join(out, "ssh_host_key.der"))
        self.assertEqual(2048, load_der_private_key(der, None).key_size)
        self.assertTrue(read(os.path.join(out, "ssh_host_key.pub")).startswith(b"ssh-rsa "))
        header_text = read(header).decode()
        self.assertIn("static const uint8_t KEY[] = {", header_text)
        self.assertIn("static const unsigned int KEY_LEN = %d;" % len(der), header_text)

    def test_the_ed25519_key_without_a_header(self):
        out = fresh("host_key_ed25519")
        status, text = run_as_main(gen_ssh_host_key.__file__, "--type", "ed25519", "--out-dir", out, "--name", "k")
        self.assertIsNone(status, text)
        self.assertIn("generated ed25519 host key (32-byte seed)", text)
        self.assertNotIn("header  : ", text)
        self.assertEqual(32, len(read(os.path.join(out, "k.der"))))
        self.assertTrue(read(os.path.join(out, "k.pub")).startswith(b"ssh-ed25519 "))


class TheTestKeys(unittest.TestCase):
    def test_the_baseline_key_is_the_fixture(self):
        der = gen_ssh_test_keys.baseline_der()
        self.assertEqual(2048, load_der_private_key(der, None).key_size)

    def test_a_fresh_key_leaves_no_pem(self):
        key_dir = fresh("test_keys_scratch")
        with patched(gen_ssh_test_keys, KEY_DIR=key_dir):
            der = gen_ssh_test_keys.fresh_der()
        self.assertEqual(2048, load_der_private_key(der, None).key_size)
        self.assertEqual([], os.listdir(key_dir))

    def test_a_failed_key_leaves_no_pem(self):
        key_dir = fresh("test_keys_failed")

        def fail(pem):
            raise RuntimeError("openssl failed")

        with patched(gen_ssh_test_keys, KEY_DIR=key_dir), patched(gen_ssh_test_keys.ghk, gen_rsa=fail):
            with self.assertRaisesRegex(RuntimeError, "openssl failed"):
                gen_ssh_test_keys.fresh_der()
        self.assertEqual([], os.listdir(key_dir))

    def test_an_array_takes_sixteen_octets_on_a_line(self):
        self.assertEqual(
            "static const uint8_t v[17] = {\n    %s,\n    0x00};\n" % ", ".join(["0x00"] * 16),
            gen_ssh_test_keys.emit("v", bytes(17)),
        )

    def test_the_header_and_if_absent(self):
        out_dir = fresh("test_keys")
        out = os.path.join(out_dir, "ssh_test_keys.h")
        baseline = gen_ssh_test_keys.baseline_der()
        with patched(gen_ssh_test_keys, OUT=out, FIXTURE_DIR=out_dir, fresh_der=lambda: baseline):
            _, text = quiet(gen_ssh_test_keys.main, [])
            self.assertIn("wrote ", text)
            written = read(out).decode()
            for prefix in ("PROTOCORE_SSH_BASELINE_KEY", "PROTOCORE_SSH_THROWAWAY_KEY"):
                for part in ("_DER[", "_PKCS1_DER[", "_N[256]", "_E[4]", "_D[256]"):
                    self.assertIn(prefix + part, written)
            with open(out, "w", encoding="utf-8") as fh:
                fh.write("kept")
            self.assertEqual((None, ""), quiet(gen_ssh_test_keys.main, ["--if-absent"]))
            self.assertEqual(b"kept", read(out))
        self.assertEqual(["ssh_test_keys.h"], os.listdir(out_dir))

    def test_the_script_writes_the_fixture_if_absent(self):
        present = os.path.exists(gen_ssh_test_keys.OUT)
        try:
            status, text = run_as_main(gen_ssh_test_keys.__file__, "--if-absent")
            self.assertIsNone(status, text)
            self.assertTrue(os.path.exists(gen_ssh_test_keys.OUT))
        finally:
            if not present:
                os.remove(gen_ssh_test_keys.OUT)


class TheSshRsaVectors(unittest.TestCase):
    def test_the_vectors_match_the_tree(self):
        out = os.path.join(fresh("ssh_rsa"), "ssh_rsa_data.inc")
        with patched(gen_ssh_rsa_vectors, OUT=out, WORK=os.path.join(WORK, "ssh_rsa_work")):
            _, text = quiet(gen_ssh_rsa_vectors.main)
        self.assertIn("wrote ", text)
        self.assertEqual(read(gen_ssh_rsa_vectors.OUT), read(out))

    def answers(self, **swaps):
        """A run that gives each swapped answer for the command whose words hold its key."""
        real = gen_ssh_rsa_vectors.run

        def run(*args, data=None):
            for key, answer in swaps.items():
                if key in args:
                    return answer
            return real(*args, data=data)

        return patched(gen_ssh_rsa_vectors, run=run, WORK=os.path.join(WORK, "ssh_rsa_refused"))

    def test_a_key_that_openssl_refuses_stops(self):
        with self.answers(**{"-check": b"bad"}):
            with self.assertRaisesRegex(SystemExit, "OpenSSL does not accept the key"):
                gen_ssh_rsa_vectors.main()

    def test_a_blob_that_is_not_ssh_rsa_stops(self):
        with self.answers(**{"ssh-keygen": b"ssh-dss AAAA\n"}):
            with self.assertRaisesRegex(SystemExit, "ssh-keygen gave ssh-dss and not ssh-rsa"):
                gen_ssh_rsa_vectors.main()

    def test_the_script_writes_the_tree(self):
        before = read(gen_ssh_rsa_vectors.OUT)
        try:
            status, text = run_as_main(gen_ssh_rsa_vectors.__file__)
            self.assertIsNone(status, text)
            self.assertEqual(before, read(gen_ssh_rsa_vectors.OUT))
        finally:
            with open(gen_ssh_rsa_vectors.OUT, "wb") as fh:
                fh.write(before)


class ThePssVectors(unittest.TestCase):
    def verify(self, doc):
        """The result of each vector, as a public key built from its n and e reads it."""
        results = []
        for vector in doc["vectors"]:
            key = rsa.RSAPublicNumbers(int(vector["e"], 16), int(vector["n"], 16)).public_key()
            pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
            try:
                key.verify(bytes.fromhex(vector["sig"]), bytes.fromhex(vector["msg"]), pss, hashes.SHA256())
                results.append("valid")
            except InvalidSignature:
                results.append("invalid")
        return results

    def test_each_signature_verifies_as_its_result_says(self):
        out = os.path.join(fresh("pss"), "pss.json")
        with patched(gen_rsa_pss_vectors, OUT=out, WORK=os.path.join(WORK, "pss_work")):
            _, text = quiet(gen_rsa_pss_vectors.main)
        self.assertIn("wrote ", text)
        doc = json.loads(read(out))
        self.assertEqual([vector["result"] for vector in doc["vectors"]], self.verify(doc))
        self.assertEqual("invalid", doc["vectors"][-1]["result"])
        self.assertTrue(doc["source"].startswith("openssl dgst -sigopt rsa_padding_mode:pss (OpenSSL "))

    def test_a_source_with_no_sha256_rows_stops(self):
        src = os.path.join(fresh("pss_empty"), "sign.json")
        with open(src, "w", encoding="utf-8") as fh:
            json.dump({"vectors": [{"hash": "SHA-512"}]}, fh)
        with patched(gen_rsa_pss_vectors, SRC=src):
            with self.assertRaisesRegex(SystemExit, "no SHA-256 rows"):
                gen_rsa_pss_vectors.main()

    def test_a_length_takes_its_der_form(self):
        self.assertEqual(b"\x7f", gen_rsa_pss_vectors._der_len(0x7F))
        self.assertEqual(b"\x82\x01\x00", gen_rsa_pss_vectors._der_len(256))
        self.assertEqual(b"\x02\x02\x00\x80", gen_rsa_pss_vectors._der_int(128))

    def test_the_script_writes_the_tree(self):
        before = read(gen_rsa_pss_vectors.OUT)
        try:
            status, text = run_as_main(gen_rsa_pss_vectors.__file__)
            self.assertIsNone(status, text)
            doc = json.loads(read(gen_rsa_pss_vectors.OUT))
            self.assertEqual([vector["result"] for vector in doc["vectors"]], self.verify(doc))
        finally:
            with open(gen_rsa_pss_vectors.OUT, "wb") as fh:
                fh.write(before)


class TheHkdfSha384Vectors(unittest.TestCase):
    NAMES = (
        "openssl_hkdf_sha384_extract.json",
        "openssl_hkdf_sha384_expand.json",
        "openssl_hkdf_sha384_label.json",
        "openssl_tls13_sha384_schedule.json",
    )

    def test_the_vectors_match_the_tree(self):
        out_dir = fresh("hkdf384")
        with patched(gen_hkdf_sha384_vectors, OUT_DIR=out_dir), argv("gen"):
            _, text = quiet(gen_hkdf_sha384_vectors.main)
        self.assertIn("calibrated: ", text)
        self.assertEqual(4, text.count("wrote "))
        for name in self.NAMES:
            made = json.loads(read(os.path.join(out_dir, name)))
            tracked = json.loads(read(os.path.join(gen_hkdf_sha384_vectors.OUT_DIR, name)))
            self.assertEqual(tracked["vectors"], made["vectors"], name)
            self.assertTrue(made["source"].startswith("openssl kdf (OpenSSL "), made["source"])

    def test_each_wrong_calibration_stops(self):
        right = {name: getattr(gen_hkdf_sha384_vectors, name) for name in ("hkdf", "expand_label", "digest", "hmac")}
        for name, published in (
            ("hkdf", "RFC 5869 A.1"),
            ("expand_label", "RFC 8448 sec 3"),
            ("digest", "RFC 6234 sec 8.5"),
            ("hmac", "RFC 4231 sec 4.2"),
        ):
            with patched(gen_hkdf_sha384_vectors, **{name: lambda *args, **kw: "00"}):
                with self.assertRaisesRegex(SystemExit, "disagrees with " + published):
                    quiet(gen_hkdf_sha384_vectors.calibrate)
        for name, call in right.items():
            self.assertIs(call, getattr(gen_hkdf_sha384_vectors, name))

    def test_the_script_checks_only(self):
        out_dir = fresh("hkdf384_check")
        with patched(gen_hkdf_sha384_vectors, OUT_DIR=out_dir), argv("gen", "--check"):
            _, text = quiet(gen_hkdf_sha384_vectors.main)
        self.assertIn("calibrated: ", text)
        self.assertEqual([], os.listdir(out_dir))
        status, text = run_as_main(gen_hkdf_sha384_vectors.__file__, "--check")
        self.assertIsNone(status, text)
        self.assertIn("calibrated: ", text)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    unittest.main(verbosity=2)
