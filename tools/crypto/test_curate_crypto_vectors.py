#!/usr/bin/env python3
# ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for curate_crypto_vectors, the tool that takes the Wycheproof, openssl and RFC vectors into test/vectors/.
#
#   Usage:  python tools/crypto/test_curate_crypto_vectors.py
#
# A small git repository under build/ stands for Wycheproof. Thus the tests need no network. The vectors that the
# tool computes itself must equal the committed files.

import contextlib
import io
import json
import os
import runpy
import shutil
import stat
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)

from tools.crypto import curate_crypto_vectors as ccv

WORK = os.path.join(ROOT, "build", "test_curate_crypto_vectors")
VECTORS = os.path.join(ROOT, "test", "vectors")


@contextlib.contextmanager
def patched(owner, **values):
    old = {name: getattr(owner, name) for name in values}
    for name, value in values.items():
        setattr(owner, name, value)
    try:
        yield
    finally:
        for name, value in old.items():
            setattr(owner, name, value)


def quiet(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
        result = call(*args)
    return result, out.getvalue()


def writable_again(call, path, error):
    """Clear the read-only bit that git sets on its objects, and remove the file again."""
    os.chmod(path, stat.S_IWRITE)
    call(path)


def fresh(name):
    """An empty directory under WORK. A git repository there from a run before goes too."""
    path = os.path.join(WORK, name)
    if os.path.isdir(path):
        shutil.rmtree(path, onexc=writable_again)
    os.makedirs(path)
    return path


def tracked(name):
    with open(os.path.join(VECTORS, name), encoding="utf-8") as fh:
        return json.load(fh)


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()


def case(tc_id, result, flags=(), **fields):
    return dict({"tcId": tc_id, "comment": "c%d" % tc_id, "result": result, "flags": list(flags)}, **fields)


def wycheproof(path, ed_name="ed25519_test.json"):
    """A git repository with each file that main reads, in the testvectors_v1 layout. Returns its commit."""
    files = {
        "aes_gcm_test.json": [
            {"keySize": 128, "ivSize": 96, "tagSize": 128, "tests": [case(1, "valid", key="00", iv="01")]},
            {"keySize": 256, "ivSize": 96, "tagSize": 128, "tests": [case(2, "valid")]},
        ],
        "hmac_sha256_test.json": [{"tagSize": 256, "tests": [case(1, "invalid", key="00", tag="01")]}],
        "hmac_sha512_test.json": [{"tagSize": 512, "tests": [case(1, "valid", key="00")]}],
        "x25519_test.json": [{"tests": [case(1, "acceptable", ["Twist"], public="00")]}],
        ed_name: [{"publicKey": {"pk": "aa"}, "tests": [case(1, "valid", msg="", sig="bb")]}],
        "rsa_signature_2048_sha256_test.json": [
            {"publicKey": {"modulus": "c0", "publicExponent": "010001"}, "tests": [case(1, "valid", msg="", sig="00")]}
        ],
        "rsa_signature_2048_sha512_test.json": [{"publicKey": {}, "tests": [case(1, "invalid")]}],
    }
    os.makedirs(os.path.join(path, "testvectors_v1"))
    for name, groups in files.items():
        with open(os.path.join(path, "testvectors_v1", name), "w", encoding="utf-8") as fh:
            json.dump({"testGroups": groups}, fh)
    git("init", "-q", path)
    git("-C", path, "add", "-A")
    git("-C", path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "vectors")
    return git("-C", path, "rev-parse", "HEAD")


class TheCheckout(unittest.TestCase):
    def test_a_pin_fetches_once(self):
        source = fresh("checkout_source")
        commit = wycheproof(source)
        work = fresh("checkout_work")
        with patched(ccv, WORK=work, WYCHEPROOF_REPO="file://" + source.replace("\\", "/")):
            path = ccv._checkout_at(commit)
            self.assertEqual(commit, ccv._rev(path))
            self.assertTrue(os.path.isfile(os.path.join(path, "testvectors_v1", "x25519_test.json")))
            real_run = ccv.subprocess.run
            commands = []

            def run(cmd, **kw):
                commands.append(cmd)
                return real_run(cmd, **kw)

            with patched(ccv.subprocess, run=run):
                self.assertEqual(path, ccv._checkout_at(commit))
            self.assertEqual([["git", "-C", path, "rev-parse", "HEAD"]], commands)

    def test_find_takes_the_v1_layout_first(self):
        root = fresh("find")
        for folder in ("testvectors", "testvectors_v1"):
            os.makedirs(os.path.join(root, folder))
            open(os.path.join(root, folder, "a.json"), "w").close()
        self.assertEqual(os.path.join(root, "testvectors_v1", "a.json"), ccv._find(root, "a.json"))
        with self.assertRaisesRegex(FileNotFoundError, "cannot find b.json"):
            ccv._find(root, "b.json")


class TheSelection(unittest.TestCase):
    def test_the_edge_cases_come_first_and_each_kind_has_a_cap(self):
        tests = [case(i, "valid") for i in range(20)]
        tests += [case(100, "invalid"), case(101, "valid", ["Flag"]), case(102, "acceptable")]
        tests += [case(200 + i, "invalid") for i in range(50)] + [case(300 + i, "valid", ["Flag"]) for i in range(50)]
        picked = [t["tcId"] for t in ccv._select(tests)]
        self.assertEqual(ccv.CAP_INVALID + ccv.CAP_FLAGGED + ccv.CAP_PLAIN, len(picked))
        self.assertEqual([100, 200], picked[:2])
        self.assertEqual([101, 102, 300], picked[ccv.CAP_INVALID :][:3])
        self.assertEqual(list(range(ccv.CAP_PLAIN)), picked[ccv.CAP_INVALID + ccv.CAP_FLAGGED :])

    def test_many_flagged_valid_vectors_leave_room_for_the_refused_ones(self):
        tests = [case(i, "valid", ["Flag"]) for i in range(ccv.CAP_FLAGGED + 1)] + [case(100, "invalid")]
        self.assertIn(100, [t["tcId"] for t in ccv._select(tests)])

    def test_a_field_comes_from_the_test_or_the_group(self):
        root = fresh("curate")
        commit = wycheproof(root)
        fields = {"n": "group:publicKey.modulus", "deep": "group:publicKey.modulus.more", "msg": "msg", "none": "x"}
        doc = ccv.curate_wycheproof(root, "rsa_signature_2048_sha256_test.json", None, fields)
        self.assertEqual((commit, "testvectors_v1/rsa_signature_2048_sha256_test.json"), (doc["commit"], doc["file"]))
        self.assertEqual({"n": "c0", "deep": "", "msg": "", "none": ""}, {k: doc["vectors"][0][k] for k in fields})
        doc = ccv.curate_wycheproof(root, "aes_gcm_test.json", lambda g: g["keySize"] == 128, {"key": "key"})
        self.assertEqual([1], [v["tcId"] for v in doc["vectors"]])


class TheComputedVectors(unittest.TestCase):
    def test_a_der_integer_takes_its_sign_octet(self):
        self.assertEqual(b"\x02\x01\x00", ccv._der_int(0))
        self.assertEqual(b"\x02\x02\x00\x80", ccv._der_int(128))
        self.assertEqual(b"\x82\x01\x00", ccv._der_len(256))

    def test_the_openssl_signatures_match_the_tree(self):
        sign = tracked("openssl_rsa_2048_sign.json")
        first = sign["vectors"][0]
        with patched(ccv, WORK=fresh("rsa_sign")):
            doc = ccv.curate_openssl_rsa_sign(first["p"], first["q"])
        self.assertEqual(sign["vectors"], doc["vectors"])
        self.assertTrue(doc["source"].startswith("openssl dgst -sign (OpenSSL "))

    def test_primes_of_another_size_stop(self):
        with self.assertRaisesRegex(SystemExit, "do not make a 2048-bit modulus"):
            ccv.curate_openssl_rsa_sign("0b", "0d")

    def test_the_rfc_vectors_match_the_tree(self):
        names = (
            "rfc5869_hkdf_sha256.json",
            "rfc8439_chacha20.json",
            "rfc8439_poly1305.json",
            "rfc8032_ed25519_sign.json",
        )
        for name, doc in zip(names, ccv.rfc_vectors()):
            self.assertEqual(tracked(name), doc, name)


class TheTool(unittest.TestCase):
    def run_main(self, argv, out_dir):
        shutil.copy(os.path.join(VECTORS, "openssl_rsa_2048_sign.json"), out_dir)
        with patched(ccv, OUT_DIR=out_dir, WORK=os.path.join(out_dir, "work")):
            _, text = quiet(ccv.main, argv)
        return text

    def test_a_given_checkout_serves_every_file(self):
        checkout = fresh("main_given_checkout")
        commit = wycheproof(checkout, ed_name="eddsa_test.json")
        out_dir = fresh("main_given")
        text = self.run_main([checkout], out_dir)
        self.assertIn("wycheproof @ %s for every file" % commit, text)
        self.assertEqual(12, text.count("wrote "))
        with open(os.path.join(out_dir, "wycheproof_ed25519.json"), encoding="utf-8") as fh:
            ed = json.load(fh)
        self.assertEqual(("testvectors_v1/eddsa_test.json", "aa"), (ed["file"], ed["vectors"][0]["public"]))

    def test_each_file_reads_its_pin(self):
        checkout = fresh("main_pinned_checkout")
        commit = wycheproof(checkout)
        out_dir = fresh("main_pinned")
        pins = []

        def checkout_at(pin):
            pins.append(pin)
            return checkout

        with patched(ccv, _checkout_at=checkout_at):
            old = sys.argv
            sys.argv = ["curate"]
            try:
                text = self.run_main(None, out_dir)
            finally:
                sys.argv = old
        self.assertNotIn("for every file", text)
        self.assertEqual(sorted(ccv.WYCHEPROOF_PINS.values()), sorted(pins))
        with open(os.path.join(out_dir, "wycheproof_x25519.json"), encoding="utf-8") as fh:
            self.assertEqual(commit, json.load(fh)["commit"])

    def test_the_pins_are_the_commits_of_the_tree(self):
        names = {
            "aes_gcm_test.json": "wycheproof_aes_128_gcm.json",
            "hmac_sha256_test.json": "wycheproof_hmac_sha256.json",
            "hmac_sha512_test.json": "wycheproof_hmac_sha512.json",
            "x25519_test.json": "wycheproof_x25519.json",
            "ed25519_test.json": "wycheproof_ed25519.json",
            "rsa_signature_2048_sha256_test.json": "wycheproof_rsa_2048_sha256.json",
            "rsa_signature_2048_sha512_test.json": "wycheproof_rsa_2048_sha512.json",
        }
        for source, name in names.items():
            doc = tracked(name)
            self.assertEqual(ccv.WYCHEPROOF_PINS[source], doc["commit"], name)
            self.assertEqual("testvectors_v1/" + source, doc["file"], name)

    def test_the_aead_vectors_of_the_tree_have_both_outcomes(self):
        results = {vector["result"] for vector in tracked("wycheproof_aes_128_gcm.json")["vectors"]}
        self.assertEqual({"valid", "invalid"}, results)

    def test_the_script_stops_before_it_writes(self):
        missing = os.path.join(fresh("main_missing"), "absent")
        old = sys.argv
        sys.argv = [ccv.__file__, missing]
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(FileNotFoundError, "cannot find aes_gcm_test.json"):
                    runpy.run_path(ccv.__file__, None, "__main__")
        finally:
            sys.argv = old


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    unittest.main(verbosity=2)
