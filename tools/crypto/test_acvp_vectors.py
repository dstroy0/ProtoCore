#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for acvp_vectors, the tool that converts the NIST and RFC 9881 vectors for the C suites.
#
#   Usage:  python tools/crypto/test_acvp_vectors.py
#
# The tests build each input in memory: the ACVP JSON, the PEM text of RFC 9881, its DER, and the CAVP archives. Thus
# they need no download. The local copies of the pinned files can be in build/acvp. Then one test runs the tool over
# them in a second interpreter with -I, and checks that it writes the same output.

import contextlib
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)

from tools.crypto import acvp_vectors as av

WORK = os.path.join(ROOT, "build", "test_acvp_vectors")
OUTPUTS = ("mldsa.bin", "mldsa_rfc9881.bin", "hmac_drbg.bin", "slhdsa.bin")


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


def quiet(call, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(out):
        result = call(*args)
    return result, out.getvalue()


def fresh(name):
    path = os.path.join(WORK, name)
    shutil.rmtree(path, ignore_errors=True)
    os.makedirs(path)
    return path


def tlv(tag, content):
    """One DER element."""
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    octets = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(octets)]) + octets + content


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def alg(set_id):
    """The AlgorithmIdentifier of one ML-DSA set."""
    return seq(tlv(0x06, av.MLDSA_OID_HEAD + bytes([0x11 + set_id])))


def spki_of(set_id, pk, unused=0):
    return seq(alg(set_id), tlv(0x03, bytes([unused]) + pk))


def private_of(set_id, seed=b"", key=b""):
    """A OneAsymmetricKey with a seed, an expanded key, or both."""
    if seed and key:
        inner = seq(tlv(0x04, seed), tlv(0x04, key))
    elif seed:
        inner = tlv(0x80, seed)
    else:
        inner = tlv(0x04, key)
    return seq(tlv(0x02, b"\x00"), alg(set_id), tlv(0x04, inner))


def cert_of(set_id, pk, sig, unused=0):
    """A certificate whose seventh TBS field is the SubjectPublicKeyInfo."""
    tbs = seq(*[tlv(0x02, bytes([i])) for i in range(6)], spki_of(set_id, pk))
    return seq(tbs, alg(set_id), tlv(0x03, bytes([unused]) + sig))


def pem(label, data):
    import base64

    text = base64.b64encode(data).decode()
    rows = [text[i : i + 64] for i in range(0, len(text), 64)]
    return ["-----BEGIN %s-----" % label] + rows + ["-----END %s-----" % label]


SEED = bytes(range(32))


def rfc_text(certs=None, bad=3, seeds=True):
    """A text in the shape of RFC 9881 Appendix C, with keys of three sets."""
    lines = ["Appendix C.  Examples", "C.1.  Private keys"]
    for set_id in range(3):
        key = bytes([set_id + 1]) * 40
        lines += ["C.1.%d.  Seed" % (set_id + 1)] + pem(
            "PRIVATE KEY", private_of(set_id, seed=SEED if seeds else b"\x01")
        )
        lines += ["[Page %d]" % set_id, ""] + pem("PRIVATE KEY", private_of(set_id, key=key))
        lines += pem("PRIVATE KEY", private_of(set_id, seed=SEED, key=key))
        lines += ["C.2.  Public keys"] + pem("PUBLIC KEY", spki_of(set_id, bytes([set_id + 9]) * 20))
    lines += ["C.3.  Certificates"] + pem("OTHER", b"\x05\x00")
    for cert in certs if certs is not None else [cert_of(i, bytes([i]) * 20, bytes([i]) * 30) for i in range(3)]:
        lines += pem("CERTIFICATE", cert)
    lines += ["C.4.  Bad keys", "-----END STRAY-----"]
    for index in range(bad):
        lines += pem("PRIVATE KEY", private_of(index, seed=SEED, key=b"\xee" * 40))
    return "\n".join(lines) + "\n"


def records(blob):
    """(kind, head, fields) of each record in a run of records."""
    out = []
    at = 0
    while at < len(blob):
        (length,) = struct.unpack_from("<I", blob, at)
        body = blob[at + 4 : at + 4 + length]
        head = struct.unpack_from("<BBBBBBHII", body, 0)
        fields, off = [], 16
        while off < len(body):
            (size,) = struct.unpack_from("<I", body, off)
            fields.append(body[off + 4 : off + 4 + size])
            off += 4 + size
        out.append((head[0], head[1:], fields))
        at += 4 + length
    return out


class TheFetch(unittest.TestCase):
    def test_a_good_local_copy_stands_for_the_download(self):
        path = os.path.join(fresh("pinned_local"), "file")
        with open(path, "wb") as fh:
            fh.write(b"data")
        self.assertEqual(b"data", av.pinned("url", hashlib.sha256(b"data").hexdigest(), path, True))

    def test_offline_refuses_a_missing_copy(self):
        with self.assertRaisesRegex(SystemExit, "--offline forbids the download"):
            av.pinned("url", "00", os.path.join(WORK, "absent"), True)

    def download(self, data):
        seen = []

        def run(cmd, **kw):
            seen.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, data, b"")

        return seen, patched(av.subprocess, run=run)

    def test_a_wrong_copy_downloads_again(self):
        path = os.path.join(fresh("pinned_wrong"), "sub", "file")
        os.makedirs(os.path.dirname(path))
        with open(path, "wb") as fh:
            fh.write(b"old")
        seen, block = self.download(b"new")
        with block:
            self.assertEqual(b"new", av.pinned("https://x/y", hashlib.sha256(b"new").hexdigest(), path, False))
        self.assertEqual(["curl", "-sSfL", "--max-time", "300", "https://x/y"], seen[0])
        with open(path, "rb") as fh:
            self.assertEqual(b"new", fh.read())

    def test_a_download_with_another_digest_stops(self):
        _, block = self.download(b"other")
        with block, self.assertRaisesRegex(SystemExit, "has SHA-256 .* and this tool pins 00"):
            av.pinned("https://x/y", "00", os.path.join(WORK, "absent"), False)

    def test_fetch_and_rfc_text_name_their_pins(self):
        seen = []

        def pinned(url, digest, path, offline):
            seen.append((url, digest, path, offline))
            return "﻿rfc".encode("utf-8")

        with patched(av, pinned=pinned):
            av.fetch("hmacDRBG-1.0", True)
            self.assertEqual("rfc", av.rfc_text(False))
        self.assertIn("/%s/gen-val/json-files/hmacDRBG-1.0/" % av.PIN, seen[0][0])
        self.assertEqual(av.FILES["hmacDRBG-1.0"], seen[0][1])
        self.assertEqual((av.RFC9881_URL, av.RFC9881_SHA256, False), (seen[1][0], seen[1][1], seen[1][3]))


class TheRecords(unittest.TestCase):
    def test_a_record_holds_its_head_and_each_field(self):
        blob = av.record(2, (1, 3, 4, 1, 0, 0, 7, 9), {"pk": "aabb", "sig": "cc"})
        ((kind, head, fields),) = records(blob)
        self.assertEqual(2, kind)
        self.assertEqual((1, 3, 4, 1, 0, 0, 7, 9), head)
        self.assertEqual([b"", b"\xaa\xbb", b"", b"", b"", b"", b"", b"\xcc"], fields)

    def test_the_form_of_each_group(self):
        self.assertEqual(av.FORM_MU, av.mldsa_form({"signatureInterface": "internal", "externalMu": True}))
        self.assertEqual(av.FORM_INTERNAL, av.mldsa_form({"signatureInterface": "internal"}))
        self.assertEqual(av.FORM_PREHASH, av.mldsa_form({"signatureInterface": "external", "preHash": "preHash"}))
        self.assertEqual(av.FORM_PURE, av.mldsa_form({"signatureInterface": "external", "preHash": "pure"}))

    def signature_files(self, set_name, keygen_case):
        keygen = {"testGroups": [{"parameterSet": set_name, "tgId": 1, "tests": [keygen_case]}]}
        siggen = {
            "testGroups": [
                {
                    "parameterSet": set_name,
                    "tgId": 2,
                    "deterministic": True,
                    "signatureInterface": "external",
                    "preHash": "preHash",
                    "tests": [{"tcId": 3, "hashAlg": "SHA2-256", "message": "01", "signature": "02"}],
                }
            ]
        }
        sigver = {
            "testGroups": [
                {
                    "parameterSet": set_name,
                    "tgId": 4,
                    "signatureInterface": "internal",
                    "tests": [{"tcId": 5, "testPassed": False, "pk": "03"}, {"tcId": 6, "testPassed": True}],
                }
            ]
        }
        return keygen, siggen, sigver

    def test_the_ml_dsa_records(self):
        files = self.signature_files("ML-DSA-65", {"tcId": 1, "seed": "aa", "pk": "bb", "sk": "cc"})
        out = [records(one)[0] for one in av.mldsa_records(*files)]
        self.assertEqual((av.KIND_KEYGEN, (1, 0, 0, 1, 0, 0, 1, 1)), out[0][:2])
        self.assertEqual([b"\xaa", b"\xbb", b"\xcc"], out[0][2][:3])
        self.assertEqual((av.KIND_SIGGEN, (1, av.FORM_PREHASH, 2, 1, 1, 0, 2, 3)), out[1][:2])
        self.assertEqual((av.KIND_SIGVER, (1, av.FORM_INTERNAL, 0, 0, 0, 0, 4, 5)), out[2][:2])
        self.assertEqual(1, out[3][1][3])

    def test_the_slh_dsa_records(self):
        case = {"tcId": 1, "skSeed": "01", "skPrf": "02", "pkSeed": "03", "pk": "04", "sk": "05"}
        files = self.signature_files("SLH-DSA-SHAKE-192f", case)
        files[1]["testGroups"][0]["tests"][0]["additionalRandomness"] = "06"
        out = [records(one)[0] for one in av.slhdsa_records(*files)]
        self.assertEqual(av.SLHDSA_SETS["SLH-DSA-SHAKE-192f"], out[0][1][0])
        self.assertEqual([b"\x01", b"\x02", b"\x03", b"\x04", b"\x05"], out[0][2][:5])
        self.assertEqual(b"\x06", out[1][2][7])
        self.assertEqual((0, 1), (out[2][1][3], out[3][1][3]))


class TheRfc9881Examples(unittest.TestCase):
    def test_a_der_length_takes_the_short_and_the_long_form(self):
        self.assertEqual((0x04, 2, 4), av.der(b"\x04\x02ab"))
        self.assertEqual((0x04, 3, 131), av.der(b"\x04\x81\x80" + bytes(128)))

    def test_pem_blocks_drop_a_page_break(self):
        text = "C.1.2.  x\n" + "\n".join(pem("PUBLIC KEY", b"\x01\x02")[:2] + ["[Page 3]", "-----END PUBLIC KEY-----"])
        self.assertEqual([("C.1.2.", "PUBLIC KEY", b"\x01\x02")], av.pem_blocks(text))

    def test_an_algorithm_other_than_ml_dsa_stops(self):
        self.assertEqual(2, av.mldsa_set_of(av.MLDSA_OID_HEAD + b"\x13"))
        with self.assertRaisesRegex(SystemExit, "other than ML-DSA"):
            av.mldsa_set_of(av.MLDSA_OID_HEAD + b"\x14")
        with self.assertRaisesRegex(SystemExit, "other than ML-DSA"):
            av.mldsa_set_of(b"\x2b" + av.MLDSA_OID_HEAD[1:] + b"\x11")

    def test_a_public_key_must_be_whole_octets(self):
        data = spki_of(1, b"pk")
        _, start, end = av.der(data)
        self.assertEqual((1, b"pk"), av.spki(data, start, end))
        for bad in (spki_of(1, b"pk", unused=1), seq(alg(1), tlv(0x04, b"\x00pk"))):
            _, start, end = av.der(bad)
            with self.assertRaisesRegex(SystemExit, "not a BIT STRING of whole octets"):
                av.spki(bad, start, end)

    def test_a_private_key_in_each_form(self):
        self.assertEqual((0, SEED, b""), av.private_key(private_of(0, seed=SEED)))
        self.assertEqual((1, b"", b"key"), av.private_key(private_of(1, key=b"key")))
        self.assertEqual((2, SEED, b"key"), av.private_key(private_of(2, seed=SEED, key=b"key")))

    def test_the_examples_give_their_records(self):
        out = [records(one)[0] for one in av.rfc9881_records(rfc_text())]
        kinds = [kind for kind, _, _ in out]
        self.assertEqual([1, 4] * 3 + [3] * 3 + [4] * 3, kinds)
        self.assertEqual([SEED, bytes([9]) * 20, bytes([1]) * 40], out[0][2][:3])
        self.assertEqual(bytes([2]) * 30, out[8][2][7])
        self.assertEqual((0, 0, 0, 0, 0, 0, 4, 1), out[9][1])

    def test_each_example_that_does_not_add_up_stops(self):
        text = rfc_text(seeds=False)
        with self.assertRaisesRegex(SystemExit, "does not give one seed, one key and one pk of set 0"):
            av.rfc9881_records(text)
        text = rfc_text(certs=[cert_of(0, b"pk", b"sig", unused=2)])
        with self.assertRaisesRegex(SystemExit, "signature is not a BIT STRING of whole octets"):
            av.rfc9881_records(text)
        text = rfc_text(bad=2)
        with self.assertRaisesRegex(SystemExit, "three certificates and three bad keys"):
            av.rfc9881_records(text)


def drbg_case(tc_id, uses, entropy=""):
    steps = [{"intendedUse": use, "entropyInput": entropy, "additionalInput": "a%d" % i} for i, use in enumerate(uses)]
    return {
        "tcId": tc_id,
        "entropyInput": "e0",
        "nonce": "f0",
        "persoString": "",
        "returnedBits": "ff",
        "otherInput": steps,
    }


class TheHmacDrbg(unittest.TestCase):
    def test_the_acvp_cases(self):
        data = {
            "testGroups": [
                {"mode": "SHA2-256", "tgId": 1, "predResistance": False, "tests": [drbg_case(1, ["x"])]},
                {
                    "mode": "SHA2-512",
                    "tgId": 2,
                    "predResistance": False,
                    "tests": [drbg_case(2, ["reSeed", "generate", "generate"]), drbg_case(3, ["generate", "generate"])],
                },
                {
                    "mode": "SHA2-512",
                    "tgId": 3,
                    "predResistance": True,
                    "tests": [drbg_case(4, ["generate", "generate"], entropy="c0")],
                },
            ]
        }
        out = [records(one)[0] for one in av.drbg_acvp_records(data)]
        self.assertEqual([2, 3, 4], [head[-1] for _, head, _ in out])
        self.assertEqual((av.KIND_DRBG, (0, 0, 4, 1, 0, 0, 2, 2)), out[0][:2])
        reseed_entropy, reseed_additional, first_additional, _, second_additional = out[0][2][3:8]
        self.assertEqual(
            (b"", b"\xa0", b"\xa1", b"\xa2"), (reseed_entropy, reseed_additional, first_additional, second_additional)
        )
        self.assertEqual(1, out[2][1][1])
        self.assertEqual(b"\xc0", out[2][2][6])

    def test_each_case_this_tool_cannot_run_stops(self):
        group = {"mode": "SHA2-512", "tgId": 1, "predResistance": False}
        document = {"testGroups": [dict(group, tests=[drbg_case(7, ["generate"])])]}
        with self.assertRaisesRegex(SystemExit, "tcId 7 has the steps \\['generate'\\]"):
            av.drbg_acvp_records(document)
        document = {"testGroups": [dict(group, tests=[drbg_case(8, ["generate", "generate"], "c0")])]}
        with self.assertRaisesRegex(SystemExit, "tcId 8 gives entropy to a generate step"):
            av.drbg_acvp_records(document)

    def test_the_cavp_cases(self):
        text = "\n".join(
            [
                "# a comment",
                "Ignored = before any case",
                "[SHA-256]",
                "[PredictionResistance = False]",
                "COUNT = 0",
                "EntropyInput = 01",
                "[SHA-512]",
                "[PredictionResistance = True]",
                "COUNT = 0",
                "EntropyInput = 02",
                "COUNT = 1",
                "EntropyInput = 03",
                "",
            ]
        )
        self.assertEqual([], list(av.cavp_cases("[SHA-1]\n")))
        cases = list(av.cavp_cases(text))
        self.assertEqual(3, len(cases))
        self.assertEqual((1, {"mode": "SHA-256", "PredictionResistance": "False"}), cases[0][:2])
        self.assertEqual((2, ["1"], ["03"]), (cases[2][0], cases[2][2]["COUNT"], cases[2][2]["EntropyInput"]))

    def archive(self):
        rsp = "\n".join(
            [
                "[SHA-256]",
                "[PredictionResistance = False]",
                "COUNT = 0",
                "[SHA-512]",
                "[PredictionResistance = True]",
                "COUNT = 4",
                "EntropyInput = 01",
                "Nonce = 02",
                "PersonalizationString = ",
                "AdditionalInput = 03",
                "EntropyInputPR = 04",
                "AdditionalInput = 05",
                "EntropyInputPR = 06",
                "ReturnedBits = 07",
                "[SHA-512]",
                "[PredictionResistance = False]",
                "COUNT = 0",
                "EntropyInput = 11",
                "Nonce = 12",
                "PersonalizationString = 13",
                "EntropyInputReseed = 14",
                "AdditionalInputReseed = 15",
                "AdditionalInput = ",
                "AdditionalInput = ",
                "ReturnedBits = 17",
            ]
        )
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w") as zipped:
            for name in ("b_no_reseed.zip", "a_pr.zip"):
                inner = io.BytesIO()
                with zipfile.ZipFile(inner, "w") as inner_zip:
                    inner_zip.writestr("drbgvectors/Hash_DRBG.rsp", "")
                    inner_zip.writestr("drbgvectors/HMAC_DRBG.rsp", rsp)
                zipped.writestr(name, inner.getvalue())
        return outer.getvalue()

    def test_the_cavp_records(self):
        out = [records(one)[0] for one in av.drbg_cavp_records(self.archive())]
        self.assertEqual(4, len(out))
        self.assertEqual((av.KIND_DRBG, (1, 1, 4, 1, 0, 0, 2, 4)), out[0][:2])
        self.assertEqual([b"\x01", b"\x02", b"", b"", b"", b"\x03", b"\x04", b"\x05", b"\x06", b"\x07"], out[0][2])
        self.assertEqual((1, 0, 4, 1, 0, 0, 3, 0), out[1][1])
        self.assertEqual([b"\x11", b"\x12", b"\x13", b"\x14", b"\x15", b"", b"", b"", b"", b"\x17"], out[1][2])
        self.assertEqual(102, out[2][1][6])


class TheTool(unittest.TestCase):
    def test_main_writes_each_file(self):
        out = fresh("main")
        keygen = {"testGroups": []}
        files = {name: json.dumps(keygen).encode() for name in av.FILES}
        with patched(
            av,
            OUT=out,
            fetch=lambda name, offline: files[name],
            rfc_text=lambda offline: rfc_text(),
            pinned=lambda url, digest, path, offline: TheHmacDrbg.archive(None),
        ):
            old = sys.argv
            sys.argv = ["acvp_vectors", "--offline"]
            try:
                status, text = quiet(av.main)
            finally:
                sys.argv = old
        self.assertEqual(0, status)
        self.assertEqual(4, text.count("acvp_vectors: "))
        for name in OUTPUTS:
            with open(os.path.join(out, name), "rb") as fh:
                data = fh.read()
            self.assertEqual(av.MAGIC, data[:8])
        with open(os.path.join(out, "mldsa_rfc9881.bin"), "rb") as fh:
            self.assertEqual(12, struct.unpack_from("<I", fh.read(), 8)[0])

    def test_the_script_prints_its_usage(self):
        import runpy

        old = sys.argv
        sys.argv = [av.__file__, "--help"]
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                with self.assertRaises(SystemExit) as stop:
                    runpy.run_path(av.__file__, None, "__main__")
        finally:
            sys.argv = old
        self.assertEqual(0, stop.exception.code)
        self.assertIn("--offline", out.getvalue())

    def local_copies(self):
        paths = [os.path.join(av.OUT, "json", name + ".json") for name in av.FILES]
        paths += [os.path.join(av.OUT, "rfc", "rfc9881.txt"), os.path.join(av.OUT, "cavp", "drbgtestvectors.zip")]
        return all(os.path.isfile(path) for path in paths)

    def test_the_local_copies_give_the_same_output(self):
        if not self.local_copies():
            self.skipTest("the pinned files are not in build/acvp")
        before = {}
        for name in OUTPUTS:
            path = os.path.join(av.OUT, name)
            if os.path.isfile(path):
                with open(path, "rb") as fh:
                    before[name] = hashlib.sha256(fh.read()).hexdigest()
        run = subprocess.run(
            [sys.executable, "-I", av.__file__, "--offline"], cwd=ROOT, capture_output=True, text=True, check=False
        )
        self.assertEqual(0, run.returncode, run.stdout + run.stderr)
        for name, digest in before.items():
            with open(os.path.join(av.OUT, name), "rb") as fh:
                self.assertEqual(digest, hashlib.sha256(fh.read()).hexdigest(), name)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    unittest.main(verbosity=2)
