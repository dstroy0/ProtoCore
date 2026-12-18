#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Tests for gen_tls_record_kat, gen_mlkem_kat and gen_ed25519_comb: the generators of the TLS record and ML-KEM
# known-answer vectors, and of the Ed25519 comb table.
#
#   Usage:  python tools/crypto/test_kat_generators.py
#
# Stand-ins replace kyber-py and liboqs where a test needs an answer that the real package does not give. The tests
# that run the real oracles over the tree need kyber-py and the cryptography package.

import contextlib
import importlib.util
import io
import os
import runpy
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, ROOT)

from tools.crypto import gen_ed25519_comb, gen_mlkem_kat, gen_tls_record_kat

WORK = os.path.join(ROOT, "build", "test_kat_generators")
HAVE_KYBER = importlib.util.find_spec("kyber_py") is not None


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
def modules(**stand_ins):
    """Put each stand-in in sys.modules for the block. A value of None makes the import fail."""
    names = {name.replace("__", "."): value for name, value in stand_ins.items()}
    old = {name: sys.modules.get(name, KeyError) for name in names}
    sys.modules.update(names)
    try:
        yield
    finally:
        for name, value in old.items():
            if value is KeyError:
                del sys.modules[name]
            else:
                sys.modules[name] = value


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
        self.assertTrue(text.startswith("static const uint8_t v[13] = {"))

    def test_the_file_and_its_check(self):
        the_file_and_its_check(self, gen_tls_record_kat, os.path.join(WORK, "tls_record_kat.inc"))

    def test_the_script_checks_the_tree(self):
        status, text = run_as_main(gen_tls_record_kat.__file__, "--check")
        self.assertEqual(0, status, text)


class StandInKem:
    """A stand-in for ML_KEM_768 of kyber-py. Each answer is a fixed size, and each can be wrong."""

    def __init__(self, ek_bytes=1184, swap=False, refuse=(), decaps_ok=True, sizes=(32, 1088)):
        self.ek_bytes = ek_bytes
        self.swap = swap
        self.refuse = refuse
        self.decaps_ok = decaps_ok
        self.sizes = sizes

    def _keygen_internal(self, seed_d, seed_z):
        return bytes(self.ek_bytes), bytes(2400)

    def _encaps_internal(self, first, second):
        if len(first) in self.refuse:
            raise TypeError("refused")
        ss, ct = b"s" * self.sizes[0], b"c" * self.sizes[1]
        return (ct, ss) if self.swap else (ss, ct)

    def decaps(self, dk, ct):
        return b"s" * 32 if self.decaps_ok else b"x" * 32


def kyber(kem):
    """The two modules that 'from kyber_py.ml_kem import ML_KEM_768' reads, around kem."""
    package = types.ModuleType("kyber_py")
    module = types.ModuleType("kyber_py.ml_kem")
    module.ML_KEM_768 = kem
    return modules(kyber_py=package, kyber_py__ml_kem=module)


class StandInOqs(types.ModuleType):
    """A stand-in for the oqs module of liboqs. Its decapsulation gives back the secret it holds."""

    def __init__(self, secret):
        super().__init__("oqs")
        outer = self

        class KeyEncapsulation:
            def __init__(self, name, secret_key):
                outer.seen = (name, bytes(secret_key))

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def decap_secret(self, ct):
                return secret

        self.KeyEncapsulation = KeyEncapsulation


class TheMlKemVector(unittest.TestCase):
    def test_encaps_takes_each_argument_order(self):
        ek, m = bytes(1184), bytes(32)
        self.assertEqual((b"s" * 32, b"c" * 1088), gen_mlkem_kat.encaps(StandInKem(), ek, m))
        self.assertEqual((b"s" * 32, b"c" * 1088), gen_mlkem_kat.encaps(StandInKem(swap=True), ek, m))
        self.assertEqual((b"s" * 32, b"c" * 1088), gen_mlkem_kat.encaps(StandInKem(refuse=(1184,)), ek, m))

    def test_encaps_refuses_output_of_other_sizes(self):
        key = bytes(1184)
        message = bytes(32)
        kem = StandInKem(sizes=(16, 16))
        with self.assertRaisesRegex(RuntimeError, "unexpected encaps output sizes 16, 16"):
            gen_mlkem_kat.encaps(kem, key, message)
        kem = StandInKem(refuse=(1184, 32))
        with self.assertRaisesRegex(RuntimeError, "refused"):
            gen_mlkem_kat.encaps(kem, key, message)

    def test_liboqs_decaps_without_and_with_liboqs(self):
        with modules(oqs=None):
            secret, reason = gen_mlkem_kat.liboqs_decaps(bytes(2400), bytes(1088))
        self.assertIsNone(secret)
        self.assertIsInstance(reason, ImportError)
        stand_in = StandInOqs(b"k" * 32)
        with modules(oqs=stand_in):
            self.assertEqual((b"k" * 32, None), gen_mlkem_kat.liboqs_decaps(bytes(2400), bytes(1088)))
        self.assertEqual(("ML-KEM-768", bytes(2400)), stand_in.seen)

    def test_the_vector_and_its_checks(self):
        with kyber(StandInKem()):
            with patched(gen_mlkem_kat, liboqs_decaps=lambda dk, ct: (None, "absent")):
                octets, checked = gen_mlkem_kat.vector()
            self.assertEqual("kyber-py round-trip (liboqs skipped: absent)", checked)
            self.assertEqual(b"s" * 32, octets[6])
            with patched(gen_mlkem_kat, liboqs_decaps=lambda dk, ct: (b"s" * 32, None)):
                self.assertEqual("kyber-py round-trip + liboqs decaps", gen_mlkem_kat.vector()[1])
            with patched(gen_mlkem_kat, liboqs_decaps=lambda dk, ct: (b"x" * 32, None)):
                with self.assertRaisesRegex(AssertionError, "liboqs disagreement"):
                    gen_mlkem_kat.vector()
        with kyber(StandInKem(ek_bytes=1000)):
            with self.assertRaisesRegex(AssertionError, "unexpected key sizes 1000, 2400"):
                gen_mlkem_kat.vector()
        with kyber(StandInKem(decaps_ok=False)):
            with self.assertRaisesRegex(AssertionError, "round-trip mismatch"):
                gen_mlkem_kat.vector()

    def test_the_header_holds_each_array(self):
        octets = (bytes(32), bytes(32), bytes(1184), bytes(2400), bytes(32), bytes(1088), bytes(32))
        text = gen_mlkem_kat.render(octets)
        for name, count in (("kat_d", 32), ("kat_ek", 1184), ("kat_dk", 2400), ("kat_ct", 1088), ("kat_ss", 32)):
            self.assertIn("static const uint8_t %s[%d] = {" % (name, count), text)
        self.assertTrue(text.endswith("#endif\n"))

    def test_the_file_and_its_check(self):
        octets = (bytes(32), bytes(32), bytes(1184), bytes(2400), bytes(32), bytes(1088), bytes(32))
        with patched(gen_mlkem_kat, vector=lambda: (octets, "stand-in")):
            the_file_and_its_check(self, gen_mlkem_kat, os.path.join(WORK, "mlkem_kat.h"))

    @unittest.skipUnless(HAVE_KYBER, "kyber-py is not installed")
    def test_the_script_checks_the_tree(self):
        status, text = run_as_main(gen_mlkem_kat.__file__, "--check")
        self.assertEqual(0, status, text)


class TheEd25519Comb(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.table = gen_ed25519_comb.build_table()

    def test_the_base_point_is_that_of_rfc8032(self):
        x, y = gen_ed25519_comb.BASE
        self.assertEqual(0x8F25D51A, x & 0xFFFFFFFF)
        self.assertEqual(0x66666658, y & 0xFFFFFFFF)
        self.assertTrue(gen_ed25519_comb.on_curve(gen_ed25519_comb.BASE))
        self.assertFalse(gen_ed25519_comb.on_curve((1, 2)))

    def test_recover_x_gives_the_even_root(self):
        for k in range(1, 12):
            x, y = gen_ed25519_comb.aff_mul(k, gen_ed25519_comb.BASE)
            even = x if x % 2 == 0 else gen_ed25519_comb.P - x
            self.assertEqual(even, gen_ed25519_comb.recover_x(y))

    def test_the_neutral_element_adds_nothing(self):
        base = gen_ed25519_comb.BASE
        self.assertEqual(base, gen_ed25519_comb.aff_add(None, base))
        self.assertEqual(base, gen_ed25519_comb.aff_add(base, None))
        self.assertIsNone(gen_ed25519_comb.aff_mul(0, base))

    def test_the_digits_give_back_the_scalar(self):
        for scalar in gen_ed25519_comb.scalars(20, 1):
            digits = gen_ed25519_comb.recode(scalar.to_bytes(32, "little"))
            self.assertTrue(all(-8 <= digit <= 8 for digit in digits))
            self.assertEqual(scalar, sum(digit * 16**i for i, digit in enumerate(digits)))

    def test_a_negative_digit_takes_the_negated_point(self):
        x, y = self.table[0][2]
        self.assertIsNone(gen_ed25519_comb.comb_lookup(self.table, 0, 0))
        self.assertEqual((x, y), gen_ed25519_comb.comb_lookup(self.table, 3, 0))
        self.assertEqual(((-x) % gen_ed25519_comb.P, y), gen_ed25519_comb.comb_lookup(self.table, -3, 0))

    def test_the_comb_agrees_and_a_wrong_entry_fails(self):
        gen_ed25519_comb.verify(self.table, 12, 7)
        wrong = [list(row) for row in self.table]
        wrong[0][0] = wrong[0][1]
        with self.assertRaisesRegex(AssertionError, "comb mismatch"):
            gen_ed25519_comb.verify(wrong, 12, 7)

    def test_the_header_has_its_gate(self):
        text = gen_ed25519_comb.render(self.table)
        self.assertIn("#if PROTOCORE_ENABLE_ED25519\n", text)
        self.assertIn("static const fe ED_COMB[32][8][3] = {\n", text)
        self.assertTrue(text.endswith("#endif // PROTOCORE_ED25519_COMB_TABLE_H\n"))

    def test_the_file_and_its_check(self):
        out = os.path.join(WORK, "ed25519_comb_table.h")
        main = gen_ed25519_comb.main
        with patched(gen_ed25519_comb, build_table=lambda: self.table, main=lambda argv: main(argv, 4)):
            the_file_and_its_check(self, gen_ed25519_comb, out)

    def test_the_script_checks_the_tree(self):
        status, text = run_as_main(gen_ed25519_comb.__file__, "--check")
        self.assertEqual(0, status, text)


if __name__ == "__main__":
    os.makedirs(WORK, exist_ok=True)
    unittest.main(verbosity=2)
