# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Compile the vendored external crypto KAT vectors (test/vectors/*.json, produced
# by tools/crypto/curate_crypto_vectors.py) into a C table the native test loops over:
# test/unit/src/crypto/mac/test_crypto_kat/kat_data.inc. Deterministic and offline - it only reads
# the committed JSON. Thus CI can re-run it and diff to catch a stale .inc.
#
# Each vector is emitted as a struct of hex C-strings (decoded at runtime by the
# host test); the struct layouts live in test/unit/src/crypto/mac/test_crypto_kat/test_crypto_kat.c.

import json
import os

from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)
VEC_DIR = os.path.join(ROOT, "test", "vectors")
OUT = os.path.join(ROOT, "test", "unit", "src", "crypto", "mac", "test_crypto_kat", "kat_data.inc")
RSA_OUT = os.path.join(ROOT, "test", "unit", "src", "crypto", "asymmetric", "test_rsa_kat", "rsa_kat_data.inc")
BN_OUT = os.path.join(ROOT, "test", "unit", "src", "crypto", "asymmetric", "test_bignum_group14", "bignum_kat_data.inc")
HKDF384_OUT = os.path.join(ROOT, "test", "unit", "src", "crypto", "kdf", "test_hkdf_sha384", "hkdf_sha384_kat_data.inc")
KS384_OUT = os.path.join(
    ROOT, "test", "unit", "src", "network_drivers", "tls", "key_schedule", "test_tls13_kdf", "sha384_schedule.inc"
)

# json file -> (C array name, C struct type, ordered emit fields). Each field is
# (json_key, kind); kind "hex"/"int" pull that key, "valid" derives 1/0 from the
# result. tcId always leads. The struct types are defined in the test .c.
SPECS = [
    (
        "wycheproof_hmac_sha256.json",
        "KAT_HMAC_SHA256",
        "KatMac",
        [("key", "hex"), ("msg", "hex"), ("tag", "hex"), ("tagSize", "int"), (None, "valid")],
    ),
    (
        "wycheproof_hmac_sha512.json",
        "KAT_HMAC_SHA512",
        "KatMac",
        [("key", "hex"), ("msg", "hex"), ("tag", "hex"), ("tagSize", "int"), (None, "valid")],
    ),
    (
        "wycheproof_aes_128_gcm.json",
        "KAT_AES128GCM",
        "KatAead",
        [("key", "hex"), ("iv", "hex"), ("aad", "hex"), ("msg", "hex"), ("ct", "hex"), ("tag", "hex"), (None, "valid")],
    ),
    ("wycheproof_x25519.json", "KAT_X25519", "KatX25519", [("public", "hex"), ("private", "hex"), ("shared", "hex")]),
    (
        "wycheproof_ed25519.json",
        "KAT_ED25519",
        "KatEd25519",
        [("public", "hex"), ("msg", "hex"), ("sig", "hex"), (None, "valid")],
    ),
    (
        "rfc8032_ed25519_sign.json",
        "KAT_ED25519_SIGN",
        "KatEd25519Sign",
        [("seed", "hex"), ("pub", "hex"), ("msg", "hex"), ("sig", "hex")],
    ),
    (
        "rfc5869_hkdf_sha256.json",
        "KAT_HKDF",
        "KatHkdf",
        [("salt", "hex"), ("ikm", "hex"), ("prk", "hex"), ("info", "hex"), ("l", "int"), ("okm", "hex")],
    ),
    (
        "rfc8439_chacha20.json",
        "KAT_CHACHA20",
        "KatChacha",
        [("key", "hex"), ("counter", "int"), ("nonce", "hex"), ("keystream", "hex")],
    ),
    ("rfc8439_poly1305.json", "KAT_POLY1305", "KatPoly", [("key", "hex"), ("msg", "hex"), ("tag", "hex")]),
]

# RSA-2048 is its own table and its own suite: the modulus, the two exponents and the signature are a
# kilobyte of hex a row, which is most of an env's binary if it rides along with the primitives above.
RSA_SPECS = [
    (
        "wycheproof_rsa_2048_sha256.json",
        "KAT_RSA_SHA256",
        "KatRsaVerify",
        [("n", "hex"), ("e", "hex"), ("msg", "hex"), ("sig", "hex"), (None, "valid")],
    ),
    (
        "wycheproof_rsa_2048_sha512.json",
        "KAT_RSA_SHA512",
        "KatRsaVerify",
        [("n", "hex"), ("e", "hex"), ("msg", "hex"), ("sig", "hex"), (None, "valid")],
    ),
    (
        "openssl_rsa_2048_sign.json",
        "KAT_RSA_SIGN",
        "KatRsaSign",
        [("hash", "str"), ("n", "hex"), ("e", "hex"), ("d", "hex"), ("msg", "hex"), ("sig", "hex")],
    ),
    (
        "openssl_rsa_2048_pss.json",
        "KAT_RSA_PSS",
        "KatRsaVerify",
        [("n", "hex"), ("e", "hex"), ("msg", "hex"), ("sig", "hex"), (None, "valid")],
    ),
]

# HKDF-SHA384 is its own table because it is its own suite: RFC 5869 publishes HKDF only for SHA-256
# and SHA-1. Thus these answers come from openssl over the RFC's inputs (tools/crypto/gen_hkdf_sha384_vectors.py).
HKDF384_SPECS = [
    (
        "openssl_hkdf_sha384_extract.json",
        "KAT_HKDF384_EXTRACT",
        "KatHkdf384Extract",
        [("salt", "hex"), ("ikm", "hex"), ("prk", "hex")],
    ),
    (
        "openssl_hkdf_sha384_expand.json",
        "KAT_HKDF384_EXPAND",
        "KatHkdf384Expand",
        [("prk", "hex"), ("info", "hex"), ("l", "int"), ("okm", "hex")],
    ),
    (
        "openssl_hkdf_sha384_label.json",
        "KAT_HKDF384_LABEL",
        "KatHkdf384Label",
        [("secret", "hex"), ("label", "str"), ("context", "hex"), ("l", "int"), ("out", "hex")],
    ),
]

# The whole RFC 8446 sec 7.1 schedule at SHA-384, term by term, for the key schedule's own suite. The
# SHA-256 arm is pinned by the RFC 8448 trace the suite already carries; there is no published SHA-384
# trace. Thus this one is openssl's.
KS384_SPECS = [
    (
        "openssl_tls13_sha384_schedule.json",
        "KAT_TLS13_SHA384",
        "KatTls13Sha384",
        [
            ("ecdhe", "hex"),
            ("ch_sh", "hex"),
            ("ch_cv", "hex"),
            ("ch_sfin", "hex"),
            ("empty_hash", "hex"),
            ("early", "hex"),
            ("derived_early", "hex"),
            ("handshake", "hex"),
            ("c_hs", "hex"),
            ("s_hs", "hex"),
            ("derived_hs", "hex"),
            ("master", "hex"),
            ("c_ap", "hex"),
            ("s_ap", "hex"),
            ("finished_key", "hex"),
            ("verify", "hex"),
        ],
    ),
]

# The group-14 modexp is its own table for the same reason: three 256-octet operands a row.
BN_SPECS = [
    (
        "rfc3526_group14_modexp.json",
        "KAT_GROUP14",
        "KatGroup14",
        [("base", "hex"), ("exp", "hex"), ("out", "hex"), ("comment", "str")],
    ),
]


def emit_field(v, key, kind):
    if kind == "valid":
        return "1" if v["result"] == "valid" else "0"
    if kind == "int":
        return str(int(v.get(key, 0) or 0))
    return '"%s"' % (v.get(key, "") or "")


def emit(out, banner, specs):
    lines = [
        "// Generated by tools/crypto/gen_crypto_vectors.py from test/vectors/*.json - do not edit.",
        "// %s" % banner,
        "// clang-format off",
        "",
    ]
    total = 0
    for fname, arr, struct, fields in specs:
        with open(os.path.join(VEC_DIR, fname)) as f:
            doc = json.load(f)
        src = doc.get("source", "")
        commit = doc.get("commit", "")
        prov = "%s%s" % (src, (" @ " + commit) if commit else "")
        lines.append("// %s -- %s (%d vectors)" % (arr, prov, len(doc["vectors"])))
        lines.append("static const %s %s[] = {" % (struct, arr))
        for v in doc["vectors"]:
            cells = [str(v["tcId"])]
            cells += [emit_field(v, k, kind) for (k, kind) in fields]
            lines.append("    {%s}," % ", ".join(cells))
        lines.append("};")
        lines.append("")
        total += len(doc["vectors"])
    lines.append("// clang-format on")
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print("wrote %s (%d vectors across %d primitives)" % (os.path.relpath(out, ROOT), total, len(specs)))


def main():
    emit(OUT, "External crypto known-answer vectors (Project Wycheproof + RFC appendices).", SPECS)
    emit(RSA_OUT, "RSASSA-PKCS1-v1.5 over RSA-2048 (Project Wycheproof verify + openssl sign).", RSA_SPECS)
    emit(BN_OUT, "RFC 3526 group-14 modular exponentiation (residues from CPython pow()).", BN_SPECS)
    emit(
        HKDF384_OUT,
        "HKDF-SHA384 and TLS 1.3 HKDF-Expand-Label at SHA-384 (openssl over RFC 5869 inputs).",
        HKDF384_SPECS,
    )
    emit(KS384_OUT, "One RFC 8446 sec 7.1 key schedule at SHA-384, term by term (openssl).", KS384_SPECS)


if __name__ == "__main__":
    main()
