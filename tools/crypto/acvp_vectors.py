#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Fetch the NIST vectors of ML-DSA, SLH-DSA and HMAC_DRBG and the RFC 9881 examples, pinned, and convert them for the
C suites.

Each ACVP file comes from usnistgov/ACVP-Server at PIN. The SHA-256 of each file must equal its entry in FILES, or
the tool stops. RFC 9881 and the CAVP DRBG archive have a SHA-256 each too. Thus a vector changes only with a pin.

The output is build/acvp/mldsa.bin, build/acvp/mldsa_rfc9881.bin, build/acvp/hmac_drbg.bin and build/acvp/slhdsa.bin.
A C suite reads a file one record at a time. Each number is little-endian. A file holds the magic "PCACVP01", a u32 count of records,
and the records.

A record holds a u32 length of the rest of the record, then a head of 16 octets, then its fields. The head holds u8
kind, u8 set, u8 form, u8 hash, u8 expect, u8 deterministic, a u16 zero, u32 tgId and u32 tcId. The kinds are 1
keyGen, 2 sigGen, 3 sigVer, 4 key check and 5 HMAC_DRBG. Each field is a u32 length, then its octets. FIELDS gives
the eight fields of ML-DSA in their order. DRBG_FIELDS gives the ten of HMAC_DRBG, and SLHDSA_FIELDS the nine of
SLH-DSA.

An HMAC_DRBG record puts its source in the set octet: 0 for ACVP and 1 for CAVP. Its form octet is 1 with
prediction resistance.

The form and hash numbers are those of mldsa.h and pqc_prehash.h. A key check with a seed compares the expanded key
of the seed with sk. A key check with no seed checks the parts of sk, and gives pk when they agree.

    python -I tools/crypto/acvp_vectors.py [--offline]

This tool uses the standard library and the curl program alone. Run it with -I. Then no file of the downloads can come
in as a module.
"""

import argparse
import base64
import io
import hashlib
import json
import os
import struct
import subprocess
import sys
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
OUT = os.path.join(ROOT, "build", "acvp")
PIN = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
URL = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/{pin}/gen-val/json-files/{name}/internalProjection.json"
FILES = {
    "ML-DSA-keyGen-FIPS204": "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c",
    "ML-DSA-sigGen-FIPS204": "ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6",
    "ML-DSA-sigVer-FIPS204": "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a",
    "hmacDRBG-1.0": "90cfa4ae600b3ea803348851638002f301a58a8ae983dd16ab9e0183b1e74e94",
    "SLH-DSA-keyGen-FIPS205": "37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592",
    "SLH-DSA-sigGen-FIPS205": "88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347",
    "SLH-DSA-sigVer-FIPS205": "fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0",
}
# The CAVP DRBG vectors of SP 800-90A. ACVP gives each input at full length only. These also give an empty
# personalization string and an empty additional input, and a run with no reseed.
CAVP_DRBG_URL = (
    "https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/drbg/"
    "drbgtestvectors.zip"
)
CAVP_DRBG_SHA256 = "5f7e5658ebd5b4e6785a7b12fa32333511d2acc2f2d9c5ae1ffa16b699377769"

RFC9881_URL = "https://www.rfc-editor.org/rfc/rfc9881.txt"
RFC9881_SHA256 = "20ae3b519bc69e32989fa6e625ab8746453eddf457e20ddbfd79d841a44237a2"
BASE64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
# The content octets of the OID 2.16.840.1.101.3.4.3, with no tag and no length. id-ml-dsa-44 adds 0x11 (RFC 9881).
MLDSA_OID_HEAD = bytes((0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03))

MAGIC = b"PCACVP01"
KIND_KEYGEN = 1
KIND_SIGGEN = 2
KIND_SIGVER = 3
KIND_KEYCHECK = 4
MLDSA_SETS = {"ML-DSA-44": 0, "ML-DSA-65": 1, "ML-DSA-87": 2}
FORM_PURE = 0
FORM_PREHASH = 1
FORM_INTERNAL = 2
FORM_MU = 3
HASHES = {
    "none": 0,
    "SHA2-224": 1,
    "SHA2-256": 2,
    "SHA2-384": 3,
    "SHA2-512": 4,
    "SHA2-512/224": 5,
    "SHA2-512/256": 6,
    "SHA3-224": 7,
    "SHA3-256": 8,
    "SHA3-384": 9,
    "SHA3-512": 10,
    "SHAKE-128": 11,
    "SHAKE-256": 12,
}
FIELDS = ("seed", "pk", "sk", "msg", "ctx", "mu", "rnd", "sig")
KIND_DRBG = 5
# One HMAC_DRBG case: instantiate, an optional reseed, then two generates. With prediction resistance, each generate
# reseeds first from its own entropy input and its additional input. The second output must equal the returned bits.
DRBG_FIELDS = (
    "entropy",
    "nonce",
    "personalization",
    "reseed_entropy",
    "reseed_additional",
    "first_additional",
    "first_entropy",
    "second_additional",
    "second_entropy",
    "returned",
)
DRBG_SOURCE_ACVP = 0
DRBG_SOURCE_CAVP = 1
# The sets of slhdsa.h, in its order.
SLHDSA_SETS = {
    "SLH-DSA-" + family + "-" + size: index
    for index, (family, size) in enumerate(
        (family, size) for family in ("SHA2", "SHAKE") for size in ("128s", "128f", "192s", "192f", "256s", "256f")
    )
}
SLHDSA_FIELDS = ("sk_seed", "sk_prf", "pk_seed", "pk", "sk", "msg", "ctx", "rnd", "sig")


def pinned(url, digest, path, offline):
    """The octets at @p url, which must have the SHA-256 @p digest. A local copy at @p path with that SHA-256 stands
    for the download."""
    if os.path.isfile(path):
        with open(path, "rb") as handle:
            data = handle.read()
        if hashlib.sha256(data).hexdigest() == digest:
            return data
    if offline:
        sys.exit(f"acvp_vectors: {path} is missing or wrong, and --offline forbids the download")
    # csrc.nist.gov refuses urllib with 403, and gives the archive to curl. The SHA-256 below checks the octets.
    data = subprocess.run(["curl", "-sSfL", "--max-time", "300", url], capture_output=True, check=True).stdout
    found = hashlib.sha256(data).hexdigest()
    if found != digest:
        sys.exit(f"acvp_vectors: {url} has SHA-256 {found}, and this tool pins {digest}")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    return data


def fetch(name, offline):
    """The octets of one ACVP file at PIN."""
    return pinned(URL.format(pin=PIN, name=name), FILES[name], os.path.join(OUT, "json", name + ".json"), offline)


def record(kind, head, fields, names=FIELDS):
    """One record: the head octets, then each field of @p names with its length."""
    parts = [struct.pack("<BBBBBBHII", kind, *head)]
    for key in names:
        value = bytes.fromhex(fields.get(key, ""))
        parts.append(struct.pack("<I", len(value)) + value)
    body = b"".join(parts)
    return struct.pack("<I", len(body)) + body


def mldsa_form(group):
    """The form of mldsa.h for one test group."""
    if group.get("signatureInterface") == "internal":
        if group.get("externalMu"):
            return FORM_MU
        return FORM_INTERNAL
    if group.get("preHash") == "preHash":
        return FORM_PREHASH
    return FORM_PURE


def mldsa_records(keygen, siggen, sigver):
    """Every case of the three ML-DSA files, as records."""
    out = []
    for group in keygen["testGroups"]:
        for case in group["tests"]:
            head = (MLDSA_SETS[group["parameterSet"]], 0, 0, 1, 0, 0, group["tgId"], case["tcId"])
            out.append(record(KIND_KEYGEN, head, {"seed": case["seed"], "pk": case["pk"], "sk": case["sk"]}))
    for kind, data in ((KIND_SIGGEN, siggen), (KIND_SIGVER, sigver)):
        for group in data["testGroups"]:
            form = mldsa_form(group)
            deterministic = 1 if group.get("deterministic", False) else 0
            for case in group["tests"]:
                expect = 1
                if kind == KIND_SIGVER and not case["testPassed"]:
                    expect = 0
                head = (
                    MLDSA_SETS[group["parameterSet"]],
                    form,
                    HASHES[case.get("hashAlg", "none")],
                    expect,
                    deterministic,
                    0,
                    group["tgId"],
                    case["tcId"],
                )
                fields = {
                    "pk": case.get("pk", ""),
                    "sk": case.get("sk", ""),
                    "msg": case.get("message", ""),
                    "ctx": case.get("context", ""),
                    "mu": case.get("mu", ""),
                    "rnd": case.get("rnd", ""),
                    "sig": case.get("signature", ""),
                }
                out.append(record(kind, head, fields))
    return out


def slhdsa_records(keygen, siggen, sigver):
    """Every case of the three SLH-DSA files, as records with the fields of SLHDSA_FIELDS. The form numbers of slhdsa.h
    are those of mldsa.h for the pure, the pre-hash and the internal forms."""
    out = []
    for group in keygen["testGroups"]:
        for case in group["tests"]:
            head = (SLHDSA_SETS[group["parameterSet"]], 0, 0, 1, 0, 0, group["tgId"], case["tcId"])
            fields = {
                "sk_seed": case["skSeed"],
                "sk_prf": case["skPrf"],
                "pk_seed": case["pkSeed"],
                "pk": case["pk"],
                "sk": case["sk"],
            }
            out.append(record(KIND_KEYGEN, head, fields, SLHDSA_FIELDS))
    for kind, data in ((KIND_SIGGEN, siggen), (KIND_SIGVER, sigver)):
        for group in data["testGroups"]:
            form = mldsa_form(group)
            deterministic = 1 if group.get("deterministic", False) else 0
            for case in group["tests"]:
                expect = 1
                if kind == KIND_SIGVER and not case["testPassed"]:
                    expect = 0
                head = (
                    SLHDSA_SETS[group["parameterSet"]],
                    form,
                    HASHES[case.get("hashAlg", "none")],
                    expect,
                    deterministic,
                    0,
                    group["tgId"],
                    case["tcId"],
                )
                fields = {
                    "pk": case.get("pk", ""),
                    "sk": case.get("sk", ""),
                    "msg": case.get("message", ""),
                    "ctx": case.get("context", ""),
                    "rnd": case.get("additionalRandomness", ""),
                    "sig": case.get("signature", ""),
                }
                out.append(record(kind, head, fields, SLHDSA_FIELDS))
    return out


def rfc_text(offline):
    """The octets of RFC 9881. A local copy with the right SHA-256 stands for the download."""
    path = os.path.join(OUT, "rfc", "rfc9881.txt")
    return pinned(RFC9881_URL, RFC9881_SHA256, path, offline).decode("utf-8-sig")


def pem_blocks(text):
    """(section, label, DER) of each PEM block. A line of a page break is not base64, and drops out."""
    blocks = []
    section = ""
    label = None
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if raw.startswith(("C.", "Appendix")):
            section = raw.split()[0]
        if line.startswith("-----BEGIN "):
            label = line[len("-----BEGIN ") : -len("-----")]
            lines = []
        elif line.startswith("-----END ") and label is not None:
            blocks.append((section, label, base64.b64decode("".join(lines))))
            label = None
        elif label is not None and line and all(c in BASE64 for c in line):
            lines.append(line)
    return blocks


def der(data, at=0):
    """(tag, content start, content end) of the DER element at @p at."""
    tag = data[at]
    length = data[at + 1]
    start = at + 2
    if length & 0x80:
        octets = length & 0x7F
        length = int.from_bytes(data[start : start + octets], "big")
        start += octets
    return tag, start, start + length


def der_children(data, start, end):
    """(tag, element start, content start, content end) of each element in a constructed content."""
    out = []
    at = start
    while at < end:
        tag, content, after = der(data, at)
        out.append((tag, at, content, after))
        at = after
    return out


def mldsa_set_of(alg):
    """The set of an AlgorithmIdentifier of id-ml-dsa-44, 65 or 87, with no parameters (RFC 9881 sec 2)."""
    oid = alg[-1]
    if alg[:-1] != MLDSA_OID_HEAD or oid not in (0x11, 0x12, 0x13):
        sys.exit("acvp_vectors: an RFC 9881 key or certificate names an algorithm other than ML-DSA")
    return oid - 0x11


def spki(data, start, end):
    """(set, pk) of a SubjectPublicKeyInfo content."""
    alg, bits = der_children(data, start, end)
    alg_oid = der_children(data, alg[2], alg[3])[0]
    if bits[0] != 0x03 or data[bits[2]] != 0:
        sys.exit("acvp_vectors: an RFC 9881 public key is not a BIT STRING of whole octets")
    return mldsa_set_of(data[alg_oid[2] : alg_oid[3]]), data[bits[2] + 1 : bits[3]]


def private_key(data):
    """(set, seed, expanded key) of a OneAsymmetricKey. A part that the key does not hold is empty."""
    _, start, end = der(data)
    _, alg, key = der_children(data, start, end)
    alg_oid = der_children(data, alg[2], alg[3])[0]
    set_id = mldsa_set_of(data[alg_oid[2] : alg_oid[3]])
    inner = data[key[2] : key[3]]
    tag, istart, iend = der(inner)
    if tag == 0x80:
        return set_id, inner[istart:iend], b""
    if tag == 0x04:
        return set_id, b"", inner[istart:iend]
    seed, expanded = der_children(inner, istart, iend)
    return set_id, inner[seed[2] : seed[3]], inner[expanded[2] : expanded[3]]


def rfc9881_records(text):
    """The examples of RFC 9881 Appendix C, as records.

    C.1 and C.2: a key generation from the seed 000102...1f gives the expanded key and the public key. The expanded key
    passes the check of its parts. C.3: each self-signed certificate verifies under its own key, with the empty
    context of sec 3. C.4: the first key holds a seed that does not give its expanded key. The other two hold an
    expanded key whose parts disagree.
    """
    seeds, expanded, public, certs, bad = {}, {}, {}, [], []
    for section, label, data in pem_blocks(text):
        if label == "PRIVATE KEY" and section.startswith("C.1."):
            set_id, seed, key = private_key(data)
            if seed:
                seeds.setdefault(set_id, set()).add(seed)
            if key:
                expanded.setdefault(set_id, set()).add(key)
        elif label == "PRIVATE KEY" and section.startswith("C.4"):
            bad.append(private_key(data))
        elif label == "PUBLIC KEY":
            _, start, end = der(data)
            set_id, pk = spki(data, start, end)
            public[set_id] = pk
        elif label == "CERTIFICATE":
            certs.append(data)
    out = []
    for set_id in range(3):
        if seeds.get(set_id) != {bytes(range(32))} or len(expanded.get(set_id, ())) != 1 or set_id not in public:
            sys.exit(f"acvp_vectors: RFC 9881 C.1 or C.2 does not give one seed, one key and one pk of set {set_id}")
        fields = {"seed": bytes(range(32)).hex(), "pk": public[set_id].hex(), "sk": next(iter(expanded[set_id])).hex()}
        out.append(record(KIND_KEYGEN, (set_id, 0, 0, 1, 0, 0, 1, set_id + 1), fields))
        out.append(
            record(KIND_KEYCHECK, (set_id, 0, 0, 1, 0, 0, 1, set_id + 1), {"pk": fields["pk"], "sk": fields["sk"]})
        )
    for index, cert in enumerate(certs):
        _, start, end = der(cert)
        tbs, _, bits = der_children(cert, start, end)
        fields_tbs = der_children(cert, tbs[2], tbs[3])
        set_id, pk = spki(cert, fields_tbs[6][2], fields_tbs[6][3])
        if cert[bits[2]] != 0:
            sys.exit("acvp_vectors: an RFC 9881 signature is not a BIT STRING of whole octets")
        fields = {"pk": pk.hex(), "msg": cert[tbs[1] : tbs[3]].hex(), "sig": cert[bits[2] + 1 : bits[3]].hex()}
        out.append(record(KIND_SIGVER, (set_id, FORM_PURE, 0, 1, 0, 0, 3, index + 1), fields))
    if len(certs) != 3 or len(bad) != 3:
        sys.exit("acvp_vectors: RFC 9881 C.3 and C.4 do not give three certificates and three bad keys")
    for index, (set_id, seed, key) in enumerate(bad):
        out.append(record(KIND_KEYCHECK, (set_id, 0, 0, 0, 0, 0, 4, index + 1), {"seed": seed.hex(), "sk": key.hex()}))
    return out


def drbg_acvp_records(data):
    """The SHA2-512 cases of the ACVP HMAC_DRBG file, as records."""
    out = []
    for group in data["testGroups"]:
        if group["mode"] != "SHA2-512":
            continue
        resistance = 1 if group["predResistance"] else 0
        for case in group["tests"]:
            fields = {
                "entropy": case["entropyInput"],
                "nonce": case["nonce"],
                "personalization": case["persoString"],
                "returned": case["returnedBits"],
            }
            steps = case["otherInput"]
            uses = [step["intendedUse"] for step in steps]
            if uses == ["reSeed", "generate", "generate"]:
                fields["reseed_entropy"] = steps[0]["entropyInput"]
                fields["reseed_additional"] = steps[0]["additionalInput"]
                steps = steps[1:]
            elif uses != ["generate", "generate"]:
                sys.exit(
                    f"acvp_vectors: HMAC_DRBG tcId {case['tcId']} has the steps {uses}, which this tool cannot run"
                )
            for name, step in zip(("first", "second"), steps):
                if not resistance and step["entropyInput"]:
                    sys.exit(f"acvp_vectors: HMAC_DRBG tcId {case['tcId']} gives entropy to a generate step")
                fields[name + "_additional"] = step["additionalInput"]
                fields[name + "_entropy"] = step["entropyInput"]
            head = (DRBG_SOURCE_ACVP, resistance, HASHES["SHA2-512"], 1, 0, 0, group["tgId"], case["tcId"])
            out.append(record(KIND_DRBG, head, fields, DRBG_FIELDS))
    return out


def cavp_cases(text):
    """Each case of one CAVP response file: its section number, its section parameters, and its values by key."""
    section, params, case = 0, {}, None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            if case:
                yield case
                case = None
            body = line[1:-1]
            if "=" in body:
                key, value = (part.strip() for part in body.split("=", 1))
                params[key] = value
            else:
                section += 1
                params = {"mode": body}
        elif "=" in line:
            key, value = (part.strip() for part in line.split("=", 1))
            if key == "COUNT":
                if case:
                    yield case
                case = (section, dict(params), {"COUNT": [value]})
            elif case:
                case[2].setdefault(key, []).append(value)
    if case:
        yield case


def drbg_cavp_records(archive):
    """The SHA-512 cases of HMAC_DRBG.rsp in the three CAVP archives, as records."""
    out = []
    outer = zipfile.ZipFile(io.BytesIO(archive))
    for index, name in enumerate(sorted(outer.namelist())):
        inner = zipfile.ZipFile(io.BytesIO(outer.read(name)))
        member = next(item for item in inner.namelist() if item.endswith("HMAC_DRBG.rsp"))
        for section, params, values in cavp_cases(inner.read(member).decode("ascii")):
            if params["mode"] != "SHA-512":
                continue
            resistance = 1 if params["PredictionResistance"] == "True" else 0
            additional = values["AdditionalInput"]
            entropy = values.get("EntropyInputPR", ["", ""])
            fields = {
                "entropy": values["EntropyInput"][0],
                "nonce": values["Nonce"][0],
                "personalization": values["PersonalizationString"][0],
                "reseed_entropy": values.get("EntropyInputReseed", [""])[0],
                "reseed_additional": values.get("AdditionalInputReseed", [""])[0],
                "first_additional": additional[0],
                "first_entropy": entropy[0],
                "second_additional": additional[1],
                "second_entropy": entropy[1],
                "returned": values["ReturnedBits"][0],
            }
            head = (DRBG_SOURCE_CAVP, resistance, HASHES["SHA2-512"], 1, 0, 0, index * 100 + section)
            out.append(record(KIND_DRBG, head + (int(values["COUNT"][0]),), fields, DRBG_FIELDS))
    return out


def write(name, records):
    path = os.path.join(OUT, name)
    with open(path, "wb") as handle:
        handle.write(MAGIC + struct.pack("<I", len(records)))
        for one in records:
            handle.write(one)
    print(f"acvp_vectors: {len(records)} records in {os.path.relpath(path, ROOT)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--offline", action="store_true", help="use the local copies, and fail when one is wrong")
    args = parser.parse_args()
    files = {name: json.loads(fetch(name, args.offline)) for name in FILES}
    write(
        "mldsa.bin",
        mldsa_records(files["ML-DSA-keyGen-FIPS204"], files["ML-DSA-sigGen-FIPS204"], files["ML-DSA-sigVer-FIPS204"]),
    )
    write("mldsa_rfc9881.bin", rfc9881_records(rfc_text(args.offline)))
    archive = pinned(CAVP_DRBG_URL, CAVP_DRBG_SHA256, os.path.join(OUT, "cavp", "drbgtestvectors.zip"), args.offline)
    write("hmac_drbg.bin", drbg_acvp_records(files["hmacDRBG-1.0"]) + drbg_cavp_records(archive))
    write(
        "slhdsa.bin",
        slhdsa_records(
            files["SLH-DSA-keyGen-FIPS205"], files["SLH-DSA-sigGen-FIPS205"], files["SLH-DSA-sigVer-FIPS205"]
        ),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
