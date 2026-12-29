#!/usr/bin/env python3
# ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Writes the frames of a Wi-Fi key exchange that the suite test_rsn reads.

    python tools/crypto/gen_rsn_vectors.py [--check]

The script is the access point. It does not call the library. IEEE Std 802.11-2020 sec 12.7 gives the frames. Python
gives PBKDF2 and HMAC. The key wrap of RFC 3394 is here, and the script checks it against the published vectors before
it writes.

Each nonce and each key has a fixed value. Thus a second run gives the same file. With --check, the script writes
nothing, and it fails where the file differs.
"""

import hashlib
import hmac
import itertools
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
OUT = os.path.join(ROOT, "test", "unit", "src", "network_drivers", "datalink", "rsn", "test_rsn", "rsn_vectors.h")

NAME = b"ProtoCore test"
PASSWORD = b"correct horse 42"  # NOSONAR(S2068) the public input of a test vector
STATION = bytes.fromhex("0200000000a1")
POINT = bytes.fromhex("0200000000b2")
SUITE = b"\x00\x0f\xac"
STATION_ELEMENT = bytes.fromhex("30140100000fac040100000fac040100000fac020000")
# The access point can do more than the station uses: its capabilities have a value, and a second method is in its list.
POINT_ELEMENT = bytes.fromhex("30180100000fac040100000fac040200000fac02000fac068c00")


def pattern(first, step, count):
    return bytes((first + step * at) & 0xFF for at in range(count))


STATION_NONCE = pattern(0x11, 7, 32)
POINT_NONCE = pattern(0xE3, 5, 32)
GROUP_KEY = pattern(0x40, 3, 16)
NEXT_GROUP_KEY = pattern(0x91, 11, 16)
RECEIVE_COUNT = bytes.fromhex("0a0b0c0d0e0f")


def product(left, right):
    """The product of two octets in the field of FIPS 197 sec 4.2."""
    out = 0
    while right:
        out ^= left if right & 1 else 0
        left = (left << 1) ^ (0x11B if left & 0x80 else 0)
        right >>= 1
    return out


def substitution():
    """The S-box of FIPS 197 sec 5.1.1, from its definition."""
    box = []
    for octet in range(256):
        inverse = next((other for other in range(256) if product(octet, other) == 1), 0)
        turned = inverse
        for bits in range(1, 5):
            turned ^= ((inverse << bits) | (inverse >> (8 - bits))) & 0xFF
        box.append(turned ^ 0x63)
    return box


BOX = substitution()


def encrypt_block(key, block):
    """AES-128 of FIPS 197 sec 5.1."""
    words = [list(key[at : at + 4]) for at in range(0, 16, 4)]
    constant = 1
    for at in range(4, 44):
        word = list(words[at - 1])
        if at % 4 == 0:
            word = [BOX[octet] for octet in word[1:] + word[:1]]
            word[0] ^= constant
            constant = product(constant, 2)
        words.append([left ^ right for left, right in zip(words[at - 4], word)])
    keys = [list(itertools.chain.from_iterable(words[at : at + 4])) for at in range(0, 44, 4)]
    state = [left ^ right for left, right in zip(block, keys[0])]
    for number in range(1, 11):
        state = [BOX[state[(at + 4 * (at % 4)) % 16]] for at in range(16)]
        if number < 10:
            state = [
                product(state[at], 2)
                ^ product(state[at - at % 4 + (at + 1) % 4], 3)
                ^ state[at - at % 4 + (at + 2) % 4]
                ^ state[at - at % 4 + (at + 3) % 4]
                for at in range(16)
            ]
        state = [left ^ right for left, right in zip(state, keys[number])]
    return bytes(state)


def wrap(key, plain):
    """The AES key wrap of RFC 3394 sec 2.2.1."""
    register = b"\xa6" * 8
    halves = [plain[at : at + 8] for at in range(0, len(plain), 8)]
    for step in range(6 * len(halves)):
        at = step % len(halves)
        block = encrypt_block(key, register + halves[at])
        register = (int.from_bytes(block[:8], "big") ^ (step + 1)).to_bytes(8, "big")
        halves[at] = block[8:]
    return register + b"".join(halves)


def check_the_cipher():
    """FIPS 197 sec C.1 and RFC 3394 sec 4.1 publish these."""
    key = bytes(range(16))
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    if encrypt_block(key, plain).hex() != "69c4e0d86a7b0430d8cdb78070b4c55a":
        raise SystemExit("the cipher does not give the vector of FIPS 197")
    if wrap(key, plain).hex() != "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5":
        raise SystemExit("the wrap does not give the vector of RFC 3394")


def pairwise_key(pmk):
    """PRF-384 of sec 12.7.1.2 over the data of sec 12.7.1.3."""
    data = min(STATION, POINT) + max(STATION, POINT)
    data += min(STATION_NONCE, POINT_NONCE) + max(STATION_NONCE, POINT_NONCE)
    out = b""
    for count in range(3):
        block = b"Pairwise key expansion\0" + data + bytes([count])
        out += hmac.new(pmk, block, hashlib.sha1).digest()  # NOSONAR(S4790) sec 12.7.1.2 names SHA-1
    return out[:48]


def frame(info, key_length, replay, nonce, receive_count, data, confirm, version=2):
    """An EAPOL-Key frame of sec 12.7.2, with its integrity code where @p confirm is a key."""
    body = b"\x02" + info.to_bytes(2, "big") + key_length.to_bytes(2, "big") + replay.to_bytes(8, "big")
    body += nonce + bytes(16) + receive_count.ljust(8, b"\0") + bytes(8)
    tail = len(data).to_bytes(2, "big") + data
    head = bytes([version, 3]) + (len(body) + 16 + len(tail)).to_bytes(2, "big")
    code = bytes(16)
    if confirm:
        code = hmac.new(confirm, head + body + code + tail, hashlib.sha1).digest()[:16]
    return head + body + code + tail


def key_data(*entries):
    """The entries with the padding of sec 12.7.2 to a multiple of 8 octets."""
    plain = b"".join(entries)
    if len(plain) % 8 or len(plain) < 16:
        plain += b"\xdd"
        plain = plain.ljust(max(16, (len(plain) + 7) // 8 * 8), b"\0")
    return plain


def group_entry(index, key):
    return b"\xdd" + bytes([6 + len(key)]) + SUITE + b"\x01" + bytes([index, 0]) + key


def vectors():
    # IEEE Std 802.11-2020 sec J.4.1 sets the network name as the salt, and 4096 iterations
    pmk = hashlib.pbkdf2_hmac("sha1", PASSWORD, NAME, 4096, 32)  # NOSONAR(S2053, S5344) sec J.4.1
    keys = pairwise_key(pmk)
    confirm, encrypt = keys[:16], keys[16:32]
    third = key_data(POINT_ELEMENT, group_entry(1, GROUP_KEY))
    weaker = key_data(POINT_ELEMENT[:-2] + b"\0\0", group_entry(1, GROUP_KEY))
    two = key_data(POINT_ELEMENT, group_entry(1, GROUP_KEY), group_entry(2, NEXT_GROUP_KEY))
    lacks_group = key_data(POINT_ELEMENT)
    lacks_element = key_data(group_entry(1, GROUP_KEY))
    zero_index = key_data(POINT_ELEMENT, group_entry(0, GROUP_KEY))
    short_entry = key_data(POINT_ELEMENT, group_entry(1, GROUP_KEY[:8]))
    past_the_end = POINT_ELEMENT + b"\xdd\x40" + bytes(4)
    none = bytes(32)

    def message3(replay, data, nonce=POINT_NONCE, length=16):
        return frame(0x13CA, length, replay, nonce, RECEIVE_COUNT, wrap(encrypt, data), confirm)

    def group1(replay, index, key):
        return frame(0x1382, 16, replay, none, RECEIVE_COUNT, wrap(encrypt, key_data(group_entry(index, key))), confirm)

    return [
        ("RSN_V_NAME", NAME),
        ("RSN_V_PMK", pmk),
        ("RSN_V_STATION", STATION),
        ("RSN_V_POINT", POINT),
        ("RSN_V_STATION_ELEMENT", STATION_ELEMENT),
        ("RSN_V_POINT_ELEMENT", POINT_ELEMENT),
        ("RSN_V_STATION_NONCE", STATION_NONCE),
        ("RSN_V_KEYS", keys),
        ("RSN_V_GROUP_KEY", GROUP_KEY),
        ("RSN_V_NEXT_GROUP_KEY", NEXT_GROUP_KEY),
        ("RSN_V_RECEIVE_COUNT", RECEIVE_COUNT),
        ("RSN_V_MESSAGE_1", frame(0x008A, 16, 1, POINT_NONCE, b"", b"", None)),
        ("RSN_V_MESSAGE_2", frame(0x010A, 0, 1, STATION_NONCE, b"", STATION_ELEMENT, confirm, 1)),
        ("RSN_V_MESSAGE_3", message3(2, third)),
        ("RSN_V_MESSAGE_3_AGAIN", message3(3, third)),
        ("RSN_V_MESSAGE_4", frame(0x030A, 0, 2, none, b"", b"", confirm, 1)),
        ("RSN_V_MESSAGE_4_AGAIN", frame(0x030A, 0, 3, none, b"", b"", confirm, 1)),
        ("RSN_V_GROUP_1", group1(4, 2, NEXT_GROUP_KEY)),
        ("RSN_V_GROUP_1_AGAIN", group1(5, 2, NEXT_GROUP_KEY)),
        ("RSN_V_GROUP_2", frame(0x0302, 0, 4, none, b"", b"", confirm, 1)),
        ("RSN_V_WEAKER_ELEMENT", message3(2, weaker)),
        ("RSN_V_TWO_GROUP_KEYS", message3(2, two)),
        ("RSN_V_NO_GROUP_KEY", message3(2, lacks_group)),
        ("RSN_V_NO_ELEMENT", message3(2, lacks_element)),
        ("RSN_V_ZERO_INDEX", message3(2, zero_index)),
        ("RSN_V_SHORT_GROUP_KEY", message3(2, short_entry)),
        ("RSN_V_ENTRY_PAST_THE_END", message3(2, past_the_end)),
        ("RSN_V_OTHER_NONCE", message3(2, third, nonce=bytes(32))),
        ("RSN_V_OTHER_LENGTH", message3(2, third, length=32)),
        ("RSN_V_WRONG_WRAP", frame(0x13CA, 16, 2, POINT_NONCE, b"", wrap(confirm, third), confirm)),
        ("RSN_V_GROUP_WRONG_WRAP", frame(0x1382, 16, 4, none, b"", wrap(confirm, third), confirm)),
    ]


def version():
    """The version of library.properties. The first line of a file names the release that changed it last."""
    with open(os.path.join(ROOT, "library.properties"), encoding="utf-8") as source:
        return re.search(r"^version=(\S+)", source.read(), re.MULTILINE)[1]


def render():
    lines = [
        "// ProtoCore v" + version() + " - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>",
        "// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception",
        "",
        "/**",
        " * @file rsn_vectors.h",
        " * @brief The frames of a Wi-Fi key exchange. tools/crypto/gen_rsn_vectors.py writes this file.",
        " */",
        "",
        "#ifndef PROTOCORE_TEST_RSN_VECTORS_H",
        "#define PROTOCORE_TEST_RSN_VECTORS_H",
        "",
        '#include "embed_types.h"',
        "",
        "// clang-format off",
        '#define RSN_V_PASSWORD "%s"' % PASSWORD.decode(),
    ]
    for name, value in vectors():
        lines.append("static const embed_u8 %s[%d] = {" % (name, len(value)))
        for at in range(0, len(value), 16):
            lines.append("    " + ", ".join("0x%02X" % octet for octet in value[at : at + 16]) + ",")
        lines.append("};")
    lines += ["// clang-format on", "", "#endif // PROTOCORE_TEST_RSN_VECTORS_H", ""]
    return "\n".join(lines)


def without_version(text):
    """@p text with no version in its first line. A new release does not change the frames."""
    return re.sub(r"\A// ProtoCore v\S+", "// ProtoCore", text)


def main(argv):
    check_the_cipher()
    text = render()
    if "--check" in argv:
        with open(OUT, encoding="utf-8") as source:
            same = without_version(source.read()) == without_version(text)
        print("gen_rsn_vectors: %s" % ("OK" if same else "the file differs"))
        return 0 if same else 1
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as target:
        target.write(text)
    print("wrote " + os.path.relpath(OUT, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
