#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""The proof of the fuzz job: the replay of the corpus stops at a parser that reads past its message.

The defect goes into the parser of a DNS query, which then reads one octet behind the message. The replay must stop with
the report of the address sanitizer. It must pass before the defect. The file then has its text again.

    python -m tools.ci_tooling.check.prove_fuzz build/fuzz build/corpus
"""

import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
SOURCE = "src/network_drivers/application/dns/dns_server/dns_server.c"
PROGRAM = "env/native_fuzz_messages"
ANCHOR = "void protocore_dns_server_build_response(const embed_u8 *work)\n{\n"
DEFECT = "    static volatile embed_u8 planted;\n    planted = DnsServerV.msg.query[DnsServerV.msg.qlen];\n"


def replay(build, corpus):
    """The exit code and the output of the replay, after a new build."""
    made = subprocess.run(["ninja", "-C", build, PROGRAM], stdin=subprocess.DEVNULL, capture_output=True, check=False)
    if made.returncode != 0:
        raise SystemExit("the harness does not build:\n" + made.stdout.decode("utf-8", "replace")[-1500:])
    done = subprocess.run(
        [os.path.join(build, PROGRAM), "-runs=0", "-max_len=2049", corpus],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    return done.returncode, done.stdout.decode("utf-8", "replace")


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    build, corpus = (os.path.abspath(one) for one in argv)
    path = os.path.join(ROOT, *SOURCE.split("/"))
    with open(path, encoding="utf-8", newline="") as handle:
        text = handle.read()
    if text.count(ANCHOR) != 1:
        raise SystemExit(f"{SOURCE} does not have the place of the defect one time")
    code, said = replay(build, corpus)
    if code != 0:
        raise SystemExit("the replay does not pass with no defect:\n" + said[-1500:])
    try:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text.replace(ANCHOR, ANCHOR + DEFECT))
        code, said = replay(build, corpus)
    finally:
        with open(path, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
    found = code != 0 and "AddressSanitizer" in said
    print("found  a read past the message" if found else "MISSED a read past the message")
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
