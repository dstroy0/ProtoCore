#!/usr/bin/env python3
# ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""No file of the tree has a secret: a private key, a token of a service, a password, or a file that holds one.

The rules are those of the file secrets_scan of idemIP. This file reads this tree with them.

Some values look like a secret and are none, such as an example password of a document. The file secrets_known.txt has
them. Each line has a file, the count of its values and the reason. A file with another count fails. An entry with no use
fails too.

    python -m tools.ci_tooling.check.check_secrets
"""

import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
KNOWN = os.path.join(HERE, "secrets_known.txt")
PLACEHOLDER = "YOUR_PASSWORD"  # what each example has in the place of a password
DOCUMENTS = "docs/learn/"  # the texts of the RFCs, which print keys and tokens as examples
sys.path.insert(0, os.path.join(ROOT, "deps", "idemIP", "tools", "dev_env"))

try:
    import secrets_scan
except ImportError as absent:
    raise SystemExit("check_secrets: deps/idemIP is empty. Run: git submodule update --init") from absent


def read_known(path):
    """The files with known values, and the count of each one."""
    known = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if line.strip() and not line.startswith("#"):
                name, count, reason = line.split(None, 2)
                if not reason.strip():
                    raise SystemExit(f"{name}: the entry has no reason")
                known[name] = int(count)
    return known


def scan(root):
    """What the rules find in each file of the tree @p root."""
    secrets_scan.ROOT = root
    found, names = collections.defaultdict(list), secrets_scan.files()
    for name in names:
        if name.startswith(DOCUMENTS):
            continue
        with open(os.path.join(root, name), encoding="utf-8", errors="replace") as handle:
            lines = secrets_scan.found_in(name, handle.read().replace(PLACEHOLDER, ""))
        if lines:
            found[name] = lines
    return names, found


def problems(names, found, known):
    """Each finding that is not known, and each entry that does not agree with the tree."""
    out = []
    if not any(name.startswith("src/") and name.endswith(".c") for name in names):
        out.append("there is no source to read")
    for name, lines in sorted(found.items()):
        if len(lines) != known.get(name, 0):
            out += lines + ([f"{name}: {len(lines)} values, and the list has {known[name]}"] if name in known else [])
    out += [f"{name}: the list has it, and no rule finds a value there" for name in known if name not in found]
    return out


def main():
    names, found = scan(ROOT)
    out = problems(names, found, read_known(KNOWN))
    for one in out:
        print(one)
    print(f"check_secrets: {len(names)} files, {len(out)} problems")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main())
