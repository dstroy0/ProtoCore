#!/usr/bin/env python3
# ProtoCore v2.0.6 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Guard over web_assets.h and web_assets.c, which the documents under src/web_assets/input generate.

The two files carry the version of the library on their first line. Thus a new version changes them also. The Web
Assets workflow runs the same comparison after a push. This guard runs it in `ci.py check`, before the push.

    python -m tools.ci_tooling.check.check_web_assets

The exit status is 0 when both files match the documents, and 1 when one does not.
"""

import sys

from src.web_assets.wizard import build_assets


def main(argv):
    del argv
    _, stale = build_assets.generate(write=False)
    if stale:
        print("check_web_assets: FAIL")
        print("\n".join(f"  {name} does not match src/web_assets/input" for name in stale))
        print("  run: python -m src.web_assets.wizard.build_assets")
        return 1
    print("check_web_assets: OK - web_assets.h and web_assets.c match src/web_assets/input")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
