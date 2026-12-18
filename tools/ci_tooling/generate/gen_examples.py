#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Generate the example index in docs/EXAMPLES.md from the examples/ directory.

A person writes the prose (intro, build-and-run, troubleshooting). This script reads `examples/`
and writes the list of each group and the total count. Thus the lists always agree with the tree.
Each group directory becomes a collapsible section with its layer badge and its example count. Its
example directories go into a grid in alphabetical order.

docs-check: quoting
Run from the repo root:
    python -m tools.ci_tooling.generate.gen_examples            # rewrite the index
    python -m tools.ci_tooling.generate.gen_examples --check    # CI: fail if stale
docs-check: end quoting
"""

import os
import sys

from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)
EXAMPLES_DIR = os.path.join(ROOT, "examples")
EXAMPLES_MD = os.path.join(ROOT, "docs", "EXAMPLES.md")

# Each example links to its README by a relative link. On github.com, the README shows in place.
# Doxygen takes examples/**/README.md as input (see docs/Doxyfile), and it turns the same link into
# the page on the site. Each README documents its example directory. This index links the pages
# by OSI-layer group.

REGION = dr.Region(EXAMPLES_MD, "EXAMPLE INDEX", dr.tool_id(__file__))

# Ordered groups: (directory name, heading, badge, one-line description).
#
# The badge is the structural device in the index. Thus it has to be true: the OSI groups
# carry their real layer number, and the three that are not layers say what they actually
# are and not being handed a number to make the set look tidy.
GROUPS = [
    (
        "Foundation",
        "Foundation",
        "CORE",
        "Start here: the lesson path (Basic -> Advanced -> Expert -> Sysadmin -> Configuration). Then the "
        "server architecture examples: the preempt task queue, the lanes and the interface forward:",
    ),
    (
        "Peripherals",
        "Peripherals",
        "HW",
        "Interface hardware on the chip and on added boards: Ethernet (internal + W5500), CAN, Wi-Fi capture and "
        "DMA input:",
    ),
    (
        "Drivers",
        "Drivers",
        "HW",
        "Drivers for external chips over I2C / SPI / UART: sensors, ADC / PWM / current monitors, an RTC, and "
        "gateways for radio modules:",
    ),
    ("L4-Transport", "Transport", "L4", "Connections, encryption and flood defense:"),
    ("L5-Session", "Session", "L5", "Interactive consoles:"),
    ("L6-Presentation", "Presentation", "L6", "The parser, each codec, auth, WebSocket/SSE:"),
    ("L7-Application", "Application", "L7", "Routes, protocols, services and clients:"),
]

# The label of an example in the index. Some folder names are not the names that a reader knows. An acronym takes
# its capitals, and a short form takes its full words.
LABELS = {
    "Cbor": "CBOR",
    "Gpib": "GPIB",
    "Guardrails": "Guard Limits",
    "Mnt": "Mount",
    "Scpi": "SCPI",
    "Stats": "Statistics",
    "Sysadmin": "System Admin",
    "Templating": "Templates",
    "Totp": "TOTP",
    "Umati": "UMATI",
}


def examples_in(group_dir):
    """Return the example dirs under a group (each holds a README.md), sorted alphabetically.

    Alphabetical (case-insensitive) gives a deterministic, filesystem-independent order so the
    CI --check never diverges from a local regen by readdir order.
    """
    path = os.path.join(EXAMPLES_DIR, group_dir)
    names = [
        n
        for n in os.listdir(path)
        if os.path.isdir(os.path.join(path, n)) and os.path.isfile(os.path.join(path, n, "README.md"))
    ]
    return sorted(names, key=str.lower)


def build_index():
    """Return (region body, total example count). Markers are added by dr.apply.

    Each item is an @subpage, not a plain link. Doxygen puts a markdown page at the root of the
    sidebar when no other page claims it. @subpage shows the same link, and it puts the page
    under this index.

    Doxygen reads @subpage only in markdown. Thus the items are markdown inside the HTML wrapper,
    with blank lines around them. The blank lines put Doxygen back into markdown.
    """
    parts = ['<div class="pc-examples">', ""]
    total = 0
    for group_dir, heading, badge, desc in GROUPS:
        names = examples_in(group_dir)
        total += len(names)
        # Foundation is the lesson path, and the one group that a new reader wants open.
        open_attr = " open" if group_dir == "Foundation" else ""
        parts += [
            f"<details{open_attr}>",
            # Plain text with a literal middle dot. Doxygen removes a <span> inside <summary>, and
            # the words then run together.
            f"<summary>{badge} · {heading} · {len(names)} examples</summary>",
            "",
            f'<p class="pc-desc">{desc}</p>',
            "",
        ]
        for n in names:
            # Doxygen's auto id for a markdown page is its path with / replaced by _2.
            # Doxygen keeps the hyphens: examples/L4-Transport/X/README.md is
            # md_examples_2L4-Transport_2X_2README.
            page_id = f"md_examples_2{group_dir}_2{n}_2README"
            parts.append(f'- @subpage {page_id} "{LABELS.get(n, n)}"')
        parts += ["", "</details>", ""]
    parts.append("</div>")
    return "\n".join(parts), total


def main():
    check = "--check" in sys.argv[1:]
    body, total = build_index()

    # The example count also appears in prose OUTSIDE the region. re_sub_once stops the run
    # when that sentence changes, and so the number cannot go stale.
    def patch_count(text):
        return dr.re_sub_once(
            text, r"ships \d+ runnable examples", f"ships {total} runnable examples", "example count in prose"
        )

    return dr.apply(EXAMPLES_MD, {REGION: body}, check=check, transform=patch_count)


if __name__ == "__main__":
    sys.exit(main())
