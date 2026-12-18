#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Generate the README feature/codec tables from docs/FEATURES.md.

docs/FEATURES.md is the single source of truth: every feature is a `## Name`
heading, an optional `` `PROTOCORE_ENABLE_*` `` flag line, and a description
paragraph. This script reads those entries. It writes a summary of them, with
a row for each OSI layer, into the marked region of README.md and docs/README.md.
Each row links to the FEATURES.md anchors.

Run from the repo root:
    python -m tools.ci_tooling.generate.gen_feature_tables            # rewrite the tables
    python -m tools.ci_tooling.generate.gen_feature_tables --check    # CI: fail if stale

A generator writes the tables. Thus they always agree with FEATURES.md. A grid
that a person keeps can lose features, and no check reports it.
"""

import os
import re
import sys


from tools.ci_tooling.lib import feature_taxonomy as tax
from tools.ci_tooling.lib.feature_taxonomy import (
    APPLICATION_LAYER,
    CATEGORY_MEMBERS,
    LAYER_MEMBERS,
    LAYER_ORDER,
    github_anchor,
    html_escape,
    layer_of,
)

from tools.ci_tooling.lib import doc_region as dr

FEATURES_MD_NAME = "FEATURES.md"

ROOT = dr.repo_root(__file__)
FEATURES_MD = os.path.join(ROOT, "docs", FEATURES_MD_NAME)
CONFIG_H = os.path.join(ROOT, "src", "protocore_config.h")

# Internal derived flags. Other flags set them, and a user does not turn them on. Thus they
# get no FEATURES.md entry of their own. Each other PROTOCORE_ENABLE_* must have an entry.
# The coverage guard below fails CI when one does not. Without it, a group of new features
# can stay out of the feature grid, and nothing reports it.
INTERNAL_FLAGS = {
    "PROTOCORE_ENABLE_STREAM_BODY",  # = OTA || UPLOAD || WEBDAV (shared parser machinery)
}

COLUMNS = 5


# Where each target file's links to FEATURES.md point.
TARGETS = {
    os.path.join(ROOT, "README.md"): "docs/FEATURES.md",
    os.path.join(ROOT, "docs", "README.md"): FEATURES_MD_NAME,
}


def render_table(title, rows, link_prefix):
    """Render one HTML table, uniform in width across every table and left-justified.

    The Markdown renderer of GitHub keeps no stylesheet. It keeps only presentational
    attributes. Thus the HTML itself must give equal, aligned columns. Each table is
    `width="100%"`, and each cell is a fixed `width="20%"` (COLUMNS = 5, equal fifths).

    Empty cells fill the short last row. Then all five columns align, and the last cells do not
    become wider. Cells are `align="left"`, and thus the flags make a left-aligned grid.

    On the docs site, the `feature-table` class and the `td:empty` rule of docs/custom.css hide
    the empty cells and set the colors of the borders.
    """
    colw = f"{100 // COLUMNS}%"
    out = [
        '<table class="feature-table" width="100%">',
        f'<thead><tr><th colspan="{COLUMNS}" align="left">{html_escape(title)}</th></tr></thead>',
        "<tbody>",
    ]
    for r in range(0, len(rows), COLUMNS):
        chunk = rows[r : r + COLUMNS]
        out.append("<tr>")
        for name, desc in chunk:
            href = f"{link_prefix}#{github_anchor(name)}"
            out.append(
                f'  <td align="left" width="{colw}"><a href="{html_escape(href)}"'
                f' title="{html_escape(desc)}">{html_escape(name)}</a></td>'
            )
        for _ in range(COLUMNS - len(chunk)):  # pad so every table keeps five aligned columns
            out.append(f'  <td align="left" width="{colw}"></td>')
        out.append("</tr>")
    out += ["</tbody>", "</table>"]
    return "\n".join(out)


def build_block(link_prefix):
    entries = [(e["name"], e["desc"]) for e in tax.parse_features(FEATURES_MD)]
    # Validate the layer map. A heading with a new name, or with no entry, then stops the run.
    known = {e[0] for e in entries}
    mapped = set().union(*LAYER_MEMBERS.values())
    missing = mapped - known
    if missing:
        raise SystemExit(f"LAYER_MEMBERS headings not found in FEATURES.md: {sorted(missing)}")
    # Validate the L7 category map the same way. Each heading in it must exist, and it must be an
    # application-layer feature. A heading in a lower layer must not also have a category.
    cat_mapped = set().union(*CATEGORY_MEMBERS.values())
    cat_missing = cat_mapped - known
    if cat_missing:
        raise SystemExit(f"CATEGORY_MEMBERS headings not found in FEATURES.md: {sorted(cat_missing)}")
    cat_wrong_layer = {n for n in cat_mapped if layer_of(n) != APPLICATION_LAYER}
    if cat_wrong_layer:
        raise SystemExit(f"CATEGORY_MEMBERS entries are not Application-layer features: {sorted(cat_wrong_layer)}")

    by_layer = {layer: [] for layer in LAYER_ORDER}
    for name, desc in entries:
        by_layer[layer_of(name)].append((name, desc))

    # This block is a summary, and it does not list each feature. A table of each feature, with
    # each description in a title= attribute, is more than half of the README. The full set is one
    # click away on the docs site. That page has a search and the same groups. docs/FEATURES.md is
    # the source of both.
    total = len(entries)
    # link_prefix is the path TO FEATURES.md: "docs/FEATURES.md" from the repo root, and
    # "FEATURES.md" from inside docs/. The two targets are at different depths. Thus the directory
    # of the diagrams comes from link_prefix, and the code does not assume it.
    docs_dir = link_prefix[: -len(FEATURES_MD_NAME)]
    rows = []
    for layer in LAYER_ORDER:
        names = sorted(by_layer[layer], key=lambda e: e[0].lower())
        if not names:
            continue
        sample = ", ".join(n for n, _ in names[:4])
        rows.append(f"| **{layer}** | {len(names)} | {sample}{', …' if len(names) > 4 else ''} |")

    return "\n".join(
        [
            f"**{total} features**, each one a `PROTOCORE_ENABLE_*` flag of the build that is off until you ask"
            " for it. Core HTTP/1.1 parsing, routing, middleware, JSON, templates and chunked responses are"
            " always on, and they are not flags.",
            "",
            '<a href="https://dstroy0.github.io/ProtoCore/features.html" title="Browse every feature">',
            '  <img alt="Feature map: the OSI stack and the feature groups on each layer"'
            f' src="{docs_dir}diagrams/features_map.svg" width="100%">',
            "</a>",
            "",
            "| Layer | Features | For example |",
            "| --- | --- | --- |",
            *rows,
            "",
            "**[Browse all of them →](https://dstroy0.github.io/ProtoCore/features.html)**: a filter, a group"
            f" for each layer and one line for each feature. The full descriptions are in [FEATURES.md]({link_prefix})."
            " Both pages come from it, and thus they cannot drift.",
        ]
    )


def check_flag_coverage():
    """Fail if a PROTOCORE_ENABLE_* flag in the config header has no FEATURES.md entry
    (excluding the internal derived flags). Guards against a shipped feature silently
    never reaching the feature grid."""
    with open(CONFIG_H, "r", encoding="utf-8") as fh:
        cfg = fh.read()
    with open(FEATURES_MD, "r", encoding="utf-8") as fh:
        feat = fh.read()
    defined = set(re.findall(r"^#define (PROTOCORE_ENABLE_[A-Z0-9_]+) 0", cfg, re.M))
    documented = set(re.findall(r"^`(PROTOCORE_ENABLE_[A-Z0-9_]+)`", feat, re.M))
    missing = sorted(defined - documented - INTERNAL_FLAGS)
    if missing:
        raise SystemExit(
            "FEATURES.md is missing entries for these PROTOCORE_ENABLE_* flags "
            "(add a `## Name` section, or list the flag in INTERNAL_FLAGS if it is "
            f"internal): {missing}"
        )


def main():
    check = "--check" in sys.argv[1:]
    check_flag_coverage()
    rc = 0
    for path, prefix in TARGETS.items():
        region = dr.Region(path, "FEATURE TABLES", dr.tool_id(__file__))
        rc |= dr.apply(path, {region: build_block(prefix)}, check=check)
    if rc:
        sys.exit(1)


if __name__ == "__main__":
    main()
