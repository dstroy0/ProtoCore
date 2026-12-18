#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Generate the reference sections of docs/README.md from their sources.

Each section comes from the code, and thus it cannot drift from the code. The script writes each
section into a marked region:

  FEATURE-FLAGS: each PROTOCORE_ENABLE_* flag, its default and one line, from protocore_config.h.
  CONFIG-OVERRIDES: each tunable #define, its default and its line, from protocore_config.h and
  buffer_sizing.h.
  SOURCE-TREE: an ASCII tree of each library file under src/.
  BUILD-FOOTPRINT: the measured flash and RAM of each feature, from docs/footprints.json.

Run from the repo root:
    python -m tools.ci_tooling.generate.gen_readme_sections            # rewrite the regions
    python -m tools.ci_tooling.generate.gen_readme_sections --check    # CI: fail if stale
"""

import json
import os
import re
import sys

from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)
CONFIG_H = os.path.join(ROOT, "src", "protocore_config.h")
# The tunable constants: the feature flags and the few knobs of the entry point, and the sizes of buffer_sizing.h.
SIZING_H = os.path.join(ROOT, "src", "config", "memory_sizing", "buffer_sizing.h")
SRC_DIR = os.path.join(ROOT, "src")
FOOTPRINTS = os.path.join(ROOT, "docs", "footprints.json")
README = os.path.join(ROOT, "docs", "README.md")

# Constants that are structural, not user-tunable knobs - skip them in the tables.
SKIP_CONSTS = {"PROTOCORE_CONFIG_H"}


# --------------------------------------------------------------------------- parsing


def _doc_brief(cfg, name):
    """First-sentence @brief of the Doxygen comment right before `#ifndef <name>`."""
    m = re.search(r"/\*\*((?:(?!\*/).)*)\*/\s*\n#ifndef " + re.escape(name) + r"\b", cfg, re.S)
    body = []
    if m:
        for ln in m.group(1).splitlines():
            body.append(re.sub(r"^\s*\*\s?", "", ln.strip()))
    else:
        # A plain comment: the run of // lines directly above the guard.
        m = re.search(r"((?:^[ \t]*//[^\n]*\n)+)#ifndef " + re.escape(name) + r"\b", cfg, re.M)
        if not m:
            return ""
        body = [re.sub(r"^\s*//\s?", "", ln) for ln in m.group(1).splitlines()]
    text = " ".join(body).replace("@brief ", "").strip()
    parts = re.split(r"\(PROTOCORE_[A-Z0-9_]+\)", text)  # drop the "(FLAG)" tag, with the space before it
    text = "".join(p.rstrip() for p in parts[:-1]) + parts[-1]
    text = re.sub(r"\s+", " ", text)
    # first sentence only, keep it terse
    m2 = re.match(r"((?:[^.!]|[.!](?!\s|$))+[.!])(?:\s|$)", text)
    return (m2.group(1) if m2 else text).strip()


GUARD_IFNDEF = re.compile(r"#ifndef ([A-Z][A-Z0-9_]+)")


def config_guards(cfg):
    """Each (name, value) of an `#ifndef NAME` line that the line `#define NAME value` follows. A bare define has
    the value ""."""
    lines = cfg.split("\n")
    guards = []
    for line, nxt in zip(lines, lines[1:]):
        m = GUARD_IFNDEF.fullmatch(line.rstrip())
        head = "#define " + m.group(1) if m else ""
        rest = nxt[len(head) :] if m and nxt.startswith(head) else None
        if rest is not None and (rest == "" or rest[0].isspace()):
            guards.append((m.group(1), rest.strip()))
    return guards


def parse_config():
    """Return (flags, consts): each a list of (name, default, description)."""
    texts = []
    for path in (CONFIG_H, SIZING_H):
        with open(path, encoding="utf-8") as fh:
            texts.append(fh.read())
    cfg = "\n".join(texts)
    flags, consts = [], []
    for name, val in config_guards(cfg):
        if name in SKIP_CONSTS:
            continue
        desc = _doc_brief(cfg, name)
        if name.startswith("PROTOCORE_ENABLE_"):
            flags.append((name, val, desc))
        # A default is a number, or the name of the tunable whose value it follows, as each *_IN_PSRAM pool flag
        # follows PROTOCORE_POOLS_IN_PSRAM. An expression is not a default that a reader sets.
        elif (
            re.fullmatch(r"\d+[uUlL]*", val)
            or re.fullmatch(r"0x[0-9A-Fa-f]+[uUlL]*", val)
            or re.fullmatch(r"PROTOCORE_[A-Z0-9_]+", val)
        ):
            consts.append((name, val, desc))
    return flags, consts


# --------------------------------------------------------------------------- renderers


def _esc(s):
    return s.replace("|", "\\|")


def render_flags(flags):
    out = ["| Flag | Default | Description |", "| :--- | :-----: | :---------- |"]
    for name, val, desc in sorted(flags):
        out.append(f"| `{name}` | `{val or '-'}` | {_esc(desc)} |")
    return "\n".join(out)


def render_consts(consts):
    out = ["| Constant | Default | Description |", "| :------- | :-----: | :---------- |"]
    for name, val, desc in sorted(consts):
        out.append(f"| `{name}` | `{val}` | {_esc(desc)} |")
    return "\n".join(out)


# The directories of generated web-asset blobs, such as favicon SVGs and theme CSS. They are not
# library code. Thus the tree shows each one with a count of its files, and not the names of the files.
COLLAPSE_DIRS = {"favicons", "generated", "themes"}

# The build artifacts of the generators, beside the sources that they read. Git ignores them. A
# tree that lists them changes with each run of the tools.
SKIP_DIRS = {"__pycache__"}


def _visible(d):
    """The entries of dir `d` that are library files: no dot-entries, no build artifacts."""
    return [e for e in os.listdir(d) if not e.startswith(".") and e not in SKIP_DIRS]


def _child_pair(d):
    """(h, src) when dir `d` holds one .h file, one .c or .cpp file, and no other entry. Else None.

    The tree shows a service folder of one such pair as the name of the service.
    """
    entries = _visible(d)
    if any(os.path.isdir(os.path.join(d, e)) for e in entries):
        return None
    hs = [e for e in entries if e.endswith(".h")]
    cs = [e for e in entries if e.endswith((".c", ".cpp"))]
    if len(entries) == 2 and len(hs) == 1 and len(cs) == 1:
        return hs[0], cs[0]
    return None


def render_tree():
    """ASCII tree of every library file under src/ (dirs first, then files, sorted)."""
    lines = ["src/"]

    def walk(rel, prefix):
        d = os.path.join(SRC_DIR, rel)
        entries = sorted(_visible(d), key=lambda e: (not os.path.isdir(os.path.join(d, e)), e.lower()))
        for i, e in enumerate(entries):
            last = i == len(entries) - 1
            conn = "└── " if last else "├── "
            p = os.path.join(d, e)
            if os.path.isdir(p):
                if e in COLLAPSE_DIRS:
                    cnt = sum(len(fs) for _, _, fs in os.walk(p))
                    lines.append(f"{prefix}{conn}{e}/  ({cnt} generated files)")
                    continue
                pair = _child_pair(p)
                if pair:
                    lines.append(f"{prefix}{conn}{e}/  ({pair[0]}, {pair[1]})")
                else:
                    lines.append(f"{prefix}{conn}{e}/")
                    walk(os.path.join(rel, e), prefix + ("    " if last else "│   "))
            else:
                lines.append(f"{prefix}{conn}{e}")

    walk("", "")
    return "\n".join(lines)


def render_footprint():
    with open(FOOTPRINTS, encoding="utf-8") as fh:
        data = json.load(fh)
    rows = sorted(data.items(), key=lambda kv: kv[1].get("flash_bytes", 0))
    out = [
        "Measured on `esp32dev`, from the example of each feature alone (one feature on, over the base",
        "server). Flash is the program image, and RAM is the static `.data + .bss`. The Feature Tables",
        "workflow makes this table again from `docs/footprints.json`.",
        "",
        "| Feature | Example | Flash (bytes) | Static RAM (bytes) |",
        "| :------ | :------ | ------------: | -----------------: |",
    ]
    for name, d in rows:
        out.append(f"| `{name}` | `{d.get('example','-')}` | {d.get('flash_bytes',0):,} | {d.get('ram_bytes',0):,} |")
    return "\n".join(out)


# --------------------------------------------------------------------------- injection

REGIONS = {
    "FEATURE-FLAGS": lambda f, c: render_flags(f),
    "CONFIG-OVERRIDES": lambda f, c: render_consts(c),
    # The tree holds the names of files and directories, and a name is not prose. Thus the two markers of the
    # docs check put the tree out of the scan of words.
    "SOURCE-TREE": lambda f, c: "<!-- docs-check: quoting -->\n\n```text\n"
    + render_tree()
    + "\n```\n\n<!-- docs-check: end quoting -->",
    "BUILD-FOOTPRINT": lambda f, c: render_footprint(),
}


def main():
    check = "--check" in sys.argv[1:]
    flags, consts = parse_config()
    tool = dr.tool_id(__file__)
    bodies = {dr.Region(README, key, tool): fn(flags, consts) for key, fn in REGIONS.items()}
    rc = dr.apply(README, bodies, check=check)
    if rc == 0 and not check:
        print(f"  {len(flags)} flags, {len(consts)} constants")
    sys.exit(rc)


if __name__ == "__main__":
    main()
