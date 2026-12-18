#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Generate the build-flag dependency flowchart from the own guards of the config header.

The single source of truth is src/protocore_config.h, with the config headers that it includes.
The script reads them in the order of the preprocessor. A declared dependency names both ends in
one symbol, and a guard stops the build when the parent is off:

```
    #define PROTOCORE_ENABLE_MQTT_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
    #if PROTOCORE_ENABLE_MQTT && !PROTOCORE_ENABLE_MQTT_NEEDS_TCP_CLIENT
    #error "ProtoCore: PROTOCORE_ENABLE_MQTT needs PROTOCORE_ENABLE_TCP_CLIENT"
    #endif
```

A guard whose #error names PSRAM marks a PSRAM-class feature:

```
    #if PROTOCORE_ENABLE_HTTP2 && defined(ARDUINO) && !PROTOCORE_H2_POOL_IN_PSRAM
    #error "... PROTOCORE_ENABLE_HTTP2 needs PSRAM ..."
    #endif
```

The script reads each _NEEDS_ symbol as a hard feature edge. It then walks the text with a
preprocessor-condition stack, and reads the active conditions and the message of each #error.
The positive PROTOCORE_ENABLE_* term is the child, and each negated PROTOCORE_* term is a
prerequisite. A "requires" or "needs" message gives a hard feature edge. A "PSRAM" message gives
a resource gate. The script ignores each other message, such as a worker-stack floor or a size
range.

The message gate keeps a scope clause such as `!PROTOCORE_ENABLE_SSH` in a stack-size guard out
of the graph. Without it, that clause reads as "OIDC requires SSH". The script also reads derived
flags: a `#define PROTOCORE_ENABLE_X 1` under an OR of other ENABLE flags. It writes the graph
into the "Build-flag dependencies" section of README.md, between generated markers. Thus the
graph always agrees with the guards that the compiler enforces.

Run from the repo root:

```
    python -m tools.ci_tooling.generate.gen_flag_deps            # rewrite the README block
    python -m tools.ci_tooling.generate.gen_flag_deps --check    # CI: exit 1 if stale
```
"""

import os
import re
import sys
from collections import defaultdict

from tools.ci_tooling.lib import doc_region as dr

ROOT = dr.repo_root(__file__)
CONFIG_H = os.path.join(ROOT, "src", "protocore_config.h")
README = os.path.join(ROOT, "README.md")
DIAGRAMS = os.path.join(ROOT, "docs", "diagrams")
# The destination of a click on a flag. The FEATURES.md headings are feature names, and not flags.
# Thus this anchor is only approximate, and the page itself is the useful destination in each case.
FEATURES_URL = "https://github.com/dstroy0/ProtoCore/blob/main/docs/FEATURES.md"

REGION = dr.Region(README, "FLAG DEPS", dr.tool_id(__file__))

ENABLE = re.compile(r"(!?)\s*PROTOCORE_ENABLE_(\w+)")  # positive (child) / negated (parent) enable flags
# A declared dependency: `#define PROTOCORE_ENABLE_<CHILD>_NEEDS_<PARENT> PROTOCORE_ENABLE_<PARENT>`. The name
# carries both ends. Thus the script reads the graph from the symbol, and not from the words of an #error.
NEEDS = re.compile(r"^#define\s+PROTOCORE_ENABLE_([A-Z0-9_]+)\s", re.M)


def needs_pairs(text):
    """Each (child, parent) that a NEEDS symbol in text declares. The first `_NEEDS_` in the name splits it."""
    pairs = []
    for m in NEEDS.finditer(text):
        name = m.group(1)
        cut = name.find("_NEEDS_", 1)
        if 0 < cut and cut + len("_NEEDS_") < len(name):
            pairs.append((name[:cut], name[cut + len("_NEEDS_") :]))
    return pairs


NEG = re.compile(r"!\s*(PROTOCORE_\w+)")  # any negated PROTOCORE_* prerequisite (enable flag or resource knob)
NUM = re.compile(r"([A-Z_][A-Z0-9_]*\s*[<>]=?\s*\d+)")  # a numeric side-condition, used as an edge label


def error_message(lines, i):
    """Join the #error statement at line i across backslash continuations into one string."""
    parts = [lines[i].strip()]
    k = i
    while k < len(lines) and lines[k].rstrip().endswith("\\") and k + 1 < len(lines):
        k += 1
        parts.append(lines[k].strip())
    return " ".join(parts)


def parse_guards(text):
    """Return (hard, resource, derived) edges parsed from the header's guards.

    hard:     (parent_flag, child_flag)     - child needs parent (a _NEEDS_ symbol, or #error "... needs ...")
    resource: (child_flag, label)           - child is PSRAM-class  (#error "... PSRAM ...")
    derived:  (source_flag, derived_flag)   - derived_flag = ... || source_flag || ...
    """
    hard, resource, derived = set(), set(), set()

    # The declared dependencies come first, straight off the symbol names:
    #
    #     #define PROTOCORE_ENABLE_MQTT_NEEDS_TCP_CLIENT PROTOCORE_ENABLE_TCP_CLIENT
    #
    # Both sides are IN the name. Thus this reads the graph, and does not parse a sentence. A tool
    # can lose a dependency that only prose states. A new word in a message must not remove edges
    # from the graph with no report.
    for child, parent in needs_pairs(text):
        if parent != child:
            hard.add((parent, child))

    stack = []  # active #if / #elif condition strings (innermost last)
    lines = text.splitlines()
    for i, raw in enumerate(lines):
        s = raw.strip()
        if s.startswith(("#if ", "#ifdef ", "#ifndef ")):
            stack.append(s[4:] if s.startswith("#if ") else "")  # ifdef/ifndef hold no ENABLE terms we track
        elif s.startswith("#elif "):
            if stack:
                stack[-1] = s[6:]
        elif s.startswith("#else"):
            if stack:
                stack[-1] = ""  # an #else branch never holds the deps we extract
        elif s.startswith("#endif"):
            if stack:
                stack.pop()
        elif s.startswith("#error"):
            active = " && ".join(c for c in stack if c)
            children = {m.group(2) for m in ENABLE.finditer(active) if m.group(1) != "!"}
            if not children:
                continue
            msg = error_message(lines, i)
            prereqs = NEG.findall(active)
            # "needs" and also "requires". The loop above covers the guards with a declared _NEEDS_
            # symbol. Only this loop sees a guard in the nested `#if A` / `#if !B` form.
            if "requires" in msg or "needs" in msg:
                for prereq in prereqs:
                    # `!PROTOCORE_ENABLE_X_NEEDS_Y` is the declared symbol under test, and not a parent
                    # feature. If the loop reads it as one, it makes a node with the name of the guard
                    # itself ("CIA402 needs CIA402_NEEDS_CANOPEN"). The real edge comes from the #define.
                    if prereq.startswith("PROTOCORE_ENABLE_") and "_NEEDS_" not in prereq:
                        parent = prereq[len("PROTOCORE_ENABLE_") :]
                        for child in children:
                            if parent != child:
                                hard.add((parent, child))
            elif "PSRAM" in msg:
                # A child comes from an active condition. Thus the stack is not empty here.
                m = NUM.search(stack[-1])
                # A raw < / > breaks a Mermaid edge label. Thus write the operator as a word.
                label = m.group(1).replace(" ", "").replace(">", " gt ").replace("<", " lt ") if m else ""
                for prereq in prereqs:
                    if "PSRAM" in prereq and "ACK" not in prereq:
                        for child in children:
                            resource.add((child, label))
        elif s.startswith("#define PROTOCORE_ENABLE_"):
            # Auto-derived flag: `#define PROTOCORE_ENABLE_X 1` guarded by an OR of other ENABLE flags.
            active = " || ".join(c for c in stack if c)
            m = re.match(r"#define\s+PROTOCORE_ENABLE_(\w+)\s+1\b", s)
            if not m or "PROTOCORE_ENABLE_" not in active:
                continue
            dflag = m.group(1)
            for src in {e for e in re.findall(r"PROTOCORE_ENABLE_(\w+)", active) if e != dflag}:
                derived.add((src, dflag))
    return hard, resource, derived


def primary_tree(hard):
    """Reduce the hard-dependency DAG to a TREE, with exactly one parent edge for each child.

    Thus the drawn graph has no lines that cross. A child with several hard parents keeps an edge
    only to its "primary" parent, the parent with the fewest children. Thus a hub such as TLS does
    not take every variant. The function returns the dropped requirements as
    {secondary_parent: [children]}, for a note beside the graph.

    Returns (sorted tree edges, extra dict).
    """
    parents_of = defaultdict(list)
    child_count = defaultdict(int)
    for p, c in hard:
        parents_of[c].append(p)
        child_count[p] += 1
    tree, extra = [], defaultdict(list)
    for c, ps in parents_of.items():
        prim = min(ps, key=lambda p: (child_count[p], p))
        tree.append((prim, c))
        for p in ps:
            if p != prim:
                extra[p].append(c)
    return sorted(tree), {p: sorted(cs) for p, cs in sorted(extra.items())}


# Light / dark node + edge palettes. A filled node box covers the page background. Thus the same
# graph reads on GitHub's white or dark canvas. Only the two .dot files below differ, one per theme.
PALETTES = {
    "light": {
        "bg": "white",
        "green_fill": "#d6f2e0",
        "green_line": "#2f9e5f",
        "blue_fill": "#e9eafc",
        "blue_line": "#7379e6",
        "text": "#1f2937",
        "edge": "#8a94a3",
        "tls_bg": "#2f9e5f",
        "tls_text": "white",
    },
    "dark": {
        "bg": "#0d1117",
        "green_fill": "#173626",
        "green_line": "#3fb950",
        "blue_fill": "#1c2338",
        "blue_line": "#7c85e8",
        "text": "#e6edf3",
        "edge": "#6b7480",
        "tls_bg": "#238636",
        "tls_text": "#eaffef",
    },
}


def flag_tree(hard):
    """Reduce the hard-dependency graph to the FOREST that the graph shows.

    The function takes TLS fully out of the tree. Each feature that needs TLS gets a green TLS
    badge in its node, and not an edge to a shared TLS hub. The call primary_tree() then reduces
    the rest, and each child keeps exactly one parent. A forest of single-parent trees is planar. Thus
    Graphviz draws it with zero crossing edges, and each rank left-aligned in its own column.

    Returns (tree_edges, parents, tls_children, nodes).
    """
    tls_children = {c for p, c in hard if p == "TLS"}
    non_tls = {(p, c) for p, c in hard if p != "TLS"}
    tree, _extra = primary_tree(non_tls)
    parents = {p for p, _ in tree}
    nodes = {n for pair in hard for n in pair} | {"TLS"}
    return tree, parents, tls_children, nodes


def dot(hard, theme):
    """A Graphviz DOT drawing of the flag forest for one theme. rankdir=LR puts every feature in a
    left-aligned column by depth. The tree is crossing-free by construction; TLS requirements are
    green badges baked into the node label (an HTML-like table cell), never edges."""
    pal = PALETTES[theme]
    tree, parents, tls_children, nodes = flag_tree(hard)

    def node_line(n):
        is_parent = n in parents
        fill = pal["green_fill"] if is_parent else pal["blue_fill"]
        line = pal["green_line"] if is_parent else pal["blue_line"]
        if n in tls_children:
            # HTML-like label: the flag name plus a small green "TLS" chip in the same box. Thus the
            # "requires TLS" fact attaches to the feature with no edge to cross anything.
            label = (
                '<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="1"><TR>'
                f'<TD><FONT COLOR="{pal["text"]}">{n}  </FONT></TD>'
                f'<TD BGCOLOR="{pal["tls_bg"]}"><FONT COLOR="{pal["tls_text"]}" POINT-SIZE="8.5">TLS</FONT></TD>'
                "</TR></TABLE>>"
            )
        else:
            label = f'"{n}"'
        # URL + tooltip become a real <a xlink:href> and a <title> child in `dot -Tsvg` output. Thus
        # the rendered graph is navigable: hover a flag to see what it needs, click to read it.
        # (Graphviz does this natively; mermaid writes the tooltip as an attribute SVG ignores.)
        kids = sorted(c for p, c in tree if p == n)
        needs = sorted(p for p, c in tree if c == n)
        tip = f"PROTOCORE_ENABLE_{n}"
        if needs:
            tip += " - needs " + ", ".join(needs)
        if kids:
            tip += f" - enables {len(kids)}"
        url = f"{FEATURES_URL}#{n.lower().replace('_', '-')}"
        return (
            f'  {n} [label={label}, fillcolor="{fill}", color="{line}",'
            f' URL="{url}", target="_blank", tooltip="{tip}"];'
        )

    out = [
        "// GENERATED by tools/ci_tooling/generate/gen_flag_deps.py - do not edit by hand.",
        "// Edit the #error/#if guards in src/config/ and run the generator again.",
        "digraph flag_deps {",
        f'  rankdir=LR; bgcolor="{pal["bg"]}";',
        "  graph [nodesep=0.16, ranksep=0.85, splines=true];",
        '  node [shape=box, style="rounded,filled", fontname="monospace", fontsize=11,'
        f' fontcolor="{pal["text"]}", margin="0.11,0.05", penwidth=1.3];',
        f'  edge [color="{pal["edge"]}", penwidth=1.2, arrowsize=0.7];',
        "",
    ]
    for n in sorted(nodes):
        out.append(node_line(n))
    out.append("")
    for p, c in sorted(tree):
        out.append(f"  {p} -> {c};")
    out.append("}")
    return "\n".join(out)


INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]+"([^"]+)"', re.M)


def config_text(path=None, seen=None):
    """The text of the config header, with each quoted include from src/ put in at its line.

    The guards and the _NEEDS_ symbols are in the headers that protocore_config.h includes. Thus
    the parse must read them in the order of the preprocessor. Each header goes in once.
    """
    path = path or CONFIG_H
    seen = set() if seen is None else seen
    seen.add(os.path.normpath(path))
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    parts = []
    last = 0
    for m in INCLUDE.finditer(text):
        target = os.path.normpath(os.path.join(ROOT, "src", m.group(1)))
        if not os.path.isfile(target) or target in seen:
            continue
        parts.append(text[last : m.end()])
        parts.append("\n" + config_text(target, seen))
        last = m.end()
    parts.append(text[last:])
    return "".join(parts)


def build_block():
    hard, resource, derived = parse_guards(config_text())
    # A config tree with no hard edge is a parse defect, and not a real graph. Refuse to write it.
    if not hard:
        sys.exit("gen_flag_deps: the config tree gave no hard dependency edge; the parse found no guard")
    # Render it in advance with tools/ci_tooling/assets/render_diagrams.sh. Thus it also shows in the GitHub app
    # and in Doxygen. Graphviz lays the single-parent forest out with no crossing lines.
    os.makedirs(DIAGRAMS, exist_ok=True)
    # Dark only. A light/dark pair needs two sources for a theme that nobody uses. The dark graph
    # carries its own background, and thus reads the same on both pages.
    with open(os.path.join(DIAGRAMS, "flag_deps.dot"), "w", encoding="utf-8", newline="\n") as f:
        f.write(dot(hard, "dark") + "\n")
    for old in ("flag_deps.light.dot", "flag_deps.dark.dot", "flag_deps.light.png", "flag_deps.dark.png"):
        stale_theme = os.path.join(DIAGRAMS, old)
        if os.path.exists(stale_theme):
            os.remove(stale_theme)
    # Remove the previous Mermaid source. Thus no stale flag_deps.mmd stays to render again.
    stale = os.path.join(DIAGRAMS, "flag_deps.mmd")
    if os.path.exists(stale):
        os.remove(stale)
    lines = [
        # The call dr.apply adds the markers and the prettier range-ignore. Thus this generator is
        # the single authority on the markup of the block, and --check stays exact.
        "> `tools/ci_tooling/generate/gen_flag_deps.py` writes this block from the"
        " `PROTOCORE_ENABLE_<A>_NEEDS_<B>` symbols in [`src/protocore_config.h`](src/protocore_config.h). Do not"
        " change it by hand. The picture is an SVG. Each node is a link to the entry of its feature, and a hover"
        " text on it names what it needs. Graphviz source:"
        " [`docs/diagrams/flag_deps.dot`](docs/diagrams/flag_deps.dot).",
        "",
        "Each **green** node is a parent feature, and each **blue** node is a child that needs it. Without the"
        " parent, a hard `#error` stops the build. A green **`TLS`** mark on a node means that the feature also"
        " needs `PROTOCORE_ENABLE_TLS`. The mark takes the place of an edge, and thus no lines cross. **Hover on a flag"
        " for what it needs, and click it to read the feature.** The list below gives the derived"
        " flags and the PSRAM-class features, which have no edge, and thus the graph stays a clean family forest.",
        "",
        '<a href="docs/diagrams/flag_deps.svg" title="Open the build-flag dependency graph full size">',
        '  <img alt="Build-flag dependencies" src="docs/diagrams/flag_deps.svg">',
        "</a>",
        "",
    ]
    # The graph does not draw secondary requirements (a child that needs a second parent). Thus
    # every tree keeps a single parent, and no lines cross. The badge above already shows TLS.
    # Thus exclude it.
    _, extra = primary_tree({(p, c) for p, c in hard if p != "TLS"})
    if extra:
        notes = "; ".join(
            f"**{', '.join('`PROTOCORE_ENABLE_' + c + '`' for c in cs)}** also need `PROTOCORE_ENABLE_{p}`"
            for p, cs in extra.items()
        )
        lines += [f"> Not drawn (thus no two lines of the graph cross): {notes}.", ""]
    if derived:
        lines += [
            "<details><summary><b>Auto-derived flags</b> - enabling the left flag turns the right one on"
            " for you; do not set it yourself.</summary>",
            "",
            "| Enabling this... | ...auto-enables |",
            "| --- | --- |",
            *[f"| `PROTOCORE_ENABLE_{s}` | `PROTOCORE_ENABLE_{d}` |" for s, d in sorted(derived)],
            "</details>",
            "",
        ]
    if resource:
        lines += [
            "<details><summary><b>PSRAM-class features</b> - the pool cannot fit internal DRAM; enable"
            " `*_IN_PSRAM` or acknowledge with an `*_ACK_DRAM` opt-out.</summary>",
            "",
            "| Feature | Gate |",
            "| --- | --- |",
            *[f"| `PROTOCORE_ENABLE_{c}` | {lbl if lbl else 'PSRAM pool'} |" for c, lbl in sorted(resource)],
            "</details>",
            "",
        ]
    lines += [
        f"_{len(hard)} hard dependencies, {len(resource)} PSRAM gates, {len(derived)} derived flags._",
    ]
    return "\n".join(lines)


def main(argv):
    return dr.apply(README, {REGION: build_block()}, check="--check" in argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
