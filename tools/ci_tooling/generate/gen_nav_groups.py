#!/usr/bin/env python3
"""Group the sidebar into sections instead of 45 pages in encounter order.

Two problems in the tree as generated:

1. Seven roots were duplicates - docs/sphinx/{architecture,languages,osi-model,tcp-ip,
   src-law,symbols,index} are Sphinx sources for a DIFFERENT site, and Doxygen was reading
   them as pages. They shadow the real docs/ pages under lowercase names ("architecture",
   "symbols", a second "ProtoCore"). Excluded and not grouped: they should never have
   been input.

2. The rest sat in whatever order Doxygen met them. Thus "Bug log" came third and "Examples"
   ninth. Now five hub pages claim them with @subpage, which is what gives the tree its
   sections and its order - @subpage order is the order they appear.

The grouping answers the question a reader actually arrives with: I am new / I need a fact /
I want to know how it works / is it correct and safe / where does it go next.
"""

import sys
from pathlib import Path
from tools.ci_tooling.lib import doc_region as dr

ROOT = Path(dr.repo_root(__file__))
NAV = ROOT / "docs/nav"

GROUPS = [
    (
        "1-start",
        "Start here",
        "New to ProtoCore, or you want something to run.",
        [
            ("md_docs_2EXAMPLES", "Examples"),
            ("md_docs_2HARDWARE__HOOKUP", "Hardware connections and settings"),
            ("md_docs_2learn_2README", "Learn: how a network actually works"),
            ("md_docs_2learn_2osi-model", "The OSI model: the 7-layer map"),
            ("md_docs_2learn_2tcp-ip", "TCP/IP: the model the internet uses"),
            ("md_docs_2learn_2languages", "An introduction to each language here"),
        ],
    ),
    (
        "2-reference",
        "Reference",
        "Look up a flag, a number, a name, or a footprint.",
        [
            ("md_docs_2FEATURES", "Feature reference"),
            ("md_docs_2FEATURE__PERFORMANCE", "Feature performance"),
            ("md_docs_2FOOTPRINTS", "The footprint of each ESP32 build"),
            ("md_docs_2TUNING", "Settings for performance"),
            ("md_docs_2SYMBOLS", "Symbols and naming"),
            ("md_docs_2reference_2README", "Espressif SoC data sheets"),
            ("md_docs_2THEMES", "Theme gallery"),
            ("md_docs_2FAVICONS", "Favicon set"),
        ],
    ),
    (
        "3-how-it-works",
        "How it works",
        "The shape of the library and the rules its source obeys.",
        [
            ("md_docs_2ARCHITECTURE", "Architecture and the internal data path"),
            ("md_docs_2SRC__LAW", "The src/ law"),
            ("md_docs_2SRCBANNED", "Not allowed in src/, and what to use instead"),
            ("md_docs_2SSH", "SSH support"),
        ],
    ),
    (
        "4-correctness",
        "Correctness and security",
        "What checks each claim, and how.",
        [
            ("md_docs_2RFC", "RFC compliance"),
            ("md_docs_2AUDIT", "Standards conformance audit"),
            ("md_docs_2STANDARDS", "Standards and specifications"),
            ("md_docs_2INTEROP__MATRIX", "Interop harness matrix"),
            ("md_docs_2SECURITY", "Security documentation"),
            ("md_docs_2SECURE__BOOT", "Secure boot"),
            ("md_docs_2PENTEST", "Pentest"),
            ("md_docs_2CODEQL", "CodeQL static analysis"),
            ("md_docs_2SONARQUBE", "SonarQube / SonarCloud analysis"),
        ],
    ),
    (
        "5-project",
        "Project",
        "Where the project is now, and where it goes next.",
        [
            ("md_docs_2ROADMAP", "Roadmap"),
            ("md_docs_2TODO", "TODO / known fixes"),
            ("md_docs_2KNOWN__LIMITATIONS", "Known limitations"),
            ("md_docs_2BUGS", "Bug log"),
            ("md_docs_2DELIVERED", "Delivered"),
            ("md_docs_2CHANGELOG", "Changelog"),
        ],
    ),
]


# Filenames carry a numeric prefix because Doxygen orders root pages by the order it
# reads them, which is filename order - without it "Start here" sorted fifth.
def render(group):
    _, title, blurb, pages = group
    body = [f"# {title}", "", blurb, ""]
    body += [f'- @subpage {pid} "{label}"' for pid, label in pages]
    body.append("")
    return "\n".join(body)


def main(argv):
    total = sum(len(g[3]) for g in GROUPS)
    if "--check" in argv or "check" in argv:
        stale = []
        for g in GROUPS:
            p = NAV / f"{g[0]}.md"
            if not p.exists() or p.read_text(encoding="utf-8").replace("\r\n", "\n") != render(g):
                stale.append(p.name)
        if stale:
            print(f"STALE: docs/nav is out of date ({', '.join(stale)})", file=sys.stderr)
            return 1
        print(f"docs/nav: {len(GROUPS)} hub pages up to date")
        return 0

    NAV.mkdir(parents=True, exist_ok=True)
    for g in GROUPS:
        (NAV / f"{g[0]}.md").write_text(render(g), encoding="utf-8", newline="\n")
    print(f"docs/nav: {len(GROUPS)} hub pages claiming {total} pages")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
