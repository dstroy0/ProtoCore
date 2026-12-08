##
# @file decorate_changelog.py
# @brief Parses docs/CHANGELOG.md and wraps release version sections in collapsible detail cards.
# @details The changelog pipeline runs this script. It makes the release history collapsible. Thus the file
#          stays compact and easy to navigate.
# @author Douglas Quigg (dstroy0, dquigg123@gmail.com)
#

import os
import re
import sys
from tools.ci_tooling.lib import doc_region as dr

PROJECT_ROOT = dr.repo_root(__file__)
changelog_path = os.path.join(PROJECT_ROOT, "docs", "CHANGELOG.md")


##
# @brief Find all sections matching a heading and wrap their body text in a collapsible details element.
# @param content The raw text content of the markdown file.
# @param heading_regex The regular expression used to locate section headers.
# @param next_heading_regex The regular expression that finds the start of the next section.
# @param summary_text_builder A lambda/callback to construct the text of the details <summary> element.
# @return The updated markdown content with wrapped sections.
#
def wrap_all_between(content, heading_regex, next_heading_regex, summary_text_builder):
    matches = list(re.finditer(heading_regex, content))
    # Process in reverse order to keep offsets valid during string slices
    for i in range(len(matches) - 1, -1, -1):
        match = matches[i]
        start_idx = match.end()
        # Find the next heading (or end of file)
        next_match = re.search(next_heading_regex, content[start_idx:])
        if next_match:
            end_idx = start_idx + next_match.start()
        else:
            end_idx = len(content)

        heading_text = match.group(1) if match.groups() else match.group(0)
        summary_text = summary_text_builder(heading_text)

        body = content[start_idx:end_idx].strip()

        # A section that already has a details element stays as it is.
        if "<details>" in body:
            continue

        wrapped = f"\n\n<details>\n<summary><b>{summary_text}</b></summary>\n\n{body}\n\n</details>\n\n"
        content = content[:start_idx] + wrapped + content[end_idx:]
    return content


##
# @brief Write each markdown heading inside a details element as an HTML heading of the same level.
# @param content The raw text content of the markdown file.
# @return The content with each heading of a details body in HTML.
#
# Doxygen ends a details element at a markdown heading, and then the close tag has no open tag. An HTML
# heading does not end it, and GitHub renders the two the same.
HEADING = re.compile(r"(?m)^(#{1,6}) (.*\S)")
SPACE_RUN = re.compile(r"\s*")


def headings_to_html(text):
    """Each Markdown heading line of text as an HTML heading.

    The space after the heading text goes too. The blank lines after it go, up to the newline that ends the last
    of them. At the end of the text, all of the space goes.
    """
    out, at = [], 0
    for h in HEADING.finditer(text):
        out.append(text[at : h.start()])
        out.append("<h%d>%s</h%d>" % (len(h.group(1)), h.group(2), len(h.group(1))))
        end = SPACE_RUN.match(text, h.end()).end()
        at = end if end == len(text) else text.rfind("\n", h.end(), end)
    out.append(text[at:])
    return "".join(out)


def html_headings_in_details(content):
    return re.sub(r"<details>.*?</details>", lambda m: headings_to_html(m.group(0)), content, flags=re.S)


def main(argv):
    """Decorate docs/CHANGELOG.md, or with --check report when it is not decorated. Returns the exit code."""
    if not os.path.exists(changelog_path):
        print(f"Error: {changelog_path} not found")
        return 1

    with open(changelog_path, "r", encoding="utf-8") as f:
        content = f.read()

    # Wrap older releases, e.g. ## [1.2.0]... but not ## [Unreleased]
    updated = wrap_all_between(
        content,
        r"(?m)^## (\[\d+\.\d+\.\d+\][^#\n]*)$",
        r"(?m)^## ",
        lambda heading: f"Show Changelog for version {heading.replace('[', '').replace(']', '').strip()}",
    )
    updated = html_headings_in_details(updated)

    # `--check` is the single convention across tools/ci_tooling/ (see tools/ci_tooling/README.md).
    if "--check" in argv:
        if updated != content:
            print(f"STALE: {changelog_path} is not decorated; rerun decorate_changelog.py", file=sys.stderr)
            return 1
        print(f"{changelog_path}: decoration up to date")
        return 0

    with open(changelog_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(updated)
    print(f"Successfully decorated {changelog_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
