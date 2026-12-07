"""Proposes a phrase swap for each finding, for build_fixes.py to turn into table rows.

The gate names a token, and not a phrase. It reports the bare contrast word where the text carries
its form of two words. A swap must act on the phrase. Thus the script makes each site as wide as the
construction in the text, and then applies a rule to that construction.

docs-check: quoting
    python tools/prose/plan_fixes.py src hooks > plan.tsv
    python tools/prose/build_fixes.py plan.tsv --write
    python tools/prose/fix_prose.py --write
docs-check: end quoting

The script prints each site with no rule to stderr, for a person. Most sites take one substitution,
and the rest of the sentence stays as it is. Each other site needs a person to read the sentence.

WHAT A RULE MAY DO

A rule may swap a connective for one with the same relation. The two forms in the table below mark a
contrast between two parallel things. Where the two sides are parallel, the swap says the same
thing. Where they are not, the result reads wrong. Thus fix_prose.py puts each proposal past the gate
before it writes it.
"""

import os
import subprocess
import sys

SHOW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "show_findings.py")

# The widths of a reported token, longest first. The form with the comma comes first. A source that
# already ends the clause before with a comma gives `, , the` under the form without it. Thus the
# comma of the source must be inside the swapped construction, and the replacement adds no comma.
ALONE = ", alone"
RATHER_THAN = "rather than"

WIDER = {
    "rather": [RATHER_THAN],
    "which is the": [
        ", which is the whole of",
        ", which is the whole",
        ", which is the",
        "which is the whole of",
        "which is the whole",
    ],
    "which is what": [", which is what makes", ", which is what", "which is what makes"],
    "which is why": [", which is why"],
    "That is what": ["That is what makes"],
    "that is what": ["that is what makes"],
    "and nothing else": [" and nothing else"],
    "and nothing more": [" and nothing more"],
}

# Each construction and its replacement. The table holds only the relations that the swap keeps.

RULE = {
    RATHER_THAN: "and not",
    ", which is the whole of": ", all of",
    ", which is the whole": ", the entirety of",
    ", which is the": ", the",
    ", which is what makes": ", and that leaves",
    ", which is what": ", as",
    ", which is why": ", and so",
    "which is the whole of": "all of",
    "which is the whole": "the entirety of",
    "which is the": "the",
    "which is what makes": "and that leaves",
    "which is what": "as",
    "which is why": "and so",
    "That is what makes": "That leaves",
    "that is what makes": "that leaves",
    " and nothing else": ALONE,
    " and nothing more": ALONE,
    "and nothing else": ALONE,
    "and nothing more": ALONE,
    "on purpose": "deliberately",
    "is exactly the": "is precisely the",
    "is exactly what": "is precisely what",
    "The one place": "The single place",
    "The one thing": "The single thing",
    "the one thing": "the single thing",
    "That is the reason": "That is the ground on which",
    "That is why": "For that reason",
    "and that is why": ", and for that reason",
}


def sites(targets):
    done = subprocess.run(
        [sys.executable, SHOW, "--tsv"] + list(targets),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=dict(os.environ, PYTHONIOENCODING="utf-8"),
    )
    out = []
    for line in done.stdout.replace("\r", "").split("\n"):
        parts = line.split("\t")
        if len(parts) == 4:
            out.append((parts[0], int(parts[1]), parts[2], parts[3]))
    return out


def main():
    targets = [one for one in sys.argv[1:] if not one.startswith("-")] or ["src"]
    seen = set()
    planned = 0
    left = 0

    for name, number, token, text in sites(targets):
        if (name, number, token) in seen:
            continue
        seen.add((name, number, token))

        phrase = None
        for candidate in WIDER.get(token, []) + [token]:
            if candidate in text:
                phrase = candidate
                break

        # The contrast phrase takes two shapes. Before a noun or a participle, the paired form keeps
        # its sense. Before a gerund it does not, because the verb needs a preposition. Thus a site
        # before a gerund takes the form with the preposition.
        if phrase == RATHER_THAN:
            following = (text.split(RATHER_THAN, 1)[1].split() or [""])[0]
            if following.endswith("ing") and following not in ("nothing", "everything", "string"):
                print("%s\t%d\t%s\t%s" % (name, number, phrase, "instead of"))
                planned += 1
                continue

        if phrase is None or phrase not in RULE:
            sys.stderr.write("no rule: %s:%d [%s]\n    %s\n" % (name, number, token, text.strip()))
            left += 1
            continue

        print("%s\t%d\t%s\t%s" % (name, number, phrase, RULE[phrase]))
        planned += 1

    sys.stderr.write("\n%d planned, %d left for a person\n" % (planned, left))
    return 0


if __name__ == "__main__":
    sys.exit(main())
