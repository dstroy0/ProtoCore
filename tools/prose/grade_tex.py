"""Runs the prose gate over LaTeX reduced to plain text, as a second reading of each .tex file.

The gate reads .tex itself, through its own view of the markup. This script removes the markup by
its own rules, and runs the gate on the plain text. A finding that only one of the two views shows
points at a rule of one of the two views.

docs-check: quoting
    python tools/prose/grade_tex.py                 # every .tex under theory/
    python tools/prose/grade_tex.py path.tex ...    # named files
    python tools/prose/grade_tex.py --strict        # every note becomes breaking
docs-check: end quoting

ONE OUTPUT LINE FOR EACH INPUT LINE

Each finding of the gate carries a line number. A number that points into the plain copy does not
help the person who must repair the .tex. Thus the reduction goes line by line and never joins two
lines. Line 40 of the plain text is line 40 of the .tex. The script writes each finding again with
the name of the real file.

WHAT THIS DOES NOT DO

It does not parse LaTeX. A pattern removes each macro, and the script keeps the argument of a
command that carries text. All mathematics goes, because the gate measures English. A construct
that the script does not know stays in place. Thus a finding can land on text that is not prose. A
false finding costs one read, and a dropped paragraph gets no grade at all.
"""

import io
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import docs_check  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECK = os.path.join(HERE, "tools", "prose", "docs_check")
THEORY = os.path.join(HERE, "theory")
ROOM = os.path.join(HERE, "build", "grade_tex")

# Commands whose braced argument is prose and belongs in the graded text.
RETAIN_ARGUMENT = (
    "emph",
    "textbf",
    "textit",
    "texttt",
    "chapter",
    "section",
    "subsection",
    "subsubsection",
    "paragraph",
    "caption",
    "title",
    "author",
    "footnote",
    "textsc",
    "underline",
    "text",
)

# Environments that hold no English.
DROP_ENVIRONMENT = (
    "equation",
    "equation*",
    "align",
    "align*",
    "gather",
    "gather*",
    "displaymath",
    "tabular",
    "array",
    "verbatim",
    "lstlisting",
    "tikzpicture",
    "matrix",
    "bmatrix",
    "pmatrix",
)


def flatten(line):
    """One line of LaTeX reduced to the English in it."""
    # A comment starts at a percent sign with no backslash before it.
    line = re.sub(r"(?<!\\)%.*$", "", line)

    # Inline and display mathematics.
    line = re.sub(r"\$\$.*?\$\$", " ", line)
    line = re.sub(r"(?<!\\)\$.*?(?<!\\)\$", " ", line)
    line = re.sub(r"\\\(.*?\\\)", " ", line)
    line = re.sub(r"\\\[.*?\\\]", " ", line)

    # A reference or a citation carries a key and no prose.
    line = re.sub(
        r"\\(label|ref|eqref|cite|citep|autoref|pageref|input|include|usepackage"
        r"|bibliography|bibliographystyle|hypersetup|newcommand|renewcommand"
        r"|DeclareMathOperator|index)\s*(\[[^\]]*\])?\s*(\{[^{}]*\})*",
        " ",
        line,
    )

    # A command that carries text: keep the argument, and remove the command. Arguments nest, and
    # thus the loop does this four times.
    for _ in range(4):
        line = re.sub(r"\\(" + "|".join(RETAIN_ARGUMENT) + r")\s*\*?\s*(\[[^\]]*\])?\s*\{([^{}]*)\}", r"\3", line)

    # Each other command, with its optional argument. The braced argument stays in place, because it
    # is prose more often than not. A false finding costs less than a paragraph with no grade.
    line = re.sub(r"\\[a-zA-Z@]+\s*\*?\s*(\[[^\]]*\])?", " ", line)
    line = re.sub(r"\\[^a-zA-Z]", " ", line)

    line = line.replace("{", " ").replace("}", " ").replace("~", " ")
    line = re.sub(r"[ \t]+", " ", line)
    return line.rstrip()


def reads_tex():
    """The extension list of the gate, read from the gate at run time."""
    return ", ".join(docs_check.CHECKED)


def reduce_file(path):
    """The file as plain text, one output line per input line, and how many words survived."""
    with io.open(path, encoding="utf-8", errors="replace") as handle:
        lines = handle.read().split("\n")

    out = []
    dropping = None
    for line in lines:
        opened = re.search(r"\\begin\{([^}]*)\}", line)
        if dropping is None and opened and opened.group(1) in DROP_ENVIRONMENT:
            dropping = opened.group(1)
            out.append("")
            continue
        if dropping is not None:
            if re.search(r"\\end\{" + re.escape(dropping) + r"\}", line):
                dropping = None
            out.append("")
            continue
        out.append(flatten(line))

    words = sum(len(one.split()) for one in out)
    return "\n".join(out), words


def main():
    argv = [one for one in sys.argv[1:] if not one.startswith("-")]
    strict = "--strict" in sys.argv

    if argv:
        targets = argv
    else:
        targets = []
        for here, _, names in os.walk(THEORY):
            targets.extend(os.path.join(here, one) for one in sorted(names) if one.endswith(".tex"))
    if not targets:
        sys.stderr.write("no .tex found under %s\n" % THEORY)
        return 1

    # The plain copies go under build/, which git ignores. Each run starts the folder again from no file.
    room = ROOM
    shutil.rmtree(room, ignore_errors=True)
    os.makedirs(room)
    made = {}
    total_words = 0
    for path in targets:
        text, words = reduce_file(path)
        total_words += words
        # Flat names, because the checker prints the path that it gets, and the script maps that path back.
        are_in = os.path.join(room, os.path.basename(path).replace(".tex", "") + ".md")
        with io.open(are_in, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        made[os.path.normcase(are_in)] = path

    order = [os.path.join(room, os.path.basename(p).replace(".tex", "") + ".md") for p in targets]
    call = [sys.executable, CHECK] + order + (["--strict"] if strict else [])
    done = subprocess.run(call, capture_output=True, text=True)

    # Each finding names the plain copy. The loop puts the name of the .tex in its place. The line
    # numbers agree, because the reduction never joins two lines.
    for line in (done.stdout + done.stderr).split("\n"):
        for are_in, real in made.items():
            if are_in in os.path.normcase(line):
                start = os.path.normcase(line).index(are_in)
                line = line[:start] + os.path.relpath(real, HERE) + line[start + len(are_in) :]
                break
        if line.strip():
            print(line)

    print("")
    print("%d .tex file(s), %d word(s) of prose graded" % (len(targets), total_words))
    print("  the gate reads %s, and this run is a second reading of the .tex files" % reads_tex())
    return done.returncode


if __name__ == "__main__":
    sys.exit(main())
