"""Runs the prose gate over source types it does not read, through copies with a type that it reads.

The gate reads a fixed list of extensions. It does not open a file of another type, and a type that
it does not open reports as clean.

These types carry the comment syntax of C. The script copies each file under an extension that the
gate reads, and runs the gate on the copy. Then it puts the real path in each finding. The line
numbers agree, because the copy is the same text.

docs-check: quoting
    python tools/prose/grade_unread.py                 # every unread type under src/
    python tools/prose/grade_unread.py path ...        # named files or directories
    python tools/prose/grade_unread.py --strict        # every note becomes breaking
docs-check: end quoting

WHAT THIS IS NOT

It is not a second gate, and it has no rule about prose of its own. What the gate says about a copy
is what it says about the original. When the extension list of the gate gets a type, remove that
type from UNREAD below. Thus the gate does not grade a file two times.
"""

import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import docs_check  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECK = os.path.join(HERE, "tools", "prose", "docs_check")
ROOM = os.path.join(HERE, "build", "grade_unread")

# Each type that the gate does not read, and the type of its copy. Each of these has the comment syntax
# of C. The script compiles no code.
UNREAD = {".cuh": ".h", ".cc": ".c", ".hpp": ".h"}


def reads():
    """The extension list of the gate, read from the gate. Thus this script names no type that the gate reads."""
    return list(docs_check.CHECKED)


def gather(targets, known):
    """Every file under the targets whose type the gate will not read."""
    out = []
    for one in targets:
        if os.path.isfile(one):
            if os.path.splitext(one)[1] in UNREAD:
                out.append(one)
            continue
        for here, dirs, names in os.walk(one):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "build", "vendor")]
            for name in sorted(names):
                kind = os.path.splitext(name)[1]
                if kind in UNREAD and kind not in known:
                    out.append(os.path.join(here, name))
    return out


def main():
    argv = [one for one in sys.argv[1:] if not one.startswith("-")]
    strict = "--strict" in sys.argv
    known = reads()

    targets = argv or [os.path.join(HERE, "src")]
    files = gather(targets, known)
    if not files:
        print("nothing to stage: every type under %s is already read by the gate" % ", ".join(targets))
        return 0

    # The copies go under build/, which git ignores. Each run starts the folder again from no file.
    room = ROOM
    shutil.rmtree(room, ignore_errors=True)
    os.makedirs(room)
    made = {}
    for path in files:
        base, kind = os.path.splitext(os.path.basename(path))
        # The name of the copy keeps the type of the original. Thus two files that differ only by
        # type get two copies, and each copy maps back to one file.
        are_in = os.path.join(room, "%s__%s%s" % (base, kind.lstrip("."), UNREAD[kind]))
        shutil.copyfile(path, are_in)
        made[os.path.normcase(are_in)] = path

    order = sorted(made)
    call = [sys.executable, CHECK] + order + (["--strict"] if strict else [])
    done = subprocess.run(call, capture_output=True, text=True)

    for line in (done.stdout + done.stderr).split("\n"):
        for are_in, real in made.items():
            if are_in in os.path.normcase(line):
                at = os.path.normcase(line).index(are_in)
                line = line[:at] + os.path.relpath(real, HERE) + line[at + len(are_in) :]
                break
        if line.strip():
            print(line)

    print("")
    print("%d file(s) staged from types the gate does not read" % len(files))
    print("  the gate reads %s" % ", ".join(known))
    return done.returncode


if __name__ == "__main__":
    sys.exit(main())
