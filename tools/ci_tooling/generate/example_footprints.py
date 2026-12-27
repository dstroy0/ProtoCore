#!/usr/bin/env python3
"""ESP32 example build matrix + flash/RAM footprint aggregation for CI.

Three subcommands, used by .github/workflows/esp32-build.yml:

  example_footprints.py matrix
      Print a one-line JSON array of {name, ino, flags, feature, die, board,
      fqbn} for every example .ino, to drive the build matrix. `die`, `board`
      and `fqbn` name the board of the README, or the classic die. `flags` is the first
      `build_flags=...` documented in the example's README (empty if none);
      `feature` is the example's PROTOCORE_ENABLE_* signature (e.g. "TLS+MTLS"), or
      "core/<name>" when it enables nothing.

      Stdin can give a list of changed paths, one on each line. The command then
      prints only the AFFECTED subset. That is an example whose own directory
      changed, or an example that includes a changed `src/services/<sub>/` feature.
      The `services/<sub>/` include in its .ino shows the feature.

      Each other changed path of the library is code that all examples share. That is `src/`
      (protocore, shared primitives, network drivers, a top-level
      `services/*.h`, `src/ports/`), `include/` and `deps/`. For such a path the command gives
      the FULL matrix, the safe default. Empty stdin gives FULL too. Thus a
      workflow_dispatch, a schedule and a first push each rebuild all examples.

  example_footprints.py fragment <build.log> <out.json>
      Parse the `Flash:`/`RAM:` "used N bytes from M bytes" lines from the log of
      a `pio ci` build. Write one footprint fragment {feature, example, flags,
      board, flash_bytes, flash_capacity, ram_bytes, ram_capacity}. The
      feature, example, flags and board come from the EX_* env vars.

  example_footprints.py merge <frag_dir> <out.json>
      Merge each fragment under <frag_dir>, at each depth, into <out.json>, keyed
      by `feature`. A fragment replaces the entry of its feature. An entry that
      this run did not touch stays. An entry whose example directory no longer
      exists goes out of the record. The output has a stable sort order for a
      clean diff.

  example_footprints.py table <in.json> <out.md>
      Render the per-feature flash/RAM table (docs/FOOTPRINTS.md) from <in.json>.
"""

import glob
import json
import os
import re
import sys

from tools.ci_tooling.lib import affected_common as ac

EX_ROOT = "examples"

# esp32dev capacities (bytes) for the percentage columns of a record without its own; from the pio size report.
FLASH_CAP = 1310720
RAM_CAP = 327680

# An example builds for the board of the first `pio ci` command in its README, and for the classic die where the README
# names no board. Each die has a PlatformIO board and an Arduino FQBN. The FQBN of a board with PSRAM turns PSRAM on.
# Thus the core defines BOARD_HAS_PSRAM, and src/ports/board_profiles/pool_placement.h reads it.
DIE_CLASSIC = {"die": "esp32", "board": "esp32dev", "fqbn": "esp32:esp32:esp32"}
DIES = {
    "esp32dev": DIE_CLASSIC,
    "esp32-s3-devkitc-1": {"die": "esp32s3", "board": "esp32-s3-devkitc-1", "fqbn": "esp32:esp32:esp32s3"},
    "esp32-s3-devkitc1-n8r8": {
        "die": "esp32s3",
        "board": "esp32-s3-devkitc1-n8r8",
        "fqbn": "esp32:esp32:esp32s3:PSRAM=opi,FlashSize=8M",
    },
}


def read(path):
    """The text of `path`, or "" when the file is not there."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def find_flags(readme):
    """The build_flags of the first `pio ci` command that the README shows, or ""."""
    m = re.search(r'build_flags=([^"]*)"', read(readme))
    return m.group(1).strip() if m else ""


def find_die(readme):
    """The die of the board that the first `pio ci` command of the README names, or the classic die where it names none.

    A board that DIES does not hold stops the run with its name. The FQBN of the Arduino job comes from DIES, and a
    guess would build a board that the README does not name.
    """
    m = re.search(r"pio ci\b[^\n]*?--board[= ]([A-Za-z0-9_.-]+)", read(readme))
    if not m:
        return DIE_CLASSIC
    if m.group(1) not in DIES:
        sys.exit(f"{readme}: board {m.group(1)} has no entry in DIES of {__file__}")
    return DIES[m.group(1)]


def feature_key(flags, name):
    enables = re.findall(r"-D(PROTOCORE_[A-Z0-9_]+)=", flags)
    short = []
    for e in enables:
        s = e.replace("PROTOCORE_ENABLE_", "").replace("PROTOCORE_", "")
        if s and s not in short:
            short.append(s)
    return "+".join(short) if short else f"core/{name}"


def all_items():
    items = []
    for ino in sorted(glob.glob(f"{EX_ROOT}/**/*.ino", recursive=True)):
        if "managed_components" in ino.replace(os.sep, "/").split("/"):
            # A vendor IDF component sketch is not an example of this project.
            continue
        d = os.path.dirname(ino)
        name = os.path.relpath(d, EX_ROOT).replace(os.sep, "/")
        readme = os.path.join(d, "README.md")
        flags = find_flags(readme)
        items.append(
            {
                "name": name,
                "ino": ino.replace(os.sep, "/"),
                "flags": flags,
                "feature": feature_key(flags, os.path.basename(d)),
                **find_die(readme),
            }
        )
    return items


def affected_items(items, changed, base=None, head=None):
    """The subset of items a changed-file set touches, or the full list on any shared/core change.

    Each feature changes src/protocore_config.h: it adds a gate that is off by default. With a diff
    base, the content of that change decides. An additive gate cannot alter an example that does
    not turn on the new PROTOCORE_ENABLE_* flag. Thus the change gives no full rebuild. A change of
    protocore_config.h that is not additive still gives FULL.
    """
    # The feature groups of the changed src/services/<group>/<module>/ paths.
    features = set()
    # The changed paths under examples/.
    example_hits = []
    for f in changed:
        f = f.strip().replace(os.sep, "/")
        if not f:
            continue
        if f.startswith(f"{EX_ROOT}/"):
            example_hits.append(f)
        elif (
            f == "src/protocore_config.h"
            and base is not None
            and ac.config_header_additive(ac.file_at(base, f), ac.file_at(head, f))
        ):
            # An additive gate has no effect on an example that does not turn it on.
            continue
        elif f.startswith("src/services/") and f.count("/") >= 3:
            features.add(f.split("/")[2])
        elif f.startswith(("src/", "include/", "deps/")):
            # Shared library source gives FULL. CMakeLists.txt takes each file of src/.
            return items
        elif f == "tools/ci_tooling/generate/example_footprints.py" or (
            f.startswith(".github/workflows/") and f.endswith("build.yml")
        ):
            # The matrix generator and the build workflow give FULL. A change of platformio.ini does
            # not change an example build. Each example builds with `pio ci` or arduino-cli and its own flags.
            return items
        # Docs, memory, platformio.ini and the other tools change no build.

    sel = []
    for it in items:
        pfx = f"{EX_ROOT}/{it['name']}/"
        if any(h.startswith(pfx) for h in example_hits):
            sel.append(it)
            continue
        txt = read(it["ino"]) if features else ""
        if any(f"services/{sub}/" in txt for sub in features):
            sel.append(it)
    return sel


def cmd_matrix(base=None, head=None):
    items = all_items()
    changed = [] if sys.stdin.isatty() else sys.stdin.read().splitlines()
    if changed:
        items = affected_items(items, changed, base=base, head=head)
    print(json.dumps(items))


def _opt(argv, name):
    """Return the value after --<name> in argv, or None."""
    flag = f"--{name}"
    return argv[argv.index(flag) + 1] if flag in argv and argv.index(flag) + 1 < len(argv) else None


def cmd_fragment(logpath, outpath):
    log = read(logpath)

    def size_report(label, group):
        m = re.search(label + r":.*?used\s+(\d+)\s+bytes\s+from\s+(\d+)\s+bytes", log)
        return int(m.group(group)) if m else 0

    frag = {
        "feature": os.environ.get("EX_FEATURE", ""),
        "example": os.environ.get("EX_NAME", ""),
        "flags": os.environ.get("EX_FLAGS", ""),
        "board": os.environ.get("EX_BOARD", DIE_CLASSIC["board"]),
        "flash_bytes": size_report("Flash", 1),
        "flash_capacity": size_report("Flash", 2),
        "ram_bytes": size_report("RAM", 1),
        "ram_capacity": size_report("RAM", 2),
    }
    with open(outpath, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(frag, fh, indent=2)
    print(frag)


def load_json(path):
    """The JSON value in `path`, or None when the file is not there or is not JSON."""
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def cmd_merge(frag_dir, out_path):
    data = load_json(out_path) or {}
    # An entry whose example directory no longer exists describes no build of this tree. Thus it leaves the record.
    data = {
        feat: entry for feat, entry in data.items() if os.path.isdir(os.path.join(EX_ROOT, entry.get("example", "")))
    }
    n = 0
    for frag in sorted(glob.glob(os.path.join(frag_dir, "**", "*.json"), recursive=True)):
        e = load_json(frag) or {}
        feat = e.get("feature")
        if not feat:
            continue
        data[feat] = {
            k: e[k]
            for k in ("example", "flags", "board", "flash_bytes", "flash_capacity", "ram_bytes", "ram_capacity")
            if k in e
        }
        n += 1
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(dict(sorted(data.items())), f, indent=2)
        f.write("\n")
    print(f"merged {n} fragments -> {out_path}: {len(data)} feature entries")


def cmd_table(in_path, out_path):
    data = load_json(in_path) or {}

    def fmt(b, cap):
        return f"{b / 1024:.1f} KB ({b / cap * 100:.1f}%)" if b else "-"

    lines = [
        "# ESP32 build footprints",
        "",
        "The flash and RAM of each feature on the board of its row. The **ESP32 Build** CI gets them from the",
        "`pio ci` size report of each example, and puts them together in [`footprints.json`](footprints.json).",
        "The classic die refuses TLS and SSH. An example that turns on one of them builds for an S3 with PSRAM.",
        "",
        "> `tools/ci_tooling/generate/example_footprints.py table` writes this file. Do not change it by hand.",
        "",
        "| Feature | Example | Board | Flash | RAM |",
        "| --- | --- | --- | --- | --- |",
    ]
    for feat in sorted(data):
        e = data[feat]
        lines.append(
            f"| `{feat}` | {e.get('example', '')} | {e.get('board', DIE_CLASSIC['board'])} | "
            f"{fmt(e.get('flash_bytes', 0), e.get('flash_capacity') or FLASH_CAP)} | "
            f"{fmt(e.get('ram_bytes', 0), e.get('ram_capacity') or RAM_CAP)} |"
        )
    with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"wrote {out_path}: {len(data)} rows")


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "matrix":
        cmd_matrix(base=_opt(sys.argv, "base"), head=_opt(sys.argv, "head"))
    elif len(sys.argv) >= 4 and sys.argv[1] == "fragment":
        cmd_fragment(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 4 and sys.argv[1] == "merge":
        cmd_merge(sys.argv[2], sys.argv[3])
    elif len(sys.argv) >= 4 and sys.argv[1] == "table":
        cmd_table(sys.argv[2], sys.argv[3])
    else:
        sys.exit(
            "usage: example_footprints.py matrix | fragment <log> <out> | merge <frag_dir> <out> | table <in> <out>"
        )


if __name__ == "__main__":
    main()
