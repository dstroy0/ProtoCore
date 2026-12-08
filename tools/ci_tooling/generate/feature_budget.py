#!/usr/bin/env python3
"""Per-feature flash/RAM budget ranges for the README.

docs/footprints.json gives one total for each example. That total tells how big a build with
feature X is. It does not tell how much X adds, because each example runs a different base
profile. Some examples strip the default WebSocket, SSE, file or auth support. Thus a delta
against one baseline can be negative, and then it is wrong.

This tool uses isolated measurements. The same base sketch (examples/Foundation/Basic) builds
with and without each feature flag, in two base contexts. One is the **default** server. The
other is a **minimal** server, without WS, SSE, multipart or file support. A feature that uses a
default subsystem costs less when the link already holds that subsystem (default context).

It costs more when the link does not hold it (minimal context). A worst-case budget wants this
spread.

An opt-in service or client flag alone links very little code. Its code links only when the
sketch calls its begin(). Thus for those features, the figure comes from the feature's own
example total in footprints.json. The worst case of a feature is the most that it adds, and a
budget uses that number.

  feature_budget.py collect <default.log> <minimal.log> <ranges.json>
      Parse the two RPi matrix logs (rows: "<feature>\t<flash>\t<ram>...") into ranges.json.

  feature_budget.py readme <ranges.json> <footprints.json> <README.md>
      Write the FOOTPRINT BUDGET region of README.md.
"""

import json
import os
import sys

from tools.ci_tooling.lib import doc_region as dr

# Bytes. A feature with a worst case under this figure in flash and in RAM is not in the count.
MIN_SHOW = 512
# Bytes. An example under this flash total has no server, and it gives no server feature a cost.
SERVER_FLASH = 400000
# Bytes. A flag that links less than this figure in each context is an opt-in flag.
LINKS_FROM_FLAG = 2048


def parse_log(path):
    """Return {feature: (flash, ram)} plus the BASELINE row, and skip FAIL rows."""
    out, base = {}, None
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 3 or parts[0].startswith("#"):
                continue
            feat, flash, ram = parts[0], parts[1], parts[2]
            if not flash.isdigit() or not ram.isdigit():
                continue
            if feat == "BASELINE":
                base = (int(flash), int(ram))
            else:
                out[feat] = (int(flash), int(ram))
    return base, out


def cmd_collect(default_log, minimal_log, out_json):
    dbase, ddata = parse_log(default_log)
    mbase, mdata = parse_log(minimal_log)
    ranges = {"_baseline": {"default": dbase, "minimal": mbase}}
    for feat in sorted(set(ddata) | set(mdata)):
        entry = {}
        if feat in ddata:
            entry["default"] = {"flash": ddata[feat][0] - dbase[0], "ram": ddata[feat][1] - dbase[1]}
        if feat in mdata and mbase:
            entry["minimal"] = {"flash": mdata[feat][0] - mbase[0], "ram": mdata[feat][1] - mbase[1]}
        ranges[feat] = entry
    with open(out_json, "w", encoding="utf-8", newline="\n") as f:
        json.dump(ranges, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"collected {len(ranges) - 1} features -> {out_json}")


def is_server_example(key, v):
    """True for a footprints.json entry that is not a core build and holds a server."""
    return not key.startswith("core/") and v.get("flash_bytes", 0) >= SERVER_FLASH


def _example_for(feat, fp):
    """The footprints.json entry that uses `feat` (its flag is the primary token), or None."""
    best = None
    for key, v in fp.items():
        if not is_server_example(key, v):
            continue
        toks = key.split("+")
        if feat in toks:
            rank = 0 if key == feat else (1 if toks[0] == feat else 2)
            if best is None or rank < best[0]:
                best = (rank, v)
    return best[1] if best else None


def worst_case(feat, ranges, fp, dbase):
    """(flash, ram) that `feat` adds in its worst case, or None when no figure is known.

    There are two kinds of cost data. The first is the isolated delta: the same base sketch with
    and without the flag, in a default and a minimal context. The delta is a real cost ONLY for a
    feature that its flag links directly (WebDAV, ETag, Range). For an opt-in feature (TLS, SSH, a
    service), the flag links very little code. Thus its isolated delta is near 0.

    The second is the feature's example over the *default* server baseline. It gives the cost
    when a sketch uses the feature. The worst case takes the isolated deltas only when the flag links
    code. When the feature has no example and its flag links little code, the isolated delta is
    the figure.
    """
    e = ranges.get(feat, {})
    ex = _example_for(feat, fp)
    iso_f = [e[c]["flash"] for c in ("default", "minimal") if c in e]
    iso_r = [e[c]["ram"] for c in ("default", "minimal") if c in e]
    links_from_flag = bool(iso_f) and max(iso_f) >= LINKS_FROM_FLAG
    fcs = list(iso_f) if links_from_flag or not ex else []
    rcs = list(iso_r) if links_from_flag or not ex else []
    if ex:
        fcs.append(ex["flash_bytes"] - dbase[0])
        rcs.append(ex["ram_bytes"] - dbase[1])
    if not fcs:
        return None
    return max(fcs), max(rcs)


def cmd_readme(ranges_json, footprints_json, readme_path):
    with open(ranges_json, encoding="utf-8") as fh:
        ranges = json.load(fh)
    fp = {}
    if os.path.exists(footprints_json):
        with open(footprints_json, encoding="utf-8") as fh:
            fp = json.load(fh)
    dbase = ranges.get("_baseline", {}).get("default") or [0, 0]
    # The features are each feature of the isolated matrix, and the primary flag of each server
    # example in footprints.json. Thus a feature with an example has a figure without the matrix.
    feats = {f for f in ranges if not f.startswith("_")}
    feats.update(key.split("+")[0] for key, v in fp.items() if is_server_example(key, v))
    shown = 0
    for feat in feats:
        worst = worst_case(feat, ranges, fp, dbase)
        if worst and (worst[0] >= MIN_SHOW or worst[1] >= MIN_SHOW):
            shown += 1

    # This block is a summary. docs/FOOTPRINTS.md holds the figure of each feature and the
    # absolute total of each example. The block keeps the baseline, because that figure tells a
    # reader the cost of the default server.
    lines = [
        "> `tools/ci_tooling/generate/feature_budget.py` writes this block from isolated ESP32 builds. Do not"
        " change it by hand.",
        "",
        f"Measured on `esp32dev` (Arduino core). The **default server** (HTTP + WebSocket + SSE + multipart +"
        f" static files + Basic auth) is **{dbase[0] / 1024:.0f} KB flash / {dbase[1] / 1024:.1f} KB RAM** on a"
        " chip with 1,280 KB flash / 320 KB RAM. Each feature past that is optional and links only what you name.",
        "",
        f"**[Build footprint of each feature →](docs/FOOTPRINTS.md)**: {shown} features that add measurable"
        " flash. Isolated builds measure each one as a range, from the best case to the worst case. In the best"
        " case, its dependencies are already in the link. In the worst case, the budget includes them. The"
        " absolute total of each example is there too.",
    ]
    region = dr.Region(readme_path, "FOOTPRINT BUDGET", dr.tool_id(__file__))
    rc = dr.apply(readme_path, {region: "\n".join(lines)})
    print(f"  {shown} feature rows")
    return rc


def main(argv):
    if len(argv) >= 4 and argv[0] == "collect":
        cmd_collect(argv[1], argv[2], argv[3])
        return 0
    if len(argv) >= 4 and argv[0] == "readme":
        return cmd_readme(argv[1], argv[2], argv[3])
    sys.exit(
        "usage: feature_budget.py collect <default.log> <minimal.log> <ranges.json>\n"
        "       feature_budget.py readme <ranges.json> <footprints.json> <README.md>"
    )


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
