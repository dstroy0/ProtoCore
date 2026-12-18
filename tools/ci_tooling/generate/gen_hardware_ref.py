#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Generate the hardware module table and API quick-reference in HARDWARE_HOOKUP.md.

Each driver takes its connections through the API: an I2C address, explicit rx/tx pins, or a
bus structure with callbacks that the caller gives. A pure codec has no bring-up call at all.
Thus the library sets no pin map, and the only facts about each module are mechanical. This
generator gets them from the source.

For each module under the hardware groups, the table gives three facts.

  * How it attaches. The bring-up signature and the includes tell it.
  * Its bring-up call. This is the signature from the header.
  * Its feature flag. This is the PROTOCORE_ENABLE_* flag of the module.

The prose above the block teaches the wiring concepts (transceivers, termination, 3.3 V, ground)
once for each bus type, and not once for each module.

Usage:  python -m tools.ci_tooling.generate.gen_hardware_ref [--check]
"""

import os
import re
import sys

from tools.ci_tooling.lib import doc_region as dr
from tools.ci_tooling.lib import feature_taxonomy as tax

SRC_SERVICES = "src/services"

ROOT = dr.repo_root(__file__)
DOC = os.path.join(ROOT, "docs/HARDWARE_HOOKUP.md")
REGION = dr.Region(DOC, "HARDWARE TABLE", dr.tool_id(__file__))

# (parent dir, group dir). peripherals sits under src/server/, the rest under src/services/.
HW_GROUPS = [
    ("src/server", "peripherals"),
    (SRC_SERVICES, "instrumentation"),
    (SRC_SERVICES, "radio"),
    (SRC_SERVICES, "fieldbus"),
    (SRC_SERVICES, "timing_position"),
]

# A bring-up call opens a link. `protocore_canopen_build_sdo_download_init` ends in "init", but
# it builds a CAN frame.
NOT_BRINGUP = re.compile(r"_(build|encode|decode|parse|make)_")


def read(p):
    try:
        with open(p, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def classify(text, sig):
    """How the module reaches its device, as its source tells it."""
    if re.search(r"peripherals/i2c\.h", text):
        return "I2C"
    if re.search(r"\bint\s+rx_pin\b|\brx_pin\s*,", sig or ""):
        return "UART"
    if re.search(r"struct\s+\w*_bus\b|_bus\s*\*", text):
        return "SPI (caller-supplied bus)"
    if re.search(r"\btwai\b|\bCAN\b|can_frame", text):
        return "CAN"
    if not sig:
        return "codec only - caller owns the link"
    return "caller-supplied link"


def bring_up(mod, hdrs):
    """The bring-up signature of `mod` on one line, or "" when its headers declare none."""
    for pat in (
        r"\b(protocore_" + re.escape(mod) + r"_[a-z0-9_]*(?:begin|init)\([^;)]*\))\s*;",
        r"\b(protocore_[a-z0-9_]*(?:begin|init)\([^;)]*\))\s*;",
    ):
        for m in re.finditer(pat, hdrs, re.S):
            cand = m.group(1)
            if NOT_BRINGUP.search(cand):
                continue
            # A shared bus helper is not the bring-up call of this module.
            if not cand.startswith("protocore_" + mod.split("_")[0]):
                continue
            # A signature in a header can wrap across lines. A newline in a markdown table cell
            # breaks the row.
            return re.sub(r"\s+", " ", cand).strip()
    return ""


def flag_of(mod, text, flags, flag_to_group):
    """The feature flag of `mod`, or "" when its sources use none that the config defines.

    A directory is NOT one feature. `gnss/` holds ntrip_caster, rtcm3 and gnss_survey, and
    PROTOCORE_ENABLE_NTP gates `ntp_service/`. Thus the flag comes from the flags that the
    sources of the module use. PROTOCORE_ENABLE_<DIRNAME> comes first when the config defines
    it, then a flag that the taxonomy knows, then a flag that the config defines.
    """
    guess = f"PROTOCORE_ENABLE_{mod.upper()}"
    used = sorted(set(re.findall(r"\bPROTOCORE_ENABLE_[A-Z0-9_]+\b", text)))
    cands = (
        ([guess] if guess in flags else []) + [f for f in used if f in flag_to_group] + [f for f in used if f in flags]
    )
    return cands[0] if cands else ""


def taxonomy_groups():
    """{flag: group} from FEATURES.md, or {} when the file is not there."""
    flag_to_group = {}
    try:
        for feat in tax.parse_features():
            if feat.get("flag"):
                flag_to_group[feat["flag"].strip("` ")] = tax.group_of(feat["name"])
    except OSError as exc:
        print(f"  note: taxonomy unavailable ({exc}); grouping by directory", file=sys.stderr)
    return flag_to_group


def main() -> int:
    cfg = read(os.path.join(ROOT, "src/protocore_config.h"))
    flags = set(re.findall(r"#\s*(?:define|ifndef)\s+(PROTOCORE_ENABLE_[A-Z0-9_]+)", cfg))

    # Group by the taxonomy that the configurator and FEATURES.md use. That is the OSI layer for a
    # feature outside the application layer, and the functional category for L7. The src/
    # directories are a code layout, and the taxonomy is how the project names its features.
    flag_to_group = taxonomy_groups()

    rows = []
    unplaced = []
    for parent, grp in HW_GROUPS:
        base = os.path.join(ROOT, parent, grp)
        if not os.path.isdir(base):
            print(f"  hardware group missing on disk: {parent}/{grp}", file=sys.stderr)
            continue
        for mod in sorted(os.listdir(base)):
            d = os.path.join(base, mod)
            if not os.path.isdir(d):
                continue
            names = sorted(os.listdir(d))
            text = "".join(read(os.path.join(d, f)) for f in names)
            # Signatures come only from the HEADERS of the module. A .cpp holds call sites with
            # real arguments. For an I2C part, it also holds the shared protocore_i2c_begin() call.
            sig = bring_up(mod, "".join(read(os.path.join(d, f)) for f in names if f.endswith(".h")))
            flag = flag_of(mod, text, flags, flag_to_group)
            group = flag_to_group.get(flag)
            if group is None:
                # FEATURES.md is the source of truth for the feature grid. A module with no group
                # has no entry there, or a malformed one. The tool reports it, and the directory
                # name becomes its group.
                why = flag or f"(no PROTOCORE_ENABLE_* found; expected PROTOCORE_ENABLE_{mod.upper()})"
                unplaced.append((f"{parent}/{grp}/{mod}", why))
                group = grp.replace("_", " ")
            rows.append((group, mod, classify(text, sig), sig, flag))

    if unplaced:
        print(f"  FEATURES.md gap: {len(unplaced)} hardware module(s) have no usable entry", file=sys.stderr)
        for path, why in unplaced:
            print(f"      {path}  ->  {why}", file=sys.stderr)

    out = [
        f"**{len(rows)} modules** attach to something physical. Each one takes its connections **through the",
        "API**: an I2C address, explicit pins, or a bus structure that the caller gives. Thus the library never",
        "sets a pin map, and this document gives none. A pure codec has no start call at all, and you own the",
        "link.",
        "",
    ]
    # The taxonomy order comes first, then each group from a directory name.
    seen = {r[0] for r in rows}
    order = [g for g in tax.group_order() if g in seen] + sorted(seen - set(tax.group_order()))

    for grp in order:
        out.extend(
            [
                f"### {grp}",
                "",
                "| Module | Attaches via | Bring-up call | Feature flag |",
                "| ------ | ------------ | ------------- | ------------ |",
            ]
        )
        for _, mod, how, sig, flag in (r for r in rows if r[0] == grp):
            call = f"`{sig}`" if sig else "_none (pure codec)_"
            out.append(f"| `{mod}` | {how} | {call} | {'`' + flag + '`' if flag else '-'} |")
        out.append("")

    rc = dr.apply(DOC, {REGION: "\n".join(out)}, check="--check" in sys.argv)
    if rc == 0 and "--check" not in sys.argv:
        known = set(flag_to_group.values())
        mapped = sum(1 for r in rows if r[0] in known)
        print(f"  {len(rows)} modules across {len(seen)} groups ({mapped} bridged to the feature taxonomy)")
    return rc


if __name__ == "__main__":
    sys.exit(main())
