#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate the hardware module table and API quick-reference in HARDWARE_HOOKUP.md.

The hand-written version documented 32 of 77 hardware-touching modules and invented
per-module pinouts the library does not impose: every driver takes its wiring through
the API (an I2C address, explicit rx/tx pins, or a caller-supplied bus struct with
callbacks), and six are pure codecs with no bring-up call at all. So the only per-module
facts worth stating are mechanical, and mechanical facts should be derived.

For each module under the hardware-touching groups this emits:
  * how it attaches   - inferred from the bring-up signature and includes
  * its bring-up call - the actual signature from the header
  * its feature flag  - PROTOCORE_ENABLE_<MODULE>, when the config defines one

Wiring CONCEPTS (transceivers, termination, 3.3 V, grounding) stay hand-written in the
prose above this block: those are taught once per bus type, not once per module.

Usage:  python -m tools.ci_tooling.generate.gen_hardware_ref [--check]
"""

import os
import re
import subprocess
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


def sh(*a):
    return subprocess.run(a, cwd=ROOT, capture_output=True, text=True).stdout


def read(p):
    try:
        return open(p, encoding="utf-8", errors="replace").read()
    except OSError:
        return ""


def classify(text, sig):
    """How does this module reach its device? Inferred, never assumed."""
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


def main() -> int:
    cfg = read(os.path.join(ROOT, "src/protocore_config.h"))
    flags = set(re.findall(r"#\s*(?:define|ifndef)\s+(PROTOCORE_ENABLE_[A-Z0-9_]+)", cfg))

    # Group by the SAME taxonomy the configurator and FEATURES.md use - OSI layer for
    # non-application features, functional category for L7 - and not by src/
    # directory. The directories are a code layout. The taxonomy is how the project
    # talks about its features everywhere else, and two competing groupings would be
    # a worse answer than either alone. Bridged flag -> feature name -> group.
    flag_to_group = {}
    try:
        for feat in tax.parse_features():
            if feat.get("flag"):
                flag_to_group[feat["flag"].strip("` ")] = tax.group_of(feat["name"])
    except (OSError, AttributeError) as exc:  # taxonomy unavailable: fall back
        print(f"  note: taxonomy unavailable ({exc}); grouping by directory", file=sys.stderr)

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
            text = "".join(read(os.path.join(d, f)) for f in sorted(os.listdir(d)))
            # Signatures come from the module's own HEADERS only. Scanning .cpp too
            # picked up call SITES with real arguments (protocore_presence_core_init(c, ...))
            # and, for I2C parts, the shared protocore_i2c_begin() bus call and not the
            # module's own entry point.
            hdrs = "".join(read(os.path.join(d, f)) for f in sorted(os.listdir(d)) if f.endswith(".h"))
            # A bring-up call, not a frame builder: `protocore_canopen_build_sdo_download_init`
            # ends in "init" but constructs a CAN frame, it does not open a link.
            NOT_BRINGUP = re.compile(r"_(build|encode|decode|parse|make)_")
            sig = ""
            for pat in (
                r"\b(protocore_" + re.escape(mod) + r"_[a-z0-9_]*(?:begin|init)\([^;)]*\))\s*;",
                r"\b(protocore_[a-z0-9_]*(?:begin|init)\([^;)]*\))\s*;",
            ):
                for m in re.finditer(pat, hdrs, re.S):
                    cand = m.group(1)
                    if NOT_BRINGUP.search(cand):
                        continue
                    # a shared-bus helper is not this module's own bring-up call
                    if not cand.startswith("protocore_" + mod.split("_")[0]):
                        continue
                    # signatures wrap across lines in the header; a newline inside a
                    # markdown table cell breaks the row
                    sig = re.sub(r"\s+", " ", cand).strip()
                    break
                if sig:
                    break
            # A directory is NOT one feature. `gnss/` holds ntrip_caster + rtcm3 +
            # gnss_survey, and `ntp_service/` is gated by PROTOCORE_ENABLE_NTP. So take the
            # flags the module's own sources actually reference and prefer one the
            # taxonomy knows, and not assuming PROTOCORE_ENABLE_<DIRNAME>.
            guess = f"PROTOCORE_ENABLE_{mod.upper()}"
            used = sorted(set(re.findall(r"\bPROTOCORE_ENABLE_[A-Z0-9_]+\b", text)))
            cands = (
                ([guess] if guess in flags else [])
                + [f for f in used if f in flag_to_group]
                + [f for f in used if f in flags]
            )
            flag = cands[0] if cands else (guess if guess in flags else "")
            group = flag_to_group.get(flag)
            if group is None:
                # FEATURES.md is the source of truth for the feature grid. Thus a module
                # that cannot be placed means its entry there is absent or malformed.
                # Report it and not hiding it behind a directory-name fallback.
                unplaced.append((f"{parent}/{grp}/{mod}", flag or f"(no PROTOCORE_ENABLE_* found; expected {guess})"))
                group = grp.replace("_", " ")
            rows.append((group, mod, classify(text, sig), sig, flag))

    if unplaced:
        print(f"  FEATURES.md gap: {len(unplaced)} hardware module(s) have no usable entry", file=sys.stderr)
        for path, why in unplaced:
            print(f"      {path}  ->  {why}", file=sys.stderr)

    out = []
    out.extend(
        [
            f"**{len(rows)} modules** attach to something physical. Each one takes its connections **through the",
            "API**: an I2C address, explicit pins, or a bus structure that the caller gives. Thus the library never",
            "sets a pin map, and this document gives none. A pure codec has no start call at all, and you own the",
            "link.",
            "",
        ]
    )
    # render in the taxonomy's own order, then any directory-fallback groups
    try:
        order = list(tax.group_order())
    except AttributeError:
        order = []
    seen = {r[0] for r in rows}
    order = [g for g in order if g in seen] + sorted(seen - set(order))

    for grp in order:
        sub = [r for r in rows if r[0] == grp]
        if not sub:
            continue
        out.extend(
            [
                f"### {grp}",
                "",
                "| Module | Attaches via | Bring-up call | Feature flag |",
                "| ------ | ------------ | ------------- | ------------ |",
            ]
        )
        for _, mod, how, sig, flag in sub:
            call = f"`{sig}`" if sig else "_none (pure codec)_"
            out.append(f"| `{mod}` | {how} | {call} | {'`' + flag + '`' if flag else '-'} |")
        out.append("")

    rc = dr.apply(DOC, {REGION: "\n".join(out)}, check="--check" in sys.argv)
    if rc == 0 and "--check" not in sys.argv:
        mapped = sum(1 for r in rows if r[0] in set(order) and r[0] in flag_to_group.values())
        print(
            f"  {len(rows)} modules across {len({r[0] for r in rows})} groups "
            f"({mapped} bridged to the feature taxonomy)"
        )
    return rc


if __name__ == "__main__":
    sys.exit(main())
