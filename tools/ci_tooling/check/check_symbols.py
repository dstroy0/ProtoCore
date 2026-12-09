#!/usr/bin/env python3
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Enforce the mechanical half of docs/SYMBOLS.md.

SYMBOLS.md section 7 sets the exact scope of this script, and the script does only that scope.
The scope is prefix and case, macro scope and length, and include-guard form. It is also file
names, and no namespace and no `using namespace`. Judgment questions are for review, and this script must not try to decide
them. Two examples are "Is a name descriptive?" and "Must this enum lose its prefix?".

Checks:

1. The include guard is PROTOCORE_<FILE>_H, from the name of the file (s4).
2. The include guard is <= 31 characters (s2, the C89 significant-identifier limit).
3. No `#pragma once` (s4). It is not standard. Some toolchains of the target list do not
   specify its behavior across duplicated or symlinked headers.
4. Exported macros are PROTOCORE_UPPER_SNAKE, and <= 31 characters (s2).
5. Enum types are protocore_snake_case (s3).
6. No NAMED namespace, and no `using namespace` (s1). An anonymous `namespace {` is
   correct. It gives file-local owner-context state its scope. That is a different rule
   (check_owned_context.py) with the same aim.
7. Source file and directory names are snake_case (s4). Markdown is the documented
   exception, and this script does not scan it.
8. No type/function collision after normalization. `PCConnCounters` and
   `protocore_conn_counters()` become the same name, and only a link error shows it.

BASELINE. The prefix sweep is not complete (roadmap "Now"). Thus a bare run reports thousands
of violations, and cannot gate. `--baseline` writes the current set. CI runs `--check`, and
fails only on violations that are NOT in that file. Thus the count can go down, and never up.

Usage:

```
    python -m tools.ci_tooling.check.check_symbols            # report everything
    python -m tools.ci_tooling.check.check_symbols --summary  # counts only
    python -m tools.ci_tooling.check.check_symbols --baseline # record current state
    python -m tools.ci_tooling.check.check_symbols --check    # CI: fail on NEW violations
```
"""

import os
import re
import sys

from tools.ci_tooling.lib import baseline as bl
from tools.ci_tooling.lib import doc_region as dr
from tools.ci_tooling import vendored
from tools.ci_tooling.lib import src_symbols

ROOT = dr.repo_root(__file__)
SRC = os.path.join(ROOT, "src")
BASELINE = bl.path_for(__file__, "symbols_baseline")

MACRO_LIMIT = 31

# Foreign names that a rename must never change: vendor parts and silicon registers whose
# names come from a datasheet. A blanket PC-prefix sweep must not rename PCA9685 or the
# PCR_* register block.
#
# EMBED_CALL is a macro of embedded_types. types.h restates it for C++, where the name must
# stay the same.
FOREIGN = re.compile(r"^(?:PCB|PCA\d|PCF\d|PCR_|PCNT|PCIE|PROTOCORE_?LCD)", re.I)
FOREIGN_NAMES = {"EMBED_CALL", "EMBED_WORD_BITS", "EMBED_INDEX_BITS"}


def decomment(t):
    # The blank keeps the lines. A removed block comment moves every reported line number
    # after it. One implementation, in the lib.
    return src_symbols.blank_comments(t)


# Headers whose guard from the file name exceeds MACRO_LIMIT. The file-name form is
# authoritative WHEN IT FITS. When it does not fit, the guard must still show the intent.
# Thus the guard omits a whole word, and does not cut a name in the middle of a word.
# PROTOCORE_PROVISIONING_SERVIC_H names nothing. The choice of the word to omit is a
# judgment question, and thus this table records them and no code computes them.
#
# docs/SYMBOLS.md s4 has the same table. Keep the two the same.
GUARD_EXCEPTIONS = {
    "ntrip_caster_listener.h": "PROTOCORE_NTRIP_LISTENER_H",  # "caster" is implied by "ntrip"
    "provisioning_service.h": "PROTOCORE_PROVISIONING_H",  # a _service header is a service
    "feature_dependency_en.h": "PROTOCORE_DEPENDENCY_EN_H",  # it lives in config/features/
}


def guard_for(rel):
    """PROTOCORE_<FILE>_H, or the recorded exception when that exceeds MACRO_LIMIT.

    From the file name, and not from the path: see docs/SYMBOLS.md s4. Most headers
    cannot fit a path form inside the 31-character limit, and nobody obeys a rule that
    nobody can satisfy.

    The limit makes this a guarantee. Past 31 characters, C89 leaves the significance of
    an external identifier UNSPECIFIED. Thus a toolchain that conforms can merge two guards,
    and drop an #include with no report.
    """
    base = os.path.basename(rel)
    if base in GUARD_EXCEPTIONS:
        return GUARD_EXCEPTIONS[base]
    stem = re.sub(r"\.h$", "", base)
    stem = re.sub(r"[^A-Za-z0-9]+", "_", stem).upper()
    # protocore.h must not guard with PROTOCORE_PROTOCORE_H; the prefix is already there
    guard = (stem + "_H") if stem.startswith("PROTOCORE") else ("PROTOCORE_" + stem + "_H")
    if len(guard) > MACRO_LIMIT:
        # No silent chop: an over-long guard needs a human-chosen elision recorded above.
        raise SystemExit(
            f"check_symbols: {rel}: guard {guard} is {len(guard)} chars, over {MACRO_LIMIT}, "
            f"and has no entry in GUARD_EXCEPTIONS. Add one that conveys intent "
            f"(elide a whole word) and mirror it in docs/SYMBOLS.md s4."
        )
    return guard


# Trees under src/ this law does not govern, repo-relative, matched whole. docs/SYMBOLS.md s4.
EXCLUDE = ("src/web_assets",)

# This law does not govern three headers at the top of src/. The file protocore.h is the public entry header, and its
# names are the API. The files mmgr_settings.h and idemip_capabilities.h set the macros of MMgr and idemIP. Thus each
# takes the names of that project.
EXCLUDE_FILES = ("src/protocore.h", "src/mmgr_settings.h", "src/idemip_capabilities.h")


def sources():
    for base, dirs, files in os.walk(SRC):
        rel = os.path.relpath(base, ROOT).replace(os.sep, "/")
        # Sorted: a guard collision names the header that the walk found first, and the baseline
        # keys on that message. Thus the walk order must be the same on every filesystem.
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and f"{rel}/{d}" not in EXCLUDE)
        for f in sorted(files):
            if f.endswith((".h", ".c", ".cpp")) and not (
                vendored.skipped_by_src_checks(f"{rel}/{f}") or f"{rel}/{f}" in EXCLUDE_FILES
            ):
                yield os.path.join(base, f)


def check():
    findings = []

    def add(kind, rel, line, msg):
        findings.append({"kind": kind, "file": rel, "line": line, "msg": msg})

    types_seen, funcs_seen, guards_seen = {}, {}, {}

    for path in sources():
        rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
        with open(path, encoding="utf-8", errors="replace") as fh:
            raw = fh.read()
        text = decomment(raw)
        is_header = rel.endswith(".h")

        # 7. file / directory naming
        base = os.path.basename(rel)
        if not re.fullmatch(r"[a-z0-9_]+\.(h|c|cpp)", base):
            add("file-name", rel, 1, f"file name is not snake_case: {base}")
        for part in os.path.dirname(rel).split("/"):
            if part and not re.fullmatch(r"[a-z0-9_]+", part):
                add("dir-name", rel, 1, f"directory is not snake_case: {part}")

        # 3. #pragma once. The pattern has no capture group. Thus the line comes from the
        # start of the whole match.
        for m in re.finditer(r"^[ \t]*#[ \t]*pragma[ \t]+once", text, re.M):
            add(
                "pragma-once",
                rel,
                text[: m.start()].count("\n") + 1,
                "#pragma once is not used; write the PROTOCORE_<FILE>_H guard",
            )

        # 1 + 2. include guard
        if is_header:
            g = re.search(r"^[ \t]*#[ \t]*ifndef[ \t]+([A-Za-z_]\w*)[ \t\r]*\n\s*#[ \t]*define[ \t]+\1\b", text, re.M)
            want = guard_for(rel)
            # Truncation can merge two guards. Thus the check of uniqueness uses the FINAL
            # name, and not the file name of its source.
            if want in guards_seen and guards_seen[want] != rel:
                add(
                    "guard-collision",
                    rel,
                    1,
                    f"guard {want} is also produced by {guards_seen[want]}; " "rename one header",
                )
            guards_seen.setdefault(want, rel)
            if not g:
                add("guard-missing", rel, 1, f"no include guard; expected {want}")
            else:
                got = g.group(1)
                ln = text[: g.start()].count("\n") + 1
                if got != want:
                    add("guard-form", rel, ln, f"guard {got} should be {want}")

        # 6. A named namespace, or `using namespace`.
        for m in re.finditer(r"^\s*namespace\s+(\w+)", text, re.M):
            add(
                "namespace",
                rel,
                text[: m.start(1)].count("\n") + 1,
                f"named namespace `{m.group(1)}`; the library is one flat protocore_ scope",
            )
        for m in re.finditer(r"^\s*using\s+namespace\s+([\w:]+)", text, re.M):
            add("using-namespace", rel, text[: m.start(1)].count("\n") + 1, f"using namespace {m.group(1)}")

        # 4. Macros (headers only, because a .cpp file does not export a macro).
        if is_header:
            # the file's own include guard is a macro; check 1 above owns its form
            own_guard = guard_for(rel)
            for m in re.finditer(r"^\s*#\s*define\s+([A-Za-z_]\w*)", text, re.M):
                name = m.group(1)
                ln = text[: m.start(1)].count("\n") + 1
                if FOREIGN.match(name) or name.upper() in FOREIGN_NAMES or name == own_guard:
                    continue
                if not name.startswith("PROTOCORE_"):
                    add("macro-prefix", rel, ln, f"macro {name} lacks the PROTOCORE_ prefix")
                elif not re.fullmatch(r"PROTOCORE_[A-Z0-9_]+", name):
                    add("macro-case", rel, ln, f"macro {name} is not PROTOCORE_UPPER_SNAKE")
                if len(name) > MACRO_LIMIT:
                    add("macro-length", rel, ln, f"macro {name} is {len(name)} chars, over {MACRO_LIMIT}")

        # 5. enum types
        #
        # The declaration carries the packing attribute between `enum` and the name
        # (`typedef enum PROTO_ENUM_PACKED { ... } protocore_foo;`). Thus the check steps over the
        # attribute, and does not read it as the tag. Every enum in the tree carries it. If the
        # check reads it as the name, it reports one violation for each enum, against a macro
        # that no rename can fix.
        #
        # That form is also ANONYMOUS. The name of the type is the last identifier of the
        # typedef, and not a tag. When no tag is present, the check matches the brace to find it.
        #
        # Comments and string literals are blank, and the offsets stay the same.
        code = src_symbols.blank_comments_and_strings(raw)
        for m in re.finditer(r"\benum\s+(?:PROTO_ENUM_PACKED\s+)?(\w+|(?=\{))", code):
            name = m.group(1)
            at = m.start(1)
            if not name:  # anonymous: the typedef name follows the closing brace
                depth, i = 0, code.find("{", m.end())
                while i < len(code):
                    if code[i] == "{":
                        depth += 1
                    elif code[i] == "}":
                        depth -= 1
                        if depth == 0:
                            break
                    i += 1
                tail = re.match(r"\s*(\w+)\s*;", code[i + 1 :]) if i < len(code) else None
                if not tail:
                    continue  # an inline anonymous enum names no type
                name, at = tail.group(1), i + 1 + tail.start(1)
            ln = code[:at].count("\n") + 1
            if not re.fullmatch(r"[A-Z][A-Za-z0-9]*", name):
                add("enum-name", rel, ln, f"enum type {name} is not StructName PascalCase")
            types_seen.setdefault(name.lower(), rel)
        # An enum of embedded_types names its type as the first argument of EMBED_ENUM_BYTE.
        for m in re.finditer(r"\bEMBED_ENUM_BYTE\s*\(\s*(\w+)\s*,", code):
            name = m.group(1)
            ln = code[: m.start(1)].count("\n") + 1
            if not re.fullmatch(r"[A-Z][A-Za-z0-9]*", name):
                add("enum-name", rel, ln, f"enum type {name} is not StructName PascalCase")
            types_seen.setdefault(name.lower(), rel)

        # 8. collision material: exported function names
        if is_header:
            for m in re.finditer(r"\b([a-z_]\w*)\s*\([^;{)]*\)\s*;", text):
                funcs_seen.setdefault(m.group(1).lower(), rel)
            for m in re.finditer(r"\b(?:struct|class)\s+(\w+)", text):
                types_seen.setdefault(m.group(1).lower(), rel)

    # 8. type/function collisions after case normalization
    for name in sorted(set(types_seen) & set(funcs_seen)):
        add(
            "collision",
            types_seen[name],
            1,
            f"type and function both normalize to `{name}` (function declared in {funcs_seen[name]})",
        )

    return findings


def key(f):
    return f"{f['kind']}|{f['file']}|{f['msg']}"


def main():
    args = sys.argv[1:]
    findings = check()
    counts = {}
    for f in findings:
        counts[f["kind"]] = counts.get(f["kind"], 0) + 1

    if "--baseline" in args:
        n = bl.save(BASELINE, (key(f) for f in findings))
        print(f"check_symbols: baseline written, {n} known violations")
        for k in sorted(counts, key=lambda k: -counts[k]):
            print(f"  {counts[k]:>5}  {k}")
        return 0

    if "--check" in args:
        if not os.path.exists(BASELINE):
            print("check_symbols: no baseline; run --baseline first", file=sys.stderr)
            return 1
        new, still, fixed = bl.filter_new(findings, key, BASELINE)
        if new:
            print(f"check_symbols: {len(new)} NEW naming-law violation(s) (see docs/SYMBOLS.md)", file=sys.stderr)
            for f in new[:40]:
                print(f"  {f['file']}:{f['line']}: [{f['kind']}] {f['msg']}", file=sys.stderr)
            return 1
        print(
            f"check_symbols: OK - no new violations "
            f"({still} known remain{f', {fixed} fixed since baseline' if fixed > 0 else ''})"
        )
        return 0

    print(f"check_symbols: {len(findings)} violations of docs/SYMBOLS.md\n")
    for k in sorted(counts, key=lambda k: -counts[k]):
        print(f"  {counts[k]:>5}  {k}")
    if "--summary" not in args:
        print()
        for f in findings[:60]:
            print(f"  {f['file']}:{f['line']}: [{f['kind']}] {f['msg']}")
        if len(findings) > 60:
            print(f"  ... {len(findings) - 60} more (--summary for counts only)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
