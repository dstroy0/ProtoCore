# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
"""Renames the C library format and console references of the vendor archives of an ESP core package.

    python tools/core_package/bind_blob_format_calls.py <libs_dir> <binutils_bin_dir> <tool_prefix>

    libs_dir         the core package, as .../packages/esp32/tools/esp32-libs/<version>
    binutils_bin_dir the bin directory of the toolchain of the package
    tool_prefix      xtensa-esp-elf- or riscv32-esp-elf-

The tool reads each archive under lib/ and ld/ of the package. It renames each reference of an archive to a name of
RENAMES with `objcopy --redefine-sym`. The new name is protocore_blob_ and the old name, and src/ports/esp/esp_format.c
defines each new name. The sketch and the Arduino core are not in the package, and their references stay those of a
C library that the sketch links. A second run finds no reference and changes nothing.
"""

import pathlib
import subprocess
import sys

RENAMES = {
    name: "protocore_blob_" + name
    for name in ("printf", "sprintf", "snprintf", "fprintf", "putchar", "puts", "fputc", "fputs", "fwrite")
}


def undefined_names(tool, archive):
    """The names that an archive references and does not define."""
    listing = subprocess.run([tool + "nm", "-u", str(archive)], capture_output=True, text=True, check=True)
    return {line.split()[-1] for line in listing.stdout.splitlines() if line.strip().startswith("U ")}


def bind_package(libs_dir, tool):
    """Renames the references of each archive under libs_dir/lib and libs_dir/ld. tool is the binutils path prefix.

    Returns the count of archives that the call changed.
    """
    libs_dir = pathlib.Path(libs_dir)
    bound_archives = 0
    for archive in sorted(list(libs_dir.glob("lib/*.a")) + list(libs_dir.glob("ld/*.a"))):
        referenced = undefined_names(tool, archive) & RENAMES.keys()
        if not referenced:
            continue
        arguments = [tool + "objcopy"]
        for name in sorted(referenced):
            arguments += ["--redefine-sym", name + "=" + RENAMES[name]]
        subprocess.run(arguments + [str(archive)], check=True)
        bound_archives += 1
        print("bound %s: %s" % (archive.relative_to(libs_dir).as_posix(), " ".join(sorted(referenced))))
    return bound_archives


def main():
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    bound_archives = bind_package(sys.argv[1], str(pathlib.Path(sys.argv[2]) / sys.argv[3]))
    print("bind_blob_format_calls: %d archives bound" % bound_archives)
    return 0


if __name__ == "__main__":
    sys.exit(main())
