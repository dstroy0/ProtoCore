#!/usr/bin/env python3
# ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The files of MMgr, embedded_types and idemIP in this tree.

Arduino compiles and includes only what is under src/. Thus the three projects sit in src/, beside the files of
ProtoCore. Each project has its own rules for its text, its version and its tests. A check of ProtoCore reads only
the files of ProtoCore, and it skips each path here.
"""

# The MMgr modules, each a directory at the top of src/.
MMGR_MODULES = (
    "ascii_persona_bitorum",
    "bitorum_introitus_exitus",
    "cellularum_laboro",
    "clz",
    "endian",
    "fractio",
    "impensa_ancorae_acus",
    "locus_carcerum",
    "memoria_anularis",
    "memoria_externa",
    "memoria_operor",
    "memoria_vector",
    "memoriam_praetereo",
    "numeros_scribo",
    "octetus_introitus_exitus",
    "pow5",
    "proximus_operor",
    "spatium",
    "transformo",
    "verba_scribo",
    "verbum_scrutor",
)

# Directories, repo-relative, with a closing slash. idemIP includes its own files as "src/...". Thus its tree is
# src/src/. The host wait of MMgr is host code, outside src/.
DIRS = tuple("src/%s/" % module for module in MMGR_MODULES) + (
    "src/src/",
    "test/core_setup/mmgr_host/",
)

# Single files, repo-relative: the headers of MMgr and embedded_types at the top of src/, and the config of MMgr.
FILES = (
    "src/mmgr.h",
    "src/mmgr_stdio_shim.h",
    "src/mmgr_string_shim.h",
    "src/embed_atomic.h",
    "src/embed_clock.h",
    "src/embed_compiler_directives.h",
    "src/embed_dispatch_layout.h",
    "src/embed_lane.h",
    "src/embed_ticket_ring.h",
    "src/embed_turnstile.h",
    "src/embed_types.h",
    "src/config/mmgr_config.h",
    "src/config/mmgr_string_shim.c",
    "src/config/mmgr_string_shim.h",
)


# The ports are in src/ports/, because Arduino compiles only src/. They are the vendor arms and not the library, and
# the checks of the library source do not read them.
PORTS = "src/ports/"


def _rel(path):
    rel = path.replace("\\", "/")
    if rel.startswith("./"):
        rel = rel[2:]
    return rel


def is_vendored(path):
    """True for a repo-relative path of MMgr, embedded_types or idemIP. Both slash forms are accepted."""
    rel = _rel(path)
    return rel in FILES or rel.startswith(DIRS)


def skipped_by_src_checks(path):
    """True for a repo-relative path under src/ that a check of the library source does not read: a file of MMgr,
    embedded_types or idemIP, or a port."""
    rel = _rel(path)
    return is_vendored(rel) or rel.startswith(PORTS)
