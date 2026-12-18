#!/usr/bin/env bash
# ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
#
# Checks that the event queue of each listener row exists only when PROTOCORE_WORKER_COUNT == 1.
#
# Two measurements. Neither builds the library itself:
#   1. static  - each site that creates, sends to or reads lst->queue, and the worker-count branch of each
#   2. size    - the size of a listener row and of the listener pool at each worker count
#
# Run from the repo root:  bash tools/dev_env/listener_queue/run.sh

set -u

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
SRC="$ROOT/src"
SERVER="$SRC/network_drivers/transport/tcp/server/server.c"
OUT="$ROOT/build/listener_queue"
mkdir -p "$OUT"

echo "=============================================================="
echo " 1. static: the sites of the queue of each listener"
echo "=============================================================="
echo
echo "-- creation and send sites, with the guard of each --"
echo "   (guard '-' means that the site is in neither branch: each build has it)"
awk '
  BEGIN { guard = "-" }
  /^#if[ \t]+PROTOCORE_WORKER_COUNT[ \t]*>[ \t]*1/  { guard = "N>1";  next }
  /^#if[ \t]+PROTOCORE_WORKER_COUNT[ \t]*==[ \t]*1/ { guard = "N==1"; next }
  /^#else/  { if (guard == "N>1") guard = "N==1"; else if (guard == "N==1") guard = "N>1"; next }
  /^#endif/ { guard = "-"; next }
  /lst->queue =[ \t]*$/ || /lst->queue = protocore_platform_queue_create/ { printf "  create  %-6s line %-5d\n", guard, NR }
  /protocore_platform_queue_send/                                          { printf "  send    %-6s line %-5d\n", guard, NR }
' "$SERVER"
echo
echo "-- reads of lst->queue --"
grep -n 'lst->queue' "$SERVER" | sed 's/^/  /'
echo

echo "=============================================================="
echo " 2. size: the cost of the queue at each worker count"
echo "=============================================================="
# The headers of the probe emit tables of MMgr functions, and thus the probe links MMgr. The file
# cmake/ProtoCoreDeps.cmake lists the sources of MMgr for pc_mmgr, and the probe reads them from there. MMgr,
# embedded_types and idemIP are the submodules under DEPS.
DEPS="$ROOT/include"
MMGR=$(sed -n '/^set(PROTOCORE_MMGR_SOURCES/,/)$/p' "$ROOT/cmake/ProtoCoreDeps.cmake" | grep -o '"[^"]*\.c"' |
    tr -d '"' | sed "s|^|$DEPS/MMgr/src/|")
HOST_LIBS="-lm"
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) HOST_LIBS="-lm -lsynchronization" ;;
esac
for n in 1 2 4 8; do
    echo
    # These are the include roots of test/harness.py. protocore_config.h includes board_profile.h from
    # the repo root, and the host driver under test/core_setup/hal/host gives the queue and the control
    # block types, as for the native environments.
    # shellcheck disable=SC2086
    cc -std=c11 -I "$ROOT/test/core_setup/hal/host" -I "$ROOT/test/support" -I "$SRC" -I "$ROOT" \
        -I "$DEPS/embedded_types/include" -I "$DEPS/MMgr/include" -I "$DEPS/MMgr/src" -I "$DEPS/idemIP" \
        -I "$DEPS/MMgr/test/support" \
        -include "$ROOT/test/core_setup/hal/host/protocore_net_host.h" \
        -DPROTOCORE_WORKER_COUNT="$n" \
        "$(dirname "$0")/probe.c" $MMGR "$DEPS/MMgr/test/support/host_wait.c" $HOST_LIBS \
        -ffunction-sections -fdata-sections -Wl,--gc-sections \
        -o "$OUT/probe_$n" 2>"$OUT/err_$n"
    if [ $? -ne 0 ]; then
        echo "  build failed at N=$n:"
        sed 's/^/    /' "$OUT/err_$n" | head -20
        continue
    fi
    "$OUT/probe_$n" | sed 's/^/  /'
done

echo
echo "=============================================================="
echo " the rule that this checks"
echo "=============================================================="
echo "  Each create site and each send site of lst->queue must be under N==1. At N>1 an event goes"
echo "  to the queue of the worker that owns its connection, and a listener row has no queue storage."
echo "  A create site or a send site under N>1, or outside each guard, breaks the rule."
