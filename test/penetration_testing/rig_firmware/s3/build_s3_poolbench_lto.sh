#!/usr/bin/env bash
# Build the pool bench WITH -flto, to measure cross-TU inlining of the accessor layer.
#
# The accessor's hot ops (protocore_plaintext_span, protocore_plaintext_mark, protocore_plaintext_release) must stay in scratch.cpp:
# they touch anonymous-namespace state, and that TU encapsulation is what makes the pool private.
# LTO is how they get inlined anyway - the optimizer sees across TUs while the source keeps its
# boundaries.
#
# The LINK step needs -flto too. A first attempt passed it only to the compiles and added
# -ffat-lto-objects. Thus every object carried both IR and ordinary code, the link silently used the
# ordinary code, and the run came back byte-identical to the non-LTO build. Fat objects are what made
# that fail QUIETLY instead of erroring - so: no fat objects, and the flag on the link.
#
# -ffunction-sections/-fdata-sections + --gc-sections stay on; LTO must not cost the reclamation of
# unused pool storage, which pool_gc_check.sh verifies separately.
set -euo pipefail
cd "$(dirname "$0")"

ROOT=$(git rev-parse --show-toplevel)
SKETCH="$PWD/S3PoolBench"
SHARED="$ROOT/test/penetration_testing/rig_firmware/src/main_poolbench.cpp"
ACLI=$(command -v arduino-cli || echo "$HOME/bin/arduino-cli")
FQBN="${PROTOCORE_FQBN:-esp32:esp32:esp32s3:PSRAM=opi,FlashMode=qio,FlashSize=16M,CDCOnBoot=cdc,USBMode=hwcdc}"
LIBDIR="$HOME/Arduino/libraries"

mkdir -p "$LIBDIR"
# Idempotent: $LIBDIR is shared by every arduino-cli build on this machine. Thus deleting and
# recreating the link races any concurrent compile - which fails as an internal compiler error
# in an unrelated header, not as a missing file. The link always points at the same tree. Thus
# only touch it when it is absent or wrong.
if [ "$(readlink -f "$LIBDIR/ProtoCore" 2>/dev/null)" != "$(readlink -f "$ROOT")" ]; then
    rm -rf "$LIBDIR/ProtoCore"
    ln -s "$ROOT" "$LIBDIR/ProtoCore" 2>/dev/null || cp -r "$ROOT" "$LIBDIR/ProtoCore"
fi

cp "$SHARED" "$SKETCH/main_poolbench.cpp"
trap 'rm -f "$SKETCH/main_poolbench.cpp"' EXIT

echo ">> compiling for $FQBN WITH -flto (compile AND link)"
"$ACLI" compile --fqbn "$FQBN" --libraries "$LIBDIR" \
    --build-property "compiler.cpp.extra_flags=-flto -I$ROOT/test/performance_benching/common" \
    --build-property "compiler.c.extra_flags=-flto" \
    --build-property "compiler.c.elf.extra_flags=-flto -fuse-linker-plugin" \
    --build-path "$SKETCH/build-lto" "$SKETCH" 2>&1 | tail -20
echo ">> compile rc=${PIPESTATUS[0]}"

# Did LTO actually run? Ask an object whether it carries GIMPLE, and not trusting that the flags
# landed where they were aimed - that is exactly what went wrong the first time.
OBJ=$(find "$SKETCH/build-lto" -name "*scratch*.o" -o -name "*.cpp.o" 2>/dev/null | head -1)
if [ -n "$OBJ" ]; then
    if readelf -S "$OBJ" 2>/dev/null | grep -q "gnu\.lto"; then
        echo ">> LTO CONFIRMED: $(basename "$OBJ") carries GIMPLE (.gnu.lto_* sections)"
    else
        echo ">> !! LTO NOT ACTIVE: $(basename "$OBJ") has no .gnu.lto_* sections"
    fi
fi
ls -la "$SKETCH/build-lto"/*.ino.bin 2>/dev/null
