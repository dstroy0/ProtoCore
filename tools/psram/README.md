<!-- ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com> -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception -->

# Put a large static pool in PSRAM (no heap): a complete guide, step by step

This guide shows how to move each large static ProtoCore pool into the external **PSRAM**, step by step. The
PSRAM is much larger than the small internal RAM of the ESP32. It uses **no heap at all**.

`PROTOCORE_POOLS_IN_PSRAM` puts each pool in PSRAM. `src/ports/board_profiles/pool_placement.h` sets it to 1 where
three facts hold. The die has PSRAM support. The core lets `.bss` sit in external memory. The board states that
it has PSRAM. Each flag below follows it, and a flag that you set takes its place for that one pool:

| Flag                             | Pool                                                  |
| -------------------------------- | ----------------------------------------------------- |
| `PROTOCORE_TLS_ARENA_IN_PSRAM`   | the bytes of each TLS connection                      |
| `PROTOCORE_H2_POOL_IN_PSRAM`     | the HTTP/2 engine pool (~`MAX_CONNS` x 28 KB)         |
| `PROTOCORE_TCP_CLIENT_IN_PSRAM`  | the outbound TCP client pool                          |
| `PROTOCORE_SSH_ZLIB_IN_PSRAM`    | the SSH compression state of each connection          |
| `PROTOCORE_QUIC_SERVER_IN_PSRAM` | the QUIC server pool (QuicConn + H3Conn) and its ring |

Each other pool that uses `PROTOCORE_POOL_STORAGE` follows `PROTOCORE_POOLS_IN_PSRAM` too. A frame pool that a
driver reads by DMA, and a pool that an interrupt reads, stay in internal RAM.

It needs **no knowledge before you start**. If you already know `.bss`, PSRAM and `sdkconfig`, go to
[The two paths](#the-two-paths).

**In the standard core, `.bss` stays out of PSRAM.** Thus each pool stays in internal RAM until you build the core
again, as this guide shows. `PROTOCORE_ENABLE_HTTP2` on a board with a bounded DRAM needs
`PROTOCORE_H2_POOL_IN_PSRAM=1`, and the build stops with an error without it. `PROTOCORE_ENABLE_HTTP3` needs
`PROTOCORE_QUIC_SERVER_IN_PSRAM=1`, or `PROTOCORE_QUIC_SERVER_ACK_DRAM=1` to accept the pool in internal DRAM.

## The background, in 60 seconds

**Internal RAM and PSRAM.** An ESP32-S3 has ~320 KB of fast internal RAM. But the part that can hold a
static buffer (`dram0_0_seg`) is only about **122 KB**, after the ROM takes its part. The HTTP/2 pool is
~28 KB for each connection, and thus it is too large. Many S3 boards (such as the **N16R8**: 16 MB flash,
**8 MB PSRAM**) add a large external RAM chip, the **PSRAM**. A pool in PSRAM leaves the internal RAM free.

**`.bss` and static memory.** The program does not get the memory of a global array such
as `static embed_u8 pool[48000];` at run time. The linker gives space for it before the program starts, in a
section with the name `.bss`. That is the opposite of `malloc`/`ps_malloc` (the heap). This library is
**deterministic, with no heap**. Thus each pool must be a static `.bss` array, and never a heap
allocation.

**How to put a static array in PSRAM.** Espressif gives a macro, `EXT_RAM_BSS_ATTR`. You write:

```c
EXT_RAM_BSS_ATTR static embed_u8 pool[48000];   // "put this in PSRAM, please"
```

Then, _if the build of the framework allows it_, the linker puts `pool` in a special section,
`.ext_ram.bss`, which is in PSRAM. That uses no heap. The library does the same for each pool that a flag above
puts in PSRAM.

**The problem (it is the reason for this guide).** `EXT_RAM_BSS_ATTR` works only if the build of the
framework has one setting on:

```ini
CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y
```

**The standard Arduino-ESP32 core has this setting OFF.** That is true of the PlatformIO `espressif32` core
(arduino-esp32 2.0.x), and of the Arduino IDE / `arduino-cli` core 3.3.x / IDF 5.5. With it off,
`EXT_RAM_BSS_ATTR` becomes **nothing**, and your "PSRAM" array goes into internal RAM with no signal.

There is no warning. You must **build the core again** with that setting on. The HTTP/2 code checks it,
and the build stops with an error when the setting is off.

### Proof

A 64 KB `EXT_RAM_BSS_ATTR` test array, the same sketch, two Arduino core builds:

| Core                                  | Array address | `.ext_ram.bss` section? | Where it really is    |
| ------------------------------------- | ------------- | ----------------------- | --------------------- |
| **Standard** arduino-esp32 (flag off) | `0x3fc994d8`  | **absent**              | internal DRAM (no-op) |
| **New build** with the flag on        | `0x3c0e0000`  | present, in PSRAM       | **PSRAM**, no heap    |

On the S3, an address that starts with `0x3F...` is internal RAM, and `0x3C...` is PSRAM. The source code is
the same, and `EXT_RAM_BSS_ATTR` is the same. The _only_ difference is the framework build. That is why you
build it again.

**WARNING:** do **not** try to force it with only `-DCONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY` in your
build flags against the standard core. The macro then expands, and the linker puts the array at PSRAM
addresses. **But the standard bootloader and linker never set up that region.** Thus the chip has a
**crash at boot** (a watchdog reset loop). The setting must be in the whole framework build, and the two
paths below do that.

## The two paths

You build the framework again in one of two ways, for your IDE:

- **Path A (PlatformIO)**: one line in `platformio.ini`. Use it if you use PlatformIO.
- **Path B (Arduino IDE / `arduino-cli`)**: build the core again with the `esp32-arduino-lib-builder` of
  Espressif. It is more work, about 30 to 60 minutes.

The two paths need your **PSRAM type**. The N16R8 has **octal (OPI)** PSRAM. This is important (see
[Problem 1](#problem-1-boot-loop-octal-or-quad-psram)). For a different board, check its documentation
(WROVER modules are usually **quad**).

## Path A: PlatformIO (pioarduino)

The official PlatformIO `espressif32` platform stops at arduino-esp32 2.0.x. Thus use the community
**`pioarduino`** platform (arduino-esp32 3.x). Its `custom_sdkconfig` option builds the framework again,
with your extra settings in it, which is exactly what you need.

**IMPORTANT: Path A does not work for a board with _octal_ PSRAM (the N16R8, and each OPI board).** With
`custom_sdkconfig`, `pioarduino` builds Arduino as an ESP-IDF component, with the **default `esp32`
variant** (the warning "doesn't handle the `variant` field"). The plain ESP32 has no octal PSRAM.

Thus `confgen` **changes** `CONFIG_SPIRAM_MODE_OCT=y` back to `QUAD` with no signal, and drops
`CONFIG_SPIRAM_BOOT_INIT`, whatever you put in `custom_sdkconfig`. The result has a boot loop on an OPI
board: PSRAM never starts, and only `ALLOW_BSS` stays. Path A is correct for a module with **quad** PSRAM
(most WROVER modules). For an **octal** board use **Path B**, whose `qio_opi` variant sets octal and boot
init correctly.

A full `platformio.ini` for a board with **quad** PSRAM:

```ini
[env:s3psram]
platform = https://github.com/pioarduino/platform-espressif32/releases/download/53.03.13/platform-espressif32.zip
board = esp32-s3-devkitc-1
framework = arduino
board_build.psram_type = qspi
board_upload.flash_size = 16MB
board_build.flash_size = 16MB
board_build.partitions = default_16MB.csv
custom_sdkconfig =
    CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y   ; the whole point
    CONFIG_SPIRAM_SPEED_80M=y
build_flags =
    -DBOARD_HAS_PSRAM
    -DPROTOCORE_ENABLE_HTTP2=1
    -DPROTOCORE_H2_POOL_IN_PSRAM=1
lib_deps = <your path or registry name for ProtoCore>
```

Then build **from a clean state**. That is important, because an old build cache causes failures
that are difficult to understand:

```bash
pio run -t clean
pio run            # first build is slow: it recompiles the framework with your settings
pio run -t upload
```

Notes and problems for Path A:

- The first `pio run` builds the ESP-IDF libraries again (several minutes). Later builds are fast.
- **Windows only:** the deep default project path can be more than the Windows limit of 260 characters.
  Then the build fails with `filename or extension is too long`. Put the project at a short path, such as
  `C:\t\myproj\`.
- If the build gets the Espressif RainMaker/Insights components, and stops on a
  `https_server.crt.S not found` error, add:

    ```ini
    custom_component_remove =
        espressif/esp_insights
        espressif/esp_diagnostics
        espressif/esp_diag_data_store
        espressif/esp_rainmaker
        espressif/rmaker_common
    ```

- **Watch the PSRAM mode.** The IDF component build of `pioarduino` does not always use the octal PSRAM
  setting of the board. It can build **quad** mode for an **octal** board, which then has a **boot loop**.
  For an octal board, use Path B. Confirm the mode (see [Verify](#verify-that-it-worked)).

Go to [Verify](#verify-that-it-worked).

## Path B: Arduino IDE / arduino-cli (build the core again)

### For a new user: install a prebuilt core, and build nothing

The build of the core is a **job for one person, one time**. Someone can build a core with the flag on
for your board, or you can build it once on another machine. Then each other person only does the install
of the **files of that build**, with no WSL, no Docker, no `lib-builder` and no command line:

1. **Close** the Arduino IDE completely.
2. Find the directory of your ESP32-S3 libraries:
    - Windows: `C:\Users\<you>\AppData\Local\Arduino15\packages\esp32\tools\esp32s3-libs\<version>\`
    - macOS: `~/Library/Arduino15/packages/esp32/tools/esp32s3-libs/<version>/`
    - Linux: `~/.arduino15/packages/esp32/tools/esp32s3-libs/<version>/`
3. **Back it up:** change the name of that `<version>` directory to `<version>.bak`. Thus you can go back.
4. **Extract** the archive of that build, and put its contents in place of the `<version>` directory.
5. **Open** the Arduino IDE again. Select **Tools -> Board -> `ESP32S3 Dev Module`**, and set **Tools -> PSRAM
   -> OPI PSRAM**. Then do **Sketch -> Verify** once (a full clean build).
6. Confirm that it worked (a `0x3C...` address), as in [Verify](#verify-that-it-worked). To go back, remove
   the directory, and change the name of `<version>.bak` back.

For a new user, that is all: back up, extract, done. All the steps below (WSL, `lib-builder`) are only for
the person who makes that archive once and shares it. That person can also give a Boards Manager
"Additional Boards Manager URL" for a package of the build. Then the install is one box to check in the
IDE.

The libraries of the Arduino core are already compiled, and thus you cannot change an `sdkconfig` option
from a sketch.
You build the libraries again with the official tool of Espressif,
[esp32-arduino-lib-builder](https://github.com/espressif/esp32-arduino-lib-builder). Then you put the
result into your installed core.

The helper script [`rebuild_arduino_core_psram.sh`](rebuild_arduino_core_psram.sh) does all of it. This
section explains each step of the script. Thus you can do it by hand, or find a problem in it.

### B.0 Match the versions (do this first)

The libraries that you build **must** match your installed core, or you get link errors. Find the IDF
version of your core:

```bash
# Arduino IDE / arduino-cli, adjust the version folder to yours:
grep CONFIG_IDF_INIT_VERSION \
  ~/.arduino15/packages/esp32/tools/esp32s3-libs/*/sdkconfig
# e.g. CONFIG_IDF_INIT_VERSION="5.5.4"  -> lib-builder ref idf-release_v5.5 (a tag)
```

| Your core's IDF | arduino-esp32 | lib-builder branch       |
| --------------- | ------------- | ------------------------ |
| 5.5.x           | 3.3.x         | `idf-release_v5.5` (tag) |
| 5.3.x           | 3.1.x         | `release/v5.3`           |
| 5.1.x           | 3.0.x         | `release/v5.1`           |

### B.1 What you need (select ONE environment)

`esp32-arduino-lib-builder` runs on **Linux, macOS or WSL** (not on native Windows). There are two ways:

**Option 1, Docker (the most reproducible way).** The image of Espressif already has each prerequisite. Its
`/opt/esp/lib-builder` already has the components and each git submodule. Thus it does not hit the failures
of a new native clone: a TinyUSB with no contents, and a WiFi blob clone that stops.

Use the built-in `lib-builder` of the image, and do not give it your own clone as a bind mount. **Keep the
parallel jobs low** (see the GCC note below):

```bash
mkdir -p out
docker run --rm -e CMAKE_BUILD_PARALLEL_LEVEL=2 -v "$PWD/out":/out \
  espressif/esp32-arduino-lib-builder:release-v5.5 bash -c '
    cd /opt/esp/lib-builder &&
    echo CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y >> configs/defconfig.esp32s3 &&
    ./build.sh -t esp32s3 &&
    cp -a out/tools/esp32-arduino-libs/esp32s3 /out/'
# result: ./out/esp32s3/  (copy its contents over your core's esp32s3-libs/<ver>/)
```

**A GCC internal compiler error means: make `CMAKE_BUILD_PARALLEL_LEVEL` lower.** The heavy C++ template
libraries (`esp-tflite-micro`/TensorFlow, Matter) crash GCC with an `internal compiler error` under a high
parallel load. The point of the crash moves between files from one run to the next. Thus it looks random,
but it is memory and parallel pressure.

With 2 jobs, the build is clean. It is not a code bug, and `EXCLUDE_COMPONENTS` does not remove these
managed components. If you see the error, use `=2`.

**Option 2, native Linux / WSL.** It needs more setup, and has more failure modes (see above), but it needs
no Docker. On Windows, install **WSL** first (`wsl --install -d Ubuntu` in an admin PowerShell, then a
reboot).

In Ubuntu/Linux, install the build prerequisites (do not forget `jq`). Clone with a **branch that you can
build from**. A bare tag checkout gives a detached HEAD, and `build.sh` fails on it. The helper script makes
a local branch for you:

```bash
sudo apt-get update
sudo apt-get install -y git wget curl python3 python3-pip python3-venv \
                        cmake ninja-build ccache jq libffi-dev libssl-dev dfu-util
```

### B.2 Clone the builder and turn the flag on

```bash
git clone --depth 1 -b idf-release_v5.5 \
  https://github.com/espressif/esp32-arduino-lib-builder.git
cd esp32-arduino-lib-builder

# Enable the one capability we need, for every ESP32-S3 variant:
echo "CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y" >> configs/defconfig.esp32s3
```

You do **not** need to add the octal PSRAM mode here. `lib-builder` already builds a correct `qio_opi`
(octal) variant for each board. That is the difference from Path A: the official tool gets the board
configuration correct, and thus there is no boot loop.

### B.3 Build (the slow part)

```bash
# Docker:
docker run --rm -v "$PWD":/arduino-esp32 -e "TARGET=esp32s3" \
  espressif/esp32-arduino-lib-builder ./build.sh -t esp32s3

# Native / WSL:
./build.sh -t esp32s3
```

This makes a clone of ESP-IDF (~2 GB), does the install of the toolchain, and builds the libraries. Expect **30 to
60 minutes** the first time, and less after that. At the end, the libraries are under
`out/tools/esp32-arduino-libs/esp32s3/`.

**Do not let it use each CPU core.** The IDF build needs much memory. The use of each core can stop or
crash a workstation. Put a limit on it. The helper script does this by itself: half of the CPU core count
by default, or `--jobs N` to set the number. By hand, put this before the build:
`CMAKE_BUILD_PARALLEL_LEVEL=6 MAKEFLAGS=-j6 ./build.sh -t esp32s3`.

### B.4 Install into your core (with a backup)

```bash
CORE=~/.arduino15/packages/esp32/tools/esp32s3-libs/3.3.10   # your version
cp -a "$CORE" "$CORE.bak"                                    # ALWAYS back up first
cp -a out/tools/esp32-arduino-libs/esp32s3/. "$CORE/"
```

To go back later, remove `$CORE`, and change the name of `$CORE.bak` back.

On **Windows**, your core is at
`C:\Users\<you>\AppData\Local\Arduino15\packages\esp32\tools\esp32s3-libs\<ver>`. If you built in WSL,
install directly into it, with
`--core-dir /mnt/c/Users/<you>/AppData/Local/Arduino15/packages/esp32/tools/esp32s3-libs/<ver>`.

### B.5 Build your sketch again, fully clean

In the Arduino IDE, select an **S3 board with PSRAM = OPI PSRAM**. For the first flash, set
`Erase All Flash Before Sketch Upload: Enabled`. Close the IDE and open it again, then do **Sketch,
Verify**. Thus no old object files stay. Each `EXT_RAM_BSS_ATTR` array now goes into PSRAM.

## The helper script

[`rebuild_arduino_core_psram.sh`](rebuild_arduino_core_psram.sh) does the Path B steps B.2 to B.4 for you.
It makes the clone, adds the flag, builds with a limit on the CPU core count, makes a backup, and does the
install:

```bash
tools/psram/rebuild_arduino_core_psram.sh                 # auto-detect core, ref idf-release_v5.5
tools/psram/rebuild_arduino_core_psram.sh --branch release/v5.3
tools/psram/rebuild_arduino_core_psram.sh --jobs 4        # cap to 4 cores
tools/psram/rebuild_arduino_core_psram.sh --no-install    # just build; install yourself
tools/psram/rebuild_arduino_core_psram.sh \
  --core-dir /mnt/c/Users/you/AppData/Local/Arduino15/packages/esp32/tools/esp32s3-libs/3.3.10
```

Run it in Linux, WSL or macOS. It makes a backup of your core before it touches it. It puts a limit on the
parallel jobs: by default, half of the CPU core count. Thus it does not take all of the machine.

After the install of the libraries, it applies two small compatibility fixes by itself. The
`idf-release_v5.5` tool uses a newer commit than the standard `arduino-cli` 3.3.x **hardware** core beside
it. The two are different in a way that breaks a sketch build:

1. It removes the new `include/newlib/platform_include/errno.h` shim, which is an `#include_next` wrapper.
   With the include order of `arduino-cli`, that `#include_next` gets the network stack `errno.h` of the
   core beside it, and not the `errno.h` of `newlib`. Then `<errno.h>` does not define `errno`, and
   `FS/vfs_api.cpp` fails with `'errno' was not declared`. The standard libraries do not have that file.
2. It makes `__wrap_esp_log_write` / `__wrap_esp_log_writev` local in `libespressif__esp_diagnostics.a`. The
   newer `esp_diagnostics` puts a wrapper on those log symbols. They collide with the
   `esp32-hal-log-wrapper.c` of the Arduino core itself, with a link error for a second definition. The same
   object also has `__wrap_log_printf`, which the core needs. Thus the script makes only those two symbols
   local. The good symbol stays, and the symbols of the core win.

A test on an ESP32-S3 verifies both from end to end. A 48 KB `EXT_RAM_BSS_ATTR` array links into
`.ext_ram.bss` at `0x3c050000`, with no internal DRAM. The board can read and write it at run time. The
board does a clean boot, and adds up the whole array correctly. If you build the libraries by hand (Path
B), apply these two fixes yourself.

## Verify that it worked

Do not trust it, check it. There are two ways.

**Static check (the ELF, with no flash).** Find the `.elf` of your build, then:

```bash
# find the toolchain nm; then:
xtensa-esp-elf-nm firmware.elf | grep -i s_pool
#   3c0e0000 b _ZL6s_pool      <- 0x3C... = PSRAM   (good)
#   3fc994d8 b _ZL6s_pool      <- 0x3F... = internal DRAM  (flag not active / no clean rebuild)

xtensa-esp-elf-readelf -S firmware.elf | grep ext_ram
#   [18] .ext_ram.bss  NOBITS  3c0e0000 ...   <- a real section at a PSRAM address (good)
```

**Run time check.** In `setup()`:

```c
#include <esp_heap_caps.h>
Serial.printf("pool external_ram=%d, internal free=%u\n",
              (int)esp_ptr_external_ram((void*)your_pool),
              (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
```

`external_ram=1` means that it is in PSRAM. The free internal RAM is also larger by about the size of the
pool, compared with the DRAM build.

## Problems and troubleshooting

### Problem 1: boot loop, octal or quad PSRAM

Symptom: the board does a reset again and again. The serial port shows `rst:0x7 (TG0WDT_SYS_RST)` and
nothing else. Cause: the PSRAM mode is **quad**, but your chip is **octal** (or the reverse). Thus PSRAM
never starts, and the zero fill of the `.ext_ram.bss` region causes a fault.

Fix: match the mode to the chip. Use `CONFIG_SPIRAM_MODE_OCT=y` for N16R8-class (OPI) boards, and quad for
most WROVER modules. On Path A, confirm that the mode stays as you set it, because the IDF component build
can change it back with no signal.

### Problem 2: the array is still in internal RAM

The flag had no effect, or you did not do a **full clean** build. Check the ELF again (section above). On
Path A, confirm that `CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y` is in the generated
`.../config/sdkconfig.h`. On Path B, confirm that you built the libraries again, and copied them into the
correct core version.

### Problem 3: a crash only during a write to flash or NVS

The documentation of Espressif says this. When the flash cache is off (for example, during a write to the
flash), the external RAM is also not available. Your code can touch a PSRAM pool on the same core **while** a
flash write (an NVS commit, OTA) is in progress. Then you get a crash: an illegal cache access. If
you do heavy NVS/OTA work, keep it off the core that serves HTTP/2 or QUIC.

### Problem 4: the `-D` short way crashes

Only `-DCONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY` in the build flags, against the **standard** core,
makes the application _think_ that the region has a map when it has none. That causes a crash at boot.
There is no short way: you must build the framework again.

## Alternative: the `extram_bss` linker fragment

In place of a tag on one variable with `EXT_RAM_BSS_ATTR`, ESP-IDF can move the whole `.bss` of a
component or a library to PSRAM. It uses the linker fragment scheme `extram_bss` (a `linker.lf` with
`[mapping]`, which maps `* (extram_bss)`). It needs the **same**
`CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y`.

The library uses the attribute on each variable in its place. Thus _only_ the large pool moves to PSRAM,
and the rest of the state stays in fast internal RAM. This section mentions it only to be complete.

## Summary

- Standard Arduino core: `EXT_RAM_BSS_ATTR` does **nothing**, and the pool stays in DRAM.
- To put a pool with no heap into PSRAM, you must **build the framework again** with
  `CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY=y`. Use Path A (one line for PlatformIO) or Path B
  (`esp32-arduino-lib-builder`).
- Match the **PSRAM mode** to your chip (octal for N16R8), or it has a boot loop.
- Always **verify** with `nm`/`readelf` (address `0x3C...`) before you trust it.
