# Building with ESP-IDF (CMake / idf.py)

ProtoCore ships three build paths that all compile the same `src/`:

| Toolchain           | Build file it uses                     | How you build           |
| ------------------- | -------------------------------------- | ----------------------- |
| Arduino IDE / CLI   | `library.properties`                   | open the `.ino`, Upload |
| PlatformIO          | `library.json`                         | `pio run`               |
| **ESP-IDF (CMake)** | `CMakeLists.txt` + `idf_component.yml` | `idf.py build`          |

This directory documents the **ESP-IDF** path. The library calls some Arduino APIs (Wi-Fi, `millis`,
`Serial`). Thus under ESP-IDF, it builds with **arduino-esp32 as a component**. That is the official way
to use Arduino libraries from `idf.py`. The ESP Component Manager gets arduino-esp32 for you, as the
`idf_component.yml` at the root of the repository says.

## What you need

- **ESP-IDF 5.3, 5.4, or 5.5** (arduino-esp32 3.3.x targets that range). Install it the usual way:
  <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/get-started/>.
- A target of **esp32** or **esp32s3** (the targets of the tests of this library).

Arduino as a component needs two `sdkconfig` options. [`minimal/sdkconfig.defaults`](minimal/sdkconfig.defaults)
already sets them:

```
CONFIG_FREERTOS_HZ=1000     # Arduino needs a 1 kHz tick
CONFIG_AUTOSTART_ARDUINO=y  # runs setup()/loop() like an .ino sketch
```

## Build the examples in this repo

Two projects here build the library straight from this checkout (no download of the library itself):

- [`minimal/`](minimal/) - a web server with one route, the smallest possible sketch.
- [`Industrial_ESPIDF/`](Industrial_ESPIDF/) - an **industrial edge gateway**: a web dashboard **plus** a
  Modbus TCP slave **plus** an SNMP agent, one device in front of a control network. It also shows how to
  turn `PROTOCORE_ENABLE_*` features on for an `idf.py` build (`add_compile_definitions`, see below).

Build `minimal/`. The industrial example is the same: `cd` into its directory in its place:

```sh
cd examples/esp-idf/minimal
idf.py set-target esp32          # or: idf.py set-target esp32s3
idf.py build                     # first build also fetches arduino-esp32 (a few minutes)
# set your Wi-Fi SSID/PASSWORD in main/main.cpp, then:
idf.py -p <PORT> flash monitor
```

You should see the device join Wi-Fi, print its IP, and serve `Hello ...` at `http://<ip>/`.

## Use the library in your own ESP-IDF project

**Option A - local checkout (what the example does).** Point IDF at the repo root, which is itself
the component, in the top level `CMakeLists.txt` of your project (before `project()`):

```cmake
set(EXTRA_COMPONENT_DIRS "/path/to/ProtoCore")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(my_app)
```

**Option B - from the ESP Component Registry** (once published):

```sh
idf.py add-dependency "dstroy0/ProtoCore^5.101.0"
```

Either way, have your `main` component require it:

```cmake
idf_component_register(SRCS "main.cpp" INCLUDE_DIRS "."
                       REQUIRES arduino-esp32 ProtoCore)
```

`ProtoCore` is the component name. With Option A, it is the name of the directory at the root of the
repository. Thus keep that name for the directory, or get it as the `main/CMakeLists.txt` of the example
shows.

## Turning features on

Each subsystem is behind a `PROTOCORE_ENABLE_*` flag, which is off by default (only the core HTTP server
is on). To set the flags for a build, add compile definitions in the top `CMakeLists.txt` of your project,
before `project()`:

```cmake
add_compile_definitions(PROTOCORE_ENABLE_WEBSOCKET=1 PROTOCORE_ENABLE_TLS=1)
```

[`src/protocore_config.h`](../../src/protocore_config.h) and the online documentation have the full flag
list, and what each flag adds. TLS, HTTP/2 and HTTP/3 also need PSRAM (build for `esp32s3`, with PSRAM on
in `menuconfig`).
