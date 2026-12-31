<p align="center">
  <img src="docs/banner.svg" alt="ProtoCore" width="100%">
</p>

# ProtoCore (\@dstroy0)

[![Version](https://img.shields.io/badge/version-v2.0.7-blue)](https://github.com/dstroy0/ProtoCore/blob/main/docs/CHANGELOG.md)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-4c1)](LICENSE)
[![Documentation](https://img.shields.io/badge/documentation-ProtoCore-22d3ee)](https://dstroy0.github.io/ProtoCore/)
[![Features](https://img.shields.io/badge/features-browse-6366f1)](https://dstroy0.github.io/ProtoCore/features.html)
[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.25754139-1682d4)](https://doi.org/10.5281/zenodo.25754139)

[![ESP32 Build](https://github.com/dstroy0/ProtoCore/actions/workflows/esp32-build.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/esp32-build.yml)
[![Arduino Build](https://github.com/dstroy0/ProtoCore/actions/workflows/arduino-build.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/arduino-build.yml)
[![Test & Analyze](https://github.com/dstroy0/ProtoCore/actions/workflows/test-report.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/test-report.yml)
[![Interoperability Harness](https://github.com/dstroy0/ProtoCore/actions/workflows/interop-harness.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/interop-harness.yml)
[![CodeQL](https://github.com/dstroy0/ProtoCore/actions/workflows/codeql.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/codeql.yml)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=ProtoCore&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=ProtoCore)
[![Pentest](https://github.com/dstroy0/ProtoCore/actions/workflows/pentest.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/pentest.yml)
[![Format Code](https://github.com/dstroy0/ProtoCore/actions/workflows/format-code.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/format-code.yml)

[![Markdown Formatting](https://github.com/dstroy0/ProtoCore/actions/workflows/markdown-format.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/markdown-format.yml)
[![CSpell](https://github.com/dstroy0/ProtoCore/actions/workflows/spellcheck.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/spellcheck.yml)
[![Documentation](https://github.com/dstroy0/ProtoCore/actions/workflows/docs.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/docs.yml)
[![Feature Tables](https://github.com/dstroy0/ProtoCore/actions/workflows/feature-tables.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/feature-tables.yml)
[![Web Assets](https://github.com/dstroy0/ProtoCore/actions/workflows/web-assets.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/web-assets.yml)
[![Change Log](https://github.com/dstroy0/ProtoCore/actions/workflows/changelog.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/changelog.yml)
[![Release Arduino Library](https://github.com/dstroy0/ProtoCore/actions/workflows/release.yml/badge.svg)](https://github.com/dstroy0/ProtoCore/actions/workflows/release.yml)

A network server for a microcontroller, with many protocols and a fully deterministic memory footprint. It has RFC 7230 compliant request parsing, and an architecture in the layers of the OSI model. It serves HTTP/1.1/2/and 3 over QUIC, HTTPS/TLS/DTLS, SSH (full OpenSSH interoperability), Telnet, SNMP, and post quantum crypto.

**Supported today:** ESP32, each of its 13 variant profiles. The core is neutral C, with no code for one vendor. Arm and TI C2000 are in progress, and [`docs/ROADMAP.md`](docs/ROADMAP.md) records the work.

## Active development

> [!WARNING]
>
> 1. **Expect breaking changes.**
> 2. **We fix things the right way and put security and correctness first.**
> 3. **We do not write a shim for backwards compatibility.**
> 4. **We only support the latest version of the library, of each toolchain and of each platform.**
> 5. **Each release has a version tag.**

> [!WARNING]
>
> - Pin an exact version if you need stability until we lock the core. **The code is the source of truth.**
> - Read [CHANGELOG.md](docs/CHANGELOG.md) before every upgrade.

## Audit status

> [!WARNING]
> **NO 3RD PARTY AUDITED THIS LIBRARY**
>
> No third party reviewed this library. We did not lock the core yet. A locked core makes contribution and collaboration practical, and outside ideas had no time to flow in. We measure the current verification state, and we do not claim it.

> [!WARNING]
> **YOU ARE THE 3RD PARTY**
>
> Your contributions are valuable. Please report your findings. If no one recorded your bug before and it is genuine, we give you clear credit in `src/`, in `docs/BUGS.md` and in each other system it touches. That can be the architecture, the API or a subsystem. You choose the form of the credit: your name, a handle, an email address or no name.
>
> [`docs/AUDIT.md`](docs/AUDIT.md) [`docs/STANDARDS.md`](docs/STANDARDS.md)

<!-- BEGIN GENERATED PROJECT STATUS (tools/ci_tooling/generate/gen_readme_intro.py) -->

<!-- prettier-ignore-start -->

| | |
| --- | --- |
| Host test suite | **9,457 tests** pass across 431 native environments |
| Measured coverage | **99.4% line**, **97.2% branch** over 388 instrumented files |
| External audit | **none** - no third party has reviewed this library |

CI measures the coverage over all of `src/`, and it excludes nothing. The numbers come from `test/coverage.xml` and `test/TEST_REPORT.md`, and CI writes both files.

<!-- prettier-ignore-end -->

<!-- END GENERATED PROJECT STATUS -->

## Verification and timing

[The verification page](docs/verification.md) names the check for each question about the library, and what is open. The two
parts below are in work, and their pages give the counts.

- [The traceability matrix](docs/TRACEABILITY.md) goes from each rule of an RFC to its code and its test, and back.
- [Worst-case execution time](docs/wcet.md) has a formula for each entry, from its machine code. The macro that bounds a loop
  is in the formula by its name. The page also has the formula for the load of the processor.

The times in that table are of a host. Measure your own board before you depend on a time.

## Overview

<!-- BEGIN GENERATED API FLOW (tools/ci_tooling/generate/gen_api_flow.py) -->

<!-- prettier-ignore-start -->

> `tools/ci_tooling/generate/gen_api_flow.py` writes this block from the public API, `protocore_builtins.c` and `presentation/`. Do not change it by hand. The picture is an SVG with native text labels, and thus it stays sharp at each scale and you can select the text. Its Mermaid source is [`docs/diagrams/api_flow.mmd`](docs/diagrams/api_flow.mmd).

**How to read it:** follow the arrows. A **request comes in** at the top from a client. It travels **down** through the four OSI layers: L4 wire bytes, L5 protocol pick, L6 decode into a request and L7 your routes. Your handler runs, and the **response goes back out** along the **green** arrows. Each box shows a step in plain English, with the exact function under it. You only write the two **amber** parts: register your routes (top) and your handler (middle).

The one idea to keep: the library turns each HTTP version (1.1, 2, 3) into the *same* request, and answers it through *one* response path. So your routes and your handler never see which protocol a client used.

| Color | Layer |
| --- | --- |
| Amber outline | **L4 Transport** - raw bytes on/off the wire |
| Green | **L5 Session** - the two seams that pick the protocol in and frame the reply out |
| Blue | **L6 Presentation** - decrypt + turn bytes into a request |
| Indigo | **L7 Application** - route matching + your handlers |
| Solid amber fill | the parts **you** write |

<a href="docs/diagrams/api_flow.svg" title="Open the request-lifecycle diagram full size">
  <img alt="Request lifecycle: a request travels down the OSI layers to your handler; the response returns" src="docs/diagrams/api_flow.svg" width="460">
</a>

<!-- prettier-ignore-end -->

<!-- END GENERATED API FLOW -->

## Quick start

<!-- BEGIN GENERATED QUICK START (tools/ci_tooling/generate/gen_readme_intro.py) -->

<!-- prettier-ignore-start -->

> This is a verbatim copy of [`examples/Foundation/Basic/Basic.ino`](examples/Foundation/Basic/Basic.ino), and CI builds that sketch. If the API changes, that sketch fails to build and this block changes with it.

```cpp
#include "protocore.h"
#include "network_drivers/physical/physical/physical.h"

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";


// Every handler takes the connection's slot_id and the parsed request, and
// replies through send_text(). Pass slot_id back so the reply reaches the
// connection that asked.
void handle_root(embed_u8 slot_id, HttpReq *req)
{
    send_text(slot_id, 200, "text/plain", "Welcome to ProtoCore!");
}

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    while (!protocore_physical_wifi_up())
    {
        delay(250);
    }

    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("IP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    on_http("/", HTTP_GET, handle_root);

    // begin() returns 1 on success and a negative value on failure (listener
    // pool full or a listen error). -1 is truthy. Thus test for "< 0", not "!result".
    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin() failed (error %d)\n", result);
        return;
    }
    Serial.println("Server started on port 80");
}

void loop()
{
    // Drives the full pipeline each iteration:
    //   1. Timeout sweep (force-closes idle connections)
    //   2. Event queue drain (TCP connect/data/disconnect events)
    //   3. HttpRoute dispatch for completed requests
    //   4. Auto-sends 400 / 413 / 414 / 501 for parser error states
    // No request is processed off this call. Thus loop() must never block.
    handle();
}
```

Set `SSID` / `PASSWORD`, flash, and open Serial at 115200 for the IP. Full walkthrough: [`examples/Foundation/Basic`](examples/Foundation/Basic/README.md).

<!-- prettier-ignore-end -->

<!-- END GENERATED QUICK START -->

MMgr, embedded_types and idemIP are in `deps/MMgr`, `deps/embedded_types` and `deps/idemIP`.
Clone with `git clone --recurse-submodules`, or run `git submodule update --init` in a clone.

## 📚 Documentation

**[Read the Full Documentation Here 📖](https://dstroy0.github.io/ProtoCore/)**

**[Interactive build configuration tool ⚙️](https://dstroy0.github.io/ProtoCore/configurator.html)**: pick the features you need, set their values, and copy out a `platformio.ini` `build_flags` block (or the `#define`s). The tool resolves each dependency, and it writes only the values that differ from a default. It reads `src/protocore_config.h`. So it always agrees with the library.

The technical reference documentation is on a web page of its own. The local Markdown copy is at [`docs/README.md`](docs/README.md). The [feature reference](docs/FEATURES.md) gives each option. The [secure boot and flash encryption guide](docs/SECURE_BOOT.md) gives the hardening steps for a production deployment. To connect a codec to a PLC, an inverter, a power grid sensor or another board, read the [hardware connection and settings guide](docs/HARDWARE_HOOKUP.md). It gives the transceiver, the port and the settings for each one.

## Features

**Each feature is optional.** A build carries only the HTTP/1.1 core until you name a flag. So the footprint is what you asked for, not what the library ships with. The map below is live: click a layer to browse that group.

<!-- BEGIN GENERATED FEATURE TABLES (tools/ci_tooling/generate/gen_feature_tables.py) -->

<!-- prettier-ignore-start -->

**265 features**, each one a `PROTOCORE_ENABLE_*` flag of the build that is off until you ask for it. Core HTTP/1.1 parsing, routing, middleware, JSON, templates and chunked responses are always on, and they are not flags.

<a href="https://dstroy0.github.io/ProtoCore/features.html" title="Browse every feature">
  <img alt="Feature map: the OSI stack and the feature groups on each layer" src="docs/diagrams/features_map.svg" width="100%">
</a>

| Layer | Features | For example |
| --- | --- | --- |
| **Foundation** | 18 | Config IO, Config Store, Device ID, DMA Peripheral Ingest, … |
| **Physical & Data Link (L1-L2)** | 32 | ADS1115, BLE GATT, Bus Capture, CC1101, … |
| **Network (L3)** | 7 | Dns Resolver, DNS Wire Codec, Happy Eyeballs, IPv6, … |
| **Transport (L4)** | 8 | Accept Throttle, IP Allowlist, Keep-Alive, Per IP Throttle, … |
| **Session (L5)** | 5 | SSH, SSH Compression, SSH SCP, SSH SFTP, … |
| **Presentation (L6)** | 21 | Auth, Auth Lockout, CBOR, CloudEvents, … |
| **Application (L7)** | 174 | AD9238, Adaptive mDNS, ADS (Beckhoff), AMQP, … |

**[Browse all of them →](https://dstroy0.github.io/ProtoCore/features.html)**: a filter, a group for each layer and one line for each feature. The full descriptions are in [FEATURES.md](docs/FEATURES.md). Both pages come from it, and thus they cannot drift.

<!-- prettier-ignore-end -->

<!-- END GENERATED FEATURE TABLES -->

## Build-flag dependencies

Most features are independent. A few build on another feature and do not
compile without it. The build stops on each hard dependency with a clear
`#error`. Thus an illegal combination fails fast, and does not give a linker error
that says less. Enable a child flag only together with its parent.

<!-- BEGIN GENERATED FLAG DEPS (tools/ci_tooling/generate/gen_flag_deps.py) -->

<!-- prettier-ignore-start -->

> `tools/ci_tooling/generate/gen_flag_deps.py` writes this block from the `PROTOCORE_ENABLE_<A>_NEEDS_<B>` symbols in [`src/protocore_config.h`](src/protocore_config.h). Do not change it by hand. The picture is an SVG. Each node is a link to the entry of its feature, and a hover text on it names what it needs. Graphviz source: [`docs/diagrams/flag_deps.dot`](docs/diagrams/flag_deps.dot).

Each **green** node is a parent feature, and each **blue** node is a child that needs it. Without the parent, a hard `#error` stops the build. A green **`TLS`** mark on a node means that the feature also needs `PROTOCORE_ENABLE_TLS`. The mark takes the place of an edge, and thus no lines cross. **Hover on a flag for what it needs, and click it to read the feature.** The list below gives the derived flags and the PSRAM-class features, which have no edge, and thus the graph stays a clean family forest.

<a href="docs/diagrams/flag_deps.svg" title="Open the build-flag dependency graph full size">
  <img alt="Build-flag dependencies" src="docs/diagrams/flag_deps.svg">
</a>

> Not drawn (thus no two lines of the graph cross): **`PROTOCORE_ENABLE_RANGE`** also need `PROTOCORE_ENABLE_FILE_SERVING`; **`PROTOCORE_ENABLE_EDGE_CACHE`** also need `PROTOCORE_ENABLE_HTTP_CLIENT`; **`PROTOCORE_ENABLE_DASHBOARD`, `PROTOCORE_ENABLE_DOCSTORE`, `PROTOCORE_ENABLE_SENML`** also need `PROTOCORE_ENABLE_JSON`; **`PROTOCORE_ENABLE_MDNS_ADAPTIVE`** also need `PROTOCORE_ENABLE_PROMISC`; **`PROTOCORE_ENABLE_FTP_SESSION`, `PROTOCORE_ENABLE_SSH_CLIENT`** also need `PROTOCORE_ENABLE_TCP_CLIENT`; **`PROTOCORE_ENABLE_NTP_SERVER`, `PROTOCORE_ENABLE_PROVISIONING`, `PROTOCORE_ENABLE_SNMP_TRAP`, `PROTOCORE_ENABLE_SNMP_V3`** also need `PROTOCORE_ENABLE_UDP`; **`PROTOCORE_ENABLE_DASHBOARD`, `PROTOCORE_ENABLE_WEB_TERMINAL`** also need `PROTOCORE_ENABLE_WEB_ASSETS`.

<details><summary><b>Auto-derived flags</b> - enabling the left flag turns the right one on for you; do not set it yourself.</summary>

| Enabling this... | ...auto-enables |
| --- | --- |
| `PROTOCORE_ENABLE_OTA` | `PROTOCORE_ENABLE_STREAM_BODY` |
| `PROTOCORE_ENABLE_UPLOAD` | `PROTOCORE_ENABLE_STREAM_BODY` |
| `PROTOCORE_ENABLE_WEBDAV` | `PROTOCORE_ENABLE_STREAM_BODY` |
</details>

<details><summary><b>PSRAM-class features</b> - the pool cannot fit internal DRAM; enable `*_IN_PSRAM` or acknowledge with an `*_ACK_DRAM` opt-out.</summary>

| Feature | Gate |
| --- | --- |
| `PROTOCORE_ENABLE_SSH_ZLIB` | PSRAM pool |
| `PROTOCORE_ENABLE_TLS` | MAX_TLS_CONNS gt 1 |
</details>

_70 hard dependencies, 2 PSRAM gates, 3 derived flags._

<!-- prettier-ignore-end -->

<!-- END GENERATED FLAG DEPS -->

## Build Footprint

Most of the jump from a bare sketch to a running server comes from the WiFi driver, and not from this library. An
empty RTOS/Arduino sketch is already ~228 KB flash / ~21 KB RAM. The larger RAM of TLS is the memory of its
connections (`MAX_TLS_CONNS`). An outbound client links no code until a sketch calls it.

<!-- BEGIN GENERATED FOOTPRINT BUDGET (tools/ci_tooling/generate/feature_budget.py) -->

<!-- prettier-ignore-start -->

> `tools/ci_tooling/generate/feature_budget.py` writes this block from isolated ESP32 builds. Do not change it by hand.

Measured on `esp32dev` (Arduino core). The **default server** (HTTP + WebSocket + SSE + multipart + static files + Basic auth) is **735 KB flash / 64.6 KB RAM** on a chip with 1,280 KB flash / 320 KB RAM. Each feature past that is optional and links only what you name.

**[Build footprint of each feature →](docs/FOOTPRINTS.md)**: 95 features that add measurable flash. Isolated builds measure each one as a range, from the best case to the worst case. In the best case, its dependencies are already in the link. In the worst case, the budget includes them. The absolute total of each example is there too.

<!-- prettier-ignore-end -->

<!-- END GENERATED FOOTPRINT BUDGET -->

The examples for each feature are under [`examples/`](examples/).

## Compatibility

- **Supported today**: ESP32, 13 variant profiles (classic, S2, S3, S31, C2, C3, C5, C6, C61,
  H2, H21, H4, P4). Each profile has its own flash and PSRAM default values in
  [`src/ports/board_profiles/esp/`](src/ports/board_profiles/esp/).
- **Host machines**: the same core builds and runs on a host machine. The host test suite runs it there.
  embedded_types gives the scheduler the arm of a host. On Linux,
  [`src/ports/host/tap_link.c`](src/ports/host/tap_link.c) is the network driver. Each frame of
  one TAP device goes to the stack, and each frame of the stack goes to the device. The program `host_tap_echo` serves
  Echo (RFC 862) on it.
- **Frameworks**: Arduino Core (2.x and 3.x), PlatformIO, ESP-IDF (as an Arduino component of ESP-IDF)
- **In progress**: Arm and TI C2000. The core is neutral C, and the HAL selects on variant
  capability, and not on a chip check. What remains is the silicon support of each vendor, and
  [`docs/ROADMAP.md`](docs/ROADMAP.md) records it. TI C2000 is the hard case: `CHAR_BIT == 16`. So there is
  no 8-bit addressable memory and a byte pointer is not a byte pointer.

## Licensing & Commercial Use

This library is dual-licensed.

**Open Source.** This library is, and will **ALWAYS REMAIN, FULLY OPEN-SOURCE** under the AGPLv3 (or later). We commit to maintaining a fully featured, parity-matched open-source version available to everyone - from hobbyists and educators to professionals - without hiding any non-proprietary (e.g. custom protocols, intellectual property, confidential telemetry configurations, etc.) feature behind a commercial paywall. It will always be free to use under the AGPLv3 (or later) in any environment that complies with the AGPLv3 (or later) terms. See the `LICENSE` file.

**A consumer game** takes the AGPL with the consumer game exception, and needs no permission. A
gambling program, a program that sells a chance at a random reward such as a loot box, a machine
that a venue runs, or a program for an organization is not a consumer game. The game can convey its
own code under any terms, and it can keep that code closed. A change to ProtoCore itself stays
under the AGPL, and each person who receives the game can get the source of the change.
See [`LICENSES/AdditionRef-Game-exception.txt`](LICENSES/AdditionRef-Game-exception.txt).

**Commercial.** For teams and applications that cannot meet the AGPLv3 copyleft requirements, a commercial license is available. Contact: Douglas Quigg (dstroy0), dquigg123@gmail.com

**Educators.** Teaching with this? We'd love that. **SERIOUSLY**. Squirty is meant to keep children engaged on the docs page. The docs and styling are set up to appeal to them, hobbyists, and anyone who wants to learn but doesn't know how to style things or glue services together. The library documentation is extensive, very complete, and useful to professionals as well as educators as a teaching tool/classroom prop. If sharing your source under the AGPLv3 isn't practical for a classroom or lab, or you have concerns that have stopped you from using copyleft licensed software before, email Douglas Quigg (dstroy0) at dquigg123@gmail.com from your school address and we'll see what we can do. ESP32 boards are cheap and a hands-on HTTP / IoT-edge stack is a great way into embedded networking. So we're glad to look at education-focused requests one by one. We can't promise an exception for every situation, but please ask. (This is just for genuine educational use; for products, see the commercial option above.) I can help you set up a github repo your students can push to that will help you review their submissions, and walk you through setting up flags for your rubric items. We really need to make an effort to get as many people as possible into the profession, looking at how things work, figuring out how they work on a deeper level, and entering the profession, we need their ideas, we need them now. All great discoveries have come from fresh perspective.

---

<p align="center">
  <img src="docs/squirty.svg" alt="Squirty the Injection Squid" width="64" height="64"><br>
  <b>Squirty the Injection Squid</b> official library mascot.<br>
  <sub>Copyright &copy; Douglas Quigg (dstroy0). All rights reserved.</sub>
</p>
