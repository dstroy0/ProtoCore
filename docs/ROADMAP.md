# Roadmap

Work that is **not complete**. The file has sections by status. Thus you can see the work in progress
without a read of the whole file.

| bucket               | meaning                                                         |
| -------------------- | --------------------------------------------------------------- |
| **Now**              | in progress, or it blocks an item in progress                   |
| **Next**             | agreed, with a defined scope, not started                       |
| **Later**            | wanted, with no defined scope yet                               |
| **Partial**          | a working part is in the tree, with an explicit _Not done_ note |
| **Decision records** | settled questions, kept here so that nobody argues them again   |

**Item states**

- `- [ ]` not started.
- `- [~]` **partial**: part of it is in the tree. The item says what exists and what remains. These are
  the easiest to lose, because from outside they look finished.
- `- [x]` is not in this file. Completed work goes in [DELIVERED.md](DELIVERED.md).

**Size** is `S` / `M` / `L` / `XL`. It is in the tag of the item, beside the standard or vendor that the
item implements, for example `(L, Siemens S7-1200/1500)`.

**Where each part is.** This file is the plan. [DELIVERED.md](DELIVERED.md) is the complete work.
[FEATURES.md](FEATURES.md) is what the library does now. [CHANGELOG.md](CHANGELOG.md) gives the time of each
change.

[ARCHITECTURE.md](ARCHITECTURE.md) holds the design. That includes the work for more than one vendor, and the
work that is the same for each architecture, which this roadmap schedules. Bugs and known limitations are
in [TODO.md](TODO.md) and [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md).

**Each item must keep the core guarantees.** They are no heap after `begin()`, a fixed size for each buffer,
a core that a host test can cover, and a `PROTOCORE_ENABLE_*` flag (default off). Thus it costs nothing
when you do not use it.

## Now

In progress. Each of these is in progress, or it blocks an item in progress.

- [ ] **Symbol prefix sweep** (L, house naming law) - many header types, macros and header functions are
      still in one global C namespace with no prefix. There, generic names such as `CanFrame` and `BerEnc`
      can collide with user code. Check each candidate against the tree before the change. Thus foreign
      names (`PCB`, `PCA9685`, the `PCR_*` silicon registers) stay as they are.
      `python -m tools.ci_tooling.check.check_symbols --summary` gives the current counts.
- [ ] **Include guards to `PROTOCORE_<FILE>_H`** (M, naming law) - some headers still have another form.
      The prefix is `PROTOCORE_`, because a guard must be unique in the build of another person, where
      `PC_*` is a possible name of their own. Two headers are longer than the 31-character limit, and use
      the documented exception of word removal in [SYMBOLS.md](SYMBOLS.md#4-guards-files-and-test-targets).
      Also fix each macro over the same limit. Measure with `tools/ci_tooling/check/check_symbols.py`. Then
      run `--baseline` again, and thus the gate goes down.
- [ ] **PIMPL the state types** (L, encapsulation) - with opaque fixed storage and `static_assert`, and never
      heap (it is not allowed after `begin()`). Then secrets are low in the stack, behind frames that an
      attacker must smash first. That is the same reason as for the crypto scratch region.
- [ ] **`protocore_octet_ptr` and its access functions** (L, needed for TI C2000) - fix lane 0 (the same on
      each target, and NOT the word endianness). Define the native unwrap boundary for the DMA/MAC handoff,
      and the rule that `sizeof` is no longer a wire length.
- [ ] **Hot path frames and masks** (M, throughput) - the other low cost wins in the path for each byte.
      The HTTP/2 frame writer and the WebSocket mask/unmask loop still work one byte at a time, where a loop
      of one word at a time applies. This changes the steady state record throughput, and not the handshake
      latency. Thus measure it for each feature in docs/FEATURE_PERFORMANCE.md. Benchmark before and after,
      and drop the change if the rig does not show the win.

## Next

Agreed, and with a defined scope. Not started yet.

- [ ] **Bulk octet operations in asm** (M, TI C2000 throughput) - move whole words when the lane order agrees, and
      go back to one octet at a time only when the data is not aligned. The throughput is there, and not in
      the access of one octet.
- [ ] **Remove the `arduino-esp32` dependency from the core** (L, no vendor dependency) - thus the ESP-IDF
      component no longer needs it. This vendor leak blocks a build that is the same for each platform.
- [ ] **CMake change** (L, one build for each platform) - a core target that is the same for each platform, and a
      shim for each platform (ESP-IDF, Zephyr, Pico SDK, host). Use an explicit source list, and not a glob.
      Thus the build cannot drift.
- [ ] **`examples/` for each platform** (L, 8 platforms) - Arduino has the full L1-L7 catalog, for lessons.
      Each other platform gets a selected 4-6. Do NOT copy the catalog: 8 platforms x 35 examples is a CI
      matrix that nobody can maintain.
- [ ] **Zephyr as a platform target** (L, one RTOS for each vendor) - the highest value of the set. One example
      that is the same for each vendor covers STM/Nordic/NXP/TI across Arm, RISC-V and Xtensa at one time.
- [ ] **Documents of the guarantees at the asm level** (M, verification) - the claim, then the disassembly, then why
      the disassembly proves it. Constant-time crypto, no heap after `begin()`, bounded ISR paths, and the
      octet abstraction that the compiler removes. Each has a measurement.
- [ ] **`posix/` examples as a CI gate** (S, regression with no hardware) - the only platform that runs
      with no hardware. Thus it is the natural regression net for the other seven.

## Later

Wanted, with no defined scope yet.

- [ ] **RP2350 Arm against RISC-V comparison** (M, Arm and RISC-V on one die) - it has a Cortex-M33 core and a Hazard3 RISC-V
      core on one die. Thus an A/B test of the same build across the two architectures needs no change of board.

<!-- prettier-ignore-start -->
<!-- Prettier does not reach a fixed point on the entry below. It has prose and a checklist in one list
     item, at mixed indent widths. Each pass of prettier changes the indent again. Thus --check cannot
     pass after a format. The generated regions use the same mechanism. -->

- [ ] **Our own radio start and idemIP, our TCP/IP stack, on ESP32** (XL, replaces the vendor blobs and lwIP) -
      precompiled Espressif libraries drive the WiFi MAC and PHY, and the IP stack above them is lwIP.
      You cannot see into either. Their pools, their locks and their worst case paths are exactly the
      values that this library gives as numbers in each other place, and a read of them cannot give those
      values. The target is a `test/core_setup/` radio driver and a clean stack above it, which obey the
      same law as the rest of `src/`.

      The first part is in the tree. `test/reverse_engineering/esp32_mac/xtensa/RADIO_BLOB_REGISTERS.md` lists
                  each peripheral register that the blobs touch, by the function that touches it and in
                  access order, with the call sequence between them. `test/reverse_engineering/esp32_mac/xtensa/blob_registers.py`
                  makes it from the output of `xtensa-esp32-elf-objdump -dr`. Thus it comes from the
                  instruction stream, and it can make the list again for each SDK version. It covers the
                  functions of libphy / librtc / libpp / libnet80211 / libcoexist.

                  What remains, in the order of need:

    - [ ] Name the registers from the peripheral base table of the ESP32 TRM, and thus `0x3FF46030`
          reads as a register. The raw hex does not identify the peripheral. The blobs use mostly a small
          number of windows. `esp_dport_access_reg_read` marks the DPORT windows, which need the
          documented read workaround.
    - [ ] Name the other entries of the `g_phyFuns` table. Two have a name from the shape of their
          arguments. The others need a cross reference of the ROM symbol addresses against `esp32.rom.ld`.
    - [ ] Put the start in order: `phy_init` down through `bb_init`, `agc_reg_init`, `bb_reg_init`,
          `RFChannelSel` and the calibration entry points. Record the registers that each stage writes,
          and what must run before it.
    - [ ] Resolve the indirect calls through `g_phyFuns` and `g_osi_funcs_p`, and thus the function tables
          are a closed list.
    - [ ] Then the stack, **idemIP**, in `include/idemIP`, with its own name. The name is the contract:
          *idem*, the same each time. The run time of an operation is a number that the build gives, and
          not a distribution that a later measurement finds. Fixed pools and no allocation after `begin()`
          are the memory half, and they are already the law here. The time half is the new part.

          - **No jitter, or jitter that the stack makes constant.** When an operation finishes early, the
            stack holds it to its declared budget. Thus the observed run time is the given run time, and it
            does not change across a range. Then the costs can add together, and protocol timing is no
            longer a side channel.
          - **Guaranteed run times.** Each operation declares a budget, as each module declares
            `PROTOCORE_WORK_*` now. A `static_assert` that fails the build proves the memory. The time
            equivalent is still open.
          - **A wait does the work of thread 0.** A wait does not block. While an operation waits, it runs
            the work of thread 0. Thus the dead time becomes a bounded service slice. An operation costs
            its own work and a known number of slices, which is still a constant.
          - **The budgets belong to the user.** They are values in `protocore_config.h`, as each other bound
            is. An application selects its own balance of latency and throughput, and does not get ours.

          `network_drivers/` stays in sections by OSI layer, and uses idemIP. Thus the layers that a reader
          follows do not change: the stack is the base of the layers, and not a peer of them. It takes the
          place of lwIP behind the current `network_drivers/transport` interface, which already hides the
          stack from each layer above.

<!-- prettier-ignore-end -->

### Industrial & standards protocols

In sections by the area of each.

#### Industrial protocol additions

- [ ] **S7comm+** (L, Siemens S7-1200/1500) - the modern S7CommPlus protocol, which comes after the classic
      S7comm (`services/fieldbus/s7comm`, S7-300/400) that the library already has. It uses the same
      COTP/TPKT transport (`services/fieldbus/cotp`). It needs the S7CommPlus PDU frame format, the integrity
      and session handshake (protocol versions and the anti-replay integrity id), and the read and write of
      tag values by symbolic access. It is more difficult than classic S7comm (session keys). Write the codec
      with no heap first, then the session state machine.
- [ ] **PROFIdrive** (L, Siemens drive profile) - the Siemens PROFIBUS/PROFINET drive profile over the
      PROFINET stack: parameter access through PNU, and the standard STW1/ZSW1 control and status telegrams
      with the setpoint and the actual value.
- [~] **FANUC robot interop** (M, R-30iB / R-30iA, **the next machine tool step**) - the robot counterpart of
  the FANUC **FOCAS** CNC codec of the library. FANUC robot controllers have several Ethernet interfaces. Do
  the documented ones first. Start with a codec with no heap, checked byte for byte against a public
  reference. Then verify it on hardware against a real controller. The Siemens SINUMERIK path, to run a robot
  from a CNC, is a separate path that we also want.
    - The **PROFINET / EtherNet-IP** I/O: map the assembly objects of the robot over `services/fieldbus/enip`
      and the PROFINET roadmap item.
    - The **FANUC Robot Ethernet / Stream Motion** UDP position stream.
    - The **KAREL / R-30iB web and socket messages**: SNPX, the RPC of the PC interface of the robot.
    - _Delivered:_ the **Stream Motion** part, `services/machine_tool/fanuc_j519` (`PROTOCORE_ENABLE_FANUC_J519`).
      It is a symmetric codec with no heap for the J519 UDP protocol. It has all six packets, the 9-axis
      binary32 pose / joint / motor current blocks, and the 20-entry threshold tables. A check against the
      public Wireshark decoder `fanuc-stream-motion/packet-fanuc-stream-motion-j519` matches each field
      offset, and the host test `native_fanuc_j519` covers it.
    - _Not done:_ the **PROFINET / EtherNet-IP** assembly object map over `services/fieldbus/enip`, the
      **KAREL / SNPX** socket messages, and the **hardware verification of the J519 codec against a real
      controller**. The codec has only a check against the documented wire format, and no run against
      physical hardware.
- [ ] **Secure machine agent: G-code deployment over one secure port** (L) - the device as a secure local
      agent that sends CNC part programs (G-code) to a machine tool over ONE authenticated, encrypted port.
      The NC program transfer and staging share the current TLS endpoint, or a secured OPC UA channel, or an
      OPC UA for Machine Tools program transfer method. Thus a shop pushes and stages programs to each
      controller through one connection, and not with FTP/USB for each machine.
    - The monitor on the network side is **umati** / **MTConnect** / **FOCAS**.
    - The program push on the device side uses TLS and the file upload
      (`network_drivers/application/upload_service`). It also uses the current **DNC** stream
      (`services/machine_tool/dnc`) for controllers with no network stack.
    - This is the goal that connects the set of machine tool protocols.

#### Bare-bones default build + flash cost of each service

- [~] **Make the default configuration an HTTP server with one purpose** (M) - change the `PROTOCORE_ENABLE_*`
  default values of `src/protocore_config.h`. Then only the core request/response path is on by default. Each
  other feature is off, and a build turns it on with its own flag. A minimal default makes the baseline flash
  and RAM smaller, and each feature becomes a choice of the user. Change each example that needs a feature
  that is on by default to set its flag explicitly. Then check the configurator and the FEATURES grid again.
    - _Delivered:_ each service is off by default. That includes WebSocket, SSE, auth, the file service,
      WebDAV, TCP, UDP, the L6/L7 protocols, each industrial and IoT bus, and storage.
    - _Not done:_ the crypto primitives (`PROTOCORE_ENABLE_SHA1`, `_SHA256`, `_SHA512`, `_AESGCM`,
      `_CHACHAPOLY`, ...) and the flag of some codec (`_HTTP_PARSER`, `_BASE64`, `_SSH_RSA`) are still on by
      default.
- [ ] **A table of the flash cost of each base service** (M) - measure and document the flash (and the
      static RAM) that each base service adds to the minimal baseline. Thus a user can plan the budget of a
      build. `docs/FOOTPRINTS.md` gives the absolute size of each example. Extend
      `tools/ci_tooling/generate/example_footprints.py` to write the difference of "only service X on"
      against the minimal build, and add it as a table in `docs/FOOTPRINTS.md`.

#### Split protocore.c into files that each have one purpose

- [~] **Break `protocore.c` into files under `src/server/`** (L) - divide the large file into translation
  units that each do one job, each with a clear internal header. It is only a move and a split, with no
  behavior change. Thus the native and dual-core builds and the full test suite stay green during the work.
  Keep the rules of the library: each context has an owner, there is no stdlib, and each object has one
  owner. That makes the core easier to correct, extend and maintain.
    - _Delivered:_ `server/io/response` (the send functions), `server/io/middleware`,
      `server/io/webdav_handler`, `server/io/websocket_sse`, `network_drivers/application/file_serving`,
      `network_drivers/application/webdav`, and the HTTP/2 / HTTP/3 code in
      `network_drivers/presentation/http`.
    - _Not done:_ `src/protocore/protocore.c` still has the lifecycle (`listen`, `proto_begin`, `begin_http`,
      `begin_tls`, `restart`, `stop`), the route registration (`on_http`, `on_http_iface`, `on_regex`,
      `on_http_auth`, `on_ws`, `on_sse`, `on_not_found`), the service loop (`handle`, `service_once`, `defer`)
      and `diag`.

#### Functional-safety & industrial-standards profiles (IEC 61784-3, ODVA)

- [~] **IEC 61784-3 black channel Safety Communication Layer (SCL)** (M) - the shared mechanism that each of
  the four profiles below makes specific. It is the residual error model: a CRC signature over the safety
  data, a virtual or actual consecutive number, and a receive watchdog. Its size makes the probability of a
  bad frame that nobody detects meet SIL 3. Add the common primitives once
  (`services/machine_tool/safety_scl`): a CRC signature helper, a monitor counter state machine, and a
  watchdog and timeout guard. Then the codec of each profile combines them. They are pure, and a host test
  covers them against the vectors of each profile.
    - _Delivered:_ `services/machine_tool/safety_scl` (`PROTOCORE_ENABLE_SAFETY_SCL`) has two of the three
      primitives: the monitor counter state machine and the receive watchdog. It also has the fail-safe state
      machine, which combines them with a signature result that the caller gives. A lost, duplicate or
      inserted frame, or a frame out of order, each becomes one compare against the expected counter. Each
      has its own test case.
    - The fail-safe state **stays set** until an explicit `protocore_scl_reset`. A safety layer that becomes
      good again with no signal lets an intermittent fault look like a working link. A later good frame must
      not clear it, and a test asserts that. It is pure, with an explicit `now`, and a watchdog that is safe
      at a wrap. The host test `native_safety_scl` covers it.
    - _Not done:_ the **CRC signature helper**. `shared/crc/crc.h` is the CRC engine, with a parameter for each
      of the width, polynomial, init, reflect and final XOR values. The rest is specific to each profile.
      Each profile defines its polynomial, width and seed. It also defines the **input order**: which fields
      go into the register, and in which order. Those constants are in standards that cost money.
    - A generic `protocore_scl_signature()` must guess that order. A wrong safety CRC is worse than none,
      because it looks correct, and it does not detect the damage that it is for. Thus the caller still
      gives the result of its profile as `signature_ok`. The helper comes **for each profile**, with the codec
      of that profile against its specification: PROFIsafe CRC2, CIP Safety CRC-S1/S3/S5, and the FSoE CRC
      for each part of the data. Each one sets the shared engine.
- [ ] **PROFIsafe (IEC 61784-3-3, PI)** (M) - the SIL3 safety layer over the PROFINET / PROFIBUS codec of the
      library. `PROTOCORE_ENABLE_PROFISAFE` / `services/profisafe`: the Safety-PDU (F-I/O data, the status and
      control byte, the consecutive number and the CRC2 signature), and the F-Parameters (F_Dest_Add /
      F_WD_Time ...) with their CRC1. It also has the host and device watchdog timing. It is a pure codec,
      with a host test and an interop check against a PROFIsafe reference (for example a Siemens F-host or
      `codesys-safety`).
- [ ] **CIP Safety (IEC 61784-3-2, ODVA)** (M) - the SIL3 safety extension of CIP, over the EtherNet/IP and CIP
      codec of the library. `PROTOCORE_ENABLE_CIP_SAFETY` / `services/protocore_cip_safety`: the safety I/O
      message (Base and Extended format: Mode Byte, Actual and Complemented data, Time Stamp,
      CRC-S1/S3/S5). It also has the Time Coordination exchange, and the producer and consumer time
      expectation of the safety connection (`SafetyOpen` / `SafetyClose`). It is a pure codec, with an interop
      check against an ODVA CIP Safety originator.
- [ ] **FSoE / Fail Safe over EtherCAT (IEC 61784-3-12, ETG)** (L) - the SIL3 safety layer over EtherCAT.
      `PROTOCORE_ENABLE_FSOE` / `services/fsoe`: the FSoE frame (Command, SafeData, a CRC for each part of the data,
      Connection-ID and sequence), the FSoE connection state machine (Reset -> Session -> Connection ->
      Parameter -> Data), and the watchdog. **It needs an EtherCAT (mailbox) base transport first**, and the
      library does not have EtherCAT yet. FSoE itself is a black channel. Thus a host test can cover it alone,
      against the ETG.5100 vectors.
- [ ] **IO-Link Safety (IO-Link Community)** (M) - functional safety over the IO-Link (SDCI, IEC 61131-9) codec
      of the library. `PROTOCORE_ENABLE_IOLINK_SAFETY` / `services/iolink_safety`: the OSSDe signal, and the
      safety PDU over IO-Link process data / ISDU (CRC, counter, watchdog, FS-Master / FS-Device roles). It is
      a pure codec, with a host test against the vectors of the IO-Link Safety test specification.
- [ ] **ODVA CIP Security (CIP Networks Library Vol 8)** (L) - the ODVA _security_ profile (not safety) for
      EtherNet/IP. It gives device authentication, integrity and confidentiality through **TLS (EtherNet/IP
      TCP) and DTLS (UDP I/O)**, with X.509 identities. It also has the CIP Security object model: the
      EtherNet/IP Security, Certificate Management and QoS objects.
    - It uses the crypto that the library already has: the TLS 1.3 engine of the library, the **DTLS 1.3**
      stack (`network_drivers/presentation/security/dtls`), Ed25519 and X.509. Thus it is mostly the CIP
      object code that binds those to `services/fieldbus/enip`.
    - `PROTOCORE_ENABLE_CIP_SECURITY` / `services/protocore_cip_security`, with an interop check against an
      ODVA CIP Security stack.
- [ ] **PI (PROFIBUS & PROFINET International) - PROFINET Security** (L) - PI owns the PROFINET / PROFIBUS
      codec of the library and the PROFIsafe profile above. Its security counterpart of the CIP Security of
      ODVA is **PROFINET Security**. That is the Security Class 1/2/3 model: integrity and authenticity
      through a SecurityControl header and a MAC on each frame, then confidentiality, with a certificate or
      802.1X device identity.
    - `PROTOCORE_ENABLE_PROFINET_SECURITY` / extend `services/fieldbus/profinet`: the SecurityControl and
      the integrity MAC wrapper of the frame, and the identity from a certificate.
    - It uses the crypto of the library (HMAC / AES-GCM, X.509), with an interop check against a PROFINET
      Security controller.

#### Industrial wireless & QoS (WirelessHART, DiffServ, IEC 62657-2)

- [ ] **WirelessHART (IEC 62591)** (L) - the 2.4 GHz IEEE 802.15.4 TDMA mesh with a channel hop schedule, which carries
      the HART application layer. It goes on top of the HART command codec of the library
      (`services/fieldbus/hart`, FieldComm Group). The realistic part is the WirelessHART command set (network
      manager and device commands) and the network management data (superframe, link and route reports), as
      a pure codec over HART. The full TSMP TDMA MAC and the channel hop schedule are radio firmware, as for
      the other 802.15.4 radios, and they need hardware. `PROTOCORE_ENABLE_WIRELESSHART` /
      `services/wirelesshart`.
- [ ] **Wireless coexistence management (IEC 62657-2)** (M) - obey IEC 62657-2. Thus the device operates
      correctly in a full industrial 2.4 / 5 GHz band that WLAN, WirelessHART, ISA100, Bluetooth and Zigbee
      share. It needs a channel selection that knows the coexistence rules, a spectrum use and interference
      report for a central coexistence manager, and a backoff and channel block list policy.
      `PROTOCORE_ENABLE_COEXISTENCE` / `services/coexistence`: the report data model and the channel plan
      policy engine (pure, with a host test). The RF scan of the radio driver gives it its input.

#### Wi-Fi roaming (IEEE 802.11r / k / v)

The roam decision is in `network_drivers/datalink/roaming` (`PROTOCORE_ENABLE_ROAMING`). The three items below
connect it to the supplicant and the radio.

- [ ] **802.11r Fast BSS Transition (FT)** (M) - authenticate and derive the PTK with the target AP before the
      roam. Thus the reassociation completes in **< 50 ms**, with no full 4-way handshake on the new AP. On
      ESP32, the FT key hierarchy (PMK-R0 / PMK-R1) and the FT handshake are in the Wi-Fi supplicant. Thus
      this item is to turn it on and set it (`PROTOCORE_ENABLE_FAST_ROAM`, PSK or WPA2/3-Enterprise FT), to
      show the handover time, and to keep the safety flows fixed across the transition. Measure the handover
      on the S3 rig against the 50 ms budget.
- [ ] **802.11k Radio Resource Measurement (neighbor reports)** (S) - ask the AP for its neighbor report (the
      candidate BSSIDs and channels). Thus the device selects a roam target with no full scan off its
      channel. Give that list to the roam decision. `PROTOCORE_ENABLE_RRM`.
- [ ] **802.11v BSS Transition Management (BTM)** (S) - accept a roam that the network suggests (BTM Request ->
      Response), and do it. Thus the infrastructure can move the device to a better AP before its signal
      drops. Give the request to the roam decision. `PROTOCORE_ENABLE_BTM`.

#### Default sizes for each variant (do not limit the larger boards)

- [ ] **Remove the size values from the `build_opt.h` of each example** (S) - after the default of each tier is
      complete, examine each example that sets its own smaller values. MeshCache is one:
      `PROTOCORE_EDGE_CACHE_SLOTS=2`, `PROTOCORE_EDGE_FETCH_SLOTS=1`, `PROTOCORE_MESH_MAX_PEERS=1`. Remove the
      value where the default of the classic ESP32 tier already fits. Thus the example shows the
      intended configuration on each board, and not the smallest one.
- [ ] **CI: assert the two ends of the range** (S) - keep the Arduino Build link check of the classic ESP32
      `dram0_0_seg`. Add an S3/PSRAM build of the same large examples, and assert that the defaults of the
      larger tier apply (the link succeeds, and it uses the larger sizes). Thus a later change cannot make
      the profiles flat again with no signal, or go above the limit of the classic board.

## Partial - a part is in the tree, and the note gives the work that is not done

Each item has a working part in the tree and an explicit _Not done_ note.

### Industrial protocol additions

- [~] **MTConnect** (L, ANSI/MTC1.4-2018) - `PROTOCORE_ENABLE_MTCONNECT` (`services/machine_tool/mtconnect`):
  the MTConnect agent response documents over the current HTTP stack.
    - _Delivered:_ the streams and error response codec. It has an incremental **MTConnectStreams** builder for
      the `current` / `sample` response: a header with instanceId and nextSequence, then the `<Samples>` /
      `<Events>` / `<Condition>` observations of each DataItem. It also has the **MTConnectError** document.
      It escapes the XML into a buffer of the caller. The host test `native_mtconnect` covers it.
    - _Delivered:_ the `probe` **MTConnectDevices** document (`devices_begin` / `devices_add` /
      `devices_end`), and the **MTConnectAssets** document with a `<CuttingTool>` and its `<ToolLife>`
      elements. The observation ring (`ring_init` / `ring_add` / `ring_query`) replays a `from` / `count`
      window of the ring as a streams document.
    - _Not done:_ the `interval` long poll, and the use of gpio_map and the dashboard as DataItems.
- [~] **Industrial Ethernet** (XL, EtherNet/IP, PROFINET, EtherCAT) - each with a fixed BSS object and process
  image model, and no heap.
    - _Delivered:_ EtherNet/IP and CIP messages. `PROTOCORE_ENABLE_ENIP` (`services/fieldbus/enip`) is the
      encapsulation layer (TCP/UDP 44818). It has `protocore_eip_build` / `protocore_eip_parse` (the 24-octet
      header), `protocore_eip_build_register_session`, and `protocore_eip_build_send_rr_data` /
      `protocore_eip_parse_send_rr_data`. The last two put a CIP message into the Common Packet Format and take
      it out.
    - `PROTOCORE_ENABLE_CIP` (`services/fieldbus/cip`) is the CIP message inside it:
      `protocore_cip_build_epath` (class / instance / attribute logical segments),
      `protocore_cip_build_get_attr_single` / `protocore_cip_build_request`, and `protocore_cip_parse_response`.
      Together they make a working CIP read path: `protocore_eip_build_send_rr_data` wraps the CIP request. A
      check against the Wireshark ENIP/CIP decoders matches the two, and a host test covers them.
    - _Not done:_ the larger CIP object dictionary and the implicit (I/O) messages.
    - **PROFINET** (RT, raw L2 frames) and **EtherCAT** need raw L2, and the ESP32 _does_ have it
      (`esp_eth_transmit` / `esp_eth_update_input_path`, see Low-level networking). In a build with one
      feature (this protocol and the base web server only), the model of the high priority ISR and task that
      preempts meets the IRT isochronous cycle deadline. Thus the full cyclic RT/IRT stack is possible, and not
      only a discovery subset. PROFINET `DCP` is the easy first step, and EtherCAT/IRT is the difficult one.
- [~] **Fieldbus protocols** (L, each classic serial and CAN bus) - the field protocols from before Ethernet. Each
  uses the codec pattern of the library, which has no heap.
    - _Delivered:_ each named bus, behind its own build flag, with a host test. **CANopen** (CiA 301: object
      dictionary, PDO/SDO, NMT, heartbeat) over the ESP32 TWAI/CAN controller is `PROTOCORE_ENABLE_CANOPEN`
      (`services/fieldbus/canopen`). **PROFIBUS-DP** is `PROTOCORE_ENABLE_PROFIBUS` (`services/fieldbus/profibus`).
      **DeviceNet** (CIP over CAN) is `PROTOCORE_ENABLE_DEVICENET`. Modbus TCP and RTU are
      [modbus](../src/services/fieldbus/modbus/) (`PROTOCORE_ENABLE_MODBUS` / `_MODBUS_RTU`).
    - _Not done:_ the serial and CAN PHY driver of each bus, and the hardware verification over RS-485/CAN.
      The item of each protocol above records it.
- [~] **Modbus RTU** (M, serial / RS-485) - `PROTOCORE_ENABLE_MODBUS_RTU` adds
  `protocore_modbus_rtu_process_adu()`.
    - _Delivered:_ the codec. It puts the `[unit-id][PDU][CRC-16/Modbus]` serial frame around the current data
      model and the function code dispatch. It drops a frame with a CRC that does not match, or with a
      different unit address, and gives no signal. It executes a broadcast (address 0) and sends no reply.
      The host test `test_modbus` covers it with 5 RTU cases: the 0xCDC5 CRC vector, a read round trip, a bad
      CRC, a wrong address and a broadcast.
    - _Not done:_ the pure codec takes a complete frame. The transport step is a UART/RS-485 driver (with the
      idle time of 3.5 characters between frames) and the hardware verification over RS-485. Modbus ASCII
      comes after that, at a lower priority.
- [~] **PROFINET / PROFIBUS** (XL, Siemens automation) - each with a fixed BSS process image, and no heap.
    - _Delivered:_ the **PROFINET DCP** codec, `PROTOCORE_ENABLE_PROFINET` (`services/fieldbus/profinet`). It
      is the DCP frame codec: a 10-octet header and the option / suboption blocks with even padding.
      `protocore_pn_dcp_header` / `_block` build them, and `protocore_pn_dcp_walk` reads them. It does Identify
      and Set (assign NameOfStation / IP) over raw L2 (ethertype 0x8892). The host test `native_profinet`
      covers it.
    - _Delivered:_ the **PROFIBUS-DP** FDL codec, `PROTOCORE_ENABLE_PROFIBUS` (`services/fieldbus/profibus`).
      It is the FDL telegram codec: SD1 (no data) and SD2 (variable data: `SD2 LE LEr SD2 DA SA FC data FCS ED`,
      with an arithmetic sum FCS), which a DP master and its slaves exchange over RS-485. The host test
      `native_profibus` covers it.
    - _Not done:_ the PROFINET IO cyclic data exchange and GSDML, and the DP-V0 master state machine and the
      GSD slave model.
- [~] **SIMATIC serial family** (M, Siemens point-to-point, before Ethernet) - the SIMATIC link and message
  protocols from before Ethernet, each as a codec with no heap. With the current S7comm/COTP stack, they give the
  full Siemens set. They are **3964(R)**, **RK512**, **MPI** and **PtP IF**. The serial transport step
  (RS-232/RS-485) goes with that of the other serial protocols.
    - **3964(R)** is the point-to-point link protocol for bytes. It has STX/DLE/ETX frames with priority
      arbitration, and a BCC block check byte on the "R" variant.
    - **RK512** is the message and interpreter layer over 3964R. Its FETCH/SEND telegrams address DB / data
      blocks, words and bits.
    - **MPI** (Multipoint Interface bus) and **PtP IF** (the point-to-point CP serial interface) are link
      layers.
    - _Delivered:_ 3964R and RK512, `services/fieldbus/simatic` (`PROTOCORE_ENABLE_SIMATIC`). It has the 3964R
      block frames (DLE double and XOR BCC) and the interactive link state machine (STX/DLE handshake, QVZ/ZVZ
      timeouts, NAK and retry, priority arbitration). It also has the RK512 SEND/FETCH/reaction telegrams
      (big-endian words).
    - It is a pure codec with one link context that it owns. The host test `native_simatic` covers it. A
      byte cross check against a separate Python 3964R and RK512 reference peer
      (`test/servers/peers/simatic_peer.py`) matches it, and it compiles on the target.
    - _Not done:_ MPI (the token bus network layer), PtP IF (the generic CP serial interface), and the live
      RS-232/485 UART interop against a real Siemens PtP CP. That goes with the PHY drivers of the other
      serial buses.
- [~] **DNP3** (L, IEEE 1815) - `PROTOCORE_ENABLE_DNP3` (`services/energy/dnp3`), with a fixed BSS point
  database and no heap.
    - _Delivered:_ the data link frame codec, a builder with no heap and a parser that validates the CRC.
      `protocore_dnp3_build_frame` writes the `0x0564 LEN CTRL DEST SRC CRC` header block and the 16-octet
      user data blocks, each with its CRC. `protocore_dnp3_parse_frame` validates the header and the CRC of
      each block (CRC-16/DNP, checked against the canonical 0xEA82 check value). Then it removes the blocks
      from the user data.
    - _Not done:_ the other layers go on the user data after the block removal. They are the transport
      function segments, the application objects with groups and variations, the Class 0/1/2/3 polls, the
      unsolicited responses, and the time sync. The optional Secure Authentication (IEEE 1815 SAv5) comes
      later.
- [~] **HART** (M, FieldComm) - `PROTOCORE_ENABLE_HART` (`services/fieldbus/hart`), with a fixed BSS and no
  heap.
    - _Delivered:_ the frame and HART-IP codec. The HART command frame codec, `protocore_hart_build` /
      `_parse`, has the longitudinal XOR checksum, and the short (poll) and long (unique ID) addresses. The
      8-octet **HART-IP** message header (version / type / id / status / seq / length) is for the UDP/TCP 5094
      path, with no front end. The host test `native_hart` covers it with vectors that a person checked
      (command 0, checksum 0x82).
    - _Not done:_ the command set (universal and common practice), the device variable and status model, the
      burst mode, and the transports: the FSK modem (over UART), and 4-20 mA from the ADC.
- [~] **CC-Link / CC-Link IE** (L, CLPA) - `PROTOCORE_ENABLE_CCLINK` (`services/fieldbus/cclink`), with a fixed
  BSS station model and no heap.
    - _Delivered:_ the cyclic frame codec, `protocore_cclink_build` / `_parse`, for
      `[station][command][RX/RY bit data][RWr/RWw word data][sum checksum]`. A Mitsubishi CC-Link master
      exchanges it with remote stations over RS-485. It also has the access functions of the bit and word
      process image (`get_bit` / `set_bit` / `get_word`). The host test `native_cclink` covers it.
    - _Not done:_ the master poll and refresh state machine, the RS-485 timing, and **CC-Link IE Field**,
      which needs a Gbit PHY.
- [~] **PROFIBUS PA** (M, process automation) - PROFIBUS PA runs the same DP-V0/V1 application as DP. It
  uses the FDL telegram codec of `services/fieldbus/profibus`, over the MBP physical layer (Manchester Bus
  Powered, IEC 61158-2), for an Ex zone (IEC 60079).
    - _Delivered:_ the FDL/DP telegram layer, through the DP FDL codec of the library.
    - _Not done:_ the PA device profiles (transmitters and valves) and the MBP physical layer. The physical
      layer needs hardware, and in practice a segment coupler connects it to a DP segment.
- [~] **CANopen** (M, CiA 301) - `PROTOCORE_ENABLE_CANOPEN` (`services/fieldbus/canopen`), with a fixed BSS
  and no heap.
    - _Delivered:_ a CiA 301 message codec with no heap, over the shared CAN frame (`shared/can/can.h`). It
      has NMT, SYNC, heartbeat, EMCY, PDO, the expedited SDO read / write / abort, and the COB-ID classifier.
      The host test `native_canopen` covers it.
    - _Not done:_ a full object dictionary and node guarding, the DS401 generic I/O device profile, and the
      binding to the ESP32 TWAI/CAN transport.
- [~] **IO-Link** (M, IEC 61131-9) - `PROTOCORE_ENABLE_IOLINK` (`services/fieldbus/iolink`), with a fixed BSS and
  no heap.
    - _Delivered:_ the SDCI data link message codec. It has the MC / CKT / CKS control octets and the SDCI
      checksum (seed 0x52 and the 8->6 compression of the IO-Link specification A.1.6). A known answer vector
      that a person calculated checks it, and the host test `native_iolink` covers it.
    - _Not done:_ the ISDU parameter service on request, the device model and state machine that the IODD
      describes, and the 3-wire physical layer, which needs hardware.
- [~] **POWERLINK** (XL, EPSG) - `PROTOCORE_ENABLE_POWERLINK` (`services/fieldbus/powerlink`), with a fixed BSS
  and no heap.
    - _Delivered:_ the EPL basic frame codec, `protocore_epl_build` / `_parse`, with builders for SoC, PReq
      and PRes, for `[messageType][dest][source][payload]`. It has the four cyclic message types that make the
      isochronous managed node cycle: SoC (start of cycle), PReq (poll request), PRes (poll response, with the
      process data) and SoA (start of async). It operates over raw L2 (ethertype 0x88AB, on
      `services/fieldbus/rawl2`). The host test `native_powerlink` covers it.
    - _Not done:_ the MN cycle schedule state machine, the async SDO, the object dictionary, and the
      isochronous timing (the model of the task that preempts).
- [~] **SERCOS III** (XL, motion bus) - `PROTOCORE_ENABLE_SERCOS` (`services/fieldbus/sercos`), with a fixed BSS
  and no heap.
    - _Delivered:_ the cyclic **MDT/AT** telegram codec, `protocore_sercos_build` / `_parse`, for
      `[type][phase][cycle][cyclic data]`. That is the setpoint telegram of the master and the actual value
      telegram of the drive, over raw L2 (ethertype 0x88CD, on `services/fieldbus/rawl2`).
    - _Delivered:_ the 16-bit **IDN** encode and decode: the S/P bit, the parameter set and the data block,
      as in the "S-0-0100" drive parameter address. The host test `native_sercos` covers both.
    - _Not done:_ the hard real time cycle schedule, the IDN service channel transfer state machine, and the
      isochronous timing (the model of the task that preempts).
- [~] **DeviceNet** (L, CIP over CAN) - `PROTOCORE_ENABLE_DEVICENET` (`services/fieldbus/devicenet`), with a
  fixed BSS and no heap. It goes with the EtherNet/IP CIP work.
    - _Delivered:_ the CAN link adaptation codec for CIP over CAN. It has the 11-bit CAN id of the 4 groups,
      the explicit message header octet, the explicit messages of one frame, and the fragment reassembler.
      The shared `cip` codec builds the CIP body itself. The host test `native_devicenet` covers it.
    - _Not done:_ the predefined master/slave connection set, the I/O (implicit) messages, and the ESP32
      TWAI/CAN transport.
- [~] **LonWorks / LON** (L, ISO/IEC 14908) - `PROTOCORE_ENABLE_LONWORKS` (`services/fieldbus/lonworks`), with a
  fixed BSS NV table and no heap.
    - _Delivered:_ the LonTalk network variable PDU codec, `protocore_lon_build_nv` / `_parse_nv`, for
      `[msg-code][14-bit selector][value]` (an NV update or poll). It operates over **LON/IP** (IEC 14908-4,
      over UDP). Thus it needs no Neuron or transceiver, and a host can reach it.
    - It also has the common SNVT scalar encodings: `SNVT_temp` (0.01 K fixed point) and `SNVT_switch` (level
      and state). The host test `native_lonworks` covers it.
    - _Not done:_ the larger SNVT type table, and the NV binding and address table.
- [~] **Modbus Plus** (L, HDLC token bus) - `PROTOCORE_ENABLE_MBPLUS` (`services/fieldbus/mbplus`).
    - _Delivered:_ the frame and token MAC. The Modbus Plus HDLC frame codec, `protocore_mbplus_build` /
      `_parse`, is for `[7E][addr][ctrl][payload][CRC-16/X-25][7E]`. `protocore_mbplus_next_token` gives the
      next station in the logical ring. The payload uses the Modbus PDU model of the library. The host test
      `native_mbplus` covers it (CRC check value 0x906E).
    - _Not done:_ the full path and route model, the token rotation timing, and the custom 1 Mbit/s bus, which
      needs hardware.
- [~] **INTERBUS** (L, Phoenix Contact) - `PROTOCORE_ENABLE_INTERBUS` (`services/fieldbus/interbus`), with a
  fixed BSS and no heap.
    - _Delivered:_ the summation frame codec. `protocore_interbus_build` / `_parse` assemble the one frame that
      goes around the ring: the loopback word, the 16-bit process image part of each device, and the
      CRC-16/CCITT FCS. The builder takes a list of the word parts of each device, and the parser divides a
      received frame back into them. The host test `native_interbus` covers it (FCS check value 0x29B1).
    - _Not done:_ the PCP parameter channel, and the shift register clock of the physical ring, which needs
      hardware.
- [~] **AMQP** (L, OASIS AMQP 1.0 / 0-9-1) - `PROTOCORE_ENABLE_AMQP` (`services/iot/amqp`). It has no heap: a
  fixed link and session state, the payload in a stream through the client transport, and one build flag.
  It goes with the MQTT and webhook outbound integrations.
    - _Delivered:_ the 0-9-1 frame codec. `protocore_amqp_protocol_header` writes the `"AMQP" 0 0 9 1`
      preamble. `protocore_amqp_build_frame` / `protocore_amqp_parse_frame` do the type, channel, size and
      payload, and the 0xCE frame end. `protocore_amqp_build_method` / `protocore_amqp_parse_method` do the
      class id, method id and arguments of a METHOD frame. `protocore_amqp_build_heartbeat` writes a
      heartbeat. A host test covers it.
    - _Not done:_ the 0-9-1 encoding of the method argument fields (the connection, channel, exchange, queue
      and basic classes), for RabbitMQ interop. Also the **AMQP 1.0** type system and frames (open / begin /
      attach / transfer / disposition), for broker links.
- [~] **DF1 / DH+** (M-L, Allen-Bradley / Rockwell) - `PROTOCORE_ENABLE_DF1` (`services/fieldbus/df1`), with a
  fixed BSS and no heap.
    - _Delivered:_ the DF1 full duplex frame codec, with no heap: the frames, the DLE byte stuffing, and the
      BCC/CRC, for the serial link layer (publication 1770-6.5.16). `protocore_df1_build_frame` puts the
      application data in `DLE STX ... DLE ETX` (with a doubled DLE as the escape).
    - It adds a BCC (the 2's complement of the data sum) or a CRC-16/ARC (over the data and ETX, low byte
      first). `protocore_df1_parse_frame` validates and removes the stuffing. The vectors agree with the
      manual (BCC `0x20` -> `0xE0`, CRC `0xBB3D`).
    - _Not done:_ the **PCCC** command set (the PLC-5 / SLC-500 data table read and write) in the application
      data, the half duplex master/slave frames, and **DH+** (the Data Highway Plus token LAN, which needs
      its physical layer).
- [~] **S7comm** (L, Siemens S7-300/400) - `PROTOCORE_ENABLE_COTP` (`services/fieldbus/cotp`) and
  `PROTOCORE_ENABLE_S7COMM` (`services/fieldbus/s7comm`).
    - _Delivered:_ the ISO-on-TCP frames. The TPKT and COTP transport (RFC 1006 / X.224 class 0, port 102) is
      a codec that other protocols can use. It builds and parses the TPKT, and the CR, CC and DT TPDU. The
      host test `native_cotp` covers it.
    - _Delivered:_ the S7comm PDU codec, with no heap: the Setup Communication request, the Read Var and
      Write Var requests (S7-ANY items), the header parse, and the walk of the items of a Read Var response.
      The host test `native_s7comm` covers it.
    - _Not done:_ S7CommPlus for the S7-1200/1500. The **S7comm+** item under Later has it.
- [~] **MELSECNET** (L, Mitsubishi) - `PROTOCORE_ENABLE_MELSEC` (`services/fieldbus/melsec`), with a fixed BSS
  device model and no heap.
    - _Delivered:_ the MC protocol binary 3E batch read. `protocore_melsec_build_read` writes the binary 3E
      batch read (word) frame: little-endian fields, subheader 0x5000, command 0x0401, the device code, the
      24-bit head device and the point count. `protocore_melsec_parse_response` validates the 0xD000 response,
      and gives the end code and the data.
    - A separate MC implementation agrees with the layout and the device codes, and a host test covers it.
      With it, the library can read the PLC of each major vendor (Omron FINS / Host Link, AB DF1, Siemens
      S7comm).
    - _Not done:_ the MC batch write, the 1E/4E and ASCII frame variants, and **MELSECNET/H** / **/10** (the
      cyclic control network, which needs its PHY and its timing).
- [~] **FINS** (M-L, Omron) - `PROTOCORE_ENABLE_FINS` (`services/fieldbus/fins`), with a fixed BSS device model
  and no heap.
    - _Delivered:_ the FINS/UDP frame codec, a command and response builder and parser with no heap.
      `protocore_fins_build_command` / `protocore_fins_build_memory_area_read` write the 10-octet route header,
      the MRC/SRC command code and the parameters. `protocore_fins_parse_command` /
      `protocore_fins_parse_response` read them back, with the MRES/SRES end code of the response. It operates
      over the UDP transport of the library.
    - The header layout agrees with the FINS specification. It is pure, and a host test covers it.
    - _Not done:_ the full command set (memory area write, run / stop, clock), the FINS/TCP frames, and the
      address model of the FINS / Host Link gateway.
- [~] **Host Link** (M, Omron) - `PROTOCORE_ENABLE_HOSTLINK` (`services/fieldbus/hostlink`), with a fixed BSS and
  no heap. It goes with the FINS work, because Host Link is the serial companion of FINS.
    - _Delivered:_ the C-mode frame codec: an ASCII frame builder with no heap, and a parser that validates the
      FCS, for the serial C-mode protocol of Omron. `protocore_hostlink_build` writes `@UU`, the header code,
      the text, the FCS and `*`CR. The FCS is the 8-bit XOR from `@` through the text, and the
      `@00RD00000010` -> `57` vector checks it.
    - `protocore_hostlink_parse` / `protocore_hostlink_end_code` validate a frame and divide it. It is pure,
      and a host test covers it.
    - _Not done:_ the text encoder of each command (RD/WD/... of the DM/CIO areas) and the UART transport.
- [~] **SNP** (M, GE Fanuc Series Ninety Protocol) - `PROTOCORE_ENABLE_SNP` (`services/fieldbus/snp`), with a
  fixed BSS and no heap.
    - _Delivered:_ the SNP master/slave serial frame codec, `protocore_snp_build` / `_parse`, for
      `[control][length][data][BCC]`. The BCC (GFK-0582D p. 7-62) is an XOR and then a rotate left of one bit,
      for each byte, from a seed of zero. It also has the control byte constants. It is for the register read
      and write on a GE Fanuc Series 90 (90-30/90-70) PLC over RS-485. The host test `native_snp` covers it.
    - _Not done:_ the SNP-X session setup, the register access encoder of each command, and the UART
      transport.
- [~] **DirectNET** (M, AutomationDirect) - `PROTOCORE_ENABLE_DIRECTNET` (`services/fieldbus/directnet`), with a
  fixed BSS and no heap.
    - _Delivered:_ the DirectNET master/slave serial frame codec. `protocore_dnet_header` writes SOH, the ASCII
      hex slave / type / address / blocks, ETB and the LRC. `protocore_dnet_data` / `_data_parse` do STX, the
      data, ETX and the LRC.
    - It is for the V-memory read and write on an AutomationDirect DirectLOGIC PLC, with the longitudinal XOR
      LRC and the control byte constants. The host test `native_directnet` covers it.
    - _Not done:_ the order of the ACK/NAK handshake, the V-memory address map, and the UART transport.
- [~] **IEC 60870-5-101 / -104** (L, power grid SCADA) - `PROTOCORE_ENABLE_IEC60870`
  (`services/energy/iec60870`), with a fixed BSS point database and no heap.
    - _Delivered:_ the telecontrol codec. It has the **-104** APCI (I/S/U frames), the ASDU header with the
      3-octet IOA, and the **-101** FT1.2 fixed and variable link frames (sum checksum). The host test
      `native_iec60870` covers it.
    - _Not done:_ the larger set of ASDU information object types (double points, measured values, commands)
      and the k/w sequence flow control state machine over the TCP transport of the library.
- [~] **IEC 61850** (XL, substation automation) - with a fixed BSS and no heap.
    - _Delivered:_ the **GOOSE** publisher, `PROTOCORE_ENABLE_GOOSE` (`services/energy/goose`). It is the raw L2
      multicast event publish for fast trips. It puts the BER-encoded IECGoosePdu in the 8-octet GOOSE header
      and an Ethernet frame (ethertype 0x88B8), on the raw L2 codec of the library. The host test
      `native_goose` covers it.
    - _Delivered:_ the **MMS** Read, `PROTOCORE_ENABLE_MMS` (`services/energy/mms`). It is the ACSI client and
      server core. It builds and parses the BER confirmed request and response **Read** PDUs (invokeID, the
      read service, and a named Data-Object ObjectName).
    - It operates over ISO-on-TCP (TPKT and COTP through `services/fieldbus/cotp`) on port 102. The host test
      `native_mms` covers it.
    - _Not done:_ the GOOSE subscribe and decode, the fast retransmit timer, the larger MMS service set (Write,
      GetNameList, reports), and the object model from the SCL file.
- [~] **IEEE C37.118** (M-L, synchrophasor data) - `PROTOCORE_ENABLE_C37118` (`services/energy/c37118`). It goes
  with the telemetry math service, for PMU analysis on the device.
    - _Delivered:_ the frame codec: a builder with no heap and a parser that validates the CRC, for the PMU
      synchrophasor wire frame (`SYNC FRAMESIZE IDCODE SOC FRACSEC DATA CHK`, CHK = CRC-CCITT).
      `protocore_c37118_build_frame` puts any payload in a frame, and `protocore_c37118_build_command` writes
      the fixed Command frame.
    - `protocore_c37118_parse_frame` validates the CRC, and gives the frame type, id, timestamp and payload.
      `protocore_c37118_parse_command` reads a command. The canonical CRC-CCITT-FALSE check value checks the
      CRC. It is pure, and a host test covers it.
    - _Not done:_ the fixed phasor configuration and data model. That is the encoding of the CFG-2 channel
      layout and the data frame that matches it, over TCP/UDP 4712/4713, sent through the chunked or UDP
      cast path.
- [~] **IEEE 2030.5 (SEP 2.0)** (M-L, DER / smart energy) - `PROTOCORE_ENABLE_SEP2` (`services/energy/sep2`).
    - _Delivered:_ the resource codec: the core 2030.5 XML resource documents in the `urn:ieee:std:2030.5:ns`
      namespace. They are **DeviceCapability** (the links of the root function set), **EndDevice** (the
      sFDI/lFDI registration), and **DERControl** (a DER dispatch or curtailment event, with an interval and
      an opModFixedW setpoint).
    - It builds them into a buffer of the caller, over the current HTTP and TLS stack. The host test
      `native_sep2` covers it.
    - _Not done:_ the larger resource schema of the function sets (metering, prices, demand response), the
      walk of the resource discovery, and the optional EXI, on a fixed BSS model.
- [~] **OpenADR** (L, demand response) - `PROTOCORE_ENABLE_OPENADR` (`services/energy/openadr`), with a fixed BSS
  and no heap.
    - _Delivered:_ the 3.0 event and report codec: the OpenADR 3.0 REST/JSON objects. `protocore_openadr_event`
      is a demand response signal: programID, eventName, and the interval payload points with the start,
      duration, type and value. `protocore_openadr_report` is a VEN value back to the VTN.
    - It builds them into a buffer of the caller, over the current HTTP client and server and OAuth2. It has
      JSON escapes, and a value formatter with 3 decimals and no stdlib. The host test `native_openadr`
      covers it.
    - _Not done:_ the full state machine of the VEN and VTN roles, the subscriptions, and the OpenADR 2.0
      XML/EXI profile.
- [~] **ICCP / TASE.2** (XL, IEC 60870-6) - `PROTOCORE_ENABLE_ICCP` (`services/energy/iccp`), with a fixed BSS
  object model and no heap.
    - _Delivered:_ the Data_Value codec: the BER structures of the TASE.2 indication point Data_Value.
      `protocore_iccp_state_q` is StateQ (a discrete state and the quality flags). `protocore_iccp_real_q` is
      RealQ (a scaled INTEGER value and its quality). Each has an optional 4-octet TimeStamp.
    - That is the telemetry that a control center transfers as MMS Reads, on `services/energy/mms` and
      `services/fieldbus/cotp` (ISO-on-TCP 102). The host test `native_iccp` covers it.
    - _Not done:_ the object model of the data set, the transfer set and the bilateral table, on top of the
      MMS ACSI core.

### Default sizes for each variant (do not limit the larger boards)

- [~] **Default profiles for each variant** (M) - `vendor/board_profiles/board_profile.h` selects default files
  for each variant along three separate axes. An `#ifndef` guards each value. A `-D` / `build_opt.h` value
  always has priority.
    - **Chip:** `esp/esp32_defaults.h`, `esp/s3_defaults.h`, `esp/c6_defaults.h`, `esp/p4_defaults.h` and the
      others under `esp/`. `CONFIG_IDF_TARGET_*` selects the file. It holds the hardware switches of the chip
      (`PROTOCORE_HW_AES`, `PROTOCORE_HW_SHA`, ...) and the default sizes for that chip.
    - **PSRAM size:** `esp/2mbpsram.h` up to `esp/32mbpsram.h`. **Flash size:** `esp/2mbflash.h` up to
      `esp/32mbflash.h`. PSRAM and flash are separate axes, because one chip comes in several configurations.
      Set `-DPROTOCORE_PSRAM_MB` / `-DPROTOCORE_FLASH_MB`. On ESP-IDF, `CONFIG_SPIRAM_SIZE` /
      `CONFIG_ESPTOOLPY_FLASHSIZE_*` give the values.
    - The order of priority is: the `-D` of the user, then PSRAM, then flash, then chip, then the classic
      floor (`classic_defaults.h`). The classic ESP32 keeps its numbers, and the larger variants get larger
      values.
    - _Delivered:_ the profiles set the connection counts (`MAX_CONNS`, `MAX_TLS_CONNS`, `MAX_WS_CONNS`,
      `MAX_SSE_CONNS`, `MAX_SSH_CONNS`), the buffers (`RX_BUF_SIZE`, `BODY_BUF_SIZE`,
      `PROTOCORE_CLIENT_RX_BUF`), the HTTP/2 and HTTP/3 stream counts, and the edge cache and mesh pools.
    - _Not done:_ the code under `src/` does not read the hardware switches (`PROTOCORE_HW_AES`,
      `PROTOCORE_HW_SHA`, ...) yet. Connect them to the crypto paths. Also, the flash size files set no value
      yet. Fill that axis when a default that uses flash exists.

### Other partial items

Each item below has a working part in the tree and an explicit _Not done_ note. They are in sections by
area.

### Radio and sensor gateways

- [~] **LoRa / LoRaWAN gateway** (L) - Semtech SX127x / SX126x, RFM95/96 over SPI. `PROTOCORE_ENABLE_LORA`
  (`services/radio/lora`).
    - _Delivered:_ the codec and the SX127x driver: the RadioHead 4-byte header codec and the SX1276 register
      protocol (init / send / recv / RSSI), over a portable register access bus. A host test against a mock
      chip covers it (`native_lora`). The LoRaGateway example drives a real RFM95 and sends the frames north
      through the gateway.
    - _Not done:_ verify the RF link on the module, an SX126x variant, and a bounded LoRaWAN Class A uplink
      and downlink codec.
- [~] **nRF24L01+ gateway** (M) - Nordic 2.4 GHz over SPI: low cost point to multipoint sensor links, with a
  bridge to the web stack. `PROTOCORE_ENABLE_NRF24` (`services/radio/nrf24`).
    - _Delivered:_ the driver: the SPI command protocol (init / send / recv, with pipe addresses and a static
      payload) over an SPI and CE bus. A host test against a mock chip covers it (`native_nrf24`). The
      Nrf24Gateway example sends the frames north through the gateway.
    - _Not done:_ verify the RF link on the module, and the optional dynamic payload and auto-ack.
- [~] **CC1101 sub-GHz gateway** (M) - TI 300-928 MHz OOK / 2-FSK over SPI, for a generic ISM band remote control or
  sensor. `PROTOCORE_ENABLE_CC1101` (`services/radio/cc1101`).
    - _Delivered:_ the driver for the CC1101 SPI header protocol: the configuration registers, the 13 command
      strobes, the status registers and the TX/RX FIFO. `protocore_cc1101_init` resets the chip, applies a
      SmartRF register table that the caller gives, sets the channel and verifies VERSION.
    - It also has the variable length `protocore_cc1101_send`, the TX done poll, `protocore_cc1101_set_rx`, and
      `protocore_cc1101_recv` with the RSSI/LQI status after the data. `protocore_cc1101_rssi_dbm` decodes the
      RSSI. It operates over a portable SPI bus. A host test against a mock chip covers it (`native_cc1101`),
      and it sends the frames north through the gateway framework.
    - _Not done:_ verify the RF link on the module, and an OOK/ASK preset variant.
- [~] **Zigbee NCP gateway** (L) - Silicon Labs EZSP (EFR32) / Digi XBee / TI ZNP over UART. It joins as the
  coordinator and sends the Zigbee devices to MQTT. `PROTOCORE_ENABLE_ZIGBEE` (`services/radio/zigbee`).
    - _Delivered:_ the ASH frame codec: the ASH data link with byte stuffing and CRC-16/CCITT (encode and
      decode) that carries EZSP. A host test against the documented RST frame covers it
      (`native_radio_zigbee`). The ZigbeeGateway example connects a real NCP.
    - _Not done:_ the EZSP command layer (version negotiation, incomingMessageHandler), and a verification
      against an NCP.
    - **It needs hardware.** This is a bridge to an _external_ EZSP/ZNP coprocessor. Thus it needs a Silicon
      Labs EmberZNet NCP (EFR32), a Digi XBee, or a TI ZNP module, and none is available. Thread has an open
      reference NCP (spinel), but Zigbee does not, because EmberZNet and Z-Stack are proprietary.
      zigpy/bellows are _hosts_, and not NCPs.
    - An ESP32-C6/H2 does **not** do this job. Its 802.15.4 radio uses the Zigbee stack of Espressif, and not
      EZSP over a UART. It is a different architecture, and not an NCP that can replace one.
- [~] **Z-Wave Serial API gateway** (M) - Silicon Labs 500 / 700 series over UART. `PROTOCORE_ENABLE_ZWAVE`
  (`services/radio/zwave`).
    - _Delivered:_ the Serial API frame codec: the SOF/LEN/Type/Cmd/Data frames, the XOR checksum and
      ACK/NAK/CAN. A host test against the documented GetVersion frame covers it (`native_radio_zwave`). The
      ZWaveGateway example connects a real controller.
    - _Not done:_ a verification against a controller, and the inclusion and SendData sequences.
- [~] **EnOcean gateway** (M) - the 868 MHz ESP3 protocol for devices that get their energy from the environment, over UART.
  `PROTOCORE_ENABLE_ENOCEAN` (`services/radio/enocean`).
    - _Delivered:_ the ESP3 codec: the telegram parse and build and the CRC-8 (poly 0x07). A host test covers
      it with known answer CRCs and with bad frames that must resync (`native_enocean_esp3`). The
      EnOceanGateway example connects a real TCM 310 over UART.
    - _Not done:_ a verification against a module, and the decode of the EEP profiles.
- [~] **Sigfox uplink** (S) - a Wisol / Murata module over UART, for a very small uplink at low power.
  `PROTOCORE_ENABLE_SIGFOX` (`services/radio/sigfox`).
    - _Delivered:_ the AT command codec: the `AT$SF=<hex>` uplink formatter, and the classifier of the OK /
      ERROR / pending responses. A host test covers it (`native_sigfox_at`). The SigfoxUplink example sends a
      value from a real modem.
    - _Not done:_ a verification against a module with a subscription.
- [~] **Wi-SUN FAN connector** (L) - NOT a radio module driver. The direct FAN UART modules (the Rohm BP35A1
  class) are obsolete. Thus the library reaches Wi-SUN as a **connector to a border router or a development
  board** that already ends the FAN mesh. `PROTOCORE_ENABLE_WISUN` (`services/radio/wisun`).
    - Wi-SUN FAN is an IPv6 / UDP / CoAP network. Thus this uses the current IP stack (a CoAP / UDP client
      to the border router). It is not a radio codec at the byte level.
    - _Delivered:_ the connector. The CoAP service of the library is only a _server_. Thus the connector adds
      the CoAP **client** request builder, `protocore_wisun_build_coap`: the RFC 7252 header, the Uri-Path
      options with delta encoding and the extended length, and the payload.
    - It also has the FAN node registry (register / find / joined count) with `protocore_ip` as its key, and
      `protocore_wisun_nodes_json` for the web. The application sends the PDU to the IPv6 address of a node
      over `protocore_udp`. It is pure, and the host test `native_radio_wisun` covers it.
    - _Not done:_ select a border router development board, and verify the mesh from end to end. The board
      is the only external dependency, and the connector code is the same for each board.

I2C / SPI / UART:

- [~] **NFC / RFID gateway** (M) - PN532 (I2C / SPI / UART) or MFRC522 (SPI): a tag read or write, sent as an
  HTTP or MQTT event. `PROTOCORE_ENABLE_PN532` (`server/peripherals/pn532`).
    - _Delivered:_ the PN532 frame codec: the build and parse of the normal information frame, and the ACK,
      with the LCS and DCS checksums. A host test against the documented GetFirmwareVersion frames covers it
      (`native_pn532`). The NfcGateway example reads a real PN532 over I2C.
    - _Not done:_ a verification against a reader, and the MFRC522 variant.

Radio on the chip:

- [~] **BLE GATT bridge** (M) - the BLE of the ESP32 chip, and an external HCI-UART module. Scan, show the
  GATT characteristics, and connect them to the web stack. `PROTOCORE_ENABLE_BLE_GATT` (`services/radio/ble_gatt`).
    - _Delivered:_ the ATT codec and the bridge: the Attribute Protocol PDUs under GATT (Bluetooth Core Vol 3
      Part F). It builds and parses read / write / notify / error, with little-endian handles. It also has a
      JSON serializer of the GATT characteristic table for the web. It is pure, and the host test
      `native_ble_gatt_att` covers it.
    - _Not done:_ connect it to the NimBLE / Bluedroid radio (scan and a GATT server), and an HCI-UART
      transport variant.
- [~] **Radio channel capture** (L) - the RF gateways above in receive only mode. They capture a LoRa / sub-GHz /
  802.15.4 channel with no join, and give the frames to the capture pipeline. `PROTOCORE_ENABLE_RADIO_SNIFF`
  (`services/radio/radio_sniff`).
    - _Delivered:_ the capture frames. It puts each received 802.15.4 MAC frame in the Wireshark IEEE 802.15.4
      TAP pseudo header, with the RSSI and channel TLVs of each frame and an exact int -> float32 RSSI encode.
      Then it puts it in a pcap record, with the `PROTOCORE_DLT_IEEE802_15_4_TAP` / `_NOFCS` link types of
      `shared/pcap/pcap.h`.
    - Thus Wireshark opens a sniffed channel directly. It is pure, and the host test `native_radio_sniff_tap`
      covers it.
    - _Not done:_ put the CC1101 / LoRa / Thread drivers into receive only mode, and send their frames
      through this into the current forward sink, on hardware.
- [~] **EM / radar presence and motion** (M) - mmWave radar (24 / 60 GHz: LD2410 / MR60BHA over UART,
  Infineon BGT60 over SPI) and Doppler motion (HB100 / RCWL-0516). They sense presence, motion, distance,
  and the heart rate. `PROTOCORE_ENABLE_LD2410` (`server/peripherals/ld2410`).
    - _Delivered:_ the LD2410 codec for the report frames at 256000 baud. `protocore_ld2410_parse_report` reads
      the basic and the engineering mode. `Ld2410Stream` reassembles one byte at a time, and it resyncs after
      noise. It also has presence and distance helpers.
    - It also has the encoders of the `FD FC FB FA` configuration commands. It is pure, and the host test
      `native_ld2410` covers it. It has an ESP32 UART binding, and the example uses it.
    - _Not done:_ an MR60BHA 60 GHz heart rate variant, the Infineon BGT60 SPI radar, and the analog Doppler
      (HB100 / RCWL-0516) presence path.
- [~] **Capacitive and proximity field sensors** (S) - FDC2x14 / MPR121 (I2C): touch, proximity, liquid level,
  and material, from changes of capacitance.
    - _Delivered:_ the two drivers. The MPR121 is the 12-channel touch and proximity sensor
      (`PROTOCORE_ENABLE_MPR121`, `server/peripherals/mpr121`). The FDC2114/2214 is the capacitance to digital
      field sensor (`PROTOCORE_ENABLE_FDC2214`, `server/peripherals/fdc2214`).
    - The FDC2214 codec combines the 28-bit data, and has the error flags, the frequency scale, and a builder
      of the configuration sequence for one channel. It is pure, and the host test `native_fdc2214` covers
      it. Its ESP32 I2C binding verifies the device id, applies the configuration, and reads the channel.
    - _Not done:_ verify the capacitance change on a real electrode or bench.
- [~] **Inductive and EM field sensors** (S) - the LDC1614 (I2C), an inductance to digital converter for metal
  and displacement. Also the detection of EM field changes with a magnetometer. `PROTOCORE_ENABLE_LDC1614`
  (`server/peripherals/ldc1614`).
    - _Delivered:_ the LDC1614 driver. It combines the 28-bit data, and has the error flags, the frequency scale
      (`data/2^28 * fref`), and a builder of the configuration sequence for one channel. It is pure, and the
      host test `native_ldc1614` covers it.
    - Its ESP32 I2C binding verifies the device id, applies the configuration, and reads the channel.
    - _Not done:_ verify the eddy current change on a real coil or bench, and the magnetometer EM path.
- [~] **Time of flight range** (S) - VL53L0X / VL53L1X (I2C): optical ToF distance and gesture, sent to the
  same sink. `PROTOCORE_ENABLE_VL53L0X` (`server/peripherals/vl53l0x`).
    - _Delivered:_ the driver of the documented range registers. `protocore_vl53l0x_range_mm` combines the
      range byte pair. `protocore_vl53l0x_data_ready` decodes the interrupt status byte.
      `protocore_vl53l0x_range_valid` checks the range status field of the device.
    - It is pure, and the host test `native_vl53l0x` covers it. Its ESP32 I2C binding verifies the model id,
      starts the continuous range, and reads the distance.
    - _Not done:_ apply the tuning blob of ST for the best accuracy, a VL53L1X variant, and a bench check of
      the range.

### Protocols & integrations

- [~] **Southbound protocol driver framework** - `PROTOCORE_ENABLE_SOUTHBOUND` (`services/southbound/southbound`):
  the one interface that each field device driver connects to. Thus the application reads and drives each
  southbound device (a Modbus slave, a BACnet controller, a raw SPI/I2C/UART sensor) through one interface.
    - _Delivered:_ the framework. It has a bounded driver registry (`protocore_southbound_register` / `_find` /
      `_count` / `_clear`), and `protocore_southbound_read` / `_write` / `_read_block` / `_write_block`, which
      dispatch by name. The block calls are the atomic multipoint path (a register matrix). Each driver owns
      its transport (a read/write vtable and a context). The host test `native_southbound` covers it.
    - _Delivered:_ the Modbus adapter, `services/southbound/sb_modbus`
      (`PROTOCORE_ENABLE_SOUTHBOUND && PROTOCORE_ENABLE_MODBUS_MASTER`). It binds the Modbus TCP master codec,
      which has no transport of its own, into a `SouthboundDriver`. An application reads register points by
      driver name through that interface.
    - `protocore_sb_modbus_init` sets the register kind (holding, FC 0x03, or input, FC 0x04), the unit and a
      rolling txid. `protocore_sb_modbus_driver` installs the full vtable over a request/response transaction
      interface that the application gives (`protocore_sb_modbus_txn`). The application binds it to
      `protocore_client` for Modbus TCP, or to a serial gateway.
    - `read` reads one register. `read_block` reads the atomic register matrix, a contiguous span of up to 125
      registers in one request. A holding register driver also has `write` (Write Single, FC 0x06) and
      `write_block` (Write Multiple, FC 0x10, up to 123 registers).
    - An input register driver is read only: write and write_block are not bound, and they give
      `SB_ERR_UNSUPPORTED`. A Modbus exception reply gives `PROTOCORE_SB_MODBUS_EXCEPTION` with the raw code,
      which is different from a transport error.
    - _Delivered:_ the master codec does each standard Modbus function code: 0x01-0x06, 0x0F, 0x10, 0x16 and
      0x17. The writes are `protocore_modbus_build_write_single` / `_build_write_multiple` /
      `_parse_write_response`. The bit reads (FC 0x01 coils, FC 0x02 discrete inputs) are
      `protocore_modbus_build_read_bits` / `_parse_read_bits_response`, with the bits LSB first, and a check
      of the requested count against the returned byte count.
    - The coil writes are FC 0x05 (the 0xFF00/0x0000 value encoding) and FC 0x0F (the bits packed LSB first).
      Mask Write Register (FC 0x16, `protocore_modbus_build_mask_write` / `_parse_mask_write_response`) sets
      and clears bits through `(reg AND And_Mask) OR (Or_Mask AND NOT And_Mask)`, with no read-modify-write
      race.
    - Read/Write Multiple Registers (FC 0x17, `protocore_modbus_build_read_write_multiple`) applies a write
      span before a read span in one transaction. The master and the slave codec (`protocore_modbus_process_adu`)
      both have FC 0x16 and FC 0x17.
    - The host tests `native_sb_modbus` and `native_modbus_master` run each one from end to end against the
      real slave codec, over a loopback interface. They cover the read and write round trips, the read only
      input registers, an exception against a transport error, the bounds, and the txid roll.
    - _Not done:_ an example that drives a real Modbus TCP server over `protocore_client` (hardware
      verification).

### Networking / connectivity

- [~] **Ethernet PHY start and the bridge of more than one interface** (L) - a wired PHY init beside WiFi. Also
  a graceful move to a better link. The failover and the egress report already work when both links exist.
    - _Delivered:_ the escalation policy, `PROTOCORE_ENABLE_LINK_MANAGER` (`server/signaling/link_manager`). It
      is a table of interfaces (kind, priority, up or down). It selects the best link that is up, with a
      deterministic result. It moves to an interface of higher priority when that interface comes up, and to
      the next best when it drops.
    - It also detects a change. Thus the application sets the netif again only on a real transition. It is
      pure, and the host test `native_link_manager` covers it.
    - _Delivered:_ the PHY init has a hardware verification on a Waveshare ESP32-P4-POE-ETH (the IP101 RMII
      PHY on the board, arduino-esp32 3.x). `Physical.eth->init()` brought the link up (100M full duplex and
      DHCP), and the PC server answered real HTTP over wired Ethernet only.
    - _Not done:_ the bridge of more than one interface, and the packet forward between interfaces.
- [~] **IPv6 dual stack and fallback, VPN tunnels, and a reverse SSH tunnel to a remote server** (L).
    - _Delivered:_ the dual stack and the fallback, with a hardware verification. The address code is
      `protocore_ip` (RFC 4291 parse, RFC 5952 format, scope classes, CIDR). The netif start is
      `PROTOCORE_ENABLE_IPV6` (the physical layer). The listeners bind `IPADDR_TYPE_ANY`.
    - On an ESP32-S3, SLAAC made a link-local, a ULA and a global address from the router advertisement. The
      dual stack `:80` listener served real HTTP `GET` requests over IPv6, with curl on the link to the global
      and the ULA addresses.
    - The client fallback is `PROTOCORE_ENABLE_HAPPY_EYEBALLS` (`network_drivers/transport/happy_eyeballs`).
      `protocore_he_pref` gives a score to a destination (RFC 6724 scope and family). `protocore_he_order` sorts a
      list of candidates and puts the address families in turn (RFC 8305). Thus the attempts go v6, v4, v6, v4.
    - `protocore_he_attempt_due` holds the next attempt for the Connection Attempt Delay: a fast IPv6, and a
      quick IPv4 fallback. It is pure, and the host test `native_happy_eyeballs` covers it.
    - _Delivered:_ the reverse SSH tunnel to a remote server, `PROTOCORE_ENABLE_SSH_CLIENT`
      (`network_drivers/presentation/ssh/client`). It is a full outbound SSH client. It negotiates the modern
      suite: curve25519 / ecdh-p256 / dh-group14 / the mlkem768x25519 hybrid, and ed25519 / ECDSA / RSA host
      keys pinned by SHA-256.
    - Its ciphers are chacha20-poly1305 / aes256-gcm / aes256-ctr, through a packet layer that knows its role.
      It authenticates with an ed25519 public key, and holds a `tcpip-forward`. It connects the
      forwarded-tcpip channels (a pool of `PROTOCORE_SSH_CLIENT_MAX_CHANNELS`) back to a local service.
    - It has a hardware verification against OpenSSH 10.0 on an ESP32-S3: the handshake, the auth, the
      forward and the `:80` bridge. That includes concurrent requests and fast sequential requests, with
      exact responses.
    - _Not done:_ the VPN tunnels. The IKEv2 item below has them.
- [~] **IPsec / IKEv2** (XL, a **secure machine bridge over networks with no
  trust**) - IKEv2 (RFC 7296) over UDP 500 / 4500 (NAT-T), and the ESP datapath (RFC 4303). The module is
  `services/security/ikev2/ikev2` (`PROTOCORE_ENABLE_IKEV2`), with NAT traversal in
  `services/security/ikev2/ikev2_natt`. Its one public symbol is `Ike`.
    - _Delivered:_ the message and payload codec. It has the 28-octet header and the generic payload chain. It
      has SA (proposals and transforms, with the Key Length attribute), KE, Nonce, ID, CERT / CERTREQ, AUTH,
      Notify, Delete, Traffic Selector, Encrypted, Configuration, and the Encrypted Fragment payload of RFC
    7383.
    - _Delivered:_ the crypto: prf+, the SKEYSEED / SK_* key schedule, the rekey schedule of the IKE SA, the
      KEYMAT of the Child SA, and the AES-GCM protection of the Encrypted payload (RFC 5282). It also has the
      Curve25519 key exchange (group 31), the pre-shared key and digital signature authentication (ECDSA P-256,
      and RSA SHA-256 verification), and the stateless COOKIE.
    - _Delivered:_ the handshake driver. Each role runs IKE_SA_INIT and then IKE_AUTH to `IKE_ST_ESTABLISHED`,
      with mutual pre-shared key authentication. Then it runs INFORMATIONAL and CREATE_CHILD_SA exchanges over
      the SA.
    - _Delivered:_ NAT traversal: the NAT_DETECTION_SOURCE_IP / NAT_DETECTION_DESTINATION_IP digests (RFC 7296
      sec 2.23), and the demux of the UDP encapsulation (RFC 3948 sec 2). The host tests `native_ikev2`,
      `native_ikev2_rfc7296` and `native_ikev2_natt_rfc3948` cover the module.
    - _Not done:_ the ESP datapath (RFC 4303), the DPD (dead peer detection) policy, the fixed BSS SA and SPI
      tables, and an interop run against a reference peer (strongSwan / libreswan).

### Storage & config

- [ ] **PSRAM placement of the web and net buffer, the asset store, and the SPI DMA ping-pong buffer** (M) -
      a placement policy that selects DRAM or PSRAM for a buffer by its size, its DMA need, and the free heap
      margin. A large or cold buffer goes to PSRAM. A small or hot buffer, and each DMA buffer, goes to DRAM. It
      always keeps a reserve of internal DRAM.
    - The flag `PROTOCORE_ENABLE_PSRAM_POOL` is in `src/protocore_config.h`, and it has no code yet.
    - It also needs the record of the SPI DMA double buffer: the CPU fills one buffer while DMA empties the
      other, and a swap changes their roles.
    - The rest is the `heap_caps_calloc(MALLOC_CAP_SPIRAM)` allocation at `begin()`, and the
      COMPONENT_EMBED_TXTFILES build step for the asset store.
- [ ] **Mount a filesystem over SSH** (M, RFC 4254 and `draft-ietf-secsh-filexfer`) - a `protocore_mnt_backend`
      whose calls go over the SSH connection, and not over a local bus. Then a remote directory mounts beside
      a card, and each reader above it does not change.
    - The mount interface already permits it. At the mount point, mnt is separate from the store, as a VFS
      is, and RAM is the buffer between them. Thus the target of a mount is not the concern of the reader.
    - The wire half is in the tree, with host tests. `network_drivers/application/sftp` builds and walks
      the SSH_FXP_\* frames (`native_ssh_sftp`), and `network_drivers/application/scp` does the RCP stream
      (`native_scp`).
    - The two are for the device as the server. Thus the missing parts are the client half (the session
      that sends the requests), and the adapter that shows it as the fourteen backend calls.
- [~] **Mount points** (M) - more than one store at a time, and the selection of a store for each caller.
    - _Delivered:_ the mount table. `Mnt.point_add` registers a point (a backend, a root prefix and an id).
      `Mnt.point_of` / `Mnt.root_of` give the backend and the root of a point, and `Mnt.reset` clears the
      table. Each `HttpRoute` carries the `mnt_id` of the point that it serves, or `PROTOCORE_MNT_NONE`.
    - _Not done:_ the lookup of a path to the point with the longest root that matches it.

### Observability, diagnostics & reliability

- [~] **Hardware health** (M) - a record of the voltage drop of a power rail, and an SPI bus CRC audit with a
  clock backoff. Also a GPIO short circuit test, and a capacitor leak test. `PROTOCORE_ENABLE_HW_HEALTH`
  (`server/signaling/hw_health`).
    - _Delivered:_ the decision cores. `protocore_hwhealth_rail_sample` records the worst droop of a rail, and
      its sag and brownout counts (with a `/health` JSON serializer). `protocore_hwhealth_spi_result` is a
      clock backoff state machine with hysteresis. It halves the clock after a series of CRC failures, and
      increases it after a series of good results, between a floor and a ceiling.
    - `protocore_hwhealth_gpio_short` reads a difference between the driven value and the read value as a
      short to ground or to Vcc. `protocore_hwhealth_cap_leak` compares a measured RC decay with the expected
      decay: too fast is a leak, and too slow is a high ESR. It is pure, and the host test `native_hw_health`
      covers it.
    - _Not done:_ the ADC / SPI / GPIO sample code that gives them their input on real hardware (M).

### Build / tooling

- [~] **Build flag tree and protocol mock switches** (M) - the build flags as a tree. Also switches that put a
  mock transport in place of a real driver at build time.
    - _Delivered:_ the tree. `tools/ci_tooling/generate/gen_configurator.py` parses `src/protocore_config.h`,
      and builds the flags as a tree under the section titles of the file. It encodes the hard dependency
      edges (the `#if child && !parent` guards). The `check` CI gate keeps it current.
    - _Not done:_ the protocol mock switches.
- [~] **Interop test harness with the real protocol peers** (M, for each protocol) - in
  [test/servers/](../test/servers/). The CLI `python test/servers/interop.py <protocol>` runs the device
  against the _real_ reference implementation, and not only against a round trip of our own code.
    - _Delivered:_ the harness, with a peer module for each protocol in `test/servers/peers/`: amqp, coap,
      dns, euromap77, fanuc_j519, focas, ftp, graphql, grpcweb, h2, h3, http, jwt, modbus, mqtt, mtconnect,
      nats, ntp, opcua, openadr, redis, robotics, sep2, simatic, smb, smtp, snmp, sparkplug, sse, ssh, statsd,
      stomp, sunspec, syslog, tls, wamp, webdav, ws and xmpp.
    - Each peer states whether the device is the server (the harness sends requests to it, `--host ...`) or
      the client (the harness serves a reference peer, and the device connects to it). Each gives the same
      PASS/FAIL report, and exits with 0/1/2. To add a protocol, add one module in `peers/`, as its README
      tells.
    - The board has a verification against real third party stacks for HTTP, WebSocket, CoAP, Modbus, SNMP,
      MQTT (the device client against a real `mosquitto`) and OPC UA (`asyncua`).
    - _Not done:_ the CI containers for the harness, and a peer for each new protocol when it comes.
- [~] **Server build configurator** (L) - a guided front end for the `PROTOCORE_ENABLE_*` and size flags. With
  it, a user makes a firmware build, and does not change `build_flags` by hand.
    - _Delivered:_ the GUI, `tools/ci_tooling/generate/gen_configurator.py` -> `docs/configurator.html`. It
      parses [`protocore_config.h`](../src/protocore_config.h). That file is the single source of truth. Thus it
      cannot drift, and a `check` CI gate fails when the page is old.
    - It reads each feature flag, each tuning value, each section group, and the hard `#if child && !parent`
      dependencies. It writes one page that has no other dependency. On the page, you select features, set
      the values, and resolve the dependencies (with mutual exclusion).
    - Then you copy a `platformio.ini` `build_flags` block or a `#define` set, with only the values that are
      not the default values. The page is for beginners, and it is on Pages.
    - _Not done:_ a live estimate of the build footprint for each option (flash and RAM from the FEATURES
      tables), advisory guard rails ("this is unwise, but here it is"), and a separate CLI backend. Now the
      page makes the output in the browser.

### Protocol & transport versions

- [~] **TLS 1.2** (L, RFC 5246) - TLS 1.2 record and handshake support, with a fixed cipher suite list that
  has an audit, and session resumption. Make the version that the handshake selects visible, and a setting.
    - _Delivered:_ the version and cipher **policy**, `PROTOCORE_ENABLE_TLS_POLICY` (`server/security/tls_policy`).
      `protocore_tls_negotiate_version` selects the version as a server does, and `protocore_tls_version_name`
      makes it visible. `protocore_tls_select_cipher` fixes the allowed suite list in the preference order of
      the server, and `protocore_tls_is_aead` gives the class of a suite. It is pure, and the host test
      `native_tls_policy` covers it.
    - _Not done:_ the TLS engine of the library (`network_drivers/tls`) is TLS 1.3 only (RFC 8446). TLS 1.2
      needs its own record and handshake, and its own session resumption. The engine does not read the
      policy yet.
- [~] **TLS 1.3** (L, RFC 8446) - the TLS 1.3 handshake (1-RTT, and optional 0-RTT early data with replay
  protection), and each cipher suite is an AEAD.
    - _Delivered:_ the portable TLS 1.3 engine, `network_drivers/tls` (`PROTOCORE_ENABLE_TLS`): the record
      layer, the handshake and the key schedule. The AEAD-only cipher policy is in `server/security/tls_policy`
      (`protocore_tls_is_aead`, and the 1.3 suites 0x1301-0x1303 in the allowed list). Session resumption
      from a ticket, `PROTOCORE_ENABLE_TLS_RESUMPTION` (RFC 8446 sec 4.6.1, `psk_dhe_ke`).
    - _Not done:_ the optional 0-RTT early data with replay protection, and the connection of the policy to
      the engine.

### Low-level networking (raw Layer 2)

- [~] **Raw L2 frame TX/RX** (M, needed by each raw L2 protocol) - `PROTOCORE_ENABLE_RAWL2`
  (`services/fieldbus/rawl2`): the raw frame API that the raw L2 protocols use.
    - _Delivered:_ the Ethernet frame codec, the core that a host test can cover. It builds and parses the
      Ethernet II and 802.1Q VLAN frames, and the 802.3 FCS (CRC-32, check value 0xCBF43926). The host test
      `native_rawl2` covers it.
    - _Not done:_ the device transport through `esp_eth_transmit` / `esp_eth_update_input_path`. No code
      under `src/` calls them yet.

### More industrial and standards protocols

- [~] **NTCIP** (L, US ITS) - `PROTOCORE_ENABLE_NTCIP` (`services/transportation/ntcip`): the NTCIP object
  definitions on top of the SNMP agent of the library ([snmp](../src/services/net/snmp/)). No heap.
    - _Delivered:_ the object OIDs. They are the **1202** roots (Actuated Signal Controller: maxPhases,
      phaseMinimumGreen, the live phaseStatusGroupGreens) and the **1203** roots (Dynamic Message Sign:
      dmsMaxMultiStringLength, dmsMessageMultiString), under `1.3.6.1.4.1.1206.4.2`.
    - `protocore_ntcip_oid()` builds a full object OID (the root and the instance index) for
      `protocore_snmp_agent_add_*`. The host test `native_ntcip_oid` covers it.
    - _Not done:_ the larger 1202/1203 object set, and **1211** (Signal Control and Prioritization).
- [~] **UTMC** (L, UK/EU ITS) - `PROTOCORE_ENABLE_UTMC` (`services/transportation/utmc`), with a fixed BSS and no
  heap.
    - _Delivered:_ the common database codec: the UTMC common database HTTP+XML message set.
      `protocore_utmc_request` writes a UTMCRequest for an object id. `protocore_utmc_response` writes a
      UTMCResponse with the object value, a data quality flag and a timestamp. `protocore_utmc_parse_request`
      gets the requested id.
    - It operates over the current HTTP server, with XML escapes. The host test `native_utmc_xml` covers it.
    - _Not done:_ the larger object model, and the DATEX-II profile.
- [~] **OCIT** (L, DE/AT/CH ITS) - `PROTOCORE_ENABLE_OCIT` (`services/transportation/ocit`), with a fixed BSS
  device and detector model, and no heap.
    - _Delivered:_ the message codec, for the OCIT-Outstations object message between the central traffic
      computers and the field controllers and detectors. `protocore_ocit_build` / `_parse` do
      `[msg-type][object-type][instance][data-type][value]` (the get / set / report of a field object).
    - It has the typed values (bool / byte / u16 / u32 / octets) and their access functions. The host test
      `native_ocit_msg` covers it.
    - _Not done:_ the larger object dictionary, and the OCIT-O BTPPL transport profile.
- [~] **V2X / SAE J2735** (XL, connected vehicle) - `PROTOCORE_ENABLE_J2735` (`services/transportation/j2735`).
  The DSRC / C-V2X radio is an external module, and this library gives the message layer.
    - _Delivered:_ the ASN.1 **UPER** (Unaligned Packed Encoding Rules) primitive codec at the bit level. It has
      the constrained INTEGER (an offset in `ceil(log2(range))` bits), BOOLEAN, raw bit fields, and a bit
      writer and reader.
    - _Delivered:_ the encode and decode of the three core V2X messages on top of it. **BSMcore** is the safety
      kernel: msgCnt / id / secMark / lat / long / elev / speed / heading. **SPaT** is the MovementState list:
      the phase of each signal group, and the min/max end time countdown.
    - **MAP** is the intersection geometry: the id, the reference point, and the id, ingress flag and node XY
      offsets of each lane. The host test `native_j2735_uper` covers them against bit patterns that a person
      calculated. The 162-bit BSMcore packs to 21 octets.
    - _Not done:_ the full optional part II of the BSM, and the 1609.2 security envelope.
- [~] **IEEE 1609 (WAVE)** (XL, vehicular radio stack) - `PROTOCORE_ENABLE_WAVE` (`services/transportation/wave`).
  The DSRC / C-V2X radio is an external module. No heap.
    - _Delivered:_ the 1609.3 **WSMP** (WAVE Short Message Protocol) header. `protocore_wsmp_build` / `_parse` do
      the version, a P-encoded **PSID**, the length and the payload. `protocore_wave_encode_psid` /
      `_decode_psid` do the variable length p-encoding of the PSID.
    - _Delivered:_ the **1609.2** secured message envelope header (`protocore_wave_1609dot2_wrap`:
      protocolVersion and contentType). These carry the J2735 messages of the library. The host test
      `native_wave_wsmp` covers it.
    - _Not done:_ the full 1609.2 signature and certificate code (the crypto layer), and the WSA service
      advertisement.
- [~] **NEMA TS 2** (M, traffic cabinet bus) - `PROTOCORE_ENABLE_NEMA_TS2` (`services/transportation/nema_ts2`).
    - _Delivered:_ the SDLC frame codec of the traffic cabinet bus, `protocore_nema_ts2_build` / `_parse`, for
      `[address][control][frame-type][data][CRC-16/X-25]`. That bus connects the controller to the MMU, the
      BIUs and the detector racks. It has the common frame type constants. The host test
      `native_nema_ts2_sdlc` covers it (CRC check value 0x906E).
    - _Not done:_ the cabinet object model of each frame type, and the synchronous serial PHY and BIU timing,
      which need hardware.
- [~] **ATC** (S, platform note) - the Advanced Traffic Controller specification moves the traffic cabinet from a
  closed MCU to a standard Linux engine API. That is the ITS Cabinet / ATC API for field device I/O. It is
  for local video analysis and sensor fusion. It is a host platform specification more than a wire protocol.
    - The part for this library is interop: it gives the NTCIP / NEMA-TS2 data to an ATC engine over the
      current HTTP/SNMP interface. It does not implement the Linux ATC stack itself.
    - _Delivered:_ `PROTOCORE_ENABLE_ATC` (`services/machine_tool/atc`). It serializes the field I/O map as
      `{"inputs":[...],"outputs":[...]}` JSON for an ATC engine over HTTP, and it has the output set and get
      functions. The host test `native_atc` covers it.
    - _Not done:_ nothing in scope. The Linux ATC engine and the video analysis stack are out of scope.
- [~] **LwM2M** (L, OMA LwM2M) - `PROTOCORE_ENABLE_LWM2M` (`services/iot/lwm2m`), on the CoAP service of the
  library ([coap](../src/services/iot/coap/)). No heap, and one flag.
    - _Delivered:_ the TLV content format: a writer with no heap and a cursor reader for the OMA TLV
      (`application/vnd.oma.lwm2m+tlv`) resource encoding. `protocore_lwm2m_tlv_write` has typed helpers:
      `_write_int` (the shortest form), `_write_bool`, `_write_string` and `_write_float`.
    - `protocore_lwm2m_tlv_read` and `protocore_lwm2m_tlv_value_int` read it. It does 8-bit and 16-bit ids, the
      inline / 8- / 16- / 24-bit lengths, and the Object-Instance / Resource / Multiple-Resource /
      Resource-Instance kinds. The type byte layout agrees with the specification, and the host test
      `native_lwm2m_tlv_codec` covers it.
    - _Delivered:_ the **SenML-CBOR / SenML-JSON** content formats, `PROTOCORE_ENABLE_SENML`
      (`services/iot/senml`). `protocore_senml_json_build` / `protocore_senml_cbor_build` write a SenML (RFC
    8428.   pack over the JSON / CBOR writers. A record has the base name and time, the name, the unit, one
            value and the time, and integral numbers stay integers.
    - The RFC example checks it, and the host test `native_senml_pack` covers it.
    - _Not done:_ the client interfaces (Bootstrap, Registration, Device Management, Information Reporting /
      Observe), and the standard object model (Security/0, Server/1, Device/3, Firmware Update/5, ...) on a
      fixed BSS model. Do the NoSec, registration and observe core first, and then DTLS.
- [~] **gRPC / Protobuf** (L) - with a fixed BSS and no heap.
    - _Delivered:_ the Protobuf wire codec, `PROTOCORE_ENABLE_PROTOBUF` (`services/iot/protobuf`). It is a
      stream writer with no heap: `protocore_pb_uint64` / `protocore_pb_sint64` / `protocore_pb_fixed32` /
      `protocore_pb_fixed64` / `protocore_pb_float` / `protocore_pb_double` / `protocore_pb_bytes` /
      `protocore_pb_string`. An embedded message goes through a sub-buffer and `protocore_pb_bytes`.
    - The cursor reader is `protocore_pb_read_field`, over varint / ZigZag / I32 / I64 / length-delimited. The
      host test `native_protobuf_wire` covers it with the vectors of the specification (`08 96 01`, the
      `"testing"` string, the ZigZag map).
    - _Delivered:_ the gRPC-Web frames, `PROTOCORE_ENABLE_GRPC_WEB` (`services/iot/grpcweb`). It has the 5-octet
      `[flags][len BE32]` message frame (`protocore_grpcweb_frame_message`), the 0x80 trailers frame
      (`protocore_grpcweb_frame_trailer`, `grpc-status` / `grpc-message`), and `protocore_grpcweb_parse`.
    - It wraps the Protobuf codec over the HTTP/1.1 server and client of the library. The host test
      `native_grpcweb_frame` covers it.
    - _Not done:_ full **gRPC**: the same frames over **HTTP/2**, with `application/grpc`. The HTTP/2 server
      is in `network_drivers/presentation/http/http2`.
- [~] **DDS** (XL, OMG DDS) - `PROTOCORE_ENABLE_DDS` (`services/iot/dds`).
    - _Delivered:_ the RTPS frames: the DDSI-RTPS message and submessage codec. It has the 20-octet header
      (magic / version / vendor / guidPrefix), and the typed submessages (INFO_TS, DATA, HEARTBEAT, ACKNACK,
      ...) with the endianness flag. `protocore_rtps_header` / `_submessage` build them, and
      `protocore_rtps_parse` walks them. The host test `native_dds_rtps` covers it.
    - _Not done:_ the CDR encoding of the serialized payload, the SPDP/SEDP discovery, and the reliable
      reader/writer protocol with heartbeats and a QoS subset, all with no heap in BSS. **DDS-XRCE** (the
      agent and client profile for small devices) is the better full target for an MCU.
- [~] **BACnet/IP & BACnet/SC** (L, ASHRAE 135) - `PROTOCORE_ENABLE_BACNET` (`services/fieldbus/bacnet`), with a
  fixed BSS object database and no heap.
    - _Delivered:_ the BVLC and NPDU frames. `protocore_bvlc_build` / `protocore_bvlc_parse` do the BACnet/IP
      virtual link envelope (type 0x81, function, length).
    - `protocore_npdu_build` / `protocore_npdu_parse` do the network layer: the version, the NPCI control, the
      optional DNET/DADR destination address, and the hop count. They give the APDU part. The layout is as
      in ASHRAE 135 Annex J / Clause 6, and the host test `native_bacnet` covers it.
    - _Not done:_ the **APDU** application layer: the object model (Device / Analog-Input / Binary-Output /
      ... objects), the properties, and ReadProperty / WriteProperty / COV. Also the BBMD foreign device
      registration.
    - Then **BACnet/SC** (Secure Connect) uses the WebSocket and TLS code of the library for its BVLC-SC
      frames, with the same APDU and object model.
- [~] **XMPP (IoT profile)** (L, XSF) - `PROTOCORE_ENABLE_XMPP` (`services/iot/xmpp`).
    - _Delivered:_ the RFC 6120 stanza codec. It has the `<stream:stream>` / `<message>` / `<presence>` /
      `<iq>` builders with correct XML escapes, and the readers of the stanza name and the attributes. The
      host test `native_xmpp` covers it against vectors of the exact output.
    - _Not done:_ the stream XML parser, the SASL/TLS handshake (with the TLS client of the library), and the
      IoT XEPs (0030 disco, 0060 pub/sub, 0323 sensor data, 0325 control), on a fixed BSS roster and node
      model.
- [~] **NoSQL / database clients** (M-L, candidate) - with a fixed BSS, no heap, and one flag for each backend.
    - _Delivered:_ the Redis RESP codec, `PROTOCORE_ENABLE_REDIS` (`services/iot/redis_resp`).
      `protocore_resp_encode_command()` has no heap. It writes the bulk strings of a RESP array, binary safe through
      explicit argument lengths. Thus it sends each command, for example SET/GET/HSET/XADD.
    - The cursor `protocore_resp_parse()` decodes a reply (simple / error / integer / bulk / array / nil). An
      incomplete or bad reply fails closed. The host test `native_redis_resp` covers it. Use it over the
      outbound client transport of the library.
    - _Not done:_ the larger candidates, the MongoDB wire protocol and the Postgres frontend/backend protocol.
      They are larger, and they have a lower priority.
- [~] **DShot** (M, RMT) - `PROTOCORE_ENABLE_DSHOT` (`server/peripherals/dshot`).
    - _Delivered:_ the DShot frame codec. `protocore_dshot_encode` / `_decode` build and validate the 16-bit
      packet: the 11-bit throttle or command, the telemetry request, and the 4-bit nibble XOR CRC.
    - It has the special command constants, and the bit high times of each rate (150/300/600/1200) for an RMT
      driver. The host test `native_dshot` covers it with vectors that a person calculated.
    - _Not done:_ the RMT pulse train transport (the hardware timing backend), and the throttle and arm
      controls over HTTP/WS and the dashboard.
- [~] **Bidirectional / Extended DShot (EDShot)** (M, RMT).
    - _Delivered:_ the outbound frame. `protocore_dshot_encode(..., bidirectional=true)` builds the
      bidirectional frame with the inverted CRC, and `_decode` validates it.
    - _Not done:_ the decode of the GCR-encoded return frame of the ESC (eRPM / temperature / voltage /
      current) from the same wire. Then the server can send live ESC telemetry. It goes with the telemetry
      math and dashboard services.
- [~] **ProShot** (S, RMT) - ProShot carries the same 16-bit DShot value as four pulse position symbols.
    - _Delivered:_ the packet and the CRC, through `protocore_dshot_encode`.
    - _Not done:_ the nibble to pulse position encoding, and the RMT output.
- [~] **OneShot / Multishot** (S, MCPWM).
    - _Delivered:_ the pulse width map. `protocore_esc_pwm_ns()` (`server/peripherals/dshot`) maps a 0..1000
      throttle to the pulse high time for standard PWM (1-2 ms), **OneShot125** (125-250 us), **OneShot42**
      (42-84 us), and **Multishot** (5-25 us). The host test `native_dshot` covers it.
    - _Not done:_ drive it from the MCPWM peripheral, in sync with the control loop.
- [~] **NTS-KE (Key Establishment)** (L) - `PROTOCORE_ENABLE_NTS` (`network_drivers/application/nts`).
    - _Delivered:_ the NTS-KE TLV record codec. `protocore_nts_ke_request` builds the standard client request
      (Next Protocol NTPv4, AEAD AES-SIV-CMAC-256, and End-of-Message, all critical).
    - `protocore_nts_ke_parse` walks a response, and gives each record (cookies, the negotiated AEAD, server,
      port, error) to a callback. The host test `native_nts_ke` covers it.
    - _Not done:_ run it over the client role of the TLS engine of the library (ALPN `ntske/1`), and the key
      derivation through the TLS exporter. The codec gives the label.
- [~] **NTS-protected NTP** (L) - also in `network_drivers/application/nts`.
    - _Delivered:_ the extension field frames: the NTS NTP extension fields (Unique Identifier, NTS Cookie)
      with the RFC 7822 padding to 4 bytes. A host test covers it.
    - _Not done:_ the `AEAD_AES_SIV_CMAC_256` (RFC 5297) authenticator protect and verify, the echo of the
      unique id against replay, and the cookie rotation. Then give the validated offset to `protocore_clock`.

## Last - do these after each item above

- [ ] **Pass the reference down, and do not find it again** (M) - `protocore` already holds the object that a
      call is about. Thus it passes that reference down through its own functions, and each function does
      not look up the object again.
    - Where the library is only an alias of a vendor call, the alias passes the call through. It does not
      copy, validate or wrap anything.
    - Only the logic that reads the object uses the reference. A path that only gives bytes to the vendor
      costs the same as a direct call to the vendor.
    - Do this after the C11 conversion is complete. It changes call signatures in each layer, and a tree
      that is half converted makes it two passes.

## Decision records

Questions with a decision. They are here so that nobody argues them again.

**The name is `ProtoCore`.** The middle of the library is protocol logic. The silicon code is in
`test/core_setup/`, and the platform shells are in `examples/`.

**The naming law is one flat law.** The prefix is `PROTOCORE_` / `PROTOCORE` / `protocore_`, with no namespace.
[SYMBOLS.md](SYMBOLS.md) gives the law.
