# TODO / Known Fixes

Work that is not complete, and the known limitations, with the highest impact approximately first. The items
are in sections by area. Each item names its files, and thus you can find the fix easily.

Each optional service uses only the base SDK and lwIP. You add no Arduino library for it. mDNS uses
the ESP-IDF `mdns` component, and the captive portal DNS uses a raw lwIP UDP socket. A `PROTOCORE_ENABLE_*`
flag (default off) controls each service.

## Status at a glance

An index by status, and thus you can find the next item to do without a read of the full file. The
sections below give the details of each item (search for the bold name). The status values are:

- **OPEN**: you can do it now.
- **PARTIAL** (`[~]`): a part is in the tree, and the item gives the work that it still needs.
- **WON'T / BLOCKED**: a decision not to do it, or it needs hardware or proprietary documents.
- **DONE**: [DELIVERED.md](DELIVERED.md) has the record of the complete work.

### OPEN (you can do it now)

- **`src/` law sweep, the other work** - the C11 conversion and the decomposition of `class PC` are
  complete. The other items are the enforcement gap and SRC_LAW rule 13. They also include the frames that
  are only a literal, and the duplicate code that writes a field of fixed width. The last item is SSH.
  [src/ law sweep, the other work](#src-law-sweep-the-other-work) gives the details, and
  [BUGS.md](BUGS.md) records the defects among them.
- **Portability for each vendor** (architecture track, agreed) - put the three silicon layers into a directory
  for each vendor. They are the board profiles, the crypto accelerator HAL, and the physical MAC and PHY. The
  directory names are (`esp/`, `stm/`, `rp/`,
  `ti/`, under common API headers. A `protocore_platform.h` selector makes the preprocessor use exactly one
  backend in each build.
  - The first step is an extraction of each ESP backend into `esp/`, with the selector, and with no change
    of behavior. Then an STM32 backend (PKA/CRYP/HASH crypto and ETH MAC/PHY).
  - [ARCHITECTURE.md](ARCHITECTURE.md#multi-vendor-portability-esp--stm--rp--ti-) gives the full design.
- **The `cryptobench` harness: the S3 environment on the 3.x core** - in `test/penetration_testing/rig_firmware`,
  each `rig_s3*` environment builds with `platform = espressif32@6.13.0` (Arduino-ESP32 **2.x**). The P4/C6
  bench uses `arduino-cli` **3.3.10** (3.x). Thus the crypto numbers of the dies come from two different core
  versions.
  - Build the S3 environment on the 3.x core, or bench each die with one toolchain. Then the numbers of the dies
    are equivalent.
  - `main_cryptobench.cpp` also calls `quic_hkdf_*` and `mlkem768_encaps`, which are not in the tree. Thus
    the `cryptobench` environment does not build now.
- **CDN cache tier** - the edge cache (`PROTOCORE_ENABLE_EDGE_CACHE`, `server/web/edge_cache`, the examples
  EdgeCache and MeshCache) is in the tree. It has the RAM tier reverse proxy cache, the cache key, the
  invalidation and the purge. It also has the **SD (L2) persistence tier** (`PROTOCORE_ENABLE_DBM`), and
  **Range/`206` from the cache** (`PROTOCORE_ENABLE_RANGE`).
  - It also has the **distribution across devices** (`PROTOCORE_ENABLE_EDGE_MESH`): a pull from a sibling
    cache over `PROTO_MESH`, the RFC 9111 age propagation, and one hop with no loop.
  - The HTTP client has no TLS, and thus the cache cannot use an `https://` origin.
  - _Not done:_ a TLS sibling link, peer discovery through UDP broadcast, and push replication for the mesh.
- **A pure codec for each special protocol** from an old manual, when somebody names or asks for one. Do not
  invent one.
- **Documentation** - a chart of the documentation build and its automation, and a full audit for old content.
  Also the theme (palette and alignment), a switch for a teacher that turns off the sandbox, and a live view
  of each theme.
- **Quality** - extend the pentest fuzz input set, and extend the test coverage. Increase the branch coverage
  of each codec. Correct each Sonar/CodeQL finding.
- **Interop harness for each feature** - the hardware interop harness runs the protocol families against real
  third party peers. Extend it to each feature and protocol in the tree. Each needs a real reference
  implementation (an interop driver and a real peer or broker). Then each codec has a proof on the
  wire, and not only with a host mock. **Test coverage** gives the details.
- **Crypto HW acceleration for each variant (ESP32-P4 / ESP32-C3)** - the crypto fast paths are for the S3.
  They are the RSA/MPI MODMULT for curve25519 / Ed25519 / P-256, and the PIE vector fallback. Extend them to
  each other variant, against the TRM of each chip. The peripherals are different, thus verify the capability
  flags, and do not assume them.
  - **ESP32-P4** has an **ECC accelerator** (a hardware point multiply for NIST P-192 / P-256) and an
    **ECDSA** peripheral. Send the P-256 sign, verify and ECDH of `crypto/asymmetric/ecdsa` through the ECC
    hardware. It is faster than the MODMULT emulation, and the silicon then gives the constant time
    guarantee.
  - The P4 also has **hardware AES-GCM**, which can replace the software GHASH with the 4-bit table, and
    increase the limit of the AES-256-GCM record layer. curve25519 / Ed25519 stay on the MPI MODMULT,
    because the ECC hardware is only for NIST primes, and not for the 2^255-19 field.
  - **ESP32-C3** is a RISC-V single core with an RSA/MPI accelerator (to 3072 bits), but with **no** ECC
    block, PIE vector or HW-GCM. Put the S3 MODMULT paths (`PROTOCORE_FE25519_MPI_HW`,
    `PROTOCORE_ECDSA_MPI_HW`) on the C3 too, after you confirm that its `soc/hwcrypto_reg.h` MODMULT register
    sequence is the same.
  - On the C3, GHASH stays on the 4-bit table, and the SIMD path is not available. Think about the DS
    peripheral for RSA with an eFuse key.
  - Each needs hardware and a KAT on the real chip (the rig KAT self check pattern), as the S3 work has.

### PARTIAL (`[~]`, a part is in the tree, and the item gives the rest)

- **Port forwarding / DNAT** - complete, with a hardware verification. It has the `protocore_relay`
  bidirectional TCP byte pump, with backpressure and a separate half close (the host test `native_relay`).
  - It also has the `PROTO_RELAY` server listener: `listen(port, PROTO_RELAY)` and `RelayListener.publish`
    call the origin through `protocore_client`, and the server poll loop runs the relay. The `PortForward`
    example runs it.
  - On real hardware (an ESP32-S3 over a W5500 wired link), a round trip from the front port to the origin
    is exact. A 1 MB file through the front port of the board has the same SHA256 as the origin.
  - The throughput is approximately 44 KB/s. A relay with one NIC crosses the one W5500 two times for each
    byte, and the round trip latency sets its limit. The relay is for a service or small control files, and
    not for bulk throughput.
- **Ethernet DNC** - the `dnc_stream` engine, which sends a program as a slow stream and has no transport of
  its own, and the `EthernetDnc` example. It sends the leader, the `%` markers and the blocks over a
  `send`/`recv` interface, with XOFF/XON flow control. The host test `native_dnc` covers it.
  - It has a hardware verification over a W5500 link to a TCP sink. The stream is exact: the 108-byte frame
    (a 16 NUL leader, `%`CRLF, CR before LF in each block, `%`CRLF, a 16 NUL trailer) matched the reference.
  - The **XON/XOFF flow control** works: it sent 0 bytes during a 3 s XOFF hold, and then the full program
    after XON.
- **SMB/CIFS client** - complete: the 8 codec parts, the `smb_client` engine (`smb_open` / `smb_read` /
  `smb_write` / `smb_close`, a surface like POSIX), and the `SmbFileClient` example, which you can build
  for the ESP32.
  - **SMB 3.1.1 runs from end to end.** The client offers 2.0.2 to 3.1.1. It chains the preauth integrity
    hash across NEGOTIATE and the two SESSION_SETUP rounds, and derives the SP800-108 signing key. It signs
    the session with AES-128-CMAC (`crypto/aes_cmac`, RFC 4493).
  - A byte for byte cross check against impacket matches the KDF label and context and the CMAC. The client
    sends the **NTLMSSP AUTHENTICATE MIC** (`protocore_ntlm_mic`, HMAC-MD5 over
    NEGOTIATE‖CHALLENGE‖AUTHENTICATE, with the MIC bit of MsvAvFlags set).
  - The host test `native_smb` runs it from end to end against a mock SMB2 server, which is a full 3.1.1
    reference peer. It has the same preauth chain and key on the two sides, an exact signed write and read
    round trip, and the refusal of a CMAC with a change.
  - It has a hardware verification against a real Samba 4.19, set to `SMB3_11` and
    `server signing = mandatory`. The engine authenticated over a live socket and negotiated
    `algo=AES-CMAC`. It wrote a file with a CMAC signature, which Samba accepted, and read it back exactly.
  - A MIC with a deliberate error made Samba refuse the logon (`STATUS_LOGON_FAILURE`). That proves that the
    server verifies our MIC.
  - **SMB 3.x transport encryption** is complete. The SMB 3.1.1 cipher set is AES-128/256-GCM
    (`crypto/aes128gcm`, `crypto/aesgcm`) and AES-128/256-CCM (`crypto/aesccm`, SP800-38C). They connect to
    the §2.2.41 TRANSFORM_HEADER codec, the §2.2.3.1.2 ENCRYPTION_CAPABILITIES negotiation, and the
    SP800-108 cipher key derivation.
  - **Encryption that the client sets** (`SmbConfig.encrypt`) lets the client reach a share whose server
    requires encryption. That server refuses an unencrypted TREE_CONNECT before it can show the share flag.
  - A KAT against pyca/cryptography checks each cipher. It has a hardware verification against a real Samba
    `smb encrypt = required` share, and each of the four cipher choices read the file exactly.
- **Concurrent TLS** (`MAX_TLS_CONNS` > 1) - the library and the PSRAM build are complete. The live test
  with two clients over a long time is still open, and it needs a second test rig.
- **Ethernet PHY** - the RMII start is in the tree, with a hardware verification on a Waveshare
  ESP32-P4-POE-ETH (the IP101 PHY on the board). `Physical.eth->init()` serves real HTTP over wired Ethernet
  only. [DELIVERED.md](DELIVERED.md) has the details.
- **CoAP scope** - the `/.well-known/core` discovery is in the tree. A separate response and the
  removal of a duplicate CON are out of scope, by decision.
- **SSH channels** - `direct-tcpip` (`ssh -L`) **and** `forwarded-tcpip` (`ssh -R`) are in the tree, each with
  a hardware verification. A host test (`test_ssh_channel`) covers the local forward.
  - The remote forward is the `ssh_forward` owner and the `protocore_ssh_conn_open_forwarded` code, which the
    `tcpip-forward` global request starts. The **device as the server for `ssh -R`** has a hardware
    verification on an ESP32-P4.
  - A real OpenSSH `ssh -R 8080:localhost:9091` made the device listen on `:8080`. A connection to it went
    through the tunnel back to the target of the client, with an exact reverse round trip.
  - X11 forwarding is not a goal, by decision, because no X11 client runs on an embedded server.

### WON'T / BLOCKED (needs hardware, proprietary documents, or a decision)

- **Radio as a plugin** - it needs RF hardware with no software stack.
- **Fanuc FOCAS hardware verification** - the FOCAS Ethernet codec is in `services/machine_tool/focas`. A
  verification needs a real controller.

## `src/` law sweep, the other work

`src/` is C11. It has no `.cpp` or `.hpp` file, and `class PC` is not in the tree. `check_src_banned` and
`check_owned_context` pass. The items below are the other work. Each defect has a [BUGS.md](BUGS.md)
entry, and the other items are work.

### Enforcement

- [ ] **Four documents give the C11 rule, and no tool enforces it.** SRC_LAW sec 0, SYMBOLS sec 3, SRCBANNED
      and `.github/CONTRIBUTING.md` each say that `.c` and `.h` are the only extensions under `src/`.
  - `check_src_banned.py` still accepts `.cc` `.cpp` `.hpp` `.ino` in its `EXTS`. No rule covers
    `namespace` / `using X =` / `nullptr` / `_cast` / `template<` / `enum class` / reference parameters /
    default arguments.
  - SYMBOLS sec 5 says that `check_symbols.py` checks "file naming and extension". It checks only the case
    of names.
  - The tree has no `.cpp` file now. Thus the gate passes when it comes, and then it holds the rule.
- [ ] **A comment that names a file must point to a file that exists.** Some comments in `src/` name a `.cpp`
      file that is not in the tree (BUGS.md). `check_comments.py` already owns the family of "code that is
      not in the tree". A rule that checks the path is the mechanical half of it.

### Sizing

- [ ] **`crypto/hash/md/md.c` has six `#undef`** (SRC_LAW rule 13).

### Frames from literals only

- [ ] **A frame that is only a literal still goes through the `numer` engine.** `GPIO_OPEN` / `GPIO_CLOSE`
      (`gpio_map.c`), `PART_OPEN` / `PART_CLOSE` (`partition_monitor.c`), and the `DASH_*` open and close
      frames (`dashboard.c`). A frame that is only a literal is slower through the engine than a direct
      copy. Each of these is one put of the literal.

### The duplicate code that writes a field of fixed width

- [ ] **Put the copies into the byte primitives of MMgr.** `src/` has many private copies of the code that
      writes a field of fixed width, which are almost the same, across `focas`, `simatic`, `edge_mesh`, `edge_cache_sd`, `mqtt`, `mqtt_sn`,
      `s7comm`, `sftp`, `enip`, `modbus`, `ssh`, `ptp`, `nts` and others.
  - Each is a separate symbol with its own bounds check. That is where the binary grows, and not in one
    large subsystem.
  - **The order is: the primitive first, then the call sites.** The bound goes with the region, and the
    primitive that knows the width also knows the bound. Thus no caller joins them by hand.
  - **No new name family.** The job is to remove each copy, and to use the owner that exists.

### SSH

- [ ] **`ssh_pkt[]` / `ssh_keys[]` are plain BSS, and not the secure pool**
      (`ssh/transport/transport/transport.c`, BUGS.md).
- [ ] **`docs/TUNING.md` does not have three size values**, and the law requires it for each size constant:
      `PROTOCORE_SSH_MAX_CHANNELS`, `PROTOCORE_SSH_CLIENT_MAX_CHANNELS` and `SSH_CHAN_WINDOW`.

### Residue

- [ ] **`include/protocore.h`**: `MwResult` is a type name that is not `protocore_snake_case`. `struct tcp_pcb;`
      is an lwIP forward declaration that the file does not use. The doc example of the middleware uses
      `Serial.printf`, a vendor idiom in public documentation.

## Ideas from the discussion thread

Ideas from the [Working Thread discussion](https://github.com/dstroy0/ProtoCore/discussions/15). They are
rough. Make each one exact when you start it.

### Refactor / security hardening

- [ ] Correct the SonarQube code smells and the CodeQL findings. SonarCloud has 0 bugs and 0 vulnerabilities
      in the project. The other code smells conflict with the house style. Turn them off in the quality
      profile, and do not change the code for them.

### Test coverage

- [ ] Extend the test coverage. A line that cannot run gets `GCOVR_EXCL`, with the reason on the line.
      Use few exclusions, because a test that seems to have no purpose still teaches something. The main
      targets of an exclusion are guarded dead branches and guards that the code cannot reach.
- [ ] Increase the condition (branch) coverage. The line coverage is good, and the condition coverage is
      lower. Test the two sides of each condition.
- [ ] **Extend the interop harness to the full feature set.** The hardware interop harness checks protocol
      families byte for byte against real third party peers (the device, a host peer or a public broker).
  - Extend it, and thus each feature and protocol in the tree has an interop driver. The driver does a round
    trip against a real reference implementation. For example, each MQTT / CoAP / SNMP / Modbus / SMB /
    SSH / HTTP client / industrial bus codec talks to its canonical server or client.
  - A host test with a mock interface does not find the integration bugs of the full firmware. The hardware
    runs of SMB, DNC and port forward each found real bugs.
  - Add a peer for each feature (a real daemon or a public broker), a harness driver that runs the device
    against it, and a pass/fail byte compare. Connect it to the interop workflow. Then each new feature must
    have an interop case.

### Codecs / drivers / features

- [ ] Write a pure codec for each special protocol from an old manual, when somebody wants it, and nobody wrote
      it down yet.
- [ ] Radio as a plugin: remove the stack from an ESP down to bare metal, and do legal radio work as a server
      plugin.
### CNC / machine-tool connectivity

Two link layers reach a CNC controller: the old **RS-232** (DNC) and the modern **Ethernet**
(vendor APIs, file transfer, open telemetry). The read and telemetry side is `services/machine_tool/mtconnect`
(an ANSI/MTC1.4 agent over the current HTTP stack).

- [~] Fanuc FOCAS: the codec of the Fanuc Open CNC API (FOCAS1/2 over Ethernet). It reads the position, the
  status and each alarm. It also sends programs to the controller, and gets them from it.
  - _Delivered:_ the FOCAS Ethernet wire protocol codec, `services/machine_tool/focas`
    (`PROTOCORE_ENABLE_FOCAS`): request builders and response parsers with no heap, over TCP 8193.
  - _Not done:_ a verification against a real controller.
### Pentesting

- [ ] Extend the pentest suite to more cases. Be creative, and try to break the server.
  - The fuzz harness (`native_pentest`) covers the **SQLite file format reader**: random pages, a bad b-tree that
    the multipage cursor must survive with no hang, a hostile overflow chain, and mutations of a valid image
    that know its structure.
  - It covers the **Redis RESP decoder**: random bytes, and a `$`/`*` length prefix that lies and must not
    cause an over-read.
  - It covers the **OPC UA Binary parser**: random bodies behind a valid UACP header, an `OPN` with a
    `SecurityPolicyUri` length that lies, and size mismatches of each type. The NodesToRead/Write/Browse
    counts stay clamped.
  - It covers each **number parser** (`protocore_strtol`/`_strtoul`/`_strtof` on very large integer and
    exponent strings), the **GraphQL query parser** (very large int and exponent literals), and the parse of
    a **DNS server** query (a QNAME over-read, and the out_cap of the response builder).
  - It covers the **DNP3** data link frame, the **STOMP** frame parser (slice bounds), and the **WebDAV** core
    (RFC 4918). For WebDAV, that is the PROPPATCH request body XML walker (`protocore_webdav_proppatch_ms`),
    which copies property tags from a body that an attacker selects. The harness runs 20k mixes of XML tokens
    and random bytes.
  - It also covers the Destination header percent decoder (`protocore_webdav_dest_path`), and the 207
    Multi-Status builder and XML escape helper. A canary checks each, and thus no write goes past the cap of
    the caller.
  - The cases pass plain, and with no finding under ASan+UBSan. Run the built `program` directly, because the
    PIO runner does not handle the signals of the sanitizer binary correctly.
  - _Next candidate:_ the WebSocket frame assembly (`ws_feed_byte`). It needs the transport and session
    mocks in the environment, because it dispatches when a frame is ready.

### Docs

- [ ] Make a chart of how the documentation build reads and builds the documentation. Add automation where it
      does not exist. That makes the documentation easier to maintain, and finds the outliers.
- [ ] A full documentation audit, with a read of each document, and not only `grep` and `diff`. Close the large gaps, and
      correct the old sections.
- [ ] Documentation theme: the color palette is almost correct, and there are many alignment problems. Make the
      house of Squirty (the bubbles, the rocks and the sponge are correct in concept) and his behavior better.
- [ ] Add a switch to the sandbox of the documentation, and thus a teacher can turn it off completely.
- [ ] Let users see each theme on the live documentation. This is optional.

## More subsystems

<details>
<summary><b>Expand the items of more subsystems</b></summary>

Each is optional (`PROTOCORE_ENABLE_*`, default off), with a host test where a pure codec exists, and a
hardware verification on an ESP32 DevKit. The README gives the footprint of each feature.

Other items that come from the work above:

- [~] **Concurrent TLS** (`MAX_TLS_CONNS` > 1).
  - _Delivered:_ the TLS engine puts the state of each connection in a borrow from the secure pool. A
    `static_assert` in `network_drivers/tls/handshake/handshake.c` proves that the pool holds
    `MAX_TLS_CONNS` connections.
  - `PROTOCORE_TLS_ARENA_IN_PSRAM`, `PROTOCORE_TLS_ACK_MULTI_CONN_DRAM` and `PROTOCORE_TLS_MAX_FRAG_LEN` are in
    `src/config/memory_sizing/buffer_sizing.h`, and the TLS engine does not read them.
  - _Not done:_ a live test on hardware, with two clients at one time.
</details>

## Roadmap & known limitations

The feature ideas for later and the list of later work are in their own files. Thus this file has the bug fixes, the
maintenance. [DELIVERED.md](DELIVERED.md) has the record of the complete work:

- **Features for later / later work:** [ROADMAP.md](ROADMAP.md)
- **Constraints by design / limits:** [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)

## SSH protocol completeness (medium)

<details>
<summary><b>Expand SSH protocol completeness (medium) items</b></summary>

- [~] **Compression (RFC 4253 §6.2).** `PROTOCORE_ENABLE_SSH_ZLIB` adds `zlib@openssh.com` / `zlib` for **the two
  directions**.
  - _Delivered:_ for **s2c**, a DEFLATE stream with context takeover (`ssh/transport/zlib`: a persistent
    sliding window, a sync flush for each packet, and the zlib wrapper). For **c2s**, an INFLATE with context
    takeover that can continue across packets (`ssh/transport/inflate`, a 32 KB window).
  - Each direction has its own compression negotiation. It starts after USERAUTH_SUCCESS (delayed) or NEWKEYS
    (plain). The packet layer compresses on send and decompresses on receive.
  - The c2s inflate accepts the `Z_PARTIAL_FLUSH` of OpenSSH, where the blocks end in the middle of a byte
    and go into the next packet. It keeps the bit position and the window across packets, and commits only
    whole blocks. It keeps the tail of the flush block and decodes it again in the next packet. Thus it has
    no state in the middle of a block.
  - s2c has a hardware verification against OpenSSH 10.3 (42 KB, exact). c2s has an exact verification
    against golden vectors from **real zlib** (windowBits 15, `Z_PARTIAL_FLUSH`; `native_ssh_inflate` and
    `native_ssh_comp`).
  - The SSH example firmware with `PROTOCORE_ENABLE_SSH_ZLIB=1`, `PROTOCORE_SSH_ZLIB_ACK_DRAM=1` and
    `MAX_SSH_CONNS=1` builds on the ESP32-S3, in internal DRAM. It does not fit the DRAM of the classic ESP32.
    Thus it needs the S3/P4, or the core with BSS in PSRAM.
  - _Not done:_ a live interop of the c2s path against a real OpenSSH client (`ssh -o Compression=yes` and a
    c2s upload, with an echo back that confirms the exact decompression). It needs a free S3/P4 rig.

</details>

## Performance / hardware acceleration (medium)

<details>
<summary><b>Expand Performance / hardware acceleration (medium) items</b></summary>

- [~] **Southbound bridge and sensor list.**
  - _Delivered:_ the **generic gateway framework**, `server/net/gateway` (`PROTOCORE_ENABLE_GATEWAY`). It has
    ports, an envelope for the north side that knows the address and the topic, an uplink and a downlink,
    a rate limit for each port, and stats. It fails closed and has no heap. It has a hardware verification
    from end to end over DMA and the FORWARD lane (the RadioGateway example).
  - _Delivered:_ the codec and driver plugin of each module, on top of it. They are the **gateway bridge** of each
    RF and wireless module
    (LoRa, nRF24, CC1101 and Thread over SPI; Zigbee, Z-Wave, EnOcean and Sigfox over UART; NFC over
    I2C/SPI/UART; BLE ATT/GATT), each with a codec and a host test.
  - They also include the **promiscuous and monitor capture** (raw Wi-Fi 802.11, CAN bus listen only, and the
    radio channel capture to 802.15.4-TAP pcap). They also include the **field change sensors** (the LD2410
    mmWave radar, the FDC2214 capacitive sensor, the LDC1614 inductive sensor, and the VL53L0X ToF sensor).
  - _Not done:_ Wi-SUN FAN (it needs a selected development board), the analog Doppler and MR60BHA 60 GHz
    radar variants, and the hardware verification of each with a real module. [ROADMAP.md](ROADMAP.md) has
    the details.

</details>
