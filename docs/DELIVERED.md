# Delivered

This file records each feature that ProtoCore delivered.

It exists because [ROADMAP.md](ROADMAP.md) is for work that is **not complete yet**. With finished work
in it, ROADMAP.md becomes hard to read, and the open plan goes under its own history.

Two documents beside this one answer different questions, and this one does not repeat either:

- **[FEATURES.md](FEATURES.md)** - what the library _does_, as a reference grid. The answer to "can it do X".
- **[CHANGELOG.md](CHANGELOG.md)** - _when_ each change landed, generated per commit. The answer to "when did X change".
- **This file** - what work _started and finished_, at the size of a ROADMAP.md item. The answer to "was X
  ever built, and what did it involve".

The sections below come from ROADMAP.md. Each item has the done mark that it got there.

---

## Build / tooling

- [x] **`tools/ci_tooling/check/check_symbols.py`** (M, CI guard) - enforces the naming law of
      [SYMBOLS.md](SYMBOLS.md) mechanically: the prefix and casing of each symbol kind, the macro scope and
      length, the guard form, and no `namespace`. It also checks type and function names for a collision
      after normalization. `--baseline` records the known set, and `--check` in CI fails only on a new
      violation.
- [x] **The generators use `doc_region`** (S, one mechanism) - `feature_budget`, `gen_api_flow`, `gen_examples`,
      `gen_feature_tables`, `gen_flag_deps` and `gen_readme_sections` use
      [`tools/ci_tooling/lib/doc_region.py`](../tools/ci_tooling/lib/doc_region.py) for the read, the
      replace and the `--check` of each marked region.

## Networking / connectivity

- [x] **Predictive roam decision** (M, `network_drivers/datalink/roaming`, `PROTOCORE_ENABLE_ROAMING`) - the
      policy that combines the 802.11k neighbor report, the 802.11v BTM request and the signal of the serving
      BSS. It selects an 802.11r fast transition _before_ the current link becomes bad, and not after it
      drops. It decodes the Neighbor Report element (IEEE 802.11 sec 9.4.2.36) and the BSS Transition
      Management Request frame. It gives one result: transition or stay, to which BSSID, on which channel,
      and for which reason. It reads no radio and keeps nothing between calls. Thus the host test
      `test_roaming` covers it with synthetic input. The supplicant does the association.

## Architecture and ownership

- [x] **Owned context for each module** (L, least privilege) - each mutable at file scope in `src/` is in one
      owned `<Name>Ctx` behind the feature gate of its module. `tools/ci_tooling/check/check_owned_context.py`
      runs in CI, and a new loose mutable fails the build. The allow list is the documented `extern`
      substrate across TUs: the shared connection pools and the SSH session state.
- [x] **Protocol handler dispatch** (M, `server/core/proto_handler`) - a `ProtoHandler` table. A new TCP
      protocol registers a handler, and the dispatchers do not change. The same work added the flow control
      primitives (`Tcp.conn->send` gives a result, `protocore_conn_pool_sndbuf`) and the coalesced write of the
      response header and body.
- [x] **Shared plaintext arena** (M, `PROTOCORE_PLAINTEXT_ARENA_SIZE`) - one BSS arena with its size set at
      compile time, for the transient scratch of each feature. Each borrow lives in one dispatch, and the
      arena goes back to empty at the start of the next one. Thus a borrow cannot leak.
    - Only the loop task uses it, and a debug assert checks the single owner on each worker. A borrow that
      is too large gets EMBED_NULL, and each caller has a path that fails closed.
    - Its users include the SSH packet receive, the OIDC verifier and the permessage-deflate window. The
      host test `test_plaintext` covers it.
- [x] **The transport owns the connection teardown** (M) - `Tcp.conn->close(slot)` (graceful) and
      `Tcp.conn->abort_slot(slot)` (RST) each detach the pcb, release the TLS context and reset the pool
      entry before the FIN or the RST. Thus a late callback of the stack finds a free entry. Each teardown in L7 gives
      only the index of the entry. A hardware soak of HTTP close and WebSocket churn showed that each entry
      comes back.

## Network interfaces and routing

- [x] **W5500 SPI Ethernet driver** (M) - wired Ethernet for an ESP32 with no RMII, as the S3. It has a
      hardware verification on an ESP32-S3 with a WIZnet W5500 over HSPI: DHCP and HTTP over the wired link,
      and a 200 MB stream with exact bytes and a flat heap. `PROTOCORE_ETH_W5500_SPI_MHZ` (default 20) sets
      the SPI clock.
- [x] **Ethernet PHY start** (M, `PROTOCORE_ENABLE_ETHERNET`) - `Physical.eth_init` /
      `Physical.eth_ready` in `network_drivers/physical` start an RMII PHY (LAN8720 / IP101 / ...) from the
      standard `ETH_PHY_*` build flags. The egress report and the interface classifier of each route accept
      a wired route (`PROTOCORE_IF_ETH`). It has a hardware verification on a Waveshare ESP32-P4-POE-ETH.
      The Ethernet example uses it.
- [x] **IPv6 dual stack** (L, `PROTOCORE_ENABLE_IPV6`) - `Physical.ip6->init` / `global_addr` / `ready` turn on
      IPv6 on the netif, and each listener binds `IPADDR_TYPE_ANY`. The `protocore_ip` address core parses,
      formats and classifies the two families (RFC 4291, RFC 5952; `native_ip`).
    - The transport carries the peer as a `protocore_ip` with its family. Each feature that keys on an IP
      stores and matches the FULL address: the per-IP throttle and the auth lockout through
      `protocore_ip_equal`, and the IP allow list through `protocore_ip_prefix_match` (v4 and v6 CIDR).
    - It has a hardware verification on an ESP32-S3 with SLAAC, which served HTTP over the global and the
      ULA addresses.
- [x] **Policy route to an interface by tag** (M, `network_drivers/network/forward`) -
      `protocore_forward_route_add` sends a frame that matches a byte pattern (at an offset, with a mask) only
      to its egress interface. The first match has priority over the source to destination fan-out, with the
      same rules for no reflection, the rate limit and fail closed.
- [x] **Port forward** (M, `PROTOCORE_ENABLE_RELAY`, `server/net/relay`) - `protocore_relay_step` is a pure
      bidirectional byte pump that does not block, over two send/recv interfaces (the inbound connection and
      the origin `protocore_client`). It carries backpressure, and each direction has its own half close.
      `PROTOCORE_RELAY_BUF` sets its buffer. The status index of TODO.md records the listener and the
      hardware verification.
- [x] **Packet inspection on the forward path** (S, `PROTOCORE_FWD_INSPECT`) - a hook, off by default, that
      runs on each ingress frame after the ACL and before the route. `protocore_forward_set_inspector(fn, ctx)`
      sets it, and EMBED_NULL clears it. The callback gives `PROTOCORE_FWD_INSPECT_PASS` or `DROP`, and the
      forwarder counts each drop. `native_forward` covers it.
- [x] **DMA transfer for UART / I2C / SPI** (L, `PROTOCORE_ENABLE_DMA`) - the DMA hooks go through MMgr `praet`
      (`praet.open` / `tx_submit` / `poll`), with a fixed table of completions.
- [x] **Preempting task queue** (L, `server/core/preempt_queue`) - a task queue that the user sets, which
      preempts the loop for work with a deadline.
- [x] **Interface forward with DMA** (L, `network_drivers/network/forward`) - the forwarder moves frames
      between interfaces, and the gateway framework below uses its FORWARD lane.
- [x] **Generic gateway framework** (L, `PROTOCORE_ENABLE_GATEWAY`, `server/net/gateway`) - ports, an envelope
      for the north side with the address and the topic, an uplink and a downlink, a rate limit for each
      port, and stats. It fails closed and has no heap. It has a hardware verification from end to end over
      DMA and the FORWARD lane (the RadioGateway example).

## Storage

- [x] **Atomic buffer to flash layer** (M, `PROTOCORE_ENABLE_WAL`, `services/storage/wal`) - a write path over
      the FS / SD that is safe at power loss: a write-ahead log with a CRC for each record, and an A/B
      superblock commit marker. The next mount drops an interrupted write, and never applies half of it.
    - It has the pure record codec, the durable store (the A/B superblock, the checkpoint, and the mount
      with a replay of the tail over a `WalDev` block device interface), and the filesystem binding.
    - The host tests cover the CRC vector, the recovery of a torn or cut tail, the checkpoint and the
      superblock fallback. It has a hardware verification on an SD card over SPI.
    - The CRC-32 uses a byte table (1 KiB rodata), and gives the same output as the bit by bit form.
- [x] **dbm key-value store** (M, `PROTOCORE_ENABLE_DBM`) - a log store on the WAL. A put or a remove adds
      one WAL record. A hash index in RAM (fixed BSS, no heap) maps each live key to its value in the log, and
      an open builds the index again from the log.
    - `protocore_dbm_compact` copies only the live keys into a new store, makes a checkpoint, and then binds
      the handle again. On an I/O error it fails closed, and the old log stays. `protocore_dbm_live_bytes`
      with `protocore_wal_store_used` gives the dead fraction.
    - The host tests run over a RAM device. It has a hardware verification on an ESP32-S3.
- [x] **SQLite file format access** (M, `PROTOCORE_ENABLE_SQLITE`, `services/storage/sqlite`) - a reader and a
      bounded writer of the documented page, b-tree and record encoding. It is not the full SQLite
      amalgamation, which needs a heap and stdio.
    - The reader has the database header, the b-tree page header, the cell pointers, the leaf table cell,
      a record cursor, the int and float decoders, and a multipage table cursor over an interior b-tree. It
      follows overflow page chains into a buffer of the caller, with a bounded page count.
    - The writer (`protocore_sqlite_encode_record`, `protocore_sqlite_varint_encode`,
      `protocore_sqlite_build_table_db`) writes a new database of two pages with one table. It fails closed
      when a row does not fit a page, or the rows do not fit one leaf.
    - The host tests use files from the real sqlite3 CLI, and `PRAGMA integrity_check` of the sqlite3 CLI
      accepts the output of the writer. It has a hardware verification on an ESP32-S3.
- [x] **NoSQL client and local store** (M) - the Redis RESP codec (`PROTOCORE_ENABLE_REDIS`,
      `services/iot/redis_resp`) does RESP2 and RESP3, with a stream cursor decoder and no heap. A check
      against a real redis-server matches it. `protocore_resp_encode_command` writes the length prefixes with
      its own decimal writer.
    - The JSON document store (`PROTOCORE_ENABLE_DOCSTORE`, `services/storage/docstore`) keeps JSON
      documents by id through dbm, with top-level field queries over the live documents.
      `protocore_dbm_iterate` gives the scan. A host test covers it.

## Machine tool connectivity

- [x] **RS-232 DNC codec** (M, `PROTOCORE_ENABLE_DNC`, `services/machine_tool/dnc`) - G-code (RS-274 / ISO 6983) line frames for a program stream to a controller, with XON/XOFF flow control, the `%` program
      markers, and the EIA RS-244 and ISO 7-bit tape codes. It has no transport of its own.
- [x] **Ethernet DNC** (M, `services/machine_tool/dnc/dnc_stream`) - `dnc_stream` sends a whole program over a
      send/recv interface, and stops on XOFF and continues on XON. `PROTOCORE_DNC_XOFF_MAX_POLLS` bounds the
      wait. The `EthernetDnc` example runs it, and the status index of TODO.md records the hardware
      verification.
- [x] **FTP client** (M, `PROTOCORE_ENABLE_FTP`) - an RFC 959 wire codec: the control commands, PORT and EPRT
      (RFC 2428), the parse of a reply of one or more lines, and the PASV / EPSV data addresses. A check
      against the replies of a live FTP server matches the parser.
- [x] **MTConnect documents** (M, `services/machine_tool/mtconnect`) - the `probe` MTConnectDevices document,
      the MTConnectAssets document with a `<CuttingTool>` and its `<ToolLife>` elements, and the observation
      ring that replays a `from` / `count` window as a streams document.
- [x] **ESP-IDF industrial example** (S, `examples/esp-idf/Industrial_ESPIDF`) - an industrial edge gateway
      (HTTP dashboard, Modbus TCP slave, SNMP agent) that `idf.py` builds. Its top `CMakeLists.txt` turns on
      the feature flags for the whole build with `add_compile_definitions` before `project()`.

## Content delivery

- [x] **Edge cache** (L, `PROTOCORE_ENABLE_EDGE_CACHE`, `server/web/edge_cache`) - a reverse proxy cache. It has
      the RFC 9111 freshness rules, the parse of the HTTP date forms, the cache key with a SHA-256 digest and
      a `Vary` secondary key, the L1 LRU/TTL store, and conditional revalidation (`If-None-Match` /
      `If-Modified-Since`, and 304).
    - The origin fetch engine collects the origin response over a `protocore_client` interface. The purge
      API is `protocore_edge_cache_store_purge` (one key) and `protocore_edge_cache_store_purge_prefix`.
    - The SD tier (`PROTOCORE_ENABLE_DBM`) keeps entries across a restart. It has a hardware verification.
- [x] **Cache directives for the origin side** (S, `PROTOCORE_ENABLE_HTTP_CACHE`,
      `network_drivers/presentation/http/httpcache`) - `cache_control_build` writes the directive string from a
      `protocore_cache_control` struct, with presets for an immutable asset, a shared cache, a response to
      revalidate, and no store. `cache_control_parse` reads one, and `cache_freshness_lifetime` applies the
      RFC 9111 4.2.1 order.
- [x] **Cache distribution across devices** (L, `PROTOCORE_ENABLE_EDGE_MESH`, `server/web/edge_cache/edge_mesh`)
    - on a full local miss, a node asks its static sibling peers over a `PROTO_MESH` TCP link before the
      origin. Thus the fleet fetches each object from the origin one time. The transfer carries the age of
      the object (RFC 9111 §4.2.3). It has a hardware verification.
- [x] **Range from the cache** (S, `PROTOCORE_ENABLE_RANGE`) - an object in the cache answers a single range request
      with `206 Partial Content` (or `416`), and sends only that window through `send_chunked`. The parser of
      one range is `http_parse_byte_range`, which the file server and the cache share. A request for more
      than one range gets a full 200.

## HTTP features

- [x] **Custom response headers and cookies** (S) - `proto_add_response_header()`, `set_cookie()` and
      `clear_response_headers()` put headers into the next `send_text()` / `send_empty()` / `redirect()` of the
      connection. The server drops a header that is too large, and clears the buffer at the start of each
      dispatch. `test_response_headers` covers it.
- [x] **Request data access** (S) - `HttpParser.get_header`, `HttpParser.get_query` and `HttpParser.get_form`
      (urlencoded body fields, read into a buffer of the caller). `test_form_params` covers it.
- [x] **Path parameters** (M) - `/users/:id` segments go into a fixed `HttpReq::path_params` array, and
      `HttpParser.get_param` reads them. `test_path_params` covers it.
- [x] **Digest authentication** (M) - HTTP Digest (RFC 7616, SHA-256, `qop=auth`). The server makes the nonce
      from the hardware RNG through SHA-256, and makes it again at each `begin()`. The parser keeps the full
      `Authorization` value in its own buffer. `test_digest_auth` and `test_digest_vectors` cover it.
- [x] **Response templates** (M) - `send_template()` replaces each `{{name}}` through a resolver callback. It
      walks the body two times (size, then write). Thus it never holds the whole body. `test_template`
      covers it.
- [x] **Middleware chain** (L) - `use()` adds a middleware to a fixed chain (`MAX_MIDDLEWARE`) that runs before
      the route match. A middleware gives `MW_NEXT` or `MW_HALT`. `enable_rate_limit(max, window_ms)` answers a
      request over the budget with `429` and `Retry-After`. `test_middleware` covers it.
- [x] **Chunked responses** (M) - `send_chunked(slot, code, type, source, ctx)` pulls the body from a
      `ChunkSource` one part at a time, and writes each part as an RFC 7230 §4.1 chunk. The send follows the
      TCP window across worker loops. Thus the output has no limit, in constant memory. `test_chunked` covers
      it.
- [x] **Regex routes** (S) - `on_regex()` matches the whole path with a bounded match engine that has no heap.
      `RE_MAX_STEPS` keeps it deterministic, and it fails closed. `test_regex` covers it, and the
      `RegexRoutes` example uses it.
- [x] **JSON helper** (S) - the `Json` writer (into a buffer of the caller, with commas and escapes, and a
      `JSON_MAX_DEPTH` limit), and the `Json.get_str` / `get_int` / `get_bool` readers of a top-level object.
      `test_json` covers it.
- [x] **Interface filters** (S) - `on_http_iface()` and `set_ap_ip()` gate a route to STA or AP. The accept
      tags each connection with `PROTOCORE_IF_WIFI_STA` or `PROTOCORE_IF_WIFI_AP`. `test_iface` covers it.
- [x] **`Date` response header** (S, `PROTOCORE_ENABLE_HTTP_CLOCK`) - an optional `Date` header from the time
      source.
- [x] **Static files** (M) - `serve_static()` mounts a directory in one call, `serve_file()` serves one file,
      and each serves a precompressed `.gz` copy when the client accepts it. The MIME type comes from a
      table of extensions. ETag and conditional GET are optional (`PROTOCORE_ENABLE_ETAG`).
- [x] **`redirect()`, named `begin()` failure codes, `stats()` and `on_request_log()`** (S) -
      `redirect(slot_id, code, location)` sends a redirect. Each `begin()` / `listen()` / `restart()` failure
      has a name.
      `stats()` (`PROTOCORE_ENABLE_STATS`) gives the run time counters, and `on_request_log()` calls a hook for
      each request.
- [x] **Streaming file upload** (M, `PROTOCORE_ENABLE_UPLOAD`) - the server writes the upload body to the file
      as it arrives.
- [x] **WebDAV** (L, `PROTOCORE_ENABLE_WEBDAV`, RFC 4918 class 1 and advisory locks) - OPTIONS / PROPFIND / GET
      / HEAD / PUT / DELETE / MKCOL / COPY / MOVE / LOCK / UNLOCK over the FS. A COPY of a collection is
      recursive (bounded depth 8), with `Depth` and `Overwrite`. PROPPATCH answers 207 and refuses each
      property with 403. PUT writes the body as it arrives.
- [x] **WebSocket `permessage-deflate`, inbound half** (M, `PROTOCORE_ENABLE_WS_DEFLATE`) - the inbound inflate
      of RFC 7692, with its window in the plaintext arena. It fails closed when the arena is full.

## Security

- [x] **SSH authentication attempt limit** (S) - after `SSH_MAX_AUTH_ATTEMPTS` failures (default 6), the SSH
      server closes the connection (RFC 4252 §4). The publickey probe and a success do not count. HTTP Basic
      closes the connection on each 401. Thus a client gets one guess for each TCP connection.
- [x] **Accept throttle** (S, `PROTOCORE_ENABLE_ACCEPT_THROTTLE`, `PROTOCORE_ENABLE_PER_IP_THROTTLE`) - a fixed
      window gate on the accept rate, global and for each source IP. A connection over the limit does not get
      a pool entry.
- [x] **Request header deadline** (S, `PROTOCORE_REQUEST_TIMEOUT_MS`, default 10 s) - the first received byte
      starts a deadline for the request headers, which a slow trickle cannot reset. A connection that is still in
      the header phase after the deadline gets `408` and `Connection: close`. A slow body upload is not
      affected. It has a hardware verification on an ESP32-P4.
- [x] **`protocore_base64_decode()` capacity guard** (S) - the decoder takes a `dst_cap`, bounds each write, and
      gives 0 for an output that does not fit. It refuses `=` outside the pad at the end.
- [x] **Worker stack floor for RSA** (S, `PROTOCORE_WORKER_STACK_RSA_MIN`, default 8192) - a build with OIDC or
      SSH and a worker stack below the floor fails with `#error`.
- [x] **OIDC verifier buffer in the arena** (S) - each decode buffer of the OIDC verifier comes from the
      plaintext arena, and not from the stack.
- [x] **Software crypto paths out of the firmware** (S) - the software Montgomery code and the software
      modexp compile only for the host. The firmware uses the hardware paths.

## SSH

- [x] **`SSH_MSG_UNIMPLEMENTED`** (S) - the server answers an unknown message with `SSH_MSG_UNIMPLEMENTED`
      (RFC 4253 §11.4).
- [x] **Channels and port forward** (L) - channel multiplex, `direct-tcpip` (`ssh -L`) and `forwarded-tcpip`
      (`ssh -R`). The status index of TODO.md records the hardware verification.
- [x] **NEWKEYS for each direction, the key derivation extension, and rekey** (M) - each direction of the
      packet layer starts encryption at its own NEWKEYS. `ssh_kdf_derive()` extends a key past one hash
      (RFC 4253 §7.2). The server starts a rekey (RFC 4253 §9).
- [x] **SSH receive scratch out of the stack** (S) - the receive buffer of each packet comes from the plaintext
      arena.
- [x] **SSH example and host key documents** (S) - `examples/L5-Session/SSH`, and the provision of the RSA host
      key in `docs/SSH.md`.

## Optional services

- [x] **Outbound clients** (M) - the MQTT 3.1.1 client (`PROTOCORE_ENABLE_MQTT`: QoS 0/1/2, Last Will,
      keepalive; `native_mqtt_codec`), the WebSocket client (`PROTOCORE_ENABLE_WS_CLIENT`: masked frames,
      fragment reassembly, ping/pong), and SNMP notifications (`PROTOCORE_ENABLE_SNMP_TRAP`: v2c traps and
      informs, and v3 USM traps and informs).
- [x] **CoAP server** (M, `PROTOCORE_ENABLE_COAP`, RFC 7252) - with Observe (RFC 7641,
      `PROTOCORE_ENABLE_COAP_OBSERVE`), block transfer (RFC 7959, `PROTOCORE_ENABLE_COAP_BLOCK`), the
      `/.well-known/core` discovery (RFC 6690), and the dedup of a CON that comes again (RFC 7252 §4.5,
      `PROTOCORE_COAP_DEDUP_*`). The dedup key is the FULL source address and the Message-ID.
- [x] **Modbus TCP slave** (M, `PROTOCORE_ENABLE_MODBUS`) - a fixed data model and the MBAP/PDU codec through a
      `PROTO_MODBUS` handler.
- [x] **Device services** (M) - mDNS / DNS-SD (`PROTOCORE_ENABLE_MDNS`), authenticated OTA
      (`PROTOCORE_ENABLE_OTA`), Wi-Fi provisioning with a captive portal (`PROTOCORE_ENABLE_PROVISIONING`), SNTP
      (`PROTOCORE_ENABLE_NTP`), a fallback of time sources (`PROTOCORE_ENABLE_TIME_SOURCE`), the web terminal
      (`PROTOCORE_ENABLE_WEB_TERMINAL`), Telnet (`PROTOCORE_ENABLE_TELNET`), JWT bearer auth
      (`PROTOCORE_ENABLE_JWT`) and remote syslog (`PROTOCORE_ENABLE_SYSLOG`).
- [x] **HTTPS server** (L, `PROTOCORE_ENABLE_TLS`) - the TLS 1.3 engine of the library (`network_drivers/tls`)
      serves HTTPS with an Ed25519 raw public key (RFC 7250).
- [x] **TLS session resumption** (M, `PROTOCORE_ENABLE_TLS_RESUMPTION`) - the server sends one stateless
      NewSessionTicket after each full handshake (RFC 8446 sec 4.6.1). A client that offers it gets a handshake
      from its PSK and a new X25519 exchange (`psk_dhe_ke`), with no certificate. The ticket keys change once in
      each `PROTOCORE_TLS_TICKET_LIFETIME_S`. `native_tls_resumption` checks the key schedule and the binder
      against RFC 8448 sec 4.
- [x] **Web asset generator** (S) - `build_assets.py` makes the web assets from `src/web_assets/input`. The
      `/metrics` and `/stats` pages are `{{name}}` templates that you can edit.

## Performance

- [x] **Feature performance table** (M, `docs/FEATURE_PERFORMANCE.md`) - the host ns/op and the ESP32-S3 us/op
      of the hot operations of each feature: storage, the codecs, the request path, the data stores, the
      chunked send frames, and the SSH and TLS handshake times.
- [x] **Fast paths** (S) - the chunk size line uses `protocore_hex_u32` (`shared/hex/hex.h`), and not
      `snprintf`. The SSH packet HMAC uses the hardware SHA-256 on the ESP32. AES-256-CTR keeps the hardware
      engine across the blocks of one buffer.

## Build, tests and housekeeping

- [x] **Changelog** (S) - `docs/CHANGELOG.md` comes from `git-cliff` in CI, with `docs/cliff.toml`.
- [x] **Orphan test directory** (S) - the CI test matrix runs each test directory.

## SNMP

- [x] **SNMP agent v1 / v2c / v3** (L, `PROTOCORE_ENABLE_SNMP`, `services/net/snmp`) - an ASN.1 BER codec with no
      heap and a fixed MIB (OID table), over a UDP listener on :161, with GET / GETNEXT / GETBULK / SET.
    - The BER codec does INTEGER, OCTET STRING, EMBED_NULL, OID, SEQUENCE and the SNMP application types, with a KAT
      test (`native_snmp`).
    - The v1/v2c agent (RFC 1157 / 3416) uses a community string. It gives the v2c exceptions for each
      varbind and the v1 error status and index. A separate read-write community gates SET.
      `protocore_snmp_agent_process()` is a pure core with host tests. The `SNMP` example uses it, and a
      check against net-snmp matches its answers.
    - v3 (USM, RFC 3414, `PROTOCORE_ENABLE_SNMP_V3`) authenticates with `usmHMAC192SHA256` (RFC 7860) and
      encrypts with `usmAesCfb128` (RFC 3826). It has the v3 message frames, the engine discovery, the
      timeliness window, the USM error reports and the key localization (RFC 3414 §2.6).
      `native_snmp_v3` covers it with KAT vectors and the full flow from discovery to authPriv.
