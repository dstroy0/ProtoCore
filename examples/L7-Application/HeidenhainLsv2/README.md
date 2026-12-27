# HeidenhainLsv2 - read run state from a Heidenhain TNC control

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_LSV2`, `PROTOCORE_ENABLE_TCP_CLIENT`, `PROTOCORE_ENABLE_DNS_RESOLVER`, `PROTOCORE_ENABLE_UDP`

## What this example teaches

Heidenhain **TNC** controls (`iTNC 530`, TNC 320 / 620 / 640, ...) use **LSV/2** for DNC and data access:
file transfer, program upload and download, and the inspection of the run and status. They use it over a
serial link, or as here, **LSV/2 over TCP** (default port **19000**). It is the native CNC way to get the live machine
state from the common European control, with no vendor middleware. `services/machine_tool/lsv2` is a pure
codec for the telegram frame format, and the sketch owns the socket.

Each LSV/2 telegram is a **4-byte big-endian length of the payload**, a **4-character mnemonic**, and then
the payload. The length counts only the payload, and thus a bare acknowledgment is exactly 8 bytes:

```
A_LG "INSPECT\0"     ->  00 00 00 00 T_OK            (access granted)
R_RI <EXEC_STATE=23> ->  00 00 00 NN S_RI <payload>  (run-info data)   or  ... T_ER <class> <code>
A_LO                 ->  00 00 00 00 T_OK            (rights dropped)
```

The codec frames each request and slices each reply off the byte stream:

```cpp
protocore_lsv2_build_login(tx, EMBED_SIZEOF(tx), PROTOCORE_LSV2_LOGIN_INSPECT, nullptr); // A_LG "INSPECT\0"
protocore_lsv2_build_run_info(tx, EMBED_SIZEOF(tx), LSV2_RI_EXEC_STATE);           // R_RI <2-byte selector>
protocore_lsv2_build_filename(tx, EMBED_SIZEOF(tx), PROTOCORE_LSV2_CMD_FILE_LOAD, "PGM.H"); // R_FL "PGM.H\0"
Lsv2Telegram r;  embed_word used;  protocore_lsv2_parse(rx, n, &r, &used);       // one telegram off the stream
protocore_lsv2_is_ok(&r);                                                    // T_OK?
protocore_lsv2_error(&r, &err_class, &err_code);                             // T_ER / T_BD 2-byte error
```

A privilege controls the access. Log in to a group with `A_LG` (`INSPECT` to read, `FILE` for the file
system, `DNC` for the DNC functions, ...), then send commands. The control answers `T_OK` / `T_FD`, an `S_*`
data reply, or `T_ER` / `T_BD` with a two-byte error class and error code.

## Prerequisites (a Heidenhain control, or a simulator)

Point `TNC_IP` at a TNC with the **LSV/2 / DNC** Ethernet interface on (in the network and DNC settings of
the control). No machine handy? The `pyLSV2` project ships a small LSV/2 server stub, or a socket
server that answers each request with the `00 00 00 00 T_OK` / `S_RI` frames above works for a dry run.

## Build and run

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_LSV2=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/HeidenhainLsv2/HeidenhainLsv2.ino
```

Flash and watch Serial @ 115200:

```
IP: 192.168.1.42
[lsv2] login INSPECT: T_OK
[lsv2] exec-state: S_RI, 2 payload bytes: 00 03
[lsv2] selected-pgm: S_RI, 24 payload bytes: 54 4E 43 3A 5C ...
[lsv2] override: S_RI, 6 payload bytes: 00 64 00 64 00 64
[lsv2] done
```

## Annotated source

The complete sketch is [`HeidenhainLsv2.ino`](HeidenhainLsv2.ino). The codec itself is in
[`src/services/machine_tool/lsv2/lsv2.h`](../../../src/services/machine_tool/lsv2/lsv2.h). A check against
the [pyLSV2](https://github.com/drunsinn/pyLSV2) reference gives the same bytes for the telegram frames
and the command and response mnemonic set. It also gives the same bytes for the payload layouts of the
login, the file name and the run information. Use it with the [HaasMdc](../HaasMdc/README.md) and Fanuc FOCAS machine tool examples.
