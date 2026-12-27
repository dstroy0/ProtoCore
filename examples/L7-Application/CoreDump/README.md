# CoreDump - recover a crash after the reboot that erased the evidence

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_EXC_DECODER`, `PROTOCORE_ENABLE_FTP`, `PROTOCORE_ENABLE_FTP_SESSION`, `PROTOCORE_ENABLE_FILE_SERVING`, `PROTOCORE_ENABLE_MNT`

## What this example teaches

A `panic` writes a `Guru Meditation` dump to a console that nobody watches. Then the device does a reboot,
and the proof goes away with it. On a device in the field with no display, that is the problem: it
did a reboot, and you do not know why.

ESP-IDF also writes a **core dump to a flash partition**, and that survives the reboot. So the next
boot can recover it:

| Step               | Call                                                 | What it gives you                               |
| ------------------ | ---------------------------------------------------- | ----------------------------------------------- |
| 1. is one waiting? | `protocore_exc_coredump_present(&img)`               | size + flash address, checksum verified         |
| 2. what crashed?   | `protocore_exc_coredump_summary(&info)`              | fills the same `ExcInfo` the live panel renders |
| 3a. keep it        | `protocore_exc_coredump_save(SD_MMC, "/crash.bin")`  | streamed to a file, no heap                     |
| 3b. get it off-box | `protocore_ftp_store(&target, path, size, src, ctx)` | streamed to an FTP server, no heap              |
| 4. make room       | `protocore_exc_erase()`                              | so the next crash can be stored                 |

Step 2 uses `protocore_exc_json()` again. Thus a crash from flash comes out through exactly the same
`/exception` panel as a live console capture.

## Why both offloads

A dump that only goes to the SD card of the device is still lost with the device. The purpose is to send it
to a machine that has the firmware ELF. Thus this example does both. It does the erase of the dump only
after one or more of them is a success. Else the dump stays in flash, and the next boot tries again.

The two share one interface. `protocore_exc_coredump_read(offset, buf, len)` reads the image one part at
a time. The FTP upload code gets a source callback that calls it:

```cpp
static embed_word coredump_source(void *ctx, embed_word offset, embed_u8 *buf, embed_word cap)
{
    (void)ctx;
    ExcV.dump.offset = offset;
    ExcV.dump.buf = buf;
    ExcV.dump.len = cap;
    Exc.read(exc_work);
    return ExcV.ok ? cap : 0;
}
```

Thus the dump streams directly from flash to the socket. There is no temporary file and no buffer that
holds it, and neither owner knows about the other.

## Architecture matters here

- **Xtensa** (ESP32 / S2 / S3): with the register window ABI, the device can read its own stack frames.
  Thus the summary carries a **real backtrace**, and `frames` has values.
- **RISC-V** (C3 / C6 / H2 / **P4**): the summary carries a **stack dump**, and not a backtrace. To read
  the frames from it needs DWARF, which is not on the device. `frame_count` is 0. The summary reports only
  the PC of the fault and the machine trap cause and value.

The API does not hide that difference. On RISC-V, it reports no frames, and it does not make up frames.
Thus the upload of the raw image (step 3) is important on those parts.

## The saved file is a raw image, not a bare ELF

`protocore_exc_coredump_save()` writes the partition **verbatim**, in ESP-IDF's flash format:

```
offset 0    uint32 total image size   (e.g. 0x00002f44 = 12100)
offset 4    ESP-IDF core-dump header
offset 24   ET_CORE ELF starts here   (7f 45 4c 46 ...)
...         trailing checksum
```

So hand it to the host tool as **raw**, not elf:

```sh
esp-coredump info_corefile -c crash.bin -t raw build/firmware.elf
dd if=crash.bin bs=1 skip=24 of=crash.elf     # if you want a plain ELF
```

## Verified on hardware

### ESP32-P4 (RISC-V, wired Ethernet, SD offload)

**Verified on hardware.** Two runs of the full cycle prove that the erase works:

```
boot (clean)          GET /exception -> {}
GET /crash            null dereference -> panic -> reboot
boot (recovered)      GET /exception -> {"cause":"protocore_worker","pc":"0x4000004e",
                                         "excvaddr":"0x00000000","backtrace":[]}
                      GET /files/crash.bin -> 200, 12100 bytes
boot (after erase)    GET /exception -> {}          <- partition really was cleared
GET /crash            ... and the whole cycle repeats identically
```

`excvaddr` is `0x00000000`, because the test crash reads through a null pointer. Thus the fault address
from the dump is exactly correct. `cause` carries the name of the task of the crash (`protocore_worker`,
the server worker). `backtrace` is empty, because this is RISC-V, as the section above says.

The first word of the saved image (`0x00002f44`) is the same as its own size. `7f 45 4c 46` is at offset
24, with `e_machine = 0xf3` (EM_RISCV). That is a real ET_CORE ELF in the IDF header.

### ESP32-S3 (Xtensa, WiFi, FTP offload)

**Verified on hardware**, against a live `pyftpdlib` server. This run covers the other architecture (a
real backtrace) and the FTP transport. The whole RFC 959 conversation, in the `PROTOCORE_LOGD` lines of the
library itself:

```
core dump present: 21540 bytes @ 0x003F0000
crash: {"cause":"protocore_worker","pc":"0x42002dde","excvaddr":"0x00000000",
        "backtrace":["0x42002dde","0x42003b35","0x42003da5","0x42003eb9", ... ]}
[D] ftp< 220     [D] ftp> USER   [D] ftp< 331   [D] ftp> PASS   [D] ftp< 230
[D] ftp> TYPE    [D] ftp< 200    [D] ftp> EPSV  [D] ftp< 229
[D] ftp> STOR    [D] ftp< 150    [D] ftp< 226   [D] ftp> QUIT
FTP offload: ok
core-dump partition erased
```

Server side: `STOR .../crash.bin completed=1 bytes=21540`.

Each PC from the dump points to the true crash path, and not to a list of numbers that only looks correct:

```
0x42003b35: PC::dispatch_matched_route(...)  protocore.cpp:1462
0x42003da5: PC::match_and_execute(...)       protocore.cpp:1524
0x42003eb9: PC::http_poll_slot(...)          protocore.cpp:1094
```

The final check: the tool of Espressif itself reads the file from the wire:

```
$ esp-coredump info_corefile -c crash.bin -t raw CoreDump.ino.elf
Crashed task handle: 0x3fcc40a8, name: 'protocore_worker'
exccause  0x1d (StoreProhibitedCause)
excvaddr  0x0
pc        0x42002ec1   <crash_handler(embed_u8, HttpReq*)+33>
```

`esp-coredump` names the function of the crash and the same task as this decoder, and it does this
separately. If a byte of the upload is wrong, that parse fails.

It even rejects a dump whose embedded application SHA-256 does not match the ELF that you give it. That is
important to know. Get the symbols from exactly the firmware of the crash, and not from a new build.

## Requirements

The partition table must have a `coredump` partition (each default Arduino table has one). The IDF build
must have `CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH` + `DATA_FORMAT_ELF`, and arduino-esp32 3.x has both on. Without them, `protocore_exc_summary()` returns false, and does not guess.

## Tunables

| Flag                           | Default | Meaning                                                     |
| ------------------------------ | ------- | ----------------------------------------------------------- |
| `PROTOCORE_EXC_COREDUMP_CHUNK` | 512     | bytes streamed per read when copying out of flash           |
| `PROTOCORE_EXC_MAX_FRAMES`     | 32      | backtrace frames retained (Xtensa)                          |
| `PROTOCORE_FTP_CHUNK`          | 512     | bytes staged per data-channel write                         |
| `PROTOCORE_FTP_REPLY_BUF`      | 512     | control-reply accumulator                                   |
| `PROTOCORE_FTP_TIMEOUT_MS`     | 8000    | per-step timeout: connect, and each control reply           |
| `PROTOCORE_LOG_LEVEL`          | `NONE`  | set to `PROTOCORE_LOG_LEVEL_DEBUG` to trace the FTP session |

`PROTOCORE_ENABLE_FTP_SESSION` needs `PROTOCORE_CLIENT_CONNS >= 2` (a control connection and a data connection are
open at once); a compile time check enforces that. Thus the transfer cannot fail after the login for this cause.

## Build footprint

| Board    | Flash           | Notes                             |
| -------- | --------------- | --------------------------------- |
| ESP32-S3 | 998,039 B (76%) | with the FTP session + debug logs |
| ESP32-S3 | 965,280 B (73%) | decoder + SD offload only         |
| ESP32-P4 | 737,586 B (56%) | decoder + SD offload only         |

`PROTOCORE_ENABLE_FTP_SESSION` also links the outbound TCP client and the DNS resolver. Thus it is
a separate gate from the pure `PROTOCORE_ENABLE_FTP` codec. For the connection pool, BSS goes from ~86 KB
to ~104 KB.

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_EXC_DECODER=1 -DPROTOCORE_ENABLE_FTP=1 -DPROTOCORE_ENABLE_FTP_SESSION=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_FILE_SERVING=1 -DPROTOCORE_ENABLE_MNT=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/CoreDump/CoreDump.ino
```
