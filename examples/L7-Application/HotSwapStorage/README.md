# HotSwapStorage - survive an SD card being pulled mid-write

**Layer:** L7 Application · **Build flags:** `PROTOCORE_ENABLE_HOTSWAP`

## What this example teaches

An SD card is a connector. Thus it can leave while you write to it. The danger is that it gives no
signal. The driver still reports a mounted volume, and each write fails with no effect. Code that does
not check the return continues, and acts as if it has storage. Logs go away, uploaded files become
short, and nothing says why.

`services/hotswap` turns that into a state machine with one job - never let a caller write into
storage that is not there:

```
StorageState::ABSENT  --probe finds a card, mount ok-->  READY
READY   --N consecutive I/O errors------>  FAULTED   (unmounts immediately)
FAULTED --probe interval, remount ok---->  READY
```

The contract for each caller is two lines:

```cpp
Hotswap.ready(protocore_hotswap_span());
if (!HotswapV.ok)
{
    send_text(slot_id, 503, PROTOCORE_MIME_TEXT_PLAIN, "storage not ready\n");
    return;
}

HotswapV.io_args.ok = ok;
Hotswap.io(protocore_hotswap_span());
```

## Why a run of errors, not one

One failed write does not prove that a card left. It can be a temporary bus error, or a full volume. To
remove a working mount because of one error is a bug too. Thus `PROTOCORE_HOTSWAP_FAIL_THRESHOLD`
(default 3) failures in a row mean removal. **Each success starts the count again from zero.** Thus
intermittent noise cannot become a false removal over time.

Two more choices worth naming:

- The volume starts **ABSENT, not READY**. Nothing can touch it until a probe actually mounts it.
  Code that thinks that there is storage because the build is complete loses data with no signal at boot.
- A card that is present but will not mount stays ABSENT. A card that will not mount is not storage,
  whatever the detect pin says.

## What the app owns

The mount is the work of the application, and not of this owner. Thus the application gives three
callback functions:

| Callback  | Job                                             | Optional?                         |
| --------- | ----------------------------------------------- | --------------------------------- |
| `mount`   | `SD_MMC.begin()` - bring the volume up          | no                                |
| `unmount` | `SD_MMC.end()` - drop the mount and its handles | no                                |
| `present` | read a card-detect GPIO                         | yes - `nullptr` lets mount decide |

If your board has a card detect pin, give `present`. It costs much less than a failed mount attempt at
each probe interval.

## Routes

| HttpRoute  | What it does                                                                   |
| ---------- | ------------------------------------------------------------------------------ |
| `/storage` | `{"storage":"ready","mounts":1,"faults":0}` for a health panel                 |
| `/write`   | appends a line, gated on `ready()` and reporting the outcome                   |
| `/yank`    | unmounts underneath the app. Thus the fault path can be watched without a card |

`/yank` is not a mock. It calls `SD_MMC.end()`. Thus the writes that follow really do fail at the
driver - the same failures a physical removal produces.

## Verified on hardware

**HW-verified (2026-07-19)** on an **ESP32-P4** (wired Ethernet, real SD card). The full cycle:

```
boot                storage: absent -> ready
                    /storage -> {"storage":"ready","mounts":1,"faults":0}

three good writes   /write   -> ok  ok  ok
                    /storage -> {"storage":"ready","mounts":1,"faults":0}   <- successes do not drift

/yank               unmounted

three failed writes /write   -> write failed  write failed  write failed
                    /storage -> {"storage":"faulted","mounts":1,"faults":1} <- faulted at the 3rd, not before

the gate            /write   -> storage not ready                          <- refused, not attempted

after the probe     /storage -> {"storage":"ready","mounts":2,"faults":1}   <- remounted by itself
                    /write   -> ok
```

Look at the two numbers that prove the design, and not only the path with no errors. The fault comes at
the **third** failure in a row (not the first). The owner **rejects** the fourth write with
`storage not ready`, and does not try it against a dead mount.

### What this run does not cover

`/yank` gives a removal as the filesystem sees it. The safety rules are for that case. It
does not give the _electrical_ transient of a card that leaves in the middle of a DMA burst. That needs a
hand on the card.

If you have the board in front of you, pull the card out during a `/write` loop. The expected result is
the same: some failures, then FAULTED. When you put the card back, it must go to READY in
`PROTOCORE_HOTSWAP_PROBE_MS`.

## Tunables

| Flag                               | Default | Meaning                                              |
| ---------------------------------- | ------- | ---------------------------------------------------- |
| `PROTOCORE_HOTSWAP_FAIL_THRESHOLD` | 3       | consecutive I/O errors that declare the medium gone  |
| `PROTOCORE_HOTSWAP_PROBE_MS`       | 2000    | minimum gap between remount attempts while not READY |

## Build footprint

| Board    | Flash           |
| -------- | --------------- |
| ESP32-P4 | 735,242 B (56%) |

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_HOTSWAP=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/HotSwapStorage/HotSwapStorage.ino
```
