# DmaIngest - DMA peripheral ingest with a preempting task queue

**Layer:** Foundation · **Build flags:** `PROTOCORE_ENABLE_DMA`, `MMGR_ENABLE_DMA`, `MMGR_ACCEPT_DEFAULTS`,
`PROTOCORE_ENABLE_PREEMPT_QUEUE`, `PROTOCORE_DMA_SIMULATE`

## What this example teaches

The input path with a high throughput, for fieldbus peripherals (RS-485 UART, CAN over SPI, IO-Link). A
**DMA channel** moves the bytes of the peripheral into a static buffer while the CPU is free.

When the transfer completes, a callback does the smallest possible work. On real silicon, the callback
runs in **ISR context**. It puts the completion on the internal **DMA lane** of the **preempt work
queue** ([PreemptQueue](../../Foundation/PreemptQueue/README.md)). That lane runs above the user lane.
Thus the scheduler goes to a dedicated task with a high priority. That task does the work on the bytes
away from the interrupt, before the user work.

```
peripheral --DMA--> ping-pong buffer --complete--> callback (ISR)
                                                       |
                        protocore_pq_post_lane_from_isr(PROTOCORE_PQ_LANE_DMA, &msg)
                                                       |
                                    DMA-lane task (high prio) -> your handler
```

RX has **two of each buffer (ping-pong)**. The engine gives the complete buffer to the next layer while it fills
the other buffer. Thus the next layer has the time of one full transfer to use the data.

## No loopback wire? Simulate the peripheral

There is usually no physical TX->RX jumper on the bench. Thus the channel runs the
built-in **ingress/egress simulator** (`PROTOCORE_DMA_SIMULATE=1`, the default):

- A channel that you open with `loopback = true` sends its own egress into its input, as an internal
  jumper wire.
- On that channel, `praet.tx_submit` puts bytes on the RX side, as if they arrived on the RX line.
- `praet.poll` moves the engine forward, and runs the completion callback of each transfer.

This sketch opens a **loopback** channel. Each second, it submits a 4-byte frame for egress DMA. The
jumper sends it back into RX, and the completion goes on the queue. The task then writes it to the serial
port. That is all of the pipeline, from end to end, **on the device itself**, with no wires. The serial
output to expect:

```
dma ingest: egress DMA -> loopback -> RX complete -> preempt queue
RX ch0 seq1 4 bytes: DE AD 00 B0
RX ch0 seq3 4 bytes: DE AD 01 B1
RX ch0 seq5 4 bytes: DE AD 02 B2
```

The odd sequence numbers are the RX completion events. The even numbers are the TX completion events of
the same channel, one for each RX event.

## Real silicon

Set `PROTOCORE_DMA_SIMULATE=0`, and give a real driver behind the `mmgr_praet_hw_*` hooks (a UART UHCI
/ `spi_master` DMA backend). The sketch above does not change. It uses only `praet.open` /
`praet.tx_submit` / the completion callback.

## Sizing

`PROTOCORE_DMA_CHANNELS` (channels) and `PROTOCORE_DMA_BUF_SIZE` (bytes for each transfer, and
the size of each RX buffer of the pair) are compile time values, because the storage is static.

## A note on the build flag

The flags must get to the library build. A `#define` in the sketch does not get to the library, which is
a separate compile unit. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DMA=1 -DMMGR_ENABLE_DMA=1 -DMMGR_ACCEPT_DEFAULTS=1 -DPROTOCORE_ENABLE_PREEMPT_QUEUE=1 -DPROTOCORE_DMA_SIMULATE=1 -DMAX_CONNS=2" \
  --lib="." examples/Peripherals/DmaIngest/DmaIngest.ino
```
