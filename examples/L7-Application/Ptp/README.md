# Ptp - keep the device's clock in step with a PTP master (IEEE 1588)

This example makes the ESP32 a **PTP slave**. It listens for a **Precision Time Protocol** master on the
LAN. It measures the difference between its own clock and the clock of the master, and also the network
path delay.

With PTP (IEEE 1588), professional audio, industrial automation, telecommunication and test equipment hold
many devices on the _same_ clock. That is much more precise than plain NTP.

## How PTP measures the offset

In each cycle, the master and the slave send four messages, each with a timestamp:

1. Master sends **Sync**; the slave notes when it arrived (**t2**).
2. Master sends **Follow_Up** with the exact time it sent Sync (**t1**).
3. Slave sends **Delay_Req** and notes when it left (**t3**).
4. Master answers **Delay_Resp** with the time that it arrived there (**t4**).

From those four numbers:

- **offset** (how wrong the slave clock is) = `((t2 - t1) - (t4 - t3)) / 2`
- **path delay** (one-way network latency) = `((t2 - t1) + (t4 - t3)) / 2`

`Ptp.compute()` does that math, and the codec builds and reads each message.

## What you will need

- An **ESP32 board** on your Wi-Fi.
- A computer on the **same LAN** to run a PTP master. On Linux, `linuxptp` provides `ptp4l`.

## Part 1 - Run a master

On a Linux box on the same network (replace `eth0` with your interface):

```bash
sudo apt install linuxptp
sudo ptp4l -i eth0 -m -S --masterOnly=1
```

`-S` takes each timestamp in software (it needs no special NIC). `--masterOnly=1` makes it the grandmaster, and
thus your ESP32 is always the slave.

## Part 2 - Flash the slave

Put your Wi-Fi name/password in `SSID` / `PASSWORD` at the top of [`Ptp.ino`](Ptp.ino), upload, and open
the Serial Monitor at **115200**. You see the Announce of the master, then the offset and the delay of each cycle:

```
=== PC PTP slave (IEEE 1588 ordinary clock) ===
IP: 192.168.1.87
PTP slave on 319/320 (event bind=1 general bind=1) - run a master (ptp4l)
PTP master: clockClass=6 priority1=128 stepsRemoved=0 utcOffset=37
PTP seq=41  offset=1500388922100000 ns  path_delay=310000 ns
PTP seq=42  offset=1500388922230000 ns  path_delay=290000 ns
```

- **path_delay** is the real number to watch here: a few hundred µs on a quiet LAN. The measurement is
  correct, whatever the two clocks read.
- **offset** is _local clock minus master clock_. At first it is very large, because the software clock of
  the ESP32 counts from boot, and the master reports the real time of day. The offset is the value
  to subtract, to set the ESP32 to the time of the master. The next step is to correct the clock: one step
  by the offset, then a slow adjustment.

## Accuracy - read this

Here each timestamp comes **from software**, in the UDP receive callback. Thus the jitter is about 1 ms.
That is sufficient to prove the exchange and to measure the LAN path delay. But it is **not** the accuracy
below 1 µs, the strong point of PTP.

That needs a **hardware timestamp** at the MAC. The **Ethernet** MAC of this chip supports it (see the
Ethernet examples), but Wi-Fi does not. Over Wi-Fi, think of this as "the accuracy of NTP, with the PTP
protocol."

## Where this fits

Use the offset with the **Time Source** feature to serve a corrected time. Or give it to the **NTP
server** example, and thus the whole LAN can get the time of a PTP grandmaster through this device. For a
grandmaster that GPS corrects, use it with the **UbloxGnss** example.

## Troubleshooting

- **No `PTP master:` line.** The ESP32 cannot get to the master. Check that the two devices are on the
  same subnet, and that the AP does not block multicast/IGMP. Also check that `ptp4l` runs with `-m` (thus
  you can see it work).
- **`event bind=0`.** Another process holds UDP 319, or the Wi-Fi did not come up.
- **The offset changes by some ms each time.** Expect that over Wi-Fi (a software timestamp). For a stable
  value, use Ethernet with a hardware timestamp.

## Build and run (PlatformIO)

```bash
pio ci examples/L7-Application/Ptp \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_PTP=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

Each PTP message starts with the same 34-octet header, all **big-endian**. It has the message type, a
version, the length, the domain and a 64-bit correction field. It also has the 8-octet clock identity and
port of the sender, a sequence id and a control byte. Each timestamp is 10 bytes: 6 for the seconds, 4
for the ns.

`Ptp.parse_header` reads the header, and `Ptp.parse_timestamp_msg` / `.parse_delay_resp` /
`.parse_announce` read the bodies. The `Ptp.build_*` functions do the reverse, and set the correct message
type and control values for you.

It has a fixed size, with **no heap**. The host test `native_ptp_wire` checks it against the IEEE
1588-2008 wire format. Only the UDP send and receive, and the timestamp of each message, run on the ESP32. See [`src/network_drivers/application/ptp/ptp.h`](../../../src/network_drivers/application/ptp/ptp.h).
