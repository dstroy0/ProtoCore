# WifiSniffer - 802.11 traffic analyzer with a channel hop, and a roam decision

**Layer:** Peripherals · **Build flags:** `PROTOCORE_ENABLE_WIFI_SNIFFER`, `PROTOCORE_ENABLE_PROMISC`

## What this example teaches

A passive **RF diagnostics panel**. It goes across the 2.4 GHz channels, and does the decode of each 802.11 MAC header
that the radio receives. It counts the frames by type. It holds a **survey for each channel**, with the
strongest AP on that channel.

A **channel agility roam** needs exactly that survey: "is another channel sufficiently stronger
than mine to change to it?"

```
Wi-Fi radio --protocore_promisc_begin--> sink --WifiSniffer.parse--> stats count
                                                         \-> survey of each channel -> roam decision
                  ^                                                                     |
                  +---------------- WifiSniffer.tick() goes to the next channel ---------+
```

Look at the split. [`network_drivers/datalink/promisc`](../WifiCapture/README.md) owns the radio itself (one owner for
the promiscuous capture). `services/radio/wifi_sniffer` adds the decode, the count, the channel hop schedule
and the survey. This example does **not** install a second radio callback.

## The parts

| Call                        | Does                                                                     |
| --------------------------- | ------------------------------------------------------------------------ |
| `WifiSniffer.begin()`       | start the capture, and reset the count and the survey                    |
| `WifiSniffer.tick()`        | go to the next channel when the dwell time is complete                   |
| `WifiSniffer.stats()`       | the frames by type (mgmt / ctrl / data / other / total)                  |
| `WifiSniffer.survey_get()`  | the frame count of one channel, its strongest RSSI and the BSSID of that |
| `WifiSniffer.survey_best()` | the strongest **other** channel: the roam candidate                      |
| `WifiSniffer.should_roam()` | the decision, with an RSSI hysteresis                                    |

Each call takes its arguments in `WifiSnifferV` (`begin_args`, `survey_get_args`, `survey_best_args`,
`should_roam_args`), and gives its result there.

The schedule and the survey are pure, and safe when `protocore_millis()` goes back to zero. Only the thin
radio binding is on the device side. The host test `test_wifi_sniffer` covers all the other parts.

## Verified on hardware

**Verified on hardware**, on an **ESP32-S3** (N16R8), against live 2.4 GHz traffic. In a run of 28 s, it
does the decode of **490 frames** (369 management, 121 data), completes **10 channel sweeps**, and finds real APs on
nine channels. The BSSID values below are examples, and not the addresses of the real APs:

```
-- ch 10, sweep 10 -- frames 490 (mgmt 369, ctrl 0, data 121, other 0)
  ch  1:     57 frames, best -64 dBm from 02:00:00:00:00:01
  ch  5:     41 frames, best -61 dBm from 02:00:00:00:00:05
  ch  6:    204 frames, best -31 dBm from 02:00:00:00:00:06
  ch  9:     56 frames, best -64 dBm from 02:00:00:00:00:09
  ch 11:     35 frames, best -80 dBm from 02:00:00:00:00:0B
  roam? ch 10 (-66 dBm) -> ch 6 (-31 dBm): YES
```

The roam decision is the important part. The strongest AP (-31 dBm on channel 6) is 35 dB above the current
channel (-66 dBm). That is much more than the 8 dB hysteresis, and thus the answer is YES.

`ctrl 0` is usual. The promiscuous path removes almost all short control frames (ACK/RTS/CTS). Thus
beacon frames and data frames are most of a survey.

## Read a report

The Wi-Fi driver callback updates the statistics and the survey while your loop reads them. They have **no
lock**, and that is the design. A report is a live snapshot, which can be one or two frames newer than a
value that you read a moment before. The roam line can even name a channel that had no frames when the
table above it came out.

Each counter is one whole word, and thus you never see a partial value. But do not use one report as one
consistent snapshot of all channels at one time. A lock in the radio callback can stop the capture, and
that is the wrong exchange for a diagnostics panel.

## A note on the build flag

The flags must get to the library build. Thus give them as build flags:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_WIFI_SNIFFER=1 -DPROTOCORE_ENABLE_PROMISC=1 -DMAX_CONNS=2" \
  --lib="." examples/Peripherals/WifiSniffer/WifiSniffer.ino
```

## Build footprint

| Board    | Flash           | RAM            |
| -------- | --------------- | -------------- |
| ESP32-S3 | 889,463 B (67%) | 55,784 B (17%) |
| ESP32    | 864,064 B (65%) | 54,908 B (16%) |

## Legal note

The capture is only passive: no injection, no association. A capture of a network that you do not manage
can be against the law where you live. Use it on your own network.
