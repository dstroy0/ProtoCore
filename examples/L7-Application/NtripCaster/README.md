# 76. NTRIP Caster (GNSS RTK base) + rover

This makes an ESP32 with a GPS module a **GNSS RTK base station and NTRIP caster**. It measures its own
antenna position, and serves RTCM 3.x corrections to each rover over the network. A second board does the
**rover** work: an NTRIP client that gets the stream of the base, and reads its positions.

This one sketch builds either role. Flip `NTRIP_ROLE_BASE` at the top:

- `#define NTRIP_ROLE_BASE 1` → **base**: the position survey, and the caster on port `2101`, mountpoint `BASE1`.
- `#define NTRIP_ROLE_BASE 0` → **rover**: NTRIP client (set `BASE_IP` to the IP of the base board).

Enable the feature for the whole build with `-DPROTOCORE_ENABLE_NTRIP_CASTER=1` (already in `build_opt.h`
here for the Arduino IDE). It also turns on `PROTOCORE_ENABLE_NMEA0183` (the base measures its position from GGA fixes). With
PlatformIO:

```sh
pio ci examples/L7-Application/NtripCaster --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_NTRIP_CASTER=1 -DPROTOCORE_ENABLE_NMEA0183=1 -DMAX_CONNS=2"
```

## Hardware

Two ESP32-S3 boards, each with a GT-U7 (u-blox 6/7-class) GPS:

| GPS pin | ESP32-S3 pin | Notes                                         |
| ------- | ------------ | --------------------------------------------- |
| TX      | GPIO18       | GPS → board RX (Serial1 RX); NMEA at 9600 8N1 |
| RX      | GPIO17       | GPS ← board TX (Serial1 TX)                   |
| PPS     | GPIO4        | 1 pulse/second; counted via interrupt         |
| VCC/GND | 3V3 / GND    |                                               |

## Run it

1. Flash **board A** with `NTRIP_ROLE_BASE 1`. Open Serial @ 115200. It connects to Wi-Fi, and writes
   `BASE IP: x.x.x.x`. Then it measures its position. It calculates the mean of the GT-U7 fixes until it
   has `SURVEY_MIN_OBS` observations, with a 3-D spread below `SURVEY_ACC_LIMIT_M`. It writes the
   progress, then `survey COMPLETE`. Then it sends a `1005` station reference message once each second.
2. Flash **board B** with `NTRIP_ROLE_BASE 0`, and `BASE_IP` set to the IP of board A. It connects to the
   caster, gets the stream of `/BASE1`, and writes each frame after the decode:

    ```
    stream started; decoding RTCM...
    RTCM 1005 sta=2003  ECEF -2706196.881, -4261094.185, 3885757.343 m  ->  37.7749000, -122.4194000  h=52.00 m  [pps=42]
    ```

## Inspect the caster with standard tools

The caster speaks NTRIP 1.0 and 2.0. From any machine on the network:

```sh
# Source table (list of mountpoints):
curl -s http://<BASE_IP>:2101/

# Subscribe to the RTCM stream (raw bytes; Ctrl-C to stop):
curl -s http://<BASE_IP>:2101/BASE1 | xxd | head
```

`str2str` (RTKLIB) and any NTRIP client (for example `ntripclient`, `u-center`) can also connect to
`<BASE_IP>:2101/BASE1`.

## Why both boards still won't get a cm-level RTK fix

RTK needs the base to send **observation** messages (RTCM MSM: 1074/1077/1084/…). The base builds them
from the raw carrier phase and pseudorange measurements of the receiver. The GT-U7 (as the NEO-6/7) does
**not** give raw measurements (no `UBX-RXM-RAWX`).

Thus it can serve only the measured **reference point** (1005/ 1006). It cannot serve the observations that
a rover needs to resolve the ambiguities. A true RTK base needs a receiver of the F9P/M8T class. With one,
a base can add the MSM generation, and a rover can calculate a real fix.

What this example **does** prove, on real hardware, from end to end, is this chain:

```
mean of the survey positions → geodetic→ECEF → RTCM3 frames/CRC → NTRIP caster → NTRIP client → RTCM3 decode
```

The pipeline for the transport of corrections is complete. Only the source of the raw measurements is not there.

## Notes

- An interrupt on the edge from low to high counts the **PPS (GPIO4)**, and the sketch writes the count, to show it.
  It marks the start of each GPS second. It can control precise survey samples, or a connection to a
  stratum-1 NTP server (see `NtpServer`).
- **Security**: the caster supports optional HTTP Basic auth per mountpoint - pass the base64 of
  `user:pass` as the third argument to `protocore_ntrip_caster_add_mount()` (null = open access).
- Adjust `SURVEY_MIN_OBS` / `SURVEY_ACC_LIMIT_M`. They set how long and how precise the survey must be
  before the base serves.
