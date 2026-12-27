# MediaStreaming - live camera video + microphone audio (XIAO ESP32-S3 Sense)

**Layer:** L7-Application · **Board:** `Seeed` XIAO ESP32-S3 Sense · **Core:** arduino-esp32 3.x · **PSRAM required**

This makes the board a small web camera with a microphone. Open it in a browser, and you get a **live
MJPEG video** from the OV2640 camera. You also get a **live audio player**, with the sound of the PDM
microphone on the board. The server streams the two.

## What this example teaches

Every response here goes out through **one** library call:

```cpp
send_chunked(slot, 200, content_type, source, ctx);
```

`send_chunked` sends a body with **no limit** to the wire, in **constant memory**. It gets a few KB from your
`source` callback each time that the TCP send window has space. It continues on the next loop, as the
window gets space again. Thus the body can be much larger than each buffer, and the window never cuts it.
The two sources here are **live hardware sources**:

- **Video** (`/video`): each call frames one JPEG into a `multipart/x-mixed-replace` MJPEG stream - the exact
  format a browser `<img>` plays as motion video. The `source` is a small state machine: emit the part
  boundary + headers, then the JPEG bytes, then grab the next frame. It never returns 0, and thus the stream runs
  until the browser closes the connection.
- **Audio** (`/audio.wav`): emit a 44-byte WAV header once, then hand out continuous 16 kHz / 16-bit PCM read
  straight from the microphone. It streams at the real time rate of the microphone (~32 KB/s), which is
  exactly correct for audio.

The library owns the HTTP framing and flow control; you only supply the bytes. The same `send_chunked` path
also serves large files, generated reports, and firmware images.

## Routes

| HttpRoute    | What it is                                        |
| ------------ | ------------------------------------------------- |
| `/`          | a page showing the live video and an audio player |
| `/video`     | MJPEG video stream (`multipart/x-mixed-replace`)  |
| `/photo.jpg` | a single still JPEG                               |
| `/audio.wav` | continuous live audio (a never-ending WAV)        |
| `/clip.wav`  | a fixed 2-second WAV recording                    |

## What you will need

- A **`Seeed` XIAO ESP32-S3 Sense**. The "Sense" expansion has the OV2640 camera and the PDM microphone.
  The module has the 8 MB PSRAM that each camera frame buffer needs.
- The **arduino-esp32 3.x** core. It has the `esp_camera` and `ESP_I2S` components that this example uses.
  On each other board / core the sketch still builds. But in place of the media routes, it gives a short
  "needs a XIAO ESP32-S3 Sense" message, and thus it builds on each board.

The board connects the camera and the microphone, and the sketch already sets the pins:

| Signal                 | GPIO                           |
| ---------------------- | ------------------------------ |
| Camera XCLK            | 10                             |
| Camera SDA/SCL         | 40 / 39                        |
| Camera VSYNC/HREF/PCLK | 38 / 47 / 13                   |
| Camera data Y2-Y9      | 15, 17, 18, 16, 14, 12, 11, 48 |
| Mic PDM CLK/DATA       | 42 / 41                        |

## Configure and flash

1. Open `MediaStreaming.ino` and set the two **CHANGE ME** lines to your Wi-Fi `SSID` / `PASSWORD`.
2. In the Arduino IDE select **XIAO_ESP32S3** and set **PSRAM: "OPI PSRAM"** (the camera fails to start
   without it). Flash, then open **Serial Monitor @ 115200**; you will see:

```
camera OK, mic OK
Open http://192.168.1.232
```

3. Browse to that address - the page shows live video with an audio player, or open `/video` and
   `/audio.wav` directly.

With `arduino-cli` the same build is:

```sh
arduino-cli compile --upload -p <PORT> \
  --fqbn esp32:esp32:XIAO_ESP32S3:PSRAM=opi \
  --library . examples/L7-Application/MediaStreaming
```

## Verify without a browser

```sh
curl -s http://<BOARD_IP>/photo.jpg  -o photo.jpg          # a JPEG (starts FF D8, ends FF D9)
curl -s http://<BOARD_IP>/clip.wav   -o clip.wav           # a 2 s WAV (RIFF/WAVE, 16 kHz PCM)
curl -s -m 5 http://<BOARD_IP>/video -o video.mjpeg        # several JPEG frames + --detframe boundaries
curl -s -m 5 http://<BOARD_IP>/audio.wav -o audio.wav      # ~160 KB in 5 s = the 32 KB/s real-time rate
```

On real hardware this streams ~21 fps VGA video and real-time audio. The JPEG rate of the camera and the Wi-Fi
link set the speed, and not the send path. See [FEATURE_PERFORMANCE.md](../../../docs/FEATURE_PERFORMANCE.md) for
the measured numbers.

## Build note (PlatformIO)

The example uses only the base server (no `PROTOCORE_ENABLE_*` flag). Thus a plain compile check needs no build
flags:

```sh
pio ci examples/L7-Application/MediaStreaming --board esp32-s3-devkitc-1 --lib "." \
  --project-option="build_flags=-DMAX_CONNS=4"
```

On a board that is not an S3, this builds only the web part. To get the camera and the microphone, build it
for the XIAO ESP32-S3 Sense (PSRAM on).
