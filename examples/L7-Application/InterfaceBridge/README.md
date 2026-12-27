# InterfaceBridge - a network<->hardware-bus device server (UART / SPI / I2C)

This sketch makes the board a **device server**. Map a listen `x.x.x.x:nnnn` to a **UART**, an **SPI**
chip select, or an **I2C** address. Then a network client that connects to the port goes through a bridge
to that bus, and the client sees no difference. It is the "put a serial/SPI/I2C peripheral on the network"
pattern. With it, you get to a device that uses only a wire protocol from each place on your LAN.

You can try the UART side with no other parts. A wire from TX to RX makes a loopback, and you can talk
to it over the network.

## Build

Set `PROTOCORE_ENABLE_IFACE_BRIDGE` for the whole build. A `#define` in the sketch does not get to the
library, which is a separate compile unit. Thus give it as a `build_flag` (see the
[build_flags note](../../../docs/EXAMPLES.md)). The
Arduino IDE reads it from `build_opt.h`; with PlatformIO:

```sh
pio ci --board=esp32dev --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_IFACE_BRIDGE=1 -DMAX_CONNS=2" \
  --lib="." examples/L7-Application/InterfaceBridge/InterfaceBridge.ino
```

## What is going on here? (the big picture)

The board opens a **port per bus endpoint**. When a client connects, the bridge
moves bytes between the socket and the bus. There are two payload models, and each rule selects one:

- **STREAM** (UART): raw passthrough in the two directions, as a classic
  serial device server / `ser2net`. Whatever the client sends goes out the UART; whatever the
  UART receives comes back to the client. No framing, no interpretation.
- **TRANSACTION** (SPI / I2C, also usable for UART): on a bus where the master starts each
  transfer, the transfer is a request and a response. Thus the client sends a small **frame**, and gets
  the reply back:

    ```
    uint16 write_len (big-endian) || uint16 read_len (big-endian) || write_bytes[write_len]
    ```

    The bridge clocks `write_bytes` out on the bus, reads `read_len` bytes back,
    and returns exactly those bytes. The bus address (I2C 7-bit addr) or
    chip-select (SPI CS gpio) plus clock/mode come from the rule. Thus the frame
    stays generic across devices.

Each endpoint needs two calls. `listen(port, PROTO_BRIDGE)` opens the port, and `IfaceBridgeHw.publish`
binds it to a `BridgeTarget` and starts the bus. The poll loop of the server does all the other work.

```
   client  ──TCP──►  ESP32 :2323  ──UART1 TX/RX──►  serial device   (STREAM)
   client  ──TCP──►  ESP32 :2324  ──SPI CS/SCK/MOSI/MISO──►  SPI chip (TRANSACTION)
```

## The `BridgeTarget`

```c
struct BridgeTarget {
    BridgeBus  bus;       // uart | spi | i2c
    BridgeMode mode;      // stream | transaction
    embed_u8    unit;      // UART port # (0=Serial, 1=Serial1, 2=Serial2) / SPI host / I2C bus
    embed_u16   addr_cs;   // I2C 7-bit address, or SPI chip-select GPIO
    embed_u32   rate;      // UART baud, or SPI/I2C clock (Hz)
    embed_u8    spi_mode;  // SPI mode 0..3 (SPI only)
    embed_u8    bit_order; // 0 = MSB-first, 1 = LSB-first (SPI only)
};
```

## Part 1 - UART, no extra hardware (loopback)

1. In `InterfaceBridge.ino`, set your WiFi `SSID` / `PASSWORD`.
2. Jumper **Serial1 TX to Serial1 RX** on your board (for example on many classic
   ESP32 development boards, GPIO 17 to GPIO 16). This loops the UART back to itself.
3. Flash and open Serial @ 115200. Note the printed IP.
4. From another machine, connect to the UART port and type:

    ```sh
    nc <board-ip> 2323
    hello
    ```

    Because TX is wired to RX, every line you send comes straight back. That is
    the raw stream path working end to end. Point `unit` / the jumper at a real
    serial device instead and you are talking to it over the network.

## Part 2 - a transaction client (SPI / I2C)

Transactions are one short frame out, `read_len` bytes back. Here is the whole
client in a few lines of Python. It sends a 1-byte command `0x9F` (a common "read ID"), and then reads 2
bytes from an SPI device:

```python
import socket, struct

def txn(host, port, write_bytes, read_len):
    hdr = struct.pack(">HH", len(write_bytes), read_len)   # write_len, read_len (big-endian)
    s = socket.create_connection((host, port))
    s.sendall(hdr + write_bytes)
    data = b""
    while len(data) < read_len:
        chunk = s.recv(read_len - len(data))
        if not chunk:
            break
        data += chunk
    s.close()
    return data

print(txn("<board-ip>", 2324, b"\x9f", 2).hex())   # -> the 2 ID bytes clocked back
```

For I2C, change the rule in the sketch to
`{BridgeBus::i2c, BridgeMode::transaction, 0, 0x40 /*7-bit addr*/, 400000, 0, 0}`
Then the same client works. `write_bytes` is the register pointer that you write. The bridge reads
`read_len` bytes with a repeated start, with no stop between the write and the read. Most I2C sensors expect
exactly that.

## Frame limits

`PROTOCORE_BRIDGE_TXN_MAX` (default 256) is the cap of `write_len` and of `read_len`. A frame above the
cap closes the connection. A device server transaction is a small register access. Thus increase the cap
in `protocore_config.h` only when a device really needs larger bursts. Keep it below the transport RX ring,
and thus a whole frame fits in the buffer before the parse.

## Configuration

| Macro                           | Default | Meaning                                          |
| ------------------------------- | ------- | ------------------------------------------------ |
| `PROTOCORE_ENABLE_IFACE_BRIDGE` | `0`     | compile the bridge in (required)                 |
| `PROTOCORE_BRIDGE_MAX_RULES`    | `8`     | max concurrent address:port -> bus rules         |
| `PROTOCORE_BRIDGE_TXN_MAX`      | `256`   | max write / read payload per transaction (bytes) |
| `PROTOCORE_BRIDGE_STREAM_CHUNK` | `256`   | UART stream pipe chunk (bytes)                   |
| `PROTOCORE_BRIDGE_UART_TXN_MS`  | `50`    | UART write-then-read reply window (ms)           |

## Security

A published port is a **direct pipe to the bus** with no authentication at this
layer. Open it only on a trusted interface. Keep the ports away from networks that you do not trust. When other
devices share the segment, put an upstream ACL in front of them. `unit = 0` (`Serial`) is usually the USB
console, and a bridge on it gets mixed with your diagnostic output. Use `Serial1` / `Serial2` for a dedicated
device.
