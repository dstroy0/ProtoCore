# DnsServer - give the devices on your network friendly names

This makes your ESP32 a small **DNS server**. Thus other devices can use `printer.lan`, and do not have to
know `192.168.1.50`. It is useful on a network with no internet (a lab bench, a robot, a remote site),
where the usual name lookup does not work. This text is for a person who is new to networks.

## What is DNS, in one breath?

Computers talk to each other with **numbers** (IP addresses such as `192.168.1.50`). People
prefer **names** (`printer.lan`). **DNS** is the phone book that turns a name into a number.
Usually your router or your internet provider runs it for you. But on an isolated network there is no
phone book. Thus no device can find another by name.

This example gives your network its own small phone book.

## What you will need

- An **ESP32 board** and your WiFi details.
- Another device to test from (a laptop or phone on the same network).

## Set it up

1. Open [`DnsServer.ino`](DnsServer.ino) and set your `SSID` and `PASSWORD`.
2. Change the **name records** (the entries of the phone book) to match your network:

    ```cpp
    protocore_dns_server_add("printer.lan", 192, 168, 1, 50);   // name, then the four numbers of the IP
    protocore_dns_server_add("nas.lan",     192, 168, 1, 60);
    ```

    (`esp32.lan` is added for you and points at the board itself.)

3. Upload and open the Serial Monitor at **115200**. It writes the IP of the board, and
   `DNS server on UDP/53`.

## Try it

You do not have to change any settings to test a single lookup - just ask this server
directly. From another computer on the network (replace `<board-ip>` with the IP from the
Serial Monitor):

```bash
nslookup printer.lan <board-ip>      # Windows / Linux / macOS
# or
dig @<board-ip> printer.lan          # Linux / macOS
```

You should get back `192.168.1.50` (or whatever you set). An unknown name returns
"NXDOMAIN", which just means "not in the phone book".

To make **each** lookup on a device go through the ESP32, change the WiFi/network settings of that
device. Set its DNS server to the IP of the board. Then names like `esp32.lan` work everywhere on
that device. Most people only do this on a dedicated offline network.

## Troubleshooting

- **The lookup times out.** DNS uses UDP port 53. The most common cause on a home network is
  **AP/client isolation** - the router stops WiFi devices, and they cannot talk to each other. Turn it
  off, or test from a device on a wired port.
- **A name comes back NXDOMAIN.** It is not in your table, or the letters of the name are different.
  The match ignores capital letters, but `printer.lan` and `printer.local` are different names.
- **Only A records.** This server answers each IPv4 name lookup (the common case). For other record
  types (IPv6/AAAA, MX, ...), it returns no answer and no error.

## Build and run (PlatformIO)

The feature lives in the library. Thus the flag must reach the whole build:

```bash
pio ci examples/L7-Application/DnsServer \
  --board esp32dev --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_DNS_SERVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

## How it works (for the curious)

`DnsServer.add()` (with `DnsServerV.rec`) stores a `name -> IPv4` record in a small fixed table.
`DnsServer.begin()` binds UDP/53 through the UDP service of the transport of the library.

Each query goes to the pure `DnsServer.build_response()`. It reads the question, and finds the name (the
match ignores capital letters). For an A/IN query with a match, it adds one answer record. That record
uses DNS name compression: a 2-byte pointer back to the question. A name with no match returns NXDOMAIN.

Each buffer has a fixed size, with no heap, and the host test `native_dns_server` covers the wire format. It is
a complete authoritative resolver. It is separate from the captive portal DNS of the WiFi setup, which
points each name at the setup page.
