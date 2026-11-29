# The OSI model: the 7-layer map of a network

**New here?** Start with the [learn index](README.md). This page does not think that you know anything
about networks.

When you load a web page, very much occurs between "click" and "the page comes into view". To keep it
clear, engineers split the work into **layers**. Each layer has one task, and it talks only to the layer
directly above it and the layer directly below it. The name of this map of layers is the **OSI model**
(Open Systems Interconnection). It has seven layers, with numbers from 1 (nearest to the hardware) to 7
(nearest to you).

You do not need to remember it. You need the **idea**. When a message leaves one computer, each layer adds
a part to it. When it arrives at the other computer, each layer takes its part off again.

## An analogy: sending a physical letter

Think of a birthday card that you send to a friend in another country:

1. **You write the card.** This is the actual message, and the top layer.
2. **You put it in an envelope**, and write the address.
3. **Your local post office** sorts it, and decides the city that it goes to.
4. **The national postal service** sends it across the country or the world.
5. **A truck, an airplane and a mail carrier** physically move it. This is the bottom layer: real atoms
   that move through space.

At the other end, the same steps occur **in the opposite order**. The carrier delivers the card, and your
friend takes it out of the envelope and reads it. Each step does only its own task. The mail carrier does
not read your card, and you do not drive the truck.

A network works exactly like this. Each layer adds its own "envelope" to the data from the layer above
it, and gives the result down. The name of that envelope is a **header**. The name of this process is
**encapsulation**.

## The seven layers (top to bottom)

We go from the top down, because that is the order in which the data comes into existence when you _send_.

### Layer 7 - Application

The program that you actually use, and the rules of its language. A web browser uses **HTTP**, and an email
program uses SMTP. This layer is about _sense_: "GET me the page `/index.html`".

In this library, Layer 7 is the web server that you write: your routes and each handler. Code:
[`src/network_drivers/application/`](../../src/network_drivers/application/) and the public API in
[`protocore.h`](../../include/protocore.h).

### Layer 6 - Presentation

It turns the _sense_ of the application into an exact sequence of **bytes** on the wire, and back again.
It is the "grammar" of the conversation. Examples are the parse of the text of an HTTP request into fields,
the frame of a WebSocket message, and the encoding of JSON. All of these are Layer 6.

Code: [`src/network_drivers/presentation/`](../../src/network_drivers/presentation/) (the HTTP parser,
the WebSocket frames, SSE, and more).

### Layer 5 - Session

It manages the _conversation_ itself: who talks, the start and the end of each exchange, and _when_ the
work occurs. In this library, that is the worker task that gets the data that comes in, and runs the
correct handler.

Code: [`src/server/core/`](../../src/server/core/).

### Layer 4 - Transport

It delivers a **reliable stream of bytes** between two specific programs. Two important ideas are here:

- **Ports**: a single computer runs many programs. A **port number** tells _which_ program a message is
  for. A web server usually listens on port 80, or on 443 for the encrypted version. Think of it as the
  number of a room in a house, after the street address.
- **TCP and UDP**: **TCP** makes sure that each byte arrives, in order, with nothing lost. It is as a
  telephone call where you confirm that you heard each word. **UDP** only sends messages, with no
  guarantee. It is as a call with a loud voice across a room: fast, but a listener can miss some
  words. The
  [TCP/IP](tcp-ip.md) page gives the details.

Code: [`src/network_drivers/transport/`](../../src/network_drivers/transport/). The library owns all the
socket I/O here.

### Layer 3 - Network

It gets a message **across networks**: from your house to a server on the other side of the planet,
through many routers on the way. The most important item here is the **IP address** (for example
`192.168.1.85`). It is a number that identifies a machine on the network, and it is almost always unique.
A route answers the question "in which direction do I send this, to get it nearer?".

Code: [`src/network_drivers/network/`](../../src/network_drivers/network/) (IPv4, and the selection of the
interface that a message goes out on, for example the Wi-Fi station or the access point).

### Layer 2 - Data Link

It moves data between two devices on the **same local link**, for example your laptop and your home
router. It puts the data in a **frame**. It uses hardware addresses (**MAC addresses**), and it detects
data that becomes bad on that one hop.

Code: [`src/network_drivers/datalink/`](../../src/network_drivers/datalink/).

### Layer 1 - Physical

The actual physical medium: radio waves for Wi-Fi, electrical pulses in an Ethernet cable, or light in a
fiber. Here the 1s and 0s become real signals.

Code: [`src/network_drivers/physical/`](../../src/network_drivers/physical/). It starts the Wi-Fi /
Ethernet hardware, and it tracks if the link is alive.

## How data flows: down one side, up the other

Here is the full path of one web request, from a browser to this server and back. Look at how each layer
adds a header on the way **down**, and removes it on the way **up**:

```
   BROWSER (sending)                         ESP32 SERVER (receiving)
   ----------------                          ------------------------
7  Application   "GET /temperature"      7   Application   run the /temperature handler
6  Presentation  format as HTTP bytes    6   Presentation  parse the HTTP bytes  ^
5  Session       start the exchange      5   Session       hand to a worker      |
4  Transport     [TCP header][ data ]    4   Transport     reassemble the stream |
3  Network       [IP header][  ...   ]   3   Network       check it is for us    | UP
2  Data Link     [frame][    ...      ]  2   Data Link     check this hop        |
1  Physical      radio waves  ~~~~~~~>   1   Physical      radio waves received  |
        |                                                          ^
        +------------- through routers across the internet --------+
            DOWN                                              (then back up)
```

On the way down, the message gets one more header (an envelope) at each layer. On the way up, each layer reads and
removes _its_ header, and then gives the rest up. Layer 4 of the browser talks "logically" to Layer 4 of
the server. But physically, everything goes all the way down to Layer 1 and back up.

Each layer seems to talk with its twin on the other machine. That view is the core of the OSI model.

## OSI vs reality

The OSI model is the **map for learners**. The internet itself runs on a simpler relative with 4 layers,
which has the name **TCP/IP**. It combines some OSI layers. The two models describe the same reality at
different levels of detail.

When the 7 layers are clear to you, read **[TCP/IP](tcp-ip.md)**. It shows the version that your devices
actually use, and why this library still holds the layers cleanly separate.

## Why this library is built in layers

Many embedded web servers mix all of this together. This one holds each layer in its own directory, with a
clean boundary, on purpose:

- You can **read** one layer, and you do not need to understand the others.
- A bug is usually in exactly one layer. Thus it is easier to find and fix.
- You can **replace** a layer (for example, Wi-Fi with Ethernet at Layer 1), and you do not touch the
  rest.
- And for learners, the textbook diagram above _is_ the source tree.

Next: **[TCP/IP: the model the internet actually uses](tcp-ip.md)**.
