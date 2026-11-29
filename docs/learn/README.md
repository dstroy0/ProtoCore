# Learn: how networking (and this library) actually works

Welcome! This directory is a start from zero. **It does not think that you know anything about networks.** It
starts at the very start. If you never heard of the "OSI model", a "packet" or a "port", you are in exactly
the correct place.

Why does a web server library ship a guide for learners? This library is a stack of **layers**, and these layers
mirror the textbook model of how computers talk to each other. Thus as you learn the theory, you can open
the matching directory of real, working code, and see the idea in action. Each concept matches one part of
the code.

## Who this is for

- **Students** who learn about networks for the first time.
- **Teachers** who want a clear code base that they can teach with.
- **Makers and people who build things for fun**, who can make an LED blink and now want their device on
  the web.
- **Working engineers** who want a clear mental model.

You need no special age or background. When we use a new word, we define it the first time.

## The big idea in one sentence

When two computers talk, a **stack of layers** moves the message. Each layer does one small task. On the way out, it gives
the result to the layer below it. On the way in, it gives the result to the layer above it. A letter does
the same: it goes down through a mail room, the postal system and the delivery truck. At the other end,
it goes back up.

## Suggested reading order

1. **[The OSI model](osi-model.md)**: the map with 7 layers, of how a message goes from one program to
   another. It is the base for everything else.
2. **[TCP/IP: the model the internet actually uses](tcp-ip.md)**: the practical version of the same idea,
   with 4 layers. It also covers IP addresses, ports, TCP and UDP, and what "a connection" really is.
3. **[An introduction to each language in this project](languages.md)**. It tells what C, HTML, CSS, SVG,
   Python, Markdown and the configuration formats are. It gives a little history of each. It also tells
   why this project uses them, and not Java / JavaScript.

Each new introduction will come here later (HTTP, sockets, TLS/encryption, ...). Each one connects back to the
code. Thus you can see the theory run on real hardware.

## How the theory maps to this codebase

The network code of the library is in [`src/network_drivers/`](../../src/network_drivers/). It has one
directory for each layer, and these are the same layers that you will read about:

```
src/network_drivers/
  physical/      Layer 1 - the actual radio / wire (Wi-Fi, Ethernet)
  datalink/      Layer 2 - framing for the local link
  network/       Layer 3 - IP addresses, getting across networks
  transport/     Layer 4 - reliable streams + ports (TCP/UDP)
  tls/           encryption that wraps the layers above
  session/       Layer 5 - who does the work, and when
  presentation/  Layer 6 - turning raw bytes into requests (HTTP, WebSocket, ...)
  application/   Layer 7 - your routes and handlers (the web server itself)
```

Read an introduction, then open the matching directory. To go between "the idea" and "the running code" is
the fastest way to really understand networks.

**A note on style.** These `learn/` documents use many words, on purpose, and explain everything. The
**code** itself is the opposite. It is short and dense, as production embedded C is. To learn to read both
is part of the task.
