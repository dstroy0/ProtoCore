# TCP/IP: the model the internet actually uses

**This page comes after [The OSI model](osi-model.md).** If you did not read that page yet, read it
first. This page uses the idea of layers from it.

The [OSI model](osi-model.md) has seven layers, and it is the best map for _learners_. But the real
internet uses a more practical model with **four** layers. Its name is **TCP/IP**, from its two most
famous protocols, **TCP** and **IP**. It describes the same path, but it puts some OSI layers together.

## The four layers, and how they line up with OSI

```
   TCP/IP (real world)        OSI (teaching map)        In this library
   -------------------        ------------------        ---------------
   4. Application       <-->   7 Application             application/
                              6 Presentation            presentation/
                              5 Session                 session/
   3. Transport        <-->   4 Transport               transport/
   2. Internet         <-->   3 Network                 network/
   1. Link             <-->   2 Data Link               datalink/
                              1 Physical                physical/
```

Thus the **Application** layer of TCP/IP combines the top three layers of OSI into one. Its **Link**
layer combines the bottom two layers of OSI. It is the same reality, with fewer boxes.

Encryption (**TLS**) does not get its own number in either model. It sits just below the application data.
This library holds it in its own [`tls/`](../../src/network_drivers/tls/) directory.

## The two stars: IP and TCP

### IP - getting a packet to the right machine

**IP** (Internet Protocol) is the Internet / Network layer. It has one task. It takes a part of the data,
and puts it in a header that tells **where it goes** and **where it came from**. Then the **routers** of
the network send it on, one hop at a time, to the destination.

- An **IP address** is the number of the machine, for example `192.168.1.85` (IPv4: four numbers from 0
  to 255). It is the "street address" of a device.
- The name of a part of the data with an IP header is a **packet**.
- IP is **best-effort**. It _tries_ to deliver each packet, but it makes no promise. A packet can become
  lost, it can arrive two times, or it can arrive out of order. That seems dangerous, and it is exactly the
  reason for TCP.

### TCP - turning unreliable packets into a reliable stream

**TCP** (Transmission Control Protocol) sits on top of IP, in the Transport layer. It gives what most
programs actually want: **a reliable stream of bytes, in order**. You put bytes in at one end. The exact
same bytes come out at the other end, in order, and the stream loses none of them. That is true also when the IP
packets below it are not reliable.

TCP does this with some methods:

- **The handshake.** Before it sends data, each side sends three small messages (SYN, SYN-ACK and ACK).
  Thus the two sides agree that "we now have a connection". This is the famous **three-way handshake**, and it
  is what "open a connection" means.
- **Acknowledgments (ACKs).** The receiver tells the sender "I have the bytes up to here". The sender
  **sends again** each byte that has no acknowledgement in time. That is how TCP hides a loss.
- **Sequence numbers.** Each byte has a number. Thus the receiver can put the packets that arrive out of
  order back in the correct order.
- **Flow control.** The receiver tells how much buffer space it has (the **window**). Thus a fast sender
  does not overload a slow receiver. The transport layer of this library manages exactly this. See the
  `ack-on-consume` design in [ARCHITECTURE.md](../ARCHITECTURE.md). [BUGS.md](../BUGS.md) has a real case
  that shows why a wrong window is a bug.

### UDP - the fast, no-promises alternative

**UDP** (User Datagram Protocol) is the minimal counterpart of TCP, also in the Transport layer. It only
sends a packet (a **datagram**), and then does nothing more with it: no handshake, no ACKs and no order. A
datagram can become lost, and nobody knows.

Why would you want that? **Speed and simplicity.** For example, a sensor sends a value each second, or a
program does a DNS lookup. The loss of one is not important, and the overhead of TCP is too high for it.
This library uses UDP for exactly those cases: DNS, telemetry sends and the captive portal responder.

|                   | TCP                                         | UDP                            |
| ----------------- | ------------------------------------------- | ------------------------------ |
| Reliable delivery | yes (re-sends lost data)                    | no                             |
| Keeps order       | yes                                         | no                             |
| Connection setup  | yes (handshake)                             | no                             |
| Speed / overhead  | more overhead                               | very light                     |
| Good for          | web pages, files, anything that must arrive | live telemetry, DNS, discovery |

### Ports - which program gets the data

One machine (one IP address) runs many network programs at the same time: a web server, perhaps an SSH
login, and a sensor feed. A **port number** (0-65535) tells _which_ program a message is for. The IP
address finds the **machine**, and the port finds the **program** on it.

Some ports have a convention: **80** = HTTP (web), **443** = HTTPS (encrypted web), **22** = SSH and **53**
= DNS. When this server starts with `server.begin(80)`, it says "give me each message that arrives on port
80".

The combination of the **IP address and the port** (for example `192.168.1.85:80`) identifies one end of
a conversation, and only that end. A TCP connection is really _four_ numbers: your IP and port, and the IP
and port of the other side.

## Putting it together: what happens when a browser hits this server

Your ESP32 runs this library at `192.168.1.85`, and you open `http://192.168.1.85/` in a browser:

1. **DNS (perhaps).** If you typed a name and not the number, the browser first asks a DNS server. It
   asks over UDP, port 53: "what is the IP for this name?". Here you typed the number, and thus this step does not
   occur.
2. **The TCP handshake.** The browser opens a TCP connection to `192.168.1.85:80` (the three-way
   handshake). Now there is a reliable byte pipe between the two.
3. **The HTTP request.** The browser sends bytes that mean `GET / HTTP/1.1`, and some headers (the
   Application layer). TCP carries them with no loss, IP routes the packets, and Wi-Fi moves the bits.
4. **The server works.** On the ESP32, the bytes go **up** the stack. The physical Wi-Fi receives them,
   and the transport layer puts the TCP stream together again. The presentation layer reads the HTTP text,
   and the application layer runs your handler for `/`.
5. **The HTTP response.** Your handler makes a page. The page goes back **down** the stack, and across to
   the browser, which shows it.
6. **Close.** The connection closes, or it stays open for the next request.

Each numbered step maps to a directory in [`src/network_drivers/`](../../src/network_drivers/). That is
the purpose of this page: the theory that you just read _is_ the shape of the code.

## Where to go next

- See the layers as directories: [the architecture map](../ARCHITECTURE.md).
- See the exact specifications for each protocol: [STANDARDS.md](../STANDARDS.md). For example, TCP is
  RFC 9293, IP is RFC 791, and HTTP/1.1 is RFC 9112.
- Read [the OSI model](osi-model.md) again, now that the version with four layers is clear. The version
  with seven layers will be clearer the second time.
