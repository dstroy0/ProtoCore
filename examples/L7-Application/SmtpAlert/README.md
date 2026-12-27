# SmtpAlert - make your ESP32 send an email

This example makes a very small `$5` computer (the ESP32) **send you an email**, for example "the
temperature is too high!" or "the door opened". A person who is completely new to it can follow this text.
If you have never set up a mail server, that is not a problem. We build one together, one step at a time.

Take your time. Nothing here can break your computer, and you can redo any step.

---

## What is going on here? (the big picture)

When you send an email, three parts do the work:

1. **The sender** - here, your ESP32. It writes the message.
2. **A mail server** - a program on a computer. Its only work is to receive email and put it in a
   mailbox. A well known mail server is **Postfix**. It runs very large mail systems, and it also runs
   well on a Raspberry Pi. It is your own small **post office**.
3. **The mailbox** - a file on the mail server where the message lands. Thus you can read it.

The ESP32 talks to the mail server with a set of rules, **SMTP** (Simple Mail Transfer Protocol). SMTP is
only a simple conversation, with questions and answers: "Hello!" - "Hi!"

- "I have a letter from A to B" - "OK, go ahead" - "here it is" - "got it, thanks!" This
  example does all of that for you.

```
  ESP32  ── "here is an email" (SMTP) ──▶  Postfix mail server  ──▶  a mailbox you can read
 (sender)                                     (your post office)
```

---

## What you will need

- An **ESP32 board** and a USB cable (each ESP32 development board works).
- The **Arduino IDE** or **PlatformIO** installed, with this library added.
- Your **WiFi name and password**.
- A **computer to be the mail server**. A **Raspberry Pi** is very good and low in cost.
  But each computer that runs **Linux** or **macOS** works. It must be on the **same WiFi/network**
  as the ESP32.

You do **not** need a `Gmail` account, a domain name, or any paid service. Everything here
stays on your own network.

---

## Part 1 - Set up your own mail server (Postfix)

Here you install Postfix on a Raspberry Pi. The steps are the same on each `Debian`/Ubuntu Linux. On
macOS, Postfix is already there: go to step 4, and change `/etc/postfix/main.cf`.

**Step 1. Open a terminal on the Raspberry Pi.** (On the Pi itself, or from another
computer with `ssh pi@<the-pi-ip>`.) A "terminal" is the black window where you type
commands.

**Step 2. Install Postfix.** Copy-paste this and press Enter:

```bash
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y postfix mailutils
```

- `sudo` means "do this as the administrator" (it may ask for your password - type it;
  the characters stay invisible, that is normal).
- If a blue setup screen appears, choose **"Internet Site"** and accept the default name.

**Step 3. Let the mail server listen to the network.** By default Postfix only listens to
itself. These three commands tell it to accept mail from your LAN:

```bash
sudo postconf -e 'inet_interfaces = all'
sudo postconf -e 'inet_protocols = ipv4'
sudo postconf -e 'mynetworks = 127.0.0.0/8 192.168.0.0/16'
```

`postconf -e` only changes the settings file of Postfix for you. `mynetworks` is the list of trusted
addresses of Postfix. `192.168.0.0/16` means "each device on my home network".

**Step 4. Restart Postfix so the changes take effect:**

```bash
sudo systemctl restart postfix
```

**Step 5. Check that it listens.** Run:

```bash
ss -tlnp | grep :25
```

You see a line with `0.0.0.0:25`. Port **25** is the standard "front door"
for email. If you see it, your post office is open!

**Step 6. Find the Pi's address and know your mailbox.** Run `hostname -I` - the first
number (e.g. `192.168.1.50`) is the Pi's **IP address**; write it down. Your mailbox is
your Linux username (for a Pi that is often `pi`); the ESP32 will send to
`<username>@<hostname>` - for example `pi@raspberrypi.local`. You can see your username
with `whoami` and the hostname with `hostname`.

---

## Part 2 - Tell the ESP32 about your mail server

Open [`SmtpAlert.ino`](SmtpAlert.ino), and change the lines marked `CHANGE ME`:

```cpp
static const char *SSID     = "YOUR_SSID";        // your WiFi name
static const char *PASSWORD = "YOUR_PASSWORD";    // your WiFi password

static const char *MAIL_SERVER = "192.168.1.50";  // the IP from Part 1, step 6
static const embed_u16 MAIL_PORT = 25;             // leave as 25
static const char *MAIL_FROM = "esp32@rpi5.local";     // any address; who it is "from"
static const char *MAIL_TO   = "pi@raspberrypi.local"; // your mailbox from step 6
```

Only `MAIL_SERVER` and `MAIL_TO` really matter. `MAIL_FROM` can be anything.

---

## Part 3 - Flash it and watch

Upload the sketch to the ESP32, then open the **Serial Monitor** at **115200** baud (in
the Arduino IDE: Tools -> Serial Monitor). When the board starts again, you see:

```
Connecting to WiFi.....
IP: 192.168.1.174
email sent - check the mailbox on your mail server
```

If it says `email sent`, well done: your ESP32 sent you an email! 🎉

---

## Part 4 - Read the email on the mail server

Back on the Raspberry Pi terminal, run:

```bash
mail            # opens a simple mailbox reader; press a number to read, 'q' to quit
```

or simply print the raw mailbox file:

```bash
cat /var/mail/$(whoami)
```

You should see your message, "Hello from your ESP32."

---

## Troubleshooting

The Serial Monitor writes `email failed (SmtpResult N)`. Find `N` here:

| N   | Name                | What it means / how to fix                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| --- | ------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| -2  | `SMTP_ERR_CONNECT`  | The ESP32 could not reach the server. Two very common causes: (a) your WiFi router **isolates wireless devices** from each other ("AP/client isolation") so the ESP32 can't see your LAN server - turn that off, or use a server the ESP32 can reach; (b) your internet provider **blocks outgoing port 25** (almost all do, to fight spam) - that only affects servers on the internet, not your own LAN Postfix. Thus a LAN server on port 25 is the easy path. For an internet provider, use encrypted submission instead (port 465 with `SMTP_TLS`, see "Going further"). Also double-check the `MAIL_SERVER` address. |
| -3  | `SMTP_ERR_TLS`      | Only for encrypted mail. The server does no TLS on that port, or it is not the server that you trust. Use port 25 with `SMTP_PLAIN` for a LAN Postfix.                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| -4  | `SMTP_ERR_IO`       | The server went quiet. Confirm Postfix is running (`sudo systemctl status postfix`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| -5  | `SMTP_ERR_PROTOCOL` | The server refused a step. Usually the recipient is not local: make sure `MAIL_TO`'s part after `@` is a name your server owns (`postconf mydestination` lists them).                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| -6  | `SMTP_ERR_AUTH`     | Wrong username/password (only when you set `user`/`pass`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| -1  | `SMTP_ERR_ARG`      | A blank `MAIL_SERVER`, `MAIL_FROM`, or `MAIL_TO`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |

It still does not work? Watch the log of the mail server while the ESP32 tries:
`sudo tail -f /var/log/mail.log`. It tells you, in English, why it accepted or rejected the email.

---

## Going further

- **Send when an event occurs.** Move the `send_alert(...)` call out of `setup()`, and into your own code,
  for example in an `if (temperature > 30)` check. Thus the board sends you an email only for a real event.
  Keep the messages short. This is for an alert, and not for a long message.

- **Log in to the mail server (AUTH).** If your server requires a username and password,
  set `SmtpV.auth.user` and `SmtpV.auth.pass`. The client uses **AUTH LOGIN** automatically.

- **Encrypted mail, e.g. a real provider.** Set `SmtpV.session.security` to `SMTP_TLS` with port 465, or to
  `SMTP_STARTTLS` with port 587. Then state the mail server that you trust, as
  [HttpsClient](../HttpsClient) does. The build needs these flags too: `-DPROTOCORE_ENABLE_TLS=1
-DPROTOCORE_ENABLE_TLS_RPK=1 -DPROTOCORE_ENABLE_TLS_CLIENT=1 -DPROTOCORE_ENABLE_X509=1`.

- **Send a text message (SMS).** Most phone networks accept an address of an "email to SMS gateway".
  Put that address in `MAIL_TO`, for example `5551234567@txt.att.net` for AT&T in the US. To find it,
  search the web for `email to SMS gateway` and the name of your phone network. Then your email arrives as
  a text.

---

## Build and run (PlatformIO)

SMTP lives inside the library. Thus the flag must reach the whole build:

```bash
pio ci examples/L7-Application/SmtpAlert \
  --board esp32dev \
  --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SMTP=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

---

## How it works under the hood (for the curious)

`Smtp.send()` opens one TCP connection through the shared client transport of the library
(`protocore_client`). It runs the RFC 5321 conversation. It reads the `220` line of the server, and
sends `EHLO`. It can send `AUTH LOGIN` (the user name and password in base64). Then it sends `MAIL FROM`,
`RCPT TO`, `DATA`, the message itself, and `QUIT`.

The body gets **dot stuffing**: a line that begins with a `.` gets one more `.`. Thus it can never end the
message early by error. The message ends with the required `<CR><LF>.<CR><LF>`. There is **no heap
allocation**, and each buffer has a fixed compile time size (`PROTOCORE_SMTP_*`).

The conversation code (`Smtp.run`) is separate from the network, behind a very small send and receive
interface. Thus the host test `native_smtp` can cover all of it with a simulated server.
