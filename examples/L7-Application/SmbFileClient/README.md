# SmbFileClient - read a file off a Windows / Samba share

This sketch makes your ESP32 log in to a file server, as a Windows PC does (SMB2 + NTLMv2). It opens a file
in a shared directory, and writes it to the serial monitor. The use case is a CNC machine controller. The
shop holds its `.nc` part programs on a file server, and the device gets the program that it needs.

You do not need to know Windows networks. Part 1 starts from nothing. It shows how to make a spare
Raspberry Pi (or a different Linux computer) a file server, which serves one directory.

## What is going on here? (the big picture)

"SMB" (Server Message Block, also called CIFS) is the protocol that Windows uses for each shared
directory. Those are the `\\server\folder` paths that you see in File Explorer. macOS and Linux also use it (Linux
through **Samba**). It runs over TCP port 445.

To read a file, a client walks a fixed sequence:

1. **NEGOTIATE** - agree on a protocol version (dialect).
2. **SESSION_SETUP** - log in. This library uses **NTLMv2**, the challenge / response method of Windows.
   The server sends a random challenge. The client makes a hash of the password with that challenge,
   and thus proves that it knows the password. The password itself never goes on the wire. It takes two
   round trips.
3. **TREE_CONNECT** - pick which share (`\\server\programs`).
4. **CREATE** - open a file in that share. The server gives back a file handle.
5. **READ** / **WRITE** - move the bytes.
6. **CLOSE** - release the handle.

`smb_open()` does steps 1-4 for you and returns an `SmbHandle`; `smb_read()` /
`smb_write()` do step 5; `smb_close()` does step 6.

**Security note.** NTLM uses the MD4 and MD5 hashes, which are old, and broken in cryptography. The library
has them only because the NTLM handshake needs them on the wire. Never use MD4/MD5 for new work. SMB is
safe on a trusted LAN. Do not open port 445 to the internet.

## What you will need

- An ESP32 board.
- A file server on the same network. Part 1 sets one up on a Raspberry Pi. If you
  already have a Windows PC with a shared directory, go to Part 2.
- The IP address of the server, a user name and a password, the share name, and a file in it to read.

## Part 1 - Set up a file server (Samba on a Raspberry Pi)

On the Pi (or each `Debian`/Ubuntu machine):

```bash
sudo apt update
sudo apt install -y samba
```

Make a directory to share, and put a test file in it:

```bash
sudo mkdir -p /srv/programs
echo "O0001 (TEST PART)
N10 G21 G90
N20 G0 X0 Y0
N30 M30" | sudo tee /srv/programs/PART001.NC
sudo chmod -R 0777 /srv/programs
```

Add the share to the configuration of Samba. Add this at the end of `/etc/samba/smb.conf`:

```ini
[programs]
   path = /srv/programs
   browseable = yes
   read only = no
   guest ok = no
```

Create a Samba user (this is a **separate** password from the Linux login). Use
the name of a Linux account that is already there, for example `cnc`. If necessary, create the Linux user
first with `sudo adduser cnc`:

```bash
sudo smbpasswd -a cnc      # type a password when prompted
sudo systemctl restart smbd
```

Find the Pi's IP address with `hostname -I`, then confirm the share works from
the Pi itself:

```bash
smbclient //localhost/programs -U cnc -c 'ls'
```

You should see `PART001.NC` listed.

## Part 2 - Tell the ESP32 about your server

Open `SmbFileClient.ino`, and change the lines marked **CHANGE ME**:

| Line         | Set it to                                                         |
| ------------ | ----------------------------------------------------------------- |
| `SSID`       | your WiFi network name                                            |
| `PASSWORD`   | your WiFi password                                                |
| `SMB_HOST`   | the server's IP address (e.g. `192.168.1.50`)                     |
| `SMB_USER`   | the Samba username (`cnc` above)                                  |
| `SMB_PASS`   | the Samba password you set with `smbpasswd`                       |
| `SMB_DOMAIN` | empty `""` for a local Samba account; a domain name for AD        |
| `SMB_SHARE`  | the UNC path, e.g. `\\192.168.1.50\programs` (double backslashes) |
| `SMB_PATH`   | the file to read, e.g. `PART001.NC`                               |

## Part 3 - Flash it and watch

Flash the sketch and open Serial Monitor @ **115200**. You should see:

```
Connecting to WiFi....
IP: 192.168.1.77
opened PART001.NC (44 bytes)
--- first 44 bytes ---
O0001 (TEST PART)
N10 G21 G90
N20 G0 X0 Y0
N30 M30
--- end ---
```

## Troubleshooting

The sketch writes `SmbResult` codes. Here is what each means.

| Code | Name               | Likely cause                                                                                                |
| ---- | ------------------ | ----------------------------------------------------------------------------------------------------------- |
| `-1` | `SMB_ERR_ARG`      | a `SMB_*` field is empty - check `SMB_USER` / `SMB_SHARE` / `SMB_PATH`                                      |
| `-2` | `SMB_ERR_IO`       | can't reach the server, or it closed the connection (firewall? port 445 open? `sudo systemctl status smbd`) |
| `-3` | `SMB_ERR_PROTOCOL` | share not found (`SMB_SHARE` name), or file not found (`SMB_PATH`), or access denied                        |
| `-4` | `SMB_ERR_AUTH`     | wrong username / password / domain - re-run `smbpasswd -a`                                                  |
| `-5` | `SMB_ERR_OVERFLOW` | a message didn't fit `PROTOCORE_SMB_BUF`; raise it (see below) for very large paths                         |

"connect failed" (before any `SmbResult`) means the TCP connection never opened -
the server is unreachable on port 445. From another machine, test with
`smbclient //SERVER_IP/programs -U cnc -c ls`.

## Going further

- **Read a bigger file.** `SmbClient.smb_read()` fills your buffer up to its capacity. To stream a whole
  file, call it in a loop, with a larger offset each time, until it returns 0 bytes.
- **Upload a file.** Open with `desired_access = SMB2_FILE_GENERIC_WRITE` and
  `disposition = SMB2_FILE_OVERWRITE_IF`, then call
  `SmbClient.smb_write(protocore_smb_client_span(), &h, 0, data, len, &wrote, cl_send, cl_recv, &x)`.
- **Throughput.** Each READ / WRITE round trip carries up to `PROTOCORE_SMB_BUF`
  bytes; raise `PROTOCORE_SMB_BUF` (default 1024) in `protocore_config.h` for bigger
  transfers, at the cost of stack.

## Build and run (PlatformIO)

SMB lives inside the library. Thus the flag must reach the whole build:

```bash
pio ci examples/L7-Application/SmbFileClient \
  --board esp32dev \
  --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SMB=1 -DPROTOCORE_ENABLE_TCP_CLIENT=1 -DPROTOCORE_ENABLE_DNS_RESOLVER=1 -DPROTOCORE_ENABLE_UDP=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flag from `build_opt.h` beside the sketch automatically.)

---

## How it works under the hood (for the curious)

`smb_client` works with each transport, and that is the design. It moves bytes only through a **send and
receive interface**: two function addresses that you give. Thus the host test `native_smb` covers
the whole protocol against a mock server with a script, with no real network.

To run it on a real device, you give the code that connects the interface to a socket. In this sketch,
that code is `cl_send` / `cl_recv`. They are on top of `protocore_client`, the shared outbound TCP transport
of the library:

- `cl_send` writes all the bytes with `Tcp.client->send`.
- `cl_recv` calls `Tcp.client->read` again and again until data arrives, the peer closes, or a deadline
  passes. Each SMB message has its length first, and the engine reads exactly one message at a time.

All other work occurs in `smb_open` / `smb_read` / `smb_close`. That is the Direct-TCP length frame, the
build of the NTLMv2 response, the SPNEGO wrapper of the tokens, and the session / tree / file identifiers.
Point the interface at a TLS session, a serial link or a test harness in its place, and the same engine
runs with no change.
