# SSHSftp - SFTP (and SCP) file server over SSH

This sketch serves files from a filesystem **over the one authenticated SSH port**. The `sftp` session of a
client reads, writes and lists files, and `scp` moves files to and from the device.

It is the standard and safe path to push files to the device, for example NC / G-code
programs. A shell can run on the same port at the same time.

It is the SSH server example ([SSH](../SSH/)) with **four more steps**. Mount a filesystem behind the mount
backend (`Mnt.mount()` with the backend of `protocore_esp_flash_fs_begin()`). Set the root once (`Fs.mount = "/"`, then
`Fs.begin()`). Then start the two servers (`SshSftp.begin()` and `SshScp.begin()`). The SFTP subsystem and
the SCP exec attach to the current SSH channel layer.

The sketch sets the root once for the device, and not once for each protocol. The start of the volume is
a property of the mount. Thus two servers over the same storage cannot disagree about it.

## What you get

- **SFTP v3** (the default of the OpenSSH `sftp` client): `put` / `get` / `ls` / `mkdir` / `rmdir` / `rm` /
  `rename` / `stat` / `realpath`. Reads and writes stream, with no heap other than the file handle of the
  fs layer, and a fixed handle table (`PROTOCORE_SFTP_MAX_HANDLES`). The server checks each path for `..`
  traversal before it touches the filesystem.
- **SCP** (`scp -O`, which selects the legacy rcp protocol): an upload of one or more files
  (`scp -O a b admin@<ip>:/dir`), and a download of a file (`scp -O admin@<ip>:/path localfile`). The server
  does not take a directory (`-r`), and it does not keep the times of `-p`. With no `-O`, the OpenSSH `scp`
  client of version 9 and later uses SFTP.

## What you will need

- An ESP32 board with a filesystem. This sketch mounts the **flash filesystem**, and makes it on the first boot. An
  **SD card** also works: open it with `SD.begin(...)`, and mount `protocore_mnt_fs(&SD)`.
- An SSH **host key** in NVS (see `docs/SSH.md`, "Host key provisioning"). The sketch reads it with
  `SshRsa.load_pubkey()`.

## Configure + connect

Change `SSID` / `PASSWORD` (and the example password in `ssh_password_auth`), flash, and open Serial at
**115200**. Then, from a machine with the OpenSSH client:

```bash
sftp -P 22 admin@<board-ip>        # password: s3cret
sftp> put firmware.bin /fw.bin     # upload
sftp> ls -l /                      # list
sftp> get /fw.bin copy.bin         # download (byte-exact)
sftp> mkdir /gcode
sftp> rename /fw.bin /gcode/fw.bin
sftp> rm /gcode/fw.bin

scp -O -P 22 part.nc admin@<board-ip>:/gcode/       # upload via scp
```

## Troubleshooting

- **`Permission denied`.** The example accepts `admin` / `s3cret` (password auth).
  Force password auth if your client prefers keys:
  `sftp -o PreferredAuthentications=password -o PubkeyAuthentication=no ...`.
- **`No SSH host key in NVS`.** Provision the host key first (`docs/SSH.md`).
- **A big `put`/`scp` writes a broken pipe, or an exit code that is not zero, at the end, but the file is
  correct.** The SSH server closes the connection with no `SSH_MSG_DISCONNECT` (a plain
  `ssh <host> exit` also shows it, with exit 0). The transfer itself is correct, byte for byte.
- **`scp -O` gives "another transfer runs on this connection".** Each SSH connection has one SCP transfer
  at a time. Wait for its end, or start the second `scp` on a connection of its own.

## Going further

- **Bigger transfers.** SFTP `READ` returns a short `DATA` bounded by one SSH
  packet (`SSH_PKT_BUF_SIZE`); raise `SSH_PKT_BUF_SIZE` **and** `PROTOCORE_SFTP_MAX_READ`
  for higher throughput (`SSH_CHAN_MAX_PACKET` derives from `SSH_PKT_BUF_SIZE`).
- **Put a limit on the mount.** Set a directory below the root as the root (for example
  `Fs.mount = "/gcode"`). Thus a client cannot see the whole volume, and the `..` guard holds each request
  in it. A `/` at the end is not necessary. The access layer adds one, and thus `"/gcode"` and `"/gcode/"`
  mean the same.
- **Push to a machine tool.** Use it with `services/machine_tool/dnc`, to send a pushed `.nc` program
  slowly to a connected controller over RS-232 or a socket.

## Build and run (PlatformIO)

The SFTP/SCP server lives inside the library. Thus the flags must reach the whole
build:

```bash
pio ci examples/L5-Session/SSHSftp \
  --board esp32-s3-devkitc1-n8r8 \
  --lib "." \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SSH=1 -DPROTOCORE_ENABLE_SSH_SFTP=1 -DPROTOCORE_ENABLE_SSH_SCP=1 -DPROTOCORE_ENABLE_MNT=1 -DPROTOCORE_ENABLE_FLASH_FS=1 -DMAX_CONNS=2"
```

(The Arduino IDE reads the flags from `build_opt.h` beside the sketch automatically.)

---

## How it works under the hood (for the curious)

The channel layer finds an SSH `CHANNEL_REQUEST` of type `subsystem`/`sftp` (or `exec "scp …"`). It marks
the channel, and sends its data to the SFTP/SCP binding, and not to the shell echo.

The binding collects the channel byte stream into `SSH_FXP_*` (or rcp) records. It runs each against the
`fs::FS` mount, with the same file operations as WebDAV and the static file server. It sends the responses
back in frames.

A large SFTP `WRITE` (or an SCP upload) streams directly to the file as the parts arrive. Thus a buffer is
never the limit of a transfer. Each wire codec (`network_drivers/application/sftp`,
`network_drivers/application/scp`) is pure, and the host tests `native_ssh_sftp` and `native_scp` cover them.
This binding connects their interfaces to the SSH channel and `fs::FS`.

Verified on hardware against the OpenSSH `sftp`/`scp` clients, on an ESP32-S3 with an SD card. Each
round trip is correct, byte for byte.
