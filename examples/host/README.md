# Host examples (C, CMake, TAP)

Each example here is a program of the host in plain C. It runs the library and its own TCP/IP stack on a TAP
device of Linux or of Windows. Each one is the twin of an example in [`examples/esp-idf/`](../esp-idf/README.md): the same
services, with the TAP device in place of Wi-Fi.

| Example                                              | Twin of                                                                                       | Services                                                                 |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| [`minimal/`](minimal/)                               | [`esp-idf/minimal`](../esp-idf/minimal/)                                                      | HTTP on TCP port 80, one route                                           |
| [`Industrial/`](Industrial/)                         | [`esp-idf/Industrial_ESPIDF`](../esp-idf/Industrial_ESPIDF/README.md)                         | HTTP dashboard, Modbus TCP on 502, SNMP on UDP 161                       |
| [`SSH/`](SSH/)                                       | [`L5-Session/SSH`](../L5-Session/SSH/README.md)                                               | SSH on TCP port 22, an echo of each session channel                      |
| [`SSHPostQuantum/`](SSHPostQuantum/)                 | [`L5-Session/SSHPostQuantum`](../L5-Session/SSHPostQuantum/README.md)                         | SSH on TCP port 22 with the ML-KEM and sntrup761 hybrid key exchanges    |
| [`HTTPSPostQuantum/`](HTTPSPostQuantum/)             | [`L4-Transport/HTTPSPostQuantum`](../L4-Transport/HTTPSPostQuantum/README.md)                 | HTTPS on TCP port 443 with the X25519MLKEM768 hybrid key exchange        |
| [`PostQuantumSigner/`](PostQuantumSigner/)           | [`L7-Application/PostQuantumSigner`](../L7-Application/PostQuantumSigner/README.md)           | HTTP on TCP port 80, ML-DSA-65 and SLH-DSA-SHA2-128f sign and verify     |
| [`PostQuantumUpdateCheck/`](PostQuantumUpdateCheck/) | [`L7-Application/PostQuantumUpdateCheck`](../L7-Application/PostQuantumUpdateCheck/README.md) | HTTP on TCP port 80, the check of an update image with HSS and XMSS      |
| [`TpmSigner/`](TpmSigner/)                           | [`L7-Application/TpmSigner`](../L7-Application/TpmSigner/README.md)                           | HTTP on TCP port 80, ML-DSA-65 signatures from a key in a TPM model      |
| [`SSHSftp/`](SSHSftp/)                               | [`L5-Session/SSHSftp`](../L5-Session/SSHSftp/README.md)                                       | SFTP and SCP over SSH on TCP port 22, RAM store                          |
| [`SSHReverseTunnel/`](SSHReverseTunnel/)             | [`L5-Session/SSHReverseTunnel`](../L5-Session/SSHReverseTunnel/README.md)                     | SSH client to an OpenSSH server, which forwards its port 8022 to HTTP 80 |
| [`EdgeCache/`](EdgeCache/)                           | [`L7-Application/EdgeCache`](../L7-Application/EdgeCache/EdgeCache.ino)                       | HTTP on TCP port 80, a cache of an HTTP origin under /cdn/               |
| [`HttpsClient/`](HttpsClient/)                       | [`L7-Application/HttpsClient`](../L7-Application/HttpsClient/README.md)                       | Outbound https:// requests, with the trust of a CA                       |
| [`OpcUa/`](OpcUa/)                                   | [`L7-Application/OpcUa`](../L7-Application/OpcUa/OpcUa.ino)                                   | OPC UA on TCP port 4840: Browse, Read, Write of each scalar type         |

The program takes the address 10.77.0.2/24 on the TAP device. The host side of the device has 10.77.0.1/24.
The stack claims its address with the probes of RFC 5227 first, and so the first reply comes some seconds
after the start.

## What you need

- Linux, with the `tun` module (`/dev/net/tun`). For Windows, see [Windows](#windows).
- CMake 3.16 or later, a build tool that CMake can drive, and a C11 compiler.

## Build and run

From the root of the repository:

```sh
cmake -S examples/host/minimal -B build/host/minimal -G Ninja
cmake --build build/host/minimal

sudo ip tuntap add dev pctap0 mode tap user "$(id -un)"
sudo ip addr add 10.77.0.1/24 dev pctap0
sudo ip link set pctap0 up

build/host/minimal/minimal pctap0 &
curl http://10.77.0.2/
```

For the industrial example, use `Industrial` in place of `minimal`. Then:

```sh
curl http://10.77.0.2/
snmpget -v2c -c public 10.77.0.2 1.3.6.1.2.1.1.1.0
snmpget -v2c -c public 10.77.0.2 1.3.6.1.4.1.49374.10.0
```

A Modbus TCP client reads the input register 0 (the uptime in seconds) and writes the holding register 0 (the
setpoint). The dashboard shows the setpoint.

The two SSH examples draw a new ssh-ed25519 host key at each start, and the password is `s3cret` for the user
`admin`. `SSH` draws a new ecdsa-sha2-nistp256 host key too. When `PROTOCORE_SSH_RSA_KEY` names a file with the DER
of an RSA-2048 private key, `SSH` also offers that RSA host key. It accepts a public key for `admin` when the SHA-256
of the key blob is in `PROTOCORE_SSH_KEY_PINS`, as [`main.c`](SSH/main.c) shows. For the echo, use `SSH` in place
of `minimal`. The server refuses a terminal, and sends each byte of the shell channel back:

```sh
ssh -T -o StrictHostKeyChecking=no admin@10.77.0.2
```

`SSH` also gives the port forward of RFC 4254 sec 7. Its policy allows a target on the host address 10.77.0.1 and
refuses each other target. A local forward reaches a service of the host through the device, and a remote forward
opens a port of the device to it:

```sh
ssh -N -o StrictHostKeyChecking=no -L 127.0.0.1:8081:10.77.0.1:8080 -R '*:8023:10.77.0.1:8080' admin@10.77.0.2
```

`SSHPostQuantum` offers two key exchanges only: `mlkem768x25519-sha256` (ML-KEM-768 with X25519) and
`sntrup761x25519-sha512@openssh.com`. A client that offers only a classical method gets `SSH_MSG_DISCONNECT` with
reason 3, "key exchange failed". The host key, the password and the echo are those of `SSH`:

```sh
ssh -T -o StrictHostKeyChecking=no -o KexAlgorithms=mlkem768x25519-sha256 admin@10.77.0.2
```

`HTTPSPostQuantum` serves HTTPS on port 443. Its TLS 1.3 key exchange is X25519MLKEM768 (ML-KEM-768 with X25519), or
X25519 for a client with no hybrid. Give it an X.509 certificate with an Ed25519 key, in DER, in
`PROTOCORE_TLS_CERT`, and the 32-byte seed of that key in `PROTOCORE_TLS_SEED`. With neither, it draws a seed and
presents a raw public key (RFC 7250). The DER of a CA between goes behind the certificate, in the same file. The clients need
OpenSSL 3.5 or later:

```sh
openssl genpkey -algorithm ed25519 -outform DER -out key.der
tail -c 32 key.der > seed.bin
openssl req -x509 -new -key key.der -keyform DER -subj /CN=10.77.0.2 -addext subjectAltName=IP:10.77.0.2 \
  -outform DER -out cert.der
openssl x509 -inform DER -in cert.der -out cert.pem
PROTOCORE_TLS_CERT=cert.der PROTOCORE_TLS_SEED=seed.bin build/host/HTTPSPostQuantum/HTTPSPostQuantum pctap0
curl -v --cacert cert.pem --curves X25519MLKEM768 https://10.77.0.2/
openssl s_client -connect 10.77.0.2:443 -CAfile cert.pem -groups X25519MLKEM768
```

`PostQuantumSigner` signs and verifies on port 80 with ML-DSA-65 and SLH-DSA-SHA2-128f. It draws the seeds of its keys
at each start. The routes and the OpenSSL commands that check its signatures are in the
[README of its twin](../L7-Application/PostQuantumSigner/README.md):

```sh
curl -s http://10.77.0.2/slhdsa/pk -o slhdsa.pk
curl -s --data-binary @message.bin http://10.77.0.2/slhdsa/sign -o message.sig
```

`PostQuantumUpdateCheck` checks an update image on port 80 with HSS and XMSS, under fixed keys of published vectors.
The body is the length of the signature in 4 bytes of network order, the signature, then the image. The
[README of its twin](../L7-Application/PostQuantumUpdateCheck/README.md) shows how to make one.

`TpmSigner` signs on port 80 with an ML-DSA-65 key in a TPM 2.0. The host has no TPM, and so the program puts the TPM
model of [`tpm_device.h`](../../test/core_setup/hal/host/devices/tpm_device.h) on the SPI calls of the host. With
`i2c` as the second argument, the model is on the I2C calls in its place. The driver speaks the FIFO protocol of the
PTP to the model, as it does to a part:

```sh
build/host/TpmSigner/TpmSigner pctap0 i2c
curl -s http://10.77.0.2/tpm/pk -o tpm.pk
curl -s --data-binary @message.bin http://10.77.0.2/tpm/sign -o message.sig
```

For the file services, use `SSHSftp` in place of `minimal`. Then:

```sh
sftp -P 22 -o StrictHostKeyChecking=no admin@10.77.0.2
scp -O -o StrictHostKeyChecking=no file.bin admin@10.77.0.2:/file.bin
```

SFTP and SCP each bind a root of their own. Thus a file that `scp` puts is not in the listing of `sftp`.

`SSHReverseTunnel` is a client. It connects to an OpenSSH server on the host side, at 10.77.0.1:2222, and logs in with
its ssh-ed25519 key. Then it asks the server to forward port 8022 back to it. The header of
[`main.c`](SSHReverseTunnel/main.c) gives the seed, the user and the pin of the host key that it takes. When the program
writes the line "reverse tunnel up", the host reads the page of the program through the tunnel:

```sh
curl http://127.0.0.1:8022/
```

The program reaches its own web server through the loopback interface of the stack, at 127.0.0.1:80.

`EdgeCache` is a caching reverse proxy. A GET or a HEAD under `/cdn/` goes to an HTTP origin on the host side, at
10.77.0.1:8080, one time. The program then serves the object from RAM. The `X-Cache` header of each response gives
its source: `MISS`, `HIT`, `REVALIDATED` after a 304 of the origin, or `STALE` when the origin fails:

```sh
python3 -m http.server 8080 --bind 10.77.0.1
curl -i http://10.77.0.2/cdn/<file>
curl http://10.77.0.2/cache/stats
curl -X POST http://10.77.0.2/cache/purge
```

`HttpsClient` gets each URL of its command line one time. You give it the CA that you trust. That is the root of a server on the
internet, or your own. The server must send each CA certificate between its own and that root:

```sh
build/host/HttpsClient/HttpsClient pctap0 ca.der https://10.77.0.1:8443/ &
curl http://10.77.0.2/results
```

Each line of the results has the status, the TLS alert and the length of the body. An alert that is not 0 gives the
reason when the program does not take the server. 48 is an unknown CA, 46 is another name, and 45 is a certificate
out of its time.

## Windows

On Windows the TAP device is the driver in [`src/ports/host/win_tap`](../../src/ports/host/win_tap/). It gives Windows
one virtual Ethernet adapter, the "ProtoCore TAP Adapter". The driver has a test signature. Thus Windows uses it
only in test mode.

You need:

- Windows 10 or 11 on x64, in test mode: `bcdedit /set testsigning on` as an administrator, then restart.
- The MSVC x64 build tools, the Windows Driver Kit 10.0.26100.0, and `openssl`.
- CMake, a build tool that CMake can drive, and a C11 compiler for the examples.

Build the driver, then install it from a shell of an administrator. The install adds the test certificate to the
Root store and the TrustedPublisher store. Then it adds the adapter and gives it the host address 10.77.0.1/24:

```powershell
pwsh src/ports/host/win_tap/build_win_tap.ps1
pwsh src/ports/host/win_tap/install_win_tap.ps1
```

Build the example as on Linux. Run it from a shell of an administrator, because only an administrator can open the
control device of the driver:

```powershell
cmake -S examples/host/minimal -B build/host/minimal -G Ninja
cmake --build build/host/minimal
build\host\minimal\minimal.exe pctap0
```

`pwsh src/ports/host/win_tap/uninstall_win_tap.ps1` removes the adapter, the driver and the test certificate.

## How the build works

[`host_example.cmake`](host_example.cmake) holds the build that the examples share. The `CMakeLists.txt` of
an example sets its `PROTOCORE_ENABLE_*` features as CMake options, and then includes it. The options decide
which modules of `src/` the build has, and the program links each of them. The device answers of the host
come from [`test/core_setup/hal/host`](../../test/core_setup/hal/host/).

The program has one thread. Each loop moves the clock of the stack to the monotonic clock of the host. Then
it runs one pass of the stack (`protocore_net_pass`), and then the server (`handle`).

## The test

The **Host Examples** CI job builds each example, makes the TAP device, and runs
[`check_host_example.py`](check_host_example.py). The check sends one request to each service and compares
the reply with what the example gives. For `SSH` it runs the ssh interop peer with `--matrix`
([`test/servers/peers/ssh_peer.py`](../../test/servers/peers/ssh_peer.py)). The OpenSSH client then opens one session
for each key exchange, host key, cipher and MAC that the server offers, and reads the echo back.

The check makes an RSA host key under `build/host_ssh_keys`. Thus the host keys include rsa-sha2-512 and
rsa-sha2-256. It makes an ed25519, an ECDSA and an RSA user key there too, and pins them. The client signs in with
each key, with both RSA hashes, and with a fourth key that the server must refuse.

Then the peer serves a page on 10.77.0.1, and reads it through a local and a remote forward. A local forward to
127.0.0.1 must fail with the reason code of a target that the policy denies (RFC 4254 sec 5.1). The listener of the
remote forward must close when the session ends.

For `SSHPostQuantum` it runs the ssh interop peer with `--matrix` on `mlkem768x25519-sha256`. Thus the matrix forces
`sntrup761x25519-sha512@openssh.com` too, with each cipher and MAC. Then the client offers each classical key exchange
alone. The example must leave each one out of its offer, and must refuse each one.

For `HTTPSPostQuantum` it makes a root, a CA between, and an Ed25519 certificate for 10.77.0.2 under `build/host_tls`.
The example presents its certificate and that of the CA between, and the clients get the root alone. Then curl and `openssl s_client` fetch the page on X25519MLKEM768, and verify the certificate. A client
that offers the hybrid with a share for X25519 only must get one HelloRetryRequest for X25519MLKEM768 (RFC 8446
sec 4.1.4). A client with X25519 only must get X25519.

For `PostQuantumSigner` it makes an OpenSSL key of each set under `build/host_signer`. OpenSSL must verify the
signature of the example, and the example must verify the signature of OpenSSL. A signature with one bit changed
must get 403, and a body with no room for a signature must get 400.

For `PostQuantumUpdateCheck` it reads the published vectors from the headers of the unit tests of LMS and XMSS. Test
Case 1 of RFC 8554 must get 200, and Test Case 2, under another key, must get 403. Of the ten XMSS-SHA2_10_256 cases,
tc 10 must get 200 and each other case must get 403. An image or a signature with one bit changed must get 403.

For `TpmSigner` it signs a short message, a message of 3000 bytes and an empty message. The long message passes one
`TPM2_SequenceUpdate`, and so the driver sends it in parts. OpenSSL must verify each signature, and must refuse it
over another message.

For `SSHSftp` it runs the sftp interop peer ([`test/servers/peers/sftp_peer.py`](../../test/servers/peers/sftp_peer.py)), which moves files with the
OpenSSH clients and compares each byte.

For `SSHReverseTunnel` it starts an OpenSSH server, with keys and a configuration under `build/host_relay`, and reads
the page twice through the tunnel. Then it starts the server again with each other key exchange, and with a rekey
every 3 s. It also starts it with no forward, and with no key for the program. The program must answer each rekey
(RFC 4253 sec 9), and dial again when the server says no.

For `EdgeCache` it serves the origin on 10.77.0.1:8080. It checks the miss, the hit, a range, and a range past the
end. It checks the revalidation with If-None-Match, the stale copy when the origin fails, and the purge. A gzip
object has its headers and its Age on a hit. An object that the origin marks `no-store` goes to the client and not to
the cache.

For `HttpsClient` it makes a root, two CAs between and the certificates of seven servers with OpenSSL. The program must
get the page of the four good servers: ECDSA P-256, RSA-2048, Ed25519, and one that the root signed. It must refuse
the other three with the right alert:

```sh
python3 examples/host/check_host_example.py minimal build/host/minimal/minimal
```

The same job builds the Windows TAP driver on a Windows runner and puts the signed package in an artifact of the
run. The check runs on Windows too, from a shell of an administrator, after the install of the driver.
