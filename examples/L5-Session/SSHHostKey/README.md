# SSHHostKey - provision an SSH host key

**Layer:** L5 Session · **Build flags:** `PROTOCORE_ENABLE_SSH`

## What this example teaches

The **host key** of a server proves to a client that it really talks to this device. The server signs
the key exchange with it. The client checks that signature against its trusted key (its
`known_hosts`).

This example shows the two ways to give the server a host key. Each starts from a key pair that you make
on your workstation, and never from a key in the repository.

### Step 1 - generate a key pair

Use the key generator of the repository (it needs `openssl` and `ssh-keygen`):

```sh
# Ed25519 (for the compile-time path) - writes a C header you embed:
python3 tools/crypto/gen_ssh_host_key.py --type ed25519 \
    --header examples/L5-Session/SSHHostKey/host_key.h --symbol HOST_KEY_SEED

# RSA-2048 (for the NVS path) - writes ssh_host_key.der to store on the device:
python3 tools/crypto/gen_ssh_host_key.py --type rsa --out-dir ./keys
```

Each run writes a `.pub` line. Trust it on your client:

```sh
echo "<board-ip> $(cat keys/ssh_host_key.pub)" >> ~/.ssh/known_hosts
```

The private key is **not** in the repository, and never leaves your machine. Keep it secret. Each person
with it can act as your server.

### Step 2 - choose how to install it (`HOST_KEY_PROVISION` in the sketch)

**`1` - at compile time (default).** The build puts the 32-byte Ed25519 seed from
`host_key.h` into the firmware, and one call sets it:

```cpp
#include "host_key.h"            // HOST_KEY_SEED[32], generated in step 1
protocore_ssh_hostkey_ed25519_set(HOST_KEY_SEED);
```

This is the simplest way to start, and the key is in the image. It is good for a set of devices that you
flash yourself.

**`2` - as a runtime service (NVS).** The RSA key is in the NVS of the device
(namespace `ssh_host_key`, key `priv_der`). Write it **once**. At each boot, the server reads the DER
key from NVS into a borrow from the secure pool. The release sets that borrow to zero. The private
exponent stays in the secure pool, and not in a static buffer:

```cpp
// one-time, built with -DPROVISION_WRITE_ONCE and #include "host_key_der.h"
// (gen_ssh_host_key.py --type rsa --header host_key_der.h --symbol HOST_KEY_DER):
Preferences p; p.begin("ssh_host_key", false);
p.putBytes("priv_der", HOST_KEY_DER, HOST_KEY_DER_LEN);
p.end();
// every boot after that:
SshRsa.load_pubkey(protocore_ssh_rsa_span());           // loads only the public half
```

Thus the key is not in the firmware image, and you can change it with no new build. You can change it
through a setup portal, a factory step, or a blob that OTA sends. See
`docs/SSH.md` "Host key provisioning".

The sketch has an **inline public test seed**, and thus it builds with no setup. It gives no
authentication. Step 1 makes a key and writes `host_key.h`. The sketch finds it by itself
(`__has_include`), and uses it in place of the test seed. Git ignores `host_key.h`, and thus your private
key never goes into a commit.

## Build and run

`PROTOCORE_ENABLE_SSH` must reach the library build. Thus pass it as a build flag:

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DPROTOCORE_ENABLE_SSH=1 -DMAX_CONNS=4" \
  --lib="." examples/L5-Session/SSHHostKey/SSHHostKey.ino
```

`MAX_CONNS=4` sets the number of TCP connections. Each sketch gives its own
number, and a build with no number stops.

Then connect (the example accepts password auth for `admin`):

```sh
ssh -p 22 admin@<ip>     # password: s3cret  (type; the server echoes it back)
```

When your client gives a warning about a changed host key, the cause is the new key of step 1. Change the
`known_hosts` line to the new `.pub`.
