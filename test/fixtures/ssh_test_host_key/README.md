# SSH test host key (TEST ONLY - INSECURE)

A **known, public, baseline** RSA-2048 SSH host key, in the repository. Thus the SSH server can have a
fixed key that gives the same result each time, for hardware tests and interop tests. No developer needs
an own key. It is public, as a known answer vector is, and that is the design. It gives no authentication. To provision with a **fresh** key instead, run
`python3 tools/crypto/gen_ssh_host_key.py --type rsa` (or `--type ed25519`) and use its
output - see the [`SSHHostKey`](../../../examples/L5-Session/SSHHostKey/) example.

**WARNING.** The private key is in this repository, where each person can read it. Thus it gives **no host
authentication**. Each person with this repository can act as a server that uses it. **Never use this key
in a product.** A real installation makes its own key, and holds it secret (see
[`docs/SSH.md`](../../../docs/SSH.md) "Host key provisioning").

## Files

| File                    | What it is                                                                                                                                 |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `ssh_test_host_key.h`   | The private key as PKCS#8 DER, as a C byte array (`PROTOCORE_SSH_TEST_HOST_KEY_DER` + `..._LEN`) for the one-time NVS provisioning sketch. |
| `ssh_test_host_key.pub` | The matching public key, for a client's `known_hosts`.                                                                                     |
| `ssh_test_keys.h`       | **Generated, gitignored.** Both keys the host suites use - see below.                                                                      |

The raw `.pem` / `.der` are intentionally **not** committed (PEM private keys trip
GitHub push protection); the byte array carries the same key material in C form.

## What the host suites use

`tools/crypto/gen_ssh_test_keys.py` writes `ssh_test_keys.h` with two RSA-2048 keys: one fixed
key and one new key. `test/support/baseline_keys.h` and `test/support/throwaway_key.h` make the same pair
for Ed25519:

| Symbol prefix                  | Key                                                                                |
| ------------------------------ | ---------------------------------------------------------------------------------- |
| `PROTOCORE_SSH_BASELINE_KEY_`  | The committed key above, so a failure reproduces byte for byte.                    |
| `PROTOCORE_SSH_THROWAWAY_KEY_` | A new key on every `test/run_tests.sh`, so nothing passes by matching one modulus. |

Each has `_DER` + `_DER_LEN` (what a test writes to NVS) and `_N` / `_E` / `_D`. The `_N` / `_E` / `_D`
values are the own copy of the fixture. Thus a test builds its expected blob, and does not read back what
the parse of the library gave. A test suite stores a key in exactly the same way as a board does:

```c
protocore_nvs_put_blob(PROTOCORE_SSH_HOST_KEY_NS, PROTOCORE_SSH_HOST_KEY_ITEM, PROTOCORE_SSH_BASELINE_KEY_DER, PROTOCORE_SSH_BASELINE_KEY_DER_LEN);
SshRsa.load_pubkey(protocore_ssh_rsa_span());
```

`test/run_tests.sh` makes the file again before the run. A hook before the build of each environment
(`test/ensure_test_keys.py`) writes it when there is no file. Thus a bare `pio test -e native_ssh` works
from a clean checkout.

A run that fails leaves its new key on the disk, and the hook does not write over it. Thus a second run of
that one environment gives the same failure, against the same key. Each known answer vector has its own
fixed key, and must never use the new key.

## Provision a board

```cpp
#include <Preferences.h>
#include "ssh_test_host_key.h"

void setup() {
  Preferences p;
  p.begin("ssh_host_key", false);   // namespace MUST be "ssh_host_key"
  p.putBytes("priv_der", PROTOCORE_SSH_TEST_HOST_KEY_DER, PROTOCORE_SSH_TEST_HOST_KEY_DER_LEN);
  p.end();                          // key name MUST be "priv_der"
}
```

Flash that once, then flash the real SSH firmware. On the client, trust the public
key (or accept on first connect):

```sh
echo "<board-ip> $(cat ssh_test_host_key.pub)" >> ~/.ssh/known_hosts
```

## How it was generated

```sh
openssl genrsa 2048 \
  | openssl pkcs8 -topk8 -nocrypt -outform DER \
  | xxd -i            # -> the byte array in ssh_test_host_key.h
ssh-keygen -y -f <key>.pem   # -> ssh_test_host_key.pub
```
