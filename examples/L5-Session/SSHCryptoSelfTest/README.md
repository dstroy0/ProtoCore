# SSHCryptoSelfTest - verify the crypto primitives on-device

**Layer:** L5 Session · **Build flags:** none (it uses the SSH crypto primitives, which each build has)

## What this example teaches

This is not a server. It is a self-test at power on. It runs the streaming SHA-256, HMAC-SHA-256 and
AES-256-CTR primitives of the SSH stack against published known answer vectors. It writes PASS/FAIL over
Serial.

On a part with `IDEMIP_SHA_ENGINE` and `IDEMIP_AES_ENGINE`, those primitives use the SHA and AES
accelerators. Thus this shows that the hardware crypto path of the device matches the specifications.
The native tests use the same vectors on the host. Thus it is important to
[verify the expected vectors against real tools](../../../docs/SSH.md).

**Known answer tests (KAT).** Each block sets up an input with a known output from an authoritative
source, runs the primitive, and compares the bytes:

- `SHA-256("abc")` - FIPS 180-4
- HMAC-SHA-256 - RFC 4231 test case 1 (`"Hi There"`, key = `0x0b * 20`)
- AES-256-CTR - NIST SP 800-38A F.5.5 (first block)

**The test uses the stream path, and that is the design.** The SHA test gives the message in two parts
(`"a"` then `"bc"`). Thus it covers the incremental `begin`/`take`/`finish` path, and not only a hash in
one call:

```cpp
sha256.begin(work);
sha256.take(work, (const embed_u8 *)"a", 1);
sha256.take(work, (const embed_u8 *)"bc", 2); // chunked -> exercises streaming
report("sha256 streaming", eq(sha256.finish(work), want, 32), all_ok);
```

**The release sets the keys to zero.** The AES-256-CTR primitive has no state. It makes its key schedule again
in a borrow from the secure pool, on each call. The release of that borrow sets it to zero. The SSH server
uses the same rule for its session keys. No key material stays on the stack or in BSS.

Run this test after you turn on or change the hardware crypto paths. When it writes `ALL TESTS PASSED`,
the primitives give the correct bytes on your silicon.

## Build and run

```sh
pio ci --board=esp32-s3-devkitc1-n8r8 --project-option="framework=arduino" \
  --project-option="build_flags=-DMAX_CONNS=4" \
  --lib="." examples/L5-Session/SSHCryptoSelfTest/SSHCryptoSelfTest.ino
```

Flash, open Serial at 115200, and expect `ALL TESTS PASSED`.

## Annotated source

The complete sketch ([`SSHCryptoSelfTest.ino`](SSHCryptoSelfTest.ino)), the same as the file:

```cpp
// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file SSHCryptoSelfTest.ino
 * @brief A check on the device that the SSH crypto on the ESP32 hardware is correct.
 *
 * Runs the streaming SHA-256, HMAC-SHA-256 and AES-256-CTR primitives against
 * published known answer vectors, and writes PASS/FAIL over Serial. On a part with
 * IDEMIP_SHA_ENGINE and IDEMIP_AES_ENGINE, the primitives use the SHA and
 * AES accelerators. Run it after a change to the hardware paths, to confirm that
 * the device matches the specifications.
 *
 * Vectors:
 *   SHA-256("abc")                      FIPS 180-4
 *   HMAC-SHA-256 RFC 4231 test case 1   ("Hi There", key = 0x0b x20)
 *   AES-256-CTR NIST SP 800-38A F.5.5   (first block)
 *
 * Flash to the board, open Serial at 115200, expect "ALL TESTS PASSED".
 */

#include "protocore.h" // discovers the library (adds src/ to the include path) - MUST come first
#include "memoria_operor/memoria_operor.h"

#include "src/crypto/cipher/aes_ctr.h"
#include "src/sha256.h"


static bool eq(const embed_u8 *a, const embed_u8 *b, embed_word n)
{
    return ((int)EMBED_CALL(memor.cmp, MemoriaCfg, .src = (a), .other = (b), .bytes = (n))) == 0;
}

static void report(const char *name, bool ok, bool &all_ok)
{
    Serial.printf("  %-22s %s\n", name, ok ? "PASS" : "FAIL");
    if (!ok)
    {
        all_ok = false;
    }
}

void setup()
{
    Serial.begin(115200);
    delay(500);
    Serial.println("\nSSH HW crypto self-test");

    bool all_ok = true;

    // Each primitive runs out of a key-material borrow from the secure cellblock. Each check gives its borrow back,
    // and the guard wipes it. A refused borrow fails its check.
    const MaxSecurityGuard *guard = protocore_secure_guard();

    // --- SHA-256("abc") streaming ---
    {
        static const embed_u8 want[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                                         0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                                         0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
        embed_u8 *work = (embed_u8 *)guard->temporary_buf_alloc(IDEMIP_SHA256_STREAM_BYTES, protocore_secure_owner());
        if (work == EMBED_NULL)
        {
            report("sha256 streaming", false, all_ok);
        }
        else
        {
            sha256.begin(work);
            sha256.take(work, (const embed_u8 *)"a", 1);
            sha256.take(work, (const embed_u8 *)"bc", 2); // chunked → exercises streaming
            report("sha256 streaming", eq(sha256.finish(work), want, 32), all_ok);
            guard->buf_release(work, protocore_secure_owner());
        }
    }

    // --- HMAC-SHA-256 RFC 4231 test case 1 ---
    {
        embed_u8 key[20];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (key), .bytes = (EMBED_SIZEOF(key)), .val = (embed_u8)(0x0b));
        static const embed_u8 want[32] = {0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf,
                                         0xce, 0xaf, 0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83,
                                         0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7};
        embed_u8 *work = (embed_u8 *)guard->temporary_buf_alloc(IDEMIP_SHA256_STREAM_BYTES, protocore_secure_owner());
        if (work == EMBED_NULL)
        {
            report("hmac-sha256 rfc4231", false, all_ok);
        }
        else
        {
            sha256.hmac_begin(work, key, EMBED_SIZEOF(key));
            sha256.take(work, (const embed_u8 *)"Hi There", 8);
            report("hmac-sha256 rfc4231", eq(sha256.hmac_finish(work), want, 32), all_ok);
            guard->buf_release(work, protocore_secure_owner());
        }
    }

    // --- AES-256-CTR NIST SP 800-38A F.5.5 (first block) ---
    {
        static const embed_u8 key[32] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
                                        0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
                                        0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};
        static const embed_u8 iv[16] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
                                       0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff};
        static const embed_u8 pt[16] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                                       0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
        static const embed_u8 want[16] = {0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5,
                                         0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28};
        embed_u8 counter[16]; // stateless API advances the counter in place. Thus copy the IV out of const storage
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (counter), .src = (iv), .bytes = (EMBED_SIZEOF(counter)));
        embed_u8 out[16];
        // Key schedule and keystream ride the wiped crypto scratch; no cipher state persists on the stack.
        embed_u8 *work = (embed_u8 *)guard->temporary_buf_alloc(IDEMIP_AES_CTR_WORK_BYTES, protocore_secure_owner());
        if (work == EMBED_NULL)
        {
            report("aes256-ctr nist", false, all_ok);
        }
        else
        {
            // The counter is the whole block of 16 octets (RFC 4344 sec 4).
            const bool made = aes_ctr.key(work, key, EMBED_SIZEOF(key)) && aes_ctr.crypt(work, counter, 16u, pt, out, EMBED_SIZEOF(out));
            report("aes256-ctr nist", made && eq(out, want, 16), all_ok);
            guard->buf_release(work, protocore_secure_owner());
        }
    }

    Serial.println(all_ok ? "ALL TESTS PASSED" : "SOME TESTS FAILED");
}

void loop()
{
    delay(1000);
}
```
