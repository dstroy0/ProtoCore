// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file SSHCryptoSelfTest.ino
 * @brief A check on the device that the SSH crypto on the ESP32 hardware is correct.
 *
 * Runs the streaming SHA-256, HMAC-SHA-256 and AES-256-CTR primitives against
 * published known answer vectors, and writes PASS/FAIL over Serial. On a part with
 * PROTOCORE_HAS_HW_SHA and PROTOCORE_HAS_HW_AES, the primitives use the SHA and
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

#include "crypto/cipher/aes256ctr/aes256ctr.h"
#include "crypto/hash/sha256/sha256.h"
#include "crypto/mac/hmac_sha256/hmac_sha256.h"


static bool eq(const uint8_t *a, const uint8_t *b, size_t n)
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
        static const uint8_t want[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                                         0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                                         0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
        uint8_t *work = (uint8_t *)guard->temporary_buf_alloc(PROTOCORE_SHA256_BORROW, protocore_secure_owner());
        uint8_t out[32];
        if (work == NULL)
        {
            report("sha256 streaming", false, all_ok);
        }
        else
        {
            Sha256.init(work);
            Sha256.update(work, (const uint8_t *)"a", 1);
            Sha256.update(work, (const uint8_t *)"bc", 2); // chunked → exercises streaming
            Sha256.final(work, out);
            report("sha256 streaming", eq(out, want, 32), all_ok);
            guard->buf_release(work, protocore_secure_owner());
        }
    }

    // --- HMAC-SHA-256 RFC 4231 test case 1 ---
    {
        uint8_t key[20];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (key), .bytes = (sizeof(key)), .val = (uint8_t)(0x0b));
        static const uint8_t want[32] = {0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf,
                                         0xce, 0xaf, 0x0b, 0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83,
                                         0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7};
        uint8_t mac[32];
        uint8_t *work = (uint8_t *)guard->temporary_buf_alloc(PROTOCORE_HMAC_SHA256_BORROW, protocore_secure_owner());
        if (work == NULL)
        {
            report("hmac-sha256 rfc4231", false, all_ok);
        }
        else
        {
            HmacSha256.mac(work, key, sizeof(key), (const uint8_t *)"Hi There", 8, mac);
            report("hmac-sha256 rfc4231", eq(mac, want, 32), all_ok);
            guard->buf_release(work, protocore_secure_owner());
        }
    }

    // --- AES-256-CTR NIST SP 800-38A F.5.5 (first block) ---
    {
        static const uint8_t key[32] = {0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae,
                                        0xf0, 0x85, 0x7d, 0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61,
                                        0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4};
        static const uint8_t iv[16] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
                                       0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff};
        static const uint8_t pt[16] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
                                       0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};
        static const uint8_t want[16] = {0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5,
                                         0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28};
        uint8_t counter[16]; // stateless API advances the counter in place. Thus copy the IV out of const storage
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = (counter), .src = (iv), .bytes = (sizeof(counter)));
        uint8_t out[16];
        // Key schedule and keystream ride the wiped crypto scratch; no cipher state persists on the stack.
        uint8_t *work = (uint8_t *)guard->temporary_buf_alloc(PROTOCORE_AES256CTR_BORROW, protocore_secure_owner());
        if (work == NULL)
        {
            report("aes256-ctr nist", false, all_ok);
        }
        else
        {
            Aes256CtrV.crypt_args.key = key;
            Aes256CtrV.crypt_args.counter = counter;
            Aes256CtrV.crypt_args.in = pt;
            Aes256CtrV.crypt_args.out = out;
            Aes256CtrV.crypt_args.len = 16;
            Aes256Ctr.crypt(work);
            report("aes256-ctr nist", eq(out, want, 16), all_ok);
            guard->buf_release(work, protocore_secure_owner());
        }
    }

    Serial.println(all_ok ? "ALL TESTS PASSED" : "SOME TESTS FAILED");
}

void loop()
{
    delay(1000);
}
