// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file PostQuantumSigner.ino
 * @brief A signature service with ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128f (FIPS 205), over HTTP.
 *
 * The routes are those of pq_signer.h. GET /mldsa/pk and GET /slhdsa/pk give the raw public keys. POST /mldsa/sign and
 * POST /slhdsa/sign give the signature of the body. POST /mldsa/verify and POST /slhdsa/verify take a public key, a
 * signature, then the message. They answer 200 when the signature verifies, and 403 when it does not.
 *
 * At the first boot the sketch draws 80 octets of seed from the generator of the library and puts them in NVS. Each
 * later boot reads the same seeds. Thus the board keeps one pair of keys. A signature has fresh randomness each time.
 *
 * The build flags are in build_opt.h. The verify body of SLH-DSA is larger than 17 KB, and so the flags make the body
 * buffer and the receive ring larger. They also set one connection.
 *
 *     curl -s http://<ip>/mldsa/pk -o mldsa.pk
 *     curl -s --data-binary @firmware.bin http://<ip>/mldsa/sign -o firmware.sig
 */

#include "protocore.h"
#include "crypto/rng/rng.h"
#include "network_drivers/physical/physical/physical.h"
#include "pq_signer.h"
#include "ports/nvs.h"
#include "server/core/worker/worker.h"

#if !PROTOCORE_ENABLE_PQC_SIG
#error "PostQuantumSigner needs the flags of its build_opt.h: PROTOCORE_ENABLE_PQC_SIG"
#endif

static const char *SSID = "YOUR_SSID";
static const char *PASSWORD = "YOUR_PASSWORD";

// The NVS item of the seeds of the two keys.
static const char *SEEDS_NS = "pq_signer";
static const char *SEEDS_ITEM = "seeds";

// Reads the seeds from NVS. At the first boot, draws them and puts them in NVS. Makes the keys, then wipes the seeds.
// Returns false when the secure cellblock, NVS or a key generation refuses.
static bool make_keys()
{
    const MaxSecurityGuard *const guard = protocore_secure_guard();
    embed_u8 *const seeds = (embed_u8 *)guard->temporary_buf_alloc(PQ_SIGNER_SEED_BYTES, protocore_secure_owner());
    if (seeds == EMBED_NULL)
    {
        return false;
    }
    bool stored = protocore_nvs_get_blob(SEEDS_NS, SEEDS_ITEM, seeds, PQ_SIGNER_SEED_BYTES) == PQ_SIGNER_SEED_BYTES;
    if (!stored)
    {
        RngV.fill_args.out = seeds;
        RngV.fill_args.len = PQ_SIGNER_SEED_BYTES;
        Rng.fill(protocore_rng_span());
        stored = protocore_nvs_put_blob(SEEDS_NS, SEEDS_ITEM, seeds, PQ_SIGNER_SEED_BYTES);
        if (stored)
        {
            Serial.println("Keys: drew new seeds, and put them in NVS");
        }
    }
    bool made = false;
    if (stored)
    {
        made = pq_signer_begin(seeds);
    }
    guard->buf_release(seeds, protocore_secure_owner());
    return made;
}

void setup()
{
    Serial.begin(115200);

    PhysicalV.wifi.ssid = SSID;
    PhysicalV.wifi.password = PASSWORD;
    Physical.wifi_init(protocore_physical_span());
    Serial.print("Connecting to WiFi");
    while (!protocore_physical_wifi_up())
    {
        delay(250);
        Serial.print('.');
    }
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("\nIP: %u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    if (!make_keys())
    {
        Serial.println("Keys: the seeds or the keys were not made");
        return;
    }
    embed_i32 result = begin_http(80, EMBED_NULL);
    if (result < 0)
    {
        Serial.printf("begin_http() failed (error %d)\n", result);
        return;
    }
    Serial.println("Signer started on port 80: ML-DSA-65 and SLH-DSA-SHA2-128f");
}

void loop()
{
    handle();
}
