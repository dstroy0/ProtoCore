// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file main_tls.cpp
 * @brief Slim HTTPS test-rig firmware (env:rig_s3_tls) - the target for the TLS interop peer + the TLS
 *        attacks in penetration_testing/pc_pentest.py.
 *
 * A minimal build by design: HTTP/80 (for the liveness oracle) + HTTPS/443 (the TLS surface) of the TLS 1.3 engine
 * of ProtoCore. It has a few routes and no other protocol stacks, and runs on the stock arduino-esp32 core with no
 * PSRAM and no core rebuild.
 *
 * This file is built ONLY by env:rig_s3_tls (build_src_filter); the full rig builds main.cpp. WiFi creds come
 * from the RIG_WIFI_SSID / RIG_WIFI_PASS env via the WIFI_SSID / WIFI_PASS macros (never committed).
 *
 * WARNING: the key pair is the public test key of RFC 8032 sec 7.1, TEST 1. Use it only on a test rig.
 */
#include "network_drivers/physical/physical/physical.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "server/core/worker/worker.h"     // the pool that each curve borrow comes from
#include "src/crypto/asymmetric/ed25519.h" // ed25519: the CertificateVerify signature of the engine
#include "src/crypto/asymmetric/x25519.h"  // x25519: the ladder that the engine runs
#include <Arduino.h>
#include <esp_system.h> // esp_fill_random

#ifndef WIFI_SSID
#define WIFI_SSID "YOUR_SSID"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS "YOUR_PASSWORD"
#endif

// A literal field of a numer.build spec.
#define RIG_LIT(text_) {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF(text_) - 1u), (text_)}

// RFC 8032 sec 7.1, TEST 1: the Ed25519 public key.
static const embed_u8 SERVER_PUBLIC_KEY[32] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

// RFC 8032 sec 7.1, TEST 1: the seed of that key.
static const embed_u8 SERVER_SEED[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};

// Microseconds from a CCOUNT difference, at the clock of the core.
static embed_u32 cycles_to_us(embed_u32 cycles)
{
    return cycles / (embed_u32)ESP.getCpuFreqMHz();
}

static void handle_root(embed_u8 slot_id, HttpReq *)
{
    send_text(slot_id, 200, "text/plain", "pc-s3-tls-rig");
}

// The X25519 of the engine for one handshake: the ephemeral share (scalar * G) and the shared secret (scalar * peer
// share). The peer share comes untimed. EMBED_FALSE where the pool has no room for the borrow.
static embed_bool bench_x25519(embed_u32 *gen_us, embed_u32 *shared_us)
{
    embed_u8 *const work =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_X25519_WORK_BYTES, protocore_secure_owner());
    if (work == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    embed_u8 peer_scalar[IDEMIP_X25519_LEN];
    embed_u8 peer_share[IDEMIP_X25519_LEN];
    embed_u8 scalar[IDEMIP_X25519_LEN];
    embed_u8 share[IDEMIP_X25519_LEN];
    embed_u8 secret[IDEMIP_X25519_LEN];
    esp_fill_random(peer_scalar, EMBED_SIZEOF(peer_scalar));
    esp_fill_random(scalar, EMBED_SIZEOF(scalar));
    x25519.public_key(work, peer_scalar, peer_share);
    embed_u32 start = ESP.getCycleCount();
    x25519.public_key(work, scalar, share);
    *gen_us = cycles_to_us(ESP.getCycleCount() - start);
    start = ESP.getCycleCount();
    const embed_bool made = x25519.shared(work, scalar, peer_share, secret);
    *shared_us = cycles_to_us(ESP.getCycleCount() - start);
    protocore_secure_guard()->buf_release(work, protocore_secure_owner());
    return made;
}

// The Ed25519 signature with the key of the rig over 32 random octets: the CertificateVerify cost of one handshake.
// EMBED_FALSE where the pool has no room for the borrow.
static embed_bool bench_ed25519_sign(embed_u32 *sign_us)
{
    embed_u8 *const work =
        (embed_u8 *)protocore_secure_guard()->temporary_buf_alloc(IDEMIP_ED25519_WORK_BYTES, protocore_secure_owner());
    if (work == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    embed_u8 message[32];
    embed_u8 signature[IDEMIP_ED25519_SIG_LEN];
    esp_fill_random(message, EMBED_SIZEOF(message));
    const embed_u32 start = ESP.getCycleCount();
    ed25519.sign(work, SERVER_SEED, message, EMBED_SIZEOF(message), signature);
    *sign_us = cycles_to_us(ESP.getCycleCount() - start);
    protocore_secure_guard()->buf_release(work, protocore_secure_owner());
    return EMBED_TRUE;
}

// GET /bench/tls - the handshake ECC cost (us/op) of the curves that the engine runs.
static void handle_bench_tls(embed_u8 slot_id, HttpReq *)
{
    embed_u32 x25519_gen = 0u;
    embed_u32 x25519_shared = 0u;
    embed_u32 ed25519_sign = 0u;
    const embed_bool x25519_ok = bench_x25519(&x25519_gen, &x25519_shared);
    const embed_bool ed25519_ok = bench_ed25519_sign(&ed25519_sign);
    if (!x25519_ok || !ed25519_ok)
    {
        send_text(slot_id, 503, "text/plain", "the secure pool has no room for a curve borrow");
        return;
    }
    static const mmgr_field spec[] = {
        RIG_LIT("{\"x25519\":{\"gen_us\":"),
        MMGR_U64,
        RIG_LIT(",\"shared_us\":"),
        MMGR_U64,
        RIG_LIT("},\"ed25519_sign_us\":"),
        MMGR_U64,
        RIG_LIT("}"),
        MMGR_END,
    };
    const mmgr_fval values[] = {
        MMGR_VU64((embed_u64)x25519_gen),
        MMGR_VU64((embed_u64)x25519_shared),
        MMGR_VU64((embed_u64)ed25519_sign),
    };
    char body[128];
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = body, .cap = EMBED_SIZEOF(body), .spec = spec, .vals = values,
                     .nvals = 3u);
    send_text(slot_id, 200, "application/json", body);
}

// Free-heap JSON: the pentest tool's liveness + determinism oracle samples this over HTTP/80.
static void handle_health(embed_u8 slot_id, HttpReq *)
{
    static const mmgr_field spec[] = {RIG_LIT("{\"heap\":"), MMGR_U64, RIG_LIT("}"), MMGR_END};
    const mmgr_fval values[] = {MMGR_VU64((embed_u64)ESP.getFreeHeap())};
    char body[64];
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = body, .cap = EMBED_SIZEOF(body), .spec = spec, .vals = values,
                     .nvals = 1u);
    send_text(slot_id, 200, "application/json", body);
}

// Served over HTTPS/443: proves the TLS handshake completed and the request rode an encrypted record.
static void handle_status(embed_u8 slot_id, HttpReq *)
{
    static const mmgr_field spec[] = {
        RIG_LIT("{\"tls\":true,\"uptime_ms\":"), MMGR_U64, RIG_LIT(",\"heap\":"), MMGR_U64, RIG_LIT("}"), MMGR_END};
    const mmgr_fval values[] = {MMGR_VU64((embed_u64)millis()), MMGR_VU64((embed_u64)ESP.getFreeHeap())};
    char body[96];
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = body, .cap = EMBED_SIZEOF(body), .spec = spec, .vals = values,
                     .nvals = 2u);
    send_text(slot_id, 200, "application/json", body);
}

void setup()
{
    Serial.begin(115200);
    delay(300);
    PhysicalV.wifi.ssid = WIFI_SSID;
    PhysicalV.wifi.password = WIFI_PASS;
    Physical.wifi_init(protocore_physical_span());
    const embed_u32 start = millis();
    while (!protocore_physical_wifi_up() && millis() - start < 30000u)
    {
        delay(200);
    }
    (void)protocore_phy_ps_set(PROTOCORE_PHY_PS_NONE);
    Physical.egress_ip(protocore_physical_span()); // the egress IPv4 of the library: octet n is PhysicalV.ip[n]
    Serial.printf("RIG_IP=%u.%u.%u.%u\n", PhysicalV.ip[0], PhysicalV.ip[1], PhysicalV.ip[2], PhysicalV.ip[3]);

    set_cors("*");
    on_http("/", HTTP_GET, handle_root);
    on_http("/health", HTTP_GET, handle_health);
    on_http("/status", HTTP_GET, handle_status);
    on_http("/diag", HTTP_GET, [](embed_u8 slot_id, HttpReq *) { diag(slot_id); });
    on_http("/bench/tls", HTTP_GET, handle_bench_tls); // CCOUNT ECC decomposition

    // The Ed25519 credential goes to the TLS 1.3 engine, and a TLS listener on :443 sits beside HTTP/80.
    const embed_bool credential =
        tls_cert(SERVER_PUBLIC_KEY, EMBED_SIZEOF(SERVER_PUBLIC_KEY), SERVER_SEED, EMBED_SIZEOF(SERVER_SEED));
    const embed_i32 tls_result = credential ? listen_tls(443) : (embed_i32)PROTOCORE_ERR_LISTEN_FAILED;
    Serial.printf("TLS=%ld\n", (long)tls_result);

    const embed_i32 result = begin_http(80, EMBED_NULL);
    Serial.printf("BEGIN=%ld\n", (long)result);
}

void loop()
{
    handle();
}
