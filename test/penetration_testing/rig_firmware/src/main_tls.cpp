// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include "crypto/asymmetric/curve25519/curve25519.h" // Curve25519: the X25519 ladder that the engine runs
#include "crypto/asymmetric/ed25519/ed25519.h"       // Ed25519: the CertificateVerify signature of the engine
#include "network_drivers/physical/physical/physical.h"
#include "numeros_scribo/numeros_scribo.h"
#include "protocore.h"
#include "server/core/worker/worker.h" // the pool that each curve borrow comes from
#include "spatium/spatium.h"           // mmgr_span, spat.ok
#include <Arduino.h>
#include <esp_system.h> // esp_fill_random

#ifndef WIFI_SSID
#define WIFI_SSID "YOUR_SSID"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS "YOUR_PASSWORD"
#endif

// A literal field of a numer.build spec.
#define RIG_LIT(text_) {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(text_) - 1u), (text_)}

// RFC 8032 sec 7.1, TEST 1: the Ed25519 public key.
static const uint8_t SERVER_PUBLIC_KEY[32] = {
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

// RFC 8032 sec 7.1, TEST 1: the seed of that key.
static const uint8_t SERVER_SEED[32] = {
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};

// Microseconds from a CCOUNT difference, at the clock of the core.
static uint32_t cycles_to_us(uint32_t cycles)
{
    return cycles / (uint32_t)ESP.getCpuFreqMHz();
}

static void handle_root(uint8_t slot_id, HttpReq *)
{
    send_text(slot_id, 200, "text/plain", "pc-s3-tls-rig");
}

// The X25519 of ProtoCore, as the engine runs it for one handshake: the ephemeral share (scalar * G) and the shared
// secret (scalar * peer share). The peer share comes untimed. EMBED_FALSE where the pool has no room for the borrow.
static embed_bool bench_protocore_x25519(uint32_t *gen_us, uint32_t *shared_us)
{
    mmgr_span work = EMBED_CALL(spat.from, SpatiumCfg,
                                .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(
                                    PROTOCORE_CURVE25519_BORROW, protocore_secure_owner()),
                                .cap = PROTOCORE_CURVE25519_BORROW);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = work))
    {
        return EMBED_FALSE;
    }
    uint8_t peer_scalar[32];
    uint8_t peer_share[32];
    uint8_t scalar[32];
    uint8_t share[32];
    uint8_t secret[32];
    esp_fill_random(peer_scalar, sizeof(peer_scalar));
    esp_fill_random(scalar, sizeof(scalar));
    Curve25519V.x25519_base_args.scalar = peer_scalar;
    Curve25519V.x25519_base_args.out = peer_share;
    Curve25519.x25519_base(work.buf);
    uint32_t start = ESP.getCycleCount();
    Curve25519V.x25519_base_args.scalar = scalar;
    Curve25519V.x25519_base_args.out = share;
    Curve25519.x25519_base(work.buf);
    *gen_us = cycles_to_us(ESP.getCycleCount() - start);
    start = ESP.getCycleCount();
    Curve25519V.x25519_args.scalar = scalar;
    Curve25519V.x25519_args.point = peer_share;
    Curve25519V.x25519_args.out = secret;
    Curve25519.x25519(work.buf);
    *shared_us = cycles_to_us(ESP.getCycleCount() - start);
    protocore_secure_guard()->buf_release(work.buf, protocore_secure_owner());
    return EMBED_TRUE;
}

// The Ed25519 signature of ProtoCore, with the key of the rig, over 32 random octets: the CertificateVerify cost of
// one handshake. EMBED_FALSE where the pool has no room for the borrow.
static embed_bool bench_protocore_ed25519_sign(uint32_t *sign_us)
{
    mmgr_span work = EMBED_CALL(spat.from, SpatiumCfg,
                                .buf = (uint8_t *)protocore_secure_guard()->temporary_buf_alloc(
                                    PROTOCORE_ED25519_BORROW, protocore_secure_owner()),
                                .cap = PROTOCORE_ED25519_BORROW);
    if (!EMBED_CALL(spat.ok, SpatiumCfg, .span = work))
    {
        return EMBED_FALSE;
    }
    uint8_t message[32];
    uint8_t signature[PROTOCORE_ED25519_SIG_LEN];
    esp_fill_random(message, sizeof(message));
    const uint32_t start = ESP.getCycleCount();
    (void)Ed25519.sign(work.buf, SERVER_SEED, message, sizeof(message), signature);
    *sign_us = cycles_to_us(ESP.getCycleCount() - start);
    protocore_secure_guard()->buf_release(work.buf, protocore_secure_owner());
    return EMBED_TRUE;
}

// GET /bench/tls - the handshake ECC cost (us/op) of the curves that the engine runs.
static void handle_bench_tls(uint8_t slot_id, HttpReq *)
{
    uint32_t x25519_gen = 0u;
    uint32_t x25519_shared = 0u;
    uint32_t ed25519_sign = 0u;
    const embed_bool x25519_ok = bench_protocore_x25519(&x25519_gen, &x25519_shared);
    const embed_bool ed25519_ok = bench_protocore_ed25519_sign(&ed25519_sign);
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
        MMGR_VU64((uint64_t)x25519_gen),
        MMGR_VU64((uint64_t)x25519_shared),
        MMGR_VU64((uint64_t)ed25519_sign),
    };
    char body[128];
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = body, .cap = sizeof(body), .spec = spec, .vals = values,
                     .nvals = 3u);
    send_text(slot_id, 200, "application/json", body);
}

// Free-heap JSON: the pentest tool's liveness + determinism oracle samples this over HTTP/80.
static void handle_health(uint8_t slot_id, HttpReq *)
{
    static const mmgr_field spec[] = {RIG_LIT("{\"heap\":"), MMGR_U64, RIG_LIT("}"), MMGR_END};
    const mmgr_fval values[] = {MMGR_VU64((uint64_t)ESP.getFreeHeap())};
    char body[64];
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = body, .cap = sizeof(body), .spec = spec, .vals = values,
                     .nvals = 1u);
    send_text(slot_id, 200, "application/json", body);
}

// Served over HTTPS/443: proves the TLS handshake completed and the request rode an encrypted record.
static void handle_status(uint8_t slot_id, HttpReq *)
{
    static const mmgr_field spec[] = {
        RIG_LIT("{\"tls\":true,\"uptime_ms\":"), MMGR_U64, RIG_LIT(",\"heap\":"), MMGR_U64, RIG_LIT("}"), MMGR_END};
    const mmgr_fval values[] = {MMGR_VU64((uint64_t)millis()), MMGR_VU64((uint64_t)ESP.getFreeHeap())};
    char body[96];
    (void)EMBED_CALL(numer.build, NumerosCfg, .out = body, .cap = sizeof(body), .spec = spec, .vals = values,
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
    const uint32_t start = millis();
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
    on_http("/diag", HTTP_GET, [](uint8_t slot_id, HttpReq *) { diag(slot_id); });
    on_http("/bench/tls", HTTP_GET, handle_bench_tls); // CCOUNT ECC decomposition

    // The Ed25519 credential goes to the TLS 1.3 engine, and a TLS listener on :443 sits beside HTTP/80.
    const embed_bool credential =
        tls_cert(SERVER_PUBLIC_KEY, sizeof(SERVER_PUBLIC_KEY), SERVER_SEED, sizeof(SERVER_SEED));
    const int32_t tls_result = credential ? listen_tls(443) : (int32_t)PROTOCORE_ERR_LISTEN_FAILED;
    Serial.printf("TLS=%ld\n", (long)tls_result);

    const int32_t result = begin_http(80, NULL);
    Serial.printf("BEGIN=%ld\n", (long)result);
}

void loop()
{
    handle();
}
