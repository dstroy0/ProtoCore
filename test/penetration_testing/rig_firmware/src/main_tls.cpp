// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * @file main_tls.cpp
 * @brief Slim HTTPS test-rig firmware (env:rig_s3_tls) - the target for the TLS interop peer + the TLS
 *        attacks in penetration_testing/pc_pentest.py.
 *
 * A deliberately minimal build: just HTTP/80 (for the liveness oracle) + HTTPS/443 (the TLS surface). With
 * only a handful of routes and no other protocol stacks, the fixed 48 KB TLS arena (PROTOCORE_TLS_ARENA_SIZE,
 * static BSS, ZERO heap) fits comfortably in internal DRAM - so TLS runs on the stock arduino-esp32 core with
 * no PSRAM and no core rebuild (the full 20-protocol rig, by contrast, is DRAM-full and needs the PSRAM arena).
 *
 * This file is built ONLY by env:rig_s3_tls (build_src_filter); the full rig builds main.cpp. WiFi creds come
 * from the RIG_WIFI_SSID / RIG_WIFI_PASS env via the WIFI_SSID / WIFI_PASS macros (never committed).
 */
#include "network_drivers/physical/physical/physical.h"
#include "protocore.h"
#include "numeros_scribo/numeros_scribo.h"
#ifdef PROTOCORE_TLS_HS_BENCH
#include "network_drivers/tls/tls.h" // protocore_tls_hs_bench (handshake device-CPU vs wall probe)
#endif
#include <Arduino.h>
#include <esp_system.h> // esp_fill_random
// TLS-handshake ECC microbench (CCOUNT) - decomposes the handshake cost into its scalar-mult ops
// so we know which one dominates on the S3 (no ECC accelerator). Public mbedTLS ecp/ecdh/ecdsa API.
#include <WiFi.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>

#ifndef WIFI_SSID
#define WIFI_SSID "YOUR_SSID"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS "YOUR_PASSWORD"
#endif

static const char *SSID = WIFI_SSID;
static const char *PASSWORD = WIFI_PASS;

PC server;

// Throwaway ECDSA P-256 cert/key (CN=esp32-pc, self-signed, from examples/L4-Transport/HTTPS). PUBLIC
// test material - never a real credential.
static const char TLS_CERT_PEM[] = R"PEM(-----BEGIN CERTIFICATE-----
MIIBgjCCASegAwIBAgIUG3IKbVV5bjxjp4KYseqV+rhoZBwwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLZXNwMzItZGV0d3MwHhcNMjYwNjIzMjMzMTU1WhcNMzYwNjIw
MjMzMTU1WjAWMRQwEgYDVQQDDAtlc3AzMi1kZXR3czBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABBxkn1YSRR6zDM1sjmbv8KxT6c9UX25aU96TFUkoyce26FjFoG2b
ztF3D8WKXlBEiorylWNhai5T8dpniXuou2ujUzBRMB0GA1UdDgQWBBQW3pb8dDtr
15Ul1QyLl2WF/cVQ5DAfBgNVHSMEGDAWgBQW3pb8dDtr15Ul1QyLl2WF/cVQ5DAP
BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQC1Mj9PLsbiu0zY+haX
IaYPYb8erMPadAi+h71aG2JCpwIhAJ/mMzrtrTT4GJ0x+Ijpm8Mc0kU3KR9sNipX
wxUQ6Sfd
-----END CERTIFICATE-----
)PEM";
static const char TLS_KEY_PEM[] = R"PEM(-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIECeRrZswSjVISz/EEkAK02Jf39SRWTPRBOcbqIhSolQoAoGCCqGSM49
AwEHoUQDQgAEHGSfVhJFHrMMzWyOZu/wrFPpz1RfblpT3pMVSSjJx7boWMWgbZvO
0XcPxYpeUESKivKVY2FqLlPx2meJe6i7aw==
-----END EC PRIVATE KEY-----
)PEM";

static void h_root(uint8_t id, HttpReq *)
{
    server.send(id, 200, "text/plain", "pc-s3-tls-rig");
}

static int bench_rng(void *c, unsigned char *out, size_t len)
{
    (void)c;
    esp_fill_random(out, len);
    return 0;
}

// One ECDHE cost on a curve = gen ephemeral public (fixed-base d*G) + compute shared (variable-base
// d*PeerPub). Returns us for each via the out-params; peer keypair is generated untimed.
static void bench_ecdhe(mbedtls_ecp_group_id id, uint32_t *gen_us, uint32_t *shared_us)
{
    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_group_load(&grp, id);
    mbedtls_mpi d, d_peer, z;
    mbedtls_ecp_point Q, Q_peer;
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&d_peer);
    mbedtls_mpi_init(&z);
    mbedtls_ecp_point_init(&Q);
    mbedtls_ecp_point_init(&Q_peer);
    mbedtls_ecdh_gen_public(&grp, &d_peer, &Q_peer, bench_rng, nullptr); // untimed "peer"
    uint32_t t0 = ESP.getCycleCount();
    mbedtls_ecdh_gen_public(&grp, &d, &Q, bench_rng, nullptr);
    *gen_us = (ESP.getCycleCount() - t0) / 240;
    t0 = ESP.getCycleCount();
    mbedtls_ecdh_compute_shared(&grp, &z, &Q_peer, &d, bench_rng, nullptr);
    *shared_us = (ESP.getCycleCount() - t0) / 240;
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_point_free(&Q_peer);
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&d_peer);
    mbedtls_mpi_free(&z);
    mbedtls_ecp_group_free(&grp);
}

// One ECDSA-P256 signature (the server's per-handshake signature over the key exchange, on the
// cert curve). Returns us.
static uint32_t bench_ecdsa_sign_p256()
{
    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1);
    mbedtls_mpi d, r, s;
    mbedtls_ecp_point Q;
    mbedtls_mpi_init(&d);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    mbedtls_ecp_point_init(&Q);
    mbedtls_ecp_gen_keypair(&grp, &d, &Q, bench_rng, nullptr);
    uint8_t hash[32];
    esp_fill_random(hash, 32);
    uint32_t t0 = ESP.getCycleCount();
    mbedtls_ecdsa_sign(&grp, &r, &s, &d, hash, sizeof(hash), bench_rng, nullptr);
    uint32_t us = (ESP.getCycleCount() - t0) / 240;
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_ecp_group_free(&grp);
    return us;
}

// GET /bench/tls - decompose the handshake ECC cost (us/op) so we can see the dominant scalar mult.
static void h_bench_tls(uint8_t id, HttpReq *)
{
    uint32_t x_gen = 0, x_sh = 0, p_gen = 0, p_sh = 0, s5_gen = 0, s5_sh = 0;
    bench_ecdhe(MBEDTLS_ECP_DP_CURVE25519, &x_gen, &x_sh);
    bench_ecdhe(MBEDTLS_ECP_DP_SECP256R1, &p_gen, &p_sh);
    bench_ecdhe(MBEDTLS_ECP_DP_SECP521R1, &s5_gen, &s5_sh);
    uint32_t sign_us = bench_ecdsa_sign_p256();
    char b[320];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("{\"ecdsa_sign_p256_us\":") - 1u), "{\"ecdsa_sign_p256_us\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(",\"ecdhe_x25519\":{\"gen_us\":") - 1u), ",\"ecdhe_x25519\":{\"gen_us\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(",\"shared_us\":") - 1u), ",\"shared_us\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("},\"ecdhe_p256\":{\"gen_us\":") - 1u), "},\"ecdhe_p256\":{\"gen_us\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(",\"shared_us\":") - 1u), ",\"shared_us\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("},\"ecdhe_p521\":{\"gen_us\":") - 1u), "},\"ecdhe_p521\":{\"gen_us\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(",\"shared_us\":") - 1u), ",\"shared_us\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("}}") - 1u), "}}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((uint64_t)((unsigned long)sign_us)), MMGR_VU64((uint64_t)((unsigned long)x_gen)), MMGR_VU64((uint64_t)((unsigned long)x_sh)), MMGR_VU64((uint64_t)((unsigned long)p_gen)), MMGR_VU64((uint64_t)((unsigned long)p_sh)), MMGR_VU64((uint64_t)((unsigned long)s5_gen)), MMGR_VU64((uint64_t)((unsigned long)s5_sh))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (size_t)(sizeof(b)), .spec = spec, .vals = values, .nvals = 7u); }());
    server.send(id, 200, "application/json", b);
}

// Free-heap JSON: the pentest tool's liveness + determinism oracle samples this over HTTP/80.
static void h_health(uint8_t id, HttpReq *)
{
    char b[64];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("{\"heap\":") - 1u), "{\"heap\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((uint64_t)((unsigned)ESP.getFreeHeap()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (size_t)(sizeof(b)), .spec = spec, .vals = values, .nvals = 1u); }());
    server.send(id, 200, "application/json", b);
}

// Served over HTTPS/443: proves the TLS handshake completed and the request rode an encrypted record.
static void h_status(uint8_t id, HttpReq *)
{
    char b[96];
    ([&]() -> int { static const mmgr_field spec[] = {{MMGR_FK_LIT, 0u, (uint16_t)(sizeof("{\"tls\":true,\"uptime_ms\":") - 1u), "{\"tls\":true,\"uptime_ms\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof(",\"heap\":") - 1u), ",\"heap\":"}, MMGR_U64, {MMGR_FK_LIT, 0u, (uint16_t)(sizeof("}") - 1u), "}"}, MMGR_END}; const mmgr_fval values[] = {MMGR_VU64((uint64_t)((unsigned long)millis())), MMGR_VU64((uint64_t)((unsigned)ESP.getFreeHeap()))}; return (int)EMBED_CALL(numer.build, NumerosCfg, .out = (char *)(b), .cap = (size_t)(sizeof(b)), .spec = spec, .vals = values, .nvals = 2u); }());
    server.send(id, 200, "application/json", b);
}

void setup()
{
    Serial.begin(115200);
    delay(300);
    Physical.wifi->init(SSID, PASSWORD);
    uint32_t t0 = millis();
    while (!Physical.wifi->ready() && millis() - t0 < 30000)
    {
        delay(200);
    }
    WiFi.setSleep(false);
    Serial.print("RIG_IP=");
    Serial.println(WiFi.localIP());

    server.set_cors("*");
    server.on("/", HttpMethod::HTTP_GET, h_root);
    server.on("/health", HttpMethod::HTTP_GET, h_health);
    server.on("/status", HttpMethod::HTTP_GET, h_status);
    server.on("/diag", HttpMethod::HTTP_GET, [](uint8_t id, HttpReq *) { server.diag(id); });
    server.on("/bench/tls", HttpMethod::HTTP_GET, h_bench_tls); // CCOUNT ECC decomposition

    // Load the cert into the static-pool mbedTLS engine and add a TLS listener on :443, alongside HTTP/80.
    server.tls_cert((const uint8_t *)TLS_CERT_PEM, sizeof(TLS_CERT_PEM), (const uint8_t *)TLS_KEY_PEM,
                    sizeof(TLS_KEY_PEM));
    int32_t trc = server.listen_tls(443);
    Serial.print("TLS=");
    Serial.println(trc >= 0 ? "tcp/443" : "listen-failed");

    int32_t rc = server.begin(80);
    Serial.print("BEGIN=");
    Serial.println(rc);
}

void loop()
{
    server.handle();
#ifdef PROTOCORE_TLS_HS_BENCH
    // Print each completed TLS handshake's device-CPU time (summed over the pumped mbedtls_ssl_handshake
    // calls) vs its wall time (incl. network waits). So we can split the handshake into compute vs link.
    static unsigned seen_hs = 0;
    if (protocore_tls_hs_bench.count != seen_hs)
    {
        seen_hs = protocore_tls_hs_bench.count;
        Serial.printf("TLSHSBENCH #%u  cpu_us=%lld  wall_us=%lld  pumps[%d]=", seen_hs,
                      protocore_tls_hs_bench.last_cpu_us, protocore_tls_hs_bench.last_wall_us,
                      protocore_tls_hs_bench.n_pumps);
        for (int i = 0; i < protocore_tls_hs_bench.n_pumps; i++)
        {
            Serial.printf("%lld ", protocore_tls_hs_bench.pumps[i]);
        }
        Serial.println();
    }
#endif
}
